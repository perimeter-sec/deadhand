// DEADHAND Ultra-Light Outbound mTLS 1.3 + Ed25519-Pinned Fleet Sensor (`deadhand-agent` v0.1.0, ABI 1000)
// SPDX-License-Identifier: MIT
// Zero inbound listening sockets, < 15 MB RSS memory ceiling, 2-phase SHA-256 delta + RFC 8878 zstd push.
package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime/debug"
	"strings"
	"time"
)

const DeadHandAgentVersion = "0.1.0"

type AgentInstalledApp struct {
	DisplayName     string `json:"display_name"`
	DisplayVersion  string `json:"display_version"`
	Publisher       string `json:"publisher,omitempty"`
	BundleID        string `json:"bundle_id,omitempty"`
	InstallLocation string `json:"install_location,omitempty"`
	Arch            string `json:"arch,omitempty"`
	Source          string `json:"source,omitempty"`
}

type FleetAgentInventory struct {
	ABI              int                 `json:"abi"`
	AgentVersion     string              `json:"agent_version"`
	AgentID          string              `json:"agent_id"`
	Hostname         string              `json:"hostname"`
	OSType           string              `json:"os_type"`
	OSRelease        string              `json:"os_release,omitempty"`
	KernelVersion    string              `json:"kernel_version,omitempty"`
	ProductName      string              `json:"product_name,omitempty"`
	BuildMajor       int                 `json:"build_major,omitempty"`
	UBR              int                 `json:"ubr,omitempty"`
	InstalledKBs     []string            `json:"installed_kbs,omitempty"`
	InstalledApps    []AgentInstalledApp `json:"installed_apps,omitempty"`
	Registry         map[string]string   `json:"registry,omitempty"`
	SshdConfig       string            `json:"sshd_config,omitempty"`
	PackagesText     string            `json:"packages_text,omitempty"`
	PackageCount     int               `json:"package_count"`
	ShadowWorldRead  bool              `json:"shadow_world_read,omitempty"`
	PasswdWorldWrite bool              `json:"passwd_world_write,omitempty"`
	DockerSockOpen   bool              `json:"docker_sock_open,omitempty"`
	ListeningPorts   []int             `json:"listening_ports,omitempty"`
	K8sNodeMode      bool              `json:"k8s_node_mode,omitempty"`
	InventorySha256  string            `json:"inventory_sha256"`
}

type fleetHeartbeatReq struct {
	ABI             int    `json:"abi"`
	AgentID         string `json:"agent_id"`
	Hostname        string `json:"hostname"`
	OSType          string `json:"os_type"`
	InventorySha256 string `json:"inventory_sha256"`
}

type fleetHeartbeatResp struct {
	ABI         int    `json:"abi"`
	OK          bool   `json:"ok"`
	DeltaNeeded bool   `json:"delta_needed"`
	Status      string `json:"status"`
}

func computeCanonicalInventoryHash(inv FleetAgentInventory) string {
	clone := inv
	clone.InventorySha256 = ""
	raw, err := json.Marshal(clone)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func encodeRfc8878ZstdRawFrame(payload []byte) []byte {
	const maxBlock = 131072
	var out bytes.Buffer
	out.Grow(len(payload) + 32)
	// RFC 8878 Zstandard Magic (0xFD2FB528 LE) + FHD (0xA0: Single_Segment=1, FCS_Field_Size=4 bytes)
	out.Write([]byte{0x28, 0xB5, 0x2F, 0xFD, 0xA0})
	var fcs [4]byte
	binary.LittleEndian.PutUint32(fcs[:], uint32(len(payload)))
	out.Write(fcs[:])

	if len(payload) == 0 {
		out.Write([]byte{0x01, 0x00, 0x00})
		return out.Bytes()
	}
	for pos := 0; pos < len(payload); pos += maxBlock {
		end := pos + maxBlock
		lastBit := uint32(0)
		if end >= len(payload) {
			end = len(payload)
			lastBit = 1
		}
		chunk := payload[pos:end]
		bh := (uint32(len(chunk)) << 3) | lastBit // Block_Type=0 (Raw_Block)
		out.Write([]byte{byte(bh & 0xFF), byte((bh >> 8) & 0xFF), byte((bh >> 16) & 0xFF)})
		out.Write(chunk)
	}
	return out.Bytes()
}

func readBoundedRegularAgentFile(path string, maxBytes int64) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, errors.New("refusing_non_regular_or_symlink_file")
	}
	if maxBytes > 0 && fi.Size() > maxBytes {
		return nil, errors.New("file_exceeds_max_size")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fst, err := f.Stat()
	if err != nil || !os.SameFile(fi, fst) || !fst.Mode().IsRegular() {
		return nil, errors.New("file_identity_changed")
	}
	if maxBytes <= 0 {
		maxBytes = 16 * 1024 * 1024
	}
	buf, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(buf)) > maxBytes {
		return nil, errors.New("file_exceeds_max_size")
	}
	return buf, nil
}

func buildPinnedMtls13Client(certFile, keyFile, caFile, expectedSpkiSha256 string, timeout time.Duration) (*http.Client, error) {
	certPem, err := readBoundedRegularAgentFile(certFile, 1024*1024)
	if err != nil {
		return nil, fmt.Errorf("validate_client_cert: %w", err)
	}
	keyPem, err := readBoundedRegularAgentFile(keyFile, 1024*1024)
	if err != nil {
		return nil, fmt.Errorf("validate_client_key: %w", err)
	}
	cliCert, err := tls.X509KeyPair(certPem, keyPem)
	if err != nil {
		return nil, fmt.Errorf("load_client_cert: %w", err)
	}
	caPem, err := readBoundedRegularAgentFile(caFile, 1024*1024)
	if err != nil {
		return nil, fmt.Errorf("read_ca_cert: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPem) {
		return nil, errors.New("invalid_ca_pem")
	}
	pinNorm := strings.ToLower(strings.TrimSpace(expectedSpkiSha256))
	var pinBytes []byte
	if pinNorm != "" {
		dec, dErr := hex.DecodeString(pinNorm)
		if dErr != nil || len(dec) != 32 {
			return nil, errors.New("invalid_spki_sha256_pin_hex")
		}
		pinBytes = dec
	}

	tcfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cliCert},
		RootCAs:      pool,
		VerifyPeerCertificate: func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
			if len(verifiedChains) == 0 || len(verifiedChains[0]) == 0 {
				return errors.New("unverified_peer_chain")
			}
			if len(pinBytes) == 32 {
				leaf := verifiedChains[0][0]
				got := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
				if subtle.ConstantTimeCompare(got[:], pinBytes) != 1 {
					return errors.New("spki_ed25519_pin_mismatch")
				}
			}
			return nil
		},
	}
	tr := &http.Transport{
		TLSClientConfig:       tcfg,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          2,
		MaxIdleConnsPerHost:   1,
		IdleConnTimeout:       15 * time.Second,
		TLSHandshakeTimeout:   8 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 15 * time.Second,
		}).DialContext,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

func pushDeltaInventoryOnce(cli *http.Client, baseServerURL string, inv FleetAgentInventory) (string, error) {
	base := strings.TrimRight(strings.TrimSpace(baseServerURL), "/")
	if !strings.HasPrefix(strings.ToLower(base), "https://") {
		return "", errors.New("fleet_server_requires_https_mtls13")
	}
	hbPayload, err := json.Marshal(fleetHeartbeatReq{
		ABI:             1000,
		AgentID:         inv.AgentID,
		Hostname:        inv.Hostname,
		OSType:          inv.OSType,
		InventorySha256: inv.InventorySha256,
	})
	if err != nil {
		return "", err
	}
	hbReq, err := http.NewRequest(http.MethodPost, base+"/api/v1/fleet/heartbeat", bytes.NewReader(hbPayload))
	if err != nil {
		return "", err
	}
	hbReq.Header.Set("Content-Type", "application/json")
	hbReq.Header.Set("User-Agent", "deadhand-agent/"+DeadHandAgentVersion)
	hbResp, err := cli.Do(hbReq)
	if err != nil {
		return "", err
	}
	hbBody, _ := io.ReadAll(io.LimitReader(hbResp.Body, 65536))
	_ = hbResp.Body.Close()
	if hbResp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("heartbeat_http_%d", hbResp.StatusCode)
	}
	var hbObj fleetHeartbeatResp
	if err := json.Unmarshal(hbBody, &hbObj); err != nil || !hbObj.OK {
		return "", errors.New("invalid_heartbeat_response")
	}
	if !hbObj.DeltaNeeded {
		return "UP_TO_DATE", nil
	}

	invRaw, err := json.Marshal(inv)
	if err != nil {
		return "", err
	}
	zstdFrame := encodeRfc8878ZstdRawFrame(invRaw)
	ingReq, err := http.NewRequest(http.MethodPost, base+"/api/v1/fleet/ingest", bytes.NewReader(zstdFrame))
	if err != nil {
		return "", err
	}
	ingReq.Header.Set("Content-Type", "application/zstd")
	ingReq.Header.Set("Content-Encoding", "zstd")
	ingReq.Header.Set("X-DeadHand-Inventory-Sha256", inv.InventorySha256)
	ingReq.Header.Set("User-Agent", "deadhand-agent/"+DeadHandAgentVersion)
	ingResp, err := cli.Do(ingReq)
	if err != nil {
		return "", err
	}
	_, _ = io.ReadAll(io.LimitReader(ingResp.Body, 65536))
	_ = ingResp.Body.Close()
	if ingResp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("ingest_http_%d", ingResp.StatusCode)
	}
	return "INGESTED_ZSTD_DELTA", nil
}

func main() {
	debug.SetGCPercent(50)
	debug.SetMemoryLimit(14 * 1024 * 1024)

	serverURL := flag.String("server", "", "Central DEADHAND Fleet mTLS 1.3 receiver https://host:port")
	certPath := flag.String("cert", "", "Client mTLS X.509 certificate PEM")
	keyPath := flag.String("key", "", "Client mTLS private key PEM")
	caPath := flag.String("ca", "", "Trusted Fleet Root CA PEM")
	pinSpki := flag.String("pin-spki-sha256", "", "Expected Server Ed25519/ECDSA SPKI SHA-256 hex pin")
	agentID := flag.String("agent-id", "", "Unique fleet sensor identifier")
	hostOverride := flag.String("hostname", "", "Logical hostname override")
	rootPrefix := flag.String("root-prefix", "/", "Filesystem root prefix (Linux/Container read-only inspection)")
	runOnce := flag.Bool("once", false, "Execute single delta inventory check/push and exit")
	zoneRelayOnce := flag.Bool("zone-relay-once", false, "Poll and execute one Ed25519-signed CIDR-scoped Zone Discovery job over outbound mTLS 1.3")
	zoneID := flag.String("zone-id", "", "Isolated VLAN/DMZ/OT zone identifier for -zone-relay-once")
	allowedZoneCidrs := flag.String("allowed-zone-cidrs", "", "Comma-separated locally permitted CIDRs for Dual-Custody Zone containment")
	jobVerifyPubHex := flag.String("job-verify-pubkey", "", "Hex-encoded Ed25519 public key verifying signed Zone Discovery jobs")
	intervalSec := flag.Int("interval", 300, "Continuous delta sync interval in seconds")
	printInv := flag.Bool("print-inventory", false, "Print collected host inventory JSON to stdout and exit")
	showVer := flag.Bool("version", false, "Print deadhand-agent version and exit")
	flag.Parse()

	if *showVer {
		fmt.Printf("deadhand-agent v%s ABI=1000 mTLS=1.3 InboundPorts=0\n", DeadHandAgentVersion)
		return
	}

	effHost := strings.TrimSpace(*hostOverride)
	if effHost == "" {
		if h, err := os.Hostname(); err == nil && strings.TrimSpace(h) != "" {
			effHost = strings.TrimSpace(h)
		} else {
			effHost = "deadhand-node"
		}
	}
	effID := strings.TrimSpace(*agentID)
	if effID == "" {
		effID = effHost
	}

	if *printInv {
		inv := collectPlatformInventoryGo(effID, effHost, *rootPrefix)
		inv.InventorySha256 = computeCanonicalInventoryHash(inv)
		enc, _ := json.Marshal(inv)
		fmt.Println(string(enc))
		return
	}

	if strings.TrimSpace(*serverURL) == "" || strings.TrimSpace(*certPath) == "" || strings.TrimSpace(*keyPath) == "" || strings.TrimSpace(*caPath) == "" {
		fmt.Fprintln(os.Stderr, "deadhand-agent requires -server, -cert, -key, and -ca (or -print-inventory)")
		os.Exit(2)
	}

	cli, err := buildPinnedMtls13Client(*certPath, *keyPath, *caPath, *pinSpki, 15*time.Second)
	if err != nil {
		fmt.Fprintf(os.Stderr, "mtls_init_error: %v\n", err)
		os.Exit(1)
	}

	if *zoneRelayOnce {
		if err := runEdgeZoneRelayOnce(cli, *serverURL, effID, *zoneID, *allowedZoneCidrs, *jobVerifyPubHex); err != nil {
			fmt.Fprintf(os.Stderr, "zone_relay_failed: %v\n", err)
			os.Exit(1)
		}
		return
	}

	step := func() error {
		inv := collectPlatformInventoryGo(effID, effHost, *rootPrefix)
		inv.InventorySha256 = computeCanonicalInventoryHash(inv)
		st, pErr := pushDeltaInventoryOnce(cli, *serverURL, inv)
		if pErr != nil {
			return pErr
		}
		shaPreview := inv.InventorySha256
		if len(shaPreview) > 16 {
			shaPreview = shaPreview[:16]
		}
		fmt.Printf("DEADHAND_AGENT_SYNC_OK status=%s sha256=%s pkgs=%d\n", st, shaPreview, inv.PackageCount)
		return nil
	}

	if *runOnce {
		if err := step(); err != nil {
			fmt.Fprintf(os.Stderr, "sync_failed: %v\n", err)
			os.Exit(1)
		}
		return
	}

	dur := time.Duration(*intervalSec) * time.Second
	if dur < 15*time.Second {
		dur = 15 * time.Second
	}
	for {
		_ = step()
		debug.FreeOSMemory()
		time.Sleep(dur)
	}
}
