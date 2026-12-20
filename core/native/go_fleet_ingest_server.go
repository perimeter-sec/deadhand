// DEADHAND Central Pure-Go mTLS 1.3 + Ed25519 CRL Fleet Ingestion Receiver (ABI=1000)
// SPDX-License-Identifier: MIT
// Enforces TLS 1.3 mutual certificate authentication, instant CRL serial/fingerprint revocation,
// 2-phase SHA-256 delta heartbeat deduplication, and RFC 8878 zstd inventory stream decoding.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type FleetIngestAgentRecordGo struct {
	ABI              int               `json:"abi"`
	AgentVersion     string            `json:"agent_version,omitempty"`
	AgentID          string            `json:"agent_id"`
	Hostname         string            `json:"hostname"`
	OSType           string            `json:"os_type"`
	OSRelease        string            `json:"os_release,omitempty"`
	KernelVersion    string            `json:"kernel_version,omitempty"`
	ProductName      string            `json:"product_name,omitempty"`
	BuildMajor       int               `json:"build_major,omitempty"`
	UBR              int               `json:"ubr,omitempty"`
	InstalledKBs     []string                  `json:"installed_kbs,omitempty"`
	InstalledApps    []InstalledSoftwareItemGo `json:"installed_apps,omitempty"`
	Registry         map[string]string         `json:"registry,omitempty"`
	SshdConfig       string            `json:"sshd_config,omitempty"`
	PackagesText     string            `json:"packages_text,omitempty"`
	PackageCount     int               `json:"package_count"`
	ShadowWorldRead  bool              `json:"shadow_world_read,omitempty"`
	PasswdWorldWrite bool              `json:"passwd_world_write,omitempty"`
	DockerSockOpen   bool              `json:"docker_sock_open,omitempty"`
	ListeningPorts   []int             `json:"listening_ports,omitempty"`
	K8sNodeMode      bool              `json:"k8s_node_mode,omitempty"`
	InventorySha256  string            `json:"inventory_sha256"`
	CertSerial       string            `json:"cert_serial,omitempty"`
	CertFingerprint  string            `json:"cert_fingerprint,omitempty"`
}

type FleetIngestOnceConfigGo struct {
	ListenAddr     string            `json:"listen_addr"`
	ServerCert     string            `json:"server_cert"`
	ServerKey      string            `json:"server_key"`
	ClientCA       string            `json:"client_ca"`
	RevokedSerials []string          `json:"revoked_serials,omitempty"`
	KnownHashes    map[string]string `json:"known_hashes,omitempty"`
	ReadyFile      string            `json:"ready_file,omitempty"`
	OutputFile     string            `json:"output_file,omitempty"`
	MaxRequests    int               `json:"max_requests,omitempty"`
	TimeoutMs      int               `json:"timeout_ms,omitempty"`
}

func normalizeRevokedSerialGo(raw string) string {
	t := strings.ToLower(strings.TrimSpace(raw))
	t = strings.ReplaceAll(t, ":", "")
	if t == "" {
		return ""
	}
	isHex := true
	for i := 0; i < len(t); i++ {
		ch := t[i]
		if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')) {
			isHex = false
			break
		}
	}
	if !isHex {
		return t
	}
	if len(t) == 64 {
		return t
	}
	trimmed := strings.TrimLeft(t, "0")
	if trimmed == "" {
		return "0"
	}
	return trimmed
}

func isValidSha256HexGo(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < 64; i++ {
		ch := s[i]
		if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')) {
			return false
		}
	}
	return true
}

type FleetIngestServerStateGo struct {
	mu              sync.RWMutex
	revokedSerials  map[string]bool
	knownHashes     map[string]string
	agentCertPins   map[string]string
	certAgentCounts map[string]int
	ingested        []FleetIngestAgentRecordGo
	reqCount        atomic.Int32
	ingestCount     atomic.Int32
}

func NewFleetIngestServerStateGo(revoked []string, initialHashes map[string]string) *FleetIngestServerStateGo {
	st := &FleetIngestServerStateGo{
		revokedSerials:  make(map[string]bool),
		knownHashes:     make(map[string]string),
		agentCertPins:   make(map[string]string),
		certAgentCounts: make(map[string]int),
	}
	for _, s := range revoked {
		t := strings.ToLower(strings.TrimSpace(s))
		if t != "" {
			st.revokedSerials[t] = true
			if norm := normalizeRevokedSerialGo(t); norm != "" {
				st.revokedSerials[norm] = true
			}
		}
	}
	for k, v := range initialHashes {
		if strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
			st.knownHashes[strings.TrimSpace(k)] = strings.ToLower(strings.TrimSpace(v))
		}
	}
	return st
}

func (st *FleetIngestServerStateGo) RevokeSerial(serialStr string) {
	t := strings.ToLower(strings.TrimSpace(serialStr))
	if t == "" {
		return
	}
	st.mu.Lock()
	st.revokedSerials[t] = true
	if norm := normalizeRevokedSerialGo(t); norm != "" {
		st.revokedSerials[norm] = true
	}
	st.mu.Unlock()
}

func (st *FleetIngestServerStateGo) IsCertRevoked(cert *x509.Certificate) bool {
	if cert == nil || cert.SerialNumber == nil {
		return true
	}
	decSerial := strings.ToLower(cert.SerialNumber.String())
	hexSerial := normalizeRevokedSerialGo(cert.SerialNumber.Text(16))
	fpSum := sha256.Sum256(cert.Raw)
	fpHex := strings.ToLower(hex.EncodeToString(fpSum[:]))
	st.mu.RLock()
	rev := st.revokedSerials[decSerial] || st.revokedSerials[hexSerial] || st.revokedSerials[fpHex]
	st.mu.RUnlock()
	return rev
}

func (st *FleetIngestServerStateGo) SnapshotInventories() []FleetIngestAgentRecordGo {
	st.mu.RLock()
	out := make([]FleetIngestAgentRecordGo, len(st.ingested))
	copy(out, st.ingested)
	st.mu.RUnlock()
	return out
}

func encodeRfc8878ZstdRawFrameGo(payload []byte) []byte {
	const maxBlock = 131072
	var out bytes.Buffer
	out.Grow(len(payload) + 32)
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
		bh := (uint32(len(chunk)) << 3) | lastBit
		out.Write([]byte{byte(bh & 0xFF), byte((bh >> 8) & 0xFF), byte((bh >> 16) & 0xFF)})
		out.Write(chunk)
	}
	return out.Bytes()
}

func buildFleetIngestMuxGo(st *FleetIngestServerStateGo, onIngestDone func()) http.Handler {
	mux := http.NewServeMux()

	verifyPeer := func(w http.ResponseWriter, r *http.Request) (*x509.Certificate, bool) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "mtls_client_cert_required", http.StatusUnauthorized)
			return nil, false
		}
		for _, pc := range r.TLS.PeerCertificates {
			if st.IsCertRevoked(pc) {
				http.Error(w, "mtls_client_cert_revoked_crl", http.StatusForbidden)
				return nil, false
			}
		}
		for _, chain := range r.TLS.VerifiedChains {
			for _, cc := range chain {
				if st.IsCertRevoked(cc) {
					http.Error(w, "mtls_client_cert_revoked_crl", http.StatusForbidden)
					return nil, false
				}
			}
		}
		return r.TLS.PeerCertificates[0], true
	}

	mux.HandleFunc("/api/v1/fleet/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		st.reqCount.Add(1)
		if r.Method != http.MethodPost {
			http.Error(w, "method_not_allowed", http.StatusMethodNotAllowed)
			return
		}
		leaf, ok := verifyPeer(w, r)
		if !ok {
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, 65536))
		if err != nil {
			http.Error(w, "read_error", http.StatusBadRequest)
			return
		}
		var hb struct {
			AgentID         string `json:"agent_id"`
			Hostname        string `json:"hostname"`
			OSType          string `json:"os_type"`
			InventorySha256 string `json:"inventory_sha256"`
		}
		if json.Unmarshal(raw, &hb) != nil || strings.TrimSpace(hb.AgentID) == "" || len(strings.TrimSpace(hb.AgentID)) > 128 {
			http.Error(w, "invalid_heartbeat_json", http.StatusBadRequest)
			return
		}
		agID := strings.TrimSpace(hb.AgentID)
		fpSum := sha256.Sum256(leaf.Raw)
		fpHex := hex.EncodeToString(fpSum[:])
		inHash := strings.ToLower(strings.TrimSpace(hb.InventorySha256))
		st.mu.RLock()
		pinnedFp := st.agentCertPins[agID]
		prevHash := st.knownHashes[agID]
		st.mu.RUnlock()
		if pinnedFp != "" && pinnedFp != fpHex {
			http.Error(w, "mtls_agent_id_pinned_to_other_cert", http.StatusForbidden)
			return
		}
		deltaNeeded := !isValidSha256HexGo(inHash) || prevHash == "" || prevHash != inHash
		status := "DELTA_REQUIRED"
		if !deltaNeeded {
			status = "UP_TO_DATE"
		}
		w.Header().Set("Content-Type", "application/json")
		resp, _ := json.Marshal(map[string]any{
			"abi":          1000,
			"ok":           true,
			"delta_needed": deltaNeeded,
			"status":       status,
		})
		_, _ = w.Write(resp)
	})

	mux.HandleFunc("/api/v1/fleet/ingest", func(w http.ResponseWriter, r *http.Request) {
		st.reqCount.Add(1)
		if r.Method != http.MethodPost {
			http.Error(w, "method_not_allowed", http.StatusMethodNotAllowed)
			return
		}
		leaf, ok := verifyPeer(w, r)
		if !ok {
			return
		}
		bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, 8*1024*1024+1))
		if err != nil || len(bodyBytes) == 0 || len(bodyBytes) > 8*1024*1024 {
			http.Error(w, "empty_or_oversized_body", http.StatusBadRequest)
			return
		}
		ce := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Encoding")))
		var jsonBytes []byte
		if ce == "zstd" || (len(bodyBytes) >= 4 && bodyBytes[0] == 0x28 && bodyBytes[1] == 0xB5 && bodyBytes[2] == 0x2F && bodyBytes[3] == 0xFD) {
			unpacked, zErr := decodeZstdRawRleStreamGo(bufio.NewReader(bytes.NewReader(bodyBytes)), 8*1024*1024)
			if zErr != nil {
				http.Error(w, "invalid_zstd_frame", http.StatusBadRequest)
				return
			}
			jsonBytes = unpacked
		} else {
			jsonBytes = bodyBytes
		}

		var rec FleetIngestAgentRecordGo
		if err := json.Unmarshal(jsonBytes, &rec); err != nil || strings.TrimSpace(rec.AgentID) == "" || len(strings.TrimSpace(rec.AgentID)) > 128 {
			http.Error(w, "invalid_inventory_json", http.StatusBadRequest)
			return
		}
		rec.AgentID = strings.TrimSpace(rec.AgentID)
		fpSum := sha256.Sum256(leaf.Raw)
		rec.CertSerial = leaf.SerialNumber.String()
		rec.CertFingerprint = hex.EncodeToString(fpSum[:])
		if strings.TrimSpace(rec.InventorySha256) == "" {
			pSum := sha256.Sum256(jsonBytes)
			rec.InventorySha256 = hex.EncodeToString(pSum[:])
		} else {
			rec.InventorySha256 = strings.ToLower(strings.TrimSpace(rec.InventorySha256))
			if !isValidSha256HexGo(rec.InventorySha256) {
				http.Error(w, "invalid_inventory_sha256", http.StatusBadRequest)
				return
			}
		}

		st.mu.Lock()
		if pinnedFp, hasPin := st.agentCertPins[rec.AgentID]; hasPin {
			if pinnedFp != rec.CertFingerprint {
				st.mu.Unlock()
				http.Error(w, "mtls_agent_id_pinned_to_other_cert", http.StatusForbidden)
				return
			}
		} else {
			if len(st.agentCertPins) >= 16384 || st.certAgentCounts[rec.CertFingerprint] >= 32 {
				st.mu.Unlock()
				http.Error(w, "fleet_agent_enrollment_quota_exceeded", http.StatusTooManyRequests)
				return
			}
			st.agentCertPins[rec.AgentID] = rec.CertFingerprint
			st.certAgentCounts[rec.CertFingerprint]++
		}
		st.knownHashes[rec.AgentID] = rec.InventorySha256
		replaced := false
		for idx := range st.ingested {
			if st.ingested[idx].AgentID == rec.AgentID {
				st.ingested[idx] = rec
				replaced = true
				break
			}
		}
		if !replaced {
			st.ingested = append(st.ingested, rec)
		}
		st.mu.Unlock()
		st.ingestCount.Add(1)

		w.Header().Set("Content-Type", "application/json")
		resp, _ := json.Marshal(map[string]any{
			"abi":              1000,
			"ok":               true,
			"agent_id":         rec.AgentID,
			"inventory_sha256": rec.InventorySha256,
		})
		_, _ = w.Write(resp)
		if onIngestDone != nil {
			onIngestDone()
		}
	})
	return mux
}

func buildFleetMtls13TlsConfigGo(srvCert tls.Certificate, clientCaPool *x509.CertPool, st *FleetIngestServerStateGo) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{srvCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clientCaPool,
		VerifyPeerCertificate: func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
			if len(verifiedChains) == 0 || len(verifiedChains[0]) == 0 {
				return errors.New("missing_verified_client_cert")
			}
			for _, chain := range verifiedChains {
				for _, cc := range chain {
					if st.IsCertRevoked(cc) {
						return errors.New("client_certificate_revoked_in_crl")
					}
				}
			}
			return nil
		},
	}
}

func RunFleetIngestOnceFromJsonGo(rawArg string) (map[string]any, error) {
	var payload []byte
	trimmed := strings.TrimSpace(rawArg)
	if trimmed == "-" {
		var err error
		payload, err = io.ReadAll(io.LimitReader(os.Stdin, 2*1024*1024))
		if err != nil {
			return nil, err
		}
	} else if strings.HasPrefix(trimmed, "{") {
		payload = []byte(trimmed)
	} else {
		var err error
		payload, _, err = readBoundedRegularFileGo(trimmed, 4*1024*1024)
		if err != nil {
			return nil, err
		}
	}

	var cfg FleetIngestOnceConfigGo
	if err := json.Unmarshal(payload, &cfg); err != nil {
		return nil, err
	}
	srvCert, err := loadBoundedX509KeyPairGo(cfg.ServerCert, cfg.ServerKey)
	if err != nil {
		return nil, err
	}
	caBytes, _, err := readBoundedRegularFileGo(cfg.ClientCA, 2*1024*1024)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caBytes) {
		return nil, errors.New("invalid_client_ca_pem")
	}

	addr := strings.TrimSpace(cfg.ListenAddr)
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	rawLn, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	actualAddr := rawLn.Addr().String()

	st := NewFleetIngestServerStateGo(cfg.RevokedSerials, cfg.KnownHashes)
	doneCh := make(chan struct{}, 1)
	maxIngests := cfg.MaxRequests
	if maxIngests <= 0 {
		maxIngests = 1
	}
	tcfg := buildFleetMtls13TlsConfigGo(srvCert, pool, st)
	tlsLn := tls.NewListener(rawLn, tcfg)
	srv := &http.Server{
		ErrorLog: log.New(io.Discard, "", 0),
		Handler: buildFleetIngestMuxGo(st, func() {
			if int(st.ingestCount.Load()) >= maxIngests || int(st.reqCount.Load()) >= maxIngests*4 {
				select {
				case doneCh <- struct{}{}:
				default:
				}
			}
		}),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       20 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	if cfg.ReadyFile != "" {
		meta, _ := json.Marshal(map[string]any{"abi": 1000, "listen_addr": actualAddr})
		_ = writeAtomic0600FileGo(cfg.ReadyFile, meta)
	}

	go func() {
		_ = srv.Serve(tlsLn)
	}()

	waitDur := time.Duration(cfg.TimeoutMs) * time.Millisecond
	if waitDur <= 0 || waitDur > 30*time.Second {
		waitDur = 8 * time.Second
	}
	select {
	case <-doneCh:
		time.Sleep(80 * time.Millisecond)
	case <-time.After(waitDur):
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)

	res := map[string]any{
		"abi":         1000,
		"ok":          true,
		"listen_addr": actualAddr,
		"inventories": st.SnapshotInventories(),
	}
	if cfg.OutputFile != "" {
		b, _ := json.Marshal(res)
		_ = writeAtomic0600FileGo(cfg.OutputFile, b)
	}
	return res, nil
}

func RunFleetIngestPersistentFromJsonGo(rawArg string) error {
	var payload []byte
	trimmed := strings.TrimSpace(rawArg)
	if trimmed == "-" {
		var err error
		payload, err = io.ReadAll(io.LimitReader(os.Stdin, 2*1024*1024))
		if err != nil {
			return err
		}
	} else if strings.HasPrefix(trimmed, "{") {
		payload = []byte(trimmed)
	} else {
		var err error
		payload, _, err = readBoundedRegularFileGo(trimmed, 4*1024*1024)
		if err != nil {
			return err
		}
	}

	var cfg FleetIngestOnceConfigGo
	if err := json.Unmarshal(payload, &cfg); err != nil {
		return err
	}
	srvCert, err := loadBoundedX509KeyPairGo(cfg.ServerCert, cfg.ServerKey)
	if err != nil {
		return err
	}
	caBytes, _, err := readBoundedRegularFileGo(cfg.ClientCA, 2*1024*1024)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caBytes) {
		return errors.New("invalid_client_ca_pem")
	}

	addr := strings.TrimSpace(cfg.ListenAddr)
	if addr == "" {
		addr = "127.0.0.1:9443"
	}
	rawLn, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	actualAddr := rawLn.Addr().String()

	st := NewFleetIngestServerStateGo(cfg.RevokedSerials, cfg.KnownHashes)
	if cfg.OutputFile != "" {
		if prevRaw, _, rErr := readBoundedRegularFileGo(cfg.OutputFile, 32*1024*1024); rErr == nil && len(prevRaw) > 2 {
			var prevObj struct {
				Inventories []FleetIngestAgentRecordGo `json:"inventories"`
			}
			if json.Unmarshal(prevRaw, &prevObj) == nil {
				st.mu.Lock()
				for _, rec := range prevObj.Inventories {
					if rec.AgentID != "" {
						st.ingested = append(st.ingested, rec)
						if rec.InventorySha256 != "" {
							st.knownHashes[rec.AgentID] = strings.ToLower(rec.InventorySha256)
						}
						if rec.CertFingerprint != "" {
							st.agentCertPins[rec.AgentID] = strings.ToLower(rec.CertFingerprint)
							st.certAgentCounts[strings.ToLower(rec.CertFingerprint)]++
						}
					}
				}
				st.mu.Unlock()
			}
		}
	}

	var persistMu sync.Mutex
	persistFleetSnap := func() {
		if strings.TrimSpace(cfg.OutputFile) == "" {
			return
		}
		persistMu.Lock()
		defer persistMu.Unlock()
		snap := map[string]any{
			"abi":         1000,
			"ok":          true,
			"listen_addr": actualAddr,
			"inventories": st.SnapshotInventories(),
		}
		rawSnap, mErr := json.MarshalIndent(snap, "", "  ")
		if mErr != nil {
			return
		}
		_ = writeAtomic0600FileGo(cfg.OutputFile, rawSnap)
	}

	tcfg := buildFleetMtls13TlsConfigGo(srvCert, pool, st)
	tlsLn := tls.NewListener(rawLn, tcfg)
	srv := &http.Server{
		ErrorLog:          log.New(io.Discard, "", 0),
		Handler:           buildFleetIngestMuxGo(st, persistFleetSnap),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       20 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	if cfg.ReadyFile != "" {
		meta, _ := json.Marshal(map[string]any{"abi": 1000, "listen_addr": actualAddr})
		_ = writeAtomic0600FileGo(cfg.ReadyFile, meta)
	}
	persistFleetSnap()

	sigCtx, stopSig := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSig()

	errCh := make(chan error, 1)
	go func() {
		sErr := srv.Serve(tlsLn)
		if sErr != nil && !errors.Is(sErr, http.ErrServerClosed) {
			errCh <- sErr
			return
		}
		errCh <- nil
	}()

	var serveErr error
	select {
	case <-sigCtx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = srv.Shutdown(shutCtx)
		cancel()
	case serveErr = <-errCh:
	}
	persistFleetSnap()
	return serveErr
}

func generateEd25519TestPkiGo() (caPool *x509.CertPool, srvCert tls.Certificate, spkiHex string, validCli tls.Certificate, revokedCli tls.Certificate, revokedSerial string, rogueCli tls.Certificate, err error) {
	now := time.Now().UTC()
	caPub, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return
	}
	caTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "DEADHAND-SelfTest-CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDer, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, caPub, caPriv)
	if err != nil {
		return
	}
	caParsed, err := x509.ParseCertificate(caDer)
	if err != nil {
		return
	}
	caPool = x509.NewCertPool()
	caPool.AddCert(caParsed)

	mkPair := func(serial int64, cn string, isSrv bool, signerTpl *x509.Certificate, signerKey ed25519.PrivateKey) (tls.Certificate, *x509.Certificate, error) {
		pub, priv, gErr := ed25519.GenerateKey(rand.Reader)
		if gErr != nil {
			return tls.Certificate{}, nil, gErr
		}
		eku := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		var ips []net.IP
		if isSrv {
			eku = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			ips = []net.IP{net.ParseIP("127.0.0.1")}
		}
		tpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(24 * time.Hour),
			ExtKeyUsage:  eku,
			IPAddresses:  ips,
			DNSNames:     []string{"localhost"},
		}
		der, cErr := x509.CreateCertificate(rand.Reader, tpl, signerTpl, pub, signerKey)
		if cErr != nil {
			return tls.Certificate{}, nil, cErr
		}
		leaf, pErr := x509.ParseCertificate(der)
		if pErr != nil {
			return tls.Certificate{}, nil, pErr
		}
		privBytes, mErr := x509.MarshalPKCS8PrivateKey(priv)
		if mErr != nil {
			return tls.Certificate{}, nil, mErr
		}
		cPem := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		kPem := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privBytes})
		pair, lErr := tls.X509KeyPair(cPem, kPem)
		return pair, leaf, lErr
	}

	var srvLeaf *x509.Certificate
	srvCert, srvLeaf, err = mkPair(200, "127.0.0.1", true, caParsed, caPriv)
	if err != nil {
		return
	}
	spkiSum := sha256.Sum256(srvLeaf.RawSubjectPublicKeyInfo)
	spkiHex = hex.EncodeToString(spkiSum[:])

	validCli, _, err = mkPair(301, "agent-valid", false, caParsed, caPriv)
	if err != nil {
		return
	}
	revokedCli, _, err = mkPair(302, "agent-revoked", false, caParsed, caPriv)
	if err != nil {
		return
	}
	revokedSerial = "302"

	// Rogue self-signed CA client cert
	roguePub, roguePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return
	}
	rogueCaDer, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, roguePub, roguePriv)
	if err != nil {
		return
	}
	rogueCaParsed, err := x509.ParseCertificate(rogueCaDer)
	if err != nil {
		return
	}
	rogueCli, _, err = mkPair(999, "agent-rogue", false, rogueCaParsed, roguePriv)
	return
}
