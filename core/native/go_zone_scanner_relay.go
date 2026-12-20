// DEADHAND Outbound-Only mTLS 1.3 Remote Zone Network Scanner Hub & Ed25519 Signed CIDR Job Relay (ABI=1000)
// SPDX-License-Identifier: MIT
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type ZoneScanJobGo struct {
	ABI             int      `json:"abi"`
	JobID           string   `json:"job_id"`
	ZoneID          string   `json:"zone_id"`
	AuthorizedCIDRs []string `json:"authorized_cidrs"`
	Targets         []string `json:"targets"`
	TcpPorts        []int    `json:"tcp_ports"`
	TimeoutMs       int      `json:"timeout_ms"`
	IssuedAt        int64    `json:"issued_at"`
	ExpiresAt       int64    `json:"expires_at"`
	SignatureEd25519 string  `json:"signature_ed25519"`
}

type ZoneDiscoveredHostGo struct {
	Target        string  `json:"target"`
	IP            string  `json:"ip"`
	OpenPorts     []int   `json:"open_ports"`
	RttMs         float64 `json:"rtt_ms"`
	TlsSpkiSHA256 string  `json:"tls_spki_sha256,omitempty"`
	Banner        string  `json:"banner,omitempty"`
}

type ZoneScanResultGo struct {
	ABI              int                    `json:"abi"`
	JobID            string                 `json:"job_id"`
	ZoneID           string                 `json:"zone_id"`
	AgentID          string                 `json:"agent_id"`
	VerifiedSig      bool                   `json:"verified_sig"`
	ScannedTargets   int                    `json:"scanned_targets"`
	BlockedOutOfZone int                    `json:"blocked_out_of_zone"`
	AliveCount       int                    `json:"alive_count"`
	AliveHosts       []ZoneDiscoveredHostGo `json:"alive_hosts"`
	CertSerial       string                 `json:"cert_serial,omitempty"`
	CertFingerprint  string                 `json:"cert_fingerprint,omitempty"`
	ResultSHA256     string                 `json:"result_sha256,omitempty"`
}

type ZoneHubOnceConfigGo struct {
	ListenAddr       string          `json:"listen_addr"`
	ServerCert       string          `json:"server_cert"`
	ServerKey        string          `json:"server_key"`
	ClientCA         string          `json:"client_ca"`
	RevokedSerials   []string        `json:"revoked_serials,omitempty"`
	SigningPrivKeyHx string          `json:"signing_privkey_hex,omitempty"`
	PendingJobs      []ZoneScanJobGo `json:"pending_jobs"`
	ReadyFile        string          `json:"ready_file,omitempty"`
	OutputFile       string          `json:"output_file,omitempty"`
	TimeoutMs        int             `json:"timeout_ms,omitempty"`
}

func CanonicalZoneJobSigningBytesGo(job ZoneScanJobGo) []byte {
	cidrs := append([]string{}, job.AuthorizedCIDRs...)
	sort.Strings(cidrs)
	tgts := append([]string{}, job.Targets...)
	sort.Strings(tgts)
	ports := append([]int{}, job.TcpPorts...)
	sort.Ints(ports)
	var pStrs []string
	for _, p := range ports {
		pStrs = append(pStrs, strconv.Itoa(p))
	}
	msg := fmt.Sprintf(
		"deadhand-zone-job-v1|id=%s|zone=%s|cidrs=%s|targets=%s|ports=%s|exp=%d",
		strings.TrimSpace(job.JobID),
		strings.TrimSpace(job.ZoneID),
		strings.Join(cidrs, ","),
		strings.Join(tgts, ","),
		strings.Join(pStrs, ","),
		job.ExpiresAt,
	)
	return []byte(msg)
}

func hasZoneJobForbiddenCharGo(s string) bool {
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '|' || ch == ',' || ch <= 0x20 || ch == 0x7f {
			return true
		}
	}
	return false
}

func validateZoneJobIdentityAndTtlGo(job ZoneScanJobGo, nowUnix int64, checkNow bool) error {
	jID := strings.TrimSpace(job.JobID)
	zID := strings.TrimSpace(job.ZoneID)
	if jID == "" || zID == "" || len(jID) > 128 || len(zID) > 128 {
		return errors.New("empty_zone_job_identity")
	}
	if hasZoneJobForbiddenCharGo(jID) || hasZoneJobForbiddenCharGo(zID) {
		return errors.New("invalid_zone_job_delimiter")
	}
	for _, c := range job.AuthorizedCIDRs {
		if strings.TrimSpace(c) == "" || hasZoneJobForbiddenCharGo(c) {
			return errors.New("invalid_zone_cidr_delimiter")
		}
	}
	for _, t := range job.Targets {
		if strings.TrimSpace(t) == "" || hasZoneJobForbiddenCharGo(t) {
			return errors.New("invalid_zone_target_delimiter")
		}
	}
	if job.ExpiresAt <= 0 {
		return errors.New("zone_job_expired")
	}
	if job.IssuedAt > 0 {
		if job.ExpiresAt <= job.IssuedAt || job.ExpiresAt-job.IssuedAt > 86400 {
			return errors.New("invalid_zone_job_ttl")
		}
		if checkNow && job.IssuedAt > nowUnix+60 {
			return errors.New("zone_job_issued_in_future")
		}
	} else if checkNow && job.ExpiresAt-nowUnix > 86400 {
		return errors.New("invalid_zone_job_ttl")
	}
	if checkNow && nowUnix > job.ExpiresAt {
		return errors.New("zone_job_expired")
	}
	return nil
}

func SignZoneScanJobEd25519Go(job *ZoneScanJobGo, priv ed25519.PrivateKey) error {
	if job == nil || len(priv) != ed25519.PrivateKeySize {
		return errors.New("invalid_zone_job_ed25519_signing_key")
	}
	if job.ABI == 0 {
		job.ABI = 1000
	}
	if job.IssuedAt == 0 {
		job.IssuedAt = time.Now().Unix()
	}
	if job.ExpiresAt == 0 {
		job.ExpiresAt = job.IssuedAt + 900
	}
	if err := validateZoneJobIdentityAndTtlGo(*job, job.IssuedAt, false); err != nil {
		return err
	}
	sig := ed25519.Sign(priv, CanonicalZoneJobSigningBytesGo(*job))
	job.SignatureEd25519 = hex.EncodeToString(sig)
	return nil
}

func VerifyZoneScanJobEd25519Go(job ZoneScanJobGo, pub ed25519.PublicKey, nowUnix int64) error {
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("invalid_ed25519_verify_pubkey")
	}
	if err := validateZoneJobIdentityAndTtlGo(job, nowUnix, true); err != nil {
		return err
	}
	sigBytes, err := hex.DecodeString(strings.TrimSpace(job.SignatureEd25519))
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return errors.New("malformed_zone_job_ed25519_signature")
	}
	if !ed25519.Verify(pub, CanonicalZoneJobSigningBytesGo(job), sigBytes) {
		return errors.New("zone_job_ed25519_signature_invalid")
	}
	return nil
}

func ipContainedInCidrListZoneGo(ip net.IP, cidrs []string) bool {
	if ip == nil {
		return false
	}
	eff := unwrapEmbeddedIPv4OrSelfGo(ip)
	if isImdsOrForbiddenIpBoreasGo(ip) || isImdsOrForbiddenIpBoreasGo(eff) {
		return false
	}
	isLoop := ip.IsLoopback() || eff.IsLoopback()
	hasTransitionV4 := ip.To4() == nil && eff.To4() != nil
	effAllowedByV4Rule := false
	if hasTransitionV4 {
		for _, rawC := range cidrs {
			c := strings.TrimSpace(rawC)
			if c == "" {
				continue
			}
			if strings.Contains(c, "/") {
				if _, net4, err := net.ParseCIDR(c); err == nil && net4 != nil {
					if o4, b4 := net4.Mask.Size(); b4 == 32 && net4.Contains(eff) && (!eff.IsLoopback() || o4 >= 8) {
						effAllowedByV4Rule = true
						break
					}
				}
			} else if s4 := net.ParseIP(c); s4 != nil && s4.To4() != nil && s4.Equal(eff) {
				effAllowedByV4Rule = true
				break
			}
		}
	}
	for _, rawC := range cidrs {
		c := strings.TrimSpace(rawC)
		if c == "" {
			continue
		}
		if strings.Contains(c, "/") {
			if _, netObj, err := net.ParseCIDR(c); err == nil && netObj != nil && netObj.Contains(ip) {
				ones, bits := netObj.Mask.Size()
				if isLoop && ((bits == 32 && ones < 8) || (bits == 128 && ones < 128)) {
					continue
				}
				if hasTransitionV4 && bits == 128 && !effAllowedByV4Rule {
					ip16 := ip.To16()
					minOnes := 128
					if len(ip16) == net.IPv6len && ip16[0] == 0x20 && ip16[1] == 0x02 {
						minOnes = 48
					}
					if ones < minOnes {
						continue
					}
				}
				return true
			}
		} else if single := net.ParseIP(c); single != nil && single.Equal(ip) {
			return true
		}
	}
	return false
}

func isPinnedPortAllowedInJobGo(pinnedPort int, allowedPorts []int) bool {
	if pinnedPort <= 0 || len(allowedPorts) == 0 {
		return true
	}
	for _, p := range allowedPorts {
		if p == pinnedPort {
			return true
		}
	}
	return false
}

func ExecuteVerifiedZoneScanJobGo(
	job ZoneScanJobGo,
	verifyPub ed25519.PublicKey,
	localZoneID string,
	localAllowedCIDRs []string,
	agentID string,
) (ZoneScanResultGo, error) {
	res := ZoneScanResultGo{
		ABI:        1000,
		JobID:      job.JobID,
		ZoneID:     localZoneID,
		AgentID:    agentID,
		AliveHosts: []ZoneDiscoveredHostGo{},
	}
	if !strings.EqualFold(strings.TrimSpace(job.ZoneID), strings.TrimSpace(localZoneID)) {
		return res, errors.New("zone_id_mismatch")
	}
	if err := VerifyZoneScanJobEd25519Go(job, verifyPub, time.Now().Unix()); err != nil {
		return res, err
	}
	res.VerifiedSig = true

	const maxHubExpandedTargets = 2048
	var dualAllowedTargets []string
	totalExpanded := 0
	for _, tSpec := range job.Targets {
		remBudget := maxHubExpandedTargets - totalExpanded
		if remBudget <= 0 {
			break
		}
		if remBudget > 512 {
			remBudget = 512
		}
		for _, exp := range expandBoreasTargetSpecGo(tSpec, remBudget) {
			totalExpanded++
			ip := net.ParseIP(exp.hostClean)
			if ip == nil {
				res.BlockedOutOfZone++
				continue
			}
			// Dual-Custody CIDR + Pinned-Port Enforcement
			if !ipContainedInCidrListZoneGo(ip, job.AuthorizedCIDRs) ||
				!ipContainedInCidrListZoneGo(ip, localAllowedCIDRs) ||
				!isPinnedPortAllowedInJobGo(exp.pinnedPort, job.TcpPorts) {
				res.BlockedOutOfZone++
				continue
			}
			dualAllowedTargets = append(dualAllowedTargets, exp.rawLabel)
		}
	}
	res.ScannedTargets = len(dualAllowedTargets)
	if len(dualAllowedTargets) == 0 {
		return res, nil
	}

	bRep := RunBoreasAliveDiscoveryGo(BoreasAliveRequestGo{
		Targets:         dualAllowedTargets,
		TcpPorts:        job.TcpPorts,
		InScopeHosts:    localAllowedCIDRs,
		CollectIdentity: true,
		TimeoutMs:       job.TimeoutMs,
	})
	for _, ah := range bRep.AliveHosts {
		res.AliveHosts = append(res.AliveHosts, ZoneDiscoveredHostGo{
			Target:        ah.Target,
			IP:            ah.IP,
			OpenPorts:     ah.OpenPorts,
			RttMs:         ah.RttMs,
			TlsSpkiSHA256: ah.TlsSpkiSHA256,
			Banner:        ah.Banners,
		})
	}
	res.AliveCount = len(res.AliveHosts)
	return res, nil
}

type ZoneRelayHubStateGo struct {
	mu            sync.Mutex
	fleetAuth     *FleetIngestServerStateGo
	pendingByZID  map[string][]ZoneScanJobGo
	certZonePins  map[string]string
	leasedJobs    map[string]string
	completedJobs map[string]bool
	knownJobIDs   map[string]string
	results       []ZoneScanResultGo
	completedCnt  atomic.Int32
}

func NewZoneRelayHubStateGo(revoked []string, jobs []ZoneScanJobGo) *ZoneRelayHubStateGo {
	st := &ZoneRelayHubStateGo{
		fleetAuth:     NewFleetIngestServerStateGo(revoked, nil),
		pendingByZID:  make(map[string][]ZoneScanJobGo),
		certZonePins:  make(map[string]string),
		leasedJobs:    make(map[string]string),
		completedJobs: make(map[string]bool),
		knownJobIDs:   make(map[string]string),
		results:       []ZoneScanResultGo{},
	}
	for _, jb := range jobs {
		zKey := strings.ToLower(strings.TrimSpace(jb.ZoneID))
		jID := strings.TrimSpace(jb.JobID)
		if zKey != "" {
			st.pendingByZID[zKey] = append(st.pendingByZID[zKey], jb)
			if jID != "" {
				st.knownJobIDs[jID] = zKey
			}
		}
	}
	return st
}

func BuildZoneRelayMuxGo(st *ZoneRelayHubStateGo, onResultDone func()) http.Handler {
	mux := http.NewServeMux()

	verifyClient := func(w http.ResponseWriter, r *http.Request) (*x509.Certificate, bool) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "mtls_client_cert_required", http.StatusUnauthorized)
			return nil, false
		}
		for _, pc := range r.TLS.PeerCertificates {
			if st.fleetAuth.IsCertRevoked(pc) {
				http.Error(w, "mtls_client_cert_revoked_crl", http.StatusForbidden)
				return nil, false
			}
		}
		for _, chain := range r.TLS.VerifiedChains {
			for _, cc := range chain {
				if st.fleetAuth.IsCertRevoked(cc) {
					http.Error(w, "mtls_client_cert_revoked_crl", http.StatusForbidden)
					return nil, false
				}
			}
		}
		return r.TLS.PeerCertificates[0], true
	}

	mux.HandleFunc("/api/v1/zone/poll-job", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method_not_allowed", http.StatusMethodNotAllowed)
			return
		}
		leaf, ok := verifyClient(w, r)
		if !ok {
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, 65536))
		if err != nil {
			http.Error(w, "read_error", http.StatusBadRequest)
			return
		}
		var req struct {
			AgentID string `json:"agent_id"`
			ZoneID  string `json:"zone_id"`
		}
		if json.Unmarshal(raw, &req) != nil || strings.TrimSpace(req.ZoneID) == "" {
			http.Error(w, "invalid_zone_poll_json", http.StatusBadRequest)
			return
		}
		fpSum := sha256.Sum256(leaf.Raw)
		certFp := hex.EncodeToString(fpSum[:])
		zKey := strings.ToLower(strings.TrimSpace(req.ZoneID))
		st.mu.Lock()
		if pinnedZ, hasZ := st.certZonePins[certFp]; hasZ {
			if pinnedZ != zKey {
				st.mu.Unlock()
				http.Error(w, "mtls_cert_pinned_to_other_zone", http.StatusForbidden)
				return
			}
		} else {
			if len(st.certZonePins) >= 4096 {
				st.mu.Unlock()
				http.Error(w, "zone_cert_pin_table_full", http.StatusTooManyRequests)
				return
			}
			st.certZonePins[certFp] = zKey
		}
		queue := st.pendingByZID[zKey]
		var nextJob *ZoneScanJobGo
		if len(queue) > 0 {
			jb := queue[0]
			st.pendingByZID[zKey] = queue[1:]
			st.leasedJobs[strings.TrimSpace(jb.JobID)] = certFp
			nextJob = &jb
		}
		st.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		if nextJob == nil {
			b, _ := json.Marshal(map[string]any{"abi": 1000, "ok": true, "has_job": false})
			_, _ = w.Write(b)
			return
		}
		b, _ := json.Marshal(map[string]any{"abi": 1000, "ok": true, "has_job": true, "job": nextJob})
		_, _ = w.Write(b)
	})

	mux.HandleFunc("/api/v1/zone/submit-result", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method_not_allowed", http.StatusMethodNotAllowed)
			return
		}
		leaf, ok := verifyClient(w, r)
		if !ok {
			return
		}
		rawBody, err := io.ReadAll(io.LimitReader(r.Body, 8*1024*1024+1))
		if err != nil || len(rawBody) == 0 || len(rawBody) > 8*1024*1024 {
			http.Error(w, "empty_or_oversized_body", http.StatusBadRequest)
			return
		}
		ce := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Encoding")))
		var jsonBytes []byte
		if ce == "zstd" || (len(rawBody) >= 4 && rawBody[0] == 0x28 && rawBody[1] == 0xB5 && rawBody[2] == 0x2F && rawBody[3] == 0xFD) {
			dec, zErr := decodeZstdRawRleStreamGo(bufio.NewReader(bytes.NewReader(rawBody)), 8*1024*1024)
			if zErr != nil {
				http.Error(w, "invalid_zstd_frame", http.StatusBadRequest)
				return
			}
			jsonBytes = dec
		} else {
			jsonBytes = rawBody
		}
		var rep ZoneScanResultGo
		if err := json.Unmarshal(jsonBytes, &rep); err != nil || strings.TrimSpace(rep.JobID) == "" || strings.TrimSpace(rep.ZoneID) == "" {
			http.Error(w, "invalid_zone_result_json", http.StatusBadRequest)
			return
		}
		jID := strings.TrimSpace(rep.JobID)
		zKey := strings.ToLower(strings.TrimSpace(rep.ZoneID))
		fp := sha256.Sum256(leaf.Raw)
		certFp := hex.EncodeToString(fp[:])
		rSum := sha256.Sum256(jsonBytes)
		rep.CertSerial = leaf.SerialNumber.String()
		rep.CertFingerprint = certFp
		rep.ResultSHA256 = hex.EncodeToString(rSum[:])

		st.mu.Lock()
		if pinnedZ, hasZ := st.certZonePins[certFp]; hasZ {
			if pinnedZ != zKey {
				st.mu.Unlock()
				http.Error(w, "mtls_cert_pinned_to_other_zone", http.StatusForbidden)
				return
			}
		} else {
			if len(st.certZonePins) >= 4096 {
				st.mu.Unlock()
				http.Error(w, "zone_cert_pin_table_full", http.StatusTooManyRequests)
				return
			}
			st.certZonePins[certFp] = zKey
		}
		if st.completedJobs[jID] {
			st.mu.Unlock()
			http.Error(w, "zone_job_already_completed", http.StatusConflict)
			return
		}
		if len(st.knownJobIDs) > 0 {
			expZone, known := st.knownJobIDs[jID]
			leasedFp, leased := st.leasedJobs[jID]
			if !known || !leased || leasedFp != certFp || (expZone != "" && expZone != zKey) {
				st.mu.Unlock()
				http.Error(w, "zone_job_not_leased_to_sensor", http.StatusForbidden)
				return
			}
		}
		st.completedJobs[jID] = true
		delete(st.leasedJobs, jID)
		st.results = append(st.results, rep)
		st.mu.Unlock()
		st.completedCnt.Add(1)

		w.Header().Set("Content-Type", "application/json")
		ack, _ := json.Marshal(map[string]any{"abi": 1000, "ok": true, "job_id": rep.JobID, "result_sha256": rep.ResultSHA256})
		_, _ = w.Write(ack)
		if onResultDone != nil {
			onResultDone()
		}
	})
	return mux
}

func BuildPinnedMtls13ZoneClientGo(
	cliCert tls.Certificate,
	caPool *x509.CertPool,
	expectedSpkiHex string,
	timeout time.Duration,
) (*http.Client, error) {
	var pinBytes []byte
	if strings.TrimSpace(expectedSpkiHex) != "" {
		dec, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(expectedSpkiHex)))
		if err != nil || len(dec) != 32 {
			return nil, errors.New("invalid_spki_pin_hex")
		}
		pinBytes = dec
	}
	tcfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cliCert},
		RootCAs:      caPool,
		VerifyPeerCertificate: func(_ [][]byte, verifiedChains [][]*x509.Certificate) error {
			if len(verifiedChains) == 0 || len(verifiedChains[0]) == 0 {
				return errors.New("unverified_server_chain")
			}
			if len(pinBytes) == 32 {
				got := sha256.Sum256(verifiedChains[0][0].RawSubjectPublicKeyInfo)
				if subtle.ConstantTimeCompare(got[:], pinBytes) != 1 {
					return errors.New("spki_pin_mismatch")
				}
			}
			return nil
		},
	}
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			TLSClientConfig:       tcfg,
			ForceAttemptHTTP2:     true,
			TLSHandshakeTimeout:   8 * time.Second,
			ResponseHeaderTimeout: 15 * time.Second,
			IdleConnTimeout:       30 * time.Second,
		},
	}, nil
}

func RunZoneRelayPollAndSubmitOnceGo(
	cli *http.Client,
	hubBaseURL string,
	agentID string,
	zoneID string,
	localAllowedCIDRs []string,
	verifyPub ed25519.PublicKey,
) (*ZoneScanResultGo, error) {
	base := strings.TrimRight(strings.TrimSpace(hubBaseURL), "/")
	uHub, uErr := url.Parse(base)
	if uErr != nil || uHub == nil || !strings.EqualFold(uHub.Scheme, "https") || strings.TrimSpace(uHub.Hostname()) == "" {
		return nil, errors.New("zone_relay_requires_https_hub_url")
	}
	pollBytes, _ := json.Marshal(map[string]string{"agent_id": agentID, "zone_id": zoneID})
	pReq, err := http.NewRequest(http.MethodPost, base+"/api/v1/zone/poll-job", bytes.NewReader(pollBytes))
	if err != nil {
		return nil, err
	}
	pReq.Header.Set("Content-Type", "application/json")
	pResp, err := cli.Do(pReq)
	if err != nil {
		return nil, err
	}
	pBody, _ := io.ReadAll(io.LimitReader(pResp.Body, 262144))
	_ = pResp.Body.Close()
	if pResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("zone_poll_http_%d", pResp.StatusCode)
	}
	var pollEnv struct {
		OK     bool          `json:"ok"`
		HasJob bool          `json:"has_job"`
		Job    ZoneScanJobGo `json:"job"`
	}
	if err := json.Unmarshal(pBody, &pollEnv); err != nil || !pollEnv.OK {
		return nil, errors.New("invalid_zone_poll_envelope")
	}
	if !pollEnv.HasJob {
		return &ZoneScanResultGo{ABI: 1000, ZoneID: zoneID, AgentID: agentID}, nil
	}
	scanRes, execErr := ExecuteVerifiedZoneScanJobGo(pollEnv.Job, verifyPub, zoneID, localAllowedCIDRs, agentID)
	if execErr != nil {
		return nil, execErr
	}
	resJSON, err := json.Marshal(scanRes)
	if err != nil {
		return nil, err
	}
	zstdPayload := encodeRfc8878ZstdRawFrameGo(resJSON)
	sReq, err := http.NewRequest(http.MethodPost, base+"/api/v1/zone/submit-result", bytes.NewReader(zstdPayload))
	if err != nil {
		return nil, err
	}
	sReq.Header.Set("Content-Type", "application/zstd")
	sReq.Header.Set("Content-Encoding", "zstd")
	sResp, err := cli.Do(sReq)
	if err != nil {
		return nil, err
	}
	_, _ = io.ReadAll(io.LimitReader(sResp.Body, 65536))
	_ = sResp.Body.Close()
	if sResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("zone_submit_http_%d", sResp.StatusCode)
	}
	return &scanRes, nil
}

func RunZoneHubOnceFromJsonGo(rawArg string) (map[string]any, error) {
	var raw []byte
	trimmed := strings.TrimSpace(rawArg)
	if strings.HasPrefix(trimmed, "{") {
		raw = []byte(trimmed)
	} else {
		var err error
		raw, err = readJsonFileOrStdinGo(trimmed)
		if err != nil {
			return nil, err
		}
	}
	var cfg ZoneHubOnceConfigGo
	if err := json.Unmarshal(raw, &cfg); err != nil {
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
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caBytes) {
		return nil, errors.New("invalid_client_ca_pem")
	}
	if strings.TrimSpace(cfg.SigningPrivKeyHx) != "" {
		pkBytes, dErr := hex.DecodeString(strings.TrimSpace(cfg.SigningPrivKeyHx))
		if dErr != nil || len(pkBytes) != ed25519.PrivateKeySize {
			return nil, errors.New("invalid_signing_privkey_hex")
		}
		for i := range cfg.PendingJobs {
			if cfg.PendingJobs[i].SignatureEd25519 == "" {
				if sErr := SignZoneScanJobEd25519Go(&cfg.PendingJobs[i], ed25519.PrivateKey(pkBytes)); sErr != nil {
					return nil, sErr
				}
			}
		}
	}

	targetJobs := len(cfg.PendingJobs)
	if targetJobs < 1 {
		targetJobs = 1
	}
	st := NewZoneRelayHubStateGo(cfg.RevokedSerials, cfg.PendingJobs)
	doneCh := make(chan struct{})
	var once sync.Once
	mux := BuildZoneRelayMuxGo(st, func() {
		if int(st.completedCnt.Load()) >= targetJobs {
			once.Do(func() { close(doneCh) })
		}
	})

	addr := strings.TrimSpace(cfg.ListenAddr)
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	rawLn, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	tlsLn := tls.NewListener(rawLn, buildFleetMtls13TlsConfigGo(srvCert, caPool, st.fleetAuth))
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       20 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       60 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	go func() { _ = srv.Serve(tlsLn) }()

	if strings.TrimSpace(cfg.ReadyFile) != "" {
		_ = writeAtomic0600FileGo(cfg.ReadyFile, []byte(rawLn.Addr().String()))
	}
	waitMs := cfg.TimeoutMs
	if waitMs <= 0 {
		waitMs = 8000
	}
	select {
	case <-doneCh:
	case <-time.After(time.Duration(waitMs) * time.Millisecond):
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)

	st.mu.Lock()
	resCopy := append([]ZoneScanResultGo{}, st.results...)
	st.mu.Unlock()
	out := map[string]any{
		"abi":               1000,
		"ok":                true,
		"listen_addr":       rawLn.Addr().String(),
		"completed_results": len(resCopy),
		"results":           resCopy,
	}
	if strings.TrimSpace(cfg.OutputFile) != "" {
		b, _ := json.MarshalIndent(out, "", "  ")
		_ = writeAtomic0600FileGo(cfg.OutputFile, b)
	}
	return out, nil
}

// ShardCidrsAcrossZoneRelaysGo partitions enterprise supernet CIDRs into bounded /24../30
// Ed25519-signed ZoneScanJobGo units balanced round-robin across authorized mTLS 1.3 Zone Relays.
func ShardCidrsAcrossZoneRelaysGo(
	targetCIDRs []string,
	zoneRelays []ZoneRelayDescriptorGo,
	maxShardPrefixLen int,
	tcpPorts []int,
	signingPrivKeyHex string,
) ScanWindowEvalRespGo {
	return EvaluateScanWindowAndZoneShardsGo(ScanWindowEvalReqGo{
		TargetCIDRs:       targetCIDRs,
		ZoneRelays:        zoneRelays,
		MaxShardPrefixLen: maxShardPrefixLen,
		TcpPorts:          tcpPorts,
		SigningPrivKeyHex: signingPrivKeyHex,
	})
}
