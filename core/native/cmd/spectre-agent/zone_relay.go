// SPECTRE Edge Sensor Outbound-Only mTLS 1.3 Remote Zone Scanner Relay (`spectre-agent -zone-relay-once`)
// SPDX-License-Identifier: MIT
package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type edgeZoneScanJob struct {
	ABI              int      `json:"abi"`
	JobID            string   `json:"job_id"`
	ZoneID           string   `json:"zone_id"`
	AuthorizedCIDRs  []string `json:"authorized_cidrs"`
	Targets          []string `json:"targets"`
	TcpPorts         []int    `json:"tcp_ports"`
	TimeoutMs        int      `json:"timeout_ms"`
	IssuedAt         int64    `json:"issued_at"`
	ExpiresAt        int64    `json:"expires_at"`
	SignatureEd25519 string   `json:"signature_ed25519"`
}

type edgeZoneDiscoveredHost struct {
	Target    string  `json:"target"`
	IP        string  `json:"ip"`
	OpenPorts []int   `json:"open_ports"`
	RttMs     float64 `json:"rtt_ms"`
	Banner    string  `json:"banner,omitempty"`
}

type edgeZoneScanResult struct {
	ABI              int                      `json:"abi"`
	JobID            string                   `json:"job_id"`
	ZoneID           string                   `json:"zone_id"`
	AgentID          string                   `json:"agent_id"`
	VerifiedSig      bool                     `json:"verified_sig"`
	ScannedTargets   int                      `json:"scanned_targets"`
	BlockedOutOfZone int                      `json:"blocked_out_of_zone"`
	AliveCount       int                      `json:"alive_count"`
	AliveHosts       []edgeZoneDiscoveredHost `json:"alive_hosts"`
}

func canonicalEdgeZoneJobBytes(job edgeZoneScanJob) []byte {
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
		"spectre-zone-job-v1|id=%s|zone=%s|cidrs=%s|targets=%s|ports=%s|exp=%d",
		strings.TrimSpace(job.JobID),
		strings.TrimSpace(job.ZoneID),
		strings.Join(cidrs, ","),
		strings.Join(tgts, ","),
		strings.Join(pStrs, ","),
		job.ExpiresAt,
	)
	return []byte(msg)
}

func isForbiddenEdgeZoneIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil && ip4[0] == 169 && ip4[1] == 254 {
		return true
	}
	return false
}

func ipInEdgeCidrList(ip net.IP, cidrs []string) bool {
	if isForbiddenEdgeZoneIP(ip) {
		return false
	}
	for _, rawC := range cidrs {
		c := strings.TrimSpace(rawC)
		if c == "" {
			continue
		}
		if strings.Contains(c, "/") {
			if _, n, err := net.ParseCIDR(c); err == nil && n != nil && n.Contains(ip) {
				return true
			}
		} else if single := net.ParseIP(c); single != nil && single.Equal(ip) {
			return true
		}
	}
	return false
}

type edgeTargetSpec struct {
	rawLabel string
	ipStr    string
	pinnedPt int
}

func expandEdgeTargetSpec(spec string, capRem int) []edgeTargetSpec {
	s := strings.TrimSpace(spec)
	if s == "" || capRem <= 0 {
		return nil
	}
	if strings.Contains(s, "/") {
		ip, ipNet, err := net.ParseCIDR(s)
		if err != nil || ipNet == nil {
			return nil
		}
		if ip4 := ip.To4(); ip4 != nil {
			ones, bits := ipNet.Mask.Size()
			if bits != 32 {
				return nil
			}
			start := binary.BigEndian.Uint32(ipNet.IP.To4())
			cnt := uint64(1) << uint(32-ones)
			var out []edgeTargetSpec
			for idx := uint64(0); idx < cnt && len(out) < capRem; idx++ {
				if ones <= 30 && (idx == 0 || idx == cnt-1) {
					continue
				}
				var b [4]byte
				binary.BigEndian.PutUint32(b[:], start+uint32(idx))
				ipS := net.IPv4(b[0], b[1], b[2], b[3]).String()
				out = append(out, edgeTargetSpec{rawLabel: ipS, ipStr: ipS})
			}
			return out
		}
		return []edgeTargetSpec{{rawLabel: ip.String(), ipStr: ip.String()}}
	}
	hostOnly := s
	pinned := 0
	if h, pStr, err := net.SplitHostPort(s); err == nil {
		if pn, e2 := strconv.Atoi(pStr); e2 == nil && pn >= 1 && pn <= 65535 {
			hostOnly = strings.Trim(h, "[]")
			pinned = pn
		}
	}
	return []edgeTargetSpec{{rawLabel: s, ipStr: hostOnly, pinnedPt: pinned}}
}

func runEdgeZoneRelayOnce(
	cli *http.Client,
	baseServerURL string,
	agentID string,
	zoneID string,
	allowedCidrsCsv string,
	verifyPubHex string,
) error {
	base := strings.TrimRight(strings.TrimSpace(baseServerURL), "/")
	if !strings.HasPrefix(strings.ToLower(base), "https://") {
		return errors.New("zone_hub_requires_https_mtls13")
	}
	pubBytes, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(verifyPubHex)))
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return errors.New("invalid_job_verify_ed25519_pubkey_hex")
	}
	var localCidrs []string
	for _, tok := range strings.Split(allowedCidrsCsv, ",") {
		if t := strings.TrimSpace(tok); t != "" {
			localCidrs = append(localCidrs, t)
		}
	}
	if len(localCidrs) == 0 {
		return errors.New("allowed_zone_cidrs_required")
	}

	pollPayload, _ := json.Marshal(map[string]string{"agent_id": agentID, "zone_id": zoneID})
	pReq, err := http.NewRequest(http.MethodPost, base+"/api/v1/zone/poll-job", bytes.NewReader(pollPayload))
	if err != nil {
		return err
	}
	pReq.Header.Set("Content-Type", "application/json")
	pReq.Header.Set("User-Agent", "spectre-agent/"+SpectreAgentVersion)
	pResp, err := cli.Do(pReq)
	if err != nil {
		return err
	}
	pBody, _ := io.ReadAll(io.LimitReader(pResp.Body, 262144))
	_ = pResp.Body.Close()
	if pResp.StatusCode != http.StatusOK {
		return fmt.Errorf("zone_poll_http_%d", pResp.StatusCode)
	}
	var env struct {
		OK     bool            `json:"ok"`
		HasJob bool            `json:"has_job"`
		Job    edgeZoneScanJob `json:"job"`
	}
	if err := json.Unmarshal(pBody, &env); err != nil || !env.OK {
		return errors.New("invalid_zone_poll_response")
	}
	if !env.HasJob {
		fmt.Printf("SPECTRE_ZONE_RELAY_OK status=NO_PENDING_JOBS zone=%s\n", zoneID)
		return nil
	}

	job := env.Job
	if !strings.EqualFold(strings.TrimSpace(job.ZoneID), strings.TrimSpace(zoneID)) {
		return errors.New("zone_id_mismatch")
	}
	if job.ExpiresAt > 0 && time.Now().Unix() > job.ExpiresAt {
		return errors.New("zone_job_expired")
	}
	sigBytes, sErr := hex.DecodeString(strings.TrimSpace(job.SignatureEd25519))
	if sErr != nil || len(sigBytes) != ed25519.SignatureSize ||
		!ed25519.Verify(ed25519.PublicKey(pubBytes), canonicalEdgeZoneJobBytes(job), sigBytes) {
		return errors.New("zone_job_ed25519_signature_invalid")
	}

	res := edgeZoneScanResult{
		ABI:         1000,
		JobID:       job.JobID,
		ZoneID:      zoneID,
		AgentID:     agentID,
		VerifiedSig: true,
		AliveHosts:  []edgeZoneDiscoveredHost{},
	}

	var allowedSpecs []edgeTargetSpec
	for _, rawSpec := range job.Targets {
		for _, cand := range expandEdgeTargetSpec(rawSpec, 256) {
			ip := net.ParseIP(cand.ipStr)
			if !ipInEdgeCidrList(ip, job.AuthorizedCIDRs) || !ipInEdgeCidrList(ip, localCidrs) {
				res.BlockedOutOfZone++
				continue
			}
			allowedSpecs = append(allowedSpecs, cand)
		}
	}
	res.ScannedTargets = len(allowedSpecs)

	ports := job.TcpPorts
	if len(ports) == 0 {
		ports = []int{22, 80, 443, 445, 3389, 5985, 8443}
	}
	tMs := job.TimeoutMs
	if tMs < 150 || tMs > 5000 {
		tMs = 800
	}
	tDur := time.Duration(tMs) * time.Millisecond

	ch := make(chan edgeTargetSpec, len(allowedSpecs))
	for _, sp := range allowedSpecs {
		ch <- sp
	}
	close(ch)

	workers := 16
	if workers > len(allowedSpecs) && len(allowedSpecs) > 0 {
		workers = len(allowedSpecs)
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for cand := range ch {
				pList := ports
				if cand.pinnedPt > 0 {
					pList = []int{cand.pinnedPt}
				}
				var openP []int
				var bestRtt float64
				var banner string
				for _, pt := range pList {
					t0 := time.Now()
					conn, dErr := net.DialTimeout("tcp", net.JoinHostPort(cand.ipStr, strconv.Itoa(pt)), tDur)
					if dErr != nil {
						continue
					}
					rtt := float64(time.Since(t0).Microseconds()) / 1000.0
					if bestRtt == 0 || rtt < bestRtt {
						bestRtt = rtt
					}
					openP = append(openP, pt)
					if banner == "" {
						_ = conn.SetReadDeadline(time.Now().Add(120 * time.Millisecond))
						buf := make([]byte, 96)
						if n, _ := conn.Read(buf); n > 0 {
							banner = strings.TrimSpace(string(buf[:n]))
						}
					}
					_ = conn.Close()
				}
				if len(openP) > 0 {
					sort.Ints(openP)
					mu.Lock()
					res.AliveHosts = append(res.AliveHosts, edgeZoneDiscoveredHost{
						Target:    cand.rawLabel,
						IP:        cand.ipStr,
						OpenPorts: openP,
						RttMs:     bestRtt,
						Banner:    banner,
					})
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	res.AliveCount = len(res.AliveHosts)

	rawRes, err := json.Marshal(res)
	if err != nil {
		return err
	}
	zstdFrame := encodeRfc8878ZstdRawFrame(rawRes)
	sReq, err := http.NewRequest(http.MethodPost, base+"/api/v1/zone/submit-result", bytes.NewReader(zstdFrame))
	if err != nil {
		return err
	}
	sReq.Header.Set("Content-Type", "application/zstd")
	sReq.Header.Set("Content-Encoding", "zstd")
	sReq.Header.Set("User-Agent", "spectre-agent/"+SpectreAgentVersion)
	sResp, err := cli.Do(sReq)
	if err != nil {
		return err
	}
	_, _ = io.ReadAll(io.LimitReader(sResp.Body, 65536))
	_ = sResp.Body.Close()
	if sResp.StatusCode != http.StatusOK {
		return fmt.Errorf("zone_submit_http_%d", sResp.StatusCode)
	}
	fmt.Printf("SPECTRE_ZONE_RELAY_OK job=%s zone=%s alive=%d blocked=%d\n", res.JobID, zoneID, res.AliveCount, res.BlockedOutOfZone)
	return nil
}
