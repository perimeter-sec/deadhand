// DEADHAND Edge Sensor Outbound-Only mTLS 1.3 Remote Zone Scanner Relay (`deadhand-agent -zone-relay-once`)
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

func hasEdgeJobForbiddenChar(s string) bool {
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '|' || ch == ',' || ch <= 0x20 || ch == 0x7f {
			return true
		}
	}
	return false
}

func unwrapEdgeEmbeddedIPv4(ip net.IP) net.IP {
	if ip == nil {
		return nil
	}
	if ip4 := ip.To4(); ip4 != nil {
		return ip4
	}
	if len(ip) != net.IPv6len {
		return ip
	}
	// RFC 6052 Well-Known NAT64 (64:ff9b::/96, /64, /56, /48, /40, /32) & RFC 8215 Local NAT64 (64:ff9b:1::/48)
	if ip[0] == 0x00 && ip[1] == 0x64 && ip[2] == 0xff && ip[3] == 0x9b {
		isWkOrL48 := ip[4] == 0x00 && (ip[5] == 0x00 || ip[5] == 0x01)
		if isWkOrL48 && ip[6] == 0 && ip[7] == 0 && ip[8] == 0 && ip[9] == 0 && ip[10] == 0 && ip[11] == 0 {
			return net.IPv4(ip[12], ip[13], ip[14], ip[15])
		}
		if isWkOrL48 && ip[6] == 0 && ip[7] == 0 && ip[8] == 0 && ip[13] == 0 && ip[14] == 0 && ip[15] == 0 {
			return net.IPv4(ip[9], ip[10], ip[11], ip[12])
		}
		if isWkOrL48 && ip[6] == 0 && ip[8] == 0 && ip[12] == 0 && ip[13] == 0 && ip[14] == 0 && ip[15] == 0 {
			return net.IPv4(ip[7], ip[9], ip[10], ip[11])
		}
		if isWkOrL48 && ip[8] == 0 && ip[11] == 0 && ip[12] == 0 && ip[13] == 0 && ip[14] == 0 && ip[15] == 0 {
			return net.IPv4(ip[6], ip[7], ip[9], ip[10])
		}
		if ip[4] == 0x00 && ip[8] == 0 && ip[10] == 0 && ip[11] == 0 && ip[12] == 0 && ip[13] == 0 && ip[14] == 0 && ip[15] == 0 {
			return net.IPv4(ip[5], ip[6], ip[7], ip[9])
		}
		if ip[8] == 0 && ip[9] == 0 && ip[10] == 0 && ip[11] == 0 && ip[12] == 0 && ip[13] == 0 && ip[14] == 0 && ip[15] == 0 {
			return net.IPv4(ip[4], ip[5], ip[6], ip[7])
		}
	}
	// Deprecated IPv4-compatible (::a.b.c.d excluding :: and ::1)
	if ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] == 0 &&
		ip[4] == 0 && ip[5] == 0 && ip[6] == 0 && ip[7] == 0 &&
		ip[8] == 0 && ip[9] == 0 && ip[10] == 0 && ip[11] == 0 &&
		(uint32(ip[12])<<24|uint32(ip[13])<<16|uint32(ip[14])<<8|uint32(ip[15])) > 1 {
		return net.IPv4(ip[12], ip[13], ip[14], ip[15])
	}
	// RFC 2765 SIIT IPv4-translated (::ffff:0:w.x.y.z)
	if ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] == 0 &&
		ip[4] == 0 && ip[5] == 0 && ip[6] == 0 && ip[7] == 0 &&
		ip[8] == 0xff && ip[9] == 0xff && ip[10] == 0 && ip[11] == 0 {
		return net.IPv4(ip[12], ip[13], ip[14], ip[15])
	}
	// RFC 3056 6to4 (2002::/16)
	if ip[0] == 0x20 && ip[1] == 0x02 {
		return net.IPv4(ip[2], ip[3], ip[4], ip[5])
	}
	// RFC 4380 Teredo (2001:0000::/32)
	if ip[0] == 0x20 && ip[1] == 0x01 && ip[2] == 0x00 && ip[3] == 0x00 {
		return net.IPv4(ip[12]^0xff, ip[13]^0xff, ip[14]^0xff, ip[15]^0xff)
	}
	// RFC 5214 ISATAP (::0000:5efe:w.x.y.z or ::0200:5efe:w.x.y.z)
	if (ip[8] == 0x00 || ip[8] == 0x02) && ip[9] == 0x00 && ip[10] == 0x5e && ip[11] == 0xfe {
		return net.IPv4(ip[12], ip[13], ip[14], ip[15])
	}
	return ip
}

func isForbiddenEdgeIPv4(ip4 net.IP) bool {
	if ip4 == nil {
		return true
	}
	if ip4[0] == 0 || ip4[0] >= 224 {
		return true
	}
	if ip4[0] == 169 && ip4[1] == 254 {
		return true
	}
	if ip4[0] == 100 && ip4[1] == 100 && ip4[2] == 100 && ip4[3] == 200 {
		return true
	}
	if ip4[0] == 168 && ip4[1] == 63 && ip4[2] == 129 && ip4[3] == 16 {
		return true
	}
	if ip4[0] == 192 && ip4[1] == 0 && ip4[2] == 0 && ip4[3] == 192 {
		return true
	}
	return false
}

func isForbiddenEdgeZoneIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if ip.To4() == nil {
		if raw16 := ip.To16(); len(raw16) == net.IPv6len {
			if (raw16[0] == 0xfd && raw16[1] == 0x00 && raw16[2] == 0x0e && raw16[3] == 0xc2) ||
				(raw16[0] == 0x01 && raw16[1] == 0x00 && raw16[2] == 0 && raw16[3] == 0 && raw16[4] == 0 && raw16[5] == 0 && raw16[6] == 0 && raw16[7] == 0) {
				return true
			}
			if raw16[0] == 0x20 && raw16[1] == 0x01 && raw16[2] == 0x00 && raw16[3] == 0x00 {
				if isForbiddenEdgeIPv4(net.IPv4(raw16[4], raw16[5], raw16[6], raw16[7]).To4()) {
					return true
				}
			}
		}
	}
	eff := unwrapEdgeEmbeddedIPv4(ip)
	if eff.IsLinkLocalUnicast() || eff.IsLinkLocalMulticast() || eff.IsMulticast() || eff.IsUnspecified() {
		return true
	}
	if ip4 := eff.To4(); ip4 != nil {
		return isForbiddenEdgeIPv4(ip4)
	}
	if len(eff) == net.IPv6len {
		// AWS EC2 IMDSv2 / EKS Pod Identity IPv6 prefix (fd00:ec2::/32)
		if eff[0] == 0xfd && eff[1] == 0x00 && eff[2] == 0x0e && eff[3] == 0xc2 {
			return true
		}
		// RFC 6666 Discard-Only (100::/64) & malformed 64:ff9b::/32
		if eff[0] == 0x01 && eff[1] == 0x00 &&
			eff[2] == 0 && eff[3] == 0 && eff[4] == 0 && eff[5] == 0 && eff[6] == 0 && eff[7] == 0 {
			return true
		}
		if eff[0] == 0x00 && eff[1] == 0x64 && eff[2] == 0xff && eff[3] == 0x9b {
			return true
		}
	}
	return false
}

func ipInEdgeCidrList(ip net.IP, cidrs []string) bool {
	if ip == nil {
		return false
	}
	eff := unwrapEdgeEmbeddedIPv4(ip)
	if isForbiddenEdgeZoneIP(ip) || isForbiddenEdgeZoneIP(eff) {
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
				if _, n4, err := net.ParseCIDR(c); err == nil && n4 != nil {
					if o4, b4 := n4.Mask.Size(); b4 == 32 && n4.Contains(eff) && (!eff.IsLoopback() || o4 >= 8) {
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
			if _, n, err := net.ParseCIDR(c); err == nil && n != nil && n.Contains(ip) {
				ones, bits := n.Mask.Size()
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

func isEdgePinnedPortAllowed(pinnedPt int, allowedPorts []int) bool {
	if pinnedPt <= 0 || len(allowedPorts) == 0 {
		return true
	}
	for _, p := range allowedPorts {
		if p == pinnedPt {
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
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		hostOnly = strings.Trim(s, "[]")
	} else if h, pStr, err := net.SplitHostPort(s); err == nil {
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
	pReq.Header.Set("User-Agent", "deadhand-agent/"+DeadHandAgentVersion)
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
		fmt.Printf("DEADHAND_ZONE_RELAY_OK status=NO_PENDING_JOBS zone=%s\n", zoneID)
		return nil
	}

	job := env.Job
	jIDClean := strings.TrimSpace(job.JobID)
	zIDClean := strings.TrimSpace(job.ZoneID)
	if jIDClean == "" || zIDClean == "" || hasEdgeJobForbiddenChar(jIDClean) || hasEdgeJobForbiddenChar(zIDClean) {
		return errors.New("invalid_zone_job_identity")
	}
	for _, cItem := range job.AuthorizedCIDRs {
		if strings.TrimSpace(cItem) == "" || hasEdgeJobForbiddenChar(cItem) {
			return errors.New("invalid_zone_job_cidr_token")
		}
	}
	for _, tItem := range job.Targets {
		if strings.TrimSpace(tItem) == "" || hasEdgeJobForbiddenChar(tItem) {
			return errors.New("invalid_zone_job_target_token")
		}
	}
	if !strings.EqualFold(zIDClean, strings.TrimSpace(zoneID)) {
		return errors.New("zone_id_mismatch")
	}
	nowUnix := time.Now().Unix()
	if job.ExpiresAt <= 0 || nowUnix > job.ExpiresAt {
		return errors.New("zone_job_expired")
	}
	if job.IssuedAt > 0 {
		if job.ExpiresAt <= job.IssuedAt || job.ExpiresAt-job.IssuedAt > 86400 || job.IssuedAt > nowUnix+60 {
			return errors.New("invalid_zone_job_ttl")
		}
	} else if job.ExpiresAt-nowUnix > 86400 {
		return errors.New("invalid_zone_job_ttl")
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

	const maxEdgeExpandedTargets = 512
	var allowedSpecs []edgeTargetSpec
	totalExpanded := 0
	for _, rawSpec := range job.Targets {
		remBudget := maxEdgeExpandedTargets - totalExpanded
		if remBudget <= 0 {
			break
		}
		if remBudget > 256 {
			remBudget = 256
		}
		for _, cand := range expandEdgeTargetSpec(rawSpec, remBudget) {
			totalExpanded++
			ip := net.ParseIP(cand.ipStr)
			if !ipInEdgeCidrList(ip, job.AuthorizedCIDRs) ||
				!ipInEdgeCidrList(ip, localCidrs) ||
				!isEdgePinnedPortAllowed(cand.pinnedPt, job.TcpPorts) {
				res.BlockedOutOfZone++
				continue
			}
			allowedSpecs = append(allowedSpecs, cand)
		}
	}
	res.ScannedTargets = len(allowedSpecs)

	var ports []int
	seenPorts := make(map[int]bool)
	for _, ptRaw := range job.TcpPorts {
		if ptRaw >= 1 && ptRaw <= 65535 && !seenPorts[ptRaw] && len(ports) < 64 {
			seenPorts[ptRaw] = true
			ports = append(ports, ptRaw)
		}
	}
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
							banner = strings.TrimSpace(strings.ToValidUTF8(string(buf[:n]), ""))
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
	sReq.Header.Set("User-Agent", "deadhand-agent/"+DeadHandAgentVersion)
	sResp, err := cli.Do(sReq)
	if err != nil {
		return err
	}
	_, _ = io.ReadAll(io.LimitReader(sResp.Body, 65536))
	_ = sResp.Body.Close()
	if sResp.StatusCode != http.StatusOK {
		return fmt.Errorf("zone_submit_http_%d", sResp.StatusCode)
	}
	fmt.Printf("DEADHAND_ZONE_RELAY_OK job=%s zone=%s alive=%d blocked=%d\n", res.JobID, zoneID, res.AliveCount, res.BlockedOutOfZone)
	return nil
}
