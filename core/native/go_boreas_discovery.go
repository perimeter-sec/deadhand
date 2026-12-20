// DEADHAND Native Go Boreas-Class Subnet Alive Discovery & Identity Signal Extractor (ABI=1000)
// SPDX-License-Identifier: MIT
package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var DefaultBoreasEnterpriseTcpPortsGo = []int{
	22, 80, 102, 135, 443, 445, 502, 636, 3389, 4840, 5985, 5986, 6443, 8080, 8443, 9100, 44818,
}

type BoreasAliveRequestGo struct {
	Targets         []string          `json:"targets"`
	TcpPorts        []int             `json:"tcp_ports,omitempty"`
	InScopeHosts    []string          `json:"in_scope_hosts,omitempty"`
	OutOfScope      []string          `json:"out_of_scope,omitempty"`
	ProxyURL        string            `json:"proxy_url,omitempty"`
	VHostIPMap      map[string]string `json:"vhost_ip_map,omitempty"`
	VerifyTLS       bool              `json:"verify_tls,omitempty"`
	CollectIdentity bool              `json:"collect_identity,omitempty"`
	SkipIdentity    bool              `json:"skip_identity,omitempty"`
	MaxHosts        int               `json:"max_hosts,omitempty"`
	Concurrency     int               `json:"concurrency,omitempty"`
	TimeoutMs       int               `json:"timeout_ms,omitempty"`
}

type BoreasDiscoveredHostGo struct {
	Target           string  `json:"target"`
	IP               string  `json:"ip"`
	FQDN             string  `json:"fqdn,omitempty"`
	CertCN           string  `json:"cert_cn,omitempty"`
	Alive            bool    `json:"alive"`
	DiscoveryMethod  string  `json:"discovery_method"`
	RttMs            float64 `json:"rtt_ms"`
	OpenPorts        []int   `json:"open_ports"`
	SshHostKeySHA256 string  `json:"ssh_hostkey_sha256,omitempty"`
	TlsSpkiSHA256    string  `json:"tls_spki_sha256,omitempty"`
	Banners          string  `json:"banners,omitempty"`
	OsHint           string  `json:"os_hint,omitempty"`
	OsCpe23          string  `json:"os_cpe23,omitempty"`
	MacAddress       string  `json:"mac_address,omitempty"`
	MacVendor        string  `json:"mac_vendor,omitempty"`
	HardwareClass    string  `json:"hardware_class,omitempty"`
}

func loadLocalProcArpMapBoreasGo(proxyRouted bool) map[string]string {
	out := make(map[string]string)
	if proxyRouted {
		return out // Law 32: 0 local L2 ARP reads when proxy_url is active
	}
	raw, err := os.ReadFile("/proc/net/arp")
	if err != nil || len(raw) == 0 {
		return out
	}
	for idx, ln := range strings.Split(string(raw), "\n") {
		if idx == 0 {
			continue
		}
		fields := strings.Fields(ln)
		if len(fields) < 4 || fields[2] == "0x0" || fields[2] == "0x00" {
			continue
		}
		macUp := strings.ToUpper(strings.TrimSpace(fields[3]))
		if len(macUp) == 17 && macUp != "00:00:00:00:00:00" && macUp != "FF:FF:FF:FF:FF:FF" {
			out[strings.TrimSpace(fields[0])] = macUp
		}
	}
	return out
}

func classifyBoreasOsCpeAndHwGo(osHint string, macVendor string) (string, string) {
	oh := strings.ToLower(strings.TrimSpace(osHint))
	mv := strings.ToLower(strings.TrimSpace(macVendor))
	osCpe := ""
	switch {
	case strings.Contains(oh, "ubuntu"):
		osCpe = "cpe:2.3:o:canonical:ubuntu_linux:*:*:*:*:*:*:*:*"
	case strings.Contains(oh, "debian"):
		osCpe = "cpe:2.3:o:debian:debian_linux:*:*:*:*:*:*:*:*"
	case strings.Contains(oh, "windows"):
		osCpe = "cpe:2.3:o:microsoft:windows_server:*:*:*:*:*:*:*:*"
	case strings.Contains(oh, "cisco"):
		osCpe = "cpe:2.3:o:cisco:ios_xe:*:*:*:*:*:*:*:*"
	}
	hw := ""
	switch {
	case strings.Contains(mv, "vmware") || strings.Contains(mv, "qemu") || strings.Contains(mv, "kvm") || strings.Contains(mv, "hyper-v") || strings.Contains(mv, "virtualbox"):
		hw = "virtual_machine"
	case strings.Contains(mv, "cisco") || strings.Contains(mv, "juniper") || strings.Contains(mv, "fortinet") || strings.Contains(mv, "mikrotik") || strings.Contains(oh, "cisco"):
		hw = "network_appliance"
	case strings.Contains(mv, "siemens") || strings.Contains(mv, "omron") || strings.Contains(mv, "rockwell"):
		hw = "ot_ics_plc"
	}
	return osCpe, hw
}

type BoreasAliveReportGo struct {
	ABI               int                      `json:"abi"`
	OK                bool                     `json:"ok"`
	ExpandedTargets   int                      `json:"expanded_targets"`
	BlockedOutOfScope int                      `json:"blocked_out_of_scope"`
	AliveCount        int                      `json:"alive_count"`
	DeadCount         int                      `json:"dead_count"`
	ProxyRouted       bool                     `json:"proxy_routed"`
	AliveHosts        []BoreasDiscoveredHostGo `json:"alive_hosts"`
	Error             string                   `json:"error,omitempty"`
}

type boreasCandidateTargetGo struct {
	rawLabel   string
	hostClean  string
	pinnedPort int
}

func isImdsOrForbiddenIpBoreasGo(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if isSpecialNonRoutableIPGo(ip) || isCloudMetadataAddrGo(ip.String()) {
		return true
	}
	if ip.To4() == nil {
		if raw16 := ip.To16(); len(raw16) == net.IPv6len &&
			raw16[0] == 0xfd && raw16[1] == 0x00 && raw16[2] == 0x0e && raw16[3] == 0xc2 {
			return true
		}
	}
	eff := unwrapEmbeddedIPv4OrSelfGo(ip)
	if eff.IsLinkLocalUnicast() || eff.IsLinkLocalMulticast() || eff.IsMulticast() || eff.IsUnspecified() {
		return true
	}
	if ip4 := eff.To4(); ip4 != nil {
		if ip4[0] == 0 {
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
		if ip4[0] == 255 && ip4[1] == 255 && ip4[2] == 255 && ip4[3] == 255 {
			return true
		}
		return false
	}
	if ip16 := eff.To16(); len(ip16) == net.IPv6len &&
		ip16[0] == 0xfd && ip16[1] == 0x00 && ip16[2] == 0x0e && ip16[3] == 0xc2 &&
		ip16[4] == 0 && ip16[5] == 0 && ip16[6] == 0 && ip16[7] == 0 &&
		ip16[8] == 0 && ip16[9] == 0 && ip16[10] == 0 && ip16[11] == 0 &&
		ip16[12] == 0 && ip16[13] == 0 &&
		((ip16[14] == 0x02 && ip16[15] == 0x54) || (ip16[14] == 0x00 && ip16[15] == 0x23)) {
		return true
	}
	return false
}

func hostMatchesBoreasRuleGo(hostClean string, rule string) bool {
	return hostMatchesBoreasScopeRuleGo(hostClean, rule, true)
}

func hostMatchesBoreasScopeRuleGo(hostClean string, rule string, isOutScope bool) bool {
	r := strings.ToLower(strings.TrimSpace(rule))
	h := strings.ToLower(strings.TrimSpace(hostClean))
	if r == "" || h == "" {
		return false
	}
	if r == "*" {
		return true
	}
	if strings.Contains(r, "/") {
		_, cidrNet, err := net.ParseCIDR(r)
		if err == nil && cidrNet != nil {
			if ip := parseNormalizedIPGo(h); ip != nil {
				if isOutScope {
					eff := unwrapEmbeddedIPv4OrSelfGo(ip)
					if cidrNet.Contains(ip) || cidrNet.Contains(eff) {
						return true
					}
				} else if cidrNet.Contains(ip) {
					return true
				}
			}
		}
		return false
	}
	if ruleIP := parseNormalizedIPGo(r); ruleIP != nil {
		if hostIP := parseNormalizedIPGo(h); hostIP != nil {
			if isOutScope {
				return hostIP.Equal(ruleIP) || unwrapEmbeddedIPv4OrSelfGo(hostIP).Equal(unwrapEmbeddedIPv4OrSelfGo(ruleIP))
			}
			return hostIP.Equal(ruleIP)
		}
		return false
	}
	if strings.HasPrefix(r, "*.") {
		suf := r[1:]
		return h == r[2:] || strings.HasSuffix(h, suf)
	}
	return h == r || strings.HasSuffix(h, "."+r)
}

func isAllowedByBoreasScopeGo(hostClean string, inScope []string, outScope []string) bool {
	if isCloudMetadataAddrGo(hostClean) {
		return false
	}
	if ip := parseNormalizedIPGo(hostClean); ip != nil {
		if isImdsOrForbiddenIpBoreasGo(ip) {
			return false
		}
	}
	for _, o := range outScope {
		if hostMatchesBoreasScopeRuleGo(hostClean, o, true) {
			return false
		}
	}
	if len(inScope) == 0 {
		return true
	}
	for _, in := range inScope {
		if hostMatchesBoreasScopeRuleGo(hostClean, in, false) {
			return true
		}
	}
	return false
}

func expandBoreasTargetSpecGo(spec string, capRem int) []boreasCandidateTargetGo {
	s := strings.TrimSpace(spec)
	if s == "" || capRem <= 0 {
		return nil
	}
	if strings.Contains(s, "/") && !strings.Contains(s, "://") {
		ip, ipNet, err := net.ParseCIDR(s)
		if err != nil || ipNet == nil {
			return nil
		}
		ip4 := ip.To4()
		if ip4 == nil {
			return []boreasCandidateTargetGo{{rawLabel: ip.String(), hostClean: ip.String()}}
		}
		ones, bits := ipNet.Mask.Size()
		if bits != 32 {
			return nil
		}
		start := binary.BigEndian.Uint32(ipNet.IP.To4())
		count := uint64(1) << uint(32-ones)
		var out []boreasCandidateTargetGo
		var idx uint64
		for idx = 0; idx < count && len(out) < capRem; idx++ {
			if ones <= 30 && (idx == 0 || idx == count-1) {
				continue // Skip IPv4 network & broadcast addresses on <= /30 subnets
			}
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], start+uint32(idx))
			candIP := net.IPv4(b[0], b[1], b[2], b[3]).String()
			out = append(out, boreasCandidateTargetGo{rawLabel: candIP, hostClean: candIP})
		}
		return out
	}
	if dash := strings.IndexByte(s, '-'); dash > 0 && !strings.Contains(s, ":") {
		leftIP := net.ParseIP(strings.TrimSpace(s[:dash])).To4()
		rightPart := strings.TrimSpace(s[dash+1:])
		if leftIP != nil {
			startU := binary.BigEndian.Uint32(leftIP)
			var endU uint32
			if rIP := net.ParseIP(rightPart).To4(); rIP != nil {
				endU = binary.BigEndian.Uint32(rIP)
			} else if lastOct, err := strconv.Atoi(rightPart); err == nil && lastOct >= 0 && lastOct <= 255 {
				endU = (startU & 0xFFFFFF00) | uint32(lastOct)
			}
			if endU >= startU {
				var out []boreasCandidateTargetGo
				for cur := uint64(startU); cur <= uint64(endU) && len(out) < capRem; cur++ {
					var b [4]byte
					binary.BigEndian.PutUint32(b[:], uint32(cur))
					ipS := net.IPv4(b[0], b[1], b[2], b[3]).String()
					out = append(out, boreasCandidateTargetGo{rawLabel: ipS, hostClean: ipS})
				}
				return out
			}
		}
	}

	rawClean := s
	if strings.HasPrefix(strings.ToLower(rawClean), "https://") {
		rawClean = rawClean[8:]
	} else if strings.HasPrefix(strings.ToLower(rawClean), "http://") {
		rawClean = rawClean[7:]
	}
	if slash := strings.IndexByte(rawClean, '/'); slash >= 0 {
		rawClean = rawClean[:slash]
	}
	hostOnly := rawClean
	pinned := 0
	if h, pStr, err := net.SplitHostPort(rawClean); err == nil {
		pn, pErr := strconv.Atoi(pStr)
		if pErr != nil || pn < 1 || pn > 65535 {
			return nil
		}
		hostOnly = strings.Trim(h, "[]")
		pinned = pn
	} else if strings.HasPrefix(rawClean, "[") && !strings.HasSuffix(rawClean, "]") {
		return nil
	} else if !strings.HasPrefix(rawClean, "[") && strings.Count(rawClean, ":") == 1 {
		return nil
	} else {
		hostOnly = strings.Trim(rawClean, "[]")
	}
	hostNorm := normalizeHostTokenGo(hostOnly)
	if hostNorm == "" {
		return nil
	}
	return []boreasCandidateTargetGo{{
		rawLabel:   s,
		hostClean:  hostNorm,
		pinnedPort: pinned,
	}}
}

func peekTlsIdentityBoreasGo(conn net.Conn, serverName string, verifyTLS bool, dur time.Duration) (string, string, string) {
	sni := strings.Trim(strings.TrimSpace(serverName), "[]")
	if net.ParseIP(sni) != nil && !verifyTLS {
		sni = ""
	}
	tConn := tls.Client(conn, &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: !verifyTLS,
	})
	_ = tConn.SetDeadline(time.Now().Add(dur))
	if err := tConn.Handshake(); err != nil {
		return "", "", ""
	}
	st := tConn.ConnectionState()
	if len(st.PeerCertificates) == 0 {
		return "", "", ""
	}
	leaf := st.PeerCertificates[0]
	spkiSum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	spkiHex := hex.EncodeToString(spkiSum[:])
	cn := strings.TrimSpace(leaf.Subject.CommonName)
	fqdn := ""
	for _, dns := range leaf.DNSNames {
		dClean := strings.ToLower(strings.TrimSpace(dns))
		if dClean != "" && !strings.HasPrefix(dClean, "*.") {
			fqdn = dClean
			break
		}
	}
	if fqdn == "" && cn != "" && !strings.HasPrefix(cn, "*.") && strings.Contains(cn, ".") {
		fqdn = strings.ToLower(cn)
	}
	return spkiHex, cn, fqdn
}

func peekSshBannerOrHostKeyBoreasGo(conn net.Conn, dur time.Duration) (string, string, string) {
	_ = conn.SetDeadline(time.Now().Add(dur))
	br := bufio.NewReaderSize(conn, 8192)
	rawLine, err := br.ReadSlice('\n')
	if err != nil && len(rawLine) == 0 {
		return "", "", ""
	}
	banner := strings.TrimSpace(string(rawLine))
	if !strings.HasPrefix(banner, "SSH-2.0-") && !strings.HasPrefix(banner, "SSH-1.99-") {
		return banner, "", ""
	}
	osHint := ""
	lowB := strings.ToLower(banner)
	switch {
	case strings.Contains(lowB, "ubuntu"):
		osHint = "Ubuntu Linux"
	case strings.Contains(lowB, "debian"):
		osHint = "Debian GNU/Linux"
	case strings.Contains(lowB, "cisco"):
		osHint = "Cisco IOS-XE"
	case strings.Contains(lowB, "openssh_for_windows"):
		osHint = "Microsoft Windows Server"
	}

	// Opportunistic read-only SSH_MSG_KEXINIT + ECDH_INIT hostkey fingerprint peek if peer supports curve25519
	_, _ = conn.Write([]byte("SSH-2.0-DEADHAND_Audit_0.1\r\n"))
	tc := &sshTransportConnGo{conn: conn, blockSz: 8, deadline: dur}
	var cookie [16]byte
	_, _ = rand.Read(cookie[:])
	var kexBuf bytes.Buffer
	kexBuf.WriteByte(sshMsgKexInit)
	kexBuf.Write(cookie[:])
	sshPutStringGo(&kexBuf, "curve25519-sha256,curve25519-sha256@libssh.org")
	sshPutStringGo(&kexBuf, "ssh-ed25519,rsa-sha2-256")
	sshPutStringGo(&kexBuf, "aes128-ctr")
	sshPutStringGo(&kexBuf, "aes128-ctr")
	sshPutStringGo(&kexBuf, "hmac-sha2-256")
	sshPutStringGo(&kexBuf, "hmac-sha2-256")
	sshPutStringGo(&kexBuf, "none")
	sshPutStringGo(&kexBuf, "none")
	sshPutStringGo(&kexBuf, "")
	sshPutStringGo(&kexBuf, "")
	kexBuf.WriteByte(0)
	kexBuf.Write([]byte{0, 0, 0, 0})
	if tc.writePacket(kexBuf.Bytes()) != nil {
		return banner, "", osHint
	}
	srvKex, rErr := tc.readPlainPacketWithReader(br)
	if rErr != nil || len(srvKex) == 0 || srvKex[0] != sshMsgKexInit {
		return banner, "", osHint
	}
	var ephSeed [32]byte
	_, _ = rand.Read(ephSeed[:])
	var initPkt bytes.Buffer
	initPkt.WriteByte(sshMsgEcdhInit)
	sshPutBytesGo(&initPkt, ephSeed[:])
	if tc.writePacket(initPkt.Bytes()) != nil {
		return banner, "", osHint
	}
	repPkt, rErr2 := tc.readPlainPacketWithReader(br)
	if rErr2 != nil || len(repPkt) < 8 || repPkt[0] != sshMsgEcdhReply {
		return banner, "", osHint
	}
	ksBlob, _, okKs := sshReadBytesGo(repPkt, 1)
	if !okKs || len(ksBlob) == 0 {
		return banner, "", osHint
	}
	sum := sha256.Sum256(ksBlob)
	return banner, "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]), osHint
}

func (t *sshTransportConnGo) readPlainPacketWithReader(br *bufio.Reader) ([]byte, error) {
	_ = t.conn.SetDeadline(time.Now().Add(t.deadline))
	var hdr [5]byte
	if _, err := br.Read(hdr[:1]); err != nil {
		return nil, err
	}
	for pos := 1; pos < 5; {
		n, err := br.Read(hdr[pos:])
		if err != nil {
			return nil, err
		}
		pos += n
	}
	pktLen := int(binary.BigEndian.Uint32(hdr[0:4]))
	padLen := int(hdr[4])
	if pktLen < 2 || pktLen > 65536 || padLen >= pktLen {
		return nil, net.ErrClosed
	}
	rem := make([]byte, pktLen-1)
	for pos := 0; pos < len(rem); {
		n, err := br.Read(rem[pos:])
		if err != nil {
			return nil, err
		}
		pos += n
	}
	payloadLen := pktLen - padLen - 1
	if payloadLen <= 0 || payloadLen > len(rem) {
		return nil, net.ErrClosed
	}
	return rem[:payloadLen], nil
}

func RunBoreasAliveDiscoveryGo(req BoreasAliveRequestGo) BoreasAliveReportGo {
	rep := BoreasAliveReportGo{
		ABI:        1000,
		AliveHosts: []BoreasDiscoveredHostGo{},
	}
	pxClean := strings.TrimSpace(req.ProxyURL)
	if pxClean == "" {
		pxClean = getSocketProxyUrlGo()
	}
	if pxClean != "" {
		if _, _, _, ok := parseValidatedProxyUrlGo(pxClean); !ok {
			rep.Error = "invalid_proxy_url"
			return rep
		}
		rep.ProxyRouted = true
	}

	maxHosts := req.MaxHosts
	if maxHosts <= 0 {
		maxHosts = 1024
	}
	if maxHosts > 4096 {
		maxHosts = 4096
	}
	timeoutMs := req.TimeoutMs
	if timeoutMs < 150 {
		timeoutMs = 900
	}
	if timeoutMs > 10000 {
		timeoutMs = 10000
	}
	tDur := time.Duration(timeoutMs) * time.Millisecond

	ports := req.TcpPorts
	if len(ports) == 0 {
		ports = DefaultBoreasEnterpriseTcpPortsGo
	}
	var cleanPorts []int
	seenP := make(map[int]bool)
	for _, p := range ports {
		if p >= 1 && p <= 65535 && !seenP[p] {
			seenP[p] = true
			cleanPorts = append(cleanPorts, p)
		}
	}
	if len(cleanPorts) == 0 {
		cleanPorts = []int{443, 80, 22, 445}
	}

	var candidates []boreasCandidateTargetGo
	seenTgt := make(map[string]bool)
	for _, spec := range req.Targets {
		rem := maxHosts - len(candidates)
		if rem <= 0 {
			break
		}
		for _, c := range expandBoreasTargetSpecGo(spec, rem) {
			key := c.hostClean + ":" + strconv.Itoa(c.pinnedPort)
			if seenTgt[key] {
				continue
			}
			seenTgt[key] = true
			if !isAllowedByBoreasScopeGo(c.hostClean, req.InScopeHosts, req.OutOfScope) {
				rep.BlockedOutOfScope++
				continue
			}
			candidates = append(candidates, c)
		}
	}
	rep.ExpandedTargets = len(candidates)
	if len(candidates) == 0 {
		rep.OK = true
		return rep
	}

	workers := req.Concurrency
	if workers <= 0 {
		workers = 32
	}
	if workers > 128 {
		workers = 128
	}
	if workers > len(candidates) {
		workers = len(candidates)
	}

	collectID := req.CollectIdentity && !req.SkipIdentity
	arpTable := loadLocalProcArpMapBoreasGo(rep.ProxyRouted)

	jobs := make(chan boreasCandidateTargetGo, len(candidates))
	for _, c := range candidates {
		jobs <- c
	}
	close(jobs)

	var mu sync.Mutex
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for cand := range jobs {
				pList := cleanPorts
				if cand.pinnedPort > 0 {
					pList = []int{cand.pinnedPort}
				}
				effScope := append([]string{cand.hostClean}, req.InScopeHosts...)
				var openPorts []int
				var bestRtt float64
				var sshHK, tlsSpki, certCN, fqdn, osHint string
				var bannerParts []string
				resolvedIP := cand.hostClean
				if net.ParseIP(cand.hostClean) == nil {
					fqdn = cand.hostClean
				}

				for _, pt := range pList {
					t0 := time.Now()
					conn, err := dialScopedCredentialedTcpGo(
						cand.hostClean, pt, pxClean, effScope, req.OutOfScope, req.VHostIPMap, tDur,
					)
					if err != nil {
						continue
					}
					rtt := float64(time.Since(t0).Microseconds()) / 1000.0
					if bestRtt == 0 || rtt < bestRtt {
						bestRtt = rtt
					}
					if tcpAddr, ok := conn.RemoteAddr().(*net.TCPAddr); ok && tcpAddr.IP != nil && !rep.ProxyRouted {
						resolvedIP = tcpAddr.IP.String()
					}
					openPorts = append(openPorts, pt)

					if collectID {
						isTlsPort := pt == 443 || pt == 8443 || pt == 636 || pt == 5986 || pt == 6443 || pt == 9443
						if isTlsPort || (cand.pinnedPort > 0 && tlsSpki == "" && sshHK == "") {
							// Peek first 4 bytes non-destructively only if SSH might speak first; else attempt TLS on TLS ports or fallback
							if !isTlsPort {
								_ = conn.SetReadDeadline(time.Now().Add(120 * time.Millisecond))
								peekBuf := make([]byte, 64)
								n, _ := conn.Read(peekBuf)
								if n >= 4 && bytes.HasPrefix(peekBuf[:n], []byte("SSH-")) {
									bLine := strings.TrimSpace(string(peekBuf[:n]))
									bannerParts = append(bannerParts, bLine)
									_ = conn.Close()
									// Reconnect once to extract full SSH hostkey SHA256 cleanly
									if c2, e2 := dialScopedCredentialedTcpGo(
										cand.hostClean, pt, pxClean, effScope, req.OutOfScope, req.VHostIPMap, tDur,
									); e2 == nil {
										_, hk, oh := peekSshBannerOrHostKeyBoreasGo(c2, tDur)
										if hk != "" {
											sshHK = hk
										}
										if oh != "" && osHint == "" {
											osHint = oh
										}
										_ = c2.Close()
									}
									continue
								}
								// Server waits for client greeting (likely TLS or HTTP); reconnect cleanly for TLS peek
								_ = conn.Close()
								cTls, eTls := dialScopedCredentialedTcpGo(
									cand.hostClean, pt, pxClean, effScope, req.OutOfScope, req.VHostIPMap, tDur,
								)
								if eTls == nil {
									spki, cn, sanFqdn := peekTlsIdentityBoreasGo(cTls, cand.hostClean, req.VerifyTLS, tDur)
									if spki != "" {
										tlsSpki = spki
										certCN = cn
										if fqdn == "" && sanFqdn != "" {
											fqdn = sanFqdn
										}
									}
									_ = cTls.Close()
								}
								continue
							}
							spki, cn, sanFqdn := peekTlsIdentityBoreasGo(conn, cand.hostClean, req.VerifyTLS, tDur)
							if spki != "" {
								tlsSpki = spki
								certCN = cn
								if fqdn == "" && sanFqdn != "" {
									fqdn = sanFqdn
								}
							}
						} else if pt == 22 || pt == 2222 {
							bn, hk, oh := peekSshBannerOrHostKeyBoreasGo(conn, tDur)
							if bn != "" {
								bannerParts = append(bannerParts, bn)
							}
							if hk != "" {
								sshHK = hk
							}
							if oh != "" && osHint == "" {
								osHint = oh
							}
						}
					}
					_ = conn.Close()
				}

				mu.Lock()
				if len(openPorts) > 0 {
					sort.Ints(openPorts)
					macAddr := arpTable[resolvedIP]
					macVend := ""
					if macAddr != "" {
						if ouiHit := LookupOuiBinaryGo(macAddr); ouiHit != nil {
							macVend = ouiHit.Org
						}
					}
					osCpe, hwCls := classifyBoreasOsCpeAndHwGo(osHint, macVend)
					rep.AliveCount++
					rep.AliveHosts = append(rep.AliveHosts, BoreasDiscoveredHostGo{
						Target:           cand.rawLabel,
						IP:               resolvedIP,
						FQDN:             fqdn,
						CertCN:           certCN,
						Alive:            true,
						DiscoveryMethod:  "boreas_tcp_probe",
						RttMs:            bestRtt,
						OpenPorts:        openPorts,
						SshHostKeySHA256: sshHK,
						TlsSpkiSHA256:    tlsSpki,
						Banners:          strings.Join(bannerParts, " | "),
						OsHint:           osHint,
						OsCpe23:          osCpe,
						MacAddress:       macAddr,
						MacVendor:        macVend,
						HardwareClass:    hwCls,
					})
				} else {
					rep.DeadCount++
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	sort.Slice(rep.AliveHosts, func(i, j int) bool {
		return rep.AliveHosts[i].Target < rep.AliveHosts[j].Target
	})
	rep.OK = true
	return rep
}

func RunBoreasAliveDiscoveryFromBytesGo(raw []byte) (BoreasAliveReportGo, error) {
	req := BoreasAliveRequestGo{CollectIdentity: true}
	if err := json.Unmarshal(raw, &req); err != nil {
		return BoreasAliveReportGo{ABI: 1000, Error: err.Error()}, err
	}
	return RunBoreasAliveDiscoveryGo(req), nil
}

func RunBoreasAliveDiscoveryFromFileGo(path string) (BoreasAliveReportGo, error) {
	raw, err := readJsonFileOrStdinGo(path)
	if err != nil {
		return BoreasAliveReportGo{ABI: 1000, Error: err.Error()}, err
	}
	return RunBoreasAliveDiscoveryFromBytesGo(raw)
}
