// DEADHAND Native Go Standalone DNS, Wildcard, AXFR, X.509, Offline CDN/WAF CIDR & VirtualHost Engine (ABI=1000)
// SPDX-License-Identifier: MIT
// Operates 100% standalone with zero external CLI tools (no subfinder/dnsx/dig/openssl required).
package main

import (
	"bufio"
	"context"
	crand "crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

type ReconDnsRequestGo struct {
	ApexDomain          string   `json:"apex_domain"`
	CandidateSubdomains []string `json:"candidate_subdomains"`
	WordlistPath        string   `json:"wordlist_path"`
	MaxWordlistItems    int      `json:"max_wordlist_items"`
	KnownIPs            []string `json:"known_ips"`
	SniHost             string   `json:"sni_host,omitempty"`
	ProxyURL            string   `json:"proxy_url,omitempty"`
	Resolvers           []string `json:"resolvers"`
	QpsLimit            int      `json:"qps_limit"`
	TimeoutMs           int      `json:"timeout_ms"`
	EnableTlsInspect    bool     `json:"enable_tls_inspect"`
	EnableVhostFuzz     bool     `json:"enable_vhost_fuzz"`
	EnableAxfr          bool     `json:"enable_axfr"`
	EnablePtrSweep      bool     `json:"enable_ptr_sweep"`
}

type WildcardProfileGo struct {
	Detected            bool     `json:"detected"`
	IspSinkholeDetected bool     `json:"isp_sinkhole_detected"`
	WildcardIPs         []string `json:"wildcard_ips"`
	WildcardCNAMEs      []string `json:"wildcard_cnames"`
}

type TlsCertMetaGo struct {
	SubjectCN    string   `json:"subject_cn"`
	IssuerCN     string   `json:"issuer_cn"`
	SerialHex    string   `json:"serial_hex"`
	Sha256Hex    string   `json:"sha256_hex"`
	SANs         []string `json:"sans"`
	NotAfter     string   `json:"not_after"`
	IsExpired    bool     `json:"is_expired"`
	IsSelfSigned bool     `json:"is_self_signed"`
}

type ResolvedDomainNodeGo struct {
	Domain         string         `json:"domain"`
	IPv4           []string       `json:"ipv4"`
	IPv6           []string       `json:"ipv6"`
	CNAME          string         `json:"cname"`
	CdnWaf         string         `json:"cdn_waf"`
	IsDirectOrigin bool           `json:"is_direct_origin"`
	PtrHost        string         `json:"ptr_host"`
	Source         string         `json:"source"`
	TlsCert        *TlsCertMetaGo `json:"tls_cert,omitempty"`
	dialAddr       string
}

type DiscoveredVhostGo struct {
	Vhost        string `json:"vhost"`
	OriginIP     string `json:"origin_ip"`
	Scheme       string `json:"scheme"`
	Port         int    `json:"port"`
	StatusCode   int    `json:"status_code"`
	BodyLength   int    `json:"body_length"`
	BaseLength   int    `json:"base_length"`
	Title        string `json:"title"`
	EvidenceNote string `json:"evidence_note"`
}

type CnameTakeoverHitGo struct {
	Subdomain   string `json:"subdomain"`
	CnameTarget string `json:"cname_target"`
	Provider    string `json:"provider"`
	Evidence    string `json:"evidence"`
	Nxdomain    bool   `json:"nxdomain"`
}

type ReconDnsReportGo struct {
	ABI                 int                    `json:"abi"`
	ApexDomain          string                 `json:"apex_domain"`
	Wildcard            WildcardProfileGo      `json:"wildcard"`
	AuthoritativeNS     []string               `json:"authoritative_ns"`
	MxRecords           []string               `json:"mx_records"`
	TxtRecords          []string               `json:"txt_records"`
	AxfrSucceeded       bool                   `json:"axfr_succeeded"`
	AxfrServer          string                 `json:"axfr_server"`
	AxfrDiscovered      []string               `json:"axfr_discovered"`
	ResolvedDomains     []ResolvedDomainNodeGo `json:"resolved_domains"`
	DirectOriginIPs     []string               `json:"direct_origin_ips"`
	DiscoveredVhosts    []DiscoveredVhostGo    `json:"discovered_vhosts"`
	TakeoverHits        []CnameTakeoverHitGo   `json:"takeover_hits"`
	SanDiscoveredCount  int                    `json:"san_discovered_count"`
}
var builtinSubdomainPrefixesGo = []string{
	"www", "api", "dev", "stage", "staging", "prod", "admin", "portal", "auth", "sso",
	"vpn", "mail", "webmail", "git", "gitlab", "jenkins", "ci", "grafana", "kibana", "prometheus",
	"argocd", "harbor", "vault", "consul", "minio", "s3", "cdn", "static", "assets", "media",
	"ws", "graphql", "grpc", "internal", "corp", "intranet", "dc01", "ad", "ldap", "kdc",
	"exchange", "autodiscover", "owa", "mfa", "idp", "oauth", "dashboard", "monitor", "status", "docs",
	"beta", "test", "uat", "sandbox", "gateway", "proxy", "edge", "origin", "backup", "db",
}

type cdnCidrEntryGo struct {
	Provider string
	Cidr     string
}

var compiledCdnCidrsGo = []cdnCidrEntryGo{
	{"Cloudflare", "173.245.48.0/20"}, {"Cloudflare", "103.21.244.0/22"}, {"Cloudflare", "103.22.200.0/22"},
	{"Cloudflare", "103.31.4.0/22"}, {"Cloudflare", "141.101.64.0/18"}, {"Cloudflare", "108.162.192.0/18"},
	{"Cloudflare", "190.93.240.0/20"}, {"Cloudflare", "188.114.96.0/20"}, {"Cloudflare", "197.234.240.0/22"},
	{"Cloudflare", "198.41.128.0/17"}, {"Cloudflare", "162.158.0.0/15"}, {"Cloudflare", "104.16.0.0/13"},
	{"Cloudflare", "104.24.0.0/14"}, {"Cloudflare", "172.64.0.0/13"}, {"Cloudflare", "131.0.72.0/22"},
	{"Cloudflare", "2400:cb00::/32"}, {"Cloudflare", "2606:4700::/32"},
	{"CloudFront", "13.32.0.0/15"}, {"CloudFront", "13.35.0.0/16"}, {"CloudFront", "13.224.0.0/14"},
	{"CloudFront", "18.64.0.0/14"}, {"CloudFront", "52.84.0.0/15"}, {"CloudFront", "54.182.0.0/16"},
	{"CloudFront", "54.192.0.0/16"}, {"CloudFront", "54.230.0.0/16"}, {"CloudFront", "65.8.0.0/16"},
	{"CloudFront", "99.84.0.0/16"}, {"CloudFront", "108.156.0.0/14"}, {"CloudFront", "143.204.0.0/16"},
	{"CloudFront", "205.251.192.0/19"},
	{"Fastly", "23.235.32.0/20"}, {"Fastly", "43.249.72.0/22"}, {"Fastly", "104.156.80.0/20"},
	{"Fastly", "146.75.0.0/16"}, {"Fastly", "151.101.0.0/16"}, {"Fastly", "199.232.0.0/16"},
	{"Imperva", "199.83.128.0/21"}, {"Imperva", "198.143.32.0/19"}, {"Imperva", "149.126.72.0/21"},
	{"Imperva", "107.154.0.0/16"}, {"Imperva", "45.60.0.0/16"}, {"Imperva", "45.223.0.0/16"},
	{"Akamai", "23.32.0.0/11"}, {"Akamai", "23.64.0.0/14"}, {"Akamai", "23.192.0.0/11"},
	{"Akamai", "104.64.0.0/10"}, {"Akamai", "184.24.0.0/13"}, {"Akamai", "184.84.0.0/14"},
	{"DDoS-Guard", "185.178.208.0/22"}, {"DDoS-Guard", "186.2.160.0/20"}, {"DDoS-Guard", "190.115.16.0/20"},
	{"DDoS-Guard", "77.220.207.0/24"},
	{"Qrator", "178.248.232.0/21"}, {"Qrator", "95.213.255.0/24"}, {"Qrator", "185.88.180.0/22"},
}

type parsedCdnNetGo struct {
	Provider string
	Net      *net.IPNet
}

var (
	cdnNetsOnceGo sync.Once
	parsedCdnsGo  []parsedCdnNetGo
)

func initCdnNetsGo() {
	cdnNetsOnceGo.Do(func() {
		for _, item := range compiledCdnCidrsGo {
			_, ipNet, err := net.ParseCIDR(item.Cidr)
			if err == nil && ipNet != nil {
				parsedCdnsGo = append(parsedCdnsGo, parsedCdnNetGo{Provider: item.Provider, Net: ipNet})
			}
		}
	})
}

func ClassifyIpAndCnameCdnWafGo(ipStr string, cnameStr string) string {
	initCdnNetsGo()
	cn := strings.ToLower(strings.TrimSpace(cnameStr))
	switch {
	case strings.Contains(cn, "cloudflare"):
		return "Cloudflare"
	case strings.Contains(cn, "cloudfront.net"):
		return "CloudFront"
	case strings.Contains(cn, "akamai") || strings.Contains(cn, "edgekey.net") || strings.Contains(cn, "edgesuite.net"):
		return "Akamai"
	case strings.Contains(cn, "fastly.net"):
		return "Fastly"
	case strings.Contains(cn, "incapdns.net") || strings.Contains(cn, "imperva"):
		return "Imperva"
	case strings.Contains(cn, "ddos-guard"):
		return "DDoS-Guard"
	case strings.Contains(cn, "qrator"):
		return "Qrator"
	}
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return ""
	}
	for _, entry := range parsedCdnsGo {
		if entry.Net.Contains(ip) {
			return entry.Provider
		}
	}
	return ""
}


func isPrivateDomainSuffixGo(domain string) bool {
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	for _, suf := range []string{".local", ".internal", ".corp", ".lan", ".htb", ".intranet", ".home", ".localdomain"} {
		if strings.HasSuffix(d, suf) || d == "localhost" {
			return true
		}
	}
	return false
}

func isIspSinkholeIpGo(ipStr string, apexDomain string) bool {
	ip := parseNormalizedIPGo(strings.TrimSpace(ipStr))
	if ip == nil {
		return true
	}
	if isSpecialNonRoutableIPGo(ip) || isCloudMetadataAddrGo(ipStr) {
		return true
	}
	if isPrivateDomainSuffixGo(apexDomain) || isInternalOrLabDomainGo(apexDomain) {
		return false
	}
	if isLoopbackHostOrIPGo(ipStr) || isPrivateRFC1918OrULAGo(ipStr) {
		return true
	}
	return false
}

func normalizeDnsServerAddrGo(raw string) string {
	t := strings.TrimSpace(raw)
	if t == "" {
		return ""
	}
	if h, p, err := net.SplitHostPort(t); err == nil && h != "" && p != "" {
		return net.JoinHostPort(strings.Trim(h, "[]"), p)
	}
	clean := strings.Trim(t, "[]")
	if net.ParseIP(clean) != nil {
		return net.JoinHostPort(clean, "53")
	}
	if !strings.Contains(clean, ":") {
		return clean + ":53"
	}
	return ""
}

func readSystemResolvConfGo() []string {
	f, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(io.LimitReader(f, 65536))
	for sc.Scan() {
		ln := strings.TrimSpace(sc.Text())
		if ln == "" || strings.HasPrefix(ln, "#") || strings.HasPrefix(ln, ";") {
			continue
		}
		fields := strings.Fields(ln)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "nameserver") {
			ip := strings.Trim(fields[1], "[]")
			if net.ParseIP(ip) != nil {
				out = append(out, net.JoinHostPort(ip, "53"))
			}
		}
	}
	return out
}

func isInternalOrLabDomainGo(fqdn string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(fqdn), "."))
	if h == "" || h == "localhost" {
		return true
	}
	for _, suf := range []string{
		".local", ".corp", ".internal", ".lan", ".htb", ".home", ".home.arpa",
		".intranet", ".localdomain", ".test", ".invalid", ".arpa",
	} {
		if strings.HasSuffix(h, suf) {
			return true
		}
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
	}
	return false
}

func buildResolverPoolGo(custom []string, timeoutMs int) []*net.Resolver {
	var addrs []string
	seen := make(map[string]struct{})
	addAddr := func(cand string) {
		norm := normalizeDnsServerAddrGo(cand)
		if norm == "" {
			return
		}
		if _, ok := seen[norm]; !ok {
			seen[norm] = struct{}{}
			addrs = append(addrs, norm)
		}
	}
	for _, r := range custom {
		addAddr(r)
	}
	for _, sysNs := range readSystemResolvConfGo() {
		addAddr(sysNs)
	}
	if len(custom) == 0 {
		for _, pubNs := range []string{"1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"} {
			addAddr(pubNs)
		}
	}
	var pool []*net.Resolver
	pool = append(pool, net.DefaultResolver)
	to := time.Duration(timeoutMs) * time.Millisecond
	if to < 400*time.Millisecond {
		to = 400 * time.Millisecond
	}
	for _, addr := range addrs {
		targetAddr := addr
		pool = append(pool, &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				d := net.Dialer{Timeout: to}
				return d.DialContext(ctx, "udp", targetAddr)
			},
		})
	}
	return pool
}

func lookupHostWithRetryGo(pool []*net.Resolver, fqdn string, timeoutMs int) ([]string, []string, string) {
	if len(pool) == 0 || isInternalOrLabDomainGo(fqdn) {
		pool = []*net.Resolver{net.DefaultResolver}
	}
	to := time.Duration(timeoutMs) * time.Millisecond
	if to < 500*time.Millisecond {
		to = 500 * time.Millisecond
	}
	var v4s, v6s []string
	seenIP := make(map[string]struct{})
	var cname string
	for attempt := 0; attempt < 3 && attempt < len(pool); attempt++ {
		res := pool[attempt%len(pool)]
		ctx, cancel := context.WithTimeout(context.Background(), to)
		cn, errCn := res.LookupCNAME(ctx, fqdn)
		cancel()
		if errCn == nil && cn != "" {
			cleanCn := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(cn)), ".")
			if cleanCn != "" && cleanCn != strings.ToLower(fqdn) {
				cname = cleanCn
			}
		}
		ctx2, cancel2 := context.WithTimeout(context.Background(), to)
		ips, errIp := res.LookupIPAddr(ctx2, fqdn)
		cancel2()
		if errIp == nil && len(ips) > 0 {
			for _, ipAddr := range ips {
				s := ipAddr.IP.String()
				if _, ok := seenIP[s]; ok {
					continue
				}
				seenIP[s] = struct{}{}
				if ipAddr.IP.To4() != nil {
					v4s = append(v4s, s)
				} else {
					v6s = append(v6s, s)
				}
			}
			break
		}
	}
	sort.Strings(v4s)
	sort.Strings(v6s)
	return v4s, v6s, cname
}

func CalibrateWildcardProfileGo(pool []*net.Resolver, apex string, timeoutMs int) (WildcardProfileGo, map[string]struct{}, map[string]struct{}) {
	wcIPs := make(map[string]struct{})
	wcCnames := make(map[string]struct{})
	prof := WildcardProfileGo{}
	if apex == "" || net.ParseIP(apex) != nil {
		return prof, wcIPs, wcCnames
	}
	probes := []string{
		"sp-wc-9f81c2b4." + apex,
		"sp-wc-73d04e5a." + apex,
		"sp-wc-c41e92f0." + apex,
		"sp-wc-sub1.api." + apex,
		"sp-wc-sub2.dev." + apex,
	}
	for _, pr := range probes {
		v4, v6, cn := lookupHostWithRetryGo(pool, pr, timeoutMs)
		if len(v4) > 0 || len(v6) > 0 || cn != "" {
			prof.Detected = true
		}
		for _, ip := range append(v4, v6...) {
			wcIPs[ip] = struct{}{}
			if isIspSinkholeIpGo(ip, apex) {
				prof.IspSinkholeDetected = true
			}
		}
		if cn != "" {
			wcCnames[cn] = struct{}{}
		}
	}
	for ip := range wcIPs {
		prof.WildcardIPs = append(prof.WildcardIPs, ip)
	}
	for cn := range wcCnames {
		prof.WildcardCNAMEs = append(prof.WildcardCNAMEs, cn)
	}
	sort.Strings(prof.WildcardIPs)
	sort.Strings(prof.WildcardCNAMEs)
	return prof, wcIPs, wcCnames
}

func randomDnsTxIDGo() uint16 {
	var b [2]byte
	if _, err := crand.Read(b[:]); err == nil {
		v := binary.BigEndian.Uint16(b[:])
		if v != 0 {
			return v
		}
	}
	return uint16(time.Now().UnixNano()&0xFFFE) | 1
}

func encodeDnsQnameGo(domain string) []byte {
	trimmed := strings.TrimSuffix(strings.TrimSpace(domain), ".")
	if trimmed == "" {
		return nil
	}
	var out []byte
	for _, label := range strings.Split(trimmed, ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil
		}
		out = append(out, byte(len(label)))
		out = append(out, []byte(label)...)
	}
	out = append(out, 0x00)
	if len(out) > 255 {
		return nil
	}
	return out
}

func decodeDnsWireNameGo(msg []byte, startOff int) (string, int, bool) {
	if startOff < 12 || startOff >= len(msg) {
		return "", startOff, false
	}
	cur := startOff
	nextOff := -1
	jumped := false
	terminated := false
	hops := 0
	var labels []string
	for cur < len(msg) {
		b := msg[cur]
		if b == 0x00 {
			terminated = true
			if !jumped {
				nextOff = cur + 1
			}
			break
		}
		if (b & 0xC0) == 0xC0 {
			if cur+1 >= len(msg) {
				return "", startOff, false
			}
			if !jumped {
				nextOff = cur + 2
				jumped = true
			}
			ptr := (int(b&0x3F) << 8) | int(msg[cur+1])
			if ptr < 12 || ptr >= len(msg) || ptr == cur {
				return "", startOff, false
			}
			cur = ptr
			hops++
			if hops > 32 {
				return "", startOff, false
			}
			continue
		}
		if (b & 0xC0) != 0 {
			return "", startOff, false
		}
		lblLen := int(b)
		cur++
		if cur+lblLen > len(msg) {
			return "", startOff, false
		}
		labels = append(labels, strings.ToLower(string(msg[cur:cur+lblLen])))
		cur += lblLen
		if len(labels) > 128 {
			return "", startOff, false
		}
	}
	if !terminated || nextOff < 0 {
		return "", startOff, false
	}
	return strings.Join(labels, "."), nextOff, true
}

func isValidAxfrOwnerDomainGo(owner string, apexLow string) bool {
	if owner == "" || apexLow == "" {
		return false
	}
	if owner != apexLow && !strings.HasSuffix(owner, "."+apexLow) {
		return false
	}
	for _, lbl := range strings.Split(owner, ".") {
		if !isValidDNSLabel(lbl) {
			return false
		}
	}
	if owner != apexLow {
		subPart := strings.TrimSuffix(owner, "."+apexLow)
		for _, subLbl := range strings.Split(subPart, ".") {
			hasAlpha := false
			for i := 0; i < len(subLbl); i++ {
				if subLbl[i] >= 'a' && subLbl[i] <= 'z' {
					hasAlpha = true
					break
				}
			}
			if !hasAlpha {
				return false
			}
		}
	}
	return true
}

func DecodeAxfrWireMessageGo(msg []byte, apex string) (bool, []string) {
	if len(msg) < 12 {
		return false, nil
	}
	apexLow := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(apex)), ".")
	if apexLow == "" {
		return false, nil
	}
	rcode := msg[3] & 0x0F
	qdcount := int(binary.BigEndian.Uint16(msg[4:6]))
	ancount := int(binary.BigEndian.Uint16(msg[6:8]))
	if rcode != 0 || ancount <= 0 {
		return false, nil
	}
	off := 12
	for q := 0; q < qdcount; q++ {
		_, nextOff, ok := decodeDnsWireNameGo(msg, off)
		if !ok || nextOff+4 > len(msg) {
			return false, nil
		}
		off = nextOff + 4
	}
	seen := make(map[string]struct{})
	var discovered []string
	for i := 0; i < ancount; i++ {
		ownerRaw, nextOff, ok := decodeDnsWireNameGo(msg, off)
		if !ok || nextOff+10 > len(msg) {
			if i == 0 {
				return false, nil
			}
			break
		}
		rrType := binary.BigEndian.Uint16(msg[nextOff : nextOff+2])
		rdLen := int(binary.BigEndian.Uint16(msg[nextOff+8 : nextOff+10]))
		rdataEnd := nextOff + 10 + rdLen
		if rdataEnd > len(msg) {
			if i == 0 {
				return false, nil
			}
			break
		}
		off = rdataEnd
		if i == 0 && rrType != 6 {
			return false, nil
		}
		owner := strings.TrimPrefix(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(ownerRaw)), "."), "*.")
		if !isValidAxfrOwnerDomainGo(owner, apexLow) {
			continue
		}
		if _, exists := seen[owner]; !exists {
			seen[owner] = struct{}{}
			discovered = append(discovered, owner)
		}
	}
	if len(discovered) == 0 {
		return false, nil
	}
	sort.Strings(discovered)
	return true, discovered
}

func TryTcpAxfrGo(apex string, nsHosts []string, timeoutMs int) (bool, string, []string) {
	apexTrim := strings.TrimSuffix(strings.TrimSpace(apex), ".")
	if apexTrim == "" || len(apexTrim) > 253 || len(nsHosts) == 0 {
		return false, "", nil
	}
	isInternalApex := isInternalOrLabDomainGo(apexTrim) || isPrivateDomainSuffixGo(apexTrim)
	to := time.Duration(timeoutMs) * time.Millisecond
	if to < 800*time.Millisecond {
		to = 800 * time.Millisecond
	}
	qname := encodeDnsQnameGo(apexTrim)
	if len(qname) <= 1 {
		return false, "", nil
	}
	axfrTx := randomDnsTxIDGo()
	var pkt []byte
	hdr := []byte{byte(axfrTx >> 8), byte(axfrTx & 0xff), 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	pkt = append(pkt, hdr...)
	pkt = append(pkt, qname...)
	pkt = append(pkt, 0x00, 0xfc, 0x00, 0x01)
	tcpFrame := make([]byte, 2+len(pkt))
	binary.BigEndian.PutUint16(tcpFrame[0:2], uint16(len(pkt)))
	copy(tcpFrame[2:], pkt)

	for idx, ns := range nsHosts {
		if idx >= 4 {
			break
		}
		nsClean := strings.TrimSuffix(strings.TrimSpace(ns), ".")
		if nsClean == "" {
			continue
		}
		addr := normalizeDnsServerAddrGo(nsClean)
		if addr == "" {
			continue
		}
		nsHost, _, splitErr := net.SplitHostPort(addr)
		if splitErr != nil || isCloudMetadataAddrGo(nsHost) {
			continue
		}
		if !isInternalApex && parseNormalizedIPGo(nsHost) == nil && !isLoopbackHostOrIPGo(nsHost) && getSocketProxyUrlGo() == "" {
			rCtx, rCancel := context.WithTimeout(context.Background(), to)
			nsIPs, lErr := net.DefaultResolver.LookupIPAddr(rCtx, nsHost)
			rCancel()
			if lErr != nil || len(nsIPs) == 0 {
				continue
			}
			unsafeNS := false
			for _, ipa := range nsIPs {
				ipS := ipa.IP.String()
				if isCloudMetadataAddrGo(ipS) || isLoopbackHostOrIPGo(ipS) || isPrivateRFC1918OrULAGo(ipS) {
					unsafeNS = true
					break
				}
			}
			if unsafeNS {
				continue
			}
		}
		conn, err := dialRawOrProxyTcpGo(addr, to)
		if err != nil {
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(to))
		_, err = conn.Write(tcpFrame)
		if err != nil {
			_ = conn.Close()
			continue
		}
		lenBuf := make([]byte, 2)
		_, err = io.ReadFull(conn, lenBuf)
		if err != nil {
			_ = conn.Close()
			continue
		}
		msgLen := int(binary.BigEndian.Uint16(lenBuf))
		if msgLen < 12 || msgLen > 65535 {
			_ = conn.Close()
			continue
		}
		msg := make([]byte, msgLen)
		_, err = io.ReadFull(conn, msg)
		_ = conn.Close()
		if err != nil {
			continue
		}
		if okAxfr, discovered := DecodeAxfrWireMessageGo(msg, apex); okAxfr && len(discovered) > 0 {
			return true, nsClean, discovered
		}
	}
	return false, "", nil
}

func InspectHostTlsCertGo(targetAddr string, sniHost string, timeoutMs int) *TlsCertMetaGo {
	to := time.Duration(timeoutMs) * time.Millisecond
	if to < 700*time.Millisecond {
		to = 700 * time.Millisecond
	}
	rawTarget := strings.TrimSpace(targetAddr)
	if rawTarget == "" {
		return nil
	}
	dialHost := rawTarget
	dialPort := "443"
	if h, p, err := net.SplitHostPort(rawTarget); err == nil && h != "" && p != "" {
		dialHost = strings.Trim(h, "[]")
		dialPort = p
	} else {
		dialHost = strings.Trim(rawTarget, "[]")
	}
	addr := net.JoinHostPort(dialHost, dialPort)
	cleanSni := strings.TrimSpace(sniHost)
	if hSni, _, errSni := net.SplitHostPort(cleanSni); errSni == nil && hSni != "" {
		cleanSni = hSni
	}
	cleanSni = strings.Trim(cleanSni, "[]")
	cfg := &tls.Config{
		InsecureSkipVerify: true,
	}
	if cleanSni != "" && net.ParseIP(cleanSni) == nil {
		cfg.ServerName = cleanSni
	}
	rawConn, err := dialRawOrProxyTcpGo(addr, to)
	if err != nil {
		return nil
	}
	_ = rawConn.SetDeadline(time.Now().Add(to))
	conn := tls.Client(rawConn, cfg)
	if err := conn.Handshake(); err != nil {
		_ = rawConn.Close()
		return nil
	}
	defer conn.Close()
	st := conn.ConnectionState()
	if len(st.PeerCertificates) == 0 {
		return nil
	}
	leaf := st.PeerCertificates[0]
	sum := sha256.Sum256(leaf.Raw)
	var sans []string
	seenSan := make(map[string]struct{})
	for _, dnsName := range leaf.DNSNames {
		cl := strings.ToLower(strings.TrimSpace(dnsName))
		if cl != "" {
			if _, ok := seenSan[cl]; !ok {
				seenSan[cl] = struct{}{}
				sans = append(sans, cl)
			}
		}
	}
	cnCand := strings.ToLower(strings.TrimSpace(leaf.Subject.CommonName))
	if cnCand != "" && strings.Contains(cnCand, ".") && !strings.ContainsAny(cnCand, " /\t") && net.ParseIP(strings.TrimPrefix(cnCand, "*.")) == nil {
		if _, ok := seenSan[cnCand]; !ok {
			seenSan[cnCand] = struct{}{}
			sans = append(sans, cnCand)
		}
	}
	sort.Strings(sans)
	serialHex := ""
	if leaf.SerialNumber != nil {
		serialHex = strings.ToLower(hex.EncodeToString(leaf.SerialNumber.Bytes()))
	}
	return &TlsCertMetaGo{
		SubjectCN:    leaf.Subject.CommonName,
		IssuerCN:     leaf.Issuer.CommonName,
		SerialHex:    serialHex,
		Sha256Hex:    hex.EncodeToString(sum[:]),
		SANs:         sans,
		NotAfter:     leaf.NotAfter.UTC().Format(time.RFC3339),
		IsExpired:    time.Now().After(leaf.NotAfter),
		IsSelfSigned: leaf.Subject.String() == leaf.Issuer.String(),
	}
}

type takeoverProviderRuleGo struct {
	Provider       string
	CnameSuffixes  []string
	BodySignatures []string
	AllowNxdomain  bool
}

var takeoverRulesGo = []takeoverProviderRuleGo{
	{"GitHub Pages", []string{".github.io"}, []string{"There isn't a GitHub Pages site here."}, false},
	{"AWS S3", []string{".s3.amazonaws.com", ".s3-website"}, []string{"NoSuchBucket", "The specified bucket does not exist"}, false},
	{"Heroku", []string{".herokuapp.com", ".herokussl.com"}, []string{"No such app", "herokucdn.com/error-pages/no-such-app.html"}, false},
	{"Microsoft Azure", []string{".azurewebsites.net", ".cloudapp.azure.com", ".trafficmanager.net"}, []string{"404 Web Site not found"}, true},
	{"Fastly", []string{".fastly.net"}, []string{"Fastly error: unknown domain"}, false},
	{"Pantheon", []string{".pantheonsite.io"}, []string{"404 error unknown site!"}, false},
	{"Ghost", []string{".ghost.io"}, []string{"The thing you were looking for is no longer here"}, false},
	{"Surge.sh", []string{".surge.sh"}, []string{"project not found"}, false},
	{"Shopify", []string{".myshopify.com"}, []string{"Sorry, this shop is currently unavailable."}, false},
}

func MatchTakeoverSignatureGo(sub string, cname string, isNxdomain bool, httpBody string) *CnameTakeoverHitGo {
	cn := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(cname), "."))
	if cn == "" {
		return nil
	}
	for _, rule := range takeoverRulesGo {
		matchedSuf := false
		for _, suf := range rule.CnameSuffixes {
			if strings.HasSuffix(cn, suf) || cn == strings.TrimPrefix(suf, ".") {
				matchedSuf = true
				break
			}
		}
		if !matchedSuf {
			continue
		}
		if isNxdomain && rule.AllowNxdomain {
			return &CnameTakeoverHitGo{
				Subdomain:   sub,
				CnameTarget: cn,
				Provider:    rule.Provider,
				Evidence:    fmt.Sprintf("Dangling CNAME %s -> %s returned NXDOMAIN on unclaimed %s resource", sub, cn, rule.Provider),
				Nxdomain:    true,
			}
		}
		for _, sig := range rule.BodySignatures {
			if strings.Contains(httpBody, sig) {
				return &CnameTakeoverHitGo{
					Subdomain:   sub,
					CnameTarget: cn,
					Provider:    rule.Provider,
					Evidence:    fmt.Sprintf("CNAME %s -> %s matched unclaimed %s signature %q", sub, cn, rule.Provider, sig),
					Nxdomain:    isNxdomain,
				}
			}
		}
	}
	return nil
}

func VerifyDanglingCnameTakeoverGo(sub string, cname string, isNxdomain bool, timeoutMs int) *CnameTakeoverHitGo {
	return VerifyDanglingCnameTakeoverWithProxyGo(sub, cname, isNxdomain, timeoutMs, getSocketProxyUrlGo())
}

func VerifyDanglingCnameTakeoverWithProxyGo(
	sub string,
	cname string,
	isNxdomain bool,
	timeoutMs int,
	proxyURL string,
) *CnameTakeoverHitGo {
	if hit := MatchTakeoverSignatureGo(sub, cname, isNxdomain, ""); hit != nil {
		return hit
	}
	if strings.TrimSpace(proxyURL) != "" || getSocketProxyUrlGo() != "" {
		return nil
	}
	cn := normalizeHostTokenGo(cname)
	if cn == "" {
		return nil
	}
	isCandidateProvider := false
	for _, rule := range takeoverRulesGo {
		for _, suf := range rule.CnameSuffixes {
			if strings.HasSuffix(cn, suf) {
				isCandidateProvider = true
				break
			}
		}
	}
	if !isCandidateProvider {
		return nil
	}
	to := time.Duration(timeoutMs) * time.Millisecond
	if to < 800*time.Millisecond {
		to = 800 * time.Millisecond
	}
	effTkPx := strings.TrimSpace(proxyURL)
	if effTkPx == "" {
		effTkPx = getSocketProxyUrlGo()
	}
	tkDialer := &net.Dialer{Timeout: to}
	tkDialFn, _, _, _, _ := buildScopedSafeDialContextGo(tkDialer, effTkPx, nil, nil, nil, nil)
	trTk := &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		DisableKeepAlives: true,
		DialContext:       tkDialFn,
	}
	configureTransportProxyFailClosedGo(trTk, effTkPx)
	client := &http.Client{
		Timeout:   to,
		Transport: trTk,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	defer client.CloseIdleConnections()
	for _, scheme := range []string{"http", "https"} {
		req, err := http.NewRequest("GET", scheme+"://"+sub+"/", nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 DEADHAND-Recon/0.1.0")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 16384))
		_ = resp.Body.Close()
		if hit := MatchTakeoverSignatureGo(sub, cname, isNxdomain, string(bodyBytes)); hit != nil {
			return hit
		}
	}
	return nil
}

var reconHtmlTitleReGo = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func extractReconHtmlTitleGo(body string) string {
	m := reconHtmlTitleReGo.FindStringSubmatch(body)
	if len(m) > 1 {
		t := strings.Join(strings.Fields(strings.TrimSpace(m[1])), " ")
		if len(t) > 120 {
			return truncateValidUTF8Go(t, 120)
		}
		return t
	}
	return ""
}

func fetchOriginWithHostAndSniGo(originIP string, port int, scheme string, hostHeader string, timeoutMs int) (int, int, string, string) {
	to := time.Duration(timeoutMs) * time.Millisecond
	if to < 700*time.Millisecond {
		to = 700 * time.Millisecond
	}
	addr := net.JoinHostPort(originIP, fmt.Sprintf("%d", port))
	cleanSni := strings.TrimSpace(hostHeader)
	if hSni, _, errSni := net.SplitHostPort(cleanSni); errSni == nil && hSni != "" {
		cleanSni = hSni
	}
	cleanSni = strings.TrimRight(strings.Trim(cleanSni, "[]"), ".")
	tlsCfg := &tls.Config{
		InsecureSkipVerify: true,
	}
	if cleanSni != "" && net.ParseIP(cleanSni) == nil {
		tlsCfg.ServerName = cleanSni
	}
	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return dialRawOrProxyTcpGo(addr, to)
		},
		TLSClientConfig: tlsCfg,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Timeout:   to,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequest("GET", fmt.Sprintf("%s://%s/", scheme, addr), nil)
	if err != nil {
		return 0, 0, "", ""
	}
	req.Host = hostHeader
	req.Header.Set("User-Agent", "Mozilla/5.0 DEADHAND-Recon/0.1.0")
	resp, err := client.Do(req)
	if err != nil {
		return 0, 0, "", ""
	}
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 65536))
	_ = resp.Body.Close()
	bodyStr := string(bodyBytes)
	loc := strings.ToLower(strings.TrimSpace(resp.Header.Get("Location")))
	return resp.StatusCode, len(bodyBytes), extractReconHtmlTitleGo(bodyStr), loc
}

func VerifyVirtualHostsOnOriginsGo(apex string, originIPs []string, candidateHosts []string, timeoutMs int) []DiscoveredVhostGo {
	if apex == "" || len(originIPs) == 0 || len(candidateHosts) == 0 {
		return nil
	}
	var discovered []DiscoveredVhostGo
	var vhMu sync.Mutex
	seen := make(map[string]struct{})
	vhDeadline := time.Now().Add(8 * time.Second)
	for ipIdx, ipStr := range originIPs {
		if ipIdx >= 4 || time.Now().After(vhDeadline) {
			break
		}
		for _, targetSpec := range []struct {
			Scheme string
			Port   int
		}{{"https", 443}, {"http", 80}} {
			if time.Now().After(vhDeadline) {
				break
			}
			bHost1 := "sp-vh-b1-9f81c2." + apex
			bHost2 := "sp-vh-b2-73d04e." + apex
			st1, len1, title1, _ := fetchOriginWithHostAndSniGo(ipStr, targetSpec.Port, targetSpec.Scheme, bHost1, timeoutMs)
			if st1 == 0 {
				continue
			}
			_, len2, _, _ := fetchOriginWithHostAndSniGo(ipStr, targetSpec.Port, targetSpec.Scheme, bHost2, timeoutMs)
			baseLen := len1
			baseJitter := absIntGo(len1 - len2)
			thr := 500
			if baseJitter*4 > thr {
				thr = baseJitter * 4
			}
			if int(float64(baseLen)*0.12) > thr {
				thr = int(float64(baseLen) * 0.12)
			}
			maxCands := 24
			if len(candidateHosts) < maxCands {
				maxCands = len(candidateHosts)
			}
			var candWg sync.WaitGroup
			candSem := make(chan struct{}, 8)
			for hIdx := 0; hIdx < maxCands; hIdx++ {
				candHost := strings.ToLower(strings.TrimSpace(candidateHosts[hIdx]))
				if candHost == "" {
					continue
				}
				candWg.Add(1)
				go func(cHost string) {
					defer candWg.Done()
					candSem <- struct{}{}
					defer func() { <-candSem }()
					if time.Now().After(vhDeadline) {
						return
					}
					stC, lenC, titleC, locC := fetchOriginWithHostAndSniGo(ipStr, targetSpec.Port, targetSpec.Scheme, cHost, timeoutMs)
					if stC == 0 || stC == 400 || stC == 421 || stC >= 500 || lenC < 64 {
						return
					}
					if (stC == 301 || stC == 302 || stC == 307 || stC == 308) && locC != "" && !strings.Contains(locC, cHost) {
						return
					}
					diff := absIntGo(lenC - baseLen)
					titleChanged := titleC != "" && titleC != title1
					statusChanged := stC != st1 && (stC == 200 || stC == 401 || stC == 403)
					if (diff > thr && (titleChanged || stC == 200)) || (statusChanged && diff > 128) {
						key := cHost + "|" + ipStr
						vhMu.Lock()
						if _, exists := seen[key]; !exists {
							seen[key] = struct{}{}
							discovered = append(discovered, DiscoveredVhostGo{
								Vhost:        cHost,
								OriginIP:     ipStr,
								Scheme:       targetSpec.Scheme,
								Port:         targetSpec.Port,
								StatusCode:   stC,
								BodyLength:   lenC,
								BaseLength:   baseLen,
								Title:        titleC,
								EvidenceNote: fmt.Sprintf("Dual-baseline VHost hit on %s:%d (status=%d vs %d, len=%d vs %d, title=%q)", ipStr, targetSpec.Port, stC, st1, lenC, baseLen, titleC),
							})
						}
						vhMu.Unlock()
					}
				}(candHost)
			}
			candWg.Wait()
		}
	}
	return discovered
}

func collectCandidateSubdomainsGo(req ReconDnsRequestGo) []string {
	apex := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(req.ApexDomain), "."))
	seen := make(map[string]struct{})
	var list []string
	addHost := func(h string) {
		cl := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		cl = strings.TrimPrefix(cl, "*.")
		if cl == "" {
			return
		}
		if apex != "" && cl != apex && !strings.HasSuffix(cl, "."+apex) {
			if isValidDNSLabel(cl) {
				cl = cl + "." + apex
			} else {
				return
			}
		}
		if _, ok := seen[cl]; !ok && len(list) < 50000 {
			seen[cl] = struct{}{}
			list = append(list, cl)
		}
	}
	if apex != "" && net.ParseIP(apex) == nil {
		addHost(apex)
		for _, pfx := range builtinSubdomainPrefixesGo {
			addHost(pfx + "." + apex)
		}
	}
	for _, c := range req.CandidateSubdomains {
		addHost(c)
	}
	maxWl := req.MaxWordlistItems
	if maxWl <= 0 {
		maxWl = 300
	} else if maxWl > 25000 {
		maxWl = 25000
	}
	if req.WordlistPath != "" && apex != "" && net.ParseIP(apex) == nil {
		if lfi, lErr := os.Lstat(req.WordlistPath); lErr == nil && lfi.Mode().IsRegular() && lfi.Size() <= (64<<20) {
			if f, err := os.Open(req.WordlistPath); err == nil {
				if fSt, sErr := f.Stat(); sErr == nil && os.SameFile(lfi, fSt) && fSt.Mode().IsRegular() {
					sc := bufio.NewScanner(f)
					cnt := 0
					for sc.Scan() && cnt < maxWl {
						lbl := strings.ToLower(strings.TrimSpace(sc.Text()))
						if lbl != "" && !strings.HasPrefix(lbl, "#") && isValidDNSLabel(lbl) {
							addHost(lbl + "." + apex)
							cnt++
						}
					}
				}
				_ = f.Close()
			}
		}
	}
	return list
}

func RunStandaloneReconDnsGo(req ReconDnsRequestGo) ReconDnsReportGo {
	apex := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(req.ApexDomain), "."))
	timeoutMs := req.TimeoutMs
	if timeoutMs <= 0 {
		timeoutMs = 1500
	}
	qps := req.QpsLimit
	if qps < 20 {
		qps = 100
	}
	if qps > 500 {
		qps = 500
	}
	rep := ReconDnsReportGo{
		ABI:        1000,
		ApexDomain: apex,
	}
	effPx := strings.TrimSpace(req.ProxyURL)
	if effPx == "" {
		effPx = getSocketProxyUrlGo()
	}
	hasProxy := effPx != ""
	var pool []*net.Resolver
	if !hasProxy {
		pool = buildResolverPoolGo(req.Resolvers, timeoutMs)
	}

	var wcIPs, wcCnames map[string]struct{}
	if !hasProxy && apex != "" && net.ParseIP(apex) == nil {
		rep.Wildcard, wcIPs, wcCnames = CalibrateWildcardProfileGo(pool, apex, timeoutMs)
		metaRes := net.DefaultResolver
		if len(pool) > 0 && pool[0] != nil {
			metaRes = pool[0]
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutMs)*time.Millisecond)
		if nsList, err := metaRes.LookupNS(ctx, apex); err == nil {
			isIntApex := isInternalOrLabDomainGo(apex) || isPrivateDomainSuffixGo(apex)
			for _, ns := range nsList {
				h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(ns.Host)), ".")
				if h == "" || isCloudMetadataAddrGo(h) {
					continue
				}
				if !isIntApex && (isLoopbackHostOrIPGo(h) || isPrivateRFC1918OrULAGo(h)) {
					continue
				}
				rep.AuthoritativeNS = append(rep.AuthoritativeNS, h)
			}
			sort.Strings(rep.AuthoritativeNS)
		}
		cancel()

		ctxMx, cancelMx := context.WithTimeout(context.Background(), time.Duration(timeoutMs)*time.Millisecond)
		if mxList, err := metaRes.LookupMX(ctxMx, apex); err == nil {
			for _, mx := range mxList {
				h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(mx.Host)), ".")
				if h != "" {
					rep.MxRecords = append(rep.MxRecords, fmt.Sprintf("%d %s", mx.Pref, h))
				}
			}
			sort.Strings(rep.MxRecords)
		}
		cancelMx()

		ctxTxt, cancelTxt := context.WithTimeout(context.Background(), time.Duration(timeoutMs)*time.Millisecond)
		if txtList, err := metaRes.LookupTXT(ctxTxt, apex); err == nil {
			for _, tx := range txtList {
				if len(tx) > 0 && len(rep.TxtRecords) < 24 {
					rep.TxtRecords = append(rep.TxtRecords, tx)
				}
			}
		}
		cancelTxt()

		if req.EnableAxfr && len(rep.AuthoritativeNS) > 0 {
			okAxfr, srvAxfr, recsAxfr := TryTcpAxfrGo(apex, rep.AuthoritativeNS, timeoutMs)
			rep.AxfrSucceeded = okAxfr
			rep.AxfrServer = srvAxfr
			rep.AxfrDiscovered = recsAxfr
			req.CandidateSubdomains = append(req.CandidateSubdomains, recsAxfr...)
		}
	} else {
		wcIPs = make(map[string]struct{})
		wcCnames = make(map[string]struct{})
	}

	var candidates []string
	if !hasProxy {
		candidates = collectCandidateSubdomainsGo(req)
	}
	type jobRes struct {
		node       *ResolvedDomainNodeGo
		takeover   *CnameTakeoverHitGo
		unresolved string
	}
	jobs := make(chan string, 256)
	results := make(chan jobRes, 256)
	workers := 48
	if len(candidates) < workers {
		workers = len(candidates)
	}
	if workers < 1 {
		workers = 1
	}
	interval := time.Second / time.Duration(qps)
	var rateMu sync.Mutex
	nextSlot := time.Now()
	paceWait := func() {
		rateMu.Lock()
		now := time.Now()
		if now.Before(nextSlot) {
			waitDur := nextSlot.Sub(now)
			nextSlot = nextSlot.Add(interval)
			rateMu.Unlock()
			time.Sleep(waitDur)
			return
		}
		nextSlot = now.Add(interval)
		rateMu.Unlock()
	}

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for sub := range jobs {
				paceWait()
				v4, v6, cn := lookupHostWithRetryGo(pool, sub, timeoutMs)
				if cn != "" {
					if _, isWcCn := wcCnames[cn]; isWcCn && sub != apex {
						results <- jobRes{node: nil, takeover: nil, unresolved: sub}
						continue
					}
				}
				var cleanV4, cleanV6 []string
				for _, ip := range v4 {
					if _, isWc := wcIPs[ip]; !isWc || sub == apex {
						if !isIspSinkholeIpGo(ip, apex) {
							cleanV4 = append(cleanV4, ip)
						}
					}
				}
				for _, ip := range v6 {
					if _, isWc := wcIPs[ip]; !isWc || sub == apex {
						if !isIspSinkholeIpGo(ip, apex) {
							cleanV6 = append(cleanV6, ip)
						}
					}
				}
				if len(cleanV4) == 0 && len(cleanV6) == 0 {
					var tk *CnameTakeoverHitGo
					if cn != "" {
						tk = VerifyDanglingCnameTakeoverGo(sub, cn, true, timeoutMs)
					}
					results <- jobRes{node: nil, takeover: tk, unresolved: sub}
					continue
				}
				cdn := ClassifyIpAndCnameCdnWafGo(firstOrEmptyGo(cleanV4, cleanV6), cn)
				var tk *CnameTakeoverHitGo
				if cn != "" {
					tk = VerifyDanglingCnameTakeoverGo(sub, cn, false, timeoutMs)
				}
				node := &ResolvedDomainNodeGo{
					Domain:         sub,
					IPv4:           cleanV4,
					IPv6:           cleanV6,
					CNAME:          cn,
					CdnWaf:         cdn,
					IsDirectOrigin: cdn == "",
					Source:         "DEADHAND-Go-DNS",
				}
				results <- jobRes{node: node, takeover: tk}
			}
		}()
	}
	go func() {
		for _, c := range candidates {
			jobs <- c
		}
		close(jobs)
	}()
	go func() {
		wg.Wait()
		close(results)
	}()

	var unresolvedList []string
	originSet := make(map[string]struct{})
	domainMap := make(map[string]*ResolvedDomainNodeGo)
	for r := range results {
		if r.takeover != nil {
			rep.TakeoverHits = append(rep.TakeoverHits, *r.takeover)
		}
		if r.unresolved != "" {
			unresolvedList = append(unresolvedList, r.unresolved)
		}
		if r.node != nil {
			domainMap[r.node.Domain] = r.node
			if r.node.IsDirectOrigin {
				for _, ip := range r.node.IPv4 {
					if !isIspSinkholeIpGo(ip, apex) {
						originSet[ip] = struct{}{}
					}
				}
			}
		}
	}
	for _, rawIP := range req.KnownIPs {
		rawClean := strings.TrimSpace(rawIP)
		if rawClean == "" {
			continue
		}
		entryHost := rawClean
		entryPort := ""
		if hSplit, pSplit, errSplit := net.SplitHostPort(rawClean); errSplit == nil && hSplit != "" && pSplit != "" {
			entryHost = strings.Trim(hSplit, "[]")
			entryPort = pSplit
		} else {
			entryHost = strings.Trim(rawClean, "[]")
		}
		if parsedIP := net.ParseIP(entryHost); parsedIP != nil {
			ipCanon := parsedIP.String()
			cdn := ClassifyIpAndCnameCdnWafGo(ipCanon, "")
			if cdn == "" && parsedIP.To4() != nil && !isIspSinkholeIpGo(ipCanon, apex) {
				originSet[ipCanon] = struct{}{}
			}
			dialSpec := ipCanon
			if entryPort != "" {
				dialSpec = net.JoinHostPort(ipCanon, entryPort)
			}
			var v4List, v6List []string
			if parsedIP.To4() != nil {
				v4List = []string{ipCanon}
			} else {
				v6List = []string{ipCanon}
			}
			if _, exists := domainMap[ipCanon]; !exists {
				domainMap[ipCanon] = &ResolvedDomainNodeGo{
					Domain:         ipCanon,
					IPv4:           v4List,
					IPv6:           v6List,
					CdnWaf:         cdn,
					IsDirectOrigin: cdn == "",
					Source:         "DEADHAND-Go-IP",
					dialAddr:       dialSpec,
				}
			}
			continue
		}
		hostLow := strings.ToLower(strings.TrimSuffix(entryHost, "."))
		if hostLow == "" {
			continue
		}
		if existing, exists := domainMap[hostLow]; exists {
			if entryPort != "" && existing.dialAddr == "" {
				baseDial := firstOrEmptyGo(existing.IPv4, existing.IPv6)
				if baseDial == "" {
					baseDial = hostLow
				}
				existing.dialAddr = net.JoinHostPort(baseDial, entryPort)
			}
			continue
		}
		var v4H, v6H []string
		var cnH string
		if !hasProxy {
			v4H, v6H, cnH = lookupHostWithRetryGo(pool, hostLow, timeoutMs)
		}
		cdnH := ClassifyIpAndCnameCdnWafGo(firstOrEmptyGo(v4H, v6H), cnH)
		if cdnH == "" {
			for _, ip := range v4H {
				if !isIspSinkholeIpGo(ip, apex) {
					originSet[ip] = struct{}{}
				}
			}
		}
		baseDial := firstOrEmptyGo(v4H, v6H)
		if baseDial == "" {
			baseDial = hostLow
		}
		dialSpec := baseDial
		if entryPort != "" {
			dialSpec = net.JoinHostPort(baseDial, entryPort)
		}
		domainMap[hostLow] = &ResolvedDomainNodeGo{
			Domain:         hostLow,
			IPv4:           v4H,
			IPv6:           v6H,
			CNAME:          cnH,
			CdnWaf:         cdnH,
			IsDirectOrigin: cdnH == "" && (len(v4H) > 0 || len(v6H) > 0),
			Source:         "DEADHAND-Go-Target",
			dialAddr:       dialSpec,
		}
	}

	if req.EnableTlsInspect {
		var tlsTargets []*ResolvedDomainNodeGo
		for _, nd := range domainMap {
			if len(tlsTargets) < 24 {
				tlsTargets = append(tlsTargets, nd)
			}
		}
		var tlsMu sync.Mutex
		var sanToAdd []string
		var tlsWg sync.WaitGroup
		sem := make(chan struct{}, 12)
		reqSni := strings.TrimSpace(req.SniHost)
		for _, nd := range tlsTargets {
			tlsWg.Add(1)
			go func(node *ResolvedDomainNodeGo) {
				defer tlsWg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				dialTarget := node.dialAddr
				if dialTarget == "" {
					dialTarget = firstOrEmptyGo(node.IPv4, node.IPv6)
					if dialTarget == "" {
						dialTarget = node.Domain
					}
				}
				sniName := node.Domain
				if net.ParseIP(sniName) != nil && reqSni != "" {
					sniName = reqSni
				}
				meta := InspectHostTlsCertGo(dialTarget, sniName, timeoutMs)
				if meta != nil {
					node.TlsCert = meta
					if apex != "" {
						tlsMu.Lock()
						for _, san := range meta.SANs {
							cleanSan := strings.TrimPrefix(strings.ToLower(san), "*.")
							if (cleanSan == apex || strings.HasSuffix(cleanSan, "."+apex)) && domainMap[cleanSan] == nil {
								sanToAdd = append(sanToAdd, cleanSan)
							}
						}
						tlsMu.Unlock()
					}
				}
			}(nd)
		}
		tlsWg.Wait()
		for _, sanSub := range sanToAdd {
			if _, exists := domainMap[sanSub]; exists {
				continue
			}
			if hasProxy {
				domainMap[sanSub] = &ResolvedDomainNodeGo{
					Domain: sanSub,
					Source: "DEADHAND-Go-TLS-SAN",
				}
				rep.SanDiscoveredCount++
				continue
			}
			v4, v6, cn := lookupHostWithRetryGo(pool, sanSub, timeoutMs)
			if len(v4) > 0 || len(v6) > 0 {
				cdn := ClassifyIpAndCnameCdnWafGo(firstOrEmptyGo(v4, v6), cn)
				domainMap[sanSub] = &ResolvedDomainNodeGo{
					Domain:         sanSub,
					IPv4:           v4,
					IPv6:           v6,
					CNAME:          cn,
					CdnWaf:         cdn,
					IsDirectOrigin: cdn == "",
					Source:         "DEADHAND-Go-TLS-SAN",
				}
				rep.SanDiscoveredCount++
			}
		}
	}

	if req.EnablePtrSweep && !hasProxy {
		uniqueIPs := make(map[string]string)
		var ipList []string
		for _, nd := range domainMap {
			if len(nd.IPv4) > 0 {
				ip0 := nd.IPv4[0]
				if _, seen := uniqueIPs[ip0]; !seen && len(ipList) < 16 {
					uniqueIPs[ip0] = ""
					ipList = append(ipList, ip0)
				}
			}
		}
		var ptrMu sync.Mutex
		var ptrWg sync.WaitGroup
		ptrSem := make(chan struct{}, 8)
		for _, ipItem := range ipList {
			ptrWg.Add(1)
			go func(ipVal string) {
				defer ptrWg.Done()
				ptrSem <- struct{}{}
				defer func() { <-ptrSem }()
				ctxPtr, cancelPtr := context.WithTimeout(context.Background(), time.Duration(timeoutMs)*time.Millisecond)
				if names, err := net.DefaultResolver.LookupAddr(ctxPtr, ipVal); err == nil && len(names) > 0 {
					ptrName := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(names[0])), ".")
					ptrMu.Lock()
					uniqueIPs[ipVal] = ptrName
					ptrMu.Unlock()
				}
				cancelPtr()
			}(ipItem)
		}
		ptrWg.Wait()
		for _, nd := range domainMap {
			if len(nd.IPv4) > 0 {
				if pHost := uniqueIPs[nd.IPv4[0]]; pHost != "" {
					nd.PtrHost = pHost
				}
			}
		}
	}

	for ip := range originSet {
		rep.DirectOriginIPs = append(rep.DirectOriginIPs, ip)
	}
	sort.Strings(rep.DirectOriginIPs)

	for _, nd := range domainMap {
		rep.ResolvedDomains = append(rep.ResolvedDomains, *nd)
	}
	sort.Slice(rep.ResolvedDomains, func(i, j int) bool {
		return rep.ResolvedDomains[i].Domain < rep.ResolvedDomains[j].Domain
	})

	if req.EnableVhostFuzz && apex != "" && len(rep.DirectOriginIPs) > 0 && len(unresolvedList) > 0 {
		userCandSet := make(map[string]struct{}, len(req.CandidateSubdomains))
		for _, uc := range req.CandidateSubdomains {
			cl := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(uc), "."))
			if cl != "" {
				userCandSet[cl] = struct{}{}
			}
		}
		hvPrefixes := map[string]struct{}{
			"admin": {}, "internal": {}, "intranet": {}, "corp": {}, "vault": {},
			"git": {}, "gitlab": {}, "jenkins": {}, "portal": {}, "auth": {},
			"sso": {}, "dev": {}, "stage": {}, "staging": {}, "api": {},
			"argocd": {}, "harbor": {}, "grafana": {}, "kibana": {}, "consul": {},
		}
		rankVhostCand := func(h string) int {
			if _, isUser := userCandSet[h]; isUser {
				return 0
			}
			firstLbl := strings.Split(h, ".")[0]
			if _, isHv := hvPrefixes[firstLbl]; isHv {
				return 1
			}
			return 2
		}
		sort.Slice(unresolvedList, func(i, j int) bool {
			ri, rj := rankVhostCand(unresolvedList[i]), rankVhostCand(unresolvedList[j])
			if ri != rj {
				return ri < rj
			}
			return unresolvedList[i] < unresolvedList[j]
		})
		rep.DiscoveredVhosts = VerifyVirtualHostsOnOriginsGo(apex, rep.DirectOriginIPs, unresolvedList, timeoutMs)
	}
	return rep
}

func firstOrEmptyGo(v4 []string, v6 []string) string {
	if len(v4) > 0 {
		return v4[0]
	}
	if len(v6) > 0 {
		return v6[0]
	}
	return ""
}

func RunStandaloneReconDnsFromFileGo(jsonPath string) (ReconDnsReportGo, error) {
	raw, err := readJsonFileOrStdinGo(jsonPath)
	if err != nil {
		return ReconDnsReportGo{}, err
	}
	var req ReconDnsRequestGo
	if err := json.Unmarshal(raw, &req); err != nil {
		return ReconDnsReportGo{}, err
	}
	return RunStandaloneReconDnsGo(req), nil
}

type DnsBatchQueryItemGo struct {
	Target string `json:"target"`
	QType  string `json:"qtype"`
}

type DnsBatchQueryReqGo struct {
	Queries     []DnsBatchQueryItemGo `json:"queries"`
	ProxyURL    string                `json:"proxy_url,omitempty"`
	Resolvers   []string              `json:"resolvers,omitempty"`
	PrivateOnly bool                  `json:"private_only,omitempty"`
	Concurrency int                   `json:"concurrency,omitempty"`
	TimeoutMs   int                   `json:"timeout_ms,omitempty"`
}

type DnsBatchQueryResultGo struct {
	Target   string   `json:"target"`
	QType    string   `json:"qtype"`
	Records  []string `json:"records,omitempty"`
	CNAME    string   `json:"cname,omitempty"`
	Exists   bool     `json:"exists"`
	Nxdomain bool     `json:"nxdomain"`
	Error    string   `json:"error,omitempty"`
}

type DnsBatchQueryReportGo struct {
	ABI          int                     `json:"abi"`
	ProxyBlocked bool                    `json:"proxy_blocked,omitempty"`
	Results      []DnsBatchQueryResultGo `json:"results"`
}

func collectBatchDnsAddrsGo(custom []string, privateOnly bool) []string {
	var addrs []string
	seen := make(map[string]struct{})
	push := func(raw string) {
		norm := normalizeDnsServerAddrGo(raw)
		if norm == "" {
			return
		}
		if _, ok := seen[norm]; !ok {
			seen[norm] = struct{}{}
			addrs = append(addrs, norm)
		}
	}
	for _, c := range custom {
		push(c)
	}
	if len(addrs) > 0 {
		return addrs
	}
	for _, sysNs := range readSystemResolvConfGo() {
		push(sysNs)
	}
	if !privateOnly {
		for _, pubNs := range []string{"1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"} {
			push(pubNs)
		}
	}
	if len(addrs) == 0 {
		addrs = append(addrs, "127.0.0.53:53")
	}
	return addrs
}

func buildSingleAddrResolversGo(addrs []string, timeoutMs int) []*net.Resolver {
	to := time.Duration(timeoutMs) * time.Millisecond
	if to < 400*time.Millisecond {
		to = 400 * time.Millisecond
	}
	pool := make([]*net.Resolver, 0, len(addrs))
	for _, a := range addrs {
		targetAddr := a
		pool = append(pool, &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
				d := net.Dialer{Timeout: to}
				return d.DialContext(ctx, "udp", targetAddr)
			},
		})
	}
	if len(pool) == 0 {
		pool = append(pool, net.DefaultResolver)
	}
	return pool
}

func queryWireCaaOrDnskeyGo(addrs []string, fqdn string, qtype uint16, timeoutMs int) ([]string, int, bool) {
	clean := strings.TrimSuffix(strings.TrimSpace(fqdn), ".")
	if clean == "" {
		return nil, -1, false
	}
	qn := encodeDnsQnameGo(clean)
	if len(qn) <= 1 {
		return nil, -1, false
	}
	to := time.Duration(timeoutMs) * time.Millisecond
	if to < 450*time.Millisecond {
		to = 450 * time.Millisecond
	}
	sawNx := false
	for idx, nsAddr := range addrs {
		if idx >= 3 {
			break
		}
		txID := randomDnsTxIDGo()
		pkt := make([]byte, 12+len(qn)+4)
		binary.BigEndian.PutUint16(pkt[0:2], txID)
		binary.BigEndian.PutUint16(pkt[2:4], 0x0100)
		binary.BigEndian.PutUint16(pkt[4:6], 1)
		copy(pkt[12:], qn)
		off := 12 + len(qn)
		binary.BigEndian.PutUint16(pkt[off:off+2], qtype)
		binary.BigEndian.PutUint16(pkt[off+2:off+4], 1)

		conn, err := net.DialTimeout("udp", nsAddr, to)
		if err != nil {
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(to))
		_, wErr := conn.Write(pkt)
		if wErr != nil {
			_ = conn.Close()
			continue
		}
		buf := make([]byte, 2048)
		n, rErr := conn.Read(buf)
		_ = conn.Close()
		if rErr != nil || n < 12 {
			continue
		}
		msg := buf[:n]
		if binary.BigEndian.Uint16(msg[0:2]) != txID || (msg[2]&0x80) == 0 {
			continue
		}
		rc := int(msg[3] & 0x0F)
		if rc == 3 {
			sawNx = true
			continue
		}
		if rc != 0 {
			continue
		}
		qdc := int(binary.BigEndian.Uint16(msg[4:6]))
		anc := int(binary.BigEndian.Uint16(msg[6:8]))
		pos := 12
		valid := true
		for qi := 0; qi < qdc; qi++ {
			_, nextP, ok := decodeDnsWireNameGo(msg, pos)
			if !ok || nextP+4 > len(msg) {
				valid = false
				break
			}
			pos = nextP + 4
		}
		if !valid {
			return nil, 0, true
		}
		var recs []string
		for ai := 0; ai < anc && pos < len(msg); ai++ {
			_, nextP, ok := decodeDnsWireNameGo(msg, pos)
			if !ok || nextP+10 > len(msg) {
				break
			}
			rrType := binary.BigEndian.Uint16(msg[nextP : nextP+2])
			rdLen := int(binary.BigEndian.Uint16(msg[nextP+8 : nextP+10]))
			rdStart := nextP + 10
			if rdStart+rdLen > len(msg) {
				break
			}
			rdata := msg[rdStart : rdStart+rdLen]
			pos = rdStart + rdLen
			if rrType == 257 && qtype == 257 && len(rdata) >= 2 {
				fl := int(rdata[0])
				tLen := int(rdata[1])
				if 2+tLen <= len(rdata) {
					tag := string(rdata[2 : 2+tLen])
					val := string(rdata[2+tLen:])
					recs = append(recs, fmt.Sprintf("%d %s %q", fl, tag, val))
				}
			} else if rrType == 48 && qtype == 48 && len(rdata) >= 4 {
				fl := binary.BigEndian.Uint16(rdata[0:2])
				alg := int(rdata[3])
				recs = append(recs, fmt.Sprintf("DNSKEY(flags=%d,alg=%d)", fl, alg))
			}
		}
		return recs, 0, true
	}
	if sawNx {
		return nil, 3, true
	}
	return nil, -1, false
}

func probeExactWireDnsRcodeGo(addrs []string, fqdn string, qtype uint16, timeoutMs int) (int, int, bool) {
	clean := strings.TrimSuffix(strings.TrimSpace(fqdn), ".")
	if clean == "" {
		return -1, 0, false
	}
	qn := encodeDnsQnameGo(clean)
	if len(qn) <= 1 {
		return -1, 0, false
	}
	to := time.Duration(timeoutMs) * time.Millisecond
	if to < 450*time.Millisecond {
		to = 450 * time.Millisecond
	}
	sawNx := false
	for idx, nsAddr := range addrs {
		if idx >= 3 {
			break
		}
		txID := randomDnsTxIDGo()
		pkt := make([]byte, 12+len(qn)+4)
		binary.BigEndian.PutUint16(pkt[0:2], txID)
		binary.BigEndian.PutUint16(pkt[2:4], 0x0100)
		binary.BigEndian.PutUint16(pkt[4:6], 1)
		copy(pkt[12:], qn)
		off := 12 + len(qn)
		binary.BigEndian.PutUint16(pkt[off:off+2], qtype)
		binary.BigEndian.PutUint16(pkt[off+2:off+4], 1)

		conn, err := net.DialTimeout("udp", nsAddr, to)
		if err != nil {
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(to))
		_, wErr := conn.Write(pkt)
		if wErr != nil {
			_ = conn.Close()
			continue
		}
		buf := make([]byte, 1024)
		n, rErr := conn.Read(buf)
		_ = conn.Close()
		if rErr != nil || n < 12 {
			continue
		}
		if binary.BigEndian.Uint16(buf[0:2]) != txID || (buf[2]&0x80) == 0 {
			continue
		}
		rc := int(buf[3] & 0x0F)
		anc := int(binary.BigEndian.Uint16(buf[6:8]))
		if rc == 0 {
			return 0, anc, true
		}
		if rc == 3 {
			sawNx = true
		}
	}
	if sawNx {
		return 3, 0, true
	}
	return -1, 0, false
}

func runSingleDnsBatchItemGo(
	item DnsBatchQueryItemGo,
	pool []*net.Resolver,
	addrs []string,
	timeoutMs int,
) DnsBatchQueryResultGo {
	target := strings.TrimSpace(item.Target)
	qt := strings.ToUpper(strings.TrimSpace(item.QType))
	if qt == "" {
		qt = "A"
	}
	out := DnsBatchQueryResultGo{Target: target, QType: qt}
	if target == "" {
		return out
	}
	effPool := pool
	if len(effPool) == 0 {
		effPool = []*net.Resolver{net.DefaultResolver}
	}
	to := time.Duration(timeoutMs) * time.Millisecond
	if to < 500*time.Millisecond {
		to = 500 * time.Millisecond
	}

	switch qt {
	case "PTR":
		seen := make(map[string]struct{})
		for i := 0; i < len(effPool) && i < 2; i++ {
			ctx, cancel := context.WithTimeout(context.Background(), to)
			names, err := effPool[i].LookupAddr(ctx, target)
			cancel()
			if err == nil && len(names) > 0 {
				for _, nm := range names {
					clean := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(nm)), ".")
					if clean != "" {
						if _, ok := seen[clean]; !ok {
							seen[clean] = struct{}{}
							out.Records = append(out.Records, clean)
						}
					}
				}
				if len(out.Records) > 0 {
					out.Exists = true
					break
				}
			}
		}
		sort.Strings(out.Records)

	case "TXT":
		cleanFqdn := strings.TrimSuffix(target, ".")
		seen := make(map[string]struct{})
		for i := 0; i < len(effPool) && i < 2; i++ {
			ctx, cancel := context.WithTimeout(context.Background(), to)
			txts, err := effPool[i].LookupTXT(ctx, cleanFqdn)
			cancel()
			if err == nil && len(txts) > 0 {
				for _, tx := range txts {
					tVal := strings.TrimSpace(tx)
					if tVal != "" {
						if _, ok := seen[tVal]; !ok {
							seen[tVal] = struct{}{}
							out.Records = append(out.Records, tVal)
						}
					}
				}
				if len(out.Records) > 0 {
					out.Exists = true
					break
				}
			}
		}
		if !out.Exists {
			rc, _, ok := probeExactWireDnsRcodeGo(addrs, cleanFqdn, 16, timeoutMs)
			if ok && rc == 0 {
				out.Exists = true
			} else if ok && rc == 3 {
				out.Nxdomain = true
			}
		}

	case "AAAA":
		cleanFqdn := strings.TrimSuffix(target, ".")
		seen := make(map[string]struct{})
		for i := 0; i < len(effPool) && i < 2; i++ {
			ctx, cancel := context.WithTimeout(context.Background(), to)
			ips, err := effPool[i].LookupIPAddr(ctx, cleanFqdn)
			cancel()
			if err == nil && len(ips) > 0 {
				for _, ipa := range ips {
					if ipa.IP != nil && ipa.IP.To4() == nil {
						s := ipa.IP.String()
						if _, ok := seen[s]; !ok {
							seen[s] = struct{}{}
							out.Records = append(out.Records, s)
						}
					}
				}
				if len(out.Records) > 0 {
					out.Exists = true
					break
				}
			}
		}
		sort.Strings(out.Records)
		if !out.Exists {
			rc, _, ok := probeExactWireDnsRcodeGo(addrs, cleanFqdn, 28, timeoutMs)
			if ok && rc == 0 {
				out.Exists = true
			} else if ok && rc == 3 {
				out.Nxdomain = true
			}
		}

	case "EXISTS":
		cleanFqdn := strings.TrimSuffix(target, ".")
		if ip := net.ParseIP(cleanFqdn); ip != nil {
			out.Exists = true
			out.Records = []string{ip.String()}
			return out
		}
		for _, qtNum := range []uint16{2, 6, 1, 28} {
			rc, anc, ok := probeExactWireDnsRcodeGo(addrs, cleanFqdn, qtNum, timeoutMs)
			if ok && rc == 0 {
				out.Exists = true
				if anc > 0 {
					break
				}
				return out
			}
			if ok && rc == 3 {
				out.Nxdomain = true
				return out
			}
		}
		if !out.Exists {
			out.Error = "dns_unreachable_or_servfail"
		}

	case "CAA", "DNSKEY":
		cleanFqdn := strings.TrimSuffix(target, ".")
		qNum := uint16(257)
		if qt == "DNSKEY" {
			qNum = 48
		}
		recs, rc, ok := queryWireCaaOrDnskeyGo(addrs, cleanFqdn, qNum, timeoutMs)
		if ok && rc == 3 {
			out.Nxdomain = true
		} else if ok && rc == 0 {
			out.Exists = len(recs) > 0
			out.Records = recs
		}

	default: // "A"
		cleanFqdn := strings.TrimSuffix(target, ".")
		seen := make(map[string]struct{})
		for i := 0; i < len(effPool) && i < 2; i++ {
			ctxCn, cancelCn := context.WithTimeout(context.Background(), to)
			cn, errCn := effPool[i].LookupCNAME(ctxCn, cleanFqdn)
			cancelCn()
			if errCn == nil && cn != "" {
				cleanCn := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(cn)), ".")
				if cleanCn != "" && cleanCn != strings.ToLower(cleanFqdn) {
					out.CNAME = cleanCn
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), to)
			ips, err := effPool[i].LookupIPAddr(ctx, cleanFqdn)
			cancel()
			if err == nil && len(ips) > 0 {
				for _, ipa := range ips {
					if ipa.IP != nil && ipa.IP.To4() != nil {
						s := ipa.IP.String()
						if _, ok := seen[s]; !ok {
							seen[s] = struct{}{}
							out.Records = append(out.Records, s)
						}
					}
				}
				if len(out.Records) > 0 {
					out.Exists = true
					break
				}
			}
		}
		sort.Strings(out.Records)
		if !out.Exists {
			rc, _, ok := probeExactWireDnsRcodeGo(addrs, cleanFqdn, 1, timeoutMs)
			if ok && rc == 0 {
				out.Exists = true
			} else if ok && rc == 3 {
				out.Nxdomain = true
			}
		}
	}
	return out
}

func QueryDnsBatchGo(req *DnsBatchQueryReqGo) *DnsBatchQueryReportGo {
	rep := &DnsBatchQueryReportGo{ABI: 1000, Results: []DnsBatchQueryResultGo{}}
	if req == nil || len(req.Queries) == 0 {
		return rep
	}
	if strings.TrimSpace(req.ProxyURL) != "" || getSocketProxyUrlGo() != "" {
		rep.ProxyBlocked = true
		return rep
	}
	timeoutMs := req.TimeoutMs
	if timeoutMs < 400 || timeoutMs > 10000 {
		timeoutMs = 1800
	}
	conc := req.Concurrency
	if conc < 1 {
		conc = 16
	}
	if conc > 32 {
		conc = 32
	}
	items := req.Queries
	if len(items) > 512 {
		items = items[:512]
	}
	addrs := collectBatchDnsAddrsGo(req.Resolvers, req.PrivateOnly)
	var pool []*net.Resolver
	if len(req.Resolvers) > 0 || req.PrivateOnly {
		pool = buildSingleAddrResolversGo(addrs, timeoutMs)
	} else {
		pool = buildResolverPoolGo(nil, timeoutMs)
	}

	results := make([]DnsBatchQueryResultGo, len(items))
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	for idx, qItem := range items {
		wg.Add(1)
		go func(pos int, it DnsBatchQueryItemGo) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			usePool := pool
			if len(req.Resolvers) == 0 && isInternalOrLabDomainGo(it.Target) {
				usePool = []*net.Resolver{net.DefaultResolver}
			}
			results[pos] = runSingleDnsBatchItemGo(it, usePool, addrs, timeoutMs)
		}(idx, qItem)
	}
	wg.Wait()
	rep.Results = results
	return rep
}

func QueryDnsBatchFromBytesGo(raw []byte) (*DnsBatchQueryReportGo, error) {
	var req DnsBatchQueryReqGo
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, err
	}
	return QueryDnsBatchGo(&req), nil
}

func QueryDnsBatchFromFileGo(path string) (*DnsBatchQueryReportGo, error) {
	raw, err := readJsonFileOrStdinGo(path)
	if err != nil {
		return nil, err
	}
	return QueryDnsBatchFromBytesGo(raw)
}
