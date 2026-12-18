// SPECTRE Native Go 64-Port Concurrent Active Socket Protocol Verifier (Part 1: Core + DB/Mail/SSH/LDAP/VNC)
// SPDX-License-Identifier: MIT
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

var (
	socketProxyMu         sync.RWMutex
	socketProxyOverrideMu sync.Mutex
	socketProxyUrlGo      string
)

func getSocketProxyUrlGo() string {
	socketProxyMu.RLock()
	v := socketProxyUrlGo
	socketProxyMu.RUnlock()
	return strings.TrimSpace(v)
}

func setSocketProxyUrlGo(v string) {
	socketProxyMu.Lock()
	socketProxyUrlGo = strings.TrimSpace(v)
	socketProxyMu.Unlock()
}

func enterStandaloneSocketProxyScopeGo(reqPx string) func() {
	socketProxyOverrideMu.Lock()
	prevPx := getSocketProxyUrlGo()
	setSocketProxyUrlGo(reqPx)
	return func() {
		setSocketProxyUrlGo(prevPx)
		socketProxyOverrideMu.Unlock()
	}
}

func joinDispHostPortGo(disp string, port int) string {
	clean := strings.Trim(strings.TrimSpace(disp), "[]")
	return net.JoinHostPort(clean, strconv.Itoa(port))
}

type SocketProbeSpec struct {
	LogicalPort int    `json:"logical_port"`
	ConnectPort int    `json:"connect_port"`
	BannerHint  string `json:"banner_hint,omitempty"`
}

func dedupSocketProbeSpecsGo(specs []SocketProbeSpec) []SocketProbeSpec {
	if len(specs) == 0 {
		return nil
	}
	seen := make(map[[2]int]bool, len(specs))
	out := make([]SocketProbeSpec, 0, len(specs))
	for _, sp := range specs {
		cp := sp.ConnectPort
		if cp <= 0 {
			cp = sp.LogicalPort
		}
		k := [2]int{sp.LogicalPort, cp}
		if sp.LogicalPort <= 0 || sp.LogicalPort > 65535 || cp <= 0 || cp > 65535 || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, SocketProbeSpec{LogicalPort: sp.LogicalPort, ConnectPort: cp, BannerHint: sp.BannerHint})
	}
	return out
}

type SocketProbeResult struct {
	Host              string            `json:"host"`
	Port              int               `json:"port"`
	Service           string            `json:"service"`
	SubService        string            `json:"sub_service,omitempty"`
	ClassifiedService string            `json:"classified_service,omitempty"`
	Transport         string            `json:"transport,omitempty"`
	UseTLS            bool              `json:"use_tls,omitempty"`
	TLSInfo           map[string]string `json:"tls_info,omitempty"`
	Version           string            `json:"version"`
	Banner            string            `json:"banner"`
	HttpStatus        int               `json:"http_status,omitempty"`
	HttpTitle         string            `json:"http_title,omitempty"`
	HttpServer        string            `json:"http_server,omitempty"`
	HttpContentLen    int               `json:"http_content_length,omitempty"`
	HasFinding        bool              `json:"has_finding"`
	Title             string            `json:"title,omitempty"`
	Category          string            `json:"category,omitempty"`
	Severity          string            `json:"severity,omitempty"`
	CVSS              float64           `json:"cvss,omitempty"`
	Vector            string            `json:"vector,omitempty"`
	CWE               string            `json:"cwe,omitempty"`
	OWASP             string            `json:"owasp,omitempty"`
	Asset             string            `json:"asset,omitempty"`
	Evidence          string            `json:"evidence,omitempty"`
	Description       string            `json:"description,omitempty"`
	Remediation       string            `json:"remediation,omitempty"`
	Confidence        int               `json:"confidence,omitempty"`
}

var SupportedSocketPorts = []int{
	21, 22, 25, 88, 102, 104, 110, 135, 139, 143, 179, 389, 445, 465, 502, 515, 523, 554, 587, 631, 636, 873,
	902, 990, 993, 995, 1022, 1080, 1099, 1433, 1521, 1883, 1911, 2049, 2181, 2375, 2376,
	2379, 2380, 2404, 2575, 3200, 3268, 3269, 3299, 3306, 3389, 4100, 4222, 4369, 4840, 4911, 5000, 5005, 5060, 5432,
	5671, 5672, 5900, 5984, 5985, 5986, 5989, 6160, 6333, 6379, 6380, 6443, 7001, 7233,
	7687, 8000, 8001, 8006, 8009, 8081, 8086, 8089, 8123, 8200, 8291, 8500, 8883, 9000, 9042, 9090,
	9092, 9093, 9100, 9200, 9443, 9600, 9999, 10050, 10250, 10255, 11112, 11211, 11434,
	15671, 15672, 16992, 19530, 20000, 26257, 27017, 44818, 50051, 50070, 61616,
}

var SupportedUdpPorts = []int{
	53, 69, 88, 123, 161, 500, 623, 1812, 1900, 3702, 5353, 5683, 9600, 11211, 47808,
}

func stripBracketsAndZoneGo(raw string) string {
	t := strings.TrimSpace(raw)
	if t == "" {
		return ""
	}
	if strings.Contains(t, ":") && parseNormalizedIPGo(t) == nil {
		if hOnly, _, err := net.SplitHostPort(t); err == nil {
			t = hOnly
		}
	}
	s := strings.Trim(strings.TrimSpace(t), "[]")
	if idx := strings.IndexByte(s, '%'); idx >= 0 {
		s = s[:idx]
	}
	return strings.TrimRight(strings.TrimSpace(s), ".")
}

func resolveTlsServerNameForProbeGo(host string, dispHost string) string {
	d := stripBracketsAndZoneGo(dispHost)
	if d != "" && parseNormalizedIPGo(d) == nil {
		return d
	}
	h := stripBracketsAndZoneGo(host)
	if h != "" && parseNormalizedIPGo(h) == nil {
		return h
	}
	return ""
}

func parseValidatedProxyUrlGo(rawProxy string) (*url.URL, string, string, bool) {
	pRaw := strings.TrimSpace(rawProxy)
	if pRaw == "" {
		return nil, "", "", false
	}
	pu, err := url.Parse(pRaw)
	if err != nil || pu == nil || pu.Host == "" {
		return nil, "", "", false
	}
	sch := strings.ToLower(strings.TrimSpace(pu.Scheme))
	if sch != "http" && sch != "https" && sch != "socks5" && sch != "socks5h" {
		return nil, "", "", false
	}
	hostOnly := strings.Trim(strings.TrimSpace(pu.Hostname()), "[]")
	if hostOnly == "" || isCloudMetadataAddrGo(hostOnly) {
		return nil, "", "", false
	}
	defPort := "1080"
	if sch == "https" {
		defPort = "443"
	} else if sch == "http" {
		defPort = "80"
	}
	portStr := pu.Port()
	if portStr != "" {
		pn, pErr := strconv.Atoi(portStr)
		if pErr != nil || pn < 1 || pn > 65535 {
			return nil, "", "", false
		}
		defPort = strconv.Itoa(pn)
	} else if strings.HasSuffix(strings.TrimSpace(pu.Host), ":") {
		return nil, "", "", false
	}
	return pu, sch, net.JoinHostPort(hostOnly, defPort), true
}

func configureTransportProxyFailClosedGo(tr *http.Transport, rawProxy string) {
	pRaw := strings.TrimSpace(rawProxy)
	if pRaw == "" {
		pRaw = getSocketProxyUrlGo()
	}
	if pRaw == "" {
		return
	}
	pu, _, _, ok := parseValidatedProxyUrlGo(pRaw)
	if !ok {
		tr.Proxy = func(_ *http.Request) (*url.URL, error) {
			return nil, errors.New("invalid proxy_url (fail-closed)")
		}
		return
	}
	tr.Proxy = http.ProxyURL(pu)
}

func dialRawOrProxyTcpGo(addr string, dur time.Duration) (net.Conn, error) {
	return dialExplicitOrGlobalProxyTcpGo(addr, "", dur)
}

func dialExplicitOrGlobalProxyTcpGo(addr string, proxyOverride string, dur time.Duration) (net.Conn, error) {
	if strings.ContainsAny(addr, " \t\r\n") {
		return nil, errors.New("invalid target address")
	}
	if tHostChk, _, sErr := net.SplitHostPort(addr); sErr == nil {
		cleanChk := strings.Trim(strings.TrimSpace(tHostChk), "[]")
		if isCloudMetadataAddrGo(cleanChk) {
			return nil, errors.New("cloud metadata target blocked")
		}
		if litIP := net.ParseIP(cleanChk); litIP != nil && isSpecialNonRoutableIPGo(litIP) {
			return nil, errors.New("non-routable target blocked")
		}
	}
	pRaw := strings.TrimSpace(proxyOverride)
	if pRaw == "" {
		pRaw = getSocketProxyUrlGo()
	}
	if pRaw == "" {
		if tHost, tPort, sErr := net.SplitHostPort(addr); sErr == nil {
			cleanTH := strings.Trim(strings.TrimSpace(tHost), "[]")
			if net.ParseIP(cleanTH) == nil {
				rCtx, cancel := context.WithTimeout(context.Background(), dur)
				ips, lErr := net.DefaultResolver.LookupIPAddr(rCtx, cleanTH)
				cancel()
				if lErr != nil || len(ips) == 0 {
					return nil, errors.New("dns resolution failed")
				}
				var safeIP string
				for _, ipa := range ips {
					if ipa.IP == nil || isSpecialNonRoutableIPGo(ipa.IP) || isCloudMetadataAddrGo(ipa.IP.String()) {
						return nil, errors.New("cloud metadata or link-local dns-rebinding blocked")
					}
					if safeIP == "" {
						safeIP = ipa.IP.String()
					}
				}
				addr = net.JoinHostPort(safeIP, tPort)
			}
		}
		d := net.Dialer{Timeout: dur}
		return d.Dial("tcp", addr)
	}
	pu, sch, pHost, ok := parseValidatedProxyUrlGo(pRaw)
	if !ok {
		return nil, errors.New("invalid socket proxy url")
	}
	if (sch == "socks5" || sch == "socks5h") && pu.User != nil {
		uChk := pu.User.Username()
		pChk, _ := pu.User.Password()
		if len(uChk) > 255 || len(pChk) > 255 {
			return nil, errors.New("socks5 credentials exceed 255 bytes")
		}
	}
	rawConn, err := (&net.Dialer{Timeout: dur}).Dial("tcp", pHost)
	if err != nil {
		return nil, err
	}
	_ = rawConn.SetDeadline(time.Now().Add(dur))

	if sch == "socks5" || sch == "socks5h" {
		tHost, tPortS, sErr := net.SplitHostPort(addr)
		tPort, pErr := strconv.Atoi(tPortS)
		if sErr != nil || pErr != nil || tPort <= 0 || tPort > 65535 {
			_ = rawConn.Close()
			return nil, errors.New("invalid target addr for socks5")
		}
		var uName, uPass string
		if pu.User != nil {
			uName = pu.User.Username()
			uPass, _ = pu.User.Password()
		}
		if len(uName) > 255 || len(uPass) > 255 {
			_ = rawConn.Close()
			return nil, errors.New("socks5 credentials exceed 255 bytes")
		}
		greet := []byte{0x05, 0x01, 0x00}
		if uName != "" {
			greet = []byte{0x05, 0x02, 0x00, 0x02}
		}
		if _, wErr := rawConn.Write(greet); wErr != nil {
			_ = rawConn.Close()
			return nil, wErr
		}
		mRep := make([]byte, 2)
		if _, rErr := io.ReadFull(rawConn, mRep); rErr != nil || mRep[0] != 0x05 {
			_ = rawConn.Close()
			return nil, errors.New("socks5 greeting failed")
		}
		if mRep[1] == 0x02 {
			authPkt := make([]byte, 0, 3+len(uName)+len(uPass))
			authPkt = append(authPkt, 0x01, byte(len(uName)))
			authPkt = append(authPkt, []byte(uName)...)
			authPkt = append(authPkt, byte(len(uPass)))
			authPkt = append(authPkt, []byte(uPass)...)
			_, _ = rawConn.Write(authPkt)
			aRep := make([]byte, 2)
			if _, aErr := io.ReadFull(rawConn, aRep); aErr != nil || aRep[1] != 0x00 {
				_ = rawConn.Close()
				return nil, errors.New("socks5 auth rejected")
			}
		} else if mRep[1] != 0x00 {
			_ = rawConn.Close()
			return nil, errors.New("socks5 unsupported auth method")
		}
		req := []byte{0x05, 0x01, 0x00}
		cleanH := strings.Trim(tHost, "[]")
		if ip4 := net.ParseIP(cleanH).To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else if ip6 := net.ParseIP(cleanH); ip6 != nil {
			req = append(req, 0x04)
			req = append(req, ip6.To16()...)
		} else {
			if len(cleanH) > 255 {
				_ = rawConn.Close()
				return nil, errors.New("hostname too long for socks5")
			}
			req = append(req, 0x03, byte(len(cleanH)))
			req = append(req, []byte(cleanH)...)
		}
		pBytes := make([]byte, 2)
		binary.BigEndian.PutUint16(pBytes, uint16(tPort))
		req = append(req, pBytes...)
		if _, cErr := rawConn.Write(req); cErr != nil {
			_ = rawConn.Close()
			return nil, cErr
		}
		rHdr := make([]byte, 4)
		if _, hErr := io.ReadFull(rawConn, rHdr); hErr != nil || rHdr[0] != 0x05 || rHdr[1] != 0x00 {
			_ = rawConn.Close()
			return nil, errors.New("socks5 connect failed")
		}
		var drain int
		switch rHdr[3] {
		case 0x01:
			drain = 6
		case 0x04:
			drain = 18
		case 0x03:
			lnB := make([]byte, 1)
			if _, lErr := io.ReadFull(rawConn, lnB); lErr != nil {
				_ = rawConn.Close()
				return nil, lErr
			}
			drain = int(lnB[0]) + 2
		default:
			_ = rawConn.Close()
			return nil, errors.New("socks5 unknown atyp")
		}
		if drain > 0 {
			if _, dErr := io.ReadFull(rawConn, make([]byte, drain)); dErr != nil {
				_ = rawConn.Close()
				return nil, dErr
			}
		}
		_ = rawConn.SetDeadline(time.Time{})
		return rawConn, nil
	}

	if sch == "http" || sch == "https" {
		pConn := rawConn
		if sch == "https" {
			pxHost := strings.Trim(pu.Hostname(), "[]")
			tlsCfg := &tls.Config{
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: isLoopbackHostOrIPGo(pxHost),
			}
			if pxHost != "" && net.ParseIP(pxHost) == nil {
				tlsCfg.ServerName = pxHost
			}
			tlsP := tls.Client(rawConn, tlsCfg)
			if tErr := tlsP.Handshake(); tErr != nil {
				_ = rawConn.Close()
				return nil, tErr
			}
			pConn = tlsP
		}
		var b strings.Builder
		b.WriteString("CONNECT " + addr + " HTTP/1.1\r\nHost: " + addr + "\r\n")
		if pu.User != nil {
			pw, _ := pu.User.Password()
			cred := base64.StdEncoding.EncodeToString([]byte(pu.User.Username() + ":" + pw))
			b.WriteString("Proxy-Authorization: Basic " + cred + "\r\n")
		}
		b.WriteString("\r\n")
		if _, wErr := pConn.Write([]byte(b.String())); wErr != nil {
			_ = pConn.Close()
			return nil, wErr
		}
		var hdrBuf []byte
		one := make([]byte, 1)
		for len(hdrBuf) < 4096 {
			if _, rErr := pConn.Read(one); rErr != nil {
				_ = pConn.Close()
				return nil, rErr
			}
			hdrBuf = append(hdrBuf, one[0])
			if bytes.HasSuffix(hdrBuf, []byte("\r\n\r\n")) {
				break
			}
		}
		if !bytes.HasSuffix(hdrBuf, []byte("\r\n\r\n")) {
			_ = pConn.Close()
			return nil, errors.New("http connect proxy header too large")
		}
		hdrStr := string(hdrBuf)
		is200 := strings.HasPrefix(hdrStr, "HTTP/1.1 200 ") ||
			strings.HasPrefix(hdrStr, "HTTP/1.1 200\r\n") ||
			strings.HasPrefix(hdrStr, "HTTP/1.0 200 ") ||
			strings.HasPrefix(hdrStr, "HTTP/1.0 200\r\n")
		if !is200 {
			_ = pConn.Close()
			return nil, errors.New("http connect proxy rejected")
		}
		_ = pConn.SetDeadline(time.Time{})
		return pConn, nil
	}

	_ = rawConn.Close()
	return nil, errors.New("unsupported socket proxy scheme")
}

func dialSocketTargetGo(host string, dispHost string, port int, timeoutMs int, useTLS bool) (net.Conn, error) {
	if isCloudMetadataAddrGo(host) || isCloudMetadataAddrGo(dispHost) {
		return nil, errors.New("cloud metadata target blocked")
	}
	dur := time.Duration(timeoutMs) * time.Millisecond
	cleanHost := strings.Trim(strings.TrimSpace(host), "[]")
	addr := net.JoinHostPort(cleanHost, strconv.Itoa(port))
	rawConn, err := dialRawOrProxyTcpGo(addr, dur)
	if err != nil {
		return nil, err
	}
	_ = rawConn.SetDeadline(time.Now().Add(dur))
	if useTLS {
		cfg := &tls.Config{InsecureSkipVerify: true, ServerName: resolveTlsServerNameForProbeGo(host, dispHost)}
		tlsConn := tls.Client(rawConn, cfg)
		if hErr := tlsConn.Handshake(); hErr != nil {
			_ = rawConn.Close()
			return nil, hErr
		}
		_ = tlsConn.SetDeadline(time.Now().Add(dur))
		return tlsConn, nil
	}
	return rawConn, nil
}

func dialSocketSniGo(host string, dispHost string, port int, timeoutMs int, useTLS bool) (net.Conn, error) {
	return dialSocketTargetGo(host, dispHost, port, timeoutMs, useTLS)
}

func dialSocketGo(host string, port int, timeoutMs int, useTLS bool) (net.Conn, error) {
	return dialSocketSniGo(host, host, port, timeoutMs, useTLS)
}

func tcpExchangeMultiSniGo(host string, dispHost string, port int, payloads [][]byte, timeoutMs int, readInit bool, useTLS bool) ([]byte, error) {
	conn, err := dialSocketSniGo(host, dispHost, port, timeoutMs, useTLS)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	var chunks [][]byte
	if readInit {
		ibuf := make([]byte, 2048)
		if n, _ := conn.Read(ibuf); n > 0 {
			chunks = append(chunks, append([]byte(nil), ibuf[:n]...))
		}
	}
	for _, pl := range payloads {
		if len(pl) > 0 {
			_, _ = conn.Write(pl)
		}
		rbuf := make([]byte, 4096)
		n, rerr := conn.Read(rbuf)
		if n > 0 {
			chunks = append(chunks, append([]byte(nil), rbuf[:n]...))
		}
		if rerr != nil {
			break
		}
	}
	if len(chunks) == 0 {
		return nil, io.EOF
	}
	return bytes.Join(chunks, []byte("\n")), nil
}

func tcpExchangeMultiGo(host string, port int, payloads [][]byte, timeoutMs int, readInit bool, useTLS bool) ([]byte, error) {
	return tcpExchangeMultiSniGo(host, host, port, payloads, timeoutMs, readInit, useTLS)
}

func normalizeHttpHostHeaderGo(sni string, scheme string, port int) string {
	if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
		return sni
	}
	return net.JoinHostPort(sni, strconv.Itoa(port))
}

func httpSocketProbeWithHdrSniGo(
	scheme string,
	host string,
	dispHost string,
	port int,
	method string,
	path string,
	extraHdrs map[string]string,
	timeoutMs int,
) (int, http.Header, string, error) {
	dur := time.Duration(timeoutMs) * time.Millisecond
	sni := resolveTlsServerNameForProbeGo(host, dispHost)
	tr := &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, ServerName: sni},
		DisableKeepAlives: true,
		DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
			return dialRawOrProxyTcpGo(addr, dur)
		},
	}
	defer tr.CloseIdleConnections()
	cli := &http.Client{
		Transport: tr,
		Timeout:   dur,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	cleanHost := strings.Trim(strings.TrimSpace(host), "[]")
	hostPort := net.JoinHostPort(cleanHost, strconv.Itoa(port))
	if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
		if strings.Contains(cleanHost, ":") {
			hostPort = "[" + cleanHost + "]"
		} else {
			hostPort = cleanHost
		}
	}
	urlStr := fmt.Sprintf("%s://%s%s", scheme, hostPort, path)
	req, err := http.NewRequest(method, urlStr, nil)
	if err != nil {
		return 0, nil, "", err
	}
	if sni != "" && !strings.EqualFold(sni, cleanHost) {
		req.Host = normalizeHttpHostHeaderGo(sni, scheme, port)
	}
	req.Header.Set("User-Agent", "SPECTRE-Audit/0.1.0")
	for hk, hv := range extraHdrs {
		if hk != "" && hv != "" {
			if strings.EqualFold(hk, "Host") {
				req.Host = hv
			} else {
				req.Header.Set(hk, hv)
			}
		}
	}
	resp, err := cli.Do(req)
	if err != nil {
		return 0, nil, "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 49152))
	return resp.StatusCode, resp.Header, string(raw), nil
}

func httpSocketProbeSniGo(scheme string, host string, dispHost string, port int, method string, path string, timeoutMs int) (int, http.Header, string, error) {
	return httpSocketProbeWithHdrSniGo(scheme, host, dispHost, port, method, path, nil, timeoutMs)
}

func parseSSHKexInitGo(raw []byte) []string {
	_, found, _ := parseSSHKexInitDetailGo(raw)
	return found
}



var (
	reRedisVer = regexp.MustCompile(`redis_version:([0-9]+\.[0-9]+\.[0-9]+)`)
	reMemcVer  = regexp.MustCompile(`STAT version\s+([0-9]+\.[0-9]+\.[0-9]+)`)
	reFtp230   = regexp.MustCompile(`(?m)^230[\s\-]`)
)

func truncStrGo(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxLen {
		return s
	}
	cut := s[:maxLen]
	for len(cut) > 0 && !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return strings.TrimSpace(cut)
}

func makeFindingGo(host string, port int, svc, ver, banner, title, cat, sev string, cvss float64, vec, cwe, owasp, asset, ev, desc, rem string, conf int) *SocketProbeResult {
	return &SocketProbeResult{
		Host: host, Port: port, Service: svc, Version: ver, Banner: banner,
		HasFinding: true, Title: title, Category: cat, Severity: sev, CVSS: cvss,
		Vector: vec, CWE: cwe, OWASP: owasp, Asset: asset, Evidence: ev,
		Description: desc, Remediation: rem, Confidence: conf,
	}
}

func verifyRedisSocketGo(host string, disp string, port int, cp int, tms int, useTLS bool) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	raw, err := tcpExchangeMultiSniGo(host, disp, cp, [][]byte{[]byte("PING\r\n"), []byte("INFO server\r\n")}, tms, false, useTLS)
	if err != nil {
		return nil
	}
	if bytes.Contains(raw, []byte("+PONG")) || bytes.Contains(raw, []byte("redis_version:")) {
		ver := "Redis"
		if m := reRedisVer.FindStringSubmatch(string(raw)); len(m) > 1 {
			ver = "Redis " + m[1]
		}
		ev := "Direct PING/INFO succeeded (" + ver + ")"
		if useTLS {
			ev = "TLS PING/INFO succeeded (" + ver + ")"
		}
		res := makeFindingGo(disp, port, "redis", ver, truncStrGo(string(raw), 200),
			fmt.Sprintf("[CONFIRMED] Unauthenticated Backend Data Store Access (Redis on %s)", ap),
			"Database / Cache Exposure", "Critical", 9.4, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
			"CWE-306", "A05:2021 - Security Misconfiguration", ap, ev,
			"Redis xizmati parolsiz tashqi tarmoqdan buyruqlarni qabul qilmoqda.",
			"redis.conf ichida `bind 127.0.0.1` va kuchli `requirepass` / ACL o'rnating.", 99)
		res.UseTLS = useTLS
		return res
	}
	if bytes.HasPrefix(raw, []byte("-NOAUTH")) || bytes.Contains(raw, []byte("-ERR operation not permitted")) {
		return &SocketProbeResult{Host: disp, Port: port, Service: "redis", Version: "Redis (Auth Required)", Banner: truncStrGo(string(raw), 120), UseTLS: useTLS}
	}
	return nil
}

func verifyMemcachedSocketGo(host string, disp string, port int, cp int, tms int, useTLS bool) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	raw, err := tcpExchangeMultiSniGo(host, disp, cp, [][]byte{[]byte("stats\r\n"), []byte("quit\r\n")}, tms, false, useTLS)
	if err == nil && (bytes.Contains(raw, []byte("STAT pid")) || bytes.Contains(raw, []byte("STAT version"))) {
		ver := "Memcached"
		if m := reMemcVer.FindStringSubmatch(string(raw)); len(m) > 1 {
			ver = "Memcached " + m[1]
		}
		res := makeFindingGo(disp, port, "memcached", ver, truncStrGo(string(raw), 200),
			fmt.Sprintf("[CONFIRMED] Unauthenticated Backend Data Store Access (Memcached on %s)", ap),
			"Database / Cache Exposure", "High", 8.6, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
			"CWE-306", "A05:2021 - Security Misconfiguration", ap, "Direct TCP stats succeeded ("+ver+")",
			"Memcached kesh serveri autentifikatsiyasiz tashqi tarmoqqa ochiq qoldirilgan.",
			"Memcached xizmatini `-l 127.0.0.1` ga bog'lang va SASL autentifikatsiyasini yoqing.", 99)
		res.UseTLS = useTLS
		return res
	}
	return nil
}

func verifySshSocketGo(host string, disp string, port int, cp int, tms int) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	conn, err := dialSocketTargetGo(host, disp, cp, tms, false)
	if err != nil {
		return nil
	}
	var buf bytes.Buffer
	tmp := make([]byte, 4096)
	if n, _ := conn.Read(tmp); n > 0 {
		buf.Write(tmp[:n])
	}
	_, _ = conn.Write([]byte("SSH-2.0-SPECTRE_Audit_12.0\r\n"))
	for i := 0; i < 3; i++ {
		if parsedOk, _, _ := parseSSHKexInitDetailGo(buf.Bytes()); parsedOk {
			break
		}
		n, rerr := conn.Read(tmp)
		if n > 0 {
			buf.Write(tmp[:n])
			if parsedOk, _, _ := parseSSHKexInitDetailGo(buf.Bytes()); parsedOk {
				break
			}
		}
		if rerr != nil {
			break
		}
	}
	_ = conn.Close()
	if buf.Len() == 0 || !bytes.HasPrefix(bytes.TrimSpace(buf.Bytes()), []byte("SSH-")) {
		return nil
	}
	bn := truncStrGo(strings.Split(buf.String(), "\n")[0], 90)
	if _, weak, strictRisk := parseSSHKexInitDetailGo(buf.Bytes()); len(weak) > 0 {
		title := fmt.Sprintf("[CONFIRMED] Weak / Legacy SSH Protocol or Algorithm (%s)", ap)
		desc := "SSH serveri RFC 4253 KEXINIT almashinuvida eskirgan SHA-1/CBC/RC4/MD5 algoritmlarini taklif qilmoqda."
		rem := "sshd_config ichida faqat Curve25519/ECDH KEX va ChaCha20-Poly1305 / AES-GCM shifrlarini qoldiring."
		if strictRisk {
			title = fmt.Sprintf("[CONFIRMED] Weak / Legacy SSH Cryptographic Posture or Missing Strict-KEX CVE-2023-48795 (%s)", ap)
			desc = "SSH serveri ChaCha20-Poly1305 yoki CBC+ETM shifrlarini `kex-strict-s-v00@openssh.com` himoyasisiz (CVE-2023-48795 prefix-truncation holati) yoki zaif KEX/MAC bilan taklif qilmoqda."
			rem = "OpenSSH 9.6+ (`kex-strict-s-v00@openssh.com`) versiyasiga yangilang yoki `sshd_config` da `chacha20-poly1305@openssh.com` va `*-cbc` shifrlarini o'chiring."
		}
		return makeFindingGo(disp, port, "ssh", bn, bn, title,
			"Cryptographic Failure", "Medium", 5.9, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N",
			"CWE-327", "A02:2021 - Cryptographic Failures", ap, "Weak KEXINIT: "+strings.Join(weak, ", "),
			desc, rem, 95)
	}
	return &SocketProbeResult{Host: disp, Port: port, Service: "ssh", Version: bn, Banner: bn}
}

func probeDbMailSshLdapGo(host string, disp string, port int, cp int, tms int) *SocketProbeResult {
	switch port {
	case 6379, 6380:
		return verifyRedisSocketGo(host, disp, port, cp, tms, port == 6380)
	case 11211:
		return verifyMemcachedSocketGo(host, disp, port, cp, tms, false)
	case 22, 1022:
		return verifySshSocketGo(host, disp, port, cp, tms)
	}
	return probeMailLdapSqlGo(host, disp, port, cp, tms)
}
