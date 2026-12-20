// DEADHAND Clean-Room 2-Phase Port-Agnostic Dynamic Protocol & TLS Demultiplexer (ABI=1000)
// SPDX-License-Identifier: MIT
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type ClassifiedPortServiceGo struct {
	Port           int               `json:"port"`
	Transport      string            `json:"transport"`
	UseTLS         bool              `json:"use_tls"`
	Protocol       string            `json:"protocol"`
	SubService     string            `json:"sub_service,omitempty"`
	Version        string            `json:"version,omitempty"`
	Banner         string            `json:"banner,omitempty"`
	TLSInfo        map[string]string `json:"tls_info,omitempty"`
	HttpStatus     int               `json:"http_status,omitempty"`
	HttpTitle      string            `json:"http_title,omitempty"`
	HttpServer     string            `json:"http_server,omitempty"`
	HttpContentLen int               `json:"http_content_length,omitempty"`
	DetectedCPEs   []string          `json:"detected_cpes,omitempty"`
	QoD            int               `json:"qod"`
}

type SocketDemuxBatchReqGo struct {
	Host        string            `json:"host"`
	DispHost    string            `json:"disp_host,omitempty"`
	Ports       []SocketProbeSpec `json:"ports"`
	TimeoutMs   int               `json:"timeout_ms,omitempty"`
	ProxyURL    string            `json:"proxy_url,omitempty"`
	OutOfScope  []string          `json:"out_of_scope,omitempty"`
	IntelDBPath string            `json:"intel_db_path,omitempty"`
	HostKB      map[string]string `json:"host_kb,omitempty"`
}

type SocketDemuxBatchReportGo struct {
	ABI                int                         `json:"abi"`
	ClassifiedServices []ClassifiedPortServiceGo   `json:"classified_services"`
	Results            []SocketProbeResult         `json:"results"`
	DetectedCPEs       []DetectedCpeProductGo      `json:"detected_cpes,omitempty"`
	CpeAdvisories      []CpeServiceVulnerabilityGo `json:"cpe_advisories,omitempty"`
	SuppressedByLSC    int                         `json:"suppressed_by_lsc_count,omitempty"`
}

var (
	reDemuxSshBanner  = regexp.MustCompile(`^SSH-\d\.\d-[^\r\n]*`)
	reDemuxSmtpBanner = regexp.MustCompile(`(?i)^220[\s\-].*(?:SMTP|ESMTP|Postfix|Exim|Sendmail|Haraka|Mail)`)
	reDemuxFtpBanner  = regexp.MustCompile(`^220[\s\-]`)
	reDemuxVncBanner  = regexp.MustCompile(`^RFB \d{3}\.\d{3}`)
	reDemuxNatsBanner = regexp.MustCompile(`^INFO\s*\{.*"server_id"\s*:`)
	reDemuxPop3Banner = regexp.MustCompile(`^\+OK(?:\s|\r|\n|$)`)
	reDemuxImapBanner = regexp.MustCompile(`(?i)^\*\s+OK\b.*IMAP`)
	reDemuxRsyncd     = regexp.MustCompile(`^@RSYNCD:\s*[0-9.]+`)
)

func isCanonicalSupportedSocketPortGo(port int) bool {
	for _, p := range SupportedSocketPorts {
		if p == port {
			return true
		}
	}
	return false
}

func isNetTimeoutErrGo(err error) bool {
	if err == nil {
		return false
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func tlsVersionNameGo(ver uint16) string {
	switch ver {
	case tls.VersionTLS13:
		return "TLSv1.3"
	case tls.VersionTLS12:
		return "TLSv1.2"
	case tls.VersionTLS11:
		return "TLSv1.1"
	case tls.VersionTLS10:
		return "TLSv1.0"
	default:
		return "TLS"
	}
}

func extractTlsConnMetadataGo(st tls.ConnectionState) map[string]string {
	meta := map[string]string{
		"tls_version":  tlsVersionNameGo(st.Version),
		"cipher_suite": tls.CipherSuiteName(st.CipherSuite),
	}
	if st.NegotiatedProtocol != "" {
		meta["alpn"] = st.NegotiatedProtocol
	}
	if len(st.PeerCertificates) > 0 {
		leaf := st.PeerCertificates[0]
		if leaf.Subject.CommonName != "" {
			meta["subject_cn"] = truncStrGo(leaf.Subject.CommonName, 96)
		}
		if leaf.Issuer.CommonName != "" {
			meta["issuer_cn"] = truncStrGo(leaf.Issuer.CommonName, 96)
		}
		meta["not_after"] = leaf.NotAfter.UTC().Format(time.RFC3339)
		if len(leaf.DNSNames) > 0 {
			lim := minIntGo(len(leaf.DNSNames), 12)
			meta["sans"] = strings.Join(leaf.DNSNames[:lim], ",")
		}
	}
	return meta
}

func formatTlsSummaryBannerGo(meta map[string]string) string {
	if len(meta) == 0 {
		return "TLS Service"
	}
	var parts []string
	if v := meta["tls_version"]; v != "" {
		parts = append(parts, v)
	}
	if cn := meta["subject_cn"]; cn != "" {
		parts = append(parts, "CN="+cn)
	}
	if alpn := meta["alpn"]; alpn != "" {
		parts = append(parts, "ALPN="+alpn)
	}
	return strings.Join(parts, " ")
}

func classifyGreetingBytesGo(raw []byte, port int) *ClassifiedPortServiceGo {
	if len(raw) == 0 {
		return nil
	}
	if len(raw) >= 6 && raw[4] == 0x0a {
		endV := bytes.IndexByte(raw[5:], 0)
		if endV >= 3 && endV <= 64 {
			vs := strings.TrimSpace(string(raw[5 : 5+endV]))
			if len(vs) >= 3 && vs[0] >= '3' && vs[0] <= '9' {
				lbl := "MySQL " + vs
				if strings.Contains(strings.ToLower(vs), "mariadb") {
					lbl = "MariaDB " + vs
				}
				return &ClassifiedPortServiceGo{
					Port: port, Transport: "tcp", Protocol: "mysql",
					Version: lbl, Banner: lbl, QoD: 95,
				}
			}
		}
	}
	if bytes.Contains(raw, []byte("ActiveMQ")) {
		av := "Apache ActiveMQ"
		if m := reAmqVer.FindSubmatch(raw); len(m) > 1 {
			av = "Apache ActiveMQ " + string(m[1])
		}
		return &ClassifiedPortServiceGo{
			Port: port, Transport: "tcp", Protocol: "activemq",
			Version: av, Banner: av, QoD: 95,
		}
	}

	txt := strings.TrimLeft(string(raw), "\x00\r\n ")
	firstLine := truncStrGo(strings.Split(txt, "\n")[0], 120)
	if reDemuxSshBanner.MatchString(firstLine) {
		return &ClassifiedPortServiceGo{
			Port: port, Transport: "tcp", Protocol: "ssh",
			Version: firstLine, Banner: firstLine, QoD: 98,
		}
	}
	if reDemuxSmtpBanner.MatchString(firstLine) {
		ver := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(firstLine, "220-"), "220"))
		return &ClassifiedPortServiceGo{
			Port: port, Transport: "tcp", Protocol: "smtp",
			Version: ver, Banner: firstLine, QoD: 95,
		}
	}
	if reDemuxFtpBanner.MatchString(firstLine) {
		if strings.Contains(strings.ToLower(firstLine), "vmware authentication daemon") {
			ver := strings.TrimSpace(strings.TrimPrefix(firstLine, "220"))
			return &ClassifiedPortServiceGo{
				Port: port, Transport: "tcp", Protocol: "vmware-authd",
				Version: ver, Banner: firstLine, QoD: 98,
			}
		}
		ver := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(firstLine, "220-"), "220"))
		if port == 25 || port == 465 || port == 587 || port == 2525 {
			return &ClassifiedPortServiceGo{
				Port: port, Transport: "tcp", Protocol: "smtp",
				Version: ver, Banner: firstLine, QoD: 90,
			}
		}
		return &ClassifiedPortServiceGo{
			Port: port, Transport: "tcp", Protocol: "ftp",
			Version: ver, Banner: firstLine, QoD: 92,
		}
	}
	if reDemuxVncBanner.MatchString(firstLine) {
		return &ClassifiedPortServiceGo{
			Port: port, Transport: "tcp", Protocol: "vnc",
			Version: firstLine, Banner: firstLine, QoD: 96,
		}
	}
	if reDemuxNatsBanner.MatchString(firstLine) {
		return &ClassifiedPortServiceGo{
			Port: port, Transport: "tcp", Protocol: "nats",
			Version: "nats-server", Banner: firstLine, QoD: 96,
		}
	}
	if reDemuxPop3Banner.MatchString(firstLine) {
		return &ClassifiedPortServiceGo{
			Port: port, Transport: "tcp", Protocol: "pop3",
			Version: "POP3", Banner: firstLine, QoD: 92,
		}
	}
	if reDemuxImapBanner.MatchString(firstLine) {
		return &ClassifiedPortServiceGo{
			Port: port, Transport: "tcp", Protocol: "imap",
			Version: "IMAP4", Banner: firstLine, QoD: 94,
		}
	}
	if reDemuxRsyncd.MatchString(firstLine) {
		return &ClassifiedPortServiceGo{
			Port: port, Transport: "tcp", Protocol: "rsync",
			Version: firstLine, Banner: firstLine, QoD: 96,
		}
	}
	low := strings.ToLower(firstLine)
	if strings.Contains(low, "mysql_native_password") || strings.Contains(low, "caching_sha2_password") || strings.Contains(low, "mariadb") {
		return &ClassifiedPortServiceGo{
			Port: port, Transport: "tcp", Protocol: "mysql",
			Version: "MySQL", Banner: firstLine, QoD: 90,
		}
	}
	return nil
}

func httpDemuxProbeGo(
	scheme string,
	host string,
	dispHost string,
	port int,
	path string,
	timeoutMs int,
	forceH2 bool,
) (int, http.Header, string, error) {
	if isCloudMetadataAddrGo(host) || isCloudMetadataAddrGo(dispHost) {
		return 0, nil, "", errors.New("cloud metadata target blocked")
	}
	dur := time.Duration(timeoutMs) * time.Millisecond
	sni := resolveTlsServerNameForProbeGo(host, dispHost)
	tlsCfg := &tls.Config{InsecureSkipVerify: true, ServerName: sni}
	if forceH2 {
		tlsCfg.NextProtos = []string{"h2", "http/1.1"}
	}
	tr := &http.Transport{
		TLSClientConfig:   tlsCfg,
		DisableKeepAlives: true,
		ForceAttemptHTTP2: forceH2,
		DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
			return dialRawOrProxyTcpGo(addr, dur)
		},
	}
	defer tr.CloseIdleConnections()
	cli := &http.Client{
		Transport: tr,
		Timeout:   dur,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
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
	req, err := http.NewRequest("GET", fmt.Sprintf("%s://%s%s", scheme, hostPort, path), nil)
	if err != nil {
		return 0, nil, "", err
	}
	if sni != "" && !strings.EqualFold(sni, cleanHost) {
		req.Host = normalizeHttpHostHeaderGo(sni, scheme, port)
	}
	req.Header.Set("User-Agent", "DEADHAND-Audit/0.1.0")
	req.Header.Set("Connection", "close")
	resp, err := cli.Do(req)
	if err != nil {
		return 0, nil, "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 49152))
	return resp.StatusCode, resp.Header, string(raw), nil
}

func probeAndClassifyHttpServiceGo(
	host string,
	dispHost string,
	logicalPort int,
	connectPort int,
	timeoutMs int,
	useTLS bool,
	alpn string,
	tlsInfo map[string]string,
) *ClassifiedPortServiceGo {
	sch := "http"
	tp := "tcp"
	if useTLS {
		sch = "https"
		tp = "tls"
	}
	code, hdr, body, err := httpDemuxProbeGo(sch, host, dispHost, connectPort, "/", timeoutMs, alpn == "h2")
	if err != nil || code <= 0 {
		return nil
	}
	ctLow := strings.ToLower(hdr.Get("Content-Type"))
	srv := strings.TrimSpace(hdr.Get("Server"))
	srvLow := strings.ToLower(srv)
	title := extractHtmlTitleReconGo([]byte(body))
	titleLow := strings.ToLower(title)

	if strings.HasPrefix(ctLow, "application/grpc") {
		return &ClassifiedPortServiceGo{
			Port: logicalPort, Transport: tp, UseTLS: useTLS, Protocol: "grpc",
			Version: "gRPC HTTP/2", Banner: fmt.Sprintf("gRPC HTTP %d", code),
			TLSInfo: tlsInfo, HttpStatus: code, HttpServer: srv, QoD: 95,
		}
	}

	subSvc := ""
	ver := srv
	switch {
	case code == 200 && strings.Contains(body, `"cluster_name"`) && strings.Contains(body, `"version"`):
		subSvc = "elasticsearch"
	case code == 200 && strings.Contains(body, `"couchdb"`):
		subSvc = "couchdb"
	case hdr.Get("X-Influxdb-Version") != "":
		subSvc = "influxdb"
		ver = "InfluxDB " + hdr.Get("X-Influxdb-Version")
	case hdr.Get("X-Clickhouse-Summary") != "" || hdr.Get("X-Clickhouse-Server-Display-Name") != "":
		subSvc = "clickhouse"
	case (hdr.Get("Api-Version") != "" && (hdr.Get("Ostype") != "" || strings.Contains(srvLow, "docker"))) || strings.HasPrefix(srvLow, "docker/"):
		subSvc = "docker"
	case hdr.Get("X-Consul-Index") != "" || (strings.Contains(body, "Consul") && strings.Contains(body, "HashiCorp")):
		subSvc = "consul"
	case strings.Contains(strings.ToLower(hdr.Get("Location")), "/ui/vault") ||
		(hdr.Get("Cache-Control") != "" && (strings.Contains(body, `"vault_sealed"`) || strings.Contains(body, `"cluster_id"`))) ||
		strings.Contains(body, `"vault_sealed"`) ||
		(strings.Contains(body, `"initialized"`) && strings.Contains(body, `"sealed"`) && strings.Contains(body, `"standby"`)):
		subSvc = "vault"
	case strings.Contains(titleLow, "node exporter") || strings.Contains(body, "node_uname_info"):
		subSvc = "prometheus-node-exporter"
	case strings.Contains(titleLow, "prometheus") || strings.Contains(body, "Prometheus Time Series") || strings.HasSuffix(strings.ToLower(hdr.Get("Location")), "/graph"):
		subSvc = "prometheus"
	case strings.Contains(titleLow, "rabbitmq management") || strings.Contains(body, `"rabbitmq_version"`):
		subSvc = "rabbitmq-mgmt"
	case strings.Contains(body, `"gitVersion"`) || (strings.Contains(body, `"kind":"Status"`) && strings.Contains(body, `"apiVersion"`)):
		subSvc = "kubernetes-api"
	case strings.Contains(strings.ToLower(body), `"welcome to kong"`) && strings.Contains(body, `"configuration"`):
		subSvc = "kong-admin"
	case strings.Contains(titleLow, "alertmanager") || (strings.Contains(body, `"versionInfo"`) && strings.Contains(body, `"uptime"`)):
		subSvc = "alertmanager"
	case strings.Contains(body, "Ollama is running"):
		subSvc = "ollama"
	case strings.Contains(titleLow, "qdrant") || (strings.Contains(body, `"title":"qdrant`) && strings.Contains(body, `"version"`)):
		subSvc = "qdrant"
	case strings.Contains(srvLow, "pve-api-daemon") || strings.Contains(titleLow, "proxmox virtual environment"):
		subSvc = "proxmox-ve"
	case strings.Contains(srvLow, "splunkd"):
		subSvc = "splunkd"
	case strings.Contains(body, `"RedfishVersion"`) || strings.Contains(body, `"/redfish/v1"`):
		subSvc = "redfish-bmc"
	case strings.Contains(srvLow, "active management technology"):
		subSvc = "intel-amt"
	}

	subTms := minIntGo(timeoutMs, 700)
	if subSvc == "" && (code == 404 || code == 401 || code == 403) && len(body) < 512 {
		vCode, _, vBody, vErr := httpDemuxProbeGo(sch, host, dispHost, connectPort, "/version", subTms, alpn == "h2")
		if vErr == nil && vCode == 200 {
			switch {
			case strings.Contains(vBody, `"ApiVersion"`) && strings.Contains(vBody, `"Version"`):
				subSvc = "docker"
			case strings.Contains(vBody, `"etcdserver"`):
				subSvc = "etcd"
			case strings.Contains(vBody, `"gitVersion"`):
				subSvc = "kubernetes-api"
			}
		}
		if subSvc == "" && useTLS && code == 404 && strings.Contains(strings.ToLower(body), "404 page not found") {
			pCode, _, pBody, pErr := httpDemuxProbeGo(sch, host, dispHost, connectPort, "/pods", subTms, alpn == "h2")
			if pErr == nil && pCode == 200 && strings.Contains(pBody, `"items"`) && strings.Contains(pBody, `"metadata"`) {
				subSvc = "kubelet"
			}
		}
	}

	if ver == "" {
		if subSvc != "" {
			ver = subSvc
		} else {
			ver = strings.ToUpper(sch) + fmt.Sprintf(" %d", code)
		}
	}
	bnrParts := []string{fmt.Sprintf("HTTP/%d", code)}
	if srv != "" {
		bnrParts = append(bnrParts, srv)
	}
	if title != "" {
		bnrParts = append(bnrParts, title)
	}
	return &ClassifiedPortServiceGo{
		Port:           logicalPort,
		Transport:      tp,
		UseTLS:         useTLS,
		Protocol:       sch,
		SubService:     subSvc,
		Version:        truncStrGo(ver, 80),
		Banner:         truncStrGo(strings.Join(bnrParts, " | "), 160),
		TLSInfo:        tlsInfo,
		HttpStatus:     code,
		HttpTitle:      truncStrGo(title, 140),
		HttpServer:     truncStrGo(srv, 80),
		HttpContentLen: len(body),
		QoD:            95,
	}
}

func isRedisWireReplyGo(raw []byte) (bool, string) {
	if len(raw) == 0 {
		return false, ""
	}
	if bytes.Contains(raw, []byte("+PONG")) || bytes.Contains(raw, []byte("redis_version:")) {
		ver := "Redis"
		if m := reRedisVer.FindStringSubmatch(string(raw)); len(m) > 1 {
			ver = "Redis " + m[1]
		}
		return true, ver
	}
	if bytes.HasPrefix(raw, []byte("-NOAUTH")) || bytes.Contains(raw, []byte("-ERR operation not permitted")) {
		return true, "Redis (Auth Required)"
	}
	return false, ""
}

func classifyPortServiceGo(
	host string,
	dispHost string,
	logicalPort int,
	connectPort int,
	timeoutMs int,
	bannerHint string,
) *ClassifiedPortServiceGo {
	if connectPort <= 0 {
		connectPort = logicalPort
	}
	if dispHost == "" {
		dispHost = host
	}
	if timeoutMs <= 0 {
		timeoutMs = 2200
	}
	if isCloudMetadataAddrGo(host) || isCloudMetadataAddrGo(dispHost) {
		return nil
	}
	if strings.TrimSpace(bannerHint) != "" {
		if hCls := classifyGreetingBytesGo([]byte(bannerHint), logicalPort); hCls != nil {
			return hCls
		}
		if strings.Contains(bannerHint, "HTTP/1.") || strings.Contains(bannerHint, "HTTP/2") {
			if httpCls := probeAndClassifyHttpServiceGo(host, dispHost, logicalPort, connectPort, minIntGo(timeoutMs, 1100), false, "", nil); httpCls != nil {
				return httpCls
			}
		}
	}

	budgetDeadline := time.Now().Add(time.Duration(timeoutMs) * time.Millisecond)
	remMs := func(capMs int) int {
		rem := int(time.Until(budgetDeadline).Milliseconds())
		if rem <= 0 {
			return 0
		}
		if capMs > 0 && rem > capMs {
			return capMs
		}
		return rem
	}

	// Step 1: Greeting / Banner Fast-Path (<= 350ms server-speaks-first window)
	dialMs := remMs(minIntGo(timeoutMs, 1100))
	if dialMs < 120 {
		dialMs = 120
	}
	rawConn, dErr := dialSocketTargetGo(host, dispHost, connectPort, dialMs, false)
	if dErr != nil {
		return nil
	}
	greetMs := minIntGo(260, maxIntDemuxGo(140, timeoutMs/6))
	_ = rawConn.SetDeadline(time.Now().Add(time.Duration(greetMs) * time.Millisecond))
	ibuf := make([]byte, 2048)
	nInit, initErr := rawConn.Read(ibuf)
	if nInit > 0 {
		_ = rawConn.Close()
		if gCls := classifyGreetingBytesGo(ibuf[:nInit], logicalPort); gCls != nil {
			return gCls
		}
		if bytes.HasPrefix(ibuf[:nInit], []byte("HTTP/1.")) {
			if httpCls := probeAndClassifyHttpServiceGo(host, dispHost, logicalPort, connectPort, remMs(1000), false, "", nil); httpCls != nil {
				return httpCls
			}
		}
	}

	// Step 2: Automatic TLS Sniff & Unwrap
	useTLS := false
	transport := "tcp"
	var tlsInfo map[string]string
	alpn := ""
	sawCleartextHTTP := false

	sni := resolveTlsServerNameForProbeGo(host, dispHost)
	tlsCfg := &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         sni,
		NextProtos:         []string{"h2", "http/1.1"},
	}

	tryTlsOnConn := func(c net.Conn, hsMs int) (*tls.Conn, error) {
		_ = c.SetDeadline(time.Now().Add(time.Duration(hsMs) * time.Millisecond))
		tc := tls.Client(c, tlsCfg)
		if hErr := tc.Handshake(); hErr != nil {
			_ = c.Close()
			return nil, hErr
		}
		return tc, nil
	}

	var tlsConn *tls.Conn
	var tlsErr error
	hsBudget := remMs(900)
	if hsBudget < 200 {
		hsBudget = 200
	}
	if nInit == 0 && isNetTimeoutErrGo(initErr) {
		tlsConn, tlsErr = tryTlsOnConn(rawConn, hsBudget)
		if tlsErr != nil && errors.Is(tlsErr, io.EOF) && remMs(700) >= 250 {
			if freshC, fErr := dialSocketTargetGo(host, dispHost, connectPort, remMs(700), false); fErr == nil {
				tlsConn, tlsErr = tryTlsOnConn(freshC, remMs(700))
			}
		}
	} else {
		_ = rawConn.Close()
		if freshC, fErr := dialSocketTargetGo(host, dispHost, connectPort, hsBudget, false); fErr == nil {
			tlsConn, tlsErr = tryTlsOnConn(freshC, hsBudget)
		} else {
			tlsErr = fErr
		}
	}

	if tlsErr == nil && tlsConn != nil {
		useTLS = true
		transport = "tls"
		st := tlsConn.ConnectionState()
		tlsInfo = extractTlsConnMetadataGo(st)
		alpn = st.NegotiatedProtocol

		if alpn == "h2" || alpn == "http/1.1" {
			_ = tlsConn.Close()
			if httpCls := probeAndClassifyHttpServiceGo(host, dispHost, logicalPort, connectPort, remMs(1200), true, alpn, tlsInfo); httpCls != nil {
				return httpCls
			}
			return &ClassifiedPortServiceGo{
				Port: logicalPort, Transport: "tls", UseTLS: true, Protocol: "https",
				Version: tlsInfo["tls_version"], Banner: formatTlsSummaryBannerGo(tlsInfo),
				TLSInfo: tlsInfo, QoD: 90,
			}
		}

		// Check server-speaks-first over TLS (SMTPS/IMAPS/POP3S/FTPS/NATS-TLS), then inline PING\r\n\r\n
		_ = tlsConn.SetDeadline(time.Now().Add(120 * time.Millisecond))
		tInit := make([]byte, 1024)
		tn, tReadErr := tlsConn.Read(tInit)
		if tn > 0 {
			_ = tlsConn.Close()
			if gCls := classifyGreetingBytesGo(tInit[:tn], logicalPort); gCls != nil {
				gCls.Transport = "tls"
				gCls.UseTLS = true
				gCls.TLSInfo = tlsInfo
				return gCls
			}
		} else if isNetTimeoutErrGo(tReadErr) {
			_ = tlsConn.SetDeadline(time.Now().Add(time.Duration(maxIntDemuxGo(250, remMs(550))) * time.Millisecond))
			_, _ = tlsConn.Write([]byte("PING\r\n\r\n"))
			pBuf := make([]byte, 2048)
			pn, _ := tlsConn.Read(pBuf)
			_ = tlsConn.Close()
			if pn > 0 {
				if okR, rVer := isRedisWireReplyGo(pBuf[:pn]); okR {
					return &ClassifiedPortServiceGo{
						Port: logicalPort, Transport: "tls", UseTLS: true, Protocol: "redis",
						Version: rVer, Banner: truncStrGo(string(pBuf[:pn]), 140), TLSInfo: tlsInfo, QoD: 96,
					}
				}
				if bytes.HasPrefix(pBuf[:pn], []byte("HTTP/1.")) || bytes.HasPrefix(pBuf[:pn], []byte("HTTP/2")) {
					if httpCls := probeAndClassifyHttpServiceGo(host, dispHost, logicalPort, connectPort, remMs(1100), true, "", tlsInfo); httpCls != nil {
						return httpCls
					}
					return &ClassifiedPortServiceGo{
						Port: logicalPort, Transport: "tls", UseTLS: true, Protocol: "https",
						Version: tlsInfo["tls_version"], Banner: formatTlsSummaryBannerGo(tlsInfo), TLSInfo: tlsInfo, QoD: 92,
					}
				}
			}
		} else {
			_ = tlsConn.Close()
		}
	} else if tlsErr != nil {
		var rhe tls.RecordHeaderError
		if errors.As(tlsErr, &rhe) {
			hdr5 := string(rhe.RecordHeader[:])
			switch {
			case strings.HasPrefix(hdr5, "HTTP/"):
				sawCleartextHTTP = true
			case strings.HasPrefix(hdr5, "SSH-"):
				return &ClassifiedPortServiceGo{
					Port: logicalPort, Transport: "tcp", Protocol: "ssh",
					Version: "SSH", Banner: hdr5, QoD: 92,
				}
			case strings.HasPrefix(hdr5, "+PONG") || strings.HasPrefix(hdr5, "-NOA") || strings.HasPrefix(hdr5, "-ERR"):
				if rRaw, rErr := tcpExchangeMultiSniGo(host, dispHost, connectPort, [][]byte{[]byte("PING\r\n")}, maxIntDemuxGo(250, remMs(500)), false, false); rErr == nil {
					if okR, rVer := isRedisWireReplyGo(rRaw); okR {
						return &ClassifiedPortServiceGo{
							Port: logicalPort, Transport: "tcp", Protocol: "redis",
							Version: rVer, Banner: truncStrGo(string(rRaw), 140), QoD: 96,
						}
					}
				}
			}
		}
	}

	// Step 3: Bounded Read-Only Application Handshakes (HTTP/1.1, Line Protocols & Wire Handshakes)
	if sawCleartextHTTP || remMs(900) >= 200 {
		pHttpMs := maxIntDemuxGo(250, remMs(850))
		if httpCls := probeAndClassifyHttpServiceGo(host, dispHost, logicalPort, connectPort, pHttpMs, useTLS, alpn, tlsInfo); httpCls != nil {
			return httpCls
		}
	}

	probeStepMs := func() int {
		m := remMs(480)
		if m < 160 {
			return 0
		}
		return m
	}

	// Redis line probe (if not already probed over TLS inline)
	if !useTLS {
		if pMs := probeStepMs(); pMs > 0 {
			if rRaw, rErr := tcpExchangeMultiSniGo(host, dispHost, connectPort, [][]byte{[]byte("PING\r\n")}, pMs, false, false); rErr == nil {
				if okR, rVer := isRedisWireReplyGo(rRaw); okR {
					return &ClassifiedPortServiceGo{
						Port: logicalPort, Transport: transport, UseTLS: false, Protocol: "redis",
						Version: rVer, Banner: truncStrGo(string(rRaw), 140), QoD: 96,
					}
				}
			}
		}
	}

	// Memcached + ZooKeeper line probes
	if pMs := probeStepMs(); pMs > 0 {
		if mRaw, mErr := tcpExchangeMultiSniGo(host, dispHost, connectPort, [][]byte{[]byte("stats\r\n"), []byte("quit\r\n")}, pMs, false, useTLS); mErr == nil &&
			(bytes.Contains(mRaw, []byte("STAT pid")) || bytes.Contains(mRaw, []byte("STAT version"))) {
			ver := "Memcached"
			if m := reMemcVer.FindStringSubmatch(string(mRaw)); len(m) > 1 {
				ver = "Memcached " + m[1]
			}
			return &ClassifiedPortServiceGo{
				Port: logicalPort, Transport: transport, UseTLS: useTLS, Protocol: "memcached",
				Version: ver, Banner: ver, TLSInfo: tlsInfo, QoD: 96,
			}
		}
	}
	if pMs := probeStepMs(); pMs > 0 {
		if zRaw, zErr := tcpExchangeMultiSniGo(host, dispHost, connectPort, [][]byte{[]byte("envi")}, pMs, false, useTLS); zErr == nil &&
			(bytes.Contains(zRaw, []byte("Environment:")) || bytes.Contains(zRaw, []byte("zookeeper.version="))) {
			zv := "Apache ZooKeeper"
			if m := reZkVer.FindStringSubmatch(string(zRaw)); len(m) > 1 {
				zv = "Apache ZooKeeper " + m[1]
			}
			return &ClassifiedPortServiceGo{
				Port: logicalPort, Transport: transport, UseTLS: useTLS, Protocol: "zookeeper",
				Version: zv, Banner: zv, TLSInfo: tlsInfo, QoD: 96,
			}
		}
	}

	// PostgreSQL StartupMessage wire probe
	if pMs := probeStepMs(); pMs > 0 {
		pgBody := []byte("user\x00postgres\x00database\x00postgres\x00\x00")
		pgPkt := make([]byte, 8+len(pgBody))
		binary.BigEndian.PutUint32(pgPkt[0:4], uint32(8+len(pgBody)))
		binary.BigEndian.PutUint32(pgPkt[4:8], 196608)
		copy(pgPkt[8:], pgBody)
		if pgRaw, pgErr := tcpExchangeMultiSniGo(host, dispHost, connectPort, [][]byte{pgPkt}, pMs, false, useTLS); pgErr == nil && len(pgRaw) >= 5 {
			isPgAuth := len(pgRaw) >= 9 && pgRaw[0] == 'R' && binary.BigEndian.Uint32(pgRaw[1:5]) >= 8 && binary.BigEndian.Uint32(pgRaw[1:5]) <= 2048
			isPgErr := pgRaw[0] == 'E' && (bytes.Contains(pgRaw, []byte("SFATAL")) || bytes.Contains(pgRaw, []byte("SERROR")) || bytes.Contains(pgRaw, []byte("C28")) || bytes.Contains(pgRaw, []byte("C3D")))
			if isPgAuth || isPgErr {
				return &ClassifiedPortServiceGo{
					Port: logicalPort, Transport: transport, UseTLS: useTLS, Protocol: "postgresql",
					Version: "PostgreSQL", Banner: "PostgreSQL Wire Protocol v3.0", TLSInfo: tlsInfo, QoD: 96,
				}
			}
		}
	}

	// MongoDB OP_MSG hello wire probe
	if pMs := probeStepMs(); pMs > 0 {
		helloBson := []byte("\x1f\x00\x00\x00\x10hello\x00\x01\x00\x00\x00\x02$db\x00\x06\x00\x00\x00admin\x00\x00")
		binary.LittleEndian.PutUint32(helloBson[0:4], uint32(len(helloBson)))
		if mgRaw, mgErr := tcpExchangeMultiSniGo(host, dispHost, connectPort, [][]byte{buildMongoOpMsgGo(1, helloBson)}, pMs, false, useTLS); mgErr == nil &&
			(bytes.Contains(mgRaw, []byte("maxWireVersion")) || bytes.Contains(mgRaw, []byte("isWritablePrimary")) || bytes.Contains(mgRaw, []byte("ismaster"))) {
			return &ClassifiedPortServiceGo{
				Port: logicalPort, Transport: transport, UseTLS: useTLS, Protocol: "mongodb",
				Version: "MongoDB", Banner: "MongoDB OP_MSG Wire Handshake", TLSInfo: tlsInfo, QoD: 96,
			}
		}
	}

	// LDAPv3 / LDAPS RootDSE BER wire probe
	if pMs := probeStepMs(); pMs > 0 {
		if ldRaw, ldErr := tcpExchangeMultiSniGo(host, dispHost, connectPort, [][]byte{buildBerLdapRootDseReqGo()}, pMs, false, useTLS); ldErr == nil &&
			len(ldRaw) >= 10 && ldRaw[0] == 0x30 &&
			(bytes.IndexByte(ldRaw[:minIntGo(len(ldRaw), 16)], 0x64) >= 0 ||
				bytes.IndexByte(ldRaw[:minIntGo(len(ldRaw), 16)], 0x65) >= 0 ||
				reLdapDnCtxGo.Match(ldRaw)) {
			pName := "ldap"
			if useTLS {
				pName = "ldaps"
			}
			return &ClassifiedPortServiceGo{
				Port: logicalPort, Transport: transport, UseTLS: useTLS, Protocol: pName,
				Version: "LDAPv3", Banner: "LDAPv3 BER RootDSE", TLSInfo: tlsInfo, QoD: 95,
			}
		}
	}

	// MQTT / MQTTS CONNECT probe
	if pMs := probeStepMs(); pMs > 0 {
		mqttPkt := []byte("\x10\x10\x00\x04MQTT\x04\x02\x00\x1e\x00\x04spct")
		if mqRaw, mqErr := tcpExchangeMultiSniGo(host, dispHost, connectPort, [][]byte{mqttPkt}, pMs, false, useTLS); mqErr == nil &&
			len(mqRaw) >= 4 && mqRaw[0] == 0x20 && mqRaw[1] == 0x02 {
			pName := "mqtt"
			if useTLS {
				pName = "mqtts"
			}
			return &ClassifiedPortServiceGo{
				Port: logicalPort, Transport: transport, UseTLS: useTLS, Protocol: pName,
				Version: "MQTT v3.1.1", Banner: fmt.Sprintf("MQTT CONNACK rc=%d", mqRaw[3]), TLSInfo: tlsInfo, QoD: 95,
			}
		}
	}

	// Cleartext-only binary wire checks: SMB2, RDP X.224, JDWP, HTTP/2 h2c gRPC
	if !useTLS {
		if pMs := probeStepMs(); pMs > 0 {
			if sRaw, sErr := tcpExchangeMultiSniGo(host, dispHost, connectPort, [][]byte{buildSmb2NegotiatePacketGo()}, pMs, false, false); sErr == nil &&
				bytes.Contains(sRaw, []byte{0xfe, 'S', 'M', 'B'}) {
				return &ClassifiedPortServiceGo{
					Port: logicalPort, Transport: "tcp", Protocol: "microsoft-ds",
					Version: "SMB2/3", Banner: "SMB2 Negotiate Confirmed", QoD: 96,
				}
			}
		}
		if pMs := probeStepMs(); pMs > 0 {
			rdpReq := []byte("\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x03\x00\x00\x00")
			if rRaw, rErr := tcpExchangeMultiSniGo(host, dispHost, connectPort, [][]byte{rdpReq}, pMs, false, false); rErr == nil &&
				len(rRaw) >= 11 && rRaw[0] == 0x03 && rRaw[5] == 0xd0 {
				return &ClassifiedPortServiceGo{
					Port: logicalPort, Transport: "tcp", Protocol: "ms-wbt-server",
					Version: "RDP", Banner: "X.224 Connection Confirm", QoD: 95,
				}
			}
		}
		if pMs := probeStepMs(); pMs > 0 {
			if jRaw, jErr := tcpExchangeMultiSniGo(host, dispHost, connectPort, [][]byte{[]byte("JDWP-Handshake")}, pMs, false, false); jErr == nil &&
				bytes.HasPrefix(jRaw, []byte("JDWP-Handshake")) {
				return &ClassifiedPortServiceGo{
					Port: logicalPort, Transport: "tcp", Protocol: "jdwp",
					Version: "Java Debug Wire Protocol", Banner: "JDWP-Handshake", QoD: 99,
				}
			}
		}
		if pMs := probeStepMs(); pMs > 0 {
			h2Pref := append([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00)
			if gRaw, gErr := tcpExchangeMultiSniGo(host, dispHost, connectPort, [][]byte{h2Pref}, pMs, false, false); gErr == nil &&
				len(gRaw) >= 9 && gRaw[3] == 0x04 && gRaw[5] == 0 && gRaw[6] == 0 && gRaw[7] == 0 && gRaw[8] == 0 {
				return &ClassifiedPortServiceGo{
					Port: logicalPort, Transport: "tcp", Protocol: "grpc",
					Version: "gRPC HTTP/2 (h2c)", Banner: "HTTP/2 SETTINGS Frame Confirmed", QoD: 95,
				}
			}
		}
	}

	if useTLS {
		return &ClassifiedPortServiceGo{
			Port: logicalPort, Transport: "tls", UseTLS: true, Protocol: "tls",
			Version: tlsInfo["tls_version"], Banner: formatTlsSummaryBannerGo(tlsInfo),
			TLSInfo: tlsInfo, QoD: 85,
		}
	}
	return nil
}

func maxIntDemuxGo(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func enrichSocketResultWithDemuxGo(res *SocketProbeResult, disp string, port int, cls *ClassifiedPortServiceGo) *SocketProbeResult {
	if cls == nil {
		return res
	}
	effSvc := cls.Protocol
	if cls.SubService != "" {
		effSvc = cls.SubService
	}
	if res == nil {
		res = &SocketProbeResult{
			Host:    disp,
			Port:    port,
			Service: effSvc,
			Version: cls.Version,
			Banner:  cls.Banner,
		}
	}
	if res.Service == "" {
		res.Service = effSvc
	}
	if res.Version == "" {
		res.Version = cls.Version
	}
	if res.Banner == "" {
		res.Banner = cls.Banner
	}
	res.SubService = cls.SubService
	res.ClassifiedService = effSvc
	res.Transport = cls.Transport
	res.UseTLS = cls.UseTLS
	if len(cls.TLSInfo) > 0 {
		res.TLSInfo = cls.TLSInfo
	}
	if cls.HttpStatus > 0 {
		res.HttpStatus = cls.HttpStatus
		res.HttpTitle = cls.HttpTitle
		res.HttpServer = cls.HttpServer
		res.HttpContentLen = cls.HttpContentLen
	}
	return res
}

func verifyClassifiedServiceGo(
	host string,
	dispHost string,
	logicalPort int,
	connectPort int,
	timeoutMs int,
	cls *ClassifiedPortServiceGo,
) *SocketProbeResult {
	if cls == nil {
		return nil
	}
	vTms := maxIntDemuxGo(800, timeoutMs)
	targetProto := cls.Protocol
	if cls.SubService != "" {
		targetProto = cls.SubService
	}
	var res *SocketProbeResult
	switch targetProto {
	case "redis":
		res = verifyRedisSocketGo(host, dispHost, logicalPort, connectPort, vTms, cls.UseTLS)
	case "memcached":
		res = verifyMemcachedSocketGo(host, dispHost, logicalPort, connectPort, vTms, cls.UseTLS)
	case "ssh":
		res = verifySshSocketGo(host, dispHost, logicalPort, connectPort, vTms)
	case "ftp":
		res = verifyFtpSocketGo(host, dispHost, logicalPort, connectPort, vTms, cls.UseTLS)
	case "smtp":
		res = verifySmtpSocketGo(host, dispHost, logicalPort, connectPort, vTms, cls.UseTLS)
	case "pop3":
		res = verifyPop3SocketGo(host, dispHost, logicalPort, connectPort, vTms, cls.UseTLS)
	case "imap":
		res = verifyImapSocketGo(host, dispHost, logicalPort, connectPort, vTms, cls.UseTLS)
	case "rsync":
		res = verifyRsyncSocketGo(host, dispHost, logicalPort, connectPort, vTms)
	case "mysql":
		res = verifyMysqlSocketGo(host, dispHost, logicalPort, connectPort, vTms)
	case "postgresql":
		res = verifyPostgresSocketGo(host, dispHost, logicalPort, connectPort, vTms, cls.UseTLS)
	case "mongodb":
		res = verifyMongoSocketGo(host, dispHost, logicalPort, connectPort, vTms, cls.UseTLS)
	case "ldap", "ldaps":
		res = probeLdapAndRootDseWithTlsGo(host, dispHost, logicalPort, connectPort, vTms, cls.UseTLS)
	case "vnc":
		res = verifyVncSocketGo(host, dispHost, logicalPort, connectPort, vTms)
	case "smb", "microsoft-ds":
		res = probeSmbDialectAndSigningGo(host, dispHost, logicalPort, connectPort, vTms)
	case "rdp", "ms-wbt-server":
		res = verifyRdpSocketGo(host, dispHost, logicalPort, connectPort, vTms)
	case "mqtt", "mqtts":
		res = verifyMqttSocketGo(host, dispHost, logicalPort, connectPort, vTms, cls.UseTLS)
	case "zookeeper":
		res = verifyZookeeperSocketGo(host, dispHost, logicalPort, connectPort, vTms, cls.UseTLS)
	case "nats":
		res = verifyNatsSocketGo(host, dispHost, logicalPort, connectPort, vTms, cls.UseTLS)
	case "activemq":
		res = verifyActivemqSocketGo(host, dispHost, logicalPort, connectPort, vTms)
	case "jdwp":
		res = verifyJdwpSocketGo(host, dispHost, logicalPort, connectPort, vTms)
	case "elasticsearch":
		res = verifyElasticsearchSocketGo(host, dispHost, logicalPort, connectPort, vTms, true, cls.UseTLS)
	case "prometheus", "prometheus-node-exporter":
		res = verifyPrometheusSocketGo(host, dispHost, logicalPort, connectPort, vTms, cls.UseTLS)
	case "docker":
		res = verifyDockerSocketGo(host, dispHost, logicalPort, connectPort, vTms, cls.UseTLS)
	case "kubelet":
		res = verifyKubeletSocketGo(host, dispHost, logicalPort, connectPort, vTms, cls.UseTLS)
	case "kubernetes-api":
		res = verifyK8sApiSocketGo(host, dispHost, logicalPort, connectPort, vTms, cls.UseTLS)
	case "etcd":
		res = verifyEtcdSocketGo(host, dispHost, logicalPort, connectPort, vTms, cls.UseTLS)
	case "consul":
		res = verifyConsulSocketGo(host, dispHost, logicalPort, connectPort, vTms, cls.UseTLS)
	case "vault":
		res = verifyVaultSocketGo(host, dispHost, logicalPort, connectPort, vTms, true, cls.UseTLS)
	case "rabbitmq-mgmt":
		res = verifyRabbitmqMgmtSocketGo(host, dispHost, logicalPort, connectPort, vTms, cls.UseTLS)
	case "influxdb":
		res = verifyInfluxdbSocketGo(host, dispHost, logicalPort, connectPort, vTms, cls.UseTLS)
	case "clickhouse":
		res = verifyClickhouseSocketGo(host, dispHost, logicalPort, connectPort, vTms, cls.UseTLS)
	case "couchdb":
		res = verifyCouchdbSocketGo(host, dispHost, logicalPort, connectPort, vTms, cls.UseTLS)
	case "amqp", "amqps":
		res = verifyAmqpSocketGo(host, dispHost, logicalPort, connectPort, vTms, cls.UseTLS)
	case "kong-admin":
		res = verifyTritonGrpcOrKongAdminSocketGo(host, dispHost, logicalPort, connectPort, vTms, cls.UseTLS)
	case "alertmanager":
		res = verifyAlertmanagerSocketGo(host, dispHost, logicalPort, connectPort, vTms, cls.UseTLS)
	case "ollama":
		res = verifyOllamaSocketGo(host, dispHost, logicalPort, connectPort, vTms, cls.UseTLS)
	case "qdrant":
		res = verifyQdrantSocketGo(host, dispHost, logicalPort, connectPort, vTms, cls.UseTLS)
	case "milvus":
		res = verifyMilvusSocketGo(host, dispHost, logicalPort, connectPort, vTms, cls.UseTLS)
	case "cockroachdb":
		res = verifyCockroachDbSocketGo(host, dispHost, logicalPort, connectPort, vTms)
	case "grpc":
		res = verifyGrpcReflectionSocketGo(host, dispHost, logicalPort, connectPort, vTms, cls.UseTLS)
	}
	return enrichSocketResultWithDemuxGo(res, dispHost, logicalPort, cls)
}

func classifyAndVerifyDynamicPortGo(
	host string,
	dispHost string,
	logicalPort int,
	connectPort int,
	timeoutMs int,
	bannerHint string,
) (*ClassifiedPortServiceGo, *SocketProbeResult) {
	cls := classifyPortServiceGo(host, dispHost, logicalPort, connectPort, timeoutMs, bannerHint)
	if cls == nil {
		return nil, nil
	}
	return cls, verifyClassifiedServiceGo(host, dispHost, logicalPort, connectPort, timeoutMs, cls)
}

func RunSocketDemuxBatchFromBytesGo(raw []byte) (*SocketDemuxBatchReportGo, string, error) {
	var req SocketDemuxBatchReqGo
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, "", err
	}
	return RunSocketDemuxBatchGo(&req)
}

func RunSocketDemuxBatchGo(req *SocketDemuxBatchReqGo) (*SocketDemuxBatchReportGo, string, error) {
	if req == nil {
		return &SocketDemuxBatchReportGo{ABI: 1000}, "", nil
	}
	reqPx := strings.TrimSpace(req.ProxyURL)
	if reqPx != "" && reqPx != getSocketProxyUrlGo() {
		leavePx := enterStandaloneSocketProxyScopeGo(reqPx)
		defer leavePx()
	}
	dispH := strings.TrimSpace(req.DispHost)
	if dispH == "" {
		dispH = strings.TrimSpace(req.Host)
	}

	if isCloudMetadataAddrGo(req.Host) || isCloudMetadataAddrGo(req.DispHost) {
		return &SocketDemuxBatchReportGo{ABI: 1000}, dispH, nil
	}
	if len(req.OutOfScope) > 0 {
		hChk := normalizeHostTokenGo(req.DispHost)
		if hChk == "" {
			hChk = normalizeHostTokenGo(req.Host)
		}
		if hChk != "" && !isHostInScopeReconGo(hChk, nil, req.OutOfScope) {
			return &SocketDemuxBatchReportGo{ABI: 1000}, dispH, nil
		}
	}

	results := ProbePortsConcurrentGo(req.Host, req.DispHost, req.Ports, req.TimeoutMs)
	cpeRep := ResolveSocketResultsCpeBTreeGo(req.IntelDBPath, dispH, results, req.HostKB)
	cpesByPort := make(map[int][]string)
	for _, dc := range cpeRep.DetectedCPEs {
		if dc.Port > 0 && dc.CPE23 != "" {
			cpesByPort[dc.Port] = append(cpesByPort[dc.Port], dc.CPE23)
		}
	}
	classified := make([]ClassifiedPortServiceGo, 0, len(results))
	for _, r := range results {
		tp := r.Transport
		if tp == "" {
			if r.UseTLS {
				tp = "tls"
			} else {
				tp = "tcp"
			}
		}
		proto := r.Service
		if r.ClassifiedService != "" && r.SubService == "" {
			proto = r.ClassifiedService
		}
		classified = append(classified, ClassifiedPortServiceGo{
			Port:           r.Port,
			Transport:      tp,
			UseTLS:         r.UseTLS,
			Protocol:       proto,
			SubService:     r.SubService,
			Version:        r.Version,
			Banner:         r.Banner,
			TLSInfo:        r.TLSInfo,
			HttpStatus:     r.HttpStatus,
			HttpTitle:      r.HttpTitle,
			HttpServer:     r.HttpServer,
			HttpContentLen: r.HttpContentLen,
			DetectedCPEs:   cpesByPort[r.Port],
			QoD:            maxIntDemuxGo(r.Confidence, 90),
		})
	}
	return &SocketDemuxBatchReportGo{
		ABI:                1000,
		ClassifiedServices: classified,
		Results:            results,
		DetectedCPEs:       cpeRep.DetectedCPEs,
		CpeAdvisories:      cpeRep.Vulnerabilities,
		SuppressedByLSC:    cpeRep.SuppressedByLSC,
	}, dispH, nil
}

func RunSocketDemuxBatchFromFileGo(jsonPath string) (*SocketDemuxBatchReportGo, error) {
	raw, err := readJsonFileOrStdinGo(jsonPath)
	if err != nil {
		return nil, err
	}
	rep, _, err := RunSocketDemuxBatchFromBytesGo(raw)
	return rep, err
}
