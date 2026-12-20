// DEADHAND Standalone Go Dual-Baseline Active DAST, Cache-Poisoning,
// Raw RFC 9112 Wire Framing & RFC 6455 Differential WebSocket Engine (ABI=1000)
// SPDX-License-Identifier: MIT
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

type ActiveDastEndpointInput struct {
	URL           string   `json:"url"`
	Method        string   `json:"method"`
	Category      string   `json:"category,omitempty"`
	Params        []string `json:"params,omitempty"`
	BodyFields    []string `json:"body_fields,omitempty"`
	CustomHeaders []string `json:"custom_headers,omitempty"`
	RiskTags      []string `json:"risk_tags,omitempty"`
}

type ActiveDastRequest struct {
	Endpoints     []ActiveDastEndpointInput `json:"endpoints"`
	HttpServices  []string                  `json:"http_services,omitempty"`
	WebSocketURLs []string                  `json:"websocket_urls,omitempty"`
	VHostIPMap    map[string]string         `json:"vhost_ip_map,omitempty"`
	AuthHeaders   map[string]string         `json:"auth_headers,omitempty"`
	ApexDomain    string                    `json:"apex_domain,omitempty"`
	InScopeHosts  []string                  `json:"in_scope_hosts,omitempty"`
	OutOfScope    []string                  `json:"out_of_scope,omitempty"`
	ProxyURL      string                    `json:"proxy_url,omitempty"`
	Concurrency   int                       `json:"concurrency,omitempty"`
	TimeoutMs     int                       `json:"timeout_ms,omitempty"`
}

type ActiveDastReflectionCandidate struct {
	URL         string `json:"url"`
	Host        string `json:"host"`
	HostOrigin  string `json:"host_origin"`
	Param       string `json:"param"`
	Method      string `json:"method"`
	ContentType string `json:"content_type"`
	Marker      string `json:"marker"`
	BodySnippet string `json:"body_snippet"`
}

type ActiveDastFinding struct {
	Agent       string  `json:"agent"`
	Title       string  `json:"title"`
	Category    string  `json:"category"`
	Severity    string  `json:"severity"`
	CVSS        float64 `json:"cvss"`
	Vector      string  `json:"vector"`
	CWE         string  `json:"cwe"`
	OWASP       string  `json:"owasp"`
	Asset       string  `json:"asset"`
	Evidence    string  `json:"evidence"`
	RootCause   string  `json:"root_cause"`
	Remediation string  `json:"remediation"`
	QoD         int     `json:"qod"`
}

type ActiveDastReport struct {
	ABI              int                             `json:"abi"`
	EndpointsProbed  int                             `json:"endpoints_probed"`
	ServicesProbed   int                             `json:"services_probed"`
	WebSocketsProbed int                             `json:"websockets_probed"`
	Findings         []ActiveDastFinding             `json:"findings"`
	Reflections      []ActiveDastReflectionCandidate `json:"reflections,omitempty"`
}

type dastDebugSig struct {
	Label    string
	Marker   string
	Severity string
}

var (
	reDastHiddenTagGo  = regexp.MustCompile(`(?is)<input\b[^>]*type=['"]?hidden['"]?[^>]*>`)
	reDastInputNameGo  = regexp.MustCompile(`(?is)\bname=['"]([^'"]{1,64})['"]`)
	reDastInputValGo   = regexp.MustCompile(`(?is)\bvalue=['"]([^'"]{0,256})['"]`)
	reDastXfhAttrGo    = regexp.MustCompile(`(?i)(?:href|src|action|content)\s*=\s*["'][^"']*diag-host\.deadhand\.invalid`)
	reDastNodeStackGo  = regexp.MustCompile(`([a-zA-Z0-9_]*(?:Error|Exception):[^\r\n\\]{1,240})(?:\r?\n|\\r\\n|\\n)\s+at\s+[^\r\n\\]+\((?:/|[A-Za-z]:\\|node:|file://)[^\r\n\\]+\)`)
	dastDebugSigsTable = []dastDebugSig{
		{"Python Stack Trace", "Traceback (most recent call last):", "Medium"},
		{"Django DEBUG=True Mode", "You're seeing this error because you have <code>DEBUG = True", "High"},
		{"Laravel Debug / Ignition", "Whoops, looks like something went wrong", "Medium"},
		{"Spring Boot Whitelabel Error", "<h1>Whitelabel Error Page</h1>", "Low"},
		{"PHP Uncaught Fatal Error", "Fatal error: Uncaught ", "Medium"},
		{"Database Driver Error", "SQLSTATE[", "High"},
		{"PostgreSQL Driver Warning", "pg_query(): Query failed:", "High"},
		{"MySQL Driver Warning", "You have an error in your SQL syntax", "High"},
		{"Oracle Database Error", "ORA-01756:", "High"},
		{"ASP.NET Detailed Error", "Server Error in '/' Application", "Medium"},
	}
	dastSqlDriverMarkers = []string{
		"SQLSTATE[",
		"pg_query():",
		"syntax error at or near",
		"org.postgresql.util.PSQLException",
		"PSQLException: ERROR:",
		"Npgsql.PostgresException",
		"You have an error in your SQL syntax",
		"check the manual that corresponds to your MariaDB server version",
		"com.mysql.jdbc.exceptions",
		"com.mysql.cj.jdbc.exceptions",
		"Pdo_Mysql",
		"ORA-01756:",
		"ORA-00933:",
		"ORA-00936:",
		"ORA-00921:",
		"java.sql.SQLException: ORA-",
		"Unclosed quotation mark after the character string",
		"Microsoft OLE DB Provider for SQL Server",
		"System.Data.SqlClient.SqlException",
		"Microsoft.Data.SqlClient.SqlException",
		"[SQL Server]Incorrect syntax near",
		"SQLite3::SQLException",
		"sqlite3.OperationalError",
		"[SQLITE_ERROR]",
		"SQLITE_ERROR:",
		"SQLITE_ERROR: near ",
		"SequelizeDatabaseError",
		"PrismaClientKnownRequestError",
		"QueryFailedError",
		"CLI Driver][DB2",
		"DB2 SQL error: SQLCODE",
		"com.ibm.db2.jcc.am.SqlSyntaxErrorException",
		"Dynamic SQL Error",
		"org.firebirdsql.jdbc.FBSQLException",
		"Sybase message:",
		"org.hsqldb.HsqlException",
		"org.h2.jdbc.JdbcSQLSyntaxErrorException",
	}
)

type dastSoft200Cal struct {
	calibrated bool
	isSoft200  bool
	status     int
	bodyLen    int
	thresh     int
	structHash uint64
}

type dastHttpResp struct {
	Status      int
	ContentType string
	ContentDisp string
	Location    string
	Headers     http.Header
	Body        []byte
	ElapsedUs   int64
}

type activeDastRunner struct {
	req             ActiveDastRequest
	client          *http.Client
	transport       *http.Transport
	dialFn          func(ctx context.Context, network, addr string) (net.Conn, error)
	hasProxy        bool
	allowLoopback   bool
	allowPrivate    bool
	explicitOrigins map[string]bool
	explicitHosts   map[string]bool
	vhostMap        map[string]string
	timeout         time.Duration
	mu              sync.Mutex
	epHeadersMu     sync.RWMutex
	failByOrigin    map[string]int
	softByOrigin    map[string]dastSoft200Cal
	formByHost      map[string]map[string]string
	epHeaders       map[string]map[string]string
	seenDedup       map[string]bool
	findings        []ActiveDastFinding
	reflections     []ActiveDastReflectionCandidate
}

func newActiveDastRunner(req ActiveDastRequest) *activeDastRunner {
	tMs := req.TimeoutMs
	if tMs < 400 || tMs > 12000 {
		tMs = 3800
	}
	tDur := time.Duration(tMs) * time.Millisecond
	vh := make(map[string]string, len(req.VHostIPMap))
	for k, v := range req.VHostIPMap {
		kl := normalizeHostTokenGo(k)
		vl := normalizeHostTokenGo(v)
		if kl != "" && vl != "" {
			vh[kl] = vl
		}
	}
	var explicitTargets []string
	explicitTargets = append(explicitTargets, req.HttpServices...)
	explicitTargets = append(explicitTargets, req.WebSocketURLs...)
	for _, ep := range req.Endpoints {
		if ep.URL != "" {
			explicitTargets = append(explicitTargets, ep.URL)
		}
	}
	dialer := &net.Dialer{Timeout: tDur, KeepAlive: 4 * time.Second}
	dialFn, rawPx, hasProxy, allowLoopback, allowPrivate := buildScopedSafeDialContextGo(
		dialer, req.ProxyURL, req.InScopeHosts, req.OutOfScope, explicitTargets, req.VHostIPMap,
	)
	explicitOrigins := buildExplicitOriginSetGo(explicitTargets)
	explicitHosts := make(map[string]bool, len(explicitTargets))
	for _, rawT := range explicitTargets {
		if puT, eT := url.Parse(strings.TrimSpace(rawT)); eT == nil && puT != nil {
			if nhT := normalizeHostTokenGo(strings.Trim(puT.Hostname(), "[]")); nhT != "" {
				explicitHosts[nhT] = true
			}
		}
	}
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		MaxIdleConns:        32,
		MaxIdleConnsPerHost: 6,
		IdleConnTimeout:     4 * time.Second,
		DisableKeepAlives:   false,
		DialContext:         dialFn,
	}
	configureTransportProxyFailClosedGo(tr, rawPx)
	cli := &http.Client{
		Transport: tr,
		Timeout:   tDur,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	preEpHeaders := make(map[string]map[string]string)
	for _, ep := range req.Endpoints {
		chList := unpackEndpointCustomHeadersGo(ep)
		if len(chList) == 0 {
			continue
		}
		pu, errP := url.Parse(strings.TrimSpace(ep.URL))
		if errP != nil || pu == nil || pu.Host == "" {
			continue
		}
		hm := make(map[string]string, len(chList))
		for _, hn := range chList {
			if isSchemaIdentifierFieldGo(hn) {
				hm[hn] = "1"
			} else {
				hm[hn] = "deadhand_diag"
			}
		}
		if hk := dastEndpointHeaderKeyGo(pu, ep.Method); hk != "" {
			preEpHeaders[hk] = hm
		}
	}
	return &activeDastRunner{
		req:             req,
		client:          cli,
		transport:       tr,
		dialFn:          dialFn,
		hasProxy:        hasProxy,
		allowLoopback:   allowLoopback,
		allowPrivate:    allowPrivate,
		explicitOrigins: explicitOrigins,
		explicitHosts:   explicitHosts,
		vhostMap:        vh,
		timeout:         tDur,
		failByOrigin:    make(map[string]int),
		softByOrigin:    make(map[string]dastSoft200Cal),
		formByHost:      make(map[string]map[string]string),
		epHeaders:       preEpHeaders,
		seenDedup:       make(map[string]bool),
	}
}

func dastOriginKey(u *url.URL) string {
	if u == nil {
		return ""
	}
	return strings.ToLower(u.Scheme) + "://" + canonicalHostPortWebBfsGo(u)
}

func (r *activeDastRunner) isOriginDead(orig string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.failByOrigin[orig] >= 4
}

func (r *activeDastRunner) recordOriginResult(orig string, ok bool) {
	if orig == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if ok {
		r.failByOrigin[orig] = 0
	} else {
		r.failByOrigin[orig]++
	}
}

func (r *activeDastRunner) hasSeen(key string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.seenDedup[key]
}

func (r *activeDastRunner) markSeen(key string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.seenDedup[key] {
		return false
	}
	r.seenDedup[key] = true
	return true
}

func (r *activeDastRunner) emitFinding(f ActiveDastFinding) {
	r.mu.Lock()
	r.findings = append(r.findings, f)
	r.mu.Unlock()
}

func (r *activeDastRunner) emitReflection(c ActiveDastReflectionCandidate) {
	r.mu.Lock()
	r.reflections = append(r.reflections, c)
	r.mu.Unlock()
}

func (r *activeDastRunner) isAllowedScope(u *url.URL) bool {
	return isURLAllowedByRunnerScopeGo(
		u,
		r.req.InScopeHosts,
		r.req.OutOfScope,
		r.explicitOrigins,
		r.allowLoopback,
		r.allowPrivate,
	)
}

func (r *activeDastRunner) doRequest(
	method, targetURL, contentType string,
	body []byte,
	extraHeaders map[string]string,
	includeAuth bool,
) (*dastHttpResp, error) {
	pu, err := url.Parse(targetURL)
	if err != nil || !r.isAllowedScope(pu) {
		return nil, fmt.Errorf("out_of_scope_or_invalid")
	}
	orig := dastOriginKey(pu)
	if r.isOriginDead(orig) {
		return nil, fmt.Errorf("origin_dead")
	}
	var rdr io.Reader
	if len(body) > 0 {
		rdr = bytes.NewReader(body)
	}
	hReq, err := http.NewRequest(method, targetURL, rdr)
	if err != nil {
		return nil, err
	}
	hReq.Header.Set("User-Agent", "DEADHAND-VulnAgent/0.1.0")
	hReq.Header.Set("Accept", "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8")
	if contentType != "" {
		hReq.Header.Set("Content-Type", contentType)
	}
	if includeAuth {
		for k, v := range r.req.AuthHeaders {
			if k != "" && v != "" && !strings.EqualFold(k, "proxy-authorization") {
				if strings.EqualFold(k, "host") {
					vTrim := strings.TrimSpace(v)
					vHost := vTrim
					if hOnly, _, sErr := net.SplitHostPort(vTrim); sErr == nil {
						vHost = hOnly
					}
					reqHost := normalizeHostTokenGo(hReq.URL.Hostname())
					vHostNorm := normalizeHostTokenGo(vHost)
					allowHostOverride := vHostNorm != "" && !isCloudMetadataAddrGo(vHostNorm) && !strings.ContainsAny(vTrim, "\r\n\x00 ")
					if allowHostOverride {
						if parseNormalizedIPGo(reqHost) != nil {
							if mappedIP, ok := r.vhostMap[vHostNorm]; ok && mappedIP != "" && mappedIP != reqHost {
								allowHostOverride = false
							}
						} else if len(r.explicitHosts) > 1 && vHostNorm != reqHost {
							allowHostOverride = false
						}
					}
					if allowHostOverride {
						hReq.Host = vTrim
					}
				} else {
					hReq.Header.Set(k, v)
				}
			}
		}
	}
	for k, v := range extraHeaders {
		if k != "" && !strings.EqualFold(k, "proxy-authorization") {
			if strings.EqualFold(k, "host") {
				hReq.Host = strings.TrimSpace(v)
			} else {
				hReq.Header.Set(k, v)
			}
		}
	}
	t0 := time.Now()
	resp, err := r.client.Do(hReq)
	elapsedUs := time.Since(t0).Microseconds()
	if err != nil {
		r.recordOriginResult(orig, false)
		return nil, err
	}
	defer resp.Body.Close()
	r.recordOriginResult(orig, true)
	rawBody, _ := io.ReadAll(io.LimitReader(resp.Body, 262144))
	return &dastHttpResp{
		Status:      resp.StatusCode,
		ContentType: resp.Header.Get("Content-Type"),
		ContentDisp: resp.Header.Get("Content-Disposition"),
		Location:    resp.Header.Get("Location"),
		Headers:     resp.Header,
		Body:        rawBody,
		ElapsedUs:   elapsedUs,
	}, nil
}

func (r *activeDastRunner) getOriginSoft200(u *url.URL) dastSoft200Cal {
	orig := dastOriginKey(u)
	r.mu.Lock()
	if c, ok := r.softByOrigin[orig]; ok {
		r.mu.Unlock()
		return c
	}
	r.mu.Unlock()
	cal := dastSoft200Cal{calibrated: true}
	p1 := orig + "/deadhand-dast-404-a9182"
	p2 := orig + "/deadhand-dast-404-b7341"
	resp1, e1 := r.doRequest("GET", p1, "", nil, nil, false)
	if e1 != nil {
		return dastSoft200Cal{}
	}
	if resp1.Status == 200 {
		resp2, e2 := r.doRequest("GET", p2, "", nil, nil, false)
		jit := 0
		if e2 == nil {
			d := len(resp1.Body) - len(resp2.Body)
			if d < 0 {
				d = -d
			}
			jit = d
		}
		cal.isSoft200 = true
		cal.status = 200
		cal.bodyLen = len(resp1.Body)
		cal.thresh = dualBaselineThresholdWebBfsGo(cal.bodyLen, jit)
		cal.structHash = structuralHashWebBfsGo(resp1.Body)
	}
	r.mu.Lock()
	r.softByOrigin[orig] = cal
	r.mu.Unlock()
	return cal
}

func isDastSoft200Clone(cal dastSoft200Cal, body []byte) bool {
	if !cal.isSoft200 || len(body) == 0 {
		return false
	}
	sh := structuralHashWebBfsGo(body)
	diff := len(body) - cal.bodyLen
	if diff < 0 {
		diff = -diff
	}
	maxSpan := cal.thresh
	if p20 := int(float64(cal.bodyLen) * 0.20); p20 > maxSpan {
		maxSpan = p20
	}
	return cal.structHash != 0 && sh == cal.structHash && diff <= maxSpan
}

func extractHiddenFormDefaultsGo(htmlBody []byte) map[string]string {
	out := make(map[string]string)
	lim := len(htmlBody)
	if lim > 65536 {
		lim = 65536
	}
	for _, tagB := range reDastHiddenTagGo.FindAll(htmlBody[:lim], 16) {
		nm := reDastInputNameGo.FindSubmatch(tagB)
		vl := reDastInputValGo.FindSubmatch(tagB)
		if len(nm) >= 2 && len(vl) >= 2 {
			k := string(nm[1])
			if _, exists := out[k]; !exists {
				out[k] = string(vl[1])
				if len(out) >= 8 {
					break
				}
			}
		}
	}
	return out
}

func (r *activeDastRunner) getFormDefaultsForHost(u *url.URL, hostK string) map[string]string {
	r.mu.Lock()
	if m, ok := r.formByHost[hostK]; ok {
		r.mu.Unlock()
		return m
	}
	r.mu.Unlock()
	origU := dastOriginKey(u) + "/"
	defs := make(map[string]string)
	if resp, err := r.doRequest("GET", origU, "", nil, nil, true); err == nil {
		defs = extractHiddenFormDefaultsGo(resp.Body)
	}
	r.mu.Lock()
	r.formByHost[hostK] = defs
	r.mu.Unlock()
	return defs
}

func (r *activeDastRunner) inspectVerboseDebugTrace(urlStr, hostK string, status int, body []byte) {
	if len(body) == 0 {
		return
	}
	lim := len(body)
	if lim > 65536 {
		lim = 65536
	}
	sample := string(body[:lim])
	for _, sig := range dastDebugSigsTable {
		if strings.Contains(sample, sig.Marker) && r.markSeen("dbg:"+hostK+":"+sig.Label) {
			cvss := 5.3
			if sig.Severity == "High" {
				cvss = 7.5
			} else if sig.Severity == "Low" {
				cvss = 3.7
			}
			mShort := sig.Marker
			if len(mShort) > 50 {
				mShort = mShort[:50]
			}
			r.emitFinding(ActiveDastFinding{
				Agent:       "DEADHAND-Web",
				Title:       fmt.Sprintf("[CONFIRMED] Verbose %s Disclosed (%s)", sig.Label, hostK),
				Category:    "Information Disclosure / Debug Mode",
				Severity:    sig.Severity,
				CVSS:        cvss,
				Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
				CWE:         "CWE-209",
				OWASP:       "A05:2021 - Security Misconfiguration",
				Asset:       urlStr,
				Evidence:    fmt.Sprintf("HTTP %d matched signature '%s' on %s", status, mShort, urlStr),
				RootCause:   fmt.Sprintf("Server javobida ochiq %s ma'lumotlari foydalanuvchiga qaytarilmoqda.", sig.Label),
				Remediation: "Production muhitida DEBUG rejimini o'chiring va ichki xatoliklarni umumiy xabar bilan yashiring.",
				QoD:         95,
			})
		}
	}
	uLowDbg := strings.ToLower(urlStr)
	if status >= 400 && !strings.HasSuffix(uLowDbg, ".js") && !strings.HasSuffix(uLowDbg, ".map") {
		if mSub := reDastNodeStackGo.FindStringSubmatch(sample); len(mSub) >= 2 && r.markSeen("dbg:"+hostK+":Node.js Stack Trace") {
			firstLine := strings.TrimSpace(mSub[1])
			if len(firstLine) > 80 {
				firstLine = truncateValidUTF8Go(strings.ToValidUTF8(firstLine, ""), 80)
			}
			r.emitFinding(ActiveDastFinding{
				Agent:       "DEADHAND-Web",
				Title:       fmt.Sprintf("[CONFIRMED] Verbose Node.js / Express Stack Trace Disclosed (%s)", hostK),
				Category:    "Information Disclosure / Debug Mode",
				Severity:    "Medium",
				CVSS:        5.3,
				Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
				CWE:         "CWE-209",
				OWASP:       "A05:2021 - Security Misconfiguration",
				Asset:       urlStr,
				Evidence:    fmt.Sprintf("HTTP %d matched V8 stack trace '%s' on %s", status, firstLine, urlStr),
				RootCause:   "Server xatolik javobida ichki Node.js/Express fayl yo'llari va V8 call-stack satrlari ochiq qaytarilmoqda.",
				Remediation: "NODE_ENV=production o'rnating va global error-handler orqali stack trace chiqishini o'chiring.",
				QoD:         95,
			})
		}
	}
}

func isDastRedirParam(p string) bool {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "url", "redirect", "redirect_uri", "redirect_url", "redirecturl", "next", "return", "returnurl", "return_to", "goto", "dest", "destination", "continue", "to", "target", "forward", "out", "callbackurl":
		return true
	}
	return false
}

func isDastPathParam(p string) bool {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "file", "filename", "path", "filepath", "doc", "document", "template", "tpl", "page", "view", "include", "load", "download", "report":
		return true
	}
	return false
}

func isSchemaIdentifierFieldGo(name string) bool {
	t := strings.TrimSpace(name)
	low := strings.ToLower(t)
	if low == "id" || low == "uuid" || strings.HasSuffix(low, "_id") || strings.HasSuffix(low, "-id") {
		return true
	}
	return len(t) >= 3 && (strings.HasSuffix(t, "Id") || strings.HasSuffix(t, "ID"))
}

func unpackEndpointCustomHeadersGo(ep ActiveDastEndpointInput) []string {
	seen := make(map[string]bool)
	var out []string
	addH := func(raw string) {
		h := strings.TrimSpace(raw)
		if len(h) < 3 || len(h) > 64 || strings.ContainsAny(h, " \t\r\n:") {
			return
		}
		hl := strings.ToLower(h)
		if hl == "authorization" || hl == "cookie" || hl == "host" || hl == "content-type" || hl == "content-length" {
			return
		}
		if !seen[hl] {
			seen[hl] = true
			out = append(out, h)
		}
	}
	for _, h := range ep.CustomHeaders {
		addH(h)
	}
	for _, rt := range ep.RiskTags {
		if len(rt) > 4 && strings.EqualFold(rt[:4], "hdr:") {
			addH(rt[4:])
		}
	}
	return out
}

func dastEndpointHeaderKeyGo(u *url.URL, method string) string {
	if u == nil {
		return ""
	}
	orig := canonicalOriginKeyGo(u)
	if orig == "" {
		return ""
	}
	mUp := strings.ToUpper(strings.TrimSpace(method))
	if mUp == "" {
		mUp = "GET"
	}
	return orig + "|" + mUp + "|" + u.Path
}

func (r *activeDastRunner) getEndpointCustomHeaders(u *url.URL, method string) map[string]string {
	hk := dastEndpointHeaderKeyGo(u, method)
	if hk == "" {
		return nil
	}
	r.epHeadersMu.RLock()
	defer r.epHeadersMu.RUnlock()
	src := r.epHeaders[hk]
	if len(src) == 0 {
		return nil
	}
	cp := make(map[string]string, len(src))
	for k, v := range src {
		cp[k] = v
	}
	return cp
}

func (r *activeDastRunner) sendParamProbe(
	method string,
	isApi bool,
	baseU *url.URL,
	params []string,
	formDefs map[string]string,
	targetParam string,
	probeVal string,
	defaultVal string,
) (*dastHttpResp, string, error) {
	custHdrs := r.getEndpointCustomHeaders(baseU, method)
	if method == "POST" || method == "PUT" || method == "PATCH" {
		if isApi {
			payload := make(map[string]string, len(params))
			for i, pk := range params {
				if i >= 8 {
					break
				}
				if defaultVal != "" && isSchemaIdentifierFieldGo(pk) {
					payload[pk] = "1"
				} else {
					payload[pk] = defaultVal
				}
			}
			if targetParam != "" {
				payload[targetParam] = probeVal
			}
			jb, _ := json.Marshal(payload)
			resp, err := r.doRequest(method, baseU.String(), "application/json", jb, custHdrs, true)
			return resp, baseU.String(), err
		}
		vals := url.Values{}
		for k, v := range formDefs {
			vals.Set(k, v)
		}
		for i, pk := range params {
			if i >= 8 {
				break
			}
			vals.Set(pk, defaultVal)
		}
		if targetParam != "" {
			vals.Set(targetParam, probeVal)
		}
		enc := vals.Encode()
		resp, err := r.doRequest(method, baseU.String(), "application/x-www-form-urlencoded", []byte(enc), custHdrs, true)
		return resp, baseU.String(), err
	}
	uCopy := *baseU
	qs := uCopy.Query()
	if targetParam != "" {
		qs.Set(targetParam, probeVal)
	}
	uCopy.RawQuery = qs.Encode()
	finalU := uCopy.String()
	resp, err := r.doRequest("GET", finalU, "", nil, custHdrs, true)
	return resp, finalU, err
}

func findDastSqlDriverError(bodyStr string) string {
	for _, m := range dastSqlDriverMarkers {
		if strings.Contains(bodyStr, m) {
			return m
		}
	}
	return ""
}

func (r *activeDastRunner) verifyQuoteParitySql(
	method string, isApi bool, baseU *url.URL, params []string,
	formDefs map[string]string, pName, hostK, baseStr string, softCal dastSoft200Cal,
) {
	if r.hasSeen("sqli:" + hostK + ":" + pName) {
		return
	}
	rAlnum, _, e1 := r.sendParamProbe(method, isApi, baseU, params, formDefs, pName, "deadhanddiag1", "deadhanddiag1")
	if e1 != nil {
		return
	}
	rOdd, uOdd, e2 := r.sendParamProbe(method, isApi, baseU, params, formDefs, pName, "deadhand'diag", "deadhanddiag1")
	if e2 != nil {
		return
	}
	r.inspectVerboseDebugTrace(uOdd, hostK, rOdd.Status, rOdd.Body)
	oddStr := string(rOdd.Body)
	alnumStr := string(rAlnum.Body)

	if drvSig := findDastSqlDriverError(oddStr); drvSig != "" && !strings.Contains(baseStr, drvSig) && !strings.Contains(alnumStr, drvSig) {
		rEven, _, e3 := r.sendParamProbe(method, isApi, baseU, params, formDefs, pName, "deadhand''diag", "deadhanddiag1")
		evenRecov := e3 == nil && findDastSqlDriverError(string(rEven.Body)) == ""
		if evenRecov || rOdd.Status >= 500 {
			if r.markSeen("sqli:" + hostK + ":" + pName) {
				r.emitFinding(ActiveDastFinding{
					Agent:       "DEADHAND-Web",
					Title:       fmt.Sprintf("[CONFIRMED] Unsanitized SQL Query Parameter via '%s' (%s)", pName, hostK),
					Category:    "SQL Injection (Quote-Parity Verified)",
					Severity:    "Critical",
					CVSS:        9.1,
					Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
					CWE:         "CWE-89",
					OWASP:       "A03:2021 - Injection",
					Asset:       baseU.String(),
					Evidence:    fmt.Sprintf("Param '%s': single-quote triggered '%s' (HTTP %d), baseline/escaped clean.", pName, drvSig, rOdd.Status),
					RootCause:   fmt.Sprintf("'%s' parametri SQL so'roviga prepared statement siz to'g'ridan-to'g'ri ulanmoqda.", pName),
					Remediation: "Barcha SQL so'rovlarda parameterized query (prepared statements) ishlating.",
					QoD:         98,
				})
			}
		}
		return
	}

	if rAlnum.Status == 200 && !isDastSoft200Clone(softCal, rAlnum.Body) && rOdd.Status >= 500 {
		rEven, _, e3 := r.sendParamProbe(method, isApi, baseU, params, formDefs, pName, "deadhand''diag", "deadhanddiag1")
		if e3 != nil || rEven.Status != 200 {
			return
		}
		dLen := len(rEven.Body) - len(rAlnum.Body)
		if dLen < 0 {
			dLen = -dLen
		}
		if structuralHashWebBfsGo(rEven.Body) != structuralHashWebBfsGo(rAlnum.Body) || dLen > dualBaselineThresholdWebBfsGo(len(rAlnum.Body), 0) {
			return
		}
		rCtrlDQ, _, e4 := r.sendParamProbe(method, isApi, baseU, params, formDefs, pName, "deadhand\"diag", "deadhanddiag1")
		rOdd2, _, e5 := r.sendParamProbe(method, isApi, baseU, params, formDefs, pName, "deadhand'diag", "deadhanddiag1")
		if e4 == nil && e5 == nil && rCtrlDQ.Status == 200 && rOdd2.Status >= 500 && r.markSeen("sqli:"+hostK+":"+pName) {
			r.emitFinding(ActiveDastFinding{
				Agent:       "DEADHAND-Web",
				Title:       fmt.Sprintf("[CONFIRMED] Differential Quote-Parity SQL Injection via '%s' (%s)", pName, hostK),
				Category:    "SQL Injection (Differential Parity)",
				Severity:    "Critical",
				CVSS:        9.1,
				Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
				CWE:         "CWE-89",
				OWASP:       "A03:2021 - Injection",
				Asset:       baseU.String(),
				Evidence:    fmt.Sprintf("2x Verified Parity on '%s': alnum=200, \"=200, '=HTTP %d, ''=200 (SQL literal recovery).", pName, rOdd.Status),
				RootCause:   fmt.Sprintf("'%s' parametri SQL string literali ichiga ekranlashtirilmasdan joylashtirilmoqda.", pName),
				Remediation: "SQL konkatenatsiyani olib tashlang va parameterized query (? / $1 / %s) qo'llang.",
				QoD:         96,
			})
		}
	}
}

func (r *activeDastRunner) verifyTemplateEval(
	method string, isApi bool, baseU *url.URL, params []string,
	formDefs map[string]string, pName, hostK, baseStr string,
) {
	if r.hasSeen("ssti:"+hostK+":"+pName) || strings.Contains(baseStr, "sp5033tx") || strings.Contains(baseStr, "tx_5033z") {
		return
	}
	probe := "sp{{7*719}}tx_${7*719}z"
	resp, uOut, err := r.sendParamProbe(method, isApi, baseU, params, formDefs, pName, probe, "deadhanddiag1")
	if err != nil || resp.Status >= 500 {
		return
	}
	bStr := string(resp.Body)
	var eng string
	if strings.Contains(bStr, "sp5033tx_") {
		eng = "Mustache/Jinja2/Twig ({{7*719}}->5033)"
	} else if strings.Contains(bStr, "tx_5033z") {
		eng = "EL/Freemarker/Thymeleaf (${7*719}->5033)"
	}
	if eng != "" && r.markSeen("ssti:"+hostK+":"+pName) {
		r.emitFinding(ActiveDastFinding{
			Agent:       "DEADHAND-Web",
			Title:       fmt.Sprintf("[CONFIRMED] Server-Side Template Expression Evaluation via '%s' (%s)", pName, hostK),
			Category:    "Server-Side Template Injection (SSTI)",
			Severity:    "Critical",
			CVSS:        9.3,
			Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			CWE:         "CWE-1336",
			OWASP:       "A03:2021 - Injection",
			Asset:       uOut,
			Evidence:    fmt.Sprintf("Arithmetic canary evaluated on '%s': %s (HTTP %d).", pName, eng, resp.Status),
			RootCause:   fmt.Sprintf("Foydalanuvchi kiritmasi '%s' server shablon dvigateliga ma'lumot emas, shablon sifatida uzatilgan.", pName),
			Remediation: "Foydalanuvchi kiritmasini shablon matniga konkatenatsiya qilmang; kontekst parametr sifatida uzating.",
			QoD:         99,
		})
	}
}

func (r *activeDastRunner) verifyOpenRedirect(baseU *url.URL, pName, hostK, baseLoc string) {
	if !isDastRedirParam(pName) || r.hasSeen("redir:"+hostK+":"+pName) {
		return
	}
	if baseLoc != "" {
		if bu, e := url.Parse(baseLoc); e == nil && strings.EqualFold(bu.Hostname(), "example.org") {
			return
		}
	}
	resp, uOut, err := r.sendParamProbe("GET", false, baseU, nil, nil, pName, "https://example.org/deadhand_check", "")
	if err != nil {
		return
	}
	if resp.Status == 301 || resp.Status == 302 || resp.Status == 303 || resp.Status == 307 || resp.Status == 308 {
		lu, lErr := url.Parse(resp.Location)
		if lErr == nil && strings.EqualFold(lu.Hostname(), "example.org") && r.markSeen("redir:"+hostK+":"+pName) {
			r.emitFinding(ActiveDastFinding{
				Agent:       "DEADHAND-Web",
				Title:       fmt.Sprintf("[CONFIRMED] Verified Open Redirect via '%s' Parameter (%s)", pName, hostK),
				Category:    "Open Redirect (Validated PoC)",
				Severity:    "Medium",
				CVSS:        6.1,
				Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
				CWE:         "CWE-601",
				OWASP:       "A01:2021 - Broken Access Control",
				Asset:       uOut,
				Evidence:    fmt.Sprintf("HTTP %d Location: %s on %s", resp.Status, resp.Location, uOut),
				RootCause:   fmt.Sprintf("'%s' parametri domen oq-ro'yxati tekshiruvisiz Location sarlavhasiga yo'naltirilgan.", pName),
				Remediation: "Redirect manzillarini faqat ruxsat etilgan nisbiy yo'llar yoki tasdiqlangan domenlar bilan cheklang.",
				QoD:         98,
			})
		}
	}
}

func (r *activeDastRunner) verifyPathBoundary(
	method string, isApi bool, baseU *url.URL, params []string,
	formDefs map[string]string, pName, hostK, baseStr string, softCal dastSoft200Cal,
) {
	if !isDastPathParam(pName) || r.hasSeen("lfi:"+hostK+":"+pName) {
		return
	}
	relProbe := strings.Repeat(".."+string('/'), 6) + "etc" + string('/') + "passwd"
	resp, uOut, err := r.sendParamProbe(method, isApi, baseU, params, formDefs, pName, relProbe, "index")
	if err != nil || resp.Status != 200 || isDastSoft200Clone(softCal, resp.Body) {
		return
	}
	bStr := string(resp.Body)
	if strings.Contains(bStr, "root:x:0:0:") && !strings.Contains(baseStr, "root:x:0:0:") && r.markSeen("lfi:"+hostK+":"+pName) {
		r.emitFinding(ActiveDastFinding{
			Agent:       "DEADHAND-Web",
			Title:       fmt.Sprintf("[CONFIRMED] Arbitrary Local File Read / Path Traversal via '%s' (%s)", pName, hostK),
			Category:    "Path Traversal / Local File Disclosure",
			Severity:    "Critical",
			CVSS:        8.6,
			Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
			CWE:         "CWE-22",
			OWASP:       "A01:2021 - Broken Access Control",
			Asset:       uOut,
			Evidence:    fmt.Sprintf("Relative boundary probe on '%s' disclosed OS account record marker (HTTP 200).", pName),
			RootCause:   fmt.Sprintf("'%s' fayl yo'li kanonik katalog chegarasi (realpath) bo'yicha tekshirilmagan.", pName),
			Remediation: "Fayl nomlarini qat'iy ID oq-ro'yxatiga bog'lang va realpath katalog chegarasini tekshiring.",
			QoD:         99,
		})
	}
}

func (r *activeDastRunner) probeParamReflection(
	method string, isApi bool, baseU *url.URL, params []string,
	formDefs map[string]string, pName, hostK, origK, baseStr string,
) {
	rCan, _, err := r.sendParamProbe(method, isApi, baseU, params, formDefs, pName, "deadhandcheck9182", "deadhandcheck9182")
	if err != nil || rCan.Status != 200 {
		return
	}
	if strings.Contains(strings.ToLower(rCan.ContentDisp), "attachment") {
		return
	}
	ctLow := strings.ToLower(rCan.ContentType)
	isRender := ctLow == "" || strings.Contains(ctLow, "text/html") || strings.Contains(ctLow, "application/xhtml") || strings.Contains(ctLow, "image/svg")
	if !isRender || !strings.Contains(string(rCan.Body), "deadhandcheck9182") || strings.Contains(baseStr, "deadhandcheck9182") {
		return
	}
	rRef, uRef, err2 := r.sendParamProbe(method, isApi, baseU, params, formDefs, pName, "sp7x\"'`</>", "deadhandcheck9182")
	if err2 != nil || rRef.Status != 200 || strings.Contains(strings.ToLower(rRef.ContentDisp), "attachment") {
		return
	}
	refStr := string(rRef.Body)
	if !strings.Contains(refStr, "sp7x") || strings.Contains(baseStr, "sp7x") {
		return
	}
	snippet := refStr
	if len(snippet) > 122880 {
		idx := strings.Index(snippet, "sp7x")
		st := idx - 16384
		if st < 0 {
			st = 0
		}
		for st < len(snippet) && (snippet[st]&0xC0) == 0x80 {
			st++
		}
		en := st + 122880
		if en >= len(snippet) {
			en = len(snippet)
		} else {
			for en > st && (snippet[en]&0xC0) == 0x80 {
				en--
			}
		}
		snippet = snippet[st:en]
	}
	snippet = strings.ToValidUTF8(snippet, "")
	r.emitReflection(ActiveDastReflectionCandidate{
		URL:         uRef,
		Host:        hostK,
		HostOrigin:  origK,
		Param:       pName,
		Method:      method,
		ContentType: rRef.ContentType,
		Marker:      "sp7x",
		BodySnippet: snippet,
	})
}

func isCsrfSkipParamGo(p string) bool {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "csrf", "csrf_token", "csrftoken", "_csrf", "_token", "authenticity_token", "__requestverificationtoken":
		return true
	}
	return false
}

func (r *activeDastRunner) probeEndpoint(ep ActiveDastEndpointInput) bool {
	uRaw := strings.TrimSpace(ep.URL)
	if !strings.HasPrefix(uRaw, "http://") && !strings.HasPrefix(uRaw, "https://") {
		return false
	}
	pu, err := url.Parse(uRaw)
	if err != nil || !r.isAllowedScope(pu) || isStaticSkipPathWebBfsGo(pu.Path) || isDestructivePathWebBfsGo(pu.Path) {
		return false
	}
	method := strings.ToUpper(strings.TrimSpace(ep.Method))
	if method == "" {
		method = "GET"
	}
	if method == "DELETE" {
		return false
	}
	hostK := strings.ToLower(strings.Trim(pu.Hostname(), "[]"))
	origK := canonicalHostPortWebBfsGo(pu)
	isApi := strings.EqualFold(ep.Category, "API") || strings.Contains(strings.ToLower(pu.Path), "/api/") ||
		method == "PUT" || method == "PATCH"

	seenP := make(map[string]bool)
	var params []string
	for k := range pu.Query() {
		if k != "" && !isCsrfSkipParamGo(k) && !seenP[k] {
			seenP[k] = true
			params = append(params, k)
		}
	}
	for _, k := range ep.Params {
		k = strings.TrimSpace(k)
		if k != "" && !isCsrfSkipParamGo(k) && !seenP[k] {
			seenP[k] = true
			params = append(params, k)
		}
	}
	for _, k := range ep.BodyFields {
		k = strings.TrimSpace(k)
		if k != "" && !isCsrfSkipParamGo(k) && !seenP[k] {
			seenP[k] = true
			params = append(params, k)
		}
	}
	if chList := unpackEndpointCustomHeadersGo(ep); len(chList) > 0 {
		hm := make(map[string]string, len(chList))
		for _, hn := range chList {
			if isSchemaIdentifierFieldGo(hn) {
				hm[hn] = "1"
			} else {
				hm[hn] = "deadhand_diag"
			}
		}
		if hk := dastEndpointHeaderKeyGo(pu, method); hk != "" {
			r.epHeadersMu.Lock()
			r.epHeaders[hk] = hm
			r.epHeadersMu.Unlock()
		}
	}

	var formDefs map[string]string
	if (method == "POST" || method == "PUT" || method == "PATCH") && !isApi {
		formDefs = r.getFormDefaultsForHost(pu, hostK)
	}

	rBase, _, bErr := r.sendParamProbe(method, isApi, pu, params, formDefs, "", "", "deadhandbase1")
	if bErr != nil {
		return false
	}
	r.inspectVerboseDebugTrace(uRaw, hostK, rBase.Status, rBase.Body)
	if len(r.req.AuthHeaders) > 0 && rBase.Status == 200 && len(rBase.Body) > 25 &&
		strings.Contains(strings.ToLower(rBase.ContentType), "application/json") {
		ccLow := strings.ToLower(rBase.Headers.Get("Cache-Control"))
		if !strings.Contains(ccLow, "no-store") && !strings.Contains(ccLow, "private") && r.markSeen("auth_cc:"+hostK) {
			ccDisp := rBase.Headers.Get("Cache-Control")
			if ccDisp == "" {
				ccDisp = "(missing)"
			}
			r.emitFinding(ActiveDastFinding{
				Agent:       "DEADHAND-Protocol",
				Title:       fmt.Sprintf("Authenticated API Response Missing 'Cache-Control: no-store' (%s)", hostK),
				Category:    "Cache Control Misconfiguration",
				Severity:    "Low",
				CVSS:        3.7,
				Vector:      "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N",
				CWE:         "CWE-524",
				OWASP:       "A05:2021 - Security Misconfiguration",
				Asset:       uRaw,
				Evidence:    fmt.Sprintf("Authenticated JSON 200 OK | Cache-Control: %s", ccDisp),
				RootCause:   "Avtorizatsiyalangan JSON API javobida 'Cache-Control: no-store' ko'rsatilmagan.",
				Remediation: "Maxfiy API javoblariga 'Cache-Control: no-store, private' sarlavhasini qo'shing.",
				QoD:         80,
			})
		}
	}
	if len(params) == 0 || rBase.Status >= 500 {
		return true
	}
	baseStr := string(rBase.Body)
	softCal := r.getOriginSoft200(pu)

	limit := len(params)
	if limit > 4 {
		limit = 4
	}
	for i := 0; i < limit; i++ {
		pName := params[i]
		if method == "GET" {
			r.verifyOpenRedirect(pu, pName, hostK, rBase.Location)
		}
		r.verifyQuoteParitySql(method, isApi, pu, params, formDefs, pName, hostK, baseStr, softCal)
		r.verifyTemplateEval(method, isApi, pu, params, formDefs, pName, hostK, baseStr)
		r.verifyPathBoundary(method, isApi, pu, params, formDefs, pName, hostK, baseStr, softCal)
		r.probeParamReflection(method, isApi, pu, params, formDefs, pName, hostK, origK, baseStr)
	}
	return true
}

func randomHexNonceGo(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

func hasXfhPoisonEvidenceGo(resp *dastHttpResp) (bool, string) {
	if resp == nil {
		return false, ""
	}
	if resp.Status >= 300 && resp.Status < 400 && resp.Location != "" {
		if lu, err := url.Parse(resp.Location); err == nil && strings.EqualFold(lu.Hostname(), "diag-host.deadhand.invalid") {
			return true, fmt.Sprintf("HTTP %d Location: %s", resp.Status, resp.Location)
		}
	}
	if resp.Status == 200 && strings.Contains(strings.ToLower(resp.ContentType), "html") {
		lim := len(resp.Body)
		if lim > 32768 {
			lim = 32768
		}
		if m := reDastXfhAttrGo.Find(resp.Body[:lim]); len(m) > 0 {
			ev := string(m)
			if len(ev) > 96 {
				ev = truncateValidUTF8Go(strings.ToValidUTF8(ev, ""), 96)
			}
			return true, "HTML link/meta reflected unkeyed host: " + ev
		}
	}
	return false, ""
}

func tlsSniServerNameGo(rawHost string) string {
	clean := strings.TrimRight(strings.Trim(strings.TrimSpace(rawHost), "[]"), ".")
	if clean == "" || net.ParseIP(clean) != nil {
		return ""
	}
	return clean
}

func (r *activeDastRunner) dialRawOriginConn(u *url.URL) (net.Conn, error) {
	if u == nil || !r.isAllowedScope(u) {
		return nil, fmt.Errorf("out_of_scope")
	}
	host := normalizeHostTokenGo(strings.Trim(u.Hostname(), "[]"))
	if host == "" {
		return nil, fmt.Errorf("empty_host")
	}
	port := effectivePortWebBfsGo(u)
	if port == "" {
		if strings.EqualFold(u.Scheme, "wss") {
			port = "443"
		} else if strings.EqualFold(u.Scheme, "ws") {
			port = "80"
		}
	}
	var rawConn net.Conn
	var err error
	if !r.hasProxy && r.dialFn != nil {
		ctx, cancel := context.WithTimeout(context.Background(), r.timeout)
		rawConn, err = r.dialFn(ctx, "tcp", net.JoinHostPort(host, port))
		cancel()
	} else {
		dialHost := host
		if ip, ok := r.vhostMap[host]; ok && ip != "" {
			if isCloudMetadataAddrGo(ip) {
				return nil, fmt.Errorf("cloud_metadata_blocked")
			}
			parsedVhIP := parseNormalizedIPGo(ip)
			for _, oos := range r.req.OutOfScope {
				if matchScopeRuleReconGo(ip, parsedVhIP, oos) || matchScopeRuleWebBfsGo(ip, parsedVhIP, oos) {
					return nil, fmt.Errorf("out_of_scope_vhost_ip")
				}
			}
			if !r.allowLoopback && isLoopbackHostOrIPGo(ip) {
				return nil, fmt.Errorf("unscoped_loopback_vhost_ip_blocked")
			}
			if isPrivateRFC1918OrULAGo(ip) &&
				!isPrivateAllowedForDialHostGo(host, ip, r.req.InScopeHosts, r.req.OutOfScope, r.explicitHosts) {
				return nil, fmt.Errorf("unscoped_private_vhost_ip_blocked")
			}
			dialHost = ip
		}
		addr := net.JoinHostPort(dialHost, port)
		rawConn, err = dialExplicitOrGlobalProxyTcpGo(addr, r.req.ProxyURL, r.timeout)
	}
	if err != nil {
		return nil, err
	}
	_ = rawConn.SetDeadline(time.Now().Add(r.timeout))
	if strings.EqualFold(u.Scheme, "https") || strings.EqualFold(u.Scheme, "wss") {
		tlsConn := tls.Client(rawConn, &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         tlsSniServerNameGo(host),
			NextProtos:         []string{"http/1.1"},
		})
		if err := tlsConn.Handshake(); err != nil {
			_ = rawConn.Close()
			return nil, err
		}
		return tlsConn, nil
	}
	return rawConn, nil
}

func (r *activeDastRunner) inspectRawWireRfc9112(u *url.URL, hostK string) {
	conn, err := r.dialRawOriginConn(u)
	if err != nil {
		return
	}
	defer conn.Close()
	reqPath := u.RequestURI()
	if reqPath == "" {
		reqPath = "/"
	}
	hostHdr := u.Host
	if hostHdr == "" {
		hostHdr = hostK
	}
	if strings.ContainsAny(reqPath+hostHdr, "\r\n") {
		return
	}
	wireReq := fmt.Sprintf(
		"HEAD %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: DEADHAND-Framing-Audit/0.1.0\r\nConnection: close\r\n\r\n",
		reqPath, hostHdr,
	)
	if _, err := conn.Write([]byte(wireReq)); err != nil {
		return
	}
	br := bufio.NewReaderSize(io.LimitReader(conn, 65536), 16384)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.HasPrefix(statusLine, "HTTP/") {
		return
	}
	statusCode := 0
	if stParts := strings.Fields(statusLine); len(stParts) >= 2 {
		_, _ = fmt.Sscanf(stParts[1], "%d", &statusCode)
	}
	hdrMap := make(map[string][]string)
	for i := 0; i < 96; i++ {
		ln, lErr := br.ReadString('\n')
		ln = strings.TrimRight(ln, "\r\n")
		if ln == "" {
			break
		}
		if idx := strings.IndexByte(ln, ':'); idx > 0 {
			hk := ln[:idx]
			hv := strings.TrimSpace(ln[idx+1:])
			hdrMap[hk] = append(hdrMap[hk], hv)
		}
		if lErr != nil {
			break
		}
	}
	frList := AuditHttpRfc9112FramingGo([]HttpFramingInput{{
		Asset:      u.String(),
		RawHeaders: hdrMap,
		StatusCode: statusCode,
	}})
	for _, ff := range frList {
		if r.markSeen("rfc9112:" + hostK + ":" + ff.RuleID) {
			cvss := 7.5
			if ff.Severity == "Medium" {
				cvss = 5.3
			}
			r.emitFinding(ActiveDastFinding{
				Agent:       "DEADHAND-Protocol",
				Title:       fmt.Sprintf("[CONFIRMED] HTTP/1.1 RFC 9112 Framing Ambiguity %s (%s)", ff.RuleID, hostK),
				Category:    "HTTP/1.1 RFC 9112 Framing Anomaly",
				Severity:    ff.Severity,
				CVSS:        cvss,
				Vector:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N",
				CWE:         ff.CWE,
				OWASP:       "A05:2021 - Security Misconfiguration",
				Asset:       u.String(),
				Evidence:    ff.Detail,
				RootCause:   "Reverse-proxy yoki origin server RFC 9112 framing sarlavhalarini (CL/TE) ziddiyatli uzatmoqda.",
				Remediation: "RFC 9112 §6.3 ga muvofiq bitta javobda Content-Length va Transfer-Encoding birga yuborilishini bloklang.",
				QoD:         ff.ConfidenceQoD,
			})
		}
	}
}

func (r *activeDastRunner) auditOriginHttpSurface(svcURL string) bool {
	pu, err := url.Parse(strings.TrimSpace(svcURL))
	if err != nil || !r.isAllowedScope(pu) {
		return false
	}
	hostK := strings.ToLower(strings.Trim(pu.Hostname(), "[]"))
	orig := dastOriginKey(pu)
	if !r.markSeen("svc_surface:" + orig) {
		return false
	}

	if rOpt, eOpt := r.doRequest("OPTIONS", svcURL, "", nil, nil, false); eOpt == nil {
		allow := strings.ToUpper(rOpt.Headers.Get("Allow") + "," + rOpt.Headers.Get("Public"))
		if strings.Contains(allow, "TRACE") && r.markSeen("opt:"+orig) {
			traceToken := "spdiag-" + randomHexNonceGo(4)
			if rTr, eTr := r.doRequest("TRACE", svcURL, "", nil, map[string]string{"X-DeadHand-Diag": traceToken}, false); eTr == nil {
				if rTr.Status == 200 && strings.Contains(string(rTr.Body), traceToken) {
					r.emitFinding(ActiveDastFinding{
						Agent:       "DEADHAND-Protocol",
						Title:       fmt.Sprintf("[CONFIRMED] HTTP TRACE Method Active (%s)", hostK),
						Category:    "HTTP Method Misconfiguration",
						Severity:    "Low",
						CVSS:        3.7,
						Vector:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
						CWE:         "CWE-749",
						OWASP:       "A05:2021 - Security Misconfiguration",
						Asset:       svcURL,
						Evidence:    fmt.Sprintf("TRACE %s returned HTTP 200 echoing X-DeadHand-Diag header", svcURL),
						RootCause:   "Veb-server TRACE diagnostika metodiga so'rov sarlavhalarini tanada aks ettirishga ruxsat bermoqda.",
						Remediation: "Web server konfiguratsiyasida TRACE/TRACK metodlarini o'chiring (`TraceEnable Off`).",
						QoD:         95,
					})
				}
			}
		}
	}

	cbNonce := randomHexNonceGo(5)
	uCb := *pu
	if uCb.Path == "" {
		uCb.Path = "/"
	}
	qCb := uCb.Query()
	qCb.Set("_spcb", cbNonce)
	uCb.RawQuery = qCb.Encode()
	cbURL := uCb.String()

	rXfh, eXfh := r.doRequest("GET", cbURL, "", nil, map[string]string{"X-Forwarded-Host": "diag-host.deadhand.invalid"}, false)
	if eXfh == nil {
		if hit, ev := hasXfhPoisonEvidenceGo(rXfh); hit {
			persisted := false
			if rClean, eCl := r.doRequest("GET", cbURL, "", nil, nil, false); eCl == nil {
				if pHit, _ := hasXfhPoisonEvidenceGo(rClean); pHit {
					persisted = true
				}
			}
			if persisted && r.markSeen("cp_pers:"+orig) {
				r.emitFinding(ActiveDastFinding{
					Agent:       "DEADHAND-Protocol",
					Title:       fmt.Sprintf("[CONFIRMED] Persistent Web Cache Poisoning via X-Forwarded-Host (%s)", hostK),
					Category:    "Web Cache Poisoning (Unkeyed Header)",
					Severity:    "High",
					CVSS:        8.1,
					Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:H",
					CWE:         "CWE-444",
					OWASP:       "A05:2021 - Security Misconfiguration",
					Asset:       cbURL,
					Evidence:    fmt.Sprintf("Clean follow-up GET served poisoned response without X-Forwarded-Host (%s).", ev),
					RootCause:   "Kesh qatlami X-Forwarded-Host sarlavhasini kesh kalitiga kiritmasdan HTML/Redirect javobini keshlagan.",
					Remediation: "X-Forwarded-Host ni faqat ishonchli proksidan qabul qiling yoki Vary sarlavhasi / qat'iy canonical host o'rnating.",
					QoD:         99,
				})
			} else if !persisted && r.markSeen("xfh_ref:"+orig) {
				r.emitFinding(ActiveDastFinding{
					Agent:       "DEADHAND-Web",
					Title:       fmt.Sprintf("[CONFIRMED] Unvalidated X-Forwarded-Host Link/Redirect Generation (%s)", hostK),
					Category:    "Host Header / Cache-Poisoning Candidate",
					Severity:    "Medium",
					CVSS:        6.5,
					Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
					CWE:         "CWE-346",
					OWASP:       "A05:2021 - Security Misconfiguration",
					Asset:       svcURL,
					Evidence:    ev + " on X-Forwarded-Host: diag-host.deadhand.invalid",
					RootCause:   "Ilova X-Forwarded-Host qiymatini tekshirmasdan havola yoki Location sarlavhasida ishlatmoqda.",
					Remediation: "Canonical SERVER_NAME / ALLOWED_HOSTS oq-ro'yxatini majburiy qiling.",
					QoD:         95,
				})
			}
		}
	}

	r.inspectRawWireRfc9112(pu, hostK)
	return true
}

func (r *activeDastRunner) performRfc6455Handshake(u *url.URL, originHdr string, includeAuth bool) (int, bool) {
	conn, err := r.dialRawOriginConn(u)
	if err != nil {
		return 0, false
	}
	defer conn.Close()

	keyBytes := make([]byte, 16)
	if _, err := rand.Read(keyBytes); err != nil {
		for i := range keyBytes {
			keyBytes[i] = byte(0x41 + i)
		}
	}
	wsKey := base64.StdEncoding.EncodeToString(keyBytes)
	sh := sha1.New()
	_, _ = sh.Write([]byte(wsKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	expAccept := base64.StdEncoding.EncodeToString(sh.Sum(nil))

	reqURI := u.RequestURI()
	if reqURI == "" {
		reqURI = "/"
	}
	hostHdr := u.Host
	if hostHdr == "" {
		hostHdr = u.Hostname()
	}
	if strings.ContainsAny(reqURI+hostHdr+originHdr, "\r\n") {
		return 0, false
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "GET %s HTTP/1.1\r\n", reqURI)
	fmt.Fprintf(&sb, "Host: %s\r\n", hostHdr)
	sb.WriteString("Upgrade: websocket\r\n")
	sb.WriteString("Connection: Upgrade\r\n")
	fmt.Fprintf(&sb, "Sec-WebSocket-Key: %s\r\n", wsKey)
	sb.WriteString("Sec-WebSocket-Version: 13\r\n")
	fmt.Fprintf(&sb, "Origin: %s\r\n", originHdr)
	sb.WriteString("User-Agent: DEADHAND-WS-Audit/0.1.0\r\n")
	if includeAuth {
		for k, v := range r.req.AuthHeaders {
			if strings.EqualFold(strings.TrimSpace(k), "cookie") && v != "" && !strings.ContainsAny(k+v, "\r\n") {
				fmt.Fprintf(&sb, "Cookie: %s\r\n", v)
			}
		}
	}
	sb.WriteString("\r\n")
	if _, err := conn.Write([]byte(sb.String())); err != nil {
		return 0, false
	}
	br := bufio.NewReaderSize(io.LimitReader(conn, 65536), 8192)
	stLine, err := br.ReadString('\n')
	if err != nil || !strings.HasPrefix(stLine, "HTTP/") {
		return 0, false
	}
	status := 0
	parts := strings.Fields(stLine)
	if len(parts) >= 2 {
		_, _ = fmt.Sscanf(parts[1], "%d", &status)
	}
	gotAccept := ""
	gotUpgrade := ""
	for i := 0; i < 64; i++ {
		ln, lErr := br.ReadString('\n')
		ln = strings.TrimRight(ln, "\r\n")
		if ln == "" {
			break
		}
		if idx := strings.IndexByte(ln, ':'); idx > 0 {
			hk := strings.ToLower(strings.TrimSpace(ln[:idx]))
			hv := strings.TrimSpace(ln[idx+1:])
			if hk == "sec-websocket-accept" {
				gotAccept = hv
			} else if hk == "upgrade" {
				gotUpgrade = hv
			}
		}
		if lErr != nil {
			break
		}
	}
	valid := status == 101 && gotAccept == expAccept && strings.EqualFold(gotUpgrade, "websocket")
	return status, valid
}

func isPrivilegedWsPathGo(p string) bool {
	pl := strings.ToLower(p)
	for _, seg := range []string{"/admin", "/internal", "/account", "/private", "/manage", "/console"} {
		if strings.Contains(pl, seg) {
			return true
		}
	}
	return false
}

func (r *activeDastRunner) auditWebSocketOrigin(wsRaw string) bool {
	s := strings.TrimSpace(wsRaw)
	if strings.HasPrefix(s, "ws://") {
		s = "http://" + s[5:]
	} else if strings.HasPrefix(s, "wss://") {
		s = "https://" + s[6:]
	}
	pu, err := url.Parse(s)
	if err != nil || !r.isAllowedScope(pu) {
		return false
	}
	if pu.Path == "" {
		pu.Path = "/ws"
	}
	if !r.markSeen("ws_probe:" + pu.String()) {
		return false
	}
	hostK := strings.ToLower(strings.Trim(pu.Hostname(), "[]"))
	extOrigin := "https://diag-ws.deadhand.invalid"
	hasCookieAuth := false
	for k, v := range r.req.AuthHeaders {
		if strings.EqualFold(strings.TrimSpace(k), "cookie") && strings.TrimSpace(v) != "" {
			hasCookieAuth = true
			break
		}
	}

	if hasCookieAuth {
		stAuth, okAuth := r.performRfc6455Handshake(pu, extOrigin, true)
		if !okAuth || stAuth != 101 {
			return true
		}
		stGuest, okGuest := r.performRfc6455Handshake(pu, extOrigin, false)
		if (!okGuest || stGuest != 101) && r.markSeen("cswsh:"+hostK+":"+pu.Path) {
			r.emitFinding(ActiveDastFinding{
				Agent:       "DEADHAND-Protocol",
				Title:       fmt.Sprintf("[CONFIRMED] Cross-Site WebSocket Hijacking (CSWSH) on '%s' (%s)", pu.Path, hostK),
				Category:    "Cross-Site WebSocket Hijacking",
				Severity:    "High",
				CVSS:        8.1,
				Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
				CWE:         "CWE-1385",
				OWASP:       "A01:2021 - Broken Access Control",
				Asset:       wsRaw,
				Evidence:    fmt.Sprintf("RFC 6455 HTTP 101 accepted external Origin '%s' with session auth while guest got HTTP %d.", extOrigin, stGuest),
				RootCause:   "WebSocket handshake vaqtida Origin sarlavhasi va CSRF token tekshirilmagan.",
				Remediation: "RFC 6455 handshake bosqichida Origin sarlavhasini qat'iy oq-ro'yxat bilan tekshiring va bir martalik handshake token ishlating.",
				QoD:         99,
			})
			return true
		}
	}

	if isPrivilegedWsPathGo(pu.Path) {
		stPriv, okPriv := r.performRfc6455Handshake(pu, extOrigin, false)
		if okPriv && stPriv == 101 && r.markSeen("cswsh_priv:"+hostK+":"+pu.Path) {
			r.emitFinding(ActiveDastFinding{
				Agent:       "DEADHAND-Protocol",
				Title:       fmt.Sprintf("[CONFIRMED] Unauthenticated Privileged WebSocket Cross-Origin Handshake on '%s' (%s)", pu.Path, hostK),
				Category:    "WebSocket Origin Validation Missing",
				Severity:    "High",
				CVSS:        7.5,
				Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N",
				CWE:         "CWE-1385",
				OWASP:       "A01:2021 - Broken Access Control",
				Asset:       wsRaw,
				Evidence:    fmt.Sprintf("RFC 6455 HTTP 101 + valid Sec-WebSocket-Accept accepted external Origin '%s' on privileged path '%s'.", extOrigin, pu.Path),
				RootCause:   "Maxfiy WebSocket kanalida autentifikatsiya va Origin sarlavhasi tekshiruvi mavjud emas.",
				Remediation: "WebSocket ulanishidan oldin sessiya/token autentifikatsiyasi va Origin tekshiruvini majburiy qiling.",
				QoD:         95,
			})
		}
	}
	return true
}

func RunStandaloneActiveDastGo(req ActiveDastRequest) ActiveDastReport {
	runner := newActiveDastRunner(req)
	defer runner.transport.CloseIdleConnections()

	workers := req.Concurrency
	if workers < 1 || workers > 24 {
		workers = 8
	}

	wsSet := make(map[string]bool)
	var wsTargets []string
	for _, wu := range req.WebSocketURLs {
		wu = strings.TrimSpace(wu)
		if wu != "" && !wsSet[wu] {
			wsSet[wu] = true
			wsTargets = append(wsTargets, wu)
		}
	}
	for _, ep := range req.Endpoints {
		u := strings.TrimSpace(ep.URL)
		if (strings.HasPrefix(u, "ws://") || strings.HasPrefix(u, "wss://")) && !wsSet[u] {
			wsSet[u] = true
			wsTargets = append(wsTargets, u)
		}
	}
	for i, svc := range req.HttpServices {
		if i >= 10 {
			break
		}
		if pu, err := url.Parse(strings.TrimSpace(svc)); err == nil && pu.Host != "" {
			wsCand := dastOriginKey(pu) + "/ws"
			if !wsSet[wsCand] {
				wsSet[wsCand] = true
				wsTargets = append(wsTargets, wsCand)
			}
		}
	}

	epCh := make(chan ActiveDastEndpointInput, len(req.Endpoints))
	for i, ep := range req.Endpoints {
		if i >= 64 {
			break
		}
		epCh <- ep
	}
	close(epCh)

	var epProbed int
	var cntMu sync.Mutex
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ep := range epCh {
				if runner.probeEndpoint(ep) {
					cntMu.Lock()
					epProbed++
					cntMu.Unlock()
				}
			}
		}()
	}
	wg.Wait()

	svcProbed := 0
	for i, svc := range req.HttpServices {
		if i >= 12 {
			break
		}
		if runner.auditOriginHttpSurface(svc) {
			svcProbed++
		}
	}

	wsProbed := 0
	for i, wu := range wsTargets {
		if i >= 16 {
			break
		}
		if runner.auditWebSocketOrigin(wu) {
			wsProbed++
		}
	}

	if runner.findings == nil {
		runner.findings = []ActiveDastFinding{}
	}
	return ActiveDastReport{
		ABI:              1000,
		EndpointsProbed:  epProbed,
		ServicesProbed:   svcProbed,
		WebSocketsProbed: wsProbed,
		Findings:         runner.findings,
		Reflections:      runner.reflections,
	}
}

func RunStandaloneActiveDastFromFileGo(jsonPath string) (ActiveDastReport, error) {
	raw, err := readJsonFileOrStdinGo(jsonPath)
	if err != nil {
		return ActiveDastReport{ABI: 1000, Findings: []ActiveDastFinding{}}, err
	}
	var req ActiveDastRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return ActiveDastReport{ABI: 1000, Findings: []ActiveDastFinding{}}, err
	}
	return RunStandaloneActiveDastGo(req), nil
}












