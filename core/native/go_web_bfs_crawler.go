// DEADHAND Standalone Go HTTP/2 Smart BFS Web, OpenAPI, GraphQL & Parameter Crawler (ABI=1000)
// SPDX-License-Identifier: MIT
// Operates 100% standalone with zero external CLI tools (no katana/hakrawler/ffuf/arjun required).
package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/textproto"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

type WebBfsCrawlRequest struct {
	BaseURL         string            `json:"base_url"`
	ApexDomain      string            `json:"apex_domain"`
	InScopeHosts    []string          `json:"in_scope_hosts,omitempty"`
	OutOfScope      []string          `json:"out_of_scope,omitempty"`
	VHostIPMap      map[string]string `json:"vhost_ip_map,omitempty"`
	ProxyURL        string            `json:"proxy_url,omitempty"`
	CustomHeaders   map[string]string `json:"custom_headers,omitempty"`
	SeedHTML        string            `json:"seed_html,omitempty"`
	MaxDepth        int               `json:"max_depth,omitempty"`
	MaxPages        int               `json:"max_pages,omitempty"`
	Concurrency     int               `json:"concurrency,omitempty"`
	TimeoutMs       int               `json:"timeout_ms,omitempty"`
	ProbeOpenAPI    bool              `json:"probe_openapi"`
	ProbeDiffParams bool              `json:"probe_diff_params"`
}

type WebBfsEndpoint struct {
	URL         string   `json:"url"`
	Method      string   `json:"method"`
	Params      []string `json:"params,omitempty"`
	Source      string   `json:"source"`
	StatusCode  int      `json:"status_code,omitempty"`
	CSRFMissing bool     `json:"csrf_missing,omitempty"`
}

type WebBfsFinding struct {
	Module      string  `json:"module"`
	Title       string  `json:"title"`
	Category    string  `json:"category"`
	Severity    string  `json:"severity"`
	CVSS        float64 `json:"cvss"`
	Vector      string  `json:"vector"`
	CWE         string  `json:"cwe"`
	Asset       string  `json:"asset"`
	Evidence    string  `json:"evidence"`
	Description string  `json:"description"`
	Remediation string  `json:"remediation"`
}

type WebBfsCrawlReport struct {
	ABI               int              `json:"abi"`
	BaseURL           string           `json:"base_url"`
	CalibratedSoft200 bool             `json:"calibrated_soft200"`
	BaselineStatus    int              `json:"baseline_status"`
	BaselineLen       int              `json:"baseline_len"`
	BaselineThreshold int              `json:"baseline_threshold"`
	PagesCrawled      int              `json:"pages_crawled"`
	Endpoints         []WebBfsEndpoint `json:"endpoints"`
	JSBundles         []string         `json:"js_bundles"`
	DiscoveredHosts   []string         `json:"discovered_hosts"`
	HTMLComments      []string         `json:"html_comments,omitempty"`
	Findings          []WebBfsFinding  `json:"findings,omitempty"`
}

var (
	reWebTitleGo       = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	reWebHrefGo        = regexp.MustCompile(`(?is)<(a|link)\b[^>]*?\bhref\s*=\s*(?:["']([^"'#>\s]+)["']|([^"'>\s#]+))[^>]*>`)
	reWebScriptSrcGo   = regexp.MustCompile(`(?is)<script\b[^>]*?\bsrc\s*=\s*(?:["']([^"'>\s]+)["']|([^"'>\s]+))[^>]*>`)
	reWebInlineScGo    = regexp.MustCompile(`(?is)<script\b[^>]*>(.*?)</script>`)
	reWebFormBlockGo   = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form>`)
	reWebAttrActionGo  = regexp.MustCompile(`(?is)\baction\s*=\s*(?:["']([^"'>]*)["']|([^"'>\s]+))`)
	reWebAttrMethodGo  = regexp.MustCompile(`(?is)\bmethod\s*=\s*(?:["']([a-zA-Z]+)["']|([a-zA-Z]+))`)
	reWebInputNameGo   = regexp.MustCompile(`(?is)<(?:input|select|textarea)\b[^>]*?\bname\s*=\s*(?:["']([^"'>\s]+)["']|([^"'>\s/]+))`)
	reWebFormActionGo  = regexp.MustCompile(`(?is)<(?:button|input)\b[^>]*?\bformaction\s*=\s*(?:["']([^"'>\s]+)["']|([^"'>\s]+))`)
	reWebMetaRefreshGo = regexp.MustCompile(`(?is)<meta\b[^>]*?\bcontent\s*=\s*["'][^"']*?\burl\s*=\s*([^"'\s;>]+)`)
	reWebHtmlCommentGo = regexp.MustCompile(`(?is)<!--(.*?)-->`)
	reWebCommentKwGo   = regexp.MustCompile(`(?i)\b(?:todo|fixme|api_key|apikey|secret|token|password|passwd|debug|staging|internal|legacy)\b`)
	reWebInlineEpGo    = regexp.MustCompile(`["'` + "`" + `]((?:/api/v\d+/|/api/|/v1/|/v2/|/v3/|/graphql|/auth/|/admin/|/internal/)[a-zA-Z0-9_\-/.?=&{}]+)["'` + "`" + `]`)
	reWebNextDataGo    = regexp.MustCompile(`(?is)<script[^>]+id=["']__NEXT_DATA__["'][^>]*>(.*?)</script>`)
	reWebSitemapLocGo  = regexp.MustCompile(`(?is)<loc>\s*([^<\s]+)\s*</loc>`)
	reWebHtmxAttrGo    = regexp.MustCompile(`(?is)\bhx-(get|post|put|delete|patch)\s*=\s*(?:["']([^"'<>]{1,400})["']|([^\s"'<>]+))`)
)

func structuralHashWebBfsGo(data []byte) uint64 {
	pos := 0
	for pos < len(data) && data[pos] <= 0x20 {
		pos++
	}
	if pos >= len(data) {
		return 0
	}
	var h uint64 = 14695981039346656037
	mix := func(b byte) {
		h ^= uint64(b)
		h *= 1099511628211
	}
	first := data[pos]
	if first == '{' || first == '[' {
		inStr := false
		esc := false
		var keyBuf [48]byte
		keyLen := 0
		for i := pos; i < len(data); i++ {
			c := data[i]
			if inStr {
				if esc {
					esc = false
				} else if c == '\\' {
					esc = true
				} else if c == '"' {
					inStr = false
					k := i + 1
					for k < len(data) && data[k] <= 0x20 {
						k++
					}
					if k < len(data) && data[k] == ':' {
						mix('"')
						for m := 0; m < keyLen; m++ {
							mix(keyBuf[m])
						}
						mix(':')
					}
					keyLen = 0
				} else if keyLen < len(keyBuf) {
					if c >= 'A' && c <= 'Z' {
						c += 32
					}
					keyBuf[keyLen] = c
					keyLen++
				}
			} else if c == '"' {
				inStr = true
				keyLen = 0
			} else if c == '{' || c == '}' || c == '[' || c == ']' {
				mix(c)
			}
		}
		return h
	}
	mixedCount := 0
	for i := pos; i < len(data); i++ {
		if i+3 < len(data) && data[i] == '<' && data[i+1] == '!' && data[i+2] == '-' && data[i+3] == '-' {
			k := i + 4
			closed := false
			for k+2 < len(data) {
				if data[k] == '-' && data[k+1] == '-' && data[k+2] == '>' {
					i = k + 2
					closed = true
					break
				}
				k++
			}
			if !closed {
				break
			}
			continue
		}
		if data[i] == '<' && i+1 < len(data) {
			k := i + 1
			closing := false
			if data[k] == '/' {
				closing = true
				k++
			}
			if k < len(data) && ((data[k] >= 'a' && data[k] <= 'z') || (data[k] >= 'A' && data[k] <= 'Z')) {
				mix('<')
				if closing {
					mix('/')
				}
				tlen := 0
				for k < len(data) && tlen < 24 {
					tc := data[k]
					ok := (tc >= 'a' && tc <= 'z') || (tc >= 'A' && tc <= 'Z') || (tc >= '0' && tc <= '9')
					if !ok {
						break
					}
					if tc >= 'A' && tc <= 'Z' {
						tc += 32
					}
					mix(tc)
					k++
					tlen++
				}
				mixedCount++
				inSQ := false
				inDQ := false
				for k < len(data) {
					ch := data[k]
					if ch == '\'' && !inDQ {
						inSQ = !inSQ
					} else if ch == '"' && !inSQ {
						inDQ = !inDQ
					} else if ch == '>' && !inSQ && !inDQ {
						break
					}
					k++
				}
				if k < len(data) {
					i = k
				} else {
					i = len(data) - 1
				}
			}
		}
	}
	if mixedCount == 0 {
		// Plain-text body: hash first word of each line + structural delimiters so
		// plain-text Soft-200 ("Not found") never collides with /.git/HEAD, /.env, or /robots.txt.
		lineStart := true
		wLen := 0
		for i := pos; i < len(data) && i < pos+4096; i++ {
			c := data[i]
			if c == '\n' {
				mix('\n')
				lineStart = true
				wLen = 0
				continue
			}
			if c <= 0x20 {
				if wLen > 0 {
					lineStart = false
				}
				continue
			}
			if c == ':' || c == '=' || c == '[' || c == ']' {
				mix(c)
				lineStart = false
				continue
			}
			if lineStart && wLen < 16 {
				if c >= 'A' && c <= 'Z' {
					c += 32
				}
				mix(c)
				wLen++
			}
		}
	}
	return h
}

func dualBaselineThresholdWebBfsGo(baseLen int, baseJitter int) int {
	thr := 500
	if baseJitter*4 > thr {
		thr = baseJitter * 4
	}
	pct12 := int(float64(baseLen) * 0.12)
	if pct12 > thr {
		thr = pct12
	}
	return thr
}

func truncateValidUTF8Go(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func extractTitleWebBfsGo(body []byte) string {
	lim := len(body)
	if lim > 32768 {
		lim = 32768
	}
	m := reWebTitleGo.FindSubmatch(body[:lim])
	if len(m) >= 2 {
		t := strings.TrimSpace(string(m[1]))
		return truncateValidUTF8Go(t, 120)
	}
	return ""
}

func isDestructivePathWebBfsGo(raw string) bool {
	low := strings.ToLower(raw)
	for _, bad := range []string{
		"/logout", "/signout", "/sign-out", "/log-out", "action=logout",
		"/account/delete", "/user/delete", "/unsubscribe", "/destroy",
	} {
		if strings.Contains(low, bad) {
			return true
		}
	}
	return false
}

func isStaticSkipPathWebBfsGo(pathStr string) bool {
	low := strings.ToLower(pathStr)
	for _, ext := range []string{
		".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
		".woff", ".woff2", ".ttf", ".eot", ".pdf", ".zip", ".rar", ".7z",
		".tar", ".gz", ".mp4", ".mp3", ".webm", ".avi", ".mkv", ".m3u8",
		".ts", ".mpd", ".m4s", ".wasm",
	} {
		if strings.HasSuffix(low, ext) {
			return true
		}
	}
	return false
}

func isAnalyticsJSWebBfsGo(u string) bool {
	low := strings.ToLower(u)
	for _, ag := range []string{
		"googletagmanager.com", "google-analytics.com", "mc.yandex.ru",
		"connect.facebook.net", "doubleclick.net", "cloudflareinsights.com", "hotjar.com",
	} {
		if strings.Contains(low, ag) {
			return true
		}
	}
	return false
}

func effectivePortWebBfsGo(u *url.URL) string {
	if u == nil {
		return ""
	}
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	if strings.EqualFold(u.Scheme, "http") {
		return "80"
	}
	return ""
}

func canonicalHostPortWebBfsGo(u *url.URL) string {
	if u == nil {
		return ""
	}
	h := strings.ToLower(u.Hostname())
	if strings.Contains(h, ":") {
		h = "[" + h + "]"
	}
	p := u.Port()
	if p == "" || (strings.EqualFold(u.Scheme, "http") && p == "80") || (strings.EqualFold(u.Scheme, "https") && p == "443") {
		return h
	}
	return h + ":" + p
}

func matchScopeRuleWebBfsGo(hostClean string, parsedIP net.IP, rawRule string) bool {
	if parsedIP == nil {
		parsedIP = parseNormalizedIPGo(hostClean)
	}
	return matchScopeRuleReconGo(hostClean, parsedIP, rawRule)
}

func isHostInScopeWebBfsGo(hostRaw string, req *WebBfsCrawlRequest, baseHost string) bool {
	h := normalizeHostTokenGo(hostRaw)
	if h == "" {
		return false
	}
	parsedIP := parseNormalizedIPGo(h)
	for _, oos := range req.OutOfScope {
		if matchScopeRuleWebBfsGo(h, parsedIP, oos) {
			return false
		}
	}
	if h == baseHost {
		return true
	}
	for _, ins := range req.InScopeHosts {
		if matchInScopeRuleReconGo(h, parsedIP, ins) {
			return true
		}
	}
	if len(req.InScopeHosts) == 0 {
		apex := strings.ToLower(strings.TrimSpace(req.ApexDomain))
		if apex != "" && net.ParseIP(apex) == nil && !strings.Contains(apex, "/") {
			if LookupPslBinaryGo(apex) || blockedPublicTldSingleLabelsGo[apex] {
				return !blockedPublicTldSingleLabelsGo[apex] && h == apex
			}
			if h == apex || strings.HasSuffix(h, "."+apex) {
				return true
			}
		}
	}
	return false
}

type deadhandPslAdapterGo struct{}

func (deadhandPslAdapterGo) PublicSuffix(domain string) string {
	d := strings.Trim(strings.ToLower(strings.TrimSpace(domain)), ".")
	if d == "" {
		return ""
	}
	parts := strings.Split(d, ".")
	for i := 0; i < len(parts); i++ {
		cand := strings.Join(parts[i:], ".")
		if LookupPslBinaryGo(cand) {
			return cand
		}
	}
	return parts[len(parts)-1]
}

func (deadhandPslAdapterGo) String() string {
	return "deadhand-rodata-psl-v1"
}

var DeadHandCookieJarPslGo cookiejar.PublicSuffixList = deadhandPslAdapterGo{}

func newWebBfsHttpClientGo(req *WebBfsCrawlRequest, timeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 10 * time.Second}
	dialFn, _, _, _, _ := buildScopedSafeDialContextGo(
		dialer, req.ProxyURL, req.InScopeHosts, req.OutOfScope, []string{req.BaseURL}, req.VHostIPMap,
	)
	tr := &http.Transport{
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       15 * time.Second,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		DialContext:           dialFn,
	}
	configureTransportProxyFailClosedGo(tr, req.ProxyURL)
	jar, _ := cookiejar.New(&cookiejar.Options{PublicSuffixList: DeadHandCookieJarPslGo})
	return &http.Client{
		Transport: tr,
		Jar:       jar,
		Timeout:   timeout + 1500*time.Millisecond,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

type webBfsEpKey struct {
	URL    string
	Method string
}

type webBfsState struct {
	req            *WebBfsCrawlRequest
	client         *http.Client
	baseURL        *url.URL
	baseHost       string
	basePort       string
	baseStatus     int
	baseLen        int
	baseJitter     int
	baseThreshold  int
	baseTitle      string
	baseStructHash uint64
	originErrCount int32

	mu          sync.Mutex
	epMap       map[webBfsEpKey]*WebBfsEndpoint
	jsSet       map[string]struct{}
	hostSet     map[string]struct{}
	commentSet  map[string]struct{}
	findingKeys map[string]struct{}
	findings    []WebBfsFinding
}

func (st *webBfsState) fetchURL(method, targetURL string, reqBody []byte, ctype string) (int, http.Header, []byte, error) {
	if atomic.LoadInt32(&st.originErrCount) >= 8 {
		return 0, nil, nil, fmt.Errorf("origin circuit breaker open")
	}
	var bodyReader io.Reader
	if len(reqBody) > 0 {
		bodyReader = bytes.NewReader(reqBody)
	}
	req, err := http.NewRequest(method, targetURL, bodyReader)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) DEADHAND-Audit/0.1.0")
	req.Header.Set("Accept", "text/html,application/json,application/xml;q=0.9,*/*;q=0.8")
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	sameOrigin := canonicalOriginKeyGo(req.URL) == canonicalOriginKeyGo(st.baseURL)
	downgradedScheme := strings.EqualFold(st.baseURL.Scheme, "https") && strings.EqualFold(req.URL.Scheme, "http")
	for hk, hv := range st.req.CustomHeaders {
		ck := textproto.CanonicalMIMEHeaderKey(strings.TrimSpace(hk))
		if ck != "" && strings.TrimSpace(hv) != "" {
			if strings.EqualFold(ck, "Proxy-Authorization") {
				continue
			}
			if (!sameOrigin || downgradedScheme) && isSensitiveAuthHeaderReconGo(ck) {
				continue
			}
			if strings.EqualFold(ck, "Host") {
				if sameOrigin {
					req.Host = strings.TrimSpace(hv)
				}
				continue
			}
			req.Header.Set(ck, hv)
		}
	}
	resp, err := st.client.Do(req)
	if err != nil {
		atomic.AddInt32(&st.originErrCount, 1)
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	atomic.StoreInt32(&st.originErrCount, 0)
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 524288))
	return resp.StatusCode, resp.Header, data, nil
}

func (st *webBfsState) cleanBaseRootURL() string {
	if st == nil || st.baseURL == nil {
		return ""
	}
	uCopy := *st.baseURL
	uCopy.RawQuery = ""
	uCopy.Fragment = ""
	return strings.TrimRight(uCopy.String(), "/")
}

func (st *webBfsState) calibrateSoft200() {
	baseR := st.cleanBaseRootURL()
	u1 := baseR + "/deadhand-cal-a-99182"
	u2 := baseR + "/deadhand-cal-b-44821"
	sc1, _, b1, err1 := st.fetchURL("GET", u1, nil, "")
	if err1 != nil || sc1 <= 0 {
		return
	}
	_, _, b2, err2 := st.fetchURL("GET", u2, nil, "")
	st.baseStatus = sc1
	st.baseLen = len(b1)
	if err2 == nil {
		diff := len(b1) - len(b2)
		if diff < 0 {
			diff = -diff
		}
		st.baseJitter = diff
	}
	st.baseThreshold = dualBaselineThresholdWebBfsGo(st.baseLen, st.baseJitter)
	st.baseTitle = extractTitleWebBfsGo(b1)
	st.baseStructHash = structuralHashWebBfsGo(b1)
}

func (st *webBfsState) isSoft200Clone(status int, body []byte) bool {
	if st.baseStatus != 200 || status != 200 || st.baseLen <= 0 || len(body) == 0 {
		return false
	}
	diff := len(body) - st.baseLen
	if diff < 0 {
		diff = -diff
	}
	cStruct := structuralHashWebBfsGo(body)
	structTol := st.baseThreshold
	pct20 := int(float64(st.baseLen) * 0.20)
	if pct20 > structTol {
		structTol = pct20
	}
	if st.baseStructHash != 0 && cStruct == st.baseStructHash && diff <= structTol {
		return true
	}
	if st.baseTitle != "" && extractTitleWebBfsGo(body) == st.baseTitle && diff <= st.baseThreshold {
		return true
	}
	return false
}

func (st *webBfsState) addFinding(f WebBfsFinding) {
	st.mu.Lock()
	defer st.mu.Unlock()
	fk := f.Module + "|" + f.Title + "|" + f.Asset
	if _, exists := st.findingKeys[fk]; exists {
		return
	}
	st.findingKeys[fk] = struct{}{}
	st.findings = append(st.findings, f)
}

func (st *webBfsState) recordDiscoveredURL(
	rawRef, pageURL, method, source string,
	extraParams []string,
	status int,
	csrfMissing bool,
) string {
	rawS := strings.TrimSpace(rawRef)
	if rawS == "" || strings.ContainsAny(rawS, " \t\r\n\\") || strings.Contains(strings.ToLower(rawS), "%5c") {
		return ""
	}
	lowS := strings.ToLower(rawS)
	for _, badPref := range []string{"javascript:", "mailto:", "tel:", "data:", "#", "about:", "blob:"} {
		if strings.HasPrefix(lowS, badPref) {
			return ""
		}
	}
	baseParsed, err := url.Parse(pageURL)
	if err != nil {
		baseParsed = st.baseURL
	}
	refParsed, err := url.Parse(rawS)
	if err != nil {
		return ""
	}
	resolved := baseParsed.ResolveReference(refParsed)
	resolved.Fragment = ""
	if resolved.Scheme != "http" && resolved.Scheme != "https" {
		return ""
	}
	hostClean := strings.ToLower(resolved.Hostname())
	if !isHostInScopeWebBfsGo(hostClean, st.req, st.baseHost) {
		return ""
	}
	fullStr := strings.ReplaceAll(resolved.String(), "/assets/assets/", "/assets/")
	fullStr = strings.ReplaceAll(fullStr, "/static/static/", "/static/")
	lowFull := strings.ToLower(fullStr)
	if strings.Contains(lowFull, "/cdn-cgi/") || strings.Contains(lowFull, "%5c") || isDestructivePathWebBfsGo(fullStr) {
		return ""
	}
	resolvedNorm, err := url.Parse(fullStr)
	if err != nil {
		return ""
	}
	pLowBfs := strings.ToLower(resolvedNorm.Path)
	for _, mimePref := range []string{
		"/application/", "/image/", "/text/", "/multipart/", "/audio/",
		"/video/", "/font/", "/model/", "/chemical/", "/x-shader/", "/zz-application/",
	} {
		if strings.HasPrefix(pLowBfs, mimePref) {
			return ""
		}
	}
	for _, mimeMid := range []string{
		"/x-www-form-urlencoded", "/octet-stream", "/svg+xml", "/xhtml+xml",
		"/ld+json", "/manifest+json", "/x-icon", "/vnd.", "/zz-application",
		"/image/image/", "/text/text/", "/application/application/",
	} {
		if strings.Contains(pLowBfs, mimeMid) {
			return ""
		}
	}

	paramSet := make(map[string]struct{})
	for qk := range resolvedNorm.Query() {
		if isValidParamName(qk) {
			paramSet[qk] = struct{}{}
		}
	}
	for _, ep := range extraParams {
		epTrim := strings.TrimSpace(ep)
		if isValidParamName(epTrim) {
			paramSet[epTrim] = struct{}{}
		}
	}
	if strings.Contains(resolvedNorm.Path, "{") && strings.Contains(resolvedNorm.Path, "}") {
		paramSet["id"] = struct{}{}
	}
	cleanPath := resolvedNorm.Path
	for strings.Contains(cleanPath, "//") {
		cleanPath = strings.ReplaceAll(cleanPath, "//", "/")
	}
	if cleanPath == "" {
		cleanPath = "/"
	}
	canonHost := canonicalHostPortWebBfsGo(resolvedNorm)
	cleanURL := fmt.Sprintf("%s://%s%s", strings.ToLower(resolvedNorm.Scheme), canonHost, cleanPath)
	mVerb := strings.ToUpper(strings.TrimSpace(method))
	if mVerb == "" {
		mVerb = "GET"
	}

	st.mu.Lock()
	defer st.mu.Unlock()
	if hostClean != "" && hostClean != st.baseHost {
		st.hostSet[hostClean] = struct{}{}
	}
	if strings.HasSuffix(strings.ToLower(cleanPath), ".js") && !isAnalyticsJSWebBfsGo(cleanURL) {
		st.jsSet[cleanURL] = struct{}{}
	}
	key := webBfsEpKey{URL: cleanURL, Method: mVerb}
	existing, ok := st.epMap[key]
	if !ok {
		var pList []string
		for pk := range paramSet {
			pList = append(pList, pk)
		}
		sort.Strings(pList)
		st.epMap[key] = &WebBfsEndpoint{
			URL:         cleanURL,
			Method:      mVerb,
			Params:      pList,
			Source:      source,
			StatusCode:  status,
			CSRFMissing: csrfMissing,
		}
		if strings.EqualFold(hostClean, st.baseHost) {
			for _, parP := range extractParentApiPathsGo(cleanPath) {
				parU := fmt.Sprintf("%s://%s%s", strings.ToLower(resolvedNorm.Scheme), canonHost, parP)
				parK := webBfsEpKey{URL: parU, Method: "GET"}
				if _, pExists := st.epMap[parK]; !pExists {
					st.epMap[parK] = &WebBfsEndpoint{URL: parU, Method: "GET", Source: "go_parent_api_path"}
				}
			}
		}
	} else {
		for _, op := range existing.Params {
			paramSet[op] = struct{}{}
		}
		pList := make([]string, 0, len(paramSet))
		for pk := range paramSet {
			pList = append(pList, pk)
		}
		sort.Strings(pList)
		existing.Params = pList
		if status > 0 && existing.StatusCode == 0 {
			existing.StatusCode = status
		}
		if csrfMissing {
			existing.CSRFMissing = true
		}
	}
	return fullStr
}

func scoreLinkWebBfsGo(u string) int {
	low := strings.ToLower(u)
	for _, kw := range []string{
		"login", "signin", "auth", "sso", "oauth", "admin", "panel", "portal",
		"cabinet", "dashboard", "register", "signup", "reset", "forgot", "password",
		"profile", "account", "settings", "upload", "import", "export", "graphql",
		"api", "swagger", "openapi", "search", "query", "order", "pay", "checkout",
	} {
		if strings.Contains(low, kw) {
			return 100
		}
	}
	if strings.Contains(low, "?") {
		return 80
	}
	if pu, err := url.Parse(u); err == nil {
		segs := strings.FieldsFunc(pu.Path, func(r rune) bool { return r == '/' })
		if len(segs) <= 2 {
			return 55
		}
	}
	return 15
}

func pickAttrSubmatchGo(m [][]byte, idxA, idxB int) string {
	if idxA < len(m) && len(m[idxA]) > 0 {
		return strings.TrimSpace(string(m[idxA]))
	}
	if idxB < len(m) && len(m[idxB]) > 0 {
		return strings.TrimSpace(string(m[idxB]))
	}
	return ""
}

var reRfc8288LinkUriGo = regexp.MustCompile(`<([^>\s]{1,400})>`)
var reRefreshHdrUrlGo = regexp.MustCompile(`(?i)\burl\s*=\s*['"]?([^'";\s]{1,400})`)

func extractParentApiPathsGo(cleanPath string) []string {
	low := strings.ToLower(cleanPath)
	apiPrefs := []string{"/api/", "/v1/", "/v2/", "/v3/", "/v4/", "/admin/", "/internal/", "/graphql/"}
	matched := false
	for _, p := range apiPrefs {
		if strings.HasPrefix(low, p) {
			matched = true
			break
		}
	}
	if !matched {
		return nil
	}
	segs := strings.FieldsFunc(cleanPath, func(r rune) bool { return r == '/' })
	if len(segs) < 3 {
		return nil
	}
	var parents []string
	maxDrop := 2
	for drop := 1; drop <= maxDrop && len(segs)-drop >= 2; drop++ {
		par := "/" + strings.Join(segs[:len(segs)-drop], "/")
		parents = append(parents, par)
	}
	return parents
}

func (st *webBfsState) isSameCrawlOrigin(rawU string) bool {
	if rawU == "" {
		return false
	}
	pu, err := url.Parse(rawU)
	if err != nil || pu == nil {
		return false
	}
	return canonicalOriginKeyGo(pu) == canonicalOriginKeyGo(st.baseURL)
}

func (st *webBfsState) extractResponseHeaderSurface(pageURL string, hdr http.Header) []string {
	var links []string
	if hdr == nil {
		return links
	}
	addSameHost := func(u string) {
		if !st.isSameCrawlOrigin(u) {
			return
		}
		if pu, err := url.Parse(u); err == nil {
			if !isStaticSkipPathWebBfsGo(pu.Path) && !strings.HasSuffix(strings.ToLower(pu.Path), ".js") {
				links = append(links, u)
			}
		}
	}
	for _, lv := range hdr.Values("Link") {
		for _, m := range reRfc8288LinkUriGo.FindAllStringSubmatch(lv, 16) {
			u := st.recordDiscoveredURL(strings.TrimSpace(m[1]), pageURL, "GET", "go_rfc8288_link_hdr", nil, 0, false)
			addSameHost(u)
		}
	}
	if cl := strings.TrimSpace(hdr.Get("Content-Location")); cl != "" {
		u := st.recordDiscoveredURL(cl, pageURL, "GET", "go_content_location_hdr", nil, 0, false)
		addSameHost(u)
	}
	if rf := strings.TrimSpace(hdr.Get("Refresh")); rf != "" {
		if m := reRefreshHdrUrlGo.FindStringSubmatch(rf); len(m) >= 2 {
			u := st.recordDiscoveredURL(strings.TrimSpace(m[1]), pageURL, "GET", "go_refresh_hdr", nil, 0, false)
			addSameHost(u)
		}
	}
	return links
}

func (st *webBfsState) extractHTMLSurface(pageURL string, htmlBytes []byte) []string {
	var sameOriginLinks []string
	if len(htmlBytes) == 0 {
		return sameOriginLinks
	}
	sniff := htmlBytes
	if len(sniff) > 512 {
		sniff = sniff[:512]
	}
	sType := strings.ToLower(http.DetectContentType(sniff))
	if strings.HasPrefix(sType, "image/") || strings.HasPrefix(sType, "audio/") ||
		strings.HasPrefix(sType, "video/") || strings.HasPrefix(sType, "font/") ||
		sType == "application/octet-stream" || sType == "application/zip" || sType == "application/pdf" {
		return sameOriginLinks
	}
	win := htmlBytes
	if len(win) > 120000 {
		win = win[:120000]
	}
	for _, hm := range reWebHtmxAttrGo.FindAllSubmatch(win, 60) {
		hVerb := strings.ToUpper(string(hm[1]))
		hPath := pickAttrSubmatchGo(hm, 2, 3)
		st.recordDiscoveredURL(hPath, pageURL, hVerb, "go_htmx_attr", nil, 0, false)
	}

	for _, m := range reWebHrefGo.FindAllSubmatch(win, 250) {
		tag := strings.ToLower(string(m[1]))
		href := pickAttrSubmatchGo(m, 2, 3)
		fullU := st.recordDiscoveredURL(href, pageURL, "GET", "go_bfs_html", nil, 0, false)
		if tag == "a" && st.isSameCrawlOrigin(fullU) {
			if pu, err := url.Parse(fullU); err == nil {
				if !isStaticSkipPathWebBfsGo(pu.Path) && !strings.HasSuffix(strings.ToLower(pu.Path), ".js") {
					sameOriginLinks = append(sameOriginLinks, fullU)
				}
			}
		}
	}

	for _, m := range reWebScriptSrcGo.FindAllSubmatch(win, 120) {
		src := pickAttrSubmatchGo(m, 1, 2)
		st.recordDiscoveredURL(src, pageURL, "GET", "go_script_tag", nil, 0, false)
	}

	for _, m := range reWebMetaRefreshGo.FindAllSubmatch(win, 10) {
		refU := strings.TrimSpace(string(m[1]))
		fullU := st.recordDiscoveredURL(refU, pageURL, "GET", "go_meta_refresh", nil, 0, false)
		if st.isSameCrawlOrigin(fullU) {
			sameOriginLinks = append(sameOriginLinks, fullU)
		}
	}

	for _, fm := range reWebFormBlockGo.FindAllSubmatch(win, 40) {
		attrs := fm[1]
		inner := fm[2]
		action := pageURL
		if am := reWebAttrActionGo.FindSubmatch(attrs); am != nil {
			if actV := pickAttrSubmatchGo(am, 1, 2); actV != "" {
				action = actV
			}
		}
		method := "GET"
		if mm := reWebAttrMethodGo.FindSubmatch(attrs); mm != nil {
			if metV := pickAttrSubmatchGo(mm, 1, 2); metV != "" {
				method = strings.ToUpper(metV)
			}
		}
		var inputs []string
		hasCSRF := false
		for _, im := range reWebInputNameGo.FindAllSubmatch(inner, 60) {
			inName := pickAttrSubmatchGo(im, 1, 2)
			if inName != "" {
				inputs = append(inputs, inName)
				lowIn := strings.ToLower(inName)
				for _, cm := range []string{"csrf", "xsrf", "_token", "authenticity_token", "requestverificationtoken", "nonce"} {
					if strings.Contains(lowIn, cm) {
						hasCSRF = true
					}
				}
			}
		}
		csrfMiss := method == "POST" && len(inputs) > 0 && !hasCSRF
		st.recordDiscoveredURL(action, pageURL, method, "go_html_form", inputs, 0, csrfMiss)
		for _, fam := range reWebFormActionGo.FindAllSubmatch(inner, 10) {
			fa := pickAttrSubmatchGo(fam, 1, 2)
			st.recordDiscoveredURL(fa, pageURL, method, "go_html_formaction", inputs, 0, csrfMiss)
		}
	}

	for _, sm := range reWebInlineScGo.FindAllSubmatch(win, 40) {
		scBody := sm[1]
		if len(scBody) < 12 {
			continue
		}
		if len(scBody) > 65536 {
			scBody = scBody[:65536]
		}
		for _, em := range reWebInlineEpGo.FindAllSubmatch(scBody, 60) {
			st.recordDiscoveredURL(string(em[1]), pageURL, "GET", "go_inline_script", nil, 0, false)
		}
	}

	if ndm := reWebNextDataGo.FindSubmatch(win); len(ndm) >= 2 {
		var ndObj map[string]interface{}
		if json.Unmarshal(ndm[1], &ndObj) == nil {
			if bid, ok := ndObj["buildId"].(string); ok && bid != "" && len(bid) < 64 {
				st.recordDiscoveredURL("/_next/static/"+bid+"/_buildManifest.js", pageURL, "GET", "go_nextjs_manifest", nil, 0, false)
			}
		}
	}

	for _, cm := range reWebHtmlCommentGo.FindAllSubmatch(win, 40) {
		cTxt := strings.TrimSpace(string(cm[1]))
		if isActionableHtmlDevCommentGo(cTxt) {
			if len(cTxt) > 140 {
				cTxt = truncateValidUTF8Go(cTxt, 140)
			}
			st.mu.Lock()
			if len(st.commentSet) < 12 {
				st.commentSet[cTxt] = struct{}{}
			}
			st.mu.Unlock()
		}
	}
	return sameOriginLinks
}

func isActionableHtmlDevCommentGo(rawComment string) bool {
	trimmed := strings.TrimSpace(rawComment)
	if len(trimmed) <= 6 {
		return false
	}
	low := strings.ToLower(trimmed)
	if strings.Contains(low, "social") || strings.HasPrefix(low, "[if ") || strings.HasPrefix(low, "[endif") {
		return false
	}
	words := strings.FieldsFunc(low, func(r rune) bool {
		return !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') && r != '_'
	})
	hasWorkflow := false
	for _, w := range words {
		if w == "todo" || w == "fixme" || w == "hack" || w == "xxx" {
			hasWorkflow = true
			break
		}
	}
	if (hasWorkflow || strings.Contains(low, "bug:")) && (len(strings.Fields(trimmed)) >= 3 || strings.Contains(trimmed, ":")) {
		return true
	}
	if !reWebCommentKwGo.MatchString(trimmed) {
		return false
	}
	if strings.Contains(trimmed, "=") {
		return true
	}
	if col := strings.IndexByte(trimmed, ':'); col >= 0 && strings.TrimSpace(trimmed[col+1:]) != "" {
		return true
	}
	for _, ind := range []string{
		"http://", "https://", "/api/", "/v1/", "/v2/", "/admin", "/internal",
		".php", ".jsp", ".aspx", ".env", ".git", ".sql", ".bak", ".yml", ".yaml", ".json",
		".local", ".internal", ".corp", "select ", "exception", "stacktrace",
	} {
		if strings.Contains(low, ind) {
			return true
		}
	}
	return false
}

func resolveOpenAPISchemaPropsDepthGo(root map[string]interface{}, schemaMap map[string]interface{}, depth int) []string {
	var props []string
	if schemaMap == nil || depth > 4 {
		return props
	}
	if refStr, ok := schemaMap["$ref"].(string); ok && strings.HasPrefix(refStr, "#/") {
		parts := strings.Split(strings.TrimPrefix(refStr, "#/"), "/")
		var cur interface{} = root
		for _, p := range parts {
			if m, ok := cur.(map[string]interface{}); ok {
				cur = m[p]
			} else {
				cur = nil
				break
			}
		}
		if resolvedMap, ok := cur.(map[string]interface{}); ok {
			return resolveOpenAPISchemaPropsDepthGo(root, resolvedMap, depth+1)
		}
	}
	if propObj, ok := schemaMap["properties"].(map[string]interface{}); ok {
		for pk := range propObj {
			if isValidParamName(pk) {
				props = append(props, pk)
			}
		}
	}
	if itemsMap, ok := schemaMap["items"].(map[string]interface{}); ok {
		props = append(props, resolveOpenAPISchemaPropsDepthGo(root, itemsMap, depth+1)...)
	}
	for _, compKey := range []string{"allOf", "oneOf", "anyOf"} {
		if arr, ok := schemaMap[compKey].([]interface{}); ok {
			for _, subRaw := range arr {
				if subMap, ok := subRaw.(map[string]interface{}); ok {
					props = append(props, resolveOpenAPISchemaPropsDepthGo(root, subMap, depth+1)...)
				}
			}
		}
	}
	return props
}

func resolveOpenAPISchemaPropsGo(root map[string]interface{}, schemaMap map[string]interface{}) []string {
	return resolveOpenAPISchemaPropsDepthGo(root, schemaMap, 0)
}

func (st *webBfsState) parseOpenAPISpec(specBytes []byte, specURL string) int {
	var root map[string]interface{}
	if json.Unmarshal(specBytes, &root) != nil {
		return 0
	}
	_, hasSwagger := root["swagger"]
	_, hasOpenAPI := root["openapi"]
	pathsObj, hasPaths := root["paths"].(map[string]interface{})
	if !hasPaths || (!hasSwagger && !hasOpenAPI) {
		return 0
	}
	baseOrigin := fmt.Sprintf("%s://%s", st.baseURL.Scheme, st.baseURL.Host)
	if srvArr, ok := root["servers"].([]interface{}); ok && len(srvArr) > 0 {
		if srv0, ok := srvArr[0].(map[string]interface{}); ok {
			if srvU, ok := srv0["url"].(string); ok && strings.HasPrefix(srvU, "/") {
				baseOrigin = strings.TrimRight(baseOrigin, "/") + "/" + strings.TrimLeft(srvU, "/")
			}
		}
	} else if bp, ok := root["basePath"].(string); ok && strings.HasPrefix(bp, "/") && bp != "/" {
		baseOrigin = strings.TrimRight(baseOrigin, "/") + "/" + strings.TrimLeft(bp, "/")
	}

	added := 0
	for apiPath, methodsRaw := range pathsObj {
		methodsMap, ok := methodsRaw.(map[string]interface{})
		if !ok {
			continue
		}
		var pathLevelParams []string
		if pArr, ok := methodsMap["parameters"].([]interface{}); ok {
			for _, pItem := range pArr {
				if pm, ok := pItem.(map[string]interface{}); ok {
					if pn, ok := pm["name"].(string); ok && pn != "" {
						pathLevelParams = append(pathLevelParams, pn)
					}
				}
			}
		}
		for verb, detailRaw := range methodsMap {
			vUp := strings.ToUpper(strings.TrimSpace(verb))
			if vUp != "GET" && vUp != "POST" && vUp != "PUT" && vUp != "DELETE" && vUp != "PATCH" {
				continue
			}
			params := append([]string{}, pathLevelParams...)
			if detMap, ok := detailRaw.(map[string]interface{}); ok {
				if pArr, ok := detMap["parameters"].([]interface{}); ok {
					for _, pItem := range pArr {
						if pm, ok := pItem.(map[string]interface{}); ok {
							if pn, ok := pm["name"].(string); ok && pn != "" {
								params = append(params, pn)
							}
							if scMap, ok := pm["schema"].(map[string]interface{}); ok {
								params = append(params, resolveOpenAPISchemaPropsGo(root, scMap)...)
							}
						}
					}
				}
				if rbMap, ok := detMap["requestBody"].(map[string]interface{}); ok {
					if cntMap, ok := rbMap["content"].(map[string]interface{}); ok {
						for _, mediaRaw := range cntMap {
							if mediaMap, ok := mediaRaw.(map[string]interface{}); ok {
								if scMap, ok := mediaMap["schema"].(map[string]interface{}); ok {
									params = append(params, resolveOpenAPISchemaPropsGo(root, scMap)...)
								}
							}
						}
					}
				}
			}
			joinTarget := strings.TrimRight(baseOrigin, "/") + "/" + strings.TrimLeft(apiPath, "/")
			if st.recordDiscoveredURL(joinTarget, specURL, vUp, "go_openapi_spec", params, 200, false) != "" {
				added++
			}
		}
	}
	return added
}

func (st *webBfsState) probeActiveSurface(conc int) []string {
	var extraSeeds []string
	var seedMu sync.Mutex
	baseRoot := st.cleanBaseRootURL()
	paths := []string{
		"/robots.txt", "/sitemap.xml", "/.well-known/openid-configuration",
		"/.well-known/security.txt", "/swagger.json", "/openapi.json", "/v1/openapi.json",
		"/v1/api-docs", "/v2/api-docs", "/v3/api-docs", "/api/openapi.json",
		"/api/swagger.json", "/api-docs", "/swagger-ui.html", "/docs", "/redoc", "/api/schema/",
		"/.vite/manifest.json", "/asset-manifest.json", "/.git/HEAD", "/.git/config",
		"/.env", "/config.json", "/settings.json", "/nginx_status",
		"/actuator", "/actuator/health", "/wp-json/wp/v2/users", "/crossdomain.xml",
	}

	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	for _, p := range paths {
		wg.Add(1)
		go func(relP string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			u := baseRoot + relP
			sc, hdr, body, err := st.fetchURL("GET", u, nil, "")
			if err != nil || sc != 200 || len(body) < 10 || st.isSoft200Clone(sc, body) {
				return
			}
			ctype := strings.ToLower(hdr.Get("Content-Type"))
			txt := string(body)
			trimL := strings.TrimSpace(txt)
			isHTML := strings.Contains(ctype, "text/html") || strings.HasPrefix(strings.ToLower(trimL), "<!doctype") || strings.HasPrefix(strings.ToLower(trimL), "<html")

			switch relP {
			case "/robots.txt":
				if !isHTML && (strings.Contains(strings.ToLower(txt), "disallow:") || strings.Contains(strings.ToLower(txt), "allow:") || strings.Contains(strings.ToLower(txt), "sitemap:")) {
					st.recordDiscoveredURL(u, baseRoot, "GET", "go_robots", nil, 200, false)
					for _, ln := range strings.Split(txt, "\n") {
						parts := strings.SplitN(ln, ":", 2)
						if len(parts) == 2 {
							k := strings.ToLower(strings.TrimSpace(parts[0]))
							v := strings.TrimSpace(strings.SplitN(parts[1], "#", 2)[0])
							if (k == "disallow" || k == "allow" || k == "sitemap") && v != "" && v != "/" && !strings.Contains(v, "*") {
								fu := st.recordDiscoveredURL(v, baseRoot, "GET", "go_robots_txt", nil, 0, false)
								if st.isSameCrawlOrigin(fu) && !isStaticSkipPathWebBfsGo(fu) {
									seedMu.Lock()
									extraSeeds = append(extraSeeds, fu)
									seedMu.Unlock()
								}
							}
						}
					}
				}
			case "/sitemap.xml":
				if strings.Contains(strings.ToLower(txt), "<loc>") {
					st.recordDiscoveredURL(u, baseRoot, "GET", "go_sitemap", nil, 200, false)
					for _, lm := range reWebSitemapLocGo.FindAllStringSubmatch(txt, 80) {
						fu := st.recordDiscoveredURL(lm[1], baseRoot, "GET", "go_sitemap_xml", nil, 0, false)
						if st.isSameCrawlOrigin(fu) && !isStaticSkipPathWebBfsGo(fu) {
							seedMu.Lock()
							extraSeeds = append(extraSeeds, fu)
							seedMu.Unlock()
						}
					}
				}
			case "/.well-known/openid-configuration":
				if strings.HasPrefix(trimL, "{") {
					var oidc map[string]interface{}
					if json.Unmarshal(body, &oidc) == nil && oidc["issuer"] != nil {
						st.recordDiscoveredURL(u, baseRoot, "GET", "go_oidc", nil, 200, false)
						for _, ek := range []string{"authorization_endpoint", "token_endpoint", "userinfo_endpoint", "jwks_uri"} {
							if ev, ok := oidc[ek].(string); ok && ev != "" {
								st.recordDiscoveredURL(ev, baseRoot, "GET", "go_oidc_discovery", nil, 0, false)
							}
						}
					}
				}
			case "/.git/HEAD":
				if !isHTML && strings.HasPrefix(trimL, "ref: refs/") && len(trimL) < 160 {
					st.recordDiscoveredURL(u, baseRoot, "GET", "go_vcs_audit", nil, 200, false)
					st.addFinding(WebBfsFinding{
						Module: "DEADHAND-Web (VCS-Audit)", Title: "Exposed Git Repository (/.git/HEAD)",
						Category: "Information Disclosure", Severity: "High", CVSS: 7.5,
						Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", CWE: "CWE-538",
						Asset: u, Evidence: trimL,
						Description: "/.git katalogi veb-server orqali ochiq qoldirilgan.",
						Remediation: "Veb-serverda /.git yo'liga kirishni bloklang (deny all).",
					})
				}
			case "/.env":
				if !isHTML && !strings.HasPrefix(trimL, "{") && strings.Contains(trimL, "=") {
					validEnv := false
					for _, eln := range strings.Split(trimL, "\n") {
						eln = strings.TrimSpace(eln)
						for _, ek := range []string{"APP_KEY=", "DB_PASSWORD=", "DATABASE_URL=", "SECRET_KEY=", "AWS_ACCESS_KEY_ID="} {
							if strings.HasPrefix(eln, ek) {
								validEnv = true
								break
							}
						}
						if validEnv {
							break
						}
					}
					if validEnv {
						evSnip := trimL
						if len(evSnip) > 120 {
							evSnip = truncateValidUTF8Go(evSnip, 120)
						}
						st.addFinding(WebBfsFinding{
							Module: "DEADHAND-Web (Env-Audit)", Title: "Exposed Environment File (/.env)",
							Category: "Critical Secret Exposure", Severity: "Critical", CVSS: 9.1,
							Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", CWE: "CWE-200",
							Asset: u, Evidence: evSnip,
							Description: ".env konfiguratsiya fayli veb-ildizda ochiq qolgan.",
							Remediation: ".env faylini public web-root tashqarisiga ko'chiring.",
						})
					}
				}
			default:
				if strings.HasPrefix(trimL, "{") {
					if st.parseOpenAPISpec(body, u) > 0 {
						st.recordDiscoveredURL(u, baseRoot, "GET", "go_openapi_doc", nil, 200, false)
					} else if strings.Contains(relP, "manifest.json") {
						for _, jm := range regexp.MustCompile(`["']((?:/|static/|assets/)[a-zA-Z0-9_\-./]+\.js)["']`).FindAllStringSubmatch(txt, 40) {
							st.recordDiscoveredURL("/"+strings.TrimLeft(jm[1], "/"), baseRoot, "GET", "go_spa_manifest", nil, 0, false)
						}
					} else if !isHTML {
						st.recordDiscoveredURL(u, baseRoot, "GET", "go_api_discovery", nil, 200, false)
					}
				} else if !isHTML || relP == "/swagger-ui.html" ||
					((relP == "/docs" || relP == "/redoc") &&
						(strings.Contains(strings.ToLower(txt), "swagger-ui") ||
							strings.Contains(strings.ToLower(txt), "redoc") ||
							strings.Contains(strings.ToLower(txt), "openapi.json"))) {
					st.recordDiscoveredURL(u, baseRoot, "GET", "go_api_discovery", nil, 200, false)
				}
			}
		}(p)
	}
	wg.Wait()
	return extraSeeds
}

func (st *webBfsState) probeGraphQLIntrospection() {
	baseRoot := st.cleanBaseRootURL()
	payload := []byte(`{"query":"{__schema{types{name}}}"}`)
	for _, gp := range []string{"/graphql", "/api/graphql"} {
		gu := baseRoot + gp
		sc, _, body, err := st.fetchURL("POST", gu, payload, "application/json")
		if err != nil || sc != 200 || !bytes.Contains(body, []byte(`"__schema"`)) {
			continue
		}
		var gObj map[string]interface{}
		if json.Unmarshal(body, &gObj) != nil {
			continue
		}
		dataMap, _ := gObj["data"].(map[string]interface{})
		scMap, _ := dataMap["__schema"].(map[string]interface{})
		typesArr, _ := scMap["types"].([]interface{})
		var typeNames []string
		for _, ti := range typesArr {
			if tm, ok := ti.(map[string]interface{}); ok {
				if tn, ok := tm["name"].(string); ok && tn != "" && !strings.HasPrefix(tn, "__") {
					typeNames = append(typeNames, tn)
				}
			}
		}
		if len(typeNames) > 0 {
			st.recordDiscoveredURL(gu, baseRoot, "POST", "go_graphql", []string{"query", "variables"}, 200, false)
			sample := typeNames
			if len(sample) > 10 {
				sample = sample[:10]
			}
			st.addFinding(WebBfsFinding{
				Module: "DEADHAND-Schema (GraphQL)", Title: fmt.Sprintf("GraphQL Introspection Enabled (%s)", gu),
				Category: "API Schema Exposure", Severity: "Medium", CVSS: 5.3,
				Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", CWE: "CWE-200",
				Asset: gu, Evidence: fmt.Sprintf("Discovered %d GraphQL types: %s", len(typeNames), strings.Join(sample, ", ")),
				Description: "GraphQL endpointda Introspection ochiq qoldirilgan.",
				Remediation: "Production muhitida GraphQL Introspection so'rovlarini o'chirib qo'ying.",
			})
		}
	}
}

func (st *webBfsState) mineDifferentialParams() {
	baseRoot := st.cleanBaseRootURL()
	targetU := baseRoot + "/"
	sc1, _, b1, err1 := st.fetchURL("GET", targetU+"?_sp_cal1=101", nil, "")
	sc2, _, b2, err2 := st.fetchURL("GET", targetU+"?_sp_cal2=202", nil, "")
	if err1 != nil || err2 != nil || sc1 <= 0 || sc1 != sc2 {
		return
	}
	jit := len(b1) - len(b2)
	if jit < 0 {
		jit = -jit
	}
	minDiff := dualBaselineThresholdWebBfsGo(len(b1), jit)
	baseStruct := structuralHashWebBfsGo(b1)
	var discovered []string
	for _, candP := range []string{"debug", "id", "redirect", "file", "format", "page"} {
		probeVal := "1"
		scP, _, bP, errP := st.fetchURL("GET", targetU+"?"+candP+"="+probeVal, nil, "")
		if errP != nil || scP <= 0 || scP == 429 || scP >= 502 {
			continue
		}
		lenDiff := len(bP) - len(b1)
		if lenDiff < 0 {
			lenDiff = -lenDiff
		}
		structChanged := baseStruct != 0 && structuralHashWebBfsGo(bP) != baseStruct && lenDiff > 96
		statusChanged := scP != sc1 && (scP == 200 || scP == 302 || scP == 401 || scP == 403 || scP == 500)
		if statusChanged || lenDiff > minDiff || structChanged {
			scP2, _, bP2, errP2 := st.fetchURL("GET", targetU+"?"+candP+"=2", nil, "")
			if errP2 == nil && scP2 == scP {
				lenDiff2 := len(bP2) - len(b1)
				if lenDiff2 < 0 {
					lenDiff2 = -lenDiff2
				}
				if statusChanged || lenDiff2 > minDiff || (structChanged && structuralHashWebBfsGo(bP2) != baseStruct) {
					discovered = append(discovered, candP)
				}
			}
		}
	}
	if len(discovered) > 0 {
		st.recordDiscoveredURL(targetU, baseRoot, "GET", "go_diff_param_miner", discovered, sc1, false)
	}
}

func RunStandaloneWebBfsCrawlerGo(req *WebBfsCrawlRequest) (*WebBfsCrawlReport, error) {
	parsedBase, err := url.Parse(strings.TrimSpace(req.BaseURL))
	if err != nil || (parsedBase.Scheme != "http" && parsedBase.Scheme != "https") || parsedBase.Hostname() == "" || isCloudMetadataAddrGo(parsedBase.Hostname()) {
		return nil, fmt.Errorf("invalid base_url")
	}
	if len(req.OutOfScope) > 0 && !isHostInScopeReconGo(parsedBase.Hostname(), nil, req.OutOfScope) {
		return nil, fmt.Errorf("base_url host excluded by out_of_scope")
	}
	if len(req.InScopeHosts) > 0 && !isHostInScopeReconGo(parsedBase.Hostname(), req.InScopeHosts, req.OutOfScope) {
		return nil, fmt.Errorf("base_url host outside in_scope_hosts")
	}
	maxDepth := req.MaxDepth
	if maxDepth <= 0 {
		maxDepth = 3
	} else if maxDepth > 4 {
		maxDepth = 4
	}
	maxPages := req.MaxPages
	if maxPages <= 0 {
		maxPages = 28
	} else if maxPages > 80 {
		maxPages = 80
	}
	conc := req.Concurrency
	if conc < 2 {
		conc = 6
	} else if conc > 20 {
		conc = 20
	}
	tMs := req.TimeoutMs
	if tMs < 500 || tMs > 15000 {
		tMs = 4000
	}

	st := &webBfsState{
		req:         req,
		client:      newWebBfsHttpClientGo(req, time.Duration(tMs)*time.Millisecond),
		baseURL:     parsedBase,
		baseHost:    strings.ToLower(parsedBase.Hostname()),
		basePort:    effectivePortWebBfsGo(parsedBase),
		epMap:       make(map[webBfsEpKey]*WebBfsEndpoint),
		jsSet:       make(map[string]struct{}),
		hostSet:     make(map[string]struct{}),
		commentSet:  make(map[string]struct{}),
		findingKeys: make(map[string]struct{}),
	}
	defer st.client.CloseIdleConnections()

	st.calibrateSoft200()

	var frontier []string
	if strings.TrimSpace(req.SeedHTML) != "" {
		frontier = append(frontier, st.extractHTMLSurface(parsedBase.String(), []byte(req.SeedHTML))...)
	} else {
		sc0, hdr0, body0, err0 := st.fetchURL("GET", parsedBase.String(), nil, "")
		if err0 == nil {
			frontier = append(frontier, st.extractResponseHeaderSurface(parsedBase.String(), hdr0)...)
			if (sc0 == 301 || sc0 == 302 || sc0 == 307 || sc0 == 308) && hdr0.Get("Location") != "" {
				if ru := st.recordDiscoveredURL(hdr0.Get("Location"), parsedBase.String(), "GET", "go_root_redirect", nil, sc0, false); st.isSameCrawlOrigin(ru) {
					frontier = append(frontier, ru)
				}
			} else if sc0 == 200 && len(body0) >= 32 {
				frontier = append(frontier, st.extractHTMLSurface(parsedBase.String(), body0)...)
			}
		}
	}

	if req.ProbeOpenAPI {
		extra := st.probeActiveSurface(conc)
		frontier = append(frontier, extra...)
		st.probeGraphQLIntrospection()
	}

	normRoot := fmt.Sprintf("%s://%s%s", parsedBase.Scheme, parsedBase.Host, strings.TrimRight(parsedBase.Path, "/"))
	if strings.HasSuffix(normRoot, parsedBase.Host) {
		normRoot += "/"
	}
	visited := map[string]struct{}{
		normRoot:                              {},
		strings.TrimRight(req.BaseURL, "/"):   {},
		strings.TrimRight(req.BaseURL, "/") + "/": {},
	}
	prefixCounts := make(map[string]int)
	structSeen := make(map[uint64]int)
	pagesCrawled := 0

	for depth := 1; depth <= maxDepth && len(frontier) > 0 && pagesCrawled < maxPages; depth++ {
		sort.Slice(frontier, func(i, j int) bool {
			si := scoreLinkWebBfsGo(frontier[i])
			sj := scoreLinkWebBfsGo(frontier[j])
			if si != sj {
				return si > sj
			}
			return len(frontier[i]) < len(frontier[j])
		})

		var batch []string
		for _, cand := range frontier {
			if len(batch) >= (maxPages - pagesCrawled) {
				break
			}
			pu, err := url.Parse(cand)
			if err != nil {
				continue
			}
			pNorm := strings.TrimRight(pu.Path, "/")
			if pNorm == "" {
				pNorm = "/"
			}
			normK := fmt.Sprintf("%s://%s%s", strings.ToLower(pu.Scheme), canonicalHostPortWebBfsGo(pu), pNorm)
			if pu.RawQuery != "" {
				normK += "?" + pu.RawQuery
			}
			if _, seen := visited[normK]; seen {
				continue
			}
			segs := strings.FieldsFunc(pu.Path, func(r rune) bool { return r == '/' })
			pref := ""
			if len(segs) >= 2 {
				pref = strings.ToLower(segs[0])
			}
			scVal := scoreLinkWebBfsGo(cand)
			if pref != "" && scVal < 100 && prefixCounts[pref] >= 3 {
				continue
			}
			visited[normK] = struct{}{}
			if pref != "" && scVal < 100 {
				prefixCounts[pref]++
			}
			batch = append(batch, cand)
		}
		if len(batch) == 0 {
			break
		}

		type pageHit struct {
			u    string
			body []byte
			loc  string
		}
		hits := make([]pageHit, len(batch))
		sem := make(chan struct{}, conc)
		var wg sync.WaitGroup
		for idx, bu := range batch {
			wg.Add(1)
			go func(i int, targetU string) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				sc, hdr, body, err := st.fetchURL("GET", targetU, nil, "")
				if err != nil || sc <= 0 {
					return
				}
				_ = st.extractResponseHeaderSurface(targetU, hdr)
				if (sc == 301 || sc == 302 || sc == 303 || sc == 307 || sc == 308) && hdr.Get("Location") != "" {
					ru := st.recordDiscoveredURL(hdr.Get("Location"), targetU, "GET", "go_bfs_redirect", nil, sc, false)
					if st.isSameCrawlOrigin(ru) {
						hits[i] = pageHit{u: targetU, loc: ru}
					}
					return
				}
				if sc == 200 && len(body) >= 48 && !st.isSoft200Clone(sc, body) {
					ctype := strings.ToLower(hdr.Get("Content-Type"))
					if strings.Contains(ctype, "html") || bytes.Contains(bytes.ToLower(body[:minIntGo(len(body), 400)]), []byte("<html")) {
						hits[i] = pageHit{u: targetU, body: body}
					} else if strings.Contains(ctype, "json") && bytes.HasPrefix(bytes.TrimSpace(body), []byte("{")) {
						st.parseOpenAPISpec(body, targetU)
					}
				}
			}(idx, bu)
		}
		wg.Wait()

		var nextFrontier []string
		for _, h := range hits {
			if h.loc != "" {
				nextFrontier = append(nextFrontier, h.loc)
			} else if len(h.body) > 0 {
				sh := structuralHashWebBfsGo(h.body)
				if sh != 0 {
					structSeen[sh]++
					if structSeen[sh] > 3 && scoreLinkWebBfsGo(h.u) < 100 {
						continue
					}
				}
				pagesCrawled++
				st.recordDiscoveredURL(h.u, parsedBase.String(), "GET", "go_bfs_page", nil, 200, false)
				nextLinks := st.extractHTMLSurface(h.u, h.body)
				nextFrontier = append(nextFrontier, nextLinks...)
			}
		}
		frontier = nextFrontier
	}

	if req.ProbeDiffParams {
		st.mineDifferentialParams()
	}

	eps := make([]WebBfsEndpoint, 0, len(st.epMap))
	for _, ep := range st.epMap {
		eps = append(eps, *ep)
	}
	sort.Slice(eps, func(i, j int) bool {
		if eps[i].URL != eps[j].URL {
			return eps[i].URL < eps[j].URL
		}
		return eps[i].Method < eps[j].Method
	})

	jsList := make([]string, 0, len(st.jsSet))
	for ju := range st.jsSet {
		jsList = append(jsList, ju)
	}
	sort.Strings(jsList)

	hostsList := make([]string, 0, len(st.hostSet))
	for dh := range st.hostSet {
		hostsList = append(hostsList, dh)
	}
	sort.Strings(hostsList)

	commentsList := make([]string, 0, len(st.commentSet))
	for cm := range st.commentSet {
		commentsList = append(commentsList, cm)
	}
	sort.Strings(commentsList)

	return &WebBfsCrawlReport{
		ABI:               1000,
		BaseURL:           parsedBase.String(),
		CalibratedSoft200: st.baseStatus == 200 && st.baseLen > 0,
		BaselineStatus:    st.baseStatus,
		BaselineLen:       st.baseLen,
		BaselineThreshold: st.baseThreshold,
		PagesCrawled:      pagesCrawled,
		Endpoints:         eps,
		JSBundles:         jsList,
		DiscoveredHosts:   hostsList,
		HTMLComments:      commentsList,
		Findings:          st.findings,
	}, nil
}

func RunStandaloneWebBfsCrawlerFromFileGo(jsonPath string) (*WebBfsCrawlReport, error) {
	raw, err := readJsonFileOrStdinGo(jsonPath)
	if err != nil {
		return nil, err
	}
	var req WebBfsCrawlRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, err
	}
	return RunStandaloneWebBfsCrawlerGo(&req)
}










