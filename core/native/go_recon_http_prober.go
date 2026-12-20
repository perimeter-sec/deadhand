// DEADHAND Native Go Stage 3 Concurrent HTTP/2 Prober & Stage 6 JS Fetcher (ABI=1000)
// SPDX-License-Identifier: MIT
package main

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

type ReconHttpCandidateGo struct {
	Scheme    string `json:"scheme"`
	URL       string `json:"url"`
	Port      int    `json:"port"`
	KnownLive bool   `json:"known_live"`
}

type ReconHttpHostInputGo struct {
	Domain     string                 `json:"domain"`
	IP         string                 `json:"ip,omitempty"`
	IsHV       bool                   `json:"is_hv"`
	TLSInfo    map[string]interface{} `json:"tls_info,omitempty"`
	Candidates []ReconHttpCandidateGo `json:"candidates"`
}

type ReconHttpBatchReqGo struct {
	Hosts         []ReconHttpHostInputGo `json:"hosts"`
	PrimaryHost   string                 `json:"primary_host"`
	InScopeHosts  []string               `json:"in_scope_hosts,omitempty"`
	OutOfScope    []string               `json:"out_of_scope,omitempty"`
	VHostIPMap    map[string]string      `json:"vhost_ip_map,omitempty"`
	ProxyURL      string                 `json:"proxy_url,omitempty"`
	CustomHeaders map[string]string      `json:"custom_headers,omitempty"`
	JsCacheDir    string                 `json:"js_cache_dir,omitempty"`
	CloneCounts   map[string]int         `json:"clone_counts,omitempty"`
	Concurrency   int                    `json:"concurrency,omitempty"`
	TimeoutMs     int                    `json:"timeout_ms,omitempty"`
}

type ReconCookieInfoGo struct {
	Name     string `json:"name"`
	HttpOnly bool   `json:"httponly"`
	Secure   bool   `json:"secure"`
	SameSite bool   `json:"samesite"`
	Raw      string `json:"raw"`
}

type ReconProbedServiceGo struct {
	Domain           string                 `json:"domain"`
	URL              string                 `json:"url"`
	StatusCode       int                    `json:"status_code"`
	Title            string                 `json:"title"`
	Server           string                 `json:"server"`
	TechStack        []string               `json:"tech_stack"`
	ContentLength    int                    `json:"content_length"`
	Headers          map[string]string      `json:"headers"`
	SecurityHeaders  map[string]string      `json:"security_headers"`
	Cookies          []ReconCookieInfoGo    `json:"cookies"`
	TLSInfo          map[string]interface{} `json:"tls_info,omitempty"`
	WAF              string                 `json:"waf"`
	CdnWAF           string                 `json:"cdn_waf,omitempty"`
	PriorityScore    int                    `json:"priority_score"`
	IsStubOrRedirect bool                   `json:"is_stub_or_redirect"`
	CacheFile        string                 `json:"cache_file,omitempty"`
	Body             string                 `json:"body,omitempty"`
}

type ReconLiveHostHitGo struct {
	URL        string `json:"url"`
	StatusCode int    `json:"status_code"`
	CacheFile  string `json:"cache_file,omitempty"`
	Body       string `json:"body,omitempty"`
}

type ReconDiscoveredDomainGo struct {
	Domain string `json:"domain"`
	Source string `json:"source"`
}

type ReconExternalRedirectGo struct {
	URL        string `json:"url"`
	Target     string `json:"target"`
	HostKey    string `json:"host_key"`
	StatusCode int    `json:"status_code"`
}

type ReconPrivateIPLeakGo struct {
	URL string `json:"url"`
	IP  string `json:"ip"`
}

type ReconHttpBatchReportGo struct {
	ABI               int                           `json:"abi"`
	Services          []ReconProbedServiceGo        `json:"services"`
	LiveHosts         map[string]ReconLiveHostHitGo `json:"live_hosts"`
	HostStatuses      map[string]int                `json:"host_statuses,omitempty"`
	RedirectDomains   []ReconDiscoveredDomainGo     `json:"redirect_domains,omitempty"`
	ExternalRedirects []ReconExternalRedirectGo     `json:"external_redirects,omitempty"`
	PrivateIPLeaks    []ReconPrivateIPLeakGo        `json:"private_ip_leaks,omitempty"`
	CloneCounts       map[string]int                `json:"clone_counts,omitempty"`
}

type ReconJsFetchBatchReqGo struct {
	URLs               []string          `json:"urls"`
	JsCacheDir         string            `json:"js_cache_dir,omitempty"`
	VHostIPMap         map[string]string `json:"vhost_ip_map,omitempty"`
	ProxyURL           string            `json:"proxy_url,omitempty"`
	CustomHeaders      map[string]string `json:"custom_headers,omitempty"`
	InScopeHosts       []string          `json:"in_scope_hosts,omitempty"`
	OutOfScope         []string          `json:"out_of_scope,omitempty"`
	Concurrency        int               `json:"concurrency,omitempty"`
	TimeoutMs          int               `json:"timeout_ms,omitempty"`
	MaxBytes           int               `json:"max_bytes,omitempty"`
	DisableMidTruncate bool              `json:"disable_mid_truncate,omitempty"`
}

type ReconFetchedJsItemGo struct {
	URL       string `json:"url"`
	CacheFile string `json:"cache_file,omitempty"`
	Size      int    `json:"size"`
	Body      string `json:"body,omitempty"`
}

type ReconJsFetchBatchReportGo struct {
	ABI     int                    `json:"abi"`
	Fetched []ReconFetchedJsItemGo `json:"fetched"`
}

var (
	reReconMetaRefresh1Go = regexp.MustCompile(
		`(?is)<meta[^>]+http-equiv=["']?refresh["']?[^>]*content=["']?\s*\d+\s*;\s*url=([^"'\s>;]+)`,
	)
	reReconMetaRefresh2Go = regexp.MustCompile(
		`(?is)<meta[^>]+content=["']?\s*\d+\s*;\s*url=([^"'\s>;]+)[^>]*http-equiv=["']?refresh["']?`,
	)
	reReconHeaderHostGo = regexp.MustCompile(`(?:[a-zA-Z0-9\-]+\.)+[a-zA-Z]{2,10}`)
	reReconPrivIPGo     = regexp.MustCompile(
		`\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b`,
	)
	reReconTitleBlockGo  = regexp.MustCompile(`(?is)<title\b[^>]*>.*?</title>`)
	reReconMetaGen1Go    = regexp.MustCompile(`(?is)<meta\b[^>]*name=["']?generator["']?[^>]*content=["']([^"'<>]{2,96})["']`)
	reReconMetaGen2Go    = regexp.MustCompile(`(?is)<meta\b[^>]*content=["']([^"'<>]{2,96})["'][^>]*name=["']?generator["']?`)
	reReconJsonVerGo     = regexp.MustCompile(`(?i)["']version["']\s*:\s*["']v?(\d+\.\d+\.\d+)["']`)
	reReconGitlabGonGo   = regexp.MustCompile(`(?i)gon\.version\s*=\s*["']v?(\d+\.\d+\.\d+)["']`)
	reReconJenkinsDomGo  = regexp.MustCompile(`(?is)(?:data-version=["']v?(\d+\.\d+(?:\.\d+)?)["']|jenkins\s+ver\.?\s+v?(\d+\.\d+(?:\.\d+)?))`)
	reReconAjsVerGo      = regexp.MustCompile(`(?is)<meta\b[^>]*name=["']?ajs-version-number["']?[^>]*content=["']v?(\d+\.\d+\.\d+)["']`)
	reReconHdrVerGo      = regexp.MustCompile(`(?i)\bv?(\d+\.\d+(?:\.\d+)?(?:[-+~][a-z0-9._]+)?)\b`)
)

const defaultReconChromeUA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

func sha256Hex20ReconGo(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])[:20]
}

func cleanScopeRuleHostReconGo(rawRule string) string {
	r := strings.ToLower(strings.TrimSpace(rawRule))
	if r == "" {
		return ""
	}
	if strings.Contains(r, "://") {
		if pu, err := url.Parse(r); err == nil && pu.Hostname() != "" {
			r = strings.ToLower(pu.Hostname())
		}
	}
	r = strings.TrimPrefix(r, "*.")
	if !strings.Contains(r, "/") {
		if hOnly, _, err := net.SplitHostPort(r); err == nil && hOnly != "" {
			r = hOnly
		}
		return normalizeHostTokenGo(r)
	}
	return strings.Trim(r, "[]")
}

func matchScopeRuleReconGo(hostClean string, parsedIP net.IP, rawRule string) bool {
	r := cleanScopeRuleHostReconGo(rawRule)
	if r == "" {
		return false
	}
	if strings.Contains(r, "/") {
		if _, ipNet, err := net.ParseCIDR(r); err == nil && parsedIP != nil {
			return ipNet.Contains(parsedIP)
		}
	}
	if ruleIP := parseNormalizedIPGo(r); ruleIP != nil && parsedIP != nil {
		return ruleIP.Equal(parsedIP)
	}
	return hostClean == r || strings.HasSuffix(hostClean, "."+r)
}

func matchInScopeRuleReconGo(hostClean string, parsedIP net.IP, rawRule string) bool {
	trimmed := strings.ToLower(strings.TrimSpace(rawRule))
	isWildcard := strings.HasPrefix(trimmed, "*.") || strings.Contains(trimmed, "://*.") || strings.HasPrefix(trimmed, "//*.")
	r := cleanScopeRuleHostReconGo(rawRule)
	if r == "" {
		return false
	}
	if parseNormalizedIPGo(r) == nil && !strings.Contains(r, "/") {
		if blockedPublicTldSingleLabelsGo[r] {
			return false
		}
		if LookupPslBinaryGo(r) {
			if isWildcard {
				return false
			}
			return hostClean == r
		}
	}
	return matchScopeRuleReconGo(hostClean, parsedIP, rawRule)
}

func isLoopbackExplicitlyAllowedReconGo(inScope []string) bool {
	loV4 := net.ParseIP("127.0.0.1")
	loV6 := net.ParseIP("::1")
	for _, raw := range inScope {
		r := cleanScopeRuleHostReconGo(raw)
		if r == "" {
			continue
		}
		if isLoopbackHostOrIPGo(r) {
			return true
		}
		if strings.Contains(r, "/") {
			if _, ipNet, err := net.ParseCIDR(r); err == nil {
				if ipNet.Contains(loV4) || ipNet.Contains(loV6) {
					return true
				}
			}
		}
	}
	return false
}

func isInternalCorpOrLabHostGo(raw string) bool {
	h := normalizeHostTokenGo(raw)
	if h == "" || isLoopbackHostOrIPGo(h) || isCloudMetadataAddrGo(h) || strings.Contains(h, "/") {
		return false
	}
	if parseNormalizedIPGo(h) != nil {
		return false
	}
	for _, suf := range []string{
		".local", ".corp", ".internal", ".lan", ".htb",
		".home", ".home.arpa", ".intranet", ".localdomain",
	} {
		if strings.HasSuffix(h, suf) {
			return true
		}
	}
	return false
}

var blockedPublicTldSingleLabelsGo = map[string]bool{
	"com": true, "net": true, "org": true, "edu": true, "gov": true, "mil": true,
	"int": true, "io": true, "co": true, "ai": true, "me": true, "tv": true,
	"cc": true, "ru": true, "uz": true, "kz": true, "kg": true, "tj": true,
	"tm": true, "uk": true, "de": true, "fr": true, "nl": true, "eu": true,
	"cn": true, "jp": true, "in": true, "br": true, "au": true, "ca": true,
	"us": true, "ad": true, "ch": true, "se": true, "no": true, "fi": true,
	"pl": true, "it": true, "es": true, "pt": true, "tr": true, "ae": true,
	"sa": true, "sg": true, "hk": true, "kr": true, "tw": true, "info": true,
	"biz": true, "xyz": true, "online": true, "site": true, "top": true, "arpa": true,
	"wpad": true, "isatap": true, "broadcasthost": true, "localhost": true,
}

func isSafeSingleLabelExplicitHostGo(raw string) bool {
	h := normalizeHostTokenGo(raw)
	if len(h) < 2 || len(h) > 63 || strings.ContainsAny(h, ".:/*") {
		return false
	}
	if isLoopbackHostOrIPGo(h) || isCloudMetadataAddrGo(h) || blockedPublicTldSingleLabelsGo[h] {
		return false
	}
	hasAlpha := false
	for i := 0; i < len(h); i++ {
		c := h[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if isLower {
			hasAlpha = true
		}
		if (i == 0 || i == len(h)-1) && !isLower && !isDigit {
			return false
		}
		if !isLower && !isDigit && c != '-' {
			return false
		}
	}
	return hasAlpha
}

func hasExactHostScopeRuleGo(hl string, inScope []string) bool {
	target := normalizeHostTokenGo(hl)
	if target == "" {
		return false
	}
	for _, raw := range inScope {
		trimmed := strings.ToLower(strings.TrimSpace(raw))
		if trimmed == "" || strings.Contains(trimmed, "*") || strings.Contains(trimmed, "/") {
			continue
		}
		if cleanScopeRuleHostReconGo(trimmed) == target {
			return true
		}
	}
	return false
}

func isIPExplicitlyInScopeGo(ipRaw string, inScope []string, outScope []string) bool {
	parsedIP := parseNormalizedIPGo(ipRaw)
	if parsedIP == nil {
		return false
	}
	ipClean := parsedIP.String()
	for _, oos := range outScope {
		if matchScopeRuleReconGo(ipClean, parsedIP, oos) {
			return false
		}
	}
	for _, ins := range inScope {
		r := cleanScopeRuleHostReconGo(ins)
		if r == "" {
			continue
		}
		if strings.Contains(r, "/") {
			if _, ipNet, err := net.ParseCIDR(r); err == nil && ipNet.Contains(parsedIP) {
				return true
			}
		} else if ruleIP := parseNormalizedIPGo(r); ruleIP != nil && ruleIP.Equal(parsedIP) {
			return true
		}
	}
	return false
}

func isPrivateAllowedForDialHostGo(
	hl string,
	targetIP string,
	inScope []string,
	outScope []string,
	explicitHosts map[string]bool,
) bool {
	hostNorm := normalizeHostTokenGo(hl)
	if hostNorm == "" || isCloudMetadataAddrGo(hostNorm) {
		return false
	}
	parsedHl := parseNormalizedIPGo(hostNorm)
	for _, oos := range outScope {
		if matchScopeRuleReconGo(hostNorm, parsedHl, oos) {
			return false
		}
	}
	if targetIP != "" {
		if isCloudMetadataAddrGo(targetIP) {
			return false
		}
		parsedTgt := parseNormalizedIPGo(targetIP)
		for _, oos := range outScope {
			if matchScopeRuleReconGo(targetIP, parsedTgt, oos) {
				return false
			}
		}
		if isIPExplicitlyInScopeGo(targetIP, inScope, outScope) {
			return true
		}
	}
	if parsedHl != nil {
		if len(inScope) > 0 {
			return isIPExplicitlyInScopeGo(hostNorm, inScope, outScope)
		}
		return isPrivateRFC1918OrULAGo(hostNorm) && explicitHosts != nil && explicitHosts[hostNorm]
	}
	if len(inScope) == 0 {
		if explicitHosts == nil || !explicitHosts[hostNorm] {
			return false
		}
		return isInternalCorpOrLabHostGo(hostNorm) || isSafeSingleLabelExplicitHostGo(hostNorm)
	}
	if !isHostInScopeReconGo(hostNorm, inScope, outScope) {
		return false
	}
	if isInternalCorpOrLabHostGo(hostNorm) {
		return true
	}
	if isSafeSingleLabelExplicitHostGo(hostNorm) &&
		(hasExactHostScopeRuleGo(hostNorm, inScope) || (explicitHosts != nil && explicitHosts[hostNorm])) {
		return true
	}
	return false
}

func isPrivateExplicitlyAllowedReconGo(inScope []string) bool {
	privProbes := []net.IP{
		net.ParseIP("10.0.0.1"),
		net.ParseIP("172.16.0.1"),
		net.ParseIP("192.168.0.1"),
		net.ParseIP("100.64.0.1"),
		net.ParseIP("198.18.0.1"),
		net.ParseIP("fd00::1"),
	}
	for _, raw := range inScope {
		trimmed := strings.ToLower(strings.TrimSpace(raw))
		r := cleanScopeRuleHostReconGo(raw)
		if r == "" {
			continue
		}
		if isPrivateRFC1918OrULAGo(r) || isInternalCorpOrLabHostGo(r) {
			return true
		}
		if !strings.Contains(trimmed, "*") && isSafeSingleLabelExplicitHostGo(r) {
			return true
		}
		if strings.Contains(r, "/") {
			if _, ipNet, err := net.ParseCIDR(r); err == nil {
				if ipNet.IP != nil && ipNet.IP.IsPrivate() {
					return true
				}
				for _, pp := range privProbes {
					if pp != nil && ipNet.Contains(pp) {
						return true
					}
				}
			}
		}
	}
	return false
}

func isHostInScopeReconGo(hostRaw string, inScope []string, outScope []string) bool {
	h := normalizeHostTokenGo(hostRaw)
	if h == "" {
		return false
	}
	parsedIP := parseNormalizedIPGo(h)
	for _, oos := range outScope {
		if matchScopeRuleReconGo(h, parsedIP, oos) {
			return false
		}
	}
	if len(inScope) == 0 {
		return true
	}
	for _, ins := range inScope {
		if matchInScopeRuleReconGo(h, parsedIP, ins) {
			return true
		}
	}
	return false
}

func isURLInScopeReconGo(rawURL string, inScope []string, outScope []string) bool {
	pu, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || pu == nil {
		return false
	}
	sch := strings.ToLower(pu.Scheme)
	if sch != "http" && sch != "https" {
		return false
	}
	return isHostInScopeReconGo(pu.Hostname(), inScope, outScope)
}

func isUnsafeTargetReconGo(
	rawURL string,
	inScope []string,
	outScope []string,
	allowLoopback bool,
	hasProxy bool,
) bool {
	pu, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || pu == nil {
		return true
	}
	sch := strings.ToLower(pu.Scheme)
	if sch != "http" && sch != "https" {
		return true
	}
	rawHost := strings.Trim(strings.TrimSpace(pu.Hostname()), "[]")
	host := normalizeHostTokenGo(rawHost)
	if host == "" {
		return true
	}
	if isCloudMetadataAddrGo(host) {
		return true
	}
	if strings.HasSuffix(rawHost, ".") &&
		(isLoopbackHostOrIPGo(host) || isPrivateRFC1918OrULAGo(host) || strings.HasSuffix(host, ".internal")) {
		return true
	}
	if len(inScope) > 0 && !isHostInScopeReconGo(host, inScope, outScope) {
		return true
	}
	parsedIP := parseNormalizedIPGo(host)
	for _, oos := range outScope {
		if matchScopeRuleReconGo(host, parsedIP, oos) {
			return true
		}
	}
	if strings.HasSuffix(host, ".internal") {
		if len(inScope) == 0 || !isHostInScopeReconGo(host, inScope, outScope) {
			return true
		}
	}
	if isLoopbackHostOrIPGo(host) {
		if !allowLoopback || len(inScope) == 0 || !isHostInScopeReconGo(host, inScope, outScope) {
			return true
		}
	}
	if parsedIP != nil {
		if isSpecialNonRoutableIPGo(parsedIP) {
			return true
		}
		if isPrivateRFC1918OrULAGo(host) && (len(inScope) == 0 || !isIPExplicitlyInScopeGo(host, inScope, outScope)) {
			return true
		}
	} else {
		if hasProxy && len(inScope) == 0 && (isInternalOrLabDomainGo(host) || isPrivateDomainSuffixGo(host)) {
			return true
		}
		if !hasProxy {
			return false
		}
	}
	return false
}

func newReconBatchHttpClientGo(
	vhostRaw map[string]string,
	rawProxy string,
	inScope []string,
	outScope []string,
	explicitTargetURLs []string,
	timeoutMs int,
	defaultMs int,
) (*http.Client, bool, bool) {
	tMs := timeoutMs
	if tMs < 300 || tMs > 20000 {
		tMs = defaultMs
	}
	tDur := time.Duration(tMs) * time.Millisecond
	dialTimeout := tDur
	if dialTimeout > 4500*time.Millisecond {
		dialTimeout = 4500 * time.Millisecond
	}
	dialer := &net.Dialer{Timeout: dialTimeout, KeepAlive: 10 * time.Second}
	dialFn, px, hasProxy, allowLoopback, _ := buildScopedSafeDialContextGo(
		dialer, rawProxy, inScope, outScope, explicitTargetURLs, vhostRaw,
	)
	tr := &http.Transport{
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          96,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       12 * time.Second,
		TLSHandshakeTimeout:   dialTimeout,
		ResponseHeaderTimeout: tDur,
		DialContext:           dialFn,
	}
	configureTransportProxyFailClosedGo(tr, px)
	cli := &http.Client{
		Transport: tr,
		Timeout:   tDur + 1500*time.Millisecond,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return cli, allowLoopback, hasProxy
}

func isSensitiveAuthHeaderReconGo(hKey string) bool {
	k := strings.ToLower(strings.TrimSpace(hKey))
	switch k {
	case "authorization", "proxy-authorization", "cookie", "cookie2",
		"x-api-key", "x-auth-token", "x-access-token", "api-key",
		"private-token", "x-gitlab-token", "x-vault-token",
		"x-amz-security-token", "x-goog-iap-jwt-assertion",
		"x-csrf-token", "x-xsrf-token", "csrf-token", "xsrf-token":
		return true
	}
	return strings.HasSuffix(k, "-api-key") || strings.HasSuffix(k, "-auth-token") || strings.HasSuffix(k, "-access-token")
}

func doSingleHttpGetReconGo(
	cli *http.Client,
	targetURL string,
	customHeaders map[string]string,
	stripAuth bool,
	maxBytes int64,
) (int, http.Header, []byte, error) {
	req, err := http.NewRequest("GET", targetURL, nil)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("User-Agent", defaultReconChromeUA)
	for k, v := range customHeaders {
		if k == "" || v == "" {
			continue
		}
		if strings.EqualFold(k, "proxy-authorization") {
			continue
		}
		if stripAuth && isSensitiveAuthHeaderReconGo(k) {
			continue
		}
		if strings.EqualFold(k, "host") {
			if !stripAuth {
				req.Host = v
			}
			continue
		}
		req.Header.Set(k, v)
	}
	resp, err := cli.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 204 || resp.StatusCode == 304 ||
		resp.StatusCode == 301 || resp.StatusCode == 302 ||
		resp.StatusCode == 303 || resp.StatusCode == 307 || resp.StatusCode == 308 {
		return resp.StatusCode, resp.Header, nil, nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
	return resp.StatusCode, resp.Header, body, nil
}

func writeCacheFileSafeReconGo(cacheDir string, fileName string, content []byte) string {
	dir := strings.TrimSpace(cacheDir)
	if dir == "" || len(content) == 0 {
		return ""
	}
	if dInfo, err := os.Lstat(dir); err == nil {
		if (dInfo.Mode() & os.ModeSymlink) != 0 {
			return ""
		}
	} else if os.MkdirAll(dir, 0o700) != nil {
		return ""
	}
	fullPath := filepath.Join(dir, fileName)
	if fInfo, err := os.Lstat(fullPath); err == nil && (fInfo.Mode()&os.ModeSymlink) != 0 {
		return ""
	}
	if os.WriteFile(fullPath, content, 0o600) != nil {
		return ""
	}
	return fullPath
}

func extractHtmlTitleReconGo(body []byte) string {
	lim := len(body)
	if lim > 80000 {
		lim = 80000
	}
	m := reWebTitleGo.FindSubmatch(body[:lim])
	if len(m) >= 2 {
		unesc := html.UnescapeString(string(m[1]))
		return truncateValidUTF8Go(strings.TrimSpace(unesc), 150)
	}
	return ""
}

func containsAnySubstrGo(hay string, needles ...string) bool {
	for _, nd := range needles {
		if strings.Contains(hay, nd) {
			return true
		}
	}
	return false
}

func isNonContentStatusReconGo(sc int) bool {
	switch sc {
	case 301, 302, 303, 307, 308, 400, 404, 410, 429, 500, 502, 503, 504:
		return true
	}
	return false
}

type reconHostProbeAccGo struct {
	lastStatus         int
	lastHttpToHttps400 bool
	services           []ReconProbedServiceGo
	liveHit            *ReconLiveHostHitGo
	redirDoms          []ReconDiscoveredDomainGo
	extRedirs          []ReconExternalRedirectGo
	privLeaks          []ReconPrivateIPLeakGo
}

func isPlainHttpSentToHttpsPortGo(scheme string, status int, bodyBytes []byte) bool {
	if !strings.EqualFold(scheme, "http") || status != 400 || len(bodyBytes) == 0 {
		return false
	}
	low := strings.ToLower(string(bodyBytes))
	return strings.Contains(low, "https port") ||
		strings.Contains(low, "https server") ||
		strings.Contains(low, "speaking http to an https") ||
		strings.Contains(low, "ssl-enabled server port")
}

func hostHasHttpsCandidateReconGo(host *ReconHttpHostInputGo) bool {
	if host == nil {
		return false
	}
	for _, c := range host.Candidates {
		if strings.EqualFold(c.Scheme, "https") {
			return true
		}
	}
	return false
}

func shouldStripAuthReconGo(
	rawURL string,
	pHost string,
	vhostMap map[string]string,
	singleHttpTarget bool,
) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u == nil {
		return true
	}
	h := normalizeHostTokenGo(u.Hostname())
	if h == "" {
		return true
	}
	pClean := normalizeHostTokenGo(pHost)
	if pClean != "" {
		sameOrWww := h == pClean || h == "www."+pClean || pClean == "www."+h
		if !sameOrWww {
			return true
		}
	}
	if strings.EqualFold(u.Scheme, "http") {
		mappedIP := ""
		if vhostMap != nil {
			mappedIP = vhostMap[h]
		}
		if !isLoopbackHostOrIPGo(h) && !isLoopbackHostOrIPGo(mappedIP) && !singleHttpTarget {
			return true
		}
	}
	return false
}

func probeSingleCandidateReconGo(
	cli *http.Client,
	req *ReconHttpBatchReqGo,
	host *ReconHttpHostInputGo,
	cand *ReconHttpCandidateGo,
	pHost string,
	allowLoopback bool,
	hasProxy bool,
	cloneMu *sync.Mutex,
	cloneCounts map[string]int,
	acc *reconHostProbeAccGo,
) (int, string) {
	acc.lastHttpToHttps400 = false
	if isUnsafeTargetReconGo(cand.URL, req.InScopeHosts, req.OutOfScope, allowLoopback, hasProxy) {
		return 0, ""
	}
	baseU, err := url.Parse(strings.TrimSpace(cand.URL))
	if err != nil || baseU == nil || baseU.Hostname() == "" {
		return 0, ""
	}
	origHost := normalizeHostTokenGo(baseU.Hostname())
	initOrig := canonicalOriginKeyGo(baseU)
	singleHttpTarget := len(req.Hosts) == 1 && !hostHasHttpsCandidateReconGo(host)
	initStripAuth := shouldStripAuthReconGo(cand.URL, pHost, req.VHostIPMap, singleHttpTarget)

	status, respHdr, bodyBytes, err := doSingleHttpGetReconGo(cli, cand.URL, req.CustomHeaders, initStripAuth, 655360)
	if err != nil || status <= 0 {
		return 0, ""
	}
	if isPlainHttpSentToHttpsPortGo(cand.Scheme, status, bodyBytes) {
		acc.lastHttpToHttps400 = true
		return 0, ""
	}

	redirectNote := ""
	isCrossHostRedirect := false
	if status == 301 || status == 302 || status == 303 || status == 307 || status == 308 {
		loc := strings.TrimSpace(respHdr.Get("Location"))
		if loc != "" {
			if locRef, lErr := url.Parse(loc); lErr == nil {
				locFullU := baseU.ResolveReference(locRef)
				locFull := locFullU.String()
				locHost := normalizeHostTokenGo(locFullU.Hostname())
				if isURLInScopeReconGo(locFull, req.InScopeHosts, req.OutOfScope) {
					if locHost != "" && locHost != origHost {
						acc.redirDoms = append(acc.redirDoms, ReconDiscoveredDomainGo{
							Domain: locHost, Source: "http_redirect",
						})
					}
					sameOrWww := locHost == origHost || locHost == "www."+origHost || origHost == "www."+locHost
					if sameOrWww {
						curURL := locFull
						followedOK := false
						finalURLStr := locFull
						var fStatus int
						var fHdr http.Header
						var fBody []byte
						latchedHopStrip := false
						for hop := 1; hop <= 4; hop++ {
							if isUnsafeTargetReconGo(curURL, req.InScopeHosts, req.OutOfScope, allowLoopback, hasProxy) {
								break
							}
							curU, pErr := url.Parse(curURL)
							if pErr != nil || curU == nil {
								break
							}
							curOrig := canonicalOriginKeyGo(curU)
							if curOrig != initOrig ||
								shouldStripAuthReconGo(curURL, pHost, req.VHostIPMap, singleHttpTarget) {
								latchedHopStrip = true
							}
							hopStripAuth := latchedHopStrip
							scH, hdrH, bH, hErr := doSingleHttpGetReconGo(
								cli, curURL, req.CustomHeaders, hopStripAuth, 655360,
							)
							if hErr != nil || scH <= 0 {
								break
							}
							finalURLStr = curURL
							if (scH == 301 || scH == 302 || scH == 303 || scH == 307 || scH == 308) && hop < 4 {
								nxtLoc := strings.TrimSpace(hdrH.Get("Location"))
								if nxtLoc != "" {
									if nxtRef, nErr := url.Parse(nxtLoc); nErr == nil {
										nxtFullU := curU.ResolveReference(nxtRef)
										nxtFull := nxtFullU.String()
										nxtHost := normalizeHostTokenGo(nxtFullU.Hostname())
										inScopeNxt := isURLInScopeReconGo(nxtFull, req.InScopeHosts, req.OutOfScope)
										if inScopeNxt && nxtHost != "" && nxtHost != origHost {
											acc.redirDoms = append(acc.redirDoms, ReconDiscoveredDomainGo{
												Domain: nxtHost, Source: "http_redirect",
											})
										}
										nxtSameOrWww := nxtHost == origHost || nxtHost == "www."+origHost || origHost == "www."+nxtHost
										if !inScopeNxt || !nxtSameOrWww ||
											isUnsafeTargetReconGo(nxtFull, req.InScopeHosts, req.OutOfScope, allowLoopback, hasProxy) {
											finalURLStr = nxtFull
											if !inScopeNxt {
												hk := nxtHost
												if hk == "" {
													hk = truncateValidUTF8Go(nxtFull, 60)
												}
												acc.extRedirs = append(acc.extRedirs, ReconExternalRedirectGo{
													URL:        cand.URL,
													Target:     truncateValidUTF8Go(nxtFull, 180),
													HostKey:    hk,
													StatusCode: scH,
												})
											}
											break
										}
										curURL = nxtFull
										continue
									}
								}
							}
							finalH := normalizeHostTokenGo(curU.Hostname())
							if finalH == origHost || finalH == locHost {
								fStatus, fHdr, fBody = scH, hdrH, bH
								followedOK = true
							}
							break
						}
						if followedOK {
							status, respHdr, bodyBytes = fStatus, fHdr, fBody
						} else {
							isCrossHostRedirect = true
							redirectNote = fmt.Sprintf(
								"Redirect (%d) -> %s", status, truncateValidUTF8Go(finalURLStr, 80),
							)
						}
					} else {
						isCrossHostRedirect = true
						redirectNote = fmt.Sprintf(
							"Redirect (%d) -> %s", status, truncateValidUTF8Go(locFull, 80),
						)
					}
				} else {
					isCrossHostRedirect = true
					redirectNote = fmt.Sprintf(
						"External Redirect (%d) -> %s", status, truncateValidUTF8Go(locFull, 80),
					)
					hk := locHost
					if hk == "" {
						hk = truncateValidUTF8Go(locFull, 60)
					}
					acc.extRedirs = append(acc.extRedirs, ReconExternalRedirectGo{
						URL:        cand.URL,
						Target:     truncateValidUTF8Go(locFull, 180),
						HostKey:    hk,
						StatusCode: status,
					})
				}
			}
		}
	}

	headersMap := make(map[string]string, len(respHdr))
	headersLow := make(map[string]string, len(respHdr))
	var hdrBlobParts []string
	for k, vals := range respHdr {
		joined := strings.Join(vals, ", ")
		headersMap[k] = joined
		headersLow[strings.ToLower(k)] = joined
		hdrBlobParts = append(hdrBlobParts, k+": "+joined)
	}

	if !isCrossHostRedirect && status == 200 && len(bodyBytes) < 12000 {
		metaLim := len(bodyBytes)
		if metaLim > 8000 {
			metaLim = 8000
		}
		mMeta := reReconMetaRefresh1Go.FindSubmatch(bodyBytes[:metaLim])
		if len(mMeta) < 2 {
			mMeta = reReconMetaRefresh2Go.FindSubmatch(bodyBytes[:metaLim])
		}
		if len(mMeta) >= 2 {
			if mRef, mErr := url.Parse(strings.TrimSpace(string(mMeta[1]))); mErr == nil {
				metaFullU := baseU.ResolveReference(mRef)
				metaFull := metaFullU.String()
				metaHost := strings.ToLower(strings.Trim(metaFullU.Hostname(), "[]"))
				if metaHost != "" && metaHost != origHost &&
					!(pHost != "" && origHost == pHost && metaHost == "www."+origHost) {
					isCrossHostRedirect = true
					redirectNote = "Meta-Refresh -> " + truncateValidUTF8Go(metaFull, 80)
					if isURLInScopeReconGo(metaFull, req.InScopeHosts, req.OutOfScope) {
						acc.redirDoms = append(acc.redirDoms, ReconDiscoveredDomainGo{
							Domain: metaHost, Source: "meta_refresh",
						})
					}
				}
			}
		}
	}

	rawTitle := extractHtmlTitleReconGo(bodyBytes)
	title := rawTitle
	if isCrossHostRedirect && redirectNote != "" {
		title = redirectNote
	} else if title == "" {
		title = redirectNote
	}
	server := headersLow["server"]
	powered := headersLow["x-powered-by"]

	var tech []string
	addTech := func(lbl string) {
		if lbl == "" {
			return
		}
		for _, ex := range tech {
			if ex == lbl {
				return
			}
		}
		tech = append(tech, lbl)
	}
	addTech(server)
	addTech(powered)
	domLim := len(bodyBytes)
	if domLim > 80000 {
		domLim = 80000
	}
	noTitleBytes := reReconTitleBlockGo.ReplaceAll(bodyBytes[:domLim], []byte(" "))
	techLim := len(noTitleBytes)
	if techLim > 40000 {
		techLim = 40000
	}
	bodyLow := strings.ToLower(string(noTitleBytes[:techLim]))
	for _, pair := range [][2]string{
		{"wp-content", "WordPress"},
		{"laravel", "Laravel"},
		{"django", "Django"},
		{"react", "React"},
		{"vue", "Vue.js"},
		{"angular", "Angular"},
		{"next/static", "Next.js"},
		{"nuxt", "Nuxt.js"},
		{"graphql", "GraphQL"},
		{"swagger", "Swagger UI"},
		{"jquery", "jQuery"},
		{"bootstrap", "Bootstrap"},
	} {
		if strings.Contains(bodyLow, pair[0]) {
			addTech(pair[1])
		}
	}

	secHeaders := map[string]string{
		"Strict-Transport-Security":        headersLow["strict-transport-security"],
		"Content-Security-Policy":          headersLow["content-security-policy"],
		"X-Frame-Options":                  headersLow["x-frame-options"],
		"X-Content-Type-Options":           headersLow["x-content-type-options"],
		"Access-Control-Allow-Origin":      headersLow["access-control-allow-origin"],
		"Access-Control-Allow-Credentials": headersLow["access-control-allow-credentials"],
	}

	headerBlob := strings.Join(hdrBlobParts, " ")
	for _, ch := range reReconHeaderHostGo.FindAllString(headerBlob, 60) {
		chLow := strings.Trim(strings.ToLower(ch), ".")
		if chLow != "" && isHostInScopeReconGo(chLow, req.InScopeHosts, req.OutOfScope) {
			acc.redirDoms = append(acc.redirDoms, ReconDiscoveredDomainGo{
				Domain: chLow, Source: "http_header_csp",
			})
		}
	}
	for _, pip := range reReconPrivIPGo.FindAllString(headerBlob, 16) {
		if net.ParseIP(pip) != nil {
			acc.privLeaks = append(acc.privLeaks, ReconPrivateIPLeakGo{
				URL: cand.URL, IP: pip,
			})
		}
	}

	var cookiesList []ReconCookieInfoGo
	ckNamesLow := make(map[string]bool)
	for _, sc := range respHdr.Values("Set-Cookie") {
		scLow := strings.ToLower(sc)
		cName := strings.TrimSpace(strings.SplitN(sc, "=", 2)[0])
		if cName != "" {
			ckNamesLow[strings.ToLower(cName)] = true
		}
		cookiesList = append(cookiesList, ReconCookieInfoGo{
			Name:     cName,
			HttpOnly: strings.Contains(scLow, "httponly"),
			Secure:   strings.Contains(scLow, "secure"),
			SameSite: strings.Contains(scLow, "samesite"),
			Raw:      truncateValidUTF8Go(sc, 200),
		})
	}
	hasCookiePrefix := func(prefixes ...string) bool {
		for cn := range ckNamesLow {
			for _, pfx := range prefixes {
				if strings.HasPrefix(cn, pfx) {
					return true
				}
			}
		}
		return false
	}
	extractEnterpriseHeaderCookieTechGo(headersLow, ckNamesLow, hasCookiePrefix, noTitleBytes, addTech)

	tLow := strings.ToLower(title)
	serverLow := strings.ToLower(server)
	viaLow := strings.ToLower(headersLow["via"])
	isIspBlock := containsAnySubstrGo(
		tLow, "fortinet secure dns", "fortiguard", "web page blocked", "cisco umbrella", "opendns",
	)
	isExtParking := strings.HasPrefix(redirectNote, "External Redirect") && containsAnySubstrGo(
		strings.ToLower(redirectNote), "/parking", "sedoparking", "parked", "domainparking",
	)
	waf := ""
	switch {
	case isIspBlock:
		waf = "FortiGuard / DNS Filter"
	case isExtParking:
		waf = "External-Parking-Redirect"
	case headersLow["cf-ray"] != "" || strings.Contains(serverLow, "cloudflare") || hasCookiePrefix("__cf_bm", "cf_clearance"):
		waf = "Cloudflare"
	case headersLow["x-amz-cf-id"] != "" || strings.Contains(serverLow, "cloudfront") || strings.Contains(viaLow, "cloudfront"):
		waf = "Amazon CloudFront"
	case headersLow["x-sucuri-id"] != "" || strings.Contains(serverLow, "sucuri"):
		waf = "Sucuri"
	case headersLow["x-iinfo"] != "" || strings.Contains(serverLow, "imperva") || strings.Contains(serverLow, "incapsula") || hasCookiePrefix("incap_ses_", "visid_incap_"):
		waf = "Imperva Incapsula"
	case strings.Contains(serverLow, "akamai") || headersLow["x-akamai-transformed"] != "" || ckNamesLow["ak_bmsc"] || ckNamesLow["bm_sz"]:
		waf = "Akamai"
	case headersLow["x-fastly-request-id"] != "" || strings.Contains(viaLow, "fastly"):
		waf = "Fastly"
	case strings.Contains(serverLow, "ddos-guard") || hasCookiePrefix("__ddg"):
		waf = "DDoS-Guard"
	case strings.Contains(serverLow, "qrator") || hasCookiePrefix("qrator_"):
		waf = "Qrator"
	}
	cdnWaf := ""
	if waf != "" && !isIspBlock && !isExtParking && waf != "Sucuri" {
		cdnWaf = waf
	}

	isWelcomeStub := containsAnySubstrGo(
		tLow,
		"welcome to nginx!",
		"apache2 debian default page",
		"apache2 ubuntu default page",
		"test page for the http server",
		" is ready. the content is to be added",
		"web server's default page",
		"domain default page",
		"default web site page",
		"cgi-sys/defaultwebpage.cgi",
		"site successfully created",
	) || strings.Contains(bodyLow, "cgi-sys/defaultwebpage.cgi")
	ipOrServer := host.IP
	if ipOrServer == "" {
		ipOrServer = server
	}
	if origHost != pHost && !isCrossHostRedirect && status == 200 && (isWelcomeStub || !host.IsHV) {
		ck := fmt.Sprintf(
			"%s|%s:%d",
			ipOrServer,
			strings.ToLower(truncateValidUTF8Go(title, 60)),
			len(bodyBytes)/2048,
		)
		cloneMu.Lock()
		cloneCounts[ck]++
		seenC := cloneCounts[ck]
		cloneMu.Unlock()
		capC := 2
		if isWelcomeStub {
			capC = 1
		}
		if seenC > capC {
			return status, ""
		}
	}

	prio := 50
	if isIspBlock || isCrossHostRedirect || isWelcomeStub {
		prio = 15
	} else {
		uLow := strings.ToLower(cand.URL)
		if containsAnySubstrGo(uLow, "admin", "dev", "stage", "test", "api", "internal", "portal", "auth") {
			prio += 30
		}
		if status == 200 || status == 401 || status == 403 {
			prio += 15
		}
		if prio > 100 {
			prio = 100
		}
	}

	if origHost != pHost && (status == 400 || status == 404 || status == 410 || (status == 200 && len(bodyBytes) < 64)) {
		if !cand.KnownLive {
			return status, ""
		}
		ipOrHost := host.IP
		if ipOrHost == "" {
			ipOrHost = origHost
		}
		errCk := fmt.Sprintf("%s|stub_code:%d", ipOrHost, status)
		cloneMu.Lock()
		cloneCounts[errCk]++
		seenEC := cloneCounts[errCk]
		cloneMu.Unlock()
		if seenEC > 1 {
			return status, ""
		}
	}

	if origHost != pHost && isCrossHostRedirect && (status == 301 || status == 302 || status == 307 || status == 308) {
		redirCk := fmt.Sprintf("%s|redir:%d", ipOrServer, status)
		cloneMu.Lock()
		cloneCounts[redirCk]++
		seenRC := cloneCounts[redirCk]
		cloneMu.Unlock()
		if seenRC > 3 {
			return status, ""
		}
	}

	isDefaultStub := len(bodyBytes) < 64 ||
		(status == 403 && ((len(bodyBytes) < 2048 && (!strings.Contains(bodyLow, "<script") || strings.Contains(strings.ToLower(waf), "cloudflare"))) ||
			containsAnySubstrGo(tLow, "attention required", "just a moment", "not your business", "403 forbidden", "access denied"))) ||
		(origHost != pHost && isWelcomeStub)
	isStubOrRedir := isIspBlock || isCrossHostRedirect || isDefaultStub || isNonContentStatusReconGo(status)

	cachePath := ""
	liveBody := ""
	if !isStubOrRedir && len(bodyBytes) > 0 {
		if status == 200 && strings.TrimSpace(req.JsCacheDir) != "" {
			cName := "u_" + sha256Hex20ReconGo(cand.URL) + ".cache"
			cachePath = writeCacheFileSafeReconGo(req.JsCacheDir, cName, bodyBytes)
			trimmedU := strings.TrimRight(cand.URL, "/")
			if trimmedU != "" && trimmedU != cand.URL {
				_ = writeCacheFileSafeReconGo(req.JsCacheDir, "u_"+sha256Hex20ReconGo(trimmedU)+".cache", bodyBytes)
			}
		}
		liveBody = string(bodyBytes)
	}

	svc := ReconProbedServiceGo{
		Domain:           host.Domain,
		URL:              cand.URL,
		StatusCode:       status,
		Title:            truncateValidUTF8Go(title, 150),
		Server:           server,
		TechStack:        tech,
		ContentLength:    len(bodyBytes),
		Headers:          headersMap,
		SecurityHeaders:  secHeaders,
		Cookies:          cookiesList,
		TLSInfo:          host.TLSInfo,
		WAF:              waf,
		CdnWAF:           cdnWaf,
		PriorityScore:    prio,
		IsStubOrRedirect: isStubOrRedir,
		CacheFile:        cachePath,
	}
	if cachePath == "" && !isStubOrRedir {
		svc.Body = liveBody
	}
	acc.services = append(acc.services, svc)
	if isStubOrRedir {
		return status, ""
	}
	return status, liveBody
}

func RunReconHttpProbeBatchGo(req *ReconHttpBatchReqGo) (*ReconHttpBatchReportGo, error) {
	if req == nil {
		return &ReconHttpBatchReportGo{ABI: 1000, LiveHosts: map[string]ReconLiveHostHitGo{}}, nil
	}
	conc := req.Concurrency
	if conc < 1 || conc > 32 {
		conc = 16
	}
	var explicitCandURLs []string
	for idx := range req.Hosts {
		for cIdx := range req.Hosts[idx].Candidates {
			explicitCandURLs = append(explicitCandURLs, req.Hosts[idx].Candidates[cIdx].URL)
		}
	}
	cli, allowLoopback, hasProxy := newReconBatchHttpClientGo(
		req.VHostIPMap, req.ProxyURL, req.InScopeHosts, req.OutOfScope, explicitCandURLs, req.TimeoutMs, 4500,
	)
	defer cli.CloseIdleConnections()
	pHost := normalizeHostTokenGo(req.PrimaryHost)
	cloneCounts := make(map[string]int, len(req.CloneCounts)+32)
	for k, v := range req.CloneCounts {
		cloneCounts[k] = v
	}
	var cloneMu sync.Mutex

	accs := make([]reconHostProbeAccGo, len(req.Hosts))
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup

	for idx := range req.Hosts {
		sem <- struct{}{}
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()

			hItem := &req.Hosts[i]
			acc := &accs[i]
			respondedPorts := make(map[int]bool)
			stdWebDone := false
			for cIdx := range hItem.Candidates {
				cand := &hItem.Candidates[cIdx]
				isStdPort := cand.Port == 80 || cand.Port == 443
				if isStdPort && stdWebDone {
					continue
				}
				if cand.Port > 0 && respondedPorts[cand.Port] {
					continue
				}
				st, htmlBody := probeSingleCandidateReconGo(
					cli, req, hItem, cand, pHost, allowLoopback, hasProxy,
					&cloneMu, cloneCounts, acc,
				)
				if st > 0 {
					acc.lastStatus = st
					candSubpath404 := false
					if (st == 404 || st == 410) && htmlBody == "" {
						if cuP, eCu := url.Parse(cand.URL); eCu == nil && cuP != nil && ((cuP.Path != "" && cuP.Path != "/") || cuP.RawQuery != "") {
							candSubpath404 = true
						}
					}
					if cand.Port > 0 && !acc.lastHttpToHttps400 && !candSubpath404 {
						respondedPorts[cand.Port] = true
					}
					if strings.EqualFold(cand.Scheme, "https") && len(acc.services) > 1 {
						httpTwin := "http://" + strings.TrimPrefix(strings.ToLower(cand.URL), "https://")
						httpTwinTrim := strings.TrimRight(httpTwin, "/")
						kept := acc.services[:0]
						for _, prevSvc := range acc.services {
							if prevSvc.StatusCode == 400 && strings.EqualFold(strings.TrimRight(prevSvc.URL, "/"), httpTwinTrim) {
								continue
							}
							kept = append(kept, prevSvc)
						}
						acc.services = kept
					}
				}
				if htmlBody != "" {
					cPath := ""
					if len(acc.services) > 0 {
						cPath = acc.services[len(acc.services)-1].CacheFile
					}
					hit := ReconLiveHostHitGo{URL: cand.URL, StatusCode: st, CacheFile: cPath}
					if cPath == "" {
						hit.Body = htmlBody
					}
					if acc.liveHit == nil {
						acc.liveHit = &hit
					}
					if isStdPort {
						stdWebDone = true
					}
					continue
				}
				if strings.EqualFold(cand.Scheme, "https") && cand.Port == 443 {
					switch st {
					case 200, 201, 204, 301, 302, 303, 307, 308, 401, 403:
						stdWebDone = true
					}
				}
			}
		}(idx)
	}
	wg.Wait()

	rep := &ReconHttpBatchReportGo{
		ABI:          1000,
		Services:     make([]ReconProbedServiceGo, 0, len(req.Hosts)),
		LiveHosts:    make(map[string]ReconLiveHostHitGo),
		HostStatuses: make(map[string]int, len(req.Hosts)),
		CloneCounts:  cloneCounts,
	}
	seenRedirDoms := make(map[string]bool)
	seenPrivLeaks := make(map[string]bool)
	for i := range accs {
		acc := &accs[i]
		if acc.lastStatus > 0 && req.Hosts[i].Domain != "" {
			rep.HostStatuses[req.Hosts[i].Domain] = acc.lastStatus
		}
		rep.Services = append(rep.Services, acc.services...)
		if acc.liveHit != nil && req.Hosts[i].Domain != "" {
			rep.LiveHosts[req.Hosts[i].Domain] = *acc.liveHit
		}
		for _, rd := range acc.redirDoms {
			dk := rd.Domain + "|" + rd.Source
			if !seenRedirDoms[dk] {
				seenRedirDoms[dk] = true
				rep.RedirectDomains = append(rep.RedirectDomains, rd)
			}
		}
		rep.ExternalRedirects = append(rep.ExternalRedirects, acc.extRedirs...)
		for _, pl := range acc.privLeaks {
			pk := pl.URL + "|" + pl.IP
			if !seenPrivLeaks[pk] {
				seenPrivLeaks[pk] = true
				rep.PrivateIPLeaks = append(rep.PrivateIPLeaks, pl)
			}
		}
	}
	return rep, nil
}

func RunReconHttpProbeBatchFromFileGo(jsonPath string) (*ReconHttpBatchReportGo, error) {
	raw, err := readJsonFileOrStdinGo(jsonPath)
	if err != nil {
		return nil, err
	}
	var req ReconHttpBatchReqGo
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, err
	}
	return RunReconHttpProbeBatchGo(&req)
}

func fetchSingleJsBundleReconGo(
	cli *http.Client,
	req *ReconJsFetchBatchReqGo,
	jsURL string,
	allowLoopback bool,
	hasProxy bool,
) *ReconFetchedJsItemGo {
	curURL := strings.TrimSpace(jsURL)
	if curURL == "" {
		return nil
	}
	initU, err := url.Parse(curURL)
	if err != nil || initU == nil {
		return nil
	}
	initOrig := canonicalOriginKeyGo(initU)

	maxFetchBytes := int64(req.MaxBytes)
	if maxFetchBytes <= 0 {
		maxFetchBytes = 1850000
	} else if maxFetchBytes > 12582912 {
		maxFetchBytes = 12582912
	}

	var finalStatus int
	var finalHdr http.Header
	var rawBytes []byte
	latchedStrip := false
	for hop := 0; hop <= 4; hop++ {
		if isUnsafeTargetReconGo(curURL, req.InScopeHosts, req.OutOfScope, allowLoopback, hasProxy) {
			return nil
		}
		curU, pErr := url.Parse(curURL)
		if pErr != nil || curU == nil {
			return nil
		}
		curOrig := canonicalOriginKeyGo(curU)
		curHost := normalizeHostTokenGo(curU.Hostname())
		mappedIP := ""
		if req.VHostIPMap != nil {
			mappedIP = req.VHostIPMap[curHost]
		}
		if (hop > 0 && curOrig != initOrig) ||
			(strings.EqualFold(curU.Scheme, "http") &&
				!isLoopbackHostOrIPGo(curHost) &&
				!isLoopbackHostOrIPGo(mappedIP) &&
				(len(req.InScopeHosts) != 1 || hop > 0)) {
			latchedStrip = true
		}
		stripAuth := latchedStrip
		sc, hdr, body, hErr := doSingleHttpGetReconGo(
			cli, curURL, req.CustomHeaders, stripAuth, maxFetchBytes,
		)
		if hErr != nil || sc <= 0 {
			return nil
		}
		if (sc == 301 || sc == 302 || sc == 303 || sc == 307 || sc == 308) && hop < 4 {
			loc := strings.TrimSpace(hdr.Get("Location"))
			if loc == "" {
				return nil
			}
			locRef, lErr := url.Parse(loc)
			if lErr != nil {
				return nil
			}
			nxtURL := curU.ResolveReference(locRef).String()
			if !isURLInScopeReconGo(nxtURL, req.InScopeHosts, req.OutOfScope) ||
				isUnsafeTargetReconGo(nxtURL, req.InScopeHosts, req.OutOfScope, allowLoopback, hasProxy) {
				return nil
			}
			curURL = nxtURL
			continue
		}
		finalStatus, finalHdr, rawBytes = sc, hdr, body
		break
	}

	if finalStatus != 200 || len(rawBytes) == 0 {
		return nil
	}
	ctypeLow := strings.ToLower(finalHdr.Get("Content-Type"))
	if strings.Contains(ctypeLow, "html") {
		return nil
	}
	outBytes := rawBytes
	if len(outBytes) > 1500000 && !req.DisableMidTruncate {
		content := string(outBytes)
		head := truncateValidUTF8Go(content, 1000000)
		tailIdx := len(content) - 65536
		for tailIdx < len(content) && !utf8.RuneStart(content[tailIdx]) {
			tailIdx++
		}
		outBytes = []byte(head + "\n" + content[tailIdx:])
	}
	cPath := ""
	if strings.TrimSpace(req.JsCacheDir) != "" {
		ext := ".js"
		cleanPath := strings.ToLower(strings.SplitN(strings.SplitN(jsURL, "?", 2)[0], "#", 2)[0])
		if strings.HasSuffix(cleanPath, ".map") {
			ext = ".map"
		}
		fName := "u_" + sha256Hex20ReconGo(jsURL) + ext
		cPath = writeCacheFileSafeReconGo(req.JsCacheDir, fName, outBytes)
	}
	item := &ReconFetchedJsItemGo{
		URL:       jsURL,
		CacheFile: cPath,
		Size:      len(outBytes),
	}
	if cPath == "" {
		item.Body = string(outBytes)
	}
	return item
}

func RunReconJsFetchBatchGo(req *ReconJsFetchBatchReqGo) (*ReconJsFetchBatchReportGo, error) {
	if req == nil || len(req.URLs) == 0 {
		return &ReconJsFetchBatchReportGo{ABI: 1000, Fetched: []ReconFetchedJsItemGo{}}, nil
	}
	conc := req.Concurrency
	if conc < 1 || conc > 24 {
		conc = 10
	}
	cli, allowLoopback, hasProxy := newReconBatchHttpClientGo(
		req.VHostIPMap, req.ProxyURL, req.InScopeHosts, req.OutOfScope, req.URLs, req.TimeoutMs, 7500,
	)
	defer cli.CloseIdleConnections()
	urls := req.URLs
	if len(urls) > 64 {
		urls = urls[:64]
	}
	slots := make([]*ReconFetchedJsItemGo, len(urls))
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	for idx := range urls {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			slots[i] = fetchSingleJsBundleReconGo(cli, req, urls[i], allowLoopback, hasProxy)
		}(idx)
	}
	wg.Wait()

	out := make([]ReconFetchedJsItemGo, 0, len(urls))
	for _, it := range slots {
		if it != nil {
			out = append(out, *it)
		}
	}
	return &ReconJsFetchBatchReportGo{ABI: 1000, Fetched: out}, nil
}

func RunReconJsFetchBatchFromFileGo(jsonPath string) (*ReconJsFetchBatchReportGo, error) {
	raw, err := readJsonFileOrStdinGo(jsonPath)
	if err != nil {
		return nil, err
	}
	var req ReconJsFetchBatchReqGo
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, err
	}
	return RunReconJsFetchBatchGo(&req)
}

func sanitizeMetaTextReconGo(raw string, maxRunes int) string {
	var b strings.Builder
	prevWS := true
	count := 0
	for _, r := range strings.TrimSpace(raw) {
		if r < 0x20 || r == '<' || r == '>' {
			continue
		}
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' {
			if !prevWS && count < maxRunes {
				b.WriteByte(' ')
				count++
				prevWS = true
			}
			continue
		}
		if count >= maxRunes {
			break
		}
		b.WriteRune(r)
		count++
		prevWS = false
	}
	return strings.TrimSpace(b.String())
}

func extractEnterpriseHeaderCookieTechGo(
	headersLow map[string]string,
	ckNamesLow map[string]bool,
	hasCookiePrefix func(...string) bool,
	noTitleBody []byte,
	addTech func(string),
) {
	for _, vp := range [][2]string{
		{"x-jenkins", "Jenkins"},
		{"x-gitea-version", "Gitea"},
		{"x-gogs-version", "Gogs"},
		{"x-influxdb-version", "InfluxDB"},
		{"x-aspnet-version", "ASP.NET"},
		{"x-aspnetmvc-version", "ASP.NET-MVC"},
		{"x-plesk-version", "Plesk"},
		{"x-sonarqube-version", "SonarQube"},
		{"x-strapi-version", "Strapi"},
		{"x-umbraco-version", "Umbraco"},
	} {
		if hv := strings.TrimSpace(headersLow[vp[0]]); hv != "" {
			if m := reReconHdrVerGo.FindStringSubmatch(hv); len(m) >= 2 && m[1] != "" {
				addTech(vp[1] + "/" + m[1])
			} else {
				addTech(vp[1])
			}
		}
	}
	if genH := sanitizeMetaTextReconGo(headersLow["x-generator"], 96); genH != "" {
		addTech(genH)
	}
	if cmsH := sanitizeMetaTextReconGo(headersLow["x-powered-cms"], 80); cmsH != "" {
		addTech(cmsH)
	}
	for _, hp := range [][2]string{
		{"x-hudson", "Jenkins"},
		{"x-drupal-cache", "Drupal"},
		{"x-drupal-dynamic-cache", "Drupal"},
		{"x-confluence-request-time", "Confluence"},
		{"x-asen", "Confluence"},
		{"x-arequestid", "Jira"},
		{"x-ausername", "Jira"},
		{"x-harbor-csrf-token", "Harbor"},
		{"x-clickhouse-summary", "ClickHouse"},
		{"x-clickhouse-query-id", "ClickHouse"},
		{"x-varnish", "Varnish"},
		{"x-kong-upstream-latency", "Kong"},
		{"x-kong-proxy-latency", "Kong"},
		{"x-envoy-upstream-service-time", "Envoy"},
		{"x-minio-deployment-id", "MinIO"},
		{"x-ghost-cache-status", "Ghost"},
		{"x-nextjs-cache", "Next.js"},
		{"x-nextjs-matched-path", "Next.js"},
		{"x-metabase-anti-csrf-token", "Metabase"},
		{"x-teamcity-node-id", "TeamCity"},
		{"x-artifactory-id", "Artifactory"},
	} {
		if strings.TrimSpace(headersLow[hp[0]]) != "" {
			addTech(hp[1])
		}
	}
	for hk := range headersLow {
		if strings.HasPrefix(hk, "x-keycloak-") {
			addTech("Keycloak")
		} else if strings.HasPrefix(hk, "x-sonar-") {
			addTech("SonarQube")
		}
	}
	for _, cp := range [][2]string{
		{"_gitlab_session", "GitLab"},
		{"keycloak_identity", "Keycloak"},
		{"keycloak_session", "Keycloak"},
		{"kc_restart", "Keycloak"},
		{"zbx_session", "Zabbix"},
		{"zbx_sessionid", "Zabbix"},
		{"pveauthcookie", "Proxmox"},
		{"roundcube_sessid", "Roundcube"},
		{"grafana_session", "Grafana"},
		{"moodlesession", "Moodle"},
		{"plesksessid", "Plesk"},
		{"svpncookie", "FortiOS"},
		{"i_like_gitea", "Gitea"},
		{"argocd.token", "ArgoCD"},
		{"metabase.session", "Metabase"},
		{"metabase.device", "Metabase"},
		{"nc_samesitecookielax", "Nextcloud"},
		{"oc_sessionpassphrase", "Nextcloud"},
		{"laravel_session", "Laravel"},
		{"phpsessid", "PHP"},
		{"jsessionid", "Java-Servlet"},
	} {
		if ckNamesLow[cp[0]] {
			addTech(cp[1])
		}
	}
	if hasCookiePrefix("bitrix_sm_") {
		addTech("1C-Bitrix")
	}
	if len(noTitleBody) == 0 {
		return
	}
	if mg := reReconMetaGen1Go.FindSubmatch(noTitleBody); len(mg) >= 2 {
		addTech(sanitizeMetaTextReconGo(html.UnescapeString(string(mg[1])), 96))
	} else if mg2 := reReconMetaGen2Go.FindSubmatch(noTitleBody); len(mg2) >= 2 {
		addTech(sanitizeMetaTextReconGo(html.UnescapeString(string(mg2[1])), 96))
	}
	ntLow := strings.ToLower(string(noTitleBody))
	if gIdx := strings.Index(ntLow, "grafanabootdata"); gIdx >= 0 {
		gEnd := gIdx + 1600
		if gEnd > len(ntLow) {
			gEnd = len(ntLow)
		}
		if gb := reReconJsonVerGo.FindSubmatch([]byte(ntLow[gIdx:gEnd])); len(gb) >= 2 {
			addTech("Grafana/" + string(gb[1]))
		}
	}
	if gl := reReconGitlabGonGo.FindSubmatch(noTitleBody); len(gl) >= 2 {
		addTech("GitLab/" + string(gl[1]))
	} else if wIdx := strings.Index(ntLow, "window.gon"); wIdx >= 0 {
		wEnd := wIdx + 600
		if wEnd > len(ntLow) {
			wEnd = len(ntLow)
		}
		if gv := reReconJsonVerGo.FindSubmatch([]byte(ntLow[wIdx:wEnd])); len(gv) >= 2 {
			addTech("GitLab/" + string(gv[1]))
		}
	}
	if aj := reReconAjsVerGo.FindSubmatch(noTitleBody); len(aj) >= 2 {
		if strings.Contains(ntLow, "jira") {
			addTech("Jira/" + string(aj[1]))
		} else {
			addTech("Confluence/" + string(aj[1]))
		}
	}
	if strings.Contains(ntLow, "jenkins") || strings.Contains(ntLow, "hudson") {
		if jk := reReconJenkinsDomGo.FindSubmatch(noTitleBody); len(jk) >= 3 {
			jv := string(jk[1])
			if jv == "" {
				jv = string(jk[2])
			}
			if jv != "" {
				addTech("Jenkins/" + jv)
			}
		}
	}
}
