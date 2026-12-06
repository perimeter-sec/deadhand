// SPECTRE Native Go Clustered Web-Posture, CMS & AI/LLM Batch Engine (ABI=1000)
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type WebPostureTargetGo struct {
	URL         string   `json:"url"`
	ApexDomain  string   `json:"apex_domain,omitempty"`
	TechStack   string   `json:"tech_stack,omitempty"`
	Server      string   `json:"server,omitempty"`
	Title       string   `json:"title,omitempty"`
	StatusCode  int      `json:"status_code,omitempty"`
	SkipCms     bool     `json:"skip_cms,omitempty"`
	SkipAiLlm   bool     `json:"skip_ai_llm,omitempty"`
	SkipArchive bool     `json:"skip_archive,omitempty"`
	Endpoints   []string `json:"endpoints,omitempty"`
}

type WebPostureDomainGo struct {
	Domain string `json:"domain"`
	IP     string `json:"ip,omitempty"`
	CNAME  string `json:"cname,omitempty"`
}

type WebPostureBatchReqGo struct {
	Targets           []WebPostureTargetGo `json:"targets"`
	Checks            []string             `json:"checks"`
	ExistingConfirmed []string             `json:"existing_confirmed,omitempty"`
	Domains           []WebPostureDomainGo `json:"domains,omitempty"`
	InScopeHosts      []string             `json:"in_scope_hosts,omitempty"`
	OutOfScope        []string             `json:"out_of_scope,omitempty"`
	VHostIPMap        map[string]string    `json:"vhost_ip_map,omitempty"`
	AuthHeaders       map[string]string    `json:"auth_headers,omitempty"`
	ProxyURL          string               `json:"proxy_url,omitempty"`
	JsCacheDir        string               `json:"js_cache_dir,omitempty"`
	Concurrency       int                  `json:"concurrency,omitempty"`
	TimeoutMs         int                  `json:"timeout_ms,omitempty"`
}

type WebPostureFindingGo struct {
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
	Description string  `json:"description"`
	Remediation string  `json:"remediation"`
	QoD         int     `json:"qod"`
}

type WebPostureTaskLogGo struct {
	Agent   string `json:"agent"`
	Tool    string `json:"tool"`
	Status  string `json:"status"`
	Command string `json:"command"`
	Summary string `json:"summary"`
}

type WebPostureHostDataGo struct {
	URL                string            `json:"url"`
	RootStatus         int               `json:"root_status,omitempty"`
	RootHeaders        map[string]string `json:"root_headers,omitempty"`
	TechAdditions      []string          `json:"tech_additions,omitempty"`
	OIDCConfigs        map[string]string `json:"oidc_configs,omitempty"`
	OpenAPISpecs       map[string]string `json:"openapi_specs,omitempty"`
	GraphQLSuggestions []string          `json:"graphql_suggestions,omitempty"`
	GraphQLPaths       []string          `json:"graphql_paths,omitempty"`
	PreflightHeaders   []string          `json:"preflight_headers,omitempty"`
	PreflightMethods   []string          `json:"preflight_methods,omitempty"`
	SpfLookups         int               `json:"spf_lookups,omitempty"`
	SpfIssues          []string          `json:"spf_issues,omitempty"`
	ChecksCompleted    []string          `json:"checks_completed,omitempty"`
}

type WebPostureBatchReportGo struct {
	ABI            int                             `json:"abi"`
	HostsEvaluated int                             `json:"hosts_evaluated"`
	RequestsSent   int                             `json:"requests_sent"`
	Findings       []WebPostureFindingGo           `json:"findings"`
	TaskLogs       []WebPostureTaskLogGo           `json:"task_logs,omitempty"`
	HostResults    map[string]WebPostureHostDataGo `json:"host_results,omitempty"`
}

type postureCalProfileGo struct {
	status int
	length int
	sig16  string
	skel   uint64
	jitter int
}

type webPostureBatchEngine struct {
	req             *WebPostureBatchReqGo
	authClient      *http.Client
	unauthClient    *http.Client
	timeout         time.Duration
	proxyURL        string
	hasProxy        bool
	allowLoopback   bool
	allowPrivate    bool
	inScopeOrigins  map[string]bool
	existingConf    map[string]bool
	requestsSent    atomic.Int64
	mu              sync.Mutex
	emittedKeys     map[string]bool
	findings        []WebPostureFindingGo
	taskLogs        []WebPostureTaskLogGo
	hostResults     map[string]WebPostureHostDataGo
}

type postureRoundTripperGo struct {
	base           http.RoundTripper
	userAgent      string
	attachAuth     bool
	authHeaders    map[string]string
	proxyURL       string
	inScopeOrigins map[string]bool
	inScopeHosts   []string
	outOfScope     []string
	allowLoopback  bool
	allowPrivate   bool
}

func isLoopbackHostOrIPGo(h string) bool {
	cl := normalizeHostTokenGo(h)
	if cl == "" {
		return false
	}
	if cl == "localhost" || strings.HasSuffix(cl, ".localhost") {
		return true
	}
	if ip := parseNormalizedIPGo(cl); ip != nil {
		return ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast()
	}
	return false
}

func resolveProxyHostPortGo(rawProxy string) string {
	px := strings.TrimSpace(rawProxy)
	if px == "" {
		return ""
	}
	pu, err := url.Parse(px)
	if err != nil || pu == nil || pu.Host == "" {
		return ""
	}
	sch := strings.ToLower(strings.TrimSpace(pu.Scheme))
	switch sch {
	case "http":
		return ensureHostPortGo(pu.Host, "80")
	case "https":
		return ensureHostPortGo(pu.Host, "443")
	case "socks5", "socks5h":
		return ensureHostPortGo(pu.Host, "1080")
	default:
		return ""
	}
}

func buildScopedSafeDialContextGo(
	dialer *net.Dialer,
	rawProxy string,
	inScope []string,
	outScope []string,
	explicitTargetURLs []string,
	vhostRaw map[string]string,
) (func(ctx context.Context, network, addr string) (net.Conn, error), string, bool, bool, bool) {
	px := strings.TrimSpace(rawProxy)
	if px == "" {
		px = strings.TrimSpace(socketProxyUrlGo)
	}
	hasProxy := px != ""
	proxyHostPort := resolveProxyHostPortGo(px)

	vh := make(map[string]string, len(vhostRaw))
	for k, v := range vhostRaw {
		kl := normalizeHostTokenGo(k)
		vl := normalizeHostTokenGo(v)
		if kl != "" && vl != "" {
			vh[kl] = vl
		}
	}

	explicitHosts := make(map[string]bool, len(explicitTargetURLs))
	allowLoopback := false
	allowPrivate := false
	for _, rawU := range explicitTargetURLs {
		pu, err := url.Parse(strings.TrimSpace(rawU))
		if err != nil || pu == nil {
			continue
		}
		rawH := strings.Trim(strings.TrimSpace(pu.Hostname()), "[]")
		if rawH == "" || strings.HasSuffix(rawH, ".") {
			continue
		}
		nh := normalizeHostTokenGo(rawH)
		if nh != "" {
			explicitHosts[nh] = true
		}
		if len(inScope) == 0 {
			if isLoopbackHostOrIPGo(nh) {
				allowLoopback = true
			}
			if isPrivateRFC1918OrULAGo(nh) || isInternalCorpOrLabHostGo(nh) {
				allowPrivate = true
			}
		}
	}
	if len(inScope) > 0 {
		allowLoopback = isLoopbackExplicitlyAllowedReconGo(inScope)
		allowPrivate = isPrivateExplicitlyAllowedReconGo(inScope)
	}

	dialFn := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if hasProxy {
			if proxyHostPort == "" || !sameCanonicalHostPortGo(addr, proxyHostPort) {
				return nil, errors.New("proxy dial mismatch blocked (fail-closed)")
			}
			return dialer.DialContext(ctx, network, addr)
		}
		h, p, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, errors.New("invalid dial target host:port")
		}
		rawH := strings.Trim(strings.TrimSpace(h), "[]")
		hl := normalizeHostTokenGo(rawH)
		if hl == "" {
			return nil, errors.New("empty dial host")
		}
		if isCloudMetadataAddrGo(hl) {
			return nil, errors.New("cloud metadata address blocked")
		}
		if strings.HasSuffix(rawH, ".") &&
			(isLoopbackHostOrIPGo(hl) || isPrivateRFC1918OrULAGo(hl) || strings.HasSuffix(hl, ".internal")) {
			return nil, errors.New("trailing-dot internal or loopback host blocked")
		}
		if len(outScope) > 0 || len(inScope) > 0 {
			if !isHostInScopeReconGo(hl, inScope, outScope) {
				return nil, errors.New("dial host out of scope")
			}
		}
		if ip, ok := vh[hl]; ok && ip != "" {
			if isCloudMetadataAddrGo(ip) {
				return nil, errors.New("cloud metadata vhost ip blocked")
			}
			parsedVhIP := parseNormalizedIPGo(ip)
			for _, oos := range outScope {
				if matchScopeRuleReconGo(ip, parsedVhIP, oos) {
					return nil, errors.New("out-of-scope vhost ip blocked")
				}
			}
			if len(inScope) == 0 && len(explicitHosts) > 0 && !explicitHosts[hl] {
				if (!allowLoopback && isLoopbackHostOrIPGo(ip)) || (!allowPrivate && isPrivateRFC1918OrULAGo(ip)) {
					return nil, errors.New("unscoped vhost private/loopback ip blocked")
				}
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ip, p))
		}
		if !allowLoopback && isLoopbackHostOrIPGo(hl) {
			return nil, errors.New("loopback address blocked")
		}
		if !allowPrivate && isPrivateRFC1918OrULAGo(hl) {
			return nil, errors.New("private rfc1918 address blocked")
		}
		if parseNormalizedIPGo(hl) == nil {
			ips, rErr := net.DefaultResolver.LookupIPAddr(ctx, hl)
			if rErr != nil || len(ips) == 0 {
				return nil, errors.New("dns resolution failed")
			}
			safeIP := ""
			safeIPv4 := ""
			for _, ipa := range ips {
				ipS := ipa.IP.String()
				if isCloudMetadataAddrGo(ipS) {
					return nil, errors.New("dns rebinding to cloud metadata blocked")
				}
				if !allowLoopback && isLoopbackHostOrIPGo(ipS) {
					return nil, errors.New("dns rebinding to loopback blocked")
				}
				if !allowPrivate && isPrivateRFC1918OrULAGo(ipS) {
					return nil, errors.New("dns rebinding to private ip blocked")
				}
				normResolved := parseNormalizedIPGo(ipS)
				if normResolved == nil {
					normResolved = ipa.IP
				}
				for _, oos := range outScope {
					if matchScopeRuleReconGo(ipS, normResolved, oos) || matchScopeRuleWebBfsGo(ipS, normResolved, oos) {
						return nil, errors.New("dns resolution matched out-of-scope ip")
					}
				}
				if v4 := ipa.IP.To4(); v4 != nil {
					if safeIPv4 == "" {
						safeIPv4 = v4.String()
					}
				} else if safeIP == "" {
					safeIP = ipS
				}
			}
			if safeIPv4 != "" {
				safeIP = safeIPv4
			}
			if safeIP != "" {
				return dialer.DialContext(ctx, network, net.JoinHostPort(safeIP, p))
			}
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(hl, p))
	}
	return dialFn, px, hasProxy, allowLoopback, allowPrivate
}

func buildExplicitOriginSetGo(rawURLs []string) map[string]bool {
	out := make(map[string]bool, len(rawURLs))
	for _, rawU := range rawURLs {
		s := strings.TrimSpace(rawU)
		if s == "" {
			continue
		}
		pu, err := url.Parse(s)
		if err != nil || pu == nil || pu.Host == "" {
			cleaned := reAuthzBraceParamGo.ReplaceAllString(s, "1")
			pu, err = url.Parse(cleaned)
			if err != nil || pu == nil || pu.Host == "" {
				continue
			}
		}
		rawH := strings.Trim(strings.TrimSpace(pu.Hostname()), "[]")
		nh := normalizeHostTokenGo(rawH)
		if nh == "" || isCloudMetadataAddrGo(nh) {
			continue
		}
		if strings.HasSuffix(rawH, ".") &&
			(isLoopbackHostOrIPGo(nh) || isPrivateRFC1918OrULAGo(nh) || strings.HasSuffix(nh, ".internal")) {
			continue
		}
		if ok := canonicalOriginKeyGo(pu); ok != "" {
			out[ok] = true
		}
		schLow := strings.ToLower(strings.TrimSpace(pu.Scheme))
		if schLow == "ws" || schLow == "wss" {
			cp := *pu
			if schLow == "ws" {
				cp.Scheme = "http"
			} else {
				cp.Scheme = "https"
			}
			if okHttp := canonicalOriginKeyGo(&cp); okHttp != "" {
				out[okHttp] = true
			}
		}
	}
	return out
}

func isURLAllowedByRunnerScopeGo(
	u *url.URL,
	inScope []string,
	outScope []string,
	explicitOrigins map[string]bool,
	allowLoopback bool,
	allowPrivate bool,
) bool {
	if u == nil || u.Hostname() == "" {
		return false
	}
	schLow := strings.ToLower(strings.TrimSpace(u.Scheme))
	if schLow != "http" && schLow != "https" && schLow != "ws" && schLow != "wss" {
		return false
	}
	rawHost := strings.Trim(strings.TrimSpace(u.Hostname()), "[]")
	hostClean := normalizeHostTokenGo(rawHost)
	if hostClean == "" {
		return false
	}
	if isCloudMetadataAddrGo(hostClean) {
		return false
	}
	if strings.HasSuffix(rawHost, ".") &&
		(isLoopbackHostOrIPGo(hostClean) || isPrivateRFC1918OrULAGo(hostClean) || strings.HasSuffix(hostClean, ".internal")) {
		return false
	}
	parsedIP := parseNormalizedIPGo(hostClean)
	for _, outR := range outScope {
		if matchScopeRuleReconGo(hostClean, parsedIP, outR) || matchScopeRuleWebBfsGo(hostClean, parsedIP, outR) {
			return false
		}
	}
	if !allowLoopback && isLoopbackHostOrIPGo(hostClean) {
		return false
	}
	if !allowPrivate && isPrivateRFC1918OrULAGo(hostClean) {
		return false
	}
	origKey := canonicalOriginKeyGo(u)
	if schLow == "ws" || schLow == "wss" {
		cp := *u
		if schLow == "ws" {
			cp.Scheme = "http"
		} else {
			cp.Scheme = "https"
		}
		origKey = canonicalOriginKeyGo(&cp)
	}
	if strings.HasSuffix(hostClean, ".internal") && !explicitOrigins[origKey] {
		return false
	}
	if len(inScope) == 0 {
		return origKey != "" && explicitOrigins[origKey]
	}
	for _, inR := range inScope {
		if matchScopeRuleReconGo(hostClean, parsedIP, inR) || matchScopeRuleWebBfsGo(hostClean, parsedIP, inR) {
			return true
		}
	}
	return false
}

func (rt *postureRoundTripperGo) RoundTrip(r *http.Request) (*http.Response, error) {
	if r == nil || r.URL == nil {
		return nil, errors.New("nil request")
	}
	rawHost := strings.Trim(strings.TrimSpace(r.URL.Hostname()), "[]")
	host := normalizeHostTokenGo(rawHost)
	if host == "" {
		return nil, errors.New("empty request host")
	}
	if isCloudMetadataAddrGo(host) {
		return nil, errors.New("cloud metadata blocked")
	}
	if strings.HasSuffix(rawHost, ".") &&
		(isLoopbackHostOrIPGo(host) || isPrivateRFC1918OrULAGo(host) || strings.HasSuffix(host, ".internal")) {
		return nil, errors.New("trailing-dot internal or loopback target blocked")
	}
	origKey := canonicalOriginKeyGo(r.URL)
	if len(rt.outOfScope) > 0 || len(rt.inScopeHosts) > 0 {
		if !isURLInScopeReconGo(r.URL.String(), rt.inScopeHosts, rt.outOfScope) {
			return nil, errors.New("target url out of scope")
		}
	} else if !rt.inScopeOrigins[origKey] {
		return nil, errors.New("target origin not in batch scope")
	}
	if strings.HasSuffix(host, ".internal") && !rt.inScopeOrigins[origKey] {
		return nil, errors.New("internal host blocked")
	}
	if !rt.allowLoopback && isLoopbackHostOrIPGo(host) {
		if _, ok := rt.inScopeOrigins[origKey]; !ok || len(rt.inScopeHosts) == 0 {
			return nil, errors.New("loopback target not in scope")
		}
	}
	if !rt.allowPrivate && isPrivateRFC1918OrULAGo(host) {
		return nil, errors.New("private rfc1918 target not in scope")
	}
	clone := r.Clone(r.Context())
	if clone.Header.Get("User-Agent") == "" {
		clone.Header.Set("User-Agent", rt.userAgent)
	}
	cloneOrig := canonicalOriginKeyGo(clone.URL)
	if rt.attachAuth && rt.inScopeOrigins[cloneOrig] {
		for k, v := range rt.authHeaders {
			if k != "" && v != "" && clone.Header.Get(k) == "" {
				clone.Header.Set(k, v)
			}
		}
	} else {
		clone.Header.Del("Authorization")
		clone.Header.Del("Proxy-Authorization")
		clone.Header.Del("Cookie")
		clone.Header.Del("X-Api-Key")
	}
	return rt.base.RoundTrip(clone)
}

func newWebPostureBatchEngineGo(req *WebPostureBatchReqGo) *webPostureBatchEngine {
	tMs := req.TimeoutMs
	if tMs < 300 || tMs > 12000 {
		tMs = 2800
	}
	tDur := time.Duration(tMs) * time.Millisecond

	inScopeOrigins := make(map[string]bool)
	var targetURLs []string
	for _, tgt := range req.Targets {
		uTrim := strings.TrimSpace(tgt.URL)
		if pu, err := url.Parse(uTrim); err == nil && pu != nil && pu.Host != "" {
			rawH := strings.Trim(strings.TrimSpace(pu.Hostname()), "[]")
			nh := normalizeHostTokenGo(rawH)
			if strings.HasSuffix(rawH, ".") &&
				(isLoopbackHostOrIPGo(nh) || isPrivateRFC1918OrULAGo(nh) || strings.HasSuffix(nh, ".internal")) {
				continue
			}
			if isCloudMetadataAddrGo(nh) {
				continue
			}
			if (len(req.InScopeHosts) > 0 || len(req.OutOfScope) > 0) &&
				!isURLInScopeReconGo(uTrim, req.InScopeHosts, req.OutOfScope) {
				continue
			}
			targetURLs = append(targetURLs, uTrim)
			origK := canonicalOriginKeyGo(pu)
			if origK != "" {
				inScopeOrigins[origK] = true
			}
		}
	}

	dialer := &net.Dialer{Timeout: tDur, KeepAlive: 6 * time.Second}
	dialFn, rawPx, hasProxy, allowLoopback, allowPrivate := buildScopedSafeDialContextGo(
		dialer, req.ProxyURL, req.InScopeHosts, req.OutOfScope, targetURLs, req.VHostIPMap,
	)
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     6 * time.Second,
		ForceAttemptHTTP2:   true,
		DialContext:         dialFn,
	}
	configureTransportProxyFailClosedGo(tr, rawPx)
	noRedir := func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	authCli := &http.Client{
		Timeout:       tDur,
		CheckRedirect: noRedir,
		Transport: &postureRoundTripperGo{
			base:           tr,
			userAgent:      "Mozilla/5.0 SPECTRE-Posture/10.1",
			attachAuth:     true,
			authHeaders:    req.AuthHeaders,
			proxyURL:       rawPx,
			inScopeOrigins: inScopeOrigins,
			inScopeHosts:   req.InScopeHosts,
			outOfScope:     req.OutOfScope,
			allowLoopback:  allowLoopback,
			allowPrivate:   allowPrivate,
		},
	}
	unauthCli := &http.Client{
		Timeout:       tDur,
		CheckRedirect: noRedir,
		Transport: &postureRoundTripperGo{
			base:           tr,
			userAgent:      "SPECTRE-Audit/10.1",
			attachAuth:     false,
			proxyURL:       rawPx,
			inScopeOrigins: inScopeOrigins,
			inScopeHosts:   req.InScopeHosts,
			outOfScope:     req.OutOfScope,
			allowLoopback:  allowLoopback,
			allowPrivate:   allowPrivate,
		},
	}
	exConf := make(map[string]bool, len(req.ExistingConfirmed))
	for _, ex := range req.ExistingConfirmed {
		cl := strings.TrimRight(strings.ToLower(strings.SplitN(strings.TrimSpace(ex), "?", 2)[0]), "/")
		if cl != "" {
			exConf[cl] = true
		}
	}
	return &webPostureBatchEngine{
		req:            req,
		authClient:     authCli,
		unauthClient:   unauthCli,
		timeout:        tDur,
		proxyURL:       rawPx,
		hasProxy:       hasProxy,
		allowLoopback:  allowLoopback,
		allowPrivate:   allowPrivate,
		inScopeOrigins: inScopeOrigins,
		existingConf:   exConf,
		emittedKeys:    make(map[string]bool),
		hostResults:    make(map[string]WebPostureHostDataGo),
	}
}

func postureBodySig16Go(body string) string {
	sample := body
	if len(sample) > 4096 {
		sample = sample[:4096]
	}
	sum := sha256.Sum256([]byte(sample))
	return hex.EncodeToString(sum[:8])
}

func isPostureSoft200Go(status int, body string, cal postureCalProfileGo) bool {
	if status != 200 {
		return true
	}
	if cal.status == 200 {
		if postureBodySig16Go(body) == cal.sig16 {
			return true
		}
		sample := body
		if len(sample) > 16384 {
			sample = sample[:16384]
		}
		tol := 512
		if cal.jitter*4 > tol {
			tol = cal.jitter * 4
		}
		if pct35 := int(float64(cal.length) * 0.35); pct35 > tol {
			tol = pct35
		}
		if cal.skel != 0 && structuralHashWebBfsGo([]byte(sample)) == cal.skel && absIntGo(len(body)-cal.length) < tol {
			return true
		}
	}
	return false
}

func (e *webPostureBatchEngine) fetchGo(
	useAuth bool,
	method string,
	fullURL string,
	hdrs map[string]string,
	reqBody []byte,
	maxBytes int64,
) (int, http.Header, []byte) {
	if maxBytes <= 0 {
		maxBytes = 65536
	}
	var rdr io.Reader
	if len(reqBody) > 0 {
		rdr = bytes.NewReader(reqBody)
	}
	httpReq, err := http.NewRequest(method, fullURL, rdr)
	if err != nil {
		return 0, nil, nil
	}
	for hk, hv := range hdrs {
		if hk != "" {
			httpReq.Header.Set(hk, hv)
		}
	}
	e.requestsSent.Add(1)
	cli := e.unauthClient
	if useAuth {
		cli = e.authClient
	}
	resp, derr := cli.Do(httpReq)
	if derr != nil {
		return 0, nil, nil
	}
	defer resp.Body.Close()
	buf, _ := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
	return resp.StatusCode, resp.Header, buf
}

func (e *webPostureBatchEngine) calibrateDualPathGo(baseURL, p1, p2 string) (postureCalProfileGo, bool) {
	st1, _, b1 := e.fetchGo(false, "GET", baseURL+p1, nil, nil, 16384)
	if st1 == 0 {
		return postureCalProfileGo{status: -1}, false
	}
	_, _, b2 := e.fetchGo(false, "GET", baseURL+p2, nil, nil, 16384)
	s1 := string(b1)
	sample := b1
	if len(sample) > 16384 {
		sample = sample[:16384]
	}
	return postureCalProfileGo{
		status: st1,
		length: len(s1),
		sig16:  postureBodySig16Go(s1),
		skel:   structuralHashWebBfsGo(sample),
		jitter: absIntGo(len(s1) - len(b2)),
	}, true
}

func (e *webPostureBatchEngine) addFindingGo(f WebPostureFindingGo) bool {
	dedupK := f.Agent + "|" + f.Title + "|" + f.Asset
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.emittedKeys[dedupK] {
		return false
	}
	e.emittedKeys[dedupK] = true
	e.findings = append(e.findings, f)
	return true
}

func (e *webPostureBatchEngine) addTaskLogGo(lg WebPostureTaskLogGo) {
	e.mu.Lock()
	e.taskLogs = append(e.taskLogs, lg)
	e.mu.Unlock()
}

func (e *webPostureBatchEngine) cacheBodyToDiskGo(rawURL string, body []byte) {
	dir := strings.TrimSpace(e.req.JsCacheDir)
	if dir == "" || len(body) == 0 || len(body) > 400000 {
		return
	}
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() || (fi.Mode()&os.ModeSymlink) != 0 {
		return
	}
	sum := sha256.Sum256([]byte(rawURL))
	h20 := hex.EncodeToString(sum[:])[:20]
	ext := ".cache"
	cleanP := strings.ToLower(strings.SplitN(strings.SplitN(rawURL, "?", 2)[0], "#", 2)[0])
	if strings.HasSuffix(cleanP, ".js") || strings.HasSuffix(cleanP, ".mjs") {
		ext = ".js"
	}
	outFile := filepath.Join(dir, "u_"+h20+ext)
	if lfi, lerr := os.Lstat(outFile); lerr == nil && (lfi.Mode()&os.ModeSymlink) != 0 {
		return
	}
	_ = os.WriteFile(outFile, body, 0o600)
}

func RunWebPostureBatchGo(req *WebPostureBatchReqGo) (*WebPostureBatchReportGo, error) {
	if req == nil || (len(req.Targets) == 0 && len(req.Domains) == 0) {
		return &WebPostureBatchReportGo{ABI: 1000, Findings: []WebPostureFindingGo{}}, nil
	}
	checkSet := make(map[string]bool, len(req.Checks))
	for _, ch := range req.Checks {
		checkSet[strings.ToLower(strings.TrimSpace(ch))] = true
	}
	eng := newWebPostureBatchEngineGo(req)
	workers := req.Concurrency
	if workers <= 0 || workers > 16 {
		workers = 10
	}

	var wg sync.WaitGroup
	sem := make(chan struct{}, workers)
	apexByURL := make(map[string]string, len(req.Targets))
	uniqueApex := make([]string, 0, 4)
	seenApex := make(map[string]bool)
	for _, target := range req.Targets {
		baseURL := strings.TrimRight(strings.TrimSpace(target.URL), "/")
		if baseURL == "" {
			continue
		}
		ap := normalizeHostTokenGo(target.ApexDomain)
		if ap != "" {
			apexByURL[baseURL] = ap
			if !seenApex[ap] {
				seenApex[ap] = true
				uniqueApex = append(uniqueApex, ap)
			}
		}
		wg.Add(1)
		go func(tgt WebPostureTargetGo, bURL string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			hd := WebPostureHostDataGo{
				URL:          bURL,
				RootHeaders:  make(map[string]string),
				OIDCConfigs:  make(map[string]string),
				OpenAPISpecs: make(map[string]string),
			}
			if checkSet["cms"] && !tgt.SkipCms {
				eng.runCmsChecksForTargetGo(tgt, bURL, &hd)
				hd.ChecksCompleted = append(hd.ChecksCompleted, "cms")
			}
			if checkSet["ai_llm"] && !tgt.SkipAiLlm {
				eng.runAiLlmChecksForTargetGo(tgt, bURL)
				hd.ChecksCompleted = append(hd.ChecksCompleted, "ai_llm")
			}
			if checkSet["cors"] && !checkSet["web_suite"] {
				eng.runCorsChecksForTargetGo(bURL, &hd)
				hd.ChecksCompleted = append(hd.ChecksCompleted, "cors")
			}
			if checkSet["cache"] && !checkSet["web_suite"] {
				eng.auditUnkeyedCacheDiscrepancyGo(bURL)
				hd.ChecksCompleted = append(hd.ChecksCompleted, "cache")
			}
			if checkSet["web_suite"] {
				eng.runWebSuiteChecksForTargetGo(tgt, bURL, &hd)
				hd.ChecksCompleted = append(hd.ChecksCompleted, "web_suite")
				if checkSet["cors"] {
					hd.ChecksCompleted = append(hd.ChecksCompleted, "cors")
				}
			}
			eng.mu.Lock()
			eng.hostResults[bURL] = hd
			eng.mu.Unlock()
		}(target, baseURL)
	}
	wg.Wait()

	if (checkSet["web_suite"] || checkSet["dns_caa"]) && !eng.hasProxy && eng.proxyURL == "" {
		type spfStatGo struct {
			lookups int
			issues  []string
		}
		spfByApex := make(map[string]spfStatGo, len(uniqueApex))
		for _, ap := range uniqueApex {
			var tmpHd WebPostureHostDataGo
			eng.runApexDnsSuiteGo(ap, &tmpHd)
			spfByApex[ap] = spfStatGo{lookups: tmpHd.SpfLookups, issues: tmpHd.SpfIssues}
		}
		for bURL, ap := range apexByURL {
			if st, ok := spfByApex[ap]; ok {
				if hdCur, exists := eng.hostResults[bURL]; exists {
					hdCur.SpfLookups = st.lookups
					if len(st.issues) > 0 {
						cpIss := make([]string, len(st.issues))
						copy(cpIss, st.issues)
						hdCur.SpfIssues = cpIss
					}
					eng.hostResults[bURL] = hdCur
				}
			}
		}
	}

	if eng.findings == nil {
		eng.findings = []WebPostureFindingGo{}
	}
	return &WebPostureBatchReportGo{
		ABI:            1000,
		HostsEvaluated: len(req.Targets),
		RequestsSent:   int(eng.requestsSent.Load()),
		Findings:       eng.findings,
		TaskLogs:       eng.taskLogs,
		HostResults:    eng.hostResults,
	}, nil
}

func RunWebPostureBatchFromFileGo(inputPath string) (*WebPostureBatchReportGo, error) {
	raw, err := readJsonFileOrStdinGo(inputPath)
	if err != nil {
		return nil, err
	}
	var req WebPostureBatchReqGo
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, err
	}
	return RunWebPostureBatchGo(&req)
}
