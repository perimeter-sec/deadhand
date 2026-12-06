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
	URL        string   `json:"url"`
	ApexDomain string   `json:"apex_domain,omitempty"`
	TechStack  string   `json:"tech_stack,omitempty"`
	Server     string   `json:"server,omitempty"`
	Title      string   `json:"title,omitempty"`
	StatusCode int      `json:"status_code,omitempty"`
	SkipCms    bool     `json:"skip_cms,omitempty"`
	SkipAiLlm  bool     `json:"skip_ai_llm,omitempty"`
	Endpoints  []string `json:"endpoints,omitempty"`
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
	hasProxy        bool
	allowLoopback   bool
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
	inScopeOrigins map[string]bool
	allowLoopback  bool
}

func isLoopbackHostOrIPGo(h string) bool {
	cl := strings.ToLower(strings.Trim(strings.TrimSpace(h), "[]"))
	if cl == "localhost" || strings.HasSuffix(cl, ".localhost") {
		return true
	}
	if ip := net.ParseIP(cl); ip != nil {
		return ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast()
	}
	return false
}

func (rt *postureRoundTripperGo) RoundTrip(r *http.Request) (*http.Response, error) {
	if r == nil || r.URL == nil {
		return nil, errors.New("nil request")
	}
	host := strings.ToLower(strings.Trim(r.URL.Hostname(), "[]"))
	if isCloudMetadataAddrGo(host) || strings.HasSuffix(host, ".internal") {
		if !rt.inScopeOrigins[strings.ToLower(r.URL.Scheme+"://"+r.URL.Host)] {
			return nil, errors.New("metadata or internal host blocked")
		}
		if isCloudMetadataAddrGo(host) {
			return nil, errors.New("cloud metadata blocked")
		}
	}
	if !rt.allowLoopback && isLoopbackHostOrIPGo(host) {
		return nil, errors.New("loopback target not in scope")
	}
	clone := r.Clone(r.Context())
	if clone.Header.Get("User-Agent") == "" {
		clone.Header.Set("User-Agent", rt.userAgent)
	}
	origKey := strings.ToLower(clone.URL.Scheme + "://" + clone.URL.Host)
	if rt.attachAuth && rt.inScopeOrigins[origKey] {
		for k, v := range rt.authHeaders {
			if k != "" && v != "" && clone.Header.Get(k) == "" {
				clone.Header.Set(k, v)
			}
		}
	} else if !rt.attachAuth {
		clone.Header.Del("Authorization")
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
	rawPx := strings.TrimSpace(req.ProxyURL)
	if rawPx == "" {
		rawPx = strings.TrimSpace(socketProxyUrlGo)
	}
	hasProxy := rawPx != ""
	var proxyHostPort string
	if hasProxy {
		if pu, err := url.Parse(rawPx); err == nil && pu != nil && pu.Host != "" {
			defP := "1080"
			switch strings.ToLower(pu.Scheme) {
			case "http":
				defP = "80"
			case "https":
				defP = "443"
			}
			proxyHostPort = strings.ToLower(ensureHostPortGo(pu.Host, defP))
		}
	}

	inScopeOrigins := make(map[string]bool)
	allowLoopback := false
	for _, tgt := range req.Targets {
		if pu, err := url.Parse(strings.TrimSpace(tgt.URL)); err == nil && pu.Host != "" {
			inScopeOrigins[strings.ToLower(pu.Scheme+"://"+pu.Host)] = true
			if isLoopbackHostOrIPGo(pu.Hostname()) {
				allowLoopback = true
			}
		}
	}
	for _, scH := range req.InScopeHosts {
		if isLoopbackHostOrIPGo(scH) {
			allowLoopback = true
		}
	}

	vh := make(map[string]string, len(req.VHostIPMap))
	for k, v := range req.VHostIPMap {
		kl := strings.ToLower(strings.Trim(strings.TrimSpace(k), "[]"))
		vl := strings.Trim(strings.TrimSpace(v), "[]")
		if kl != "" && vl != "" {
			vh[kl] = vl
		}
	}

	dialer := &net.Dialer{Timeout: tDur, KeepAlive: 6 * time.Second}
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     6 * time.Second,
		ForceAttemptHTTP2:   true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if hasProxy && proxyHostPort != "" && strings.EqualFold(addr, proxyHostPort) {
				return dialer.DialContext(ctx, network, addr)
			}
			h, p, err := net.SplitHostPort(addr)
			if err == nil {
				if isCloudMetadataAddrGo(h) {
					return nil, errors.New("cloud metadata address blocked")
				}
				hl := strings.ToLower(strings.Trim(h, "[]"))
				if !allowLoopback && isLoopbackHostOrIPGo(hl) {
					return nil, errors.New("loopback address blocked")
				}
				if ip, ok := vh[hl]; ok {
					if isCloudMetadataAddrGo(ip) || (!allowLoopback && isLoopbackHostOrIPGo(ip)) {
						return nil, errors.New("unsafe vhost ip blocked")
					}
					addr = net.JoinHostPort(ip, p)
				} else if !hasProxy && net.ParseIP(hl) == nil {
					if ips, rErr := net.DefaultResolver.LookupIPAddr(ctx, hl); rErr == nil {
						for _, ipa := range ips {
							ipS := ipa.IP.String()
							if isCloudMetadataAddrGo(ipS) || (!allowLoopback && isLoopbackHostOrIPGo(ipS)) {
								return nil, errors.New("dns rebinding to unsafe address blocked")
							}
						}
					}
				}
			}
			return dialer.DialContext(ctx, network, addr)
		},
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
			inScopeOrigins: inScopeOrigins,
			allowLoopback:  allowLoopback,
		},
	}
	unauthCli := &http.Client{
		Timeout:       tDur,
		CheckRedirect: noRedir,
		Transport: &postureRoundTripperGo{
			base:           tr,
			userAgent:      "SPECTRE-Audit/10.1",
			attachAuth:     false,
			inScopeOrigins: inScopeOrigins,
			allowLoopback:  allowLoopback,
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
		hasProxy:       hasProxy,
		allowLoopback:  allowLoopback,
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

	var apexDnsOnce sync.Once
	var wg sync.WaitGroup
	sem := make(chan struct{}, workers)
	for _, target := range req.Targets {
		baseURL := strings.TrimRight(strings.TrimSpace(target.URL), "/")
		if baseURL == "" {
			continue
		}
		wg.Add(1)
		go func(tgt WebPostureTargetGo, bURL string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			hd := WebPostureHostDataGo{
				URL:         bURL,
				RootHeaders: make(map[string]string),
				OIDCConfigs: make(map[string]string),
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
			if checkSet["cors"] {
				eng.runCorsChecksForTargetGo(bURL, &hd)
				hd.ChecksCompleted = append(hd.ChecksCompleted, "cors")
			}
			if checkSet["web_suite"] {
				eng.runWebSuiteChecksForTargetGo(tgt, bURL, &hd)
				hd.ChecksCompleted = append(hd.ChecksCompleted, "web_suite")
				if !eng.hasProxy && strings.TrimSpace(tgt.ApexDomain) != "" {
					apexDnsOnce.Do(func() {
						eng.runApexDnsSuiteGo(strings.TrimSpace(tgt.ApexDomain), &hd)
					})
				}
			}
			eng.mu.Lock()
			eng.hostResults[bURL] = hd
			eng.mu.Unlock()
		}(target, baseURL)
	}
	wg.Wait()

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
