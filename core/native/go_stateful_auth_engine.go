// DEADHAND Standalone Go Stateful Auth, 4-Role BOLA/BFLA Matrix,
// OAuth2/OIDC Active Verifier & Synchronized Barrier Concurrency Engine (ABI=1000)
// SPDX-License-Identifier: MIT
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

type AuthRefreshSpecGo struct {
	RefreshURL   string            `json:"refresh_url"`
	Method       string            `json:"method,omitempty"`
	Headers      map[string]string `json:"headers,omitempty"`
	Body         string            `json:"body,omitempty"`
	TokenJSONKey string            `json:"token_json_key,omitempty"`
	HeaderName   string            `json:"header_name,omitempty"`
	HeaderPrefix string            `json:"header_prefix,omitempty"`
}

type AuthzSessionLoginSpec struct {
	LoginURL         string            `json:"login_url"`
	CsrfBootstrapURL string            `json:"csrf_bootstrap_url,omitempty"`
	Method           string            `json:"method,omitempty"`
	ContentType      string            `json:"content_type,omitempty"`
	Credentials      map[string]string `json:"credentials,omitempty"`
}

type AuthzRaceCandidate struct {
	URL         string            `json:"url"`
	Method      string            `json:"method,omitempty"`
	ContentType string            `json:"content_type,omitempty"`
	Body        string            `json:"body,omitempty"`
	Workers     int               `json:"workers,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
}

type AuthzEngineRequest struct {
	Endpoints      []ActiveDastEndpointInput `json:"endpoints"`
	HttpServices   []string                  `json:"http_services,omitempty"`
	VHostIPMap     map[string]string         `json:"vhost_ip_map,omitempty"`
	ProxyURL       string                    `json:"proxy_url,omitempty"`
	AdminAuth      map[string]string         `json:"admin_auth,omitempty"`
	RoleAAuth      map[string]string         `json:"role_a_auth,omitempty"`
	RoleBAuth      map[string]string         `json:"role_b_auth,omitempty"`
	AdminLogin     *AuthzSessionLoginSpec    `json:"admin_login,omitempty"`
	RoleALogin     *AuthzSessionLoginSpec    `json:"role_a_login,omitempty"`
	RoleBLogin     *AuthzSessionLoginSpec    `json:"role_b_login,omitempty"`
	AdminRefresh   *AuthRefreshSpecGo        `json:"admin_refresh,omitempty"`
	RoleARefresh   *AuthRefreshSpecGo        `json:"role_a_refresh,omitempty"`
	RoleBRefresh   *AuthRefreshSpecGo        `json:"role_b_refresh,omitempty"`
	RaceCandidates []AuthzRaceCandidate      `json:"race_candidates,omitempty"`
	InScopeHosts   []string                  `json:"in_scope_hosts,omitempty"`
	OutOfScope     []string                  `json:"out_of_scope,omitempty"`
	Concurrency    int                       `json:"concurrency,omitempty"`
	TimeoutMs      int                       `json:"timeout_ms,omitempty"`
	MaxEndpoints   int                       `json:"max_endpoints,omitempty"`
}

type AuthzOwnershipCandidate struct {
	Method      string `json:"method"`
	URL         string `json:"url"`
	Endpoint    string `json:"endpoint"`
	AdminStatus int    `json:"admin_status"`
	UserAStatus int    `json:"user_a_status"`
	UserBStatus int    `json:"user_b_status"`
	AnonStatus  int    `json:"anon_status"`
	BaseJitter  int    `json:"base_jitter"`
	AdminBody   string `json:"admin_body,omitempty"`
	UserABody   string `json:"user_a_body,omitempty"`
	UserBBody   string `json:"user_b_body,omitempty"`
	AnonBody    string `json:"anon_body,omitempty"`
}

type AuthzObservedItem struct {
	Kind  string `json:"kind"`
	Asset string `json:"asset"`
	Value string `json:"value"`
}

type AuthzRaceTelemetry struct {
	URL           string  `json:"url"`
	Workers       int     `json:"workers"`
	Ok2xx         int     `json:"ok_2xx"`
	Conflict4xx   int     `json:"conflict_4xx"`
	GateSpreadUs  int64   `json:"gate_spread_us"`
	BurstUs       []int64 `json:"burst_us"`
	BurstStatuses []int   `json:"burst_statuses"`
	BurstLengths  []int   `json:"burst_lengths"`
}

type AuthzEngineReport struct {
	ABI                 int                       `json:"abi"`
	EndpointsProbed     int                       `json:"endpoints_probed"`
	SkippedLogoutRoutes int                       `json:"skipped_logout_routes"`
	SessionsBootstraped int                       `json:"sessions_bootstrapped"`
	TokensRefreshed     int                       `json:"tokens_refreshed"`
	LatencySamplesUs    []int64                   `json:"latency_samples_us,omitempty"`
	Findings            []ActiveDastFinding       `json:"findings"`
	OwnershipCandidates []AuthzOwnershipCandidate `json:"ownership_candidates,omitempty"`
	ObservedAuthItems   []AuthzObservedItem       `json:"observed_auth_items,omitempty"`
	RaceTelemetry       []AuthzRaceTelemetry      `json:"race_telemetry,omitempty"`
}

type authzRoleSession struct {
	mu              sync.Mutex
	refreshMu       sync.Mutex
	label           string
	headers         map[string]string
	cookies         map[string]string
	csrfToken       string
	csrfFieldName   string
	csrfBootstrapU  string
	refreshSpec     *AuthRefreshSpecGo
	refreshGen      uint64
	refreshAttempts int
	active          bool
}

func (s *authzRoleSession) isActive() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active
}

func (s *authzRoleSession) hasRefreshSpec() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.refreshSpec != nil && strings.TrimSpace(s.refreshSpec.RefreshURL) != ""
}

func sessionRefreshGen(s *authzRoleSession) uint64 {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.refreshGen
}

var (
	reAuthzMetaCsrfGo   = regexp.MustCompile(`(?is)<meta\b[^>]*name=['"](?:csrf-token|_csrf|xsrf-token)['"][^>]*content=['"]([^'"]{4,256})['"]`)
	reAuthzJwtScanGo    = regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*`)
	reAuthzBraceParamGo = regexp.MustCompile(`\{[A-Za-z0-9_]+\}`)
	reAuthzColonParamGo = regexp.MustCompile(`/:([A-Za-z0-9_]+)`)
)

type statefulAuthzRunner struct {
	req             AuthzEngineRequest
	client          *http.Client
	dialFn          func(ctx context.Context, network, addr string) (net.Conn, error)
	hasProxy        bool
	allowLoopback   bool
	allowPrivate    bool
	hasHttpsPrimary bool
	explicitOrigins map[string]bool
	authOrigins     map[string]bool
	vhostMap        map[string]string
	timeout         time.Duration
	adminSess     *authzRoleSession
	roleASess     *authzRoleSession
	roleBSess     *authzRoleSession
	mu            sync.Mutex
	failByOrigin    map[string]int
	softByOrigin    map[string]dastSoft200Cal
	cachedRecordIDs map[string]string
	seenDedup       map[string]bool
	seenJwtTokens map[string]bool
	latSamplesUs  []int64
	skippedLogout   int
	sessionsReady   int
	tokensRefreshed int
	findings        []ActiveDastFinding
	candidates    []AuthzOwnershipCandidate
	observedItems []AuthzObservedItem
	raceStats     []AuthzRaceTelemetry
}

func isSessionDestructiveRouteGo(rawURL string) bool {
	pu, err := url.Parse(rawURL)
	pathLow := strings.ToLower(rawURL)
	if err == nil {
		pathLow = strings.ToLower(pu.Path)
	}
	for _, d := range []string{
		"/logout", "/log-out", "/signout", "/sign-out",
		"/auth/revoke", "/oauth/revoke", "/oauth2/revoke", "/token/revoke", "/tokens/revoke", "/session/revoke", "/sessions/revoke",
		"/end-session", "/endsession", "/disconnect", "/deactivate",
		"/delete-account", "/close-account", "/sessions/destroy", "/auth/destroy",
	} {
		if strings.Contains(pathLow, d) {
			return true
		}
	}
	return strings.HasSuffix(pathLow, "/revoke")
}

func newRoleSessionFromHeadersGo(label string, raw map[string]string) *authzRoleSession {
	sess := &authzRoleSession{
		label:   label,
		headers: make(map[string]string),
		cookies: make(map[string]string),
	}
	for k, v := range raw {
		kt := strings.TrimSpace(k)
		vt := strings.TrimSpace(v)
		if kt == "" || vt == "" {
			continue
		}
		if strings.EqualFold(kt, "Cookie") {
			for _, part := range strings.Split(vt, ";") {
				if kv := strings.SplitN(strings.TrimSpace(part), "=", 2); len(kv) == 2 {
					ckName := strings.TrimSpace(kv[0])
					ckVal := strings.TrimSpace(kv[1])
					if ckName != "" {
						sess.cookies[ckName] = ckVal
						low := strings.ToLower(ckName)
						if strings.Contains(low, "xsrf") || strings.Contains(low, "csrf") {
							sess.csrfToken = ckVal
						}
					}
				}
			}
			sess.active = true
		} else {
			sess.headers[kt] = vt
			sess.active = true
		}
	}
	return sess
}

func newStatefulAuthzRunner(req AuthzEngineRequest) *statefulAuthzRunner {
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
	for _, ep := range req.Endpoints {
		if ep.URL != "" {
			explicitTargets = append(explicitTargets, ep.URL)
		}
	}
	for _, rc := range req.RaceCandidates {
		if rc.URL != "" {
			explicitTargets = append(explicitTargets, rc.URL)
		}
	}
	var authBootstrapTargets []string
	for _, ls := range []*AuthzSessionLoginSpec{req.AdminLogin, req.RoleALogin, req.RoleBLogin} {
		if ls != nil {
			if ls.LoginURL != "" {
				authBootstrapTargets = append(authBootstrapTargets, ls.LoginURL)
			}
			if ls.CsrfBootstrapURL != "" {
				authBootstrapTargets = append(authBootstrapTargets, ls.CsrfBootstrapURL)
			}
		}
	}
	for _, rs := range []*AuthRefreshSpecGo{req.AdminRefresh, req.RoleARefresh, req.RoleBRefresh} {
		if rs != nil && strings.TrimSpace(rs.RefreshURL) != "" {
			authBootstrapTargets = append(authBootstrapTargets, strings.TrimSpace(rs.RefreshURL))
		}
	}
	hasHttpsPrimary := false
	for _, tu := range append(append([]string(nil), explicitTargets...), authBootstrapTargets...) {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(tu)), "https://") {
			hasHttpsPrimary = true
			break
		}
	}
	dialTargets := make([]string, 0, len(explicitTargets)+len(authBootstrapTargets))
	dialTargets = append(dialTargets, explicitTargets...)
	dialTargets = append(dialTargets, authBootstrapTargets...)
	dialer := &net.Dialer{Timeout: tDur, KeepAlive: 6 * time.Second}
	dialFn, rawPx, hasProxy, allowLoopback, allowPrivate := buildScopedSafeDialContextGo(
		dialer, req.ProxyURL, req.InScopeHosts, req.OutOfScope, dialTargets, req.VHostIPMap,
	)
	explicitOrigins := buildExplicitOriginSetGo(explicitTargets)
	authBootstrapOrigins := buildExplicitOriginSetGo(authBootstrapTargets)
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		MaxIdleConns:        48,
		MaxIdleConnsPerHost: 12,
		IdleConnTimeout:     6 * time.Second,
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
	r := &statefulAuthzRunner{
		req:             req,
		client:          cli,
		dialFn:          dialFn,
		hasProxy:        hasProxy,
		allowLoopback:   allowLoopback,
		allowPrivate:    allowPrivate,
		hasHttpsPrimary: hasHttpsPrimary,
		explicitOrigins: explicitOrigins,
		authOrigins:     authBootstrapOrigins,
		vhostMap:        vh,
		timeout:         tDur,
		adminSess:     newRoleSessionFromHeadersGo("Admin", req.AdminAuth),
		roleASess:     newRoleSessionFromHeadersGo("Role-A", req.RoleAAuth),
		roleBSess:     newRoleSessionFromHeadersGo("Role-B", req.RoleBAuth),
		failByOrigin:    make(map[string]int),
		softByOrigin:    make(map[string]dastSoft200Cal),
		cachedRecordIDs: make(map[string]string),
		seenDedup:       make(map[string]bool),
		seenJwtTokens: make(map[string]bool),
	}
	for _, pair := range []struct {
		sess *authzRoleSession
		spec *AuthRefreshSpecGo
	}{
		{r.adminSess, req.AdminRefresh},
		{r.roleASess, req.RoleARefresh},
		{r.roleBSess, req.RoleBRefresh},
	} {
		if pair.spec != nil && strings.TrimSpace(pair.spec.RefreshURL) != "" {
			pair.sess.refreshSpec = pair.spec
			pair.sess.active = true
		}
	}
	for _, s := range []*authzRoleSession{r.adminSess, r.roleASess, r.roleBSess} {
		for _, hv := range s.headers {
			r.scanJwtInText("auth-header:"+s.label, hv)
		}
		for ckK, ckV := range s.cookies {
			r.scanJwtInText("auth-cookie:"+ckK, ckV)
		}
	}
	return r
}

func (r *statefulAuthzRunner) scanJwtInText(asset string, text string) {
	if !strings.Contains(text, "eyJ") {
		return
	}
	for _, tok := range reAuthzJwtScanGo.FindAllString(text, 6) {
		r.mu.Lock()
		if !r.seenJwtTokens[tok] {
			r.seenJwtTokens[tok] = true
			r.observedItems = append(r.observedItems, AuthzObservedItem{
				Kind:  "JWT",
				Asset: asset,
				Value: tok,
			})
		}
		r.mu.Unlock()
	}
}

func (r *statefulAuthzRunner) isAllowedScope(u *url.URL) bool {
	return isURLAllowedByRunnerScopeGo(
		u,
		r.req.InScopeHosts,
		r.req.OutOfScope,
		r.explicitOrigins,
		r.allowLoopback,
		r.allowPrivate,
	)
}

func (r *statefulAuthzRunner) isOriginDead(orig string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.failByOrigin[orig] >= 4
}

func (r *statefulAuthzRunner) recordOriginResult(orig string, ok bool, elapsedUs int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if orig != "" {
		if ok {
			r.failByOrigin[orig] = 0
		} else {
			r.failByOrigin[orig]++
		}
	}
	if ok && elapsedUs > 0 && len(r.latSamplesUs) < 512 {
		r.latSamplesUs = append(r.latSamplesUs, elapsedUs)
	}
}

func (r *statefulAuthzRunner) markSeen(key string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.seenDedup[key] {
		return false
	}
	r.seenDedup[key] = true
	return true
}

func (r *statefulAuthzRunner) emitFinding(f ActiveDastFinding) {
	r.mu.Lock()
	r.findings = append(r.findings, f)
	r.mu.Unlock()
}

func (r *statefulAuthzRunner) emitCandidate(c AuthzOwnershipCandidate) {
	r.mu.Lock()
	r.candidates = append(r.candidates, c)
	r.mu.Unlock()
}

func (r *statefulAuthzRunner) absorbSetCookiesIntoSession(sess *authzRoleSession, hdr http.Header, asset string, allowOverwrite bool) {
	if hdr == nil {
		return
	}
	for _, rawCk := range hdr.Values("Set-Cookie") {
		r.scanJwtInText(asset, rawCk)
		if sess == nil {
			continue
		}
		lowRaw := strings.ToLower(rawCk)
		isWipe := strings.Contains(lowRaw, "max-age=0") || strings.Contains(lowRaw, "max-age=-")
		pairPart := strings.SplitN(rawCk, ";", 2)[0]
		kv := strings.SplitN(strings.TrimSpace(pairPart), "=", 2)
		if len(kv) != 2 {
			continue
		}
		ckName := strings.TrimSpace(kv[0])
		ckVal := strings.TrimSpace(kv[1])
		if ckName == "" || ckVal == "" || strings.EqualFold(ckVal, "deleted") || isWipe {
			continue
		}
		sess.mu.Lock()
		if allowOverwrite {
			sess.cookies[ckName] = ckVal
		} else if _, exists := sess.cookies[ckName]; !exists {
			sess.cookies[ckName] = ckVal
		}
		lowN := strings.ToLower(ckName)
		if strings.Contains(lowN, "xsrf") || strings.Contains(lowN, "csrf") {
			sess.csrfToken = ckVal
		}
		sess.active = true
		sess.mu.Unlock()
	}
}

func (r *statefulAuthzRunner) doRoleRequest(
	method, targetURL, contentType string,
	body []byte,
	sess *authzRoleSession,
	extraHeaders map[string]string,
	allowLoginBootstrap bool,
) (*dastHttpResp, error) {
	if !allowLoginBootstrap && isSessionDestructiveRouteGo(targetURL) {
		r.mu.Lock()
		r.skippedLogout++
		r.mu.Unlock()
		return nil, fmt.Errorf("session_destructive_route_blocked")
	}
	pu, err := url.Parse(targetURL)
	if err != nil {
		return nil, fmt.Errorf("out_of_scope_or_invalid")
	}
	allowedForCall := r.isAllowedScope(pu)
	if !allowedForCall && allowLoginBootstrap && r.authOrigins[canonicalOriginKeyGo(pu)] &&
		!isCloudMetadataAddrGo(pu.Hostname()) && isHostInScopeReconGo(pu.Hostname(), r.req.InScopeHosts, r.req.OutOfScope) {
		allowedForCall = true
	}
	if !allowedForCall {
		return nil, fmt.Errorf("out_of_scope_or_invalid")
	}
	orig := dastOriginKey(pu)
	if r.isOriginDead(orig) {
		return nil, fmt.Errorf("origin_dead")
	}
	var obsGen uint64
	if sess != nil && !allowLoginBootstrap {
		obsGen = sessionRefreshGen(sess)
		if sess.hasRefreshSpec() && isRoleJwtExpiredGo(sess, time.Now().Unix()) {
			if r.tryRefreshRoleSession(sess, obsGen) {
				obsGen = sessionRefreshGen(sess)
			}
		}
	}
	respObj, err := r.execSingleRoleHttp(method, targetURL, orig, contentType, body, sess, extraHeaders, allowLoginBootstrap)
	if err != nil {
		return nil, err
	}
	if sess != nil && !allowLoginBootstrap && sess.hasRefreshSpec() &&
		(respObj.Status == 401 || (respObj.Status == 403 && isExpiredToken403BodyGo(respObj.Body))) {
		if r.tryRefreshRoleSession(sess, obsGen) {
			if retryResp, retryErr := r.execSingleRoleHttp(method, targetURL, orig, contentType, body, sess, extraHeaders, false); retryErr == nil {
				respObj = retryResp
			}
		}
	}
	mUp := strings.ToUpper(method)
	if respObj.Status == 403 && mUp != "GET" && mUp != "HEAD" && sess != nil && !allowLoginBootstrap {
		bLow := strings.ToLower(string(respObj.Body))
		if (strings.Contains(bLow, "csrf") || strings.Contains(bLow, "xsrf")) && r.refreshSessionCsrf(sess, orig) {
			if retryResp, retryErr := r.execSingleRoleHttp(method, targetURL, orig, contentType, body, sess, extraHeaders, false); retryErr == nil {
				return retryResp, nil
			}
		}
	}
	return respObj, nil
}

func (r *statefulAuthzRunner) execSingleRoleHttp(
	method, targetURL, orig, contentType string,
	body []byte,
	sess *authzRoleSession,
	extraHeaders map[string]string,
	allowOverwriteCookies bool,
) (*dastHttpResp, error) {
	var rdr io.Reader
	if len(body) > 0 {
		rdr = bytes.NewReader(body)
	}
	hReq, err := http.NewRequest(method, targetURL, rdr)
	if err != nil {
		return nil, err
	}
	hReq.Header.Set("User-Agent", "DEADHAND-AuthzEngine/0.1.0")
	hReq.Header.Set("Accept", "application/json,text/html;q=0.8,*/*;q=0.5")
	if contentType != "" {
		hReq.Header.Set("Content-Type", contentType)
	}
	cleartextDowngrade := r.hasHttpsPrimary && strings.EqualFold(hReq.URL.Scheme, "http") &&
		!isLoopbackHostOrIPGo(hReq.URL.Hostname())
	if sess != nil && !cleartextDowngrade {
		sess.mu.Lock()
		for k, v := range sess.headers {
			if k != "" && v != "" && !strings.EqualFold(k, "proxy-authorization") {
				hReq.Header.Set(k, v)
			}
		}
		if len(sess.cookies) > 0 {
			parts := make([]string, 0, len(sess.cookies))
			for ckK, ckV := range sess.cookies {
				parts = append(parts, ckK+"="+ckV)
			}
			sort.Strings(parts)
			hReq.Header.Set("Cookie", strings.Join(parts, "; "))
		}
		mUp := strings.ToUpper(method)
		if sess.csrfToken != "" && mUp != "GET" && mUp != "HEAD" {
			hReq.Header.Set("X-CSRF-Token", sess.csrfToken)
			hReq.Header.Set("X-XSRF-TOKEN", sess.csrfToken)
		}
		sess.mu.Unlock()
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
		r.recordOriginResult(orig, false, 0)
		return nil, err
	}
	defer resp.Body.Close()
	r.recordOriginResult(orig, true, elapsedUs)
	rawBody, _ := io.ReadAll(io.LimitReader(resp.Body, 262144))
	r.absorbSetCookiesIntoSession(sess, resp.Header, targetURL, allowOverwriteCookies)
	if len(rawBody) > 0 && len(rawBody) <= 32768 {
		r.scanJwtInText(targetURL, string(rawBody))
	}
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

func extractCsrfFromBodyGo(body []byte) (string, string) {
	if len(body) == 0 {
		return "", ""
	}
	hidden := extractHiddenFormDefaultsGo(body)
	for k, v := range hidden {
		kl := strings.ToLower(k)
		if v != "" && (strings.Contains(kl, "csrf") || strings.Contains(kl, "xsrf") || kl == "_token" || kl == "authenticity_token") {
			return k, v
		}
	}
	if m := reAuthzMetaCsrfGo.FindSubmatch(body); len(m) > 1 {
		return "csrf_token", strings.TrimSpace(string(m[1]))
	}
	var jMap map[string]any
	if json.Unmarshal(body, &jMap) == nil {
		for _, k := range []string{"csrf_token", "csrfToken", "xsrfToken", "_csrf", "token"} {
			if rawV, ok := jMap[k]; ok && rawV != nil {
				sv := strings.TrimSpace(toScalarStringAuthzGo(rawV))
				if sv != "" {
					return k, sv
				}
			}
		}
	}
	return "", ""
}

func (r *statefulAuthzRunner) refreshSessionCsrf(sess *authzRoleSession, fallbackOrigin string) bool {
	if sess == nil {
		return false
	}
	sess.mu.Lock()
	bootU := sess.csrfBootstrapU
	sess.mu.Unlock()
	tryURLs := []string{}
	if bootU != "" {
		tryURLs = append(tryURLs, bootU)
	}
	if fallbackOrigin != "" {
		tryURLs = append(tryURLs, fallbackOrigin+"/csrf-token", fallbackOrigin+"/")
	}
	for _, candU := range tryURLs {
		pu, err := url.Parse(candU)
		if err != nil || !r.isAllowedScope(pu) {
			continue
		}
		resp, err := r.execSingleRoleHttp("GET", candU, dastOriginKey(pu), "", nil, sess, nil, true)
		if err != nil {
			continue
		}
		fName, fVal := extractCsrfFromBodyGo(resp.Body)
		if fVal != "" {
			sess.mu.Lock()
			sess.csrfToken = fVal
			if fName != "" {
				sess.csrfFieldName = fName
			}
			sess.mu.Unlock()
			return true
		}
	}
	sess.mu.Lock()
	hasCk := sess.csrfToken != ""
	sess.mu.Unlock()
	return hasCk
}

func isRoleJwtExpiredGo(sess *authzRoleSession, nowUnix int64) bool {
	if sess == nil {
		return false
	}
	sess.mu.Lock()
	vals := make([]string, 0, len(sess.headers)+len(sess.cookies))
	for _, hv := range sess.headers {
		if strings.Contains(hv, "eyJ") {
			vals = append(vals, hv)
		}
	}
	for _, cv := range sess.cookies {
		if strings.Contains(cv, "eyJ") {
			vals = append(vals, cv)
		}
	}
	sess.mu.Unlock()
	for _, raw := range vals {
		for _, tok := range reAuthzJwtScanGo.FindAllString(raw, 3) {
			parts := strings.Split(tok, ".")
			if len(parts) < 2 {
				continue
			}
			dec, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
			if err != nil || len(dec) == 0 {
				continue
			}
			var claims map[string]any
			if json.Unmarshal(dec, &claims) != nil {
				continue
			}
			rawExp, hasExp := claims["exp"]
			if !hasExp || rawExp == nil {
				continue
			}
			var expUnix int64
			switch ev := rawExp.(type) {
			case float64:
				expUnix = int64(ev)
			case string:
				if pInt, errI := strconv.ParseInt(strings.TrimSpace(ev), 10, 64); errI == nil {
					expUnix = pInt
				}
			}
			if expUnix > 0 && expUnix <= nowUnix+5 {
				return true
			}
		}
	}
	return false
}

func isExpiredToken403BodyGo(body []byte) bool {
	if len(body) == 0 || len(body) > 16384 {
		return false
	}
	low := strings.ToLower(string(body))
	for _, kw := range []string{
		"token expired", "token_expired", "jwt expired", "jwt_expired",
		"expired token", "expired_token", "session expired", "access token has expired",
	} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func extractTokenByDotPathGo(body []byte, dotKey string) string {
	dk := strings.TrimSpace(dotKey)
	if dk == "" || len(body) == 0 {
		return ""
	}
	var cur any
	if json.Unmarshal(body, &cur) != nil || cur == nil {
		return ""
	}
	for _, seg := range strings.Split(dk, ".") {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		if m, ok := cur.(map[string]any); ok {
			if nxt, exists := m[seg]; exists {
				cur = nxt
				continue
			}
			foundCI := false
			for mk, mv := range m {
				if strings.EqualFold(mk, seg) {
					cur = mv
					foundCI = true
					break
				}
			}
			if !foundCI {
				return ""
			}
		} else if arr, okA := cur.([]any); okA {
			idx, errI := strconv.Atoi(seg)
			if errI != nil || idx < 0 || idx >= len(arr) {
				return ""
			}
			cur = arr[idx]
		} else {
			return ""
		}
	}
	return strings.TrimSpace(toScalarStringAuthzGo(cur))
}

func extractBearerTokenFromLoginJSONGo(body []byte) string {
	var jObj map[string]any
	if json.Unmarshal(body, &jObj) != nil {
		return ""
	}
	tokenKeys := []string{"access_token", "accessToken", "token", "jwt", "id_token", "idToken"}
	for _, tk := range tokenKeys {
		if tv, ok := jObj[tk]; ok && tv != nil {
			if ts := strings.TrimSpace(toScalarStringAuthzGo(tv)); ts != "" {
				return ts
			}
		}
	}
	for _, wrapK := range []string{"data", "result", "auth", "session", "payload"} {
		if sub, ok := jObj[wrapK].(map[string]any); ok {
			for _, tk := range tokenKeys {
				if tv, ok2 := sub[tk]; ok2 && tv != nil {
					if ts := strings.TrimSpace(toScalarStringAuthzGo(tv)); ts != "" {
						return ts
					}
				}
			}
		}
	}
	return ""
}

func (r *statefulAuthzRunner) tryRefreshRoleSession(sess *authzRoleSession, observedGen uint64) bool {
	if sess == nil {
		return false
	}
	sess.refreshMu.Lock()
	defer sess.refreshMu.Unlock()

	sess.mu.Lock()
	if sess.refreshGen > observedGen {
		sess.mu.Unlock()
		return true
	}
	if sess.refreshSpec == nil || strings.TrimSpace(sess.refreshSpec.RefreshURL) == "" || sess.refreshAttempts >= 2 {
		sess.mu.Unlock()
		return false
	}
	sess.refreshAttempts++
	spec := *sess.refreshSpec
	specHdrs := make(map[string]string, len(sess.refreshSpec.Headers))
	for hk, hv := range sess.refreshSpec.Headers {
		specHdrs[hk] = hv
	}
	ckSnap := make(map[string]string, len(sess.cookies))
	for ck, cv := range sess.cookies {
		ckSnap[ck] = cv
	}
	sess.mu.Unlock()

	refURL := strings.TrimSpace(spec.RefreshURL)
	if isSessionDestructiveRouteGo(refURL) {
		return false
	}
	pu, err := url.Parse(refURL)
	if err != nil || pu == nil || pu.Scheme == "" || pu.Host == "" {
		return false
	}
	allowedRefresh := r.isAllowedScope(pu)
	if !allowedRefresh && r.authOrigins[canonicalOriginKeyGo(pu)] &&
		!isCloudMetadataAddrGo(pu.Hostname()) && isHostInScopeReconGo(pu.Hostname(), r.req.InScopeHosts, r.req.OutOfScope) {
		allowedRefresh = true
	}
	if !allowedRefresh {
		return false
	}
	orig := dastOriginKey(pu)
	method := strings.ToUpper(strings.TrimSpace(spec.Method))
	if method == "" {
		method = "POST"
	}
	var bodyRdr io.Reader
	if spec.Body != "" {
		bodyRdr = strings.NewReader(spec.Body)
	}
	hReq, err := http.NewRequest(method, refURL, bodyRdr)
	if err != nil {
		return false
	}
	hReq.Header.Set("User-Agent", "DEADHAND-AuthzEngine/0.1.0")
	hReq.Header.Set("Accept", "application/json,*/*;q=0.5")
	if spec.Body != "" {
		trimB := strings.TrimSpace(spec.Body)
		if strings.HasPrefix(trimB, "{") || strings.HasPrefix(trimB, "[") {
			hReq.Header.Set("Content-Type", "application/json")
		} else {
			hReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	}
	cleartextDowngrade := r.hasHttpsPrimary && strings.EqualFold(hReq.URL.Scheme, "http") &&
		!isLoopbackHostOrIPGo(hReq.URL.Hostname())
	if len(ckSnap) > 0 && !cleartextDowngrade {
		parts := make([]string, 0, len(ckSnap))
		for ckK, ckV := range ckSnap {
			parts = append(parts, ckK+"="+ckV)
		}
		sort.Strings(parts)
		hReq.Header.Set("Cookie", strings.Join(parts, "; "))
	}
	for hk, hv := range specHdrs {
		hkTrim := strings.TrimSpace(hk)
		hvTrim := strings.TrimSpace(hv)
		if hkTrim != "" && hvTrim != "" && !strings.EqualFold(hkTrim, "proxy-authorization") {
			if cleartextDowngrade && isSensitiveAuthHeaderReconGo(hkTrim) {
				continue
			}
			hReq.Header.Set(hkTrim, hvTrim)
		}
	}

	t0 := time.Now()
	resp, err := r.client.Do(hReq)
	elapsedUs := time.Since(t0).Microseconds()
	if err != nil {
		r.recordOriginResult(orig, false, 0)
		return false
	}
	defer resp.Body.Close()
	r.recordOriginResult(orig, true, elapsedUs)
	rawBody, _ := io.ReadAll(io.LimitReader(resp.Body, 131072))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false
	}
	hasSetCookie := len(resp.Header.Values("Set-Cookie")) > 0
	r.absorbSetCookiesIntoSession(sess, resp.Header, refURL, true)

	rawTok := extractTokenByDotPathGo(rawBody, spec.TokenJSONKey)
	if rawTok == "" {
		rawTok = extractBearerTokenFromLoginJSONGo(rawBody)
	}
	cleanTok := strings.TrimSpace(rawTok)
	hdrName := strings.TrimSpace(spec.HeaderName)
	if hdrName == "" {
		hdrName = "Authorization"
	}
	hdrPref := spec.HeaderPrefix
	if len(cleanTok) > 7 && strings.EqualFold(cleanTok[:7], "Bearer ") &&
		(strings.EqualFold(hdrName, "Authorization") || strings.EqualFold(strings.TrimSpace(hdrPref), "Bearer")) {
		cleanTok = strings.TrimSpace(cleanTok[7:])
	}
	if cleanTok == "" && !hasSetCookie {
		return false
	}
	var hdrVal string
	if cleanTok != "" {
		if hdrPref == "" && strings.EqualFold(hdrName, "Authorization") {
			hdrVal = "Bearer " + cleanTok
		} else if hdrPref != "" {
			if strings.HasSuffix(hdrPref, " ") {
				hdrVal = hdrPref + cleanTok
			} else if strings.EqualFold(hdrPref, "Bearer") || strings.EqualFold(hdrPref, "Token") || strings.EqualFold(hdrPref, "JWT") {
				hdrVal = hdrPref + " " + cleanTok
			} else {
				hdrVal = hdrPref + cleanTok
			}
		} else {
			hdrVal = cleanTok
		}
	}

	sess.mu.Lock()
	if cleanTok != "" {
		for exK := range sess.headers {
			if strings.EqualFold(exK, hdrName) && exK != hdrName {
				delete(sess.headers, exK)
			}
		}
		sess.headers[hdrName] = hdrVal
	}
	sess.active = true
	sess.refreshAttempts = 0
	sess.refreshGen++
	sess.mu.Unlock()

	if cleanTok != "" {
		r.scanJwtInText(refURL, cleanTok)
	}
	r.mu.Lock()
	r.tokensRefreshed++
	r.mu.Unlock()
	return true
}

func (r *statefulAuthzRunner) bootstrapRoleSessionLogin(sess *authzRoleSession, spec *AuthzSessionLoginSpec) bool {
	if sess == nil || spec == nil || strings.TrimSpace(spec.LoginURL) == "" {
		return false
	}
	loginU := strings.TrimSpace(spec.LoginURL)
	bootU := strings.TrimSpace(spec.CsrfBootstrapURL)
	if bootU == "" {
		bootU = loginU
	}
	sess.mu.Lock()
	sess.csrfBootstrapU = bootU
	sess.mu.Unlock()

	var hiddenDefaults map[string]string
	if bResp, err := r.doRoleRequest("GET", bootU, "", nil, sess, nil, true); err == nil {
		hiddenDefaults = extractHiddenFormDefaultsGo(bResp.Body)
		if fName, fVal := extractCsrfFromBodyGo(bResp.Body); fVal != "" {
			sess.mu.Lock()
			sess.csrfToken = fVal
			sess.csrfFieldName = fName
			sess.mu.Unlock()
		}
	}

	method := strings.ToUpper(strings.TrimSpace(spec.Method))
	if method == "" {
		method = "POST"
	}
	cType := strings.TrimSpace(spec.ContentType)
	isForm := strings.Contains(strings.ToLower(cType), "form")
	var reqBody []byte
	if isForm {
		cType = "application/x-www-form-urlencoded"
		vals := url.Values{}
		for hk, hv := range hiddenDefaults {
			vals.Set(hk, hv)
		}
		sess.mu.Lock()
		if sess.csrfToken != "" && sess.csrfFieldName != "" && vals.Get(sess.csrfFieldName) == "" {
			vals.Set(sess.csrfFieldName, sess.csrfToken)
		}
		sess.mu.Unlock()
		for ck, cv := range spec.Credentials {
			vals.Set(ck, cv)
		}
		reqBody = []byte(vals.Encode())
	} else {
		cType = "application/json"
		payload := make(map[string]string)
		sess.mu.Lock()
		if sess.csrfToken != "" && sess.csrfFieldName != "" {
			payload[sess.csrfFieldName] = sess.csrfToken
		}
		sess.mu.Unlock()
		for ck, cv := range spec.Credentials {
			payload[ck] = cv
		}
		reqBody, _ = json.Marshal(payload)
	}

	lResp, err := r.doRoleRequest(method, loginU, cType, reqBody, sess, nil, true)
	if err != nil || lResp.Status >= 400 {
		return false
	}
	if lResp.Status >= 301 && lResp.Status <= 308 && lResp.Location != "" {
		if baseU, errB := url.Parse(loginU); errB == nil {
			if nextU, errN := baseU.Parse(lResp.Location); errN == nil &&
				(strings.EqualFold(nextU.Scheme, "http") || strings.EqualFold(nextU.Scheme, "https")) &&
				r.isAllowedScope(nextU) {
				if cbResp, errCb := r.doRoleRequest("GET", nextU.String(), "", nil, sess, nil, true); errCb == nil && cbResp.Status < 400 {
					lResp = cbResp
				}
			}
		}
	}
	if rawTok := extractBearerTokenFromLoginJSONGo(lResp.Body); rawTok != "" {
		cleanTok := rawTok
		if len(cleanTok) > 7 && strings.EqualFold(cleanTok[:7], "Bearer ") {
			cleanTok = strings.TrimSpace(cleanTok[7:])
		}
		if cleanTok != "" {
			sess.mu.Lock()
			sess.headers["Authorization"] = "Bearer " + cleanTok
			sess.active = true
			sess.mu.Unlock()
			r.scanJwtInText(loginU, cleanTok)
		}
	}
	ready := sess.isActive()
	if ready {
		r.mu.Lock()
		r.sessionsReady++
		r.mu.Unlock()
	}
	return ready
}

func (r *statefulAuthzRunner) getOriginSoft200(u *url.URL) dastSoft200Cal {
	orig := dastOriginKey(u)
	r.mu.Lock()
	if c, ok := r.softByOrigin[orig]; ok {
		r.mu.Unlock()
		return c
	}
	r.mu.Unlock()
	cal := dastSoft200Cal{calibrated: true}
	p1 := orig + "/api/deadhand-nonexistent-authz-99182"
	p2 := orig + "/api/deadhand-nonexistent-authz-74521"
	resp1, e1 := r.doRoleRequest("GET", p1, "", nil, nil, nil, false)
	if e1 != nil {
		return dastSoft200Cal{}
	}
	if resp1.Status == 200 {
		jit := 0
		if resp2, e2 := r.doRoleRequest("GET", p2, "", nil, nil, nil, false); e2 == nil {
			jit = absIntGo(len(resp1.Body) - len(resp2.Body))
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

func extractFirstObjectIDFromJSONGo(body []byte) string {
	var arr []map[string]any
	if json.Unmarshal(body, &arr) == nil {
		for _, item := range arr {
			for _, k := range []string{"id", "order_id", "orderId", "invoice_id", "uuid", "account_id"} {
				if v, ok := item[k]; ok && v != nil {
					s := strings.TrimSpace(toScalarStringAuthzGo(v))
					if s != "" && s != "0" && s != "null" {
						return s
					}
				}
			}
		}
	}
	var obj map[string]any
	if json.Unmarshal(body, &obj) == nil {
		for _, listK := range []string{"items", "data", "results", "orders", "records"} {
			if sub, ok := obj[listK]; ok {
				if sb, err := json.Marshal(sub); err == nil {
					if id := extractFirstObjectIDFromJSONGo(sb); id != "" {
						return id
					}
				}
			}
		}
		for _, k := range []string{"id", "order_id", "orderId", "invoice_id", "uuid"} {
			if v, ok := obj[k]; ok && v != nil {
				s := strings.TrimSpace(toScalarStringAuthzGo(v))
				if s != "" && s != "0" && s != "null" {
					return s
				}
			}
		}
	}
	return ""
}

func (r *statefulAuthzRunner) collectSampleRecordIDs(endpoints []ActiveDastEndpointInput) {
	ownerSess := r.roleASess
	if !ownerSess.isActive() && r.adminSess.isActive() {
		ownerSess = r.adminSess
	}
	if !ownerSess.isActive() {
		return
	}
	checked := 0
	for _, ep := range endpoints {
		if checked >= 8 {
			break
		}
		u := strings.TrimSpace(ep.URL)
		if strings.ToUpper(ep.Method) != "GET" && ep.Method != "" {
			continue
		}
		pu, err := url.Parse(u)
		if err != nil || strings.Contains(pu.Path, "{") || strings.Contains(pu.Path, "/:") {
			continue
		}
		if routeHasObjectIdentifierGo(pu.Path) || isPublicCatalogRouteGo(pu.Path) || isSessionDestructiveRouteGo(u) {
			continue
		}
		segs := strings.Split(strings.Trim(pu.Path, "/"), "/")
		if len(segs) == 0 {
			continue
		}
		lastSeg := strings.ToLower(segs[len(segs)-1])
		if lastSeg == "" {
			continue
		}
		checked++
		resp, err := r.doRoleRequest("GET", u, "", nil, ownerSess, nil, false)
		if err != nil || resp.Status != 200 {
			continue
		}
		if idVal := extractFirstObjectIDFromJSONGo(resp.Body); idVal != "" {
			r.mu.Lock()
			r.cachedRecordIDs[lastSeg] = idVal
			r.mu.Unlock()
		}
	}
}

func (r *statefulAuthzRunner) resolveRouteTemplateURL(rawURL string) string {
	if !strings.Contains(rawURL, "{") && !strings.Contains(rawURL, "/:") {
		return rawURL
	}
	subID := "1"
	normProbe := reAuthzBraceParamGo.ReplaceAllString(rawURL, "1")
	normProbe = reAuthzColonParamGo.ReplaceAllString(normProbe, "/1")
	if pu, err := url.Parse(normProbe); err == nil {
		segs := strings.Split(strings.Trim(pu.Path, "/"), "/")
		for i := len(segs) - 1; i >= 0; i-- {
			sl := strings.ToLower(segs[i])
			r.mu.Lock()
			v, ok := r.cachedRecordIDs[sl]
			r.mu.Unlock()
			if ok && v != "" {
				subID = v
				break
			}
		}
	}
	out := reAuthzBraceParamGo.ReplaceAllString(rawURL, subID)
	out = reAuthzColonParamGo.ReplaceAllString(out, "/"+subID)
	return out
}

func trimRespForCandidateGo(cal dastSoft200Cal, resp *dastHttpResp) (int, string) {
	if resp == nil {
		return 0, ""
	}
	if resp.Status == 200 && isDastSoft200Clone(cal, resp.Body) {
		return 404, ""
	}
	ctLow := strings.ToLower(resp.ContentType)
	if resp.Status == 200 && !strings.Contains(ctLow, "json") && !json.Valid(resp.Body) {
		return 200, ""
	}
	b := resp.Body
	if len(b) > 16384 {
		b = b[:16384]
		for len(b) > 0 && !utf8.Valid(b) {
			b = b[:len(b)-1]
		}
	}
	return resp.Status, string(b)
}

func isTenantScopeHeaderGo(hdr string) bool {
	switch strings.ToLower(strings.TrimSpace(hdr)) {
	case "x-tenant-id", "tenant-id", "x-org-id", "org-id",
		"x-workspace-id", "workspace-id", "x-account-id", "account-id":
		return true
	}
	return false
}

func synthesizeAuthzDtoPayloadGo(method string, ep ActiveDastEndpointInput) ([]byte, string) {
	if method != "POST" && method != "PUT" && method != "PATCH" {
		return nil, ""
	}
	seen := make(map[string]bool)
	var fields []string
	for _, src := range [][]string{ep.BodyFields, ep.Params} {
		for _, raw := range src {
			f := strings.TrimSpace(raw)
			if f != "" && !isCsrfSkipParamGo(f) && !seen[f] {
				seen[f] = true
				fields = append(fields, f)
				if len(fields) >= 12 {
					break
				}
			}
		}
		if len(fields) > 0 {
			break
		}
	}
	if len(fields) == 0 {
		return nil, ""
	}
	dto := make(map[string]string, len(fields))
	for _, f := range fields {
		if isSchemaIdentifierFieldGo(f) {
			dto[f] = "1"
		} else {
			dto[f] = "deadhand_diag"
		}
	}
	jb, err := json.Marshal(dto)
	if err != nil {
		return nil, ""
	}
	return jb, "application/json"
}

func extractPrimaryJsonMapAuthzGo(body string) (map[string]any, bool) {
	var m map[string]any
	if json.Unmarshal([]byte(body), &m) == nil && len(m) > 0 {
		return m, true
	}
	var arr []map[string]any
	if json.Unmarshal([]byte(body), &arr) == nil && len(arr) > 0 && len(arr[0]) > 0 {
		return arr[0], true
	}
	return nil, false
}

func hasExplicitTenantOrOwnerConflictGo(bodyA, bodyB string) bool {
	mapA, okA := extractPrimaryJsonMapAuthzGo(bodyA)
	mapB, okB := extractPrimaryJsonMapAuthzGo(bodyB)
	if !okA || !okB {
		return false
	}
	for _, k := range []string{
		"tenant_id", "tenantId", "tenant", "org_id", "orgId",
		"workspace_id", "workspaceId", "account_id", "accountId",
		"owner_id", "ownerId", "user_id", "userId",
		"customer_id", "customerId", "email", "id", "uuid", "_id",
	} {
		va, hasA := mapA[k]
		vb, hasB := mapB[k]
		if !hasA || !hasB || va == nil || vb == nil {
			continue
		}
		sa := strings.TrimSpace(toScalarStringAuthzGo(va))
		sb := strings.TrimSpace(toScalarStringAuthzGo(vb))
		if sa != "" && sb != "" && sa != sb {
			return true
		}
	}
	return false
}

func isUUIDShapedAuthzGo(s string) bool {
	t := strings.TrimSpace(s)
	if len(t) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		ch := t[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if ch != '-' {
				return false
			}
			continue
		}
		isHex := (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')
		if !isHex {
			return false
		}
	}
	return true
}

func syntheticTenantControlValueGo(tenantValA string) string {
	t := strings.TrimSpace(tenantValA)
	if t != "" {
		allDigits := true
		for i := 0; i < len(t); i++ {
			if t[i] < '0' || t[i] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			if t == "99918273" {
				return "99918274"
			}
			return "99918273"
		}
		if isUUIDShapedAuthzGo(t) {
			if strings.EqualFold(t, "00000000-0000-4000-8000-999182730000") {
				return "00000000-0000-4000-8000-999182730001"
			}
			return "00000000-0000-4000-8000-999182730000"
		}
	}
	return "sp-ck-tenant-ctrl-99182"
}

func isNonEmptyJSONPayloadAuthzGo(raw string) bool {
	t := strings.TrimSpace(raw)
	if t == "" || t == "{}" || t == "[]" || t == "null" {
		return false
	}
	return json.Valid([]byte(t))
}

func hasTenantOrOwnerFieldMatchGo(bodyA, bodyB, expectedTenant string) bool {
	if hasExplicitTenantOrOwnerConflictGo(bodyA, bodyB) {
		return false
	}
	if hasSharedOwnerFieldGo(bodyA, bodyB) {
		return true
	}
	mapA, okA := extractPrimaryJsonMapAuthzGo(bodyA)
	mapB, okB := extractPrimaryJsonMapAuthzGo(bodyB)
	if !okA || !okB {
		return false
	}
	for _, tk := range []string{
		"tenant_id", "tenantId", "tenant", "org_id", "orgId",
		"workspace_id", "workspaceId", "account_id", "accountId",
	} {
		va, hasA := mapA[tk]
		vb, hasB := mapB[tk]
		if !hasA || !hasB || va == nil || vb == nil {
			continue
		}
		sa := strings.TrimSpace(toScalarStringAuthzGo(va))
		sb := strings.TrimSpace(toScalarStringAuthzGo(vb))
		if sa != "" && sa == sb {
			if expectedTenant == "" || sa == expectedTenant {
				return true
			}
		}
	}
	return false
}

func sessionHeaderValueCI(sess *authzRoleSession, hdrName string) string {
	if sess == nil {
		return ""
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	for k, v := range sess.headers {
		if strings.EqualFold(k, hdrName) && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func (r *statefulAuthzRunner) verifyTenantHeaderIsolationGo(
	method, targetU string,
	cal dastSoft200Cal,
	reqCType string,
	reqBody []byte,
	baseHdrs map[string]string,
	tenantHdr string,
) {
	if !r.roleASess.isActive() || !r.roleBSess.isActive() {
		return
	}
	dedupK := "tenant_iso:" + method + ":" + targetU + ":" + strings.ToLower(tenantHdr)
	if !r.markSeen(dedupK) {
		return
	}
	tenantValA := sessionHeaderValueCI(r.roleASess, tenantHdr)
	tenantValB := sessionHeaderValueCI(r.roleBSess, tenantHdr)
	if tenantValA != "" && tenantValB != "" && strings.EqualFold(tenantValA, tenantValB) {
		return
	}
	if tenantValA == "" {
		tenantValA = "1"
		if strings.EqualFold(tenantValB, "1") {
			return
		}
	}
	hdrsA := make(map[string]string, len(baseHdrs)+1)
	for k, v := range baseHdrs {
		hdrsA[k] = v
	}
	hdrsA[tenantHdr] = tenantValA

	anonR, errAnon := r.doRoleRequest(method, targetU, reqCType, reqBody, nil, hdrsA, false)
	if errAnon != nil {
		return
	}
	if anonR.Status != 401 && anonR.Status != 403 && !isAuthzErrorEnvelopeGo(string(anonR.Body)) {
		return
	}

	rA1, errA1 := r.doRoleRequest(method, targetU, reqCType, reqBody, r.roleASess, hdrsA, false)
	if errA1 != nil || (rA1.Status != 200 && rA1.Status != 201) {
		return
	}
	strA1 := string(rA1.Body)
	if isDastSoft200Clone(cal, rA1.Body) || isDecoyOrStubSnippetGo(strA1, len(rA1.Body)) || isAuthzErrorEnvelopeGo(strA1) {
		return
	}
	baseJit := cal.thresh / 4
	if method == "GET" {
		if rA2, errA2 := r.doRoleRequest(method, targetU, reqCType, reqBody, r.roleASess, hdrsA, false); errA2 == nil {
			if j2 := absIntGo(len(rA1.Body) - len(rA2.Body)); j2 > baseJit {
				baseJit = j2
			}
		}
	}
	tol := dualBaselineToleranceGo(len(rA1.Body), baseJit)

	rB, errB := r.doRoleRequest(method, targetU, reqCType, reqBody, r.roleBSess, hdrsA, false)
	if errB != nil || rB.Status != rA1.Status {
		return
	}
	strB := string(rB.Body)
	if isDastSoft200Clone(cal, rB.Body) || isDecoyOrStubSnippetGo(strB, len(rB.Body)) || isAuthzErrorEnvelopeGo(strB) {
		return
	}
	hashA := structuralHashWebBfsGo(rA1.Body)
	hashB := structuralHashWebBfsGo(rB.Body)
	if hashA == 0 || hashA != hashB || absIntGo(len(rA1.Body)-len(rB.Body)) > tol {
		return
	}
	if hasExplicitTenantOrOwnerConflictGo(strA1, strB) {
		return
	}

	matchedInBase := false
	if rBBase, errBBase := r.doRoleRequest(method, targetU, reqCType, reqBody, r.roleBSess, baseHdrs, false); errBBase == nil && (rBBase.Status == 200 || rBBase.Status == 201) {
		strBBase := string(rBBase.Body)
		if strings.TrimSpace(strA1) == strings.TrimSpace(strBBase) {
			return
		}
		if hasTenantOrOwnerFieldMatchGo(strA1, strBBase, tenantValA) {
			matchedInBase = true
		}
	}

	hdrsCtrl := make(map[string]string, len(baseHdrs)+1)
	for k, v := range baseHdrs {
		hdrsCtrl[k] = v
	}
	hdrsCtrl[tenantHdr] = syntheticTenantControlValueGo(tenantValA)
	rCtrl, errCtrl := r.doRoleRequest(method, targetU, reqCType, reqBody, r.roleBSess, hdrsCtrl, false)
	ctrlDiffers := errCtrl != nil || rCtrl.Status != rB.Status || strings.TrimSpace(string(rCtrl.Body)) != strings.TrimSpace(strB)
	if !ctrlDiffers {
		return
	}
	matchedTenant := !matchedInBase && hasTenantOrOwnerFieldMatchGo(strA1, strB, tenantValA)
	exactBodyMatch := !matchedInBase && isNonEmptyJSONPayloadAuthzGo(strA1) && strings.TrimSpace(strA1) == strings.TrimSpace(strB)
	ctrlAuthOrNotFound := errCtrl == nil && (rCtrl.Status == 401 || rCtrl.Status == 403 || rCtrl.Status == 404)
	if !matchedTenant && !(exactBodyMatch && ctrlAuthOrNotFound) {
		return
	}
	r.emitFinding(ActiveDastFinding{
		Agent:       "DEADHAND-Schema",
		Title:       fmt.Sprintf("[CONFIRMED] Cross-Tenant Header Isolation Discrepancy via '%s' (%s)", tenantHdr, targetU),
		Category:    "Broken Object / Tenant Level Authorization (BOLA)",
		Severity:    "High",
		CVSS:        8.6,
		Vector:      "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
		CWE:         "CWE-639",
		OWASP:       "A01:2021 - Broken Access Control",
		Asset:       targetU,
		Evidence:    fmt.Sprintf("Anon=%d, Role-A=%d, Role-B+%s:%s=%d (jitter=%dB, DTO=%t)", anonR.Status, rA1.Status, tenantHdr, tenantValA, rB.Status, baseJit, len(reqBody) > 0),
		RootCause:   fmt.Sprintf("Server Role-B sessiyasida uzatilgan '%s' sarlavhasini foydalanuvchi tenant huquqi bilan solishtirmasdan qabul qilmoqda.", tenantHdr),
		Remediation: "Tenant identifikatorini mijoz sarlavhasidan emas, imzolangan sessiya/JWT da'volaridan oling va qat'iy ACL tekshiring.",
		QoD:         95,
	})
}

func (r *statefulAuthzRunner) evalSingleRouteRBAC(ep ActiveDastEndpointInput) {
	if r.dispatchModernRpcEndpointGo(ep) {
		return
	}
	targetU := r.resolveRouteTemplateURL(strings.TrimSpace(ep.URL))
	if targetU == "" {
		return
	}
	if isSessionDestructiveRouteGo(targetU) {
		r.mu.Lock()
		r.skippedLogout++
		r.mu.Unlock()
		return
	}
	if isPublicCatalogRouteGo(targetU) {
		return
	}
	pu, err := url.Parse(targetU)
	if err != nil || !r.isAllowedScope(pu) {
		return
	}
	method := strings.ToUpper(strings.TrimSpace(ep.Method))
	if method == "" {
		method = "GET"
	}
	reqBody, reqCType := synthesizeAuthzDtoPayloadGo(method, ep)
	custHdrNames := unpackEndpointCustomHeadersGo(ep)
	baseExtraHdrs := make(map[string]string)
	var tenantHdrs []string
	for _, hn := range custHdrNames {
		if isTenantScopeHeaderGo(hn) {
			tenantHdrs = append(tenantHdrs, hn)
		} else if isSchemaIdentifierFieldGo(hn) {
			baseExtraHdrs[hn] = "1"
		} else {
			baseExtraHdrs[hn] = "deadhand_diag"
		}
	}
	isPriv := isPrivilegedAdminRouteGo(pu.Path, method)
	hasDtoOrTenant := len(reqBody) > 0 || len(tenantHdrs) > 0
	if method != "GET" && !isPriv && !hasDtoOrTenant {
		return
	}
	if !r.markSeen("rbac:" + method + ":" + targetU) {
		return
	}
	cal := r.getOriginSoft200(pu)
	for _, th := range tenantHdrs {
		r.verifyTenantHeaderIsolationGo(method, targetU, cal, reqCType, reqBody, baseExtraHdrs, th)
	}
	if method != "GET" && !isPriv && !routeHasObjectIdentifierGo(pu.RequestURI()) {
		return
	}
	anonResp, errAnon := r.doRoleRequest(method, targetU, reqCType, reqBody, nil, baseExtraHdrs, false)
	if errAnon != nil {
		return
	}
	anonSt, anonBody := trimRespForCandidateGo(cal, anonResp)
	ubSt, ubBody := 0, ""
	if r.roleBSess.isActive() {
		if br, e := r.doRoleRequest(method, targetU, reqCType, reqBody, r.roleBSess, baseExtraHdrs, false); e == nil {
			ubSt, ubBody = trimRespForCandidateGo(cal, br)
		}
	}
	uaSt, uaBody := 0, ""
	if r.roleASess.isActive() {
		if ur, e := r.doRoleRequest(method, targetU, reqCType, reqBody, r.roleASess, baseExtraHdrs, false); e == nil {
			uaSt, uaBody = trimRespForCandidateGo(cal, ur)
		}
	}
	admSt, admBody := 0, ""
	if r.adminSess.isActive() {
		if ar, e := r.doRoleRequest(method, targetU, reqCType, reqBody, r.adminSess, baseExtraHdrs, false); e == nil {
			admSt, admBody = trimRespForCandidateGo(cal, ar)
		}
	}
	r.emitCandidate(AuthzOwnershipCandidate{
		Method:      method,
		URL:         targetU,
		Endpoint:    pu.RequestURI(),
		AdminStatus: admSt,
		UserAStatus: uaSt,
		UserBStatus: ubSt,
		AnonStatus:  anonSt,
		BaseJitter:  cal.thresh / 4,
		AdminBody:   admBody,
		UserABody:   uaBody,
		UserBBody:   ubBody,
		AnonBody:    anonBody,
	})
}

func (r *statefulAuthzRunner) verifyOidcAndAuthorizeSurface(baseURL string) {
	bu, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || !r.isAllowedScope(bu) {
		return
	}
	orig := dastOriginKey(bu)
	if !r.markSeen("oidc:" + orig) {
		return
	}
	authzEndpoints := []string{}
	oidcU := strings.TrimRight(baseURL, "/") + "/.well-known/openid-configuration"
	if resp, e := r.doRoleRequest("GET", oidcU, "", nil, nil, nil, false); e == nil && resp.Status == 200 {
		bodyStr := string(resp.Body)
		if strings.Contains(bodyStr, `"issuer"`) {
			r.mu.Lock()
			r.observedItems = append(r.observedItems, AuthzObservedItem{
				Kind:  "OIDC",
				Asset: oidcU,
				Value: bodyStr,
			})
			r.mu.Unlock()
			var doc map[string]any
			if json.Unmarshal(resp.Body, &doc) == nil {
				if ae, ok := doc["authorization_endpoint"].(string); ok && strings.TrimSpace(ae) != "" {
					authzEndpoints = append(authzEndpoints, strings.TrimSpace(ae))
				}
			}
		}
	}
	for _, ep := range r.req.Endpoints {
		ul := strings.ToLower(ep.URL)
		if strings.Contains(ul, "/oauth/authorize") || strings.Contains(ul, "/oauth2/authorize") || strings.Contains(ul, "/openid-connect/auth") {
			authzEndpoints = append(authzEndpoints, strings.TrimSpace(ep.URL))
		}
	}
	activeSess := r.roleASess
	if !activeSess.isActive() && r.adminSess.isActive() {
		activeSess = r.adminSess
	}
	for _, aeRaw := range authzEndpoints {
		aeParsed, errAE := url.Parse(aeRaw)
		if errAE != nil || aeParsed.Scheme == "" || aeParsed.Host == "" || !r.isAllowedScope(aeParsed) {
			continue
		}
		aeBase := aeParsed.Scheme + "://" + aeParsed.Host + aeParsed.Path
		if !r.markSeen("oauth_redir:" + aeBase) {
			continue
		}
		origQ := aeParsed.Query()
		clientID := strings.TrimSpace(origQ.Get("client_id"))
		if clientID == "" {
			clientID = "web"
		}
		diagQ := url.Values{}
		diagQ.Set("response_type", "code")
		diagQ.Set("client_id", clientID)
		if sc := strings.TrimSpace(origQ.Get("scope")); sc != "" {
			diagQ.Set("scope", sc)
		}
		diagQ.Set("redirect_uri", "https://oauth-diag.deadhand.invalid/cb")
		diagQ.Set("state", "spdiag1")
		diagU := aeBase + "?" + diagQ.Encode()
		var sessForOidc *authzRoleSession
		if dastOriginKey(aeParsed) == orig {
			sessForOidc = activeSess
		}
		resp, err := r.doRoleRequest("GET", diagU, "", nil, sessForOidc, nil, false)
		if err != nil || resp.Status < 301 || resp.Status > 308 || resp.Location == "" {
			continue
		}
		locU, errL := url.Parse(resp.Location)
		if errL != nil || !strings.EqualFold(locU.Hostname(), "oauth-diag.deadhand.invalid") {
			continue
		}
		qParams, _ := url.ParseQuery(locU.RawQuery)
		fParams, _ := url.ParseQuery(locU.Fragment)
		hasErr := qParams.Get("error") != "" || fParams.Get("error") != ""
		hasGrant := qParams.Get("code") != "" || qParams.Get("access_token") != "" || qParams.Get("id_token") != "" ||
			fParams.Get("code") != "" || fParams.Get("access_token") != "" || fParams.Get("id_token") != ""
		if !hasErr && hasGrant {
			r.emitFinding(ActiveDastFinding{
				Agent:       "DEADHAND-Schema",
				Title:       fmt.Sprintf("[CONFIRMED] Unvalidated OAuth2 redirect_uri Code Issuance (%s)", aeBase),
				Category:    "OAuth2 / OIDC Redirect Validation",
				Severity:    "High",
				CVSS:        8.1,
				Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N",
				CWE:         "CWE-601",
				OWASP:       "A07:2021 - Identification and Authentication Failures",
				Asset:       aeBase,
				Evidence:    fmt.Sprintf("HTTP %d Location: %s", resp.Status, resp.Location),
				RootCause:   "OAuth2 avtorizatsiya serveri tasdiqlanmagan tashqi redirect_uri ga code/token qaytarmoqda.",
				Remediation: "OAuth2 client uchun qat'iy exact-match redirect_uri ro'yxatini va PKCE S256 tekshiruvini yoqing.",
				QoD:         96,
			})
		}
	}
}

func isQuotaExhaustedResponseGo(status int, body []byte) bool {
	if status == 400 || status == 409 || status == 422 || status == 429 {
		return true
	}
	if status >= 200 && status < 300 {
		low := strings.ToLower(string(body))
		for _, k := range []string{`"already_used"`, `"already redeemed"`, `"insufficient"`, `"quota_exceeded"`, `"limit reached"`, `"conflict"`} {
			if strings.Contains(low, k) {
				return true
			}
		}
	}
	return false
}

func (r *statefulAuthzRunner) verifyIdempotencyBarrierCandidate(rc AuthzRaceCandidate) {
	targetU := strings.TrimSpace(rc.URL)
	if targetU == "" || isSessionDestructiveRouteGo(targetU) {
		return
	}
	pu, err := url.Parse(targetU)
	if err != nil || !r.isAllowedScope(pu) || !r.markSeen("barrier:"+targetU) {
		return
	}
	workers := rc.Workers
	if workers < 3 || workers > 16 {
		workers = 6
	}
	method := strings.ToUpper(strings.TrimSpace(rc.Method))
	if method == "" {
		method = "POST"
	}
	cType := strings.TrimSpace(rc.ContentType)
	if cType == "" && rc.Body != "" {
		cType = "application/json"
	}
	activeSess := r.roleASess
	if !activeSess.isActive() && r.adminSess.isActive() {
		activeSess = r.adminSess
	}

	var readyWg, doneWg sync.WaitGroup
	releaseGate := make(chan struct{})
	wakeNs := make([]int64, workers)
	resps := make([]*dastHttpResp, workers)
	readyWg.Add(workers)
	doneWg.Add(workers)
	tGate0 := time.Now()
	for i := 0; i < workers; i++ {
		go func(idx int) {
			defer doneWg.Done()
			readyWg.Done()
			<-releaseGate
			wakeNs[idx] = time.Since(tGate0).Nanoseconds()
			resp, e := r.doRoleRequest(method, targetU, cType, []byte(rc.Body), activeSess, rc.Headers, false)
			if e == nil {
				resps[idx] = resp
			}
		}(i)
	}
	readyWg.Wait()
	close(releaseGate)
	doneWg.Wait()

	ok2xx, conflict4xx := 0, 0
	var minNs, maxNs int64 = 1<<62 - 1, 0
	tel := AuthzRaceTelemetry{URL: targetU, Workers: workers}
	for i := 0; i < workers; i++ {
		if wakeNs[i] < minNs {
			minNs = wakeNs[i]
		}
		if wakeNs[i] > maxNs {
			maxNs = wakeNs[i]
		}
		rp := resps[i]
		if rp == nil {
			continue
		}
		isConf := isQuotaExhaustedResponseGo(rp.Status, rp.Body)
		recSt := rp.Status
		if isConf && recSt < 400 {
			recSt = 409
		}
		tel.BurstUs = append(tel.BurstUs, rp.ElapsedUs)
		tel.BurstStatuses = append(tel.BurstStatuses, recSt)
		tel.BurstLengths = append(tel.BurstLengths, len(rp.Body))
		if isConf {
			conflict4xx++
		} else if rp.Status >= 200 && rp.Status < 300 && !isAuthzErrorEnvelopeGo(string(rp.Body)) {
			ok2xx++
		}
	}
	if postResp, ePost := r.doRoleRequest(method, targetU, cType, []byte(rc.Body), activeSess, rc.Headers, false); ePost == nil {
		if isQuotaExhaustedResponseGo(postResp.Status, postResp.Body) {
			conflict4xx++
			tel.BurstUs = append(tel.BurstUs, postResp.ElapsedUs)
			tel.BurstStatuses = append(tel.BurstStatuses, 409)
			tel.BurstLengths = append(tel.BurstLengths, len(postResp.Body))
		}
	}
	if maxNs >= minNs {
		tel.GateSpreadUs = (maxNs - minNs) / 1000
	}
	tel.Ok2xx = ok2xx
	tel.Conflict4xx = conflict4xx
	r.mu.Lock()
	r.raceStats = append(r.raceStats, tel)
	r.mu.Unlock()

	if ok2xx >= 2 && conflict4xx >= 1 {
		r.emitFinding(ActiveDastFinding{
			Agent:       "DEADHAND-Runtime",
			Title:       fmt.Sprintf("[CONFIRMED] Non-Atomic State Transition Under Concurrent Barrier (%s)", targetU),
			Category:    "Concurrency / TOCTOU State Integrity",
			Severity:    "High",
			CVSS:        8.1,
			Vector:      "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:H/A:L",
			CWE:         "CWE-362",
			OWASP:       "A04:2021 - Insecure Design",
			Asset:       targetU,
			Evidence:    fmt.Sprintf("Synchronized %d-worker barrier (spread=%dus) -> %dx 2xx accepted before quota/conflict lock (%dx 4xx)", workers, tel.GateSpreadUs, ok2xx, conflict4xx),
			RootCause:   "Holatni o'zgartiruvchi operatsiyada atomik tranzaksiya yoki qator darajasidagi bloklash (row-level lock) yo'q.",
			Remediation: "Tranzaksiya ichida `SELECT ... FOR UPDATE` yoki atomik `UPDATE ... WHERE used = false` shartini ishlating.",
			QoD:         96,
		})
	}
}

func RunStandaloneAuthzEngineGo(req AuthzEngineRequest) AuthzEngineReport {
	runner := newStatefulAuthzRunner(req)
	if runner.client != nil {
		defer runner.client.CloseIdleConnections()
	}
	runner.bootstrapRoleSessionLogin(runner.adminSess, req.AdminLogin)
	runner.bootstrapRoleSessionLogin(runner.roleASess, req.RoleALogin)
	runner.bootstrapRoleSessionLogin(runner.roleBSess, req.RoleBLogin)

	runner.collectSampleRecordIDs(req.Endpoints)

	conc := req.Concurrency
	if conc < 1 || conc > 16 {
		conc = 6
	}
	maxEp := req.MaxEndpoints
	if maxEp <= 0 {
		maxEp = 48
	} else if maxEp > 256 {
		maxEp = 256
	}
	epCap := len(req.Endpoints)
	if epCap > maxEp {
		epCap = maxEp
	}
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	for i := 0; i < epCap; i++ {
		ep := req.Endpoints[i]
		wg.Add(1)
		go func(item ActiveDastEndpointInput) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			runner.evalSingleRouteRBAC(item)
		}(ep)
	}
	wg.Wait()

	svcSeen := make(map[string]bool)
	for _, s := range req.HttpServices {
		if strings.TrimSpace(s) != "" && !svcSeen[s] && len(svcSeen) < 12 {
			svcSeen[s] = true
			runner.verifyOidcAndAuthorizeSurface(s)
			runner.verifyGrpcWebOriginReflectionGo(s)
		}
	}
	for _, ep := range req.Endpoints {
		if pu, err := url.Parse(ep.URL); err == nil && pu.Scheme != "" && pu.Host != "" {
			orig := pu.Scheme + "://" + pu.Host
			if !svcSeen[orig] && len(svcSeen) < 12 {
				svcSeen[orig] = true
				runner.verifyOidcAndAuthorizeSurface(orig)
				runner.verifyGrpcWebOriginReflectionGo(orig)
			}
		}
	}

	raceList := append([]AuthzRaceCandidate{}, req.RaceCandidates...)
	for _, ep := range req.Endpoints {
		for _, rt := range ep.RiskTags {
			rtl := strings.ToLower(rt)
			if rtl == "race_candidate" || rtl == "idempotency_check" {
				raceList = append(raceList, AuthzRaceCandidate{URL: ep.URL, Method: ep.Method, Workers: 6})
				break
			}
		}
	}
	for i, rc := range raceList {
		if i >= 8 {
			break
		}
		runner.verifyIdempotencyBarrierCandidate(rc)
	}

	return AuthzEngineReport{
		ABI:                 1000,
		EndpointsProbed:     epCap,
		SkippedLogoutRoutes: runner.skippedLogout,
		SessionsBootstraped: runner.sessionsReady,
		TokensRefreshed:     runner.tokensRefreshed,
		LatencySamplesUs:    runner.latSamplesUs,
		Findings:            runner.findings,
		OwnershipCandidates: runner.candidates,
		ObservedAuthItems:   runner.observedItems,
		RaceTelemetry:       runner.raceStats,
	}
}

func RunStandaloneAuthzEngineFromFileGo(jsonPath string) (AuthzEngineReport, error) {
	raw, err := readJsonFileOrStdinGo(jsonPath)
	if err != nil {
		return AuthzEngineReport{}, err
	}
	var req AuthzEngineRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return AuthzEngineReport{}, err
	}
	return RunStandaloneAuthzEngineGo(req), nil
}












