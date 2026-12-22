// DEADHAND Native Go Reverse-Proxy Routing Parity & Deep OAuth2/OIDC/JWKS Verifier (ABI=1000)
// SPDX-License-Identifier: MIT
// Strictly read-only, cache-isolated RFC 3986 edge-vs-origin path normalization & cache-key
// discrepancy auditor (CWE-436, CWE-525) + RFC 8414 / RFC 7517 / RFC 7636 OAuth2/OIDC & JOSE
// public key hygiene & Dual-Baseline JWT signature-verification posture verifier.
package main

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"time"
)

type ProxyOidcParityReqGo struct {
	HttpServices       []string                  `json:"http_services,omitempty"`
	Endpoints          []ActiveDastEndpointInput `json:"endpoints,omitempty"`
	BearerToken        string                    `json:"bearer_token,omitempty"`
	AuthHeaders        map[string]string         `json:"auth_headers,omitempty"`
	OidcJwtOnly        bool                      `json:"oidc_jwt_only,omitempty"`
	SkipUnkeyedCache   bool                      `json:"skip_unkeyed_cache,omitempty"`
	SkipOidcDiscovery  bool                      `json:"skip_oidc_discovery,omitempty"`
	CandidatePathsOnly bool                      `json:"candidate_paths_only,omitempty"`
	VHostIPMap         map[string]string         `json:"vhost_ip_map,omitempty"`
	InScopeHosts       []string                  `json:"in_scope_hosts,omitempty"`
	OutOfScope         []string                  `json:"out_of_scope,omitempty"`
	ProxyURL           string                    `json:"proxy_url,omitempty"`
	TimeoutMs          int                       `json:"timeout_ms,omitempty"`
}

type ProxyOidcParityReportGo struct {
	ABI             int                 `json:"abi"`
	OK              bool                `json:"ok"`
	Error           string              `json:"error,omitempty"`
	OriginsAudited  int                 `json:"origins_audited"`
	OIDCDocsAudited int                 `json:"oidc_docs_audited"`
	JWKSKeysAudited int                 `json:"jwks_keys_audited"`
	RequestsSent    int                 `json:"requests_sent"`
	Findings        []ActiveDastFinding `json:"findings"`
}

type parityOriginCalGo struct {
	b1Status   int
	b2Status   int
	baseLen    int
	baseJitter int
	tol        int
	baseCT     string
	baseTitle  string
	structHash uint64
	b1Sha256   string
	b2Sha256   string
	normJsonB1 string
	normJsonB2 string
	rootStatus int
	rootLen    int
	rootSha256 string
	rootTitle  string
	soft200    bool
}

var (
	reParityHtmlTitleGo = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	jwkPrivateFieldsGo  = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"}
)

func extractHtmlTitleLowerParityGo(body []byte) string {
	lim := len(body)
	if lim > 32768 {
		lim = 32768
	}
	if lim == 0 {
		return ""
	}
	m := reParityHtmlTitleGo.FindSubmatch(body[:lim])
	if len(m) > 1 {
		t := strings.Join(strings.Fields(strings.ToLower(string(m[1]))), " ")
		if len(t) > 120 {
			t = t[:120]
		}
		return t
	}
	return ""
}

func isLoopbackHostOnlyParityGo(host string) bool {
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func isHtmlLoginFallbackParityGo(body []byte) bool {
	lim := len(body)
	if lim > 16384 {
		lim = 16384
	}
	low := strings.ToLower(string(body[:lim]))
	return strings.Contains(low, "<form") &&
		(strings.Contains(low, `type="password"`) || strings.Contains(low, `type='password'`))
}

func appendCacheBusterParityGo(rawURL string) string {
	cb := randomHexNonceGo(6)
	if strings.Contains(rawURL, "?") {
		return rawURL + "&_dh_cb=" + cb
	}
	return rawURL + "?_dh_cb=" + cb
}

func isParitySoft200MatchGo(sc int, hdr http.Header, body []byte, cal parityOriginCalGo) bool {
	if sc != 200 {
		return false
	}
	sha := fullSha256HexGo(body)
	if sha == cal.b1Sha256 || sha == cal.b2Sha256 {
		return true
	}
	if _, normJ := parseSafeJsonRespGo(sc, hdr, body); normJ != "" {
		if normJ == cal.normJsonB1 || normJ == cal.normJsonB2 {
			return true
		}
	}
	if !cal.soft200 {
		return false
	}
	ct := ""
	if hdr != nil {
		ct = ctMajorGo(hdr.Get("Content-Type"))
	}
	if absIntGo(len(body)-cal.baseLen) <= cal.tol && (cal.baseCT == "" || ct == cal.baseCT) {
		return true
	}
	title := extractHtmlTitleLowerParityGo(body)
	if cal.baseTitle != "" && title == cal.baseTitle && absIntGo(len(body)-cal.baseLen) <= cal.tol*2 {
		return true
	}
	if cal.structHash != 0 && structuralHashWebBfsGo(body) == cal.structHash &&
		(cal.baseCT == "" || ct == cal.baseCT) {
		return true
	}
	return false
}

func decodeBase64UrlLooseGo(s string) ([]byte, error) {
	tr := strings.TrimSpace(s)
	if tr == "" {
		return nil, fmt.Errorf("empty_b64")
	}
	trNoPad := strings.TrimRight(tr, "=")
	if b, err := base64.RawURLEncoding.DecodeString(trNoPad); err == nil {
		return b, nil
	}
	if rem := len(trNoPad) % 4; rem != 0 {
		trNoPad += strings.Repeat("=", 4-rem)
	}
	return base64.URLEncoding.DecodeString(trNoPad)
}

func corruptJwtSignatureSegmentGo(rawJwt string) (string, bool) {
	parts := strings.Split(strings.TrimSpace(rawJwt), ".")
	if len(parts) != 3 || len(parts[0]) < 4 || len(parts[1]) < 4 || len(parts[2]) < 8 {
		return "", false
	}
	hdrBytes, err := decodeBase64UrlLooseGo(parts[0])
	if err != nil {
		return "", false
	}
	var hdrMap map[string]any
	if json.Unmarshal(hdrBytes, &hdrMap) != nil {
		return "", false
	}
	algS, _ := hdrMap["alg"].(string)
	if algS == "" || strings.EqualFold(strings.TrimSpace(algS), "none") {
		return "", false
	}
	sigRunes := []byte(parts[2])
	flipChar := func(c byte) byte {
		switch c {
		case 'A':
			return 'B'
		case 'B':
			return 'C'
		case 'a':
			return 'b'
		case '1':
			return '2'
		default:
			return 'A'
		}
	}
	mid1 := len(sigRunes) / 3
	mid2 := (len(sigRunes) * 2) / 3
	if mid2 == mid1 && mid2+1 < len(sigRunes) {
		mid2++
	}
	sigRunes[mid1] = flipChar(sigRunes[mid1])
	sigRunes[mid2] = flipChar(sigRunes[mid2])
	mutated := parts[0] + "." + parts[1] + "." + string(sigRunes)
	if mutated == strings.TrimSpace(rawJwt) {
		return "", false
	}
	return mutated, true
}

func extractBearerTokenFromReqGo(req ProxyOidcParityReqGo) string {
	cand := strings.TrimSpace(req.BearerToken)
	if cand == "" {
		for hk, hv := range req.AuthHeaders {
			if strings.EqualFold(strings.TrimSpace(hk), "Authorization") {
				v := strings.TrimSpace(hv)
				if len(v) > 7 && strings.EqualFold(v[:7], "Bearer ") {
					cand = strings.TrimSpace(v[7:])
					break
				}
			}
		}
	}
	if len(cand) > 7 && strings.EqualFold(cand[:7], "Bearer ") {
		cand = strings.TrimSpace(cand[7:])
	}
	if strings.Count(cand, ".") == 2 {
		return cand
	}
	return ""
}

func jsonTopLevelKeysSignatureGo(raw []byte) (string, bool) {
	var obj map[string]any
	if json.Unmarshal(bytes.TrimSpace(raw), &obj) != nil || len(obj) == 0 {
		return "", false
	}
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return strings.Join(keys, ","), true
}

func AuditProxyRoutingAndOidcPostureGo(req ProxyOidcParityReqGo) ProxyOidcParityReportGo {
	prevGC := debug.SetGCPercent(50)
	defer func() {
		runtime.GC()
		debug.SetGCPercent(prevGC)
	}()

	tMs := req.TimeoutMs
	if tMs < 300 || tMs > 10000 {
		tMs = 2500
	}

	var explicitTargets []string
	explicitTargets = append(explicitTargets, req.HttpServices...)
	for _, ep := range req.Endpoints {
		if u := strings.TrimSpace(ep.URL); u != "" {
			explicitTargets = append(explicitTargets, u)
		}
	}
	if len(explicitTargets) == 0 {
		return ProxyOidcParityReportGo{ABI: 1000, OK: true, Findings: []ActiveDastFinding{}}
	}

	dialer := &net.Dialer{Timeout: time.Duration(tMs) * time.Millisecond, KeepAlive: 2 * time.Second}
	dialFn, rawPx, hasProxy, _, _ := buildScopedSafeDialContextGo(
		dialer, req.ProxyURL, req.InScopeHosts, req.OutOfScope, explicitTargets, req.VHostIPMap,
	)
	tr := &http.Transport{
		DialContext:           dialFn,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12},
		MaxIdleConns:          8,
		MaxIdleConnsPerHost:   2,
		ResponseHeaderTimeout: time.Duration(tMs) * time.Millisecond,
		DisableKeepAlives:     true,
	}
	defer tr.CloseIdleConnections()

	if hasProxy && resolveProxyHostPortGo(rawPx) == "" {
		return ProxyOidcParityReportGo{
			ABI:      1000,
			OK:       false,
			Error:    "proxy_fail_closed: invalid_proxy_url",
			Findings: []ActiveDastFinding{},
		}
	}
	configureTransportProxyFailClosedGo(tr, rawPx)

	client := &http.Client{
		Transport: tr,
		Timeout:   time.Duration(tMs) * time.Millisecond,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	allowedOriginHosts := make(map[string]bool)
	var origins []string
	seenOrigin := make(map[string]bool)
	endpointsByOrigin := make(map[string][]string)

	registerTargetURL := func(rawU string, isEndpoint bool) {
		pu, err := url.Parse(strings.TrimSpace(rawU))
		if err != nil || pu == nil || (pu.Scheme != "http" && pu.Scheme != "https") || pu.Host == "" {
			return
		}
		hl := normalizeHostTokenGo(strings.Trim(pu.Hostname(), "[]"))
		if hl == "" || isCloudMetadataAddrGo(hl) {
			return
		}
		if (len(req.InScopeHosts) > 0 || len(req.OutOfScope) > 0) &&
			!isHostInScopeReconGo(hl, req.InScopeHosts, req.OutOfScope) {
			return
		}
		orig := canonicalOriginKeyGo(pu)
		if orig == "" {
			return
		}
		allowedOriginHosts[hl] = true
		if !seenOrigin[orig] && len(origins) < 16 {
			seenOrigin[orig] = true
			origins = append(origins, orig)
		}
		if isEndpoint && pu.Path != "" && pu.Path != "/" {
			endpointsByOrigin[orig] = append(endpointsByOrigin[orig], pu.Path)
		}
	}

	for _, s := range req.HttpServices {
		registerTargetURL(s, false)
	}
	for _, ep := range req.Endpoints {
		registerTargetURL(ep.URL, true)
	}

	reqSent := 0
	doGet := func(targetURL string, hdrs map[string]string, noStore bool) (int, http.Header, []byte) {
		pu, err := url.Parse(strings.TrimSpace(targetURL))
		if err != nil || pu == nil || pu.Host == "" {
			return 0, nil, nil
		}
		hl := normalizeHostTokenGo(strings.Trim(pu.Hostname(), "[]"))
		if hl == "" || isCloudMetadataAddrGo(hl) {
			return 0, nil, nil
		}
		if len(req.InScopeHosts) > 0 || len(req.OutOfScope) > 0 {
			if !isHostInScopeReconGo(hl, req.InScopeHosts, req.OutOfScope) {
				return 0, nil, nil
			}
		} else if !allowedOriginHosts[hl] {
			return 0, nil, nil
		}
		hReq, rErr := http.NewRequest("GET", targetURL, nil)
		if rErr != nil {
			return 0, nil, nil
		}
		hReq.Header.Set("User-Agent", "DEADHAND-ParityVerifier/0.1.0")
		hReq.Header.Set("Accept-Encoding", "identity")
		if noStore {
			hReq.Header.Set("Cache-Control", "no-store, no-cache, max-age=0, private")
			hReq.Header.Set("Pragma", "no-cache")
		}
		for hk, hv := range hdrs {
			kTrim := strings.TrimSpace(hk)
			vTrim := strings.TrimSpace(hv)
			if kTrim == "" || vTrim == "" || strings.EqualFold(kTrim, "Proxy-Authorization") {
				continue
			}
			if strings.EqualFold(kTrim, "Host") {
				hReq.Host = vTrim
			} else {
				hReq.Header.Set(kTrim, vTrim)
			}
		}
		reqSent++
		resp, dErr := client.Do(hReq)
		if dErr != nil {
			return 0, nil, nil
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 65536))
		return resp.StatusCode, resp.Header, b
	}

	findings := make([]ActiveDastFinding, 0, 8)
	seenFindingKey := make(map[string]bool)
	emitFinding := func(f ActiveDastFinding) {
		k := f.CWE + "|" + f.Title + "|" + f.Asset
		if !seenFindingKey[k] {
			seenFindingKey[k] = true
			findings = append(findings, f)
		}
	}

	bearerTok := extractBearerTokenFromReqGo(req)
	originsAudited := 0
	oidcDocsAudited := 0
	jwksKeysAudited := 0

	for _, orig := range origins {
		epList := endpointsByOrigin[orig]
		needPath := !req.OidcJwtOnly && (!req.CandidatePathsOnly || len(epList) > 0)
		needCache := !req.OidcJwtOnly && !req.SkipUnkeyedCache
		jwtOnlyMode := req.OidcJwtOnly || req.SkipOidcDiscovery
		needOidc := !jwtOnlyMode || bearerTok != ""
		if !needPath && !needCache && !needOidc {
			continue
		}
		uCal1 := appendCacheBusterParityGo(orig + "/deadhand-parity-cal-" + randomHexNonceGo(5))
		uCal2 := appendCacheBusterParityGo(orig + "/deadhand-parity-cal-" + randomHexNonceGo(5))
		st1, hdr1, b1 := doGet(uCal1, nil, true)
		if st1 == 0 {
			continue
		}
		st2, hdr2, b2 := doGet(uCal2, nil, true)
		if st2 == 0 {
			continue
		}
		originsAudited++

		baseLen := (len(b1) + len(b2)) / 2
		jit := absIntGo(len(b1) - len(b2))
		tol := 500
		if jit*4 > tol {
			tol = jit * 4
		}
		if int(float64(baseLen)*0.12) > tol {
			tol = int(float64(baseLen) * 0.12)
		}
		_, normJ1 := parseSafeJsonRespGo(st1, hdr1, b1)
		_, normJ2 := parseSafeJsonRespGo(st2, hdr2, b2)
		baseCT := ""
		if hdr1 != nil {
			baseCT = ctMajorGo(hdr1.Get("Content-Type"))
		}
		stRoot, _, bRoot := doGet(appendCacheBusterParityGo(orig+"/"), nil, true)
		cal := parityOriginCalGo{
			b1Status:   st1,
			b2Status:   st2,
			baseLen:    baseLen,
			baseJitter: jit,
			tol:        tol,
			baseCT:     baseCT,
			baseTitle:  extractHtmlTitleLowerParityGo(b1),
			structHash: structuralHashWebBfsGo(b1),
			b1Sha256:   fullSha256HexGo(b1),
			b2Sha256:   fullSha256HexGo(b2),
			normJsonB1: normJ1,
			normJsonB2: normJ2,
			rootStatus: stRoot,
			rootLen:    len(bRoot),
			rootSha256: fullSha256HexGo(bRoot),
			rootTitle:  extractHtmlTitleLowerParityGo(bRoot),
			soft200:    st1 == 200 && st2 == 200,
		}

		if needPath {
			auditOriginPathNormalizationParityGo(orig, epList, req.CandidatePathsOnly, cal, doGet, emitFinding)
		}
		if needCache {
			auditOriginUnkeyedCacheDiscrepancyGo(orig, doGet, emitFinding)
		}
		if needOidc {
			docsN, keysN, _ := auditOriginOidcJwksAndJwtPostureGo(
				orig, epList, bearerTok, jwtOnlyMode, nil, nil, cal, doGet, emitFinding,
			)
			oidcDocsAudited += docsN
			jwksKeysAudited += keysN
		}
	}

	return ProxyOidcParityReportGo{
		ABI:             1000,
		OK:              true,
		OriginsAudited:  originsAudited,
		OIDCDocsAudited: oidcDocsAudited,
		JWKSKeysAudited: jwksKeysAudited,
		RequestsSent:    reqSent,
		Findings:        findings,
	}
}

type parityDoGetFnGo func(targetURL string, hdrs map[string]string, noStore bool) (int, http.Header, []byte)

func auditOriginPathNormalizationParityGo(
	orig string,
	epPaths []string,
	candidatePathsOnly bool,
	cal parityOriginCalGo,
	doGet parityDoGetFnGo,
	emit func(ActiveDastFinding),
) {
	var candPaths []string
	if !candidatePathsOnly {
		candPaths = []string{
			"/internal", "/admin", "/api/admin", "/actuator",
			"/metrics", "/console", "/debug", "/swagger-ui.html",
		}
	}
	seenP := make(map[string]bool, len(candPaths)+len(epPaths))
	for _, cp := range candPaths {
		seenP[cp] = true
	}
	for _, epP := range epPaths {
		cl := "/" + strings.Trim(strings.TrimSpace(epP), "/")
		if cl != "/" && !seenP[cl] && len(candPaths) < 16 {
			seenP[cl] = true
			candPaths = append(candPaths, cl)
		}
	}
	if len(candPaths) == 0 {
		return
	}

	negPath := "/deadhand-neg-" + randomHexNonceGo(5)
	stXo, _, _ := doGet(
		appendCacheBusterParityGo(orig+"/"),
		map[string]string{"X-Original-URL": negPath},
		true,
	)
	supportsXOrig := (stXo == 400 || stXo == 404) && cal.rootStatus != stXo
	stXr, _, _ := doGet(
		appendCacheBusterParityGo(orig+"/"),
		map[string]string{"X-Rewrite-URL": negPath},
		true,
	)
	supportsXRewrite := (stXr == 400 || stXr == 404) && cal.rootStatus != stXr

	type normTransformGo struct {
		label   string
		buildFn func(cleanPath string) (string, map[string]string)
	}
	relDotSemi := "/" + "api/.." + ";/"
	transforms := []normTransformGo{
		{
			label: "RFC3986 Matrix Parameter (;dhp=1)",
			buildFn: func(cleanP string) (string, map[string]string) {
				return orig + "/" + cleanP + ";dhp=1", nil
			},
		},
		{
			label: "RFC3986 Mid-Segment Matrix Parameter (/<first>;dhp=1/<rest>)",
			buildFn: func(cleanP string) (string, map[string]string) {
				if first, rest, hasSl := strings.Cut(cleanP, "/"); hasSl && first != "" && rest != "" {
					return orig + "/" + first + ";dhp=1/" + rest, nil
				}
				return orig + "/" + cleanP + ";dhp=1/", nil
			},
		},
		{
			label: "RFC3986 Dot-Segment Matrix Boundary (/api/..;/)",
			buildFn: func(cleanP string) (string, map[string]string) {
				return orig + relDotSemi + cleanP, nil
			},
		},
		{
			label: "RFC3986 Percent-Encoded Dot Segment (/%2e/)",
			buildFn: func(cleanP string) (string, map[string]string) {
				return orig + "/%2e/" + cleanP, nil
			},
		},
		{
			label: "RFC3986 Percent-Encoded Semicolon (%3bdhp=1)",
			buildFn: func(cleanP string) (string, map[string]string) {
				return orig + "/" + cleanP + "%3bdhp=1", nil
			},
		},
		{
			label: "Trailing-Dot Route Canonicalization (.)",
			buildFn: func(cleanP string) (string, map[string]string) {
				return orig + "/" + cleanP + ".", nil
			},
		},
		{
			label: "Format-Suffix Route Canonicalization (.json)",
			buildFn: func(cleanP string) (string, map[string]string) {
				return orig + "/" + cleanP + ".json", nil
			},
		},
		{
			label: "Unstripped Client-IP Header (X-Forwarded-For / X-Real-IP: 127.0.0.1)",
			buildFn: func(cleanP string) (string, map[string]string) {
				return orig + "/" + cleanP, map[string]string{
					"X-Forwarded-For": "127.0.0.1",
					"X-Real-IP":       "127.0.0.1",
				}
			},
		},
	}
	if supportsXOrig {
		transforms = append(transforms, normTransformGo{
			label: "Unstripped Header X-Original-URL",
			buildFn: func(cleanP string) (string, map[string]string) {
				return orig + "/", map[string]string{"X-Original-URL": "/" + cleanP}
			},
		})
	}
	if supportsXRewrite {
		transforms = append(transforms, normTransformGo{
			label: "Unstripped Header X-Rewrite-URL",
			buildFn: func(cleanP string) (string, map[string]string) {
				return orig + "/", map[string]string{"X-Rewrite-URL": "/" + cleanP}
			},
		})
	}

	for _, p := range candPaths {
		cleanP := strings.Trim(p, "/")
		if cleanP == "" {
			continue
		}
		directURL := orig + "/" + cleanP
		stDir, _, bDir := doGet(appendCacheBusterParityGo(directURL), nil, true)
		if stDir != 401 && stDir != 403 {
			continue
		}
		dirSha := fullSha256HexGo(bDir)

		for _, tf := range transforms {
			probeRaw, hdrs := tf.buildFn(cleanP)
			stP, hdrP, bP := doGet(appendCacheBusterParityGo(probeRaw), hdrs, true)
			if stP != 200 || len(bP) <= 32 {
				continue
			}
			if isParitySoft200MatchGo(stP, hdrP, bP, cal) ||
				isAuthzErrorEnvelopeGo(string(bP)) ||
				isHtmlLoginFallbackParityGo(bP) {
				continue
			}
			pSha := fullSha256HexGo(bP)
			if pSha == dirSha || pSha == cal.rootSha256 {
				continue
			}
			if cal.rootStatus == 200 && cal.rootTitle != "" &&
				extractHtmlTitleLowerParityGo(bP) == cal.rootTitle &&
				absIntGo(len(bP)-cal.rootLen) <= 64 {
				continue
			}
			// Mandatory negative sibling control: identical transform on non-existent sibling must NOT yield 200 match
			negClean := "deadhand-neg-" + randomHexNonceGo(4)
			negRaw, negHdrs := tf.buildFn(negClean)
			stNeg, hdrNeg, bNeg := doGet(appendCacheBusterParityGo(negRaw), negHdrs, true)
			if stNeg == 200 && !isParitySoft200MatchGo(stNeg, hdrNeg, bNeg, cal) &&
				(fullSha256HexGo(bNeg) == pSha || absIntGo(len(bNeg)-len(bP)) <= 24) {
				continue
			}

			emit(ActiveDastFinding{
				Agent:    "DEADHAND-Protocol",
				Title:    fmt.Sprintf("[CONFIRMED] Reverse-Proxy vs Origin Path-Normalization Discrepancy (%s)", "/"+cleanP),
				Category: "Proxy Routing & Normalization Parity (CWE-436)",
				Severity: "High",
				CVSS:     8.2,
				Vector:   "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
				CWE:      "CWE-436",
				OWASP:    "A01:2021 - Broken Access Control",
				Asset:    directURL,
				Evidence: fmt.Sprintf(
					"Direct GET %s -> HTTP %d (%dB) | %s -> HTTP 200 (%dB) | NegControl -> HTTP %d (Cache-Busted)",
					"/"+cleanP, stDir, len(bDir), tf.label, len(bP), stNeg,
				),
				RootCause: "Edge reverse-proxy va upstream ilova marshrutizatori RFC 3986 yo'l segmentlarini turlicha " +
					"normalizatsiya qilmoqda (CWE-436): proxy ACL qoidasi aylanib o'tilib, upstream marshrutiga ruxsat berildi.",
				Remediation: "Kirish nazoratini (ACL/AuthZ) bevosita backend ilova routerida majburiy tekshiring, " +
					"reverse-proxy da URI normalizatsiyasini yoqing va X-Original-URL / X-Rewrite-URL sarlavhalarini tozalang.",
				QoD: 96,
			})
			break
		}
	}
}

func auditOriginUnkeyedCacheDiscrepancyGo(
	orig string,
	doGet parityDoGetFnGo,
	emit func(ActiveDastFinding),
) {
	uB1 := appendCacheBusterParityGo(orig + "/")
	uB2 := appendCacheBusterParityGo(orig + "/")
	stB1, hdrB1, bodyB1 := doGet(uB1, nil, true)
	if stB1 == 0 || hdrB1 == nil {
		return
	}
	stB2, hdrB2, bodyB2 := doGet(uB2, nil, true)
	if stB2 != stB1 || hdrB2 == nil {
		return
	}
	baseJitter := absIntGo(len(bodyB1) - len(bodyB2))
	nonce := randomHexNonceGo(5)

	type unkeyedProbeGo struct {
		hdrName  string
		hdrVal   string
		tokenChk string
	}
	probes := []unkeyedProbeGo{
		{
			hdrName:  "X-Forwarded-Host",
			hdrVal:   "dh-ck-" + nonce + ".invalid",
			tokenChk: "dh-ck-" + nonce + ".invalid",
		},
		{
			hdrName:  "X-Forwarded-Prefix",
			hdrVal:   "/dh-pfx-" + nonce,
			tokenChk: "/dh-pfx-" + nonce,
		},
	}
	b1SurfLow := strings.ToLower(string(bodyB1) + "\n" + hdrB1.Get("Location"))
	b2SurfLow := strings.ToLower(string(bodyB2) + "\n" + hdrB2.Get("Location"))
	if origU, errU := url.Parse(orig); errU == nil && origU != nil && origU.Host != "" {
		httpsBase := "https://" + strings.ToLower(origU.Host)
		httpDown := "http://" + strings.ToLower(origU.Host)
		if strings.Contains(b1SurfLow, httpsBase) && !strings.Contains(b1SurfLow, httpDown) {
			probes = append(probes, unkeyedProbeGo{
				hdrName:  "X-Forwarded-Scheme",
				hdrVal:   "http",
				tokenChk: httpDown,
			})
		}
	}

	for _, pr := range probes {
		okB1, _ := isSharedCacheablePostureGo(hdrB1, pr.hdrName)
		if !okB1 {
			continue
		}
		tokLow := strings.ToLower(pr.tokenChk)
		if strings.Contains(b1SurfLow, tokLow) || strings.Contains(b2SurfLow, tokLow) {
			continue
		}
		uProbe := appendCacheBusterParityGo(orig + "/")
		stP, hdrP, bodyP := doGet(uProbe, map[string]string{pr.hdrName: pr.hdrVal}, true)
		if stP == 0 || hdrP == nil {
			continue
		}
		okP, cacheInd := isSharedCacheablePostureGo(hdrP, pr.hdrName)
		if !okP {
			continue
		}
		reflected, evMatch := extractCacheHeaderReflectionParityGo(stP, hdrP, bodyP, pr.tokenChk)
		if !reflected {
			continue
		}
		varyDisp := strings.Join(hdrP.Values("Vary"), ", ")
		if varyDisp == "" {
			varyDisp = "(none)"
		}
		emit(ActiveDastFinding{
			Agent:    "DEADHAND-Protocol",
			Title:    fmt.Sprintf("[CONFIRMED] Unkeyed %s Cache-Key Discrepancy (%s)", pr.hdrName, orig),
			Category: "Web Cache Key Discrepancy (CWE-525)",
			Severity: "High",
			CVSS:     7.5,
			Vector:   "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
			CWE:      "CWE-525",
			OWASP:    "A05:2021 - Security Misconfiguration",
			Asset:    orig,
			Evidence: fmt.Sprintf(
				"Isolated Cache-Key (%s | Vary: %s | Jitter: %dB) reflected %s='%s' in %s",
				cacheInd, varyDisp, baseJitter, pr.hdrName, pr.hdrVal, evMatch,
			),
			RootCause: fmt.Sprintf(
				"Umumiy keshlanuvchi javob %s sarlavhasini Vary kesh kalitiga kiritmasdan HTML atributi yoki Location yo'nalishida aks ettirmoqda (CWE-525).",
				pr.hdrName,
			),
			Remediation: fmt.Sprintf(
				"Reverse-proxy da %s sarlavhasini ishonchsiz mijozlardan qabul qilmang yoki Vary: %s / Cache-Control: private, no-store qo'llang.",
				pr.hdrName, pr.hdrName,
			),
			QoD: 94,
		})
	}
}

func stringSliceFromAnyParityGo(v any) ([]string, bool) {
	arr, ok := v.([]any)
	if !ok {
		return nil, false
	}
	out := make([]string, 0, len(arr))
	for _, it := range arr {
		if s, okS := it.(string); okS && strings.TrimSpace(s) != "" {
			out = append(out, strings.TrimSpace(s))
		}
	}
	return out, true
}

func auditOriginOidcJwksAndJwtPostureGo(
	orig string,
	epPaths []string,
	bearerTok string,
	jwtOnly bool,
	oidcOut map[string]string,
	oidcProbed map[string]bool,
	cal parityOriginCalGo,
	doGet parityDoGetFnGo,
	emit func(ActiveDastFinding),
) (int, int, bool) {
	if jwtOnly && bearerTok == "" {
		return 0, 0, false
	}
	metaURLs := []string{
		orig + "/.well-known/openid-configuration",
		orig + "/.well-known/oauth-authorization-server",
	}
	seenMeta := map[string]bool{metaURLs[0]: true, metaURLs[1]: true}
	if strings.Contains(orig, "://id.") || strings.Contains(orig, "://sso.") ||
		strings.Contains(orig, "://auth.") || strings.Contains(orig, "://keycloak.") {
		for _, rn := range []string{"master", "smart-realm", "main", "public"} {
			cand := orig + "/realms/" + rn + "/.well-known/openid-configuration"
			if !seenMeta[cand] && len(metaURLs) < 8 {
				seenMeta[cand] = true
				metaURLs = append(metaURLs, cand)
			}
		}
	}
	for _, epP := range epPaths {
		full := orig + "/" + strings.TrimLeft(epP, "/")
		if m := reKeycloakRealmGo.FindStringSubmatch(full); len(m) > 1 {
			cand := canonicalRealmBaseURLGo(m[1]) + "/.well-known/openid-configuration"
			if !seenMeta[cand] && len(metaURLs) < 8 {
				seenMeta[cand] = true
				metaURLs = append(metaURLs, cand)
			}
		}
	}

	seenIssuer := make(map[string]bool)
	seenJwksURL := make(map[string]bool)
	var discoveredUserinfo []string
	hasCrossOriginUserinfo := false
	docsAudited := 0
	keysAudited := 0

	for _, mu := range metaURLs {
		if oidcProbed != nil {
			oidcProbed[mu] = true
		}
		stM, hdrM, bM := doGet(
			appendCacheBusterParityGo(mu),
			map[string]string{"Accept": "application/json"},
			true,
		)
		if stM != 200 || len(bM) == 0 || isParitySoft200MatchGo(stM, hdrM, bM, cal) {
			continue
		}
		parsedAny, normM := parseSafeJsonRespGo(stM, hdrM, bM)
		if parsedAny == nil || (normM != "" && (normM == cal.normJsonB1 || normM == cal.normJsonB2)) {
			continue
		}
		doc, okObj := parsedAny.(map[string]any)
		if !okObj {
			continue
		}
		issuer, _ := doc["issuer"].(string)
		issuer = strings.TrimSpace(issuer)
		authEp, _ := doc["authorization_endpoint"].(string)
		tokEp, _ := doc["token_endpoint"].(string)
		jwksURI, _ := doc["jwks_uri"].(string)
		userEp, _ := doc["userinfo_endpoint"].(string)
		authEp = strings.TrimSpace(authEp)
		tokEp = strings.TrimSpace(tokEp)
		jwksURI = strings.TrimSpace(jwksURI)
		userEp = strings.TrimSpace(userEp)

		if issuer == "" || (authEp == "" && tokEp == "" && jwksURI == "") {
			continue
		}
		if oidcOut != nil {
			oidcOut[mu] = string(bM)
		}
		issKey := strings.ToLower(issuer)
		if seenIssuer[issKey] {
			continue
		}
		seenIssuer[issKey] = true
		docsAudited++
		if userEp != "" {
			discoveredUserinfo = append(discoveredUserinfo, userEp)
			if uEp, uErr := url.Parse(userEp); uErr == nil && uEp != nil {
				if uOrig := canonicalOriginKeyGo(uEp); uOrig != "" && uOrig != orig {
					hasCrossOriginUserinfo = true
				}
			}
		}
		if jwtOnly {
			continue
		}

		// B.1: PKCE S256 Enforcement Posture
		respTypes, hasRespTypes := stringSliceFromAnyParityGo(doc["response_types_supported"])
		supportsCode := !hasRespTypes
		var implicitLeaks []string
		for _, rt := range respTypes {
			toks := strings.Fields(strings.ToLower(rt))
			hasCodeTok := false
			hasAccessOrIdTok := false
			for _, t := range toks {
				if t == "code" {
					supportsCode = true
					hasCodeTok = true
				}
				if t == "token" || t == "id_token" {
					hasAccessOrIdTok = true
				}
			}
			// Flag implicit token leakage ("token", "id_token token", "code token", or pure implicit "id_token")
			if slicesContainTokenParityGo(toks, "token") || (!hasCodeTok && hasAccessOrIdTok) {
				implicitLeaks = append(implicitLeaks, rt)
			}
		}

		ccm, hasCCM := stringSliceFromAnyParityGo(doc["code_challenge_methods_supported"])
		hasS256 := false
		for _, m := range ccm {
			if strings.EqualFold(m, "S256") {
				hasS256 = true
				break
			}
		}
		tokAuthMethods, _ := stringSliceFromAnyParityGo(doc["token_endpoint_auth_methods_supported"])
		hasPublicNoneAuth := false
		for _, am := range tokAuthMethods {
			if strings.EqualFold(am, "none") {
				hasPublicNoneAuth = true
				break
			}
		}
		pkceReqFalse := false
		if pkReq, okB := doc["pkce_required"].(bool); okB && !pkReq {
			pkceReqFalse = true
		}
		if supportsCode && ((hasCCM && !hasS256) || (!hasCCM && hasPublicNoneAuth) || pkceReqFalse) {
			ccmDisp := strings.Join(ccm, ", ")
			if !hasCCM {
				ccmDisp = "(omitted with public 'none' client auth)"
			} else if ccmDisp == "" {
				ccmDisp = "(empty)"
			}
			emit(ActiveDastFinding{
				Agent:    "DEADHAND-Schema",
				Title:    fmt.Sprintf("[CONFIRMED] OAuth2/OIDC PKCE S256 Not Enforced (%s)", orig),
				Category: "OAuth2 / OIDC Configuration Posture (CWE-522)",
				Severity: "Medium",
				CVSS:     6.5,
				Vector:   "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:L/A:N",
				CWE:      "CWE-522",
				OWASP:    "A07:2021 - Identification and Authentication Failures",
				Asset:    mu,
				Evidence: fmt.Sprintf("issuer=%s | code_challenge_methods_supported=%s", issuer, ccmDisp),
				RootCause: "OAuth2/OIDC avtorizatsiya serveri RFC 7636 / RFC 9700 talab qiluvchi PKCE S256 " +
					"kod-tasdiqlash mexanizmini majburiy qilmagan yoki faqat 'plain' rejimni e'lon qilmoqda.",
				Remediation: "Authorization Server konfiguratsiyasida barcha avtorizatsiya kodi oqimlari uchun " +
					"`code_challenge_method=S256` ni majburiy qiling va `plain` usulini o'chiring.",
				QoD: 92,
			})
		}

		// B.2: Implicit Flow Token / ID_Token Fragment Leakage
		respModes, hasRespModes := stringSliceFromAnyParityGo(doc["response_modes_supported"])
		formPostOnly := hasRespModes && len(respModes) == 1 && strings.EqualFold(respModes[0], "form_post")
		if len(implicitLeaks) > 0 && !formPostOnly {
			emit(ActiveDastFinding{
				Agent:    "DEADHAND-Schema",
				Title:    fmt.Sprintf("[CONFIRMED] OAuth2/OIDC Implicit Flow Fragment Token Exposure (%s)", orig),
				Category: "OAuth2 / OIDC Configuration Posture (CWE-522)",
				Severity: "Medium",
				CVSS:     6.8,
				Vector:   "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N",
				CWE:      "CWE-522",
				OWASP:    "A07:2021 - Identification and Authentication Failures",
				Asset:    mu,
				Evidence: fmt.Sprintf("response_types_supported exposes implicit fragment grant(s): %s", strings.Join(implicitLeaks, ", ")),
				RootCause: "OIDC metama'lumotlari eskirgan OAuth 2.0 Implicit oqimini (`token` / `id_token` URL fragmentida) " +
					"yoqilgan holda qoldirgan; bu tokenlarning brauzer tarixi va Referer orqali sizishiga olib keladi.",
				Remediation: "OAuth2/OIDC provayderda Implicit grant (`token`, `id_token token`) turlarini o'chiring va " +
					"Authorization Code + PKCE (`S256`) oqimiga o'ting (RFC 9700).",
				QoD: 93,
			})
		}

		// B.3: HTTPS Issuer & Endpoint Transport Parity
		var cleartextFields []string
		origIsHTTPS := strings.HasPrefix(strings.ToLower(orig), "https://")
		for _, kv := range [][2]string{
			{"issuer", issuer},
			{"authorization_endpoint", authEp},
			{"token_endpoint", tokEp},
			{"userinfo_endpoint", userEp},
			{"jwks_uri", jwksURI},
		} {
			rawV := kv[1]
			if rawV == "" {
				continue
			}
			uEp, uErr := url.Parse(rawV)
			if uErr != nil || uEp == nil || uEp.Scheme == "" || uEp.Host == "" {
				continue
			}
			if strings.EqualFold(uEp.Scheme, "http") &&
				(!isLoopbackHostOnlyParityGo(uEp.Hostname()) || origIsHTTPS) {
				cleartextFields = append(cleartextFields, kv[0]+"="+rawV)
			}
		}
		if len(cleartextFields) > 0 {
			emit(ActiveDastFinding{
				Agent:    "DEADHAND-Schema",
				Title:    fmt.Sprintf("[CONFIRMED] OAuth2/OIDC Cleartext HTTP Transport Endpoint (%s)", orig),
				Category: "OAuth2 / OIDC Transport Integrity (CWE-295)",
				Severity: "High",
				CVSS:     7.5,
				Vector:   "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
				CWE:      "CWE-295",
				OWASP:    "A02:2021 - Cryptographic Failures",
				Asset:    mu,
				Evidence: "Non-HTTPS OIDC metadata URLs: " + strings.Join(cleartextFields, " | "),
				RootCause: "OIDC Discovery hujjatidagi `issuer` yoki token/avtorizatsiya endpointlari TLS shifrlashsiz " +
					"`http://` sxemasida e'lon qilingan (OpenID Connect Discovery 1.0 §3 talabiga zid).",
				Remediation: "Barcha OIDC `issuer`, `authorization_endpoint`, `token_endpoint` va `jwks_uri` manzillarini " +
					"qat'iy `https://` (TLS 1.2+) orqali xizmat qilishga sozlang.",
				QoD: 95,
			})
		}

		// B.4: Read-Only Authorization Endpoint redirect_uri Validation Check (CWE-601)
		if authEp != "" {
			if aeU, aeErr := url.Parse(authEp); aeErr == nil && aeU != nil && aeU.Host != "" {
				aeOrig := canonicalOriginKeyGo(aeU)
				if aeOrig == "" {
					aeOrig = aeU.Scheme + "://" + aeU.Host
				}
				aeBase := aeOrig + aeU.Path
				diagQ := url.Values{}
				diagQ.Set("response_type", "code")
				diagQ.Set("client_id", "web")
				diagQ.Set("redirect_uri", "https://oidc-diag.deadhand.invalid/cb")
				diagQ.Set("state", "dhdiag1")
				diagQ.Set("_dh_cb", randomHexNonceGo(5))
				stAe, hdrAe, _ := doGet(aeBase+"?"+diagQ.Encode(), nil, true)
				if stAe >= 301 && stAe <= 308 && hdrAe != nil {
					loc := strings.TrimSpace(hdrAe.Get("Location"))
					if locU, lErr := url.Parse(loc); lErr == nil && locU != nil &&
						strings.EqualFold(locU.Hostname(), "oidc-diag.deadhand.invalid") {
						emit(ActiveDastFinding{
							Agent:    "DEADHAND-Schema",
							Title:    fmt.Sprintf("[CONFIRMED] Unvalidated OAuth2 redirect_uri Redirect (%s)", aeBase),
							Category: "OAuth2 / OIDC Redirect Validation (CWE-601)",
							Severity: "High",
							CVSS:     8.1,
							Vector:   "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N",
							CWE:      "CWE-601",
							OWASP:    "A07:2021 - Identification and Authentication Failures",
							Asset:    aeBase,
							Evidence: fmt.Sprintf("HTTP %d Location: %s", stAe, truncateValidUTF8Go(loc, 140)),
							RootCause: "OAuth2 avtorizatsiya endpointi ro'yxatdan o'tmagan tashqi `redirect_uri` domeniga " +
								"3xx yo'naltirishni amalga oshirmoqda (CWE-601).",
							Remediation: "OAuth2 mijozlari uchun qat'iy exact-match `redirect_uri` tekshiruvini yoqing va " +
								"noto'g'ri `redirect_uri` kelganda 3xx redirect emas, balki lokal 400 xato sahifasi qaytaring.",
							QoD: 96,
						})
					}
				}
			}
		}

		// Collect JWKS URL from discovery metadata
		if jwksURI != "" && !seenJwksURL[jwksURI] {
			seenJwksURL[jwksURI] = true
			keysAudited += auditJwksEndpointHygieneGo(jwksURI, cal, doGet, emit)
		}
	}

	// Also probe canonical /.well-known/jwks.json if not already audited via discovery
	if !jwtOnly {
		fallbackJwks := orig + "/.well-known/jwks.json"
		if !seenJwksURL[fallbackJwks] {
			seenJwksURL[fallbackJwks] = true
			keysAudited += auditJwksEndpointHygieneGo(fallbackJwks, cal, doGet, emit)
		}
	}

	// B.6: Dual-Baseline Read-Only JWT Signature Verification Posture (CWE-347)
	if bearerTok != "" {
		auditJwtSignatureVerificationParityGo(orig, discoveredUserinfo, epPaths, bearerTok, cal, doGet, emit)
	}

	return docsAudited, keysAudited, hasCrossOriginUserinfo
}

func slicesContainTokenParityGo(items []string, target string) bool {
	for _, it := range items {
		if strings.EqualFold(it, target) {
			return true
		}
	}
	return false
}

func auditJwksEndpointHygieneGo(
	jwksURL string,
	cal parityOriginCalGo,
	doGet parityDoGetFnGo,
	emit func(ActiveDastFinding),
) int {
	stJ, hdrJ, bJ := doGet(
		appendCacheBusterParityGo(jwksURL),
		map[string]string{"Accept": "application/json"},
		true,
	)
	if stJ != 200 || len(bJ) == 0 || isParitySoft200MatchGo(stJ, hdrJ, bJ, cal) {
		return 0
	}
	parsedAny, normJ := parseSafeJsonRespGo(stJ, hdrJ, bJ)
	if parsedAny == nil || (normJ != "" && (normJ == cal.normJsonB1 || normJ == cal.normJsonB2)) {
		return 0
	}
	jObj, okObj := parsedAny.(map[string]any)
	if !okObj {
		return 0
	}
	rawKeys, okArr := jObj["keys"].([]any)
	if !okArr || len(rawKeys) == 0 {
		return 0
	}

	lim := len(rawKeys)
	if lim > 64 {
		lim = 64
	}
	audited := 0
	var privLeaks []string
	var weakRsa []string
	var badAlgUse []string

	for i := 0; i < lim; i++ {
		km, okM := rawKeys[i].(map[string]any)
		if !okM {
			continue
		}
		kty, _ := km["kty"].(string)
		kty = strings.TrimSpace(kty)
		if kty == "" {
			continue
		}
		audited++
		kid, _ := km["kid"].(string)
		kid = strings.TrimSpace(kid)
		if kid == "" {
			kid = fmt.Sprintf("key[%d]", i)
		}

		// 1. Check accidental private / symmetric secret parameter leak (REDACT values!)
		var leakedFields []string
		for _, pf := range jwkPrivateFieldsGo {
			if pv, exists := km[pf]; exists && pv != nil {
				switch tv := pv.(type) {
				case string:
					if strings.TrimSpace(tv) != "" {
						leakedFields = append(leakedFields, pf)
					}
				case []any:
					if len(tv) > 0 {
						leakedFields = append(leakedFields, pf)
					}
				}
			}
		}
		if strings.EqualFold(kty, "oct") && len(leakedFields) == 0 {
			leakedFields = append(leakedFields, "kty=oct")
		}
		if len(leakedFields) > 0 {
			privLeaks = append(privLeaks, fmt.Sprintf("kid=%s(kty=%s,fields=%s)", kid, kty, strings.Join(leakedFields, "+")))
		}

		// 2. Check RSA modulus bit length (< 2048-bit NIST SP 800-57 minimum)
		if strings.EqualFold(kty, "RSA") {
			if nStr, okN := km["n"].(string); okN && strings.TrimSpace(nStr) != "" {
				if modBytes, dErr := decodeBase64UrlLooseGo(nStr); dErr == nil && len(modBytes) > 0 {
					bitLen := new(big.Int).SetBytes(modBytes).BitLen()
					if bitLen > 0 && bitLen < 2048 {
						weakRsa = append(weakRsa, fmt.Sprintf("kid=%s(%d-bit)", kid, bitLen))
					}
				}
			}
		}

		// 3. Check invalid / unsafe alg or use parameters (RFC 7517 §4.2 / §4.4)
		alg, _ := km["alg"].(string)
		alg = strings.TrimSpace(alg)
		use, _ := km["use"].(string)
		use = strings.TrimSpace(use)
		algUp := strings.ToUpper(alg)
		if strings.EqualFold(alg, "none") ||
			(!strings.EqualFold(kty, "oct") && (algUp == "HS256" || algUp == "HS384" || algUp == "HS512")) {
			badAlgUse = append(badAlgUse, fmt.Sprintf("kid=%s(alg=%s,kty=%s)", kid, alg, kty))
		} else if use != "" && use != "sig" && use != "enc" {
			badAlgUse = append(badAlgUse, fmt.Sprintf("kid=%s(use=%s)", kid, use))
		}
	}

	if len(privLeaks) > 0 {
		emit(ActiveDastFinding{
			Agent:    "DEADHAND-Schema",
			Title:    fmt.Sprintf("[CONFIRMED] Private or Symmetric Key Material Exposed in Public JWKS (%s)", jwksURL),
			Category: "JOSE / JWKS Key Hygiene (CWE-522)",
			Severity: "Critical",
			CVSS:     9.8,
			Vector:   "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",
			CWE:      "CWE-522",
			OWASP:    "A02:2021 - Cryptographic Failures",
			Asset:    jwksURL,
			Evidence: "Public JWKS exposed private JWK parameter names (values redacted): " + strings.Join(privLeaks, ", "),
			RootCause: "Ochiq `jwks_uri` hujjatiga xususiy RSA/EC kalit parametrlari (`d`, `p`, `q`) yoki simmetrik kalit (`k`) " +
				"tasodifan seriyalab chiqarilgan; bu ixtiyoriy JWT tokenlarni imzolash xavfini tug'diradi.",
			Remediation: "Darhol oshkor bo'lgan kalitlarni (`kid`) bekor qilib yangilang (key rotation) va JWKS eksportida " +
				"faqat ochiq kalit maydonlari (`kty`, `kid`, `use`, `alg`, `n`, `e` / `crv`, `x`, `y`) chiqishini ta'minlang.",
			QoD: 99,
		})
	}

	if len(weakRsa) > 0 {
		emit(ActiveDastFinding{
			Agent:    "DEADHAND-Schema",
			Title:    fmt.Sprintf("[CONFIRMED] Weak RSA Modulus (< 2048-bit) in Public JWKS (%s)", jwksURL),
			Category: "JOSE / JWKS Cryptographic Strength (CWE-326)",
			Severity: "High",
			CVSS:     7.5,
			Vector:   "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:N",
			CWE:      "CWE-326",
			OWASP:    "A02:2021 - Cryptographic Failures",
			Asset:    jwksURL,
			Evidence: "Under-sized RSA JWKs (< 2048 bits): " + strings.Join(weakRsa, ", "),
			RootCause: "Public JWKS hujjatida NIST SP 800-57 / RFC 7518 §3.3 minimal 2048-bit talabidan kichik RSA " +
				"kalit moduli e'lon qilingan (CWE-326).",
			Remediation: "2048-bit dan kichik RSA imzo kalitlarini kamida RSA-2048 / RSA-3072 yoki ECDSA P-256 (`ES256`) / EdDSA kalitlariga almashtiring.",
			QoD: 97,
		})
	}

	if len(badAlgUse) > 0 {
		emit(ActiveDastFinding{
			Agent:    "DEADHAND-Schema",
			Title:    fmt.Sprintf("[CONFIRMED] Insecure or Malformed JOSE JWK Algorithm/Use Metadata (%s)", jwksURL),
			Category: "JOSE / JWKS Key Hygiene (CWE-347)",
			Severity: "High",
			CVSS:     8.2,
			Vector:   "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:N",
			CWE:      "CWE-347",
			OWASP:    "A02:2021 - Cryptographic Failures",
			Asset:    jwksURL,
			Evidence: "Non-compliant JWK metadata: " + strings.Join(badAlgUse, ", "),
			RootCause: "JWKS kalit yozuvida xavfli `alg: none`, ochiq kalit ustida simmetrik HMAC (`HS*`) algoritmi " +
				"yoki RFC 7517 ga zid `use` qiymati ko'rsatilgan (algoritm adashtirish xavfi, CWE-347).",
			Remediation: "Har bir JWK uchun aniq asimmetrik algoritmni (`RS256`, `ES256`, `EdDSA`) va `use: \"sig\"` " +
				"maydonini qat'iy belgilang hamda JWT tekshiruvchisida ruxsat etilgan `alg` oq-ro'yxatini qo'llang.",
			QoD: 95,
		})
	}

	return audited
}

func auditJwtSignatureVerificationParityGo(
	orig string,
	userinfoURLs []string,
	epPaths []string,
	validJwt string,
	cal parityOriginCalGo,
	doGet parityDoGetFnGo,
	emit func(ActiveDastFinding),
) {
	corruptedJwt, okMut := corruptJwtSignatureSegmentGo(validJwt)
	if !okMut {
		return
	}

	var candURLs []string
	seenU := make(map[string]bool)
	addCand := func(u string) {
		cl := strings.TrimSpace(u)
		if cl != "" && !seenU[cl] && len(candURLs) < 6 {
			seenU[cl] = true
			candURLs = append(candURLs, cl)
		}
	}
	for _, u := range userinfoURLs {
		addCand(u)
	}
	for _, epP := range epPaths {
		cl := "/" + strings.TrimLeft(strings.TrimSpace(epP), "/")
		if cl != "/" && !strings.HasPrefix(cl, "/.well-known/") {
			addCand(orig + cl)
		}
	}
	for _, dp := range []string{"/api/v1/userinfo", "/api/v1/account", "/api/me", "/userinfo"} {
		addCand(orig + dp)
	}

	for _, epURL := range candURLs {
		// Step 1: Authenticated baseline with valid Bearer JWT must succeed with non-error JSON 200
		stAuth, hdrAuth, bAuth := doGet(
			appendCacheBusterParityGo(epURL),
			map[string]string{
				"Authorization": "Bearer " + validJwt,
				"Accept":        "application/json",
			},
			true,
		)
		if stAuth != 200 || len(bAuth) < 16 ||
			isParitySoft200MatchGo(stAuth, hdrAuth, bAuth, cal) ||
			isAuthzErrorEnvelopeGo(string(bAuth)) {
			continue
		}
		authKeysSig, okJsonA := jsonTopLevelKeysSignatureGo(bAuth)
		if !okJsonA {
			continue
		}

		// Step 2: Unauthenticated control without Authorization must reject (401 or 403)
		stUnauth, _, _ := doGet(
			appendCacheBusterParityGo(epURL),
			map[string]string{"Accept": "application/json"},
			true,
		)
		if stUnauth != 401 && stUnauth != 403 {
			continue
		}

		// Step 3: Malformed bearer control must also reject (proving Authorization header is evaluated per-request)
		stMalformed, _, _ := doGet(
			appendCacheBusterParityGo(epURL),
			map[string]string{
				"Authorization": "Bearer malformed.jwt",
				"Accept":        "application/json",
			},
			true,
		)
		if stMalformed == 200 {
			continue
		}

		// Step 4: Corrupted-signature JWT (header & claims untouched, alg unchanged, 2 sig chars flipped)
		stCorrupt, hdrCorrupt, bCorrupt := doGet(
			appendCacheBusterParityGo(epURL),
			map[string]string{
				"Authorization": "Bearer " + corruptedJwt,
				"Accept":        "application/json",
			},
			true,
		)
		if stCorrupt != 200 || len(bCorrupt) < 16 ||
			isParitySoft200MatchGo(stCorrupt, hdrCorrupt, bCorrupt, cal) ||
			isAuthzErrorEnvelopeGo(string(bCorrupt)) {
			continue
		}
		corruptKeysSig, okJsonC := jsonTopLevelKeysSignatureGo(bCorrupt)
		if !okJsonC || corruptKeysSig != authKeysSig {
			continue
		}

		emit(ActiveDastFinding{
			Agent:    "DEADHAND-Schema",
			Title:    fmt.Sprintf("[CONFIRMED] Missing JWT Cryptographic Signature Verification (%s)", epURL),
			Category: "JWT / JOSE Signature Verification (CWE-347)",
			Severity: "Critical",
			CVSS:     9.4,
			Vector:   "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
			CWE:      "CWE-347",
			OWASP:    "A07:2021 - Identification and Authentication Failures",
			Asset:    epURL,
			Evidence: fmt.Sprintf(
				"Valid Bearer -> HTTP 200 (%dB) | No-Auth -> HTTP %d | Malformed -> HTTP %d | Corrupted-Signature JWT -> HTTP 200 (%dB, schema=%s)",
				len(bAuth), stUnauth, stMalformed, len(bCorrupt), corruptKeysSig,
			),
			RootCause: "Backend API JWT tokenning payload qismini kriptografik imzoni (`signature`) tekshirmasdan " +
				"dekod qilmoqda (`verify_signature=False` / `jwt.decode` noto'g'ri chaqiruvi, CWE-347).",
			Remediation: "JWT kutubxonasida kriptografik imzo tekshiruvini (`verify_signature=True`) yoqing, " +
				"ruxsat etilgan asimmetrik algoritmlar (`algorithms=['RS256', 'ES256']`) hamda `iss`/`aud`/`exp` tekshiruvlarini majburiy qiling.",
			QoD: 98,
		})
		break
	}
}

func extractCacheHeaderReflectionParityGo(status int, hdr http.Header, body []byte, canaryToken string) (bool, string) {
	if hit, ev := extractCanaryAttrOrLocationGo(status, hdr, body, canaryToken); hit {
		return true, ev
	}
	if status != 200 || len(body) == 0 || canaryToken == "" {
		return false, ""
	}
	cLow := strings.ToLower(canaryToken)
	lim := len(body)
	if lim > 65536 {
		lim = 65536
	}
	sample := body[:lim]
	if !bytes.Contains(bytes.ToLower(sample), []byte(cLow)) {
		return false, ""
	}
	pat := `(?i)"https?://[^"\s]{0,160}` + regexp.QuoteMeta(cLow) + `[^"\s]{0,80}"`
	if strings.HasPrefix(cLow, "http://") || strings.HasPrefix(cLow, "https://") {
		pat = `(?i)"` + regexp.QuoteMeta(cLow) + `[^"\s]{0,120}"`
	}
	reJsonUrl, err := regexp.Compile(pat)
	if err == nil {
		if m := reJsonUrl.Find(sample); len(m) > 0 {
			s := string(m)
			if len(s) > 100 {
				s = truncateValidUTF8Go(strings.ToValidUTF8(s, ""), 100)
			}
			return true, "JSON URL field: " + s
		}
	}
	return false, ""
}

func ClassifyProxyOidcSarifRuleIdGo(pf ActiveDastFinding) string {
	tl := strings.ToLower(pf.Title)
	switch {
	case pf.CWE == "CWE-436":
		return "PARITY-PATH-NORM-CWE-436"
	case pf.CWE == "CWE-525" && strings.Contains(tl, "x-forwarded-prefix"):
		return "PARITY-CACHE-XFP-CWE-525"
	case pf.CWE == "CWE-525" && strings.Contains(tl, "x-forwarded-scheme"):
		return "PARITY-CACHE-XFS-CWE-525"
	case pf.CWE == "CWE-525":
		return "PARITY-CACHE-XFH-CWE-525"
	case pf.CWE == "CWE-522" && strings.Contains(tl, "public jwks"):
		return "JWKS-PRIVATE-KEY-EXPOSED-CWE-522"
	case pf.CWE == "CWE-522" && strings.Contains(tl, "pkce s256"):
		return "OIDC-PKCE-S256-CWE-522"
	case pf.CWE == "CWE-522" && strings.Contains(tl, "implicit flow"):
		return "OIDC-IMPLICIT-TOKEN-CWE-522"
	case pf.CWE == "CWE-295":
		return "OIDC-CLEARTEXT-HTTP-CWE-295"
	case pf.CWE == "CWE-601":
		return "OIDC-REDIRECT-URI-CWE-601"
	case pf.CWE == "CWE-326":
		return "JWKS-WEAK-RSA-MODULUS-CWE-326"
	case pf.CWE == "CWE-347" && strings.Contains(tl, "missing jwt cryptographic signature"):
		return "JWT-SIG-VERIFY-BYPASSED-CWE-347"
	case pf.CWE == "CWE-347":
		return "JWKS-INSECURE-ALG-USE-CWE-347"
	default:
		return "PARITY-" + pf.CWE
	}
}

func (e *webPostureBatchEngine) auditDeepOidcAndJwksPostureBatchGo(
	tgt WebPostureTargetGo,
	baseURL string,
	stRoot int,
	bRoot []byte,
	hd *WebPostureHostDataGo,
) {
	pu, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || pu == nil || pu.Scheme == "" || pu.Host == "" {
		return
	}
	orig := canonicalOriginKeyGo(pu)
	if orig == "" {
		return
	}
	noStoreHdrs := map[string]string{
		"Cache-Control": "no-store, no-cache, max-age=0, private",
		"Pragma":        "no-cache",
	}
	st1, hdr1, b1 := e.fetchGo(
		false, "GET", appendCacheBusterParityGo(orig+"/deadhand-parity-cal-"+randomHexNonceGo(4)),
		noStoreHdrs, nil, 32768,
	)
	if st1 == 0 {
		return
	}
	st2, hdr2, b2 := e.fetchGo(
		false, "GET", appendCacheBusterParityGo(orig+"/deadhand-parity-cal-"+randomHexNonceGo(4)),
		noStoreHdrs, nil, 32768,
	)
	if st2 == 0 {
		return
	}
	baseLen := (len(b1) + len(b2)) / 2
	jit := absIntGo(len(b1) - len(b2))
	tol := 500
	if jit*4 > tol {
		tol = jit * 4
	}
	if int(float64(baseLen)*0.12) > tol {
		tol = int(float64(baseLen) * 0.12)
	}
	_, normJ1 := parseSafeJsonRespGo(st1, hdr1, b1)
	_, normJ2 := parseSafeJsonRespGo(st2, hdr2, b2)
	baseCT := ""
	if hdr1 != nil {
		baseCT = ctMajorGo(hdr1.Get("Content-Type"))
	}
	cal := parityOriginCalGo{
		b1Status:   st1,
		b2Status:   st2,
		baseLen:    baseLen,
		baseJitter: jit,
		tol:        tol,
		baseCT:     baseCT,
		baseTitle:  extractHtmlTitleLowerParityGo(b1),
		structHash: structuralHashWebBfsGo(b1),
		b1Sha256:   fullSha256HexGo(b1),
		b2Sha256:   fullSha256HexGo(b2),
		normJsonB1: normJ1,
		normJsonB2: normJ2,
		rootStatus: stRoot,
		rootLen:    len(bRoot),
		rootSha256: fullSha256HexGo(bRoot),
		rootTitle:  extractHtmlTitleLowerParityGo(bRoot),
		soft200:    st1 == 200 && st2 == 200,
	}
	var epPaths []string
	for _, ep := range tgt.Endpoints {
		if eu, eErr := url.Parse(strings.TrimSpace(ep)); eErr == nil && eu != nil && eu.Path != "" {
			epPaths = append(epPaths, eu.Path)
		}
	}
	doGetBatch := func(u string, hdrs map[string]string, noStore bool) (int, http.Header, []byte) {
		m := make(map[string]string, len(hdrs)+2)
		for k, v := range hdrs {
			m[k] = v
		}
		if noStore {
			m["Cache-Control"] = "no-store, no-cache, max-age=0, private"
			m["Pragma"] = "no-cache"
		}
		useAuth := strings.TrimSpace(m["Authorization"]) != ""
		return e.fetchGo(useAuth, "GET", u, m, nil, 65536)
	}
	seenBatchKey := make(map[string]bool)
	emitBatch := func(af ActiveDastFinding) {
		fk := af.CWE + "|" + af.Title + "|" + af.Asset
		if seenBatchKey[fk] {
			return
		}
		seenBatchKey[fk] = true
		e.addFindingGo(WebPostureFindingGo{
			Agent:       af.Agent,
			Title:       af.Title,
			Category:    af.Category,
			Severity:    af.Severity,
			CVSS:        af.CVSS,
			Vector:      af.Vector,
			CWE:         af.CWE,
			OWASP:       af.OWASP,
			Asset:       af.Asset,
			Evidence:    af.Evidence,
			Description: af.RootCause,
			Remediation: af.Remediation,
			QoD:         af.QoD,
		})
	}
	var reqAuth map[string]string
	if e.req != nil {
		reqAuth = e.req.AuthHeaders
	}
	batchBearer := extractBearerTokenFromReqGo(ProxyOidcParityReqGo{AuthHeaders: reqAuth})
	var oidcMap map[string]string
	var oidcTried map[string]bool
	if hd != nil {
		oidcMap = hd.OIDCConfigs
		oidcTried = hd.oidcProbed
	}
	auditOriginPathNormalizationParityGo(orig, epPaths, false, cal, doGetBatch, emitBatch)
	auditOriginUnkeyedCacheDiscrepancyGo(orig, doGetBatch, emitBatch)
	_, _, crossUserinfo := auditOriginOidcJwksAndJwtPostureGo(
		orig, epPaths, batchBearer, false, oidcMap, oidcTried, cal, doGetBatch, emitBatch,
	)
	jwtDone := batchBearer != "" && !crossUserinfo
	if hd != nil {
		hd.ChecksCompleted = append(hd.ChecksCompleted, "proxy_oidc_parity")
		if jwtDone {
			hd.ChecksCompleted = append(hd.ChecksCompleted, "proxy_oidc_jwt")
		}
	}
	var normPaths []string
	seenLogP := make(map[string]bool)
	for _, rawP := range epPaths {
		cl := "/" + strings.Trim(strings.TrimSpace(rawP), "/")
		if cl != "/" && !seenLogP[cl] && len(normPaths) < 24 {
			seenLogP[cl] = true
			normPaths = append(normPaths, cl)
		}
	}
	metaBytes, _ := json.Marshal(map[string]any{"jwt": jwtDone, "paths": normPaths})
	e.mu.Lock()
	e.taskLogs = append(e.taskLogs, WebPostureTaskLogGo{
		Agent:   "DEADHAND-Protocol",
		Tool:    "proxy_oidc_parity",
		Status:  "COMPLETED",
		Command: "proxy_oidc_parity " + orig,
		Summary: string(metaBytes),
	})
	e.mu.Unlock()
}
