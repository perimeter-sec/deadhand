// DEADHAND Native Go Scoped & Proxy-Fail-Closed HTTP Exchange Transport (ABI=1000)
// SPDX-License-Identifier: MIT
package main

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"
)

type HttpExchangeReqGo struct {
	Method                      string            `json:"method"`
	URL                         string            `json:"url"`
	Headers                     map[string]string `json:"headers,omitempty"`
	BodyB64                     string            `json:"body_b64,omitempty"`
	Body                        string            `json:"body,omitempty"`
	ProxyURL                    string            `json:"proxy_url,omitempty"`
	VHostIPMap                  map[string]string `json:"vhost_ip_map,omitempty"`
	InScopeHosts                []string          `json:"in_scope_hosts,omitempty"`
	OutOfScope                  []string          `json:"out_of_scope,omitempty"`
	OutOfScopePaths             []string          `json:"out_of_scope_paths,omitempty"`
	VerifyTLS                   bool              `json:"verify_tls"`
	RequireHTTPS                bool              `json:"require_https"`
	FollowRedirects             bool              `json:"follow_redirects"`
	StrictBlockUnscopedLoopback bool              `json:"strict_block_unscoped_loopback"`
	MaxBytes                    int               `json:"max_bytes,omitempty"`
	TimeoutMs                   int               `json:"timeout_ms,omitempty"`
}

type HttpExchangeRespGo struct {
	ABI           int               `json:"abi"`
	OK            bool              `json:"ok"`
	Error         string            `json:"error,omitempty"`
	ErrorKind     string            `json:"error_kind,omitempty"`
	StatusCode    int               `json:"status_code"`
	Reason        string            `json:"reason,omitempty"`
	FinalURL      string            `json:"final_url,omitempty"`
	Host          string            `json:"host,omitempty"`
	Headers       map[string]string `json:"headers,omitempty"`
	SetCookies    []string          `json:"set_cookies,omitempty"`
	BodyB64       string            `json:"body_b64,omitempty"`
	ContentLength int               `json:"content_length"`
	RttMs         float64           `json:"rtt_ms"`
}

func isAllowedReadOnlyExchangeVerbGo(m string) bool {
	switch m {
	case "GET", "HEAD", "OPTIONS", "POST":
		return true
	}
	return false
}

func classifyExchangeNetErrorGo(err error) string {
	if err == nil {
		return ""
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "timeout"
	}
	low := strings.ToLower(err.Error())
	if strings.Contains(low, "timeout") || strings.Contains(low, "deadline exceeded") {
		return "timeout"
	}
	if strings.Contains(low, "proxy") {
		return "proxy_error"
	}
	if strings.Contains(low, "blocked") || strings.Contains(low, "out of scope") || strings.Contains(low, "rebinding") {
		return "invalid_url"
	}
	return "conn_error"
}

func originKeyForExchangeGo(u *url.URL) string {
	if u == nil {
		return ""
	}
	sch := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" {
		if sch == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return sch + "://" + net.JoinHostPort(host, port)
}

func RunHttpExchangeFromFileGo(path string) (*HttpExchangeRespGo, error) {
	raw, err := readJsonFileOrStdinGo(path)
	if err != nil {
		return nil, err
	}
	return RunHttpExchangeFromBytesGo(raw)
}

func RunHttpExchangeFromBytesGo(raw []byte) (*HttpExchangeRespGo, error) {
	var req HttpExchangeReqGo
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, err
	}
	return RunHttpExchangeGo(&req), nil
}

func RunHttpExchangeGo(req *HttpExchangeReqGo) *HttpExchangeRespGo {
	if req == nil {
		return &HttpExchangeRespGo{ABI: 1000, OK: false, Error: "empty request", ErrorKind: "invalid_url"}
	}
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = "GET"
	}
	if !isAllowedReadOnlyExchangeVerbGo(method) {
		return &HttpExchangeRespGo{
			ABI:       1000,
			OK:        false,
			Error:     "ERR_READONLY_HTTP_VERB: " + method,
			ErrorKind: "invalid_url",
		}
	}

	curURL := strings.TrimSpace(req.URL)
	pu, err := url.Parse(curURL)
	if err != nil || pu == nil || pu.Hostname() == "" {
		return &HttpExchangeRespGo{
			ABI:       1000,
			OK:        false,
			Error:     "malformed URL",
			ErrorKind: "invalid_url",
		}
	}
	sch := strings.ToLower(pu.Scheme)
	if sch != "http" && sch != "https" {
		return &HttpExchangeRespGo{
			ABI:       1000,
			OK:        false,
			Error:     "unsupported URL scheme",
			ErrorKind: "invalid_url",
		}
	}
	if req.RequireHTTPS && sch != "https" {
		return &HttpExchangeRespGo{
			ABI:       1000,
			OK:        false,
			Error:     "HTTPS required",
			ErrorKind: "invalid_url",
		}
	}

	rawProxy := strings.TrimSpace(req.ProxyURL)
	if rawProxy == "" {
		rawProxy = getSocketProxyUrlGo()
	}
	if rawProxy != "" {
		if _, _, _, ok := parseValidatedProxyUrlGo(rawProxy); !ok {
			return &HttpExchangeRespGo{
				ABI:       1000,
				OK:        false,
				Error:     "invalid or unsupported proxy URL",
				ErrorKind: "proxy_error",
			}
		}
	}

	initHost := normalizeHostTokenGo(strings.Trim(pu.Hostname(), "[]"))
	if isCloudMetadataAddrGo(initHost) {
		return &HttpExchangeRespGo{
			ABI:       1000,
			OK:        false,
			Error:     "cloud metadata host blocked",
			ErrorKind: "invalid_url",
		}
	}
	if req.StrictBlockUnscopedLoopback && len(req.InScopeHosts) == 0 {
		if isLoopbackHostOrIPGo(initHost) || strings.HasSuffix(initHost, ".localhost") || strings.HasSuffix(initHost, ".internal") {
			return &HttpExchangeRespGo{
				ABI:       1000,
				OK:        false,
				Error:     "unscoped loopback or internal host blocked",
				ErrorKind: "invalid_url",
			}
		}
	}

	maxBytes := req.MaxBytes
	if maxBytes <= 0 {
		maxBytes = 524288
	}
	if maxBytes > 8388608 {
		maxBytes = 8388608
	}
	tMs := req.TimeoutMs
	if tMs < 300 || tMs > 30000 {
		tMs = 4500
	}
	tDur := time.Duration(tMs) * time.Millisecond
	dialTimeout := tDur
	if dialTimeout > 5000*time.Millisecond {
		dialTimeout = 5000 * time.Millisecond
	}

	var explicitTargets []string
	if !req.StrictBlockUnscopedLoopback {
		explicitTargets = []string{curURL}
	}
	dialer := &net.Dialer{Timeout: dialTimeout, KeepAlive: 10 * time.Second}
	dialFn, px, hasProxy, allowLoopback, _ := buildScopedSafeDialContextGo(
		dialer, rawProxy, req.InScopeHosts, req.OutOfScope, explicitTargets, req.VHostIPMap,
	)
	hop0Scope := req.InScopeHosts
	if len(hop0Scope) == 0 && !req.StrictBlockUnscopedLoopback && initHost != "" &&
		!strings.HasSuffix(initHost, ".internal") && !(strings.HasSuffix(initHost, ".localhost") && initHost != "localhost") {
		hop0Scope = []string{initHost}
	}
	if hasBlockedPathPrefixExchangeGo(pu, req.OutOfScopePaths) ||
		isUnsafeTargetReconGo(curURL, hop0Scope, req.OutOfScope, allowLoopback, hasProxy) {
		return &HttpExchangeRespGo{
			ABI:       1000,
			OK:        false,
			Error:     "target blocked by scope or SSRF policy",
			ErrorKind: "invalid_url",
		}
	}

	tr := &http.Transport{
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: !req.VerifyTLS},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       10 * time.Second,
		TLSHandshakeTimeout:   dialTimeout,
		ResponseHeaderTimeout: tDur,
		DialContext:           dialFn,
	}
	defer tr.CloseIdleConnections()
	configureTransportProxyFailClosedGo(tr, px)
	cli := &http.Client{
		Transport: tr,
		Timeout:   tDur + 2000*time.Millisecond,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	var bodyBytes []byte
	if req.BodyB64 != "" {
		dec, bErr := base64.StdEncoding.DecodeString(req.BodyB64)
		if bErr != nil {
			return &HttpExchangeRespGo{ABI: 1000, OK: false, Error: "invalid body_b64", ErrorKind: "invalid_url"}
		}
		bodyBytes = dec
	} else if req.Body != "" {
		bodyBytes = []byte(req.Body)
	}

	initOrigin := originKeyForExchangeGo(pu)
	maxHops := 0
	if req.FollowRedirects {
		maxHops = 4
	}
	curMethod := method
	tStart := time.Now()
	latchedStripAuth := false

	for hop := 0; hop <= maxHops; hop++ {
		curPU, pErr := url.Parse(curURL)
		if pErr != nil || curPU == nil {
			return &HttpExchangeRespGo{ABI: 1000, OK: false, Error: "invalid redirect URL", ErrorKind: "invalid_url"}
		}
		if req.RequireHTTPS && !strings.EqualFold(curPU.Scheme, "https") {
			return &HttpExchangeRespGo{ABI: 1000, OK: false, Error: "HTTPS downgrade blocked", ErrorKind: "invalid_url"}
		}
		var bodyReader io.Reader
		if len(bodyBytes) > 0 && curMethod != "GET" && curMethod != "HEAD" {
			bodyReader = bytes.NewReader(bodyBytes)
		}
		hReq, rErr := http.NewRequest(curMethod, curURL, bodyReader)
		if rErr != nil {
			return &HttpExchangeRespGo{ABI: 1000, OK: false, Error: rErr.Error(), ErrorKind: "invalid_url"}
		}
		hReq.Header.Set("User-Agent", defaultReconChromeUA)
		if hop > 0 && (originKeyForExchangeGo(curPU) != initOrigin ||
			(strings.EqualFold(pu.Scheme, "https") && strings.EqualFold(curPU.Scheme, "http"))) {
			latchedStripAuth = true
		}
		stripAuth := latchedStripAuth
		for hk, hv := range req.Headers {
			if hk == "" {
				continue
			}
			if strings.EqualFold(hk, "proxy-authorization") {
				continue
			}
			if stripAuth && isSensitiveAuthHeaderReconGo(hk) {
				continue
			}
			if strings.EqualFold(hk, "host") {
				if !stripAuth {
					hReq.Host = hv
				}
			} else {
				hReq.Header.Set(hk, hv)
			}
		}

		resp, dErr := cli.Do(hReq)
		if dErr != nil {
			return &HttpExchangeRespGo{
				ABI:       1000,
				OK:        false,
				Error:     dErr.Error(),
				ErrorKind: classifyExchangeNetErrorGo(dErr),
				Host:      initHost,
				RttMs:     float64(time.Since(tStart).Microseconds()) / 1000.0,
			}
		}

		sc := resp.StatusCode
		loc := strings.TrimSpace(resp.Header.Get("Location"))
		isRedir := (sc == 301 || sc == 302 || sc == 303 || sc == 307 || sc == 308) && loc != ""

		if req.FollowRedirects && isRedir && hop < maxHops {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			relU, lErr := url.Parse(loc)
			if lErr != nil || relU == nil {
				return &HttpExchangeRespGo{ABI: 1000, OK: false, Error: "malformed redirect Location", ErrorKind: "invalid_url"}
			}
			nxtU := curPU.ResolveReference(relU)
			nxtStr := nxtU.String()
			if req.RequireHTTPS && !strings.EqualFold(nxtU.Scheme, "https") {
				return &HttpExchangeRespGo{ABI: 1000, OK: false, Error: "HTTPS downgrade blocked", ErrorKind: "invalid_url"}
			}
			allowRedirLoopback := len(req.InScopeHosts) > 0 && allowLoopback
			redirHost := normalizeHostTokenGo(strings.Trim(nxtU.Hostname(), "[]"))
			crossHostUnscopedPrivate := len(req.InScopeHosts) == 0 && redirHost != initHost &&
				(isPrivateRFC1918OrULAGo(redirHost) || isInternalCorpOrLabHostGo(redirHost) || isSafeSingleLabelExplicitHostGo(redirHost))
			if crossHostUnscopedPrivate || hasBlockedPathPrefixExchangeGo(nxtU, req.OutOfScopePaths) ||
				isUnsafeTargetReconGo(nxtStr, req.InScopeHosts, req.OutOfScope, allowRedirLoopback, hasProxy) {
				// Match RateLimitedHttpEngine & ReconSuperAgent parity: stop at redirect response without following unsafe target.
				hdrOut := flattenHttpHeadersExchangeGo(resp.Header)
				return &HttpExchangeRespGo{
					ABI:        1000,
					OK:         true,
					StatusCode: sc,
					Reason:     strings.TrimSpace(strings.TrimPrefix(resp.Status, httpStatusPrefixGo(sc))),
					FinalURL:   curURL,
					Host:       normalizeHostTokenGo(curPU.Hostname()),
					Headers:    hdrOut,
					SetCookies: append([]string(nil), resp.Header.Values("Set-Cookie")...),
					RttMs:      float64(time.Since(tStart).Microseconds()) / 1000.0,
				}
			}
			if (sc == 301 || sc == 302 || sc == 303) && curMethod != "GET" && curMethod != "HEAD" {
				curMethod = "GET"
				bodyBytes = nil
			}
			curURL = nxtStr
			continue
		}
		if req.FollowRedirects && isRedir && hop == maxHops {
			_ = resp.Body.Close()
			return &HttpExchangeRespGo{
				ABI:       1000,
				OK:        false,
				Error:     "redirect limit exceeded",
				ErrorKind: "too_many_redirects",
				Host:      initHost,
			}
		}

		var outBody []byte
		if curMethod != "HEAD" && sc != 204 && sc != 304 && !isRedir {
			outBody, _ = io.ReadAll(io.LimitReader(resp.Body, int64(maxBytes)))
		}
		_ = resp.Body.Close()

		hdrOut := flattenHttpHeadersExchangeGo(resp.Header)
		reason := strings.TrimSpace(strings.TrimPrefix(resp.Status, httpStatusPrefixGo(sc)))
		if reason == "" {
			reason = http.StatusText(sc)
		}
		return &HttpExchangeRespGo{
			ABI:           1000,
			OK:            true,
			StatusCode:    sc,
			Reason:        reason,
			FinalURL:      curURL,
			Host:          normalizeHostTokenGo(curPU.Hostname()),
			Headers:       hdrOut,
			SetCookies:    append([]string(nil), resp.Header.Values("Set-Cookie")...),
			BodyB64:       base64.StdEncoding.EncodeToString(outBody),
			ContentLength: len(outBody),
			RttMs:         float64(time.Since(tStart).Microseconds()) / 1000.0,
		}
	}

	return &HttpExchangeRespGo{
		ABI:       1000,
		OK:        false,
		Error:     "redirect limit exceeded",
		ErrorKind: "too_many_redirects",
		Host:      initHost,
	}
}

func stripPathMatrixSegmentsGo(rawPath string) string {
	if !strings.Contains(rawPath, ";") {
		return rawPath
	}
	segs := strings.Split(rawPath, "/")
	for i, seg := range segs {
		if idx := strings.IndexByte(seg, ';'); idx >= 0 {
			segs[i] = seg[:idx]
		}
	}
	out := strings.Join(segs, "/")
	if out == "" {
		return "/"
	}
	return out
}

func hasBlockedPathPrefixExchangeGo(u *url.URL, blockedPaths []string) bool {
	if u == nil || len(blockedPaths) == 0 {
		return false
	}
	rawSrc := u.RawPath
	if rawSrc == "" {
		rawSrc = u.Path
	}
	pLow := strings.ToLower(strings.ReplaceAll(u.Path, "\\", "/"))
	if pLow == "" {
		pLow = "/"
	}
	pClean := path.Clean(pLow)
	pDec := strings.ToLower(strings.ReplaceAll(rawSrc, "\\", "/"))
	for pass := 0; pass < 2; pass++ {
		if unesc, err := url.PathUnescape(pDec); err == nil && unesc != "" {
			next := strings.ToLower(strings.ReplaceAll(unesc, "\\", "/"))
			if next == pDec {
				break
			}
			pDec = next
		} else {
			break
		}
	}
	if !strings.HasPrefix(pDec, "/") {
		pDec = "/" + pDec
	}
	pDecClean := path.Clean(stripPathMatrixSegmentsGo(pDec))
	pNoMatrix := path.Clean(stripPathMatrixSegmentsGo(pLow))
	matchSeg := func(cand, pref string) bool {
		if pref == "/" {
			return true
		}
		return cand == pref || strings.HasPrefix(cand, pref+"/")
	}
	for _, bp := range blockedPaths {
		bClean := strings.ToLower(strings.TrimSpace(bp))
		if bClean != "" && strings.HasPrefix(bClean, "/") {
			bNorm := path.Clean(bClean)
			if strings.HasPrefix(pLow, bClean) ||
				matchSeg(pClean, bNorm) ||
				matchSeg(pDecClean, bNorm) ||
				matchSeg(pNoMatrix, bNorm) {
				return true
			}
		}
	}
	return false
}

func flattenHttpHeadersExchangeGo(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for k, vals := range h {
		if len(vals) == 0 {
			continue
		}
		if strings.EqualFold(k, "Set-Cookie") {
			out[k] = strings.Join(vals, ", ")
		} else {
			out[k] = vals[len(vals)-1]
		}
	}
	return out
}

func httpStatusPrefixGo(code int) string {
	return strconv.Itoa(code)
}
