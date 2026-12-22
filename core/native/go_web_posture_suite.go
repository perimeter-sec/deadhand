// DEADHAND Native Go Web-Suite Framing & Cache Header Posture Checks (ABI=1000)
// SPDX-License-Identifier: MIT
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

func hasTrueCacheStateGo(rawStatus string) bool {
	up := strings.ToUpper(strings.TrimSpace(rawStatus))
	if up == "" || strings.Contains(up, "DYNAMIC") || strings.Contains(up, "BYPASS") {
		return false
	}
	for _, k := range []string{"HIT", "MISS", "EXPIRED", "STALE", "UPDATING", "REVALIDATED"} {
		if strings.Contains(up, k) {
			return true
		}
	}
	return false
}

func (e *webPostureBatchEngine) runWebSuiteChecksForTargetGo(
	tgt WebPostureTargetGo,
	baseURL string,
	hd *WebPostureHostDataGo,
) {
	stRoot, hdrRoot, bRoot := e.fetchGo(true, "GET", baseURL, nil, nil, 262144)
	hd.RootStatus = stRoot
	if hdrRoot != nil {
		for k, vals := range hdrRoot {
			if len(vals) > 0 {
				hd.RootHeaders[k] = vals[0]
			}
		}
	}
	if stRoot == 200 {
		e.cacheBodyToDiskGo(baseURL, bRoot)
	}
	e.evaluateRootHttpCpeBtreeGo(tgt, baseURL, stRoot, hdrRoot, bRoot, hd)

	if stRoot > 0 && hdrRoot != nil {
		rawHdrMap := make(map[string][]string, len(hdrRoot))
		for k, vals := range hdrRoot {
			rawHdrMap[k] = vals
		}
		for _, fHit := range AuditHttpRfc9112FramingGo([]HttpFramingInput{{
			Asset:      baseURL,
			StatusCode: stRoot,
			RawHeaders: rawHdrMap,
		}}) {
			sev := fHit.Severity
			if sev == "" {
				sev = "High"
			}
			e.addFindingGo(WebPostureFindingGo{
				Agent:       "DEADHAND-Protocol (RFC9112-Framing)",
				Title:       fmt.Sprintf("[CONFIRMED] RFC 9112 HTTP/1.1 Framing Ambiguity (%s)", fHit.RuleID),
				Category:    "HTTP Proxy Framing Hygiene",
				Severity:    sev,
				CVSS:        7.5,
				Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:N",
				CWE:         "CWE-444",
				OWASP:       "A05:2021 - Security Misconfiguration",
				Asset:       baseURL,
				Evidence:    fHit.Detail,
				Description: "HTTP javob sarlavhalarida RFC 9112 §6.3 framing qoidabuzarligi (CL+TE yoki h2c) aniqlandi.",
				Remediation: "Reverse-proxy da `ignore_invalid_headers on; proxy_http_version 1.1;` o'rnating.",
				QoD:         92,
			})
		}
		e.auditRootCacheHeadersGo(baseURL, hdrRoot)
	}

	e.auditStaticSuffixCacheGo(baseURL)
	e.auditUnkeyedCacheDiscrepancyGo(baseURL)
	e.auditVcsMetadataGo(baseURL)
	if !tgt.SkipArchive {
		e.auditArchiveRangeHeadersGo(tgt, baseURL)
	}
	e.auditDiscoveredSensitiveEndpointsGo(tgt, baseURL)
	e.auditProxyNormalizationGo(tgt, baseURL, stRoot, bRoot)
	e.auditDeepOidcAndJwksPostureBatchGo(tgt, baseURL, hd)
	e.auditGraphqlAndSchemasGo(tgt, baseURL, hd)
	e.runCorsChecksForTargetGo(baseURL, hd)
	e.runExtendedWebSuiteChecksGo(tgt, baseURL, stRoot, hdrRoot, bRoot, hd)
}

func (e *webPostureBatchEngine) auditRootCacheHeadersGo(baseURL string, hdrRoot http.Header) {
	cacheStatus := hdrRoot.Get("CF-Cache-Status")
	if cacheStatus == "" {
		cacheStatus = hdrRoot.Get("X-Cache")
	}
	if cacheStatus == "" {
		cacheStatus = hdrRoot.Get("X-Drupal-Cache")
	}
	hasTrueCache := hasTrueCacheStateGo(cacheStatus)
	if !hasTrueCache {
		if xv := strings.TrimSpace(hdrRoot.Get("X-Varnish")); len(strings.Fields(xv)) >= 2 {
			cacheStatus = "X-Varnish:" + xv
			hasTrueCache = true
		}
	}
	vary := strings.Join(hdrRoot.Values("Vary"), ", ")
	cacheCtrl := strings.Join(hdrRoot.Values("Cache-Control"), ", ")
	acao := strings.TrimSpace(hdrRoot.Get("Access-Control-Allow-Origin"))
	forbidShared, zeroMaxAge, posSMaxAge, _ := inspectCacheControlPostureGo(cacheCtrl)
	privateOrNoStore := forbidShared || (zeroMaxAge && !posSMaxAge)

	if hasTrueCache && !privateOrNoStore &&
		!varyCoversHeaderGo(vary, "Origin") && acao != "" && acao != "*" {
		sep := "?"
		if strings.Contains(baseURL, "?") {
			sep = "&"
		}
		_, hdrProbe, _ := e.fetchGo(
			false, "GET", baseURL+sep+"_deadhand_cb="+randomHexNonceGo(6),
			map[string]string{"Origin": "https://vary-check.deadhand.invalid", "Cache-Control": "no-store"},
			nil, 4096,
		)
		if hdrProbe != nil {
			acaoProbe := strings.TrimSpace(hdrProbe.Get("Access-Control-Allow-Origin"))
			probeCs := strings.ToUpper(strings.TrimSpace(hdrProbe.Get("CF-Cache-Status") + " " + hdrProbe.Get("X-Cache") + " " + hdrProbe.Get("X-Drupal-Cache")))
			probeStillHit := strings.Contains(probeCs, "HIT") || len(strings.Fields(hdrProbe.Get("X-Varnish"))) >= 2
			// Suppress when cache-busted probe bypassed shared cache (not HIT) and origin emitted an identical static ACAO.
			if !probeStillHit && acaoProbe == acao {
				return
			}
		}
		e.addFindingGo(WebPostureFindingGo{
			Agent:       "DEADHAND-Protocol (Cache-Auditor)",
			Title:       "Cached CORS Response Missing 'Vary: Origin' Header",
			Category:    "Cache Key Configuration",
			Severity:    "Low",
			CVSS:        3.7,
			Vector:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
			CWE:         "CWE-525",
			OWASP:       "A05:2021 - Security Misconfiguration",
			Asset:       baseURL,
			Evidence:    fmt.Sprintf("Cache Status: %s | Vary: '%s' | Cache-Control: '%s'", cacheStatus, vary, cacheCtrl),
			Description: "Keshlanadigan sahifada Access-Control-Allow-Origin mavjud, ammo 'Vary: Origin' ko'rsatilmagan.",
			Remediation: "CORS ishlatiladigan keshlanuvchi javoblarga 'Vary: Origin' sarlavhasini qo'shing.",
			QoD:         85,
		})
	}
}

func (e *webPostureBatchEngine) auditStaticSuffixCacheGo(baseURL string) {
	apiCal, hasApiCal := e.calibrateDualPathGo(baseURL, "/api/deadhand_cal_wcd_9182", "/api/deadhand_cal_wcd_4471")
	wcdSuffix := "/deadhand_wcd_" + randomHexNonceGo(8) + ".css"
	for _, apiP := range []string{"/api/me", "/api/user", "/api/profile", "/account"} {
		stA, hdrA, bA := e.fetchGo(true, "GET", baseURL+apiP, nil, nil, 32768)
		if stA != 200 || len(bA) <= 60 || hdrA == nil || !strings.Contains(strings.ToLower(hdrA.Get("Content-Type")), "application/json") {
			continue
		}
		sA := string(bA)
		if isAuthzErrorEnvelopeGo(sA) || (hasApiCal && isPostureSoft200Go(stA, sA, apiCal)) {
			continue
		}
		extURL := baseURL + apiP + wcdSuffix
		stE, hdrE, bE := e.fetchGo(false, "GET", extURL, nil, nil, 32768)
		cacheable, cacheEv := isSharedCacheablePostureGo(hdrE, "")
		if stE == 200 && bytes.Equal(bE, bA) && cacheable {
			e.addFindingGo(WebPostureFindingGo{
				Agent:       "DEADHAND-Protocol (Cache-Auditor)",
				Title:       fmt.Sprintf("[CONFIRMED] Dynamic API Path Ignores Static Suffix (%s/*.css)", apiP),
				Category:    "Web Cache Configuration Weakness",
				Severity:    "High",
				CVSS:        7.5,
				Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
				CWE:         "CWE-525",
				OWASP:       "A05:2021 - Security Misconfiguration",
				Asset:       extURL,
				Evidence:    fmt.Sprintf("Endpoint returned identical JSON (%dB) on .css suffix | Cache-Header: %s", len(bE), cacheEv),
				Description: "Dinamik API yo'li oxiriga .css qo'shilganda ham backend bir xil JSON qaytarmoqda.",
				Remediation: "Dinamik API endpointlarda 'Cache-Control: no-store, private' sarlavhasini o'rnating va qat'iy URL routing ishlating.",
				QoD:         95,
			})
			break
		}
	}
}

func varyCoversHeaderGo(varyRaw string, targetHdr string) bool {
	for _, part := range strings.Split(varyRaw, ",") {
		tok := strings.TrimSpace(part)
		if tok == "*" || strings.EqualFold(tok, targetHdr) {
			return true
		}
	}
	return false
}

func inspectCacheControlPostureGo(ccRaw string) (forbidShared bool, zeroMaxAge bool, positiveSMaxAge bool, hasPublic bool) {
	ccLow := strings.ToLower(ccRaw)
	if ccLow == "" {
		return false, false, false, false
	}
	for _, rawPart := range strings.Split(ccLow, ",") {
		tok := strings.TrimSpace(rawPart)
		if tok == "" {
			continue
		}
		k, v, hasEq := strings.Cut(tok, "=")
		k = strings.TrimSpace(k)
		v = strings.Trim(strings.TrimSpace(v), `"`)
		switch k {
		case "private", "no-store", "no-cache":
			forbidShared = true
		case "public":
			hasPublic = true
		case "s-maxage":
			if !hasEq {
				forbidShared = true
			} else if n, err := strconv.Atoi(v); err == nil && n > 0 {
				positiveSMaxAge = true
			} else {
				forbidShared = true
			}
		case "max-age":
			if !hasEq {
				zeroMaxAge = true
			} else if n, err := strconv.Atoi(v); err != nil || n <= 0 {
				zeroMaxAge = true
			}
		}
	}
	return forbidShared, zeroMaxAge, positiveSMaxAge, hasPublic
}

func isSharedCacheablePostureGo(hdr http.Header, unkeyedHdr string) (bool, string) {
	if hdr == nil {
		return false, ""
	}
	ccRaw := strings.Join(hdr.Values("Cache-Control"), ", ")
	forbidShared, zeroMaxAge, positiveSMaxAge, hasPublic := inspectCacheControlPostureGo(ccRaw)
	if forbidShared || (zeroMaxAge && !positiveSMaxAge) {
		return false, ""
	}
	varyJoined := strings.Join(hdr.Values("Vary"), ",")
	if varyCoversHeaderGo(varyJoined, unkeyedHdr) {
		return false, ""
	}
	cfSt := strings.ToUpper(strings.TrimSpace(hdr.Get("CF-Cache-Status")))
	xCache := strings.ToUpper(strings.TrimSpace(hdr.Get("X-Cache")))
	if strings.Contains(cfSt, "DYNAMIC") || strings.Contains(cfSt, "BYPASS") ||
		strings.Contains(xCache, "DYNAMIC") || strings.Contains(xCache, "BYPASS") {
		return false, ""
	}
	if hasTrueCacheStateGo(cfSt) {
		return true, "CF-Cache-Status=" + cfSt
	}
	if hasTrueCacheStateGo(xCache) {
		return true, "X-Cache=" + xCache
	}
	if drSt := hdr.Get("X-Drupal-Cache"); hasTrueCacheStateGo(drSt) {
		return true, "X-Drupal-Cache=" + strings.TrimSpace(drSt)
	}
	if xv := strings.TrimSpace(hdr.Get("X-Varnish")); len(strings.Fields(xv)) >= 2 {
		return true, "X-Varnish=" + xv
	}
	if age := strings.TrimSpace(hdr.Get("Age")); age != "" {
		if ageN, err := strconv.Atoi(age); err == nil && ageN > 0 {
			return true, "Age=" + age
		}
	}
	if positiveSMaxAge || hasPublic {
		return true, "Cache-Control=" + strings.TrimSpace(ccRaw)
	}
	return false, ""
}

func extractCanaryAttrOrLocationGo(status int, hdr http.Header, body []byte, canaryHost string) (bool, string) {
	if hdr == nil || canaryHost == "" {
		return false, ""
	}
	cLow := strings.ToLower(canaryHost)
	if status >= 300 && status < 400 {
		loc := strings.TrimSpace(hdr.Get("Location"))
		if strings.Contains(strings.ToLower(loc), cLow) {
			if len(loc) > 96 {
				loc = truncateValidUTF8Go(strings.ToValidUTF8(loc, ""), 96)
			}
			return true, "Location: " + loc
		}
	}
	if status == 200 && len(body) > 0 {
		lim := len(body)
		if lim > 65536 {
			lim = 65536
		}
		sample := body[:lim]
		if !bytes.Contains(bytes.ToLower(sample), []byte(cLow)) {
			return false, ""
		}
		reAttr, err := regexp.Compile(`(?i)\b(?:href|src|action|content)\s*=\s*["'][^"']*` + regexp.QuoteMeta(cLow))
		if err == nil {
			if m := reAttr.Find(sample); len(m) > 0 {
				s := string(m)
				if len(s) > 96 {
					s = truncateValidUTF8Go(strings.ToValidUTF8(s, ""), 96)
				}
				return true, "HTML attribute: " + s
			}
		}
	}
	return false, ""
}

func (e *webPostureBatchEngine) auditUnkeyedCacheDiscrepancyGo(baseURL string) {
	seqHex := fmt.Sprintf("%s%02x", randomHexNonceGo(4), e.requestsSent.Load()&0xff)
	sep := "?"
	if strings.Contains(baseURL, "?") {
		sep = "&"
	}
	uB1 := baseURL + sep + "_spck=" + seqHex + "_b1"
	uB2 := baseURL + sep + "_spck=" + seqHex + "_b2"
	uH1 := baseURL + sep + "_spck=" + seqHex + "_h1"

	safeNoStore := map[string]string{
		"Cache-Control": "no-store, no-cache, max-age=0, private",
		"Pragma":        "no-cache",
	}
	stB1, hdrB1, bodyB1 := e.fetchGo(false, "GET", uB1, safeNoStore, nil, 65536)
	if stB1 == 0 || hdrB1 == nil {
		return
	}
	okCacheB1, _ := isSharedCacheablePostureGo(hdrB1, "X-Forwarded-Host")
	if !okCacheB1 {
		return
	}
	stB2, hdrB2, bodyB2 := e.fetchGo(false, "GET", uB2, safeNoStore, nil, 65536)
	if stB2 != stB1 || hdrB2 == nil {
		return
	}
	baseJitter := absIntGo(len(bodyB1) - len(bodyB2))

	canaryHost := "sp-ck-" + seqHex + ".invalid"
	canaryBytes := []byte(canaryHost)
	if bytes.Contains(bytes.ToLower(bodyB1), canaryBytes) ||
		bytes.Contains(bytes.ToLower(bodyB2), canaryBytes) ||
		strings.Contains(strings.ToLower(hdrB1.Get("Location")), canaryHost) {
		return
	}

	probeHdrs := map[string]string{
		"Cache-Control":    "no-store, no-cache, max-age=0, private",
		"Pragma":           "no-cache",
		"X-Forwarded-Host": canaryHost,
	}
	stH1, hdrH1, bodyH1 := e.fetchGo(false, "GET", uH1, probeHdrs, nil, 65536)
	if stH1 == 0 || hdrH1 == nil {
		return
	}
	okCacheH1, cacheInd := isSharedCacheablePostureGo(hdrH1, "X-Forwarded-Host")
	if !okCacheH1 {
		return
	}
	reflected, evMatch := extractCanaryAttrOrLocationGo(stH1, hdrH1, bodyH1, canaryHost)
	if !reflected {
		return
	}
	varyDisp := strings.Join(hdrH1.Values("Vary"), ", ")
	if varyDisp == "" {
		varyDisp = "(none)"
	}
	e.addFindingGo(WebPostureFindingGo{
		Agent:       "DEADHAND-Protocol (Cache-Auditor)",
		Title:       fmt.Sprintf("[CONFIRMED] Unkeyed X-Forwarded-Host Cache-Key Discrepancy (%s)", baseURL),
		Category:    "Web Cache Key Discrepancy (CWE-525 / CWE-444)",
		Severity:    "High",
		CVSS:        7.5,
		Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
		CWE:         "CWE-525",
		OWASP:       "A05:2021 - Security Misconfiguration",
		Asset:       baseURL,
		Evidence:    fmt.Sprintf("Shared-Cache (%s | Vary: %s | Jitter: %dB) reflected '%s' in %s", cacheInd, varyDisp, baseJitter, canaryHost, evMatch),
		Description: "Umumiy kesh qatlami yoqilgan javobda X-Forwarded-Host sarlavhasi Vary kalitiga kiritilmasdan HTML URL atributi yoki Location sarlavhasida aks ettirilmoqda (CWE-525 / CWE-444).",
		Remediation: "Reverse-proxy da `proxy_set_header Host $host; proxy_set_header X-Forwarded-Host $host;` o'rnating yoki `Vary: X-Forwarded-Host` / `Cache-Control: private, no-store` qo'shing.",
		QoD:         93,
	})
}

func (e *webPostureBatchEngine) emitRfc9112FindingsGo(asset string, hostK string, statusCode int, hdrMap map[string][]string) {
	if len(hdrMap) == 0 {
		return
	}
	for _, ff := range AuditHttpRfc9112FramingGo([]HttpFramingInput{{
		Asset:      asset,
		RawHeaders: hdrMap,
		StatusCode: statusCode,
	}}) {
		cvss := 7.5
		sev := ff.Severity
		if sev == "" {
			sev = "High"
		} else if sev == "Medium" {
			cvss = 5.3
		}
		qod := ff.ConfidenceQoD
		if qod <= 0 {
			qod = 92
		}
		e.addFindingGo(WebPostureFindingGo{
			Agent:       "DEADHAND-Protocol",
			Title:       fmt.Sprintf("[CONFIRMED] HTTP/1.1 RFC 9112 Framing Ambiguity %s (%s)", ff.RuleID, hostK),
			Category:    "HTTP/1.1 RFC 9112 Framing Anomaly",
			Severity:    sev,
			CVSS:        cvss,
			Vector:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N",
			CWE:         "CWE-444",
			OWASP:       "A05:2021 - Security Misconfiguration",
			Asset:       asset,
			Evidence:    ff.Detail,
			Description: "Reverse-proxy yoki origin server RFC 9112 framing sarlavhalarini (CL/TE) ziddiyatli uzatmoqda.",
			Remediation: "RFC 9112 §6.3 ga muvofiq bitta javobda Content-Length va Transfer-Encoding birga yuborilishini bloklang.",
			QoD:         qod,
		})
	}
}

func (e *webPostureBatchEngine) inspectRawWireRfc9112PostureGo(pu *url.URL, baseURL string, hostK string) {
	if e.dialFn == nil || e.hasProxy || e.proxyURL != "" {
		return
	}
	port := effectivePortWebBfsGo(pu)
	if port == "" {
		if strings.EqualFold(pu.Scheme, "https") {
			port = "443"
		} else {
			port = "80"
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), e.timeout)
	defer cancel()
	rawConn, err := e.dialFn(ctx, "tcp", net.JoinHostPort(hostK, port))
	if err != nil {
		return
	}
	conn := rawConn
	if strings.EqualFold(pu.Scheme, "https") {
		tlsConn := tls.Client(rawConn, &tls.Config{InsecureSkipVerify: true, ServerName: tlsSniServerNameGo(hostK)})
		_ = rawConn.SetDeadline(time.Now().Add(e.timeout))
		if hErr := tlsConn.Handshake(); hErr != nil {
			_ = rawConn.Close()
			return
		}
		conn = tlsConn
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(e.timeout))
	reqPath := pu.RequestURI()
	if reqPath == "" {
		reqPath = "/"
	}
	hostHdr := pu.Host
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
	if _, wErr := conn.Write([]byte(wireReq)); wErr != nil {
		return
	}
	e.requestsSent.Add(1)
	br := bufio.NewReaderSize(io.LimitReader(conn, 65536), 16384)
	statusLine, rErr := br.ReadString('\n')
	if rErr != nil || !strings.HasPrefix(statusLine, "HTTP/") {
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
			hdrMap[ln[:idx]] = append(hdrMap[ln[:idx]], strings.TrimSpace(ln[idx+1:]))
		}
		if lErr != nil {
			break
		}
	}
	e.emitRfc9112FindingsGo(baseURL, hostK, statusCode, hdrMap)
}

func (e *webPostureBatchEngine) runHttpMethodsChecksForTargetGo(
	_ WebPostureTargetGo,
	baseURL string,
	_ *WebPostureHostDataGo,
) {
	pu, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || pu == nil || pu.Hostname() == "" {
		return
	}
	orig := canonicalOriginKeyGo(pu)
	if orig == "" {
		orig = strings.ToLower(baseURL)
	}
	e.mu.Lock()
	if e.seenMethodOrigins[orig] {
		e.mu.Unlock()
		return
	}
	e.seenMethodOrigins[orig] = true
	e.mu.Unlock()

	hostK := strings.ToLower(strings.Trim(pu.Hostname(), "[]"))
	stOpt, hdrOpt, _ := e.fetchGo(false, "OPTIONS", baseURL, nil, nil, 8192)
	if hdrOpt != nil {
		allow := strings.ToUpper(hdrOpt.Get("Allow") + "," + hdrOpt.Get("Public"))
		if strings.Contains(allow, "TRACE") || stOpt == 405 {
			traceToken := "spdiag-" + randomHexNonceGo(4)
			stTr, _, bTr := e.fetchGo(false, "TRACE", baseURL, map[string]string{"X-DeadHand-Diag": traceToken}, nil, 16384)
			if stTr == 200 && bytes.Contains(bTr, []byte(traceToken)) {
				e.addFindingGo(WebPostureFindingGo{
					Agent:       "DEADHAND-Protocol",
					Title:       fmt.Sprintf("[CONFIRMED] HTTP TRACE Method Active (%s)", hostK),
					Category:    "HTTP Method Misconfiguration",
					Severity:    "Low",
					CVSS:        3.7,
					Vector:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
					CWE:         "CWE-693",
					OWASP:       "A05:2021 - Security Misconfiguration",
					Asset:       baseURL,
					Evidence:    fmt.Sprintf("TRACE %s returned HTTP 200 echoing X-DeadHand-Diag header", baseURL),
					Description: "Veb-server TRACE diagnostika metodiga so'rov sarlavhalarini tanada aks ettirishga ruxsat bermoqda.",
					Remediation: "Web server konfiguratsiyasida TRACE/TRACK metodlarini o'chiring (`TraceEnable Off`).",
					QoD:         95,
				})
			}
		}
		if e.hasProxy || e.proxyURL != "" {
			rawHdrMap := make(map[string][]string, len(hdrOpt))
			for k, vals := range hdrOpt {
				rawHdrMap[k] = vals
			}
			e.emitRfc9112FindingsGo(baseURL, hostK, stOpt, rawHdrMap)
		}
	}

	uCb := *pu
	if uCb.Path == "" {
		uCb.Path = "/"
	}
	qCb := uCb.Query()
	qCb.Set("_spcb", randomHexNonceGo(5))
	uCb.RawQuery = qCb.Encode()
	cbURL := uCb.String()

	stXfh, hdrXfh, bXfh := e.fetchGo(false, "GET", cbURL, map[string]string{"X-Forwarded-Host": "diag-host.deadhand.invalid"}, nil, 65536)
	if stXfh > 0 && hdrXfh != nil {
		if hit, ev := extractCanaryAttrOrLocationGo(stXfh, hdrXfh, bXfh, "diag-host.deadhand.invalid"); hit {
			persisted := false
			stCl, hdrCl, bCl := e.fetchGo(false, "GET", cbURL, nil, nil, 65536)
			if stCl > 0 && hdrCl != nil {
				if pHit, _ := extractCanaryAttrOrLocationGo(stCl, hdrCl, bCl, "diag-host.deadhand.invalid"); pHit {
					persisted = true
				}
			}
			if persisted {
				e.addFindingGo(WebPostureFindingGo{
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
					Description: "Kesh qatlami X-Forwarded-Host sarlavhasini kesh kalitiga kiritmasdan HTML/Redirect javobini keshlagan.",
					Remediation: "X-Forwarded-Host ni faqat ishonchli proksidan qabul qiling yoki Vary sarlavhasi / qat'iy canonical host o'rnating.",
					QoD:         99,
				})
			} else {
				e.addFindingGo(WebPostureFindingGo{
					Agent:       "DEADHAND-Web",
					Title:       fmt.Sprintf("[CONFIRMED] Unvalidated X-Forwarded-Host Link/Redirect Generation (%s)", hostK),
					Category:    "Host Header / Cache-Poisoning Candidate",
					Severity:    "Medium",
					CVSS:        6.5,
					Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
					CWE:         "CWE-644",
					OWASP:       "A05:2021 - Security Misconfiguration",
					Asset:       baseURL,
					Evidence:    ev + " on X-Forwarded-Host: diag-host.deadhand.invalid",
					Description: "Ilova X-Forwarded-Host qiymatini tekshirmasdan havola yoki Location sarlavhasida ishlatmoqda.",
					Remediation: "Canonical SERVER_NAME / ALLOWED_HOSTS oq-ro'yxatini majburiy qiling.",
					QoD:         95,
				})
			}
		}
	}

	e.inspectRawWireRfc9112PostureGo(pu, baseURL, hostK)
}
