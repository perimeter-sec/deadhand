// SPECTRE Native Go Web-Suite Framing & Cache Header Posture Checks (ABI=1000)
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"fmt"
	"net/http"
	"strings"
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
				Agent:       "SPECTRE-Protocol (RFC9112-Framing)",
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
	e.auditVcsMetadataGo(baseURL)
	if !tgt.SkipArchive {
		e.auditArchiveRangeHeadersGo(tgt, baseURL)
	}
	e.auditProxyNormalizationGo(tgt, baseURL, stRoot, bRoot)
	e.auditGraphqlAndSchemasGo(tgt, baseURL, hd)
	e.runCorsChecksForTargetGo(baseURL, hd)
}

func (e *webPostureBatchEngine) auditRootCacheHeadersGo(baseURL string, hdrRoot http.Header) {
	cacheStatus := hdrRoot.Get("CF-Cache-Status")
	if cacheStatus == "" {
		cacheStatus = hdrRoot.Get("X-Cache")
	}
	if cacheStatus == "" {
		cacheStatus = hdrRoot.Get("X-Drupal-Cache")
	}
	if cacheStatus == "" {
		cacheStatus = hdrRoot.Get("X-Varnish")
	}
	vary := hdrRoot.Get("Vary")
	cacheCtrl := hdrRoot.Get("Cache-Control")
	acao := strings.TrimSpace(hdrRoot.Get("Access-Control-Allow-Origin"))
	ccLow := strings.ToLower(cacheCtrl)
	privateOrNoStore := strings.Contains(ccLow, "no-store") ||
		strings.Contains(ccLow, "no-cache") ||
		strings.Contains(ccLow, "private")

	if hasTrueCacheStateGo(cacheStatus) && !privateOrNoStore &&
		!strings.Contains(strings.ToLower(vary), "origin") && acao != "" && acao != "*" {
		e.addFindingGo(WebPostureFindingGo{
			Agent:       "SPECTRE-Protocol (Cache-Auditor)",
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
	for _, apiP := range []string{"/api/me", "/api/user", "/api/profile", "/account"} {
		stA, hdrA, bA := e.fetchGo(true, "GET", baseURL+apiP, nil, nil, 32768)
		if stA != 200 || len(bA) <= 60 || !strings.Contains(strings.ToLower(hdrA.Get("Content-Type")), "application/json") {
			continue
		}
		lowBody := strings.ToLower(string(bA))
		isErrEnv := false
		for _, ek := range []string{`"unauthorized"`, `"unauthenticated"`, `"not found"`, `"status":401`, `"status":403`, `"status":404`} {
			if strings.Contains(lowBody, ek) {
				isErrEnv = true
				break
			}
		}
		if isErrEnv {
			continue
		}
		extURL := baseURL + apiP + "/spectre_check.css"
		stE, hdrE, bE := e.fetchGo(true, "GET", extURL, nil, nil, 32768)
		extCache := hdrE.Get("CF-Cache-Status")
		if extCache == "" {
			extCache = hdrE.Get("X-Cache")
		}
		extUp := strings.ToUpper(extCache)
		cachedHit := (strings.Contains(extUp, "HIT") || strings.Contains(extUp, "MISS") || strings.Contains(extUp, "EXPIRED")) &&
			!strings.Contains(extUp, "DYNAMIC") && !strings.Contains(extUp, "BYPASS")
		if stE == 200 && bytes.Equal(bE, bA) && cachedHit {
			e.addFindingGo(WebPostureFindingGo{
				Agent:       "SPECTRE-Protocol (Cache-Auditor)",
				Title:       fmt.Sprintf("[CONFIRMED] Dynamic API Path Ignores Static Suffix (%s/spectre_check.css)", apiP),
				Category:    "Web Cache Configuration Weakness",
				Severity:    "High",
				CVSS:        7.5,
				Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
				CWE:         "CWE-525",
				OWASP:       "A05:2021 - Security Misconfiguration",
				Asset:       extURL,
				Evidence:    fmt.Sprintf("Endpoint returned identical JSON (%dB) on .css suffix | Cache-Header: %s", len(bE), extUp),
				Description: "Dinamik API yo'li oxiriga .css qo'shilganda ham backend bir xil JSON qaytarmoqda.",
				Remediation: "Dinamik API endpointlarda 'Cache-Control: no-store, private' sarlavhasini o'rnating va qat'iy URL routing ishlating.",
				QoD:         95,
			})
			break
		}
	}
}
