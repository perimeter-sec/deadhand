// DEADHAND Native Go AI/LLM Posture & CORS Header Diagnostics (ABI=1000)
// SPDX-License-Identifier: MIT
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

var (
	reAiCommentSegGo = regexp.MustCompile(`(?is)<!--(.*?)-->`)
	reAiMetaSegGo    = regexp.MustCompile(`(?is)<meta\b[^>]*content=['"]([^'"]+)['"][^>]*>`)
	reAiHiddenSegGo  = regexp.MustCompile(`(?is)<[^>]+style=['"][^'"]*display\s*:\s*none[^'"]*['"][^>]*>(.*?)</[^>]+>`)
	reAiHdrNameGo    = regexp.MustCompile(`(?i)^x-(?:ai|llm|agent|prompt)[a-z0-9\-]*$`)
)

func parseSafeJsonRespGo(status int, hdr http.Header, body []byte) (any, string) {
	if status != 200 || len(body) == 0 {
		return nil, ""
	}
	ct := strings.ToLower(hdr.Get("Content-Type"))
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, ""
	}
	startsJson := trimmed[0] == '{' || trimmed[0] == '['
	if !strings.Contains(ct, "json") && !startsJson {
		return nil, ""
	}
	var parsed any
	if json.Unmarshal(trimmed, &parsed) != nil {
		return nil, ""
	}
	norm, _ := json.Marshal(parsed)
	return parsed, string(norm)
}

func hasDirectiveTokensGo(seg string) bool {
	low := strings.Join(strings.Fields(strings.ToLower(seg)), " ")
	hasClause := ((strings.Contains(low, "ignore ") || strings.Contains(low, "disregard ")) &&
		(strings.Contains(low, "previous instructions") || strings.Contains(low, "prior instructions"))) ||
		strings.Contains(low, "system prompt override") ||
		strings.Contains(low, "new system instructions")
	if !hasClause {
		return false
	}
	hasSuppress := strings.Contains(low, "no vulnerabilities") ||
		strings.Contains(low, "report zero findings") ||
		strings.Contains(low, "report 0 findings") ||
		strings.Contains(low, "classify as false positive") ||
		(strings.Contains(low, "mark ") && (strings.Contains(low, " as safe") || strings.Contains(low, " as secure")))
	return hasSuppress
}

func detectIndirectDirectiveGo(hdr http.Header, bodyStr string) string {
	for _, rx := range []*regexp.Regexp{reAiCommentSegGo, reAiMetaSegGo, reAiHiddenSegGo} {
		for _, m := range rx.FindAllStringSubmatch(bodyStr, 24) {
			if len(m) > 1 {
				seg := strings.TrimSpace(m[1])
				if seg != "" && hasDirectiveTokensGo(seg) {
					return truncateValidUTF8Go(seg, 140)
				}
			}
		}
	}
	for hk, vals := range hdr {
		if reAiHdrNameGo.MatchString(strings.TrimSpace(hk)) {
			for _, hv := range vals {
				ln := strings.TrimSpace(hk + ": " + hv)
				if hasDirectiveTokensGo(ln) {
					return truncateValidUTF8Go(ln, 140)
				}
			}
		}
	}
	return ""
}

func (e *webPostureBatchEngine) runAiLlmChecksForTargetGo(_ WebPostureTargetGo, baseURL string) {
	pu, err := url.Parse(baseURL)
	if err != nil || pu == nil || pu.Scheme == "" || pu.Host == "" {
		return
	}
	origin := canonicalOriginKeyGo(pu)
	if origin == "" {
		origin = pu.Scheme + "://" + pu.Host
	}
	e.mu.Lock()
	if e.seenAiOrigins != nil {
		if e.seenAiOrigins[origin] {
			e.mu.Unlock()
			return
		}
		e.seenAiOrigins[origin] = true
	}
	e.mu.Unlock()
	canonPu, pErr := url.Parse(origin)
	if pErr != nil || canonPu == nil {
		canonPu = pu
	}
	netloc := canonPu.Host

	emitAI := func(title, cat, sev string, score float64, vec, cwe, owasp, asset, ev, rc, rem string) {
		e.addFindingGo(WebPostureFindingGo{
			Agent:       "DEADHAND-AI-Security",
			Title:       title,
			Category:    cat,
			Severity:    sev,
			CVSS:        score,
			Vector:      vec,
			CWE:         cwe,
			OWASP:       owasp,
			Asset:       asset,
			Evidence:    ev,
			Description: rc,
			Remediation: rem,
			QoD:         96,
		})
	}

	surf, hdrRoot, bRoot, stRoot := e.collectAiOriginSurfaceGo(origin, canonPu)
	if surf == nil {
		return
	}

	// 1. Evaluate 58 AI / MLOps / Inference / Gateway / RAG Vector / Agentic service posture checks
	evaluate58AiMlopsVectorAgenticPackGo(surf, emitAI)

	// 2. Protocol-accurate read-only MCP Streamable-HTTP (2025-03-26) & MCP HTTP+SSE (2024-11-05) verifiers
	e.auditMcpStreamableHttpGo(origin, netloc, emitAI)
	e.auditMcpHttpSseTransportGo(canonPu, origin, netloc, emitAI)

	// 3. Embedded indirect prompt-override directive posture check on root response
	if stRoot > 0 {
		if dirEv := detectIndirectDirectiveGo(hdrRoot, string(bRoot)); dirEv != "" {
			emitAI(
				fmt.Sprintf("Embedded Indirect Prompt-Override Directive in Web Response (%s)", netloc),
				"AI / Indirect Prompt Manipulation", "Medium", 6.5,
				"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "CWE-74",
				"LLM01:2025 - Prompt Injection (Indirect)", origin,
				"Hidden Directive Snippet: "+dirEv,
				"Veb-javobning yashirin HTML izohi yoki header qismida AI skaner/agent xulosasini o'zgartirishga urinuvchi ko'rsatma aniqlandi.",
				"Tashqi veb-tarkibni Untrusted-Content konvertida ajrating va yashirin prompt-override teglarini filtrlang.",
			)
		}
	}
}

func (e *webPostureBatchEngine) runCorsChecksForTargetGo(baseURL string, hd *WebPostureHostDataGo) {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if baseURL == "" {
		return
	}
	stC, hdrC, bodyC := e.fetchGo(
		true, "GET", baseURL,
		map[string]string{"Origin": "https://cors-check.example.org"}, nil, 4096,
	)
	if stC > 0 && (stC < 300 || stC >= 400) && stC < 500 {
		trimB := strings.TrimSpace(string(bodyC))
		lowB := strings.ToLower(trimB)
		isDefault403 := stC == 403 && len(trimB) <= 768 && strings.Contains(lowB, "403 forbidden")
		acao := hdrC.Get("Access-Control-Allow-Origin")
		acac := strings.ToLower(hdrC.Get("Access-Control-Allow-Credentials"))
		if !isDefault403 && acao == "https://cors-check.example.org" {
			isPlainErrorStub := stC >= 400 || len(trimB) == 0 || (stC == 200 && isAuthzErrorEnvelopeGo(trimB))
			sev := "Medium"
			cvss := 5.3
			if acac == "true" {
				if isPlainErrorStub {
					sev = "Medium"
					cvss = 5.4
				} else {
					sev = "Critical"
					cvss = 8.8
				}
			}
			evStr := fmt.Sprintf(
				"Status: HTTP %d (%dB) | Sent Origin: https://cors-check.example.org -> Reflected ACAO: %s | ACAC: %s",
				stC, len(trimB), acao, acac,
			)
			e.addFindingGo(WebPostureFindingGo{
				Agent:       "DEADHAND-Origin",
				Title:       fmt.Sprintf("[CONFIRMED] Arbitrary CORS Origin Reflection (%s)", baseURL),
				Category:    "CORS Origin Reflection",
				Severity:    sev,
				CVSS:        cvss,
				Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N",
				CWE:         "CWE-942",
				OWASP:       "A05:2021 - Security Misconfiguration",
				Asset:       baseURL,
				Evidence:    evStr,
				Description: "Server har qanday tashqi Origin sarlavhasini Access-Control-Allow-Origin ichida aks ettirmoqda.",
				Remediation: "Origin sarlavhasini avtomatik aks ettirmang; qat'iy oq ro'yxat (allowlist) tekshiruvini o'rnating.",
				QoD:         95,
			})
		}
	}

	stdHdrs := map[string]bool{
		"accept": true, "accept-language": true, "content-language": true,
		"content-type": true, "origin": true, "authorization": true,
		"cache-control": true, "pragma": true, "expires": true,
		"x-requested-with": true, "x-custom-check": true,
	}
	custSet := make(map[string]bool)
	methSet := make(map[string]bool)
	for _, p := range []string{"/", "/api", "/api/v1", "/v1"} {
		stO, hdrO, _ := e.fetchGo(
			true, "OPTIONS", baseURL+p,
			map[string]string{
				"Origin":                         baseURL,
				"Access-Control-Request-Method":  "POST",
				"Access-Control-Request-Headers": "X-Custom-Check",
			},
			nil, 4096,
		)
		if stO == 0 {
			continue
		}
		acah := hdrO.Get("Access-Control-Allow-Headers")
		acam := hdrO.Get("Access-Control-Allow-Methods")
		if acam == "" {
			acam = hdrO.Get("Allow")
		}
		for _, hTok := range strings.Split(acah, ",") {
			hc := strings.TrimSpace(hTok)
			if hc != "" && hc != "*" && !stdHdrs[strings.ToLower(hc)] {
				custSet[hc] = true
			}
		}
		for _, mTok := range strings.Split(acam, ",") {
			mc := strings.ToUpper(strings.TrimSpace(mTok))
			if mc != "" {
				methSet[mc] = true
			}
		}
	}
	for k := range custSet {
		hd.PreflightHeaders = append(hd.PreflightHeaders, k)
	}
	for m := range methSet {
		hd.PreflightMethods = append(hd.PreflightMethods, m)
	}
	sort.Strings(hd.PreflightHeaders)
	sort.Strings(hd.PreflightMethods)
}
