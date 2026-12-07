// SPECTRE Native Go AI/LLM Posture & CORS Header Diagnostics (ABI=1000)
// SPDX-License-Identifier: Apache-2.0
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
	if err != nil || pu.Scheme == "" || pu.Host == "" {
		return
	}
	origin := pu.Scheme + "://" + pu.Host
	netloc := pu.Host

	stB1, hdrB1, bB1 := e.fetchGo(false, "GET", origin+"/spectre_ai_baseline_9918.json", nil, nil, 32768)
	if stB1 == 0 {
		return
	}
	stB2, hdrB2, bB2 := e.fetchGo(false, "GET", origin+"/spectre_ai_baseline_7742.json", nil, nil, 32768)
	_, normB1 := parseSafeJsonRespGo(stB1, hdrB1, bB1)
	_, normB2 := parseSafeJsonRespGo(stB2, hdrB2, bB2)
	isBaseJson := func(norm string) bool {
		return norm != "" && (norm == normB1 || norm == normB2)
	}
	emitAI := func(title, cat, sev string, score float64, vec, cwe, owasp, asset, ev, rc, rem string) {
		e.addFindingGo(WebPostureFindingGo{
			Agent:       "SPECTRE-AI-Security",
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
			QoD:         95,
		})
	}

	stOl, hdrOl, bOl := e.fetchGo(false, "GET", origin+"/api/tags", nil, nil, 32768)
	if objOl, normOl := parseSafeJsonRespGo(stOl, hdrOl, bOl); objOl != nil && !isBaseJson(normOl) {
		if mOl, ok := objOl.(map[string]any); ok {
			if rawModels, okM := mOl["models"].([]any); okM {
				var models []string
				for _, it := range rawModels {
					if mm, okD := it.(map[string]any); okD {
						_, hasDig := mm["digest"]
						_, hasMod := mm["modified_at"]
						if hasDig || hasMod {
							nm, _ := mm["name"].(string)
							models = append(models, nm)
						}
					}
				}
				if len(models) > 0 || len(mOl) == 1 {
					shown := models
					if len(shown) > 5 {
						shown = shown[:5]
					}
					modStr := strings.Join(shown, ", ")
					if modStr == "" {
						modStr = "empty registry"
					}
					emitAI(
						fmt.Sprintf("[CONFIRMED] Unauthenticated Ollama LLM Model Registry (%s)", netloc),
						"AI / LLM Infrastructure Exposure", "Critical", 9.1,
						"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "CWE-306",
						"LLM08:2025 - Excessive Agency / Unauthenticated Runtime", origin+"/api/tags",
						fmt.Sprintf("GET /api/tags HTTP 200 | Exposed Models (%d): %s", len(models), modStr),
						"Ollama AI model serveri autentifikatsiyasiz tashqi tarmoqqa ochiq qoldirilgan.",
						"`OLLAMA_HOST=127.0.0.1` o'rnating va reverse-proxy orqali mTLS / Bearer autentifikatsiya qo'llang.",
					)
				}
			}
		}
	}

	stVm, hdrVm, bVm := e.fetchGo(false, "GET", origin+"/v1/models", nil, nil, 32768)
	if objVm, normVm := parseSafeJsonRespGo(stVm, hdrVm, bVm); objVm != nil && !isBaseJson(normVm) {
		if mVm, ok := objVm.(map[string]any); ok && mVm["object"] == "list" {
			if rawData, okD := mVm["data"].([]any); okD {
				var mids []string
				for _, it := range rawData {
					if mm, okM := it.(map[string]any); okM {
						_, hasOwn := mm["owned_by"]
						if hasOwn || mm["object"] == "model" {
							idS, _ := mm["id"].(string)
							if idS != "" {
								mids = append(mids, idS)
							}
						}
					}
				}
				if len(mids) > 0 {
					shown := mids
					if len(shown) > 5 {
						shown = shown[:5]
					}
					emitAI(
						fmt.Sprintf("[CONFIRMED] Unauthenticated OpenAI-Compatible LLM Endpoint (%s)", netloc),
						"AI / LLM Infrastructure Exposure", "High", 8.2,
						"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N", "CWE-306",
						"LLM08:2025 - Unauthenticated Inference Surface", origin+"/v1/models",
						fmt.Sprintf("GET /v1/models HTTP 200 | Served Models (%d): %s", len(mids), strings.Join(shown, ", ")),
						"vLLM / LiteLLM / LocalAI xulosa chiqarish (inference) API nuqtasi API kalitisiz ochiq ishlamoqda.",
						"`--api-key` bayrog'ini yoqing va AI shlyuzda rate-limit hamda autentifikatsiya talab qiling.",
					)
				}
			}
		}
	}

	stQd, hdrQd, bQd := e.fetchGo(false, "GET", origin+"/collections", nil, nil, 32768)
	if objQd, normQd := parseSafeJsonRespGo(stQd, hdrQd, bQd); objQd != nil && !isBaseJson(normQd) {
		if mQd, ok := objQd.(map[string]any); ok && mQd["status"] == "ok" {
			if resMap, okR := mQd["result"].(map[string]any); okR {
				if rawCols, okC := resMap["collections"].([]any); okC {
					var cols []string
					for _, it := range rawCols {
						if cm, okM := it.(map[string]any); okM {
							nm, _ := cm["name"].(string)
							cols = append(cols, nm)
						}
					}
					shown := cols
					if len(shown) > 6 {
						shown = shown[:6]
					}
					colStr := strings.Join(shown, ", ")
					if colStr == "" {
						colStr = "0"
					}
					emitAI(
						fmt.Sprintf("[CONFIRMED] Unauthenticated Qdrant RAG Vector Database (%s)", netloc),
						"AI / RAG Vector Store Exposure", "Critical", 9.1,
						"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "CWE-306",
						"LLM06:2025 - Sensitive Information Disclosure (RAG)", origin+"/collections",
						fmt.Sprintf("GET /collections HTTP 200 | Collections (%d): %s", len(cols), colStr),
						"Qdrant RAG vektor bazasi API kalitisiz ichki embedding kolleksiyalariga ochiq ruxsat bermoqda.",
						"`service.api_key` va TLS shifrlashni Qdrant konfiguratsiyasida majburiy qiling.",
					)
				}
			}
		}
	}

	stCh, hdrCh, bCh := e.fetchGo(false, "GET", origin+"/api/v1/collections", nil, nil, 32768)
	if objCh, normCh := parseSafeJsonRespGo(stCh, hdrCh, bCh); objCh != nil && !isBaseJson(normCh) {
		if arrCh, ok := objCh.([]any); ok && len(arrCh) > 0 {
			chkN := len(arrCh)
			if chkN > 3 {
				chkN = 3
			}
			validCh := true
			for i := 0; i < chkN; i++ {
				cm, okM := arrCh[i].(map[string]any)
				if !okM {
					validCh = false
					break
				}
				_, hasNm := cm["name"]
				_, hasDim := cm["dimension"]
				_, hasTen := cm["tenant"]
				_, hasMet := cm["metadata"]
				if !hasNm || (!hasDim && !hasTen && !hasMet) {
					validCh = false
					break
				}
			}
			if validCh {
				var cols []string
				for i := 0; i < len(arrCh) && i < 6; i++ {
					if cm, okM := arrCh[i].(map[string]any); okM {
						nm, _ := cm["name"].(string)
						cols = append(cols, nm)
					}
				}
				emitAI(
					fmt.Sprintf("[CONFIRMED] Unauthenticated ChromaDB Vector Store (%s)", netloc),
					"AI / RAG Vector Store Exposure", "Critical", 9.1,
					"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "CWE-306",
					"LLM06:2025 - Sensitive Information Disclosure (RAG)", origin+"/api/v1/collections",
					"GET /api/v1/collections HTTP 200 | Collections: "+strings.Join(cols, ", "),
					"ChromaDB vektor bazasi autentifikatsiyasiz korporativ RAG hujjat kolleksiyalarini ochiq qaytarmoqda.",
					"`CHROMA_SERVER_AUTHN_CREDENTIALS` token autentifikatsiyasini yoqing.",
				)
			}
		}
	}

	stRy, hdrRy, bRy := e.fetchGo(false, "GET", origin+"/api/version", nil, nil, 16384)
	if objRy, normRy := parseSafeJsonRespGo(stRy, hdrRy, bRy); objRy != nil && !isBaseJson(normRy) {
		if mRy, ok := objRy.(map[string]any); ok {
			_, hasRay := mRy["ray_version"]
			_, hasPy := mRy["python_version"]
			_, hasVer := mRy["version"]
			if hasRay && (hasPy || hasVer) {
				rv, _ := mRy["ray_version"].(string)
				emitAI(
					fmt.Sprintf("[CONFIRMED] Unauthenticated Ray Distributed AI Cluster API (%s)", netloc),
					"AI / Compute Cluster Exposure", "Critical", 9.8,
					"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CWE-306",
					"LLM08:2025 - Unauthenticated Compute Cluster", origin+"/api/version",
					"GET /api/version HTTP 200 | ray_version="+rv,
					"Ray AI klaster boshqaruv paneli autentifikatsiyasiz ochiq holatda ishlamoqda.",
					"Ray Dashboard portini (`:8265`) faqat `127.0.0.1` yoki autentifikatsiyali ingress ortiga yoping.",
				)
			}
		}
	}

	mcpReq := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`)
	stMcp, hdrMcp, bMcp := e.fetchGo(
		false, "POST", origin+"/mcp",
		map[string]string{"Content-Type": "application/json"}, mcpReq, 32768,
	)
	if objMcp, _ := parseSafeJsonRespGo(stMcp, hdrMcp, bMcp); objMcp != nil {
		if mMcp, ok := objMcp.(map[string]any); ok && mMcp["jsonrpc"] == "2.0" {
			if resM, okR := mMcp["result"].(map[string]any); okR {
				if rawTools, okT := resM["tools"].([]any); okT && len(rawTools) > 0 {
					chkN := len(rawTools)
					if chkN > 3 {
						chkN = 3
					}
					validT := true
					for i := 0; i < chkN; i++ {
						tm, okM := rawTools[i].(map[string]any)
						if !okM {
							validT = false
							break
						}
						if _, hasNm := tm["name"]; !hasNm {
							validT = false
							break
						}
					}
					if validT {
						var tNames []string
						for i := 0; i < len(rawTools) && i < 6; i++ {
							if tm, okM := rawTools[i].(map[string]any); okM {
								nm, _ := tm["name"].(string)
								tNames = append(tNames, nm)
							}
						}
						emitAI(
							fmt.Sprintf("[CONFIRMED] Unauthenticated MCP (Model Context Protocol) Tool Server (%s)", netloc),
							"AI Agentic / MCP Exposure", "Critical", 9.6,
							"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N", "CWE-306",
							"LLM08:2025 - Excessive Agency (Unauthenticated MCP)", origin+"/mcp",
							fmt.Sprintf("JSON-RPC tools/list returned %d agentic tools: %s", len(rawTools), strings.Join(tNames, ", ")),
							"MCP serveri autentifikatsiyasiz agent vositalari (`tools/list`) ro'yxatini ochiq bermoqda.",
							"MCP transportida OAuth 2.1 / Bearer token tekshiruvini majburiy qiling.",
						)
					}
				}
			}
		}
	}

	stRoot, hdrRoot, bRoot := e.fetchGo(false, "GET", origin, nil, nil, 65536)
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
			isPlainErrorStub := (stC == 404 || stC == 400 || stC == 405) &&
				len(trimB) <= 128 &&
				!strings.HasPrefix(trimB, "{") &&
				!strings.HasPrefix(trimB, "[")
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
				Agent:       "SPECTRE-Origin",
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
