// DEADHAND Native Go Schema, GraphQL, Proxy Route & DNS Posture Checks (ABI=1000)
// SPDX-License-Identifier: MIT
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

var (
	reGqlSuggestMsgGo  = regexp.MustCompile(`(?i)Did you mean\s+([^?]+)\?`)
	reGqlQuotedFieldGo = regexp.MustCompile(`\\?"([a-zA-Z0-9_]+)\\?"`)
	reKeycloakRealmGo  = regexp.MustCompile(`^(https?://[^/?#\s]+(?:/auth)?/realms/([a-zA-Z0-9_\-]+))`)
)

func fullSha256HexGo(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func (e *webPostureBatchEngine) auditProxyNormalizationGo(
	tgt WebPostureTargetGo,
	baseURL string,
	rootStatus int,
	rootBody []byte,
) {
	homeLen := -1
	homeHash := ""
	if rootStatus > 0 {
		rootCap := rootBody
		if len(rootCap) > 32768 {
			rootCap = rootCap[:32768]
		}
		homeLen = len(rootCap)
		homeHash = fullSha256HexGo(rootCap)
	}
	aclCal, hasAclCal := e.calibrateDualPathGo(baseURL, "/deadhand-acl-nonexistent-91827", "/deadhand-acl-nonexistent-44821")
	_, _, bNf := e.fetchGo(true, "GET", baseURL+"/deadhand-acl-nonexistent-91827", nil, nil, 32768)
	nfHash := fullSha256HexGo(bNf)

	stCalX, _, _ := e.fetchGo(
		true, "GET", baseURL,
		map[string]string{"X-Original-URL": "/deadhand-acl-nonexistent-91827"}, nil, 8192,
	)
	supportsXOrig := stCalX == 400 || stCalX == 403 || stCalX == 404
	stCalRw, _, _ := e.fetchGo(
		true, "GET", baseURL,
		map[string]string{"X-Rewrite-URL": "/deadhand-acl-nonexistent-91827"}, nil, 8192,
	)
	supportsXRewrite := stCalRw == 400 || stCalRw == 403 || stCalRw == 404

	candPaths := []string{"/admin", "/api/admin", "/actuator", "/metrics", "/swagger-ui.html", "/internal", "/console", "/debug"}
	seenP := make(map[string]bool, len(candPaths))
	for _, cp := range candPaths {
		seenP[cp] = true
	}
	for _, ep := range tgt.Endpoints {
		if pu, err := url.Parse(ep); err == nil && pu.Path != "" && !seenP[pu.Path] {
			pl := strings.ToLower(pu.Path)
			if strings.Contains(pl, "admin") || strings.Contains(pl, "internal") ||
				strings.Contains(pl, "manage") || strings.Contains(pl, "actuator") {
				seenP[pu.Path] = true
				candPaths = append(candPaths, pu.Path)
				if len(candPaths) >= 8 {
					break
				}
			}
		}
	}
	if len(candPaths) > 8 {
		candPaths = candPaths[:8]
	}

	type aclVariantGo struct {
		label string
		url   string
		hdrs  map[string]string
	}
	for _, path := range candPaths {
		fullU := baseURL + path
		stB, _, bBase := e.fetchGo(true, "GET", fullU, nil, nil, 32768)
		if stB != 401 && stB != 403 {
			continue
		}
		baseBlockLen := len(bBase)
		baseBlockHash := fullSha256HexGo(bBase)
		cleanP := strings.TrimLeft(path, "/")
		var variants []aclVariantGo
		if supportsXOrig {
			variants = append(variants,
				aclVariantGo{"Header: X-Original-URL", baseURL, map[string]string{"X-Original-URL": path}},
			)
		}
		if supportsXRewrite {
			variants = append(variants,
				aclVariantGo{"Header: X-Rewrite-URL", baseURL, map[string]string{"X-Rewrite-URL": path}},
			)
		}
		variants = append(variants,
			aclVariantGo{"Header: X-Forwarded-For", fullU, map[string]string{"X-Forwarded-For": "127.0.0.1"}},
			aclVariantGo{"Header: X-Real-IP", fullU, map[string]string{"X-Real-IP": "127.0.0.1"}},
			aclVariantGo{"Path: /%2e/" + cleanP, baseURL + "/%2e/" + cleanP, nil},
			aclVariantGo{"Path: /" + cleanP + "/..;/", baseURL + "/" + cleanP + "/..;/", nil},
			aclVariantGo{"Path: /" + cleanP + ".json", baseURL + "/" + cleanP + ".json", nil},
		)
		homeTol := 40
		if homeLen > 0 && int(float64(homeLen)*0.05) > homeTol {
			homeTol = int(float64(homeLen) * 0.05)
		}
		for _, v := range variants {
			stP, _, bP := e.fetchGo(true, "GET", v.url, v.hdrs, nil, 32768)
			sP := string(bP)
			if stP == 200 && len(bP) > 40 && !isAuthzErrorEnvelopeGo(sP) &&
				(!hasAclCal || !isPostureSoft200Go(stP, sP, aclCal)) {
				pHash := fullSha256HexGo(bP)
				if pHash != homeHash && pHash != nfHash && pHash != baseBlockHash &&
					absIntGo(len(bP)-baseBlockLen) > 25 &&
					(homeLen < 0 || absIntGo(len(bP)-homeLen) > homeTol) {
					e.addFindingGo(WebPostureFindingGo{
						Agent:       "DEADHAND-Web",
						Title:       fmt.Sprintf("[CONFIRMED] Reverse-Proxy ACL Normalization Discrepancy (%s)", path),
						Category:    "Broken Access Control",
						Severity:    "High",
						CVSS:        8.2,
						Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
						CWE:         "CWE-436",
						OWASP:       "A01:2021 - Broken Access Control",
						Asset:       fullU,
						Evidence:    fmt.Sprintf("Baseline: HTTP %d (%dB) -> Probe [%s] returned HTTP 200 (%dB)", stB, baseBlockLen, v.label, len(bP)),
						Description: "Reverse-proxy va backend server o'rtasida URL normalizatsiyasi yoki sarlavhalarni qayta ishlashda nomuvofiqlik aniqlandi.",
						Remediation: "ACL tekshiruvini backend router darajasida ham majburiy bajaring va X-Original-URL sarlavhalarini bloklang.",
						QoD:         95,
					})
					break
				}
			}
		}
	}
}

func (e *webPostureBatchEngine) auditGraphqlAndSchemasGo(
	tgt WebPostureTargetGo,
	baseURL string,
	hd *WebPostureHostDataGo,
) {
	pu, _ := url.Parse(baseURL)
	netloc := baseURL
	if pu != nil && pu.Host != "" {
		netloc = pu.Host
	}

	jsonHdr := map[string]string{"Content-Type": "application/json"}
	batchReq := []byte(`[{"query":"{__typename}"},{"query":"{__typename}"},{"query":"{__typename}"}]`)
	aliasReq := []byte(
		`{"query":"{a01:__typename a02:__typename a03:__typename a04:__typename a05:__typename a06:__typename ` +
			`a07:__typename a08:__typename a09:__typename a10:__typename a11:__typename a12:__typename ` +
			`a13:__typename a14:__typename a15:__typename a16:__typename}"}`,
	)
	typeReq := []byte(`{"query":"{__typename}"}`)
	introReq := []byte(`{"query":"{__schema{queryType{name}mutationType{fields{name}}}}"}`)
	sugReqs := [][]byte{
		[]byte(`{"query":"{ usr adm cfg tok pay ord acc prof sec int }"}`),
		[]byte(`{"query":"mutation { log reg upd del pay rst tok adm }"}`),
	}

	allSugSet := make(map[string]bool)
	batchReported := false
	aliasReported := false
	for _, gp := range []string{"/graphql", "/api/graphql", "/v1/graphql", "/query"} {
		sugSet := make(map[string]bool)
		gurl := baseURL + gp
		stChk, _, bChk := e.fetchGo(true, "POST", gurl, jsonHdr, typeReq, 16384)
		sChk := string(bChk)
		if (stChk != 200 && stChk != 400) || !json.Valid(bChk) || (!strings.Contains(sChk, `"data"`) && !strings.Contains(sChk, `"errors"`)) {
			continue
		}
		hd.GraphQLPaths = append(hd.GraphQLPaths, gp)

		stIn, _, bIn := e.fetchGo(true, "POST", gurl, jsonHdr, introReq, 65536)
		if stIn == 200 && json.Valid(bIn) {
			var inObj map[string]any
			var allMuts, privMuts []string
			validIntroSchema := false
			if json.Unmarshal(bIn, &inObj) == nil {
				if dMap, ok := inObj["data"].(map[string]any); ok && dMap != nil {
					if sMap, ok := dMap["__schema"].(map[string]any); ok && sMap != nil {
						if qtMap, okQt := sMap["queryType"].(map[string]any); okQt && qtMap != nil {
							validIntroSchema = true
						}
						if mMap, ok := sMap["mutationType"].(map[string]any); ok {
							if fArr, ok := mMap["fields"].([]any); ok {
								for _, fi := range fArr {
									if fm, ok := fi.(map[string]any); ok {
										if nm, _ := fm["name"].(string); nm != "" {
											allMuts = append(allMuts, nm)
											nl := strings.ToLower(nm)
											for _, pk := range []string{"admin", "role", "delete", "grant", "perm", "password", "secret", "token", "ban", "config", "export"} {
												if strings.Contains(nl, pk) {
													privMuts = append(privMuts, nm)
													break
												}
											}
										}
									}
								}
							}
						}
					}
				}
			}
			if validIntroSchema {
				sevI := "Medium"
				cvssI := 5.3
				titleSuffix := ""
				mutEv := fmt.Sprintf(" | Mutations: %d", len(allMuts))
				if len(privMuts) > 0 {
					sevI = "High"
					cvssI = 7.5
					titleSuffix = " with Privileged Mutations"
					shownM := privMuts
					if len(shownM) > 8 {
						shownM = shownM[:8]
					}
					mutEv = fmt.Sprintf(" | Privileged Mutations (%d): %s", len(privMuts), strings.Join(shownM, ", "))
				}
				e.addFindingGo(WebPostureFindingGo{
					Agent:       "DEADHAND-Web (GraphQL-Introspect)",
					Title:       fmt.Sprintf("[CONFIRMED] GraphQL Introspection Enabled%s (%s)", titleSuffix, gp),
					Category:    "API Schema Disclosure",
					Severity:    sevI,
					CVSS:        cvssI,
					Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
					CWE:         "CWE-200",
					OWASP:       "A05:2021 - Security Misconfiguration",
					Asset:       gurl,
					Evidence:    fmt.Sprintf("GraphQL __schema introspection succeeded on %s%s", gurl, mutEv),
					Description: "Production muhitida GraphQL `__schema` introspeksiyasi ochiq qoldirilgan.",
					Remediation: "Production serverda GraphQL Introspection opsiyasini o'chirib qo'ying.",
					QoD:         95,
				})
			}
		}

		stIde, _, bIde := e.fetchGo(true, "GET", gurl, map[string]string{"Accept": "text/html"}, nil, 16384)
		sIde := string(bIde)
		if stIde == 200 && (strings.Contains(sIde, "GraphiQL") || strings.Contains(sIde, "GraphQL Playground") || strings.Contains(sIde, "Apollo Sandbox")) {
			e.addFindingGo(WebPostureFindingGo{
				Agent:       "DEADHAND-Web (GraphQL-IDE)",
				Title:       fmt.Sprintf("[CONFIRMED] Exposed Interactive GraphQL IDE in Production (%s)", gp),
				Category:    "Debug / Development Interface Exposure",
				Severity:    "Low",
				CVSS:        3.7,
				Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
				CWE:         "CWE-489",
				OWASP:       "A05:2021 - Security Misconfiguration",
				Asset:       gurl,
				Evidence:    fmt.Sprintf("GET %s (Accept: text/html) rendered interactive GraphQL IDE console", gurl),
				Description: "Production serverda interaktiv GraphQL IDE konsoli ochiq qoldirilgan.",
				Remediation: "GraphiQL / Apollo Sandbox / Playground interfeysini faqat `NODE_ENV=development` muhitida yoqing.",
				QoD:         95,
			})
		}

		for _, sq := range sugReqs {
			_, _, bSug := e.fetchGo(true, "POST", gurl, jsonHdr, sq, 16384)
			sSug := string(bSug)
			if strings.Contains(sSug, "Did you mean") {
				for _, m := range reGqlSuggestMsgGo.FindAllStringSubmatch(sSug, 16) {
					if len(m) > 1 {
						for _, fm := range reGqlQuotedFieldGo.FindAllStringSubmatch(m[1], 16) {
							if len(fm) > 1 && fm[1] != "" {
								sugSet[fm[1]] = true
							}
						}
					}
				}
			}
		}

		if !batchReported {
			stBt, hdrBt, bBt := e.fetchGo(true, "POST", gurl, jsonHdr, batchReq, 16384)
			if stBt == 200 && strings.Contains(strings.ToLower(hdrBt.Get("Content-Type")), "json") {
				var bArr []map[string]any
				if json.Unmarshal(bBt, &bArr) == nil && len(bArr) == 3 {
					allData := true
					for _, x := range bArr {
						dMapB, hasD := x["data"].(map[string]any)
						if !hasD || len(dMapB) == 0 || x["errors"] != nil {
							allData = false
							break
						}
					}
					if allData {
						batchReported = true
						e.addFindingGo(WebPostureFindingGo{
							Agent:       "DEADHAND-Schema (GraphQL-Audit)",
							Title:       fmt.Sprintf("[CONFIRMED] GraphQL Array Query Batching Enabled (%s)", netloc),
							Category:    "GraphQL Rate-Limit / DoS Posture",
							Severity:    "Medium",
							CVSS:        5.8,
							Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:L",
							CWE:         "CWE-770",
							OWASP:       "API4:2023 - Unrestricted Resource Consumption",
							Asset:       gurl,
							Evidence:    "POST [3x {__typename}] executed as batched JSON array response",
							Description: "GraphQL serveri bitta HTTP so'rov ichida massiv (batch) so'rovlarni cheklovsiz bajarmoqda.",
							Remediation: "GraphQL Gateway da query batching limitini (`allowBatchedHttpRequests: false`) o'chiring.",
							QoD:         95,
						})
					}
				}
			}
		}

		if !aliasReported {
			stAl, hdrAl, bAl := e.fetchGo(true, "POST", gurl, jsonHdr, aliasReq, 16384)
			if stAl == 200 && strings.Contains(strings.ToLower(hdrAl.Get("Content-Type")), "json") {
				var alObj map[string]any
				if json.Unmarshal(bAl, &alObj) == nil {
					_, hasErrs := alObj["errors"]
					if dMap, ok := alObj["data"].(map[string]any); ok && !hasErrs {
						_, ok01 := dMap["a01"]
						_, ok16 := dMap["a16"]
						if ok01 && ok16 && len(dMap) >= 16 {
							aliasReported = true
							e.addFindingGo(WebPostureFindingGo{
								Agent:       "DEADHAND-Schema (GraphQL-Audit)",
								Title:       fmt.Sprintf("[CONFIRMED] GraphQL Field Alias Amplification Permitted (%s)", netloc),
								Category:    "GraphQL Rate-Limit / DoS Posture",
								Severity:    "Medium",
								CVSS:        5.3,
								Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
								CWE:         "CWE-770",
								OWASP:       "API4:2023 - Unrestricted Resource Consumption",
								Asset:       gurl,
								Evidence:    "POST {a01:__typename .. a16:__typename} resolved 16/16 aliases in a single query without cost/alias rejection",
								Description: "GraphQL serveri bitta so'rov ichida ko'p sonli field alias takrorlanishiga (query cost / alias limit) cheklov qo'llamagan.",
								Remediation: "GraphQL serverda `maxAliases` (masalan `<= 10`) va `queryComplexity` / `maxDepth` cheklovlarini majburiy yoqing.",
								QoD:         95,
							})
						}
					}
				}
			}
		}

		if len(sugSet) > 0 {
			epSugs := make([]string, 0, len(sugSet))
			for k := range sugSet {
				epSugs = append(epSugs, k)
				allSugSet[k] = true
			}
			sort.Strings(epSugs)
			shownF := epSugs
			if len(shownF) > 18 {
				shownF = shownF[:18]
			}
			e.addFindingGo(WebPostureFindingGo{
				Agent:       "DEADHAND-Web (GraphQL-Suggest)",
				Title:       fmt.Sprintf("[CONFIRMED] GraphQL Schema Leaked via Field Suggestions (%s)", gp),
				Category:    "API Schema Disclosure",
				Severity:    "Medium",
				CVSS:        5.3,
				Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
				CWE:         "CWE-209",
				OWASP:       "A05:2021 - Security Misconfiguration",
				Asset:       gurl,
				Evidence:    fmt.Sprintf("Reconstructed GraphQL Fields (%d): %s", len(epSugs), strings.Join(shownF, ", ")),
				Description: "GraphQL serverida 'Did you mean...?' xatolik xabarlari orqali sxema maydonlari ochiqlanmoqda.",
				Remediation: "Apollo/GraphQL serverda field suggestion xususiyatini production muhitida o'chirib qo'ying.",
				QoD:         95,
			})
		}
	}
	if len(allSugSet) > 0 {
		for k := range allSugSet {
			hd.GraphQLSuggestions = append(hd.GraphQLSuggestions, k)
		}
		sort.Strings(hd.GraphQLSuggestions)
	}

	oidcURLs := []string{baseURL + "/.well-known/openid-configuration"}
	if strings.Contains(baseURL, "id.") || strings.Contains(baseURL, "sso.") ||
		strings.Contains(baseURL, "auth.") || strings.Contains(baseURL, "keycloak.") {
		for _, rn := range []string{"master", "smart-realm", "main", "public"} {
			oidcURLs = append(oidcURLs, baseURL+"/realms/"+rn+"/.well-known/openid-configuration")
		}
	}
	for _, ep := range tgt.Endpoints {
		if m := reKeycloakRealmGo.FindStringSubmatch(strings.TrimSpace(ep)); len(m) > 1 && len(oidcURLs) < 7 {
			candOidc := strings.TrimRight(m[1], "/") + "/.well-known/openid-configuration"
			if isURLInScopeReconGo(candOidc, e.req.InScopeHosts, e.req.OutOfScope) {
				if ouU, uErr := url.Parse(candOidc); uErr == nil && ouU != nil {
					if len(e.req.InScopeHosts) > 0 || e.inScopeOrigins[canonicalOriginKeyGo(ouU)] {
						oidcURLs = append(oidcURLs, candOidc)
					}
				}
			}
		}
	}
	for _, ou := range oidcURLs {
		if (len(e.req.InScopeHosts) > 0 || len(e.req.OutOfScope) > 0) &&
			!isURLInScopeReconGo(ou, e.req.InScopeHosts, e.req.OutOfScope) {
			continue
		}
		if len(e.req.InScopeHosts) == 0 {
			if ouU, uErr := url.Parse(ou); uErr != nil || ouU == nil || !e.inScopeOrigins[canonicalOriginKeyGo(ouU)] {
				continue
			}
		}
		stO, _, bO := e.fetchGo(true, "GET", ou, nil, nil, 65536)
		sO := string(bO)
		if stO == 200 && strings.Contains(sO, `"issuer"`) {
			hd.OIDCConfigs[ou] = sO
		}
	}

	const maxOpenApiBytes int64 = 2097152
	for _, dp := range []string{"/v3/api-docs", "/v2/api-docs", "/openapi.json", "/v1/openapi.json", "/swagger.json", "/api/openapi.json", "/api-docs"} {
		fullD := baseURL + dp
		stD, _, bD := e.fetchGo(true, "GET", fullD, nil, nil, maxOpenApiBytes+1)
		if stD == 200 && int64(len(bD)) <= maxOpenApiBytes {
			sD := string(bD)
			if strings.HasPrefix(strings.TrimSpace(sD), "{") && strings.Contains(sD, `"paths"`) && json.Valid(bD) {
				hd.OpenAPISpecs[fullD] = sD
				break
			}
		}
	}
}

func (e *webPostureBatchEngine) runApexDnsSuiteGo(apexDomain string, hd *WebPostureHostDataGo) {
	if e.hasProxy || strings.TrimSpace(e.proxyURL) != "" || getSocketProxyUrlGo() != "" {
		return
	}
	apex := normalizeHostTokenGo(apexDomain)
	if apex == "" || parseNormalizedIPGo(apex) != nil || isInternalOrLabDomainGo(apex) {
		return
	}
	dnsTimeout := 2200 * time.Millisecond
	visited := make(map[string]bool)
	var danglingIncludes []string

	var countSpf func(dom string, depth int) (int, string)
	countSpf = func(dom string, depth int) (int, string) {
		if depth > 5 || visited[dom] {
			return 0, ""
		}
		visited[dom] = true
		ctx, cancel := context.WithTimeout(context.Background(), dnsTimeout)
		txts, err := net.DefaultResolver.LookupTXT(ctx, dom)
		cancel()
		if err != nil {
			if depth > 0 {
				var dnsErr *net.DNSError
				if (errors.As(err, &dnsErr) && dnsErr.IsNotFound && !dnsErr.IsTemporary) ||
					strings.Contains(strings.ToLower(err.Error()), "no such host") {
					danglingIncludes = append(danglingIncludes, dom)
				}
			}
			return 0, ""
		}
		spfTxt := ""
		for _, tx := range txts {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(tx)), "v=spf1") {
				spfTxt = strings.TrimSpace(tx)
				break
			}
		}
		if spfTxt == "" {
			return 0, ""
		}
		lookups := 0
		for _, tok := range strings.Fields(spfTxt) {
			tl := strings.TrimLeft(strings.ToLower(tok), "+-~?")
			if tl == "a" || tl == "mx" || tl == "ptr" ||
				strings.HasPrefix(tl, "a:") || strings.HasPrefix(tl, "mx:") ||
				strings.HasPrefix(tl, "exists:") || strings.HasPrefix(tl, "ptr:") {
				lookups++
			} else if strings.HasPrefix(tl, "include:") {
				lookups++
				subN, _ := countSpf(strings.TrimSpace(tl[8:]), depth+1)
				lookups += subN
			} else if strings.HasPrefix(tl, "redirect=") {
				lookups++
				subN, _ := countSpf(strings.TrimSpace(tl[9:]), depth+1)
				lookups += subN
			}
		}
		return lookups, spfTxt
	}

	totalLookups, rootSpf := countSpf(apex, 0)
	dmarcTxt := ""
	ctxD, cancelD := context.WithTimeout(context.Background(), dnsTimeout)
	if dTxts, err := net.DefaultResolver.LookupTXT(ctxD, "_dmarc."+apex); err == nil {
		for _, tx := range dTxts {
			if strings.Contains(strings.ToLower(tx), "v=dmarc1") {
				dmarcTxt = strings.TrimSpace(tx)
				break
			}
		}
	}
	cancelD()

	ctxM, cancelM := context.WithTimeout(context.Background(), dnsTimeout)
	if mTxts, err := net.DefaultResolver.LookupTXT(ctxM, "_mta-sts."+apex); err == nil {
		for _, tx := range mTxts {
			if strings.Contains(strings.ToLower(tx), "v=sts") {
				e.addTaskLogGo(WebPostureTaskLogGo{
					Agent:   "DEADHAND-Intel",
					Tool:    "mta_sts",
					Status:  "COMPLETED",
					Command: apex,
					Summary: "MTA-STS Enabled: " + truncateValidUTF8Go(strings.TrimSpace(tx), 100),
				})
				break
			}
		}
	}
	cancelM()

	var issues []string
	if rootSpf == "" {
		issues = append(issues, "Missing SPF Record")
	} else {
		spfLow := strings.ToLower(rootSpf)
		if strings.Contains(spfLow, "+all") {
			issues = append(issues, "CRITICAL: SPF allows '+all'")
		} else if strings.Contains(spfLow, "~all") || strings.Contains(spfLow, "?all") {
			issues = append(issues, "SPF SoftFail/Neutral ('~all' / '?all')")
		}
		if totalLookups > 10 {
			issues = append(issues, fmt.Sprintf("SPF Exceeds RFC-7208 10-Lookup Limit (%d lookups -> PermError)", totalLookups))
		}
		if len(danglingIncludes) > 0 {
			issues = append(issues, "Unregistered SPF Include Domain (NXDOMAIN): "+strings.Join(danglingIncludes, ", "))
		}
	}
	dmarcPNone := false
	if dmarcTxt == "" {
		issues = append(issues, "Missing DMARC Record (_dmarc)")
	} else {
		for _, part := range strings.Split(strings.ToLower(dmarcTxt), ";") {
			if kv := strings.SplitN(part, "=", 2); len(kv) == 2 && strings.TrimSpace(kv[0]) == "p" && strings.TrimSpace(kv[1]) == "none" {
				dmarcPNone = true
				issues = append(issues, "DMARC Policy set to 'p=none' (Monitoring only)")
			}
		}
	}
	hd.SpfLookups = totalLookups
	hd.SpfIssues = issues
	if len(issues) > 0 {
		sev := "Low"
		cvss := 3.7
		if len(danglingIncludes) > 0 || strings.Contains(strings.ToLower(rootSpf), "+all") {
			sev = "High"
			cvss = 7.5
		} else if dmarcTxt == "" || dmarcPNone || totalLookups > 10 {
			sev = "Medium"
			cvss = 5.3
		}
		spfDisp := rootSpf
		if spfDisp == "" {
			spfDisp = "NONE"
		}
		dmDisp := dmarcTxt
		if dmDisp == "" {
			dmDisp = "NONE"
		}
		e.addFindingGo(WebPostureFindingGo{
			Agent:       "DEADHAND-Protocol (Mail-DNS-Auditor)",
			Title:       fmt.Sprintf("Mail Authentication & SPF/DMARC Policy Weaknesses (%s)", apex),
			Category:    "Email Infrastructure Security (RFC-7208)",
			Severity:    sev,
			CVSS:        cvss,
			Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N",
			CWE:         "CWE-290",
			OWASP:       "A05:2021 - Security Misconfiguration",
			Asset:       apex,
			Evidence:    fmt.Sprintf("Issues: %s || SPF (%d lookups): %s || DMARC: %s", strings.Join(issues, " | "), totalLookups, spfDisp, dmDisp),
			Description: "Domenning pochta autentifikatsiya yozuvlarida (SPF/DMARC) RFC-7208 lookup cheklovi, p=none yoki NXDOMAIN xatoliklari aniqlandi.",
			Remediation: "DMARC siyosatini 'p=quarantine' yoki 'p=reject' ga o'tkazing, SPF include sonini <=10 tagacha qisqartiring va '-all' ishlating.",
			QoD:         85,
		})
	}

	for idx, d := range e.req.Domains {
		if idx >= 80 {
			break
		}
		dom := strings.ToLower(strings.TrimSpace(d.Domain))
		cn := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d.CNAME), "."))
		if dom == "" || cn == "" || cn == dom || strings.HasPrefix(cn, "loopback:") ||
			strings.HasPrefix(dom, "_") || strings.Contains(dom, "._domainkey.") ||
			strings.HasPrefix(cn, "_") || strings.Contains(cn, "._domainkey.") ||
			strings.Contains(cn, ".acm-validations.") {
			continue
		}
		ctxC, cancelC := context.WithTimeout(context.Background(), 2*time.Second)
		_, errA := net.DefaultResolver.LookupIPAddr(ctxC, cn)
		cancelC()
		var dnsErrC *net.DNSError
		isNx := errA != nil && ((errors.As(errA, &dnsErrC) && dnsErrC.IsNotFound && !dnsErrC.IsTemporary) ||
			strings.Contains(strings.ToLower(errA.Error()), "no such host"))
		if isNx {
			// Distinguish true NXDOMAIN from NODATA (e.g. TXT-only verification/service records).
			ctxTxtC, cancelTxtC := context.WithTimeout(context.Background(), 1500*time.Millisecond)
			txtsC, errTxtC := net.DefaultResolver.LookupTXT(ctxTxtC, cn)
			cancelTxtC()
			if errTxtC == nil && len(txtsC) > 0 {
				isNx = false
			}
		}
		if isNx {
			e.addFindingGo(WebPostureFindingGo{
				Agent:       "DEADHAND-Protocol (DNS-CNAME)",
				Title:       fmt.Sprintf("[CONFIRMED] Dangling DNS CNAME Pointing to NXDOMAIN (%s)", dom),
				Category:    "Subdomain CNAME Misconfiguration",
				Severity:    "High",
				CVSS:        8.1,
				Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:N",
				CWE:         "CWE-350",
				OWASP:       "A05:2021 - Security Misconfiguration",
				Asset:       dom,
				Evidence:    fmt.Sprintf("CNAME: %s -> %s (DNS NXDOMAIN)", dom, cn),
				Description: "Subdomen CNAME yozuvi ro'yxatdan o'chgan (NXDOMAIN) tashqi domenga yo'naltirilgan.",
				Remediation: fmt.Sprintf("DNS zonasidan eskirgan `%s` CNAME yozuvini darhol olib tashlang.", dom),
				QoD:         99,
			})
			continue
		}
		if e.proxyURL == "" && !e.hasProxy {
			if hit := VerifyDanglingCnameTakeoverWithProxyGo(dom, cn, false, 2000, e.proxyURL); hit != nil {
				e.addFindingGo(WebPostureFindingGo{
					Agent:       "DEADHAND-Protocol (DNS-CNAME)",
					Title:       fmt.Sprintf("[CONFIRMED] Unclaimed Cloud CNAME Resource (%s)", dom),
					Category:    "Subdomain CNAME Misconfiguration",
					Severity:    "High",
					CVSS:        8.6,
					Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:N",
					CWE:         "CWE-350",
					OWASP:       "A05:2021 - Security Misconfiguration",
					Asset:       "https://" + dom,
					Evidence:    hit.Evidence,
					Description: "Subdomen CNAME yozuvi bulutli provayderdagi band qilinmagan resursga ulangan.",
					Remediation: fmt.Sprintf("DNS zonasidan `%s` CNAME yozuvini o'chiring yoki provayder panelida resursni qayta biriktiring.", dom),
					QoD:         99,
				})
			}
		}
	}
	if e.proxyURL != "" || e.hasProxy {
		return
	}
	apexNorm := strings.ToLower(strings.Trim(strings.TrimSpace(apex), "[]"))
	if apexNorm == "" || apexNorm == "localhost" || strings.HasSuffix(apexNorm, ".local") || net.ParseIP(apexNorm) != nil {
		return
	}
	caaVals, hasDnssec := queryDnsCaaAndDnssecGo(apex, dnsTimeout, e.proxyURL)
	caaDisp := strings.Join(caaVals, ", ")
	if caaDisp == "" {
		caaDisp = "Not Configured"
	}
	dnssecDisp := "Unsigned"
	if hasDnssec {
		dnssecDisp = "Enabled"
	}
	e.addTaskLogGo(WebPostureTaskLogGo{
		Agent:   "DEADHAND-Intel",
		Tool:    "dns_caa_dnssec",
		Status:  "COMPLETED",
		Command: apex,
		Summary: fmt.Sprintf("CAA: %s | DNSSEC: %s", caaDisp, dnssecDisp),
	})
}

func queryDnsWireTypeCountGo(domain string, qtype uint16, timeout time.Duration) (int, [][]byte) {
	servers := readSystemResolvConfGo()
	if len(servers) == 0 {
		servers = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	qname := encodeDnsQnameGo(domain)
	if len(qname) <= 1 {
		return 0, nil
	}
	txID := randomDnsTxIDGo()
	txHi, txLo := byte(txID>>8), byte(txID&0xff)
	pkt := make([]byte, 0, 16+len(qname))
	pkt = append(pkt, txHi, txLo, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	pkt = append(pkt, qname...)
	pkt = append(pkt, byte(qtype>>8), byte(qtype&0xff), 0x00, 0x01)
	for idx, srv := range servers {
		if idx >= 2 {
			break
		}
		conn, err := (&net.Dialer{Timeout: timeout}).Dial("udp", srv)
		if err != nil {
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(timeout))
		_, wErr := conn.Write(pkt)
		if wErr != nil {
			_ = conn.Close()
			continue
		}
		buf := make([]byte, 1500)
		n, rErr := conn.Read(buf)
		_ = conn.Close()
		if rErr != nil || n < 12 || buf[0] != txHi || buf[1] != txLo || (buf[2]&0x80) == 0 || (buf[3]&0x0F) != 0 {
			continue
		}
		qd := int(uint16(buf[4])<<8 | uint16(buf[5]))
		an := int(uint16(buf[6])<<8 | uint16(buf[7]))
		off := 12
		for q := 0; q < qd; q++ {
			_, nxt, ok := decodeDnsWireNameGo(buf[:n], off)
			if !ok || nxt+4 > n {
				off = n
				break
			}
			off = nxt + 4
		}
		var rdatas [][]byte
		for a := 0; a < an && off < n; a++ {
			_, nxt, ok := decodeDnsWireNameGo(buf[:n], off)
			if !ok || nxt+10 > n {
				break
			}
			rrType := uint16(buf[nxt])<<8 | uint16(buf[nxt+1])
			rdLen := int(uint16(buf[nxt+8])<<8 | uint16(buf[nxt+9]))
			if nxt+10+rdLen > n {
				break
			}
			if rrType == qtype {
				cp := make([]byte, rdLen)
				copy(cp, buf[nxt+10:nxt+10+rdLen])
				rdatas = append(rdatas, cp)
			}
			off = nxt + 10 + rdLen
		}
		return len(rdatas), rdatas
	}
	return 0, nil
}

func queryDnsCaaAndDnssecGo(apex string, timeout time.Duration, proxyURL string) ([]string, bool) {
	if strings.TrimSpace(proxyURL) != "" || getSocketProxyUrlGo() != "" {
		return nil, false
	}
	_, caaRaw := queryDnsWireTypeCountGo(apex, 257, timeout)
	var caaVals []string
	for _, rd := range caaRaw {
		if len(rd) > 2 && int(rd[1])+2 <= len(rd) {
			tLen := int(rd[1])
			tag := string(rd[2 : 2+tLen])
			val := string(rd[2+tLen:])
			caaVals = append(caaVals, fmt.Sprintf(`%d %s "%s"`, rd[0], tag, val))
			if len(caaVals) >= 4 {
				break
			}
		}
	}
	dkCnt, _ := queryDnsWireTypeCountGo(apex, 48, timeout)
	return caaVals, dkCnt > 0
}
