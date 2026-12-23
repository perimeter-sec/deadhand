// DEADHAND Native Go Extended Web-Suite Posture & Asset Verification Checks (ABI=1000)
// SPDX-License-Identifier: MIT
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/bits"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	rePostureLinkTagGo   = regexp.MustCompile(`(?is)<link\b[^>]*>`)
	rePostureAttrRelGo   = regexp.MustCompile(`(?is)\brel\s*=\s*(?:["']([^"']+)["']|([^\s>]+))`)
	rePostureAttrHrefGo  = regexp.MustCompile(`(?is)\bhref\s*=\s*(?:["']([^"']+)["']|([^\s>]+))`)
	rePostureScriptTagGo = regexp.MustCompile(`(?is)<script\b[^>]*>`)
	rePostureAttrSrcGo   = regexp.MustCompile(`(?is)\bsrc\s*=\s*(?:["']([^"']+)["']|([^\s>]+))`)
	rePostureAttrIntgGo  = regexp.MustCompile(`(?is)\bintegrity\s*=\s*(?:["']([^"']+)["']|([^\s>]+))`)
	rePostureAnchorTagGo = regexp.MustCompile(`(?is)<a\b[^>]*?\bhref\s*=\s*(?:["']([^"']+)["']|([^\s>]+))`)
	rePostureGithubGo    = regexp.MustCompile(`(?i)^https?://(?:www\.)?github\.com/([a-z0-9\-_]+)(?:/([a-z0-9\-_.]+))?`)
	rePostureTelegramGo  = regexp.MustCompile(`(?i)^https?://(?:t\.me|telegram\.me)/([a-z0-9_]{5,32})`)
	rePostureScopedNpmGo = regexp.MustCompile(`node_modules/(@[a-z0-9\-_]+/[a-z0-9\-_.]+)`)
	rePostureCspNonceGo  = regexp.MustCompile(`'nonce-([A-Za-z0-9+/=_\-]{6,})'`)
	rePostureCspHostGo   = regexp.MustCompile(`(?i)(?:https?|wss?)://([a-z0-9.*\-_]+(?::\d+)?)`)
	rePostureCspWsGo     = regexp.MustCompile(`(?i)(wss?://[a-z0-9.\-_:/]+)`)
	rePostureCspRepGo    = regexp.MustCompile(`(?i)(?:report-uri|report-to)\s+([^\s;,'"]+)`)
	rePostureRestResGo   = regexp.MustCompile(`((?:/api)?/v\d+/[a-zA-Z0-9_\-]+)$`)
	rePostureWasmRefGo   = regexp.MustCompile(`['"` + "`" + `]([^'"` + "`" + `\s]+\.wasm(?:\?[^'"` + "`" + `\s]*)?)['"` + "`" + `]`)
	rePostureWasmRouteGo = regexp.MustCompile(`((?:/api/v\d+/|/api/|/v1/|/v2/|https?://)[a-zA-Z0-9_\-/.?=&:]{4,100})`)
	rePostureTimingHitGo = regexp.MustCompile(`(?i)desc=["']?(?:hit|miss|pass|cp\d+)`)
)

var commonHiddenParamsGo = []string{
	"id", "user_id", "account_id", "page", "q", "search", "query", "keyword",
	"redirect", "redirect_uri", "return_to", "next", "url", "callback", "jsonp",
	"debug", "test", "admin", "role", "format", "type", "view", "template",
	"file", "path", "doc", "lang", "locale", "version", "v", "limit", "offset",
	"sort", "order", "filter", "category", "status", "token", "key", "api_key",
}

var publicSafeNpmScopesGo = map[string]bool{
	"@babel": true, "@vue": true, "@angular": true, "@react": true, "@emotion": true,
	"@mui": true, "@fortawesome": true, "@sentry": true, "@stripe": true,
	"@floating-ui": true, "@popperjs": true, "@radix-ui": true, "@tanstack": true,
	"@reduxjs": true, "@apollo": true, "@graphql": true, "@testing-library": true,
	"@types": true, "@vercel": true, "@next": true, "@nuxt": true, "@vite": true,
	"@rollup": true, "@tailwindcss": true, "@headlessui": true, "@heroicons": true,
	"@codemirror": true, "@lezer": true, "@ngx-translate": true, "@ngrx": true,
	"@ng-bootstrap": true, "@angular-devkit": true, "@schematics": true,
	"@walletconnect": true, "@ethersproject": true, "@web3modal": true, "@reown": true,
	"@noble": true, "@scure": true, "@lit": true, "@lit-labs": true, "@polymer": true,
	"@aws-sdk": true, "@aws-crypto": true, "@smithy": true, "@google-cloud": true,
	"@firebase": true, "@azure": true, "@octokit": true, "@prisma": true, "@trpc": true,
	"@playwright": true, "@opentelemetry": true, "@fastify": true, "@nestjs": true,
	"@hapi": true, "@graphql-tools": true, "@esbuild": true, "@swc": true, "@vitejs": true,
	"@biomejs": true, "@eslint": true, "@typescript-eslint": true, "@storybook": true,
	"@rushstack": true, "@microsoft": true, "@ibm": true, "@elastic": true,
	"@datadog": true, "@newrelic": true, "@supabase": true, "@clerk": true, "@auth0": true,
	"@paypal": true, "@braintree": true, "@capacitor": true, "@ionic": true,
	"@shopify": true, "@algolia": true, "@meilisearch": true, "@tiptap": true,
	"@lexical": true, "@slate": true, "@monaco-editor": true, "@xterm": true,
	"@d3": true, "@visx": true, "@nivo": true, "@formkit": true, "@hookform": true,
	"@sinclair": true, "@pnpm": true, "@yarnpkg": true, "@npmcli": true,
}

var dynamicAnalyticsHostsGo = []string{
	"googletagmanager.com", "google-analytics.com", "mc.yandex.ru", "yandex.ru",
	"yastatic.net", "google.com", "gstatic.com", "connect.facebook.net",
	"doubleclick.net", "cloudflareinsights.com", "hotjar.com",
}

var cdnTimingIgnoreGo = map[string]bool{
	"cfcachestatus": true, "cfedge": true, "cforigin": true, "cdn-cache": true,
	"cdn": true, "ak_p": true, "fastly": true, "varnish": true, "cache": true,
	"edge": true, "miss": true, "hit": true, "host": true, "co_id": true,
	"req_id": true, "request_id": true, "trace": true, "ats": true, "envoy": true,
	"haproxy": true, "pop": true, "dc": true, "rtt": true, "edge-cache": true,
}

func maxPostureIntGo(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func resolvePostureRefURLGo(baseRaw, refRaw string) string {
	bu, err1 := url.Parse(strings.TrimSpace(baseRaw))
	ru, err2 := url.Parse(strings.TrimSpace(refRaw))
	if err1 != nil || err2 != nil || bu == nil || ru == nil {
		return ""
	}
	return bu.ResolveReference(ru).String()
}

func extractFirstGroupGo(m [][]byte) string {
	if len(m) >= 2 && len(m[1]) > 0 {
		return strings.TrimSpace(string(m[1]))
	}
	if len(m) >= 3 && len(m[2]) > 0 {
		return strings.TrimSpace(string(m[2]))
	}
	return ""
}

func murmurHash3Signed32Go(data []byte, seed uint32) int32 {
	const c1 uint32 = 0xcc9e2d51
	const c2 uint32 = 0x1b873593
	h1 := seed
	nblocks := len(data) / 4
	for i := 0; i < nblocks; i++ {
		k1 := binary.LittleEndian.Uint32(data[i*4 : i*4+4])
		k1 *= c1
		k1 = bits.RotateLeft32(k1, 15)
		k1 *= c2
		h1 ^= k1
		h1 = bits.RotateLeft32(h1, 13)
		h1 = h1*5 + 0xe6546b64
	}
	tail := data[nblocks*4:]
	var k1 uint32
	switch len(tail) {
	case 3:
		k1 ^= uint32(tail[2]) << 16
		fallthrough
	case 2:
		k1 ^= uint32(tail[1]) << 8
		fallthrough
	case 1:
		k1 ^= uint32(tail[0])
		k1 *= c1
		k1 = bits.RotateLeft32(k1, 15)
		k1 *= c2
		h1 ^= k1
	}
	h1 ^= uint32(len(data))
	h1 ^= h1 >> 16
	h1 *= 0x85ebca6b
	h1 ^= h1 >> 13
	h1 *= 0xc2b2ae35
	h1 ^= h1 >> 16
	return int32(h1)
}

func encodeRfc2045MimeBase64Go(raw []byte) []byte {
	if len(raw) == 0 {
		return nil
	}
	s := base64.StdEncoding.EncodeToString(raw)
	var buf bytes.Buffer
	buf.Grow(len(s) + len(s)/76 + 2)
	for i := 0; i < len(s); i += 76 {
		end := i + 76
		if end > len(s) {
			end = len(s)
		}
		buf.WriteString(s[i:end])
		buf.WriteByte('\n')
	}
	return buf.Bytes()
}

func computeShodanFaviconHashGo(raw []byte) int32 {
	return murmurHash3Signed32Go(encodeRfc2045MimeBase64Go(raw), 0)
}

func (e *webPostureBatchEngine) runExtendedWebSuiteChecksGo(
	tgt WebPostureTargetGo,
	baseURL string,
	stRoot int,
	hdrRoot http.Header,
	bRoot []byte,
	hd *WebPostureHostDataGo,
) {
	e.auditFaviconAndOriginGo(tgt, baseURL, stRoot, bRoot, hd)
	e.auditHiddenQueryParamsGo(tgt, baseURL, hd)
	e.auditWebSocketCswshGo(tgt, baseURL, hd)
	e.auditMulticloudAndInfraGo(tgt, baseURL, stRoot, bRoot, hd)
	e.auditDependencyConfusionGo(tgt, baseURL, hd)
	e.auditExternalLinksAndSriGo(baseURL, stRoot, bRoot, hd)
	e.auditCspDeepAndStaticNonceGo(tgt, baseURL, hdrRoot, hd)
	e.auditSemanticRestEndpointsGo(tgt, baseURL, hd)
	e.auditWasmAndServerTimingGo(tgt, baseURL, stRoot, hdrRoot, bRoot, hd)
	e.auditSpaRscAndServerActionsGo(tgt, baseURL, stRoot, hdrRoot, bRoot, hd)
}

func (e *webPostureBatchEngine) auditFaviconAndOriginGo(
	tgt WebPostureTargetGo,
	baseURL string,
	stRoot int,
	bRoot []byte,
	hd *WebPostureHostDataGo,
) {
	baseU, err := url.Parse(baseURL)
	if err != nil || baseU == nil {
		return
	}
	baseHost := normalizeHostTokenGo(baseU.Hostname())
	favURLs := []string{resolvePostureRefURLGo(baseURL, "/favicon.ico")}
	if stRoot == 200 && len(bRoot) > 0 {
		sample := bRoot
		if len(sample) > 131072 {
			sample = sample[:131072]
		}
		for _, tag := range rePostureLinkTagGo.FindAll(sample, 24) {
			relVal := strings.ToLower(extractFirstGroupGo(rePostureAttrRelGo.FindSubmatch(tag)))
			hrefVal := extractFirstGroupGo(rePostureAttrHrefGo.FindSubmatch(tag))
			if relVal == "" || hrefVal == "" {
				continue
			}
			hasIcon := false
			hasMask := false
			for _, rt := range strings.Fields(relVal) {
				if rt == "icon" || rt == "shortcut" {
					hasIcon = true
				}
				if rt == "mask-icon" {
					hasMask = true
				}
			}
			if !hasIcon || hasMask {
				continue
			}
			cleanHref := strings.ToLower(strings.SplitN(hrefVal, "?", 2)[0])
			if strings.HasSuffix(cleanHref, ".svg") {
				continue
			}
			fullIco := resolvePostureRefURLGo(baseURL, hrefVal)
			if fullIco != "" && fullIco != favURLs[0] {
				favURLs = append([]string{fullIco}, favURLs...)
			}
		}
	}

	var favHash int32
	foundFav := false
	usedURL := ""
	limFav := len(favURLs)
	if limFav > 3 {
		limFav = 3
	}
	for _, fu := range favURLs[:limFav] {
		fuU, pErr := url.Parse(fu)
		if pErr != nil || fuU == nil {
			continue
		}
		fuH := normalizeHostTokenGo(fuU.Hostname())
		var st int
		var hdr http.Header
		var fb []byte
		if fuH == baseHost || e.isTargetURLInBatchScopeGo(fu) {
			st, hdr, fb = e.fetchGo(true, "GET", fu, nil, nil, 524288)
		} else {
			st, hdr, fb = e.fetchExternalGo("GET", fu, nil, 524288)
		}
		if st == 200 && len(fb) > 32 && hdr != nil {
			ct := strings.ToLower(hdr.Get("Content-Type"))
			if !strings.Contains(ct, "text/html") && !strings.Contains(ct, "image/svg") {
				favHash = computeShodanFaviconHashGo(fb)
				foundFav = true
				usedURL = fu
				break
			}
		}
	}
	if !foundFav {
		return
	}
	hd.FaviconFound = true
	hd.FaviconMMH3 = favHash
	hd.FaviconURL = usedURL

	if len(tgt.CandidateIPs) == 0 {
		return
	}
	usedParsed, _ := url.Parse(usedURL)
	favPath := "/favicon.ico"
	if usedParsed != nil && usedParsed.Path != "" {
		favPath = usedParsed.Path
	}
	limIPs := len(tgt.CandidateIPs)
	if limIPs > 8 {
		limIPs = 8
	}
	for _, ipRaw := range tgt.CandidateIPs[:limIPs] {
		ipClean := normalizeHostTokenGo(ipRaw)
		parsedIP := parseNormalizedIPGo(ipClean)
		if parsedIP == nil || isSpecialNonRoutableIPGo(parsedIP) || isCloudMetadataAddrGo(ipClean) {
			continue
		}
		isOOS := false
		for _, oos := range e.req.OutOfScope {
			if matchScopeRuleReconGo(ipClean, parsedIP, oos) || matchScopeRuleWebBfsGo(ipClean, parsedIP, oos) {
				isOOS = true
				break
			}
		}
		if isOOS {
			continue
		}
		if !e.allowLoopback && isLoopbackHostOrIPGo(ipClean) {
			continue
		}
		if isPrivateRFC1918OrULAGo(ipClean) &&
			!isPrivateAllowedForDialHostGo(baseHost, ipClean, e.req.InScopeHosts, e.req.OutOfScope, e.explicitHosts) {
			continue
		}
		urlHost := ipClean
		if strings.Contains(ipClean, ":") && !strings.HasPrefix(ipClean, "[") {
			urlHost = "[" + ipClean + "]"
		}
		for _, sch := range []string{"https", "http"} {
			probeU := sch + "://" + urlHost + favPath
			var stIP int
			var hdrIP http.Header
			var bIP []byte
			if isPublicRoutableVerifyIPGo(parsedIP) {
				stIP, hdrIP, bIP = e.fetchExternalGo("GET", probeU, map[string]string{"Host": baseHost}, 524288)
			} else if e.isTargetURLInBatchScopeGo(probeU) {
				stIP, hdrIP, bIP = e.fetchGo(false, "GET", probeU, map[string]string{"Host": baseHost}, nil, 524288)
			}
			if stIP == 200 && len(bIP) > 32 && hdrIP != nil {
				ctIP := strings.ToLower(hdrIP.Get("Content-Type"))
				if !strings.Contains(ctIP, "text/html") && !strings.Contains(ctIP, "image/svg") &&
					computeShodanFaviconHashGo(bIP) == favHash {
					hd.FaviconOriginIPs = append(hd.FaviconOriginIPs, ipClean)
					break
				}
			}
		}
	}
}

func (e *webPostureBatchEngine) auditHiddenQueryParamsGo(
	tgt WebPostureTargetGo,
	baseURL string,
	hd *WebPostureHostDataGo,
) {
	candidates := []string{baseURL}
	seenC := map[string]bool{baseURL: true}
	staticSfx := []string{".js", ".css", ".png", ".jpg", ".svg", ".ico", ".woff2"}
	for _, rawU := range tgt.Endpoints {
		u := strings.TrimSpace(rawU)
		if !strings.HasPrefix(u, baseURL) || strings.Contains(u, "?") || seenC[u] {
			continue
		}
		lowU := strings.ToLower(u)
		skipExt := false
		for _, ext := range staticSfx {
			if strings.HasSuffix(lowU, ext) {
				skipExt = true
				break
			}
		}
		if !skipExt {
			seenC[u] = true
			candidates = append(candidates, u)
			if len(candidates) >= 3 {
				break
			}
		}
	}

	type paramHitRowGo struct {
		url    string
		params []string
	}
	var paramHits []paramHitRowGo
	deadline := time.Now().Add(10 * time.Second)

	for _, targetU := range candidates {
		if time.Now().After(deadline) {
			break
		}
		st1, _, b1 := e.fetchGo(true, "GET", targetU, nil, nil, 65536)
		if st1 != 200 {
			continue
		}
		_, _, b2 := e.fetchGo(true, "GET", targetU, map[string]string{"Cache-Control": "no-cache"}, nil, 65536)
		_, _, bCal := e.fetchGo(true, "GET", targetU+"?deadhand_cal_991=spcal991v", nil, nil, 65536)
		baseLen := len(b1)
		baseTitle := strings.ToLower(extractTitleWebBfsGo(b1))
		reflectsQuery := bytes.Contains(bCal, []byte("spcal991v"))
		jitter := maxPostureIntGo(absIntGo(len(b1)-len(b2)), absIntGo(len(b1)-len(bCal)))
		thresh := dualBaselineThresholdWebBfsGo(baseLen, jitter)

		respDiffers := func(st int, body []byte, canaries map[string]string) bool {
			if st == 0 || st == 403 || st == 429 || st == 500 || st == 502 || st == 503 || st == 504 {
				return false
			}
			if !reflectsQuery {
				for _, cv := range canaries {
					if cv != "" && bytes.Contains(body, []byte(cv)) {
						return true
					}
				}
			}
			lenDiff := absIntGo(len(body) - baseLen)
			if st != st1 {
				return strings.ToLower(extractTitleWebBfsGo(body)) != baseTitle || lenDiff > thresh
			}
			return lenDiff > thresh
		}

		var foundForURL []string
		for idx := 0; idx < len(commonHiddenParamsGo); idx += 20 {
			if time.Now().After(deadline) {
				break
			}
			end := idx + 20
			if end > len(commonHiddenParamsGo) {
				end = len(commonHiddenParamsGo)
			}
			chunk := commonHiddenParamsGo[idx:end]
			vals := url.Values{}
			canaries := make(map[string]string, len(chunk))
			for i, p := range chunk {
				cv := fmt.Sprintf("sp7%dx", i)
				canaries[p] = cv
				vals.Set(p, cv)
			}
			stC, _, bC := e.fetchGo(true, "GET", targetU+"?"+vals.Encode(), nil, nil, 65536)
			if !respDiffers(stC, bC, canaries) {
				continue
			}

			queue := [][]string{chunk}
			for len(queue) > 0 {
				sub := queue[0]
				queue = queue[1:]
				if len(sub) == 0 || len(foundForURL) > 5 {
					continue
				}
				if len(sub) == 1 {
					pOne := sub[0]
					cOne := map[string]string{pOne: "sp99z"}
					vOne := url.Values{}
					vOne.Set(pOne, "sp99z")
					stO, _, bO := e.fetchGo(true, "GET", targetU+"?"+vOne.Encode(), nil, nil, 65536)
					if respDiffers(stO, bO, cOne) {
						foundForURL = append(foundForURL, pOne)
					}
					continue
				}
				mid := len(sub) / 2
				for _, half := range [][]string{sub[:mid], sub[mid:]} {
					cHalf := make(map[string]string, len(half))
					vHalf := url.Values{}
					for i, p := range half {
						cv := fmt.Sprintf("sp8%dy", i)
						cHalf[p] = cv
						vHalf.Set(p, cv)
					}
					stH, _, bH := e.fetchGo(true, "GET", targetU+"?"+vHalf.Encode(), nil, nil, 65536)
					if respDiffers(stH, bH, cHalf) {
						queue = append(queue, half)
					}
				}
			}
		}

		if len(foundForURL) > 0 && len(foundForURL) <= 5 {
			hd.HiddenParamsCount += len(foundForURL)
			e.addEndpointGo(WebPostureEndpointGo{
				URL:      targetU,
				Method:   "GET",
				Params:   foundForURL,
				Category: "high_value_endpoint",
				RiskTags: []string{"hidden_params"},
				Source:   "deadhand_param_miner",
			})
			paramHits = append(paramHits, paramHitRowGo{url: targetU, params: foundForURL})
		}
	}

	if len(paramHits) == 0 {
		return
	}
	u0 := paramHits[0].url
	u0Parsed, _ := url.Parse(u0)
	p0Path := "/"
	u0Host := u0
	if u0Parsed != nil {
		if u0Parsed.Path != "" {
			p0Path = u0Parsed.Path
		}
		if u0Parsed.Hostname() != "" {
			u0Host = u0Parsed.Hostname()
		}
	}
	var pTitle, pEv string
	if len(paramHits) == 1 {
		pTitle = fmt.Sprintf("Hidden Query Parameters Discovered (%s)", p0Path)
		pEv = "Reactive Hidden Parameters: " + strings.Join(paramHits[0].params, ", ")
	} else {
		allSet := make(map[string]bool)
		var routes []string
		for i, ph := range paramHits {
			for _, pn := range ph.params {
				allSet[pn] = true
			}
			if i < 5 {
				rp := "/"
				if pu, err := url.Parse(ph.url); err == nil && pu != nil && pu.Path != "" {
					rp = pu.Path
				}
				if len(rp) > 45 {
					rp = rp[:45]
				}
				routes = append(routes, rp)
			}
		}
		allParams := make([]string, 0, len(allSet))
		for pn := range allSet {
			allParams = append(allParams, pn)
		}
		sort.Strings(allParams)
		pTitle = fmt.Sprintf("Hidden Query Parameters Discovered (%d Routes on %s)", len(paramHits), u0Host)
		pEv = fmt.Sprintf("Reactive Parameters: %s | Sample Routes: %s", strings.Join(allParams, ", "), strings.Join(routes, ", "))
	}
	e.addFindingGo(WebPostureFindingGo{
		Agent:       "DEADHAND-Web (Param-Miner)",
		Title:       pTitle,
		Category:    "Hidden Surface Configuration",
		Severity:    "Low",
		CVSS:        3.7,
		Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		CWE:         "CWE-200",
		OWASP:       "A04:2021 - Insecure Design",
		Asset:       u0,
		Evidence:    pEv,
		Description: "Differensial va kanareyka kalibratsiyasi orqali hujjatlashtirilmagan aktiv GET parametrlar aniqlandi.",
		Remediation: "Ishlatilmaydigan debug/redirect/query parametrlarini o'chiring va kiruvchi parametrlarni qat'iy validatsiya qiling.",
		QoD:         85,
	})
}

func (e *webPostureBatchEngine) auditWebSocketCswshGo(
	tgt WebPostureTargetGo,
	baseURL string,
	hd *WebPostureHostDataGo,
) {
	baseU, err := url.Parse(baseURL)
	if err != nil || baseU == nil {
		return
	}
	baseHost := normalizeHostTokenGo(baseU.Hostname())
	wsTargets := []string{
		resolvePostureRefURLGo(baseURL, "/socket.io/?EIO=4&transport=polling"),
		resolvePostureRefURLGo(baseURL, "/ws"),
		resolvePostureRefURLGo(baseURL, "/cable"),
	}
	for _, rawU := range tgt.Endpoints {
		u := strings.TrimSpace(rawU)
		low := strings.ToLower(u)
		if !strings.HasPrefix(low, "ws://") && !strings.HasPrefix(low, "wss://") {
			continue
		}
		pu, pErr := url.Parse(u)
		if pErr != nil || pu == nil || normalizeHostTokenGo(pu.Hostname()) != baseHost {
			continue
		}
		httpEquiv := "http://" + u[5:]
		if strings.HasPrefix(low, "wss://") {
			httpEquiv = "https://" + u[6:]
		}
		exists := false
		for _, ex := range wsTargets {
			if ex == httpEquiv {
				exists = true
				break
			}
		}
		if !exists {
			wsTargets = append([]string{httpEquiv}, wsTargets...)
		}
	}
	if len(wsTargets) > 6 {
		wsTargets = wsTargets[:6]
	}

	probeOrigin := "https://audit-check.deadhand-verify.invalid"
	wsHeaders := map[string]string{
		"Connection":            "Upgrade",
		"Upgrade":               "websocket",
		"Sec-WebSocket-Version": "13",
		"Sec-WebSocket-Key":     base64.StdEncoding.EncodeToString([]byte("deadhandws-key16")),
		"Origin":                probeOrigin,
	}
	hasSessionCookies := false
	for hk, hv := range e.req.AuthHeaders {
		if strings.EqualFold(strings.TrimSpace(hk), "cookie") && strings.TrimSpace(hv) != "" {
			hasSessionCookies = true
			break
		}
	}

	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	var cntMu sync.Mutex
	for _, wt := range wsTargets {
		if wt == "" {
			continue
		}
		wg.Add(1)
		go func(targetWT string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			st, hdr, body := e.fetchGo(true, "GET", targetWT, wsHeaders, nil, 16384)
			if st == 0 || hdr == nil {
				return
			}
			acao := strings.TrimSpace(hdr.Get("Access-Control-Allow-Origin"))
			acac := strings.EqualFold(strings.TrimSpace(hdr.Get("Access-Control-Allow-Credentials")), "true")
			hasSetCookie := len(hdr.Values("Set-Cookie")) > 0
			sBody := string(body)
			pre200 := sBody
			if len(pre200) > 200 {
				pre200 = pre200[:200]
			}
			pre50 := sBody
			if len(pre50) > 50 {
				pre50 = pre50[:50]
			}
			isSio := st == 200 && (strings.Contains(pre200, `"sid"`) || strings.Contains(pre50, "0{"))
			isWs101 := st == 101 && (hasSessionCookies || hasSetCookie)
			if isWs101 || (isSio && ((acao == probeOrigin && (acac || hasSessionCookies)) || (acao == "*" && hasSessionCookies))) {
				wPath := "/"
				if pu, pErr := url.Parse(targetWT); pErr == nil && pu != nil && pu.Path != "" {
					wPath = pu.Path
				}
				acaoDisp := acao
				if acaoDisp == "" {
					acaoDisp = "Accepted"
				}
				if e.addFindingGo(WebPostureFindingGo{
					Agent:       "DEADHAND-Web (WebSocket-CSWSH)",
					Title:       fmt.Sprintf("[CONFIRMED] Cross-Origin WebSocket / Socket.IO Handshake Allowed (%s)", wPath),
					Category:    "WebSocket Origin Configuration",
					Severity:    "High",
					CVSS:        7.4,
					Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N",
					CWE:         "CWE-1385",
					OWASP:       "A01:2021 - Broken Access Control",
					Asset:       targetWT,
					Evidence:    fmt.Sprintf("Status: HTTP %d | Origin: %s | ACAO: %s", st, probeOrigin, acaoDisp),
					Description: "Autentifikatsiyali WebSocket yoki Socket.IO endpointi tashqi Origin sarlavhasini tekshirmasdan ulanishga ruxsat bermoqda.",
					Remediation: "WebSocket handshake vaqtida Origin sarlavhasini oq ro'yxat (allowlist) asosida tekshiring va token talab qiling.",
					QoD:         95,
				}) {
					cntMu.Lock()
					hd.WsCswshCount++
					cntMu.Unlock()
				}
			}
		}(wt)
	}
	wg.Wait()
}

func (e *webPostureBatchEngine) auditMulticloudAndInfraGo(
	tgt WebPostureTargetGo,
	baseURL string,
	stRoot int,
	bRoot []byte,
	hd *WebPostureHostDataGo,
) {
	if tgt.SkipMulticloud {
		return
	}
	apex := normalizeHostTokenGo(tgt.ApexDomain)
	if apex != "" && !isInternalCorpOrLabHostGo(apex) && !isLoopbackHostOrIPGo(apex) && parseNormalizedIPGo(apex) == nil {
		brand := strings.Split(apex, ".")[0]
		if brand != "" {
			doFb := false
			e.mu.Lock()
			if !e.seenFirebaseBrand[brand] {
				e.seenFirebaseBrand[brand] = true
				doFb = true
			}
			e.mu.Unlock()
			if doFb {
				for _, fbName := range []string{brand, brand + "-prod", brand + "-app"} {
					fbURL := "https://" + fbName + ".firebaseio.com/.json"
					stFb, _, bFb := e.fetchExternalGo("GET", fbURL, nil, 16384)
					fbTxt := strings.TrimSpace(string(bFb))
					if stFb == 200 && fbTxt != "" && fbTxt != "null" &&
						!strings.Contains(fbTxt, "Permission denied") &&
						(strings.HasPrefix(fbTxt, "{") || strings.HasPrefix(fbTxt, "[")) {
						sample := fbTxt
						if len(sample) > 160 {
							sample = truncateValidUTF8Go(sample, 160)
						}
						if e.addFindingGo(WebPostureFindingGo{
							Agent:       "DEADHAND-Web (Cloud-Enum)",
							Title:       fmt.Sprintf("[CONFIRMED] Publicly Readable Firebase Database (%s.firebaseio.com)", fbName),
							Category:    "Cloud Storage Misconfiguration",
							Severity:    "Critical",
							CVSS:        9.1,
							Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
							CWE:         "CWE-284",
							OWASP:       "A05:2021 - Security Misconfiguration",
							Asset:       fbURL,
							Evidence:    "Response Sample: " + sample,
							Description: "Firebase Realtime Database (/.json) autentifikatsiyasiz ochiq qoldirilgan.",
							Remediation: "Firebase Security Rules ichida '.read': 'auth != null' qoidasini o'rnating.",
							QoD:         95,
						}) {
							hd.MulticloudHits++
						}
					}
				}
			}
		}
	}

	heapURL := baseURL + "/actuator/heapdump"
	stHeap, hdrHeap, _ := e.fetchGo(true, "HEAD", heapURL, nil, nil, 4096)
	if stHeap == 200 && hdrHeap != nil && strings.Contains(strings.ToLower(hdrHeap.Get("Content-Type")), "octet-stream") {
		if cl, err := strconv.Atoi(strings.TrimSpace(hdrHeap.Get("Content-Length"))); err == nil && cl > 100000 {
			if e.addFindingGo(WebPostureFindingGo{
				Agent:       "DEADHAND-Web (Infra-Auditor)",
				Title:       "[CONFIRMED] Exposed Spring Boot Heapdump (/actuator/heapdump)",
				Category:    "Infrastructure Exposure",
				Severity:    "Critical",
				CVSS:        9.8,
				Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
				CWE:         "CWE-200",
				OWASP:       "A05:2021 - Security Misconfiguration",
				Asset:       heapURL,
				Evidence:    fmt.Sprintf("Content-Type: %s | Size: %d bytes", hdrHeap.Get("Content-Type"), cl),
				Description: "Spring Boot JVM xotira diagnostika fayli (heapdump) tashqi tarmoq uchun ochiq qolgan.",
				Remediation: "Actuator endpointlarini ichki tarmoqqa cheklang.",
				QoD:         96,
			}) {
				hd.MulticloudHits++
			}
		}
	}

	type infraProbeSpecGo struct {
		path   string
		marker string
		title  string
		sev    string
		cvss   float64
	}
	specs := []infraProbeSpecGo{
		{"/v2/_catalog", `"repositories"`, "Exposed Docker Registry API (/v2/_catalog)", "Critical", 9.1},
		{"/actuator/env", `"propertySources"`, "Exposed Spring Boot Actuator Env (/actuator/env)", "Critical", 9.1},
		{"/metrics", "process_cpu_seconds_total", "Exposed Prometheus Metrics (/metrics)", "Medium", 5.3},
		{"/minio/login", "<title>MinIO Console", "Exposed MinIO Object Storage Console (/minio/login)", "Low", 3.7},
	}
	for _, sp := range specs {
		u := baseURL + sp.path
		stI, hdrI, bI := e.fetchGo(true, "GET", u, nil, nil, 65536)
		if stI != 200 || hdrI == nil {
			continue
		}
		ctI := strings.ToLower(hdrI.Get("Content-Type"))
		if sp.path != "/minio/login" && strings.Contains(ctI, "text/html") {
			continue
		}
		bodyTxt := string(bI)
		lowTxt := strings.ToLower(bodyTxt)
		matchedMarker := sp.marker
		if sp.path == "/minio/login" {
			matchedMarker = ""
			for _, mk := range []string{"<title>MinIO Console", "MINIO_SERVER_URL", "minio-ui"} {
				if strings.Contains(lowTxt, strings.ToLower(mk)) {
					matchedMarker = mk
					break
				}
			}
			if matchedMarker == "" {
				continue
			}
			calSt, _, calB1 := e.fetchGo(false, "GET", baseURL+"/deadhand-cal-minio-8821", nil, nil, 32768)
			_, _, calB2 := e.fetchGo(false, "GET", baseURL+"/deadhand-cal-minio-9932", nil, nil, 32768)
			if calSt == 200 {
				bJit := absIntGo(len(calB1) - len(calB2))
				tol := dualBaselineThresholdWebBfsGo(len(calB1), bJit)
				tB := strings.ToLower(extractTitleWebBfsGo(calB1))
				tR := strings.ToLower(extractTitleWebBfsGo(bI))
				s1 := bI
				if len(s1) > 16384 {
					s1 = s1[:16384]
				}
				s2 := calB1
				if len(s2) > 16384 {
					s2 = s2[:16384]
				}
				if absIntGo(len(bI)-len(calB1)) <= tol || (tB != "" && tB == tR) ||
					structuralHashWebBfsGo(s1) == structuralHashWebBfsGo(s2) {
					continue
				}
			}
		}
		if matchedMarker != "" && strings.Contains(lowTxt, strings.ToLower(matchedMarker)) {
			if e.addFindingGo(WebPostureFindingGo{
				Agent:       "DEADHAND-Web (Infra-Auditor)",
				Title:       "[CONFIRMED] " + sp.title,
				Category:    "Infrastructure Exposure",
				Severity:    sp.sev,
				CVSS:        sp.cvss,
				Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
				CWE:         "CWE-200",
				OWASP:       "A05:2021 - Security Misconfiguration",
				Asset:       u,
				Evidence:    fmt.Sprintf("Matched signature '%s' in %s (%dB)", matchedMarker, u, len(bI)),
				Description: "Bulutli konteyner yoki monitoring interfeysi tashqi tarmoq uchun ochiq qoldirilgan.",
				Remediation: "Ushbu endpointni reverse-proxy orqali cheklang yoki mTLS/Basic-Auth bilan himoyalang.",
				QoD:         95,
			}) {
				hd.MulticloudHits++
			}
		}
	}

	if stRoot == 200 && (bytes.Contains(bRoot, []byte("<ListBucketResult")) || bytes.Contains(bRoot, []byte("<EnumerationResults"))) {
		for _, cpRes := range AuditCloudPostureGo([]CloudPostureInput{{Asset: baseURL, Kind: "bucket_xml", Content: string(bRoot)}}) {
			sev := cpRes.Severity
			if sev == "" {
				sev = "High"
			}
			cwe := cpRes.CWE
			if cwe == "" {
				cwe = "CWE-284"
			}
			if e.addFindingGo(WebPostureFindingGo{
				Agent:       "DEADHAND-Web (Cloud-Enum)",
				Title:       "[CONFIRMED] Public Cloud Object Storage Listing",
				Category:    "Cloud Storage Misconfiguration",
				Severity:    sev,
				CVSS:        8.2,
				Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
				CWE:         cwe,
				OWASP:       "A05:2021 - Security Misconfiguration",
				Asset:       baseURL,
				Evidence:    cpRes.Detail,
				Description: "Bulutli obyekt ombori (S3/GCS/Azure Blob) autentifikatsiyasiz fayllar ro'yxatini qaytarmoqda.",
				Remediation: "Public bucket listing va Anonymous ACL huquqlarini o'chiring.",
				QoD:         96,
			}) {
				hd.MulticloudHits++
			}
		}
	}
}

func (e *webPostureBatchEngine) auditDependencyConfusionGo(
	tgt WebPostureTargetGo,
	baseURL string,
	hd *WebPostureHostDataGo,
) {
	scopedSet := make(map[string]bool)
	addPkg := func(raw string) {
		p := strings.TrimSpace(raw)
		if !strings.HasPrefix(p, "@") || strings.Count(p, "/") != 1 {
			return
		}
		scPref := strings.ToLower(strings.SplitN(p, "/", 2)[0])
		if !publicSafeNpmScopesGo[scPref] {
			scopedSet[p] = true
		}
	}
	for _, p := range tgt.ScopedPackages {
		addPkg(p)
	}
	for _, p := range e.req.ScopedPackages {
		addPkg(p)
	}
	for _, mp := range []string{"/package.json", "/static/package.json", "/assets/package.json"} {
		stM, _, bM := e.fetchGo(false, "GET", baseURL+mp, nil, nil, 65536)
		if stM == 200 && bytes.Contains(bM, []byte(`"dependencies"`)) {
			var doc map[string]any
			if json.Unmarshal(bM, &doc) == nil {
				for _, sec := range []string{"dependencies", "devDependencies"} {
					if dm, ok := doc[sec].(map[string]any); ok {
						for k := range dm {
							addPkg(k)
						}
					}
				}
			}
		}
	}
	isLoopbackHost := false
	if puBase, errB := url.Parse(baseURL); errB == nil && puBase != nil {
		bh := strings.ToLower(strings.Trim(puBase.Hostname(), "[]"))
		if bh == "127.0.0.1" || bh == "localhost" || bh == "::1" {
			isLoopbackHost = true
		}
	}
	if !isLoopbackHost {
		limJs := len(tgt.JsURLs)
		if limJs > 15 {
			limJs = 15
		}
		for _, ju := range tgt.JsURLs[:limJs] {
			if jb := e.readCachedBodyFromDiskGo(ju); len(jb) > 0 {
				sample := jb
				if len(sample) > 300000 {
					sample = sample[:300000]
				}
				for _, m := range rePostureScopedNpmGo.FindAllSubmatch(sample, 24) {
					if len(m) >= 2 {
						addPkg(string(m[1]))
					}
				}
			}
		}
	}
	if len(scopedSet) == 0 {
		return
	}
	pkgs := make([]string, 0, len(scopedSet))
	for p := range scopedSet {
		pkgs = append(pkgs, p)
	}
	sort.Strings(pkgs)
	if len(pkgs) > 8 {
		pkgs = pkgs[:8]
	}
	deadline := time.Now().Add(5 * time.Second)
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	var dcMu sync.Mutex
	for _, pkgItem := range pkgs {
		if time.Now().After(deadline) {
			break
		}
		pkg := pkgItem
		scPref := strings.TrimPrefix(strings.SplitN(pkg, "/", 2)[0], "@")
		if scPref == "" {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			if time.Now().After(deadline) {
				return
			}
			stNpm, _, _ := e.fetchExternalGo("GET", "https://registry.npmjs.org/"+pkg, nil, 4096)
			if stNpm != 404 || time.Now().After(deadline) {
				return
			}
			stOrg, _, _ := e.fetchExternalGo("GET", "https://www.npmjs.com/org/"+scPref, nil, 4096)
			if stOrg == 200 {
				return
			}
			if e.addFindingGo(WebPostureFindingGo{
				Agent:       "DEADHAND-Web (Dep-Confusion)",
				Title:       fmt.Sprintf("[CONFIRMED] Unclaimed Private NPM Package (%s) — Dependency Confusion", pkg),
				Category:    "Supply-Chain / Dependency Confusion",
				Severity:    "Critical",
				CVSS:        9.8,
				Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
				CWE:         "CWE-427",
				OWASP:       "A08:2021 - Software and Data Integrity Failures",
				Asset:       baseURL,
				Evidence:    fmt.Sprintf("Package '%s' referenced in client bundle returned HTTP 404 on https://registry.npmjs.org/%s", pkg, pkg),
				Description: "Loyiha ichida ishlatilgan xususiy (@scope/pkg) NPM paketi ommaviy NPM reestrida band qilinmagan.",
				Remediation: "Ichki paket scope nomini (@org) npmjs.com da rasman band qiling va .npmrc faylida scoped registryni qat'iy belgilang.",
				QoD:         95,
			}) {
				dcMu.Lock()
				hd.DepConfusionCount++
				dcMu.Unlock()
			}
		}()
	}
	wg.Wait()
}

func (e *webPostureBatchEngine) auditExternalLinksAndSriGo(
	baseURL string,
	stRoot int,
	bRoot []byte,
	hd *WebPostureHostDataGo,
) {
	if stRoot != 200 || len(bRoot) == 0 {
		return
	}
	baseU, err := url.Parse(baseURL)
	if err != nil || baseU == nil {
		return
	}
	baseHost := normalizeHostTokenGo(baseU.Hostname())
	sample := bRoot
	if len(sample) > 250000 {
		sample = sample[:250000]
	}

	extScriptHosts := make(map[string]string)
	var scriptOrder []string
	seenSri := make(map[string]bool)
	for _, tag := range rePostureScriptTagGo.FindAll(sample, 64) {
		srcVal := extractFirstGroupGo(rePostureAttrSrcGo.FindSubmatch(tag))
		if srcVal == "" {
			continue
		}
		fullS := resolvePostureRefURLGo(baseURL, srcVal)
		su, pErr := url.Parse(fullS)
		if pErr != nil || su == nil {
			continue
		}
		shost := normalizeHostTokenGo(su.Hostname())
		if shost == "" || shost == baseHost || !strings.Contains(shost, ".") {
			continue
		}
		if _, exists := extScriptHosts[shost]; !exists {
			extScriptHosts[shost] = fullS
			scriptOrder = append(scriptOrder, shost)
		}
		intgVal := extractFirstGroupGo(rePostureAttrIntgGo.FindSubmatch(tag))
		if intgVal == "" {
			isDyn := false
			for _, dh := range dynamicAnalyticsHostsGo {
				if shost == dh || strings.HasSuffix(shost, "."+dh) {
					isDyn = true
					break
				}
			}
			if !isDyn && !seenSri[fullS] {
				seenSri[fullS] = true
				hd.MissingSriScripts = append(hd.MissingSriScripts, fullS)
			}
		}
	}

	ghSkip := map[string]bool{
		"features": true, "pricing": true, "login": true, "join": true,
		"about": true, "security": true, "orgs": true,
	}
	tgSkip := map[string]bool{
		"share": true, "joinchat": true, "addstickers": true, "iv": true, "proxy": true,
	}
	ghLinks := make(map[string]bool)
	var ghList []string
	tgHandles := make(map[string]bool)
	var tgList []string
	for _, mA := range rePostureAnchorTagGo.FindAllSubmatch(sample, 160) {
		href := extractFirstGroupGo(mA)
		if href == "" {
			continue
		}
		if mGh := rePostureGithubGo.FindStringSubmatch(href); len(mGh) >= 2 {
			org := mGh[1]
			if !ghSkip[strings.ToLower(org)] {
				gu := "https://github.com/" + org
				if !ghLinks[gu] {
					ghLinks[gu] = true
					ghList = append(ghList, gu)
				}
			}
		}
		if mTg := rePostureTelegramGo.FindStringSubmatch(href); len(mTg) >= 2 {
			th := mTg[1]
			if !tgSkip[strings.ToLower(th)] && !tgHandles[th] {
				tgHandles[th] = true
				tgList = append(tgList, th)
			}
		}
	}

	if !e.hasProxy && e.proxyURL == "" {
		limSc := len(scriptOrder)
		if limSc > 15 {
			limSc = 15
		}
		for _, shost := range scriptOrder[:limSc] {
			if isInternalCorpOrLabHostGo(shost) || isLoopbackHostOrIPGo(shost) || parseNormalizedIPGo(shost) != nil ||
				strings.HasSuffix(shost, ".invalid") || strings.HasSuffix(shost, ".test") {
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
			_, lErr := net.DefaultResolver.LookupHost(ctx, shost)
			cancel()
			var dnsErr *net.DNSError
			if lErr != nil && errors.As(lErr, &dnsErr) && dnsErr.IsNotFound && !dnsErr.IsTemporary {
				ctx2, cancel2 := context.WithTimeout(context.Background(), 2000*time.Millisecond)
				_, cnErr := net.DefaultResolver.LookupCNAME(ctx2, shost)
				cancel2()
				var cnDnsErr *net.DNSError
				if cnErr != nil && errors.As(cnErr, &cnDnsErr) && cnDnsErr.IsNotFound && !cnDnsErr.IsTemporary {
					sURL := extScriptHosts[shost]
					if e.addFindingGo(WebPostureFindingGo{
						Agent:       "DEADHAND-Web (Script-Auditor)",
						Title:       fmt.Sprintf("[CONFIRMED] Unregistered External Script Domain — NXDOMAIN (%s)", shost),
						Category:    "External Script Integrity & Domain Hygiene",
						Severity:    "Critical",
						CVSS:        9.6,
						Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N",
						CWE:         "CWE-829",
						OWASP:       "A08:2021 - Software and Data Integrity Failures",
						Asset:       baseURL,
						Evidence:    fmt.Sprintf("External script <script src='%s'> points to unregistered domain '%s' (DNS NXDOMAIN)", sURL, shost),
						Description: "Sahifaga ulangan tashqi JavaScript faylining domeni DNS reestrida mavjud emas (NXDOMAIN).",
						Remediation: "Eskirgan tashqi <script> teglarini darhol olib tashlang va Subresource Integrity (SRI) xeshlaridan foydalaning.",
						QoD:         95,
					}) {
						hd.BrokenLinksCount++
					}
				}
			}
		}
	}

	if len(ghList) > 6 {
		ghList = ghList[:6]
	}
	for _, ghU := range ghList {
		stG, _, _ := e.fetchExternalGo("GET", ghU, nil, 16384)
		if stG == 404 {
			if e.addFindingGo(WebPostureFindingGo{
				Agent:       "DEADHAND-Web (Broken-Link)",
				Title:       fmt.Sprintf("[CONFIRMED] Unclaimed GitHub Organization/Account Link (%s)", ghU),
				Category:    "External Reference Hygiene",
				Severity:    "High",
				CVSS:        7.1,
				Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:H/A:N",
				CWE:         "CWE-350",
				OWASP:       "A05:2021 - Security Misconfiguration",
				Asset:       baseURL,
				Evidence:    "Link on page points to HTTP 404 GitHub profile: " + ghU,
				Description: "Rasmiy sahifada ko'rsatilgan GitHub profil havolasi mavjud emas (HTTP 404).",
				Remediation: "Saytdagi eskirgan GitHub havolasini yangilang yoki tegishli tashkilot nomini rasman band qiling.",
				QoD:         92,
			}) {
				hd.BrokenLinksCount++
			}
		}
	}

	if len(tgList) > 6 {
		tgList = tgList[:6]
	}
	for _, tgH := range tgList {
		stT, _, bT := e.fetchExternalGo("GET", "https://t.me/"+tgH, nil, 32768)
		txtT := string(bT)
		if stT == 200 && !strings.Contains(txtT, "tgme_page_extra") && !strings.Contains(txtT, "tgme_page_title") {
			if e.addFindingGo(WebPostureFindingGo{
				Agent:       "DEADHAND-Web (Broken-Link)",
				Title:       fmt.Sprintf("[CONFIRMED] Unclaimed Telegram Handle Linked on Site (@%s)", tgH),
				Category:    "External Reference Hygiene",
				Severity:    "Medium",
				CVSS:        6.5,
				Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:H/A:N",
				CWE:         "CWE-350",
				OWASP:       "A05:2021 - Security Misconfiguration",
				Asset:       baseURL,
				Evidence:    fmt.Sprintf("Telegram link https://t.me/%s has no active profile/channel", tgH),
				Description: "Sahifada ko'rsatilgan Telegram havolasi (@username) faol profilga ega emas.",
				Remediation: "Saytdagi Telegram havolasini yangilang yoki rasmiy @username ni band qiling.",
				QoD:         90,
			}) {
				hd.BrokenLinksCount++
			}
		}
	}
}

func (e *webPostureBatchEngine) auditCspDeepAndStaticNonceGo(
	tgt WebPostureTargetGo,
	baseURL string,
	hdrRoot http.Header,
	hd *WebPostureHostDataGo,
) {
	if hdrRoot == nil {
		_, hdrRoot, _ = e.fetchGo(true, "GET", baseURL, nil, nil, 16384)
	}
	if hdrRoot == nil {
		return
	}
	csp1 := hdrRoot.Get("Content-Security-Policy")
	if csp1 == "" {
		csp1 = hdrRoot.Get("Content-Security-Policy-Report-Only")
	}
	if csp1 == "" {
		return
	}

	cspSep := "?"
	if strings.Contains(baseURL, "?") {
		cspSep = "&"
	}
	_, hdr2, _ := e.fetchGo(
		true, "GET", baseURL+cspSep+"_spcsp="+randomHexNonceGo(4),
		map[string]string{"Cache-Control": "no-cache", "Pragma": "no-cache"},
		nil, 16384,
	)
	if hdr2 != nil {
		csp2 := hdr2.Get("Content-Security-Policy")
		if csp2 == "" {
			csp2 = hdr2.Get("Content-Security-Policy-Report-Only")
		}
		cacheBlob := strings.ToUpper(strings.Join([]string{
			hdr2.Get("CF-Cache-Status"),
			hdr2.Get("X-Cache"),
			hdr2.Get("X-Cache-Hits"),
			hdr2.Get("X-Drupal-Cache"),
			hdr2.Get("Age"),
		}, " "))
		ageVal, ageErr := strconv.Atoi(strings.TrimSpace(hdr2.Get("Age")))
		varnishHit := len(strings.Fields(strings.TrimSpace(hdr2.Get("X-Varnish")))) >= 2
		isCdnCached := strings.Contains(cacheBlob, "HIT") || (ageErr == nil && ageVal > 0) || varnishHit
		if !isCdnCached && csp2 != "" {
			n1 := make(map[string]bool)
			for _, m := range rePostureCspNonceGo.FindAllStringSubmatch(csp1, 16) {
				if len(m) >= 2 {
					n1[m[1]] = true
				}
			}
			var reused []string
			seenN := make(map[string]bool)
			for _, m := range rePostureCspNonceGo.FindAllStringSubmatch(csp2, 16) {
				if len(m) >= 2 && n1[m[1]] && !seenN[m[1]] {
					seenN[m[1]] = true
					reused = append(reused, m[1])
				}
			}
			sort.Strings(reused)
			if len(reused) > 0 {
				shortN := reused[0]
				if len(shortN) > 18 {
					shortN = shortN[:18]
				}
				if e.addFindingGo(WebPostureFindingGo{
					Agent:       "DEADHAND-Runtime (CSP-Auditor)",
					Title:       fmt.Sprintf("[CONFIRMED] Static / Reusable CSP Nonce Detected (%s)", shortN),
					Category:    "Content-Security-Policy Weakness",
					Severity:    "High",
					CVSS:        7.4,
					Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
					CWE:         "CWE-330",
					OWASP:       "A05:2021 - Security Misconfiguration",
					Asset:       baseURL,
					Evidence:    fmt.Sprintf("Static Nonce across multiple HTTP requests: 'nonce-%s'", reused[0]),
					Description: "Content-Security-Policy sarlavhasidagi 'nonce' qiymati har bir so'rovda yangilanmasdan statik qaytmoqda.",
					Remediation: "CSP nonce qiymatini har bir HTTP javob uchun kriptografik tasodifiy (CSPRNG) generatsiya qiling.",
					QoD:         95,
				}) {
					hd.CspIssuesCount++
				}
			}
		}
	}

	apex := normalizeHostTokenGo(tgt.ApexDomain)
	for _, m := range rePostureCspHostGo.FindAllStringSubmatch(csp1, 48) {
		if len(m) < 2 {
			continue
		}
		hOnly := strings.SplitN(m[1], ":", 2)[0]
		hOnly = normalizeHostTokenGo(strings.TrimPrefix(strings.ToLower(hOnly), "*."))
		if hOnly == "" {
			continue
		}
		if apex != "" && (hOnly == apex || strings.HasSuffix(hOnly, "."+apex)) &&
			isHostInScopeReconGo(hOnly, e.req.InScopeHosts, e.req.OutOfScope) {
			e.addDiscoveredDomainGo(hOnly, "csp_directive")
		}
	}
	for _, m := range rePostureCspWsGo.FindAllStringSubmatch(csp1, 24) {
		if len(m) < 2 {
			continue
		}
		wsM := m[1]
		wsHttpCheck := strings.Replace(strings.Replace(wsM, "wss://", "https://", 1), "ws://", "http://", 1)
		if e.isTargetURLInBatchScopeGo(wsHttpCheck) {
			e.addEndpointGo(WebPostureEndpointGo{
				URL:      wsM,
				Method:   "GET",
				Category: "api_endpoint",
				RiskTags: []string{"csp_websocket"},
				Source:   "csp_connect_src",
			})
		}
	}
	for _, m := range rePostureCspRepGo.FindAllStringSubmatch(csp1, 16) {
		if len(m) < 2 {
			continue
		}
		repRaw := m[1]
		if strings.HasPrefix(repRaw, "/") || strings.HasPrefix(strings.ToLower(repRaw), "http") {
			fullRep := resolvePostureRefURLGo(baseURL, repRaw)
			if fullRep != "" && e.isTargetURLInBatchScopeGo(fullRep) {
				e.addEndpointGo(WebPostureEndpointGo{
					URL:      fullRep,
					Method:   "POST",
					Category: "api_endpoint",
					RiskTags: []string{"csp_collector"},
					Source:   "csp_report_uri",
				})
			}
		}
	}
}

func (e *webPostureBatchEngine) auditSemanticRestEndpointsGo(
	tgt WebPostureTargetGo,
	baseURL string,
	hd *WebPostureHostDataGo,
) {
	resSet := make(map[string]bool)
	for _, rawU := range tgt.Endpoints {
		u := strings.TrimSpace(rawU)
		if !strings.HasPrefix(u, baseURL) {
			continue
		}
		pu, err := url.Parse(u)
		if err != nil || pu == nil {
			continue
		}
		p := strings.TrimRight(pu.Path, "/")
		if m := rePostureRestResGo.FindStringSubmatch(p); len(m) >= 2 {
			resSet[m[1]] = true
		}
	}
	if len(resSet) == 0 {
		return
	}
	resList := make([]string, 0, len(resSet))
	for r := range resSet {
		resList = append(resList, r)
	}
	sort.Strings(resList)
	if len(resList) > 5 {
		resList = resList[:5]
	}

	calSt, _, rc1 := e.fetchGo(true, "GET", baseURL+"/api/v999_deadhand_nonexistent/check", nil, nil, 32768)
	_, _, rc2 := e.fetchGo(true, "GET", baseURL+"/api/v998_deadhand_nonexistent/verify", nil, nil, 32768)
	calLen := len(rc1)
	calJitter := absIntGo(calLen - len(rc2))
	calSum := sha256.Sum256(rc1)
	calHash := hex.EncodeToString(calSum[:])
	calSkel := structuralHashWebBfsGo(rc1)
	tolSem := maxPostureIntGo(25, maxPostureIntGo(calJitter*4, int(float64(calLen)*0.12)))

	type semPairGo struct {
		path string
		url  string
	}
	var pairs []semPairGo
	for _, rp := range resList {
		for _, act := range []string{"me", "search", "export", "config", "stats", "list"} {
			cp := rp + "/" + act
			pairs = append(pairs, semPairGo{path: cp, url: baseURL + cp})
		}
	}

	var mu sync.Mutex
	var verified []string
	var wg sync.WaitGroup
	sem := make(chan struct{}, 6)
	for _, sp := range pairs {
		wg.Add(1)
		go func(item semPairGo) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			st, hdr, body := e.fetchGo(true, "GET", item.url, nil, nil, 32768)
			if st != 200 || len(body) <= 20 || hdr == nil ||
				!strings.Contains(strings.ToLower(hdr.Get("Content-Type")), "application/json") {
				return
			}
			sum := sha256.Sum256(body)
			rh := hex.EncodeToString(sum[:])
			lowT := strings.ToLower(string(body))
			isDiff := (calSt != 200) || (rh != calHash && absIntGo(len(body)-calLen) > tolSem)
			if calSt == 200 && calSkel != 0 && structuralHashWebBfsGo(body) == calSkel &&
				absIntGo(len(body)-calLen) <= maxPostureIntGo(500, tolSem) {
				isDiff = false
			}
			if isDiff && !strings.Contains(lowT, `"not found"`) && !strings.Contains(lowT, `"status":404`) {
				mu.Lock()
				verified = append(verified, item.path)
				mu.Unlock()
				e.addEndpointGo(WebPostureEndpointGo{
					URL:        item.url,
					Method:     "GET",
					Category:   "api_endpoint",
					RiskTags:   []string{"semantic_predicted"},
					StatusCode: 200,
					Source:     "semantic_predictor",
				})
			}
		}(sp)
	}
	wg.Wait()

	if len(verified) == 0 {
		return
	}
	sort.Strings(verified)
	hd.SemanticRoutesCount = len(verified)
	sampleRoutes := verified
	if len(sampleRoutes) > 10 {
		sampleRoutes = sampleRoutes[:10]
	}
	e.addFindingGo(WebPostureFindingGo{
		Agent:       "DEADHAND-Runtime (Semantic-Predictor)",
		Title:       fmt.Sprintf("[CONFIRMED] Undocumented Semantic REST Endpoints Discovered (%d routes)", len(verified)),
		Category:    "Hidden API Surface",
		Severity:    "Medium",
		CVSS:        5.3,
		Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		CWE:         "CWE-200",
		OWASP:       "A05:2021 - Security Misconfiguration",
		Asset:       baseURL,
		Evidence:    "Verified Semantic Routes: " + strings.Join(sampleRoutes, ", "),
		Description: "Mavjud API resurs nomlaridan semantik tekshiruv (/export, /search, /config, /me) orqali hujjatlashtirilmagan faol JSON endpointlar topildi.",
		Remediation: "Ichki export/config/stats endpointlarida qat'iy avtorizatsiya tekshiruvini o'rnating.",
		QoD:         92,
	})
}

func (e *webPostureBatchEngine) auditWasmAndServerTimingGo(
	tgt WebPostureTargetGo,
	baseURL string,
	stRoot int,
	hdrRoot http.Header,
	bRoot []byte,
	hd *WebPostureHostDataGo,
) {
	if hdrRoot != nil {
		stHdr := strings.TrimSpace(strings.Join(hdrRoot.Values("Server-Timing"), ", "))
		if stHdr != "" {
			var leaked []string
			seenTok := make(map[string]bool)
			for _, seg := range strings.Split(stHdr, ",") {
				segS := strings.TrimSpace(seg)
				if !strings.Contains(segS, ";") {
					continue
				}
				tok := strings.TrimSpace(strings.SplitN(segS, ";", 2)[0])
				tl := strings.ToLower(tok)
				if tok == "" || cdnTimingIgnoreGo[tl] ||
					strings.HasPrefix(tl, "cf") || strings.HasPrefix(tl, "ak_") ||
					strings.HasPrefix(tl, "cdn") || strings.HasPrefix(tl, "edge") {
					continue
				}
				if rePostureTimingHitGo.MatchString(segS) {
					continue
				}
				if !seenTok[tok] {
					seenTok[tok] = true
					leaked = append(leaked, tok)
				}
			}
			if len(leaked) > 0 {
				hd.ServerTimingRaw = truncateValidUTF8Go(stHdr, 180)
				hd.ServerTimingServices = leaked
			}
		}
	}

	wasmSet := make(map[string]bool)
	addWasm := func(baseRef, rawRef string) {
		nxt := resolvePostureRefURLGo(baseRef, rawRef)
		if nxt != "" && e.isTargetURLInBatchScopeGo(nxt) {
			wasmSet[nxt] = true
		}
	}
	for _, wu := range tgt.WasmURLs {
		addWasm(baseURL, wu)
	}
	if stRoot == 200 && len(bRoot) > 0 {
		sample := bRoot
		if len(sample) > 200000 {
			sample = sample[:200000]
		}
		for _, m := range rePostureWasmRefGo.FindAllSubmatch(sample, 16) {
			if len(m) >= 2 {
				addWasm(baseURL, string(m[1]))
			}
		}
	}
	limJs := len(tgt.JsURLs)
	if limJs > 12 {
		limJs = 12
	}
	for _, ju := range tgt.JsURLs[:limJs] {
		if jb := e.readCachedBodyFromDiskGo(ju); len(jb) > 0 {
			sample := jb
			if len(sample) > 250000 {
				sample = sample[:250000]
			}
			for _, m := range rePostureWasmRefGo.FindAllSubmatch(sample, 16) {
				if len(m) >= 2 {
					addWasm(ju, string(m[1]))
				}
			}
		}
	}
	if len(wasmSet) == 0 {
		return
	}
	wasmList := make([]string, 0, len(wasmSet))
	for wu := range wasmSet {
		wasmList = append(wasmList, wu)
	}
	sort.Strings(wasmList)
	if len(wasmList) > 5 {
		wasmList = wasmList[:5]
	}
	for _, wu := range wasmList {
		stW, _, wb := e.fetchGo(true, "GET", wu, nil, nil, 500000)
		if stW == 200 && len(wb) >= 4 && bytes.HasPrefix(wb, []byte("\x00asm")) {
			epSet := make(map[string]bool)
			for _, m := range rePostureWasmRouteGo.FindAll(wb, 64) {
				epSet[string(m)] = true
			}
			wasmEps := make([]string, 0, len(epSet))
			for ep := range epSet {
				wasmEps = append(wasmEps, ep)
			}
			sort.Strings(wasmEps)
			for _, wep := range wasmEps {
				fullEp := resolvePostureRefURLGo(baseURL, wep)
				if fullEp != "" && e.isTargetURLInBatchScopeGo(fullEp) {
					e.addEndpointGo(WebPostureEndpointGo{
						URL:      fullEp,
						Method:   "GET",
						Category: "api_endpoint",
						RiskTags: []string{"wasm_binary"},
						Source:   "wasm_extractor",
					})
				}
			}
			sampleEps := wasmEps
			if len(sampleEps) > 8 {
				sampleEps = sampleEps[:8]
			}
			e.addTaskLogGo(WebPostureTaskLogGo{
				Agent:   "DEADHAND-Intel",
				Tool:    "wasm_deconstructed",
				Status:  "COMPLETED",
				Command: wu,
				Summary: fmt.Sprintf("WASM (%dB, %d routes): %s", len(wb), len(wasmEps), strings.Join(sampleEps, ", ")),
			})
			hd.WasmHitsCount++
		}
	}
}
