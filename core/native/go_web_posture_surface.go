// DEADHAND Native Go Project-Level Web Surface, Well-Known, OAuth, Shadow API & Origin Modes (ABI=1000)
// SPDX-License-Identifier: MIT
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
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
)

var (
	reSpaNextBuildIDGo = regexp.MustCompile(`^[a-zA-Z0-9._\-]{1,120}$`)
	reSpaNextRouteGo   = regexp.MustCompile(`["'](/[a-zA-Z0-9_\-\[\]/.]+)["']`)
	reSpaDleVarGo      = regexp.MustCompile(`var\s+dle_(?:root|admin|login_hash|group|skin)\s*=\s*['"]([^'"]*)['"]`)
	reSpaManifestJsGo  = regexp.MustCompile(`["']((?:/|static/|assets/)[a-zA-Z0-9_\-./]+\.js)["']`)
)

func (e *webPostureBatchEngine) runGroup2SurfaceModesGo(checkSet map[string]bool, workers int) {
	if checkSet["spa_manifests"] {
		e.runSpaManifestsBatchGo(workers)
	}
	if checkSet["well_known"] {
		e.runWellKnownBatchGo(workers)
	}
	if checkSet["oauth_redirects"] {
		e.runOauthRedirectsBatchGo(workers)
	}
	if checkSet["ghost_apis"] {
		e.runGhostApisBatchGo(workers)
	}
	if checkSet["cloud_buckets"] {
		e.runCloudBucketsBatchGo(workers)
	}
	if checkSet["origin_unmask"] {
		e.runOriginUnmaskBatchGo(workers)
	}
}

func (e *webPostureBatchEngine) runSpaManifestsBatchGo(workers int) {
	targets := e.req.Targets
	if len(targets) > 8 {
		targets = targets[:8]
	}
	manifestPaths := []string{
		"/asset-manifest.json",
		"/manifest.json",
		"/build-manifest.json",
		"/.vite/manifest.json",
		"/mix-manifest.json",
	}
	dleRoutes := []string{
		"/engine/ajax/controller.php",
		"/engine/ajax/search.php",
		"/index.php?do=register",
		"/index.php?do=lostpassword",
		"/admin.php",
	}
	var wg sync.WaitGroup
	sem := make(chan struct{}, workers)
	for _, tgt := range targets {
		baseURL := strings.TrimRight(strings.TrimSpace(tgt.URL), "/")
		if baseURL == "" {
			continue
		}
		wg.Add(1)
		go func(bURL string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			htmlBytes := e.readCachedBodyFromDiskGo(bURL)
			if len(htmlBytes) == 0 {
				st, _, fb := e.fetchGo(true, "GET", bURL, nil, nil, 122880)
				if st == 200 && len(fb) > 0 {
					e.cacheBodyToDiskGo(bURL, fb)
					htmlBytes = fb
				}
			}
			if len(htmlBytes) == 0 {
				return
			}
			if len(htmlBytes) > 122880 {
				htmlBytes = htmlBytes[:122880]
			}
			htmlStr := string(htmlBytes)

			if mNext := reWebNextDataGo.FindSubmatch(htmlBytes); len(mNext) >= 2 {
				var nd map[string]any
				if json.Unmarshal(bytes.TrimSpace(mNext[1]), &nd) == nil {
					buildID, _ := nd["buildId"].(string)
					buildID = strings.TrimSpace(buildID)
					if reSpaNextBuildIDGo.MatchString(buildID) {
						bmURL := bURL + "/_next/static/" + buildID + "/_buildManifest.js"
						bmBytes := e.readCachedBodyFromDiskGo(bmURL)
						if len(bmBytes) == 0 {
							stBm, _, fbBm := e.fetchGo(true, "GET", bmURL, nil, nil, 350000)
							if stBm == 200 && len(fbBm) > 0 {
								e.cacheBodyToDiskGo(bmURL, fbBm)
								bmBytes = fbBm
							}
						}
						for _, rm := range reSpaNextRouteGo.FindAllSubmatch(bmBytes, 80) {
							if len(rm) >= 2 {
								rt := string(rm[1])
								if !strings.HasSuffix(rt, ".js") && !strings.HasSuffix(rt, ".css") {
									e.addRecordedURLGo(rt, bURL, "nextjs_build_manifest")
								}
							}
						}
					}
				}
			}

			hasDle := false
			for _, mDle := range reSpaDleVarGo.FindAllString(htmlStr, 8) {
				if !strings.Contains(mDle, "function(") && !strings.Contains(mDle, "createElement") {
					hasDle = true
					break
				}
			}
			if hasDle {
				for _, dleEp := range dleRoutes {
					e.addRecordedURLGo(dleEp, bURL, "dle_cms_deconstructor")
				}
			}

			for _, mp := range manifestPaths {
				mURL := bURL + mp
				stM, _, bM := e.fetchGo(true, "GET", mURL, nil, nil, 98304)
				if stM == 200 && strings.HasPrefix(strings.TrimSpace(string(bM)), "{") {
					for _, jm := range reSpaManifestJsGo.FindAllSubmatch(bM, 30) {
						if len(jm) >= 2 {
							pHit := "/" + strings.TrimLeft(string(jm[1]), "/")
							e.addRecordedURLGo(pHit, bURL, "spa_manifest_json")
						}
					}
				}
			}
		}(baseURL)
	}
	wg.Wait()
}

func (e *webPostureBatchEngine) runWellKnownBatchGo(workers int) {
	type tplKeyGo struct {
		server string
		title  string
		bucket int
	}
	var unique []WebPostureTargetGo
	seenTpl := make(map[tplKeyGo]bool)
	for _, s := range e.req.Targets {
		switch s.StatusCode {
		case 301, 302, 303, 307, 308:
			continue
		}
		t := s.Title
		if len(t) > 50 {
			t = t[:50]
		}
		tk := tplKeyGo{server: s.Server, title: t, bucket: s.ContentLength / 2048}
		if seenTpl[tk] && len(unique) >= 1 {
			continue
		}
		seenTpl[tk] = true
		unique = append(unique, s)
		if len(unique) >= 8 {
			break
		}
	}

	wkSpecs := []struct {
		path  string
		label string
	}{
		{"/.well-known/assetlinks.json", "Android Digital Asset Links"},
		{"/.well-known/apple-app-site-association", "iOS Universal App Links"},
		{"/apple-app-site-association", "iOS Universal App Links (Root)"},
		{"/.well-known/openid-configuration", "OAuth2 / OIDC Discovery Configuration"},
		{"/.well-known/oauth-authorization-server", "OAuth2 Authorization Server Metadata"},
	}

	var wkMu sync.Mutex
	seenWk := make(map[string]bool)
	var wg sync.WaitGroup
	sem := make(chan struct{}, workers)

	for _, svc := range unique {
		baseURL := strings.TrimRight(strings.TrimSpace(svc.URL), "/")
		if baseURL == "" {
			continue
		}
		wg.Add(1)
		go func(bURL string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			stRob, _, bRob := e.fetchGo(true, "GET", bURL+"/robots.txt", nil, nil, 16384)
			if stRob == 200 && len(bRob) > 0 {
				robSample := bRob
				if len(robSample) > 8192 {
					robSample = robSample[:8192]
				}
				robStr := string(robSample)
				head512 := robStr
				if len(head512) > 512 {
					head512 = head512[:512]
				}
				if strings.Contains(strings.ToLower(robStr), "disallow:") && !strings.Contains(strings.ToLower(head512), "<html") {
					for _, ln := range strings.Split(robStr, "\n") {
						trimLn := strings.TrimSpace(ln)
						if strings.HasPrefix(strings.ToLower(trimLn), "disallow:") {
							parts := strings.SplitN(trimLn, ":", 2)
							if len(parts) == 2 {
								dp := strings.TrimSpace(strings.SplitN(parts[1], "#", 2)[0])
								dpLow := strings.ToLower(dp)
								if strings.HasPrefix(dp, "/") && len(dp) > 2 && !strings.Contains(dp, "*") &&
									!strings.HasSuffix(dpLow, ".jpg") && !strings.HasSuffix(dpLow, ".png") &&
									!strings.HasSuffix(dpLow, ".gif") && !strings.HasSuffix(dpLow, ".css") {
									fullDp := resolvePostureRefURLGo(bURL, dp)
									if fullDp != "" {
										e.addRecordedURLGo(fullDp, bURL, "robots_disallow")
									}
								}
							}
						}
					}
				}
			}

			stSec, _, bSec := e.fetchGo(true, "GET", bURL+"/.well-known/security.txt", nil, nil, 8192)
			if stSec == 200 && len(bSec) > 0 {
				secSample := bSec
				if len(secSample) > 4096 {
					secSample = secSample[:4096]
				}
				secStr := string(secSample)
				head512 := secStr
				if len(head512) > 512 {
					head512 = head512[:512]
				}
				if strings.Contains(strings.ToLower(secStr), "contact:") && !strings.Contains(strings.ToLower(head512), "<html") {
					top1k := secStr
					if len(top1k) > 1024 {
						top1k = truncateValidUTF8Go(top1k, 1024)
					}
					var secParts []string
					for _, ln := range strings.Split(top1k, "\n") {
						tl := strings.TrimSpace(strings.ToValidUTF8(ln, ""))
						tlLow := strings.ToLower(tl)
						if strings.HasPrefix(tlLow, "contact:") || strings.HasPrefix(tlLow, "expires:") || strings.HasPrefix(tlLow, "policy:") {
							secParts = append(secParts, tl)
						}
					}
					secJoined := truncateValidUTF8Go(strings.ToValidUTF8(strings.Join(secParts, " | "), ""), 180)
					if secJoined != "" {
						wkMu.Lock()
						dup := seenWk["security.txt|"+secJoined]
						if !dup {
							seenWk["security.txt|"+secJoined] = true
						}
						wkMu.Unlock()
						if !dup {
							e.addTaskLogGo(WebPostureTaskLogGo{
								Agent:   "DEADHAND-Intel",
								Tool:    "security_txt",
								Status:  "COMPLETED",
								Command: bURL,
								Summary: secJoined,
							})
						}
					}
				}
			}

			for _, spec := range wkSpecs {
				fullU := bURL + spec.path
				stW, _, bW := e.fetchGo(true, "GET", fullU, nil, nil, 65536)
				wTrim := strings.TrimSpace(string(bW))
				if stW != 200 || (!strings.HasPrefix(wTrim, "{") && !strings.HasPrefix(wTrim, "[")) {
					continue
				}
				summary := ""
				if strings.Contains(spec.path, "assetlinks") {
					var arr []map[string]any
					if json.Unmarshal([]byte(wTrim), &arr) == nil {
						var pkgs []string
						for _, item := range arr {
							if tgtM, ok := item["target"].(map[string]any); ok {
								if pn, okS := tgtM["package_name"].(string); okS && pn != "" {
									pkgs = append(pkgs, pn)
								}
							}
						}
						if len(pkgs) > 0 {
							summary = "Android APK Package(s): " + strings.Join(pkgs, ", ")
						}
					}
				} else if strings.Contains(spec.path, "apple-app-site") {
					var doc map[string]any
					if json.Unmarshal([]byte(wTrim), &doc) == nil {
						if al, ok := doc["applinks"].(map[string]any); ok {
							if det, okL := al["details"].([]any); okL && len(det) > 0 {
								jb, _ := json.Marshal(det)
								summary = "iOS App Details: " + truncateValidUTF8Go(string(jb), 220)
							}
						}
					}
				} else if strings.Contains(spec.path, "openid") || strings.Contains(spec.path, "oauth") {
					var doc map[string]any
					if json.Unmarshal([]byte(wTrim), &doc) == nil {
						issuer, _ := doc["issuer"].(string)
						if issuer != "" {
							var eps []string
							for _, ek := range []string{"authorization_endpoint", "token_endpoint", "userinfo_endpoint", "jwks_uri"} {
								if ev, ok := doc[ek].(string); ok && ev != "" {
									eps = append(eps, ev)
									e.addRecordedURLGo(ev, bURL, "oidc_discovery")
								}
							}
							if len(eps) > 0 {
								limE := eps
								if len(limE) > 4 {
									limE = limE[:4]
								}
								summary = fmt.Sprintf("Issuer: %s | OIDC Endpoints: %s", issuer, strings.Join(limE, ", "))
							}
						}
					}
				}
				if summary != "" {
					canonLbl := strings.ReplaceAll(spec.label, " (Root)", "")
					sum := sha256.Sum256([]byte(summary))
					sigK := canonLbl + "|" + hex.EncodeToString(sum[:])[:16]
					wkMu.Lock()
					dup := seenWk[sigK]
					if !dup {
						seenWk[sigK] = true
					}
					wkMu.Unlock()
					if !dup {
						e.addTaskLogGo(WebPostureTaskLogGo{
							Agent:   "DEADHAND-Intel",
							Tool:    "well_known_manifest",
							Status:  "COMPLETED",
							Command: fullU,
							Summary: canonLbl + ": " + truncateValidUTF8Go(summary, 220),
						})
					}
				}
			}
		}(baseURL)
	}
	wg.Wait()
}

func (e *webPostureBatchEngine) runOauthRedirectsBatchGo(workers int) {
	targets := e.req.Targets
	if len(targets) > 6 {
		targets = targets[:6]
	}
	probeRoutes := []string{"/", "/admin", "/login", "/dashboard", "/cabinet", "/auth", "/sso", "/profile"}
	oauthIndicators := []string{"redirect_uri=", "returnurl=", "return_to=", "next=", "client_id=", "continue="}

	var oauthMu sync.Mutex
	seenIssues := make(map[string]bool)
	var wg sync.WaitGroup
	sem := make(chan struct{}, workers)

	for _, svc := range targets {
		baseURL := strings.TrimRight(strings.TrimSpace(svc.URL), "/")
		if baseURL == "" {
			continue
		}
		for _, rt := range probeRoutes {
			startURL := resolvePostureRefURLGo(baseURL, rt)
			if startURL == "" {
				continue
			}
			wg.Add(1)
			go func(bURL, initURL string) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				curURL := initURL
				for hop := 0; hop < 4; hop++ {
					st, hdr, _ := e.fetchGo(true, "GET", curURL, nil, nil, 8192)
					if st != 301 && st != 302 && st != 303 && st != 307 && st != 308 {
						break
					}
					if hdr == nil {
						break
					}
					loc := strings.TrimSpace(hdr.Get("Location"))
					if loc == "" {
						break
					}
					nxt := resolvePostureRefURLGo(curURL, loc)
					if nxt == "" {
						break
					}
					nxtLow := strings.ToLower(nxt)
					hasOauthParam := false
					for _, ind := range oauthIndicators {
						if strings.Contains(nxtLow, ind) {
							hasOauthParam = true
							break
						}
					}
					if hasOauthParam {
						e.addRecordedURLGo(nxt, bURL, "redirect_chain_tracker")
						if pNx, err := url.Parse(nxt); err == nil && pNx != nil {
							qRaw := pNx.Query()
							qLow := make(map[string][]string, len(qRaw))
							for qk, qv := range qRaw {
								qLow[strings.ToLower(qk)] = qv
							}
							ohost := pNx.Hostname()
							if ohost == "" {
								ohost = bURL
							}
							if len(qLow["client_id"]) > 0 && len(qLow["redirect_uri"]) > 0 {
								if len(qLow["state"]) == 0 {
									oauthMu.Lock()
									isNew := !seenIssues[ohost+"|no_state"]
									if isNew {
										seenIssues[ohost+"|no_state"] = true
									}
									oauthMu.Unlock()
									if isNew {
										e.addFindingGo(WebPostureFindingGo{
											Agent:       "DEADHAND-OAuth-Auditor",
											Title:       fmt.Sprintf("OAuth2 Authorization Redirect Missing 'state' Parameter (%s)", ohost),
											Category:    "OAuth2 / SSO Misconfiguration",
											Severity:    "Medium",
											CVSS:        6.1,
											Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
											CWE:         "CWE-352",
											OWASP:       "A07:2021 - Identification and Authentication Failures",
											Asset:       curURL,
											Evidence:    "Redirect Location lacks 'state': " + truncateValidUTF8Go(nxt, 160),
											Description: "OAuth2 avtorizatsiya so'rovida CSRF himoyasi uchun majburiy 'state' parametri yuborilmagan.",
											Remediation: "Har bir OAuth2 avtorizatsiya oqimida tasodifiy kriptografik 'state' va PKCE ('code_challenge') ishlating.",
											QoD:         90,
										})
									}
								}
								rtype := strings.ToLower(strings.Join(qLow["response_type"], " "))
								hasTokenType := rtype == "token"
								if !hasTokenType {
									for _, ft := range strings.Fields(rtype) {
										if ft == "token" {
											hasTokenType = true
											break
										}
									}
								}
								if hasTokenType {
									oauthMu.Lock()
									isNewImp := !seenIssues[ohost+"|implicit"]
									if isNewImp {
										seenIssues[ohost+"|implicit"] = true
									}
									oauthMu.Unlock()
									if isNewImp {
										e.addFindingGo(WebPostureFindingGo{
											Agent:       "DEADHAND-OAuth-Auditor",
											Title:       fmt.Sprintf("Deprecated OAuth2 Implicit Flow ('response_type=token') (%s)", ohost),
											Category:    "OAuth2 / SSO Misconfiguration",
											Severity:    "Medium",
											CVSS:        5.8,
											Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:N/A:N",
											CWE:         "CWE-522",
											OWASP:       "A07:2021 - Identification and Authentication Failures",
											Asset:       curURL,
											Evidence:    "Implicit flow redirect: " + truncateValidUTF8Go(nxt, 160),
											Description: "OAuth2 Implicit Flow access tokenni URL fragmentida ochiq qaytaradi.",
											Remediation: "Authorization Code + PKCE (`response_type=code`) oqimiga o'ting.",
											QoD:         90,
										})
									}
								}
							}
						}
					}
					if !e.isTargetURLInBatchScopeGo(nxt) {
						break
					}
					curURL = nxt
				}
			}(baseURL, startURL)
		}
	}
	wg.Wait()
}

func (e *webPostureBatchEngine) runGhostApisBatchGo(workers int) {
	if len(e.req.ShadowPairs) == 0 && len(e.req.WaybackURLs) == 0 {
		return
	}
	originOrder := make([]string, 0, 8)
	originSeen := make(map[string]bool)
	extractOrigin := func(raw string) string {
		pu, err := url.Parse(strings.TrimSpace(raw))
		if err != nil || pu == nil || pu.Host == "" {
			return ""
		}
		return strings.ToLower(pu.Scheme) + "://" + pu.Host
	}
	for _, sp := range e.req.ShadowPairs {
		if orig := extractOrigin(sp.MutURL); orig != "" && !originSeen[orig] {
			originSeen[orig] = true
			originOrder = append(originOrder, orig)
		}
	}
	for _, wu := range e.req.WaybackURLs {
		if orig := extractOrigin(wu); orig != "" && !originSeen[orig] {
			originSeen[orig] = true
			originOrder = append(originOrder, orig)
		}
	}

	hostCal := make(map[string]postureCalProfileGo, len(originOrder))
	for _, orig := range originOrder {
		cal, ok := e.calibrateDualPathGo(orig, "/deadhand-nonexistent-99182", "/deadhand-nonexistent-88271")
		if !ok {
			hostCal[orig] = postureCalProfileGo{status: -1, length: -1}
		} else {
			hostCal[orig] = cal
		}
	}

	isSoftClone := func(orig string, code int, body []byte) bool {
		cal, ok := hostCal[orig]
		if !ok || cal.status < 0 {
			return false
		}
		tol := maxPostureIntGo(80, maxPostureIntGo(cal.jitter*4, int(float64(maxPostureIntGo(0, cal.length))*0.12)))
		if code != cal.status {
			return false
		}
		sig16 := postureBodySig16Go(string(body))
		sample := body
		if len(sample) > 16384 {
			sample = sample[:16384]
		}
		skel := structuralHashWebBfsGo(sample)
		return (cal.sig16 != "" && sig16 == cal.sig16) ||
			(cal.skel != 0 && skel == cal.skel) ||
			absIntGo(len(body)-cal.length) < tol
	}

	var wg sync.WaitGroup
	sem := make(chan struct{}, workers)
	for _, sp := range e.req.ShadowPairs {
		if strings.TrimSpace(sp.MutURL) == "" {
			continue
		}
		wg.Add(1)
		go func(pair WebPostureShadowPairGo) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			orig := extractOrigin(pair.MutURL)
			code, hdr, body := e.fetchGo(true, "GET", pair.MutURL, nil, nil, 16384)
			if code == 0 || isSoftClone(orig, code, body) {
				return
			}
			ct := ""
			if hdr != nil {
				ct = strings.ToLower(hdr.Get("Content-Type"))
			}
			chunk := string(body)
			lowC := strings.ToLower(chunk)
			if code == 200 && len(chunk) > 20 && !strings.Contains(ct, "text/html") {
				if strings.Contains(lowC, `"not found"`) || strings.Contains(lowC, `"status":404`) || strings.Contains(lowC, `"status":401`) {
					return
				}
				e.addEndpointGo(WebPostureEndpointGo{
					URL:        pair.MutURL,
					Method:     "GET",
					Category:   "api_endpoint",
					RiskTags:   []string{"API_Shadow_Twin"},
					StatusCode: code,
					Source:     "shadow_twin",
				})
				e.addFindingGo(WebPostureFindingGo{
					Agent:       "DEADHAND-Schema",
					Title:       fmt.Sprintf("Active Shadow / Alternate API Version (%s)", pair.MutURL),
					Category:    "API Version Exposure",
					Severity:    "Medium",
					CVSS:        6.5,
					Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
					CWE:         "CWE-200",
					OWASP:       "A09:2021 - Security Logging and Monitoring Failures",
					Asset:       pair.MutURL,
					Evidence:    fmt.Sprintf("HTTP %d on alternate version of %s | Sample: %s", code, pair.OrigURL, truncateValidUTF8Go(chunk, 100)),
					Description: "API endpointning muqobil versiyasi (v0/v2/v3/internal) serverda faol holatda javob qaytarmoqda.",
					Remediation: "Eskirgan yoki test API versiyalarini production gateway darajasida o'chiring.",
					QoD:         92,
				})
			}
		}(sp)
	}
	for _, wu := range e.req.WaybackURLs {
		wbClean := strings.TrimSpace(wu)
		if wbClean == "" {
			continue
		}
		wg.Add(1)
		go func(wbURL string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			orig := extractOrigin(wbURL)
			code, _, body := e.fetchGo(true, "GET", wbURL, nil, nil, 16384)
			if code == 0 || isSoftClone(orig, code, body) {
				return
			}
			if code == 200 || code == 401 || code == 403 || code == 405 {
				e.addEndpointGo(WebPostureEndpointGo{
					URL:        wbURL,
					Method:     "GET",
					Category:   "high_value_endpoint",
					RiskTags:   []string{"Zombie_Ghost_Endpoint"},
					StatusCode: code,
					Source:     "wayback_verified",
				})
			}
		}(wbClean)
	}
	wg.Wait()
}

func (e *webPostureBatchEngine) runCloudBucketsBatchGo(workers int) {
	if len(e.req.StorageURLs) == 0 && len(e.req.CloudProbeURLs) == 0 {
		return
	}
	type bucketTaskGo struct {
		url        string
		isExternal bool
	}
	var tasks []bucketTaskGo
	for _, su := range e.req.StorageURLs {
		if u := strings.TrimSpace(su); u != "" {
			tasks = append(tasks, bucketTaskGo{url: u, isExternal: false})
		}
	}
	for _, cu := range e.req.CloudProbeURLs {
		if u := strings.TrimSpace(cu); u != "" {
			tasks = append(tasks, bucketTaskGo{url: u, isExternal: true})
		}
	}

	var xmlMu sync.Mutex
	var xmlPayloads []CloudPostureInput
	var wg sync.WaitGroup
	sem := make(chan struct{}, workers)

	for _, t := range tasks {
		wg.Add(1)
		go func(item bucketTaskGo) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			var st int
			var body []byte
			if item.isExternal {
				st, _, body = e.fetchExternalGo("GET", item.url, nil, 24576)
			} else {
				st, _, body = e.fetchGo(false, "GET", item.url, nil, nil, 24576)
			}
			if st != 200 || len(body) == 0 {
				return
			}
			chunk := string(body)
			if strings.Contains(chunk, "<ListBucketResult") ||
				strings.Contains(chunk, "<EnumerationResults") ||
				strings.Contains(chunk, "<AccessControlPolicy") {
				xmlMu.Lock()
				xmlPayloads = append(xmlPayloads, CloudPostureInput{
					Asset:   item.url,
					Kind:    "bucket_xml",
					Content: chunk,
				})
				xmlMu.Unlock()
				return
			}
			if !item.isExternal && (strings.Contains(chunk, "<title>Index of /") || strings.Contains(chunk, "<h1>Index of /") || strings.Contains(chunk, "<title>Directory listing for")) {
				e.addFindingGo(WebPostureFindingGo{
					Agent:       "DEADHAND-Recon",
					Title:       fmt.Sprintf("Open Directory / Bucket Listing (%s)", item.url),
					Category:    "Storage / Bucket Exposure",
					Severity:    "High",
					CVSS:        7.5,
					Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
					CWE:         "CWE-548",
					OWASP:       "A05:2021 - Security Misconfiguration",
					Asset:       item.url,
					Evidence:    "Response contains open directory autoindex listing.",
					Description: "Fayl yoki media serverda kataloglar ro'yxati (autoindex) ochiq qolgan.",
					Remediation: "Nginx da 'autoindex off;' yoki Apache da 'Options -Indexes' o'rnating.",
					QoD:         92,
				})
			}
		}(t)
	}
	wg.Wait()

	for _, cf := range AuditCloudPostureGo(xmlPayloads) {
		sev := cf.Severity
		if sev == "" {
			sev = "High"
		}
		cvss := 7.8
		vec := "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
		if sev == "Critical" {
			cvss = 9.1
			vec = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
		}
		cwe := cf.CWE
		if cwe == "" {
			cwe = "CWE-284"
		}
		prettyRule := strings.ReplaceAll(strings.ToLower(cf.RuleID), "_", " ")
		words := strings.Fields(prettyRule)
		for i, w := range words {
			if len(w) > 0 {
				words[i] = strings.ToUpper(w[:1]) + w[1:]
			}
		}
		e.addFindingGo(WebPostureFindingGo{
			Agent:       "DEADHAND-Recon",
			Title:       fmt.Sprintf("[CONFIRMED] %s (%s)", strings.Join(words, " "), cf.Asset),
			Category:    "Cloud Storage / ACL Misconfiguration",
			Severity:    sev,
			CVSS:        cvss,
			Vector:      vec,
			CWE:         cwe,
			OWASP:       "A05:2021 - Security Misconfiguration",
			Asset:       cf.Asset,
			Evidence:    cf.Detail,
			Description: "Bulutli storage ACL yoki container siyosati tashqi foydalanuvchilarga ruxsatsiz kirish imkonini bermoqda.",
			Remediation: "AWS S3 BlockPublicAcls/BlockPublicPolicy yoki Azure `allowBlobPublicAccess: false` sozlamasini yoqing.",
			QoD:         96,
		})
	}
}

func collapseWhitespaceSurfaceGo(s string, maxChars int) string {
	if len(s) > maxChars {
		s = s[:maxChars]
	}
	return strings.Join(strings.Fields(s), " ")
}

func shingleSimilarityRatioGo(a, b string) float64 {
	if len(a) > 8000 {
		a = a[:8000]
	}
	if len(b) > 8000 {
		b = b[:8000]
	}
	if len(a) < 4 || len(b) < 4 {
		if a != "" && a == b {
			return 1.0
		}
		return 0.0
	}
	if a == b {
		return 1.0
	}
	na := len(a) - 3
	nb := len(b) - 3
	counts := make(map[uint32]int, na)
	for i := 0; i < na; i++ {
		g := uint32(a[i])<<24 | uint32(a[i+1])<<16 | uint32(a[i+2])<<8 | uint32(a[i+3])
		counts[g]++
	}
	inter := 0
	for i := 0; i < nb; i++ {
		g := uint32(b[i])<<24 | uint32(b[i+1])<<16 | uint32(b[i+2])<<8 | uint32(b[i+3])
		if counts[g] > 0 {
			counts[g]--
			inter++
		}
	}
	return float64(2*inter) / float64(na+nb)
}

func isCdnEdgeResponseHeadersGo(rawHdr string) bool {
	low := strings.ToLower(rawHdr)
	for _, m := range []string{
		"\ncf-ray:", "server: cloudflare", "\nx-amz-cf-id:", "server: amazons3",
		"server: akamaighost", "\nx-akamai-", "\nx-fastly-request-id:",
		"\nx-iinfo:", "server: ddos-guard", "server: qrator", "server: sucuri",
	} {
		if strings.Contains(low, m) {
			return true
		}
	}
	return false
}

func rawTlsSniGetOriginGo(ipAddr, sniHost string, timeout time.Duration) (int, string, []byte) {
	if strings.ContainsAny(sniHost, "\r\n") {
		return 0, "", nil
	}
	d := &net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(d, "tcp", net.JoinHostPort(ipAddr, "443"), &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         tlsSniServerNameGo(sniHost),
	})
	if err != nil {
		return 0, "", nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	reqRaw := "GET / HTTP/1.1\r\nHost: " + sniHost +
		"\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64)\r\nAccept: */*\r\nConnection: close\r\n\r\n"
	if _, wErr := conn.Write([]byte(reqRaw)); wErr != nil {
		return 0, "", nil
	}
	rawResp, _ := io.ReadAll(io.LimitReader(conn, 65536))
	sepIdx := bytes.Index(rawResp, []byte("\r\n\r\n"))
	if sepIdx < 0 {
		return 0, "", nil
	}
	hdrB := rawResp[:sepIdx]
	bodyB := rawResp[sepIdx+4:]
	firstLn := string(bytes.SplitN(hdrB, []byte("\r\n"), 2)[0])
	parts := strings.Fields(firstLn)
	if len(parts) < 2 {
		return 0, "", nil
	}
	code, cErr := strconv.Atoi(parts[1])
	if cErr != nil {
		return 0, "", nil
	}
	return code, "\n" + strings.ReplaceAll(string(hdrB), "\r\n", "\n"), bodyB
}

func (e *webPostureBatchEngine) runOriginUnmaskBatchGo(workers int) {
	primaryHost := normalizeHostTokenGo(e.req.PrimaryHost)
	if primaryHost == "" || len(e.req.CandidateIPs) == 0 {
		return
	}
	canonHost := normalizeHostTokenGo(e.req.CanonHost)
	if canonHost == "" {
		canonHost = primaryHost
	}
	baseTitle := strings.TrimSpace(e.req.BaselineTitle)
	baseBody := collapseWhitespaceSurfaceGo(e.req.BaselineHTML, 25000)
	baseLen := e.req.BaselineLen

	if baseBody == "" {
		phURL := primaryHost
		if strings.Contains(phURL, ":") && !strings.HasPrefix(phURL, "[") {
			phURL = "[" + phURL + "]"
		}
		for _, sch := range []string{"https", "http"} {
			curU := sch + "://" + phURL
			for hop := 0; hop < 3; hop++ {
				st, hdr, b := e.fetchGo(true, "GET", curU, nil, nil, 65536)
				if (st == 301 || st == 302 || st == 303 || st == 307 || st == 308) && hdr != nil {
					loc := strings.TrimSpace(hdr.Get("Location"))
					nxt := resolvePostureRefURLGo(curU, loc)
					if nxt != "" && e.isTargetURLInBatchScopeGo(nxt) {
						if pu, err := url.Parse(nxt); err == nil && pu != nil && pu.Hostname() != "" {
							canonHost = normalizeHostTokenGo(pu.Hostname())
						}
						curU = nxt
						continue
					}
				}
				if st == 200 && len(b) > 100 {
					baseLen = len(b)
					baseTitle = strings.TrimSpace(extractTitleWebBfsGo(b))
					baseBody = collapseWhitespaceSurfaceGo(string(b), 25000)
				}
				break
			}
			if baseBody != "" {
				break
			}
		}
	}
	if baseBody == "" {
		return
	}

	directHttpCli := &http.Client{
		Timeout: e.timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	sniCanon := tlsSniServerNameGo(canonHost)
	if e.hasProxy || e.proxyURL != "" {
		proxyHostPort := resolveProxyHostPortGo(e.proxyURL)
		dialer := &net.Dialer{Timeout: e.timeout, KeepAlive: 4 * time.Second}
		trPx := &http.Transport{
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, ServerName: sniCanon},
			ForceAttemptHTTP2: false,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if proxyHostPort == "" || !sameCanonicalHostPortGo(addr, proxyHostPort) {
					return nil, errors.New("origin verify proxy dial mismatch (fail-closed)")
				}
				return dialer.DialContext(ctx, network, addr)
			},
		}
		configureTransportProxyFailClosedGo(trPx, e.proxyURL)
		directHttpCli.Transport = trPx
	} else {
		directHttpCli.Transport = &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: sniCanon},
			DialContext:     (&net.Dialer{Timeout: e.timeout}).DialContext,
		}
	}
	defer directHttpCli.CloseIdleConnections()

	type originHitGo struct {
		ip      string
		scheme  string
		reasons []string
		code    int
		length  int
	}
	var hitMu sync.Mutex
	var hits []originHitGo

	cands := make([]string, 0, len(e.req.CandidateIPs))
	seenIP := make(map[string]bool)
	for _, rawIP := range e.req.CandidateIPs {
		ipClean := normalizeHostTokenGo(rawIP)
		if ipClean != "" && !seenIP[ipClean] {
			seenIP[ipClean] = true
			cands = append(cands, ipClean)
		}
	}
	sort.Strings(cands)
	if len(cands) > 25 {
		cands = cands[:25]
	}

	var wg sync.WaitGroup
	sem := make(chan struct{}, workers)
	for _, ipC := range cands {
		wg.Add(1)
		go func(ipAddr string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			parsedIP := parseNormalizedIPGo(ipAddr)
			if parsedIP == nil || isSpecialNonRoutableIPGo(parsedIP) || isCloudMetadataAddrGo(ipAddr) {
				return
			}
			for _, oos := range e.req.OutOfScope {
				if matchScopeRuleReconGo(ipAddr, parsedIP, oos) {
					return
				}
			}
			if isLoopbackHostOrIPGo(ipAddr) && (!e.allowLoopback || !isIPExplicitlyInScopeGo(ipAddr, e.req.InScopeHosts, e.req.OutOfScope)) {
				return
			}
			if isPrivateRFC1918OrULAGo(ipAddr) &&
				!isPrivateAllowedForDialHostGo(primaryHost, ipAddr, e.req.InScopeHosts, e.req.OutOfScope, e.explicitHosts) {
				return
			}

			var code int
			var hdrFlat string
			var bodyB []byte
			schemeUsed := "https"
			if !e.hasProxy && e.proxyURL == "" {
				e.requestsSent.Add(1)
				code, hdrFlat, bodyB = rawTlsSniGetOriginGo(ipAddr, canonHost, e.timeout)
			} else {
				reqHttps, err := http.NewRequest("GET", "https://"+net.JoinHostPort(ipAddr, "443")+"/", nil)
				if err == nil {
					reqHttps.Host = canonHost
					reqHttps.Header.Set("User-Agent", "Mozilla/5.0")
					e.requestsSent.Add(1)
					if resp, dErr := directHttpCli.Do(reqHttps); dErr == nil {
						code = resp.StatusCode
						hdrFlat = "\n" + flattenHeadersLowGo(resp.Header)
						bodyB, _ = io.ReadAll(io.LimitReader(resp.Body, 65536))
						resp.Body.Close()
					}
				}
			}

			if (code != 200 && code != 301 && code != 302) || len(bodyB) < 200 {
				reqHttp, err := http.NewRequest("GET", "http://"+net.JoinHostPort(ipAddr, "80")+"/", nil)
				if err != nil {
					return
				}
				reqHttp.Host = canonHost
				reqHttp.Header.Set("User-Agent", "Mozilla/5.0")
				e.requestsSent.Add(1)
				resp, dErr := directHttpCli.Do(reqHttp)
				if dErr != nil {
					return
				}
				code = resp.StatusCode
				hdrFlat = "\n" + flattenHeadersLowGo(resp.Header)
				bodyB, _ = io.ReadAll(io.LimitReader(resp.Body, 65536))
				resp.Body.Close()
				schemeUsed = "http"
			}
			if code != 200 || len(bodyB) == 0 || isCdnEdgeResponseHeadersGo(hdrFlat) || isDecoyOrStubSnippetGo(string(bodyB), len(bodyB)) {
				return
			}

			candTitle := strings.TrimSpace(extractTitleWebBfsGo(bodyB))
			candClean := collapseWhitespaceSurfaceGo(string(bodyB), 25000)
			simRatio := shingleSimilarityRatioGo(baseBody, candClean)
			titleMatch := baseTitle != "" && len(baseTitle) >= 4 && candTitle == baseTitle
			lenMatch := baseLen > 500 && code == 200 && float64(absIntGo(len(bodyB)-baseLen))/float64(baseLen) < 0.20

			if titleMatch || simRatio >= 0.65 || (lenMatch && simRatio >= 0.48) {
				var reasons []string
				if titleMatch {
					reasons = append(reasons, fmt.Sprintf("Exact Title Match ('%s')", truncateValidUTF8Go(candTitle, 40)))
				}
				if simRatio >= 0.65 {
					reasons = append(reasons, fmt.Sprintf("HTML Similarity %d%%", int(simRatio*100)))
				}
				if lenMatch {
					reasons = append(reasons, fmt.Sprintf("Content-Length Match (%dB)", len(bodyB)))
				}
				hitMu.Lock()
				hits = append(hits, originHitGo{
					ip:      ipAddr,
					scheme:  schemeUsed,
					reasons: reasons,
					code:    code,
					length:  len(bodyB),
				})
				hitMu.Unlock()
			}
		}(ipC)
	}
	wg.Wait()

	if len(hits) == 0 {
		return
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].ip < hits[j].ip })
	h0 := hits[0]
	ip0Fmt := h0.ip
	if strings.Contains(ip0Fmt, ":") && !strings.HasPrefix(ip0Fmt, "[") {
		ip0Fmt = "[" + ip0Fmt + "]"
	}
	var oTitle, oAsset, oEv string
	if len(hits) == 1 {
		oTitle = fmt.Sprintf("Direct Origin Server IP Confirmed: %s (%s)", h0.ip, primaryHost)
		oAsset = fmt.Sprintf("%s://%s (Host: %s)", h0.scheme, ip0Fmt, primaryHost)
		oEv = fmt.Sprintf(
			"Origin Proof: %s | HTTP %d (%dB)\nPoC: curl -k -i --resolve %s:443:%s https://%s/",
			strings.Join(h0.reasons, ", "), h0.code, h0.length, primaryHost, h0.ip, primaryHost,
		)
	} else {
		var ipNames []string
		for i, item := range hits {
			if i >= 8 {
				break
			}
			ipNames = append(ipNames, item.ip)
		}
		oTitle = fmt.Sprintf("Direct Origin Server IPs Confirmed (%d Nodes for %s)", len(hits), primaryHost)
		oAsset = fmt.Sprintf("%s://%s (+%d nodes, Host: %s)", h0.scheme, ip0Fmt, len(hits)-1, primaryHost)
		oEv = fmt.Sprintf(
			"Confirmed Origin Nodes (%d): %s | Sample Proof: %s | HTTP %d (%dB)\nPoC: curl -k -i --resolve %s:443:%s https://%s/",
			len(hits), strings.Join(ipNames, ", "), strings.Join(h0.reasons, ", "),
			h0.code, h0.length, primaryHost, h0.ip, primaryHost,
		)
	}
	e.addFindingGo(WebPostureFindingGo{
		Agent:       "DEADHAND-Origin (SNI-Unmasker)",
		Title:       oTitle,
		Category:    "Origin IP Exposure",
		Severity:    "Medium",
		CVSS:        5.8,
		Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
		CWE:         "CWE-200",
		OWASP:       "A05:2021 - Security Misconfiguration",
		Asset:       oAsset,
		Evidence:    oEv,
		Description: fmt.Sprintf("Asosiy domen (%s) ga xizmat ko'rsatuvchi to'g'ridan-to'g'ri Origin server IP manzili tasdiqlandi.", primaryHost),
		Remediation: "Serverda faqat ruxsat etilgan WAF/Proxy IP manzillaridan keluvchi trafikni qabul qilishni sozlang.",
		QoD:         92,
	})
	e.addTaskLogGo(WebPostureTaskLogGo{
		Agent:   "DEADHAND-Intel",
		Tool:    "origin_unmask",
		Status:  "COMPLETED",
		Command: primaryHost,
		Summary: fmt.Sprintf("Verified %d direct origin IP(s) for %s (primary: %s)", len(hits), primaryHost, h0.ip),
	})
}
