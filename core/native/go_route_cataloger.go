// DEADHAND Native Go HTTP Route & Parameter Schema Cataloger (ABI=1000)
// SPDX-License-Identifier: MIT
package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
)

type RouteCatalogReqGo struct {
	BaseURL       string            `json:"base_url"`
	Candidates    []string          `json:"candidates,omitempty"`
	Extensions    []string          `json:"extensions,omitempty"`
	Recurse       bool              `json:"recurse"`
	ParamMode     string            `json:"param_mode,omitempty"`
	ParamNames    []string          `json:"param_names,omitempty"`
	VHostIPMap    map[string]string `json:"vhost_ip_map,omitempty"`
	ProxyURL      string            `json:"proxy_url,omitempty"`
	CustomHeaders map[string]string `json:"custom_headers,omitempty"`
	InScopeHosts  []string          `json:"in_scope_hosts,omitempty"`
	OutOfScope    []string          `json:"out_of_scope,omitempty"`
	Concurrency   int               `json:"concurrency,omitempty"`
	TimeoutMs     int               `json:"timeout_ms,omitempty"`
}

type RouteCatalogHitGo struct {
	URL           string `json:"url"`
	StatusCode    int    `json:"status_code"`
	ContentLength int    `json:"content_length"`
	ContentType   string `json:"content_type,omitempty"`
	Location      string `json:"location,omitempty"`
	Words         int    `json:"words"`
}

type RouteCatalogReportGo struct {
	ABI               int                 `json:"abi"`
	BaseURL           string              `json:"base_url"`
	Soft200Calibrated bool                `json:"soft200_calibrated"`
	BaselineStatus    int                 `json:"baseline_status"`
	BaselineLen       int                 `json:"baseline_len"`
	BaselineTolerance int                 `json:"baseline_tolerance"`
	Routes            []RouteCatalogHitGo `json:"routes,omitempty"`
	AcceptedParams    []string            `json:"accepted_params,omitempty"`
}

type routeBaselineProfileGo struct {
	soft200        bool
	catchAll       bool
	status         int
	baseCT         string
	baseLen        int
	tol            int
	baseWords      int
	structHash     uint64
	redirectTarget string
	slashCatchAll  bool
}

func normalizeRouteRedirectTargetGo(reqURL string, rawLoc string) string {
	loc := strings.TrimSpace(rawLoc)
	if loc == "" {
		return ""
	}
	baseU, err1 := url.Parse(reqURL)
	refU, err2 := url.Parse(loc)
	if err1 != nil || err2 != nil {
		return strings.ToLower(strings.SplitN(loc, "?", 2)[0])
	}
	resU := baseU.ResolveReference(refU)
	resU.RawQuery = ""
	resU.Fragment = ""
	p := resU.Path
	if p == "" {
		p = "/"
	}
	return strings.ToLower(resU.Scheme + "://" + resU.Host + p)
}

func isTrailingSlashDirRedirectGo(reqURL string, rawLoc string) bool {
	loc := strings.TrimSpace(rawLoc)
	if loc == "" {
		return false
	}
	baseU, err1 := url.Parse(reqURL)
	refU, err2 := url.Parse(loc)
	if err1 != nil || err2 != nil || strings.HasSuffix(baseU.Path, "/") {
		return false
	}
	resU := baseU.ResolveReference(refU)
	return strings.EqualFold(resU.Host, baseU.Host) && resU.Path == baseU.Path+"/"
}

func ctMajorGo(ct string) string {
	semi := strings.SplitN(strings.ToLower(strings.TrimSpace(ct)), ";", 2)[0]
	return strings.TrimSpace(semi)
}

func fetchRouteSampleWithLocGo(
	cli *http.Client,
	method string,
	targetURL string,
	hdrs map[string]string,
	body []byte,
) (int, string, string, []byte, error) {
	var rdr io.Reader
	if len(body) > 0 {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, targetURL, rdr)
	if err != nil {
		return 0, "", "", nil, err
	}
	req.Header.Set("User-Agent", defaultReconChromeUA)
	req.Header.Set("Accept-Encoding", "identity")
	for k, v := range hdrs {
		if k != "" && v != "" && !strings.EqualFold(k, "proxy-authorization") {
			if strings.EqualFold(k, "host") {
				req.Host = strings.TrimSpace(v)
			} else {
				req.Header.Set(k, v)
			}
		}
	}
	resp, dErr := cli.Do(req)
	if dErr != nil {
		return 0, "", "", nil, dErr
	}
	defer resp.Body.Close()
	ct := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Type")))
	loc := strings.TrimSpace(resp.Header.Get("Location"))
	var out []byte
	if resp.StatusCode != 204 && resp.StatusCode != 304 {
		out, _ = io.ReadAll(io.LimitReader(resp.Body, 98304))
	}
	return resp.StatusCode, ct, loc, out, nil
}

func fetchRouteSampleGo(
	cli *http.Client,
	method string,
	targetURL string,
	hdrs map[string]string,
	body []byte,
) (int, string, []byte, error) {
	sc, ct, _, out, err := fetchRouteSampleWithLocGo(cli, method, targetURL, hdrs, body)
	return sc, ct, out, err
}

func calibrateRouteBaselineGo(
	cli *http.Client,
	baseClean string,
	hdrs map[string]string,
) (routeBaselineProfileGo, error) {
	u1 := baseClean + "/deadhand-cal-alpha-918"
	u2 := baseClean + "/deadhand-cal-bravo-742"
	st1, ct1, loc1, b1, err1 := fetchRouteSampleWithLocGo(cli, "GET", u1, hdrs, nil)
	if err1 != nil {
		return routeBaselineProfileGo{}, err1
	}
	st2, _, loc2, b2, err2 := fetchRouteSampleWithLocGo(cli, "GET", u2, hdrs, nil)
	if err2 != nil {
		return routeBaselineProfileGo{}, err2
	}
	prof := routeBaselineProfileGo{status: st1, baseCT: ctMajorGo(ct1)}
	l1, l2 := len(b1), len(b2)
	baseLen := (l1 + l2) / 2
	jit := absIntGo(l1 - l2)
	if st1 == 200 && st2 == 200 {
		tol := 500
		if jit*4 > tol {
			tol = jit * 4
		}
		if int(float64(baseLen)*0.12) > tol {
			tol = int(float64(baseLen) * 0.12)
		}
		w1 := len(strings.Fields(string(b1)))
		w2 := len(strings.Fields(string(b2)))
		prof.soft200 = true
		prof.catchAll = true
		prof.baseLen = baseLen
		prof.tol = tol
		prof.baseWords = (w1 + w2) / 2
		prof.structHash = structuralHashWebBfsGo(b1)
	} else if st1 == st2 {
		switch st1 {
		case 301, 302, 307, 308:
			tol := 96
			if jit*4 > tol {
				tol = jit * 4
			}
			if int(float64(baseLen)*0.12) > tol {
				tol = int(float64(baseLen) * 0.12)
			}
			nLoc1 := normalizeRouteRedirectTargetGo(u1, loc1)
			nLoc2 := normalizeRouteRedirectTargetGo(u2, loc2)
			sl1 := isTrailingSlashDirRedirectGo(u1, loc1)
			sl2 := isTrailingSlashDirRedirectGo(u2, loc2)
			if (nLoc1 != "" && nLoc1 == nLoc2) || (sl1 && sl2) || (nLoc1 == "" && nLoc2 == "" && jit <= tol) {
				prof.catchAll = true
				prof.baseLen = baseLen
				prof.tol = tol
				if !(sl1 && sl2) {
					prof.redirectTarget = nLoc1
				}
				prof.slashCatchAll = sl1 && sl2
			}
		case 204, 401, 403, 405:
			tol := 96
			if jit*4 > tol {
				tol = jit * 4
			}
			if int(float64(baseLen)*0.12) > tol {
				tol = int(float64(baseLen) * 0.12)
			}
			if jit <= tol {
				prof.catchAll = true
				prof.baseLen = baseLen
				prof.tol = tol
				prof.structHash = structuralHashWebBfsGo(b1)
			}
		}
	}
	return prof, nil
}

func isValidRouteHitGo(
	hitURL string,
	sc int,
	ct string,
	loc string,
	body []byte,
	prof routeBaselineProfileGo,
	hasPhpExt bool,
) (bool, int) {
	switch sc {
	case 200, 204, 301, 302, 307, 308, 401, 403, 405:
	default:
		return false, 0
	}
	words := len(strings.Fields(string(body)))
	if sc != 200 {
		if prof.catchAll && sc == prof.status {
			if sc == 301 || sc == 302 || sc == 307 || sc == 308 {
				isDirSlash := isTrailingSlashDirRedirectGo(hitURL, loc)
				if !prof.slashCatchAll && isDirSlash {
					return true, words
				}
				if prof.slashCatchAll && isDirSlash {
					return false, words
				}
				nHitLoc := normalizeRouteRedirectTargetGo(hitURL, loc)
				if prof.redirectTarget != "" && nHitLoc == prof.redirectTarget {
					return false, words
				}
				if prof.redirectTarget == "" && absIntGo(len(body)-prof.baseLen) <= prof.tol {
					return false, words
				}
			} else {
				if absIntGo(len(body)-prof.baseLen) <= prof.tol {
					return false, words
				}
				if prof.structHash != 0 && structuralHashWebBfsGo(body) == prof.structHash && absIntGo(len(body)-prof.baseLen) <= prof.tol*2 {
					return false, words
				}
			}
		}
		return true, words
	}
	sameCT := prof.baseCT == "" || ctMajorGo(ct) == "" || ctMajorGo(ct) == prof.baseCT
	if prof.soft200 && sameCT {
		if absIntGo(len(body)-prof.baseLen) <= prof.tol {
			return false, words
		}
		wordTol := 25
		if int(float64(prof.baseWords)*0.15) > wordTol {
			wordTol = int(float64(prof.baseWords) * 0.15)
		}
		if prof.baseWords > 0 && absIntGo(words-prof.baseWords) <= wordTol {
			return false, words
		}
		if prof.structHash != 0 && structuralHashWebBfsGo(body) == prof.structHash && absIntGo(len(body)-prof.baseLen) <= prof.tol*2 {
			return false, words
		}
	}
	pLow := strings.ToLower(hitURL)
	if idx := strings.IndexByte(pLow, '?'); idx >= 0 {
		pLow = pLow[:idx]
	}
	for _, sfx := range []string{
		"/.htaccess", "/.htpasswd", "/.env", "/.git/head", "/.git/config",
		"/web.config", "/package.json", "/composer.json", "/swagger.json",
		"/openapi.json", "/openapi.yaml", "/v3/api-docs", "/metrics",
		"/actuator/env", "/actuator/prometheus", ".bak", ".sql", ".zip",
		".kdbx", ".yml", ".yaml", ".json", ".lock", ".toml",
	} {
		if strings.HasSuffix(pLow, sfx) && strings.Contains(ct, "text/html") {
			return false, words
		}
	}
	if prof.soft200 && strings.HasSuffix(pLow, "/index.php") && !hasPhpExt {
		return false, words
	}
	return true, words
}

func verifySchemaParamsGo(
	cli *http.Client,
	endpointURL string,
	mode string,
	names []string,
	hdrs map[string]string,
) []string {
	cleanU := strings.SplitN(strings.TrimSpace(endpointURL), "?", 2)[0]
	if cleanU == "" || len(names) == 0 {
		return nil
	}
	isJSON := strings.EqualFold(mode, "JSON")
	reqHdrs := make(map[string]string, len(hdrs)+1)
	for k, v := range hdrs {
		reqHdrs[k] = v
	}
	if isJSON {
		reqHdrs["Content-Type"] = "application/json"
	}

	sendSet := func(keys []string) (int, int, uint64, error) {
		canary := "sp7val"
		if isJSON {
			obj := make(map[string]string, len(keys))
			for _, k := range keys {
				obj[k] = canary
			}
			rawB, _ := json.Marshal(obj)
			sc, _, b, err := fetchRouteSampleGo(cli, "POST", cleanU, reqHdrs, rawB)
			if err != nil {
				return 0, 0, 0, err
			}
			stripped := bytes.ReplaceAll(b, []byte(canary), nil)
			return sc, len(stripped), structuralHashWebBfsGo(stripped), nil
		}
		q := url.Values{}
		for _, k := range keys {
			q.Set(k, canary)
		}
		sc, _, b, err := fetchRouteSampleGo(cli, "GET", cleanU+"?"+q.Encode(), reqHdrs, nil)
		if err != nil {
			return 0, 0, 0, err
		}
		stripped := bytes.ReplaceAll(b, []byte(canary), nil)
		return sc, len(stripped), structuralHashWebBfsGo(stripped), nil
	}

	st1, l1, sh1, e1 := sendSet([]string{"_sp_cal_a"})
	st2, l2, _, e2 := sendSet([]string{"_sp_cal_b"})
	if e1 != nil || e2 != nil || st1 <= 0 || st2 <= 0 {
		return nil
	}
	tol := 96
	if isJSON {
		tol = 64
	}
	baseMean := (l1 + l2) / 2
	if absIntGo(l1-l2)*4 > tol {
		tol = absIntGo(l1-l2) * 4
	}
	if int(float64(baseMean)*0.12) > tol {
		tol = int(float64(baseMean) * 0.12)
	}

	differs := func(sc int, ln int, sh uint64) bool {
		if sc <= 0 || sc == 429 || sc == 502 || sc == 503 {
			return false
		}
		if sc != st1 {
			return true
		}
		if absIntGo(ln-l1) > tol {
			return true
		}
		return sh1 != 0 && sh != 0 && sh != sh1 && absIntGo(ln-l1) > 16
	}

	var accepted []string
	var bisect func(group []string)
	bisect = func(group []string) {
		if len(group) == 0 {
			return
		}
		sc, ln, sh, err := sendSet(group)
		if err != nil || !differs(sc, ln, sh) {
			return
		}
		if len(group) == 1 {
			accepted = append(accepted, group[0])
			return
		}
		mid := len(group) / 2
		bisect(group[:mid])
		bisect(group[mid:])
	}

	const chunkSz = 12
	for i := 0; i < len(names); i += chunkSz {
		end := i + chunkSz
		if end > len(names) {
			end = len(names)
		}
		bisect(names[i:end])
	}
	return accepted
}

func CatalogWebRoutesFromFileGo(path string) (*RouteCatalogReportGo, error) {
	raw, err := readJsonFileOrStdinGo(path)
	if err != nil {
		return nil, err
	}
	return CatalogWebRoutesFromBytesGo(raw)
}

func CatalogWebRoutesFromBytesGo(raw []byte) (*RouteCatalogReportGo, error) {
	var req RouteCatalogReqGo
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, err
	}
	return CatalogWebRoutesGo(&req), nil
}

func CatalogWebRoutesGo(req *RouteCatalogReqGo) *RouteCatalogReportGo {
	if req == nil {
		return &RouteCatalogReportGo{ABI: 1000}
	}
	baseClean := strings.TrimRight(strings.TrimSpace(req.BaseURL), "/")
	if req.ParamMode == "" {
		if qIdx := strings.IndexAny(baseClean, "?#"); qIdx > 0 {
			baseClean = strings.TrimRight(baseClean[:qIdx], "/")
		}
	}
	rep := &RouteCatalogReportGo{ABI: 1000, BaseURL: baseClean}
	if baseClean == "" {
		return rep
	}
	cli, allowLo, hasPx := newReconBatchHttpClientGo(
		req.VHostIPMap, req.ProxyURL, req.InScopeHosts, req.OutOfScope,
		[]string{baseClean}, req.TimeoutMs, 2800,
	)
	if tr, ok := cli.Transport.(*http.Transport); ok {
		defer tr.CloseIdleConnections()
	}
	if isUnsafeTargetReconGo(baseClean, req.InScopeHosts, req.OutOfScope, allowLo, hasPx) {
		return rep
	}
	if len(req.ParamNames) > 0 && req.ParamMode != "" {
		rep.AcceptedParams = verifySchemaParamsGo(cli, baseClean, req.ParamMode, req.ParamNames, req.CustomHeaders)
		return rep
	}
	prof, bErr := calibrateRouteBaselineGo(cli, baseClean, req.CustomHeaders)
	if bErr != nil {
		return rep
	}
	rep.Soft200Calibrated = prof.soft200
	rep.BaselineStatus = prof.status
	rep.BaselineLen = prof.baseLen
	rep.BaselineTolerance = prof.tol

	hasPhp := false
	for _, ex := range req.Extensions {
		if strings.EqualFold(strings.TrimSpace(ex), ".php") {
			hasPhp = true
		}
	}
	seen := make(map[string]bool, len(req.Candidates)*2)
	var queue []string
	for _, rawW := range req.Candidates {
		if len(queue) >= 25000 {
			break
		}
		w := strings.TrimLeft(strings.TrimSpace(rawW), "/")
		if w == "" || seen[w] {
			continue
		}
		seen[w] = true
		queue = append(queue, w)
		if len(req.Extensions) > 0 && !strings.Contains(w, ".") {
			for i, ex := range req.Extensions {
				if i >= 2 || len(queue) >= 25000 {
					break
				}
				we := w + strings.TrimSpace(ex)
				if !seen[we] {
					seen[we] = true
					queue = append(queue, we)
				}
			}
		}
	}

	conc := req.Concurrency
	if conc < 1 || conc > 24 {
		conc = 10
	}
	sem := make(chan struct{}, conc)
	var mu sync.Mutex
	var wg sync.WaitGroup
	var subDirs []string

	runBatch := func(items []string, collectDirs bool) {
		for _, item := range items {
			sem <- struct{}{}
			wg.Add(1)
			go func(rel string) {
				defer wg.Done()
				defer func() { <-sem }()
				fullU := baseClean + "/" + rel
				sc, ct, loc, body, err := fetchRouteSampleWithLocGo(cli, "GET", fullU, req.CustomHeaders, nil)
				if err != nil {
					return
				}
				if ok, words := isValidRouteHitGo(fullU, sc, ct, loc, body, prof, hasPhp); ok {
					mu.Lock()
					rep.Routes = append(rep.Routes, RouteCatalogHitGo{
						URL:           fullU,
						StatusCode:    sc,
						ContentLength: len(body),
						ContentType:   ct,
						Location:      loc,
						Words:         words,
					})
					if collectDirs && !strings.Contains(rel, ".") && len(subDirs) < 2 {
						subDirs = append(subDirs, strings.Trim(rel, "/"))
					}
					mu.Unlock()
				}
			}(item)
		}
		wg.Wait()
	}

	runBatch(queue, req.Recurse)
	if req.Recurse && len(subDirs) > 0 {
		var childItems []string
		for _, sd := range subDirs {
			for _, leaf := range []string{"config", "status", "health", "v1"} {
				childItems = append(childItems, sd+"/"+leaf)
			}
		}
		runBatch(childItems, false)
	}
	return rep
}
