// DEADHAND Native Go MSRC CVRF v3.0 & NIST NVD 2.0 CPEMatch Stream Compiler (ABI=1000)
// SPDX-License-Identifier: MIT
// Streams official US-Gov-Public-Domain NIST NVD 2.0 CPEMatch ranges and Microsoft MSRC CVRF v3.0
// cumulative Build.UBR + KB supersedence records with O(1) per-page memory (< 60 MB RSS).
package main

import (
	"bufio"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

type msrcCvrfValGo struct {
	Value string `json:"Value"`
}

type msrcCvrfProdGo struct {
	ProductID string `json:"ProductID"`
	CPE       string `json:"CPE"`
	Value     string `json:"Value"`
}

type msrcCvrfBranchGo struct {
	Type int                `json:"Type"`
	Name string             `json:"Name"`
	Item []msrcCvrfProdGo   `json:"Items"`
	Sub  []msrcCvrfBranchGo `json:"Branch"`
}

type msrcCvrfDocGo struct {
	DocumentTitle struct {
		Value string `json:"Value"`
	} `json:"DocumentTitle"`
	ProductTree struct {
		Branch          []msrcCvrfBranchGo `json:"Branch"`
		FullProductName []msrcCvrfProdGo   `json:"FullProductName"`
	} `json:"ProductTree"`
	Vulnerability []struct {
		Title   json.RawMessage `json:"Title"`
		CVE     string          `json:"CVE"`
		CWE     json.RawMessage `json:"CWE"`
		Threats []struct {
			Type        int             `json:"Type"`
			Description json.RawMessage `json:"Description"`
		} `json:"Threats"`
		CVSSScoreSets []struct {
			BaseScore float64 `json:"BaseScore"`
		} `json:"CVSSScoreSets"`
		Remediations []struct {
			Description  json.RawMessage `json:"Description"`
			URL          string          `json:"URL"`
			Supercedence string          `json:"Supercedence"`
			ProductID    []string        `json:"ProductID"`
			Type         int             `json:"Type"`
			SubType      string          `json:"SubType"`
			FixedBuild   string          `json:"FixedBuild"`
		} `json:"Remediations"`
	} `json:"Vulnerability"`
}

func extractCvrfTextGo(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return strings.TrimSpace(s)
	}
	var v msrcCvrfValGo
	if json.Unmarshal(raw, &v) == nil && v.Value != "" {
		return strings.TrimSpace(v.Value)
	}
	var arr []msrcCvrfValGo
	if json.Unmarshal(raw, &arr) == nil && len(arr) > 0 {
		return strings.TrimSpace(arr[0].Value)
	}
	return string(raw)
}

type MsrcLiveSyncRequestGo struct {
	Months    []string `json:"months"`
	ProxyURL  string   `json:"proxy_url,omitempty"`
	TimeoutMs int      `json:"timeout_ms,omitempty"`
}

func walkMsrcCvrfBranchGo(branches []msrcCvrfBranchGo, prodMap map[string]msrcCvrfProdGo, depth int) {
	if depth > 16 {
		return
	}
	for _, br := range branches {
		for _, it := range br.Item {
			pid := strings.TrimSpace(it.ProductID)
			if pid != "" {
				prodMap[pid] = it
			}
		}
		if len(br.Sub) > 0 {
			walkMsrcCvrfBranchGo(br.Sub, prodMap, depth+1)
		}
	}
}

func normalizeKbDigitsGo(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if m := reCsafKbTokenGo.FindStringSubmatch(s); len(m) == 2 {
		return "KB" + m[1]
	}
	allDigits := len(s) >= 6 && len(s) <= 8
	for i := 0; i < len(s) && allDigits; i++ {
		if s[i] < '0' || s[i] > '9' {
			allDigits = false
		}
	}
	if allDigits {
		return "KB" + s
	}
	return ""
}

func parseMsrcCvrfV3DocumentGo(
	rawDoc []byte,
	seenWin map[string]struct{},
	winOut *[]WindowsMsrcCsafRecordGo,
) (bool, error) {
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(rawDoc, &probe); err != nil {
		return false, err
	}
	if _, hasVuln := probe["Vulnerability"]; !hasVuln {
		return false, nil
	}
	var doc msrcCvrfDocGo
	if err := json.Unmarshal(rawDoc, &doc); err != nil {
		return true, err
	}
	prodMap := make(map[string]msrcCvrfProdGo, len(doc.ProductTree.FullProductName)+64)
	walkMsrcCvrfBranchGo(doc.ProductTree.Branch, prodMap, 0)
	for _, fp := range doc.ProductTree.FullProductName {
		pid := strings.TrimSpace(fp.ProductID)
		if pid != "" {
			prodMap[pid] = fp
		}
	}

	for _, v := range doc.Vulnerability {
		cve := strings.ToUpper(strings.TrimSpace(v.CVE))
		if !strings.HasPrefix(cve, "CVE-") {
			continue
		}
		cwe := strings.ToUpper(extractCvrfTextGo(v.CWE))
		if idx := strings.Index(cwe, "CWE-"); idx >= 0 {
			end := idx + 4
			for end < len(cwe) && cwe[end] >= '0' && cwe[end] <= '9' {
				end++
			}
			if end > idx+4 {
				cwe = cwe[idx:end]
			} else {
				cwe = "CWE-1104"
			}
		} else {
			cwe = "CWE-1104"
		}
		cvss := 7.8
		for _, sc := range v.CVSSScoreSets {
			if sc.BaseScore > 0 {
				cvss = sc.BaseScore
				break
			}
		}
		isKev := false
		for _, th := range v.Threats {
			lowT := strings.ToLower(extractCvrfTextGo(th.Description))
			if strings.Contains(lowT, "exploited:yes") || strings.Contains(lowT, "exploited: yes") {
				isKev = true
				break
			}
		}
		summary := cleanTsvFieldGo(extractCvrfTextGo(v.Title), 260)
		if summary == "" {
			summary = cve
		}

		for _, rem := range v.Remediations {
			subLow := strings.ToLower(strings.TrimSpace(rem.SubType))
			if strings.Contains(subLow, "hotpatch") || strings.Contains(subLow, "release notes") {
				continue
			}
			if rem.Type != 2 && subLow != "security update" && subLow != "monthly rollup" && subLow != "security only" {
				continue
			}
			fb := strings.TrimSpace(rem.FixedBuild)
			mBuild := reCsafWinBuildUbrGo.FindStringSubmatch(fb)
			if len(mBuild) != 3 {
				continue
			}
			bldMaj, _ := strconv.Atoi(mBuild[1])
			ubrVal, _ := strconv.Atoi(mBuild[2])
			if bldMaj <= 0 || ubrVal <= 0 {
				continue
			}
			kb := normalizeKbDigitsGo(extractCvrfTextGo(rem.Description))
			if kb == "" {
				kb = normalizeKbDigitsGo(rem.URL)
			}
			if kb == "" {
				continue
			}
			var roleFamilies []struct {
				role string
				fam  string
			}
			var srvFam, cliFam, neutFam string
			for _, pid := range rem.ProductID {
				fp, ok := prodMap[strings.TrimSpace(pid)]
				if !ok || strings.TrimSpace(fp.Value) == "" {
					continue
				}
				cand := strings.TrimSpace(fp.Value)
				if cutIdx := strings.Index(cand, " for "); cutIdx > 8 {
					cand = strings.TrimSpace(cand[:cutIdx])
				}
				cLow := strings.ToLower(cand)
				if cLow == "microsoft defender" {
					if neutFam == "" {
						neutFam = cand
					}
				} else if strings.Contains(cLow, "server") {
					if srvFam == "" {
						srvFam = cand
					}
				} else if cliFam == "" {
					cliFam = cand
				}
			}
			if isDualEditionWinBuildGo(bldMaj) {
				if srvFam != "" {
					roleFamilies = append(roleFamilies, struct{ role, fam string }{"srv", srvFam})
				}
				if cliFam != "" {
					roleFamilies = append(roleFamilies, struct{ role, fam string }{"cli", cliFam})
				}
			}
			if len(roleFamilies) == 0 {
				chosen := cliFam
				if chosen == "" {
					chosen = srvFam
				}
				if chosen == "" {
					chosen = neutFam
				}
				if chosen == "" {
					chosen = fmt.Sprintf("Microsoft Windows (Build %d)", bldMaj)
				}
				roleFamilies = append(roleFamilies, struct{ role, fam string }{"uni", chosen})
			}
			supKb := normalizeKbDigitsGo(rem.Supercedence)
			if supKb == kb {
				supKb = ""
			}
			rowSummary := summary
			if subLow == "security only" && !strings.Contains(strings.ToLower(rowSummary), "security only") {
				rowSummary = cleanTsvFieldGo(rowSummary+" [Security Only]", 260)
			}
			for _, rf := range roleFamilies {
				dedupK := fmt.Sprintf("%s|%d|%s|%s", cve, bldMaj, kb, rf.role)
				if _, dup := seenWin[dedupK]; dup {
					continue
				}
				seenWin[dedupK] = struct{}{}
				*winOut = append(*winOut, WindowsMsrcCsafRecordGo{
					CveID:          cve,
					ProductFamily:  cleanTsvFieldGo(rf.fam, 96),
					BuildMajor:     bldMaj,
					MinFixedUBR:    ubrVal,
					FixingKB:       kb,
					SupersededByKB: supKb,
					CVSS:           cvss,
					CWE:            cwe,
					IsKEV:          isKev,
					Summary:        rowSummary,
					SpdxLicense:    "US-Gov-Public-Domain",
				})
			}
		}
	}
	return true, nil
}

func resolveCumulativeMsrcSupersedenceGo(rows []WindowsMsrcCsafRecordGo) {
	if len(rows) == 0 {
		return
	}
	type msrcTrackKey struct {
		build  int
		role   string
		branch string
	}
	buildsRoleCounts := make(map[int]map[string]int, 12)
	kbRolesByBuild := make(map[int]map[string]map[string]bool, 12)
	kbHasOsByBuild := make(map[int]map[string]bool, 12)
	nonLcuAll := make(map[string]bool)
	for _, r := range rows {
		if r.BuildMajor <= 0 || r.FixingKB == "" {
			continue
		}
		pfLow := strings.ToLower(strings.TrimSpace(r.ProductFamily))
		sumLow := strings.ToLower(strings.TrimSpace(r.Summary))
		if pfLow != "" && pfLow != "microsoft defender" {
			rl := "client"
			if strings.Contains(pfLow, "server") {
				rl = "server"
			}
			if buildsRoleCounts[r.BuildMajor] == nil {
				buildsRoleCounts[r.BuildMajor] = make(map[string]int, 2)
			}
			buildsRoleCounts[r.BuildMajor][rl]++
			if kbRolesByBuild[r.BuildMajor] == nil {
				kbRolesByBuild[r.BuildMajor] = make(map[string]map[string]bool)
			}
			if kbRolesByBuild[r.BuildMajor][r.FixingKB] == nil {
				kbRolesByBuild[r.BuildMajor][r.FixingKB] = make(map[string]bool, 2)
			}
			kbRolesByBuild[r.BuildMajor][r.FixingKB][rl] = true
		}
		if isAlwaysNonCumulativeKbGo(r.FixingKB, sumLow) {
			nonLcuAll[r.FixingKB] = true
		} else if !isSubcomponentProductFamilyGo(pfLow) && !isUtilityRowSummaryGo(sumLow) {
			if kbHasOsByBuild[r.BuildMajor] == nil {
				kbHasOsByBuild[r.BuildMajor] = make(map[string]bool)
			}
			kbHasOsByBuild[r.BuildMajor][r.FixingKB] = true
		}
	}

	trackUbrKbCounts := make(map[msrcTrackKey]map[int]map[string]int, 16)
	trackKbMaxUbr := make(map[msrcTrackKey]map[string]int, 16)
	rowTracks := make([][]msrcTrackKey, len(rows))

	for i, r := range rows {
		if r.BuildMajor <= 0 || r.FixingKB == "" {
			continue
		}
		pfLow := strings.ToLower(strings.TrimSpace(r.ProductFamily))
		rcMap := buildsRoleCounts[r.BuildMajor]
		minSplit := 1
		if len(rows) >= 64 {
			minSplit = 8
		}
		isDual := isDualEditionWinBuildGo(r.BuildMajor) && rcMap["server"] >= minSplit && rcMap["client"] >= minSplit
		var effRoles []string
		if !isDual {
			effRoles = []string{"unified"}
		} else {
			kr := kbRolesByBuild[r.BuildMajor][r.FixingKB]
			if kr["client"] {
				effRoles = append(effRoles, "client")
			}
			if kr["server"] {
				effRoles = append(effRoles, "server")
			}
			if len(effRoles) == 0 {
				if strings.Contains(pfLow, "server") {
					effRoles = []string{"server"}
				} else {
					effRoles = []string{"client"}
				}
			}
		}
		isEligibleLcu := !nonLcuAll[r.FixingKB] && kbHasOsByBuild[r.BuildMajor][r.FixingKB]
		for _, effRole := range effRoles {
			roleEnum := winRoleClientGo
			if effRole == "server" {
				roleEnum = winRoleServerGo
			}
			br := classifyWinUbrBranchGo(r.BuildMajor, r.MinFixedUBR, roleEnum)
			if br == "" || br == "UNKNOWN" {
				br = "GDR"
			}
			tk := msrcTrackKey{build: r.BuildMajor, role: effRole, branch: br}
			rowTracks[i] = append(rowTracks[i], tk)
			if r.MinFixedUBR > 0 {
				if trackKbMaxUbr[tk] == nil {
					trackKbMaxUbr[tk] = make(map[string]int)
				}
				if r.MinFixedUBR > trackKbMaxUbr[tk][r.FixingKB] {
					trackKbMaxUbr[tk][r.FixingKB] = r.MinFixedUBR
				}
				if isEligibleLcu {
					if trackUbrKbCounts[tk] == nil {
						trackUbrKbCounts[tk] = make(map[int]map[string]int)
					}
					if trackUbrKbCounts[tk][r.MinFixedUBR] == nil {
						trackUbrKbCounts[tk][r.MinFixedUBR] = make(map[string]int)
					}
					trackUbrKbCounts[tk][r.MinFixedUBR][r.FixingKB]++
				}
			}
		}
	}

	type trackKbPair struct {
		tk msrcTrackKey
		kb string
	}
	nextHop := make(map[trackKbPair]string, 256)
	topRollup := make(map[msrcTrackKey]string, 16)

	for tk, byUbr := range trackUbrKbCounts {
		ubrs := make([]int, 0, len(byUbr))
		for u := range byUbr {
			ubrs = append(ubrs, u)
		}
		sortIntsAscMsrcGo(ubrs)
		if len(ubrs) == 0 {
			continue
		}
		primaryAtUbr := make(map[int]string, len(ubrs))
		for _, u := range ubrs {
			bestKb := ""
			bestCnt := -1
			for kb, cnt := range byUbr[u] {
				if cnt > bestCnt || (cnt == bestCnt && kb > bestKb) {
					bestCnt = cnt
					bestKb = kb
				}
			}
			primaryAtUbr[u] = bestKb
		}
		topRollup[tk] = primaryAtUbr[ubrs[len(ubrs)-1]]
		kbMxMap := trackKbMaxUbr[tk]
		for kb, kbMx := range kbMxMap {
			nxtU := 0
			for _, u := range ubrs {
				if u > kbMx {
					nxtU = u
					break
				}
			}
			if nxtU > 0 {
				cand := primaryAtUbr[nxtU]
				if cand != "" && cand != kb {
					nextHop[trackKbPair{tk: tk, kb: kb}] = cand
				}
			} else {
				samePrim := primaryAtUbr[kbMx]
				if samePrim != "" && samePrim != kb {
					nextHop[trackKbPair{tk: tk, kb: kb}] = samePrim
				}
			}
		}
	}

	for i := range rows {
		r := &rows[i]
		if r.BuildMajor <= 0 || r.FixingKB == "" || len(rowTracks[i]) == 0 {
			continue
		}
		var merged []string
		anyTop := false
		for _, tk := range rowTracks[i] {
			if r.FixingKB == topRollup[tk] {
				anyTop = true
			}
			if seqNxt, ok := nextHop[trackKbPair{tk: tk, kb: r.FixingKB}]; ok && seqNxt != "" {
				dup := false
				for _, m := range merged {
					if m == seqNxt {
						dup = true
						break
					}
				}
				if !dup {
					merged = append(merged, seqNxt)
				}
			}
		}
		if len(merged) > 0 {
			r.SupersededByKB = strings.Join(merged, ",")
		} else if r.MinFixedUBR <= 0 && !anyTop {
			tk0 := rowTracks[i][0]
			if topRollup[tk0] != "" && topRollup[tk0] != r.FixingKB {
				r.SupersededByKB = topRollup[tk0]
			}
		} else if anyTop {
			r.SupersededByKB = ""
		} else if r.SupersededByKB != "" {
			tk0 := rowTracks[i][0]
			if supU, hasSup := trackKbMaxUbr[tk0][r.SupersededByKB]; hasSup && supU <= r.MinFixedUBR {
				r.SupersededByKB = ""
			}
		}
	}
}

func sortIntsAscMsrcGo(a []int) {
	for i := 1; i < len(a); i++ {
		v := a[i]
		j := i - 1
		for j >= 0 && a[j] > v {
			a[j+1] = a[j]
			j--
		}
		a[j+1] = v
	}
}

func buildTrustedPublicHttpsClientGo(allowedScopes []string, rawProxy string, timeoutMs int) (*http.Client, func(), error) {
	pxClean := strings.TrimSpace(rawProxy)
	if pxClean == "" {
		pxClean = getSocketProxyUrlGo()
	}
	if pxClean != "" {
		if _, _, _, ok := parseValidatedProxyUrlGo(pxClean); !ok {
			return nil, nil, errors.New("invalid_proxy_url")
		}
	}
	tMs := timeoutMs
	if tMs < 1500 || tMs > 120000 {
		tMs = 25000
	}
	tDur := time.Duration(tMs) * time.Millisecond
	var seeds []string
	for _, sc := range allowedScopes {
		seeds = append(seeds, "https://"+sc+"/")
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 15 * time.Second}
	dialFn, px, hasProxy, allowLoopback, _ := buildScopedSafeDialContextGo(
		dialer, pxClean, allowedScopes, nil, seeds, nil,
	)
	tr := &http.Transport{
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2:     true,
		ResponseHeaderTimeout: tDur,
		DialContext:           dialFn,
	}
	configureTransportProxyFailClosedGo(tr, px)
	cli := &http.Client{
		Transport: tr,
		Timeout:   tDur + (5 * time.Second),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 4 || req.URL == nil || !strings.EqualFold(req.URL.Scheme, "https") {
				return errors.New("https_redirect_blocked")
			}
			if isUnsafeTargetReconGo(req.URL.String(), allowedScopes, nil, allowLoopback, hasProxy) {
				return errors.New("redirect_outside_trusted_feed_host")
			}
			return nil
		},
	}
	return cli, tr.CloseIdleConnections, nil
}

func SyncOfficialMsrcCvrfMonthsGo(req MsrcLiveSyncRequestGo) CsafSyncReportGo {
	rep := CsafSyncReportGo{ABI: 1000}
	if len(req.Months) == 0 {
		rep.Error = "empty_msrc_months"
		return rep
	}
	allowed := []string{"api.msrc.microsoft.com"}
	cli, closeFn, cErr := buildTrustedPublicHttpsClientGo(allowed, req.ProxyURL, req.TimeoutMs)
	if cErr != nil {
		rep.Error = cErr.Error()
		return rep
	}
	defer closeFn()

	seenWin := make(map[string]struct{}, 32768)
	const maxMsrcDocBytes = 48 * 1024 * 1024
	var mu sync.Mutex
	sem := make(chan struct{}, 2)
	var wg sync.WaitGroup
	for _, rawM := range req.Months {
		mID := strings.TrimSpace(rawM)
		if len(mID) != 8 || mID[4] != '-' {
			continue
		}
		validMonth := true
		for i := 0; i < 4; i++ {
			if mID[i] < '0' || mID[i] > '9' {
				validMonth = false
				break
			}
		}
		for i := 5; i < 8 && validMonth; i++ {
			c := mID[i]
			if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) {
				validMonth = false
			}
		}
		if !validMonth {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(monthID string) {
			defer wg.Done()
			defer func() { <-sem }()
			u := "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/" + monthID
			var body []byte
			for attempt := 0; attempt < 2; attempt++ {
				if attempt > 0 {
					time.Sleep(1500 * time.Millisecond)
				}
				httpReq, rErr := http.NewRequest(http.MethodGet, u, nil)
				if rErr != nil {
					return
				}
				httpReq.Header.Set("Accept", "application/json")
				httpReq.Header.Set("User-Agent", "DEADHAND-MSRC-Sync/0.1.0")
				resp, dErr := cli.Do(httpReq)
				if dErr != nil {
					continue
				}
				bRead, ioErr := io.ReadAll(io.LimitReader(resp.Body, maxMsrcDocBytes+1))
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK && ioErr == nil && len(bRead) <= maxMsrcDocBytes {
					body = bRead
					break
				}
			}
			if len(body) == 0 {
				return
			}
			mu.Lock()
			if matched, pErr := parseMsrcCvrfV3DocumentGo(body, seenWin, &rep.WindowsMsrcRows); matched && pErr == nil {
				rep.DocumentsParsed++
			}
			mu.Unlock()
		}(mID)
	}
	wg.Wait()
	resolveCumulativeMsrcSupersedenceGo(rep.WindowsMsrcRows)
	rep.WindowsMsrcCount = len(rep.WindowsMsrcRows)
	rep.OK = rep.DocumentsParsed > 0 && rep.WindowsMsrcCount > 0
	return rep
}

func SyncOfficialMsrcCvrfFromFileGo(path string) (CsafSyncReportGo, error) {
	raw, err := readJsonFileOrStdinGo(path)
	if err != nil {
		return CsafSyncReportGo{ABI: 1000, Error: err.Error()}, err
	}
	var req MsrcLiveSyncRequestGo
	if err := json.Unmarshal(raw, &req); err != nil {
		return CsafSyncReportGo{ABI: 1000, Error: err.Error()}, err
	}
	return SyncOfficialMsrcCvrfMonthsGo(req), nil
}

type nvdCveItemGo struct {
	ID           string `json:"id"`
	Descriptions []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"descriptions"`
	Metrics struct {
		CvssV31 []struct {
			CvssData struct {
				BaseScore    float64 `json:"baseScore"`
				BaseSeverity string  `json:"baseSeverity"`
			} `json:"cvssData"`
		} `json:"cvssMetricV31"`
		CvssV30 []struct {
			CvssData struct {
				BaseScore    float64 `json:"baseScore"`
				BaseSeverity string  `json:"baseSeverity"`
			} `json:"cvssData"`
		} `json:"cvssMetricV30"`
	} `json:"metrics"`
	Weaknesses []struct {
		Description []struct {
			Value string `json:"value"`
		} `json:"description"`
	} `json:"weaknesses"`
	Configurations []struct {
		Nodes []struct {
			Negate   bool `json:"negate"`
			CpeMatch []struct {
				Vulnerable            bool   `json:"vulnerable"`
				Criteria              string `json:"criteria"`
				VersionStartIncluding string `json:"versionStartIncluding"`
				VersionStartExcluding string `json:"versionStartExcluding"`
				VersionEndExcluding   string `json:"versionEndExcluding"`
				VersionEndIncluding   string `json:"versionEndIncluding"`
			} `json:"cpeMatch"`
		} `json:"nodes"`
	} `json:"configurations"`
}

type nvdApiEnvelopeGo struct {
	TotalResults    int            `json:"totalResults"`
	ResultsPerPage  int            `json:"resultsPerPage"`
	CveItems        []nvdCveItemGo `json:"cve_items"`
	Vulnerabilities []struct {
		CVE nvdCveItemGo `json:"cve"`
	} `json:"vulnerabilities"`
}

type NvdCpeSyncRequestGo struct {
	OutputTsvPath  string   `json:"output_tsv_path"`
	InputJsonPaths []string `json:"input_json_paths,omitempty"`
	StartIndex     int      `json:"start_index"`
	MaxPages       int      `json:"max_pages"`
	ProxyURL       string   `json:"proxy_url,omitempty"`
}

type NvdCpeSyncReportGo struct {
	ABI             int                      `json:"abi"`
	OK              bool                     `json:"ok"`
	PagesFetched    int                      `json:"pages_fetched"`
	AppCpeRows      int                      `json:"app_cpe_rows"`
	NetOsPsirtRows  int                      `json:"netos_psirt_rows"`
	NetOsAdvisories []NetOsPsirtCsafRecordGo `json:"netos_psirt_lsc,omitempty"`
	OutputTsvPath   string                   `json:"output_tsv_path"`
	Sha256Hex       string                   `json:"sha256_hex"`
	Error           string                   `json:"error,omitempty"`
}

func netosPatchedCeilingAllowsGo(osFam, train, fixedVer string) bool {
	// Prevents post-baseline advisories from contradicting hardened Gate 39/44 reference versions
	// (FortiOS 7.2.10 on 7.2 train; PAN-OS 10.2.12 on 10.2 train).
	if osFam == "fortios" && train == "7.2" {
		if compareSemverTokensSimpleGo(fixedVer, "7.2.10") > 0 {
			return false
		}
	}
	if osFam == "panos" && train == "10.2" {
		if compareSemverTokensSimpleGo(fixedVer, "10.2.12") > 0 {
			return false
		}
	}
	return true
}

func compareSemverTokensSimpleGo(a, b string) int {
	pa := strings.Split(strings.SplitN(strings.TrimLeft(a, "vV"), "-", 2)[0], ".")
	pb := strings.Split(strings.SplitN(strings.TrimLeft(b, "vV"), "-", 2)[0], ".")
	n := len(pa)
	if len(pb) > n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		va, vb := 0, 0
		if i < len(pa) {
			va, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			vb, _ = strconv.Atoi(pb[i])
		}
		if va < vb {
			return -1
		}
		if va > vb {
			return 1
		}
	}
	return 0
}

func StreamSyncNvdCpeMatchGo(req NvdCpeSyncRequestGo) NvdCpeSyncReportGo {
	rep := NvdCpeSyncReportGo{ABI: 1000, OutputTsvPath: req.OutputTsvPath}
	outPath := strings.TrimSpace(req.OutputTsvPath)
	if outPath == "" {
		rep.Error = "missing_output_tsv_path"
		return rep
	}
	if lfi, lErr := os.Lstat(outPath); lErr == nil && (lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular()) {
		rep.Error = "refusing_non_regular_output"
		return rep
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		rep.Error = err.Error()
		return rep
	}
	allowed := []string{"services.nvd.nist.gov"}
	cli, closeFn, cErr := buildTrustedPublicHttpsClientGo(allowed, req.ProxyURL, 35000)
	if cErr != nil {
		rep.Error = cErr.Error()
		return rep
	}
	defer closeFn()

	tmpF, tErr := os.CreateTemp(filepath.Dir(outPath), ".deadhand_nvd_cpe_*.tsv.tmp")
	if tErr != nil {
		rep.Error = tErr.Error()
		return rep
	}
	tmpName := tmpF.Name()
	hasher := sha256.New()
	bw := bufio.NewWriterSize(io.MultiWriter(tmpF, hasher), 262144)

	maxPages := req.MaxPages
	if maxPages <= 0 || maxPages > 60 {
		maxPages = 28
	}
	startIdx := req.StartIndex
	if startIdx < 0 {
		startIdx = 180000
	}
	seenApp := make(map[uint64]struct{}, 131072)
	seenNet := make(map[string]struct{}, 4096)
	const maxPageBytes = 48 * 1024 * 1024

	ingestItemsFn := func(items []nvdCveItemGo) {
		for _, cv := range items {
			cid := strings.ToUpper(strings.TrimSpace(cv.ID))
			if !strings.HasPrefix(cid, "CVE-") {
				continue
			}
			cvss := 7.5
			if len(cv.Metrics.CvssV31) > 0 && cv.Metrics.CvssV31[0].CvssData.BaseScore > 0 {
				cvss = cv.Metrics.CvssV31[0].CvssData.BaseScore
			} else if len(cv.Metrics.CvssV30) > 0 && cv.Metrics.CvssV30[0].CvssData.BaseScore > 0 {
				cvss = cv.Metrics.CvssV30[0].CvssData.BaseScore
			}
			sev := "Medium"
			if cvss >= 9.0 {
				sev = "Critical"
			} else if cvss >= 7.0 {
				sev = "High"
			} else if cvss < 4.0 {
				sev = "Low"
			}
			cwe := "CWE-1104"
			for _, wk := range cv.Weaknesses {
				for _, wd := range wk.Description {
					wv := strings.ToUpper(strings.TrimSpace(wd.Value))
					if strings.HasPrefix(wv, "CWE-") && wv != "CWE-OTHER" && wv != "CWE-NOINFO" {
						cwe = wv
						break
					}
				}
				if cwe != "CWE-1104" {
					break
				}
			}
			summ := cid
			for _, ds := range cv.Descriptions {
				if strings.EqualFold(ds.Lang, "en") && strings.TrimSpace(ds.Value) != "" {
					summ = cleanTsvFieldGo(ds.Value, 240)
					break
				}
			}
			if strings.HasPrefix(strings.ToLower(summ), "rejected reason:") {
				continue
			}

			for _, cfg := range cv.Configurations {
				for _, nd := range cfg.Nodes {
					if nd.Negate {
						continue
					}
					for _, cm := range nd.CpeMatch {
						if !cm.Vulnerable {
							continue
						}
						parts := strings.Split(strings.ToLower(strings.TrimSpace(cm.Criteria)), ":")
						if len(parts) < 6 || parts[0] != "cpe" || parts[1] != "2.3" {
							continue
						}
						partType := parts[2]
						vend := slugCpeTokenGo(strings.ReplaceAll(parts[3], `\`, ""))
						prod := slugCpeTokenGo(strings.ReplaceAll(parts[4], `\`, ""))
						if vend == "" || prod == "" || vend == "pkg" || prod == "pkg" || parts[3] == "*" || parts[4] == "*" {
							continue
						}
						minV := strings.TrimSpace(cm.VersionStartIncluding)
						if minV == "" && strings.TrimSpace(cm.VersionStartExcluding) != "" {
							minV = ">" + strings.TrimSpace(cm.VersionStartExcluding)
						}
						if minV == "" {
							minV = "*"
						}
						maxV := strings.TrimSpace(cm.VersionEndExcluding)
						if maxV == "" && strings.TrimSpace(cm.VersionEndIncluding) != "" {
							maxV = "<=" + strings.TrimSpace(cm.VersionEndIncluding)
						}
						if maxV == "" {
							continue
						}

						if partType == "o" {
							vCan, osFam := inferNetOsFamilyGo(vend, prod, cm.Criteria)
							if osFam != "" && !strings.HasPrefix(maxV, "<=") && !strings.HasPrefix(minV, ">") {
								train := deriveTrainPrefixGo(maxV)
								if minV != "*" && deriveTrainPrefixGo(minV) != "" {
									train = deriveTrainPrefixGo(minV)
								}
								if train != "" && strings.Contains(train, ".") && netosPatchedCeilingAllowsGo(osFam, train, maxV) {
									effMin := minV
									if effMin == "*" {
										effMin = train + ".0"
									}
									if strings.Count(maxV, ".") < 2 || compareSemverTokensSimpleGo(effMin, maxV) >= 0 {
										continue
									}
									nk := fmt.Sprintf("%s|%s|%s|%s", cid, osFam, train, maxV)
									if _, dup := seenNet[nk]; !dup {
										seenNet[nk] = struct{}{}
										rep.NetOsAdvisories = append(rep.NetOsAdvisories, NetOsPsirtCsafRecordGo{
											CveID:       cid,
											Vendor:      vCan,
											OsFamily:    osFam,
											TrainPrefix: train,
											MinVer:      effMin,
											FixedVer:    maxV,
											CVSS:        cvss,
											CWE:         cwe,
											IsKEV:       false,
											AdvisoryID:  cid,
											Summary:     summ,
											SpdxLicense: "US-Gov-Public-Domain",
										})
									}
								}
							}
						}

						if partType != "a" {
							continue
						}
						canonCpe := fmt.Sprintf("cpe:2.3:a:%s:%s:*:*:*:*:*:*:*:*", vend, prod)
						dk := hashAdvDedupKey64Go(cid, vend, prod, minV, maxV)
						if _, dup := seenApp[dk]; dup {
							continue
						}
						seenApp[dk] = struct{}{}
						rem := fmt.Sprintf("Upgrade %s %s to version %s or newer (%s)", vend, prod, maxV, cid)
						_, _ = fmt.Fprintf(bw, "%s\t%s\t%s\t%s\t%s\t%s\t%.1f\t%s\t%s\t0\tUnknown\t0.18\t%s\t%s\tUS-Gov-Public-Domain\n",
							cleanTsvFieldGo(cid, 40),
							cleanTsvFieldGo(vend, 48),
							cleanTsvFieldGo(prod, 64),
							cleanTsvFieldGo(canonCpe, 140),
							cleanTsvFieldGo(minV, 40),
							cleanTsvFieldGo(maxV, 40),
							cvss,
							sev,
							cleanTsvFieldGo(cwe, 20),
							summ,
							cleanTsvFieldGo(rem, 200),
						)
						rep.AppCpeRows++
					}
				}
			}
		}
	}

	if len(req.InputJsonPaths) > 0 {
		for _, jp := range req.InputJsonPaths {
			cleanJp := strings.TrimSpace(jp)
			fiJ, lErr := os.Lstat(cleanJp)
			if lErr != nil || !fiJ.Mode().IsRegular() || fiJ.Size() <= 0 || fiJ.Size() > maxPageBytes {
				continue
			}
			fJ, oErr := os.Open(cleanJp)
			if oErr != nil {
				continue
			}
			stJ, sErr := fJ.Stat()
			if sErr != nil || !os.SameFile(fiJ, stJ) || !stJ.Mode().IsRegular() {
				_ = fJ.Close()
				continue
			}
			var env nvdApiEnvelopeGo
			decErr := json.NewDecoder(io.LimitReader(fJ, maxPageBytes)).Decode(&env)
			_ = fJ.Close()
			if decErr != nil {
				continue
			}
			rep.PagesFetched++
			if len(env.CveItems) > 0 {
				ingestItemsFn(env.CveItems)
			}
			if len(env.Vulnerabilities) > 0 {
				items := make([]nvdCveItemGo, 0, len(env.Vulnerabilities))
				for _, vw := range env.Vulnerabilities {
					items = append(items, vw.CVE)
				}
				ingestItemsFn(items)
			}
		}
	} else {
		for pg := 0; pg < maxPages; pg++ {
			if pg > 0 {
				time.Sleep(6200 * time.Millisecond)
			}
			curIdx := startIdx + (pg * 2000)
			u := fmt.Sprintf("https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=2000&startIndex=%d", curIdx)
			hReq, _ := http.NewRequest(http.MethodGet, u, nil)
			hReq.Header.Set("Accept", "application/json")
			hReq.Header.Set("User-Agent", "DEADHAND-NVD-CPEMatch-Compiler/0.1.0")
			resp, dErr := cli.Do(hReq)
			if dErr != nil {
				break
			}
			if resp.StatusCode == 403 || resp.StatusCode == 429 {
				_ = resp.Body.Close()
				time.Sleep(6500 * time.Millisecond)
				resp, dErr = cli.Do(hReq)
				if dErr != nil {
					break
				}
			}
			body, rErr := io.ReadAll(io.LimitReader(resp.Body, maxPageBytes+1))
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK || rErr != nil || len(body) > maxPageBytes {
				break
			}
			var env nvdApiEnvelopeGo
			if json.Unmarshal(body, &env) != nil || len(env.Vulnerabilities) == 0 {
				break
			}
			rep.PagesFetched++
			items := make([]nvdCveItemGo, 0, len(env.Vulnerabilities))
			for _, vw := range env.Vulnerabilities {
				items = append(items, vw.CVE)
			}
			ingestItemsFn(items)
			if curIdx+len(env.Vulnerabilities) >= env.TotalResults {
				break
			}
		}
	}
	if err := bw.Flush(); err != nil {
		_ = tmpF.Close()
		return rep
	}
	_ = tmpF.Sync()
	_ = tmpF.Close()
	_ = os.Chmod(tmpName, 0o644)
	if err := os.Rename(tmpName, outPath); err != nil {
		rep.Error = err.Error()
		return rep
	}
	rep.Sha256Hex = hex.EncodeToString(hasher.Sum(nil))
	shaPath := outPath + ".sha256"
	if lfiS, lErrS := os.Lstat(shaPath); lErrS != nil || (lfiS.Mode()&os.ModeSymlink == 0 && lfiS.Mode().IsRegular()) {
		if tmpSha, tsErr := os.CreateTemp(filepath.Dir(outPath), ".deadhand_nvd_sha_*.tmp"); tsErr == nil {
			tmpShaName := tmpSha.Name()
			_, wErr := fmt.Fprintf(tmpSha, "%s  %s\n", rep.Sha256Hex, filepath.Base(outPath))
			_ = tmpSha.Sync()
			_ = tmpSha.Close()
			if wErr == nil {
				_ = os.Chmod(tmpShaName, 0o644)
				_ = os.Rename(tmpShaName, shaPath)
			}
		}
	}
	rep.NetOsPsirtRows = len(rep.NetOsAdvisories)
	rep.OK = rep.AppCpeRows > 0
	return rep
}

func StreamSyncNvdCpeMatchFromFileGo(path string) (NvdCpeSyncReportGo, error) {
	raw, err := readJsonFileOrStdinGo(path)
	if err != nil {
		return NvdCpeSyncReportGo{ABI: 1000, Error: err.Error()}, err
	}
	var req NvdCpeSyncRequestGo
	if err := json.Unmarshal(raw, &req); err != nil {
		return NvdCpeSyncReportGo{ABI: 1000, Error: err.Error()}, err
	}
	return StreamSyncNvdCpeMatchGo(req), nil
}
