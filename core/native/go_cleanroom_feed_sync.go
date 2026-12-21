// DEADHAND Native Go Clean-Room Vulnerability Stream Indexer (`--sync-feeds`)
// SPDX-License-Identifier: MIT
// Streams 100% legal OpenSSF/Google OSV (CC-BY-4.0) + CISA KEV (17 U.S.C. 105 Public Domain)
// advisories on disk with O(1) per-entry memory (< 50 MB RSS) into TSV for SQLite B-Tree load.
package main

import (
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/flate"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	maxZipDownloadBytes = 2048 << 20 // 2 GiB max OSV archive stream on disk (supports Chainguard/Wolfi)
	maxEntryJsonBytes   = 2 << 20    // 2 MiB max decompressed OSV JSON entry
)

type osvEvent struct {
	Introduced   string `json:"introduced"`
	Fixed        string `json:"fixed"`
	LastAffected string `json:"last_affected"`
}

func bumpLastAffectedSemverGo(raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" || isGitCommitShaVerGo(v) {
		return ""
	}
	base := v
	if idx := strings.IndexAny(base, "-+"); idx > 0 {
		base = base[:idx]
	}
	segs := strings.Split(base, ".")
	for i := len(segs) - 1; i >= 0; i-- {
		if n, err := strconv.Atoi(segs[i]); err == nil && n >= 0 {
			segs[i] = strconv.Itoa(n + 1)
			return strings.Join(segs, ".")
		}
	}
	return ""
}

type osvRange struct {
	Type   string     `json:"type"`
	Events []osvEvent `json:"events"`
}

type osvSeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type osvPackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
}

type osvAffected struct {
	Package          osvPackage     `json:"package"`
	Ranges           []osvRange     `json:"ranges"`
	Versions         []string       `json:"versions"`
	Severity         []osvSeverity  `json:"severity"`
	DatabaseSpecific map[string]any `json:"database_specific"`
}

type osvEntry struct {
	ID               string         `json:"id"`
	Withdrawn        string         `json:"withdrawn"`
	Aliases          []string       `json:"aliases"`
	Upstream         []string       `json:"upstream"`
	Summary          string         `json:"summary"`
	Details          string         `json:"details"`
	Severity         []osvSeverity  `json:"severity"`
	Affected         []osvAffected  `json:"affected"`
	DatabaseSpecific map[string]any `json:"database_specific"`
}

type SyncFeedsReport struct {
	ABI          int            `json:"abi"`
	TotalSynced  int            `json:"total_synced"`
	Ecosystems   map[string]int `json:"ecosystems"`
	OutputPath   string         `json:"output_path"`
	Sha256Hex    string         `json:"sha256_hex"`
	ManifestPath string         `json:"manifest_path"`
}

func cleanTsvFieldGo(s string, maxLen int) string {
	r := strings.NewReplacer("\t", " ", "\r", " ", "\n", " ")
	out := strings.TrimSpace(r.Replace(s))
	if len(out) <= maxLen {
		return out
	}
	cut := out[:maxLen]
	for len(cut) > 0 && !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return strings.TrimSpace(cut)
}

func slugCpeTokenGo(s string) string {
	var b strings.Builder
	prevU := false
	low := strings.ToLower(strings.TrimSpace(s))
	for i := 0; i < len(low); i++ {
		c := low[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-'
		if ok {
			b.WriteByte(c)
			prevU = false
		} else if !prevU {
			b.WriteByte('_')
			prevU = true
		}
	}
	res := strings.Trim(b.String(), "_")
	if res == "" {
		return "pkg"
	}
	if len(res) > 48 {
		return res[:48]
	}
	return res
}

func mapOsvSeverityGo(dbSpec map[string]any) (string, float64, string) {
	sev := "High"
	cvss := 7.5
	cwe := "CWE-1104"
	if dbSpec != nil {
		if sv, ok := dbSpec["severity"].(string); ok {
			switch strings.ToUpper(strings.TrimSpace(sv)) {
			case "CRITICAL":
				sev, cvss = "Critical", 9.4
			case "HIGH":
				sev, cvss = "High", 8.1
			case "MODERATE", "MEDIUM":
				sev, cvss = "Medium", 5.9
			case "LOW":
				sev, cvss = "Low", 3.7
			}
		}
		if arr, ok := dbSpec["cwe_ids"].([]any); ok && len(arr) > 0 {
			if cs, ok2 := arr[0].(string); ok2 && strings.HasPrefix(strings.ToUpper(cs), "CWE-") {
				cwe = strings.ToUpper(cs)
			}
		}
	}
	return sev, cvss, cwe
}

func isAllowedOsvFeedHostGo(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "osv-vulnerabilities.storage.googleapis.com" ||
		h == "storage.googleapis.com" ||
		h == "security-metadata.canonical.com" {
		return true
	}
	return strings.HasSuffix(h, ".googleusercontent.com") && len(h) > len(".googleusercontent.com")
}

func ubuntuEcoToCanonicalOvalGo(eco string) (string, string) {
	switch strings.TrimSpace(eco) {
	case "Ubuntu:24.04:LTS", "Ubuntu:24.04":
		return "noble", "https://security-metadata.canonical.com/oval/com.ubuntu.noble.cve.oval.xml.bz2"
	case "Ubuntu:22.04:LTS", "Ubuntu:22.04":
		return "jammy", "https://security-metadata.canonical.com/oval/com.ubuntu.jammy.cve.oval.xml.bz2"
	case "Ubuntu:20.04:LTS", "Ubuntu:20.04":
		return "focal", "https://security-metadata.canonical.com/oval/com.ubuntu.focal.cve.oval.xml.bz2"
	}
	return "", ""
}

func parseCanonicalOvalCriterionGo(comment string, codename string) (string, string, bool) {
	needle := " source package in " + codename + ", is affected and has been fixed (note: '"
	idx := strings.Index(comment, needle)
	if idx <= 0 {
		return "", "", false
	}
	srcPkg := strings.TrimSpace(comment[:idx])
	if srcPkg == "" || strings.ContainsAny(srcPkg, " \t/") {
		return "", "", false
	}
	rest := comment[idx+len(needle):]
	qEnd := strings.IndexByte(rest, '\'')
	if qEnd <= 0 {
		return "", "", false
	}
	fixVer := strings.TrimSpace(rest[:qEnd])
	if fixVer == "" || strings.Contains(strings.ToLower(fixVer), "~esm") {
		return "", "", false
	}
	return srcPkg, fixVer, true
}

func streamCanonicalUbuntuOvalGo(
	eco string,
	codename string,
	ovalURL string,
	bw *bufio.Writer,
	seenKeys map[uint64]struct{},
	maxRows int,
) int {
	allowedFeedScopes := []string{"security-metadata.canonical.com"}
	rawPx := getSocketProxyUrlGo()
	if rawPx != "" {
		if _, _, _, ok := parseValidatedProxyUrlGo(rawPx); !ok {
			return 0
		}
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 15 * time.Second}
	dialFn, px, hasProxy, allowLoopback, _ := buildScopedSafeDialContextGo(
		dialer, rawPx, allowedFeedScopes, nil, []string{ovalURL}, nil,
	)
	if isUnsafeTargetReconGo(ovalURL, allowedFeedScopes, nil, allowLoopback, hasProxy) {
		return 0
	}
	tr := &http.Transport{ForceAttemptHTTP2: true, DialContext: dialFn}
	configureTransportProxyFailClosedGo(tr, px)
	defer tr.CloseIdleConnections()
	cli := &http.Client{
		Transport: tr,
		Timeout:   240 * time.Second,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) >= 4 || r.URL == nil || !strings.EqualFold(r.URL.Scheme, "https") {
				return errors.New("oval_https_redirect_blocked")
			}
			if isUnsafeTargetReconGo(r.URL.String(), allowedFeedScopes, nil, allowLoopback, hasProxy) {
				return errors.New("oval_redirect_outside_canonical_host")
			}
			return nil
		},
	}
	resp, err := cli.Get(ovalURL)
	if err != nil {
		return 0
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return 0
	}
	bzReader := bzip2.NewReader(io.LimitReader(resp.Body, 64<<20))
	dec := xml.NewDecoder(io.LimitReader(bzReader, 512<<20))
	added := 0

	inDef := false
	curTag := ""
	var cveID, titleStr, sevStr string
	cvssScore := 0.0
	type pkgFix struct{ pkg, ver string }
	var fixes []pkgFix

	flushDef := func() {
		if cveID == "" || len(fixes) == 0 {
			return
		}
		sc := cvssScore
		sv := sevStr
		if sc <= 0 {
			switch strings.ToLower(strings.TrimSpace(sv)) {
			case "critical":
				sc, sv = 9.4, "Critical"
			case "high":
				sc, sv = 8.1, "High"
			case "low", "negligible":
				sc, sv = 3.7, "Low"
			default:
				sc, sv = 5.9, "Medium"
			}
		} else {
			if sc >= 9.0 {
				sv = "Critical"
			} else if sc >= 7.0 {
				sv = "High"
			} else if sc >= 4.0 {
				sv = "Medium"
			} else {
				sv = "Low"
			}
		}
		vSlug := slugCpeTokenGo(eco)
		summ := titleStr
		if summ == "" {
			summ = fmt.Sprintf("%s security update (%s)", eco, cveID)
		}
		for _, pf := range fixes {
			if added >= maxRows {
				break
			}
			compK := hashAdvDedupKey64Go(cveID, eco, pf.pkg, "*", pf.ver)
			if _, dup := seenKeys[compK]; dup {
				continue
			}
			seenKeys[compK] = struct{}{}
			cpe := fmt.Sprintf("cpe:2.3:a:%s:%s:*:*:*:*:*:*:*:*", vSlug, slugCpeTokenGo(pf.pkg))
			rem := fmt.Sprintf("Upgrade %s (%s) to patched version >= %s", pf.pkg, eco, pf.ver)
			_, _ = fmt.Fprintf(
				bw,
				"%s\t%s\t%s\t%s\t*\t%s\t%.1f\t%s\tCWE-1104\t0\tUnknown\t0.0\t%s\t%s\tCC-BY-4.0\n",
				cleanTsvFieldGo(cveID, 40),
				cleanTsvFieldGo(eco, 40),
				cleanTsvFieldGo(pf.pkg, 80),
				cleanTsvFieldGo(cpe, 140),
				cleanTsvFieldGo(pf.ver, 40),
				sc,
				sv,
				cleanTsvFieldGo(summ, 240),
				cleanTsvFieldGo(rem, 200),
			)
			added++
		}
	}

	for added < maxRows {
		tok, tErr := dec.Token()
		if tErr != nil {
			break
		}
		switch el := tok.(type) {
		case xml.StartElement:
			curTag = el.Name.Local
			if curTag == "definition" {
				cls := ""
				for _, at := range el.Attr {
					if at.Name.Local == "class" {
						cls = at.Value
					}
				}
				inDef = (cls == "vulnerability" || cls == "patch")
				cveID, titleStr, sevStr = "", "", ""
				cvssScore = 0.0
				fixes = fixes[:0]
			} else if inDef && curTag == "reference" {
				src, ref := "", ""
				for _, at := range el.Attr {
					if at.Name.Local == "source" {
						src = at.Value
					} else if at.Name.Local == "ref_id" {
						ref = at.Value
					}
				}
				if src == "CVE" && cveID == "" {
					cveID = extractCanonicalCveTokenGo(ref)
				}
			} else if inDef && curTag == "cve" {
				for _, at := range el.Attr {
					if at.Name.Local == "cvss_score" {
						if f, fErr := strconv.ParseFloat(strings.TrimSpace(at.Value), 64); fErr == nil && f > cvssScore {
							cvssScore = f
						}
					} else if at.Name.Local == "cvss_vector" && cvssScore <= 0 {
						if sc, _, ok := scoreCvss31VectorGo(at.Value); ok && sc > cvssScore {
							cvssScore = sc
						}
					}
				}
			} else if inDef && curTag == "criterion" {
				for _, at := range el.Attr {
					if at.Name.Local == "comment" {
						if sp, fv, ok := parseCanonicalOvalCriterionGo(at.Value, codename); ok {
							fixes = append(fixes, pkgFix{pkg: sp, ver: fv})
						}
					}
				}
			}
		case xml.CharData:
			if inDef && curTag == "title" && titleStr == "" {
				titleStr = strings.TrimSpace(string(el))
			} else if inDef && curTag == "severity" && sevStr == "" {
				sevStr = strings.TrimSpace(string(el))
			}
		case xml.EndElement:
			if el.Name.Local == "definition" && inDef {
				flushDef()
				inDef = false
			}
			curTag = ""
		}
	}
	return added
}

func downloadTempZipFileGo(urlStr string, tempDir string) (*os.File, int64, error) {
	uClean := strings.TrimSpace(urlStr)
	if !strings.HasPrefix(strings.ToLower(uClean), "https://") {
		return nil, 0, fmt.Errorf("HTTPS scheme required for feed sync")
	}
	allowedFeedScopes := []string{
		"osv-vulnerabilities.storage.googleapis.com",
		"storage.googleapis.com",
		"*.googleusercontent.com",
	}
	rawPx := getSocketProxyUrlGo()
	if rawPx != "" {
		if _, _, _, ok := parseValidatedProxyUrlGo(rawPx); !ok {
			return nil, 0, fmt.Errorf("invalid proxy URL for feed sync")
		}
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 15 * time.Second}
	dialFn, px, hasProxy, allowLoopback, _ := buildScopedSafeDialContextGo(
		dialer, rawPx, allowedFeedScopes, nil, []string{uClean}, nil,
	)
	if isUnsafeTargetReconGo(uClean, allowedFeedScopes, nil, allowLoopback, hasProxy) {
		return nil, 0, fmt.Errorf("feed URL blocked by SSRF guard")
	}
	tr := &http.Transport{
		ForceAttemptHTTP2:     true,
		ResponseHeaderTimeout: 30 * time.Second,
		DialContext:           dialFn,
	}
	configureTransportProxyFailClosedGo(tr, px)
	defer tr.CloseIdleConnections()
	cli := &http.Client{
		Transport: tr,
		Timeout:   900 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("too many feed redirects")
			}
			if req.URL == nil || !strings.EqualFold(req.URL.Scheme, "https") {
				return fmt.Errorf("HTTPS downgrade blocked during feed redirect")
			}
			if !isAllowedOsvFeedHostGo(req.URL.Hostname()) {
				return fmt.Errorf("redirect host outside trusted OSV storage")
			}
			if isUnsafeTargetReconGo(req.URL.String(), allowedFeedScopes, nil, false, hasProxy) {
				return fmt.Errorf("redirect blocked by SSRF guard")
			}
			return nil
		},
	}
	resp, err := cli.Get(uClean)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, 0, fmt.Errorf("status %d", resp.StatusCode)
	}
	tmpF, err := os.CreateTemp(tempDir, ".deadhand_osv_*.zip")
	if err != nil {
		return nil, 0, err
	}
	_ = tmpF.Chmod(0o600)
	written, cerr := io.Copy(tmpF, io.LimitReader(resp.Body, maxZipDownloadBytes+1))
	if cerr != nil {
		name := tmpF.Name()
		_ = tmpF.Close()
		_ = os.Remove(name)
		return nil, 0, cerr
	}
	if written > maxZipDownloadBytes {
		name := tmpF.Name()
		_ = tmpF.Close()
		_ = os.Remove(name)
		return nil, 0, fmt.Errorf("archive exceeds %d bytes cap", maxZipDownloadBytes)
	}
	return tmpF, written, nil
}

func extractCanonicalCveTokenGo(raw string) string {
	up := strings.ToUpper(strings.TrimSpace(raw))
	idx := strings.Index(up, "CVE-")
	if idx < 0 || idx+13 > len(up) {
		return ""
	}
	sub := up[idx:]
	for i := 4; i < 8; i++ {
		if sub[i] < '0' || sub[i] > '9' {
			return ""
		}
	}
	if sub[8] != '-' {
		return ""
	}
	end := 9
	for end < len(sub) && sub[end] >= '0' && sub[end] <= '9' {
		end++
	}
	if end-9 < 4 {
		return ""
	}
	return sub[:end]
}

func scoreCvss31VectorGo(vec string) (float64, string, bool) {
	v := strings.ToUpper(strings.TrimSpace(vec))
	if !strings.HasPrefix(v, "CVSS:3.") {
		return 0, "", false
	}
	av, ac, pr, ui, sc := 0.85, 0.77, 0.85, 0.85, "U"
	cImp, iImp, aImp := 0.0, 0.0, 0.0
	prRaw := "N"
	for _, part := range strings.Split(v, "/")[1:] {
		kv := strings.SplitN(part, ":", 2)
		if len(kv) != 2 {
			continue
		}
		switch kv[0] {
		case "AV":
			switch kv[1] {
			case "N":
				av = 0.85
			case "A":
				av = 0.62
			case "L":
				av = 0.55
			case "P":
				av = 0.20
			}
		case "AC":
			if kv[1] == "H" {
				ac = 0.44
			}
		case "PR":
			prRaw = kv[1]
		case "UI":
			if kv[1] == "R" {
				ui = 0.62
			}
		case "S":
			if kv[1] == "C" {
				sc = "C"
			}
		case "C":
			if kv[1] == "H" {
				cImp = 0.56
			} else if kv[1] == "L" {
				cImp = 0.22
			}
		case "I":
			if kv[1] == "H" {
				iImp = 0.56
			} else if kv[1] == "L" {
				iImp = 0.22
			}
		case "A":
			if kv[1] == "H" {
				aImp = 0.56
			} else if kv[1] == "L" {
				aImp = 0.22
			}
		}
	}
	switch prRaw {
	case "L":
		if sc == "C" {
			pr = 0.68
		} else {
			pr = 0.62
		}
	case "H":
		if sc == "C" {
			pr = 0.50
		} else {
			pr = 0.27
		}
	}
	iss := 1.0 - (1.0-cImp)*(1.0-iImp)*(1.0-aImp)
	if iss <= 0.0 {
		return 0.0, "Low", true
	}
	var impact float64
	if sc == "C" {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15.0)
	} else {
		impact = 6.42 * iss
	}
	expl := 8.22 * av * ac * pr * ui
	raw := impact + expl
	if sc == "C" {
		raw = 1.08 * raw
	}
	if raw > 10.0 {
		raw = 10.0
	}
	score := math.Ceil(math.Round(raw*100000.0)/10000.0) / 10.0
	sev := "Low"
	if score >= 9.0 {
		sev = "Critical"
	} else if score >= 7.0 {
		sev = "High"
	} else if score >= 4.0 {
		sev = "Medium"
	}
	return score, sev, true
}

func resolveAllAdvCveIDsGo(ent *osvEntry) []string {
	if ent == nil || strings.TrimSpace(ent.Withdrawn) != "" {
		return nil
	}
	var out []string
	seen := make(map[string]struct{}, 16)
	addTok := func(raw string) {
		if len(out) >= 128 {
			return
		}
		if c := extractCanonicalCveTokenGo(raw); c != "" {
			if _, ok := seen[c]; !ok {
				seen[c] = struct{}{}
				out = append(out, c)
			}
		}
	}
	addTok(ent.ID)
	for _, al := range ent.Aliases {
		addTok(al)
	}
	for _, up := range ent.Upstream {
		addTok(up)
	}
	if len(out) == 0 {
		fallback := strings.ToUpper(strings.TrimSpace(ent.ID))
		if fallback != "" {
			out = append(out, fallback)
		}
	}
	return out
}

func resolvePrimaryAdvIDGo(ent *osvEntry) string {
	ids := resolveAllAdvCveIDsGo(ent)
	if len(ids) > 0 {
		return ids[0]
	}
	return ""
}

func isSupportedDistroEcoGo(eco string) (bool, bool) {
	if strings.HasPrefix(eco, "Debian:") {
		ok := eco == "Debian:9" || eco == "Debian:10" || eco == "Debian:11" ||
			eco == "Debian:12" || eco == "Debian:13" || eco == "Debian:14"
		return true, ok
	}
	if strings.HasPrefix(eco, "Ubuntu:") {
		if strings.Contains(eco, ":Pro:") || strings.Contains(eco, ":FIPS") || strings.Contains(eco, ":for:") {
			return true, false
		}
		ok := eco == "Ubuntu:18.04:LTS" || eco == "Ubuntu:20.04:LTS" ||
			eco == "Ubuntu:22.04:LTS" || eco == "Ubuntu:24.04:LTS" ||
			eco == "Ubuntu:18.04" || eco == "Ubuntu:20.04" ||
			eco == "Ubuntu:22.04" || eco == "Ubuntu:24.04"
		return true, ok
	}
	if strings.HasPrefix(eco, "Alpine:") || strings.HasPrefix(eco, "AlmaLinux:") ||
		strings.HasPrefix(eco, "Rocky Linux:") || strings.HasPrefix(eco, "Red Hat:") ||
		strings.HasPrefix(eco, "SUSE:") || strings.HasPrefix(eco, "openSUSE:") ||
		strings.HasPrefix(eco, "Oracle Linux:") || strings.HasPrefix(eco, "Amazon Linux:") ||
		strings.HasPrefix(eco, "macOS:") || eco == "FreeBSD" || strings.HasPrefix(eco, "FreeBSD:") ||
		eco == "Wolfi" || eco == "Chainguard" {
		return true, true
	}
	return false, true
}

// ParseEnterpriseDistroOvalOrVuxmlRowsGo parses FreeBSD VuXML (<vuln><affects><package><name>/<range><lt>)
// and Red Hat / SUSE / Oracle / Amazon / Debian-DLA OVAL (<definition> + <criterion comment="... less than ...">)
// into canonical 15-column DEADHAND clean-room TSV rows.
func ParseEnterpriseDistroOvalOrVuxmlRowsGo(eco string, xmlBytes []byte) []string {
	dec := xml.NewDecoder(strings.NewReader(string(xmlBytes)))
	var rows []string
	inVuln := false
	inDef := false
	curTag := ""
	var cves []string
	var curPkgName string
	var curMinVer string
	var curLtVer string
	var titleStr string
	cvss := 7.5
	type fixItem struct{ pkg, minV, fixV string }
	var fixes []fixItem

	emitRows := func() {
		if len(cves) == 0 || len(fixes) == 0 {
			return
		}
		sev := "High"
		if cvss >= 9.0 {
			sev = "Critical"
		} else if cvss < 4.0 {
			sev = "Low"
		} else if cvss < 7.0 {
			sev = "Medium"
		}
		vSlug := slugCpeTokenGo(eco)
		for _, cid := range cves {
			for _, fx := range fixes {
				if fx.pkg == "" || fx.fixV == "" {
					continue
				}
				minV := fx.minV
				if minV == "" {
					minV = "*"
				}
				pSlug := slugCpeTokenGo(fx.pkg)
				cpe := fmt.Sprintf("cpe:2.3:a:%s:%s:*:*:*:*:*:*:*:*", vSlug, pSlug)
				summ := titleStr
				if summ == "" {
					summ = fmt.Sprintf("%s %s security advisory (%s)", eco, fx.pkg, cid)
				}
				rem := fmt.Sprintf("Upgrade %s (%s) to >= %s", fx.pkg, eco, fx.fixV)
				rows = append(rows, fmt.Sprintf(
					"%s\t%s\t%s\t%s\t%s\t%s\t%.1f\t%s\tCWE-1104\t0\tUnknown\t0.0\t%s\t%s\tCC-BY-4.0",
					cleanTsvFieldGo(cid, 40), cleanTsvFieldGo(eco, 40), cleanTsvFieldGo(fx.pkg, 80),
					cleanTsvFieldGo(cpe, 140), cleanTsvFieldGo(minV, 40), cleanTsvFieldGo(fx.fixV, 40),
					cvss, sev, cleanTsvFieldGo(summ, 240), cleanTsvFieldGo(rem, 200),
				))
			}
		}
	}

	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch el := tok.(type) {
		case xml.StartElement:
			curTag = strings.ToLower(el.Name.Local)
			switch curTag {
			case "vuln":
				inVuln = true
				cves, fixes, titleStr, cvss = nil, nil, "", 7.5
			case "definition":
				inDef = true
				cves, fixes, titleStr, cvss = nil, nil, "", 7.5
			case "package":
				curPkgName = ""
			case "range":
				curMinVer, curLtVer = "", ""
			case "reference":
				if inDef {
					var src, ref string
					for _, at := range el.Attr {
						if at.Name.Local == "source" {
							src = at.Value
						} else if at.Name.Local == "ref_id" {
							ref = at.Value
						}
					}
					if strings.EqualFold(src, "CVE") {
						if c := extractCanonicalCveTokenGo(ref); c != "" {
							cves = append(cves, c)
						}
					}
				}
			case "criterion":
				if inDef {
					for _, at := range el.Attr {
						if at.Name.Local == "comment" {
							cm := strings.TrimSpace(at.Value)
							for _, sep := range []string{" is earlier than ", " is less than ", " < "} {
								if idx := strings.Index(cm, sep); idx > 0 {
									pTok := strings.Fields(cm[:idx])
									vTok := strings.Fields(cm[idx+len(sep):])
									if len(pTok) > 0 && len(vTok) > 0 {
										pIdx := len(pTok) - 1
										if strings.EqualFold(pTok[pIdx], "DPKG") && pIdx > 0 {
											pIdx--
										}
										pClean := strings.Trim(pTok[pIdx], "'\"")
										vClean := strings.Trim(vTok[0], "'\",.;)")
										vClean = strings.TrimPrefix(vClean, "0:")
										if pClean != "" && vClean != "" {
											fixes = append(fixes, fixItem{pkg: pClean, minV: "*", fixV: vClean})
										}
									}
									break
								}
							}
						}
					}
				}
			}
		case xml.CharData:
			val := strings.TrimSpace(string(el))
			if val == "" {
				continue
			}
			if (inVuln || inDef) && (curTag == "topic" || curTag == "title") && titleStr == "" {
				titleStr = val
			} else if inVuln && curTag == "cvename" {
				if c := extractCanonicalCveTokenGo(val); c != "" {
					cves = append(cves, c)
				}
			} else if inVuln && curTag == "name" && curPkgName == "" {
				curPkgName = val
			} else if inVuln && (curTag == "ge" || curTag == "gt") {
				curMinVer = val
			} else if inVuln && curTag == "lt" {
				curLtVer = val
			}
		case xml.EndElement:
			lowEnd := strings.ToLower(el.Name.Local)
			if lowEnd == "range" && inVuln && curPkgName != "" && curLtVer != "" {
				fixes = append(fixes, fixItem{pkg: curPkgName, minV: curMinVer, fixV: curLtVer})
			} else if lowEnd == "vuln" && inVuln {
				emitRows()
				inVuln = false
			} else if lowEnd == "definition" && inDef {
				emitRows()
				inDef = false
			}
			curTag = ""
		}
	}
	return rows
}

func isGitCommitShaVerGo(v string) bool {
	if len(v) < 20 || strings.Contains(v, ".") {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func extractOsvRowsWithIDGo(ent *osvEntry, chosenID string) []string {
	if strings.TrimSpace(chosenID) == "" {
		return nil
	}
	return extractOsvRowsWithIDsGo(ent, []string{chosenID})
}

func extractOsvRowsWithIDsGo(ent *osvEntry, chosenIDs []string) []string {
	if ent == nil || strings.TrimSpace(ent.Withdrawn) != "" {
		return nil
	}
	var validIDs []string
	for _, cid := range chosenIDs {
		c := strings.TrimSpace(cid)
		if c != "" && !strings.HasPrefix(c, "MAL-") {
			validIDs = append(validIDs, c)
		}
	}
	if len(validIDs) == 0 || len(ent.Affected) == 0 {
		return nil
	}
	sev, cvss, cwe := mapOsvSeverityGo(ent.DatabaseSpecific)
	for _, sv := range ent.Severity {
		if sc, sl, ok := scoreCvss31VectorGo(sv.Score); ok && sc > 0 {
			cvss, sev = sc, sl
			break
		}
	}
	var outRows []string
	maxScan := len(ent.Affected)
	if maxScan > 256 {
		maxScan = 256
	}
	matchedAff := 0
	for aIdx := 0; aIdx < maxScan && matchedAff < 96; aIdx++ {
		aff := ent.Affected[aIdx]
		eco := strings.TrimSpace(aff.Package.Ecosystem)
		pkg := strings.TrimSpace(aff.Package.Name)
		if eco == "" || pkg == "" || strings.EqualFold(eco, "OSS-Fuzz") {
			continue
		}
		if strings.HasPrefix(eco, "Packagist:") {
			eco = "Packagist"
		}
		isDistroEco, okDistro := isSupportedDistroEcoGo(eco)
		if !okDistro {
			continue
		}
		if isDistroEco {
			pkgLow := strings.ToLower(pkg)
			if strings.HasSuffix(pkgLow, "-debuginfo") ||
				strings.HasSuffix(pkgLow, "-debugsource") ||
				strings.Contains(pkgLow, "-langpack-") {
				continue
			}
		}
		aSev, aCvss, aCwe := sev, cvss, cwe
		for _, sv := range aff.Severity {
			if sc, sl, ok := scoreCvss31VectorGo(sv.Score); ok && sc > 0 {
				aCvss, aSev = sc, sl
				break
			}
		}
		if aff.DatabaseSpecific != nil {
			s2, c2, w2 := mapOsvSeverityGo(aff.DatabaseSpecific)
			if aCvss == 7.5 && c2 != 7.5 {
				aSev, aCvss = s2, c2
			}
			if aCwe == "CWE-1104" && w2 != "CWE-1104" {
				aCwe = w2
			}
		}
		type verPair struct{ minV, maxV string }
		var pairs []verPair
		const maxBranchPairs = 16
		for _, rng := range aff.Ranges {
			if strings.EqualFold(rng.Type, "GIT") {
				continue
			}
			curIntro := "*"
			for _, ev := range rng.Events {
				if ev.Introduced != "" {
					if ev.Introduced == "0" || isGitCommitShaVerGo(ev.Introduced) {
						curIntro = "*"
					} else {
						curIntro = ev.Introduced
					}
				}
				if ev.Fixed != "" && !isGitCommitShaVerGo(ev.Fixed) {
					fxTrim := strings.TrimSpace(ev.Fixed)
					if isDistroEco && (fxTrim == "0" || strings.HasPrefix(strings.ToLower(fxTrim), "0~")) {
						curIntro = "*"
						continue
					}
					pairs = append(pairs, verPair{minV: curIntro, maxV: fxTrim})
					curIntro = "*"
					if len(pairs) >= maxBranchPairs {
						break
					}
				} else if ev.LastAffected != "" {
					laTrim := strings.TrimSpace(ev.LastAffected)
					if !isDistroEco && laTrim != "" && !isGitCommitShaVerGo(laTrim) {
						pairs = append(pairs, verPair{minV: curIntro, maxV: "<=" + laTrim})
						curIntro = "*"
						if len(pairs) >= maxBranchPairs {
							break
						}
					} else if maxExcl := bumpLastAffectedSemverGo(laTrim); maxExcl != "" {
						pairs = append(pairs, verPair{minV: curIntro, maxV: maxExcl})
						curIntro = "*"
						if len(pairs) >= maxBranchPairs {
							break
						}
					}
				}
			}
			if curIntro != "*" && len(pairs) < maxBranchPairs {
				pairs = append(pairs, verPair{minV: curIntro, maxV: "*"})
			}
			if len(pairs) >= maxBranchPairs {
				break
			}
		}
		if len(pairs) == 0 && !isDistroEco && len(aff.Versions) > 0 {
			type parsedAffVer struct {
				raw string
				tup [5]int
			}
			var pvs []parsedAffVer
			for _, rv := range aff.Versions {
				vTrim := strings.TrimSpace(rv)
				if vTrim == "" || isGitCommitShaVerGo(vTrim) {
					continue
				}
				if tup, ok := parseSimpleSemverTupleExtGo(normalizeScaAdvisoryVerGo(vTrim, false), false); ok {
					pvs = append(pvs, parsedAffVer{raw: vTrim, tup: tup})
				}
			}
			if len(pvs) > 0 {
				sort.Slice(pvs, func(i, j int) bool { return cmpTuple5Go(pvs[i].tup, pvs[j].tup) < 0 })
				runStart := pvs[0]
				runEnd := pvs[0]
				for idx := 1; idx < len(pvs); idx++ {
					cur := pvs[idx]
					if cmpTuple5Go(cur.tup, runEnd.tup) == 0 {
						continue
					}
					isContigPatch := cur.tup[0] == runEnd.tup[0] &&
						cur.tup[1] == runEnd.tup[1] &&
						cur.tup[3] == 0 && runEnd.tup[3] == 0 &&
						cur.tup[4] == 0 && runEnd.tup[4] == 0 &&
						cur.tup[2] == runEnd.tup[2]+1
					if isContigPatch {
						runEnd = cur
					} else {
						if len(pairs) < maxBranchPairs {
							pairs = append(pairs, verPair{minV: runStart.raw, maxV: "<=" + runEnd.raw})
						}
						runStart = cur
						runEnd = cur
					}
				}
				if len(pairs) < maxBranchPairs {
					pairs = append(pairs, verPair{minV: runStart.raw, maxV: "<=" + runEnd.raw})
				}
			}
		}
		if len(pairs) == 0 {
			continue
		}
		matchedAff++
		vSlug := slugCpeTokenGo(eco)
		pSlug := slugCpeTokenGo(pkg)
		cpe := fmt.Sprintf("cpe:2.3:a:%s:%s:*:*:*:*:*:*:*:*", vSlug, pSlug)
		summ := ent.Summary
		if summ == "" {
			summ = ent.Details
		}
		for _, chosenID := range validIDs {
			rowSumm := summ
			if rowSumm == "" {
				rowSumm = fmt.Sprintf("%s %s security advisory (%s)", eco, pkg, chosenID)
			}
			for _, vp := range pairs {
				rem := fmt.Sprintf("Upgrade %s (%s) to patched version >= %s", pkg, eco, vp.maxV)
				if vp.maxV == "*" {
					rem = fmt.Sprintf("Apply official %s security update for %s (%s)", eco, pkg, chosenID)
				}
				line := fmt.Sprintf("%s\t%s\t%s\t%s\t%s\t%s\t%.1f\t%s\t%s\t0\tUnknown\t0.0\t%s\t%s\tCC-BY-4.0",
					cleanTsvFieldGo(chosenID, 40),
					cleanTsvFieldGo(eco, 40),
					cleanTsvFieldGo(pkg, 80),
					cleanTsvFieldGo(cpe, 140),
					cleanTsvFieldGo(vp.minV, 40),
					cleanTsvFieldGo(vp.maxV, 40),
					aCvss,
					aSev,
					cleanTsvFieldGo(aCwe, 20),
					cleanTsvFieldGo(rowSumm, 240),
					cleanTsvFieldGo(rem, 200),
				)
				outRows = append(outRows, line)
			}
		}
	}
	return outRows
}

type osvZipSlotGo struct {
	off      int64
	compSz   uint32
	uncompSz uint32
	method   uint16
}

func streamOsvZipEntriesReverseLowMemGo(
	r io.ReaderAt,
	zipSz int64,
	maxKeep int,
	visit func(rawJSON []byte) bool,
) error {
	if zipSz < 22 || maxKeep <= 0 {
		return errors.New("invalid_zip_archive")
	}
	tailLen := int64(65536 + 22)
	if tailLen > zipSz {
		tailLen = zipSz
	}
	tailOff := zipSz - tailLen
	tail := make([]byte, tailLen)
	if _, err := r.ReadAt(tail, tailOff); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	eocdIdx := -1
	for i := len(tail) - 22; i >= 0; i-- {
		if binary.LittleEndian.Uint32(tail[i:i+4]) == 0x06054b50 {
			cLen := int64(binary.LittleEndian.Uint16(tail[i+20 : i+22]))
			if tailOff+int64(i)+22+cLen == zipSz {
				eocdIdx = i
				break
			}
		}
	}
	if eocdIdx < 0 {
		return errors.New("zip_eocd_not_found")
	}
	eocdPos := tailOff + int64(eocdIdx)
	cdSize := uint64(binary.LittleEndian.Uint32(tail[eocdIdx+12 : eocdIdx+16]))
	cdOff := uint64(binary.LittleEndian.Uint32(tail[eocdIdx+16 : eocdIdx+20]))
	if eocdPos >= 20 {
		var loc [20]byte
		if _, lErr := r.ReadAt(loc[:], eocdPos-20); lErr == nil && binary.LittleEndian.Uint32(loc[0:4]) == 0x07064b50 {
			z64Off := binary.LittleEndian.Uint64(loc[8:16])
			if z64Off+56 <= uint64(zipSz) {
				var z64 [56]byte
				if _, zErr := r.ReadAt(z64[:], int64(z64Off)); zErr == nil && binary.LittleEndian.Uint32(z64[0:4]) == 0x06064b50 {
					cdSize = binary.LittleEndian.Uint64(z64[40:48])
					cdOff = binary.LittleEndian.Uint64(z64[48:56])
				}
			}
		}
	}
	if cdOff > uint64(zipSz) || cdSize > uint64(zipSz)-cdOff {
		return errors.New("zip_cd_out_of_bounds")
	}
	tail = nil

	cdSec := io.NewSectionReader(r, int64(cdOff), int64(cdSize))
	cdBr := bufio.NewReaderSize(cdSec, 65536)
	ring := make([]osvZipSlotGo, 0, 4096)
	ringHead := 0
	ringWrapped := false
	var hdr [46]byte
	var metaBuf []byte
	for {
		if _, err := io.ReadFull(cdBr, hdr[:]); err != nil {
			break
		}
		if binary.LittleEndian.Uint32(hdr[0:4]) != 0x02014b50 {
			break
		}
		flags := binary.LittleEndian.Uint16(hdr[8:10])
		method := binary.LittleEndian.Uint16(hdr[10:12])
		comp64 := uint64(binary.LittleEndian.Uint32(hdr[20:24]))
		uncomp64 := uint64(binary.LittleEndian.Uint32(hdr[24:28]))
		nameLen := int(binary.LittleEndian.Uint16(hdr[28:30]))
		extraLen := int(binary.LittleEndian.Uint16(hdr[30:32]))
		commLen := int(binary.LittleEndian.Uint16(hdr[32:34]))
		lhOff64 := uint64(binary.LittleEndian.Uint32(hdr[42:46]))
		varLen := nameLen + extraLen + commLen
		if varLen < 0 || varLen > 196608 {
			break
		}
		if cap(metaBuf) < varLen {
			metaBuf = make([]byte, varLen)
		} else {
			metaBuf = metaBuf[:varLen]
		}
		if varLen > 0 {
			if _, err := io.ReadFull(cdBr, metaBuf); err != nil {
				break
			}
		}
		nameB := metaBuf[:nameLen]
		if nameLen <= 5 || !bytes.EqualFold(nameB[nameLen-5:], []byte(".json")) {
			continue
		}
		if extraLen >= 4 && (uncomp64 == 0xFFFFFFFF || comp64 == 0xFFFFFFFF || lhOff64 == 0xFFFFFFFF) {
			ex := metaBuf[nameLen : nameLen+extraLen]
			for len(ex) >= 4 {
				eTag := binary.LittleEndian.Uint16(ex[0:2])
				eSz := int(binary.LittleEndian.Uint16(ex[2:4]))
				ex = ex[4:]
				if eSz > len(ex) {
					break
				}
				eb := ex[:eSz]
				ex = ex[eSz:]
				if eTag == 0x0001 {
					if uncomp64 == 0xFFFFFFFF && len(eb) >= 8 {
						uncomp64 = binary.LittleEndian.Uint64(eb[0:8])
						eb = eb[8:]
					}
					if comp64 == 0xFFFFFFFF && len(eb) >= 8 {
						comp64 = binary.LittleEndian.Uint64(eb[0:8])
						eb = eb[8:]
					}
					if lhOff64 == 0xFFFFFFFF && len(eb) >= 8 {
						lhOff64 = binary.LittleEndian.Uint64(eb[0:8])
					}
					break
				}
			}
		}
		if (flags&0x01) != 0 || (method != 0 && method != 8) || uncomp64 == 0 ||
			uncomp64 > maxEntryJsonBytes || comp64 > maxEntryJsonBytes*2 || lhOff64+30 > uint64(zipSz) {
			continue
		}
		slot := osvZipSlotGo{off: int64(lhOff64), compSz: uint32(comp64), uncompSz: uint32(uncomp64), method: method}
		if len(ring) < maxKeep {
			ring = append(ring, slot)
		} else {
			ring[ringHead] = slot
			ringHead = (ringHead + 1) % maxKeep
			ringWrapped = true
		}
	}
	if len(ring) == 0 {
		return nil
	}
	secBr := bufio.NewReaderSize(bytes.NewReader(nil), 8192)
	flateRd := flate.NewReader(bytes.NewReader(nil))
	defer flateRd.Close()
	resetter, _ := flateRd.(flate.Resetter)
	var lfh [30]byte
	var rawBuf []byte

	for step := 0; step < len(ring); step++ {
		idx := len(ring) - 1 - step
		if ringWrapped {
			idx = (ringHead - 1 - step + len(ring)) % len(ring)
		}
		sl := ring[idx]
		if _, err := r.ReadAt(lfh[:], sl.off); err != nil {
			continue
		}
		if binary.LittleEndian.Uint32(lfh[0:4]) != 0x04034b50 {
			continue
		}
		dataOff := sl.off + 30 + int64(binary.LittleEndian.Uint16(lfh[26:28])) + int64(binary.LittleEndian.Uint16(lfh[28:30]))
		if dataOff < 0 || dataOff+int64(sl.compSz) > zipSz {
			continue
		}
		wantLen := int(sl.uncompSz)
		if cap(rawBuf) < wantLen+1 {
			rawBuf = make([]byte, wantLen+1)
		}
		sec := io.NewSectionReader(r, dataOff, int64(sl.compSz))
		var src io.Reader = sec
		if sl.method == 8 {
			secBr.Reset(sec)
			if resetter != nil {
				_ = resetter.Reset(secBr, nil)
				src = flateRd
			} else {
				fr := flate.NewReader(secBr)
				n, rErr := io.ReadFull(fr, rawBuf[:wantLen])
				_ = fr.Close()
				if (rErr == nil || errors.Is(rErr, io.EOF) || errors.Is(rErr, io.ErrUnexpectedEOF)) && n == wantLen {
					if !visit(rawBuf[:wantLen]) {
						break
					}
				}
				continue
			}
		}
		n, rErr := io.ReadFull(src, rawBuf[:wantLen])
		if (rErr == nil || errors.Is(rErr, io.EOF) || errors.Is(rErr, io.ErrUnexpectedEOF)) && n == wantLen {
			if !visit(rawBuf[:wantLen]) {
				break
			}
		}
	}
	return nil
}

func hashAdvDedupKey64Go(parts ...string) uint64 {
	h := fnv.New64a()
	for idx, p := range parts {
		if idx > 0 {
			_, _ = h.Write([]byte{'|'})
		}
		_, _ = h.Write([]byte(strings.ToLower(p)))
	}
	return h.Sum64()
}

func StreamSyncCleanroomFeedsGo(outTsvPath string, ecosystems []string) (*SyncFeedsReport, error) {
	prevGC := debug.SetGCPercent(50)
	defer debug.SetGCPercent(prevGC)
	const maxTotalAdvisories = 1600000
	const maxPerEco = 450000
	if lfi, lErr := os.Lstat(outTsvPath); lErr == nil && (lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular()) {
		return nil, fmt.Errorf("refusing non-regular output path: %s", outTsvPath)
	}
	manifestPath := outTsvPath + ".sha256"
	if mfi, mErr := os.Lstat(manifestPath); mErr == nil && (mfi.Mode()&os.ModeSymlink != 0 || !mfi.Mode().IsRegular()) {
		return nil, fmt.Errorf("refusing non-regular manifest path: %s", manifestPath)
	}
	if err := os.MkdirAll(filepath.Dir(outTsvPath), 0o755); err != nil {
		return nil, err
	}
	outF, err := os.CreateTemp(filepath.Dir(outTsvPath), ".deadhand_cleanroom_*.tsv.tmp")
	if err != nil {
		return nil, err
	}
	tmpTsvPath := outF.Name()
	hasher := sha256.New()
	bw := bufio.NewWriterSize(io.MultiWriter(outF, hasher), 262144)
	ecoFamilyKey := func(e string) string {
		low := strings.ToLower(strings.TrimSpace(e))
		switch {
		case strings.HasPrefix(low, "ubuntu"):
			return "ubuntu"
		case strings.HasPrefix(low, "debian"):
			return "debian"
		case strings.HasPrefix(low, "amazon"):
			return "amazon"
		default:
			return low
		}
	}
	curFamily := "seed"
	seenKeys := make(map[uint64]struct{}, 65536)
	ecoCounts := make(map[string]int)
	total := 0

	for _, r := range CompiledCleanroomAdvisories {
		compK := hashAdvDedupKey64Go(r.ID, r.Vendor, r.Product, r.MinVer, r.MaxVer)
		if _, dup := seenKeys[compK]; dup {
			continue
		}
		seenKeys[compK] = struct{}{}
		_, _ = fmt.Fprintf(bw, "%s\t%s\t%s\t%s\t%s\t%s\t%.1f\t%s\t%s\t%d\tUnknown\t0.0\t%s\t%s\t%s\n",
			r.ID, r.Vendor, r.Product, r.CPE23, r.MinVer, r.MaxVer, r.CVSS, r.Severity, r.CWE, r.IsKEV,
			cleanTsvFieldGo(r.Summary, 240), cleanTsvFieldGo(r.Remediation, 200), r.SPDX)
		ecoCounts["DEADHAND-Cleanroom-Seed"]++
		total++
	}

	var expandedEcos []string
	ovalOnly := false
	for _, rawEco := range ecosystems {
		trimmedEco := strings.TrimSpace(rawEco)
		switch {
		case strings.EqualFold(trimmedEco, "Ubuntu-OVAL"):
			ovalOnly = true
			expandedEcos = append(expandedEcos, "Ubuntu:24.04:LTS", "Ubuntu:22.04:LTS", "Ubuntu:20.04:LTS")
		case strings.EqualFold(trimmedEco, "Ubuntu"):
			expandedEcos = append(expandedEcos, "Ubuntu:24.04:LTS", "Ubuntu:22.04:LTS", "Ubuntu:20.04:LTS", "Ubuntu")
		case strings.EqualFold(trimmedEco, "Amazon Linux"), strings.EqualFold(trimmedEco, "ALAS"):
			expandedEcos = append(expandedEcos, "Amazon Linux:2023", "Amazon Linux:2")
		case strings.EqualFold(trimmedEco, "ALAS2"), strings.EqualFold(trimmedEco, "AmazonLinux2"):
			expandedEcos = append(expandedEcos, "Amazon Linux:2")
		case strings.EqualFold(trimmedEco, "ALAS2023"), strings.EqualFold(trimmedEco, "AmazonLinux2023"):
			expandedEcos = append(expandedEcos, "Amazon Linux:2023")
		case strings.EqualFold(trimmedEco, "Debian-OVAL"):
			expandedEcos = append(expandedEcos, "Debian-OVAL:10", "Debian-OVAL:11", "Debian-OVAL:12", "Debian-OVAL:13")
		case strings.EqualFold(trimmedEco, "Debian"):
			expandedEcos = append(
				expandedEcos,
				"Debian-Tracker",
				"Debian-OVAL:10", "Debian-OVAL:11", "Debian-OVAL:12", "Debian-OVAL:13",
				"Debian",
			)
		case trimmedEco != "":
			expandedEcos = append(expandedEcos, trimmedEco)
		}
	}

	for _, eco := range expandedEcos {
		if total >= maxTotalAdvisories {
			break
		}
		if fam := ecoFamilyKey(eco); fam != curFamily {
			seenKeys = make(map[uint64]struct{}, 65536)
			runtime.GC()
			debug.FreeOSMemory()
			curFamily = fam
		}
		remEcoCap := func(bucket string) int {
			rem := maxTotalAdvisories - total
			if maxPerEco-ecoCounts[bucket] < rem {
				rem = maxPerEco - ecoCounts[bucket]
			}
			return rem
		}
		if codename, ovalURL := ubuntuEcoToCanonicalOvalGo(eco); ovalURL != "" {
			if remCap := remEcoCap(eco); remCap > 0 {
				ovAdded := streamCanonicalUbuntuOvalGo(eco, codename, ovalURL, bw, seenKeys, remCap)
				ecoCounts[eco] += ovAdded
				total += ovAdded
			}
			if ovalOnly || strings.Contains(eco, ":") {
				continue
			}
		}
		if eco == "Amazon Linux:2" || eco == "Amazon Linux:2023" {
			if remCap := remEcoCap(eco); remCap > 0 {
				alAdded := streamAmazonLinuxAlasGo(eco, "", bw, seenKeys, remCap)
				ecoCounts[eco] += alAdded
				total += alAdded
			}
			continue
		}
		if strings.EqualFold(eco, "Debian-Tracker") {
			if remCap := remEcoCap("Debian-Tracker"); remCap > 0 {
				dtAdded := streamDebianSecurityTrackerJsonGo("", nil, bw, seenKeys, remCap)
				ecoCounts["Debian-Tracker"] += dtAdded
				total += dtAdded
			}
			continue
		}
		if strings.HasPrefix(eco, "Debian-OVAL:") {
			debEco := "Debian:" + strings.TrimPrefix(eco, "Debian-OVAL:")
			if remCap := remEcoCap(debEco); remCap > 0 {
				ovAdded := streamDebianSecurityOvalGo(debEco, "", bw, seenKeys, remCap)
				ecoCounts[debEco] += ovAdded
				total += ovAdded
			}
			continue
		}
		escEco := url.PathEscape(strings.TrimSpace(eco))
		if escEco == "" {
			continue
		}
		urlStr := fmt.Sprintf("https://osv-vulnerabilities.storage.googleapis.com/%s/all.zip", escEco)
		tmpF, zipSz, derr := downloadTempZipFileGo(urlStr, filepath.Dir(outTsvPath))
		if derr == nil {
			tmpName := tmpF.Name()
			const maxZipEntries = 600000
			const maxCumulativeUnpacked = int64(12288 << 20)
			var cumUnpacked int64
			processed := 0
			_ = streamOsvZipEntriesReverseLowMemGo(tmpF, zipSz, maxZipEntries, func(rawJSON []byte) bool {
				if processed >= maxZipEntries || cumUnpacked >= maxCumulativeUnpacked ||
					total >= maxTotalAdvisories || ecoCounts[eco] >= maxPerEco {
					return false
				}
				processed++
				cumUnpacked += int64(len(rawJSON))
				if int64(len(rawJSON)) > maxEntryJsonBytes || cumUnpacked > maxCumulativeUnpacked {
					return true
				}
				var ent osvEntry
				if json.Unmarshal(rawJSON, &ent) == nil {
					candIDs := resolveAllAdvCveIDsGo(&ent)
					rows := extractOsvRowsWithIDsGo(&ent, candIDs)
					for _, row := range rows {
						if total >= maxTotalAdvisories || ecoCounts[eco] >= maxPerEco {
							return false
						}
						cols := strings.SplitN(row, "\t", 7)
						if len(cols) < 6 {
							continue
						}
						compK := hashAdvDedupKey64Go(cols[0], cols[1], cols[2], cols[4], cols[5])
						if _, dup := seenKeys[compK]; !dup {
							seenKeys[compK] = struct{}{}
							_, _ = bw.WriteString(row)
							_ = bw.WriteByte('\n')
							ecoCounts[eco]++
							total++
						}
					}
				}
				return true
			})
			_ = tmpF.Close()
			_ = os.Remove(tmpName)
			runtime.GC()
			debug.FreeOSMemory()
		}
	}
	if err := bw.Flush(); err != nil {
		_ = outF.Close()
		_ = os.Remove(tmpTsvPath)
		return nil, err
	}
	if err := outF.Sync(); err != nil {
		_ = outF.Close()
		_ = os.Remove(tmpTsvPath)
		return nil, err
	}
	if err := outF.Close(); err != nil {
		_ = os.Remove(tmpTsvPath)
		return nil, err
	}
	_ = os.Chmod(tmpTsvPath, 0o644)
	if err := os.Rename(tmpTsvPath, outTsvPath); err != nil {
		_ = os.Remove(tmpTsvPath)
		return nil, err
	}
	shaHex := hex.EncodeToString(hasher.Sum(nil))
	if mf, mErr := os.CreateTemp(filepath.Dir(manifestPath), ".deadhand_manifest_*.sha256.tmp"); mErr == nil {
		mTmp := mf.Name()
		_, wErr := mf.WriteString(fmt.Sprintf("%s  %s\n", shaHex, filepath.Base(outTsvPath)))
		sErr := mf.Sync()
		cErr := mf.Close()
		if wErr == nil && sErr == nil && cErr == nil {
			_ = os.Chmod(mTmp, 0o644)
			if os.Rename(mTmp, manifestPath) != nil {
				_ = os.Remove(mTmp)
			}
		} else {
			_ = os.Remove(mTmp)
		}
	}
	return &SyncFeedsReport{
		ABI:          1000,
		TotalSynced:  total,
		Ecosystems:   ecoCounts,
		OutputPath:   outTsvPath,
		Sha256Hex:    shaHex,
		ManifestPath: manifestPath,
	}, nil
}
