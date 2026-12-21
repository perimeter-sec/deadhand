// DEADHAND Streaming Multi-Distro Clean-Room Advisory Feed Compilers (ABI=1000, CGO_ENABLED=0)
// SPDX-License-Identifier: MIT
// Streams Debian Security Tracker JSON + Debian OVAL + AWS Amazon Linux 2/2023 ALAS updateinfo.xml.gz
// in O(1) per-record memory (< 35 MB RSS) into canonical 15-column TSV for SQLite B-Tree load.
package main

import (
	"bufio"
	"compress/bzip2"
	"compress/gzip"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"
)

const (
	defaultDebianSecurityTrackerURLGo = "https://security-tracker.debian.org/tracker/data/json"
	defaultAmazonLinux2MirrorURLGo    = "https://cdn.amazonlinux.com/2/core/latest/x86_64/mirror.list"
	defaultAmazonLinux2023MirrorURLGo = "https://cdn.amazonlinux.com/al2023/core/mirrors/latest/x86_64/mirror.list"
)

type debianTrackerReleaseGo struct {
	Status       string `json:"status"`
	FixedVersion string `json:"fixed_version"`
	Urgency      string `json:"urgency"`
}

type debianTrackerCveDocGo struct {
	Description string                            `json:"description"`
	Releases    map[string]debianTrackerReleaseGo `json:"releases"`
}

func defaultDebianCodenameMapGo() map[string]string {
	return map[string]string{
		"stretch":  "Debian:9",
		"buster":   "Debian:10",
		"bullseye": "Debian:11",
		"bookworm": "Debian:12",
		"trixie":   "Debian:13",
		"forky":    "Debian:14",
	}
}

func debianEcoToOvalUrlGo(eco string) string {
	switch strings.TrimSpace(eco) {
	case "Debian:10":
		return "https://www.debian.org/security/oval/oval-definitions-buster.xml.bz2"
	case "Debian:11":
		return "https://www.debian.org/security/oval/oval-definitions-bullseye.xml.bz2"
	case "Debian:12":
		return "https://www.debian.org/security/oval/oval-definitions-bookworm.xml.bz2"
	case "Debian:13":
		return "https://www.debian.org/security/oval/oval-definitions-trixie.xml.bz2"
	}
	return ""
}

func buildScopedFeedHttpClientGo(
	allowedScopes []string,
	explicitURLs []string,
	timeout time.Duration,
) (*http.Client, func(), bool) {
	rawPx := getSocketProxyUrlGo()
	if rawPx != "" {
		if _, _, _, ok := parseValidatedProxyUrlGo(rawPx); !ok {
			return nil, nil, false
		}
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 15 * time.Second}
	dialFn, px, hasProxy, allowLoopback, _ := buildScopedSafeDialContextGo(
		dialer, rawPx, allowedScopes, nil, explicitURLs, nil,
	)
	for _, uCheck := range explicitURLs {
		if isUnsafeTargetReconGo(uCheck, allowedScopes, nil, allowLoopback, hasProxy) {
			return nil, nil, false
		}
	}
	tr := &http.Transport{
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          4,
		IdleConnTimeout:       15 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		DialContext:           dialFn,
	}
	configureTransportProxyFailClosedGo(tr, px)
	cli := &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) >= 4 || r.URL == nil {
				return errors.New("feed_redirect_limit")
			}
			isLo := allowLoopback && isLoopbackHostOrIPGo(r.URL.Hostname())
			if !strings.EqualFold(r.URL.Scheme, "https") && !(isLo && strings.EqualFold(r.URL.Scheme, "http")) {
				return errors.New("feed_https_downgrade_blocked")
			}
			if isUnsafeTargetReconGo(r.URL.String(), allowedScopes, nil, allowLoopback, hasProxy) {
				return errors.New("feed_redirect_outside_scope")
			}
			return nil
		},
	}
	return cli, tr.CloseIdleConnections, true
}

func mapDebianTrackerUrgencyGo(urgency string) (string, float64) {
	u := strings.ToLower(strings.TrimSpace(urgency))
	if idx := strings.IndexByte(u, '*'); idx >= 0 {
		u = strings.TrimSpace(u[:idx])
	}
	switch u {
	case "high":
		return "High", 8.1
	case "medium":
		return "Medium", 5.9
	case "low":
		return "Low", 3.7
	case "unimportant":
		return "Low", 3.1
	default:
		return "Medium", 5.9
	}
}

func skipBalancedJsonDelimGo(dec *json.Decoder, openDelim json.Delim) bool {
	if openDelim != '{' && openDelim != '[' {
		return false
	}
	depth := 1
	for depth > 0 {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		if dl, ok := tok.(json.Delim); ok {
			switch dl {
			case '{', '[':
				depth++
			case '}', ']':
				depth--
			}
		}
	}
	return true
}

// ParseDebianSecurityTrackerJsonGo streams Debian's security-tracker JSON map
// ({ "<src_pkg>": { "<CVE-ID>": { "description": "...", "releases": { "<codename>": { ... } } } } })
// using O(1) token-by-token decoding (< 15 MB RSS on 100+ MB feeds).
func ParseDebianSecurityTrackerJsonGo(
	r io.Reader,
	targetCodenames map[string]string,
	bw *bufio.Writer,
	seenKeys map[uint64]struct{},
	maxRows int,
) int {
	if len(targetCodenames) == 0 {
		targetCodenames = defaultDebianCodenameMapGo()
	}
	dec := json.NewDecoder(io.LimitReader(r, 256<<20))
	tok0, err := dec.Token()
	if err != nil {
		return 0
	}
	if d0, ok := tok0.(json.Delim); !ok || d0 != '{' {
		return 0
	}
	added := 0
	for dec.More() && added < maxRows {
		pkgTok, pErr := dec.Token()
		if pErr != nil {
			break
		}
		srcPkg, okP := pkgTok.(string)
		srcPkg = strings.ToLower(strings.TrimSpace(srcPkg))
		openInner, oErr := dec.Token()
		if oErr != nil {
			break
		}
		dIn, okD := openInner.(json.Delim)
		if !okD {
			continue
		}
		if dIn != '{' {
			if !skipBalancedJsonDelimGo(dec, dIn) {
				break
			}
			continue
		}
		for dec.More() && added < maxRows {
			advTok, aErr := dec.Token()
			if aErr != nil {
				break
			}
			advKey, _ := advTok.(string)
			var cveDoc debianTrackerCveDocGo
			if dErr := dec.Decode(&cveDoc); dErr != nil {
				var ute *json.UnmarshalTypeError
				if errors.As(dErr, &ute) {
					continue
				}
				return added
			}
			if !okP || srcPkg == "" || strings.ContainsAny(srcPkg, " \t/") {
				continue
			}
			cveID := extractCanonicalCveTokenGo(advKey)
			if cveID == "" || len(cveDoc.Releases) == 0 {
				continue
			}
			for rawCode, rel := range cveDoc.Releases {
				if added >= maxRows {
					break
				}
				eco, wanted := targetCodenames[strings.ToLower(strings.TrimSpace(rawCode))]
				if !wanted || !strings.EqualFold(strings.TrimSpace(rel.Status), "resolved") {
					continue
				}
				fx := strings.TrimSpace(rel.FixedVersion)
				if fx == "" || fx == "0" || strings.HasPrefix(fx, "0~") || strings.ContainsAny(fx, " \t\r\n") {
					continue
				}
				compK := hashAdvDedupKey64Go(cveID, eco, srcPkg, "*", fx)
				if _, dup := seenKeys[compK]; dup {
					continue
				}
				seenKeys[compK] = struct{}{}
				sev, cvss := mapDebianTrackerUrgencyGo(rel.Urgency)
				vSlug := slugCpeTokenGo(eco)
				cpe := fmt.Sprintf("cpe:2.3:a:%s:%s:*:*:*:*:*:*:*:*", vSlug, slugCpeTokenGo(srcPkg))
				summ := strings.TrimSpace(cveDoc.Description)
				if summ == "" {
					summ = fmt.Sprintf("%s %s security update (%s)", eco, srcPkg, cveID)
				}
				rem := fmt.Sprintf("Upgrade %s (%s) to patched version >= %s", srcPkg, eco, fx)
				_, _ = fmt.Fprintf(
					bw,
					"%s\t%s\t%s\t%s\t*\t%s\t%.1f\t%s\tCWE-1104\t0\tUnknown\t0.15\t%s\t%s\tCC-BY-4.0\n",
					cleanTsvFieldGo(cveID, 40),
					cleanTsvFieldGo(eco, 40),
					cleanTsvFieldGo(srcPkg, 80),
					cleanTsvFieldGo(cpe, 140),
					cleanTsvFieldGo(fx, 40),
					cvss,
					sev,
					cleanTsvFieldGo(summ, 240),
					cleanTsvFieldGo(rem, 200),
				)
				added++
			}
		}
		if _, cErr := dec.Token(); cErr != nil {
			break
		}
	}
	return added
}

func streamDebianSecurityTrackerJsonGo(
	trackerURL string,
	targetCodenames map[string]string,
	bw *bufio.Writer,
	seenKeys map[uint64]struct{},
	maxRows int,
) int {
	uClean := strings.TrimSpace(trackerURL)
	if uClean == "" {
		uClean = defaultDebianSecurityTrackerURLGo
	}
	uParsed, err := url.Parse(uClean)
	if err != nil || uParsed == nil || uParsed.Hostname() == "" {
		return 0
	}
	allowed := []string{"security-tracker.debian.org"}
	if isLoopbackHostOrIPGo(uParsed.Hostname()) {
		allowed = append(allowed, uParsed.Hostname())
	}
	cli, cleanup, ok := buildScopedFeedHttpClientGo(allowed, []string{uClean}, 240*time.Second)
	if !ok || cli == nil {
		return 0
	}
	defer cleanup()
	req, rErr := http.NewRequest(http.MethodGet, uClean, nil)
	if rErr != nil {
		return 0
	}
	req.Header.Set("User-Agent", "DEADHAND-CleanRoom-Feed/0.1.0")
	resp, dErr := cli.Do(req)
	if dErr != nil {
		return 0
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0
	}
	return ParseDebianSecurityTrackerJsonGo(resp.Body, targetCodenames, bw, seenKeys, maxRows)
}

func parseDebianOvalCriterionCommentGo(comment string) (string, string, bool) {
	cm := strings.TrimSpace(comment)
	for _, sep := range []string{" DPKG is earlier than ", " is earlier than ", " is less than "} {
		if idx := strings.Index(cm, sep); idx > 0 {
			pTok := strings.Fields(cm[:idx])
			vTok := strings.Fields(cm[idx+len(sep):])
			if len(pTok) == 0 || len(vTok) == 0 {
				return "", "", false
			}
			pIdx := len(pTok) - 1
			if strings.EqualFold(pTok[pIdx], "DPKG") && pIdx > 0 {
				pIdx--
			}
			pkg := strings.ToLower(strings.Trim(pTok[pIdx], "'\""))
			ver := strings.Trim(vTok[0], "'\",.;)")
			ver = strings.TrimPrefix(ver, "0:")
			if pkg == "" || ver == "" || ver == "0" || strings.HasPrefix(ver, "0~") || strings.ContainsAny(pkg, " /\t") {
				return "", "", false
			}
			return pkg, ver, true
		}
	}
	return "", "", false
}

func ParseDebianOvalXmlStreamGo(
	eco string,
	r io.Reader,
	bw *bufio.Writer,
	seenKeys map[uint64]struct{},
	maxRows int,
) int {
	dec := xml.NewDecoder(io.LimitReader(r, 192<<20))
	added := 0
	inDef := false
	curTag := ""
	var cves []string
	var titleStr string
	type pkgFix struct{ pkg, ver string }
	var fixes []pkgFix

	flushDef := func() {
		if len(cves) == 0 || len(fixes) == 0 {
			return
		}
		vSlug := slugCpeTokenGo(eco)
		for _, cid := range cves {
			for _, pf := range fixes {
				if added >= maxRows {
					return
				}
				compK := hashAdvDedupKey64Go(cid, eco, pf.pkg, "*", pf.ver)
				if _, dup := seenKeys[compK]; dup {
					continue
				}
				seenKeys[compK] = struct{}{}
				cpe := fmt.Sprintf("cpe:2.3:a:%s:%s:*:*:*:*:*:*:*:*", vSlug, slugCpeTokenGo(pf.pkg))
				summ := titleStr
				if summ == "" {
					summ = fmt.Sprintf("%s %s security advisory (%s)", eco, pf.pkg, cid)
				}
				rem := fmt.Sprintf("Upgrade %s (%s) to patched version >= %s", pf.pkg, eco, pf.ver)
				_, _ = fmt.Fprintf(
					bw,
					"%s\t%s\t%s\t%s\t*\t%s\t7.5\tHigh\tCWE-1104\t0\tUnknown\t0.15\t%s\t%s\tCC-BY-4.0\n",
					cleanTsvFieldGo(cid, 40),
					cleanTsvFieldGo(eco, 40),
					cleanTsvFieldGo(pf.pkg, 80),
					cleanTsvFieldGo(cpe, 140),
					cleanTsvFieldGo(pf.ver, 40),
					cleanTsvFieldGo(summ, 240),
					cleanTsvFieldGo(rem, 200),
				)
				added++
			}
		}
	}

	for added < maxRows {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch el := tok.(type) {
		case xml.StartElement:
			curTag = strings.ToLower(el.Name.Local)
			switch curTag {
			case "definition":
				inDef = true
				cves = cves[:0]
				fixes = fixes[:0]
				titleStr = ""
			case "reference":
				if inDef {
					var src, ref string
					for _, at := range el.Attr {
						if strings.EqualFold(at.Name.Local, "source") {
							src = at.Value
						} else if strings.EqualFold(at.Name.Local, "ref_id") {
							ref = at.Value
						}
					}
					if strings.EqualFold(src, "CVE") {
						if cid := extractCanonicalCveTokenGo(ref); cid != "" {
							cves = append(cves, cid)
						}
					}
				}
			case "criterion":
				if inDef {
					for _, at := range el.Attr {
						if strings.EqualFold(at.Name.Local, "comment") {
							if sp, fv, ok := parseDebianOvalCriterionCommentGo(at.Value); ok {
								fixes = append(fixes, pkgFix{pkg: sp, ver: fv})
							}
						}
					}
				}
			}
		case xml.CharData:
			if inDef && curTag == "title" && titleStr == "" {
				titleStr = strings.TrimSpace(string(el))
			}
		case xml.EndElement:
			if strings.EqualFold(el.Name.Local, "definition") && inDef {
				flushDef()
				inDef = false
			}
			curTag = ""
		}
	}
	return added
}

func streamDebianSecurityOvalGo(
	eco string,
	ovalURL string,
	bw *bufio.Writer,
	seenKeys map[uint64]struct{},
	maxRows int,
) int {
	uClean := strings.TrimSpace(ovalURL)
	if uClean == "" {
		uClean = debianEcoToOvalUrlGo(eco)
	}
	if uClean == "" {
		return 0
	}
	uParsed, err := url.Parse(uClean)
	if err != nil || uParsed == nil || uParsed.Hostname() == "" {
		return 0
	}
	allowed := []string{"www.debian.org", "debian.org"}
	if isLoopbackHostOrIPGo(uParsed.Hostname()) {
		allowed = append(allowed, uParsed.Hostname())
	}
	cli, cleanup, ok := buildScopedFeedHttpClientGo(allowed, []string{uClean}, 180*time.Second)
	if !ok || cli == nil {
		return 0
	}
	defer cleanup()
	req, rErr := http.NewRequest(http.MethodGet, uClean, nil)
	if rErr != nil {
		return 0
	}
	req.Header.Set("User-Agent", "DEADHAND-CleanRoom-Feed/0.1.0")
	resp, dErr := cli.Do(req)
	if dErr != nil {
		return 0
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0
	}
	bz := bzip2.NewReader(io.LimitReader(resp.Body, 48<<20))
	return ParseDebianOvalXmlStreamGo(eco, bz, bw, seenKeys, maxRows)
}

func mapAlasSeverityGo(raw string) (string, float64) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical":
		return "Critical", 9.4
	case "important", "high":
		return "High", 8.1
	case "medium", "moderate":
		return "Medium", 5.9
	case "low":
		return "Low", 3.7
	default:
		return "High", 7.5
	}
}

// ParseAmazonUpdateInfoXmlGo streams ALAS2 / ALAS2023 yum/dnf updateinfo.xml advisories
// into deduplicated binary/source RPM package rows with full epoch:version-release precision.
func ParseAmazonUpdateInfoXmlGo(
	eco string,
	r io.Reader,
	bw *bufio.Writer,
	seenKeys map[uint64]struct{},
	maxRows int,
) int {
	dec := xml.NewDecoder(io.LimitReader(r, 192<<20))
	added := 0
	inUpdate := false
	curTag := ""
	var alasID, titleStr, sevRaw string
	var cves []string
	var seenCve map[string]struct{}
	type rpmFix struct{ pkg, evr string }
	var pkgFixes []rpmFix
	var seenPkg map[string]struct{}

	flushUpdate := func() {
		if len(cves) == 0 || len(pkgFixes) == 0 {
			return
		}
		sev, cvss := mapAlasSeverityGo(sevRaw)
		vSlug := slugCpeTokenGo(eco)
		for _, cid := range cves {
			for _, pf := range pkgFixes {
				if added >= maxRows {
					return
				}
				compK := hashAdvDedupKey64Go(cid, eco, pf.pkg, "*", pf.evr)
				if _, dup := seenKeys[compK]; dup {
					continue
				}
				seenKeys[compK] = struct{}{}
				cpe := fmt.Sprintf("cpe:2.3:a:%s:%s:*:*:*:*:*:*:*:*", vSlug, slugCpeTokenGo(pf.pkg))
				summ := titleStr
				if summ == "" {
					if alasID != "" {
						summ = fmt.Sprintf("%s %s (%s) security update for %s", eco, alasID, cid, pf.pkg)
					} else {
						summ = fmt.Sprintf("%s security update for %s (%s)", eco, pf.pkg, cid)
					}
				}
				rem := fmt.Sprintf("Upgrade %s (%s) to patched RPM >= %s", pf.pkg, eco, pf.evr)
				_, _ = fmt.Fprintf(
					bw,
					"%s\t%s\t%s\t%s\t*\t%s\t%.1f\t%s\tCWE-1104\t0\tUnknown\t0.15\t%s\t%s\tCC-BY-4.0\n",
					cleanTsvFieldGo(cid, 40),
					cleanTsvFieldGo(eco, 40),
					cleanTsvFieldGo(pf.pkg, 80),
					cleanTsvFieldGo(cpe, 140),
					cleanTsvFieldGo(pf.evr, 48),
					cvss,
					sev,
					cleanTsvFieldGo(summ, 240),
					cleanTsvFieldGo(rem, 200),
				)
				added++
			}
		}
	}

	for added < maxRows {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch el := tok.(type) {
		case xml.StartElement:
			curTag = strings.ToLower(el.Name.Local)
			switch curTag {
			case "update":
				inUpdate = true
				alasID, titleStr, sevRaw = "", "", ""
				cves = cves[:0]
				pkgFixes = pkgFixes[:0]
				seenCve = make(map[string]struct{}, 8)
				seenPkg = make(map[string]struct{}, 16)
			case "reference":
				if inUpdate {
					var refType, refID, refHref string
					for _, at := range el.Attr {
						switch strings.ToLower(at.Name.Local) {
						case "type":
							refType = at.Value
						case "id":
							refID = at.Value
						case "href":
							refHref = at.Value
						}
					}
					if strings.EqualFold(refType, "cve") || strings.Contains(strings.ToUpper(refID), "CVE-") {
						cid := extractCanonicalCveTokenGo(refID)
						if cid == "" {
							cid = extractCanonicalCveTokenGo(refHref)
						}
						if cid != "" {
							if _, dup := seenCve[cid]; !dup && len(cves) < 128 {
								seenCve[cid] = struct{}{}
								cves = append(cves, cid)
							}
						}
					}
				}
			case "package":
				if inUpdate {
					var pName, pVer, pRel, pEpoch string
					for _, at := range el.Attr {
						switch strings.ToLower(at.Name.Local) {
						case "name":
							pName = strings.ToLower(strings.TrimSpace(at.Value))
						case "version":
							pVer = strings.TrimSpace(at.Value)
						case "release":
							pRel = strings.TrimSpace(at.Value)
						case "epoch":
							pEpoch = strings.TrimSpace(at.Value)
						}
					}
					if pName == "" || pVer == "" || pRel == "" ||
						strings.ContainsAny(pName, " /\t") ||
						strings.HasSuffix(pName, "-debuginfo") ||
						strings.HasSuffix(pName, "-debugsource") ||
						strings.Contains(pName, "-langpack-") {
						break
					}
					evr := pVer + "-" + pRel
					if pEpoch != "" && pEpoch != "0" {
						if epNum, epErr := strconv.Atoi(pEpoch); epErr == nil && epNum > 0 && epNum < 100 {
							evr = strconv.Itoa(epNum) + ":" + evr
						}
					}
					pk := pName + "|" + evr
					if _, dup := seenPkg[pk]; !dup && len(pkgFixes) < 256 {
						seenPkg[pk] = struct{}{}
						pkgFixes = append(pkgFixes, rpmFix{pkg: pName, evr: evr})
					}
				}
			}
		case xml.CharData:
			if !inUpdate {
				break
			}
			val := strings.TrimSpace(string(el))
			if val == "" {
				break
			}
			switch curTag {
			case "id":
				if alasID == "" {
					alasID = val
				}
			case "title":
				if titleStr == "" {
					titleStr = val
				}
			case "severity":
				if sevRaw == "" {
					sevRaw = val
				}
			}
		case xml.EndElement:
			if strings.EqualFold(el.Name.Local, "update") && inUpdate {
				flushUpdate()
				inUpdate = false
			}
			curTag = ""
		}
	}
	return added
}

func extractRepomdUpdateInfoHrefGo(r io.Reader) string {
	dec := xml.NewDecoder(io.LimitReader(r, 4<<20))
	inUpdateInfo := false
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch el := tok.(type) {
		case xml.StartElement:
			tag := strings.ToLower(el.Name.Local)
			if tag == "data" {
				inUpdateInfo = false
				for _, at := range el.Attr {
					if strings.EqualFold(at.Name.Local, "type") && strings.EqualFold(strings.TrimSpace(at.Value), "updateinfo") {
						inUpdateInfo = true
					}
				}
			} else if inUpdateInfo && tag == "location" {
				for _, at := range el.Attr {
					if strings.EqualFold(at.Name.Local, "href") {
						clean := path.Clean(strings.TrimPrefix(strings.TrimSpace(at.Value), "/"))
						if clean != "" && clean != "." && !strings.HasPrefix(clean, "..") &&
							(strings.HasSuffix(clean, ".xml.gz") || strings.HasSuffix(clean, ".xml")) {
							return clean
						}
					}
				}
			}
		case xml.EndElement:
			if strings.EqualFold(el.Name.Local, "data") {
				inUpdateInfo = false
			}
		}
	}
	return ""
}

func streamAmazonLinuxAlasGo(
	eco string,
	mirrorListURL string,
	bw *bufio.Writer,
	seenKeys map[uint64]struct{},
	maxRows int,
) int {
	uClean := strings.TrimSpace(mirrorListURL)
	if uClean == "" {
		if strings.TrimSpace(eco) == "Amazon Linux:2023" {
			uClean = defaultAmazonLinux2023MirrorURLGo
		} else {
			uClean = defaultAmazonLinux2MirrorURLGo
		}
	}
	uParsed, err := url.Parse(uClean)
	if err != nil || uParsed == nil || uParsed.Hostname() == "" {
		return 0
	}
	allowed := []string{"cdn.amazonlinux.com", "*.amazonlinux.com", "*.amazonaws.com"}
	if isLoopbackHostOrIPGo(uParsed.Hostname()) {
		allowed = append(allowed, uParsed.Hostname())
	}
	cli, cleanup, ok := buildScopedFeedHttpClientGo(allowed, []string{uClean}, 180*time.Second)
	if !ok || cli == nil {
		return 0
	}
	defer cleanup()

	getBody := func(targetURL string, maxB int64) ([]byte, bool) {
		req, rErr := http.NewRequest(http.MethodGet, targetURL, nil)
		if rErr != nil {
			return nil, false
		}
		req.Header.Set("User-Agent", "DEADHAND-CleanRoom-Feed/0.1.0")
		resp, dErr := cli.Do(req)
		if dErr != nil {
			return nil, false
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, false
		}
		b, ioErr := io.ReadAll(io.LimitReader(resp.Body, maxB))
		return b, ioErr == nil && len(b) > 0
	}

	mirrorRaw, okM := getBody(uClean, 64*1024)
	if !okM {
		return 0
	}
	baseURL := ""
	for _, rawLn := range strings.Split(string(mirrorRaw), "\n") {
		ln := strings.TrimSpace(rawLn)
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		ln = strings.ReplaceAll(ln, "$basearch", "x86_64")
		baseURL = strings.TrimRight(ln, "/")
		break
	}
	if baseURL == "" {
		return 0
	}
	baseParsed, bErr := url.Parse(baseURL)
	if bErr != nil || baseParsed == nil || baseParsed.Hostname() == "" {
		return 0
	}
	isBaseLo := isLoopbackHostOrIPGo(baseParsed.Hostname()) && isLoopbackHostOrIPGo(uParsed.Hostname())
	if !strings.EqualFold(baseParsed.Scheme, "https") && !(isBaseLo && strings.EqualFold(baseParsed.Scheme, "http")) {
		return 0
	}
	if !isBaseLo && isUnsafeTargetReconGo(baseURL+"/repodata/repomd.xml", allowed, nil, false, getSocketProxyUrlGo() != "") {
		return 0
	}
	repomdRaw, okR := getBody(baseURL+"/repodata/repomd.xml", 2<<20)
	if !okR {
		return 0
	}
	updHref := extractRepomdUpdateInfoHrefGo(strings.NewReader(string(repomdRaw)))
	if updHref == "" {
		return 0
	}
	updURL := baseURL + "/" + updHref
	reqU, rErr := http.NewRequest(http.MethodGet, updURL, nil)
	if rErr != nil {
		return 0
	}
	reqU.Header.Set("User-Agent", "DEADHAND-CleanRoom-Feed/0.1.0")
	respU, dErr := cli.Do(reqU)
	if dErr != nil {
		return 0
	}
	defer respU.Body.Close()
	if respU.StatusCode != http.StatusOK {
		return 0
	}
	lim := io.LimitReader(respU.Body, 48<<20)
	if strings.HasSuffix(strings.ToLower(updHref), ".gz") {
		gz, gErr := gzip.NewReader(lim)
		if gErr != nil {
			return 0
		}
		defer gz.Close()
		return ParseAmazonUpdateInfoXmlGo(eco, gz, bw, seenKeys, maxRows)
	}
	return ParseAmazonUpdateInfoXmlGo(eco, lim, bw, seenKeys, maxRows)
}
