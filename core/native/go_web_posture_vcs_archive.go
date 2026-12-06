// SPECTRE Native Go VCS Metadata & Range Archive Signature Verifiers (ABI=1000)
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

var (
	reVcsRemoteUrlGo = regexp.MustCompile(`url\s*=\s*([^\r\n]+)`)
	reVcsBranchGo    = regexp.MustCompile(`\[branch\s+"([^"]+)"\]`)
	reVcsReflogShaGo = regexp.MustCompile(`[0-9a-f]{40}\s+[0-9a-f]{40}`)
	reVcsReflogRowGo = regexp.MustCompile(`\s([0-9a-f]{40})\s+([^\r\n<]+<[^>]+>)`)
)

func isHtmlLikeVcsBodyGo(contentType string, body string) bool {
	ctLow := strings.ToLower(contentType)
	if strings.Contains(ctLow, "html") {
		return true
	}
	head := body
	if len(head) > 2048 {
		head = head[:2048]
	}
	low := strings.ToLower(strings.TrimSpace(head))
	return strings.HasPrefix(low, "<!doctype") ||
		strings.HasPrefix(low, "<html") ||
		strings.Contains(low, "<html") ||
		strings.Contains(low, "<head") ||
		strings.Contains(low, "<body")
}

func (e *webPostureBatchEngine) auditVcsMetadataGo(baseURL string) {
	var vcsCal *postureCalProfileGo
	getCal := func() postureCalProfileGo {
		if vcsCal == nil {
			c, _ := e.calibrateDualPathGo(baseURL, "/.git/spectre-nonexistent-99182", "/.git/spectre-nonexistent-44129")
			vcsCal = &c
		}
		return *vcsCal
	}

	cfgURL := baseURL + "/.git/config"
	stCfg, hdrCfg, bCfg := e.fetchGo(false, "GET", cfgURL, nil, nil, 16384)
	sCfg := string(bCfg)
	if stCfg == 200 &&
		!isHtmlLikeVcsBodyGo(hdrCfg.Get("Content-Type"), sCfg) &&
		strings.Contains(sCfg, "[core]") &&
		strings.Contains(sCfg, "repositoryformatversion") &&
		!isPostureSoft200Go(stCfg, sCfg, getCal()) {
		var remotes, branches []string
		for _, m := range reVcsRemoteUrlGo.FindAllStringSubmatch(sCfg, 4) {
			if len(m) > 1 {
				remotes = append(remotes, strings.TrimSpace(m[1]))
			}
		}
		for _, m := range reVcsBranchGo.FindAllStringSubmatch(sCfg, 5) {
			if len(m) > 1 {
				branches = append(branches, strings.TrimSpace(m[1]))
			}
		}
		remLbl := strings.Join(remotes, ", ")
		if remLbl == "" {
			remLbl = "local"
		}
		e.addFindingGo(WebPostureFindingGo{
			Agent:       "SPECTRE-Protocol (VCS-Auditor)",
			Title:       "[CONFIRMED] Exposed Git Configuration File (/.git/config)",
			Category:    "Source Control Metadata Exposure",
			Severity:    "Critical",
			CVSS:        9.1,
			Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
			CWE:         "CWE-538",
			OWASP:       "A05:2021 - Security Misconfiguration",
			Asset:       cfgURL,
			Evidence:    fmt.Sprintf("Remotes: %s | Branches: %s", remLbl, strings.Join(branches, ", ")),
			Description: "Veb-serverda /.git/config fayli ochiq qoldirilgan.",
			Remediation: "Veb-server konfiguratsiyasida /.git katalogiga kirishni to'liq taqiqlang.",
			QoD:         95,
		})
	}

	logsURL := baseURL + "/.git/logs/HEAD"
	stLog, hdrLog, bLog := e.fetchGo(false, "GET", logsURL, nil, nil, 24576)
	sLog := string(bLog)
	if stLog == 200 &&
		!isHtmlLikeVcsBodyGo(hdrLog.Get("Content-Type"), sLog) &&
		reVcsReflogShaGo.MatchString(sLog) &&
		!isPostureSoft200Go(stLog, sLog, getCal()) {
		matches := reVcsReflogRowGo.FindAllStringSubmatch(sLog, 32)
		var samples []string
		for i := 0; i < len(matches) && i < 4; i++ {
			sha8 := matches[i][1]
			if len(sha8) > 8 {
				sha8 = sha8[:8]
			}
			samples = append(samples, fmt.Sprintf("%s (%s)", sha8, strings.TrimSpace(matches[i][2])))
		}
		e.addFindingGo(WebPostureFindingGo{
			Agent:       "SPECTRE-Protocol (VCS-Auditor)",
			Title:       "[CONFIRMED] Exposed Git Commit Reflog (/.git/logs/HEAD)",
			Category:    "Source Control History Exposure",
			Severity:    "High",
			CVSS:        7.5,
			Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
			CWE:         "CWE-538",
			OWASP:       "A05:2021 - Security Misconfiguration",
			Asset:       logsURL,
			Evidence:    fmt.Sprintf("Commits (%d): %s", len(matches), strings.Join(samples, ", ")),
			Description: "/.git/logs/HEAD commit tarix fayli tashqi tarmoqqa ochiq qoldirilgan.",
			Remediation: "Production muhitidan .git katalogini olib tashlang.",
			QoD:         95,
		})
	}
}

func (e *webPostureBatchEngine) auditArchiveRangeHeadersGo(tgt WebPostureTargetGo, baseURL string) {
	apex := strings.ToLower(strings.TrimSpace(tgt.ApexDomain))
	if apex == "" {
		if pu, err := url.Parse(baseURL); err == nil {
			apex = strings.ToLower(pu.Hostname())
		}
	}
	brand := strings.SplitN(apex, ".", 2)[0]
	type archCandGo struct {
		path string
		sig  []byte
		fmt  string
	}
	zipMagic := []byte{0x50, 0x4b, 0x03, 0x04}
	gzipMagic := []byte{0x1f, 0x8b, 0x08}
	cands := []archCandGo{
		{"/backup.zip", zipMagic, "ZIP Archive"},
		{"/backup.tar.gz", gzipMagic, "GZIP Archive"},
		{"/db.sql", []byte("-- MySQL dump"), "MySQL Database Dump"},
		{"/db.sql.gz", gzipMagic, "GZIP SQL Archive"},
		{"/database.sqlite", []byte("SQLite format 3"), "SQLite3 Database File"},
		{"/www.zip", zipMagic, "ZIP Archive"},
		{"/site.zip", zipMagic, "ZIP Archive"},
		{"/dump.sql", []byte("-- PostgreSQL database dump"), "PostgreSQL Database Dump"},
	}
	if brand != "" && brand != "backup" && brand != "www" && brand != "site" {
		cands = append(cands,
			archCandGo{"/" + brand + ".zip", zipMagic, "ZIP Archive"},
			archCandGo{"/" + brand + ".sql.gz", gzipMagic, "GZIP SQL Archive"},
		)
	}
	rangeHdrs := map[string]string{
		"Range":           "bytes=0-63",
		"Accept-Encoding": "identity",
	}
	for _, c := range cands {
		fullU := baseURL + c.path
		st, hdr, bHead := e.fetchGo(false, "GET", fullU, rangeHdrs, nil, 64)
		if (st != 200 && st != 206) || len(bHead) < 8 {
			continue
		}
		ct := strings.ToLower(hdr.Get("Content-Type"))
		ce := strings.ToLower(hdr.Get("Content-Encoding"))
		if strings.Contains(ct, "text/html") || strings.Contains(ct, "application/json") || ce == "gzip" {
			continue
		}
		trimLow := bytes.ToLower(bytes.TrimSpace(bHead))
		if bytes.HasPrefix(trimLow, []byte("<!doctype")) || bytes.HasPrefix(trimLow, []byte("<html")) ||
			bytes.HasPrefix(trimLow, []byte("<head")) || bytes.HasPrefix(trimLow, []byte("<body")) ||
			bytes.HasPrefix(trimLow, []byte("<script")) || bytes.HasPrefix(trimLow, []byte("{")) {
			continue
		}
		head48 := bHead
		if len(head48) > 48 {
			head48 = head48[:48]
		}
		matched := bytes.HasPrefix(bHead, c.sig) ||
			(bytes.HasPrefix(c.sig, []byte("--")) && bytes.Contains(head48, c.sig))
		if matched {
			samp := bHead
			if len(samp) > 16 {
				samp = samp[:16]
			}
			e.addFindingGo(WebPostureFindingGo{
				Agent:       "SPECTRE-Protocol (MagicByte-Verifier)",
				Title:       fmt.Sprintf("[CONFIRMED] Binary-Verified Exposed Archive / DB (%s — %s)", c.path, c.fmt),
				Category:    "Sensitive Backup Exposure",
				Severity:    "Critical",
				CVSS:        9.1,
				Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
				CWE:         "CWE-530",
				OWASP:       "A05:2021 - Security Misconfiguration",
				Asset:       fullU,
				Evidence:    fmt.Sprintf("HTTP %d | Content-Type: %s | Verified Magic Bytes: %q (%s)", st, ct, string(samp), c.fmt),
				Description: "HTTP Range (0-63 bayt, identity encoding) tekshiruvi orqali veb-serverda zaxira arxiv fayli ochiq qolgani tasdiqlandi.",
				Remediation: "Zaxira nusxalarini (.zip, .sql, .gz, .sqlite) veb-serverning ommaviy katalogidan olib tashlang.",
				QoD:         95,
			})
		}
	}
}
