// DEADHAND Native Go VCS Metadata & Range Archive Signature Verifiers (ABI=1000)
// SPDX-License-Identifier: MIT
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

func redactVcsRemoteCredentialsGo(rawRemote string) string {
	r := strings.TrimSpace(rawRemote)
	if r == "" || !strings.Contains(r, "@") {
		return r
	}
	if strings.Contains(r, "://") {
		if pu, err := url.Parse(r); err == nil && pu != nil && pu.User != nil {
			pu.User = nil
			return pu.Scheme + "://***:***@" + pu.Host + pu.RequestURI()
		}
		if schemeIdx := strings.Index(r, "://"); schemeIdx > 0 {
			rest := r[schemeIdx+3:]
			atIdx := strings.IndexByte(rest, '@')
			slashIdx := strings.IndexByte(rest, '/')
			if atIdx > 0 && (slashIdx < 0 || atIdx < slashIdx) {
				return r[:schemeIdx+3] + "***:***@" + rest[atIdx+1:]
			}
		}
	}
	return r
}

func (e *webPostureBatchEngine) auditVcsMetadataGo(baseURL string) {
	var vcsCal *postureCalProfileGo
	getCal := func() postureCalProfileGo {
		if vcsCal == nil {
			c, _ := e.calibrateDualPathGo(baseURL, "/.git/deadhand-nonexistent-99182", "/.git/deadhand-nonexistent-44129")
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
				remotes = append(remotes, redactVcsRemoteCredentialsGo(m[1]))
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
			Agent:       "DEADHAND-Protocol (VCS-Auditor)",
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
			Agent:       "DEADHAND-Protocol (VCS-Auditor)",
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
				Agent:       "DEADHAND-Protocol (MagicByte-Verifier)",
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

var (
	reDirListingTitleGo = regexp.MustCompile(`(?is)<(?:title|h1)[^>]*>\s*(?:index\s+of\s+/|listing\s+directory\b|directory\s+listing\s+for\b)`)
	reDirListingHrefGo  = regexp.MustCompile(`(?is)\bhref\s*=\s*["']([^"'?#]+)["']`)
)

func (e *webPostureBatchEngine) auditDiscoveredSensitiveEndpointsGo(tgt WebPostureTargetGo, baseURL string) {
	baseTrim := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if baseTrim == "" {
		return
	}
	var calProf *postureCalProfileGo
	getCal := func() postureCalProfileGo {
		if calProf == nil {
			c, _ := e.calibrateDualPathGo(baseTrim, "/deadhand-nonexistent-99182", "/deadhand-nonexistent-44129")
			calProf = &c
		}
		return *calProf
	}

	seenU := make(map[string]bool)
	queue := make([]string, 0, 36)
	pushCand := func(rawU string) {
		u := strings.TrimSpace(rawU)
		if u == "" {
			return
		}
		if strings.HasPrefix(u, "/") {
			u = baseTrim + u
		}
		if u == baseTrim || u == baseTrim+"/" || !strings.HasPrefix(strings.ToLower(u), strings.ToLower(baseTrim)+"/") {
			return
		}
		uClean := strings.SplitN(u, "?", 2)[0]
		if !seenU[uClean] && len(queue) < 40 {
			seenU[uClean] = true
			queue = append(queue, uClean)
		}
	}
	for _, ep := range tgt.Endpoints {
		pushCand(ep)
	}
	if len(queue) == 0 {
		return
	}

	kdbxMagic := []byte{0x03, 0xd9, 0xa2, 0x9a}
	rangeHdrs := map[string]string{"Range": "bytes=0-63", "Accept-Encoding": "identity"}

	for idx := 0; idx < len(queue) && idx < 40; idx++ {
		u := queue[idx]
		pu, err := url.Parse(u)
		if err != nil || pu == nil {
			continue
		}
		pRaw := pu.Path
		pLow := strings.ToLower(pRaw)

		if strings.HasSuffix(pLow, ".kdbx") || strings.HasSuffix(pLow, ".kdb") {
			stK, hdrK, bK := e.fetchGo(false, "GET", u, rangeHdrs, nil, 64)
			ctK := strings.ToLower(hdrK.Get("Content-Type"))
			if (stK == 200 || stK == 206) && len(bK) >= 8 && !strings.Contains(ctK, "text/html") && bytes.HasPrefix(bK, kdbxMagic) {
				e.addFindingGo(WebPostureFindingGo{
					Agent:       "DEADHAND-Protocol (MagicByte-Verifier)",
					Title:       fmt.Sprintf("[CONFIRMED] Binary-Verified Exposed KeePass Database (%s)", pRaw),
					Category:    "Sensitive Backup Exposure",
					Severity:    "Critical",
					CVSS:        9.1,
					Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
					CWE:         "CWE-530",
					OWASP:       "A05:2021 - Security Misconfiguration",
					Asset:       u,
					Evidence:    fmt.Sprintf("HTTP %d | Content-Type: %s | Verified KDBX Signature: %x", stK, ctK, bK[:8]),
					Description: "Veb-serverda KeePass parollar bazasi (.kdbx) autentifikatsiyasiz yuklab olish uchun ochiq qoldirilgan.",
					Remediation: "Maxfiy .kdbx parol bazasini veb-katalogdan darhol o'chiring va ichidagi barcha hisob ma'lumotlarini yangilang.",
					QoD:         98,
				})
			}
			continue
		}

		isDirCand := strings.HasSuffix(pLow, "/") ||
			pLow == "/ftp" || pLow == "/backups" || pLow == "/backup" ||
			pLow == "/uploads" || pLow == "/files" || pLow == "/logs" ||
			pLow == "/support/logs" || pLow == "/encryptionkeys"
		if isDirCand && strings.Count(strings.Trim(pLow, "/"), "/") <= 3 {
			stD, hdrD, bD := e.fetchGo(false, "GET", u, nil, nil, 32768)
			sD := string(bD)
			ctD := strings.ToLower(hdrD.Get("Content-Type"))
			if stD == 200 && len(bD) >= 32 && !isPostureSoft200Go(stD, sD, getCal()) {
				isHtmlDir := reDirListingTitleGo.MatchString(sD) || strings.Contains(strings.ToLower(sD), "[to parent directory]")
				isJsonDir := strings.Contains(ctD, "application/json") && strings.HasPrefix(strings.TrimSpace(sD), "[") &&
					(strings.Contains(sD, ".bak\"") || strings.Contains(sD, ".kdbx\"") || strings.Contains(sD, ".yml\"") || strings.Contains(sD, ".pem\"") || strings.Contains(sD, ".key\""))
				if isHtmlDir || isJsonDir {
					var listed []string
					for _, hm := range reDirListingHrefGo.FindAllStringSubmatch(sD, 30) {
						if len(hm) < 2 {
							continue
						}
						href := strings.TrimSpace(hm[1])
						if href == "" || href == "/" || href == "../" || strings.HasPrefix(href, "?") || strings.HasPrefix(href, "http") {
							continue
						}
						baseDirU := u
						if !strings.HasSuffix(baseDirU, "/") {
							baseDirU += "/"
						}
						childU := resolvePostureRefURLGo(baseDirU, href)
						if childU != "" {
							chLow := strings.ToLower(childU)
							if len(listed) < 6 {
								listed = append(listed, href)
							}
							if strings.HasSuffix(chLow, ".kdbx") || strings.HasSuffix(chLow, ".kdb") ||
								strings.HasSuffix(chLow, ".bak") || strings.HasSuffix(chLow, ".old") ||
								strings.HasSuffix(chLow, ".sql") || strings.HasSuffix(chLow, ".pem") ||
								strings.HasSuffix(chLow, ".key") {
								pushCand(childU)
							}
						}
					}
					evItems := strings.Join(listed, ", ")
					if evItems == "" {
						evItems = "verified directory index"
					}
					e.addFindingGo(WebPostureFindingGo{
						Agent:       "DEADHAND-Web (Surface-Auditor)",
						Title:       fmt.Sprintf("[CONFIRMED] Open Directory Listing Enabled (%s)", pRaw),
						Category:    "Storage / Bucket Exposure",
						Severity:    "High",
						CVSS:        7.5,
						Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
						CWE:         "CWE-548",
						OWASP:       "A05:2021 - Security Misconfiguration",
						Asset:       u,
						Evidence:    fmt.Sprintf("HTTP 200 Directory Index (%s): %s", pRaw, evItems),
						Description: "Veb-server katalogida fayllar ro'yxati (Directory Listing / serve-index) ochiq qoldirilgan.",
						Remediation: "Veb-server yoki Express/serve-index konfiguratsiyasida katalog ko'rishni (autoindex off) o'chiring.",
						QoD:         95,
					})
				}
			}
			continue
		}

		isBakCand := (strings.HasSuffix(pLow, ".bak") || strings.HasSuffix(pLow, ".old") ||
			strings.HasSuffix(pLow, ".orig") || strings.HasSuffix(pLow, ".save") ||
			strings.HasSuffix(pLow, ".sql") || strings.HasSuffix(pLow, ".pem") ||
			strings.HasSuffix(pLow, ".key")) && !strings.HasSuffix(pLow, ".js.map")
		if isBakCand {
			stB, hdrB, bB := e.fetchGo(false, "GET", u, nil, nil, 16384)
			sB := string(bB)
			if stB == 200 && len(bB) >= 16 && !isHtmlLikeVcsBodyGo(hdrB.Get("Content-Type"), sB) &&
				!isPostureSoft200Go(stB, sB, getCal()) && !isAuthzErrorEnvelopeGo(sB) {
				lowHead := strings.ToLower(strings.TrimSpace(sB))
				if len(lowHead) < 256 && (strings.Contains(lowHead, "only .md and .pdf") ||
					strings.Contains(lowHead, "not found") || strings.Contains(lowHead, "forbidden") ||
					strings.Contains(lowHead, "access denied")) {
					continue
				}
				if (strings.HasSuffix(pLow, ".key") || strings.HasSuffix(pLow, ".pem")) &&
					!strings.Contains(sB, "PRIVATE KEY-----") &&
					(strings.Contains(sB, "BEGIN PGP PUBLIC KEY BLOCK") ||
						strings.Contains(sB, "BEGIN PUBLIC KEY-----") ||
						strings.Contains(sB, "BEGIN CERTIFICATE-----")) {
					continue
				}
				sevB, cvssB := "High", 7.5
				if strings.Contains(sB, "PRIVATE KEY-----") || strings.HasPrefix(sB, "SQLite format 3") ||
					strings.Contains(sB, "-- MySQL dump") || strings.Contains(sB, "-- PostgreSQL database dump") {
					sevB, cvssB = "Critical", 9.1
				}
				snip := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(strings.ToValidUTF8(sB, ""), "\r", " "), "\n", " "))
				if len(snip) > 96 {
					snip = truncateValidUTF8Go(snip, 96)
				}
				e.addFindingGo(WebPostureFindingGo{
					Agent:       "DEADHAND-Protocol (Backup-Verifier)",
					Title:       fmt.Sprintf("[CONFIRMED] Exposed Backup / Sensitive Artifact (%s)", pRaw),
					Category:    "Sensitive Backup Exposure",
					Severity:    sevB,
					CVSS:        cvssB,
					Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
					CWE:         "CWE-530",
					OWASP:       "A05:2021 - Security Misconfiguration",
					Asset:       u,
					Evidence:    fmt.Sprintf("HTTP 200 (%dB, %s) | Preview: %s", len(bB), hdrB.Get("Content-Type"), snip),
					Description: "Veb-serverda zaxira yoki kalit fayli (.bak/.old/.sql/.pem) autentifikatsiyasiz ochiq qoldirilgan.",
					Remediation: "Zaxira va kalit fayllarini ommaviy veb-katalogdan olib tashlang hamda serverda .* / *.bak so'rovlarini bloklang.",
					QoD:         94,
				})
			}
			continue
		}

		if strings.HasSuffix(pLow, "/metrics") || strings.HasSuffix(pLow, "/actuator/prometheus") {
			stM, hdrM, bM := e.fetchGo(false, "GET", u, nil, nil, 16384)
			sM := string(bM)
			if stM == 200 && len(bM) >= 24 && !isHtmlLikeVcsBodyGo(hdrM.Get("Content-Type"), sM) &&
				strings.Contains(sM, "# HELP ") && strings.Contains(sM, "# TYPE ") {
				e.addFindingGo(WebPostureFindingGo{
					Agent:       "DEADHAND-Web (Infra-Auditor)",
					Title:       fmt.Sprintf("[CONFIRMED] Exposed Prometheus /metrics Telemetry (%s)", pRaw),
					Category:    "Observability Exposure",
					Severity:    "Medium",
					CVSS:        5.3,
					Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
					CWE:         "CWE-200",
					OWASP:       "A05:2021 - Security Misconfiguration",
					Asset:       u,
					Evidence:    fmt.Sprintf("HTTP 200 Prometheus Telemetry (%dB) at %s", len(bM), u),
					Description: "Prometheus /metrics endpointi ichki jarayon, xotira va servis metrikalarini autentifikatsiyasiz oshkor qilmoqda.",
					Remediation: "/metrics yo'lini faqat ichki monitoring tarmog'iga cheklang yoki autentifikatsiya o'rnating.",
					QoD:         96,
				})
			}
			continue
		}

		if strings.Contains(pLow, "/.env") {
			stE, hdrE, bE := e.fetchGo(false, "GET", u, nil, nil, 16384)
			sE := string(bE)
			if stE == 200 && len(bE) >= 16 && !isHtmlLikeVcsBodyGo(hdrE.Get("Content-Type"), sE) && !isPostureSoft200Go(stE, sE, getCal()) {
				upE := strings.ToUpper(sE)
				if strings.Contains(upE, "DB_PASSWORD=") || strings.Contains(upE, "DATABASE_URL=") ||
					strings.Contains(upE, "APP_KEY=") || strings.Contains(upE, "SECRET_KEY=") ||
					strings.Contains(upE, "JWT_SECRET=") || strings.Contains(upE, "AWS_SECRET") {
					e.addFindingGo(WebPostureFindingGo{
						Agent:       "DEADHAND-Web (Config-Auditor)",
						Title:       fmt.Sprintf("[CONFIRMED] Exposed Environment Configuration File (%s)", pRaw),
						Category:    "Configuration Exposure",
						Severity:    "Critical",
						CVSS:        9.1,
						Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
						CWE:         "CWE-538",
						OWASP:       "A05:2021 - Security Misconfiguration",
						Asset:       u,
						Evidence:    fmt.Sprintf("HTTP 200 Verified Dotenv Secrets (%dB) at %s", len(bE), pRaw),
						Description: "Veb-serverda .env muhit konfiguratsiya fayli maxfiy kalitlar bilan birga ochiq qoldirilgan.",
						Remediation: "Server konfiguratsiyasida barcha nuqtali (.*) fayllarga kirishni bloklang va oshkor bo'lgan kalitlarni yangilang.",
						QoD:         98,
					})
				}
			}
			continue
		}

		if (strings.HasSuffix(pLow, "/.git/head") || strings.HasSuffix(pLow, "/.git/config")) &&
			pLow != "/.git/config" {
			stG, hdrG, bG := e.fetchGo(false, "GET", u, nil, nil, 8192)
			sG := strings.TrimSpace(string(bG))
			if stG == 200 && !isHtmlLikeVcsBodyGo(hdrG.Get("Content-Type"), sG) &&
				(strings.HasPrefix(sG, "ref: refs/") || (strings.Contains(sG, "[core]") && strings.Contains(sG, "repositoryformatversion"))) {
				e.addFindingGo(WebPostureFindingGo{
					Agent:       "DEADHAND-Web (VCS-Auditor)",
					Title:       fmt.Sprintf("[CONFIRMED] Exposed .git Repository Metadata (%s)", pRaw),
					Category:    "Source Code Exposure",
					Severity:    "High",
					CVSS:        7.5,
					Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
					CWE:         "CWE-538",
					OWASP:       "A05:2021 - Security Misconfiguration",
					Asset:       u,
					Evidence:    fmt.Sprintf("HTTP 200 Git Metadata (%dB) at %s", len(sG), pRaw),
					Description: "Ommaviy veb-yo'lda .git versiyalar boshqaruvi metama'lumotlari ochiq qoldirilgan.",
					Remediation: "Veb-serverda /.git/ katalogiga barcha tashqi so'rovlarni taqiqlang.",
					QoD:         98,
				})
			}
			continue
		}

		if strings.HasSuffix(pLow, "/actuator/env") || strings.HasSuffix(pLow, "/actuator/configprops") {
			stA, hdrA, bA := e.fetchGo(false, "GET", u, nil, nil, 32768)
			sA := string(bA)
			ctA := strings.ToLower(hdrA.Get("Content-Type"))
			if stA == 200 && strings.Contains(ctA, "json") &&
				(strings.Contains(sA, `"propertySources"`) || strings.Contains(sA, `"contexts"`)) {
				e.addFindingGo(WebPostureFindingGo{
					Agent:       "DEADHAND-Web (Actuator-Auditor)",
					Title:       fmt.Sprintf("[CONFIRMED] Exposed Spring Boot Actuator Configuration (%s)", pRaw),
					Category:    "Diagnostic Endpoint Exposure",
					Severity:    "High",
					CVSS:        8.2,
					Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
					CWE:         "CWE-215",
					OWASP:       "A05:2021 - Security Misconfiguration",
					Asset:       u,
					Evidence:    fmt.Sprintf("HTTP 200 Actuator JSON (%dB) at %s", len(bA), pRaw),
					Description: "Spring Boot Actuator diagnostika endpointi server muhit o'zgaruvchilari va konfiguratsiyasini oshkor qilmoqda.",
					Remediation: "management.endpoints.web.exposure.include sozlamasidan env va configprops yo'llarini olib tashlang.",
					QoD:         97,
				})
			}
		}
	}
}
