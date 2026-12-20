// DEADHAND Native Go CMS & Enterprise Diagnostic Posture Checks (ABI=1000)
// SPDX-License-Identifier: MIT
package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

var (
	rePostureMoodleVerGo  = regexp.MustCompile(`===\s*([345]\.\d+(?:\.\d+)?)\s*===`)
	rePostureGrafanaVerGo = regexp.MustCompile(`^\d+\.\d+`)
	rePostureWordDleGo    = regexp.MustCompile(`(?i)\bdle\b`)
)

func (e *webPostureBatchEngine) isAssetConfirmedGo(rawURL string) bool {
	cl := strings.TrimRight(strings.ToLower(strings.SplitN(strings.TrimSpace(rawURL), "?", 2)[0]), "/")
	return e.existingConf[cl]
}

func (e *webPostureBatchEngine) runCmsChecksForTargetGo(
	tgt WebPostureTargetGo,
	baseURL string,
	hd *WebPostureHostDataGo,
) {
	pu, err := url.Parse(baseURL)
	if err != nil || pu.Host == "" {
		return
	}
	hostLbl := pu.Hostname()
	if hostLbl == "" {
		hostLbl = baseURL
	}
	netlocLbl := pu.Host
	if netlocLbl == "" {
		netlocLbl = baseURL
	}
	techBlob := strings.ToLower(tgt.Title + " " + tgt.Server + " " + tgt.TechStack)

	cal, ok := e.calibrateDualPathGo(baseURL, "/deadhand-cal-nvt-8821", "/deadhand-cal-nvt-9932")
	if !ok {
		return
	}

	if (strings.Contains(techBlob, "wordpress") || strings.Contains(techBlob, "wp-")) &&
		!e.isAssetConfirmedGo(baseURL+"/wp-json/wp/v2/users") {
		st, _, bWp := e.fetchGo(false, "GET", baseURL+"/wp-json/wp/v2/users?per_page=5", nil, nil, 32768)
		sWp := string(bWp)
		if !isPostureSoft200Go(st, sWp, cal) &&
			strings.HasPrefix(strings.TrimSpace(sWp), "[") &&
			strings.Contains(sWp, `"slug"`) {
			var arr []map[string]any
			if json.Unmarshal(bWp, &arr) == nil {
				var slugs []string
				for _, uObj := range arr {
					if sv, okS := uObj["slug"].(string); okS && sv != "" {
						slugs = append(slugs, sv)
					}
				}
				if len(slugs) > 0 {
					shown := slugs
					if len(shown) > 6 {
						shown = shown[:6]
					}
					e.addFindingGo(WebPostureFindingGo{
						Agent:       "DEADHAND-Web",
						Title:       fmt.Sprintf("[CONFIRMED] WordPress REST API User Enumeration (%s)", hostLbl),
						Category:    "Information Disclosure",
						Severity:    "Medium",
						CVSS:        5.3,
						Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
						CWE:         "CWE-200",
						OWASP:       "A01:2021 - Broken Access Control",
						Asset:       baseURL + "/wp-json/wp/v2/users",
						Evidence:    fmt.Sprintf("Exposed User Slugs (%d): %s", len(slugs), strings.Join(shown, ", ")),
						Description: "WordPress REST API foydalanuvchi loginlarini autentifikatsiyasiz oshkor qilmoqda.",
						Remediation: "`rest_endpoints` filtrida `/wp/v2/users` yo'lini anonim foydalanuvchilar uchun yoping.",
						QoD:         95,
					})
				}
			}
		}

		xmlBody := []byte(`<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName><params></params></methodCall>`)
		stXr, _, bXr := e.fetchGo(
			false, "POST", baseURL+"/xmlrpc.php",
			map[string]string{"Content-Type": "text/xml"}, xmlBody, 32768,
		)
		sXr := string(bXr)
		if stXr == 200 && strings.Contains(sXr, "wp.getUsersBlogs") && strings.Contains(sXr, "system.multicall") {
			e.addFindingGo(WebPostureFindingGo{
				Agent:       "DEADHAND-Web",
				Title:       fmt.Sprintf("[CONFIRMED] WordPress XML-RPC Multicall Surface Enabled (%s)", hostLbl),
				Category:    "Authentication Surface Posture",
				Severity:    "Low",
				CVSS:        3.7,
				Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
				CWE:         "CWE-307",
				OWASP:       "A07:2021 - Identification and Authentication Failures",
				Asset:       baseURL + "/xmlrpc.php",
				Evidence:    "XML-RPC methods active: system.multicall, wp.getUsersBlogs",
				Description: "WordPress xmlrpc.php multicall autentifikatsiya va pingback yuzasini kengaytiradi.",
				Remediation: "Veb-server darajasida `/xmlrpc.php` ga kirishni cheklang.",
				QoD:         90,
			})
		}
	}

	if strings.Contains(techBlob, "moodle") || strings.Contains(strings.ToLower(baseURL), "moodle") {
		stMd, _, bMd := e.fetchGo(false, "GET", baseURL+"/lib/upgrade.txt", nil, nil, 24576)
		sMd := string(bMd)
		head800 := sMd
		if len(head800) > 800 {
			head800 = head800[:800]
		}
		head600 := sMd
		if len(head600) > 600 {
			head600 = head600[:600]
		}
		if !isPostureSoft200Go(stMd, sMd, cal) &&
			strings.Contains(strings.ToLower(head800), "moodle") &&
			strings.Contains(head600, "===") {
			head1500 := sMd
			if len(head1500) > 1500 {
				head1500 = head1500[:1500]
			}
			verM := ""
			if m := rePostureMoodleVerGo.FindStringSubmatch(head1500); len(m) > 1 {
				verM = m[1]
			}
			if verM != "" {
				hd.TechAdditions = append(hd.TechAdditions, "Moodle "+verM)
			}
			detLbl := verM
			if detLbl == "" {
				detLbl = "confirmed"
			}
			e.addFindingGo(WebPostureFindingGo{
				Agent:       "DEADHAND-Web",
				Title:       fmt.Sprintf("Exposed Moodle Upgrade Changelog (%s)", hostLbl),
				Category:    "Information Disclosure",
				Severity:    "Low",
				CVSS:        3.7,
				Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
				CWE:         "CWE-200",
				OWASP:       "A05:2021 - Security Misconfiguration",
				Asset:       baseURL + "/lib/upgrade.txt",
				Evidence:    fmt.Sprintf("Detected Moodle branch: %s via /lib/upgrade.txt", detLbl),
				Description: "Moodle relizlar tarixi fayli tashqi foydalanuvchilar uchun ochiq qoldirilgan.",
				Remediation: "`/lib/upgrade.txt` va `/composer.json` fayllariga tashqi kirishni yoping.",
				QoD:         90,
			})
		}
	}

	if strings.Contains(techBlob, "bitrix") {
		stBx, _, bBx := e.fetchGo(false, "GET", baseURL+"/bitrix/tools/composite_data.php", nil, nil, 16384)
		sBx := string(bBx)
		if !isPostureSoft200Go(stBx, sBx, cal) && strings.Contains(strings.ToLower(sBx), "server_tz_offset") {
			e.addFindingGo(WebPostureFindingGo{
				Agent:       "DEADHAND-Web",
				Title:       fmt.Sprintf("1C-Bitrix Composite Diagnostic Endpoint Exposed (%s)", hostLbl),
				Category:    "Information Disclosure",
				Severity:    "Low",
				CVSS:        3.7,
				Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
				CWE:         "CWE-200",
				OWASP:       "A05:2021 - Security Misconfiguration",
				Asset:       baseURL + "/bitrix/tools/composite_data.php",
				Evidence:    "HTTP 200 JSON: " + truncateValidUTF8Go(sBx, 100),
				Description: "1C-Bitrix yordamchi diagnostika skripti tashqi so'rovlar uchun ochiq qoldirilgan.",
				Remediation: "`/bitrix/tools/` va `/bitrix/backup/` yo'llariga kirishni WAF/Nginx orqali cheklang.",
				QoD:         90,
			})
		}
	}

	if strings.Contains(techBlob, "datalife") || rePostureWordDleGo.MatchString(techBlob) {
		stDl, _, bDl := e.fetchGo(false, "GET", baseURL+"/upgrade/index.php", nil, nil, 16384)
		sDl := string(bDl)
		if !isPostureSoft200Go(stDl, sDl, cal) && strings.Contains(strings.ToLower(sDl), "datalife engine") {
			e.addFindingGo(WebPostureFindingGo{
				Agent:       "DEADHAND-Web",
				Title:       fmt.Sprintf("[CONFIRMED] Exposed DataLife Engine Upgrade Script (%s)", hostLbl),
				Category:    "Security Misconfiguration",
				Severity:    "High",
				CVSS:        7.5,
				Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L",
				CWE:         "CWE-284",
				OWASP:       "A05:2021 - Security Misconfiguration",
				Asset:       baseURL + "/upgrade/index.php",
				Evidence:    "HTTP 200 DataLife Engine /upgrade/index.php accessible",
				Description: "CMS yangilash skripti production serverdan o'chirilmagan.",
				Remediation: "`/upgrade/` katalogini production serverdan o'chiring.",
				QoD:         95,
			})
		}
		stAd, hdrAd, bAd := e.fetchGo(false, "GET", baseURL+"/admin.php", nil, nil, 24576)
		sAd := string(bAd)
		lowAd := strings.ToLower(sAd)
		if !isPostureSoft200Go(stAd, sAd, cal) && strings.Contains(lowAd, "<form") &&
			(strings.Contains(lowAd, "password") || strings.Contains(lowAd, "datalife") || strings.Contains(lowAd, "username")) {
			hasRL := hdrAd.Get("X-RateLimit-Limit") != "" ||
				hdrAd.Get("RateLimit-Limit") != "" ||
				hdrAd.Get("Retry-After") != ""
			rlNote := "Rate-Limit Headers: Absent"
			if hasRL {
				rlNote = "Rate-Limit Headers: Present"
			}
			e.addFindingGo(WebPostureFindingGo{
				Agent:       "DEADHAND-Web",
				Title:       fmt.Sprintf("Exposed DataLife Engine Administrative Interface (%s/admin.php)", hostLbl),
				Category:    "Administrative Interface Exposure",
				Severity:    "Medium",
				CVSS:        5.3,
				Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
				CWE:         "CWE-284",
				OWASP:       "A05:2021 - Security Misconfiguration",
				Asset:       baseURL + "/admin.php",
				Evidence:    fmt.Sprintf("HTTP 200 Login Interface (%dB) | %s", len(sAd), rlNote),
				Description: "CMS ma'muriy boshqaruv kirish sahifasi (`/admin.php`) standart nom bilan tashqi tarmoq uchun ochiq qoldirilgan.",
				Remediation: "CMS sozlamalarida `admin.php` fayl nomini o'zgartiring va Nginx/Apache orqali faqat ishonchli IP manzillarga ruxsat bering.",
				QoD:         90,
			})
		}
	}

	e.runEnterprisePanelChecksGo(baseURL, netlocLbl, techBlob, cal, hd)
}

func (e *webPostureBatchEngine) runEnterprisePanelChecksGo(
	baseURL string,
	netlocLbl string,
	techBlob string,
	cal postureCalProfileGo,
	hd *WebPostureHostDataGo,
) {
	isJavaPort := strings.Contains(baseURL, ":808") || strings.Contains(baseURL, ":809") ||
		strings.Contains(baseURL, ":8443") || strings.Contains(baseURL, ":900")
	if isJavaPort || strings.Contains(techBlob, "spring") || strings.Contains(techBlob, "java") ||
		strings.Contains(techBlob, "tomcat") || strings.Contains(techBlob, "jetty") {
		for _, actP := range []string{"/actuator/env", "/env"} {
			actFull := baseURL + actP
			if e.isAssetConfirmedGo(actFull) {
				break
			}
			stAc, _, bAc := e.fetchGo(false, "GET", actFull, nil, nil, 32768)
			sAc := string(bAc)
			if !isPostureSoft200Go(stAc, sAc, cal) &&
				(strings.Contains(sAc, "propertySources") || strings.Contains(sAc, "activeProfiles")) {
				e.addFindingGo(WebPostureFindingGo{
					Agent:       "DEADHAND-Web",
					Title:       fmt.Sprintf("[CONFIRMED] Unauthenticated Spring Boot Actuator Environment (%s)", netlocLbl),
					Category:    "Sensitive Data Exposure",
					Severity:    "Critical",
					CVSS:        9.1,
					Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
					CWE:         "CWE-200",
					OWASP:       "A05:2021 - Security Misconfiguration",
					Asset:       actFull,
					Evidence:    fmt.Sprintf("Actuator JSON keys confirmed (%dB)", len(sAc)),
					Description: "Spring Boot Actuator `/actuator/env` tizim o'zgaruvchilari va konfiguratsiyani parolsiz qaytarmoqda.",
					Remediation: "`management.endpoints.web.exposure.include=health` bilan cheklang va Actuator portini tashqi tarmoqdan yoping.",
					QoD:         95,
				})
				break
			}
		}
	}

	if (strings.Contains(techBlob, "laravel") || strings.Contains(techBlob, "php")) &&
		!e.isAssetConfirmedGo(baseURL+"/_ignition/health-check") {
		stIg, _, bIg := e.fetchGo(false, "GET", baseURL+"/_ignition/health-check", nil, nil, 8192)
		sIg := string(bIg)
		if !isPostureSoft200Go(stIg, sIg, cal) && strings.Contains(sIg, `"can_execute_commands"`) {
			e.addFindingGo(WebPostureFindingGo{
				Agent:       "DEADHAND-Web",
				Title:       fmt.Sprintf("[CONFIRMED] Exposed Laravel Ignition Debug Endpoint (%s)", netlocLbl),
				Category:    "Debug Mode Exposure",
				Severity:    "High",
				CVSS:        8.6,
				Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
				CWE:         "CWE-489",
				OWASP:       "A05:2021 - Security Misconfiguration",
				Asset:       baseURL + "/_ignition/health-check",
				Evidence:    "Ignition JSON: " + truncateValidUTF8Go(sIg, 120),
				Description: "Production serverda Laravel Ignition debug endpointi yoqib qoldirilgan.",
				Remediation: "`.env` faylida `APP_DEBUG=false` o'rnating va Ignition paketini productiondan chiqaring.",
				QoD:         95,
			})
		}
	}

	stGf, _, bGf := e.fetchGo(false, "GET", baseURL+"/api/health", nil, nil, 8192)
	sGf := string(bGf)
	if !isPostureSoft200Go(stGf, sGf, cal) &&
		strings.Contains(sGf, `"database"`) && strings.Contains(sGf, `"version"`) {
		var gfObj map[string]any
		if json.Unmarshal(bGf, &gfObj) == nil {
			gfVer, _ := gfObj["version"].(string)
			if rePostureGrafanaVerGo.MatchString(gfVer) {
				hd.TechAdditions = append(hd.TechAdditions, "Grafana "+gfVer)
			}
			stDs, _, bDs := e.fetchGo(false, "GET", baseURL+"/api/datasources", nil, nil, 16384)
			sDs := string(bDs)
			if !isPostureSoft200Go(stDs, sDs, cal) &&
				strings.HasPrefix(strings.TrimSpace(sDs), "[") &&
				strings.Contains(sDs, `"type"`) &&
				json.Valid(bDs) {
				e.addFindingGo(WebPostureFindingGo{
					Agent:       "DEADHAND-Web",
					Title:       fmt.Sprintf("[CONFIRMED] Anonymous Grafana Datasource API Access (%s)", netlocLbl),
					Category:    "Broken Access Control",
					Severity:    "High",
					CVSS:        7.5,
					Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
					CWE:         "CWE-306",
					OWASP:       "A01:2021 - Broken Access Control",
					Asset:       baseURL + "/api/datasources",
					Evidence:    fmt.Sprintf("Grafana %s anonymous /api/datasources exposed", gfVer),
					Description: "Grafana instansiyasida anonim kirish (`auth.anonymous.enabled`) yoqib qo'yilgan.",
					Remediation: "`grafana.ini` ichida `[auth.anonymous] enabled = false` o'rnating.",
					QoD:         95,
				})
			}
		}
	}

	type panelSpecGo struct {
		path  string
		sig   string
		title string
		sev   string
		cvss  float64
		rem   string
	}
	specs := []panelSpecGo{
		{"/minio/v2/metrics/cluster", "minio_cluster_", "Exposed MinIO Cluster Prometheus Metrics", "Medium", 5.8, "MinIO metrikalarini `MINIO_PROMETHEUS_AUTH_TYPE=jwt` rejimiga o'tkazing."},
		{"/api/json", `"jobs":[`, "Unauthenticated Jenkins Dashboard API", "High", 8.2, "Jenkins Global Security bo'limida anonim o'qish huquqini o'chiring."},
		{"/zabbix.php?action=dashboard.view", "zabbix", "Zabbix Guest Dashboard Access Enabled", "High", 7.8, "Zabbix Users -> Guest guruhini o'chiring."},
		{"/elmah.axd", "errorlogfor", "Exposed ASP.NET ELMAH Error Log Interface", "High", 7.5, "`web.config` ichida `elmah.axd` ga masofaviy kirishni (`allowRemoteAccess=false`) o'chiring."},
		{"/trace.axd", "applicationtrace", "Exposed ASP.NET Application Trace (`trace.axd`)", "High", 7.5, "`web.config` ichida `<trace enabled=\"false\" />` o'rnating."},
		{"/wp-content/debug.log", "php", "Exposed WordPress PHP Debug Log (`debug.log`)", "High", 7.5, "`wp-config.php` da `WP_DEBUG_LOG` ni o'chiring va `debug.log` faylini o'chiring."},
		{"/storage/logs/laravel.log", ".error:", "Exposed Laravel Application Log (`laravel.log`)", "High", 8.1, "Veb-server ildizini faqat `/public` katalogiga yo'naltiring va `/storage` kirishini bloklang."},
		{"/telescope/requests", "telescope", "Exposed Laravel Telescope Debug Dashboard", "High", 8.2, "`TelescopeServiceProvider::gate()` orqali production kirishni cheklang."},
	}
	var phpCal *postureCalProfileGo
	for _, sp := range specs {
		stEp, hdrEp, bEp := e.fetchGo(false, "GET", baseURL+sp.path, nil, nil, 24576)
		if stEp != 200 {
			continue
		}
		sEp := string(bEp)
		ctEp := ""
		if hdrEp != nil {
			ctEp = hdrEp.Get("Content-Type")
		}
		normB := strings.ReplaceAll(strings.ToLower(sEp), " ", "")
		epNoSp := strings.ReplaceAll(strings.ToLower(sp.path), " ", "")
		epBase := strings.SplitN(epNoSp, "?", 2)[0]
		strippedB := strings.ReplaceAll(strings.ReplaceAll(normB, epNoSp, ""), epBase, "")
		if isPostureSoft200Go(stEp, sEp, cal) || !strings.Contains(strippedB, sp.sig) {
			continue
		}
		if (strings.HasSuffix(sp.path, ".log") || sp.path == "/api/json" || strings.Contains(sp.path, "/metrics/")) &&
			isHtmlLikeVcsBodyGo(ctEp, sEp) {
			continue
		}
		if sp.path == "/api/json" {
			hasJenkinsHdr := hdrEp != nil && hdrEp.Get("X-Jenkins") != ""
			hasJenkinsJson := json.Valid(bEp) && (strings.Contains(normB, `"_class":"hudson.`) ||
				strings.Contains(normB, `"nodedescription":`) || strings.Contains(normB, `"assignedlabels":`))
			if !hasJenkinsHdr && !hasJenkinsJson {
				continue
			}
		}
		if strings.HasPrefix(sp.path, "/zabbix") {
			if strings.Contains(normB, "sign-in") || strings.Contains(normB, `name="password"`) {
				continue
			}
			hasZbx := false
			for _, zk := range []string{"zbx_", "zabbix-server", "<title>dashboard", "zabbixsia", "jsrpc.php"} {
				if strings.Contains(strippedB, zk) {
					hasZbx = true
					break
				}
			}
			if !hasZbx {
				continue
			}
			if phpCal == nil {
				pc, okP := e.calibrateDualPathGo(baseURL, "/deadhand-cal-nvt-8821.php", "/deadhand-cal-nvt-9932.php")
				if !okP {
					pc = postureCalProfileGo{status: -1}
				}
				phpCal = &pc
			}
			if isPostureSoft200Go(stEp, sEp, *phpCal) {
				continue
			}
		}
		if strings.HasPrefix(sp.path, "/telescope") {
			strippedTel := strings.ReplaceAll(strippedB, "telescope", "")
			trimEp := strings.TrimSpace(sEp)
			isTelJson := (strings.HasPrefix(trimEp, "{") || strings.HasPrefix(trimEp, "[")) &&
				(strings.Contains(normB, `"entries"`) || strings.Contains(strippedTel, `"requests"`))
			isTelApp := strings.Contains(strippedTel, "laravel") ||
				strings.Contains(normB, `id="telescope"`) ||
				strings.Contains(normB, "window.telescope")
			if !isTelJson && !isTelApp {
				continue
			}
		}
		if strings.HasSuffix(sp.path, "debug.log") {
			if !strings.Contains(sEp, "PHP Notice") && !strings.Contains(sEp, "PHP Warning") &&
				!strings.Contains(sEp, "PHP Fatal") && !strings.Contains(sEp, "Stack trace:") {
				continue
			}
		}
		e.addFindingGo(WebPostureFindingGo{
			Agent:       "DEADHAND-Web",
			Title:       fmt.Sprintf("[CONFIRMED] %s (%s)", sp.title, netlocLbl),
			Category:    "Broken Access Control / Information Disclosure",
			Severity:    sp.sev,
			CVSS:        sp.cvss,
			Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
			CWE:         "CWE-200",
			OWASP:       "A05:2021 - Security Misconfiguration",
			Asset:       baseURL + sp.path,
			Evidence:    fmt.Sprintf("Signature `%s` confirmed on %s (%dB)", sp.sig, sp.path, len(sEp)),
			Description: fmt.Sprintf("`%s` diagnostika yoki log manzili autentifikatsiyasiz ochiq qoldirilgan.", sp.path),
			Remediation: sp.rem,
			QoD:         95,
		})
	}
}
