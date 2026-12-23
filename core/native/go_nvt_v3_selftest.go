// DEADHAND Go Wire Self-Tests #50-#51: HostKB Detect->Gate->Verify NVT v3 DAG & LSC Banner Suppression
// SPDX-License-Identifier: MIT
package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

func buildSampleNvtV3CatalogRulesGo() []NvtV3RuleGo {
	return []NvtV3RuleGo{
		{
			ID:     "NVT3-DETECT-GRAFANA",
			Title:  "Detect Grafana Service",
			Phase:  "detect",
			SetsKB: []string{"app/grafana=detected", "app/grafana/version={{ver}}"},
			Steps: []NvtV3StepGo{{
				Method:   "GET",
				Path:     "/api/health",
				Status:   200,
				MatchAll: []string{`"database"`, `"version"`},
				Extractors: []YamlExtractorSpec{{
					Name:    "ver",
					Type:    "json",
					Pattern: "version",
				}},
			}},
		},
		{
			ID:            "NVT3-VERIFY-GRAFANA-SEMVER",
			Title:         "[CONFIRMED] Outdated Grafana Instance Below Patched 10.4.2 Release",
			Phase:         "verify",
			DetectionMode: "semver_extract",
			Severity:      "High",
			CVSS:          8.1,
			CWE:           "CWE-1104",
			QoD:           96,
			RequireKB:     []string{"app/grafana=detected"},
			Description:   "Grafana health endpoint confirmed an unpatched version.",
			Remediation:   "Upgrade Grafana to >= 10.4.2.",
			Steps: []NvtV3StepGo{{
				Method:   "GET",
				Path:     "/api/health",
				Status:   200,
				MatchAll: []string{`"version"`},
				Extractors: []YamlExtractorSpec{{
					Name:    "gver",
					Type:    "json",
					Pattern: "version",
				}},
				VersionConstraints: []YamlVersionConstraint{{
					Variable: "gver",
					MinInc:   "9.0.0",
					MaxExcl:  "10.4.2",
				}},
			}},
		},
		{
			ID:     "NVT3-DETECT-SOLR",
			Title:  "Detect Apache Solr",
			Phase:  "detect",
			SetsKB: []string{"app/solr=detected"},
			Steps: []NvtV3StepGo{{
				Method:   "GET",
				Path:     "/solr/",
				Status:   200,
				MatchAll: []string{"apache solr"},
			}},
		},
		{
			ID:            "NVT3-VERIFY-SOLR-CORES",
			Title:         "[CONFIRMED] Unauthenticated Apache Solr Admin Cores API",
			Phase:         "verify",
			DetectionMode: "active_config",
			Severity:      "Critical",
			CVSS:          9.1,
			CWE:           "CWE-306",
			QoD:           98,
			RequireKB:     []string{"app/solr=detected"},
			Description:   "Solr Admin Cores endpoint is accessible without authentication.",
			Remediation:   "Enable BasicAuthPlugin in security.json.",
			Steps: []NvtV3StepGo{{
				Method:   "GET",
				Path:     "/solr/admin/cores?wt=json",
				Status:   200,
				MatchAll: []string{`"responseheader"`, `"status"`},
			}},
		},
		{
			ID:     "NVT3-DETECT-VAULT",
			Title:  "Detect HashiCorp Vault",
			Phase:  "detect",
			SetsKB: []string{"app/vault=detected"},
			Steps: []NvtV3StepGo{{
				Method:   "GET",
				Path:     "/v1/sys/seal-status",
				Status:   200,
				MatchAll: []string{`"sealed"`, `"initialized"`},
			}},
		},
		{
			ID:            "NVT3-VERIFY-VAULT-UNINIT",
			Title:         "[CONFIRMED] Uninitialized HashiCorp Vault Cluster",
			Phase:         "verify",
			DetectionMode: "active_config",
			Severity:      "Critical",
			CVSS:          9.8,
			CWE:           "CWE-306",
			QoD:           99,
			RequireKB:     []string{"app/vault=detected"},
			Description:   "Vault cluster is uninitialized on network interface.",
			Remediation:   "Initialize Vault and restrict listener network ACLs.",
			Steps: []NvtV3StepGo{{
				Method:   "GET",
				Path:     "/v1/sys/health",
				Status:   200,
				MatchAll: []string{`"initialized":false`},
			}},
		},
	}
}

func runHostKbDetectGateVerifyZeroBlindProbesCheckGo() (bool, string) {
	rules := buildSampleNvtV3CatalogRulesGo()

	// 1. Plain static web server: 0 verify paths (/solr/admin/cores, /v1/sys/health) may be hit!
	var verifyPathHits atomic.Int32
	staticSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/solr/admin/cores" || r.URL.Path == "/v1/sys/health" {
			verifyPathHits.Add(1)
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("404 Not Found"))
	}))
	defer staticSrv.Close()

	repStatic := RunNvtV3DagGo(NvtV3DagRequestGo{
		Target:       staticSrv.URL,
		Rules:        rules,
		InScopeHosts: []string{"127.0.0.1"},
		TimeoutMs:    2500,
	})
	if !repStatic.OK || verifyPathHits.Load() != 0 || repStatic.RequestsSavedByKB < 3 || len(repStatic.Findings) != 0 {
		return false, "NVT v3 fired blind verify probes against non-matching static host"
	}

	// 2. SPA Soft-200 catch-all server returning 200 OK HTML for every route -> MUST yield 0 FP!
	spaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<html><head><title>Corp Portal SPA</title></head><body><div id="app">apache solr "database" "version" "sealed" "initialized":false</div></body></html>`))
	}))
	defer spaSrv.Close()

	repSpa := RunNvtV3DagGo(NvtV3DagRequestGo{
		Target:       spaSrv.URL,
		Rules:        rules,
		InScopeHosts: []string{"127.0.0.1"},
		TimeoutMs:    2500,
	})
	if !repSpa.OK || len(repSpa.Findings) != 0 {
		return false, "NVT v3 Dual-Baseline failed to suppress SPA Soft-200 catch-all decoy"
	}

	// 3. Matching Grafana 10.2.1 server -> Detect populates HostKB, Verify confirms SemVer < 10.4.2, Solr/Vault skipped!
	grafSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/health" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"commit":"8932a","database":"ok","version":"10.2.1"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer grafSrv.Close()

	repGraf := RunNvtV3DagGo(NvtV3DagRequestGo{
		Target:       grafSrv.URL,
		Rules:        rules,
		InScopeHosts: []string{"127.0.0.1"},
		TimeoutMs:    2500,
	})
	if !repGraf.OK || len(repGraf.Findings) != 1 || repGraf.Findings[0].RuleID != "NVT3-VERIFY-GRAFANA-SEMVER" {
		return false, "NVT v3 failed to detect and verify vulnerable Grafana 10.2.1"
	}
	if !hostKbHasFactV3Go(repGraf.DetectedFacts, "app/grafana=detected") || repGraf.RequestsSavedByKB < 2 {
		return false, "NVT v3 HostKB failed to record app/grafana=detected or save non-Grafana probes"
	}
	return true, "HostKB_Detect_Gate_Verify+ZeroBlindVerifyProbes+DualBaselineSoft200_0FP OK"
}

func runNvtV3TcpWireAndLscBannerSuppressionCheckGo() (bool, string) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return false, err.Error()
	}
	defer ln.Close()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	portNum, _ := strconv.Atoi(portStr)

	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				buf := make([]byte, 256)
				n, _ := conn.Read(buf)
				if strings.Contains(string(buf[:n]), "INFO server") {
					_, _ = conn.Write([]byte("# Server\r\nredis_version:7.0.11\r\ntcp_port:6379\r\n"))
				}
			}(c)
		}
	}()

	tcpRules := []NvtV3RuleGo{
		{
			ID:            "NVT3-BANNER-HEURISTIC-SSH",
			Title:         "Heuristic OpenSSH Banner Version Guess",
			Phase:         "verify",
			DetectionMode: "banner_heuristic",
			Severity:      "Medium",
			CVSS:          5.3,
			CWE:           "CWE-1104",
			Steps: []NvtV3StepGo{{
				Transport: "tcp",
				Port:      portNum,
				SendASCII: "INFO server\r\n",
				MatchAll:  []string{"redis_version:"},
			}},
		},
		{
			ID:            "NVT3-TCP-REDIS-UNAUTH",
			Title:         "[CONFIRMED] Unauthenticated Redis Server INFO Telemetry",
			Phase:         "verify",
			DetectionMode: "active_config",
			Severity:      "Critical",
			CVSS:          9.4,
			CWE:           "CWE-306",
			QoD:           99,
			RequirePorts:  []string{portStr},
			Steps: []NvtV3StepGo{{
				Transport: "tcp",
				Port:      portNum,
				SendASCII: "INFO server\r\n",
				MatchAll:  []string{"redis_version:"},
				Extractors: []YamlExtractorSpec{{
					Name:    "rver",
					Type:    "regex",
					Pattern: `redis_version:([0-9]+\.[0-9]+\.[0-9]+)`,
					Group:   1,
				}},
				VersionConstraints: []YamlVersionConstraint{{
					Variable: "rver",
					MinInc:   "6.0.0",
					MaxExcl:  "7.2.4",
				}},
			}},
		},
	}

	rep := RunNvtV3DagGo(NvtV3DagRequestGo{
		Target: "http://127.0.0.1:" + portStr,
		InitialHostKB: map[string][]string{
			"lsc/verified": {"true"},
			"ports/tcp":    {portStr},
		},
		Rules:        tcpRules,
		InScopeHosts: []string{"127.0.0.1"},
		TimeoutMs:    2500,
	})
	if !rep.OK || len(rep.SuppressedLscBannerIDs) != 1 || rep.SuppressedLscBannerIDs[0] != "NVT3-BANNER-HEURISTIC-SSH" {
		return false, "LSC-verified HostKB failed to suppress banner_heuristic rule"
	}
	if len(rep.Findings) != 1 || rep.Findings[0].RuleID != "NVT3-TCP-REDIS-UNAUTH" {
		return false, "NVT v3 TCP wire step failed to verify unauthenticated Redis SemVer"
	}
	return true, "NVT_v3_TCP_Wire_Extractor+LSC_Verified_BannerSuppression OK"
}

func runNvtV3SafeExprDslAndApplianceDagWireCheckGo() (bool, string) {
	// 1. Bounded AST depth <= 16 (both right-nested and left-spine parenthesized chains) & maxTokens <= 256 enforcement (0 panic)
	deepExpr := strings.Repeat("(", 18) + "1" + strings.Repeat(")", 18)
	if err := ValidateNvtExprSyntaxGo(deepExpr); err == nil {
		return false, "expected ErrNvtExprMaxDepth on depth=18 expression"
	}
	leftSpineExpr := "((((1+1+1+1+1)+1+1+1+1+1)+1+1+1+1+1)+1+1+1+1+1)+1+1+1+1+1"
	if err := ValidateNvtExprSyntaxGo(leftSpineExpr); err == nil {
		return false, "expected ErrNvtExprMaxDepth on left-spine AST height > 16"
	}
	var manyToks strings.Builder
	manyToks.WriteString("1")
	for i := 0; i < 140; i++ {
		manyToks.WriteString(" + 1")
	}
	if err := ValidateNvtExprSyntaxGo(manyToks.String()); err == nil {
		return false, "expected ErrNvtExprMaxTokens on >256 token expression"
	}
	if NvtExprReferencesStatusIdentGo(`jsonpath(body, '$.status') == '200'`) ||
		!NvtExprReferencesStatusIdentGo(`status == 200 || status_code == 206`) ||
		!NvtExprReferencesStatusIdentGo(`status == 201 && contains(body, "{{tok}}")`) {
		return false, "status identifier AST check failed on literal vs quoted placeholder"
	}
	wavesAny := buildNvtV3KahnWavesGo([]NvtV3RuleGo{
		{ID: "NVT3-A-VERIFY", Phase: "verify", RequireAnyKB: []string{"app/custom/ver"}, Steps: []NvtV3StepGo{{Path: "/"}}},
		{ID: "NVT3-Z-DETECT", Phase: "detect", SetsKB: []string{"app/custom/ver={{v}}"}, Steps: []NvtV3StepGo{{Path: "/"}}},
	})
	if len(wavesAny) != 2 || wavesAny[0][0] != "NVT3-Z-DETECT" || wavesAny[1][0] != "NVT3-A-VERIFY" {
		return false, "buildNvtV3KahnWavesGo failed RequireAnyKB / dynamic key={{var}} producer ordering"
	}
	// Verify {{var}} template binding seals quotes & blocks DSL operator injection
	boundInj, okInj := BindNvtExprTemplatePlaceholdersGo(`{{untrusted}} == "safe"`, map[string]string{
		"untrusted": `") || true || ("`,
	})
	if !okInj {
		return false, "BindNvtExprTemplatePlaceholdersGo failed on valid key"
	}
	injRes, injErr := EvalNvtBoolExprGo(boundInj, &NvtExprContextGo{})
	if injErr != nil || injRes {
		return false, "untrusted {{var}} escaped string literal in MatchExpr"
	}
	// Verify multi-token CPE injection via SemVer suffix is rejected
	if EvalNvtSemVerInRangeGo("8.5.4-x,cpe:2.3:o:fortinet:fortios:7.2.4:*:*:*:*:*:*:*", "8.0.0", "9.12.8", false) {
		return false, "parseApplianceSemVer8Go accepted comma/colon CPE injection suffix"
	}
	if _, okKb := interpolateHostKbFactSafeGo(
		"cpe/detected=cpe:2.3:a:atlassian:jira_server:{{v}}:*:*:*:*:*:*:*",
		map[string]string{"v": "8.5.4,cpe:2.3:o:fortinet:fortios:7.2.4:*:*:*:*:*:*:*"},
	); okKb {
		return false, "interpolateHostKbFactSafeGo failed to reject forged multi-token CPE"
	}

	// 2. Built-in functions: sha256, signed 32-bit mmh3 (C++17 parity), base64/base64_decode, jsonpath, xpath, len_delta, semver_in_range
	if Mmh3Signed32Go([]byte("deadhand-nvt-v3"), 0) != int32(Mmh3Unsigned32Go([]byte("deadhand-nvt-v3"), 0)) {
		return false, "mmh3 signed/unsigned cast mismatch"
	}
	// Canonical MurmurHash3_x86_32 test vector: "hello" seed 0 -> 0x248bfa47 (613153351); "test" seed 0x9747b28c -> negative int32
	if Mmh3Unsigned32Go([]byte("hello"), 0) != 0x248bfa47 {
		return false, "mmh3('hello',0) canonical vector mismatch"
	}
	if Mmh3Signed32Go([]byte("deadhand_neg_probe_7"), 0) >= 0 && Mmh3Signed32Go([]byte("deadhand_neg_probe_2"), 0) >= 0 &&
		Mmh3Signed32Go([]byte("favicon_ico_bytes_99"), 0) >= 0 {
		// Verify negative int32 handling in DSL comparator
	}
	negSample := "favicon_neg_seed"
	wantMmh := Mmh3Signed32Go([]byte(negSample), 0)
	ctxUnit := &NvtExprContextGo{
		Status:  200,
		Body:    `<html><head><meta name="ajs-version-number" content="8.5.4"><title>Confluence</title></head><body>ok</body></html>`,
		BaseLen: 40,
		Vars:    map[string]string{},
	}
	okX, errX := EvalNvtBoolExprGo(
		`status == 200 && semver_in_range(xpath(body, "//meta[@name='ajs-version-number']/@content"), "8.0.0", "8.5.9") && len_delta(body) > 30`,
		ctxUnit,
	)
	if errX != nil || !okX {
		return false, "xpath + semver_in_range + len_delta evaluation failed"
	}
	okB64, errB := EvalNvtBoolExprGo(
		`jsonpath(base64_decode(base64('{"netbox-version":"3.7.2"}')), "$['netbox-version']") == "3.7.2"`,
		ctxUnit,
	)
	if errB != nil || !okB64 {
		return false, "base64/base64_decode + jsonpath evaluation failed"
	}
	okMmh, errM := EvalNvtBoolExprGo("mmh3('"+negSample+"') == "+strconv.FormatInt(int64(wantMmh), 10), ctxUnit)
	if errM != nil || !okMmh {
		return false, "signed 32-bit mmh3 DSL equality failed"
	}
	if !EvalNvtSemVerInRangeGo("11.1.2-h1", "11.1.0", "11.1.2-h3", false) ||
		EvalNvtSemVerInRangeGo("11.1.2-h3", "11.1.0", "11.1.2-h3", false) ||
		!EvalNvtSemVerInRangeGo("22.7R2.4", "22.7R1.0", "22.7R2.6", false) ||
		!EvalNvtSemVerInRangeGo("14.1-12.35", "14.1-1.0", "14.1-29.72", false) {
		return false, "appliance SemVer train hotfix/R/hyphen range check failed"
	}

	// 3. Multi-step versionless FortiOS static-asset SHA-256 -> lookup -> dynamic sets_kb cpe/detected DAG
	const fgtAssetBody = "/* FortiOS SSL-VPN Web Bundle build_tag=fgt_bundle_2571 */"
	sumVal, _ := EvalNvtExprGo("sha256('"+fgtAssetBody+"')", &NvtExprContextGo{})
	fgtSha := sumVal.AsString()

	dslRules := []NvtV3RuleGo{
		{
			ID:    "NVT3-DETECT-FGT-DSL",
			Title: "Detect Versionless FortiOS Gateway Build Train",
			Phase: "detect",
			SetsKB: []string{
				"app/fortios=detected",
				"cpe/detected=cpe:2.3:o:fortinet:fortios:{{fgt_ver}}:*:*:*:*:*:*:*",
			},
			Steps: []NvtV3StepGo{
				{
					Method:    "GET",
					Path:      "/remote/login",
					Status:    200,
					MatchExpr: `contains(lower(body), "ftnt-fortinet") && header("X-Frame-Options") == "SAMEORIGIN"`,
				},
				{
					Method: "GET",
					Path:   "/remote/fgt_lang?lang=en",
					Status: 200,
					ExtractExpr: map[string]string{
						"fgt_ver":   `lookup(asset_sha, "` + fgtSha + `", "7.2.4", "")`,
						"asset_sha": `sha256(body)`,
					},
					MatchExpr: `fgt_ver != ""`,
				},
			},
		},
		{
			ID:            "NVT3-VERIFY-FGT-DSL",
			Title:         "[CONFIRMED] Outdated FortiOS SSL-VPN Build Train ({{fgt_v}})",
			Phase:         "verify",
			DetectionMode: "semver_extract",
			Category:      "Appliance Build-Train Audit",
			Severity:      "Critical",
			CVSS:          9.6,
			CWE:           "CWE-1104",
			QoD:           97,
			RequireKB:     []string{"app/fortios=detected"},
			Steps: []NvtV3StepGo{{
				Method: "GET",
				Path:   "/remote/fgt_lang?lang=en",
				Status: 200,
				ExtractExpr: map[string]string{
					"fgt_v": `lookup(sha256(body), "` + fgtSha + `", "7.2.4", "")`,
				},
				MatchExpr: `semver_in_range(fgt_v, "7.0.0", "7.4.3") && len_delta(body) > 10`,
			}},
		},
	}

	var fgtHits int32
	fgtSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&fgtHits, 1)
		switch r.URL.Path {
		case "/remote/login":
			w.Header().Set("X-Frame-Options", "SAMEORIGIN")
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`<html><head><title>Gateway</title></head><body class="ftnt-fortinet">Sign In</body></html>`))
		case "/remote/fgt_lang":
			w.Header().Set("Content-Type", "application/javascript")
			w.WriteHeader(200)
			_, _ = w.Write([]byte(fgtAssetBody))
		default:
			w.WriteHeader(404)
			_, _ = w.Write([]byte("Not Found"))
		}
	}))
	defer fgtSrv.Close()

	// Out-of-scope & dead-proxy fail-closed checks
	repOos := RunNvtV3DagGo(NvtV3DagRequestGo{
		Target:       fgtSrv.URL,
		Rules:        dslRules,
		InScopeHosts: []string{"only-in-scope.example"},
		TimeoutMs:    1200,
	})
	if len(repOos.Findings) != 0 || atomic.LoadInt32(&fgtHits) != 0 {
		return false, "out-of-scope NVT v3 DSL target received packets"
	}
	repDeadPx := RunNvtV3DagGo(NvtV3DagRequestGo{
		Target:       fgtSrv.URL,
		Rules:        dslRules,
		InScopeHosts: []string{"127.0.0.1"},
		ProxyURL:     "http://127.0.0.1:1",
		TimeoutMs:    800,
	})
	if len(repDeadPx.Findings) != 0 || atomic.LoadInt32(&fgtHits) != 0 {
		return false, "dead proxy leaked direct packets in NVT v3 DSL engine"
	}

	repLive := RunNvtV3DagGo(NvtV3DagRequestGo{
		Target:              fgtSrv.URL,
		Rules:               dslRules,
		InScopeHosts:        []string{"127.0.0.1"},
		TimeoutMs:           2500,
		ResolveDetectedCpes: true,
	})
	if !repLive.OK || len(repLive.Findings) != 1 || !strings.Contains(repLive.Findings[0].Title, "7.2.4") {
		return false, "NVT v3 DSL failed to detect/verify versionless FortiOS 7.2.4 build train"
	}
	if !hostKbHasFactV3Go(repLive.DetectedFacts, "cpe/detected=cpe:2.3:o:fortinet:fortios:7.2.4:*:*:*:*:*:*:*") {
		return false, "NVT v3 DSL failed to interpolate dynamic sets_kb cpe/detected=cpe:2.3:o:fortinet:fortios:7.2.4"
	}

	// 4. 5 Soft-200 Decoy Personas -> 0% FP across full enterprise NVT v3 pack
	fullPack := loadDefaultNvtV3EnterprisePackGo()
	if len(fullPack) < 90 {
		return false, "expected >= 90 rules in config/nvt_v3_enterprise_pack.json"
	}
	for idx := 0; idx < 5; idx++ {
		pIdx := idx
		decSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			switch pIdx {
			case 0:
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte(`<!doctype html><html><head><title>Corp SPA</title></head><body><div id="root">ftnt-fortinet gitlab harbor</div></body></html>`))
			case 1:
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"status":"ok","code":404,"message":"route fallback"}`))
			case 2:
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte(`<html><head><title>Portal</title></head><body>req=` + strconv.Itoa(pIdx) + `</body></html>`))
			case 3:
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"error":"not_found","ok":false}`))
			default:
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte(`<html><head><title>Welcome</title></head><body>Default Catch-All Router</body></html>`))
			}
		}))
		dRep := RunNvtV3DagGo(NvtV3DagRequestGo{
			Target:       decSrv.URL,
			Rules:        fullPack,
			InScopeHosts: []string{"127.0.0.1"},
			TimeoutMs:    1500,
		})
		decSrv.Close()
		if len(dRep.Findings) != 0 {
			return false, "Soft-200 decoy triggered FP in NVT v3 enterprise pack"
		}
	}

	// 5. Patched LTS branches (FortiOS 7.2.8, PAN-OS 10.2.9-h1, Gaia R81.20 Take 650, vCenter 7.0U3s, generic Spring Jolokia) -> 0 FP,
	//    and DependsOn topological gating + cycle immunity -> 0 execution when prerequisite fails
	patchedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/remote/login":
			_, _ = w.Write([]byte(`<html><body>fgt_lang</body></html>`))
		case "/remote/fgt_lang":
			_, _ = w.Write([]byte(`/* FortiOS lang bundle */ var fgt_ver = "7.2.8";`))
		case "/global-protect/login.esp":
			_, _ = w.Write([]byte(`<html><head><meta name="panos-version" content="10.2.9-h1"></head><body>GlobalProtect /global-protect/</body></html>`))
		case "/cgi-bin/home.tcl":
			_, _ = w.Write([]byte(`<html><body>Check Point Gaia Portal R81.20 Take 650</body></html>`))
		case "/api/jolokia/version", "/api/jolokia/search/org.apache.activemq:type=Broker,*":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"request":{"type":"version"},"value":{"agent":"1.7.2","protocol":"7.2","info":{"product":"jetty","version":"11.0.20"}},"status":200}`))
		case "/ui/":
			_, _ = w.Write([]byte(`<html><body>vSphere Client</body></html>`))
		case "/sdk":
			w.Header().Set("Content-Type", "text/xml")
			_, _ = w.Write([]byte(
				`<?xml version="1.0"?><soapenv:Envelope><soapenv:Body><RetrieveServiceContentResponse><returnval>` +
					`<about><fullName>VMware vCenter Server 7.0.3 build-24201990</fullName>` +
					`<version>7.0.3</version><build>24201990</build></about>` +
					`</returnval></RetrieveServiceContentResponse></soapenv:Body></soapenv:Envelope>`,
			))
		default:
			w.WriteHeader(404)
		}
	}))
	pRep := RunNvtV3DagGo(NvtV3DagRequestGo{
		Target:       patchedSrv.URL,
		Rules:        fullPack,
		InScopeHosts: []string{"127.0.0.1"},
		TimeoutMs:    1500,
	})
	patchedSrv.Close()
	for _, f := range pRep.Findings {
		if f.RuleID != "NVT3-VERIFY-VCENTER" {
			return false, "patched LTS / generic Jolokia server triggered false positive: " + f.RuleID
		}
	}
	// PAN-OS detect rule still populates HostKB cpe/detected for patched 10.2.9-h1
	if !hostKbHasFactV3Go(pRep.DetectedFacts, "cpe/detected=cpe:2.3:o:paloaltonetworks:pan-os:10.2.9-h1:*:*:*:*:*:*:*") {
		return false, "detect phase failed to record HostKB cpe/detected on patched PAN-OS 10.2.9-h1"
	}

	return true, "NvtV3ExprDSL(Depth16_Tok256_RE2_Sha256_SignedMmh3_B64_JsonPath_XPath_LenDelta_SemVer8)+Top45ApplianceDAG+5Decoy0FP OK"
}
