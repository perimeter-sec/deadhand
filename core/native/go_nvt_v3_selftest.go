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
