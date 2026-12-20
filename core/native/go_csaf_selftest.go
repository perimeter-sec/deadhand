// DEADHAND Go Wire Self-Tests #48-#49: OASIS CSAF 2.0 / MSRC CVRF v3.0 & Signed HTTPS PSIRT Feed Guard
// SPDX-License-Identifier: MIT
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
)

func buildSampleMsrcAndPanosCsafBundleGo() ([]byte, []byte) {
	msrcDoc := `{
		"document": {
			"category": "csaf_security_advisory",
			"title": "Microsoft Windows TCP/IP & CLFS Security Update",
			"publisher": {"name": "Microsoft Corporation"},
			"tracking": {"id": "MSRC-2024-OCT"}
		},
		"product_tree": {
			"branches": [{
				"category": "vendor",
				"name": "Microsoft",
				"branches": [{
					"category": "product_family",
					"name": "Windows Server",
					"branches": [
						{
							"category": "product_name",
							"name": "Windows Server 2022",
							"product": {"product_id": "WIN-20348", "name": "Windows Server 2022 (10.0.20348.2762)"}
						},
						{
							"category": "product_name",
							"name": "Windows Server 2025",
							"product": {"product_id": "WIN-26100", "name": "Windows Server 2025 (10.0.26100.2314)"}
						}
					]
				}]
			}]
		},
		"vulnerabilities": [{
			"cve": "CVE-2024-43572",
			"title": "Microsoft Management Console Untrusted File Posture",
			"cwe": {"id": "CWE-94"},
			"scores": [{"cvss_v3": {"baseScore": 7.8}}],
			"threats": [{"category": "exploit_status", "details": "Exploited: Yes (CISA KEV)"}],
			"product_status": {"known_affected": ["WIN-20348", "WIN-26100"]},
			"remediations": [
				{
					"category": "vendor_fix",
					"details": "Install KB5044281 (fixed build 10.0.20348.2762)",
					"product_ids": ["WIN-20348"],
					"superseded_by": "KB5046616"
				},
				{
					"category": "vendor_fix",
					"details": "Install KB5046617 (fixed build 10.0.26100.2314)",
					"product_ids": ["WIN-26100"]
				}
			]
		}]
	}`

	panDoc := `{
		"document": {
			"category": "csaf_security_advisory",
			"title": "PAN-OS Management Interface Authentication Advisory",
			"publisher": {"name": "Palo Alto Networks"},
			"tracking": {"id": "PAN-SA-2024-0015"}
		},
		"product_tree": {
			"branches": [{
				"category": "vendor",
				"name": "Palo Alto Networks",
				"branches": [{
					"category": "product_name",
					"name": "PAN-OS",
					"branches": [
						{
							"category": "product_version",
							"name": "11.1.4-h7",
							"product": {"product_id": "PANOS-11-1-FIX", "name": "PAN-OS 11.1.4-h7"}
						},
						{
							"category": "product_version",
							"name": "10.2.12-h2",
							"product": {"product_id": "PANOS-10-2-FIX", "name": "PAN-OS 10.2.12-h2"}
						}
					]
				}]
			}]
		},
		"vulnerabilities": [{
			"cve": "CVE-2024-0012",
			"title": "PAN-OS Management Web Interface Missing Authentication",
			"cwe": {"id": "CWE-306"},
			"scores": [{"cvss_v3": {"baseScore": 9.8}}],
			"threats": [{"category": "exploit_status", "details": "Active Exploitation (CISA KEV)"}],
			"product_status": {"fixed": ["PANOS-11-1-FIX", "PANOS-10-2-FIX"]}
		}]
	}`
	return []byte(msrcDoc), []byte(panDoc)
}

func runOasisCsaf20MsrcAndNetosParserCheckGo() (bool, string) {
	msrcBytes, panBytes := buildSampleMsrcAndPanosCsafBundleGo()
	rep := SyncCsafFeedsGo(CsafSyncRequestGo{
		Sources: []CsafFeedSourceSpecGo{
			{InlineDocument: json.RawMessage(msrcBytes)},
			{InlineDocument: json.RawMessage(panBytes)},
		},
	})
	if !rep.OK || rep.DocumentsParsed != 2 || rep.WindowsMsrcCount != 2 || rep.NetOsPsirtCount != 2 {
		return false, "CSAF 2.0 MSRC/PSIRT extraction count mismatch: " + rep.Error
	}
	foundSup := false
	for _, w := range rep.WindowsMsrcRows {
		if w.BuildMajor == 20348 && w.MinFixedUBR == 2762 && w.FixingKB == "KB5044281" && w.SupersededByKB == "KB5046616" && w.IsKEV {
			foundSup = true
		}
	}
	if !foundSup {
		return false, "CSAF 2.0 failed to extract Windows Build.UBR and KB supersedence chain"
	}
	foundPan := false
	for _, n := range rep.NetOsPsirtRows {
		if n.OsFamily == "panos" && n.TrainPrefix == "11.1" && n.FixedVer == "11.1.4-h7" && n.AdvisoryID == "PAN-SA-2024-0015" {
			foundPan = true
		}
	}
	if !foundPan {
		return false, "CSAF 2.0 failed to extract PAN-OS train-scoped fixed version"
	}
	return true, "OASIS_CSAF_2_0_MSRC_BuildUBR_Supersedence+PANOS_Train_PSIRT OK"
}

func runSignedCsafHttpsFeedEd25519AndSsrfCheckGo() (bool, string) {
	msrcBytes, _ := buildSampleMsrcAndPanosCsafBundleGo()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return false, err.Error()
	}
	sig := ed25519.Sign(priv, msrcBytes)
	sum := sha256.Sum256(msrcBytes)
	pubHex := hex.EncodeToString(pub)
	sigHex := hex.EncodeToString(sig)
	shaHex := hex.EncodeToString(sum[:])

	tampered := append([]byte(nil), msrcBytes...)
	tampered[len(tampered)-4] = ' '
	mux := http.NewServeMux()
	mux.HandleFunc("/csaf/valid.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/csaf+json")
		_, _ = w.Write(msrcBytes)
	})
	mux.HandleFunc("/csaf/tampered.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/csaf+json")
		_, _ = w.Write(tampered)
	})
	ts := httptest.NewTLSServer(mux)
	defer ts.Close()

	repOk := SyncCsafFeedsGo(CsafSyncRequestGo{
		Sources: []CsafFeedSourceSpecGo{{
			FeedURL:          ts.URL + "/csaf/valid.json",
			ExpectedSHA256:   shaHex,
			Ed25519PubKeyHex: pubHex,
			Ed25519SigHex:    sigHex,
		}},
		InScopeHosts: []string{"127.0.0.1"},
		VerifyTLS:    false,
		TimeoutMs:    3000,
	})
	if !repOk.OK || repOk.WindowsMsrcCount != 2 {
		return false, "Signed HTTPS CSAF feed failed: " + repOk.Error
	}

	// Tampered feed payload MUST fail Ed25519/SHA256 verification!
	repTamper := SyncCsafFeedsGo(CsafSyncRequestGo{
		Sources: []CsafFeedSourceSpecGo{{
			FeedURL:          ts.URL + "/csaf/tampered.json",
			Ed25519PubKeyHex: pubHex,
			Ed25519SigHex:    sigHex,
		}},
		InScopeHosts: []string{"127.0.0.1"},
		VerifyTLS:    false,
		TimeoutMs:    3000,
	})
	if repTamper.OK || repTamper.Error != "csaf_signature_verification_failed" {
		return false, "Tampered CSAF feed bypassed Ed25519 verification"
	}

	// Plain HTTP and Cloud IMDS SSRF MUST fail closed!
	repHttp := SyncCsafFeedsGo(CsafSyncRequestGo{
		Sources: []CsafFeedSourceSpecGo{{FeedURL: "http://127.0.0.1:8080/csaf.json"}},
	})
	if repHttp.OK || repHttp.Error != "csaf_https_scheme_required" {
		return false, "CSAF sync allowed non-HTTPS feed URL"
	}
	repSsrf := SyncCsafFeedsGo(CsafSyncRequestGo{
		Sources: []CsafFeedSourceSpecGo{{FeedURL: "https://169.254.169.254/latest/meta-data/"}},
	})
	if repSsrf.OK {
		return false, "CSAF sync allowed SSRF to 169.254.169.254"
	}
	return true, "Signed_HTTPS_CSAF_Ed25519_SHA256+TamperReject+SSRF_Guard OK"
}

func runDefensiveMitCompilerAndMsrcCvrfV3CheckGo() (bool, string) {
	personas := build5Soft200DecoyPersonasGo()
	validYaml := "id: grafana-metrics-posture\n" +
		"info:\n  name: Grafana Prometheus Metrics Exposure\n  severity: medium\n" +
		"  classification:\n    cvss-score: 5.3\n    cwe-id: CWE-200\n  tags: grafana,exposure\n" +
		"http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/metrics\"\n" +
		"    matchers-condition: and\n    matchers:\n      - type: word\n        condition: and\n" +
		"        words:\n          - \"grafana_build_info\"\n          - \"process_cpu_seconds_total\"\n" +
		"      - type: status\n        status:\n          - 200\n"
	recs, reason := parseAndCompileMitYamlRecordsGo(validYaml, personas)
	if len(recs) != 1 || reason != "" || recs[0].TechGate != "grafana" {
		return false, "failed to compile valid defensive MIT YAML template"
	}

	decoyFpYaml := "id: bad-spa-fp-rule\ninfo:\n  name: Overbroad SPA Match\n  severity: high\n" +
		"http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/status\"\n" +
		"    matchers:\n      - type: word\n        words:\n          - \"Loading application\"\n"
	badRecs, badReason := parseAndCompileMitYamlRecordsGo(decoyFpYaml, personas)
	if len(badRecs) != 0 || badReason != "decoy_fp" {
		return false, "5-persona Soft-200 decoy verifier failed to block SPA clone template"
	}

	postMutYaml := "id: mutating-post-rule\ninfo:\n  name: Mutating Action\n  severity: high\n" +
		"http:\n  - method: DELETE\n    path:\n      - \"{{BaseURL}}/api/users/1\"\n" +
		"    matchers:\n      - type: word\n        words:\n          - \"deleted_account_record\"\n"
	mutRecs, mutReason := parseAndCompileMitYamlRecordsGo(postMutYaml, personas)
	if len(mutRecs) != 0 || mutReason != "non_readonly" {
		return false, "defensive compiler failed to block non-readonly HTTP verb"
	}

	cvrfJson := `{"DocumentTitle":{"Value":"Nov 2024 Updates"},` +
		`"ProductTree":{"FullProductName":[{"ProductID":"11923","Value":"Windows Server 2022"}]},` +
		`"Vulnerability":[{"Title":{"Value":"Windows Kernel Posture"},"CVE":"CVE-2024-43530",` +
		`"CWE":[{"Value":"CWE-269"}],"CVSSScoreSets":[{"BaseScore":7.8}],` +
		`"Remediations":[{"Description":{"Value":"5044281"},"ProductID":["11923"],"Type":2,` +
		`"SubType":"Security Update","FixedBuild":"10.0.20348.2762"},` +
		`{"Description":{"Value":"5046616"},"ProductID":["11923"],"Type":2,` +
		`"SubType":"Security Update","FixedBuild":"10.0.20348.2849"}]}]}`
	var rows []WindowsMsrcCsafRecordGo
	seen := make(map[string]struct{})
	matched, err := parseMsrcCvrfV3DocumentGo([]byte(cvrfJson), seen, &rows)
	if !matched || err != nil || len(rows) != 2 {
		return false, "MSRC CVRF v3.0 parser failed"
	}
	resolveCumulativeMsrcSupersedenceGo(rows)
	if rows[0].SupersededByKB != "KB5046616" {
		return false, "MSRC cumulative KB supersedence resolution failed"
	}
	return true, "DefensiveMitCompiler+5DecoyZeroFP+ReadOnlyGuard+MsrcCvrfV3Supersedence OK"
}
