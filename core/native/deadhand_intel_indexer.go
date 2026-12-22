// DEADHAND Polyglot Go Threat-Intel & SecLists Concurrent Stream Indexer (v0.1.0, ABI=1000)
// SPDX-License-Identifier: MIT
// Build: go build -ldflags="-s -w" -o core/native/deadhand-intel-indexer *.go
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

type WordlistResult struct {
	DatasetID string `json:"dataset_id"`
	Count     int    `json:"count"`
	SHA256    string `json:"sha256"`
	Origin    string `json:"origin"`
}

type IndexerReport struct {
	ABI       int                       `json:"abi"`
	Engine    string                    `json:"engine"`
	Wordlists map[string]WordlistResult `json:"wordlists"`
}

func isValidDNSLabel(s string) bool {
	n := len(s)
	if n < 1 || n > 63 || s[0] == '-' || s[n-1] == '-' {
		return false
	}
	for i := 0; i < n; i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			return false
		}
	}
	return true
}

func isValidParamName(s string) bool {
	n := len(s)
	if n < 1 || n > 49 {
		return false
	}
	c0 := s[0]
	if !((c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z') || c0 == '_') {
		return false
	}
	for i := 1; i < n; i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '_' || c == '-' || c == '[' || c == ']' || c == '.'
		if !ok {
			return false
		}
	}
	return true
}

func writeAndHashLines(outPath string, lines []string) (string, error) {
	f, err := os.Create(outPath)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	mw := io.MultiWriter(f, h)
	bw := bufio.NewWriterSize(mw, 262144)
	for _, ln := range lines {
		_, _ = bw.WriteString(ln)
		_ = bw.WriteByte('\n')
	}
	if err := bw.Flush(); err != nil {
		_ = f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func readJsonFileOrStdinGo(path string) ([]byte, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "-" {
		const maxStdinBytes = 32 * 1024 * 1024
		buf, err := io.ReadAll(io.LimitReader(os.Stdin, maxStdinBytes+1))
		if err != nil {
			return nil, err
		}
		if len(buf) > maxStdinBytes {
			return nil, fmt.Errorf("stdin JSON payload exceeds 32 MiB limit")
		}
		return buf, nil
	}
	raw, _, err := readBoundedRegularFileGo(trimmed, 32*1024*1024)
	return raw, err
}

func streamFileLines(path string, fn func(string)) bool {
	fi, stErr := os.Lstat(path)
	if stErr != nil || !fi.Mode().IsRegular() {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	buf := make([]byte, 0, 131072)
	sc.Buffer(buf, 1048576)
	for sc.Scan() {
		fn(sc.Text())
	}
	return true
}

func parseSocketSpecsFlagGo(specStr string, singlePort int) []SocketProbeSpec {
	var specs []SocketProbeSpec
	if specStr != "" {
		for _, tok := range strings.Split(specStr, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			if strings.Contains(tok, ":") {
				parts := strings.SplitN(tok, ":", 2)
				lp, e1 := strconv.Atoi(parts[0])
				cp, e2 := strconv.Atoi(parts[1])
				if e1 == nil && e2 == nil && lp > 0 && lp <= 65535 && cp > 0 && cp <= 65535 {
					specs = append(specs, SocketProbeSpec{LogicalPort: lp, ConnectPort: cp})
				}
			} else if lp, err := strconv.Atoi(tok); err == nil && lp > 0 && lp <= 65535 {
				specs = append(specs, SocketProbeSpec{LogicalPort: lp, ConnectPort: lp})
			}
		}
	} else if singlePort > 0 && singlePort <= 65535 {
		specs = append(specs, SocketProbeSpec{LogicalPort: singlePort, ConnectPort: singlePort})
	}
	return specs
}

func main() {
	if maybeRunStandaloneCliSubcommandGo(os.Args) {
		return
	}
	showVer := flag.Bool("version", false, "Print Go engine ABI version and .rodata stats")
	outDir := flag.String("out-dir", "", "Output directory for deduplicated wordlists")
	secRoot := flag.String("seclists", "/usr/share/seclists/Discovery", "SecLists Discovery root")
	lookupOui := flag.String("lookup-oui", "", "Lookup MAC OUI vendor via Go binary search")
	lookupPsl := flag.String("lookup-psl", "", "Check Mozilla Public Suffix via Go binary search")
	probeHost := flag.String("probe-host", "", "Optional target host/IP for Go concurrent socket verifier")
	dispHost := flag.String("disp-host", "", "Optional display hostname for socket findings")
	probePort := flag.Int("probe-port", 0, "Optional single port for Go socket verifier")
	probePorts := flag.String("probe-ports", "", "Comma-separated port or logical:connect specs")
	classifySockets := flag.String("classify-sockets", "", "JSON input path (or '-') for dynamic port-agnostic TLS/service demux & verification")
	probeUdpPorts := flag.String("probe-udp", "", "Comma-separated UDP port or logical:connect specs")
	socketProxyFlag := flag.String("proxy-url", "", "Optional SOCKS5 or HTTP CONNECT proxy URL for socket verifiers")
	collectLocalLsc := flag.String("collect-local-lsc", "", "Root prefix (e.g. '/') for standalone pure-Go Linux CIS & dpkg/apk LSC collector")
	catalogArtifactsSca := flag.String("catalog-artifacts-sca", "", "JSON input path (or '-') for Pure-Go Binary, Archive & Deployed Package SCA Cataloger")
	timeoutMs := flag.Int("timeout-ms", 2400, "Socket/HTTP timeout in milliseconds")
	syncFeeds := flag.String("sync-feeds", "", "Stream OSV + Clean-Room advisories into TSV path")
	syncEpss := flag.String("sync-epss", "", "Stream official FIRST EPSS v3 gzip CSV into TSV path (or JSON '-' request)")
	defaultSyncEcos := "npm,PyPI,Go,Maven,Packagist,RubyGems,crates.io,NuGet,Pub,Hex," +
		"Debian,Ubuntu,Alpine,AlmaLinux,Rocky Linux,Red Hat,SUSE,openSUSE," +
		"Amazon Linux,Wolfi,Chainguard,Bitnami,Linux,GitHub Actions"
	syncEcos := flag.String("ecosystems", defaultSyncEcos, "OSV & Distro LSC ecosystems to sync")
	runPlugins := flag.String("run-plugins", "", "Target base URL to execute YAML plugins against")
	runNvtBatch := flag.String("run-nvt-batch", "", "JSON input path (or '-') for multi-host HTTP/2 clustered NVT & negative-matcher engine")
	runWebPostureBatch := flag.String("run-web-posture-batch", "", "JSON input path (or '-') for clustered Go Web-Posture, CMS & AI/LLM batch engine")
	pluginsDir := flag.String("plugins-dir", "", "Directory containing declarative *.yaml plugins")
	kbHints := flag.String("kb-hints", "", "Semicolon-separated key=val KB facts for YAML plugin gating")
	mcpServer := flag.Bool("mcp-server", false, "Start local read-only JSON-RPC 2.0 MCP server on stdio")
	mcpTsvPath := flag.String("intel-tsv", "", "Optional clean-room TSV advisory file for local MCP queries")
	mcpDbPath := flag.String("intel-db", "", "Legacy alias for -intel-tsv advisory path")
	selfTestSockets := flag.Bool("selftest-sockets", false, "Run ephemeral loopback binary socket & MCP JSON-RPC self-tests")
	osintPivot := flag.String("osint-pivot", "", "JSON input path for Passive OSINT Pivot Graph unmasking")
	accessMatrix := flag.String("verify-access-matrix", "", "JSON input path for Cross-Role Access Matrix verifier")
	bolaLive := flag.String("verify-bola-live", "", "JSON input path (or '-') for live Role-A vs Role-B vs Anon BOLA replay")
	cloudPosture := flag.String("audit-cloud-posture", "", "JSON input path for Cloud IAM/Storage/IMDS posture auditor")
	httpFraming := flag.String("audit-http-framing", "", "JSON input path for RFC 9112 HTTP/1.1 framing auditor")
	auditTlsPosture := flag.String("audit-tls-posture", "", "JSON input path (or '-') for Pure-Go TLS 1.0-1.3 cipher, ALPN & X.509 chain auditor")
	auditK8sLive := flag.String("audit-k8s-live", "", "JSON input path (or '-') for Read-Only Live Kubernetes API posture verifier")
	auditLdapPosture := flag.String("audit-ldap-posture", "", "JSON input path (or '-') for Read-Only Authenticated AD/LDAP Directory Posture Verifier")
	collectWindowsPosture := flag.String("collect-windows-posture", "", "JSON input path (or '-') for Read-Only Windows WS-Management (WinRM) LSC Collector")
	evalWindowsMsrcLsc := flag.String("eval-windows-msrc-lsc", "", "JSON input path (or '-') for Pure-Go Windows MSRC Multi-Hop KB DAG & GDR/LDR B-Tree Evaluator")
	collectNetosPosture := flag.String("collect-netos-posture", "", "JSON input path (or '-') for Read-Only Enterprise Network OS (PAN-OS/FortiOS/RESTCONF/SSH) Collector")
	collectSshPosture := flag.String("collect-ssh-posture", "", "JSON input path (or '-') for Pure-Go RFC 4253/8731 SSHv2 Read-Only LSC & NetOS Collector")
	collectSmbPosture := flag.String("collect-smb-posture", "", "JSON input path (or '-') for Read-Only Authenticated SMB2/3 PE & Winreg Collector")
	collectSnmpPosture := flag.String("collect-snmp-posture", "", "JSON input path (or '-') for Read-Only SNMPv2c/SNMPv3 USM MIB Posture Collector")
	collectDbHypervisorLsc := flag.String("collect-db-hypervisor-lsc", "", "JSON input path (or '-') for Read-Only PostgreSQL/MySQL/ESXi/vCenter/Proxmox LSC Collector")
	collectCloudCspm := flag.String("collect-cloud-cspm", "", "JSON input path (or '-') for Agentless Read-Only Cloud CSPM Collector (AWS/GCP/Azure/Cloudflare)")
	auditApiCrudBola := flag.String("audit-api-crud-bola", "", "JSON input path (or '-') for Stateful API CRUD BOLA/BOPLA, GraphQL 4-Role & Native gRPC Verifier")
	postgresWireRpc := flag.String("postgres-wire-rpc", "", "JSON input path (or '-') for Pure-Go PostgreSQL v3 TLS 1.3 + SCRAM-SHA-256 + Advisory Lock Wire RPC")
	evalScanWindow := flag.String("eval-scan-window", "", "JSON input path (or '-') for Business-Hour Blackout Window Scheduler & Zone Relay CIDR Sharding")
	verifyEgressCanary := flag.String("verify-egress-canary", "", "JSON input path (or '-') for Air-Gapped Loopback Egress Callback & HMAC-SHA256 Verifier")
	auditProxyOidcParity := flag.String("audit-proxy-oidc-parity", "", "JSON input path (or '-') for RFC 3986 Proxy Routing Parity & Deep OIDC/JWKS Posture Verifier")
	vaultSeal := flag.String("vault-seal", "", "JSON input path (or '-') for AES-256-GCM Credential Vault Envelope Sealer")
	vaultUnseal := flag.String("vault-unseal", "", "JSON input path (or '-') for AES-256-GCM Credential Vault Envelope Unsealer")
	syncCsafFeeds := flag.String("sync-csaf-feeds", "", "JSON input path (or '-') for OASIS CSAF 2.0 / MSRC CVRF v3.0 & PSIRT Feed Indexer")
	syncMsrcMonths := flag.String("sync-msrc-months", "", "JSON input path (or '-') for live Microsoft MSRC CVRF v3.0 monthly Build.UBR & KB compiler")
	syncNvdCpeMatch := flag.String("sync-nvd-cpematch", "", "JSON input path (or '-') for NIST NVD 2.0 CPEMatch SemVer range stream compiler")
	compileDefMit := flag.String("compile-defensive-mit", "", "JSON input path (or '-') for Defensive Read-Only MIT YAML Template Transpiler & 5-Decoy Verifier")
	runNvtV3Dag := flag.String("run-nvt-v3-dag", "", "JSON input path (or '-') for HostKB Detect->Gate->Verify Multi-Step NVT v3 Engine")
	discoverSubnetAlive := flag.String("discover-subnet-alive", "", "JSON input path (or '-') for Boreas-Class Subnet Alive & Identity Discovery")
	zoneHubOnce := flag.String("zone-hub-once", "", "JSON config (or path / '-') for mTLS 1.3 + Ed25519 Signed Remote Zone Scanner Hub")
	fleetIngestOnce := flag.String("fleet-ingest-once", "", "JSON config (or path / '-') for mTLS 1.3 + CRL Fleet Ingest Receiver")
	serveFleetIngest := flag.String("serve-fleet-ingest", "", "JSON config (or path / '-') alias for mTLS 1.3 Fleet Ingest Server")
	controlPlaneCfg := flag.String("control-plane", "", "JSON config (or path / '-') for Multi-User HTTPS Web-RBAC Control Plane")
	serveControlPlane := flag.String("serve-control-plane", "", "JSON config (or path / '-') alias for HTTPS Web-RBAC Control Plane")
	emitSiemWebhook := flag.String("emit-siem-webhook", "", "JSON input path (or '-') for Signed SIEM/Jira/CEF Webhook Emitter")
	reconDns := flag.String("recon-dns", "", "JSON input path for Standalone Go DNS/Wildcard/AXFR/TLS/CDN/VHost Recon Engine")
	queryDnsBatch := flag.String("query-dns-batch", "", "JSON input path (or '-') for Go batch DNS A/AAAA/TXT/PTR/NXDOMAIN query engine")
	probeHttpBatch := flag.String("probe-http-batch", "", "JSON input path (or '-') for Go Stage 3 HTTP/2 batch prober")
	httpExchange := flag.String("http-exchange", "", "JSON input path (or '-') for Go scoped & proxy-fail-closed HTTP exchange")
	catalogWebRoutes := flag.String("catalog-web-routes", "", "JSON input path (or '-') for Go route & parameter schema cataloger")
	inspectOciArchive := flag.String("inspect-oci-archive", "", "JSON input path (or '-') for Go extraction-free OCI/Docker archive cataloger")
	inspectOciRegistry := flag.String("inspect-oci-registry", "", "JSON input path (or '-') for Go streaming OCI v2 registry manifest/layer inspector")
	diffGitWorkspace := flag.String("diff-git-workspace", "", "JSON input path (or '-') for Pure-Go Git object-store & worktree differential resolver")
	fetchJsBatch := flag.String("fetch-js-batch", "", "JSON input path (or '-') for Go Stage 6 concurrent JS bundle fetcher")
	crawlBfs := flag.String("crawl-bfs", "", "JSON input path for Standalone Go HTTP/2 Smart BFS Web/OpenAPI/GraphQL Crawler")
	dastVerify := flag.String("dast-verify", "", "JSON input path for Standalone Go Dual-Baseline Active DAST & RFC 6455 Engine")
	authzVerify := flag.String("authz-verify", "", "JSON input path for Standalone Go Stateful Auth, Multi-Role BOLA & Barrier Engine")
	liveProxy := flag.String("live-proxy", "", "Start loopback HTTP/HTTPS intercepting proxy on 127.0.0.1:PORT")
	proxyMitm := flag.Bool("proxy-mitm", false, "Enable local ECDSA P-256 CA TLS inspection on -live-proxy")
	proxyCaDir := flag.String("proxy-ca-dir", "", "Directory to store deadhand_proxy_ca.crt / .key")
	engineDaemon := flag.String("engine-daemon", "", "Start persistent AF_UNIX SO_PEERCRED engine daemon (@abstract or 0600 path)")
	daemonTokenEnv := flag.String("daemon-token-env", "DEADHAND_DAEMON_TOKEN", "Environment variable holding per-session daemon auth token")
	flag.Usage = func() {
		printStandaloneHelpGo()
		fmt.Fprintln(os.Stderr, "\nNative Daemon & Wire IPC Flags:")
		flag.PrintDefaults()
	}
	flag.Parse()
	setSocketProxyUrlGo(*socketProxyFlag)

	if *engineDaemon != "" {
		tokVar := strings.TrimSpace(*daemonTokenEnv)
		expectedTok := ""
		if tokVar != "" {
			expectedTok = os.Getenv(tokVar)
			_ = os.Unsetenv(tokVar)
		}
		if err := RunEngineDaemonGo(*engineDaemon, expectedTok); err != nil {
			fmt.Fprintln(os.Stderr, err.Error())
			os.Exit(1)
		}
		return
	}

	if *liveProxy != "" {
		if err := RunLiveHttpProxyGo(*liveProxy, *proxyMitm, *proxyCaDir, getSocketProxyUrlGo()); err != nil {
			fmt.Fprintln(os.Stderr, err.Error())
			os.Exit(1)
		}
		return
	}

	if *authzVerify != "" {
		res, err := RunStandaloneAuthzEngineFromFileGo(*authzVerify)
		if err != nil {
			os.Exit(1)
		}
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}

	if *auditApiCrudBola != "" {
		res, err := RunApiCrudBolaFromFileGo(*auditApiCrudBola)
		if err != nil {
			os.Exit(1)
		}
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}

	if *postgresWireRpc != "" {
		raw, err := readJsonFileOrStdinGo(*postgresWireRpc)
		if err != nil {
			os.Exit(1)
		}
		var req PostgresWireRpcReqGo
		if err := json.Unmarshal(raw, &req); err != nil {
			os.Exit(1)
		}
		res := RunPostgresWireRpcGo(req)
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}

	if *evalScanWindow != "" {
		raw, err := readJsonFileOrStdinGo(*evalScanWindow)
		if err != nil {
			os.Exit(1)
		}
		var req ScanWindowEvalReqGo
		if err := json.Unmarshal(raw, &req); err != nil {
			os.Exit(1)
		}
		res := EvaluateScanWindowAndZoneShardsGo(req)
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}

	if *verifyEgressCanary != "" {
		raw, err := readJsonFileOrStdinGo(*verifyEgressCanary)
		if err != nil {
			os.Exit(1)
		}
		var req EgressCanaryVerifyReqGo
		if err := json.Unmarshal(raw, &req); err != nil {
			os.Exit(1)
		}
		if req.ProxyURL == "" {
			req.ProxyURL = getSocketProxyUrlGo()
		}
		res := VerifyEgressCanaryPostureGo(req)
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}

	if *auditProxyOidcParity != "" {
		raw, err := readJsonFileOrStdinGo(*auditProxyOidcParity)
		if err != nil {
			os.Exit(1)
		}
		var req ProxyOidcParityReqGo
		if err := json.Unmarshal(raw, &req); err != nil {
			os.Exit(1)
		}
		if req.ProxyURL == "" {
			req.ProxyURL = getSocketProxyUrlGo()
		}
		res := AuditProxyRoutingAndOidcPostureGo(req)
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}

	if *evalWindowsMsrcLsc != "" {
		dbDef := strings.TrimSpace(*mcpDbPath)
		if dbDef == "" {
			dbDef = strings.TrimSpace(*mcpTsvPath)
		}
		res, err := EvaluateWindowsMsrcLscFromFileGo(*evalWindowsMsrcLsc, dbDef)
		if err != nil {
			os.Exit(1)
		}
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}

	if *dastVerify != "" {
		res, err := RunStandaloneActiveDastFromFileGo(*dastVerify)
		if err != nil {
			os.Exit(1)
		}
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}

	if *crawlBfs != "" {
		res, err := RunStandaloneWebBfsCrawlerFromFileGo(*crawlBfs)
		if err != nil {
			os.Exit(1)
		}
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}

	if *reconDns != "" {
		res, err := RunStandaloneReconDnsFromFileGo(*reconDns)
		if err != nil {
			os.Exit(1)
		}
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}

	if *queryDnsBatch != "" {
		res, err := QueryDnsBatchFromFileGo(*queryDnsBatch)
		if err != nil {
			os.Exit(1)
		}
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}

	if *auditLdapPosture != "" {
		res, err := AuditLdapDirectoryPostureFromFileGo(*auditLdapPosture)
		if err != nil {
			os.Exit(1)
		}
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}

	if *collectWindowsPosture != "" {
		res, err := CollectWindowsPostureFromFileGo(*collectWindowsPosture)
		if err != nil {
			os.Exit(1)
		}
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}

	if *collectNetosPosture != "" {
		res, err := CollectNetOsPostureFromFileGo(*collectNetosPosture)
		if err != nil {
			os.Exit(1)
		}
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}

	if *collectSshPosture != "" {
		res, err := CollectSshPostureFromFileGo(*collectSshPosture)
		if err != nil {
			os.Exit(1)
		}
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}

	if *collectSmbPosture != "" {
		res, err := CollectSmb2PostureFromFileGo(*collectSmbPosture)
		if err != nil {
			os.Exit(1)
		}
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}

	if *collectSnmpPosture != "" {
		res, err := CollectSnmpPostureFromFileGo(*collectSnmpPosture)
		if err != nil {
			os.Exit(1)
		}
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}

	if *collectDbHypervisorLsc != "" {
		res, err := CollectDbHypervisorLscFromFileGo(*collectDbHypervisorLsc)
		if err != nil {
			os.Exit(1)
		}
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}

	if *collectCloudCspm != "" {
		res, err := CollectCloudCspmFromFileGo(*collectCloudCspm)
		if err != nil {
			os.Exit(1)
		}
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}

	if *vaultSeal != "" {
		res, err := SealCredentialVaultFromFileGo(*vaultSeal)
		if err != nil {
			os.Exit(1)
		}
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}

	if *vaultUnseal != "" {
		res, err := UnsealCredentialVaultFromFileGo(*vaultUnseal)
		if err != nil {
			os.Exit(1)
		}
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}

	if *syncCsafFeeds != "" {
		res, err := SyncCsafFeedsFromFileGo(*syncCsafFeeds)
		if err != nil {
			os.Exit(1)
		}
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}

	if *syncMsrcMonths != "" {
		res, err := SyncOfficialMsrcCvrfFromFileGo(*syncMsrcMonths)
		if err != nil {
			os.Exit(1)
		}
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}

	if *syncNvdCpeMatch != "" {
		res, err := StreamSyncNvdCpeMatchFromFileGo(*syncNvdCpeMatch)
		if err != nil {
			os.Exit(1)
		}
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}

	if *compileDefMit != "" {
		res, err := CompileDefensiveMitTemplatesFromFileGo(*compileDefMit)
		if err != nil {
			os.Exit(1)
		}
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}

	if *runNvtV3Dag != "" {
		res, err := RunNvtV3DagFromFileGo(*runNvtV3Dag)
		if err != nil {
			os.Exit(1)
		}
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}

	if *discoverSubnetAlive != "" {
		res, err := RunBoreasAliveDiscoveryFromFileGo(*discoverSubnetAlive)
		if err != nil {
			os.Exit(1)
		}
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}

	if *zoneHubOnce != "" {
		res, err := RunZoneHubOnceFromJsonGo(*zoneHubOnce)
		if err != nil {
			fmt.Fprintln(os.Stderr, err.Error())
			os.Exit(1)
		}
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}

	if strings.TrimSpace(*fleetIngestOnce) != "" {
		res, err := RunFleetIngestOnceFromJsonGo(strings.TrimSpace(*fleetIngestOnce))
		if err != nil {
			fmt.Fprintln(os.Stderr, err.Error())
			os.Exit(1)
		}
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}

	if strings.TrimSpace(*serveFleetIngest) != "" {
		if err := RunFleetIngestPersistentFromJsonGo(strings.TrimSpace(*serveFleetIngest)); err != nil {
			fmt.Fprintln(os.Stderr, err.Error())
			os.Exit(1)
		}
		return
	}

	cpCfgVal := strings.TrimSpace(*controlPlaneCfg)
	if cpCfgVal == "" {
		cpCfgVal = strings.TrimSpace(*serveControlPlane)
	}
	if cpCfgVal != "" {
		if err := RunControlPlaneHttpsServerGo(cpCfgVal); err != nil {
			fmt.Fprintln(os.Stderr, err.Error())
			os.Exit(1)
		}
		return
	}

	if *emitSiemWebhook != "" {
		res, err := EmitSignedSiemWebhookFromFileGo(*emitSiemWebhook)
		if err != nil {
			fmt.Fprintln(os.Stderr, err.Error())
			os.Exit(1)
		}
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}

	if *probeHttpBatch != "" {
		res, err := RunReconHttpProbeBatchFromFileGo(*probeHttpBatch)
		if err != nil {
			os.Exit(1)
		}
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}

	if *httpExchange != "" {
		res, err := RunHttpExchangeFromFileGo(*httpExchange)
		if err != nil {
			os.Exit(1)
		}
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}

	if *catalogWebRoutes != "" {
		res, err := CatalogWebRoutesFromFileGo(*catalogWebRoutes)
		if err != nil {
			os.Exit(1)
		}
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}

	if *inspectOciArchive != "" {
		res, err := InspectOciArchiveFromFileGo(*inspectOciArchive)
		if err != nil {
			os.Exit(1)
		}
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}

	if *inspectOciRegistry != "" {
		res, err := InspectOciRegistryFromFileGo(*inspectOciRegistry)
		if err != nil {
			os.Exit(1)
		}
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}

	if *diffGitWorkspace != "" {
		res, err := DiffGitWorkspaceFromFileGo(*diffGitWorkspace)
		if err != nil {
			os.Exit(1)
		}
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}

	if *fetchJsBatch != "" {
		res, err := RunReconJsFetchBatchFromFileGo(*fetchJsBatch)
		if err != nil {
			os.Exit(1)
		}
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}

	if *selfTestSockets {
		rep := RunAllGoProtocolSelfTests()
		b, _ := json.Marshal(rep)
		fmt.Println(string(b))
		if !rep.AllPassed {
			os.Exit(1)
		}
		return
	}

	if *showVer {
		fmt.Printf("DEADHAND-Go-Security-Engine v0.1.0 ABI=1000 PSL=%d OUI=%d SCA=%d CleanAdv=%d SocketPorts=%d\n",
			len(CompiledPslTable), len(CompiledOuiTable), len(CompiledScaTable),
			len(CompiledCleanroomAdvisories), len(SupportedSocketPorts))
		return
	}
	if *osintPivot != "" {
		rep, err := RunOsintPivotFromFileGo(*osintPivot)
		if err != nil {
			os.Exit(1)
		}
		b, _ := json.Marshal(rep)
		fmt.Println(string(b))
		return
	}
	if *bolaLive != "" {
		res, err := RunLiveBolaReplayFromFileGo(*bolaLive)
		if err != nil {
			os.Exit(1)
		}
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}
	if *accessMatrix != "" {
		res, err := RunAccessMatrixFromFileGo(*accessMatrix)
		if err != nil {
			os.Exit(1)
		}
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}
	if *cloudPosture != "" {
		res, err := RunCloudPostureFromFileGo(*cloudPosture)
		if err != nil {
			os.Exit(1)
		}
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}
	if *httpFraming != "" {
		res, err := RunHttpFramingAuditFromFileGo(*httpFraming)
		if err != nil {
			os.Exit(1)
		}
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}
	if *auditTlsPosture != "" {
		res, err := RunTlsPostureBatchFromFileGo(*auditTlsPosture)
		if err != nil {
			os.Exit(1)
		}
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}
	if *auditK8sLive != "" {
		res, err := RunK8sLiveFromFileGo(*auditK8sLive)
		if err != nil {
			os.Exit(1)
		}
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}
	if *mcpServer {
		hint := *mcpTsvPath
		if hint == "" {
			hint = *mcpDbPath
		}
		if err := RunLocalMcpStdioServerGo(hint); err != nil {
			os.Exit(1)
		}
		return
	}
	if *runNvtBatch != "" {
		res, err := RunClusteredNvtBatchFromFileGo(*runNvtBatch)
		if err != nil {
			os.Exit(1)
		}
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}
	if *runWebPostureBatch != "" {
		res, err := RunWebPostureBatchFromFileGo(*runWebPostureBatch)
		if err != nil {
			os.Exit(1)
		}
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}
	if *runPlugins != "" {
		res, err := RunClusteredYamlPluginsGo(*runPlugins, *pluginsDir, *kbHints, *timeoutMs)
		if err != nil {
			os.Exit(1)
		}
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}
	if *syncEpss != "" {
		rep, err := StreamSyncFirstEpssV3FromFileGo(*syncEpss)
		if err != nil {
			b, _ := json.Marshal(FirstEpssSyncReportGo{ABI: 1000, OK: false, Error: err.Error()})
			fmt.Println(string(b))
			os.Exit(1)
		}
		b, _ := json.Marshal(rep)
		fmt.Println(string(b))
		return
	}
	if *syncFeeds != "" {
		var ecos []string
		for _, e := range strings.Split(*syncEcos, ",") {
			if t := strings.TrimSpace(e); t != "" {
				ecos = append(ecos, t)
			}
		}
		rep, err := StreamSyncCleanroomFeedsGo(*syncFeeds, ecos)
		if err != nil {
			os.Exit(1)
		}
		b, _ := json.Marshal(rep)
		fmt.Println(string(b))
		return
	}
	if *lookupOui != "" {
		if r := LookupOuiBinaryGo(*lookupOui); r != nil {
			b, _ := json.Marshal(r)
			fmt.Println(string(b))
		}
		return
	}
	if *lookupPsl != "" {
		fmt.Println(LookupPslBinaryGo(*lookupPsl))
		return
	}
	if *collectLocalLsc != "" {
		snap := CollectLocalLscSnapshotGo(*collectLocalLsc)
		b, _ := json.Marshal(snap)
		fmt.Println(string(b))
		return
	}
	if *catalogArtifactsSca != "" {
		rep, err := RunArtifactScaCatalogFromFileGo(*catalogArtifactsSca)
		if err != nil {
			os.Exit(1)
		}
		b, _ := json.Marshal(rep)
		fmt.Println(string(b))
		return
	}
	if *classifySockets != "" {
		rep, err := RunSocketDemuxBatchFromFileGo(*classifySockets)
		if err != nil {
			os.Exit(1)
		}
		b, _ := json.Marshal(rep)
		fmt.Println(string(b))
		return
	}
	if *probeHost != "" && *probeUdpPorts != "" {
		uSpecs := parseSocketSpecsFlagGo(*probeUdpPorts, 0)
		uRes := ProbeUdpPortsConcurrentGo(*probeHost, *dispHost, uSpecs, *timeoutMs)
		b, _ := json.Marshal(uRes)
		fmt.Println(string(b))
		return
	}
	if *probeHost != "" && (*probePort > 0 || *probePorts != "") {
		specs := parseSocketSpecsFlagGo(*probePorts, *probePort)
		res := ProbePortsConcurrentGo(*probeHost, *dispHost, specs, *timeoutMs)
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		return
	}
	if *outDir == "" {
		os.Exit(2)
	}
	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		os.Exit(1)
	}

	results := make(map[string]WordlistResult)
	var mu sync.Mutex
	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		seeds := []string{
			"www", "api", "dev", "staging", "stage", "test", "admin", "portal",
			"mail", "webmail", "vpn", "auth", "sso", "id", "cdn", "static",
			"media", "storage", "s3", "minio", "docs", "app", "cabinet", "dashboard",
			"git", "gitlab", "jenkins", "grafana", "kibana", "prometheus", "zabbix",
			"status", "backend", "cms", "crm", "erp", "billing", "db",
		}
		seen := make(map[string]struct{}, 160000)
		list := make([]string, 0, 160000)
		for _, s := range seeds {
			seen[s] = struct{}{}
			list = append(list, s)
		}
		used := false
		dnsFiles := []string{
			"DNS/services-names.txt",
			"DNS/subdomains-top1million-110000.txt",
			"DNS/bitquark-subdomains-top100000.txt",
		}
		for _, rel := range dnsFiles {
			if streamFileLines(filepath.Join(*secRoot, rel), func(raw string) {
				tok := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(raw)), "*.")
				if _, ok := seen[tok]; !ok && isValidDNSLabel(tok) {
					seen[tok] = struct{}{}
					list = append(list, tok)
				}
			}) {
				used = true
			}
		}
		sha, err := writeAndHashLines(filepath.Join(*outDir, "subdomains_seclists.txt"), list)
		if err == nil {
			orig := "DEADHAND-Builtin-Seed (MIT)"
			if used {
				orig = "SecLists/Discovery/DNS (MIT, Go-Indexed)"
			}
			mu.Lock()
			results["wordlist_subdomains"] = WordlistResult{"wordlist_subdomains", len(list), sha, orig}
			mu.Unlock()
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		seeds := []string{
			"/robots.txt", "/sitemap.xml", "/swagger.json", "/openapi.json",
			"/v1/api-docs", "/graphql", "/.well-known/security.txt",
			"/.well-known/openid-configuration", "/actuator/health",
			"/wp-json/wp/v2/users", "/server-status", "/nginx_status",
		}
		seen := make(map[string]struct{}, 240000)
		list := make([]string, 0, 240000)
		for _, s := range seeds {
			seen[s] = struct{}{}
			list = append(list, s)
		}
		used := false
		webFiles := []string{
			"Web-Content/Common-DB-Backups.txt",
			"Web-Content/SAP-NetWeaver.txt",
			"Web-Content/Roundcube-123.txt",
			"Web-Content/DirBuster-2007_directory-list-2.3-medium.txt",
		}
		for _, rel := range webFiles {
			if streamFileLines(filepath.Join(*secRoot, rel), func(raw string) {
				ln := strings.TrimSpace(raw)
				if ln == "" || strings.HasPrefix(ln, "#") || strings.ContainsRune(ln, ' ') {
					return
				}
				norm := "/" + strings.TrimLeft(ln, "/")
				if len(norm) <= 140 {
					if _, ok := seen[norm]; !ok {
						seen[norm] = struct{}{}
						list = append(list, norm)
					}
				}
			}) {
				used = true
			}
		}
		sha, err := writeAndHashLines(filepath.Join(*outDir, "web_paths_seclists.txt"), list)
		if err == nil {
			orig := "DEADHAND-Builtin-Seed (MIT)"
			if used {
				orig = "SecLists/Discovery/Web-Content (MIT, Go-Indexed)"
			}
			mu.Lock()
			results["wordlist_web_paths"] = WordlistResult{"wordlist_web_paths", len(list), sha, orig}
			mu.Unlock()
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		seeds := []string{
			"id", "user_id", "account_id", "org_id", "role", "admin", "debug",
			"redirect", "redirect_uri", "next", "url", "callback", "token",
			"api_key", "file", "path", "template", "page", "limit", "offset",
			"sort", "filter", "q", "search",
		}
		seen := make(map[string]struct{}, 12000)
		list := make([]string, 0, 12000)
		for _, s := range seeds {
			seen[s] = struct{}{}
			list = append(list, s)
		}
		used := false
		for _, subDir := range []string{"Web-Content/BurpSuite-ParamMiner", "Variables"} {
			entries, err := os.ReadDir(filepath.Join(*secRoot, subDir))
			if err == nil {
				for _, ent := range entries {
					if !ent.IsDir() {
						if streamFileLines(filepath.Join(*secRoot, subDir, ent.Name()), func(raw string) {
							tok := strings.TrimSpace(raw)
							if _, ok := seen[tok]; !ok && isValidParamName(tok) {
								seen[tok] = struct{}{}
								list = append(list, tok)
							}
						}) {
							used = true
						}
					}
				}
			}
		}
		sha, err := writeAndHashLines(filepath.Join(*outDir, "api_params_seclists.txt"), list)
		if err == nil {
			orig := "DEADHAND-Builtin-Seed (MIT)"
			if used {
				orig = "SecLists/ParamMiner+Variables (MIT, Go-Indexed)"
			}
			mu.Lock()
			results["wordlist_api_params"] = WordlistResult{"wordlist_api_params", len(list), sha, orig}
			mu.Unlock()
		}
	}()

	wg.Wait()
	rep := IndexerReport{ABI: 1000, Engine: "go-goroutine-indexer", Wordlists: results}
	enc, _ := json.Marshal(rep)
	fmt.Println(string(enc))
}
