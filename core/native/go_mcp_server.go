// DEADHAND Native Go Read-Only Local JSON-RPC 2.0 MCP Server (`--mcp-server`)
// SPDX-License-Identifier: MIT
// 100% Local stdio transport, zero external API keys, zero network egress.
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

type mcpRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type mcpResponse struct {
	JSONRPC string    `json:"jsonrpc"`
	ID      any       `json:"id"`
	Result  any       `json:"result,omitempty"`
	Error   *mcpError `json:"error,omitempty"`
}

type mcpError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpCallParams struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments"`
}

func searchCleanroomAdvisoryGo(query string, tsvHintPath string) []map[string]any {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return nil
	}
	var out []map[string]any
	for _, r := range CompiledCleanroomAdvisories {
		if strings.Contains(strings.ToLower(r.ID), q) || strings.Contains(strings.ToLower(r.Product), q) || strings.Contains(strings.ToLower(r.Vendor), q) {
			out = append(out, map[string]any{
				"id": r.ID, "vendor": r.Vendor, "product": r.Product, "cpe23": r.CPE23,
				"min_ver": r.MinVer, "max_ver": r.MaxVer, "cvss": r.CVSS,
				"severity": r.Severity, "cwe": r.CWE, "is_kev": r.IsKEV == 1,
				"summary": r.Summary, "remediation": r.Remediation, "spdx": r.SPDX,
			})
			if len(out) >= 10 {
				return out
			}
		}
	}
	for _, s := range CompiledScaTable {
		if strings.Contains(strings.ToLower(s.CVE), q) || strings.Contains(strings.ToLower(s.Pkg), q) {
			out = append(out, map[string]any{
				"id": s.CVE, "ecosystem": s.Eco, "package": s.Pkg,
				"min_ver": s.MinV, "max_ver": s.MaxV, "cvss": s.CVSS, "severity": s.Sev,
			})
			if len(out) >= 10 {
				return out
			}
		}
	}
	if tsvHintPath != "" {
		cleanHint := filepath.Clean(strings.TrimSpace(tsvHintPath))
		if fi, stErr := os.Lstat(cleanHint); stErr == nil && fi.Mode()&os.ModeSymlink == 0 && fi.Mode().IsRegular() {
			if f, err := os.Open(cleanHint); err == nil {
				defer f.Close()
				if fSt, fErr := f.Stat(); fErr == nil && os.SameFile(fi, fSt) && fSt.Mode().IsRegular() {
					hdr := make([]byte, 16)
					nHdr, _ := f.Read(hdr)
					if nHdr >= 15 && strings.HasPrefix(string(hdr[:nHdr]), "SQLite format 3") {
						return out
					}
					_, _ = f.Seek(0, 0)
					sc := bufio.NewScanner(io.LimitReader(f, 128<<20))
					sc.Buffer(make([]byte, 0, 65536), 1024*1024)
					for sc.Scan() && len(out) < 10 {
						ln := sc.Text()
						if strings.Contains(strings.ToLower(ln), q) {
							cols := strings.Split(ln, "\t")
							if len(cols) >= 14 {
								out = append(out, map[string]any{
									"id": cols[0], "vendor": cols[1], "product": cols[2],
									"cpe23": cols[3], "min_ver": cols[4], "max_ver": cols[5],
									"severity": cols[7], "cwe": cols[8], "summary": cols[12],
								})
							}
						}
					}
				}
			}
		}
	}
	return out
}


func handleMcpToolCallGo(params mcpCallParams, intelHint string) (any, *mcpError) {
	switch params.Name {
	case "deadhand_engine_posture":
		info := map[string]any{
			"engine":          "DEADHAND Polyglot Native Security Engine",
			"version":         "0.1.0",
			"abi":             1000,
			"socket_ports":    len(SupportedSocketPorts),
			"oui_vendors":     len(CompiledOuiTable),
			"psl_suffixes":    len(CompiledPslTable),
			"clean_seed_cves": len(CompiledCleanroomAdvisories),
			"cloud_ai_keys":   0,
		}
		b, _ := json.Marshal(info)
		return map[string]any{"content": []map[string]any{{"type": "text", "text": string(b)}}}, nil
	case "deadhand_lookup_oui":
		mac, _ := params.Arguments["mac"].(string)
		hit := LookupOuiBinaryGo(mac)
		b, _ := json.Marshal(hit)
		return map[string]any{"content": []map[string]any{{"type": "text", "text": string(b)}}}, nil
	case "deadhand_check_public_suffix":
		dom, _ := params.Arguments["suffix"].(string)
		ok := LookupPslBinaryGo(dom)
		return map[string]any{"content": []map[string]any{{"type": "text", "text": fmt.Sprintf(`{"suffix":%q,"is_public_suffix":%v}`, dom, ok)}}}, nil
	case "deadhand_query_advisory":
		q, _ := params.Arguments["query"].(string)
		hits := searchCleanroomAdvisoryGo(q, intelHint)
		b, _ := json.Marshal(hits)
		return map[string]any{"content": []map[string]any{{"type": "text", "text": string(b)}}}, nil
	case "deadhand_list_scan_profiles":
		profiles := []map[string]any{
			{"id": "passive_light", "title": "Safe Passive / Light", "recon_mode": "subdomains", "active_dast": false, "socket_audit": false},
			{"id": "external_easm", "title": "External Domain EASM", "recon_mode": "full", "active_dast": true, "socket_audit": true},
			{"id": "internal_lan", "title": "Internal LAN / Lab Subnet", "recon_mode": "ports", "active_dast": true, "socket_audit": true},
			{"id": "deep_web_dast", "title": "Deep Web, API & Stateful AuthZ", "recon_mode": "web_js", "active_dast": true, "socket_audit": false},
			{"id": "credentialed_compliance", "title": "Credentialed LSC, SAST/SCA & 7-Framework Compliance", "recon_mode": "full", "active_dast": false, "socket_audit": true},
			{"id": "enterprise_deep", "title": "Enterprise Deep Full-Spectrum (49-Native)", "recon_mode": "full", "active_dast": true, "socket_audit": true},
		}
		b, _ := json.Marshal(profiles)
		return map[string]any{"content": []map[string]any{{"type": "text", "text": string(b)}}}, nil
	case "deadhand_verify_feed_manifest":
		targetP := strings.TrimSpace(intelHint)
		if argP, ok := params.Arguments["path"].(string); ok && strings.TrimSpace(argP) != "" {
			rawA := strings.TrimSpace(argP)
			cleanA := filepath.Clean(rawA)
			baseDir := filepath.Dir(targetP)
			if baseDir == "" || baseDir == "." {
				baseDir = "intel"
			}
			ext := strings.ToLower(filepath.Ext(cleanA))
			if strings.Contains(rawA, "..") || filepath.IsAbs(rawA) || filepath.Base(cleanA) != cleanA || (ext != ".db" && ext != ".tsv" && ext != ".json") {
				b, _ := json.Marshal(map[string]any{"verified": false, "reason": "invalid_or_disallowed_feed_path"})
				return map[string]any{"content": []map[string]any{{"type": "text", "text": string(b)}}}, nil
			}
			targetP = filepath.Join(baseDir, filepath.Base(cleanA))
		}
		ver := verifyFeedManifestSha256Go(targetP)
		b, _ := json.Marshal(ver)
		return map[string]any{"content": []map[string]any{{"type": "text", "text": string(b)}}}, nil
	default:
		return nil, &mcpError{Code: -32601, Message: "Unknown DEADHAND MCP tool: " + params.Name}
	}
}

func verifyFeedManifestSha256Go(targetPath string) map[string]any {
	cleanPath := filepath.Clean(strings.TrimSpace(targetPath))
	if cleanPath == "" || cleanPath == "." {
		return map[string]any{"verified": false, "reason": "empty_path"}
	}
	fi, stErr := os.Lstat(cleanPath)
	if stErr != nil {
		return map[string]any{"verified": false, "reason": "open_failed"}
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return map[string]any{"verified": false, "reason": "non_regular_or_symlink"}
	}
	f, err := os.Open(cleanPath)
	if err != nil {
		return map[string]any{"verified": false, "reason": "open_failed"}
	}
	defer f.Close()
	fSt, fErr := f.Stat()
	if fErr != nil || !os.SameFile(fi, fSt) || !fSt.Mode().IsRegular() {
		return map[string]any{"verified": false, "reason": "file_identity_changed"}
	}
	const maxFeedVerifyBytes int64 = 512 << 20
	if fSt.Size() > maxFeedVerifyBytes {
		return map[string]any{"verified": false, "reason": "file_exceeds_max_bytes"}
	}
	h := sha256.New()
	nBytes, cerr := io.Copy(h, io.LimitReader(f, maxFeedVerifyBytes+1))
	if cerr != nil {
		return map[string]any{"verified": false, "reason": "read_failed"}
	}
	if nBytes > maxFeedVerifyBytes {
		return map[string]any{"verified": false, "reason": "file_exceeds_max_bytes"}
	}
	actual := hex.EncodeToString(h.Sum(nil))
	manBytes, _, merr := readBoundedRegularFileGo(cleanPath+".sha256", 65536)
	if merr != nil {
		if errors.Is(merr, os.ErrNotExist) {
			return map[string]any{"verified": false, "manifest_present": false, "sha256": actual, "bytes": nBytes, "reason": "manifest_missing"}
		}
		return map[string]any{"verified": false, "manifest_present": true, "sha256": actual, "reason": "manifest_read_failed"}
	}
	fields := strings.Fields(string(manBytes))
	expected := ""
	if len(fields) > 0 {
		expected = strings.ToLower(strings.TrimSpace(fields[0]))
	}
	match := len(expected) == 64 && subtle.ConstantTimeCompare([]byte(expected), []byte(actual)) == 1
	return map[string]any{
		"verified":         match,
		"manifest_present": true,
		"sha256":           actual,
		"expected_sha256":  expected,
		"bytes":            nBytes,
	}
}

func readMcpLineBoundedGo(br *bufio.Reader, maxLineBytes int) (line []byte, tooLong bool, eof bool) {
	var acc bytes.Buffer
	for {
		frag, isPrefix, err := br.ReadLine()
		if len(frag) > 0 {
			if !tooLong {
				if acc.Len()+len(frag) > maxLineBytes {
					tooLong = true
					acc.Reset()
				} else {
					acc.Write(frag)
				}
			}
		}
		if !isPrefix {
			if err != nil {
				if acc.Len() == 0 && !tooLong {
					return nil, false, true
				}
				return acc.Bytes(), tooLong, false
			}
			return acc.Bytes(), tooLong, false
		}
		if err != nil {
			return acc.Bytes(), tooLong, true
		}
	}
}

func RunLocalMcpStdioServerGo(intelHintPath string) error {
	br := bufio.NewReaderSize(os.Stdin, 65536)
	bw := bufio.NewWriter(os.Stdout)
	for {
		lineBytes, tooLong, eof := readMcpLineBoundedGo(br, 1048576)
		if tooLong {
			errResp := mcpResponse{
				JSONRPC: "2.0",
				ID:      nil,
				Error:   &mcpError{Code: -32600, Message: "Request exceeds 1 MiB limit"},
			}
			encE, _ := json.Marshal(errResp)
			_, _ = bw.Write(encE)
			_ = bw.WriteByte('\n')
			_ = bw.Flush()
			if eof {
				break
			}
			continue
		}
		if eof && len(lineBytes) == 0 {
			break
		}
		raw := strings.TrimSpace(string(lineBytes))
		if raw == "" {
			if eof {
				break
			}
			continue
		}
		var req mcpRequest
		if err := json.Unmarshal([]byte(raw), &req); err != nil {
			errResp := mcpResponse{
				JSONRPC: "2.0",
				ID:      nil,
				Error:   &mcpError{Code: -32700, Message: "Parse error"},
			}
			encE, _ := json.Marshal(errResp)
			_, _ = bw.Write(encE)
			_ = bw.WriteByte('\n')
			_ = bw.Flush()
			continue
		}
		if req.JSONRPC != "2.0" || req.Method == "" {
			errResp := mcpResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &mcpError{Code: -32600, Message: "Invalid Request"},
			}
			encE, _ := json.Marshal(errResp)
			_, _ = bw.Write(encE)
			_ = bw.WriteByte('\n')
			_ = bw.Flush()
			continue
		}
		if req.ID == nil {
			continue
		}
		var resp mcpResponse
		resp.JSONRPC = "2.0"
		resp.ID = req.ID
		switch req.Method {
		case "initialize":
			resp.Result = map[string]any{
				"protocolVersion": "2024-11-05",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "deadhand-local-mcp", "version": "0.1.0"},
			}
		case "ping":
			resp.Result = map[string]any{}
		case "tools/list":
			strProp := func(k string) map[string]any {
				return map[string]any{
					"type":       "object",
					"properties": map[string]any{k: map[string]any{"type": "string"}},
					"required":   []string{k},
				}
			}
			resp.Result = map[string]any{
				"tools": []map[string]any{
					{
						"name":        "deadhand_engine_posture",
						"description": "Read-only DEADHAND v0.1.0 native engine status",
						"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
					},
					{
						"name":        "deadhand_lookup_oui",
						"description": "Lookup IEEE MAC OUI hardware vendor offline",
						"inputSchema": strProp("mac"),
					},
					{
						"name":        "deadhand_check_public_suffix",
						"description": "Check Mozilla Public Suffix List boundary offline",
						"inputSchema": strProp("suffix"),
					},
					{
						"name":        "deadhand_query_advisory",
						"description": "Query Clean-Room CVE/OSV/KEV advisories offline",
						"inputSchema": strProp("query"),
					},
					{
						"name":        "deadhand_list_scan_profiles",
						"description": "List 6 canonical DEADHAND Enterprise Scan Profiles",
						"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
					},
					{
						"name":        "deadhand_verify_feed_manifest",
						"description": "Verify SHA-256 digest of local DEADHAND threat feed file",
						"inputSchema": map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}}},
					},
				},
			}
		case "tools/call":
			var cp mcpCallParams
			if err := json.Unmarshal(req.Params, &cp); err != nil {
				resp.Error = &mcpError{Code: -32602, Message: "Invalid tool call params"}
			} else {
				res, merr := handleMcpToolCallGo(cp, intelHintPath)
				resp.Result = res
				resp.Error = merr
			}
		default:
			resp.Error = &mcpError{Code: -32601, Message: "Method not found: " + req.Method}
		}
		enc, _ := json.Marshal(resp)
		_, _ = bw.Write(enc)
		_ = bw.WriteByte('\n')
		_ = bw.Flush()
	}
	return nil
}
