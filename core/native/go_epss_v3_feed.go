// DEADHAND FIRST.org EPSS v3 O(1)-RAM Streaming Gzip CSV Feed Synchronizer (ABI=1000)
// SPDX-License-Identifier: MIT
// Downloads official FIRST EPSS v3 (cve, epss, percentile) daily compressed stream with
// SSRF-scoped DialContext, fail-closed proxy enforcement, and atomic SHA-256 TSV manifest output.
package main

import (
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"time"
)

const (
	defaultFirstEpssV3PrimaryURL  = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
	defaultFirstEpssV3FallbackURL = "https://epss.cyentia.com/epss_scores-current.csv.gz"
	maxFirstEpssCompressedBytes   = 64 << 20  // 64 MiB compressed gzip stream cap
	maxFirstEpssDecompressedBytes = 256 << 20 // 256 MiB decompressed CSV stream cap
)

type FirstEpssSyncReqGo struct {
	OutputTsvPath string `json:"output_tsv_path"`
	FeedURL       string `json:"feed_url,omitempty"`
	ProxyURL      string `json:"proxy_url,omitempty"`
	AllowLoopback bool   `json:"allow_loopback,omitempty"`
	TimeoutSec    int    `json:"timeout_sec,omitempty"`
}

type FirstEpssSyncReportGo struct {
	ABI          int    `json:"abi"`
	OK           bool   `json:"ok"`
	Error        string `json:"error,omitempty"`
	SourceURL    string `json:"source_url"`
	ModelVersion string `json:"model_version,omitempty"`
	ScoreDate    string `json:"score_date,omitempty"`
	TotalSynced  int    `json:"total_synced"`
	OutputPath   string `json:"output_path"`
	Sha256Hex    string `json:"sha256_hex"`
	ManifestPath string `json:"manifest_path"`
}

func isAllowedFirstEpssHostGo(host string, allowLoopback bool) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if allowLoopback && isLoopbackHostGo(h) {
		return true
	}
	if h == "epss.empiricalsecurity.com" || h == "epss.cyentia.com" || h == "api.first.org" {
		return true
	}
	for _, sfx := range []string{".empiricalsecurity.com", ".cyentia.com", ".cloudfront.net", ".amazonaws.com"} {
		if strings.HasSuffix(h, sfx) && len(h) > len(sfx) {
			return true
		}
	}
	return false
}

func parseFirstEpssCommentHeaderGo(line string) (string, string) {
	trimmed := strings.TrimPrefix(strings.TrimSpace(line), "#")
	var modelVer, scoreDate string
	for _, part := range strings.Split(trimmed, ",") {
		kv := strings.SplitN(strings.TrimSpace(part), ":", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(kv[0]))
		v := strings.TrimSpace(kv[1])
		switch k {
		case "model_version":
			modelVer = cleanTsvFieldGo(v, 48)
		case "score_date":
			scoreDate = cleanTsvFieldGo(v, 48)
		}
	}
	return modelVer, scoreDate
}

func parseFirstEpssCsvStreamToWriterGo(
	r io.Reader,
	bw *bufio.Writer,
	maxRows int,
) (int, string, string, error) {
	sc := bufio.NewScanner(io.LimitReader(r, maxFirstEpssDecompressedBytes))
	sc.Buffer(make([]byte, 32*1024), 256*1024)
	var modelVer, scoreDate string
	count := 0
	for sc.Scan() {
		ln := strings.TrimSpace(sc.Text())
		if ln == "" {
			continue
		}
		if strings.HasPrefix(ln, "#") {
			if modelVer == "" && scoreDate == "" {
				modelVer, scoreDate = parseFirstEpssCommentHeaderGo(ln)
			}
			continue
		}
		if strings.HasPrefix(strings.ToLower(ln), "cve,") {
			continue
		}
		parts := strings.Split(ln, ",")
		if len(parts) < 3 {
			continue
		}
		cid := extractCanonicalCveTokenGo(parts[0])
		if cid == "" {
			continue
		}
		epVal, err1 := strconv.ParseFloat(strings.TrimSpace(parts[1]), 64)
		pctVal, err2 := strconv.ParseFloat(strings.TrimSpace(parts[2]), 64)
		if err1 != nil || err2 != nil || epVal < 0.0 || epVal > 1.0 || pctVal < 0.0 || pctVal > 1.0 {
			continue
		}
		if _, wErr := fmt.Fprintf(bw, "%s\t%.5f\t%.5f\tPublic-Registry-Data\n", cid, epVal, pctVal); wErr != nil {
			return count, modelVer, scoreDate, wErr
		}
		count++
		if maxRows > 0 && count >= maxRows {
			break
		}
	}
	if sErr := sc.Err(); sErr != nil {
		return count, modelVer, scoreDate, sErr
	}
	return count, modelVer, scoreDate, nil
}

func StreamSyncFirstEpssV3Go(req FirstEpssSyncReqGo) (*FirstEpssSyncReportGo, error) {
	prevGC := debug.SetGCPercent(50)
	defer debug.SetGCPercent(prevGC)

	outTsvPath := strings.TrimSpace(req.OutputTsvPath)
	if outTsvPath == "" {
		return nil, errors.New("missing_output_tsv_path")
	}
	if lfi, lErr := os.Lstat(outTsvPath); lErr == nil && (lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular()) {
		return nil, fmt.Errorf("refusing non-regular output path: %s", outTsvPath)
	}
	manifestPath := outTsvPath + ".sha256"
	if mfi, mErr := os.Lstat(manifestPath); mErr == nil && (mfi.Mode()&os.ModeSymlink != 0 || !mfi.Mode().IsRegular()) {
		return nil, fmt.Errorf("refusing non-regular manifest path: %s", manifestPath)
	}

	rawPx := strings.TrimSpace(req.ProxyURL)
	if rawPx == "" {
		rawPx = getSocketProxyUrlGo()
	}
	if rawPx != "" {
		if _, _, _, ok := parseValidatedProxyUrlGo(rawPx); !ok {
			return nil, errors.New("invalid_proxy_url_for_epss_sync")
		}
	}

	var candURLs []string
	if customU := strings.TrimSpace(req.FeedURL); customU != "" {
		candURLs = []string{customU}
	} else {
		candURLs = []string{defaultFirstEpssV3PrimaryURL, defaultFirstEpssV3FallbackURL}
	}

	allowedScopes := []string{
		"epss.empiricalsecurity.com",
		"*.empiricalsecurity.com",
		"epss.cyentia.com",
		"*.cyentia.com",
		"api.first.org",
		"*.cloudfront.net",
		"*.amazonaws.com",
	}
	if req.AllowLoopback {
		allowedScopes = append(allowedScopes, "127.0.0.1", "localhost", "::1")
	}

	timeoutSec := req.TimeoutSec
	if timeoutSec <= 0 {
		timeoutSec = 240
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 15 * time.Second}
	dialFn, px, hasProxy, allowLoop, _ := buildScopedSafeDialContextGo(
		dialer, rawPx, allowedScopes, nil, candURLs, nil,
	)
	if req.AllowLoopback {
		allowLoop = true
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
		Timeout:   time.Duration(timeoutSec) * time.Second,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) >= 5 || r.URL == nil {
				return errors.New("epss_too_many_redirects")
			}
			isLoop := allowLoop && isLoopbackHostGo(r.URL.Hostname())
			if !strings.EqualFold(r.URL.Scheme, "https") && !(isLoop && strings.EqualFold(r.URL.Scheme, "http")) {
				return errors.New("epss_https_downgrade_blocked")
			}
			if !isAllowedFirstEpssHostGo(r.URL.Hostname(), allowLoop) {
				return errors.New("epss_redirect_host_outside_trusted_scope")
			}
			if isUnsafeTargetReconGo(r.URL.String(), allowedScopes, nil, allowLoop, hasProxy) {
				return errors.New("epss_redirect_blocked_by_ssrf_guard")
			}
			return nil
		},
	}

	var lastErr error
	for _, uClean := range candURLs {
		uLow := strings.ToLower(uClean)
		reqReq, rErr := http.NewRequest("GET", uClean, nil)
		if rErr != nil {
			lastErr = rErr
			continue
		}
		isLoop := allowLoop && reqReq.URL != nil && isLoopbackHostGo(reqReq.URL.Hostname())
		if !strings.HasPrefix(uLow, "https://") && !(isLoop && strings.HasPrefix(uLow, "http://")) {
			lastErr = errors.New("epss_https_scheme_required")
			continue
		}
		if reqReq.URL == nil || !isAllowedFirstEpssHostGo(reqReq.URL.Hostname(), allowLoop) {
			lastErr = errors.New("epss_host_outside_trusted_scope")
			continue
		}
		if isUnsafeTargetReconGo(uClean, allowedScopes, nil, allowLoop, hasProxy) {
			lastErr = errors.New("epss_url_blocked_by_ssrf_guard")
			continue
		}
		resp, gErr := cli.Do(reqReq)
		if gErr != nil {
			lastErr = gErr
			continue
		}
		if resp.StatusCode != 200 {
			_ = resp.Body.Close()
			lastErr = fmt.Errorf("epss_http_status_%d", resp.StatusCode)
			continue
		}
		gzReader, gzErr := gzip.NewReader(io.LimitReader(resp.Body, maxFirstEpssCompressedBytes))
		if gzErr != nil {
			_ = resp.Body.Close()
			lastErr = gzErr
			continue
		}
		if err := os.MkdirAll(filepath.Dir(outTsvPath), 0o755); err != nil {
			_ = gzReader.Close()
			_ = resp.Body.Close()
			return nil, err
		}
		tmpF, cErr := os.CreateTemp(filepath.Dir(outTsvPath), ".deadhand_epss_v3_*.tsv.tmp")
		if cErr != nil {
			_ = gzReader.Close()
			_ = resp.Body.Close()
			return nil, cErr
		}
		tmpName := tmpF.Name()
		hasher := sha256.New()
		bw := bufio.NewWriterSize(io.MultiWriter(tmpF, hasher), 262144)
		synced, modelVer, scoreDate, pErr := parseFirstEpssCsvStreamToWriterGo(gzReader, bw, 1000000)
		_ = gzReader.Close()
		_ = resp.Body.Close()
		if pErr != nil || synced == 0 {
			_ = tmpF.Close()
			_ = os.Remove(tmpName)
			if pErr != nil {
				lastErr = pErr
			} else {
				lastErr = errors.New("epss_stream_empty")
			}
			continue
		}
		if err := bw.Flush(); err != nil {
			_ = tmpF.Close()
			_ = os.Remove(tmpName)
			return nil, err
		}
		if err := tmpF.Sync(); err != nil {
			_ = tmpF.Close()
			_ = os.Remove(tmpName)
			return nil, err
		}
		if err := tmpF.Close(); err != nil {
			_ = os.Remove(tmpName)
			return nil, err
		}
		_ = os.Chmod(tmpName, 0o644)
		if err := os.Rename(tmpName, outTsvPath); err != nil {
			_ = os.Remove(tmpName)
			return nil, err
		}
		shaHex := hex.EncodeToString(hasher.Sum(nil))
		manLine := fmt.Sprintf("%s  %s\n", shaHex, filepath.Base(outTsvPath))
		if err := writeAtomicRegularOrStdoutGo(manifestPath, []byte(manLine), 0o644); err != nil {
			return nil, err
		}
		return &FirstEpssSyncReportGo{
			ABI:          1000,
			OK:           true,
			SourceURL:    uClean,
			ModelVersion: modelVer,
			ScoreDate:    scoreDate,
			TotalSynced:  synced,
			OutputPath:   outTsvPath,
			Sha256Hex:    shaHex,
			ManifestPath: manifestPath,
		}, nil
	}
	if lastErr == nil {
		lastErr = errors.New("epss_sync_failed")
	}
	return nil, lastErr
}

func StreamSyncFirstEpssV3FromFileGo(arg string) (*FirstEpssSyncReportGo, error) {
	trimmed := strings.TrimSpace(arg)
	if trimmed == "-" || strings.HasPrefix(trimmed, "{") || strings.HasSuffix(strings.ToLower(trimmed), ".json") {
		raw, err := readJsonFileOrStdinGo(trimmed)
		if err != nil {
			return nil, err
		}
		var req FirstEpssSyncReqGo
		if err := json.Unmarshal(raw, &req); err != nil {
			return nil, err
		}
		return StreamSyncFirstEpssV3Go(req)
	}
	return StreamSyncFirstEpssV3Go(FirstEpssSyncReqGo{OutputTsvPath: trimmed})
}
