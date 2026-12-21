// DEADHAND Standalone Zero-Python SARIF 2.1.0, CycloneDX 1.5 SBOM & Threat-Intel DB Sync (v0.1.0, ABI=1000, CGO=0)
// SPDX-License-Identifier: MIT
package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	defaultIntelDbFeedLatestURL = "https://github.com/perimeter-sec/deadhand/releases/download/intel-feed-latest/deadhand-intel-db.sqlite.gz"
	defaultIntelDbReleaseURL    = "https://github.com/perimeter-sec/deadhand/releases/download/v0.1.0/deadhand-intel-db.sqlite.gz"
	defaultIntelDbLatestStable  = "https://github.com/perimeter-sec/deadhand/releases/latest/download/deadhand-intel-db.sqlite.gz"
	maxCompressedDbBytes        = 512 << 20  // 512 MiB cap for compressed .gz stream
	maxDecompressedDbBytes      = 1536 << 20 // 1.5 GiB cap against gzip decompression bombs
)

type StandaloneBundleDbReportGo struct {
	ABI              int    `json:"abi"`
	OK               bool   `json:"ok"`
	SourceDB         string `json:"source_db"`
	BundlePath       string `json:"bundle_path"`
	ManifestPath     string `json:"manifest_path"`
	RawBytes         int64  `json:"raw_bytes"`
	CompressedBytes  int64  `json:"compressed_bytes"`
	RawSHA256        string `json:"raw_sha256"`
	CompressedSHA256 string `json:"compressed_sha256"`
	TotalRecords     int64  `json:"total_records"`
}

type StandaloneSyncDbReqGo struct {
	URL            string `json:"url"`
	DestDBPath     string `json:"dest_db_path"`
	ExpectedSHA256 string `json:"expected_sha256"`
	ProxyURL       string `json:"proxy_url"`
	AllowLoopback  bool   `json:"allow_loopback"`
	TimeoutSec     int    `json:"timeout_sec"`
}

type StandaloneSyncDbReportGo struct {
	ABI              int    `json:"abi"`
	OK               bool   `json:"ok"`
	SourceURL        string `json:"source_url"`
	DestDBPath       string `json:"dest_db_path"`
	CompressedSHA256 string `json:"compressed_sha256"`
	RawSHA256        string `json:"raw_sha256"`
	RawBytes         int64  `json:"raw_bytes"`
	TotalPages       uint32 `json:"total_pages"`
	TotalRecords     int64  `json:"total_records"`
	NotusLSCRows     int64  `json:"notus_lsc_rows"`
	DefensiveMitNVTs int64  `json:"defensive_mit_nvts"`
}

func writeAtomicRegularOrStdoutGo(outPath string, data []byte, perm os.FileMode) error {
	trimmed := strings.TrimSpace(outPath)
	if trimmed == "" {
		return nil
	}
	if trimmed == "-" {
		_, err := os.Stdout.Write(data)
		if err == nil && (len(data) == 0 || data[len(data)-1] != '\n') {
			_, err = os.Stdout.Write([]byte{'\n'})
		}
		return err
	}
	if lfi, err := os.Lstat(trimmed); err == nil {
		if (lfi.Mode()&os.ModeSymlink) != 0 || !lfi.Mode().IsRegular() {
			return fmt.Errorf("refusing to overwrite non-regular path: %s", trimmed)
		}
	}
	dir := filepath.Dir(trimmed)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmpF, err := os.CreateTemp(dir, ".deadhand_out_*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmpF.Name()
	if _, err := tmpF.Write(data); err != nil {
		_ = tmpF.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmpF.Sync(); err != nil {
		_ = tmpF.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmpF.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	_ = os.Chmod(tmpName, perm)
	if err := os.Rename(tmpName, trimmed); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

func normalizeStandaloneSqliteHeaderDeleteModeGo(dbPath string) (bool, string, error) {
	f, err := os.OpenFile(dbPath, os.O_RDWR, 0o600)
	if err != nil {
		return false, "", err
	}
	defer f.Close()
	var hdr [100]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return false, "", err
	}
	if !bytes.Equal(hdr[:16], []byte("SQLite format 3\x00")) {
		return false, "", errors.New("invalid SQLite3 magic header")
	}
	changed := false
	if hdr[18] == 2 || hdr[19] == 2 {
		hdr[18] = 1
		hdr[19] = 1
		if _, err := f.WriteAt(hdr[18:20], 18); err != nil {
			return false, "", err
		}
		if err := f.Sync(); err != nil {
			return false, "", err
		}
		changed = true
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return changed, "", err
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return changed, "", err
	}
	return changed, hex.EncodeToString(h.Sum(nil)), nil
}

func BundleIntelDbGzipGo(srcDbPath string, outGzPath string) (*StandaloneBundleDbReportGo, error) {
	resolvedSrc := resolveDefaultIntelDbPathGo(srcDbPath)
	sfi, err := os.Lstat(resolvedSrc)
	if err != nil {
		return nil, fmt.Errorf("source_db_stat_failed: %w", err)
	}
	if (sfi.Mode()&os.ModeSymlink) != 0 || !sfi.Mode().IsRegular() {
		return nil, errors.New("refusing symlink or non-regular source SQLite DB")
	}
	if walFi, wErr := os.Stat(resolvedSrc + "-wal"); wErr == nil && walFi.Size() > 0 {
		return nil, errors.New("refusing to bundle SQLite DB with non-empty -wal sidecar; run PRAGMA wal_checkpoint(TRUNCATE) and PRAGMA journal_mode=DELETE first")
	}
	if hdrF, hErr := os.Open(resolvedSrc); hErr == nil {
		var hdr24 [24]byte
		_, rErr := io.ReadFull(hdrF, hdr24[:])
		_ = hdrF.Close()
		if rErr == nil && (hdr24[18] != 1 || hdr24[19] != 1) {
			return nil, fmt.Errorf("refusing to bundle SQLite DB in WAL header mode [%d,%d]; expected rollback-journal [1,1] for rootless read-only mounts", hdr24[18], hdr24[19])
		}
	}
	rd, err := openSqliteBTreeReaderGo(resolvedSrc)
	if err != nil {
		return nil, fmt.Errorf("source_db_invalid: %w", err)
	}
	manifests := rd.readDatasetManifestGo()
	_ = rd.Close()
	var totalRecs int64
	for k, v := range manifests {
		if k != "distro_lsc_advisories" && k != "cleanroom_kev_nvts" && !strings.HasPrefix(k, "wordlist_") {
			totalRecs += v
		}
	}
	if lfi, lErr := os.Lstat(outGzPath); lErr == nil && ((lfi.Mode()&os.ModeSymlink) != 0 || !lfi.Mode().IsRegular()) {
		return nil, fmt.Errorf("refusing non-regular bundle destination: %s", outGzPath)
	}
	outDir := filepath.Dir(outGzPath)
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil, err
	}
	inF, err := os.Open(resolvedSrc)
	if err != nil {
		return nil, err
	}
	defer inF.Close()

	tmpGz, err := os.CreateTemp(outDir, ".deadhand_db_bundle_*.gz.tmp")
	if err != nil {
		return nil, err
	}
	tmpName := tmpGz.Name()
	gzHasher := sha256.New()
	rawHasher := sha256.New()
	mw := io.MultiWriter(tmpGz, gzHasher)
	gw, _ := gzip.NewWriterLevel(mw, gzip.DefaultCompression)
	gw.Name = "deadhand_intel.db"

	buf := make([]byte, 65536)
	var rawBytes int64
	for {
		n, rErr := inF.Read(buf)
		if n > 0 {
			rawBytes += int64(n)
			_, _ = rawHasher.Write(buf[:n])
			if _, wErr := gw.Write(buf[:n]); wErr != nil {
				_ = gw.Close()
				_ = tmpGz.Close()
				_ = os.Remove(tmpName)
				return nil, wErr
			}
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			_ = gw.Close()
			_ = tmpGz.Close()
			_ = os.Remove(tmpName)
			return nil, rErr
		}
	}
	if err := gw.Close(); err != nil {
		_ = tmpGz.Close()
		_ = os.Remove(tmpName)
		return nil, err
	}
	if err := tmpGz.Sync(); err != nil {
		_ = tmpGz.Close()
		_ = os.Remove(tmpName)
		return nil, err
	}
	gzStat, _ := tmpGz.Stat()
	compBytes := int64(0)
	if gzStat != nil {
		compBytes = gzStat.Size()
	}
	if err := tmpGz.Close(); err != nil {
		_ = os.Remove(tmpName)
		return nil, err
	}
	_ = os.Chmod(tmpName, 0o644)
	if err := os.Rename(tmpName, outGzPath); err != nil {
		_ = os.Remove(tmpName)
		return nil, err
	}
	compSha := hex.EncodeToString(gzHasher.Sum(nil))
	rawSha := hex.EncodeToString(rawHasher.Sum(nil))
	manPath := outGzPath + ".sha256"
	manLine := fmt.Sprintf("%s  %s\n", compSha, filepath.Base(outGzPath))
	if err := writeAtomicRegularOrStdoutGo(manPath, []byte(manLine), 0o644); err != nil {
		return nil, err
	}
	return &StandaloneBundleDbReportGo{
		ABI:              1000,
		OK:               true,
		SourceDB:         resolvedSrc,
		BundlePath:       outGzPath,
		ManifestPath:     manPath,
		RawBytes:         rawBytes,
		CompressedBytes:  compBytes,
		RawSHA256:        rawSha,
		CompressedSHA256: compSha,
		TotalRecords:     totalRecs,
	}, nil
}

func resolveDestIntelDbWritePathGo(explicit string) string {
	if strings.TrimSpace(explicit) != "" {
		return strings.TrimSpace(explicit)
	}
	if envP := strings.TrimSpace(os.Getenv("DEADHAND_INTEL_DB")); envP != "" {
		return envP
	}
	if wd, err := os.Getwd(); err == nil {
		cand := filepath.Join(wd, "intel", "deadhand_intel.db")
		if fi, sErr := os.Stat(filepath.Dir(cand)); sErr == nil && fi.IsDir() {
			return cand
		}
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".local", "share", "deadhand", "intel", "deadhand_intel.db")
	}
	return "intel/deadhand_intel.db"
}

func isLoopbackHostGo(host string) bool {
	clean := strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]")
	if clean == "localhost" {
		return true
	}
	if ip := net.ParseIP(clean); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

func buildDbSyncHTTPClientGo(proxyURL string, timeoutSec int, allowLoopback bool, seedURLs []string) *http.Client {
	if timeoutSec <= 0 {
		timeoutSec = 180
	}
	dialer := &net.Dialer{Timeout: 12 * time.Second, KeepAlive: 15 * time.Second}
	var inScopes []string
	if allowLoopback {
		inScopes = []string{"127.0.0.1", "localhost", "::1"}
	}
	for _, su := range seedURLs {
		if pu, err := url.Parse(strings.TrimSpace(su)); err == nil && pu != nil && pu.Hostname() != "" {
			nh := normalizeHostTokenGo(pu.Hostname())
			if nh != "" && !isCloudMetadataAddrGo(nh) {
				inScopes = append(inScopes, nh)
			}
		}
	}
	// Allow official GitHub asset CDN redirects (objects.githubusercontent.com / release-assets.githubusercontent.com)
	inScopes = append(inScopes, "github.com", "*.githubusercontent.com")
	dialFn, effPx, hasProxy, _, _ := buildScopedSafeDialContextGo(
		dialer, proxyURL, inScopes, nil, seedURLs, nil,
	)
	tr := &http.Transport{
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2: true,
		DialContext:       dialFn,
	}
	configureTransportProxyFailClosedGo(tr, effPx)
	return &http.Client{
		Transport: tr,
		Timeout:   time.Duration(timeoutSec) * time.Second,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) >= 6 || r.URL == nil {
				return errors.New("sync_db_redirect_limit_exceeded")
			}
			sch := strings.ToLower(r.URL.Scheme)
			if sch == "http" {
				if !allowLoopback || !isLoopbackHostGo(r.URL.Hostname()) {
					return errors.New("sync_db_https_downgrade_blocked")
				}
			} else if sch != "https" {
				return errors.New("sync_db_invalid_redirect_scheme")
			}
			if isUnsafeTargetReconGo(r.URL.String(), inScopes, nil, allowLoopback, hasProxy) {
				return errors.New("sync_db_unsafe_redirect_blocked")
			}
			return nil
		},
	}
}

func openSyncDbStreamGo(rawURL string, allowLoopback bool, cli *http.Client) (io.ReadCloser, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, err
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "file" {
		if !allowLoopback {
			return nil, errors.New("file:// scheme requires --allow-loopback")
		}
		fp := filepath.FromSlash(u.Path)
		if len(fp) >= 3 && (fp[0] == '/' || fp[0] == '\\') && fp[2] == ':' && ((fp[1] >= 'A' && fp[1] <= 'Z') || (fp[1] >= 'a' && fp[1] <= 'z')) {
			fp = fp[1:]
		}
		lfi, sErr := os.Lstat(fp)
		if sErr != nil || (lfi.Mode()&os.ModeSymlink) != 0 || !lfi.Mode().IsRegular() {
			return nil, errors.New("invalid local file:// bundle source")
		}
		return os.Open(fp)
	}
	if scheme == "http" {
		if !allowLoopback || !isLoopbackHostGo(u.Hostname()) {
			return nil, errors.New("HTTPS required for remote Threat-Intel DB sync (use --allow-loopback only for 127.0.0.1)")
		}
	} else if scheme != "https" {
		return nil, fmt.Errorf("unsupported URL scheme: %s", scheme)
	}
	if !allowLoopback && (isCloudMetadataAddrGo(u.Hostname()) || isLoopbackHostGo(u.Hostname())) {
		return nil, errors.New("loopback or metadata address blocked without --allow-loopback")
	}
	req, err := http.NewRequest("GET", rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "DEADHAND-ThreatIntel-Sync/0.1.0")
	resp, err := cli.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("HTTP status %d fetching %s", resp.StatusCode, rawURL)
	}
	return resp.Body, nil
}

func SyncIntelDbFromUrlGo(req StandaloneSyncDbReqGo) (*StandaloneSyncDbReportGo, error) {
	srcURL := strings.TrimSpace(req.URL)
	if srcURL == "" {
		srcURL = strings.TrimSpace(os.Getenv("DEADHAND_DB_URL"))
	}
	var fallbackURLs []string
	if srcURL == "" {
		srcURL = defaultIntelDbFeedLatestURL
		fallbackURLs = []string{defaultIntelDbReleaseURL, defaultIntelDbLatestStable}
	}
	destDB := resolveDestIntelDbWritePathGo(req.DestDBPath)
	if lfi, err := os.Lstat(destDB); err == nil && ((lfi.Mode()&os.ModeSymlink) != 0 || !lfi.Mode().IsRegular()) {
		return nil, fmt.Errorf("refusing non-regular destination DB path: %s", destDB)
	}
	destDir := filepath.Dir(destDB)
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return nil, err
	}

	seedSyncURLs := append([]string{srcURL}, fallbackURLs...)
	cli := buildDbSyncHTTPClientGo(req.ProxyURL, req.TimeoutSec, req.AllowLoopback, seedSyncURLs)
	expSha := strings.ToLower(strings.TrimSpace(req.ExpectedSHA256))
	if expSha == "" {
		manRc, mErr := openSyncDbStreamGo(srcURL+".sha256", req.AllowLoopback, cli)
		for _, fbURL := range fallbackURLs {
			if mErr == nil {
				break
			}
			if fbRc, fbErr := openSyncDbStreamGo(fbURL+".sha256", req.AllowLoopback, cli); fbErr == nil {
				srcURL = fbURL
				manRc = fbRc
				mErr = nil
				break
			}
		}
		if mErr != nil {
			return nil, fmt.Errorf("sha256_manifest_fetch_failed: %w", mErr)
		}
		manBytes, rErr := io.ReadAll(io.LimitReader(manRc, 4096))
		_ = manRc.Close()
		if rErr != nil {
			return nil, rErr
		}
		fields := strings.Fields(string(manBytes))
		if len(fields) > 0 {
			expSha = strings.ToLower(strings.TrimSpace(fields[0]))
		}
	}
	if len(expSha) != 64 {
		return nil, errors.New("missing or invalid 64-hex SHA-256 digest for Threat-Intel DB bundle")
	}

	gzRc, err := openSyncDbStreamGo(srcURL, req.AllowLoopback, cli)
	if err != nil {
		return nil, err
	}
	tmpGz, err := os.CreateTemp(destDir, ".deadhand_sync_*.gz.tmp")
	if err != nil {
		_ = gzRc.Close()
		return nil, err
	}
	tmpGzName := tmpGz.Name()
	_ = tmpGz.Chmod(0o600)
	gzHash := sha256.New()
	dlBytes, dlErr := io.Copy(io.MultiWriter(tmpGz, gzHash), io.LimitReader(gzRc, maxCompressedDbBytes+1))
	_ = gzRc.Close()
	if dlErr != nil || dlBytes > maxCompressedDbBytes {
		_ = tmpGz.Close()
		_ = os.Remove(tmpGzName)
		if dlErr != nil {
			return nil, dlErr
		}
		return nil, errors.New("compressed DB bundle exceeds 512 MiB safety cap")
	}
	actGzSha := hex.EncodeToString(gzHash.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(actGzSha), []byte(expSha)) != 1 {
		_ = tmpGz.Close()
		_ = os.Remove(tmpGzName)
		return nil, fmt.Errorf("SHA-256 mismatch on DB bundle: expected %s, got %s", expSha, actGzSha)
	}
	if _, err := tmpGz.Seek(0, io.SeekStart); err != nil {
		_ = tmpGz.Close()
		_ = os.Remove(tmpGzName)
		return nil, err
	}

	gr, gErr := gzip.NewReader(tmpGz)
	if gErr != nil {
		_ = tmpGz.Close()
		_ = os.Remove(tmpGzName)
		return nil, fmt.Errorf("gzip_header_invalid: %w", gErr)
	}
	tmpDb, err := os.CreateTemp(destDir, ".deadhand_intel_*.db.tmp")
	if err != nil {
		_ = gr.Close()
		_ = tmpGz.Close()
		_ = os.Remove(tmpGzName)
		return nil, err
	}
	tmpDbName := tmpDb.Name()
	_ = tmpDb.Chmod(0o600)
	rawHash := sha256.New()
	rawBytes, uErr := io.Copy(io.MultiWriter(tmpDb, rawHash), io.LimitReader(gr, maxDecompressedDbBytes+1))
	_ = gr.Close()
	_ = tmpGz.Close()
	_ = os.Remove(tmpGzName)
	if uErr != nil || rawBytes > maxDecompressedDbBytes {
		_ = tmpDb.Close()
		_ = os.Remove(tmpDbName)
		if uErr != nil {
			return nil, uErr
		}
		return nil, errors.New("decompressed SQLite DB exceeds 1.5 GiB safety cap")
	}
	if err := tmpDb.Sync(); err != nil {
		_ = tmpDb.Close()
		_ = os.Remove(tmpDbName)
		return nil, err
	}
	_ = tmpDb.Close()

	_, normSha, normErr := normalizeStandaloneSqliteHeaderDeleteModeGo(tmpDbName)
	if normErr != nil {
		_ = os.Remove(tmpDbName)
		return nil, fmt.Errorf("sqlite_header_normalize_failed: %w", normErr)
	}

	rd, vErr := openSqliteBTreeReaderGo(tmpDbName)
	if vErr != nil {
		_ = os.Remove(tmpDbName)
		return nil, fmt.Errorf("verified_sqlite_btree_open_failed: %w", vErr)
	}
	manifests := rd.readDatasetManifestGo()
	pages := rd.totalPages
	rootsCnt := len(rd.roots)
	_ = rd.Close()
	var totalRecs int64
	for k, v := range manifests {
		if k != "distro_lsc_advisories" && k != "cleanroom_kev_nvts" && !strings.HasPrefix(k, "wordlist_") {
			totalRecs += v
		}
	}
	if rootsCnt < 4 || totalRecs <= 0 {
		_ = os.Remove(tmpDbName)
		return nil, errors.New("SQLite B-Tree integrity check failed: missing tables or empty manifest")
	}
	_ = os.Chmod(tmpDbName, 0o644)
	if err := os.Rename(tmpDbName, destDB); err != nil {
		_ = os.Remove(tmpDbName)
		return nil, err
	}
	rawSha := normSha
	if rawSha == "" {
		rawSha = hex.EncodeToString(rawHash.Sum(nil))
	}
	_ = writeAtomicRegularOrStdoutGo(
		destDB+".sha256",
		[]byte(fmt.Sprintf("%s  %s\n", rawSha, filepath.Base(destDB))),
		0o644,
	)
	return &StandaloneSyncDbReportGo{
		ABI:              1000,
		OK:               true,
		SourceURL:        srcURL,
		DestDBPath:       destDB,
		CompressedSHA256: actGzSha,
		RawSHA256:        rawSha,
		RawBytes:         rawBytes,
		TotalPages:       pages,
		TotalRecords:     totalRecs,
		NotusLSCRows:     manifests["distro_lsc_advisories"],
		DefensiveMitNVTs: manifests["defensive_mit_nvts"],
	}, nil
}

func sarifLevelFromSevGo(sev string) string {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	default:
		return "note"
	}
}

type sarifItemInputGo struct {
	RuleID         string
	Title          string
	Severity       string
	CVSS           float64
	EPSS           float64
	EpssPercentile float64
	IsKEV          bool
	HasEpssMeta    bool
	CWE            string
	AssetURI       string
	Message        string
	Remediation    string
}

func renderSarif210BytesGo(items []sarifItemInputGo) ([]byte, error) {
	rules := make([]map[string]any, 0, len(items))
	results := make([]map[string]any, 0, len(items))
	seenRule := make(map[string]bool)
	for _, it := range items {
		rid := strings.TrimSpace(it.RuleID)
		if rid == "" {
			rid = "DEADHAND-RULE"
		}
		cwe := strings.ToUpper(strings.TrimSpace(it.CWE))
		if !strings.HasPrefix(cwe, "CWE-") {
			cwe = "CWE-200"
		}
		cvss := it.CVSS
		if cvss <= 0 {
			cvss = 7.5
		}
		if !seenRule[rid] {
			seenRule[rid] = true
			rules = append(rules, map[string]any{
				"id":               rid,
				"name":             it.Title,
				"shortDescription": map[string]any{"text": it.Title},
				"help":             map[string]any{"text": it.Remediation},
				"properties": map[string]any{
					"tags":              []string{"security", cwe},
					"security-severity": strconv.FormatFloat(cvss, 'f', 1, 64),
				},
			})
		}
		uri := strings.TrimSpace(it.AssetURI)
		if uri == "" {
			uri = "target"
		}
		props := map[string]any{
			"cwe":         cwe,
			"cvss_score":  cvss,
			"severity":    it.Severity,
			"remediation": it.Remediation,
		}
		if it.HasEpssMeta {
			props["epss"] = it.EPSS
			props["epss_percentile"] = it.EpssPercentile
			props["is_kev"] = it.IsKEV
		}
		results = append(results, map[string]any{
			"ruleId":  rid,
			"level":   sarifLevelFromSevGo(it.Severity),
			"message": map[string]any{"text": it.Message},
			"locations": []map[string]any{
				{
					"physicalLocation": map[string]any{
						"artifactLocation": map[string]any{"uri": uri},
						"region":           map[string]any{"startLine": 1},
					},
				},
			},
			"properties": props,
		})
	}
	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{
			{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":           "DEADHAND",
						"version":        "0.1.0",
						"informationUri": "https://github.com/perimeter-sec/deadhand",
						"rules":          rules,
					},
				},
				"results": results,
			},
		},
	}
	return json.MarshalIndent(doc, "", "  ")
}

func WriteStandaloneOciSarifGo(rep *StandaloneOciAuditReportGo, outPath string) error {
	if strings.TrimSpace(outPath) == "" || rep == nil {
		return nil
	}
	items := make([]sarifItemInputGo, 0, len(rep.Vulnerabilities))
	for _, v := range rep.Vulnerabilities {
		rid := "DEADHAND-LSC-" + strings.ToUpper(v.SourcePackage)
		if len(v.CVEs) > 0 {
			rid = v.CVEs[0]
		}
		msg := fmt.Sprintf("%s (%s %s < %s) in %s [EPSS=%.5f P=%.5f KEV=%v]: %s",
			v.Package, v.SourcePackage, v.InstalledVersion, v.FixedVersion, v.Distro,
			v.EPSS, v.EpssPercentile, v.IsKEV, strings.Join(v.CVEs, ", "))
		items = append(items, sarifItemInputGo{
			RuleID:         rid,
			Title:          fmt.Sprintf("Container Package Vulnerability in %s (%s)", v.Package, v.SourcePackage),
			Severity:       v.Severity,
			CVSS:           v.CVSS,
			EPSS:           v.EPSS,
			EpssPercentile: v.EpssPercentile,
			IsKEV:          v.IsKEV,
			HasEpssMeta:    true,
			CWE:            v.CWE,
			AssetURI:       rep.Target,
			Message:        msg,
			Remediation:    v.Remediation,
		})
	}
	b, err := renderSarif210BytesGo(items)
	if err != nil {
		return err
	}
	return writeAtomicRegularOrStdoutGo(outPath, b, 0o644)
}

func WriteStandaloneOciCycloneDxGo(
	rep *StandaloneOciAuditReportGo,
	packagesText string,
	deps []CatalogedDependencyGo,
	outPath string,
) error {
	if strings.TrimSpace(outPath) == "" || rep == nil {
		return nil
	}
	purlNs := "deb/debian"
	if strings.HasPrefix(rep.DistroID, "ubuntu:") {
		purlNs = "deb/ubuntu"
	} else if strings.HasPrefix(rep.DistroID, "alpine:") {
		purlNs = "apk/alpine"
	} else if strings.HasPrefix(rep.DistroID, "rhel:") || strings.HasPrefix(rep.DistroID, "rocky:") || strings.HasPrefix(rep.DistroID, "almalinux:") {
		purlNs = "rpm/redhat"
	}
	comps := make([]map[string]any, 0, rep.PackagesScanned+len(deps))
	seenRef := make(map[string]bool)
	pkgRefByBin := make(map[string]string)

	for _, rawLn := range strings.Split(packagesText, "\n") {
		fields := strings.Fields(rawLn)
		if len(fields) < 2 {
			continue
		}
		binPkg := strings.ToLower(strings.SplitN(fields[0], ":", 2)[0])
		binVer := fields[1]
		purl := fmt.Sprintf("pkg:%s/%s@%s", purlNs, binPkg, url.QueryEscape(binVer))
		if seenRef[purl] {
			continue
		}
		seenRef[purl] = true
		pkgRefByBin[binPkg] = purl
		comps = append(comps, map[string]any{
			"type":    "library",
			"bom-ref": purl,
			"name":    binPkg,
			"version": binVer,
			"purl":    purl,
		})
	}
	for _, d := range deps {
		ref := strings.TrimSpace(d.Purl)
		if ref == "" {
			ref = fmt.Sprintf("pkg:%s/%s@%s", strings.ToLower(d.Ecosystem), d.Package, d.Version)
		}
		if seenRef[ref] {
			continue
		}
		seenRef[ref] = true
		pkgRefByBin[d.Package] = ref
		pkgRefByBin[strings.ToLower(d.Package)] = ref
		if _, normP, _ := expandScaPackageCandidatesGo(d.Ecosystem, d.Package, d.Version); normP != "" {
			pkgRefByBin[normP] = ref
			pkgRefByBin[strings.ToLower(normP)] = ref
		}
		comps = append(comps, map[string]any{
			"type":    "library",
			"bom-ref": ref,
			"name":    d.Package,
			"version": d.Version,
			"purl":    ref,
		})
	}

	cdxVulns := make([]map[string]any, 0, len(rep.Vulnerabilities))
	for _, v := range rep.Vulnerabilities {
		ref := pkgRefByBin[v.Package]
		if ref == "" {
			ref = pkgRefByBin[strings.ToLower(v.Package)]
		}
		if ref == "" {
			if v.Distro != "" && v.Distro != rep.DistroID {
				ref = buildArtifactPurlGo(v.Distro, v.Package, v.InstalledVersion)
			} else {
				ref = fmt.Sprintf("pkg:%s/%s@%s", purlNs, v.Package, v.InstalledVersion)
			}
		}
		for _, cid := range v.CVEs {
			epVal := v.EPSS
			pctVal := v.EpssPercentile
			kevVal := v.IsKEV
			if rep.CveIntel != nil {
				if cm, okM := rep.CveIntel[strings.ToUpper(cid)]; okM {
					epVal = cm.EPSS
					pctVal = cm.EpssPercentile
					kevVal = cm.IsKEV
				}
			}
			ratings := []map[string]any{
				{
					"score":    v.CVSS,
					"severity": strings.ToLower(v.Severity),
					"method":   "CVSSv31",
				},
				{
					"score":  epVal,
					"method": "other",
					"source": map[string]any{"name": "FIRST-EPSS-v3"},
				},
			}
			cdxVulns = append(cdxVulns, map[string]any{
				"id":              cid,
				"epss":            epVal,
				"epss_percentile": pctVal,
				"is_kev":          kevVal,
				"ratings":         ratings,
				"properties": []map[string]any{
					{"name": "deadhand:epss", "value": strconv.FormatFloat(epVal, 'f', 5, 64)},
					{"name": "deadhand:epss_percentile", "value": strconv.FormatFloat(pctVal, 'f', 5, 64)},
					{"name": "deadhand:is_kev", "value": strconv.FormatBool(kevVal)},
				},
				"recommendation": v.Remediation,
				"analysis": map[string]any{
					"state":         "exploitable",
					"justification": "requires_environment",
					"detail": fmt.Sprintf(
						"Installed %s < fixed %s (%s) [EPSS=%.5f, Percentile=%.5f, KEV=%v]",
						v.InstalledVersion, v.FixedVersion, v.Distro, epVal, pctVal, kevVal,
					),
				},
				"affects": []map[string]any{{"ref": ref}},
			})
		}
	}

	doc := map[string]any{
		"bomFormat":   "CycloneDX",
		"specVersion": "1.5",
		"version":     1,
		"metadata": map[string]any{
			"timestamp": time.Now().UTC().Format(time.RFC3339),
			"tools": []map[string]any{
				{"vendor": "DEADHAND", "name": "deadhand-core", "version": "0.1.0"},
			},
			"component": map[string]any{
				"type":    "container",
				"name":    rep.Target,
				"version": rep.DistroID,
			},
		},
		"components":      comps,
		"vulnerabilities": cdxVulns,
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomicRegularOrStdoutGo(outPath, b, 0o644)
}

func WriteStandaloneScanSarifGo(
	target string,
	sockHits []SocketProbeResult,
	webHits []YamlPluginFinding,
	cpeHits []CpeServiceVulnerabilityGo,
	outPath string,
) error {
	if strings.TrimSpace(outPath) == "" {
		return nil
	}
	var items []sarifItemInputGo
	for _, ch := range cpeHits {
		rid := strings.TrimSpace(ch.PrimaryCVE)
		if rid == "" {
			rid = ch.RuleID
		}
		items = append(items, sarifItemInputGo{
			RuleID:      rid,
			Title:       ch.Title,
			Severity:    ch.Severity,
			CVSS:        ch.CVSS,
			CWE:         ch.CWE,
			AssetURI:    ch.Asset,
			Message:     fmt.Sprintf("%s — %s", ch.Title, ch.Evidence),
			Remediation: ch.Remediation,
		})
	}
	for _, sh := range sockHits {
		if !sh.HasFinding || strings.TrimSpace(sh.Title) == "" {
			continue
		}
		items = append(items, sarifItemInputGo{
			RuleID:      fmt.Sprintf("DEADHAND-SOCK-%d", sh.Port),
			Title:       sh.Title,
			Severity:    sh.Severity,
			CVSS:        sh.CVSS,
			CWE:         sh.CWE,
			AssetURI:    fmt.Sprintf("tcp://%s", joinDispHostPortGo(sh.Host, sh.Port)),
			Message:     fmt.Sprintf("%s (%s)", sh.Title, sh.Evidence),
			Remediation: sh.Remediation,
		})
	}
	for _, wh := range webHits {
		items = append(items, sarifItemInputGo{
			RuleID:      wh.PluginID,
			Title:       wh.Title,
			Severity:    wh.Severity,
			CVSS:        wh.CVSS,
			CWE:         wh.CWE,
			AssetURI:    wh.Asset,
			Message:     fmt.Sprintf("%s — %s", wh.Title, wh.Evidence),
			Remediation: wh.Remediation,
		})
	}
	if len(items) == 0 {
		_ = target
	}
	b, err := renderSarif210BytesGo(items)
	if err != nil {
		return err
	}
	return writeAtomicRegularOrStdoutGo(outPath, b, 0o644)
}

func WriteStandaloneBolaSarifGo(rep *LiveBolaReplayReportGo, outPath string) error {
	if strings.TrimSpace(outPath) == "" || rep == nil {
		return nil
	}
	items := make([]sarifItemInputGo, 0, len(rep.Findings))
	for idx, f := range rep.Findings {
		cvss := 8.6
		if strings.EqualFold(f.Severity, "Critical") {
			cvss = 9.1
		}
		items = append(items, sarifItemInputGo{
			RuleID:      fmt.Sprintf("DEADHAND-BOLA-%d", idx+1),
			Title:       f.Class,
			Severity:    f.Severity,
			CVSS:        cvss,
			CWE:         f.CWE,
			AssetURI:    rep.URL,
			Message:     fmt.Sprintf("%s %s: %s", rep.Method, rep.URL, f.Evidence),
			Remediation: "Enforce object-level tenant/owner authorization check against authenticated principal ID.",
		})
	}
	b, err := renderSarif210BytesGo(items)
	if err != nil {
		return err
	}
	return writeAtomicRegularOrStdoutGo(outPath, b, 0o644)
}
