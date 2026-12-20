// DEADHAND Pure-Go Official OASIS CSAF 2.0 & Microsoft MSRC CVRF v3.0 Stream Indexer (ABI=1000)
// SPDX-License-Identifier: MIT
package main

import (
	"crypto/ed25519"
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
	"regexp"
	"strconv"
	"strings"
	"time"
)

type WindowsMsrcCsafRecordGo struct {
	CveID          string  `json:"cve_id"`
	ProductFamily  string  `json:"product_family"`
	BuildMajor     int     `json:"build_major"`
	MinFixedUBR    int     `json:"min_fixed_ubr"`
	FixingKB       string  `json:"fixing_kb"`
	SupersededByKB string  `json:"superseded_by_kb"`
	CVSS           float64 `json:"cvss"`
	CWE            string  `json:"cwe"`
	IsKEV          bool    `json:"is_kev"`
	Summary        string  `json:"summary"`
	SpdxLicense    string  `json:"spdx_license"`
}

type NetOsPsirtCsafRecordGo struct {
	CveID       string  `json:"cve_id"`
	Vendor      string  `json:"vendor"`
	OsFamily    string  `json:"os_family"`
	TrainPrefix string  `json:"train_prefix"`
	MinVer      string  `json:"min_ver"`
	FixedVer    string  `json:"fixed_ver"`
	CVSS        float64 `json:"cvss"`
	CWE         string  `json:"cwe"`
	IsKEV       bool    `json:"is_kev"`
	AdvisoryID  string  `json:"advisory_id"`
	Summary     string  `json:"summary"`
	SpdxLicense string  `json:"spdx_license"`
}

type CsafFeedSourceSpecGo struct {
	FeedURL          string          `json:"feed_url,omitempty"`
	InlineDocument   json.RawMessage `json:"inline_document,omitempty"`
	ExpectedSHA256   string          `json:"expected_sha256,omitempty"`
	Ed25519PubKeyHex string          `json:"ed25519_pubkey_hex,omitempty"`
	Ed25519SigHex    string          `json:"ed25519_sig_hex,omitempty"`
}

type CsafSyncRequestGo struct {
	Sources      []CsafFeedSourceSpecGo `json:"sources"`
	ProxyURL     string                 `json:"proxy_url,omitempty"`
	InScopeHosts []string               `json:"in_scope_hosts,omitempty"`
	OutOfScope   []string               `json:"out_of_scope,omitempty"`
	VerifyTLS    bool                   `json:"verify_tls"`
	TimeoutMs    int                    `json:"timeout_ms,omitempty"`
}

type CsafSyncReportGo struct {
	ABI               int                       `json:"abi"`
	OK                bool                      `json:"ok"`
	DocumentsParsed   int                       `json:"documents_parsed"`
	WindowsMsrcCount  int                       `json:"windows_msrc_count"`
	NetOsPsirtCount   int                       `json:"netos_psirt_count"`
	WindowsMsrcRows   []WindowsMsrcCsafRecordGo `json:"windows_msrc_lsc,omitempty"`
	NetOsPsirtRows    []NetOsPsirtCsafRecordGo  `json:"netos_psirt_lsc,omitempty"`
	Error             string                    `json:"error,omitempty"`
}

type csafDocEnvelopeGo struct {
	Document struct {
		Category  string `json:"category"`
		Title     string `json:"title"`
		Publisher struct {
			Name string `json:"name"`
		} `json:"publisher"`
		Tracking struct {
			ID string `json:"id"`
		} `json:"tracking"`
	} `json:"document"`
	ProductTree struct {
		Branches         []csafBranchGo   `json:"branches"`
		FullProductNames []csafFullProdGo `json:"full_product_names"`
	} `json:"product_tree"`
	Vulnerabilities []csafVulnGo `json:"vulnerabilities"`
}

type csafFullProdGo struct {
	ProductID                 string `json:"product_id"`
	Name                      string `json:"name"`
	ProductIdentificationHelp struct {
		CPE string `json:"cpe"`
	} `json:"product_identification_helper"`
}

type csafBranchGo struct {
	Category string         `json:"category"`
	Name     string         `json:"name"`
	Product  csafFullProdGo `json:"product"`
	Branches []csafBranchGo `json:"branches"`
}

type csafVulnGo struct {
	CVE   string `json:"cve"`
	Title string `json:"title"`
	CWE   struct {
		ID string `json:"id"`
	} `json:"cwe"`
	Notes []struct {
		Category string `json:"category"`
		Text     string `json:"text"`
	} `json:"notes"`
	Scores []struct {
		Products []string `json:"products"`
		CvssV3   struct {
			BaseScore float64 `json:"baseScore"`
		} `json:"cvss_v3"`
	} `json:"scores"`
	Threats []struct {
		Category string `json:"category"`
		Details  string `json:"details"`
	} `json:"threats"`
	ProductStatus struct {
		KnownAffected []string `json:"known_affected"`
		Fixed         []string `json:"fixed"`
	} `json:"product_status"`
	Remediations []struct {
		Category     string   `json:"category"`
		Details      string   `json:"details"`
		URL          string   `json:"url"`
		ProductIDs   []string `json:"product_ids"`
		Supercedence string   `json:"supercedence"`
		SupersededBy string   `json:"superseded_by"`
	} `json:"remediations"`
}

type resolvedCsafProductGo struct {
	ProductID     string
	Vendor        string
	ProductFamily string
	FullName      string
	VersionToken  string
	CPE           string
	IsWindows     bool
	WinBuildMajor int
	WinFixedUBR   int
	NetOsFamily   string
	TrainPrefix   string
}

var (
	reCsafWinBuildUbrGo = regexp.MustCompile(`(?:10\.0\.|6\.3\.)(9600|14393|17763|19044|19045|20348|22621|22631|26100)\.(\d{1,6})`)
	reCsafKbTokenGo     = regexp.MustCompile(`(?i)\bKB(\d{6,7})\b`)
	reCsafSemverTokenGo = regexp.MustCompile(`(\d+\.\d+(?:\.\d+)?(?:[a-zA-Z0-9.\-_]{0,12})?)`)
)

func inferWindowsBuildFromNameGo(name string) int {
	low := strings.ToLower(name)
	switch {
	case strings.Contains(low, "2025") || strings.Contains(low, "24h2") || strings.Contains(low, "26100"):
		return 26100
	case strings.Contains(low, "23h2") || strings.Contains(low, "22631"):
		return 22631
	case strings.Contains(low, "windows 11") && (strings.Contains(low, "22h2") || strings.Contains(low, "22621")):
		return 22621
	case strings.Contains(low, "server 2022") || strings.Contains(low, "20348"):
		return 20348
	case strings.Contains(low, "windows 10") && (strings.Contains(low, "21h2") || strings.Contains(low, "19044")):
		return 19044
	case strings.Contains(low, "windows 10") || strings.Contains(low, "19045"):
		return 19045
	case strings.Contains(low, "server 2019") || strings.Contains(low, "17763"):
		return 17763
	case strings.Contains(low, "server 2016") || strings.Contains(low, "14393"):
		return 14393
	case strings.Contains(low, "2012 r2") || strings.Contains(low, "9600"):
		return 9600
	}
	return 0
}

func inferNetOsFamilyGo(vendor, name, cpe string) (string, string) {
	comb := strings.ToLower(vendor + " " + name + " " + cpe)
	switch {
	case (strings.Contains(comb, "ios xe") || strings.Contains(comb, "ios-xe") || strings.Contains(comb, "ios_xe") || strings.Contains(comb, "cisco ios")) &&
		!strings.Contains(comb, "ios xr") && !strings.Contains(comb, "ios_xr") && !strings.Contains(comb, "ios-xr"):
		return "Cisco", "iosxe"
	case strings.Contains(comb, "fortios") || strings.Contains(comb, "fortigate"):
		return "Fortinet", "fortios"
	case strings.Contains(comb, "pan-os") || strings.Contains(comb, "panos") || strings.Contains(comb, "palo alto"):
		return "Palo Alto Networks", "panos"
	case strings.Contains(comb, "junos") || strings.Contains(comb, "juniper"):
		return "Juniper Networks", "junos"
	}
	return "", ""
}

func deriveTrainPrefixGo(ver string) string {
	clean := strings.TrimSpace(strings.TrimLeft(ver, "vV"))
	parts := strings.Split(clean, ".")
	if len(parts) >= 2 {
		p0 := parts[0]
		p1 := parts[1]
		for idx, ch := range p1 {
			if ch < '0' || ch > '9' {
				p1 = p1[:idx]
				break
			}
		}
		if p0 != "" && p1 != "" {
			return p0 + "." + p1
		}
	}
	return clean
}

func walkCsafBranchesGo(
	branches []csafBranchGo,
	curVendor string,
	curFamily string,
	curVer string,
	out map[string]resolvedCsafProductGo,
	depth int,
) {
	if depth > 32 || len(out) >= 16384 {
		return
	}
	for _, br := range branches {
		if len(out) >= 16384 {
			return
		}
		v := curVendor
		f := curFamily
		ver := curVer
		switch strings.ToLower(strings.TrimSpace(br.Category)) {
		case "vendor":
			v = strings.TrimSpace(br.Name)
		case "product_family", "product_name":
			if f == "" {
				f = strings.TrimSpace(br.Name)
			} else {
				f = f + " " + strings.TrimSpace(br.Name)
			}
		case "product_version", "patch_level":
			ver = strings.TrimSpace(br.Name)
		}
		if strings.TrimSpace(br.Product.ProductID) != "" {
			registerResolvedCsafProdGo(br.Product, v, f, ver, out)
		}
		if len(br.Branches) > 0 {
			walkCsafBranchesGo(br.Branches, v, f, ver, out, depth+1)
		}
	}
}

func registerResolvedCsafProdGo(
	fp csafFullProdGo,
	vendor string,
	family string,
	verHint string,
	out map[string]resolvedCsafProductGo,
) {
	pid := strings.TrimSpace(fp.ProductID)
	if pid == "" {
		return
	}
	full := strings.TrimSpace(fp.Name)
	if full == "" {
		full = strings.TrimSpace(family + " " + verHint)
	}
	rp := resolvedCsafProductGo{
		ProductID:     pid,
		Vendor:        vendor,
		ProductFamily: strings.TrimSpace(family),
		FullName:      full,
		VersionToken:  verHint,
		CPE:           strings.TrimSpace(fp.ProductIdentificationHelp.CPE),
	}
	if rp.ProductFamily == "" {
		rp.ProductFamily = full
	}
	comb := full + " " + verHint
	if m := reCsafWinBuildUbrGo.FindStringSubmatch(comb); len(m) == 3 {
		rp.IsWindows = true
		rp.WinBuildMajor, _ = strconv.Atoi(m[1])
		rp.WinFixedUBR, _ = strconv.Atoi(m[2])
	} else if bld := inferWindowsBuildFromNameGo(comb); bld > 0 {
		rp.IsWindows = true
		rp.WinBuildMajor = bld
	}
	if !rp.IsWindows {
		vCan, osFam := inferNetOsFamilyGo(vendor, comb, rp.CPE)
		if osFam != "" {
			rp.Vendor = vCan
			rp.NetOsFamily = osFam
			if rp.VersionToken == "" {
				if mv := reCsafSemverTokenGo.FindStringSubmatch(full); len(mv) == 2 {
					rp.VersionToken = mv[1]
				}
			}
			rp.TrainPrefix = deriveTrainPrefixGo(rp.VersionToken)
		}
	}
	out[pid] = rp
}

func verifyCsafPayloadIntegrityGo(raw []byte, spec CsafFeedSourceSpecGo, requireRemoteIntegrity bool) error {
	expSha := strings.ToLower(strings.TrimSpace(spec.ExpectedSHA256))
	pubHex := strings.TrimSpace(spec.Ed25519PubKeyHex)
	sigHex := strings.TrimSpace(spec.Ed25519SigHex)
	if requireRemoteIntegrity && expSha == "" && (pubHex == "" || sigHex == "") {
		return errors.New("csaf_remote_feed_requires_sha256_or_ed25519")
	}
	if expSha != "" {
		sum := sha256.Sum256(raw)
		gotSha := hex.EncodeToString(sum[:])
		if subtle.ConstantTimeCompare([]byte(gotSha), []byte(expSha)) != 1 {
			return errors.New("csaf_sha256_mismatch")
		}
	}
	if pubHex != "" || sigHex != "" {
		pubB, e1 := hex.DecodeString(pubHex)
		sigB, e2 := hex.DecodeString(sigHex)
		if e1 != nil || e2 != nil || len(pubB) != ed25519.PublicKeySize || len(sigB) != ed25519.SignatureSize {
			return errors.New("csaf_invalid_ed25519_key_or_sig_encoding")
		}
		if !ed25519.Verify(ed25519.PublicKey(pubB), raw, sigB) {
			return errors.New("csaf_signature_verification_failed")
		}
	}
	return nil
}

func fetchRemoteCsafDocumentGo(
	feedURL string,
	rawProxy string,
	inScope []string,
	outScope []string,
	verifyTLS bool,
	timeoutMs int,
) ([]byte, error) {
	uClean := strings.TrimSpace(feedURL)
	if !strings.HasPrefix(strings.ToLower(uClean), "https://") {
		return nil, errors.New("csaf_https_scheme_required")
	}
	pxClean := strings.TrimSpace(rawProxy)
	if pxClean == "" {
		pxClean = getSocketProxyUrlGo()
	}
	if pxClean != "" {
		if _, _, _, ok := parseValidatedProxyUrlGo(pxClean); !ok {
			return nil, errors.New("invalid_proxy_url")
		}
	}
	tMs := timeoutMs
	if tMs < 500 || tMs > 60000 {
		tMs = 10000
	}
	tDur := time.Duration(tMs) * time.Millisecond
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 5 * time.Second}
	dialFn, px, hasProxy, allowLoopback, _ := buildScopedSafeDialContextGo(
		dialer, pxClean, inScope, outScope, []string{uClean}, nil,
	)
	if isUnsafeTargetReconGo(uClean, inScope, outScope, allowLoopback, hasProxy) {
		return nil, errors.New("csaf_feed_blocked_by_scope_or_ssrf")
	}
	tr := &http.Transport{
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: !verifyTLS},
		ForceAttemptHTTP2:     true,
		ResponseHeaderTimeout: tDur,
		DialContext:           dialFn,
	}
	configureTransportProxyFailClosedGo(tr, px)
	defer tr.CloseIdleConnections()

	cli := &http.Client{
		Transport: tr,
		Timeout:   tDur + (2 * time.Second),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 4 {
				return errors.New("csaf_too_many_redirects")
			}
			if req.URL == nil || !strings.EqualFold(req.URL.Scheme, "https") {
				return errors.New("csaf_https_downgrade_blocked")
			}
			if isUnsafeTargetReconGo(req.URL.String(), inScope, outScope, allowLoopback, hasProxy) {
				return errors.New("csaf_redirect_blocked_by_scope_or_ssrf")
			}
			return nil
		},
	}
	req, rErr := http.NewRequest(http.MethodGet, uClean, nil)
	if rErr != nil {
		return nil, rErr
	}
	req.Header.Set("Accept", "application/csaf+json, application/json")
	req.Header.Set("User-Agent", "DEADHAND-CSAF-Feed-Sync/0.1.0")
	resp, dErr := cli.Do(req)
	if dErr != nil {
		return nil, dErr
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("csaf_http_%d", resp.StatusCode)
	}
	const maxCsafBytes = 32 * 1024 * 1024
	rawBody, ioErr := io.ReadAll(io.LimitReader(resp.Body, maxCsafBytes+1))
	if ioErr != nil {
		return nil, ioErr
	}
	if len(rawBody) > maxCsafBytes {
		return nil, errors.New("csaf_document_exceeds_32mb_limit")
	}
	return rawBody, nil
}

func parseSingleCsafDocumentGo(
	rawDoc []byte,
	seenWin map[string]struct{},
	seenNet map[string]struct{},
	winOut *[]WindowsMsrcCsafRecordGo,
	netOut *[]NetOsPsirtCsafRecordGo,
) error {
	if isMsrc, mErr := parseMsrcCvrfV3DocumentGo(rawDoc, seenWin, winOut); isMsrc {
		return mErr
	}
	var doc csafDocEnvelopeGo
	if err := json.Unmarshal(rawDoc, &doc); err != nil {
		return err
	}
	pubVendor := strings.TrimSpace(doc.Document.Publisher.Name)
	advID := strings.TrimSpace(doc.Document.Tracking.ID)
	prodMap := make(map[string]resolvedCsafProductGo, 32)
	walkCsafBranchesGo(doc.ProductTree.Branches, pubVendor, "", "", prodMap, 0)
	for _, fp := range doc.ProductTree.FullProductNames {
		if _, exists := prodMap[fp.ProductID]; !exists {
			registerResolvedCsafProdGo(fp, pubVendor, "", "", prodMap)
		}
	}

	for _, v := range doc.Vulnerabilities {
		cve := strings.ToUpper(strings.TrimSpace(v.CVE))
		if !strings.HasPrefix(cve, "CVE-") {
			continue
		}
		cwe := strings.ToUpper(strings.TrimSpace(v.CWE.ID))
		if !strings.HasPrefix(cwe, "CWE-") {
			cwe = "CWE-1104"
		}
		cvss := 7.8
		for _, sc := range v.Scores {
			if sc.CvssV3.BaseScore > 0 {
				cvss = sc.CvssV3.BaseScore
				break
			}
		}
		isKev := false
		for _, th := range v.Threats {
			lowD := strings.ToLower(th.Details)
			if strings.Contains(lowD, "exploited: yes") || strings.Contains(lowD, "cisa kev") ||
				strings.Contains(lowD, "active exploitation") || strings.Contains(lowD, "known exploited") {
				isKev = true
				break
			}
		}
		summary := strings.TrimSpace(v.Title)
		if summary == "" {
			for _, nt := range v.Notes {
				if strings.TrimSpace(nt.Text) != "" {
					summary = strings.TrimSpace(nt.Text)
					break
				}
			}
		}
		if summary == "" {
			summary = strings.TrimSpace(doc.Document.Title)
		}
		if summary == "" {
			summary = cve
		}
		summary = cleanTsvFieldGo(summary, 280)

		remByProd := make(map[string]struct {
			kb     string
			supKb  string
			ubr    int
			fixVer string
		})
		for _, rem := range v.Remediations {
			catL := strings.ToLower(strings.TrimSpace(rem.Category))
			if catL != "" && catL != "vendor_fix" && catL != "patch" {
				continue
			}
			var kb, supKb, fixVer string
			var ubr int
			if mKb := reCsafKbTokenGo.FindStringSubmatch(rem.Details + " " + rem.URL); len(mKb) == 2 {
				kb = "KB" + mKb[1]
			}
			supRaw := rem.SupersededBy + " " + rem.Supercedence
			if mSup := reCsafKbTokenGo.FindStringSubmatch(supRaw); len(mSup) == 2 {
				supKb = "KB" + mSup[1]
			}
			if mUbr := reCsafWinBuildUbrGo.FindStringSubmatch(rem.Details); len(mUbr) == 3 {
				ubr, _ = strconv.Atoi(mUbr[2])
			} else if mv := reCsafSemverTokenGo.FindStringSubmatch(rem.Details); len(mv) == 2 {
				fixVer = mv[1]
			}
			targets := rem.ProductIDs
			if len(targets) == 0 {
				targets = append(append([]string{}, v.ProductStatus.KnownAffected...), v.ProductStatus.Fixed...)
			}
			for _, pid := range targets {
				remByProd[pid] = struct {
					kb     string
					supKb  string
					ubr    int
					fixVer string
				}{kb: kb, supKb: supKb, ubr: ubr, fixVer: fixVer}
			}
		}

		candPIDs := append([]string{}, v.ProductStatus.Fixed...)
		candPIDs = append(candPIDs, v.ProductStatus.KnownAffected...)
		for pid := range remByProd {
			candPIDs = append(candPIDs, pid)
		}

		for _, pid := range candPIDs {
			rp, okP := prodMap[pid]
			if !okP {
				continue
			}
			rm := remByProd[pid]
			if rp.IsWindows && rp.WinBuildMajor > 0 {
				ubr := rp.WinFixedUBR
				if rm.ubr > ubr {
					ubr = rm.ubr
				}
				kb := rm.kb
				if kb == "" {
					if mKb := reCsafKbTokenGo.FindStringSubmatch(rp.FullName); len(mKb) == 2 {
						kb = "KB" + mKb[1]
					}
				}
				if ubr <= 0 && kb == "" {
					continue
				}
				dedupKey := fmt.Sprintf("%s|%d|%s|%d", cve, rp.WinBuildMajor, kb, ubr)
				if _, dup := seenWin[dedupKey]; dup {
					continue
				}
				seenWin[dedupKey] = struct{}{}
				pFam := rp.ProductFamily
				if pFam == "" {
					pFam = "Microsoft Windows Server"
				}
				*winOut = append(*winOut, WindowsMsrcCsafRecordGo{
					CveID:          cve,
					ProductFamily:  cleanTsvFieldGo(pFam, 96),
					BuildMajor:     rp.WinBuildMajor,
					MinFixedUBR:    ubr,
					FixingKB:       kb,
					SupersededByKB: rm.supKb,
					CVSS:           cvss,
					CWE:            cwe,
					IsKEV:          isKev,
					Summary:        summary,
					SpdxLicense:    "US-Gov-Public-Domain",
				})
			} else if rp.NetOsFamily != "" {
				fixV := rm.fixVer
				if fixV == "" {
					// Check if pid was listed in product_status.fixed
					for _, fpid := range v.ProductStatus.Fixed {
						if fpid == pid && rp.VersionToken != "" {
							fixV = rp.VersionToken
							break
						}
					}
				}
				if fixV == "" {
					continue
				}
				train := rp.TrainPrefix
				if train == "" {
					train = deriveTrainPrefixGo(fixV)
				}
				minV := train + ".0"
				effAdv := advID
				if effAdv == "" {
					effAdv = cve
				}
				dedupKey := fmt.Sprintf("%s|%s|%s|%s", cve, rp.NetOsFamily, train, fixV)
				if _, dup := seenNet[dedupKey]; dup {
					continue
				}
				seenNet[dedupKey] = struct{}{}
				*netOut = append(*netOut, NetOsPsirtCsafRecordGo{
					CveID:       cve,
					Vendor:      rp.Vendor,
					OsFamily:    rp.NetOsFamily,
					TrainPrefix: train,
					MinVer:      minV,
					FixedVer:    fixV,
					CVSS:        cvss,
					CWE:         cwe,
					IsKEV:       isKev,
					AdvisoryID:  effAdv,
					Summary:     summary,
					SpdxLicense: "US-Gov-Public-Domain",
				})
			}
		}
	}
	return nil
}

func SyncCsafFeedsGo(req CsafSyncRequestGo) CsafSyncReportGo {
	rep := CsafSyncReportGo{ABI: 1000}
	if len(req.Sources) == 0 {
		rep.Error = "empty_csaf_sources"
		return rep
	}
	seenWin := make(map[string]struct{}, 64)
	seenNet := make(map[string]struct{}, 64)

	for _, src := range req.Sources {
		var rawBytes []byte
		isRemote := false
		if len(src.InlineDocument) > 0 {
			rawBytes = src.InlineDocument
		} else if strings.TrimSpace(src.FeedURL) != "" {
			isRemote = true
			fetched, fErr := fetchRemoteCsafDocumentGo(
				src.FeedURL, req.ProxyURL, req.InScopeHosts, req.OutOfScope, req.VerifyTLS, req.TimeoutMs,
			)
			if fErr != nil {
				rep.Error = fErr.Error()
				return rep
			}
			rawBytes = fetched
		} else {
			continue
		}
		if vErr := verifyCsafPayloadIntegrityGo(rawBytes, src, isRemote); vErr != nil {
			rep.Error = vErr.Error()
			return rep
		}
		if pErr := parseSingleCsafDocumentGo(rawBytes, seenWin, seenNet, &rep.WindowsMsrcRows, &rep.NetOsPsirtRows); pErr != nil {
			rep.Error = "csaf_json_parse_error:" + pErr.Error()
			return rep
		}
		rep.DocumentsParsed++
	}
	rep.WindowsMsrcCount = len(rep.WindowsMsrcRows)
	rep.NetOsPsirtCount = len(rep.NetOsPsirtRows)
	rep.OK = rep.DocumentsParsed > 0
	return rep
}

func SyncCsafFeedsFromBytesGo(raw []byte) (CsafSyncReportGo, error) {
	req := CsafSyncRequestGo{VerifyTLS: true}
	if err := json.Unmarshal(raw, &req); err != nil {
		return CsafSyncReportGo{ABI: 1000, Error: err.Error()}, err
	}
	return SyncCsafFeedsGo(req), nil
}

func SyncCsafFeedsFromFileGo(path string) (CsafSyncReportGo, error) {
	raw, err := readJsonFileOrStdinGo(path)
	if err != nil {
		return CsafSyncReportGo{ABI: 1000, Error: err.Error()}, err
	}
	return SyncCsafFeedsFromBytesGo(raw)
}
