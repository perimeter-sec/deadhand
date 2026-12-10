// SPECTRE Pure-Go Streaming OCI Distribution Spec v2 Registry Manifest & Layer LSC/SBOM Inspector (ABI=1000)
// SPDX-License-Identifier: MIT
package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"
)

type OciRegistryInspectReqGo struct {
	ImageRef      string            `json:"image_ref"`
	BearerToken   string            `json:"bearer_token,omitempty"`
	Username      string            `json:"username,omitempty"`
	Password      string            `json:"password,omitempty"`
	ProxyURL      string            `json:"proxy_url,omitempty"`
	VHostIPMap    map[string]string `json:"vhost_ip_map,omitempty"`
	InScopeHosts  []string          `json:"in_scope_hosts,omitempty"`
	OutOfScope    []string          `json:"out_of_scope,omitempty"`
	VerifyTLS     bool              `json:"verify_tls"`
	InsecureHTTP  bool              `json:"insecure_http"`
	MaxLayerBytes int64             `json:"max_layer_bytes,omitempty"`
	TimeoutMs     int               `json:"timeout_ms,omitempty"`
}

type ociPlatformSpecGo struct {
	Architecture string `json:"architecture"`
	OS           string `json:"os"`
}

type ociIndexManifestEntryGo struct {
	MediaType    string            `json:"mediaType"`
	ArtifactType string            `json:"artifactType,omitempty"`
	Digest       string            `json:"digest"`
	Size         int64             `json:"size"`
	Platform     ociPlatformSpecGo `json:"platform"`
	Annotations  map[string]string `json:"annotations,omitempty"`
}

type ociRegistryIndexDocGo struct {
	SchemaVersion int                       `json:"schemaVersion"`
	MediaType     string                    `json:"mediaType"`
	Manifests     []ociIndexManifestEntryGo `json:"manifests"`
	Config        ociDescriptorGo           `json:"config"`
	Layers        []ociDescriptorGo         `json:"layers"`
}

type ociTokenExchangeRespGo struct {
	Token       string `json:"token"`
	AccessToken string `json:"access_token"`
}

type parsedOciRegistryRefGo struct {
	Scheme    string
	HostPort  string
	HostOnly  string
	Repo      string
	Reference string
}

func isValidOciRepoPathGo(repo string) bool {
	if repo == "" || len(repo) > 256 || strings.HasPrefix(repo, "/") || strings.HasSuffix(repo, "/") || strings.Contains(repo, "..") {
		return false
	}
	for i := 0; i < len(repo); i++ {
		c := repo[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' || c == '/'
		if !ok {
			return false
		}
	}
	return true
}

func isValidOciTagOrDigestGo(ref string) bool {
	if ref == "" || len(ref) > 160 {
		return false
	}
	if strings.HasPrefix(ref, "sha256:") {
		hexPart := ref[7:]
		if len(hexPart) != 64 {
			return false
		}
		for i := 0; i < len(hexPart); i++ {
			c := hexPart[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				return false
			}
		}
		return true
	}
	for i := 0; i < len(ref); i++ {
		c := ref[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func parseOciRegistryReferenceGo(rawRef string, allowInsecureHTTP bool) (*parsedOciRegistryRefGo, error) {
	s := strings.TrimSpace(rawRef)
	if strings.HasPrefix(strings.ToLower(s), "oci-registry://") {
		s = strings.TrimSpace(s[len("oci-registry://"):])
	}
	scheme := "https"
	if strings.HasPrefix(strings.ToLower(s), "https://") {
		s = s[8:]
	} else if strings.HasPrefix(strings.ToLower(s), "http://") {
		scheme = "http"
		s = s[7:]
	} else if allowInsecureHTTP {
		scheme = "http"
	}
	s = strings.TrimPrefix(s, "/")
	slashIdx := strings.IndexByte(s, '/')
	if slashIdx <= 0 || slashIdx >= len(s)-1 {
		return nil, errors.New("invalid_registry_reference")
	}
	hostPort := strings.TrimSpace(s[:slashIdx])
	rem := strings.TrimSpace(s[slashIdx+1:])

	uCheck, uErr := url.Parse(scheme + "://" + hostPort)
	if uErr != nil || uCheck == nil || uCheck.Hostname() == "" {
		return nil, errors.New("invalid_registry_host")
	}
	hostOnly := normalizeHostTokenGo(strings.Trim(uCheck.Hostname(), "[]"))
	if hostOnly == "" || isCloudMetadataAddrGo(hostOnly) {
		return nil, errors.New("blocked_registry_host")
	}
	if scheme == "http" && !allowInsecureHTTP && !isLoopbackHostOrIPGo(hostOnly) {
		return nil, errors.New("https_required_for_remote_registry")
	}
	if hostOnly == "docker.io" || hostOnly == "index.docker.io" {
		hostOnly = "registry-1.docker.io"
		hostPort = "registry-1.docker.io"
		if !strings.Contains(rem, "/") {
			rem = "library/" + rem
		}
	}

	repoPart := rem
	refPart := "latest"
	if atIdx := strings.IndexByte(rem, '@'); atIdx > 0 {
		repoPart = rem[:atIdx]
		refPart = strings.ToLower(rem[atIdx+1:])
	} else if colIdx := strings.LastIndexByte(rem, ':'); colIdx > 0 {
		repoPart = rem[:colIdx]
		refPart = rem[colIdx+1:]
	}
	repoLower := strings.ToLower(strings.TrimSpace(repoPart))
	if !isValidOciRepoPathGo(repoLower) || !isValidOciTagOrDigestGo(refPart) {
		return nil, errors.New("invalid_repository_or_tag")
	}
	return &parsedOciRegistryRefGo{
		Scheme:    scheme,
		HostPort:  hostPort,
		HostOnly:  hostOnly,
		Repo:      repoLower,
		Reference: refPart,
	}, nil
}

func verifyOciSha256HexGo(expectedDigest string, gotHex string) bool {
	exp := strings.ToLower(strings.TrimSpace(expectedDigest))
	if !strings.HasPrefix(exp, "sha256:") || len(exp) != 71 {
		return false
	}
	return exp[7:] == strings.ToLower(gotHex)
}

func parseWwwAuthenticateBearerGo(hdr string) (string, string, string) {
	trimmed := strings.TrimSpace(hdr)
	if len(trimmed) < 7 || !strings.EqualFold(trimmed[:7], "bearer ") {
		return "", "", ""
	}
	rest := trimmed[7:]
	params := make(map[string]string, 4)
	for len(rest) > 0 {
		rest = strings.TrimLeft(rest, " ,")
		eq := strings.IndexByte(rest, '=')
		if eq <= 0 {
			break
		}
		key := strings.ToLower(strings.TrimSpace(rest[:eq]))
		rest = rest[eq+1:]
		val := ""
		if strings.HasPrefix(rest, "\"") {
			rest = rest[1:]
			endQ := strings.IndexByte(rest, '"')
			if endQ < 0 {
				break
			}
			val = rest[:endQ]
			rest = rest[endQ+1:]
		} else {
			comma := strings.IndexByte(rest, ',')
			if comma < 0 {
				val = strings.TrimSpace(rest)
				rest = ""
			} else {
				val = strings.TrimSpace(rest[:comma])
				rest = rest[comma+1:]
			}
		}
		params[key] = val
	}
	return params["realm"], params["service"], params["scope"]
}

func registrableDomainOciGo(host string) string {
	h := normalizeHostTokenGo(strings.Trim(host, "[]"))
	if h == "" || net.ParseIP(h) != nil || LookupPslBinaryGo(h) {
		return ""
	}
	labels := strings.Split(h, ".")
	if len(labels) < 2 {
		return ""
	}
	for k := 2; k <= len(labels); k++ {
		cand := strings.Join(labels[len(labels)-k:], ".")
		if !LookupPslBinaryGo(cand) {
			return cand
		}
	}
	return ""
}

func isTrustedOciBearerRealmHostGo(regHostOnly string, realmHost string) bool {
	regH := normalizeHostTokenGo(strings.Trim(regHostOnly, "[]"))
	rlmH := normalizeHostTokenGo(strings.Trim(realmHost, "[]"))
	if regH == "" || rlmH == "" {
		return false
	}
	if regH == rlmH {
		return true
	}
	switch regH {
	case "registry-1.docker.io", "index.docker.io", "docker.io", "registry.hub.docker.com":
		if rlmH == "auth.docker.io" {
			return true
		}
	case "mcr.microsoft.com":
		if rlmH == "login.microsoftonline.com" {
			return true
		}
	case "public.ecr.aws":
		if rlmH == "public.ecr.aws" {
			return true
		}
	}
	if (regH == "gcr.io" || strings.HasSuffix(regH, ".gcr.io") || strings.HasSuffix(regH, "-docker.pkg.dev")) &&
		(rlmH == "gcr.io" || rlmH == "oauth2.googleapis.com") {
		return true
	}
	regApex := registrableDomainOciGo(regH)
	rlmApex := registrableDomainOciGo(rlmH)
	return regApex != "" && regApex == rlmApex
}

func exchangeOciBearerTokenGo(
	cli *http.Client,
	wwwAuth string,
	regScheme string,
	regHostOnly string,
	username string,
	password string,
	allowLoopback bool,
) (string, error) {
	realm, service, scope := parseWwwAuthenticateBearerGo(wwwAuth)
	if realm == "" {
		return "", errors.New("missing_bearer_realm")
	}
	ru, err := url.Parse(realm)
	if err != nil || ru == nil || ru.Hostname() == "" {
		return "", errors.New("invalid_bearer_realm")
	}
	rHost := normalizeHostTokenGo(strings.Trim(ru.Hostname(), "[]"))
	if rHost == "" || isCloudMetadataAddrGo(rHost) {
		return "", errors.New("blocked_bearer_realm_host")
	}
	rSch := strings.ToLower(ru.Scheme)
	if rSch != "https" && !(rSch == "http" && regScheme == "http" && rHost == regHostOnly) {
		return "", errors.New("insecure_bearer_realm_scheme")
	}
	if isLoopbackHostOrIPGo(rHost) && !allowLoopback {
		return "", errors.New("loopback_bearer_realm_blocked")
	}
	hasCreds := username != "" || password != ""
	if hasCreds {
		if !isTrustedOciBearerRealmHostGo(regHostOnly, rHost) {
			return "", errors.New("untrusted_bearer_realm_for_credentials")
		}
		if rSch != "https" && !(allowLoopback && isLoopbackHostOrIPGo(rHost)) {
			return "", errors.New("cleartext_bearer_realm_for_credentials")
		}
	}
	q := ru.Query()
	if service != "" && q.Get("service") == "" {
		q.Set("service", service)
	}
	if scope != "" && q.Get("scope") == "" {
		q.Set("scope", scope)
	}
	ru.RawQuery = q.Encode()

	req, rErr := http.NewRequest(http.MethodGet, ru.String(), nil)
	if rErr != nil {
		return "", rErr
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", defaultReconChromeUA)
	if hasCreds {
		basic := base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
		req.Header.Set("Authorization", "Basic "+basic)
	}
	tokCli := *cli
	tokCli.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	resp, dErr := tokCli.Do(req)
	if dErr != nil {
		return "", dErr
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("token_exchange_http_%d", resp.StatusCode)
	}
	raw, ioErr := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if ioErr != nil {
		return "", ioErr
	}
	var tokDoc ociTokenExchangeRespGo
	if jErr := json.Unmarshal(raw, &tokDoc); jErr != nil {
		return "", jErr
	}
	tok := strings.TrimSpace(tokDoc.Token)
	if tok == "" {
		tok = strings.TrimSpace(tokDoc.AccessToken)
	}
	if tok == "" {
		return "", errors.New("empty_bearer_token")
	}
	return tok, nil
}

// decodeZstdRawRleStreamGo unpacks RFC 8878 Zstandard frames composed of Raw (type=0)
// and RLE (type=1) blocks in-memory (0 external dependencies). If an FSE/Huffman
// compressed block (type=2) is encountered, it returns errZstdFseUnsupportedGo so
// the caller still completes cryptographic SHA-256 verification cleanly.
var errZstdFseUnsupportedGo = errors.New("zstd_fse_block")

func decodeZstdRawRleStreamGo(r *bufio.Reader, maxUnpacked int64) ([]byte, error) {
	var out bytes.Buffer
	readByte := func() (byte, error) {
		return r.ReadByte()
	}
	readExact := func(n int) ([]byte, error) {
		buf := make([]byte, n)
		_, err := io.ReadFull(r, buf)
		return buf, err
	}
	for {
		magic, err := readExact(4)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		mVal := binary.LittleEndian.Uint32(magic)
		if (mVal & 0xFFFFFFF0) == 0x184D2A50 {
			szB, sErr := readExact(4)
			if sErr != nil {
				return nil, sErr
			}
			skipSz := int64(binary.LittleEndian.Uint32(szB))
			if skipSz > 16*1024*1024 {
				return nil, errors.New("zstd_skippable_too_large")
			}
			if _, cErr := io.CopyN(io.Discard, r, skipSz); cErr != nil {
				return nil, cErr
			}
			continue
		}
		if mVal != 0xFD2FB528 {
			return nil, errors.New("invalid_zstd_magic")
		}
		fhd, fErr := readByte()
		if fErr != nil {
			return nil, fErr
		}
		singleSeg := (fhd & 0x20) != 0
		hasChecksum := (fhd & 0x04) != 0
		dictIdFlag := fhd & 0x03
		fcsFlag := (fhd >> 6) & 0x03
		if !singleSeg {
			if _, wErr := readByte(); wErr != nil {
				return nil, wErr
			}
		}
		dictBytes := [4]int{0, 1, 2, 4}[dictIdFlag]
		if dictBytes > 0 {
			if _, dErr := readExact(dictBytes); dErr != nil {
				return nil, dErr
			}
		}
		fcsBytes := 0
		switch fcsFlag {
		case 0:
			if singleSeg {
				fcsBytes = 1
			}
		case 1:
			fcsBytes = 2
		case 2:
			fcsBytes = 4
		case 3:
			fcsBytes = 8
		}
		if fcsBytes > 0 {
			if _, cErr := readExact(fcsBytes); cErr != nil {
				return nil, cErr
			}
		}
		for {
			bh, bErr := readExact(3)
			if bErr != nil {
				return nil, bErr
			}
			bhVal := uint32(bh[0]) | (uint32(bh[1]) << 8) | (uint32(bh[2]) << 16)
			lastBlock := (bhVal & 1) != 0
			blockType := (bhVal >> 1) & 3
			blockSize := int(bhVal >> 3)
			if blockType == 3 {
				return nil, errors.New("zstd_reserved_block")
			}
			if blockType == 2 {
				return nil, errZstdFseUnsupportedGo
			}
			if blockType == 0 {
				if int64(out.Len()+blockSize) > maxUnpacked {
					return nil, errors.New("zstd_unpacked_limit")
				}
				rawBlk, rErr := readExact(blockSize)
				if rErr != nil {
					return nil, rErr
				}
				_, _ = out.Write(rawBlk)
			} else if blockType == 1 {
				if int64(out.Len()+blockSize) > maxUnpacked {
					return nil, errors.New("zstd_unpacked_limit")
				}
				sym, sErr := readByte()
				if sErr != nil {
					return nil, sErr
				}
				_, _ = out.Write(bytes.Repeat([]byte{sym}, blockSize))
			}
			if lastBlock {
				break
			}
		}
		if hasChecksum {
			if _, ckErr := readExact(4); ckErr != nil {
				return nil, ckErr
			}
		}
	}
	return out.Bytes(), nil
}

func applyOciLayerStreamGo(
	body io.Reader,
	expectedDigest string,
	maxCompressedBytes int64,
	vfs map[string][]byte,
	maxEntryBytes int64,
) (bool, error) {
	hasher := sha256.New()
	limitedCompressed := io.LimitReader(body, maxCompressedBytes+1)
	var bytesRead int64
	countingReader := &countingOciReaderGo{r: io.TeeReader(limitedCompressed, hasher), n: &bytesRead}

	br := bufio.NewReaderSize(countingReader, 32*1024)
	magic4, _ := br.Peek(4)
	var tarSrc io.Reader = br
	var gzCloser io.Closer
	isZstd := len(magic4) == 4 && magic4[0] == 0x28 && magic4[1] == 0xb5 && magic4[2] == 0x2f && magic4[3] == 0xfd
	skipTarWalk := false
	if len(magic4) >= 2 && magic4[0] == 0x1f && magic4[1] == 0x8b {
		gz, gErr := gzip.NewReader(br)
		if gErr != nil {
			return false, gErr
		}
		gzCloser = gz
		tarSrc = io.LimitReader(gz, 256*1024*1024)
	} else if isZstd {
		unpacked, zErr := decodeZstdRawRleStreamGo(br, 128*1024*1024)
		if zErr == nil {
			tarSrc = bytes.NewReader(unpacked)
		} else if errors.Is(zErr, errZstdFseUnsupportedGo) {
			skipTarWalk = true
		} else {
			return true, zErr
		}
	}
	if gzCloser != nil {
		defer gzCloser.Close()
	}

	if !skipTarWalk {
		tr := tar.NewReader(tarSrc)
		for {
			hdr, hErr := tr.Next()
			if errors.Is(hErr, io.EOF) {
				break
			}
			if hErr != nil {
				return isZstd, hErr
			}
			if bytesRead > maxCompressedBytes {
				return isZstd, errors.New("layer_exceeds_max_bytes")
			}
			clean := normalizeTarRelPathGo(hdr.Name)
			if clean == "" {
				continue
			}
			base := path.Base(clean)
			dir := path.Dir(clean)
			if dir == "." {
				dir = ""
			}
			if base == ".wh..wh..opq" {
				prefix := ""
				if dir != "" {
					prefix = dir + "/"
				}
				for k := range vfs {
					if prefix == "" || strings.HasPrefix(k, prefix) {
						delete(vfs, k)
					}
				}
				continue
			}
			if strings.HasPrefix(base, ".wh.") {
				targetName := strings.TrimPrefix(base, ".wh.")
				if targetName != "" {
					targetPath := targetName
					if dir != "" {
						targetPath = dir + "/" + targetName
					}
					delete(vfs, targetPath)
					subPrefix := targetPath + "/"
					for k := range vfs {
						if strings.HasPrefix(k, subPrefix) {
							delete(vfs, k)
						}
					}
				}
				continue
			}
			if hdr.Typeflag == tar.TypeReg || hdr.Typeflag == tar.TypeRegA {
				storeOciTarRegularEntryGo(tr, clean, hdr.Size, vfs, maxEntryBytes)
			}
		}
	}
	_, _ = io.Copy(io.Discard, br)
	_, _ = io.Copy(io.Discard, countingReader)
	if bytesRead > maxCompressedBytes {
		return isZstd, errors.New("layer_exceeds_max_bytes")
	}
	if strings.HasPrefix(strings.ToLower(expectedDigest), "sha256:") {
		if !verifyOciSha256HexGo(expectedDigest, hex.EncodeToString(hasher.Sum(nil))) {
			return isZstd, errors.New("layer_digest_mismatch")
		}
	}
	return isZstd, nil
}

type countingOciReaderGo struct {
	r io.Reader
	n *int64
}

func (c *countingOciReaderGo) Read(p []byte) (int, error) {
	k, err := c.r.Read(p)
	if k > 0 {
		*c.n += int64(k)
	}
	return k, err
}

func InspectOciRegistryGo(req OciRegistryInspectReqGo) OciArchiveInspectReportGo {
	rawRef := strings.TrimSpace(req.ImageRef)
	rep := OciArchiveInspectReportGo{
		ABI:         1000,
		OK:          false,
		ArchivePath: rawRef,
		RunsAsRoot:  false,
	}
	parsedRef, pErr := parseOciRegistryReferenceGo(rawRef, req.InsecureHTTP)
	if pErr != nil {
		rep.Error = pErr.Error()
		return rep
	}

	rawProxy := strings.TrimSpace(req.ProxyURL)
	if rawProxy == "" {
		rawProxy = getSocketProxyUrlGo()
	}
	if rawProxy != "" {
		if _, _, _, ok := parseValidatedProxyUrlGo(rawProxy); !ok {
			rep.Error = "invalid_proxy_url"
			return rep
		}
	}

	tMs := req.TimeoutMs
	if tMs < 500 || tMs > 30000 {
		tMs = 8000
	}
	tDur := time.Duration(tMs) * time.Millisecond
	baseOriginURL := parsedRef.Scheme + "://" + parsedRef.HostPort
	explicitTargets := []string{baseOriginURL}

	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 10 * time.Second}
	dialFn, px, hasProxy, allowLoopback, _ := buildScopedSafeDialContextGo(
		dialer, rawProxy, req.InScopeHosts, req.OutOfScope, explicitTargets, req.VHostIPMap,
	)
	hop0Scope := req.InScopeHosts
	if len(hop0Scope) == 0 && parsedRef.HostOnly != "" &&
		!strings.HasSuffix(parsedRef.HostOnly, ".internal") &&
		!(strings.HasSuffix(parsedRef.HostOnly, ".localhost") && parsedRef.HostOnly != "localhost") {
		hop0Scope = []string{parsedRef.HostOnly}
	}
	if isUnsafeTargetReconGo(baseOriginURL, hop0Scope, req.OutOfScope, allowLoopback, hasProxy) {
		rep.Error = "registry_blocked_by_scope_or_ssrf"
		return rep
	}

	tr := &http.Transport{
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: !req.VerifyTLS},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          8,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       10 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: tDur,
		DialContext:           dialFn,
	}
	defer tr.CloseIdleConnections()
	configureTransportProxyFailClosedGo(tr, px)

	cli := &http.Client{
		Transport: tr,
		Timeout:   tDur * 2,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) >= 4 {
				return errors.New("too_many_redirects")
			}
			nxtHost := normalizeHostTokenGo(strings.Trim(r.URL.Hostname(), "[]"))
			if nxtHost == "" || isCloudMetadataAddrGo(nxtHost) {
				return errors.New("blocked_redirect_host")
			}
			if isLoopbackHostOrIPGo(nxtHost) && !allowLoopback {
				return errors.New("blocked_loopback_redirect")
			}
			if len(via) > 0 && originKeyForExchangeGo(r.URL) != originKeyForExchangeGo(via[0].URL) {
				r.Header.Del("Authorization")
			}
			return nil
		},
	}

	bearerTok := strings.TrimSpace(req.BearerToken)
	basicHdr := ""
	if bearerTok == "" && (req.Username != "" || req.Password != "") {
		basicHdr = "Basic " + base64.StdEncoding.EncodeToString([]byte(req.Username+":"+req.Password))
	}

	doOciGet := func(endpointPath string, acceptHdr string) (*http.Response, error) {
		fullU := baseOriginURL + endpointPath
		buildReq := func(tok string) (*http.Request, error) {
			r, err := http.NewRequest(http.MethodGet, fullU, nil)
			if err != nil {
				return nil, err
			}
			r.Header.Set("User-Agent", defaultReconChromeUA)
			if acceptHdr != "" {
				r.Header.Set("Accept", acceptHdr)
			}
			if tok != "" {
				r.Header.Set("Authorization", "Bearer "+tok)
			} else if basicHdr != "" {
				r.Header.Set("Authorization", basicHdr)
			}
			return r, nil
		}
		hReq, rErr := buildReq(bearerTok)
		if rErr != nil {
			return nil, rErr
		}
		resp, dErr := cli.Do(hReq)
		if dErr != nil {
			return nil, dErr
		}
		if resp.StatusCode == http.StatusUnauthorized {
			wwwAuth := resp.Header.Get("Www-Authenticate")
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			newTok, tErr := exchangeOciBearerTokenGo(
				cli, wwwAuth, parsedRef.Scheme, parsedRef.HostOnly, req.Username, req.Password, allowLoopback,
			)
			if tErr != nil {
				return nil, tErr
			}
			bearerTok = newTok
			hReq2, rErr2 := buildReq(bearerTok)
			if rErr2 != nil {
				return nil, rErr2
			}
			return cli.Do(hReq2)
		}
		return resp, nil
	}

	manifestAccept := strings.Join([]string{
		"application/vnd.oci.image.index.v1+json",
		"application/vnd.docker.distribution.manifest.list.v2+json",
		"application/vnd.oci.image.manifest.v1+json",
		"application/vnd.docker.distribution.manifest.v2+json",
	}, ", ")

	fetchManifestDoc := func(ref string) (*ociRegistryIndexDocGo, string, error) {
		resp, err := doOciGet("/v2/"+parsedRef.Repo+"/manifests/"+ref, manifestAccept)
		if err != nil {
			return nil, "", err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, "", fmt.Errorf("manifest_http_%d", resp.StatusCode)
		}
		rawM, ioErr := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
		if ioErr != nil {
			return nil, "", ioErr
		}
		sum := sha256.Sum256(rawM)
		computedHex := hex.EncodeToString(sum[:])
		if strings.HasPrefix(ref, "sha256:") {
			if !verifyOciSha256HexGo(ref, computedHex) {
				return nil, "", errors.New("manifest_digest_mismatch")
			}
		}
		var doc ociRegistryIndexDocGo
		if jErr := json.Unmarshal(rawM, &doc); jErr != nil {
			return nil, "", jErr
		}
		return &doc, "sha256:" + computedHex, nil
	}

	rootDoc, rootDigest, mErr := fetchManifestDoc(parsedRef.Reference)
	if mErr != nil {
		rep.Error = mErr.Error()
		return rep
	}

	activeDoc := rootDoc
	activeDigest := rootDigest
	if len(rootDoc.Layers) == 0 && len(rootDoc.Manifests) > 0 {
		chosenDigest := ""
		for _, m := range rootDoc.Manifests {
			if strings.EqualFold(m.Platform.OS, "linux") && strings.EqualFold(m.Platform.Architecture, "amd64") && isValidOciTagOrDigestGo(strings.ToLower(m.Digest)) {
				chosenDigest = strings.ToLower(m.Digest)
				break
			}
		}
		if chosenDigest == "" {
			for _, m := range rootDoc.Manifests {
				if strings.EqualFold(m.Platform.OS, "linux") && isValidOciTagOrDigestGo(strings.ToLower(m.Digest)) {
					chosenDigest = strings.ToLower(m.Digest)
					break
				}
			}
		}
		if chosenDigest == "" && isValidOciTagOrDigestGo(strings.ToLower(rootDoc.Manifests[0].Digest)) {
			chosenDigest = strings.ToLower(rootDoc.Manifests[0].Digest)
		}
		if chosenDigest == "" {
			rep.Error = "no_valid_platform_manifest"
			return rep
		}
		subDoc, subDigest, sErr := fetchManifestDoc(chosenDigest)
		if sErr != nil {
			rep.Error = sErr.Error()
			return rep
		}
		activeDoc = subDoc
		activeDigest = subDigest
	}
	rep.ManifestDigest = activeDigest

	// Read-only OCI Distribution Spec v1.1 Referrers & Sigstore Cosign (.sig / .att) verification
	for _, candDig := range []string{rootDigest, activeDigest} {
		if !strings.HasPrefix(candDig, "sha256:") || len(candDig) != 71 {
			continue
		}
		if !rep.SignaturePresent || !rep.ProvenancePresent {
			refResp, refErr := doOciGet("/v2/"+parsedRef.Repo+"/referrers/"+candDig, "application/vnd.oci.image.index.v1+json, application/json")
			if refErr == nil && refResp != nil {
				rawRef, rIoErr := io.ReadAll(io.LimitReader(refResp.Body, 512*1024))
				_ = refResp.Body.Close()
				if refResp.StatusCode == http.StatusOK && rIoErr == nil {
					var refDoc ociRegistryIndexDocGo
					if json.Unmarshal(rawRef, &refDoc) == nil {
						for _, rm := range refDoc.Manifests {
							kindLow := strings.ToLower(rm.ArtifactType + " " + rm.MediaType)
							for k, v := range rm.Annotations {
								kindLow += " " + strings.ToLower(k+"="+v)
							}
							if strings.Contains(kindLow, "cosign") && strings.Contains(kindLow, ".sig") ||
								strings.Contains(kindLow, "notary.signature") ||
								strings.Contains(kindLow, "sigstore.bundle") ||
								strings.Contains(kindLow, "signature") {
								rep.SignaturePresent = true
							}
							if strings.Contains(kindLow, "in-toto") ||
								strings.Contains(kindLow, "slsa") ||
								strings.Contains(kindLow, "provenance") ||
								strings.Contains(kindLow, ".att") ||
								strings.Contains(kindLow, "attestation") ||
								strings.Contains(kindLow, "spdx") ||
								strings.Contains(kindLow, "cyclonedx") {
								rep.ProvenancePresent = true
							}
						}
					}
				}
			}
		}
		cosignPfx := "sha256-" + candDig[7:]
		if !rep.SignaturePresent {
			if sResp, sErr := doOciGet("/v2/"+parsedRef.Repo+"/manifests/"+cosignPfx+".sig", manifestAccept); sErr == nil && sResp != nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(sResp.Body, 4096))
				_ = sResp.Body.Close()
				if sResp.StatusCode == http.StatusOK {
					rep.SignaturePresent = true
				}
			}
		}
		if !rep.ProvenancePresent {
			if aResp, aErr := doOciGet("/v2/"+parsedRef.Repo+"/manifests/"+cosignPfx+".att", manifestAccept); aErr == nil && aResp != nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(aResp.Body, 4096))
				_ = aResp.Body.Close()
				if aResp.StatusCode == http.StatusOK {
					rep.ProvenancePresent = true
				}
			}
		}
	}

	cfgDigest := strings.ToLower(strings.TrimSpace(activeDoc.Config.Digest))
	if isValidOciTagOrDigestGo(cfgDigest) && strings.HasPrefix(cfgDigest, "sha256:") {
		cResp, cErr := doOciGet("/v2/"+parsedRef.Repo+"/blobs/"+cfgDigest, "application/vnd.oci.image.config.v1+json, application/json")
		if cErr == nil && cResp != nil {
			rawCfg, rErr := io.ReadAll(io.LimitReader(cResp.Body, 4*1024*1024))
			_ = cResp.Body.Close()
			if cResp.StatusCode == http.StatusOK && rErr == nil {
				sum := sha256.Sum256(rawCfg)
				if !verifyOciSha256HexGo(cfgDigest, hex.EncodeToString(sum[:])) {
					rep.Error = "config_digest_mismatch"
					return rep
				}
				var cfgDoc ociImageConfigDocGo
				if json.Unmarshal(rawCfg, &cfgDoc) == nil {
					rep.HasImageConfig = true
					rep.ImageUser = strings.TrimSpace(cfgDoc.Config.User)
					rep.RunsAsRoot = isRootContainerUserGo(rep.ImageUser)
					for _, envLn := range cfgDoc.Config.Env {
						if len(rep.EnvEntries) >= 128 {
							break
						}
						trimmed := strings.TrimSpace(envLn)
						if trimmed != "" {
							if len(trimmed) > 512 {
								trimmed = trimmed[:512]
							}
							rep.EnvEntries = append(rep.EnvEntries, trimmed)
						}
					}
				}
			}
		}
	}

	maxLayerB := req.MaxLayerBytes
	if maxLayerB <= 0 || maxLayerB > 256*1024*1024 {
		maxLayerB = 64 * 1024 * 1024
	}
	const maxLayerEntry = 8 * 1024 * 1024
	vfs := make(map[string][]byte)
	layerCap := len(activeDoc.Layers)
	if layerCap > 24 {
		layerCap = 24
	}
	for i := 0; i < layerCap; i++ {
		ld := strings.ToLower(strings.TrimSpace(activeDoc.Layers[i].Digest))
		if !isValidOciTagOrDigestGo(ld) || !strings.HasPrefix(ld, "sha256:") {
			continue
		}
		lResp, lErr := doOciGet("/v2/"+parsedRef.Repo+"/blobs/"+ld, "*/*")
		if lErr != nil {
			rep.Error = lErr.Error()
			return rep
		}
		if lResp.StatusCode != http.StatusOK {
			_, _ = io.Copy(io.Discard, io.LimitReader(lResp.Body, 4096))
			_ = lResp.Body.Close()
			rep.Error = fmt.Sprintf("layer_blob_http_%d", lResp.StatusCode)
			return rep
		}
		isZ, sErr := applyOciLayerStreamGo(lResp.Body, ld, maxLayerB, vfs, maxLayerEntry)
		_ = lResp.Body.Close()
		if sErr != nil {
			rep.Error = sErr.Error()
			return rep
		}
		if isZ {
			rep.ZstdLayerCount++
		}
		rep.LayerCount++
	}

	finalizeOciVfsInventoryGo(vfs, &rep)
	rep.OK = rep.LayerCount > 0 || rep.HasImageConfig
	if !rep.OK && rep.Error == "" {
		rep.Error = "no_oci_layers_streamed"
	}
	return rep
}

func InspectOciRegistryFromJsonBytesGo(raw []byte) (OciArchiveInspectReportGo, error) {
	var req OciRegistryInspectReqGo
	if err := json.Unmarshal(raw, &req); err != nil {
		return OciArchiveInspectReportGo{ABI: 1000, OK: false, Error: "invalid_json"}, err
	}
	return InspectOciRegistryGo(req), nil
}

func InspectOciRegistryFromFileGo(jsonPath string) (OciArchiveInspectReportGo, error) {
	raw, err := readJsonFileOrStdinGo(jsonPath)
	if err != nil {
		return OciArchiveInspectReportGo{ABI: 1000, OK: false, Error: "read_failed"}, err
	}
	return InspectOciRegistryFromJsonBytesGo(raw)
}
