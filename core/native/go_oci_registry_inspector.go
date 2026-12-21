// DEADHAND Pure-Go Streaming OCI Distribution Spec v2 Registry Manifest & Layer LSC/SBOM Inspector (ABI=1000)
// SPDX-License-Identifier: MIT
package main

import (
	"archive/tar"
	"bufio"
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
	Annotations   map[string]string         `json:"annotations,omitempty"`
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
	lowS := strings.ToLower(s)
	if strings.HasPrefix(lowS, "oci-registry://") {
		s = strings.TrimSpace(s[len("oci-registry://"):])
	} else if strings.HasPrefix(lowS, "oci://") {
		s = strings.TrimSpace(s[len("oci://"):])
	} else if strings.HasPrefix(lowS, "docker://") {
		s = strings.TrimSpace(s[len("docker://"):])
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
	for _, internalSuf := range []string{".cluster.local", ".local", ".internal", ".corp", ".lan", ".home.arpa", ".localhost"} {
		if h == strings.TrimPrefix(internalSuf, ".") || strings.HasSuffix(h, internalSuf) {
			return ""
		}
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

func selectBearerChallengeGo(values []string) string {
	for _, v := range values {
		t := strings.TrimSpace(v)
		if len(t) >= 7 && strings.EqualFold(t[:7], "bearer ") {
			return t
		}
	}
	if len(values) > 0 {
		return values[0]
	}
	return ""
}

func exchangeOciBearerTokenGo(
	cli *http.Client,
	wwwAuth string,
	regScheme string,
	regHostOnly string,
	username string,
	password string,
	inScope []string,
	outScope []string,
	allowLoopback bool,
	hasProxy bool,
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
	if !isTrustedOciBearerRealmHostGo(regHostOnly, rHost) &&
		isUnsafeTargetReconGo(ru.String(), inScope, outScope, allowLoopback, hasProxy) {
		return "", errors.New("blocked_bearer_realm_ssrf")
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

const zstdMaxBlockSizeGo = 131072

type zstdRawRleStreamReaderGo struct {
	r             *bufio.Reader
	maxUnpacked   int64
	unpackedTotal int64
	inFrame       bool
	hasChecksum   bool
	lastBlock     bool
	remRaw        int
	remRle        int
	rleSym        byte
	done          bool
	stickyErr     error
}

func newZstdRawRleStreamReaderGo(r *bufio.Reader, maxUnpacked int64) *zstdRawRleStreamReaderGo {
	return &zstdRawRleStreamReaderGo{r: r, maxUnpacked: maxUnpacked}
}

func (z *zstdRawRleStreamReaderGo) readExact(n int) ([]byte, error) {
	buf := make([]byte, n)
	_, err := io.ReadFull(z.r, buf)
	return buf, err
}

func (z *zstdRawRleStreamReaderGo) startNextFrame() error {
	for {
		magic, err := z.readExact(4)
		if errors.Is(err, io.EOF) {
			z.done = true
			return io.EOF
		}
		if err != nil {
			return err
		}
		mVal := binary.LittleEndian.Uint32(magic)
		if (mVal & 0xFFFFFFF0) == 0x184D2A50 {
			szB, sErr := z.readExact(4)
			if sErr != nil {
				return sErr
			}
			skipSz := int64(binary.LittleEndian.Uint32(szB))
			if skipSz > 16*1024*1024 {
				return errors.New("zstd_skippable_too_large")
			}
			if _, cErr := io.CopyN(io.Discard, z.r, skipSz); cErr != nil {
				return cErr
			}
			continue
		}
		if mVal != 0xFD2FB528 {
			return errors.New("invalid_zstd_magic")
		}
		fhd, fErr := z.r.ReadByte()
		if fErr != nil {
			return fErr
		}
		singleSeg := (fhd & 0x20) != 0
		z.hasChecksum = (fhd & 0x04) != 0
		dictIdFlag := fhd & 0x03
		fcsFlag := (fhd >> 6) & 0x03
		if !singleSeg {
			if _, wErr := z.r.ReadByte(); wErr != nil {
				return wErr
			}
		}
		dictBytes := [4]int{0, 1, 2, 4}[dictIdFlag]
		if dictBytes > 0 {
			if _, dErr := z.readExact(dictBytes); dErr != nil {
				return dErr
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
			if _, cErr := z.readExact(fcsBytes); cErr != nil {
				return cErr
			}
		}
		z.inFrame = true
		z.lastBlock = false
		return nil
	}
}

func (z *zstdRawRleStreamReaderGo) startNextBlock() error {
	for {
		if !z.inFrame {
			if err := z.startNextFrame(); err != nil {
				return err
			}
		}
		bh, bErr := z.readExact(3)
		if bErr != nil {
			return bErr
		}
		bhVal := uint32(bh[0]) | (uint32(bh[1]) << 8) | (uint32(bh[2]) << 16)
		z.lastBlock = (bhVal & 1) != 0
		blockType := (bhVal >> 1) & 3
		blockSize := int(bhVal >> 3)
		if blockType == 3 {
			return errors.New("zstd_reserved_block")
		}
		if blockType == 2 {
			return errZstdFseUnsupportedGo
		}
		if blockSize < 0 || blockSize > zstdMaxBlockSizeGo {
			return errors.New("zstd_block_exceeds_rfc8878_128k")
		}
		if z.maxUnpacked > 0 && (int64(blockSize) > z.maxUnpacked || z.unpackedTotal > z.maxUnpacked-int64(blockSize)) {
			return errors.New("zstd_unpacked_limit")
		}
		z.unpackedTotal += int64(blockSize)
		if blockType == 0 {
			z.remRaw = blockSize
		} else if blockType == 1 {
			sym, sErr := z.r.ReadByte()
			if sErr != nil {
				return sErr
			}
			z.rleSym = sym
			z.remRle = blockSize
		}
		if z.remRaw == 0 && z.remRle == 0 {
			if z.lastBlock {
				z.inFrame = false
				if z.hasChecksum {
					if _, ckErr := z.readExact(4); ckErr != nil {
						return ckErr
					}
				}
			}
			continue
		}
		return nil
	}
}

func (z *zstdRawRleStreamReaderGo) finishBlockIfNeeded() error {
	if z.remRaw == 0 && z.remRle == 0 && z.lastBlock && z.inFrame {
		z.inFrame = false
		if z.hasChecksum {
			if _, ckErr := z.readExact(4); ckErr != nil {
				return ckErr
			}
		}
	}
	return nil
}

func (z *zstdRawRleStreamReaderGo) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if z.stickyErr != nil {
		return 0, z.stickyErr
	}
	if z.done {
		return 0, io.EOF
	}
	for z.remRaw == 0 && z.remRle == 0 {
		if err := z.startNextBlock(); err != nil {
			if !errors.Is(err, io.EOF) {
				z.stickyErr = err
			}
			return 0, err
		}
	}
	if z.remRaw > 0 {
		toRead := len(p)
		if toRead > z.remRaw {
			toRead = z.remRaw
		}
		n, err := z.r.Read(p[:toRead])
		z.remRaw -= n
		if err != nil {
			if errors.Is(err, io.EOF) && z.remRaw > 0 {
				z.stickyErr = io.ErrUnexpectedEOF
				return n, io.ErrUnexpectedEOF
			}
			z.stickyErr = err
			return n, err
		}
		if fErr := z.finishBlockIfNeeded(); fErr != nil {
			z.stickyErr = fErr
			return n, fErr
		}
		return n, nil
	}
	toFill := len(p)
	if toFill > z.remRle {
		toFill = z.remRle
	}
	for i := 0; i < toFill; i++ {
		p[i] = z.rleSym
	}
	z.remRle -= toFill
	if fErr := z.finishBlockIfNeeded(); fErr != nil {
		z.stickyErr = fErr
		return toFill, fErr
	}
	return toFill, nil
}

func decodeZstdRawRleStreamGo(r *bufio.Reader, maxUnpacked int64) ([]byte, error) {
	zr := newZstdRawRleStreamReaderGo(r, maxUnpacked)
	return io.ReadAll(zr)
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
	if len(magic4) >= 2 && magic4[0] == 0x1f && magic4[1] == 0x8b {
		gz, gErr := gzip.NewReader(br)
		if gErr != nil {
			return false, verifyLayerStreamDigestOnErrGo(br, countingReader, &bytesRead, maxCompressedBytes, expectedDigest, hasher, gErr)
		}
		gzCloser = gz
		tarSrc = io.LimitReader(gz, maxLayerDecompressedTarBytesGo)
	} else if isZstd {
		tarSrc = newZstdRawRleStreamReaderGo(br, 256*1024*1024)
	}
	if gzCloser != nil {
		defer gzCloser.Close()
	}

	layerVfs := make(map[string][]byte)
	var curVfsBytes int64
	for _, b := range vfs {
		curVfsBytes += int64(len(b))
	}
	tr := tar.NewReader(tarSrc)
	tarEntries := 0
	deletedKeys := make(map[string]bool)
	abortedZstdFse := false
	markDeleted := func(k string) {
		if !deletedKeys[k] {
			if oldB, ex := vfs[k]; ex {
				curVfsBytes -= int64(len(oldB))
			}
			deletedKeys[k] = true
		}
	}
	for {
		hdr, hErr := tr.Next()
		if errors.Is(hErr, io.EOF) {
			break
		}
		if hErr != nil {
			if isZstd && errors.Is(hErr, errZstdFseUnsupportedGo) {
				abortedZstdFse = true
				layerVfs = nil
				deletedKeys = nil
				break
			}
			return isZstd, verifyLayerStreamDigestOnErrGo(br, countingReader, &bytesRead, maxCompressedBytes, expectedDigest, hasher, hErr)
		}
		tarEntries++
		if tarEntries > 65536 {
			return isZstd, errors.New("layer_tar_entries_exceeded")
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
					markDeleted(k)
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
				markDeleted(targetPath)
				subPrefix := targetPath + "/"
				for k := range vfs {
					if strings.HasPrefix(k, subPrefix) {
						markDeleted(k)
					}
				}
			}
			continue
		}
		if hdr.Typeflag == tar.TypeReg || hdr.Typeflag == tar.TypeRegA {
			markDeleted(clean)
			if stagedB, exS := layerVfs[clean]; exS {
				curVfsBytes -= int64(len(stagedB))
				delete(layerVfs, clean)
			}
			storeOciTarRegularEntryWithBudgetGo(tr, clean, hdr.Size, layerVfs, &curVfsBytes, maxEntryBytes)
		} else if hdr.Typeflag == tar.TypeDir {
			markDeleted(clean)
			if stagedB, exS := layerVfs[clean]; exS {
				curVfsBytes -= int64(len(stagedB))
				delete(layerVfs, clean)
			}
		} else if hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink ||
			hdr.Typeflag == tar.TypeChar || hdr.Typeflag == tar.TypeBlock || hdr.Typeflag == tar.TypeFifo {
			markDeleted(clean)
			if stagedB, exS := layerVfs[clean]; exS {
				curVfsBytes -= int64(len(stagedB))
				delete(layerVfs, clean)
			}
			subPrefix := clean + "/"
			for k := range vfs {
				if strings.HasPrefix(k, subPrefix) {
					markDeleted(k)
				}
			}
			for sk := range layerVfs {
				if strings.HasPrefix(sk, subPrefix) {
					curVfsBytes -= int64(len(layerVfs[sk]))
					delete(layerVfs, sk)
				}
			}
			if hdr.Typeflag == tar.TypeLink {
				if lt := normalizeTarRelPathGo(hdr.Linkname); lt != "" {
					if targetManifest, okT := layerVfs[lt]; okT {
						cp := append([]byte(nil), targetManifest...)
						layerVfs[clean] = cp
						curVfsBytes += int64(len(cp))
					} else if lowerManifest, okL := vfs[lt]; okL && !deletedKeys[lt] {
						cp := append([]byte(nil), lowerManifest...)
						layerVfs[clean] = cp
						curVfsBytes += int64(len(cp))
					}
				}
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
	if !abortedZstdFse {
		for k := range deletedKeys {
			delete(vfs, k)
		}
		for k, v := range layerVfs {
			vfs[k] = v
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
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: !req.VerifyTLS},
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
			if len(via) > 0 && strings.EqualFold(via[0].URL.Scheme, "https") && !strings.EqualFold(r.URL.Scheme, "https") {
				return errors.New("blocked_https_downgrade_redirect")
			}
			nxtHost := normalizeHostTokenGo(strings.Trim(r.URL.Hostname(), "[]"))
			if nxtHost == "" || isCloudMetadataAddrGo(nxtHost) {
				return errors.New("blocked_redirect_host")
			}
			if isLoopbackHostOrIPGo(nxtHost) && !allowLoopback {
				return errors.New("blocked_loopback_redirect")
			}
			if nxtHost != parsedRef.HostOnly && isUnsafeTargetReconGo(r.URL.String(), req.InScopeHosts, req.OutOfScope, allowLoopback, hasProxy) {
				return errors.New("blocked_cross_host_ssrf_redirect")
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
			wwwAuth := selectBearerChallengeGo(resp.Header.Values("WWW-Authenticate"))
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			newTok, tErr := exchangeOciBearerTokenGo(
				cli, wwwAuth, parsedRef.Scheme, parsedRef.HostOnly, req.Username, req.Password,
				hop0Scope, req.OutOfScope, allowLoopback, hasProxy,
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
		const maxManifestBytes = 2 * 1024 * 1024
		rawM, ioErr := io.ReadAll(io.LimitReader(resp.Body, maxManifestBytes+1))
		if ioErr != nil {
			return nil, "", ioErr
		}
		if len(rawM) > maxManifestBytes {
			return nil, "", errors.New("manifest_exceeds_max_bytes")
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
							typeLow := strings.ToLower(strings.TrimSpace(rm.ArtifactType) + " " + strings.TrimSpace(rm.MediaType))
							annPredLow := strings.ToLower(
								rm.Annotations["predicateType"] + " " +
									rm.Annotations["org.opencontainers.referrers.artifactType"] + " " +
									rm.Annotations["dev.sigstore.bundle.contentType"] + " " +
									rm.Annotations["dev.cosignproject.cosign/signature"],
							)
							if strings.Contains(typeLow, "cosign") && strings.Contains(typeLow, ".sig") ||
								strings.Contains(typeLow, "notary.signature") ||
								strings.Contains(typeLow, "sigstore.bundle") ||
								strings.Contains(typeLow, "simplesigning") ||
								rm.Annotations["dev.cosignproject.cosign/signature"] != "" {
								rep.SignaturePresent = true
							}
							if strings.Contains(typeLow, "in-toto") ||
								strings.Contains(typeLow, "slsa") ||
								strings.Contains(typeLow, "provenance") ||
								strings.Contains(typeLow, "cosign.artifact.att") ||
								strings.Contains(typeLow, "attestation") ||
								strings.Contains(typeLow, "spdx") ||
								strings.Contains(typeLow, "cyclonedx") ||
								strings.Contains(annPredLow, "slsa.dev/provenance") ||
								strings.Contains(annPredLow, "in-toto") ||
								strings.Contains(annPredLow, "spdx") ||
								strings.Contains(annPredLow, "cyclonedx") {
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
					rev, repo := extractOciSourceLineageGo(cfgDoc.Config.Labels, activeDoc.Annotations)
					rep.SourceRevision = rev
					rep.SourceRepository = repo
					for _, envLn := range cfgDoc.Config.Env {
						if len(rep.EnvEntries) >= 128 {
							break
						}
						trimmed := strings.TrimSpace(strings.ToValidUTF8(envLn, ""))
						if trimmed != "" {
							if len(trimmed) > 512 {
								trimmed = truncateValidUTF8Go(trimmed, 512)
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
	if rep.SourceRevision == "" && len(activeDoc.Annotations) > 0 {
		rev, repo := extractOciSourceLineageGo(nil, activeDoc.Annotations)
		rep.SourceRevision = rev
		if rep.SourceRepository == "" {
			rep.SourceRepository = repo
		}
	}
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
