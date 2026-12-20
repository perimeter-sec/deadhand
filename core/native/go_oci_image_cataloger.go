// DEADHAND Extraction-Free Pure-Go OCI & Docker Image Archive Layered LSC/SBOM Cataloger (ABI=1000)
// SPDX-License-Identifier: MIT
package main

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"sort"
	"strings"
)

type OciArchiveIndeadhandqGo struct {
	ArchivePath string `json:"archive_path"`
	MaxBytes    int64  `json:"max_bytes,omitempty"`
}

type OciArchiveIndeadhandportGo struct {
	ABI               int                     `json:"abi"`
	OK                bool                    `json:"ok"`
	Error             string                  `json:"error,omitempty"`
	ArchivePath       string                  `json:"archive_path"`
	ManifestDigest    string                  `json:"manifest_digest,omitempty"`
	SignaturePresent  bool                    `json:"signature_present"`
	ProvenancePresent bool                    `json:"provenance_present"`
	LayerCount        int                     `json:"layer_count"`
	ZstdLayerCount    int                     `json:"zstd_layer_count,omitempty"`
	OsRelease         string                  `json:"os_release"`
	PackagesText      string                  `json:"packages_text"`
	PackageCount      int                     `json:"package_count"`
	ImageUser         string                  `json:"image_user"`
	HasImageConfig    bool                    `json:"has_image_config"`
	RunsAsRoot        bool                    `json:"runs_as_root"`
	SourceRevision    string                  `json:"source_revision,omitempty"`
	SourceRepository  string                  `json:"source_repository,omitempty"`
	EnvEntries        []string                `json:"env_entries,omitempty"`
	Dependencies      []CatalogedDependencyGo `json:"dependencies,omitempty"`
}

type dockerSaveManifestEntryGo struct {
	Config string   `json:"Config"`
	Layers []string `json:"Layers"`
}

type ociImageConfigDocGo struct {
	Config struct {
		User   string            `json:"User"`
		Env    []string          `json:"Env"`
		Labels map[string]string `json:"Labels"`
	} `json:"config"`
}

func extractOciSourceLineageGo(labels map[string]string, annotations map[string]string) (string, string) {
	pick := func(keys ...string) string {
		for _, k := range keys {
			if labels != nil {
				if v := strings.TrimSpace(labels[k]); v != "" {
					return v
				}
			}
			if annotations != nil {
				if v := strings.TrimSpace(annotations[k]); v != "" {
					return v
				}
			}
		}
		return ""
	}
	rev := pick(
		"org.opencontainers.image.revision",
		"org.label-schema.vcs-ref",
		"vcs-ref",
		"git.commit",
		"io.openshift.build.commit.id",
	)
	repo := pick(
		"org.opencontainers.image.source",
		"org.opencontainers.image.url",
		"org.label-schema.vcs-url",
		"io.openshift.build.source-location",
	)
	return truncStrGo(rev, 80), truncStrGo(repo, 200)
}

func normalizeTarRelPathGo(raw string) string {
	s := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	for strings.HasPrefix(s, "./") {
		s = s[2:]
	}
	s = strings.TrimPrefix(s, "/")
	if s == "" {
		return ""
	}
	clean := path.Clean(s)
	if clean == "." || clean == "/" || clean == ".." || strings.HasPrefix(clean, "../") {
		return ""
	}
	return clean
}

func isOciRpmDbPathGo(p string) bool {
	switch p {
	case "var/lib/rpm/rpmdb.sqlite", "usr/lib/sysimage/rpm/rpmdb.sqlite",
		"var/lib/rpm/Packages", "usr/lib/sysimage/rpm/Packages":
		return true
	}
	return false
}

func isOciJavaArchivePathGo(low string) bool {
	return strings.HasSuffix(low, ".jar") || strings.HasSuffix(low, ".war") || strings.HasSuffix(low, ".ear")
}

func isInterestingOciLayerPathGo(p string) bool {
	if p == "etc/os-release" || p == "usr/lib/os-release" ||
		p == "var/lib/dpkg/status" || p == "lib/apk/db/installed" ||
		strings.HasPrefix(p, "var/lib/dpkg/status.d/") || isOciRpmDbPathGo(p) {
		return true
	}
	low := strings.ToLower(p)
	if isOciJavaArchivePathGo(low) {
		return true
	}
	base := path.Base(low)
	dirBase := path.Base(path.Dir(low))
	if strings.HasSuffix(base, ".gemspec") && dirBase == "specifications" {
		return true
	}
	if (base == "metadata" && strings.HasSuffix(dirBase, ".dist-info")) ||
		(base == "pkg-info" && strings.HasSuffix(dirBase, ".egg-info")) {
		return true
	}
	if base == "installed.json" && dirBase == "composer" {
		return true
	}
	if base == "package.json" && strings.Contains(low, "node_modules/") {
		return true
	}
	return false
}

func isCandidateOciCompiledBinaryPathGo(p string) bool {
	low := strings.ToLower(p)
	if strings.HasPrefix(low, "usr/share/") || strings.HasPrefix(low, "etc/") ||
		strings.HasPrefix(low, "var/") || strings.HasPrefix(low, "lib/modules/") ||
		strings.HasSuffix(low, ".so") || strings.Contains(low, ".so.") || strings.HasSuffix(low, ".a") {
		return false
	}
	ext := path.Ext(path.Base(low))
	if ext != "" && (skipTextExtsGo[ext] || ext == ".json" || ext == ".properties" || ext == ".cfg" || ext == ".ini" || ext == ".conf") {
		return false
	}
	return true
}

func hasGoOrRustBuildMetadataBytesGo(raw []byte) bool {
	return bytes.Contains(raw, []byte("\xff Go buildinf:")) || bytes.Contains(raw, []byte("dep-v0"))
}

func storeOciTarRegularEntryWithBudgetGo(
	tr *tar.Reader,
	clean string,
	hdrSize int64,
	targetVfs map[string][]byte,
	curVfsBytes *int64,
	maxEntryBytes int64,
) {
	if oldB, ex := targetVfs[clean]; ex {
		*curVfsBytes -= int64(len(oldB))
		delete(targetVfs, clean)
	}
	if hdrSize < 0 {
		return
	}
	const maxHeavyArtifactBytes = int64(32 * 1024 * 1024)
	const maxTotalVfsBytes = int64(64 * 1024 * 1024)
	const maxBinaryVfsCeiling = int64(48 * 1024 * 1024)
	low := strings.ToLower(clean)
	if isInterestingOciLayerPathGo(clean) {
		if *curVfsBytes+hdrSize > maxTotalVfsBytes {
			return
		}
		capB := maxEntryBytes
		if (isOciRpmDbPathGo(clean) || isOciJavaArchivePathGo(low)) && capB < maxHeavyArtifactBytes {
			capB = maxHeavyArtifactBytes
		}
		if hdrSize <= capB {
			if buf, rErr := io.ReadAll(io.LimitReader(tr, capB)); rErr == nil {
				targetVfs[clean] = buf
				*curVfsBytes += int64(len(buf))
			}
		}
		return
	}
	if *curVfsBytes+hdrSize > maxBinaryVfsCeiling {
		return
	}
	if hdrSize >= 64 && hdrSize <= maxHeavyArtifactBytes && isCandidateOciCompiledBinaryPathGo(clean) {
		var magic [4]byte
		if n, mErr := io.ReadFull(tr, magic[:]); mErr == nil && n == 4 && isBinaryMagicHeaderGo(magic[:]) != "" {
			rest, rErr := io.ReadAll(io.LimitReader(tr, hdrSize-4))
			if rErr == nil {
				full := make([]byte, 4+len(rest))
				copy(full[:4], magic[:])
				copy(full[4:], rest)
				if hasGoOrRustBuildMetadataBytesGo(full) {
					targetVfs[clean] = full
					*curVfsBytes += int64(len(full))
				}
			}
		}
	}
}

func storeOciTarRegularEntryGo(
	tr *tar.Reader,
	clean string,
	hdrSize int64,
	vfs map[string][]byte,
	maxEntryBytes int64,
) {
	var curVfsBytes int64
	for _, b := range vfs {
		curVfsBytes += int64(len(b))
	}
	storeOciTarRegularEntryWithBudgetGo(tr, clean, hdrSize, vfs, &curVfsBytes, maxEntryBytes)
}

func openMaybeGzipReaderGo(raw []byte, maxBytes int64) (io.ReadCloser, bool, error) {
	if len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
		gz, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, false, err
		}
		return struct {
			io.Reader
			io.Closer
		}{
			Reader: io.LimitReader(gz, maxBytes),
			Closer: gz,
		}, false, nil
	}
	if len(raw) >= 4 && raw[0] == 0x28 && raw[1] == 0xb5 && raw[2] == 0x2f && raw[3] == 0xfd {
		return io.NopCloser(newZstdRawRleStreamReaderGo(bufio.NewReader(bytes.NewReader(raw)), maxBytes)), true, nil
	}
	return io.NopCloser(io.LimitReader(bytes.NewReader(raw), maxBytes)), false, nil
}

func parseDpkgStatusBytesGo(raw []byte, dirMode bool, maxPkgs int) []string {
	var out []string
	var pkgName, pkgVer, pkgSt, pkgSrc string
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 32*1024), 512*1024)
	flush := func() {
		okSt := false
		if dirMode {
			okSt = isAcceptedDpkgDirStatusGo(pkgSt)
		} else {
			okSt = strings.Contains(pkgSt, "install ok installed")
		}
		if pkgName != "" && pkgVer != "" && okSt && len(out) < maxPkgs {
			out = append(out, formatDpkgLineWithSourceGo(pkgName, pkgVer, pkgSrc))
		}
		pkgName, pkgVer, pkgSt, pkgSrc = "", "", "", ""
	}
	for sc.Scan() {
		ln := sc.Text()
		if strings.TrimSpace(ln) == "" {
			flush()
			if len(out) >= maxPkgs {
				break
			}
			continue
		}
		if strings.HasPrefix(ln, "Package:") {
			pkgName = strings.TrimSpace(ln[8:])
		} else if strings.HasPrefix(ln, "Status:") {
			pkgSt = strings.TrimSpace(ln[7:])
		} else if strings.HasPrefix(ln, "Version:") {
			pkgVer = strings.TrimSpace(ln[8:])
		} else if strings.HasPrefix(ln, "Source:") {
			pkgSrc = strings.TrimSpace(ln[7:])
		}
	}
	flush()
	return out
}

func parseApkInstalledBytesGo(raw []byte, maxPkgs int) []string {
	var out []string
	var pName, pVer, pOrig string
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 32*1024), 1024*1024)
	for sc.Scan() {
		ln := sc.Text()
		if strings.TrimSpace(ln) == "" {
			if pName != "" && pVer != "" && len(out) < maxPkgs {
				out = append(out, formatDpkgLineWithSourceGo(pName, pVer, pOrig))
			}
			pName, pVer, pOrig = "", "", ""
			continue
		}
		if strings.HasPrefix(ln, "P:") {
			pName = strings.TrimSpace(ln[2:])
		} else if strings.HasPrefix(ln, "V:") {
			pVer = strings.TrimSpace(ln[2:])
		} else if strings.HasPrefix(ln, "o:") {
			pOrig = strings.TrimSpace(ln[2:])
		}
	}
	if pName != "" && pVer != "" && len(out) < maxPkgs {
		out = append(out, formatDpkgLineWithSourceGo(pName, pVer, pOrig))
	}
	return out
}

func parsePythonMetadataBytesGo(raw []byte, relPath string) *CatalogedDependencyGo {
	var name, ver string
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 32*1024), 512*1024)
	for sc.Scan() {
		ln := sc.Text()
		if strings.TrimSpace(ln) == "" {
			break
		}
		if name == "" && len(ln) >= 5 && strings.EqualFold(ln[:5], "Name:") {
			name = strings.ToLower(strings.TrimSpace(ln[5:]))
		} else if ver == "" && len(ln) >= 8 && strings.EqualFold(ln[:8], "Version:") {
			ver = normalizeArtifactVerGo(ln[8:])
		}
		if name != "" && ver != "" {
			break
		}
	}
	if name == "" || ver == "" {
		return nil
	}
	return &CatalogedDependencyGo{
		Ecosystem:    "PyPI",
		Package:      name,
		Version:      ver,
		Purl:         buildArtifactPurlGo("PyPI", name, ver),
		ArtifactPath: relPath,
		ArtifactKind: "oci_python_dist_info",
		QoD:          96,
	}
}

func parseNodePkgJsonBytesGo(raw []byte, relPath string) *CatalogedDependencyGo {
	var doc npmPkgJsonGo
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil
	}
	name := strings.TrimSpace(doc.Name)
	ver := normalizeArtifactVerGo(doc.Version)
	if name == "" || ver == "" {
		return nil
	}
	return &CatalogedDependencyGo{
		Ecosystem:    "npm",
		Package:      name,
		Version:      ver,
		Purl:         buildArtifactPurlGo("npm", name, ver),
		ArtifactPath: relPath,
		ArtifactKind: "oci_node_module",
		QoD:          95,
	}
}

func parseComposerInstalledBytesGo(raw []byte, relPath string) []CatalogedDependencyGo {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil
	}
	var items []composerPkgItemGo
	if strings.HasPrefix(trimmed, "[") {
		_ = json.Unmarshal([]byte(trimmed), &items)
	} else if strings.HasPrefix(trimmed, "{") {
		var v2 composerInstalledV2Go
		if err := json.Unmarshal([]byte(trimmed), &v2); err == nil {
			items = v2.Packages
		}
	}
	var out []CatalogedDependencyGo
	for _, it := range items {
		name := strings.TrimSpace(it.Name)
		ver := normalizeArtifactVerGo(it.Version)
		if name == "" || ver == "" || strings.HasPrefix(strings.ToLower(it.Version), "dev-") {
			continue
		}
		out = append(out, CatalogedDependencyGo{
			Ecosystem:    "Packagist",
			Package:      name,
			Version:      ver,
			Purl:         buildArtifactPurlGo("Packagist", name, ver),
			ArtifactPath: relPath,
			ArtifactKind: "oci_composer_installed",
			QoD:          95,
		})
	}
	return out
}

type ociDescriptorGo struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
}

type ociIndexDocGo struct {
	Manifests []ociDescriptorGo `json:"manifests"`
}

type ociManifestDocGo struct {
	Config      ociDescriptorGo   `json:"config"`
	Layers      []ociDescriptorGo `json:"layers"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

func ociDigestToBlobPathGo(digest string) string {
	parts := strings.SplitN(strings.ToLower(strings.TrimSpace(digest)), ":", 2)
	if len(parts) != 2 || parts[0] != "sha256" || !isValidSha256HexGo(parts[1]) {
		return ""
	}
	return normalizeTarRelPathGo("blobs/sha256/" + parts[1])
}

func verifyOciOuterBlobSha256Go(blobPath string, raw []byte) bool {
	if !strings.HasPrefix(blobPath, "blobs/sha256/") {
		return true
	}
	expHex := strings.TrimPrefix(blobPath, "blobs/sha256/")
	if !isValidSha256HexGo(expHex) {
		return false
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]) == strings.ToLower(expHex)
}

func applyOciLayerTarBytesGo(layerRaw []byte, vfs map[string][]byte, maxEntryBytes int64) (bool, error) {
	rc, isZstd, err := openMaybeGzipReaderGo(layerRaw, 256*1024*1024)
	if err != nil {
		if isZstd && errors.Is(err, errZstdFseUnsupportedGo) {
			return true, nil
		}
		return isZstd, err
	}
	defer rc.Close()
	layerVfs := make(map[string][]byte)
	var curVfsBytes int64
	for _, b := range vfs {
		curVfsBytes += int64(len(b))
	}
	tr := tar.NewReader(rc)
	tarEntries := 0
	deletedKeys := make(map[string]bool)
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
				return true, nil
			}
			return isZstd, hErr
		}
		tarEntries++
		if tarEntries > 65536 {
			return isZstd, errors.New("layer_tar_entries_exceeded")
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
		}
	}
	for k := range deletedKeys {
		delete(vfs, k)
	}
	for k, v := range layerVfs {
		vfs[k] = v
	}
	return isZstd, nil
}

func isRootContainerUserGo(u string) bool {
	s := strings.ToLower(strings.TrimSpace(u))
	if s == "" || s == "0" || s == "root" || strings.HasPrefix(s, "0:") || strings.HasPrefix(s, "root:") {
		return true
	}
	return false
}

func InspectOciArchiveFromBytesGo(archiveRaw []byte, labelPath string) OciArchiveIndeadhandportGo {
	rep := OciArchiveIndeadhandportGo{
		ABI:         1000,
		OK:          false,
		ArchivePath: labelPath,
		RunsAsRoot:  false,
	}
	if len(archiveRaw) == 0 {
		rep.Error = "empty_archive"
		return rep
	}
	rc, _, err := openMaybeGzipReaderGo(archiveRaw, 512*1024*1024)
	if err != nil {
		rep.Error = "archive_decompress_failed"
		return rep
	}
	defer rc.Close()

	outerEntries := make(map[string][]byte)
	tr := tar.NewReader(rc)
	const maxOuterBlob = 48 * 1024 * 1024
	const maxOuterCumulative = int64(80 * 1024 * 1024)
	var outerTotalBytes int64
	outerHdrCount := 0
	for {
		hdr, hErr := tr.Next()
		if errors.Is(hErr, io.EOF) {
			break
		}
		if hErr != nil {
			rep.Error = "outer_tar_corrupt"
			return rep
		}
		outerHdrCount++
		if outerHdrCount > 8192 {
			rep.Error = "outer_tar_entries_exceeded"
			return rep
		}
		clean := normalizeTarRelPathGo(hdr.Name)
		if clean == "" || (hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA) {
			continue
		}
		if hdr.Size >= 0 && hdr.Size <= maxOuterBlob && outerTotalBytes+hdr.Size <= maxOuterCumulative {
			data, rErr := io.ReadAll(io.LimitReader(tr, maxOuterBlob))
			if rErr == nil {
				outerTotalBytes += int64(len(data))
				outerEntries[clean] = data
			}
		}
	}

	var layerPaths []string
	var configPath string
	var manifestAnnotations map[string]string
	if rawManifest, ok := outerEntries["manifest.json"]; ok {
		var entries []dockerSaveManifestEntryGo
		if json.Unmarshal(rawManifest, &entries) == nil && len(entries) > 0 {
			configPath = normalizeTarRelPathGo(entries[0].Config)
			for _, lp := range entries[0].Layers {
				if cp := normalizeTarRelPathGo(lp); cp != "" {
					layerPaths = append(layerPaths, cp)
				}
			}
		}
	}
	if len(layerPaths) == 0 {
		if rawIndex, ok := outerEntries["index.json"]; ok {
			var idx ociIndexDocGo
			if json.Unmarshal(rawIndex, &idx) == nil && len(idx.Manifests) > 0 {
				mPath := ociDigestToBlobPathGo(idx.Manifests[0].Digest)
				if rawM, mOk := outerEntries[mPath]; mOk {
					var mDoc ociManifestDocGo
					if json.Unmarshal(rawM, &mDoc) == nil {
						configPath = ociDigestToBlobPathGo(mDoc.Config.Digest)
						manifestAnnotations = mDoc.Annotations
						for _, ld := range mDoc.Layers {
							if lp := ociDigestToBlobPathGo(ld.Digest); lp != "" {
								layerPaths = append(layerPaths, lp)
							}
						}
					}
				}
			}
		}
	}

	vfs := make(map[string][]byte)
	const maxLayerEntry = 8 * 1024 * 1024
	if len(layerPaths) > 32 {
		layerPaths = layerPaths[:32]
	}
	if len(layerPaths) > 0 {
		for _, lp := range layerPaths {
			blob, ok := outerEntries[lp]
			if !ok {
				continue
			}
			if !verifyOciOuterBlobSha256Go(lp, blob) {
				rep.Error = "layer_digest_mismatch"
				return rep
			}
			if isZ, lErr := applyOciLayerTarBytesGo(blob, vfs, maxLayerEntry); lErr == nil {
				if isZ {
					rep.ZstdLayerCount++
				}
				rep.LayerCount++
			}
		}
	} else {
		if isZ, lErr := applyOciLayerTarBytesGo(archiveRaw, vfs, maxLayerEntry); lErr == nil && len(vfs) > 0 {
			if isZ {
				rep.ZstdLayerCount = 1
			}
			rep.LayerCount = 1
		}
	}

	if configPath != "" {
		if rawCfg, ok := outerEntries[configPath]; ok {
			if !verifyOciOuterBlobSha256Go(configPath, rawCfg) {
				rep.Error = "config_digest_mismatch"
				return rep
			}
			var cfgDoc ociImageConfigDocGo
			if json.Unmarshal(rawCfg, &cfgDoc) == nil {
				rep.HasImageConfig = true
				rep.ImageUser = strings.TrimSpace(cfgDoc.Config.User)
				rep.RunsAsRoot = isRootContainerUserGo(rep.ImageUser)
				rep.SourceRevision, rep.SourceRepository = extractOciSourceLineageGo(cfgDoc.Config.Labels, manifestAnnotations)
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

	finalizeOciVfsInventoryGo(vfs, &rep)
	rep.OK = rep.LayerCount > 0 || configPath != ""
	if !rep.OK && rep.Error == "" {
		rep.Error = "no_oci_layers_found"
	}
	return rep
}

func finalizeOciVfsInventoryGo(vfs map[string][]byte, rep *OciArchiveIndeadhandportGo) {
	if rawOs, ok := vfs["etc/os-release"]; ok && len(rawOs) > 0 {
		rep.OsRelease = string(rawOs)
	} else if rawUsrOs, uOk := vfs["usr/lib/os-release"]; uOk && len(rawUsrOs) > 0 {
		rep.OsRelease = string(rawUsrOs)
	}

	keys := make([]string, 0, len(vfs))
	for k := range vfs {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	pkgSeen := make(map[string]bool)
	var pkgLines []string
	addPkgLines := func(items []string) {
		for _, ln := range items {
			if ln != "" && !pkgSeen[ln] && len(pkgLines) < 20000 {
				pkgSeen[ln] = true
				pkgLines = append(pkgLines, ln)
			}
		}
	}

	depSeen := make(map[string]bool)
	addDep := func(d CatalogedDependencyGo) {
		if d.Purl != "" && !depSeen[d.Purl] && len(rep.Dependencies) < 10000 {
			depSeen[d.Purl] = true
			rep.Dependencies = append(rep.Dependencies, d)
		}
	}

	for _, k := range keys {
		raw := vfs[k]
		if k == "var/lib/dpkg/status" {
			addPkgLines(parseDpkgStatusBytesGo(raw, false, 20000))
			continue
		}
		if strings.HasPrefix(k, "var/lib/dpkg/status.d/") {
			low := strings.ToLower(path.Base(k))
			if strings.HasPrefix(low, ".") || strings.HasSuffix(low, ".md5sums") ||
				strings.HasSuffix(low, ".list") || strings.HasSuffix(low, ".conffiles") ||
				strings.HasSuffix(low, ".triggers") || strings.HasSuffix(low, ".shlibs") ||
				strings.HasSuffix(low, ".symbols") {
				continue
			}
			addPkgLines(parseDpkgStatusBytesGo(raw, true, 20000))
			continue
		}
		if k == "lib/apk/db/installed" {
			addPkgLines(parseApkInstalledBytesGo(raw, 20000))
			continue
		}
		if isOciRpmDbPathGo(k) && len(raw) >= 24 {
			if sqOut, isSq := parseSqliteRpmDbGo(bytes.NewReader(raw), int64(len(raw)), 20000); isSq {
				addPkgLines(sqOut)
			} else {
				bestRpm := make(map[string]rpmParsedRecGo, 256)
				var orderRpm []string
				scanRpmHeadersToMapGo(raw, bestRpm, &orderRpm)
				addPkgLines(finalizeRpmBestGo(bestRpm, orderRpm, 20000))
			}
			continue
		}
		low := strings.ToLower(k)
		base := path.Base(low)
		dirBase := path.Base(path.Dir(low))
		if (base == "metadata" && strings.HasSuffix(dirBase, ".dist-info")) ||
			(base == "pkg-info" && strings.HasSuffix(dirBase, ".egg-info")) {
			if dep := parsePythonMetadataBytesGo(raw, k); dep != nil {
				addDep(*dep)
			}
		} else if base == "installed.json" && dirBase == "composer" {
			for _, dep := range parseComposerInstalledBytesGo(raw, k) {
				addDep(dep)
			}
		} else if base == "package.json" && strings.Contains(low, "node_modules/") {
			if dep := parseNodePkgJsonBytesGo(raw, k); dep != nil {
				addDep(*dep)
			}
		} else if strings.HasSuffix(base, ".gemspec") && dirBase == "specifications" {
			if dep := parseRubyGemspecBytesGo(raw, k); dep != nil {
				addDep(*dep)
			}
		} else if isOciJavaArchivePathGo(low) {
			if zr, zErr := zip.NewReader(bytes.NewReader(raw), int64(len(raw))); zErr == nil {
				for _, dep := range inspectZipEntriesMavenGo(zr.File, k, true) {
					addDep(dep)
				}
			}
		} else if binKind := isBinaryMagicHeaderGo(raw); binKind != "" {
			br := bytes.NewReader(raw)
			for _, dep := range catalogGoBuildInfoReaderAtGo(br, k) {
				addDep(dep)
			}
			if depSec := extractRustDepV0FromReaderAtGo(br, binKind); len(depSec) > 0 {
				for _, dep := range parseRustAuditableZlibGo(depSec, k) {
					addDep(dep)
				}
			}
		}
	}

	sort.Strings(pkgLines)
	rep.PackagesText = strings.Join(pkgLines, "\n")
	rep.PackageCount = len(pkgLines)
}

func expectedDigestForOuterLayerPathGo(lp string) string {
	const pfx = "blobs/sha256/"
	if strings.HasPrefix(lp, pfx) && len(lp) == len(pfx)+64 {
		return "sha256:" + lp[len(pfx):]
	}
	return ""
}

func inspectSeekableTarOciArchiveGo(f *os.File, fileSize int64, labelPath string) (OciArchiveIndeadhandportGo, bool) {
	var magic [4]byte
	if n, err := f.ReadAt(magic[:], 0); err != nil || n < 4 {
		return OciArchiveIndeadhandportGo{}, false
	}
	if (magic[0] == 0x1f && magic[1] == 0x8b) ||
		(magic[0] == 0x28 && magic[1] == 0xb5 && magic[2] == 0x2f && magic[3] == 0xfd) {
		return OciArchiveIndeadhandportGo{}, false
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return OciArchiveIndeadhandportGo{}, false
	}
	smallMeta := make(map[string][]byte, 16)
	tr := tar.NewReader(f)
	const maxSmallMeta = 2 * 1024 * 1024
	var metaTotal int64
	hdrCnt := 0
	for {
		hdr, hErr := tr.Next()
		if errors.Is(hErr, io.EOF) {
			break
		}
		if hErr != nil {
			return OciArchiveIndeadhandportGo{}, false
		}
		hdrCnt++
		if hdrCnt > 8192 {
			return OciArchiveIndeadhandportGo{ABI: 1000, OK: false, ArchivePath: labelPath, Error: "outer_tar_entries_exceeded"}, true
		}
		clean := normalizeTarRelPathGo(hdr.Name)
		if clean == "" || (hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA) {
			continue
		}
		if hdr.Size >= 0 && hdr.Size <= maxSmallMeta && metaTotal+hdr.Size <= 16*1024*1024 {
			if clean == "manifest.json" || clean == "index.json" || strings.HasSuffix(clean, ".json") || strings.HasPrefix(clean, "blobs/sha256/") {
				if data, rErr := io.ReadAll(io.LimitReader(tr, maxSmallMeta)); rErr == nil {
					metaTotal += int64(len(data))
					smallMeta[clean] = data
				}
			}
		}
	}
	var layerPaths []string
	var configPath string
	var manifestAnnotations map[string]string
	if rawManifest, ok := smallMeta["manifest.json"]; ok {
		var entries []dockerSaveManifestEntryGo
		if json.Unmarshal(rawManifest, &entries) == nil && len(entries) > 0 {
			configPath = normalizeTarRelPathGo(entries[0].Config)
			for _, lp := range entries[0].Layers {
				if cp := normalizeTarRelPathGo(lp); cp != "" {
					layerPaths = append(layerPaths, cp)
				}
			}
		}
	}
	if len(layerPaths) == 0 {
		if rawIndex, ok := smallMeta["index.json"]; ok {
			var idx ociIndexDocGo
			if json.Unmarshal(rawIndex, &idx) == nil && len(idx.Manifests) > 0 {
				mPath := ociDigestToBlobPathGo(idx.Manifests[0].Digest)
				if rawM, mOk := smallMeta[mPath]; mOk {
					var mDoc ociManifestDocGo
					if json.Unmarshal(rawM, &mDoc) == nil {
						configPath = ociDigestToBlobPathGo(mDoc.Config.Digest)
						manifestAnnotations = mDoc.Annotations
						for _, ld := range mDoc.Layers {
							if lp := ociDigestToBlobPathGo(ld.Digest); lp != "" {
								layerPaths = append(layerPaths, lp)
							}
						}
					}
				}
			}
		}
	}
	if len(layerPaths) == 0 {
		return OciArchiveIndeadhandportGo{}, false
	}
	if len(layerPaths) > 32 {
		layerPaths = layerPaths[:32]
	}
	rep := OciArchiveIndeadhandportGo{ABI: 1000, ArchivePath: labelPath}
	vfs := make(map[string][]byte)
	const maxLayerEntry = 8 * 1024 * 1024
	for _, lp := range layerPaths {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return OciArchiveIndeadhandportGo{}, false
		}
		trL := tar.NewReader(f)
		for {
			hdr, hErr := trL.Next()
			if hErr != nil {
				break
			}
			if normalizeTarRelPathGo(hdr.Name) == lp && hdr.Size >= 0 && hdr.Size <= fileSize {
				expDig := expectedDigestForOuterLayerPathGo(lp)
				isZ, lErr := applyOciLayerStreamGo(io.LimitReader(trL, hdr.Size), expDig, hdr.Size+64, vfs, maxLayerEntry)
				if lErr != nil {
					if strings.Contains(lErr.Error(), "digest") {
						rep.Error = "layer_digest_mismatch"
						return rep, true
					}
					break
				}
				if isZ {
					rep.ZstdLayerCount++
				}
				rep.LayerCount++
				break
			}
		}
	}
	if configPath != "" {
		if rawCfg, ok := smallMeta[configPath]; ok {
			if !verifyOciOuterBlobSha256Go(configPath, rawCfg) {
				rep.Error = "config_digest_mismatch"
				return rep, true
			}
			var cfgDoc ociImageConfigDocGo
			if json.Unmarshal(rawCfg, &cfgDoc) == nil {
				rep.HasImageConfig = true
				rep.ImageUser = strings.TrimSpace(cfgDoc.Config.User)
				rep.RunsAsRoot = isRootContainerUserGo(rep.ImageUser)
				rep.SourceRevision, rep.SourceRepository = extractOciSourceLineageGo(cfgDoc.Config.Labels, manifestAnnotations)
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
	finalizeOciVfsInventoryGo(vfs, &rep)
	rep.OK = rep.LayerCount > 0 || configPath != ""
	if !rep.OK && rep.Error == "" {
		rep.Error = "no_oci_layers_found"
	}
	return rep, true
}

func InspectOciArchiveGo(req OciArchiveIndeadhandqGo) OciArchiveIndeadhandportGo {
	cleanPath := strings.TrimSpace(req.ArchivePath)
	if strings.HasPrefix(strings.ToLower(cleanPath), "oci://") {
		cleanPath = strings.TrimSpace(cleanPath[6:])
	}
	if cleanPath == "" {
		return OciArchiveIndeadhandportGo{ABI: 1000, OK: false, Error: "missing_archive_path", RunsAsRoot: false}
	}
	fi, err := os.Lstat(cleanPath)
	if err != nil || !fi.Mode().IsRegular() {
		return OciArchiveIndeadhandportGo{ABI: 1000, OK: false, ArchivePath: cleanPath, Error: "archive_not_regular_file", RunsAsRoot: false}
	}
	maxB := req.MaxBytes
	if maxB <= 0 || maxB > 2048*1024*1024 {
		maxB = 1024 * 1024 * 1024
	}
	if fi.Size() > maxB {
		return OciArchiveIndeadhandportGo{ABI: 1000, OK: false, ArchivePath: cleanPath, Error: "archive_exceeds_max_bytes", RunsAsRoot: false}
	}
	f, oErr := os.Open(cleanPath)
	if oErr != nil {
		return OciArchiveIndeadhandportGo{ABI: 1000, OK: false, ArchivePath: cleanPath, Error: "archive_open_failed", RunsAsRoot: false}
	}
	defer f.Close()
	if fSt, sErr := f.Stat(); sErr != nil || !os.SameFile(fi, fSt) || !fSt.Mode().IsRegular() {
		return OciArchiveIndeadhandportGo{ABI: 1000, OK: false, ArchivePath: cleanPath, Error: "archive_identity_changed", RunsAsRoot: false}
	}
	if fi.Size() > 2*1024*1024 {
		if streamedRep, handled := inspectSeekableTarOciArchiveGo(f, fi.Size(), cleanPath); handled {
			return streamedRep
		}
		_, _ = f.Seek(0, io.SeekStart)
	}
	const maxInMemArchiveBytes = int64(64 * 1024 * 1024)
	if fi.Size() > maxInMemArchiveBytes {
		return OciArchiveIndeadhandportGo{ABI: 1000, OK: false, ArchivePath: cleanPath, Error: "compressed_archive_exceeds_inmem_rss_cap", RunsAsRoot: false}
	}
	inMemCap := maxB
	if inMemCap > maxInMemArchiveBytes {
		inMemCap = maxInMemArchiveBytes
	}
	raw, rErr := io.ReadAll(io.LimitReader(f, inMemCap+1))
	if rErr != nil {
		return OciArchiveIndeadhandportGo{ABI: 1000, OK: false, ArchivePath: cleanPath, Error: "archive_read_failed", RunsAsRoot: false}
	}
	if int64(len(raw)) > inMemCap {
		return OciArchiveIndeadhandportGo{ABI: 1000, OK: false, ArchivePath: cleanPath, Error: "archive_exceeds_max_bytes", RunsAsRoot: false}
	}
	return InspectOciArchiveFromBytesGo(raw, cleanPath)
}

func InspectOciArchiveFromJsonBytesGo(raw []byte) (OciArchiveIndeadhandportGo, error) {
	var req OciArchiveIndeadhandqGo
	if err := json.Unmarshal(raw, &req); err != nil {
		return OciArchiveIndeadhandportGo{ABI: 1000, OK: false, Error: "invalid_json"}, err
	}
	return InspectOciArchiveGo(req), nil
}

func InspectOciArchiveFromFileGo(jsonPath string) (OciArchiveIndeadhandportGo, error) {
	raw, err := readJsonFileOrStdinGo(jsonPath)
	if err != nil {
		return OciArchiveIndeadhandportGo{ABI: 1000, OK: false, Error: "read_failed"}, err
	}
	return InspectOciArchiveFromJsonBytesGo(raw)
}

func buildInMemoryTarArchiveGo(entries map[string][]byte) ([]byte, error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	names := make([]string, 0, len(entries))
	for k := range entries {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, nm := range names {
		body := entries[nm]
		hdr := &tar.Header{
			Name:     nm,
			Mode:     0644,
			Size:     int64(len(body)),
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, err
		}
		if _, err := tw.Write(body); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
