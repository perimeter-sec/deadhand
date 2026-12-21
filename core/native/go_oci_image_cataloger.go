// DEADHAND Extraction-Free Pure-Go OCI & Docker Image Archive Layered LSC/SBOM Cataloger (ABI=1000)
// SPDX-License-Identifier: MIT
package main

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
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

type OciArchiveInspectReqGo struct {
	ArchivePath string `json:"archive_path"`
	MaxBytes    int64  `json:"max_bytes,omitempty"`
}

type OciArchiveInspectReportGo struct {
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

func isOciFallbackLockfilePathGo(low string) bool {
	if strings.Contains(low, "node_modules/") || strings.HasPrefix(low, "node_modules/") ||
		strings.Contains(low, "/vendor/") || strings.HasPrefix(low, "vendor/") {
		return false
	}
	switch path.Base(low) {
	case "packages.lock.json", "composer.lock", "gemfile.lock", "cargo.lock", "package-lock.json":
		return true
	}
	return false
}

func isOciDotnetDepsJsonPathGo(low string) bool {
	return strings.HasSuffix(path.Base(low), ".deps.json")
}

func isInterestingOciLayerPathGo(p string) bool {
	if p == "etc/os-release" || p == "usr/lib/os-release" ||
		p == "var/lib/dpkg/status" || p == "lib/apk/db/installed" ||
		strings.HasPrefix(p, "var/lib/dpkg/status.d/") || isOciRpmDbPathGo(p) {
		return true
	}
	low := strings.ToLower(p)
	if isOciJavaArchivePathGo(low) || isOciDotnetDepsJsonPathGo(low) || isOciFallbackLockfilePathGo(low) {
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
	low := strings.ToLower(clean)
	if isOciJavaArchivePathGo(low) {
		if hdrSize > 0 && hdrSize <= maxStreamJavaArchiveBytesGo && *curVfsBytes+maxCompactOciDepsManifestBytesGo <= maxTotalVfsBytes {
			deps := streamExtractJavaArchiveDepsGo(io.LimitReader(tr, hdrSize), hdrSize, clean, true)
			if manifest := encodeCompactOciDepsManifestGo(deps); len(manifest) > 0 {
				targetVfs[clean] = manifest
				*curVfsBytes += int64(len(manifest))
			}
		}
		return
	}
	if isOciDotnetDepsJsonPathGo(low) || isOciFallbackLockfilePathGo(low) {
		const maxLockStreamBytes = int64(16 * 1024 * 1024)
		if hdrSize > 0 && hdrSize <= maxLockStreamBytes && *curVfsBytes+maxCompactOciDepsManifestBytesGo <= maxTotalVfsBytes {
			if buf, rErr := io.ReadAll(io.LimitReader(tr, maxLockStreamBytes)); rErr == nil && len(buf) > 0 {
				deps := parseOciManifestOrLockfileBytesGo(buf, clean, low)
				if manifest := encodeCompactOciDepsManifestGo(deps); len(manifest) > 0 {
					targetVfs[clean] = manifest
					*curVfsBytes += int64(len(manifest))
				}
			}
		}
		return
	}
	if isInterestingOciLayerPathGo(clean) {
		if *curVfsBytes+hdrSize > maxTotalVfsBytes {
			return
		}
		capB := maxEntryBytes
		if isOciRpmDbPathGo(clean) && capB < maxHeavyArtifactBytes {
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
	if hdrSize >= 64 && hdrSize <= maxStreamCompiledBinaryBytesGo &&
		*curVfsBytes+maxCompactOciDepsManifestBytesGo <= maxTotalVfsBytes &&
		isCandidateOciCompiledBinaryPathGo(clean) {
		var magic [8]byte
		peekLen := len(magic)
		if hdrSize < int64(peekLen) {
			peekLen = int(hdrSize)
		}
		n, mErr := io.ReadFull(tr, magic[:peekLen])
		if (mErr == nil || errors.Is(mErr, io.ErrUnexpectedEOF)) && n >= 4 && detectExecutableMagicKindGo(magic[:n]) != "" {
			stream := io.MultiReader(bytes.NewReader(magic[:n]), io.LimitReader(tr, hdrSize-int64(n)))
			deps := streamExtractCompiledBinaryDepsGo(stream, hdrSize, clean)
			if manifest := encodeCompactOciDepsManifestGo(deps); len(manifest) > 0 {
				targetVfs[clean] = manifest
				*curVfsBytes += int64(len(manifest))
			}
		}
	}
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

func parseDotnetDepsJsonBytesGo(raw []byte, relPath string) []CatalogedDependencyGo {
	if len(raw) == 0 {
		return nil
	}
	var doc struct {
		Libraries map[string]struct {
			Type string `json:"type"`
		} `json:"libraries"`
	}
	if json.Unmarshal(raw, &doc) != nil || len(doc.Libraries) == 0 {
		return nil
	}
	var out []CatalogedDependencyGo
	for k, lib := range doc.Libraries {
		if !strings.EqualFold(strings.TrimSpace(lib.Type), "package") {
			continue
		}
		parts := strings.SplitN(k, "/", 2)
		if len(parts) != 2 {
			continue
		}
		pkg := strings.TrimSpace(parts[0])
		ver := normalizeArtifactVerGo(parts[1])
		if pkg != "" && ver != "" {
			out = append(out, CatalogedDependencyGo{
				Ecosystem:    "NuGet",
				Package:      pkg,
				Version:      ver,
				Purl:         buildArtifactPurlGo("NuGet", pkg, ver),
				ArtifactPath: relPath,
				ArtifactKind: "oci_dotnet_deps_json",
				QoD:          96,
			})
		}
	}
	return out
}

func parseNugetPackagesLockBytesGo(raw []byte, relPath string) []CatalogedDependencyGo {
	if len(raw) == 0 {
		return nil
	}
	var doc struct {
		Dependencies map[string]map[string]struct {
			Type     string `json:"type"`
			Resolved string `json:"resolved"`
		} `json:"dependencies"`
	}
	if json.Unmarshal(raw, &doc) != nil || len(doc.Dependencies) == 0 {
		return nil
	}
	var out []CatalogedDependencyGo
	for _, pkgs := range doc.Dependencies {
		for pkgNm, meta := range pkgs {
			if strings.EqualFold(strings.TrimSpace(meta.Type), "Project") {
				continue
			}
			pkg := strings.TrimSpace(pkgNm)
			ver := normalizeArtifactVerGo(meta.Resolved)
			if pkg != "" && ver != "" {
				out = append(out, CatalogedDependencyGo{
					Ecosystem:    "NuGet",
					Package:      pkg,
					Version:      ver,
					Purl:         buildArtifactPurlGo("NuGet", pkg, ver),
					ArtifactPath: relPath,
					ArtifactKind: "oci_nuget_lockfile",
					QoD:          94,
				})
			}
		}
	}
	return out
}

func parseComposerLockBytesGo(raw []byte, relPath string) []CatalogedDependencyGo {
	if len(raw) == 0 {
		return nil
	}
	var doc struct {
		Packages []composerPkgItemGo `json:"packages"`
	}
	if json.Unmarshal(raw, &doc) != nil || len(doc.Packages) == 0 {
		return nil
	}
	var out []CatalogedDependencyGo
	for _, it := range doc.Packages {
		name := strings.TrimSpace(it.Name)
		if name == "" || strings.HasPrefix(strings.ToLower(strings.TrimSpace(it.Version)), "dev-") {
			continue
		}
		ver := normalizeArtifactVerGo(it.Version)
		if ver == "" {
			continue
		}
		out = append(out, CatalogedDependencyGo{
			Ecosystem:    "Packagist",
			Package:      name,
			Version:      ver,
			Purl:         buildArtifactPurlGo("Packagist", name, ver),
			ArtifactPath: relPath,
			ArtifactKind: "oci_composer_lockfile",
			QoD:          94,
		})
	}
	return out
}

func parseGemfileLockBytesGo(raw []byte, relPath string) []CatalogedDependencyGo {
	if len(raw) == 0 {
		return nil
	}
	var out []CatalogedDependencyGo
	inGemSec := false
	inSpecs := false
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 32*1024), 512*1024)
	for sc.Scan() {
		rawLn := strings.TrimRight(sc.Text(), "\r")
		trimmed := strings.TrimSpace(rawLn)
		if trimmed == "" {
			continue
		}
		indent := len(rawLn) - len(strings.TrimLeft(rawLn, " "))
		if indent == 0 {
			inGemSec = (trimmed == "GEM")
			inSpecs = false
			continue
		}
		if !inGemSec {
			continue
		}
		if indent == 2 {
			inSpecs = (trimmed == "specs:")
			continue
		}
		if inSpecs && indent == 4 {
			openIdx := strings.Index(trimmed, " (")
			if openIdx <= 0 || !strings.HasSuffix(trimmed, ")") {
				continue
			}
			gemNm := strings.TrimSpace(trimmed[:openIdx])
			verRaw := stripRubyGemPlatformSuffixGo(trimmed[openIdx+2 : len(trimmed)-1])
			ver := normalizeArtifactVerGo(verRaw)
			if gemNm != "" && ver != "" {
				out = append(out, CatalogedDependencyGo{
					Ecosystem:    "RubyGems",
					Package:      gemNm,
					Version:      ver,
					Purl:         buildArtifactPurlGo("RubyGems", gemNm, ver),
					ArtifactPath: relPath,
					ArtifactKind: "oci_gemfile_lock",
					QoD:          94,
				})
			}
		}
	}
	return out
}

func parseCargoLockBytesGo(raw []byte, relPath string) []CatalogedDependencyGo {
	if len(raw) == 0 {
		return nil
	}
	blocks := strings.Split(string(raw), "[[package]]")
	if len(blocks) <= 1 {
		return nil
	}
	var out []CatalogedDependencyGo
	for _, blk := range blocks[1:] {
		var name, ver, src string
		for _, rawLn := range strings.Split(blk, "\n") {
			ln := strings.TrimSpace(rawLn)
			if ln == "" || strings.HasPrefix(ln, "#") {
				continue
			}
			if strings.HasPrefix(ln, "[") {
				break
			}
			kv := strings.SplitN(ln, "=", 2)
			if len(kv) != 2 {
				continue
			}
			k := strings.TrimSpace(kv[0])
			v := strings.Trim(strings.TrimSpace(kv[1]), `"'`)
			switch k {
			case "name":
				if name == "" {
					name = v
				}
			case "version":
				if ver == "" {
					ver = v
				}
			case "source":
				if src == "" {
					src = v
				}
			}
		}
		cleanV := normalizeArtifactVerGo(ver)
		if name != "" && cleanV != "" && src != "" {
			out = append(out, CatalogedDependencyGo{
				Ecosystem:    "crates.io",
				Package:      name,
				Version:      cleanV,
				Purl:         buildArtifactPurlGo("crates.io", name, cleanV),
				ArtifactPath: relPath,
				ArtifactKind: "oci_cargo_lock",
				QoD:          94,
			})
		}
	}
	return out
}

type npmLockV1DepNodeGo struct {
	Version      string                        `json:"version"`
	Dev          bool                          `json:"dev"`
	Dependencies map[string]npmLockV1DepNodeGo `json:"dependencies"`
}

func collectNpmLockV1DepsGo(
	deps map[string]npmLockV1DepNodeGo,
	relPath string,
	depth int,
	out *[]CatalogedDependencyGo,
) {
	if depth > 16 || len(deps) == 0 || len(*out) >= 10000 {
		return
	}
	for rawName, node := range deps {
		if node.Dev {
			continue
		}
		pkg := decodeScaNpmPkgNameGo(rawName)
		vRaw := strings.TrimSpace(node.Version)
		if strings.HasPrefix(vRaw, "npm:") {
			rest := vRaw[4:]
			atIdx := strings.LastIndexByte(rest, '@')
			if atIdx > 0 {
				pkg = decodeScaNpmPkgNameGo(rest[:atIdx])
				vRaw = rest[atIdx+1:]
			}
		}
		ver := normalizeArtifactVerGo(vRaw)
		if pkg != "" && ver != "" {
			*out = append(*out, CatalogedDependencyGo{
				Ecosystem:    "npm",
				Package:      pkg,
				Version:      ver,
				Purl:         buildArtifactPurlGo("npm", pkg, ver),
				ArtifactPath: relPath,
				ArtifactKind: "oci_npm_lockfile",
				QoD:          94,
			})
		}
		if len(node.Dependencies) > 0 {
			collectNpmLockV1DepsGo(node.Dependencies, relPath, depth+1, out)
		}
	}
}

func parseNpmPackageLockBytesGo(raw []byte, relPath string) []CatalogedDependencyGo {
	if len(raw) == 0 {
		return nil
	}
	var doc struct {
		Packages map[string]struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Dev     bool   `json:"dev"`
			Link    bool   `json:"link"`
		} `json:"packages"`
		Dependencies map[string]npmLockV1DepNodeGo `json:"dependencies"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return nil
	}
	var out []CatalogedDependencyGo
	if len(doc.Packages) > 0 {
		for pKey, meta := range doc.Packages {
			if pKey == "" || meta.Dev || meta.Link {
				continue
			}
			pkg := strings.TrimSpace(meta.Name)
			if pkg == "" {
				normK := strings.ReplaceAll(pKey, "\\", "/")
				if nmIdx := strings.LastIndex(normK, "node_modules/"); nmIdx >= 0 {
					pkg = strings.TrimSpace(normK[nmIdx+len("node_modules/"):])
				} else {
					pkg = strings.TrimSpace(normK)
				}
			}
			pkg = decodeScaNpmPkgNameGo(pkg)
			ver := normalizeArtifactVerGo(meta.Version)
			if pkg != "" && ver != "" {
				out = append(out, CatalogedDependencyGo{
					Ecosystem:    "npm",
					Package:      pkg,
					Version:      ver,
					Purl:         buildArtifactPurlGo("npm", pkg, ver),
					ArtifactPath: relPath,
					ArtifactKind: "oci_npm_lockfile",
					QoD:          94,
				})
			}
		}
		return out
	}
	if len(doc.Dependencies) > 0 {
		collectNpmLockV1DepsGo(doc.Dependencies, relPath, 0, &out)
	}
	return out
}

func parseOciManifestOrLockfileBytesGo(raw []byte, relPath string, lowPath string) []CatalogedDependencyGo {
	if isOciDotnetDepsJsonPathGo(lowPath) {
		return parseDotnetDepsJsonBytesGo(raw, relPath)
	}
	switch path.Base(lowPath) {
	case "packages.lock.json":
		return parseNugetPackagesLockBytesGo(raw, relPath)
	case "composer.lock":
		return parseComposerLockBytesGo(raw, relPath)
	case "gemfile.lock":
		return parseGemfileLockBytesGo(raw, relPath)
	case "cargo.lock":
		return parseCargoLockBytesGo(raw, relPath)
	case "package-lock.json":
		return parseNpmPackageLockBytesGo(raw, relPath)
	}
	return nil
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

func isRootContainerUserGo(u string) bool {
	s := strings.ToLower(strings.TrimSpace(u))
	if s == "" || s == "0" || s == "root" || strings.HasPrefix(s, "0:") || strings.HasPrefix(s, "root:") {
		return true
	}
	return false
}

func InspectOciArchiveFromBytesGo(archiveRaw []byte, labelPath string) OciArchiveInspectReportGo {
	if len(archiveRaw) == 0 {
		return OciArchiveInspectReportGo{
			ABI:         1000,
			OK:          false,
			ArchivePath: labelPath,
			Error:       "empty_archive",
			RunsAsRoot:  false,
		}
	}
	if rep, handled := inspectStreamedCompressedOciArchiveGo(bytes.NewReader(archiveRaw), int64(len(archiveRaw)), labelPath); handled {
		return rep
	}
	return OciArchiveInspectReportGo{
		ABI:         1000,
		OK:          false,
		ArchivePath: labelPath,
		Error:       "no_oci_layers_found",
		RunsAsRoot:  false,
	}
}

func finalizeOciVfsInventoryGo(vfs map[string][]byte, rep *OciArchiveInspectReportGo) {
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
		if d.Ecosystem == "" || d.Package == "" || d.Version == "" || len(rep.Dependencies) >= 10000 {
			return
		}
		if d.Purl == "" {
			d.Purl = buildArtifactPurlGo(d.Ecosystem, d.Package, d.Version)
		}
		dedupK := strings.ToLower(d.Ecosystem) + "\x00" + strings.ToLower(d.Package) + "\x00" + d.Version
		if !depSeen[dedupK] && !depSeen[d.Purl] {
			depSeen[dedupK] = true
			depSeen[d.Purl] = true
			rep.Dependencies = append(rep.Dependencies, d)
		}
	}

	coveredNodeDirs := make(map[string]bool)
	coveredComposerDirs := make(map[string]bool)
	var fallbackKeys []string

	for _, k := range keys {
		low := strings.ToLower(k)
		if isOciFallbackLockfilePathGo(low) {
			fallbackKeys = append(fallbackKeys, k)
			continue
		}
		raw := vfs[k]
		if deps, okM := decodeCompactOciDepsManifestGo(raw, k); okM {
			for _, dep := range deps {
				addDep(dep)
			}
			continue
		}
		if k == "var/lib/dpkg/status" {
			addPkgLines(parseDpkgStatusBytesGo(raw, false, 20000))
			continue
		}
		if strings.HasPrefix(k, "var/lib/dpkg/status.d/") {
			bLow := strings.ToLower(path.Base(k))
			if strings.HasPrefix(bLow, ".") || strings.HasSuffix(bLow, ".md5sums") ||
				strings.HasSuffix(bLow, ".list") || strings.HasSuffix(bLow, ".conffiles") ||
				strings.HasSuffix(bLow, ".triggers") || strings.HasSuffix(bLow, ".shlibs") ||
				strings.HasSuffix(bLow, ".symbols") {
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
		base := path.Base(low)
		dirBase := path.Base(path.Dir(low))
		if isOciDotnetDepsJsonPathGo(low) {
			for _, dep := range parseDotnetDepsJsonBytesGo(raw, k) {
				addDep(dep)
			}
		} else if (base == "metadata" && strings.HasSuffix(dirBase, ".dist-info")) ||
			(base == "pkg-info" && strings.HasSuffix(dirBase, ".egg-info")) {
			if dep := parsePythonMetadataBytesGo(raw, k); dep != nil {
				addDep(*dep)
			}
		} else if base == "installed.json" && dirBase == "composer" {
			cDeps := parseComposerInstalledBytesGo(raw, k)
			if len(cDeps) > 0 {
				// k is <app>/vendor/composer/installed.json -> cover <app>
				coveredComposerDirs[path.Dir(path.Dir(path.Dir(low)))] = true
			}
			for _, dep := range cDeps {
				addDep(dep)
			}
		} else if base == "package.json" && strings.Contains(low, "node_modules/") {
			if dep := parseNodePkgJsonBytesGo(raw, k); dep != nil {
				if nmIdx := strings.Index(low, "/node_modules/"); nmIdx > 0 {
					coveredNodeDirs[low[:nmIdx]] = true
				} else if strings.HasPrefix(low, "node_modules/") {
					coveredNodeDirs["."] = true
				}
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

	for _, fk := range fallbackKeys {
		low := strings.ToLower(fk)
		base := path.Base(low)
		dirLow := path.Dir(low)
		if base == "package-lock.json" && coveredNodeDirs[dirLow] {
			continue
		}
		if base == "composer.lock" && coveredComposerDirs[dirLow] {
			continue
		}
		raw := vfs[fk]
		if deps, okM := decodeCompactOciDepsManifestGo(raw, fk); okM {
			for _, dep := range deps {
				addDep(dep)
			}
			continue
		}
		for _, dep := range parseOciManifestOrLockfileBytesGo(raw, fk, low) {
			addDep(dep)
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

func inspectSeekableTarOciArchiveGo(f *os.File, fileSize int64, labelPath string) (OciArchiveInspectReportGo, bool) {
	var magic [4]byte
	if n, err := f.ReadAt(magic[:], 0); err != nil || n < 4 {
		return OciArchiveInspectReportGo{}, false
	}
	if (magic[0] == 0x1f && magic[1] == 0x8b) ||
		(magic[0] == 0x28 && magic[1] == 0xb5 && magic[2] == 0x2f && magic[3] == 0xfd) {
		return OciArchiveInspectReportGo{}, false
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return OciArchiveInspectReportGo{}, false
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
			return OciArchiveInspectReportGo{}, false
		}
		hdrCnt++
		if hdrCnt > 8192 {
			return OciArchiveInspectReportGo{ABI: 1000, OK: false, ArchivePath: labelPath, Error: "outer_tar_entries_exceeded"}, true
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
		return OciArchiveInspectReportGo{}, false
	}
	if len(layerPaths) > 32 {
		layerPaths = layerPaths[:32]
	}
	rep := OciArchiveInspectReportGo{ABI: 1000, ArchivePath: labelPath}
	vfs := make(map[string][]byte)
	const maxLayerEntry = 8 * 1024 * 1024
	for _, lp := range layerPaths {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return OciArchiveInspectReportGo{}, false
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
					rep.Error = "corrupt_oci_layer"
					return rep, true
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
	rep.OK = (len(layerPaths) > 0 && rep.LayerCount > 0) || (len(layerPaths) == 0 && configPath != "")
	if !rep.OK && rep.Error == "" {
		rep.Error = "no_oci_layers_found"
	}
	return rep, true
}

func InspectOciArchiveGo(req OciArchiveInspectReqGo) OciArchiveInspectReportGo {
	cleanPath := strings.TrimSpace(req.ArchivePath)
	if strings.HasPrefix(strings.ToLower(cleanPath), "oci://") {
		cleanPath = strings.TrimSpace(cleanPath[6:])
	}
	if cleanPath == "" {
		return OciArchiveInspectReportGo{ABI: 1000, OK: false, Error: "missing_archive_path", RunsAsRoot: false}
	}
	fi, err := os.Lstat(cleanPath)
	if err != nil || !fi.Mode().IsRegular() {
		return OciArchiveInspectReportGo{ABI: 1000, OK: false, ArchivePath: cleanPath, Error: "archive_not_regular_file", RunsAsRoot: false}
	}
	maxB := req.MaxBytes
	if maxB <= 0 || maxB > 2048*1024*1024 {
		maxB = 1024 * 1024 * 1024
	}
	if fi.Size() > maxB {
		return OciArchiveInspectReportGo{ABI: 1000, OK: false, ArchivePath: cleanPath, Error: "archive_exceeds_max_bytes", RunsAsRoot: false}
	}
	f, oErr := os.Open(cleanPath)
	if oErr != nil {
		return OciArchiveInspectReportGo{ABI: 1000, OK: false, ArchivePath: cleanPath, Error: "archive_open_failed", RunsAsRoot: false}
	}
	defer f.Close()
	if fSt, sErr := f.Stat(); sErr != nil || !os.SameFile(fi, fSt) || !fSt.Mode().IsRegular() {
		return OciArchiveInspectReportGo{ABI: 1000, OK: false, ArchivePath: cleanPath, Error: "archive_identity_changed", RunsAsRoot: false}
	}
	if fi.Size() == 0 {
		return OciArchiveInspectReportGo{ABI: 1000, OK: false, ArchivePath: cleanPath, Error: "empty_archive", RunsAsRoot: false}
	}
	if fi.Size() > 2*1024*1024 {
		if streamedRep, handled := inspectSeekableTarOciArchiveGo(f, fi.Size(), cleanPath); handled {
			return streamedRep
		}
	}
	if streamedCompRep, handled := inspectStreamedCompressedOciArchiveGo(f, fi.Size(), cleanPath); handled {
		return streamedCompRep
	}
	return OciArchiveInspectReportGo{ABI: 1000, OK: false, ArchivePath: cleanPath, Error: "no_oci_layers_found", RunsAsRoot: false}
}

func InspectOciArchiveFromJsonBytesGo(raw []byte) (OciArchiveInspectReportGo, error) {
	var req OciArchiveInspectReqGo
	if err := json.Unmarshal(raw, &req); err != nil {
		return OciArchiveInspectReportGo{ABI: 1000, OK: false, Error: "invalid_json"}, err
	}
	return InspectOciArchiveGo(req), nil
}

func InspectOciArchiveFromFileGo(jsonPath string) (OciArchiveInspectReportGo, error) {
	raw, err := readJsonFileOrStdinGo(jsonPath)
	if err != nil {
		return OciArchiveInspectReportGo{ABI: 1000, OK: false, Error: "read_failed"}, err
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
