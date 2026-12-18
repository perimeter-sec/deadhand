// SPECTRE v12.0.0 Pure-Go Binary BuildInfo, Archive & Deployed Package SCA Cataloger (ABI=1000)
// SPDX-License-Identifier: MIT
package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"compress/zlib"
	"debug/buildinfo"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

type ArtifactScaCatalogReqGo struct {
	RootPaths           []string `json:"root_paths"`
	IncludeNodeModules  bool     `json:"include_node_modules"`
	IncludeSitePackages bool     `json:"include_site_packages"`
	MaxFiles            int      `json:"max_files"`
}

type CatalogedDependencyGo struct {
	Ecosystem       string   `json:"ecosystem"`
	Package         string   `json:"package"`
	Version         string   `json:"version"`
	Purl            string   `json:"purl"`
	ArtifactPath    string   `json:"artifact_path"`
	ArtifactKind    string   `json:"artifact_kind"`
	QoD             int      `json:"qod"`
	ExportedSymbols []string `json:"exported_symbols,omitempty"`
}

type ArtifactScaCatalogReportGo struct {
	ABI            int                     `json:"abi"`
	InspectedFiles int                     `json:"inspected_files"`
	Dependencies   []CatalogedDependencyGo `json:"dependencies"`
}

type rustAuditablePkgGo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Kind    string `json:"kind"`
	Root    bool   `json:"root"`
}

type rustAuditableDocGo struct {
	Packages []rustAuditablePkgGo `json:"packages"`
}

type npmPkgJsonGo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type composerPkgItemGo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type composerInstalledV2Go struct {
	Packages []composerPkgItemGo `json:"packages"`
}

var (
	gemspecNameReGo = regexp.MustCompile(`(?m)^\s*[A-Za-z_][A-Za-z0-9_]*\.name\s*=\s*["']([^"'\s]+)["']`)
	gemspecVerReGo  = regexp.MustCompile(`(?m)^\s*[A-Za-z_][A-Za-z0-9_]*\.version\s*=\s*["']([0-9][A-Za-z0-9._\-+]*)["']`)
	skipTextExtsGo  = map[string]bool{
		".py": true, ".pyc": true, ".pyo": true, ".js": true, ".jsx": true, ".ts": true,
		".tsx": true, ".mjs": true, ".cjs": true, ".map": true, ".vue": true, ".css": true,
		".scss": true, ".less": true, ".html": true, ".htm": true, ".md": true, ".txt": true,
		".rst": true, ".yaml": true, ".yml": true, ".toml": true, ".xml": true, ".lock": true,
		".mod": true, ".sum": true, ".rs": true, ".go": true, ".java": true, ".kt": true,
		".class": true, ".php": true, ".rb": true, ".cs": true, ".c": true, ".cpp": true,
		".cc": true, ".h": true, ".hpp": true, ".sh": true, ".bat": true, ".ps1": true,
		".sql": true, ".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".svg": true,
		".ico": true, ".webp": true, ".woff": true, ".woff2": true, ".ttf": true, ".eot": true,
		".pdf": true, ".gz": true, ".bz2": true, ".xz": true, ".zst": true, ".tar": true,
		".db": true, ".sqlite": true, ".sqlite3": true, ".log": true, ".csv": true, ".tsv": true,
	}
	alwaysSkipDirsGo = map[string]bool{
		".git": true, ".hg": true, ".svn": true, "__pycache__": true, ".terraform": true,
		".mypy_cache": true, ".pytest_cache": true, ".ruff_cache": true, ".tox": true,
		".next": true, ".nuxt": true, ".gradle": true, ".idea": true, ".vscode": true,
		"proc": true, "sys": true, "dev": true, "run": true,
	}
	nodeLockfilesGo = []string{
		"package-lock.json", "npm-shrinkwrap.json", "yarn.lock",
		"pnpm-lock.yaml", "bun.lock", "bun.lockb",
	}
)

func buildArtifactPurlGo(eco string, pkg string, ver string) string {
	ecoMap := map[string]string{
		"npm": "npm", "PyPI": "pypi", "Packagist": "composer",
		"Go": "golang", "Maven": "maven", "RubyGems": "gem",
		"crates.io": "cargo", "NuGet": "nuget", "Pub": "pub", "Hex": "hex",
	}
	pType, ok := ecoMap[eco]
	if !ok {
		pType = strings.ToLower(strings.TrimSpace(eco))
	}
	cleanP := strings.TrimSpace(pkg)
	if pType == "maven" && strings.Contains(cleanP, ":") {
		cleanP = strings.Replace(cleanP, ":", "/", 1)
	} else if pType == "npm" && strings.HasPrefix(cleanP, "@") {
		cleanP = "%40" + cleanP[1:]
	}
	return "pkg:" + pType + "/" + cleanP + "@" + strings.TrimSpace(ver)
}

func normalizeArtifactVerGo(raw string) string {
	v := strings.TrimSpace(raw)
	if len(v) >= 2 && (v[0] == 'v' || v[0] == 'V') && v[1] >= '0' && v[1] <= '9' {
		v = v[1:]
	}
	v = strings.TrimSuffix(v, "+incompatible")
	if v == "" || v == "(devel)" || strings.HasPrefix(v, "${") || strings.ContainsAny(v, " \t\r\n") {
		return ""
	}
	if v[0] < '0' || v[0] > '9' {
		return ""
	}
	return v
}

func isBinaryMagicHeaderGo(hdr []byte) string {
	if len(hdr) < 4 {
		return ""
	}
	if hdr[0] == 0x7f && hdr[1] == 'E' && hdr[2] == 'L' && hdr[3] == 'F' {
		return "elf"
	}
	if hdr[0] == 'M' && hdr[1] == 'Z' {
		return "pe"
	}
	if (hdr[0] == 0xfe && hdr[1] == 0xed && hdr[2] == 0xfa && (hdr[3] == 0xce || hdr[3] == 0xcf)) ||
		((hdr[0] == 0xce || hdr[0] == 0xcf) && hdr[1] == 0xfa && hdr[2] == 0xed && hdr[3] == 0xfe) {
		return "macho"
	}
	return ""
}

func catalogGoBuildInfoReaderAtGo(r io.ReaderAt, artifactPath string) []CatalogedDependencyGo {
	info, err := buildinfo.Read(r)
	if err != nil || info == nil {
		return nil
	}
	var out []CatalogedDependencyGo
	goVer := strings.TrimPrefix(strings.TrimSpace(info.GoVersion), "go")
	if idx := strings.IndexAny(goVer, " \t"); idx > 0 {
		goVer = goVer[:idx]
	}
	if cleanStd := normalizeArtifactVerGo(goVer); cleanStd != "" && !strings.Contains(strings.ToLower(goVer), "devel") {
		out = append(out, CatalogedDependencyGo{
			Ecosystem:    "Go",
			Package:      "stdlib",
			Version:      cleanStd,
			Purl:         buildArtifactPurlGo("Go", "stdlib", cleanStd),
			ArtifactPath: artifactPath,
			ArtifactKind: "go_binary",
			QoD:          95,
		})
	}
	for _, dep := range info.Deps {
		if dep == nil {
			continue
		}
		modPath := strings.TrimSpace(dep.Path)
		modVer := strings.TrimSpace(dep.Version)
		if dep.Replace != nil {
			repVer := strings.TrimSpace(dep.Replace.Version)
			if repVer == "" || repVer == "(devel)" {
				continue
			}
			if repPath := strings.TrimSpace(dep.Replace.Path); repPath != "" {
				modPath = repPath
			}
			modVer = repVer
		}
		if modPath == "" || modVer == "" || modVer == "(devel)" {
			continue
		}
		cleanV := normalizeArtifactVerGo(modVer)
		if cleanV == "" {
			continue
		}
		out = append(out, CatalogedDependencyGo{
			Ecosystem:    "Go",
			Package:      modPath,
			Version:      cleanV,
			Purl:         buildArtifactPurlGo("Go", modPath, cleanV),
			ArtifactPath: artifactPath,
			ArtifactKind: "go_binary",
			QoD:          95,
		})
	}
	return out
}

func catalogGoBuildInfoFileGo(filePath string) []CatalogedDependencyGo {
	f, err := os.Open(filePath)
	if err != nil {
		return nil
	}
	defer f.Close()
	return catalogGoBuildInfoReaderAtGo(f, filePath)
}

func parseRustAuditableZlibGo(compressed []byte, artifactPath string) []CatalogedDependencyGo {
	if len(compressed) == 0 || len(compressed) > 2*1024*1024 {
		return nil
	}
	zr, err := zlib.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil
	}
	defer zr.Close()
	const maxDecompressed = 4 * 1024 * 1024
	rawJson, rErr := io.ReadAll(io.LimitReader(zr, maxDecompressed+1))
	if rErr != nil || len(rawJson) == 0 || len(rawJson) > maxDecompressed {
		return nil
	}
	var doc rustAuditableDocGo
	if jErr := json.Unmarshal(rawJson, &doc); jErr != nil || len(doc.Packages) == 0 {
		return nil
	}
	var out []CatalogedDependencyGo
	for _, p := range doc.Packages {
		if strings.EqualFold(strings.TrimSpace(p.Kind), "build") {
			continue
		}
		name := strings.TrimSpace(p.Name)
		ver := normalizeArtifactVerGo(p.Version)
		if name == "" || ver == "" {
			continue
		}
		out = append(out, CatalogedDependencyGo{
			Ecosystem:    "crates.io",
			Package:      name,
			Version:      ver,
			Purl:         buildArtifactPurlGo("crates.io", name, ver),
			ArtifactPath: artifactPath,
			ArtifactKind: "rust_auditable",
			QoD:          95,
		})
	}
	return out
}

func extractRustDepV0FromReaderAtGo(r io.ReaderAt, binKind string) []byte {
	const maxSecBytes = 2 * 1024 * 1024
	switch binKind {
	case "elf":
		ef, err := elf.NewFile(r)
		if err != nil {
			return nil
		}
		defer ef.Close()
		sec := ef.Section(".dep-v0")
		if sec == nil || sec.Size == 0 || sec.Size > maxSecBytes {
			return nil
		}
		b, rErr := io.ReadAll(io.LimitReader(sec.Open(), maxSecBytes))
		if rErr != nil {
			return nil
		}
		return b
	case "pe":
		pf, err := pe.NewFile(r)
		if err != nil {
			return nil
		}
		defer pf.Close()
		for _, s := range pf.Sections {
			if s == nil {
				continue
			}
			sn := strings.TrimRight(s.Name, "\x00")
			if sn == ".dep-v0" && s.Size > 0 && s.Size <= maxSecBytes {
				b, rErr := io.ReadAll(io.LimitReader(s.Open(), maxSecBytes))
				if rErr == nil {
					return b
				}
			}
		}
	case "macho":
		mf, err := macho.NewFile(r)
		if err != nil {
			return nil
		}
		defer mf.Close()
		for _, s := range mf.Sections {
			if s == nil {
				continue
			}
			if (s.Name == ".dep-v0" || s.Name == "__dep-v0") && s.Size > 0 && s.Size <= maxSecBytes {
				b, rErr := io.ReadAll(io.LimitReader(s.Open(), maxSecBytes))
				if rErr == nil {
					return b
				}
			}
		}
	}
	return nil
}

func catalogBinaryFileGo(filePath string) []CatalogedDependencyGo {
	f, err := os.Open(filePath)
	if err != nil {
		return nil
	}
	defer f.Close()
	var hdr [4]byte
	if _, rErr := io.ReadFull(f, hdr[:]); rErr != nil {
		return nil
	}
	binKind := isBinaryMagicHeaderGo(hdr[:])
	if binKind == "" {
		return nil
	}
	var out []CatalogedDependencyGo
	out = append(out, catalogGoBuildInfoFileGo(filePath)...)
	if depSec := extractRustDepV0FromReaderAtGo(f, binKind); len(depSec) > 0 {
		out = append(out, parseRustAuditableZlibGo(depSec, filePath)...)
	}
	return out
}

func parseMavenPomPropertiesBytesGo(data []byte, artifactPath string) *CatalogedDependencyGo {
	var groupID, artifactID, version string
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 32*1024), 512*1024)
	for sc.Scan() {
		ln := strings.TrimSpace(sc.Text())
		if ln == "" || strings.HasPrefix(ln, "#") || strings.HasPrefix(ln, "!") {
			continue
		}
		sepIdx := strings.IndexAny(ln, "=:")
		if sepIdx <= 0 {
			continue
		}
		k := strings.TrimSpace(ln[:sepIdx])
		v := strings.TrimSpace(ln[sepIdx+1:])
		switch k {
		case "groupId":
			groupID = v
		case "artifactId":
			artifactID = v
		case "version":
			version = v
		}
	}
	cleanV := normalizeArtifactVerGo(version)
	if groupID == "" || artifactID == "" || cleanV == "" {
		return nil
	}
	if strings.HasPrefix(groupID, "${") || strings.HasPrefix(artifactID, "${") {
		return nil
	}
	pkg := groupID + ":" + artifactID
	return &CatalogedDependencyGo{
		Ecosystem:    "Maven",
		Package:      pkg,
		Version:      cleanV,
		Purl:         buildArtifactPurlGo("Maven", pkg, cleanV),
		ArtifactPath: artifactPath,
		ArtifactKind: "jar_pom",
		QoD:          95,
	}
}

func inspectZipEntriesMavenGo(files []*zip.File, artifactPath string, allowNested bool) []CatalogedDependencyGo {
	var out []CatalogedDependencyGo
	var classSymbols []string
	var mfTitle, mfSymName, mfVer string
	limit := len(files)
	if limit > 65536 {
		limit = 65536
	}
	pomOpens := 0
	nestedBytesBudget := 32 * 1024 * 1024
	nestedCount := 0
	for i := 0; i < limit; i++ {
		zf := files[i]
		if zf == nil || zf.FileInfo().IsDir() {
			continue
		}
		norm := strings.TrimLeft(strings.ReplaceAll(zf.Name, "\\", "/"), "/")
		if strings.HasSuffix(norm, ".class") && !strings.Contains(norm, "$") && len(classSymbols) < 64 {
			clsPath := strings.TrimPrefix(norm, "BOOT-INF/classes/")
			clsPath = strings.TrimPrefix(clsPath, "WEB-INF/classes/")
			clsPath = strings.TrimSuffix(clsPath, ".class")
			if clsPath != "" && !strings.HasPrefix(clsPath, "META-INF/") {
				fqcn := strings.ReplaceAll(clsPath, "/", ".")
				classSymbols = append(classSymbols, fqcn)
			}
			continue
		}
		if norm == "META-INF/MANIFEST.MF" && zf.UncompressedSize64 <= 65536 {
			if rc, err := zf.Open(); err == nil {
				b, rErr := io.ReadAll(io.LimitReader(rc, 65536))
				_ = rc.Close()
				if rErr == nil {
					for _, ln := range strings.Split(string(b), "\n") {
						lt := strings.TrimSpace(ln)
						if kv := strings.SplitN(lt, ":", 2); len(kv) == 2 {
							k := strings.ToLower(strings.TrimSpace(kv[0]))
							v := strings.TrimSpace(kv[1])
							switch k {
							case "bundle-symbolicname":
								if semi := strings.IndexByte(v, ';'); semi > 0 {
									v = strings.TrimSpace(v[:semi])
								}
								mfSymName = v
							case "implementation-title":
								mfTitle = v
							case "bundle-version", "implementation-version":
								if mfVer == "" {
									mfVer = v
								}
							}
						}
					}
				}
			}
			continue
		}
		if strings.HasPrefix(norm, "META-INF/maven/") && strings.HasSuffix(norm, "/pom.properties") && strings.Count(norm, "/") >= 4 {
			if pomOpens >= 512 {
				continue
			}
			pomOpens++
			rc, err := zf.Open()
			if err != nil {
				continue
			}
			b, rErr := io.ReadAll(io.LimitReader(rc, 65536))
			_ = rc.Close()
			if rErr == nil && len(b) > 0 {
				if dep := parseMavenPomPropertiesBytesGo(b, artifactPath); dep != nil {
					out = append(out, *dep)
				}
			}
			continue
		}
		if allowNested && nestedCount < 64 && nestedBytesBudget > 0 &&
			(strings.HasPrefix(norm, "BOOT-INF/lib/") || strings.HasPrefix(norm, "WEB-INF/lib/")) &&
			strings.HasSuffix(strings.ToLower(norm), ".jar") &&
			zf.UncompressedSize64 <= 8*1024*1024 &&
			int64(zf.UncompressedSize64) <= int64(nestedBytesBudget) {
			maxRead := 8 * 1024 * 1024
			if nestedBytesBudget < maxRead {
				maxRead = nestedBytesBudget
			}
			rc, err := zf.Open()
			if err != nil {
				continue
			}
			innerBuf, rErr := io.ReadAll(io.LimitReader(rc, int64(maxRead)+1))
			_ = rc.Close()
			charged := len(innerBuf)
			if errors.Is(rErr, zip.ErrFormat) && charged < maxRead {
				charged = maxRead
			}
			nestedBytesBudget -= charged
			if nestedBytesBudget < 0 {
				nestedBytesBudget = 0
			}
			nestedCount++
			if rErr != nil || len(innerBuf) == 0 || len(innerBuf) > maxRead || len(innerBuf) > 8*1024*1024 {
				continue
			}
			if innerZr, zErr := zip.NewReader(bytes.NewReader(innerBuf), int64(len(innerBuf))); zErr == nil {
				out = append(out, inspectZipEntriesMavenGo(innerZr.File, artifactPath, false)...)
			}
		}
	}
	if len(out) == 0 && mfVer != "" {
		cleanV := normalizeArtifactVerGo(mfVer)
		pkgCand := mfSymName
		if pkgCand == "" && strings.Contains(mfTitle, ".") {
			pkgCand = mfTitle
		}
		if cleanV != "" && pkgCand != "" {
			if !strings.Contains(pkgCand, ":") && strings.Contains(pkgCand, ".") {
				lastDot := strings.LastIndexByte(pkgCand, '.')
				pkgCand = pkgCand[:lastDot] + ":" + pkgCand[lastDot+1:]
			}
			out = append(out, CatalogedDependencyGo{
				Ecosystem:    "Maven",
				Package:      pkgCand,
				Version:      cleanV,
				Purl:         buildArtifactPurlGo("Maven", pkgCand, cleanV),
				ArtifactPath: artifactPath,
				ArtifactKind: "jar_manifest",
				QoD:          90,
			})
		}
	}
	if len(classSymbols) > 0 {
		for idx := range out {
			if len(out[idx].ExportedSymbols) == 0 {
				out[idx].ExportedSymbols = classSymbols
			}
		}
	}
	return out
}

func catalogPythonWheelArchiveGo(filePath string) []CatalogedDependencyGo {
	zr, err := zip.OpenReader(filePath)
	if err != nil {
		return nil
	}
	defer zr.Close()
	var name, ver string
	var symbols []string
	seenSym := make(map[string]bool)
	addSym := func(s string) {
		t := strings.TrimSpace(s)
		if t != "" && !seenSym[t] && len(symbols) < 64 {
			seenSym[t] = true
			symbols = append(symbols, t)
		}
	}
	limit := len(zr.File)
	if limit > 16384 {
		limit = 16384
	}
	for i := 0; i < limit; i++ {
		zf := zr.File[i]
		if zf == nil || zf.FileInfo().IsDir() {
			continue
		}
		norm := strings.TrimLeft(strings.ReplaceAll(zf.Name, "\\", "/"), "/")
		if strings.HasSuffix(norm, ".dist-info/METADATA") && zf.UncompressedSize64 <= 131072 {
			if rc, errO := zf.Open(); errO == nil {
				b, rErr := io.ReadAll(io.LimitReader(rc, 131072))
				_ = rc.Close()
				if rErr == nil {
					for _, ln := range strings.Split(string(b), "\n") {
						if strings.TrimSpace(ln) == "" {
							break
						}
						if len(ln) > 5 && strings.EqualFold(ln[:5], "Name:") {
							name = strings.ToLower(strings.TrimSpace(ln[5:]))
						} else if len(ln) > 8 && strings.EqualFold(ln[:8], "Version:") {
							ver = normalizeArtifactVerGo(ln[8:])
						}
					}
				}
			}
			continue
		}
		if strings.HasSuffix(norm, ".py") && !strings.Contains(norm, ".dist-info/") && len(symbols) < 64 {
			modName := strings.TrimSuffix(norm, ".py")
			modName = strings.TrimSuffix(modName, "/__init__")
			modDot := strings.ReplaceAll(modName, "/", ".")
			if modDot != "" {
				addSym(modDot)
			}
			if zf.UncompressedSize64 <= 131072 && len(symbols) < 48 {
				if rc, errO := zf.Open(); errO == nil {
					b, rErr := io.ReadAll(io.LimitReader(rc, 65536))
					_ = rc.Close()
					if rErr == nil {
						for _, rawLn := range strings.Split(string(b), "\n") {
							trimmed := strings.TrimLeft(rawLn, " \t")
							if len(trimmed) == len(rawLn) {
								if strings.HasPrefix(trimmed, "def ") || strings.HasPrefix(trimmed, "class ") {
									toks := strings.FieldsFunc(trimmed[4:], func(r rune) bool {
										return r == '(' || r == ':' || r == ' '
									})
									if len(toks) > 0 && !strings.HasPrefix(toks[0], "_") {
										if modDot != "" {
											addSym(modDot + "." + toks[0])
										} else {
											addSym(toks[0])
										}
									}
								}
							}
						}
					}
				}
			}
		}
	}
	if name == "" || ver == "" {
		return nil
	}
	return []CatalogedDependencyGo{{
		Ecosystem:       "PyPI",
		Package:         name,
		Version:         ver,
		Purl:            buildArtifactPurlGo("PyPI", name, ver),
		ArtifactPath:    filePath,
		ArtifactKind:    "python_wheel",
		QoD:             96,
		ExportedSymbols: symbols,
	}}
}

func catalogDotnetDepsJsonGo(filePath string) []CatalogedDependencyGo {
	raw := readSmallTextGo(filePath, 4*1024*1024)
	if raw == "" {
		return nil
	}
	var doc struct {
		Libraries map[string]struct {
			Type string `json:"type"`
		} `json:"libraries"`
	}
	if json.Unmarshal([]byte(raw), &doc) != nil || len(doc.Libraries) == 0 {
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
				ArtifactPath: filePath,
				ArtifactKind: "dotnet_deps_json",
				QoD:          96,
			})
		}
	}
	return out
}

func catalogJavaArchiveGo(filePath string) []CatalogedDependencyGo {
	zr, err := zip.OpenReader(filePath)
	if err != nil {
		return nil
	}
	defer zr.Close()
	return inspectZipEntriesMavenGo(zr.File, filePath, true)
}

func parsePythonDistMetadataGo(filePath string) *CatalogedDependencyGo {
	raw := readSmallTextGo(filePath, 131072)
	if raw == "" {
		return nil
	}
	var name, ver string
	sc := bufio.NewScanner(strings.NewReader(raw))
	sc.Buffer(make([]byte, 32*1024), 512*1024)
	for sc.Scan() {
		ln := sc.Text()
		if strings.TrimSpace(ln) == "" {
			break
		}
		if len(ln) > 5 && strings.EqualFold(ln[:5], "Name:") {
			name = strings.TrimSpace(ln[5:])
		} else if len(ln) > 8 && strings.EqualFold(ln[:8], "Version:") {
			ver = strings.TrimSpace(ln[8:])
		}
	}
	cleanName := strings.ToLower(strings.TrimSpace(name))
	cleanVer := normalizeArtifactVerGo(ver)
	if cleanName == "" || cleanVer == "" {
		return nil
	}
	return &CatalogedDependencyGo{
		Ecosystem:    "PyPI",
		Package:      cleanName,
		Version:      cleanVer,
		Purl:         buildArtifactPurlGo("PyPI", cleanName, cleanVer),
		ArtifactPath: filePath,
		ArtifactKind: "dist_info",
		QoD:          95,
	}
}

func hasCoveringNodeLockfileGo(absRoot string, startDir string) bool {
	cleanRoot := filepath.Clean(absRoot)
	cur := filepath.Clean(startDir)
	for depth := 0; depth < 32; depth++ {
		if !isContainedInRootGo(cleanRoot, cur) {
			break
		}
		for _, lf := range nodeLockfilesGo {
			cand := filepath.Join(cur, lf)
			if fi, err := os.Lstat(cand); err == nil && fi.Mode().IsRegular() {
				return true
			}
		}
		if cur == cleanRoot {
			break
		}
		next := filepath.Dir(cur)
		if next == cur {
			break
		}
		cur = next
	}
	return false
}

func parseNodeModulePkgJsonGo(pkgJsonPath string) *CatalogedDependencyGo {
	raw := readSmallTextGo(pkgJsonPath, 262144)
	if raw == "" {
		return nil
	}
	var doc npmPkgJsonGo
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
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
		ArtifactPath: pkgJsonPath,
		ArtifactKind: "node_module",
		QoD:          95,
	}
}

func catalogNodeModulesDirGo(
	absRoot string,
	nmDir string,
	maxFiles int,
	inspected *int,
	addDep func(CatalogedDependencyGo),
) {
	parentDir := filepath.Dir(nmDir)
	if hasCoveringNodeLockfileGo(absRoot, parentDir) {
		return
	}
	entries, err := os.ReadDir(nmDir)
	if err != nil {
		return
	}
	skipSub := map[string]bool{
		".bin": true, "test": true, "tests": true, "__tests__": true, "fixtures": true, "mocks": true,
	}
	for _, ent := range entries {
		if *inspected >= maxFiles {
			return
		}
		en := ent.Name()
		if en == "" || skipSub[strings.ToLower(en)] {
			continue
		}
		if strings.HasPrefix(en, ".") {
			continue
		}
		subPath := filepath.Join(nmDir, en)
		if !isContainedInRootGo(absRoot, subPath) {
			continue
		}
		fi, lErr := os.Lstat(subPath)
		if lErr != nil || (fi.Mode()&os.ModeSymlink) != 0 || !fi.IsDir() {
			continue
		}
		if strings.HasPrefix(en, "@") {
			scEntries, sErr := os.ReadDir(subPath)
			if sErr != nil {
				continue
			}
			for _, scEnt := range scEntries {
				if *inspected >= maxFiles {
					return
				}
				sn := scEnt.Name()
				if sn == "" || strings.HasPrefix(sn, ".") || skipSub[strings.ToLower(sn)] {
					continue
				}
				scPkgDir := filepath.Join(subPath, sn)
				if !isContainedInRootGo(absRoot, scPkgDir) {
					continue
				}
				sfi, slErr := os.Lstat(scPkgDir)
				if slErr != nil || (sfi.Mode()&os.ModeSymlink) != 0 || !sfi.IsDir() {
					continue
				}
				pj := filepath.Join(scPkgDir, "package.json")
				if isContainedInRootGo(absRoot, pj) {
					if pfi, pErr := os.Lstat(pj); pErr == nil && pfi.Mode().IsRegular() && pfi.Size() <= 262144 {
						*inspected++
						if dep := parseNodeModulePkgJsonGo(pj); dep != nil {
							addDep(*dep)
						}
					}
				}
			}
			continue
		}
		pj := filepath.Join(subPath, "package.json")
		if isContainedInRootGo(absRoot, pj) {
			if pfi, pErr := os.Lstat(pj); pErr == nil && pfi.Mode().IsRegular() && pfi.Size() <= 262144 {
				*inspected++
				if dep := parseNodeModulePkgJsonGo(pj); dep != nil {
					addDep(*dep)
				}
			}
		}
	}
}

func parseComposerInstalledGo(absRoot string, filePath string) []CatalogedDependencyGo {
	vendorDir := filepath.Dir(filepath.Dir(filePath))
	appParent := filepath.Dir(vendorDir)
	lockCand := filepath.Join(appParent, "composer.lock")
	if isContainedInRootGo(absRoot, lockCand) {
		if fi, err := os.Lstat(lockCand); err == nil && fi.Mode().IsRegular() {
			return nil
		}
	}
	raw := readSmallTextGo(filePath, 4*1024*1024)
	trimmed := strings.TrimSpace(raw)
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
			ArtifactPath: filePath,
			ArtifactKind: "composer_installed",
			QoD:          95,
		})
	}
	return out
}

func parseRubyGemspecBytesGo(raw []byte, artifactPath string) *CatalogedDependencyGo {
	if len(raw) == 0 {
		return nil
	}
	s := string(raw)
	nm := gemspecNameReGo.FindStringSubmatch(s)
	vm := gemspecVerReGo.FindStringSubmatch(s)
	if len(nm) < 2 || len(vm) < 2 {
		return nil
	}
	name := strings.TrimSpace(nm[1])
	ver := normalizeArtifactVerGo(vm[1])
	if name == "" || ver == "" {
		return nil
	}
	return &CatalogedDependencyGo{
		Ecosystem:    "RubyGems",
		Package:      name,
		Version:      ver,
		Purl:         buildArtifactPurlGo("RubyGems", name, ver),
		ArtifactPath: artifactPath,
		ArtifactKind: "gemspec",
		QoD:          95,
	}
}

func parseRubyGemspecGo(filePath string) *CatalogedDependencyGo {
	raw := readSmallTextGo(filePath, 262144)
	if raw == "" {
		return nil
	}
	return parseRubyGemspecBytesGo([]byte(raw), filePath)
}

func CatalogArtifactsScaGo(req ArtifactScaCatalogReqGo) ArtifactScaCatalogReportGo {
	maxFiles := req.MaxFiles
	if maxFiles <= 0 {
		maxFiles = 4000
	} else if maxFiles > 25000 {
		maxFiles = 25000
	}
	rep := ArtifactScaCatalogReportGo{
		ABI:          1000,
		Dependencies: make([]CatalogedDependencyGo, 0),
	}
	seenDedup := make(map[string]struct{}, 256)
	addDep := func(d CatalogedDependencyGo) {
		if d.Ecosystem == "" || d.Package == "" || d.Version == "" {
			return
		}
		key := d.Ecosystem + "\x00" + strings.ToLower(d.Package) + "\x00" + d.Version
		if _, exists := seenDedup[key]; exists {
			return
		}
		seenDedup[key] = struct{}{}
		if d.Purl == "" {
			d.Purl = buildArtifactPurlGo(d.Ecosystem, d.Package, d.Version)
		}
		if d.QoD <= 0 {
			d.QoD = 95
		}
		rep.Dependencies = append(rep.Dependencies, d)
	}

	inspectSingleFile := func(absRoot string, fullPath string, fi os.FileInfo, inSitePkgs bool) {
		if rep.InspectedFiles >= maxFiles || fi.Size() <= 0 || fi.Size() > 256*1024*1024 {
			return
		}
		fname := fi.Name()
		fnameLow := strings.ToLower(fname)
		parentBase := strings.ToLower(filepath.Base(filepath.Dir(fullPath)))
		grandBase := strings.ToLower(filepath.Base(filepath.Dir(filepath.Dir(fullPath))))

		if (req.IncludeSitePackages || inSitePkgs) &&
			((fname == "METADATA" && strings.HasSuffix(parentBase, ".dist-info")) ||
				(fname == "PKG-INFO" && strings.HasSuffix(parentBase, ".egg-info")) ||
				strings.HasSuffix(fnameLow, ".egg-info")) {
			if fi.Size() <= 131072 {
				rep.InspectedFiles++
				if dep := parsePythonDistMetadataGo(fullPath); dep != nil {
					addDep(*dep)
				}
			}
			return
		}

		if fnameLow == "installed.json" && parentBase == "composer" && grandBase == "vendor" {
			if fi.Size() <= 4*1024*1024 {
				rep.InspectedFiles++
				for _, d := range parseComposerInstalledGo(absRoot, fullPath) {
					addDep(d)
				}
			}
			return
		}

		if strings.HasSuffix(fnameLow, ".gemspec") && parentBase == "specifications" {
			if fi.Size() <= 262144 {
				rep.InspectedFiles++
				if dep := parseRubyGemspecGo(fullPath); dep != nil {
					addDep(*dep)
				}
			}
			return
		}

		extLow := strings.ToLower(filepath.Ext(fnameLow))
		if extLow == ".jar" || extLow == ".war" || extLow == ".ear" {
			rep.InspectedFiles++
			for _, d := range catalogJavaArchiveGo(fullPath) {
				addDep(d)
			}
			return
		}
		if extLow == ".whl" {
			rep.InspectedFiles++
			for _, d := range catalogPythonWheelArchiveGo(fullPath) {
				addDep(d)
			}
			return
		}
		if strings.HasSuffix(fnameLow, ".deps.json") && fi.Size() <= 4*1024*1024 {
			rep.InspectedFiles++
			for _, d := range catalogDotnetDepsJsonGo(fullPath) {
				addDep(d)
			}
			return
		}

		if skipTextExtsGo[extLow] || extLow == ".json" || extLow == ".properties" || extLow == ".cfg" || extLow == ".ini" || extLow == ".conf" {
			return
		}
		if fi.Size() < 64 {
			return
		}
		rep.InspectedFiles++
		for _, d := range catalogBinaryFileGo(fullPath) {
			addDep(d)
		}
	}

	maxVisited := maxFiles * 20
	visitedEntries := 0

	var walkDir func(absRoot string, curDir string, depth int, inSitePkgs bool)
	walkDir = func(absRoot string, curDir string, depth int, inSitePkgs bool) {
		if rep.InspectedFiles >= maxFiles || visitedEntries >= maxVisited || depth > 24 {
			return
		}
		entries, err := os.ReadDir(curDir)
		if err != nil {
			return
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, ent := range entries {
			if rep.InspectedFiles >= maxFiles || visitedEntries >= maxVisited {
				return
			}
			visitedEntries++
			name := ent.Name()
			nameLow := strings.ToLower(name)
			if name == "" || alwaysSkipDirsGo[nameLow] {
				continue
			}
			if !req.IncludeSitePackages && (nameLow == ".venv" || nameLow == "venv" || nameLow == ".virtualenv") {
				continue
			}
			fullP := filepath.Join(curDir, name)
			if !isContainedInRootGo(absRoot, fullP) {
				continue
			}
			fi, lErr := os.Lstat(fullP)
			if lErr != nil || (fi.Mode()&os.ModeSymlink) != 0 {
				continue
			}
			if fi.IsDir() {
				if nameLow == "node_modules" {
					if req.IncludeNodeModules {
						catalogNodeModulesDirGo(absRoot, fullP, maxFiles, &rep.InspectedFiles, addDep)
					}
					continue
				}
				nextSite := inSitePkgs || nameLow == "site-packages" || nameLow == "dist-packages"
				walkDir(absRoot, fullP, depth+1, nextSite)
				continue
			}
			if fi.Mode().IsRegular() {
				inspectSingleFile(absRoot, fullP, fi, inSitePkgs)
			}
		}
	}

	for _, rawRoot := range req.RootPaths {
		if rep.InspectedFiles >= maxFiles {
			break
		}
		trimmed := strings.TrimSpace(rawRoot)
		if trimmed == "" {
			continue
		}
		absP, errAbs := filepath.Abs(trimmed)
		if errAbs != nil {
			continue
		}
		realRoot, errReal := filepath.EvalSymlinks(absP)
		if errReal != nil || realRoot == "" {
			continue
		}
		fi, errSt := os.Lstat(realRoot)
		if errSt != nil || (fi.Mode()&os.ModeSymlink) != 0 {
			continue
		}
		if fi.Mode().IsRegular() {
			inspectSingleFile(realRoot, realRoot, fi, req.IncludeSitePackages)
			continue
		}
		if fi.IsDir() {
			baseLow := strings.ToLower(filepath.Base(realRoot))
			if baseLow == "node_modules" && req.IncludeNodeModules {
				catalogNodeModulesDirGo(realRoot, realRoot, maxFiles, &rep.InspectedFiles, addDep)
			} else {
				walkDir(realRoot, realRoot, 0, req.IncludeSitePackages || baseLow == "site-packages" || baseLow == "dist-packages")
			}
		}
	}
	return rep
}

func RunArtifactScaCatalogFromFileGo(path string) (ArtifactScaCatalogReportGo, error) {
	raw, err := readJsonFileOrStdinGo(path)
	if err != nil {
		return ArtifactScaCatalogReportGo{ABI: 1000, Dependencies: []CatalogedDependencyGo{}}, err
	}
	var req ArtifactScaCatalogReqGo
	if err := json.Unmarshal(raw, &req); err != nil {
		return ArtifactScaCatalogReportGo{ABI: 1000, Dependencies: []CatalogedDependencyGo{}}, err
	}
	return CatalogArtifactsScaGo(req), nil
}
