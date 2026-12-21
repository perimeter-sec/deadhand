// DEADHAND Standalone Pure-Go Linux CIS, File-Permission, Docker-Socket & dpkg/apk LSC Collector
// SPDX-License-Identifier: MIT
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

type LocalLscSnapshot struct {
	ABI              int      `json:"abi"`
	KernelVersion    string   `json:"kernel_version"`
	LivepatchActive  bool     `json:"livepatch_active"`
	OsRelease        string   `json:"os_release"`
	SshdConfig       string   `json:"sshd_config"`
	PackagesText     string   `json:"packages_text"`
	PackageCount     int      `json:"package_count"`
	ShadowWorldRead  bool     `json:"shadow_world_read"`
	PasswdWorldWrite bool     `json:"passwd_world_write"`
	DockerSockOpen       bool                        `json:"docker_sock_open"`
	RiskySuidBins        []string                    `json:"risky_suid_bins,omitempty"`
	InstalledApps        []InstalledSoftwareItemGo   `json:"installed_apps,omitempty"`
	ResolvedSoftwareCPEs []DetectedCpeProductGo      `json:"resolved_software_cpes,omitempty"`
	SoftwareCpeFindings  []CpeServiceVulnerabilityGo `json:"software_cpe_findings,omitempty"`
}

func extractPlistKeyStringLscGo(xmlText string, keyName string) string {
	needle := "<key>" + keyName + "</key>"
	idx := strings.Index(xmlText, needle)
	if idx < 0 {
		return ""
	}
	rest := strings.TrimSpace(xmlText[idx+len(needle):])
	if !strings.HasPrefix(rest, "<string>") {
		return ""
	}
	valStart := rest[len("<string>"):]
	sClose := strings.Index(valStart, "</string>")
	if sClose < 0 {
		return ""
	}
	return strings.TrimSpace(valStart[:sClose])
}

func openRegularLscFileGo(path string) (*os.File, bool) {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return nil, false
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	fst, sErr := f.Stat()
	if sErr != nil || !os.SameFile(fi, fst) || !fst.Mode().IsRegular() {
		_ = f.Close()
		return nil, false
	}
	return f, true
}

func readSmallTextGo(path string, maxBytes int64) string {
	f, ok := openRegularLscFileGo(path)
	if !ok {
		return ""
	}
	defer f.Close()
	data, rErr := io.ReadAll(io.LimitReader(f, maxBytes))
	if rErr != nil || len(data) == 0 {
		return ""
	}
	return string(data)
}

func formatDpkgLineWithSourceGo(pkgName, pkgVer, rawSource string) string {
	pClean := strings.TrimSpace(pkgName)
	vClean := strings.TrimSpace(pkgVer)
	sRaw := strings.TrimSpace(rawSource)
	if sRaw == "" {
		return pClean + " " + vClean
	}
	srcName := sRaw
	srcVer := vClean
	if lp := strings.IndexByte(sRaw, '('); lp > 0 {
		srcName = strings.TrimSpace(sRaw[:lp])
		if rp := strings.IndexByte(sRaw[lp+1:], ')'); rp > 0 {
			candV := strings.TrimSpace(sRaw[lp+1 : lp+1+rp])
			if candV != "" && !strings.ContainsAny(candV, " \t\r\n") {
				srcVer = candV
			}
		}
	} else if sp := strings.Fields(sRaw); len(sp) > 0 {
		srcName = sp[0]
	}
	srcBase := strings.ToLower(strings.SplitN(srcName, ":", 2)[0])
	pkgBase := strings.ToLower(strings.SplitN(pClean, ":", 2)[0])
	if srcBase != "" && !strings.ContainsAny(srcBase, " \t\r\n") && (srcBase != pkgBase || srcVer != vClean) {
		return pClean + " " + vClean + " " + srcBase + " " + srcVer
	}
	return pClean + " " + vClean
}

func parseDpkgStatusFileGo(statusPath string, maxPkgs int) []string {
	f, ok := openRegularLscFileGo(statusPath)
	if !ok {
		return nil
	}
	defer f.Close()
	var out []string
	var pkgName, pkgVer, pkgSt, pkgSrc string
	sc := bufio.NewScanner(io.LimitReader(f, 64*1024*1024))
	sc.Buffer(make([]byte, 64*1024), 512*1024)
	flush := func() {
		if pkgName != "" && pkgVer != "" && strings.Contains(pkgSt, "install ok installed") && len(out) < maxPkgs {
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

func isAcceptedDpkgDirStatusGo(st string) bool {
	s := strings.ToLower(strings.TrimSpace(st))
	if s == "" {
		return true
	}
	if strings.Contains(s, "not-installed") || strings.HasPrefix(s, "deinstall") || strings.HasPrefix(s, "purge") {
		return false
	}
	return strings.Contains(s, "installed")
}

func parseDpkgStatusDirFileGo(statusPath string, maxPkgs int) []string {
	f, ok := openRegularLscFileGo(statusPath)
	if !ok {
		return nil
	}
	defer f.Close()
	var out []string
	var pkgName, pkgVer, pkgSt, pkgSrc string
	sc := bufio.NewScanner(io.LimitReader(f, 64*1024*1024))
	sc.Buffer(make([]byte, 64*1024), 512*1024)
	flush := func() {
		if pkgName != "" && pkgVer != "" && isAcceptedDpkgDirStatusGo(pkgSt) && len(out) < maxPkgs {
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

func parseDpkgStatusDirGo(absRoot string, statusDir string, maxPkgs int) []string {
	entries, err := os.ReadDir(statusDir)
	if err != nil {
		return nil
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	var out []string
	limit := len(entries)
	if limit > 5000 {
		limit = 5000
	}
	for i := 0; i < limit && len(out) < maxPkgs; i++ {
		nm := entries[i].Name()
		nmLow := strings.ToLower(nm)
		if nm == "" || strings.HasPrefix(nm, ".") || strings.HasSuffix(nmLow, ".md5sums") ||
			strings.HasSuffix(nmLow, ".list") || strings.HasSuffix(nmLow, ".conffiles") ||
			strings.HasSuffix(nmLow, ".triggers") || strings.HasSuffix(nmLow, ".shlibs") ||
			strings.HasSuffix(nmLow, ".symbols") {
			continue
		}
		fullP := filepath.Join(statusDir, nm)
		if !isContainedInRootGo(absRoot, fullP) {
			continue
		}
		fi, sErr := os.Lstat(fullP)
		if sErr != nil || (fi.Mode()&os.ModeSymlink) != 0 || !fi.Mode().IsRegular() || fi.Size() <= 0 || fi.Size() > 524288 {
			continue
		}
		out = append(out, parseDpkgStatusDirFileGo(fullP, maxPkgs-len(out))...)
	}
	return out
}

func parseApkInstalledFileGo(apkPath string, maxPkgs int) []string {
	f, ok := openRegularLscFileGo(apkPath)
	if !ok {
		return nil
	}
	defer f.Close()
	var out []string
	var pName, pVer, pOrig string
	sc := bufio.NewScanner(io.LimitReader(f, 64*1024*1024))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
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

func isContainedInRootGo(absRoot string, candPath string) bool {
	if absRoot == "/" {
		return true
	}
	realRoot, errRoot := filepath.EvalSymlinks(absRoot)
	if errRoot != nil || realRoot == "" {
		return false
	}
	if _, errSt := os.Lstat(candPath); errSt != nil {
		return false
	}
	realP, rErr := filepath.EvalSymlinks(candPath)
	if rErr != nil || realP == "" {
		return false
	}
	cleanRoot := strings.TrimRight(realRoot, string(filepath.Separator)) + string(filepath.Separator)
	return realP == realRoot || strings.HasPrefix(realP, cleanRoot)
}

func readContainedTextGo(absRoot string, path string, maxBytes int64) string {
	if !isContainedInRootGo(absRoot, path) {
		return ""
	}
	return readSmallTextGo(path, maxBytes)
}

func collectRpmHostFallbackGo(maxPkgs int) []string {
	for _, bin := range []string{"/usr/bin/rpm", "/bin/rpm"} {
		if st, err := os.Stat(bin); err == nil && !st.IsDir() {
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			out, cErr := exec.CommandContext(ctx, bin, "-qa", "--qf", "%{NAME} %{VERSION}-%{RELEASE}\n").Output()
			cancel()
			if cErr == nil && len(out) > 0 {
				var res []string
				for _, ln := range strings.Split(string(out), "\n") {
					if t := strings.TrimSpace(ln); t != "" && len(res) < maxPkgs {
						res = append(res, t)
					}
				}
				return res
			}
		}
	}
	return nil
}

func isValidRpmPkgTokenGo(s string) bool {
	if len(s) < 1 || len(s) > 128 || s == "gpg-pubkey" {
		return false
	}
	c0 := s[0]
	if !((c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z') || (c0 >= '0' && c0 <= '9') || c0 == '_') {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '+' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func isValidRpmVerTokenGo(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	c0 := s[0]
	if !((c0 >= '0' && c0 <= '9') || (c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z')) {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '+' || c == '-' || c == '~' || c == '^'
		if !ok {
			return false
		}
	}
	return true
}

func readCStringBoundedGo(store []byte, off uint32, maxLen int) string {
	if int(off) >= len(store) {
		return ""
	}
	rem := store[off:]
	if len(rem) > maxLen+1 {
		rem = rem[:maxLen+1]
	}
	nul := bytes.IndexByte(rem, 0)
	if nul <= 0 || nul > maxLen {
		return ""
	}
	return string(rem[:nul])
}

type rpmParsedRecGo struct {
	name   string
	evr    string
	srcRaw string
}

func parseRpmSourceRpmHeaderGo(srcRpm string, epochVal uint32, hasEpoch bool, binVerRel string) string {
	s := strings.TrimSpace(srcRpm)
	low := strings.ToLower(s)
	switch {
	case strings.HasSuffix(low, ".src.rpm"):
		s = s[:len(s)-len(".src.rpm")]
	case strings.HasSuffix(low, ".nosrc.rpm"):
		s = s[:len(s)-len(".nosrc.rpm")]
	default:
		return ""
	}
	dRel := strings.LastIndexByte(s, '-')
	if dRel <= 1 {
		return ""
	}
	srcRel := s[dRel+1:]
	rem := s[:dRel]
	dVer := strings.LastIndexByte(rem, '-')
	if dVer <= 0 {
		return ""
	}
	srcVer := rem[dVer+1:]
	srcName := rem[:dVer]
	if !isValidRpmPkgTokenGo(srcName) || !isValidRpmVerTokenGo(srcVer) || !isValidRpmVerTokenGo(srcRel) {
		return ""
	}
	srcEvr := srcVer + "-" + srcRel
	if hasEpoch && epochVal > 0 && epochVal < 100 && srcEvr == binVerRel {
		srcEvr = strconv.FormatUint(uint64(epochVal), 10) + ":" + srcEvr
	}
	return srcName + " (" + srcEvr + ")"
}

func rpmSegCmpGo(a, b string) int {
	ia, ib := 0, 0
	na, nb := len(a), len(b)
	isAlnum := func(c byte) bool {
		return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
	}
	isDigit := func(c byte) bool { return c >= '0' && c <= '9' }
	for ia < na || ib < nb {
		for ia < na && !isAlnum(a[ia]) && a[ia] != '~' && a[ia] != '^' {
			ia++
		}
		for ib < nb && !isAlnum(b[ib]) && b[ib] != '~' && b[ib] != '^' {
			ib++
		}
		if (ia < na && a[ia] == '~') || (ib < nb && b[ib] == '~') {
			if ia >= na || a[ia] != '~' {
				return 1
			}
			if ib >= nb || b[ib] != '~' {
				return -1
			}
			ia++
			ib++
			continue
		}
		if (ia < na && a[ia] == '^') || (ib < nb && b[ib] == '^') {
			if ia >= na {
				return -1
			}
			if ib >= nb {
				return 1
			}
			if a[ia] != '^' {
				return 1
			}
			if b[ib] != '^' {
				return -1
			}
			ia++
			ib++
			continue
		}
		if ia >= na || ib >= nb {
			break
		}
		sa, sb := ia, ib
		numSeg := isDigit(a[ia])
		if numSeg {
			if !isDigit(b[ib]) {
				return 1
			}
			for ia < na && isDigit(a[ia]) {
				ia++
			}
			for ib < nb && isDigit(b[ib]) {
				ib++
			}
			da := strings.TrimLeft(a[sa:ia], "0")
			db := strings.TrimLeft(b[sb:ib], "0")
			if len(da) != len(db) {
				if len(da) > len(db) {
					return 1
				}
				return -1
			}
			if da != db {
				if da > db {
					return 1
				}
				return -1
			}
		} else {
			if isDigit(b[ib]) {
				return -1
			}
			for ia < na && isAlnum(a[ia]) && !isDigit(a[ia]) {
				ia++
			}
			for ib < nb && isAlnum(b[ib]) && !isDigit(b[ib]) {
				ib++
			}
			aa, ab := a[sa:ia], b[sb:ib]
			if aa != ab {
				if aa > ab {
					return 1
				}
				return -1
			}
		}
	}
	if ia == na && ib == nb {
		return 0
	}
	if ia == na {
		return -1
	}
	return 1
}

func splitRpmEvrGo(evr string) (uint64, string, string) {
	var epoch uint64
	rest := evr
	if col := strings.IndexByte(rest, ':'); col > 0 {
		if ep, err := strconv.ParseUint(rest[:col], 10, 64); err == nil {
			epoch = ep
			rest = rest[col+1:]
		}
	}
	if dash := strings.LastIndexByte(rest, '-'); dash >= 0 {
		return epoch, rest[:dash], rest[dash+1:]
	}
	return epoch, rest, ""
}

func rpmEvrGreaterGo(evrA, evrB string) bool {
	epA, vA, rA := splitRpmEvrGo(evrA)
	epB, vB, rB := splitRpmEvrGo(evrB)
	if epA != epB {
		return epA > epB
	}
	if vc := rpmSegCmpGo(vA, vB); vc != 0 {
		return vc > 0
	}
	return rpmSegCmpGo(rA, rB) > 0
}
func scanRpmHeadersToMapGo(buf []byte, best map[string]rpmParsedRecGo, order *[]string) {
	n := len(buf)
	for i := 0; i+24 <= n; i++ {
		if buf[i] != 0 || buf[i+1] != 0 || buf[i+2] > 2 || buf[i+4] != 0 || buf[i+5] > 16 {
			continue
		}
		il := binary.BigEndian.Uint32(buf[i : i+4])
		dl := binary.BigEndian.Uint32(buf[i+4 : i+8])
		if il < 3 || il > 512 || dl < 16 || dl > 1048576 {
			continue
		}
		totalLen := 8 + int(il)*16 + int(dl)
		if i+totalLen > n {
			continue
		}
		idxBase := i + 8
		dataBase := idxBase + int(il)*16
		var nameOff, verOff, relOff, archOff, srcRpmOff, epochVal uint32
		var hasName, hasVer, hasRel, hasArch, hasSrcRpm, hasEpoch bool
		validIdx := true
		for j := 0; j < int(il); j++ {
			entOff := idxBase + j*16
			tag := binary.BigEndian.Uint32(buf[entOff : entOff+4])
			dtype := binary.BigEndian.Uint32(buf[entOff+4 : entOff+8])
			doff := binary.BigEndian.Uint32(buf[entOff+8 : entOff+12])
			cnt := binary.BigEndian.Uint32(buf[entOff+12 : entOff+16])
			if dtype < 1 || dtype > 9 || doff >= dl || cnt < 1 || cnt > 65536 {
				validIdx = false
				break
			}
			switch tag {
			case 1000:
				if dtype == 6 && cnt == 1 {
					nameOff, hasName = doff, true
				}
			case 1001:
				if dtype == 6 && cnt == 1 {
					verOff, hasVer = doff, true
				}
			case 1002:
				if dtype == 6 && cnt == 1 {
					relOff, hasRel = doff, true
				}
			case 1003:
				if dtype == 4 && cnt == 1 && doff+4 <= dl {
					epochVal = binary.BigEndian.Uint32(buf[dataBase+int(doff) : dataBase+int(doff)+4])
					hasEpoch = true
				}
			case 1022:
				if dtype == 6 && cnt == 1 {
					archOff, hasArch = doff, true
				}
			case 1044:
				if dtype == 6 && cnt == 1 {
					srcRpmOff, hasSrcRpm = doff, true
				}
			}
		}
		if !validIdx || !hasName || !hasVer || !hasRel {
			continue
		}
		store := buf[dataBase : dataBase+int(dl)]
		pName := readCStringBoundedGo(store, nameOff, 128)
		pVer := readCStringBoundedGo(store, verOff, 64)
		pRel := readCStringBoundedGo(store, relOff, 64)
		pArch := ""
		if hasArch {
			pArch = readCStringBoundedGo(store, archOff, 32)
		}
		if !isValidRpmPkgTokenGo(pName) || !isValidRpmVerTokenGo(pVer) || !isValidRpmVerTokenGo(pRel) {
			continue
		}
		binVerRel := pVer + "-" + pRel
		fullVer := binVerRel
		if hasEpoch && epochVal > 0 && epochVal < 100 {
			fullVer = strconv.FormatUint(uint64(epochVal), 10) + ":" + fullVer
		}
		srcSpec := ""
		if hasSrcRpm {
			srcSpec = parseRpmSourceRpmHeaderGo(
				readCStringBoundedGo(store, srcRpmOff, 192), epochVal, hasEpoch, binVerRel,
			)
		}
		naKey := pName + "\x00" + pArch
		if prev, exists := best[naKey]; !exists {
			best[naKey] = rpmParsedRecGo{name: pName, evr: fullVer, srcRaw: srcSpec}
			*order = append(*order, naKey)
		} else if rpmEvrGreaterGo(fullVer, prev.evr) {
			best[naKey] = rpmParsedRecGo{name: pName, evr: fullVer, srcRaw: srcSpec}
		}
		i += totalLen - 1
	}
}

func readSqliteVarintGo(b []byte, off int) (uint64, int) {
	if off < 0 || off >= len(b) {
		return 0, 0
	}
	var v uint64
	for i := 0; i < 8 && off+i < len(b); i++ {
		c := b[off+i]
		v = (v << 7) | uint64(c&0x7f)
		if (c & 0x80) == 0 {
			return v, i + 1
		}
	}
	if off+8 < len(b) {
		v = (v << 8) | uint64(b[off+8])
		return v, 9
	}
	return 0, 0
}

func sqliteSerialTypeLenGo(st uint64) int {
	if st > 16*1024*1024 {
		return -1
	}
	switch st {
	case 0, 8, 9:
		return 0
	case 1:
		return 1
	case 2:
		return 2
	case 3:
		return 3
	case 4:
		return 4
	case 5:
		return 6
	case 6, 7:
		return 8
	default:
		if st >= 12 && st%2 == 0 {
			return int((st - 12) / 2)
		}
		if st >= 13 && st%2 == 1 {
			return int((st - 13) / 2)
		}
		return -1
	}
}

func extractSchemaTableRootPageGo(rec []byte) uint32 {
	hdrLen, n0 := readSqliteVarintGo(rec, 0)
	if n0 <= 0 || hdrLen > uint64(len(rec)) || int(hdrLen) <= n0 {
		return 0
	}
	pos := n0
	var sts [5]uint64
	for c := 0; c < 5; c++ {
		if pos >= int(hdrLen) {
			return 0
		}
		st, nb := readSqliteVarintGo(rec, pos)
		if nb <= 0 {
			return 0
		}
		sts[c] = st
		pos += nb
	}
	dPos := int(hdrLen)
	l0 := sqliteSerialTypeLenGo(sts[0])
	if l0 <= 0 || l0 > len(rec)-dPos || !strings.EqualFold(string(rec[dPos:dPos+l0]), "table") {
		return 0
	}
	dPos += l0
	for c := 1; c <= 2; c++ {
		lc := sqliteSerialTypeLenGo(sts[c])
		if lc < 0 || lc > len(rec)-dPos {
			return 0
		}
		dPos += lc
	}
	l3 := sqliteSerialTypeLenGo(sts[3])
	if sts[3] == 8 {
		return 0
	}
	if sts[3] == 9 {
		return 1
	}
	if l3 <= 0 || l3 > 8 || l3 > len(rec)-dPos {
		return 0
	}
	var root uint64
	for b := 0; b < l3; b++ {
		root = (root << 8) | uint64(rec[dPos+b])
	}
	if root == 0 || root > 0x7fffffff {
		return 0
	}
	return uint32(root)
}
func scanRpmHeadersInBufGo(buf []byte, maxPkgs int, seen map[string]struct{}, out *[]string) {
	best := make(map[string]rpmParsedRecGo, 32)
	var order []string
	scanRpmHeadersToMapGo(buf, best, &order)
	for _, rec := range finalizeRpmBestGo(best, order, maxPkgs) {
		if len(*out) >= maxPkgs {
			break
		}
		if _, dup := seen[rec]; !dup {
			seen[rec] = struct{}{}
			*out = append(*out, rec)
		}
	}
}

func finalizeRpmBestGo(best map[string]rpmParsedRecGo, order []string, maxPkgs int) []string {
	out := make([]string, 0, len(order))
	seenOut := make(map[string]struct{}, len(order))
	for _, k := range order {
		if len(out) >= maxPkgs {
			break
		}
		rec := best[k]
		line := formatDpkgLineWithSourceGo(rec.name, rec.evr, rec.srcRaw)
		if _, dup := seenOut[line]; !dup {
			seenOut[line] = struct{}{}
			out = append(out, line)
		}
	}
	return out
}

func parseSqliteRpmDbGo(f io.ReaderAt, fileSize int64, maxPkgs int) ([]string, bool) {
	if fileSize < 100 {
		return nil, false
	}
	var hdr100 [100]byte
	if _, err := f.ReadAt(hdr100[:], 0); err != nil {
		return nil, false
	}
	if !bytes.Equal(hdr100[:16], []byte("SQLite format 3\x00")) {
		return nil, false
	}
	pageSize := int(binary.BigEndian.Uint16(hdr100[16:18]))
	if pageSize == 1 {
		pageSize = 65536
	}
	if pageSize < 512 || pageSize > 65536 || (pageSize&(pageSize-1)) != 0 {
		return nil, true
	}
	usable := pageSize - int(hdr100[20])
	if usable < 480 {
		return nil, true
	}
	totalPages := uint32(fileSize / int64(pageSize))
	if totalPages == 0 {
		return nil, true
	}

	freePages := make(map[uint32]bool)
	trunkPg := binary.BigEndian.Uint32(hdr100[32:36])
	trunkBuf := make([]byte, pageSize)
	for steps := uint32(0); trunkPg >= 1 && trunkPg <= totalPages && steps < totalPages; steps++ {
		if freePages[trunkPg] {
			break
		}
		freePages[trunkPg] = true
		if _, rErr := f.ReadAt(trunkBuf, int64(trunkPg-1)*int64(pageSize)); rErr != nil {
			break
		}
		nextTrunk := binary.BigEndian.Uint32(trunkBuf[0:4])
		leafCnt := binary.BigEndian.Uint32(trunkBuf[4:8])
		maxLeaves := uint32((usable - 8) / 4)
		if leafCnt > maxLeaves {
			leafCnt = maxLeaves
		}
		for li := uint32(0); li < leafCnt; li++ {
			lp := binary.BigEndian.Uint32(trunkBuf[8+li*4 : 12+li*4])
			if lp >= 1 && lp <= totalPages {
				freePages[lp] = true
			}
		}
		trunkPg = nextTrunk
	}

	readPage := func(pgNo uint32) []byte {
		if pgNo < 1 || pgNo > totalPages || freePages[pgNo] {
			return nil
		}
		buf := make([]byte, pageSize)
		if _, rErr := f.ReadAt(buf, int64(pgNo-1)*int64(pageSize)); rErr != nil {
			return nil
		}
		return buf
	}

	usedOv := make(map[uint32]bool)
	var order []string
	var scannedBytes int64
	maxScanBytes := fileSize * 2
	if maxScanBytes < 16*1024*1024 {
		maxScanBytes = 16 * 1024 * 1024
	}
	stopWalk := func() bool {
		return (maxPkgs > 0 && len(order) >= maxPkgs*2) || scannedBytes >= maxScanBytes
	}

	extractCellPayload := func(page []byte, cellOff int, maxPay int, visited map[uint32]bool) []byte {
		pSize, n1 := readSqliteVarintGo(page, cellOff)
		if n1 <= 0 || pSize == 0 || pSize > uint64(maxPay) {
			return nil
		}
		_, n2 := readSqliteVarintGo(page, cellOff+n1)
		if n2 <= 0 {
			return nil
		}
		payOff := cellOff + n1 + n2
		if payOff >= usable {
			return nil
		}
		P := int(pSize)
		X := usable - 35
		if P <= X {
			if payOff+P > usable {
				return nil
			}
			return append([]byte(nil), page[payOff:payOff+P]...)
		}
		M := ((usable-12)*32/255) - 23
		K := M + ((P - M) % (usable - 4))
		if K > X {
			K = M
		}
		if K < 0 || payOff+K+4 > usable {
			return nil
		}
		out := make([]byte, 0, P)
		out = append(out, page[payOff:payOff+K]...)
		ovPg := binary.BigEndian.Uint32(page[payOff+K : payOff+K+4])
		ovBuf := make([]byte, pageSize)
		maxHops := (P / (usable - 4)) + 4
		for hops := 0; len(out) < P && ovPg >= 2 && ovPg <= totalPages && !freePages[ovPg] && hops < maxHops; hops++ {
			if usedOv[ovPg] || visited[ovPg] {
				return nil
			}
			usedOv[ovPg] = true
			if _, rErr := f.ReadAt(ovBuf, int64(ovPg-1)*int64(pageSize)); rErr != nil {
				return nil
			}
			nextOv := binary.BigEndian.Uint32(ovBuf[0:4])
			rem := P - len(out)
			chunk := usable - 4
			if rem < chunk {
				chunk = rem
			}
			out = append(out, ovBuf[4:4+chunk]...)
			ovPg = nextOv
		}
		if len(out) < P {
			return nil
		}
		return out
	}

	var walkTableBTree func(pgNo uint32, depth int, visited map[uint32]bool, onCell func([]byte))
	walkTableBTree = func(pgNo uint32, depth int, visited map[uint32]bool, onCell func([]byte)) {
		if stopWalk() || depth > 24 || pgNo < 1 || pgNo > totalPages || freePages[pgNo] || visited[pgNo] {
			return
		}
		visited[pgNo] = true
		page := readPage(pgNo)
		if page == nil {
			return
		}
		bOff := 0
		if pgNo == 1 {
			bOff = 100
		}
		if bOff+8 > usable {
			return
		}
		pType := page[bOff]
		cellCnt := int(binary.BigEndian.Uint16(page[bOff+3 : bOff+5]))
		if pType == 0x05 {
			if bOff+12+cellCnt*2 > usable {
				return
			}
			rightChild := binary.BigEndian.Uint32(page[bOff+8 : bOff+12])
			for ci := 0; ci < cellCnt; ci++ {
				if stopWalk() {
					return
				}
				cOff := int(binary.BigEndian.Uint16(page[bOff+12+ci*2 : bOff+14+ci*2]))
				if cOff >= bOff+12+cellCnt*2 && cOff+4 <= usable {
					leftChild := binary.BigEndian.Uint32(page[cOff : cOff+4])
					walkTableBTree(leftChild, depth+1, visited, onCell)
				}
			}
			if !stopWalk() {
				walkTableBTree(rightChild, depth+1, visited, onCell)
			}
		} else if pType == 0x0d {
			if bOff+8+cellCnt*2 > usable {
				return
			}
			seenOff := make(map[int]bool, cellCnt)
			for ci := 0; ci < cellCnt; ci++ {
				if stopWalk() {
					return
				}
				cOff := int(binary.BigEndian.Uint16(page[bOff+8+ci*2 : bOff+10+ci*2]))
				if cOff >= bOff+8+cellCnt*2 && cOff < usable && !seenOff[cOff] {
					seenOff[cOff] = true
					if pay := extractCellPayload(page, cOff, 1100*1024, visited); len(pay) > 0 {
						scannedBytes += int64(len(pay))
						onCell(pay)
					}
				}
			}
		}
	}

	var tableRoots []uint32
	seenRoots := make(map[uint32]bool)
	walkTableBTree(1, 0, make(map[uint32]bool), func(rec []byte) {
		if rp := extractSchemaTableRootPageGo(rec); rp >= 2 && rp <= totalPages && !seenRoots[rp] {
			seenRoots[rp] = true
			tableRoots = append(tableRoots, rp)
		}
	})

	best := make(map[string]rpmParsedRecGo, 256)
	visitedData := make(map[uint32]bool)
	for _, rootPg := range tableRoots {
		if stopWalk() {
			break
		}
		walkTableBTree(rootPg, 0, visitedData, func(rec []byte) {
			if len(rec) >= 24 {
				scanRpmHeadersToMapGo(rec, best, &order)
			}
		})
	}
	return finalizeRpmBestGo(best, order, maxPkgs), true
}

func parseOfflineRpmHeadersGo(rpmPath string, maxPkgs int) []string {
	fi, sErr := os.Lstat(rpmPath)
	if sErr != nil || (fi.Mode()&os.ModeSymlink) != 0 || !fi.Mode().IsRegular() || fi.Size() < 24 || fi.Size() > 128*1024*1024 {
		return nil
	}
	f, err := os.Open(rpmPath)
	if err != nil {
		return nil
	}
	defer f.Close()
	if sqOut, isSqlite := parseSqliteRpmDbGo(f, fi.Size(), maxPkgs); isSqlite {
		return sqOut
	}
	if _, errSk := f.Seek(0, io.SeekStart); errSk != nil {
		return nil
	}
	const chunkSize = 8 * 1024 * 1024
	const overlapSize = 1100 * 1024
	best := make(map[string]rpmParsedRecGo, 256)
	var order []string
	var carry []byte
	readBuf := make([]byte, chunkSize)
	for len(order) < maxPkgs*2 {
		n, rErr := f.Read(readBuf)
		if n > 0 {
			work := make([]byte, len(carry)+n)
			copy(work, carry)
			copy(work[len(carry):], readBuf[:n])
			scanRpmHeadersToMapGo(work, best, &order)
			if len(work) > overlapSize {
				carry = append(carry[:0], work[len(work)-overlapSize:]...)
			} else {
				carry = append(carry[:0], work...)
			}
		}
		if rErr != nil {
			break
		}
	}
	return finalizeRpmBestGo(best, order, maxPkgs)
}

func CollectLocalLscSnapshotGo(rootPrefix string) LocalLscSnapshot {
	if strings.TrimSpace(rootPrefix) == "" {
		rootPrefix = "/"
	}
	absRoot, errAbs := filepath.Abs(rootPrefix)
	if errAbs != nil {
		absRoot = rootPrefix
	}
	rp := func(rel string) string {
		return filepath.Join(absRoot, strings.TrimLeft(rel, "/"))
	}
	snap := LocalLscSnapshot{ABI: 1000}
	snap.KernelVersion = strings.TrimSpace(readContainedTextGo(absRoot, rp("/proc/version"), 512))
	kLow := strings.ToLower(snap.KernelVersion)
	if strings.Contains(kLow, "kpatch") || strings.Contains(kLow, "ksplice") || strings.Contains(kLow, "livepatch") {
		snap.LivepatchActive = true
	}
	if lpDir := rp("/sys/kernel/livepatch"); isContainedInRootGo(absRoot, lpDir) {
		if st, err := os.Lstat(lpDir); err == nil && st.IsDir() {
			if ents, eErr := os.ReadDir(lpDir); eErr == nil && len(ents) > 0 {
				snap.LivepatchActive = true
			}
		}
	}
	osRel := readContainedTextGo(absRoot, rp("/etc/os-release"), 4096)
	if osRel == "" {
		osRel = readContainedTextGo(absRoot, rp("/usr/lib/os-release"), 4096)
	}
	if osRel == "" {
		sysPlist := readContainedTextGo(absRoot, rp("/System/Library/CoreServices/SystemVersion.plist"), 32768)
		if sysPlist != "" {
			pVer := extractPlistKeyStringLscGo(sysPlist, "ProductUserVisibleVersion")
			if pVer == "" {
				pVer = extractPlistKeyStringLscGo(sysPlist, "ProductVersion")
			}
			bVer := extractPlistKeyStringLscGo(sysPlist, "ProductBuildVersion")
			exVer := extractPlistKeyStringLscGo(sysPlist, "ProductExtraVersion")
			osRel = "ID=macos\nVERSION_ID=\"" + pVer + "\"\nBUILD_ID=\"" + bVer + "\"\nEXTRA_VERSION=\"" + exVer + "\"\n"
			if snap.KernelVersion == "" && bVer != "" {
				snap.KernelVersion = bVer
			}
		}
	}
	snap.OsRelease = osRel

	var sshChunks []string
	if matches, err := filepath.Glob(rp("/etc/ssh/sshd_config.d/*.conf")); err == nil {
		sort.Strings(matches)
		for _, m := range matches {
			if txt := readContainedTextGo(absRoot, m, 16384); txt != "" {
				sshChunks = append(sshChunks, txt)
			}
		}
	}
	if mainSsh := readContainedTextGo(absRoot, rp("/etc/ssh/sshd_config"), 32768); mainSsh != "" {
		sshChunks = append(sshChunks, mainSsh)
	}
	snap.SshdConfig = strings.Join(sshChunks, "\n")

	var pkgs []string
	seenDp := make(map[string]struct{}, 256)
	addUniqPkgs := func(items []string) {
		for _, it := range items {
			if len(pkgs) >= 5000 {
				break
			}
			if _, ok := seenDp[it]; !ok {
				seenDp[it] = struct{}{}
				pkgs = append(pkgs, it)
			}
		}
	}
	if dpPath := rp("/var/lib/dpkg/status"); isContainedInRootGo(absRoot, dpPath) {
		addUniqPkgs(parseDpkgStatusFileGo(dpPath, 5000))
	}
	if dpDir := rp("/var/lib/dpkg/status.d"); len(pkgs) < 5000 && isContainedInRootGo(absRoot, dpDir) {
		if st, err := os.Lstat(dpDir); err == nil && (st.Mode()&os.ModeSymlink) == 0 && st.IsDir() {
			addUniqPkgs(parseDpkgStatusDirGo(absRoot, dpDir, 5000-len(pkgs)))
		}
	}
	if len(pkgs) == 0 {
		if akPath := rp("/lib/apk/db/installed"); isContainedInRootGo(absRoot, akPath) {
			addUniqPkgs(parseApkInstalledFileGo(akPath, 5000))
		}
	}
	if len(pkgs) == 0 {
		rpmCandidates := []string{
			"/usr/lib/sysimage/rpm/rpmdb.sqlite",
			"/var/lib/rpm/rpmdb.sqlite",
			"/usr/lib/sysimage/rpm/Packages",
			"/var/lib/rpm/Packages",
		}
		for _, relRpm := range rpmCandidates {
			if rPath := rp(relRpm); isContainedInRootGo(absRoot, rPath) {
				if rpmHits := parseOfflineRpmHeadersGo(rPath, 5000); len(rpmHits) > 0 {
					addUniqPkgs(rpmHits)
					break
				}
			}
		}
	}
	if len(pkgs) == 0 && absRoot == "/" {
		addUniqPkgs(collectRpmHostFallbackGo(5000))
	}
	snap.PackageCount = len(pkgs)
	snap.PackagesText = strings.Join(pkgs, "\n")

	seenApps := make(map[string]bool)
	for _, appRel := range []string{"/Applications", "/System/Applications"} {
		appDir := rp(appRel)
		if !isContainedInRootGo(absRoot, appDir) {
			continue
		}
		entries, err := os.ReadDir(appDir)
		if err != nil {
			continue
		}
		for _, ent := range entries {
			if !ent.IsDir() || !strings.HasSuffix(strings.ToLower(ent.Name()), ".app") {
				continue
			}
			infoP := filepath.Join(appDir, ent.Name(), "Contents", "Info.plist")
			infoXml := readContainedTextGo(absRoot, infoP, 131072)
			if infoXml == "" {
				continue
			}
			bID := extractPlistKeyStringLscGo(infoXml, "CFBundleIdentifier")
			aVer := extractPlistKeyStringLscGo(infoXml, "CFBundleShortVersionString")
			if aVer == "" {
				aVer = extractPlistKeyStringLscGo(infoXml, "CFBundleVersion")
			}
			aName := extractPlistKeyStringLscGo(infoXml, "CFBundleDisplayName")
			if aName == "" {
				aName = extractPlistKeyStringLscGo(infoXml, "CFBundleName")
			}
			if aName == "" {
				aName = strings.TrimSuffix(ent.Name(), ".app")
			}
			if aName != "" && aVer != "" {
				dk := strings.ToLower(aName + "|" + aVer + "|" + bID)
				if !seenApps[dk] {
					seenApps[dk] = true
					snap.InstalledApps = append(snap.InstalledApps, InstalledSoftwareItemGo{
						DisplayName:     aName,
						DisplayVersion:  aVer,
						BundleID:        bID,
						InstallLocation: filepath.Join(appRel, ent.Name()),
						Source:          "macos_app_bundle",
					})
				}
			}
		}
	}
	for _, rcptRel := range []string{"/Library/Apple/System/Library/Receipts", "/var/db/receipts"} {
		rcptDir := rp(rcptRel)
		if !isContainedInRootGo(absRoot, rcptDir) {
			continue
		}
		entries, err := os.ReadDir(rcptDir)
		if err != nil {
			continue
		}
		for _, ent := range entries {
			if ent.IsDir() || !strings.HasSuffix(strings.ToLower(ent.Name()), ".plist") {
				continue
			}
			pxml := readContainedTextGo(absRoot, filepath.Join(rcptDir, ent.Name()), 65536)
			if pxml == "" {
				continue
			}
			pid := extractPlistKeyStringLscGo(pxml, "PackageIdentifier")
			pver := extractPlistKeyStringLscGo(pxml, "PackageVersion")
			if pid != "" && pver != "" {
				dk := strings.ToLower(pid + "|" + pver)
				if !seenApps[dk] {
					seenApps[dk] = true
					snap.InstalledApps = append(snap.InstalledApps, InstalledSoftwareItemGo{
						DisplayName:    pid,
						DisplayVersion: pver,
						BundleID:       pid,
						Source:         "macos_pkg_receipt",
					})
				}
			}
		}
	}

	if shP := rp("/etc/shadow"); isContainedInRootGo(absRoot, shP) {
		if fi, err := os.Lstat(shP); err == nil && (fi.Mode()&os.ModeSymlink) == 0 {
			if (fi.Mode().Perm() & 0o006) != 0 {
				snap.ShadowWorldRead = true
			}
		}
	}
	if pwP := rp("/etc/passwd"); isContainedInRootGo(absRoot, pwP) {
		if fi, err := os.Lstat(pwP); err == nil && (fi.Mode()&os.ModeSymlink) == 0 {
			if (fi.Mode().Perm() & 0o002) != 0 {
				snap.PasswdWorldWrite = true
			}
		}
	}
	if dkP := rp("/var/run/docker.sock"); isContainedInRootGo(absRoot, dkP) {
		if fi, err := os.Lstat(dkP); err == nil && (fi.Mode()&os.ModeSymlink) == 0 {
			if (fi.Mode().Perm() & 0o006) != 0 {
				snap.DockerSockOpen = true
			}
		}
	}
	riskyNames := map[string]bool{
		"python": true, "python3": true, "perl": true, "ruby": true, "node": true,
		"vim": true, "nvim": true, "find": true, "bash": true, "dash": true, "sh": true,
		"docker": true, "tar": true, "zip": true, "nmap": true, "awk": true, "gawk": true,
	}
	for _, binDir := range []string{"/usr/bin", "/bin", "/usr/local/bin"} {
		dirPath := rp(binDir)
		if !isContainedInRootGo(absRoot, dirPath) {
			continue
		}
		entries, err := os.ReadDir(dirPath)
		if err != nil {
			continue
		}
		for _, ent := range entries {
			if !riskyNames[ent.Name()] {
				continue
			}
			fullP := filepath.Join(dirPath, ent.Name())
			if !isContainedInRootGo(absRoot, fullP) {
				continue
			}
			if fi, sErr := os.Lstat(fullP); sErr == nil && (fi.Mode()&os.ModeSymlink) == 0 && (fi.Mode()&os.ModeSetuid) != 0 {
				snap.RiskySuidBins = append(snap.RiskySuidBins, filepath.Join(binDir, ent.Name()))
			}
		}
	}
	if len(snap.InstalledApps) > 0 {
		swRep := EvaluateInstalledSoftwareBTreeGo("", "localhost", snap.InstalledApps)
		snap.ResolvedSoftwareCPEs = swRep.DetectedCPEs
		snap.SoftwareCpeFindings = swRep.Vulnerabilities
	}
	return snap
}
