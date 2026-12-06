// SPECTRE v10.0 Standalone Pure-Go Linux CIS, File-Permission, Docker-Socket & dpkg/apk LSC Collector
// SPDX-License-Identifier: Apache-2.0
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
	DockerSockOpen   bool     `json:"docker_sock_open"`
	RiskySuidBins    []string `json:"risky_suid_bins,omitempty"`
}

func readSmallTextGo(path string, maxBytes int64) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	data, rErr := io.ReadAll(io.LimitReader(f, maxBytes))
	if rErr != nil || len(data) == 0 {
		return ""
	}
	return string(data)
}

func parseDpkgStatusFileGo(statusPath string, maxPkgs int) []string {
	f, err := os.Open(statusPath)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	var pkgName, pkgVer, pkgSt string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 512*1024)
	flush := func() {
		if pkgName != "" && pkgVer != "" && strings.Contains(pkgSt, "install ok installed") && len(out) < maxPkgs {
			out = append(out, pkgName+" "+pkgVer)
		}
		pkgName, pkgVer, pkgSt = "", "", ""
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
	f, err := os.Open(statusPath)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	var pkgName, pkgVer, pkgSt string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 512*1024)
	flush := func() {
		if pkgName != "" && pkgVer != "" && isAcceptedDpkgDirStatusGo(pkgSt) && len(out) < maxPkgs {
			out = append(out, pkgName+" "+pkgVer)
		}
		pkgName, pkgVer, pkgSt = "", "", ""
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
	f, err := os.Open(apkPath)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	var pName, pVer string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		ln := sc.Text()
		if strings.TrimSpace(ln) == "" {
			if pName != "" && pVer != "" && len(out) < maxPkgs {
				out = append(out, pName+" "+pVer)
			}
			pName, pVer = "", ""
			continue
		}
		if strings.HasPrefix(ln, "P:") {
			pName = strings.TrimSpace(ln[2:])
		} else if strings.HasPrefix(ln, "V:") {
			pVer = strings.TrimSpace(ln[2:])
		}
	}
	if pName != "" && pVer != "" && len(out) < maxPkgs {
		out = append(out, pName+" "+pVer)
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

func scanRpmHeadersInBufGo(buf []byte, maxPkgs int, seen map[string]struct{}, out *[]string) {
	n := len(buf)
	for i := 0; i+24 <= n && len(*out) < maxPkgs; i++ {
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
		var nameOff, verOff, relOff, epochVal uint32
		var hasName, hasVer, hasRel, hasEpoch bool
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
			}
		}
		if !validIdx || !hasName || !hasVer || !hasRel {
			continue
		}
		store := buf[dataBase : dataBase+int(dl)]
		pName := readCStringBoundedGo(store, nameOff, 128)
		pVer := readCStringBoundedGo(store, verOff, 64)
		pRel := readCStringBoundedGo(store, relOff, 64)
		if !isValidRpmPkgTokenGo(pName) || !isValidRpmVerTokenGo(pVer) || !isValidRpmVerTokenGo(pRel) {
			continue
		}
		fullVer := pVer + "-" + pRel
		if hasEpoch && epochVal > 0 && epochVal < 100 {
			fullVer = strconv.FormatUint(uint64(epochVal), 10) + ":" + fullVer
		}
		rec := pName + " " + fullVer
		if _, dup := seen[rec]; !dup {
			seen[rec] = struct{}{}
			*out = append(*out, rec)
		}
		i += totalLen - 1
	}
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
	const chunkSize = 8 * 1024 * 1024
	const overlapSize = 1100 * 1024
	var out []string
	seen := make(map[string]struct{}, 256)
	var carry []byte
	readBuf := make([]byte, chunkSize)
	for len(out) < maxPkgs {
		n, rErr := f.Read(readBuf)
		if n > 0 {
			work := make([]byte, len(carry)+n)
			copy(work, carry)
			copy(work[len(carry):], readBuf[:n])
			scanRpmHeadersInBufGo(work, maxPkgs, seen, &out)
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
	return out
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
		pkgs = collectRpmHostFallbackGo(5000)
	}
	snap.PackageCount = len(pkgs)
	snap.PackagesText = strings.Join(pkgs, "\n")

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
	return snap
}
