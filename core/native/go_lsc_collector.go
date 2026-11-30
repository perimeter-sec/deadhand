// SPECTRE v10.0 Standalone Pure-Go Linux CIS, File-Permission, Docker-Socket & dpkg/apk LSC Collector
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bufio"
	"os"
	"path/filepath"
	"sort"
	"strings"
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
	buf := make([]byte, maxBytes)
	n, _ := f.Read(buf)
	if n <= 0 {
		return ""
	}
	return string(buf[:n])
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

func CollectLocalLscSnapshotGo(rootPrefix string) LocalLscSnapshot {
	if strings.TrimSpace(rootPrefix) == "" {
		rootPrefix = "/"
	}
	rp := func(rel string) string {
		return filepath.Join(rootPrefix, strings.TrimLeft(rel, "/"))
	}
	snap := LocalLscSnapshot{ABI: 1000}
	snap.KernelVersion = strings.TrimSpace(readSmallTextGo(rp("/proc/version"), 512))
	kLow := strings.ToLower(snap.KernelVersion)
	if strings.Contains(kLow, "kpatch") || strings.Contains(kLow, "ksplice") || strings.Contains(kLow, "livepatch") {
		snap.LivepatchActive = true
	}
	if st, err := os.Stat(rp("/sys/kernel/livepatch")); err == nil && st.IsDir() {
		if ents, eErr := os.ReadDir(rp("/sys/kernel/livepatch")); eErr == nil && len(ents) > 0 {
			snap.LivepatchActive = true
		}
	}
	osRel := readSmallTextGo(rp("/etc/os-release"), 4096)
	if osRel == "" {
		osRel = readSmallTextGo(rp("/usr/lib/os-release"), 4096)
	}
	snap.OsRelease = osRel

	var sshChunks []string
	if matches, err := filepath.Glob(rp("/etc/ssh/sshd_config.d/*.conf")); err == nil {
		sort.Strings(matches)
		for _, m := range matches {
			if txt := readSmallTextGo(m, 16384); txt != "" {
				sshChunks = append(sshChunks, txt)
			}
		}
	}
	if mainSsh := readSmallTextGo(rp("/etc/ssh/sshd_config"), 32768); mainSsh != "" {
		sshChunks = append(sshChunks, mainSsh)
	}
	snap.SshdConfig = strings.Join(sshChunks, "\n")

	pkgs := parseDpkgStatusFileGo(rp("/var/lib/dpkg/status"), 5000)
	if len(pkgs) == 0 {
		pkgs = parseApkInstalledFileGo(rp("/lib/apk/db/installed"), 5000)
	}
	snap.PackageCount = len(pkgs)
	snap.PackagesText = strings.Join(pkgs, "\n")

	if fi, err := os.Stat(rp("/etc/shadow")); err == nil {
		if (fi.Mode().Perm() & 0o004) != 0 {
			snap.ShadowWorldRead = true
		}
	}
	if fi, err := os.Stat(rp("/etc/passwd")); err == nil {
		if (fi.Mode().Perm() & 0o002) != 0 {
			snap.PasswdWorldWrite = true
		}
	}
	if fi, err := os.Stat(rp("/var/run/docker.sock")); err == nil {
		if (fi.Mode().Perm() & 0o006) != 0 {
			snap.DockerSockOpen = true
		}
	}
	riskyNames := map[string]bool{
		"python": true, "python3": true, "perl": true, "ruby": true, "node": true,
		"vim": true, "nvim": true, "find": true, "bash": true, "dash": true, "sh": true,
		"docker": true, "tar": true, "zip": true, "nmap": true, "awk": true, "gawk": true,
	}
	for _, binDir := range []string{"/usr/bin", "/bin", "/usr/local/bin"} {
		entries, err := os.ReadDir(rp(binDir))
		if err != nil {
			continue
		}
		for _, ent := range entries {
			if !riskyNames[ent.Name()] {
				continue
			}
			fullP := filepath.Join(rp(binDir), ent.Name())
			if fi, sErr := os.Stat(fullP); sErr == nil && (fi.Mode()&os.ModeSetuid) != 0 {
				snap.RiskySuidBins = append(snap.RiskySuidBins, filepath.Join(binDir, ent.Name()))
			}
		}
	}
	return snap
}
