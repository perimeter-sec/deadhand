//go:build !windows

// DEADHAND Pure-Go Read-Only Linux & Kubernetes Node Fleet Collector (0 shell subprocesses)
// SPDX-License-Identifier: MIT
package main

import (
	"bufio"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

func isPathContainedInRoot(rootReal string, candidateReal string) bool {
	cleanRoot := filepath.Clean(rootReal)
	cleanCand := filepath.Clean(candidateReal)
	if cleanRoot == "/" {
		return strings.HasPrefix(cleanCand, "/")
	}
	return cleanCand == cleanRoot || strings.HasPrefix(cleanCand, cleanRoot+string(filepath.Separator))
}

func isSensitiveSecretBasename(path string) bool {
	base := strings.ToLower(filepath.Base(path))
	switch base {
	case "shadow", "shadow-", "gshadow", "gshadow-", "opasswd", "opasswd-", "master.passwd", "sudoers",
		"id_rsa", "id_dsa", "id_ed25519", "id_ecdsa", "id_ed25519_sk", "id_ecdsa_sk":
		return true
	}
	return strings.HasSuffix(base, ".key") || strings.HasSuffix(base, ".pem") ||
		strings.HasSuffix(base, ".p12") || strings.HasSuffix(base, ".pfx")
}

func isPrintablePackageToken(s string) bool {
	if s == "" || len(s) > 160 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func openSafeRootRegularFile(rootReal string, relPath string) (*os.File, bool) {
	joined := filepath.Join(rootReal, filepath.FromSlash(relPath))
	resolved, err := filepath.EvalSymlinks(joined)
	if err != nil || !isPathContainedInRoot(rootReal, resolved) || isSensitiveSecretBasename(resolved) {
		return nil, false
	}
	lfi, err := os.Lstat(resolved)
	if err != nil || lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
		return nil, false
	}
	f, err := os.Open(resolved)
	if err != nil {
		return nil, false
	}
	fst, err := f.Stat()
	if err != nil || !os.SameFile(lfi, fst) || !fst.Mode().IsRegular() {
		_ = f.Close()
		return nil, false
	}
	return f, true
}

func statSafeRootTarget(rootReal string, relPath string) (os.FileInfo, bool) {
	joined := filepath.Join(rootReal, filepath.FromSlash(relPath))
	parentDir := filepath.Dir(joined)
	parentReal, err := filepath.EvalSymlinks(parentDir)
	if err != nil || !isPathContainedInRoot(rootReal, parentReal) {
		return nil, false
	}
	targetPath := filepath.Join(parentReal, filepath.Base(joined))
	if !isPathContainedInRoot(rootReal, targetPath) {
		return nil, false
	}
	fi, err := os.Lstat(targetPath)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 {
		return nil, false
	}
	return fi, true
}

func readBoundedRootFile(rootReal string, relPath string, maxBytes int64) string {
	f, ok := openSafeRootRegularFile(rootReal, relPath)
	if !ok {
		return ""
	}
	defer f.Close()
	b, rErr := io.ReadAll(io.LimitReader(f, maxBytes))
	if rErr != nil || len(b) == 0 {
		return ""
	}
	return strings.ToValidUTF8(string(b), "")
}

func parseDpkgPackages(rootReal string, relPath string, maxPkgs int) []string {
	f, ok := openSafeRootRegularFile(rootReal, relPath)
	if !ok {
		return nil
	}
	defer f.Close()
	var out []string
	var name, ver, st string
	sc := bufio.NewScanner(io.LimitReader(f, 32*1024*1024))
	sc.Buffer(make([]byte, 32*1024), 256*1024)
	flush := func() {
		if name != "" && ver != "" && (st == "" || strings.Contains(st, "install ok installed")) && len(out) < maxPkgs {
			out = append(out, name+" "+ver)
		}
		name, ver, st = "", "", ""
	}
	for sc.Scan() {
		ln := sc.Text()
		if strings.TrimSpace(ln) == "" {
			flush()
			continue
		}
		if strings.HasPrefix(ln, "Package:") {
			name = strings.TrimSpace(ln[8:])
		} else if strings.HasPrefix(ln, "Version:") {
			ver = strings.TrimSpace(ln[8:])
		} else if strings.HasPrefix(ln, "Status:") {
			st = strings.ToLower(strings.TrimSpace(ln[7:]))
		}
	}
	flush()
	return out
}

func parseApkInstalled(rootReal string, relPath string, maxPkgs int) []string {
	f, ok := openSafeRootRegularFile(rootReal, relPath)
	if !ok {
		return nil
	}
	defer f.Close()
	var out []string
	var name, ver string
	sc := bufio.NewScanner(io.LimitReader(f, 32*1024*1024))
	sc.Buffer(make([]byte, 32*1024), 512*1024)
	flush := func() {
		if name != "" && ver != "" && len(out) < maxPkgs {
			out = append(out, name+" "+ver)
		}
		name, ver = "", ""
	}
	for sc.Scan() {
		ln := sc.Text()
		if strings.TrimSpace(ln) == "" {
			flush()
			continue
		}
		if strings.HasPrefix(ln, "P:") {
			name = strings.TrimSpace(ln[2:])
		} else if strings.HasPrefix(ln, "V:") {
			ver = strings.TrimSpace(ln[2:])
		}
	}
	flush()
	return out
}

func scanRpmSqliteHeaders(rootReal string, relPath string, maxPkgs int) []string {
	f, ok := openSafeRootRegularFile(rootReal, relPath)
	if !ok {
		return nil
	}
	defer f.Close()
	const chunkCap = 524288
	const overlapCap = 278528
	const maxFileBytes = 64 * 1024 * 1024
	seen := make(map[string]bool)
	var out []string
	readBuf := make([]byte, chunkCap)
	workBuf := make([]byte, 0, overlapCap+chunkCap)
	carryLen := 0
	var totalRead int64

	for len(out) < maxPkgs && totalRead < maxFileBytes {
		n, rErr := f.Read(readBuf)
		if n > 0 {
			totalRead += int64(n)
			workBuf = workBuf[:carryLen+n]
			copy(workBuf[carryLen:], readBuf[:n])
			raw := workBuf
			for off := 0; off+32 <= len(raw) && len(out) < maxPkgs; off++ {
				if raw[off] != 0x8e || raw[off+1] != 0xad || raw[off+2] != 0xe8 || raw[off+3] != 0x01 {
					continue
				}
				il := int(binary.BigEndian.Uint32(raw[off+8 : off+12]))
				dl := int(binary.BigEndian.Uint32(raw[off+12 : off+16]))
				if il < 3 || il > 512 || dl < 16 || dl > 262144 {
					continue
				}
				idxBase := off + 16
				dataBase := idxBase + il*16
				if dataBase+dl > len(raw) {
					continue
				}
				var pName, pVer, pRel string
				for i := 0; i < il; i++ {
					pos := idxBase + i*16
					tag := binary.BigEndian.Uint32(raw[pos : pos+4])
					dtype := binary.BigEndian.Uint32(raw[pos+4 : pos+8])
					doff := int(binary.BigEndian.Uint32(raw[pos+8 : pos+12]))
					if dtype == 6 && doff >= 0 && doff < dl && (tag == 1000 || tag == 1001 || tag == 1002) {
						end := dataBase + doff
						for end < dataBase+dl && raw[end] != 0 {
							end++
						}
						val := strings.TrimSpace(strings.ToValidUTF8(string(raw[dataBase+doff:end]), ""))
						switch tag {
						case 1000:
							pName = val
						case 1001:
							pVer = val
						case 1002:
							pRel = val
						}
					}
				}
				if isPrintablePackageToken(pName) && isPrintablePackageToken(pVer) && (pRel == "" || isPrintablePackageToken(pRel)) {
					full := pName + " " + pVer
					if pRel != "" {
						full += "-" + pRel
					}
					if !seen[full] {
						seen[full] = true
						out = append(out, full)
					}
				}
			}
			if len(raw) > overlapCap {
				copy(workBuf[:overlapCap], raw[len(raw)-overlapCap:])
				carryLen = overlapCap
			} else {
				carryLen = len(raw)
			}
		}
		if rErr != nil {
			break
		}
	}
	return out
}

func parseProcNetListeningPorts(rootReal string, relPath string) []int {
	f, ok := openSafeRootRegularFile(rootReal, relPath)
	if !ok {
		return nil
	}
	defer f.Close()
	seen := make(map[int]bool)
	var ports []int
	sc := bufio.NewScanner(io.LimitReader(f, 8*1024*1024))
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 || fields[3] != "0A" {
			continue
		}
		parts := strings.Split(fields[1], ":")
		if len(parts) == 2 {
			if pVal, pErr := strconv.ParseInt(parts[1], 16, 32); pErr == nil && pVal > 0 && pVal <= 65535 {
				pi := int(pVal)
				if !seen[pi] {
					seen[pi] = true
					ports = append(ports, pi)
				}
			}
		}
	}
	sort.Ints(ports)
	return ports
}

func collectPlatformInventoryGo(agentID string, hostname string, rootPrefix string) FleetAgentInventory {
	root := strings.TrimSpace(rootPrefix)
	if root == "" {
		root = "/"
	}
	inv := FleetAgentInventory{
		ABI:          1000,
		AgentVersion: DeadHandAgentVersion,
		AgentID:      agentID,
		Hostname:     hostname,
		OSType:       "linux",
		K8sNodeMode:  os.Getenv("KUBERNETES_SERVICE_HOST") != "",
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return inv
	}
	rootReal, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return inv
	}

	inv.OSRelease = readBoundedRootFile(rootReal, "etc/os-release", 16384)
	if inv.OSRelease == "" {
		inv.OSRelease = readBoundedRootFile(rootReal, "usr/lib/os-release", 16384)
	}
	inv.KernelVersion = strings.TrimSpace(readBoundedRootFile(rootReal, "proc/sys/kernel/osrelease", 256))
	inv.SshdConfig = readBoundedRootFile(rootReal, "etc/ssh/sshd_config", 65536)

	if st, ok := statSafeRootTarget(rootReal, "etc/shadow"); ok && st.Mode().IsRegular() {
		inv.ShadowWorldRead = (st.Mode().Perm() & 0o006) != 0
	}
	if st, ok := statSafeRootTarget(rootReal, "etc/passwd"); ok && st.Mode().IsRegular() {
		inv.PasswdWorldWrite = (st.Mode().Perm() & 0o002) != 0
	}
	if st, ok := statSafeRootTarget(rootReal, "var/run/docker.sock"); ok {
		inv.DockerSockOpen = (st.Mode().Perm() & 0o006) != 0
	}

	var rawPkgs []string
	rawPkgs = append(rawPkgs, parseDpkgPackages(rootReal, "var/lib/dpkg/status", 6000)...)
	statusDirReal, dErr := filepath.EvalSymlinks(filepath.Join(rootReal, "var", "lib", "dpkg", "status.d"))
	if dErr == nil && isPathContainedInRoot(rootReal, statusDirReal) {
		if entries, err := os.ReadDir(statusDirReal); err == nil {
			for _, e := range entries {
				nm := e.Name()
				if e.IsDir() || strings.HasPrefix(nm, ".") || strings.HasSuffix(nm, ".md5sums") ||
					strings.HasSuffix(nm, ".list") || strings.HasSuffix(nm, ".conffiles") ||
					strings.HasSuffix(nm, ".triggers") || strings.HasSuffix(nm, ".shlibs") ||
					strings.HasSuffix(nm, ".symbols") {
					continue
				}
				if len(rawPkgs) < 6000 {
					rawPkgs = append(rawPkgs, parseDpkgPackages(rootReal, filepath.ToSlash(filepath.Join("var/lib/dpkg/status.d", nm)), 6000-len(rawPkgs))...)
				}
			}
		}
	}
	if len(rawPkgs) < 6000 {
		rawPkgs = append(rawPkgs, parseApkInstalled(rootReal, "lib/apk/db/installed", 6000-len(rawPkgs))...)
	}
	seenRpmReal := make(map[string]bool)
	for _, rpmRel := range []string{"var/lib/rpm/rpmdb.sqlite", "usr/lib/sysimage/rpm/rpmdb.sqlite"} {
		if len(rawPkgs) < 6000 {
			if rpmReal, rErr := filepath.EvalSymlinks(filepath.Join(rootReal, filepath.FromSlash(rpmRel))); rErr == nil {
				if seenRpmReal[rpmReal] {
					continue
				}
				seenRpmReal[rpmReal] = true
			}
			rawPkgs = append(rawPkgs, scanRpmSqliteHeaders(rootReal, rpmRel, 6000-len(rawPkgs))...)
		}
	}
	pkgSeen := make(map[string]bool, len(rawPkgs))
	var pkgs []string
	for _, p := range rawPkgs {
		if p != "" && !pkgSeen[p] && len(pkgs) < 6000 {
			pkgSeen[p] = true
			pkgs = append(pkgs, p)
		}
	}
	sort.Strings(pkgs)
	inv.PackageCount = len(pkgs)
	inv.PackagesText = strings.Join(pkgs, "\n")
	portSeen := make(map[int]bool)
	var allPorts []int
	for _, p := range parseProcNetListeningPorts(rootReal, "proc/net/tcp") {
		if !portSeen[p] {
			portSeen[p] = true
			allPorts = append(allPorts, p)
		}
	}
	for _, p := range parseProcNetListeningPorts(rootReal, "proc/net/tcp6") {
		if !portSeen[p] {
			portSeen[p] = true
			allPorts = append(allPorts, p)
		}
	}
	sort.Ints(allPorts)
	inv.ListeningPorts = allPorts
	return inv
}
