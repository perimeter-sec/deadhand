//go:build !windows

// SPECTRE Pure-Go Read-Only Linux & Kubernetes Node Fleet Collector (0 shell subprocesses)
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

func readBoundedFile(path string, maxBytes int64) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	b, rErr := io.ReadAll(io.LimitReader(f, maxBytes))
	if rErr != nil || len(b) == 0 {
		return ""
	}
	return string(b)
}

func parseDpkgPackages(statusPath string, maxPkgs int) []string {
	f, err := os.Open(statusPath)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	var name, ver, st string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 32*1024), 256*1024)
	flush := func() {
		if name != "" && ver != "" && (st == "" || strings.Contains(st, "installed")) && !strings.Contains(st, "not-installed") && len(out) < maxPkgs {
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

func parseApkInstalled(apkPath string, maxPkgs int) []string {
	f, err := os.Open(apkPath)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	var name, ver string
	sc := bufio.NewScanner(f)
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

func scanRpmSqliteHeaders(dbPath string, maxPkgs int) []string {
	f, err := os.Open(dbPath)
	if err != nil {
		return nil
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 24*1024*1024))
	if err != nil || len(raw) < 100 {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	for off := 0; off+32 <= len(raw) && len(out) < maxPkgs; off++ {
		if raw[off] != 0x8e || raw[off+1] != 0xad || raw[off+2] != 0xe8 || raw[off+3] != 0x01 {
			continue
		}
		if off+16 > len(raw) {
			break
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
				val := strings.TrimSpace(string(raw[dataBase+doff : end]))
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
		if pName != "" && pVer != "" {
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
	return out
}

func parseProcNetListeningPorts(procTcpPath string) []int {
	f, err := os.Open(procTcpPath)
	if err != nil {
		return nil
	}
	defer f.Close()
	seen := make(map[int]bool)
	var ports []int
	sc := bufio.NewScanner(f)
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
		AgentVersion: SpectreAgentVersion,
		AgentID:      agentID,
		Hostname:     hostname,
		OSType:       "linux",
		K8sNodeMode:  os.Getenv("KUBERNETES_SERVICE_HOST") != "",
	}

	inv.OSRelease = readBoundedFile(filepath.Join(root, "etc", "os-release"), 16384)
	if inv.OSRelease == "" {
		inv.OSRelease = readBoundedFile(filepath.Join(root, "usr", "lib", "os-release"), 16384)
	}
	inv.KernelVersion = strings.TrimSpace(readBoundedFile(filepath.Join(root, "proc", "sys", "kernel", "osrelease"), 256))
	inv.SshdConfig = readBoundedFile(filepath.Join(root, "etc", "ssh", "sshd_config"), 65536)

	if st, err := os.Stat(filepath.Join(root, "etc", "shadow")); err == nil {
		inv.ShadowWorldRead = (st.Mode().Perm() & 0o006) != 0
	}
	if st, err := os.Stat(filepath.Join(root, "etc", "passwd")); err == nil {
		inv.PasswdWorldWrite = (st.Mode().Perm() & 0o002) != 0
	}
	if st, err := os.Stat(filepath.Join(root, "var", "run", "docker.sock")); err == nil {
		inv.DockerSockOpen = (st.Mode().Perm() & 0o006) != 0
	}

	var pkgs []string
	pkgs = append(pkgs, parseDpkgPackages(filepath.Join(root, "var", "lib", "dpkg", "status"), 6000)...)
	if entries, err := os.ReadDir(filepath.Join(root, "var", "lib", "dpkg", "status.d")); err == nil {
		for _, e := range entries {
			if !e.IsDir() && len(pkgs) < 6000 {
				pkgs = append(pkgs, parseDpkgPackages(filepath.Join(root, "var", "lib", "dpkg", "status.d", e.Name()), 6000-len(pkgs))...)
			}
		}
	}
	if len(pkgs) < 6000 {
		pkgs = append(pkgs, parseApkInstalled(filepath.Join(root, "lib", "apk", "db", "installed"), 6000-len(pkgs))...)
	}
	for _, rpmRel := range []string{"var/lib/rpm/rpmdb.sqlite", "usr/lib/sysimage/rpm/rpmdb.sqlite"} {
		if len(pkgs) < 6000 {
			pkgs = append(pkgs, scanRpmSqliteHeaders(filepath.Join(root, filepath.FromSlash(rpmRel)), 6000-len(pkgs))...)
		}
	}
	sort.Strings(pkgs)
	inv.PackageCount = len(pkgs)
	inv.PackagesText = strings.Join(pkgs, "\n")
	inv.ListeningPorts = parseProcNetListeningPorts(filepath.Join(root, "proc", "net", "tcp"))
	return inv
}
