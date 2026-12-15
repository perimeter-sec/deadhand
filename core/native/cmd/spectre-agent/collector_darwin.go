//go:build darwin

// SPECTRE Pure-Go Direct macOS (`darwin/arm64` & `darwin/amd64`) Fleet Posture & Package Collector
// SPDX-License-Identifier: MIT
// Reads SystemVersion.plist, Homebrew Cellar inventory, and sshd_config with zero subprocesses and zero CGO.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

func extractPlistKeyStringDarwin(xmlText string, keyName string) string {
	needle := "<key>" + keyName + "</key>"
	idx := strings.Index(xmlText, needle)
	if idx < 0 {
		return ""
	}
	rest := xmlText[idx+len(needle):]
	sOpen := strings.Index(rest, "<string>")
	if sOpen < 0 {
		return ""
	}
	valStart := rest[sOpen+len("<string>"):]
	sClose := strings.Index(valStart, "</string>")
	if sClose < 0 {
		return ""
	}
	return strings.TrimSpace(valStart[:sClose])
}

func readSafeTextCapDarwin(p string, maxBytes int64) string {
	fi, err := os.Lstat(p)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() <= 0 {
		return ""
	}
	f, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	lim := fi.Size()
	if lim > maxBytes {
		lim = maxBytes
	}
	buf := make([]byte, lim)
	n, _ := f.Read(buf)
	if n <= 0 {
		return ""
	}
	return string(buf[:n])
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
		OSType:       "darwin",
		Registry:     make(map[string]string),
	}

	sysPlist := readSafeTextCapDarwin(filepath.Join(root, "System/Library/CoreServices/SystemVersion.plist"), 32768)
	prodName := extractPlistKeyStringDarwin(sysPlist, "ProductName")
	prodVer := extractPlistKeyStringDarwin(sysPlist, "ProductUserVisibleVersion")
	if prodVer == "" {
		prodVer = extractPlistKeyStringDarwin(sysPlist, "ProductVersion")
	}
	buildVer := extractPlistKeyStringDarwin(sysPlist, "ProductBuildVersion")
	if prodName == "" {
		prodName = "macOS"
	}
	inv.ProductName = strings.TrimSpace(prodName + " " + prodVer)
	inv.KernelVersion = buildVer
	inv.OSRelease = fmt.Sprintf("ID=macos\nVERSION_ID=%q\nBUILD_ID=%q\n", prodVer, buildVer)

	sshdTxt := readSafeTextCapDarwin(filepath.Join(root, "private/etc/ssh/sshd_config"), 65536)
	if sshdTxt == "" {
		sshdTxt = readSafeTextCapDarwin(filepath.Join(root, "etc/ssh/sshd_config"), 65536)
	}
	inv.SshdConfig = sshdTxt

	if fi, err := os.Lstat(filepath.Join(root, "var/run/docker.sock")); err == nil {
		if fi.Mode().Perm()&0o006 != 0 {
			inv.DockerSockOpen = true
		}
	}

	var pkgLines []string
	seenPkg := make(map[string]bool)
	for _, cellarRel := range []string{"opt/homebrew/Cellar", "usr/local/Cellar"} {
		cellarDir := filepath.Join(root, cellarRel)
		entries, err := os.ReadDir(cellarDir)
		if err != nil {
			continue
		}
		for _, ent := range entries {
			if !ent.IsDir() || strings.HasPrefix(ent.Name(), ".") {
				continue
			}
			pkgName := strings.TrimSpace(ent.Name())
			verEntries, vErr := os.ReadDir(filepath.Join(cellarDir, pkgName))
			if vErr != nil {
				continue
			}
			var vers []string
			for _, ve := range verEntries {
				if ve.IsDir() && !strings.HasPrefix(ve.Name(), ".") {
					vers = append(vers, strings.TrimSpace(ve.Name()))
				}
			}
			if len(vers) > 0 {
				sort.Strings(vers)
				latestV := vers[len(vers)-1]
				key := pkgName + "\t" + latestV
				if !seenPkg[key] {
					seenPkg[key] = true
					pkgLines = append(pkgLines, pkgName+" "+latestV)
				}
			}
		}
	}
	sort.Strings(pkgLines)
	inv.PackageCount = len(pkgLines)
	inv.PackagesText = strings.Join(pkgLines, "\n")
	return inv
}
