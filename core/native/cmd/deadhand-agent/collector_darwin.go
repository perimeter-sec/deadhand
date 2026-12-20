//go:build darwin

// DEADHAND Pure-Go Direct macOS (`darwin/arm64` & `darwin/amd64`) Fleet Posture & Package Collector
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

func readSafeTextCapDarwin(p string, maxBytes int64) string {
	fi, err := os.Lstat(p)
	if err != nil || (fi.Mode()&os.ModeSymlink) != 0 || !fi.Mode().IsRegular() || fi.Size() <= 0 {
		return ""
	}
	f, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	if fst, sErr := f.Stat(); sErr != nil || !os.SameFile(fi, fst) || !fst.Mode().IsRegular() {
		return ""
	}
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
		AgentVersion: DeadHandAgentVersion,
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
	extraVer := extractPlistKeyStringDarwin(sysPlist, "ProductExtraVersion")
	buildVer := extractPlistKeyStringDarwin(sysPlist, "ProductBuildVersion")
	if prodName == "" {
		prodName = "macOS"
	}
	dispVer := prodVer
	if extraVer != "" {
		dispVer = strings.TrimSpace(prodVer + " " + extraVer)
	}
	inv.ProductName = strings.TrimSpace(prodName + " " + dispVer)
	inv.KernelVersion = buildVer
	inv.OSRelease = fmt.Sprintf("ID=macos\nVERSION_ID=%q\nBUILD_ID=%q\nEXTRA_VERSION=%q\n", prodVer, buildVer, extraVer)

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
	seenApps := make(map[string]bool)
	for _, appRel := range []string{"Applications", "System/Applications"} {
		appDir := filepath.Join(root, appRel)
		entries, err := os.ReadDir(appDir)
		if err != nil {
			continue
		}
		for _, ent := range entries {
			if !ent.IsDir() || !strings.HasSuffix(strings.ToLower(ent.Name()), ".app") {
				continue
			}
			infoPlistPath := filepath.Join(appDir, ent.Name(), "Contents", "Info.plist")
			infoXml := readSafeTextCapDarwin(infoPlistPath, 131072)
			if infoXml == "" {
				continue
			}
			bundleID := extractPlistKeyStringDarwin(infoXml, "CFBundleIdentifier")
			appVer := extractPlistKeyStringDarwin(infoXml, "CFBundleShortVersionString")
			if appVer == "" {
				appVer = extractPlistKeyStringDarwin(infoXml, "CFBundleVersion")
			}
			appName := extractPlistKeyStringDarwin(infoXml, "CFBundleDisplayName")
			if appName == "" {
				appName = extractPlistKeyStringDarwin(infoXml, "CFBundleName")
			}
			if appName == "" {
				appName = strings.TrimSuffix(ent.Name(), ".app")
			}
			if appName != "" && appVer != "" {
				dk := strings.ToLower(appName + "|" + appVer + "|" + bundleID)
				if !seenApps[dk] {
					seenApps[dk] = true
					inv.InstalledApps = append(inv.InstalledApps, AgentInstalledApp{
						DisplayName:     appName,
						DisplayVersion:  appVer,
						BundleID:        bundleID,
						InstallLocation: "/" + filepath.ToSlash(filepath.Join(appRel, ent.Name())),
						Source:          "macos_app_bundle",
					})
				}
			}
		}
	}

	for _, rcptRel := range []string{"Library/Apple/System/Library/Receipts", "var/db/receipts"} {
		rcptDir := filepath.Join(root, rcptRel)
		entries, err := os.ReadDir(rcptDir)
		if err != nil {
			continue
		}
		for _, ent := range entries {
			if ent.IsDir() || !strings.HasSuffix(strings.ToLower(ent.Name()), ".plist") {
				continue
			}
			pxml := readSafeTextCapDarwin(filepath.Join(rcptDir, ent.Name()), 65536)
			if pxml == "" {
				continue
			}
			pid := extractPlistKeyStringDarwin(pxml, "PackageIdentifier")
			pver := extractPlistKeyStringDarwin(pxml, "PackageVersion")
			if pid != "" && pver != "" {
				dk := strings.ToLower(pid + "|" + pver)
				if !seenApps[dk] {
					seenApps[dk] = true
					inv.InstalledApps = append(inv.InstalledApps, AgentInstalledApp{
						DisplayName:    pid,
						DisplayVersion: pver,
						BundleID:       pid,
						Source:         "macos_pkg_receipt",
					})
				}
			}
		}
	}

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
	inv.PackageCount = len(pkgLines) + len(inv.InstalledApps)
	inv.PackagesText = strings.Join(pkgLines, "\n")
	return inv
}
