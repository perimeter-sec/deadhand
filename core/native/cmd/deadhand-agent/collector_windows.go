//go:build windows

// DEADHAND Pure-Go Direct Win32 Registry & CBS Fleet Collector (Zero shell/script spawns)
// SPDX-License-Identifier: MIT
package main

import (
	"encoding/binary"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

const (
	hkeyLocalMachine = uintptr(0x80000002)
	keyRead          = uintptr(0x20019)
	keyWow6464Key    = uintptr(0x0100)
	keyWow6432Key    = uintptr(0x0200)
	errorMoreData    = uintptr(234)
	regSz            = 1
	regExpandSz      = 2
	regDword         = 4
)

var (
	modAdvapi32       = syscall.NewLazyDLL("advapi32.dll")
	procRegOpenKeyExW = modAdvapi32.NewProc("RegOpenKeyExW")
	procRegQueryValW  = modAdvapi32.NewProc("RegQueryValueExW")
	procRegEnumKeyExW = modAdvapi32.NewProc("RegEnumKeyExW")
	procRegCloseKey   = modAdvapi32.NewProc("RegCloseKey")
)

func winRegOpenHklmWithView(subKey string, viewFlag uintptr) (uintptr, bool) {
	p, err := syscall.UTF16PtrFromString(subKey)
	if err != nil {
		return 0, false
	}
	var hKey uintptr
	r0, _, _ := procRegOpenKeyExW.Call(
		hkeyLocalMachine,
		uintptr(unsafe.Pointer(p)),
		0,
		keyRead|viewFlag,
		uintptr(unsafe.Pointer(&hKey)),
	)
	if r0 != 0 {
		return 0, false
	}
	return hKey, true
}

func winRegOpenHklm(subKey string) (uintptr, bool) {
	return winRegOpenHklmWithView(subKey, keyWow6464Key)
}

func winRegClose(hKey uintptr) {
	if hKey != 0 {
		_, _, _ = procRegCloseKey.Call(hKey)
	}
}

func winRegReadStringOrDwordWithView(subKey string, valueName string, viewFlag uintptr) (string, bool) {
	hKey, ok := winRegOpenHklmWithView(subKey, viewFlag)
	if !ok {
		return "", false
	}
	defer winRegClose(hKey)
	vp, err := syscall.UTF16PtrFromString(valueName)
	if err != nil {
		return "", false
	}
	var valType uint32
	buf := make([]byte, 1024)
	bufLen := uint32(len(buf))
	r0, _, _ := procRegQueryValW.Call(
		hKey,
		uintptr(unsafe.Pointer(vp)),
		0,
		uintptr(unsafe.Pointer(&valType)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&bufLen)),
	)
	if r0 == errorMoreData && bufLen > uint32(len(buf)) && bufLen <= 16384 {
		buf = make([]byte, bufLen)
		r0, _, _ = procRegQueryValW.Call(
			hKey,
			uintptr(unsafe.Pointer(vp)),
			0,
			uintptr(unsafe.Pointer(&valType)),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&bufLen)),
		)
	}
	if r0 != 0 || bufLen == 0 {
		return "", false
	}
	if int(bufLen) > len(buf) {
		bufLen = uint32(len(buf))
	}
	if valType == regDword && bufLen >= 4 {
		v := binary.LittleEndian.Uint32(buf[:4])
		return strconv.FormatUint(uint64(v), 10), true
	}
	if (valType == regSz || valType == regExpandSz) && bufLen >= 2 {
		u16Len := int(bufLen) / 2
		u16 := make([]uint16, u16Len)
		for i := 0; i < u16Len; i++ {
			u16[i] = binary.LittleEndian.Uint16(buf[i*2 : i*2+2])
		}
		return strings.TrimSpace(syscall.UTF16ToString(u16)), true
	}
	return "", false
}

func winRegReadStringOrDword(subKey string, valueName string) (string, bool) {
	return winRegReadStringOrDwordWithView(subKey, valueName, keyWow6464Key)
}

func enumerateWin32InstalledApps() []AgentInstalledApp {
	const uninstallBase = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`
	seen := make(map[string]bool)
	var apps []AgentInstalledApp
	nameBuf := make([]uint16, 512)
	for _, view := range []struct {
		flag uintptr
		arch string
	}{
		{keyWow6464Key, "x64"},
		{keyWow6432Key, "x86"},
	} {
		hKey, ok := winRegOpenHklmWithView(uninstallBase, view.flag)
		if !ok {
			continue
		}
		for idx := uintptr(0); idx < 4096; idx++ {
			cch := uint32(len(nameBuf))
			r0, _, _ := procRegEnumKeyExW.Call(
				hKey, idx, uintptr(unsafe.Pointer(&nameBuf[0])), uintptr(unsafe.Pointer(&cch)), 0, 0, 0, 0,
			)
			if r0 == errorMoreData {
				continue
			}
			if r0 != 0 {
				break
			}
			if int(cch) > len(nameBuf) {
				cch = uint32(len(nameBuf))
			}
			sub := strings.TrimSpace(syscall.UTF16ToString(nameBuf[:cch]))
			if sub == "" {
				continue
			}
			fullSub := uninstallBase + `\` + sub
			dName, _ := winRegReadStringOrDwordWithView(fullSub, "DisplayName", view.flag)
			dVer, _ := winRegReadStringOrDwordWithView(fullSub, "DisplayVersion", view.flag)
			pub, _ := winRegReadStringOrDwordWithView(fullSub, "Publisher", view.flag)
			loc, _ := winRegReadStringOrDwordWithView(fullSub, "InstallLocation", view.flag)
			if dName != "" && dVer != "" {
				dk := strings.ToLower(dName + "|" + dVer + "|" + pub)
				if !seen[dk] {
					seen[dk] = true
					apps = append(apps, AgentInstalledApp{
						DisplayName:     dName,
						DisplayVersion:  dVer,
						Publisher:       pub,
						BundleID:        sub,
						InstallLocation: loc,
						Arch:            view.arch,
						Source:          "win32_uninstall_registry",
					})
				}
			}
		}
		winRegClose(hKey)
	}
	for _, cu := range []struct {
		disp string
		path string
		val  string
	}{
		{"Microsoft SQL Server", `SOFTWARE\Microsoft\MSSQLServer\MSSQLServer\CurrentVersion`, "CurrentVersion"},
		{"Microsoft Exchange Server", `SOFTWARE\Microsoft\ExchangeServer\v15\Setup`, "MsiBuildMajor"},
		{"Microsoft SharePoint Server", `SOFTWARE\Microsoft\Shared Tools\Web Server Extensions\16.0\WSS`, "BuildVersion"},
	} {
		verVal, ok := winRegReadStringOrDwordWithView(cu.path, cu.val, keyWow6464Key)
		if cu.disp == "Microsoft Exchange Server" && ok {
			if minB, okM := winRegReadStringOrDwordWithView(cu.path, "MsiBuildMinor", keyWow6464Key); okM && minB != "" {
				verVal = "15.2." + verVal + "." + minB
			}
		}
		if ok && verVal != "" {
			dk := strings.ToLower(cu.disp + "|" + verVal + "|microsoft corporation")
			if !seen[dk] {
				seen[dk] = true
				apps = append(apps, AgentInstalledApp{
					DisplayName:    cu.disp,
					DisplayVersion: verVal,
					Publisher:      "Microsoft Corporation",
					Arch:           "x64",
					Source:         "win32_enterprise_cu_registry",
				})
			}
		}
	}
	return apps
}

func enumerateCbsInstalledKbs() []string {
	hKey, ok := winRegOpenHklm(`SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages`)
	if !ok {
		return nil
	}
	defer winRegClose(hKey)
	seen := make(map[string]bool)
	var kbs []string
	nameBuf := make([]uint16, 512)
	for idx := uintptr(0); idx < 65536; idx++ {
		cch := uint32(len(nameBuf))
		r0, _, _ := procRegEnumKeyExW.Call(
			hKey,
			idx,
			uintptr(unsafe.Pointer(&nameBuf[0])),
			uintptr(unsafe.Pointer(&cch)),
			0, 0, 0, 0,
		)
		if r0 == errorMoreData {
			continue
		}
		if r0 != 0 {
			break
		}
		if int(cch) > len(nameBuf) {
			cch = uint32(len(nameBuf))
		}
		pkg := strings.ToUpper(syscall.UTF16ToString(nameBuf[:cch]))
		searchFrom := 0
		for searchFrom < len(pkg) {
			relPos := strings.Index(pkg[searchFrom:], "KB")
			if relPos < 0 {
				break
			}
			kbPos := searchFrom + relPos
			end := kbPos + 2
			for end < len(pkg) && pkg[end] >= '0' && pkg[end] <= '9' {
				end++
			}
			if end-kbPos >= 8 && end-kbPos <= 11 {
				kb := pkg[kbPos:end]
				if !seen[kb] {
					seen[kb] = true
					kbs = append(kbs, kb)
				}
			}
			searchFrom = end
		}
	}
	sort.Strings(kbs)
	return kbs
}

func collectPlatformInventoryGo(agentID string, hostname string, _ string) FleetAgentInventory {
	inv := FleetAgentInventory{
		ABI:          1000,
		AgentVersion: DeadHandAgentVersion,
		AgentID:      agentID,
		Hostname:     hostname,
		OSType:       "windows",
		Registry:     make(map[string]string),
	}

	curVerKey := `SOFTWARE\Microsoft\Windows NT\CurrentVersion`
	if pn, ok := winRegReadStringOrDword(curVerKey, "ProductName"); ok {
		inv.ProductName = pn
	}
	if cb, ok := winRegReadStringOrDword(curVerKey, "CurrentBuildNumber"); ok {
		if bVal, err := strconv.Atoi(cb); err == nil {
			inv.BuildMajor = bVal
		}
	}
	if ubrS, ok := winRegReadStringOrDword(curVerKey, "UBR"); ok {
		if uVal, err := strconv.Atoi(ubrS); err == nil {
			inv.UBR = uVal
		}
	}
	inv.KernelVersion = fmt.Sprintf("10.0.%d.%d", inv.BuildMajor, inv.UBR)
	inv.InstalledKBs = enumerateCbsInstalledKbs()
	inv.InstalledApps = enumerateWin32InstalledApps()
	inv.PackageCount = len(inv.InstalledKBs) + len(inv.InstalledApps)

	cisSpecs := []struct {
		canon string
		path  string
		val   string
	}{
		{"SMB1", `SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`, "SMB1"},
		{"RequireSecuritySignature", `SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`, "RequireSecuritySignature"},
		{"RunAsPPL", `SYSTEM\CurrentControlSet\Control\Lsa`, "RunAsPPL"},
		{"LmCompatibilityLevel", `SYSTEM\CurrentControlSet\Control\Lsa`, "LmCompatibilityLevel"},
		{"LimitBlankPasswordUse", `SYSTEM\CurrentControlSet\Control\Lsa`, "LimitBlankPasswordUse"},
		{"LDAPServerIntegrity", `SYSTEM\CurrentControlSet\Services\NTDS\Parameters`, "LDAPServerIntegrity"},
		{"UseLogonCredential", `SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest`, "UseLogonCredential"},
		{"AlwaysInstallElevated", `SOFTWARE\Policies\Microsoft\Windows\Installer`, "AlwaysInstallElevated"},
		{"EnableLua", `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`, "EnableLUA"},
		{"fDenyTSConnections", `SYSTEM\CurrentControlSet\Control\Terminal Server`, "fDenyTSConnections"},
		{"UserAuthentication", `SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`, "UserAuthentication"},
	}
	for _, sp := range cisSpecs {
		if v, ok := winRegReadStringOrDword(sp.path, sp.val); ok {
			inv.Registry[sp.canon] = v
		}
	}
	return inv
}
