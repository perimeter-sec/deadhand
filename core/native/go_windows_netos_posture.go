// DEADHAND Pure-Go Read-Only Windows WS-Management (WinRM) & Enterprise Network OS Collectors (ABI=1000)
// SPDX-License-Identifier: MIT
package main

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

type WindowsPostureCollectReqGo struct {
	Target                string            `json:"target"`
	Username              string            `json:"username,omitempty"`
	Password              string            `json:"password,omitempty"`
	BearerToken           string            `json:"bearer_token,omitempty"`
	AuthMode              string            `json:"auth_mode,omitempty"` // "auto" | "kerberos" | "ntlmv2" | "basic"
	Realm                 string            `json:"realm,omitempty"`
	KdcHostPort           string            `json:"kdc_host_port,omitempty"`
	Aes256Hex             string            `json:"aes256_key_hex,omitempty"`
	ProxyURL              string            `json:"proxy_url,omitempty"`
	VHostIPMap            map[string]string `json:"vhost_ip_map,omitempty"`
	InScopeHosts          []string          `json:"in_scope_hosts,omitempty"`
	OutOfScope            []string          `json:"out_of_scope,omitempty"`
	VerifyTLS             bool              `json:"verify_tls"`
	ExpectedHostKeySHA256 string            `json:"expected_hostkey_sha256,omitempty"`
	TimeoutMs             int               `json:"timeout_ms,omitempty"`
}

type WindowsPostureCollectReportGo struct {
	ABI              int                       `json:"abi"`
	OK               bool                      `json:"ok"`
	AssetURI         string                    `json:"asset_uri"`
	Host             string                    `json:"host"`
	Port             int                       `json:"port"`
	UseTLS           bool                      `json:"use_tls"`
	AuthProtocolUsed string                    `json:"auth_protocol_used,omitempty"`
	ProductName      string                    `json:"product_name,omitempty"`
	BuildBranch      string                    `json:"build_branch,omitempty"`
	BuildLabEx       string                    `json:"build_lab_ex,omitempty"`
	RebootPending    bool                      `json:"reboot_pending,omitempty"`
	BuildMajor       int                       `json:"build_major"`
	UBR              int                       `json:"ubr"`
	InstalledKBs     []string                  `json:"installed_kbs,omitempty"`
	InstalledApps    []InstalledSoftwareItemGo `json:"installed_apps,omitempty"`
	Registry         map[string]string         `json:"registry,omitempty"`
	Error            string                    `json:"error,omitempty"`
}

type NetOsPostureCollectReqGo struct {
	Target       string            `json:"target"`
	ConfigPath   string            `json:"config_path,omitempty"`
	VendorHint   string            `json:"vendor_hint,omitempty"`
	Username     string            `json:"username,omitempty"`
	Password     string            `json:"password,omitempty"`
	ApiToken     string            `json:"api_token,omitempty"`
	ProxyURL     string            `json:"proxy_url,omitempty"`
	VHostIPMap   map[string]string `json:"vhost_ip_map,omitempty"`
	InScopeHosts []string          `json:"in_scope_hosts,omitempty"`
	OutOfScope   []string          `json:"out_of_scope,omitempty"`
	VerifyTLS             bool              `json:"verify_tls"`
	ExpectedHostKeySHA256 string            `json:"expected_hostkey_sha256,omitempty"`
	TimeoutMs             int               `json:"timeout_ms,omitempty"`
}

type NetOsPostureCollectReportGo struct {
	ABI           int    `json:"abi"`
	OK            bool   `json:"ok"`
	AssetURI      string `json:"asset_uri"`
	Host          string `json:"host"`
	Port          int    `json:"port"`
	VendorFamily  string `json:"vendor_family,omitempty"`
	Model         string `json:"model,omitempty"`
	VersionBanner string `json:"version_banner,omitempty"`
	ConfigText    string `json:"config_text,omitempty"`
	Error         string `json:"error,omitempty"`
}

const readonlyWsmanEnumerateEnvelopeGo = `<?xml version="1.0" encoding="UTF-8"?>` +
	`<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" ` +
	`xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" ` +
	`xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" ` +
	`xmlns:n="http://schemas.xmlsoap.org/ws/2004/09/enumeration">` +
	`<s:Header>` +
	`<a:Action s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/09/enumeration/Enumerate</a:Action>` +
	`<w:ResourceURI s:mustUnderstand="true">http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/*</w:ResourceURI>` +
	`<a:MessageID>uuid:00000000-0000-0000-0000-50EC72E15001</a:MessageID>` +
	`<a:ReplyTo><a:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>` +
	`</s:Header>` +
	`<s:Body><n:Enumerate>` +
	`<w:OptimizeEnumeration/><w:MaxElements>128</w:MaxElements>` +
	`<w:Filter Dialect="http://schemas.microsoft.com/wbem/wsman/1/WQL">` +
	`SELECT Caption, Version, BuildNumber FROM Win32_OperatingSystem` +
	`</w:Filter>` +
	`</n:Enumerate></s:Body></s:Envelope>`

var canonicalWinCisRegKeysGo = map[string]string{
	"smb1":                     "SMB1",
	"runasppl":                 "RunAsPPL",
	"lmcompatibilitylevel":     "LmCompatibilityLevel",
	"alwaysinstallelevated":    "AlwaysInstallElevated",
	"userauthentication":       "UserAuthentication",
	"fdenytsconnections":       "fDenyTSConnections",
	"uselogoncredential":       "UseLogonCredential",
	"enablelua":                "EnableLua",
	"limitblankpassworduse":    "LimitBlankPasswordUse",
	"requiresecuritysignature":    "RequireSecuritySignature",
	"ldapserverintegrity":         "LDAPServerIntegrity",
	"rebootpending":               "RebootPending",
	"cbsrebootpending":            "CBSRebootPending",
	"pendingfilerenameoperations": "PendingFileRenameOperations",
}

func bracketBareIPv6AuthorityGo(rest string) string {
	hp := rest
	tail := ""
	if sl := strings.IndexByte(rest, '/'); sl >= 0 {
		hp = rest[:sl]
		tail = rest[sl:]
	}
	uinfo := ""
	hostCand := hp
	if at := strings.LastIndexByte(hp, '@'); at >= 0 {
		uinfo = hp[:at+1]
		hostCand = hp[at+1:]
	}
	if !strings.HasPrefix(hostCand, "[") && strings.Count(hostCand, ":") >= 2 && net.ParseIP(hostCand) != nil {
		return uinfo + "[" + hostCand + "]" + tail
	}
	return rest
}

func parseWinrmEndpointTargetGo(raw string) (string, string, string, int, string, bool, error) {
	t := strings.TrimSpace(raw)
	if t == "" {
		return "", "", "", 0, "", false, errors.New("empty_winrm_target")
	}
	useTLS := true
	norm := t
	low := strings.ToLower(t)
	switch {
	case strings.HasPrefix(low, "winrms://"):
		useTLS = true
		norm = "https://" + bracketBareIPv6AuthorityGo(t[len("winrms://"):])
	case strings.HasPrefix(low, "winrm://"):
		useTLS = false
		norm = "http://" + bracketBareIPv6AuthorityGo(t[len("winrm://"):])
	case strings.HasPrefix(low, "https://"):
		useTLS = true
		norm = "https://" + bracketBareIPv6AuthorityGo(t[len("https://"):])
	case strings.HasPrefix(low, "http://"):
		useTLS = false
		norm = "http://" + bracketBareIPv6AuthorityGo(t[len("http://"):])
	default:
		useTLS = true
		norm = "https://" + bracketBareIPv6AuthorityGo(t)
	}
	u, err := url.Parse(norm)
	if err != nil || u == nil || u.Hostname() == "" {
		return "", "", "", 0, "", false, errors.New("invalid_winrm_target")
	}
	hostOnly := normalizeHostTokenGo(strings.Trim(u.Hostname(), "[]"))
	if hostOnly == "" {
		return "", "", "", 0, "", false, errors.New("empty_winrm_hostname")
	}
	portNum := 5986
	if !useTLS {
		portNum = 5985
	}
	if u.Port() != "" {
		p, pErr := strconv.Atoi(u.Port())
		if pErr != nil || p < 1 || p > 65535 {
			return "", "", "", 0, "", false, errors.New("invalid_winrm_port")
		}
		portNum = p
	}
	epPath := u.EscapedPath()
	if epPath == "" || epPath == "/" {
		epPath = "/wsman"
	}
	httpSch := "https"
	assetSch := "winrms"
	if !useTLS {
		httpSch = "http"
		assetSch = "winrm"
	}
	hp := net.JoinHostPort(hostOnly, strconv.Itoa(portNum))
	httpURL := httpSch + "://" + hp + epPath
	assetURI := assetSch + "://" + hp
	return httpURL, assetURI, hostOnly, portNum, epPath, useTLS, nil
}

func buildScopedCollectorHttpClientGo(
	baseOriginURL string,
	hostOnly string,
	rawProxy string,
	inScope []string,
	outScope []string,
	vhostMap map[string]string,
	verifyTLS bool,
	timeoutMs int,
) (*http.Client, *http.Transport, error) {
	pxClean := strings.TrimSpace(rawProxy)
	if pxClean == "" {
		pxClean = getSocketProxyUrlGo()
	}
	if pxClean != "" {
		if _, _, _, ok := parseValidatedProxyUrlGo(pxClean); !ok {
			return nil, nil, errors.New("invalid_proxy_url")
		}
	}
	tMs := timeoutMs
	if tMs < 400 || tMs > 30000 {
		tMs = 6000
	}
	tDur := time.Duration(tMs) * time.Millisecond
	dialer := &net.Dialer{Timeout: 4 * time.Second, KeepAlive: 8 * time.Second}
	dialFn, px, hasProxy, allowLoopback, _ := buildScopedSafeDialContextGo(
		dialer, pxClean, inScope, outScope, []string{baseOriginURL}, vhostMap,
	)
	hop0 := inScope
	if len(hop0) == 0 && hostOnly != "" && !strings.HasSuffix(hostOnly, ".internal") {
		hop0 = []string{hostOnly}
	}
	if isUnsafeTargetReconGo(baseOriginURL, hop0, outScope, allowLoopback, hasProxy) {
		return nil, nil, errors.New("target_blocked_by_scope_or_ssrf")
	}
	tr := &http.Transport{
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: !verifyTLS},
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          4,
		MaxIdleConnsPerHost:   2,
		IdleConnTimeout:       5 * time.Second,
		TLSHandshakeTimeout:   4 * time.Second,
		ResponseHeaderTimeout: tDur,
		DialContext:           dialFn,
	}
	configureTransportProxyFailClosedGo(tr, px)
	cli := &http.Client{
		Transport: tr,
		Timeout:   tDur + (2 * time.Second),
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return cli, tr, nil
}

func parseWsmanSoapPostureXmlGo(xmlBytes []byte, rep *WindowsPostureCollectReportGo) {
	dec := xml.NewDecoder(bytes.NewReader(xmlBytes))
	var curElem string
	var curKeyAttr string
	inReg := false
	inApp := false
	var appName, appVer, appPub string
	seenKBs := make(map[string]struct{})
	seenApps := make(map[string]struct{})
	for _, ex := range rep.InstalledApps {
		seenApps[strings.ToLower(ex.DisplayName+"|"+ex.DisplayVersion+"|"+ex.Publisher)] = struct{}{}
	}
	addApp := func(dn, dv, pub string) {
		dn = strings.TrimSpace(dn)
		dv = strings.TrimSpace(dv)
		pub = strings.TrimSpace(pub)
		if dn == "" || dv == "" {
			return
		}
		k := strings.ToLower(dn + "|" + dv + "|" + pub)
		if _, dup := seenApps[k]; !dup {
			seenApps[k] = struct{}{}
			rep.InstalledApps = append(rep.InstalledApps, InstalledSoftwareItemGo{
				DisplayName: dn, DisplayVersion: dv, Publisher: pub, Source: "winrm_wsman",
			})
		}
	}
	if rep.Registry == nil {
		rep.Registry = make(map[string]string)
	}

	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			localLow := strings.ToLower(strings.TrimSpace(t.Name.Local))
			curElem = localLow
			curKeyAttr = ""
			if localLow == "registry" {
				inReg = true
			}
			if localLow == "software" || localLow == "installedapp" || localLow == "win32_product" {
				inApp = true
				appName, appVer, appPub = "", "", ""
				for _, attr := range t.Attr {
					al := strings.ToLower(attr.Name.Local)
					av := strings.TrimSpace(attr.Value)
					switch al {
					case "name", "displayname":
						appName = av
					case "version", "displayversion":
						appVer = av
					case "publisher", "vendor":
						appPub = av
					}
				}
				if appName != "" && appVer != "" {
					addApp(appName, appVer, appPub)
				}
			}
			for _, attr := range t.Attr {
				al := strings.ToLower(attr.Name.Local)
				if al == "name" || al == "key" {
					curKeyAttr = strings.TrimSpace(attr.Value)
				}
			}
		case xml.EndElement:
			localLow := strings.ToLower(strings.TrimSpace(t.Name.Local))
			if localLow == "registry" {
				inReg = false
			}
			if localLow == "software" || localLow == "installedapp" || localLow == "win32_product" {
				addApp(appName, appVer, appPub)
				inApp = false
				appName, appVer, appPub = "", "", ""
			}
			curElem = ""
			curKeyAttr = ""
		case xml.CharData:
			val := strings.TrimSpace(string(t))
			if val == "" || curElem == "" {
				continue
			}
			if inApp {
				switch curElem {
				case "displayname", "name":
					appName = val
				case "displayversion", "version":
					appVer = val
				case "publisher", "vendor":
					appPub = val
				}
				continue
			}
			if inReg && curElem != "registry" {
				regKey := curElem
				if curKeyAttr != "" {
					regKey = strings.ToLower(curKeyAttr)
				}
				if canon, ok := canonicalWinCisRegKeysGo[regKey]; ok {
					rep.Registry[canon] = val
				} else if curKeyAttr != "" {
					rep.Registry[curKeyAttr] = val
				}
				continue
			}
			switch curElem {
			case "caption", "productname", "osname":
				if rep.ProductName == "" {
					rep.ProductName = val
				}
			case "buildnumber", "currentbuildnumber", "currentbuild":
				if n, nErr := strconv.Atoi(val); nErr == nil && n > 0 {
					rep.BuildMajor = n
				}
			case "ubr", "revision", "updatebuildrevision":
				if n, nErr := strconv.Atoi(val); nErr == nil && n >= 0 {
					rep.UBR = n
				}
			case "buildbranch", "servicingbranch":
				up := strings.ToUpper(strings.TrimSpace(val))
				if up == "LDR" || up == "QFE" || up == "HOTPATCH" {
					rep.BuildBranch = "LDR"
				} else if up == "GDR" {
					rep.BuildBranch = "GDR"
				}
			case "buildlabex", "buildlab":
				if rep.BuildLabEx == "" {
					rep.BuildLabEx = val
				}
			case "rebootpending", "cbsrebootpending":
				if parseWinPendingFlagGo(val) {
					rep.RebootPending = true
					rep.Registry["RebootPending"] = "1"
				}
			case "pendingfilerenameoperations":
				vl := strings.ToLower(normalizeWinRegValMsrcGo(val))
				if vl != "" && vl != "0" {
					rep.RebootPending = true
					rep.Registry["PendingFileRenameOperations"] = val
				}
			case "version":
				// e.g. 10.0.20348.2402
				parts := strings.Split(val, ".")
				if len(parts) >= 3 && rep.BuildMajor == 0 {
					if bNum, bErr := strconv.Atoi(parts[2]); bErr == nil && bNum > 0 {
						rep.BuildMajor = bNum
					}
				}
				if len(parts) >= 4 && rep.UBR == 0 {
					if uNum, uErr := strconv.Atoi(parts[3]); uErr == nil && uNum >= 0 {
						rep.UBR = uNum
					}
				}
			case "hotfixid", "kb", "packagekb":
				kbUp := strings.ToUpper(strings.TrimSpace(val))
				if !strings.HasPrefix(kbUp, "KB") && len(kbUp) >= 6 {
					allDigits := true
					for i := 0; i < len(kbUp); i++ {
						if kbUp[i] < '0' || kbUp[i] > '9' {
							allDigits = false
							break
						}
					}
					if allDigits {
						kbUp = "KB" + kbUp
					}
				}
				if strings.HasPrefix(kbUp, "KB") {
					if _, dup := seenKBs[kbUp]; !dup {
						seenKBs[kbUp] = struct{}{}
						rep.InstalledKBs = append(rep.InstalledKBs, kbUp)
					}
				}
			default:
				if canon, ok := canonicalWinCisRegKeysGo[curElem]; ok {
					rep.Registry[canon] = val
				}
			}
		}
	}
	for rk, rv := range rep.Registry {
		kl := strings.ToLower(strings.TrimSpace(rk))
		if (kl == "rebootpending" || kl == "cbsrebootpending") && parseWinPendingFlagGo(rv) {
			rep.RebootPending = true
		} else if kl == "pendingfilerenameoperations" {
			vl := strings.ToLower(normalizeWinRegValMsrcGo(rv))
			if vl != "" && vl != "0" {
				rep.RebootPending = true
			}
		}
	}
	if rep.BuildMajor > 0 && rep.BuildBranch == "" {
		effB := normalizeWinServicingBuildGo(rep.BuildMajor, rep.ProductName)
		role := detectWinEditionRoleGo(rep.ProductName, effB, rep.UBR)
		rep.BuildBranch = detectHostServicingBranchGo(effB, rep.UBR, role, "", rep.BuildLabEx)
	}
}

func CollectWindowsPostureGo(req WindowsPostureCollectReqGo) WindowsPostureCollectReportGo {
	rep := WindowsPostureCollectReportGo{ABI: 1000, Registry: make(map[string]string)}
	httpURL, assetURI, hostOnly, portNum, _, useTLS, pErr := parseWinrmEndpointTargetGo(req.Target)
	if pErr != nil {
		rep.Error = pErr.Error()
		return rep
	}
	rep.AssetURI = assetURI
	rep.Host = hostOnly
	rep.Port = portNum
	rep.UseTLS = useTLS

	sch := "https"
	if !useTLS {
		sch = "http"
	}
	originURL := sch + "://" + net.JoinHostPort(hostOnly, strconv.Itoa(portNum))
	cli, tr, cErr := buildScopedCollectorHttpClientGo(
		originURL, hostOnly, req.ProxyURL, req.InScopeHosts, req.OutOfScope, req.VHostIPMap, req.VerifyTLS, req.TimeoutMs,
	)
	if cErr != nil {
		rep.Error = cErr.Error()
		return rep
	}
	defer tr.CloseIdleConnections()

	isCleartextRemote := !useTLS && !isLoopbackHostOrIPGo(hostOnly)
	if isCleartextRemote && strings.TrimSpace(req.BearerToken) != "" {
		rep.Error = "cleartext_winrm_refused_for_bearer_token"
		return rep
	}
	var bodyBytes []byte
	authMode := strings.ToLower(strings.TrimSpace(req.AuthMode))
	if authMode == "" {
		authMode = "auto"
	}
	dom, usr := splitDomainAndUserCredGo(req.Username, req.Realm)
	realm := strings.TrimSpace(req.Realm)
	if realm == "" {
		realm = dom
	}
	tryKrb := authMode == "kerberos" || (authMode == "auto" && (strings.TrimSpace(req.KdcHostPort) != "" || strings.TrimSpace(req.Aes256Hex) != ""))
	krbDone := false
	if tryKrb && usr != "" {
		krbTok, krbSign, kErr := BuildSpnegoKerberosApReqTokenGo(
			KerberosAuthSpecGo{
				Realm:       realm,
				KdcHostPort: req.KdcHostPort,
				Principal:   usr,
				Password:    req.Password,
				Aes256Hex:   req.Aes256Hex,
				TargetSPN:   "http/" + hostOnly,
				ProxyURL:    req.ProxyURL,
				TimeoutMs:   req.TimeoutMs,
			},
			hostOnly, req.InScopeHosts, req.OutOfScope,
		)
		wipeBytesGo(krbSign[:])
		if kErr != nil {
			if authMode == "kerberos" {
				rep.Error = kErr.Error()
				return rep
			}
		} else {
			kReq, rErr := http.NewRequest(http.MethodPost, httpURL, strings.NewReader(readonlyWsmanEnumerateEnvelopeGo))
			if rErr != nil {
				rep.Error = rErr.Error()
				return rep
			}
			kReq.Header.Set("Content-Type", "application/soap+xml;charset=UTF-8")
			kReq.Header.Set("User-Agent", "Microsoft WinRM Client")
			kReq.Header.Set("Authorization", "Negotiate "+base64.StdEncoding.EncodeToString(krbTok))
			kResp, dErr := cli.Do(kReq)
			if dErr != nil {
				rep.Error = dErr.Error()
				return rep
			}
			bK, _ := io.ReadAll(io.LimitReader(kResp.Body, 2*1024*1024))
			_ = kResp.Body.Close()
			if kResp.StatusCode != http.StatusOK {
				rep.Error = fmt.Sprintf("winrm_kerberos_http_%d", kResp.StatusCode)
				return rep
			}
			bodyBytes = bK
			rep.AuthProtocolUsed = "kerberos_v5_aes256"
			krbDone = true
		}
	}

	preferSpnego := isCleartextRemote || authMode == "ntlmv2" || authMode == "ntlm" || authMode == "spnego"
	if !krbDone && preferSpnego && strings.TrimSpace(req.BearerToken) == "" && (req.Username != "" || req.Password != "") {
		scSp, bSp, spErr := doWinrmSpnegoNegotiateGo(cli, httpURL, readonlyWsmanEnumerateEnvelopeGo, req.Username, req.Password)
		if spErr != nil {
			rep.Error = spErr.Error()
			return rep
		}
		if scSp != http.StatusOK {
			rep.Error = fmt.Sprintf("winrm_spnego_http_%d", scSp)
			return rep
		}
		bodyBytes = bSp
		rep.AuthProtocolUsed = "ntlmv2_spnego"
	} else if !krbDone {
		hReq, rErr := http.NewRequest(http.MethodPost, httpURL, strings.NewReader(readonlyWsmanEnumerateEnvelopeGo))
		if rErr != nil {
			rep.Error = rErr.Error()
			return rep
		}
		hReq.Header.Set("Content-Type", "application/soap+xml;charset=UTF-8")
		hReq.Header.Set("User-Agent", "Microsoft WinRM Client")
		if strings.TrimSpace(req.BearerToken) != "" {
			hReq.Header.Set("Authorization", "Bearer "+strings.TrimSpace(req.BearerToken))
		} else if req.Username != "" || req.Password != "" {
			b64 := base64.StdEncoding.EncodeToString([]byte(req.Username + ":" + req.Password))
			hReq.Header.Set("Authorization", "Basic "+b64)
		}

		resp, dErr := cli.Do(hReq)
		if dErr != nil {
			rep.Error = dErr.Error()
			return rep
		}
		if resp.StatusCode == http.StatusUnauthorized && (req.Username != "" || req.Password != "") {
			wwwAuth := strings.ToLower(strings.Join(resp.Header.Values("WWW-Authenticate"), " "))
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 65536))
			_ = resp.Body.Close()
			if strings.Contains(wwwAuth, "negotiate") || strings.Contains(wwwAuth, "ntlm") {
				scSp, bSp, spErr := doWinrmSpnegoNegotiateGo(cli, httpURL, readonlyWsmanEnumerateEnvelopeGo, req.Username, req.Password)
				if spErr != nil {
					rep.Error = spErr.Error()
					return rep
				}
				if scSp != http.StatusOK {
					rep.Error = fmt.Sprintf("winrm_spnego_http_%d", scSp)
					return rep
				}
				bodyBytes = bSp
				rep.AuthProtocolUsed = "ntlmv2_spnego"
			} else {
				rep.Error = "winrm_http_401"
				return rep
			}
		} else {
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				rep.Error = fmt.Sprintf("winrm_http_%d", resp.StatusCode)
				return rep
			}
			var ioErr error
			bodyBytes, ioErr = io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
			if ioErr != nil {
				rep.Error = ioErr.Error()
				return rep
			}
			if rep.AuthProtocolUsed == "" {
				rep.AuthProtocolUsed = "http_basic_or_bearer"
			}
		}
	}
	parseWsmanSoapPostureXmlGo(bodyBytes, &rep)
	if rep.BuildMajor <= 0 && rep.ProductName == "" && len(rep.InstalledKBs) == 0 && len(rep.Registry) == 0 && len(rep.InstalledApps) == 0 {
		rep.Error = "winrm_empty_posture_payload"
		return rep
	}
	rep.OK = true
	return rep
}

func CollectWindowsPostureFromBytesGo(raw []byte) (WindowsPostureCollectReportGo, error) {
	var req WindowsPostureCollectReqGo
	if err := json.Unmarshal(raw, &req); err != nil {
		return WindowsPostureCollectReportGo{ABI: 1000, Error: err.Error()}, err
	}
	return CollectWindowsPostureGo(req), nil
}

func CollectWindowsPostureFromFileGo(path string) (WindowsPostureCollectReportGo, error) {
	var raw []byte
	var err error
	if strings.TrimSpace(path) == "-" {
		raw, err = io.ReadAll(io.LimitReader(os.Stdin, 4*1024*1024))
	} else {
		raw, _, err = readBoundedRegularFileGo(path, 4*1024*1024)
	}
	if err != nil {
		return WindowsPostureCollectReportGo{ABI: 1000, Error: err.Error()}, err
	}
	return CollectWindowsPostureFromBytesGo(raw)
}

func parseNetOsEndpointTargetGo(raw string, hint string) (string, string, string, string, int, error) {
	t := strings.TrimSpace(raw)
	if t == "" {
		return "", "", "", "", 0, errors.New("empty_netos_target")
	}
	fam := strings.ToLower(strings.TrimSpace(hint))
	rest := t
	for _, pfx := range []string{"panos://", "fortios://", "iosxe://", "junos://", "netos://"} {
		if strings.HasPrefix(strings.ToLower(rest), pfx) {
			if fam == "" {
				fam = strings.TrimSuffix(pfx, "://")
			}
			rest = rest[len(pfx):]
			break
		}
	}
	if fam == "netos" {
		fam = ""
	}
	httpSch := "https"
	lowRest := strings.ToLower(rest)
	if strings.HasPrefix(lowRest, "ssh://") {
		httpSch = "ssh"
		rest = rest[len("ssh://"):]
	} else if strings.HasPrefix(lowRest, "http://") {
		httpSch = "http"
		rest = rest[len("http://"):]
	} else if strings.HasPrefix(lowRest, "https://") {
		httpSch = "https"
		rest = rest[len("https://"):]
	}
	parseSch := httpSch
	if parseSch == "ssh" {
		parseSch = "https"
	}
	u, err := url.Parse(parseSch + "://" + bracketBareIPv6AuthorityGo(rest))
	if err != nil || u == nil || u.Hostname() == "" {
		return "", "", "", "", 0, errors.New("invalid_netos_target")
	}
	hostOnly := normalizeHostTokenGo(strings.Trim(u.Hostname(), "[]"))
	if hostOnly == "" {
		return "", "", "", "", 0, errors.New("empty_netos_hostname")
	}
	portNum := 443
	if httpSch == "http" {
		portNum = 80
	} else if httpSch == "ssh" {
		portNum = 22
	}
	if u.Port() != "" {
		p, pErr := strconv.Atoi(u.Port())
		if pErr != nil || p < 1 || p > 65535 {
			return "", "", "", "", 0, errors.New("invalid_netos_port")
		}
		portNum = p
	}
	hp := net.JoinHostPort(hostOnly, strconv.Itoa(portNum))
	originURL := httpSch + "://" + hp
	assetSch := fam
	if assetSch == "" {
		assetSch = "netos"
	}
	assetURI := assetSch + "://" + hp
	return fam, originURL, assetURI, hostOnly, portNum, nil
}

func extractXmlTagTextGo(xmlStr string, tag string) string {
	low := asciiLowerBytesStrGo(xmlStr)
	tagLow := asciiLowerBytesStrGo(tag)
	openT := "<" + tagLow + ">"
	closeT := "</" + tagLow + ">"
	i1 := strings.Index(low, openT)
	if i1 < 0 || i1+len(openT) > len(xmlStr) {
		return ""
	}
	after := xmlStr[i1+len(openT):]
	afterLow := low[i1+len(openT):]
	i2 := strings.Index(afterLow, closeT)
	if i2 < 0 || i2 > len(after) {
		return ""
	}
	return strings.TrimSpace(after[:i2])
}

func CollectNetOsPostureGo(req NetOsPostureCollectReqGo) NetOsPostureCollectReportGo {
	rep := NetOsPostureCollectReportGo{ABI: 1000}
	if strings.TrimSpace(req.ConfigPath) != "" {
		rawCfg, _, err := readBoundedRegularFileGo(strings.TrimSpace(req.ConfigPath), 4*1024*1024)
		if err != nil {
			rep.Error = err.Error()
			return rep
		}
		rep.OK = true
		rep.AssetURI = "netos://" + strings.TrimSpace(req.ConfigPath)
		rep.Host = strings.TrimSpace(req.Target)
		if rep.Host == "" {
			rep.Host = "netos-snapshot"
		}
		rep.VendorFamily = strings.ToLower(strings.TrimSpace(req.VendorHint))
		rep.ConfigText = string(rawCfg)
		return rep
	}

	fam, originURL, assetURI, hostOnly, portNum, pErr := parseNetOsEndpointTargetGo(req.Target, req.VendorHint)
	if pErr != nil {
		rep.Error = pErr.Error()
		return rep
	}
	rep.AssetURI = assetURI
	rep.Host = hostOnly
	rep.Port = portNum
	rep.VendorFamily = fam

	if strings.HasPrefix(originURL, "ssh://") || portNum == 22 {
		sshRep := CollectSshPostureGo(SshPostureCollectReqGo{
			Target:                "ssh://" + net.JoinHostPort(hostOnly, strconv.Itoa(portNum)),
			Username:              req.Username,
			Password:              req.Password,
			ExpectedHostKeySHA256: req.ExpectedHostKeySHA256,
			Mode:                  "netos",
			VendorHint:            fam,
			ProxyURL:              req.ProxyURL,
			VHostIPMap:            req.VHostIPMap,
			InScopeHosts:          req.InScopeHosts,
			OutOfScope:            req.OutOfScope,
			TimeoutMs:             req.TimeoutMs,
		})
		if !sshRep.OK {
			rep.Error = sshRep.Error
			return rep
		}
		rep.OK = true
		if sshRep.VendorFamily != "" {
			rep.VendorFamily = sshRep.VendorFamily
		}
		rep.VersionBanner = sshRep.VersionBanner
		rep.ConfigText = sshRep.ConfigText
		return rep
	}

	if strings.HasPrefix(originURL, "http://") && !isLoopbackHostOrIPGo(hostOnly) &&
		(strings.TrimSpace(req.ApiToken) != "" || req.Username != "" || req.Password != "") {
		rep.Error = "cleartext_http_refused_for_netos_credentials"
		return rep
	}

	cli, tr, cErr := buildScopedCollectorHttpClientGo(
		originURL, hostOnly, req.ProxyURL, req.InScopeHosts, req.OutOfScope, req.VHostIPMap, req.VerifyTLS, req.TimeoutMs,
	)
	if cErr != nil {
		rep.Error = cErr.Error()
		return rep
	}
	defer tr.CloseIdleConnections()

	doGet := func(pathAndQuery string, acceptHdr string) (int, string, error) {
		r, err := http.NewRequest(http.MethodGet, originURL+pathAndQuery, nil)
		if err != nil {
			return 0, "", err
		}
		r.Header.Set("User-Agent", defaultReconChromeUA)
		if acceptHdr != "" {
			r.Header.Set("Accept", acceptHdr)
		}
		tok := strings.TrimSpace(req.ApiToken)
		if tok != "" {
			r.Header.Set("Authorization", "Bearer "+tok)
			if fam == "" || fam == "panos" {
				r.Header.Set("X-PAN-KEY", tok)
			}
		} else if req.Username != "" || req.Password != "" {
			b64 := base64.StdEncoding.EncodeToString([]byte(req.Username + ":" + req.Password))
			r.Header.Set("Authorization", "Basic "+b64)
		}
		resp, dErr := cli.Do(r)
		if dErr != nil {
			return 0, "", dErr
		}
		defer resp.Body.Close()
		b, ioErr := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
		if ioErr != nil {
			return resp.StatusCode, "", ioErr
		}
		return resp.StatusCode, string(b), nil
	}

	// 1. Palo Alto PAN-OS XML API
	if fam == "panos" || fam == "" {
		scV, bodyV, errV := doGet("/api/?type=version", "application/xml")
		if errV != nil && fam == "panos" {
			rep.Error = errV.Error()
			return rep
		}
		if scV == http.StatusOK && strings.Contains(strings.ToLower(bodyV), "<sw-version>") {
			swVer := extractXmlTagTextGo(bodyV, "sw-version")
			mdl := extractXmlTagTextGo(bodyV, "model")
			rep.VendorFamily = "panos"
			rep.Model = mdl
			rep.VersionBanner = "PAN-OS " + swVer
			scC, bodyC, _ := doGet("/api/?type=config&action=show", "application/xml")
			if scC == http.StatusOK {
				rep.ConfigText = bodyC
			} else {
				rep.ConfigText = bodyV
			}
			rep.OK = true
			return rep
		}
	}

	// 2. Fortinet FortiOS REST API
	if fam == "fortios" || fam == "" {
		scF, bodyF, errF := doGet("/api/v2/monitor/system/status", "application/json")
		if errF != nil && fam == "fortios" {
			rep.Error = errF.Error()
			return rep
		}
		if scF == http.StatusOK && strings.Contains(strings.ToLower(bodyF), "version") {
			var fDoc map[string]any
			if json.Unmarshal([]byte(bodyF), &fDoc) == nil {
				verS, _ := fDoc["version"].(string)
				if verS == "" {
					if resMap, ok := fDoc["results"].(map[string]any); ok {
						verS, _ = resMap["version"].(string)
						mdlS, _ := resMap["model_name"].(string)
						rep.Model = mdlS
					}
				}
				if verS != "" {
					rep.VendorFamily = "fortios"
					rep.VersionBanner = "FortiOS " + verS
					scB, bodyB, _ := doGet("/api/v2/monitor/system/config/backup?scope=global", "text/plain")
					if scB == http.StatusOK && strings.Contains(bodyB, "config system") {
						rep.ConfigText = bodyB
					}
					rep.OK = true
					return rep
				}
			}
		}
	}

	// 3. Cisco IOS-XE / JunOS RFC 8040 RESTCONF
	scR, bodyR, errR := doGet("/restconf/data/Cisco-IOS-XE-native:native", "application/yang-data+json")
	if errR != nil {
		rep.Error = errR.Error()
		return rep
	}
	if scR == http.StatusOK && len(strings.TrimSpace(bodyR)) > 2 {
		if rep.VendorFamily == "" {
			rep.VendorFamily = "iosxe"
		}
		rep.ConfigText = bodyR
		rep.OK = true
		return rep
	}

	rep.Error = fmt.Sprintf("netos_unrecognized_or_http_%d", scR)
	return rep
}

func CollectNetOsPostureFromBytesGo(raw []byte) (NetOsPostureCollectReportGo, error) {
	var req NetOsPostureCollectReqGo
	if err := json.Unmarshal(raw, &req); err != nil {
		return NetOsPostureCollectReportGo{ABI: 1000, Error: err.Error()}, err
	}
	return CollectNetOsPostureGo(req), nil
}

func CollectNetOsPostureFromFileGo(path string) (NetOsPostureCollectReportGo, error) {
	var raw []byte
	var err error
	if strings.TrimSpace(path) == "-" {
		raw, err = io.ReadAll(io.LimitReader(os.Stdin, 4*1024*1024))
	} else {
		raw, _, err = readBoundedRegularFileGo(path, 4*1024*1024)
	}
	if err != nil {
		return NetOsPostureCollectReportGo{ABI: 1000, Error: err.Error()}, err
	}
	return CollectNetOsPostureFromBytesGo(raw)
}
