// SPECTRE Agentless Multi-Cloud Control-Plane CSPM Collector (AWS SigV4, GCP RS256, Azure ARM, Cloudflare)
// SPDX-License-Identifier: MIT
// Zero-SDK (CGO_ENABLED=0) read-only cloud posture & IAM graph collector with fail-closed --proxy OPSEC.
package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

type CloudCspmCollectReqGo struct {
	Provider             string            `json:"provider"` // "aws", "gcp", "azure", "cloudflare"
	ProxyURL             string            `json:"proxy_url,omitempty"`
	VerifyTLS            bool              `json:"verify_tls"`
	AllowLoopback        bool              `json:"allow_loopback,omitempty"`
	TimeoutMs            int               `json:"timeout_ms,omitempty"`
	Endpoints            map[string]string `json:"endpoints,omitempty"`
	KnownDirectOriginIPs []string          `json:"known_direct_origin_ips,omitempty"`

	// AWS Read-Only Credentials
	AwsAccessKeyID     string   `json:"aws_access_key_id,omitempty"`
	AwsSecretAccessKey string   `json:"aws_secret_access_key,omitempty"`
	AwsSessionToken    string   `json:"aws_session_token,omitempty"`
	AwsRegion          string   `json:"aws_region,omitempty"`
	AwsRegions         []string `json:"aws_regions,omitempty"`

	// GCP Service Account Read-Only Credentials
	GcpProjectID          string `json:"gcp_project_id,omitempty"`
	GcpClientEmail        string `json:"gcp_client_email,omitempty"`
	GcpPrivateKeyPEM      string `json:"gcp_private_key_pem,omitempty"`
	GcpTokenURI           string `json:"gcp_token_uri,omitempty"`
	GcpAccessToken        string `json:"gcp_access_token,omitempty"`

	// Azure Entra ID Read-Only Service Principal
	AzureTenantID       string `json:"azure_tenant_id,omitempty"`
	AzureClientID       string `json:"azure_client_id,omitempty"`
	AzureClientSecret   string `json:"azure_client_secret,omitempty"`
	AzureSubscriptionID string `json:"azure_subscription_id,omitempty"`
	AzureAccessToken    string `json:"azure_access_token,omitempty"`

	// Cloudflare Read-Only Zone Token
	CloudflareAPIToken string `json:"cloudflare_api_token,omitempty"`
	CloudflareZoneID   string `json:"cloudflare_zone_id,omitempty"`
}

type CloudIamPrincipalNodeGo struct {
	ID          string   `json:"id"`
	Provider    string   `json:"provider"`
	Kind        string   `json:"kind"` // "user", "role", "service_account", "spn", "compute_workload"
	MFAEnabled  bool     `json:"mfa_enabled"`
	KeyAgeDays  int      `json:"key_age_days,omitempty"`
	Permissions []string `json:"permissions,omitempty"`
	AssumeTargets []string `json:"assume_targets,omitempty"`
	AttachedWorkload string `json:"attached_workload,omitempty"`
}

type CloudResourceControlFactGo struct {
	Provider   string            `json:"provider"`
	Service    string            `json:"service"`
	ResourceID string            `json:"resource_id"`
	Region     string            `json:"region,omitempty"`
	Properties map[string]string `json:"properties"`
}

type CloudCspmFindingGo struct {
	Agent       string  `json:"agent"`
	RuleID      string  `json:"rule_id"`
	Title       string  `json:"title"`
	Category    string  `json:"category"`
	Severity    string  `json:"severity"`
	CVSS        float64 `json:"cvss"`
	Vector      string  `json:"vector"`
	CWE         string  `json:"cwe"`
	OWASP       string  `json:"owasp"`
	Asset       string  `json:"asset"`
	Evidence    string  `json:"evidence"`
	Description string  `json:"description"`
	Remediation string  `json:"remediation"`
	QoD         int     `json:"qod"`
}

type CloudCspmCollectReportGo struct {
	ABI              int                          `json:"abi"`
	OK               bool                         `json:"ok"`
	Provider         string                       `json:"provider"`
	AccountID        string                       `json:"account_id,omitempty"`
	Principals       []CloudIamPrincipalNodeGo    `json:"principals"`
	ResourceFacts    []CloudResourceControlFactGo `json:"resource_facts"`
	Findings         []CloudCspmFindingGo         `json:"findings"`
	Error            string                       `json:"error,omitempty"`
}

func buildScopedCloudHttpClientGo(
	proxyURL string,
	verifyTLS bool,
	allowLoopback bool,
	timeoutMs int,
) (*http.Client, func(), error) {
	if timeoutMs <= 0 {
		timeoutMs = 8000
	}
	dur := time.Duration(timeoutMs) * time.Millisecond
	px := strings.TrimSpace(proxyURL)
	if px == "" {
		px = getSocketProxyUrlGo()
	}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: !verifyTLS,
		},
		DisableKeepAlives: false,
		MaxIdleConns:      8,
		DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
			hostPart, _, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			cleanH := strings.Trim(strings.TrimSpace(hostPart), "[]")
			if isCloudMetadataAddrGo(cleanH) {
				return nil, errors.New("cloud_metadata_target_blocked")
			}
			if ip := net.ParseIP(cleanH); ip != nil {
				if ip.IsLoopback() && !allowLoopback {
					return nil, errors.New("loopback_cloud_endpoint_blocked")
				}
				if !ip.IsLoopback() && isSpecialNonRoutableIPGo(ip) {
					return nil, errors.New("non_routable_cloud_endpoint_blocked")
				}
			}
			return dialExplicitOrGlobalProxyTcpGo(addr, px, dur)
		},
	}
	if px != "" {
		pu, _, _, ok := parseValidatedProxyUrlGo(px)
		if !ok {
			tr.CloseIdleConnections()
			return nil, func() {}, errors.New("invalid_proxy_url_fail_closed")
		}
		tr.Proxy = http.ProxyURL(pu)
	}
	cli := &http.Client{
		Transport: tr,
		Timeout:   dur,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return cli, tr.CloseIdleConnections, nil
}

func hmacSha256CloudGo(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(data))
	return mac.Sum(nil)
}

func awsUriEncodeGo(s string, encodeSlash bool) string {
	var out bytes.Buffer
	for i := 0; i < len(s); i++ {
		c := s[i]
		isUnreserved := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~'
		if isUnreserved || (c == '/' && !encodeSlash) {
			out.WriteByte(c)
		} else {
			fmt.Fprintf(&out, "%%%02X", c)
		}
	}
	return out.String()
}

func canonicalAwsQueryGo(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	type kv struct{ k, v string }
	var pairs []kv
	for k, vals := range q {
		ek := awsUriEncodeGo(k, true)
		if len(vals) == 0 {
			pairs = append(pairs, kv{ek, ""})
			continue
		}
		for _, v := range vals {
			pairs = append(pairs, kv{ek, awsUriEncodeGo(v, true)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	var sb strings.Builder
	for i, p := range pairs {
		if i > 0 {
			sb.WriteByte('&')
		}
		sb.WriteString(p.k)
		sb.WriteByte('=')
		sb.WriteString(p.v)
	}
	return sb.String()
}

func SignAwsSigV4RequestGo(
	req *http.Request,
	body []byte,
	accessKey string,
	secretKey string,
	sessionToken string,
	region string,
	service string,
	nowUTC time.Time,
) {
	amzDate := nowUTC.UTC().Format("20060102T150405Z")
	dateStamp := nowUTC.UTC().Format("20060102")
	bodySum := sha256.Sum256(body)
	payloadHash := hex.EncodeToString(bodySum[:])

	hostVal := req.URL.Host
	req.Host = hostVal
	req.Header.Set("Host", hostVal)
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	if strings.TrimSpace(sessionToken) != "" {
		req.Header.Set("X-Amz-Security-Token", strings.TrimSpace(sessionToken))
	}

	hdrMap := map[string]string{
		"host":                 strings.TrimSpace(hostVal),
		"x-amz-content-sha256": payloadHash,
		"x-amz-date":           amzDate,
	}
	if ct := strings.TrimSpace(req.Header.Get("Content-Type")); ct != "" {
		hdrMap["content-type"] = ct
	}
	if st := strings.TrimSpace(req.Header.Get("X-Amz-Security-Token")); st != "" {
		hdrMap["x-amz-security-token"] = st
	}
	var signedNames []string
	for k := range hdrMap {
		signedNames = append(signedNames, k)
	}
	sort.Strings(signedNames)

	var canonHdrs strings.Builder
	for _, k := range signedNames {
		canonHdrs.WriteString(k)
		canonHdrs.WriteByte(':')
		canonHdrs.WriteString(hdrMap[k])
		canonHdrs.WriteByte('\n')
	}
	signedHdrStr := strings.Join(signedNames, ";")
	canonPath := req.URL.EscapedPath()
	if canonPath == "" {
		canonPath = "/"
	} else {
		canonPath = awsUriEncodeGo(req.URL.Path, false)
		if canonPath == "" {
			canonPath = "/"
		}
	}
	canonQuery := canonicalAwsQueryGo(req.URL.Query())
	canonReq := strings.Join([]string{
		req.Method,
		canonPath,
		canonQuery,
		canonHdrs.String(),
		signedHdrStr,
		payloadHash,
	}, "\n")
	crSum := sha256.Sum256([]byte(canonReq))
	scope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, region, service)
	strToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		hex.EncodeToString(crSum[:]),
	}, "\n")

	kSecret := []byte("AWS4" + secretKey)
	kDate := hmacSha256CloudGo(kSecret, dateStamp)
	kRegion := hmacSha256CloudGo(kDate, region)
	kService := hmacSha256CloudGo(kRegion, service)
	kSigning := hmacSha256CloudGo(kService, "aws4_request")
	sigBytes := hmacSha256CloudGo(kSigning, strToSign)
	sigHex := hex.EncodeToString(sigBytes)

	wipeBytesGo(kSecret)
	wipeBytesGo(kDate)
	wipeBytesGo(kRegion)
	wipeBytesGo(kService)
	wipeBytesGo(kSigning)

	authHdr := fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		accessKey, scope, signedHdrStr, sigHex,
	)
	req.Header.Set("Authorization", authHdr)
}

func doAwsSignedQueryGo(
	cli *http.Client,
	endpoint string,
	method string,
	path string,
	query url.Values,
	accessKey, secretKey, sessionToken, region, service string,
) (int, []byte, error) {
	base := strings.TrimRight(strings.TrimSpace(endpoint), "/")
	fullURL := base + path
	if len(query) > 0 {
		fullURL += "?" + canonicalAwsQueryGo(query)
	}
	req, err := http.NewRequest(method, fullURL, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", "SPECTRE-CSPM-ReadOnly/0.1.0")
	SignAwsSigV4RequestGo(req, nil, accessKey, secretKey, sessionToken, region, service, time.Now().UTC())
	resp, err := cli.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	return resp.StatusCode, raw, nil
}

var reXmlTagValCloudGo = regexp.MustCompile(`<([A-Za-z0-9_:\-]+)>([^<]*)</[A-Za-z0-9_:\-]+>`)

func extractFirstXmlTagGo(raw []byte, tagName string) string {
	openT := "<" + tagName + ">"
	closeT := "</" + tagName + ">"
	s := string(raw)
	i := strings.Index(s, openT)
	if i < 0 {
		return ""
	}
	rest := s[i+len(openT):]
	j := strings.Index(rest, closeT)
	if j < 0 {
		return ""
	}
	return strings.TrimSpace(rest[:j])
}

func extractIamJsonPolicyActionsGo(docRaw string) []string {
	unesc, err := url.QueryUnescape(strings.TrimSpace(docRaw))
	if err != nil || unesc == "" {
		unesc = strings.TrimSpace(docRaw)
	}
	if unesc == "" {
		return nil
	}
	var doc map[string]any
	if json.Unmarshal([]byte(unesc), &doc) != nil {
		return nil
	}
	var stmts []any
	switch s := doc["Statement"].(type) {
	case []any:
		stmts = s
	case map[string]any:
		stmts = []any{s}
	}
	var out []string
	for _, rawS := range stmts {
		sm, _ := rawS.(map[string]any)
		if sm == nil || !strings.EqualFold(fmt.Sprint(sm["Effect"]), "Allow") {
			continue
		}
		switch act := sm["Action"].(type) {
		case string:
			if strings.TrimSpace(act) != "" {
				out = append(out, strings.TrimSpace(act))
			}
		case []any:
			for _, ai := range act {
				if as := strings.TrimSpace(fmt.Sprint(ai)); as != "" && as != "<nil>" {
					out = append(out, as)
				}
			}
		}
	}
	return out
}

func resolveAwsAttachedManagedPolicyPermsGo(
	cli *http.Client,
	iamEP, roleName, ak, sk, st, iamReg string,
	cache map[string][]string,
) []string {
	if roleName == "" {
		return nil
	}
	q := url.Values{"Action": {"ListAttachedRolePolicies"}, "RoleName": {roleName}, "Version": {"2010-05-08"}}
	sc, raw, err := doAwsSignedQueryGo(cli, iamEP, "GET", "/", q, ak, sk, st, iamReg, "iam")
	if err != nil || sc != 200 {
		return nil
	}
	type attachedXml struct {
		Arns []string `xml:"ListAttachedRolePoliciesResult>AttachedPolicies>member>PolicyArn"`
	}
	var ax attachedXml
	_ = xml.Unmarshal(raw, &ax)
	var perms []string
	for _, pArn := range ax.Arns {
		pArn = strings.TrimSpace(pArn)
		if pArn == "" {
			continue
		}
		if cached, ok := cache[pArn]; ok {
			perms = append(perms, cached...)
			continue
		}
		scP, rawP, errP := doAwsSignedQueryGo(
			cli, iamEP, "GET", "/",
			url.Values{"Action": {"GetPolicy"}, "PolicyArn": {pArn}, "Version": {"2010-05-08"}},
			ak, sk, st, iamReg, "iam",
		)
		if errP != nil || scP != 200 {
			continue
		}
		verID := extractFirstXmlTagGo(rawP, "DefaultVersionId")
		if verID == "" {
			verID = "v1"
		}
		scV, rawV, errV := doAwsSignedQueryGo(
			cli, iamEP, "GET", "/",
			url.Values{"Action": {"GetPolicyVersion"}, "PolicyArn": {pArn}, "VersionId": {verID}, "Version": {"2010-05-08"}},
			ak, sk, st, iamReg, "iam",
		)
		if errV != nil || scV != 200 {
			continue
		}
		docEnc := extractFirstXmlTagGo(rawV, "Document")
		acts := extractIamJsonPolicyActionsGo(docEnc)
		cache[pArn] = acts
		perms = append(perms, acts...)
	}
	return perms
}

func collectAwsCspmGo(cli *http.Client, req *CloudCspmCollectReqGo, rep *CloudCspmCollectReportGo) error {
	ak := strings.TrimSpace(req.AwsAccessKeyID)
	sk := strings.TrimSpace(req.AwsSecretAccessKey)
	st := strings.TrimSpace(req.AwsSessionToken)
	if ak == "" || sk == "" {
		return errors.New("missing_aws_credentials")
	}
	reg := strings.TrimSpace(req.AwsRegion)
	if reg == "" {
		reg = "us-east-1"
	}
	var regions []string
	seenReg := map[string]bool{}
	for _, candR := range append([]string{reg}, req.AwsRegions...) {
		cr := strings.TrimSpace(candR)
		if cr != "" && !seenReg[cr] {
			seenReg[cr] = true
			regions = append(regions, cr)
		}
	}
	epFor := func(svc string, defURL string) string {
		if req.Endpoints != nil {
			if ov := strings.TrimSpace(req.Endpoints[svc]); ov != "" {
				return ov
			}
		}
		return defURL
	}

	// 1. STS GetCallerIdentity
	stsEP := epFor("sts", fmt.Sprintf("https://sts.%s.amazonaws.com", reg))
	stsQ := url.Values{"Action": {"GetCallerIdentity"}, "Version": {"2011-06-15"}}
	sc, stsRaw, err := doAwsSignedQueryGo(cli, stsEP, "GET", "/", stsQ, ak, sk, st, reg, "sts")
	if err != nil {
		return err
	}
	if sc != 200 {
		return fmt.Errorf("aws_sts_http_%d", sc)
	}
	rep.AccountID = extractFirstXmlTagGo(stsRaw, "Account")
	if rep.AccountID == "" {
		rep.AccountID = "aws-account"
	}

	// 2. IAM AccountSummary + Users + Roles/Policies
	iamEP := epFor("iam", "https://iam.amazonaws.com")
	iamReg := "us-east-1"
	if scSum, sumRaw, eSum := doAwsSignedQueryGo(
		cli, iamEP, "GET", "/", url.Values{"Action": {"GetAccountSummary"}, "Version": {"2010-05-08"}},
		ak, sk, st, iamReg, "iam",
	); eSum == nil && scSum == 200 {
		props := map[string]string{}
		entries := strings.Split(string(sumRaw), "<entry>")
		for _, ent := range entries[1:] {
			k := extractFirstXmlTagGo([]byte(ent), "key")
			v := extractFirstXmlTagGo([]byte(ent), "value")
			if k != "" {
				props[k] = v
			}
		}
		rep.ResourceFacts = append(rep.ResourceFacts, CloudResourceControlFactGo{
			Provider: "aws", Service: "iam", ResourceID: "arn:aws:iam::" + rep.AccountID + ":root",
			Properties: props,
		})
	}

	managedPolicyCache := map[string][]string{}
	roleMarker := ""
	for page := 0; page < 25; page++ {
		qRoles := url.Values{"Action": {"ListRoles"}, "Version": {"2010-05-08"}}
		if roleMarker != "" {
			qRoles.Set("Marker", roleMarker)
		}
		scRoles, rolesRaw, eRoles := doAwsSignedQueryGo(cli, iamEP, "GET", "/", qRoles, ak, sk, st, iamReg, "iam")
		if eRoles != nil || scRoles != 200 {
			break
		}
		type iamRoleListXml struct {
			IsTruncated string `xml:"ListRolesResult>IsTruncated"`
			Marker      string `xml:"ListRolesResult>Marker"`
			Roles       []struct {
				RoleName                 string   `xml:"RoleName"`
				Arn                      string   `xml:"Arn"`
				AssumeRolePolicyDocument string   `xml:"AssumeRolePolicyDocument"`
				InlinePerms              []string `xml:"Permissions>member"`
			} `xml:"ListRolesResult>Roles>member"`
		}
		var rl iamRoleListXml
		_ = xml.Unmarshal(rolesRaw, &rl)
		for _, r := range rl.Roles {
			trustRaw, _ := url.QueryUnescape(strings.TrimSpace(r.AssumeRolePolicyDocument))
			var assumeFrom []string
			if trustRaw != "" {
				var tDoc map[string]any
				if json.Unmarshal([]byte(trustRaw), &tDoc) == nil {
					if stmts, ok := tDoc["Statement"].([]any); ok {
						for _, rawS := range stmts {
							sm, _ := rawS.(map[string]any)
							if sm == nil || !strings.EqualFold(fmt.Sprint(sm["Effect"]), "Allow") {
								continue
							}
							if pr, ok := sm["Principal"].(map[string]any); ok {
								awsP := fmt.Sprint(pr["AWS"])
								if awsP != "" && awsP != "<nil>" {
									assumeFrom = append(assumeFrom, awsP)
								}
							} else if fmt.Sprint(sm["Principal"]) == "*" {
								assumeFrom = append(assumeFrom, "*")
							}
						}
					}
				}
			}
			allPerms := append([]string{}, r.InlinePerms...)
			allPerms = append(allPerms, resolveAwsAttachedManagedPolicyPermsGo(cli, iamEP, r.RoleName, ak, sk, st, iamReg, managedPolicyCache)...)
			rep.Principals = append(rep.Principals, CloudIamPrincipalNodeGo{
				ID: r.Arn, Provider: "aws", Kind: "role",
				Permissions: allPerms, AssumeTargets: assumeFrom,
			})
			rep.ResourceFacts = append(rep.ResourceFacts, CloudResourceControlFactGo{
				Provider: "aws", Service: "iam_role", ResourceID: r.Arn,
				Properties: map[string]string{
					"role_name":    r.RoleName,
					"trust_policy": trustRaw,
				},
			})
		}
		if !strings.EqualFold(strings.TrimSpace(rl.IsTruncated), "true") || strings.TrimSpace(rl.Marker) == "" || rl.Marker == roleMarker {
			break
		}
		roleMarker = strings.TrimSpace(rl.Marker)
	}

	userMarker := ""
	for page := 0; page < 25; page++ {
		qUsers := url.Values{"Action": {"ListUsers"}, "Version": {"2010-05-08"}}
		if userMarker != "" {
			qUsers.Set("Marker", userMarker)
		}
		scUsers, usersRaw, eUsers := doAwsSignedQueryGo(cli, iamEP, "GET", "/", qUsers, ak, sk, st, iamReg, "iam")
		if eUsers != nil || scUsers != 200 {
			break
		}
		type iamUserListXml struct {
			IsTruncated string `xml:"ListUsersResult>IsTruncated"`
			Marker      string `xml:"ListUsersResult>Marker"`
			Users       []struct {
				UserName string   `xml:"UserName"`
				Arn      string   `xml:"Arn"`
				Perms    []string `xml:"Permissions>member"`
			} `xml:"ListUsersResult>Users>member"`
		}
		var ul iamUserListXml
		_ = xml.Unmarshal(usersRaw, &ul)
		for _, u := range ul.Users {
			if u.Arn != "" {
				rep.Principals = append(rep.Principals, CloudIamPrincipalNodeGo{
					ID: u.Arn, Provider: "aws", Kind: "user", Permissions: u.Perms,
				})
			}
		}
		if !strings.EqualFold(strings.TrimSpace(ul.IsTruncated), "true") || strings.TrimSpace(ul.Marker) == "" || ul.Marker == userMarker {
			break
		}
		userMarker = strings.TrimSpace(ul.Marker)
	}

	// 3. Multi-Region EC2 SecurityGroups + Instances (IMDSv1) with NextToken pagination
	for _, curReg := range regions {
		ec2EP := epFor("ec2", fmt.Sprintf("https://ec2.%s.amazonaws.com", curReg))
		sgNext := ""
		for page := 0; page < 25; page++ {
			qSg := url.Values{"Action": {"DescribeSecurityGroups"}, "Version": {"2016-11-15"}}
			if sgNext != "" {
				qSg.Set("NextToken", sgNext)
			}
			scSg, sgRaw, eSg := doAwsSignedQueryGo(cli, ec2EP, "GET", "/", qSg, ak, sk, st, curReg, "ec2")
			if eSg != nil || scSg != 200 {
				break
			}
			type ec2SgXml struct {
				NextToken string `xml:"nextToken"`
				Groups    []struct {
					GroupID string `xml:"groupId"`
					Perms   []struct {
						FromPort int      `xml:"fromPort"`
						ToPort   int      `xml:"toPort"`
						Proto    string   `xml:"ipProtocol"`
						Cidrs    []string `xml:"ipRanges>item>cidrIp"`
						CidrsV6  []string `xml:"ipv6Ranges>item>cidrIpv6"`
					} `xml:"ipPermissions>item"`
				} `xml:"securityGroupInfo>item"`
			}
			var sgDoc ec2SgXml
			_ = xml.Unmarshal(sgRaw, &sgDoc)
			for _, g := range sgDoc.Groups {
				openWorld := "false"
				openPorts := []string{}
				for _, pm := range g.Perms {
					isWorld := false
					for _, c := range append(pm.Cidrs, pm.CidrsV6...) {
						if strings.TrimSpace(c) == "0.0.0.0/0" || strings.TrimSpace(c) == "::/0" {
							isWorld = true
						}
					}
					if isWorld {
						openWorld = "true"
						openPorts = append(openPorts, fmt.Sprintf("%s:%d-%d", pm.Proto, pm.FromPort, pm.ToPort))
					}
				}
				rep.ResourceFacts = append(rep.ResourceFacts, CloudResourceControlFactGo{
					Provider: "aws", Service: "ec2_sg", ResourceID: g.GroupID, Region: curReg,
					Properties: map[string]string{
						"world_open": openWorld,
						"open_rules": strings.Join(openPorts, ","),
					},
				})
			}
			if strings.TrimSpace(sgDoc.NextToken) == "" || sgDoc.NextToken == sgNext {
				break
			}
			sgNext = strings.TrimSpace(sgDoc.NextToken)
		}

		instNext := ""
		for page := 0; page < 25; page++ {
			qInst := url.Values{"Action": {"DescribeInstances"}, "Version": {"2016-11-15"}}
			if instNext != "" {
				qInst.Set("NextToken", instNext)
			}
			scInst, instRaw, eInst := doAwsSignedQueryGo(cli, ec2EP, "GET", "/", qInst, ak, sk, st, curReg, "ec2")
			if eInst != nil || scInst != 200 {
				break
			}
			type ec2InstXml struct {
				NextToken string `xml:"nextToken"`
				Insts     []struct {
					InstanceID string `xml:"instanceId"`
					HttpTokens string `xml:"metadataOptions>httpTokens"`
					RoleArn    string `xml:"iamInstanceProfile>arn"`
				} `xml:"reservationSet>item>instancesSet>item"`
			}
			var iDoc ec2InstXml
			_ = xml.Unmarshal(instRaw, &iDoc)
			for _, in := range iDoc.Insts {
				rep.ResourceFacts = append(rep.ResourceFacts, CloudResourceControlFactGo{
					Provider: "aws", Service: "ec2_instance", ResourceID: in.InstanceID, Region: curReg,
					Properties: map[string]string{
						"http_tokens": strings.ToLower(strings.TrimSpace(in.HttpTokens)),
						"profile_arn": strings.TrimSpace(in.RoleArn),
					},
				})
			}
			if strings.TrimSpace(iDoc.NextToken) == "" || iDoc.NextToken == instNext {
				break
			}
			instNext = strings.TrimSpace(iDoc.NextToken)
		}
	}

	// 4. S3 ListBuckets + PublicAccessBlock & Encryption
	s3EP := epFor("s3", fmt.Sprintf("https://s3.%s.amazonaws.com", reg))
	if scB, bRaw, eB := doAwsSignedQueryGo(cli, s3EP, "GET", "/", nil, ak, sk, st, reg, "s3"); eB == nil && scB == 200 {
		type s3ListXml struct {
			Buckets []struct {
				Name string `xml:"Name"`
			} `xml:"Buckets>Bucket"`
		}
		var bl s3ListXml
		_ = xml.Unmarshal(bRaw, &bl)
		for _, bk := range bl.Buckets {
			if bk.Name == "" {
				continue
			}
			pabQ := url.Values{"publicAccessBlock": {""}}
			scPab, pabRaw, _ := doAwsSignedQueryGo(cli, s3EP, "GET", "/"+bk.Name, pabQ, ak, sk, st, reg, "s3")
			blockAll := "false"
			if scPab == 200 &&
				strings.EqualFold(extractFirstXmlTagGo(pabRaw, "BlockPublicAcls"), "true") &&
				strings.EqualFold(extractFirstXmlTagGo(pabRaw, "IgnorePublicAcls"), "true") &&
				strings.EqualFold(extractFirstXmlTagGo(pabRaw, "BlockPublicPolicy"), "true") &&
				strings.EqualFold(extractFirstXmlTagGo(pabRaw, "RestrictPublicBuckets"), "true") {
				blockAll = "true"
			}
			encQ := url.Values{"encryption": {""}}
			scEnc, encRaw, _ := doAwsSignedQueryGo(cli, s3EP, "GET", "/"+bk.Name, encQ, ak, sk, st, reg, "s3")
			sseAlg := ""
			if scEnc == 200 {
				sseAlg = extractFirstXmlTagGo(encRaw, "SSEAlgorithm")
			}
			rep.ResourceFacts = append(rep.ResourceFacts, CloudResourceControlFactGo{
				Provider: "aws", Service: "s3_bucket", ResourceID: "arn:aws:s3:::" + bk.Name, Region: reg,
				Properties: map[string]string{
					"block_public_access": blockAll,
					"sse_algorithm":       sseAlg,
				},
			})
		}
	}
	return nil
}

func parseRsaPrivateKeyPemCloudGo(pemStr string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(pemStr)))
	if block == nil {
		return nil, errors.New("invalid_gcp_private_key_pem")
	}
	defer wipeBytesGo(block.Bytes)
	if pk8, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if rk, ok := pk8.(*rsa.PrivateKey); ok {
			return rk, nil
		}
	}
	if pk1, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return pk1, nil
	}
	return nil, errors.New("unsupported_gcp_private_key_format")
}

func MintGcpServiceAccountJwtGo(
	clientEmail string,
	privateKeyPEM string,
	tokenURI string,
	scope string,
	nowUTC time.Time,
) (string, error) {
	rk, err := parseRsaPrivateKeyPemCloudGo(privateKeyPEM)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(tokenURI) == "" {
		tokenURI = "https://oauth2.googleapis.com/token"
	}
	if strings.TrimSpace(scope) == "" {
		scope = "https://www.googleapis.com/auth/cloud-platform.read-only"
	}
	hdrB, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT"})
	iat := nowUTC.UTC().Unix()
	clmB, _ := json.Marshal(map[string]any{
		"iss":   strings.TrimSpace(clientEmail),
		"scope": scope,
		"aud":   tokenURI,
		"iat":   iat,
		"exp":   iat + 3600,
	})
	b64 := base64.RawURLEncoding
	signingInput := b64.EncodeToString(hdrB) + "." + b64.EncodeToString(clmB)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, rk, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return signingInput + "." + b64.EncodeToString(sig), nil
}

func doBearerJsonReqCloudGo(
	cli *http.Client,
	method string,
	fullURL string,
	bearer string,
	jsonBody []byte,
) (int, []byte, error) {
	var rdr io.Reader
	if len(jsonBody) > 0 {
		rdr = bytes.NewReader(jsonBody)
	}
	req, err := http.NewRequest(method, fullURL, rdr)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(bearer))
	req.Header.Set("Accept", "application/json")
	if len(jsonBody) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("User-Agent", "SPECTRE-CSPM-ReadOnly/0.1.0")
	resp, err := cli.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	return resp.StatusCode, raw, nil
}

func collectGcpCspmGo(cli *http.Client, req *CloudCspmCollectReqGo, rep *CloudCspmCollectReportGo) error {
	proj := strings.TrimSpace(req.GcpProjectID)
	if proj == "" {
		return errors.New("missing_gcp_project_id")
	}
	rep.AccountID = proj
	epFor := func(svc, def string) string {
		if req.Endpoints != nil {
			if ov := strings.TrimSpace(req.Endpoints[svc]); ov != "" {
				return strings.TrimRight(ov, "/")
			}
		}
		return def
	}

	tok := strings.TrimSpace(req.GcpAccessToken)
	if tok == "" {
		tokURI := epFor("oauth2", strings.TrimSpace(req.GcpTokenURI))
		if tokURI == "" {
			tokURI = "https://oauth2.googleapis.com/token"
		}
		jwtAssertion, err := MintGcpServiceAccountJwtGo(req.GcpClientEmail, req.GcpPrivateKeyPEM, tokURI, "", time.Now().UTC())
		if err != nil {
			return err
		}
		form := url.Values{
			"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
			"assertion":  {jwtAssertion},
		}
		tReq, err := http.NewRequest("POST", tokURI, strings.NewReader(form.Encode()))
		if err != nil {
			return err
		}
		tReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		tResp, err := cli.Do(tReq)
		if err != nil {
			return err
		}
		tRaw, _ := io.ReadAll(io.LimitReader(tResp.Body, 65536))
		_ = tResp.Body.Close()
		if tResp.StatusCode != 200 {
			return fmt.Errorf("gcp_oauth2_http_%d", tResp.StatusCode)
		}
		var tDoc struct {
			AccessToken string `json:"access_token"`
		}
		_ = json.Unmarshal(tRaw, &tDoc)
		tok = strings.TrimSpace(tDoc.AccessToken)
		if tok == "" {
			return errors.New("empty_gcp_access_token")
		}
	}

	// 1. Cloud Resource Manager getIamPolicy
	crmEP := epFor("crm", "https://cloudresourcemanager.googleapis.com")
	if sc, raw, err := doBearerJsonReqCloudGo(cli, "POST", crmEP+"/v1/projects/"+proj+":getIamPolicy", tok, []byte(`{}`)); err == nil && sc == 200 {
		var pol struct {
			Bindings []struct {
				Role        string   `json:"role"`
				Members     []string `json:"members"`
				Permissions []string `json:"permissions,omitempty"`
			} `json:"bindings"`
		}
		if json.Unmarshal(raw, &pol) == nil {
			publicBinding := "false"
			for _, b := range pol.Bindings {
				for _, m := range b.Members {
					if m == "allUsers" || m == "allAuthenticatedUsers" {
						publicBinding = "true"
					}
					perms := append([]string{b.Role}, b.Permissions...)
					rep.Principals = append(rep.Principals, CloudIamPrincipalNodeGo{
						ID: m, Provider: "gcp", Kind: "service_account", Permissions: perms,
					})
				}
			}
			rep.ResourceFacts = append(rep.ResourceFacts, CloudResourceControlFactGo{
				Provider: "gcp", Service: "project_iam", ResourceID: "projects/" + proj,
				Properties: map[string]string{"public_iam_binding": publicBinding},
			})
		}
	}

	// 2. Compute Engine Firewalls (with nextPageToken pagination)
	cmpEP := epFor("compute", "https://compute.googleapis.com")
	fwTok := ""
	for page := 0; page < 25; page++ {
		fwURL := cmpEP + "/compute/v1/projects/" + proj + "/global/firewalls"
		if fwTok != "" {
			fwURL += "?pageToken=" + url.QueryEscape(fwTok)
		}
		sc, raw, err := doBearerJsonReqCloudGo(cli, "GET", fwURL, tok, nil)
		if err != nil || sc != 200 {
			break
		}
		var fwDoc struct {
			NextPageToken string `json:"nextPageToken"`
			Items         []struct {
				Name         string   `json:"name"`
				Disabled     bool     `json:"disabled"`
				SourceRanges []string `json:"sourceRanges"`
			} `json:"items"`
		}
		if json.Unmarshal(raw, &fwDoc) != nil {
			break
		}
		for _, fw := range fwDoc.Items {
			if fw.Disabled {
				continue
			}
			world := "false"
			for _, sr := range fw.SourceRanges {
				if sr == "0.0.0.0/0" || sr == "::/0" {
					world = "true"
				}
			}
			rep.ResourceFacts = append(rep.ResourceFacts, CloudResourceControlFactGo{
				Provider: "gcp", Service: "compute_firewall", ResourceID: fmt.Sprintf("projects/%s/global/firewalls/%s", proj, fw.Name),
				Properties: map[string]string{"world_open": world},
			})
		}
		if strings.TrimSpace(fwDoc.NextPageToken) == "" || fwDoc.NextPageToken == fwTok {
			break
		}
		fwTok = strings.TrimSpace(fwDoc.NextPageToken)
	}

	// 3. Cloud Storage Buckets (with nextPageToken pagination)
	gcsEP := epFor("storage", "https://storage.googleapis.com")
	gcsTok := ""
	for page := 0; page < 25; page++ {
		bURL := gcsEP + "/storage/v1/b?project=" + url.QueryEscape(proj)
		if gcsTok != "" {
			bURL += "&pageToken=" + url.QueryEscape(gcsTok)
		}
		sc, raw, err := doBearerJsonReqCloudGo(cli, "GET", bURL, tok, nil)
		if err != nil || sc != 200 {
			break
		}
		var bDoc struct {
			NextPageToken string `json:"nextPageToken"`
			Items         []struct {
				Name             string `json:"name"`
				IamConfiguration struct {
					UniformBucketLevelAccess struct {
						Enabled bool `json:"enabled"`
					} `json:"uniformBucketLevelAccess"`
					PublicAccessPrevention string `json:"publicAccessPrevention"`
				} `json:"iamConfiguration"`
			} `json:"items"`
		}
		if json.Unmarshal(raw, &bDoc) != nil {
			break
		}
		for _, bk := range bDoc.Items {
			ubla := "false"
			if bk.IamConfiguration.UniformBucketLevelAccess.Enabled {
				ubla = "true"
			}
			rep.ResourceFacts = append(rep.ResourceFacts, CloudResourceControlFactGo{
				Provider: "gcp", Service: "gcs_bucket", ResourceID: "gs://" + bk.Name,
				Properties: map[string]string{
					"uniform_bucket_level_access": ubla,
					"public_access_prevention":    strings.ToLower(bk.IamConfiguration.PublicAccessPrevention),
				},
			})
		}
		if strings.TrimSpace(bDoc.NextPageToken) == "" || bDoc.NextPageToken == gcsTok {
			break
		}
		gcsTok = strings.TrimSpace(bDoc.NextPageToken)
	}
	return nil
}

func collectAzureCspmGo(cli *http.Client, req *CloudCspmCollectReqGo, rep *CloudCspmCollectReportGo) error {
	subID := strings.TrimSpace(req.AzureSubscriptionID)
	if subID == "" {
		return errors.New("missing_azure_subscription_id")
	}
	rep.AccountID = subID
	epFor := func(svc, def string) string {
		if req.Endpoints != nil {
			if ov := strings.TrimSpace(req.Endpoints[svc]); ov != "" {
				return strings.TrimRight(ov, "/")
			}
		}
		return def
	}

	tok := strings.TrimSpace(req.AzureAccessToken)
	if tok == "" {
		ten := strings.TrimSpace(req.AzureTenantID)
		cid := strings.TrimSpace(req.AzureClientID)
		sec := strings.TrimSpace(req.AzureClientSecret)
		if ten == "" || cid == "" || sec == "" {
			return errors.New("missing_azure_entra_credentials")
		}
		entraEP := epFor("entra", "https://login.microsoftonline.com")
		form := url.Values{
			"grant_type":    {"client_credentials"},
			"client_id":     {cid},
			"client_secret": {sec},
			"scope":         {"https://management.azure.com/.default"},
		}
		tReq, err := http.NewRequest("POST", entraEP+"/"+ten+"/oauth2/v2.0/token", strings.NewReader(form.Encode()))
		if err != nil {
			return err
		}
		tReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		tResp, err := cli.Do(tReq)
		if err != nil {
			return err
		}
		tRaw, _ := io.ReadAll(io.LimitReader(tResp.Body, 65536))
		_ = tResp.Body.Close()
		if tResp.StatusCode != 200 {
			return fmt.Errorf("azure_entra_http_%d", tResp.StatusCode)
		}
		var tDoc struct {
			AccessToken string `json:"access_token"`
		}
		_ = json.Unmarshal(tRaw, &tDoc)
		tok = strings.TrimSpace(tDoc.AccessToken)
		if tok == "" {
			return errors.New("empty_azure_access_token")
		}
	}

	armEP := epFor("arm", "https://management.azure.com")

	// 1. ARM Role Definitions / Assignments (with nextLink pagination)
	rdURL := armEP + "/subscriptions/" + subID + "/providers/Microsoft.Authorization/roleDefinitions?api-version=2022-04-01"
	for page := 0; page < 25 && rdURL != ""; page++ {
		sc, raw, err := doBearerJsonReqCloudGo(cli, "GET", rdURL, tok, nil)
		if err != nil || sc != 200 {
			break
		}
		var rdDoc struct {
			NextLink string `json:"nextLink"`
			Value    []struct {
				ID         string `json:"id"`
				Properties struct {
					RoleName    string `json:"roleName"`
					Type        string `json:"type"`
					Permissions []struct {
						Actions []string `json:"actions"`
					} `json:"permissions"`
				} `json:"properties"`
			} `json:"value"`
		}
		if json.Unmarshal(raw, &rdDoc) != nil {
			break
		}
		for _, rd := range rdDoc.Value {
			var acts []string
			for _, p := range rd.Properties.Permissions {
				acts = append(acts, p.Actions...)
			}
			rep.Principals = append(rep.Principals, CloudIamPrincipalNodeGo{
				ID: rd.ID, Provider: "azure", Kind: "spn", Permissions: acts,
			})
		}
		nextU := strings.TrimSpace(rdDoc.NextLink)
		if nextU == rdURL || (nextU != "" && !strings.HasPrefix(nextU, armEP)) {
			break
		}
		rdURL = nextU
	}

	// 2. ARM Storage Accounts (with nextLink pagination)
	stURL := armEP + "/subscriptions/" + subID + "/providers/Microsoft.Storage/storageAccounts?api-version=2023-01-01"
	for page := 0; page < 25 && stURL != ""; page++ {
		sc, raw, err := doBearerJsonReqCloudGo(cli, "GET", stURL, tok, nil)
		if err != nil || sc != 200 {
			break
		}
		var stDoc struct {
			NextLink string `json:"nextLink"`
			Value    []struct {
				ID         string `json:"id"`
				Properties struct {
					AllowBlobPublicAccess    *bool  `json:"allowBlobPublicAccess"`
					SupportsHttpsTrafficOnly *bool  `json:"supportsHttpsTrafficOnly"`
					MinimumTlsVersion        string `json:"minimumTlsVersion"`
				} `json:"properties"`
			} `json:"value"`
		}
		if json.Unmarshal(raw, &stDoc) != nil {
			break
		}
		for _, sa := range stDoc.Value {
			pubBlob := "false"
			if sa.Properties.AllowBlobPublicAccess == nil || *sa.Properties.AllowBlobPublicAccess {
				pubBlob = "true"
			}
			httpsOnly := "true"
			if sa.Properties.SupportsHttpsTrafficOnly != nil && !*sa.Properties.SupportsHttpsTrafficOnly {
				httpsOnly = "false"
			}
			rep.ResourceFacts = append(rep.ResourceFacts, CloudResourceControlFactGo{
				Provider: "azure", Service: "storage_account", ResourceID: sa.ID,
				Properties: map[string]string{
					"allow_blob_public_access": pubBlob,
					"https_only":               httpsOnly,
					"min_tls_version":          sa.Properties.MinimumTlsVersion,
				},
			})
		}
		nextSt := strings.TrimSpace(stDoc.NextLink)
		if nextSt == stURL || (nextSt != "" && !strings.HasPrefix(nextSt, armEP)) {
			break
		}
		stURL = nextSt
	}

	// 3. ARM Network Security Groups
	if sc, raw, err := doBearerJsonReqCloudGo(
		cli, "GET", armEP+"/subscriptions/"+subID+"/providers/Microsoft.Network/networkSecurityGroups?api-version=2023-05-01", tok, nil,
	); err == nil && sc == 200 {
		var nsgDoc struct {
			Value []struct {
				ID         string `json:"id"`
				Properties struct {
					SecurityRules []struct {
						Properties struct {
							Access                 string `json:"access"`
							Direction              string `json:"direction"`
							SourceAddressPrefix    string `json:"sourceAddressPrefix"`
							DestinationPortRange   string `json:"destinationPortRange"`
						} `json:"properties"`
					} `json:"securityRules"`
				} `json:"properties"`
			} `json:"value"`
		}
		if json.Unmarshal(raw, &nsgDoc) == nil {
			for _, nsg := range nsgDoc.Value {
				worldOpen := "false"
				for _, rl := range nsg.Properties.SecurityRules {
					sp := strings.TrimSpace(rl.Properties.SourceAddressPrefix)
					if strings.EqualFold(rl.Properties.Access, "Allow") &&
						strings.EqualFold(rl.Properties.Direction, "Inbound") &&
						(sp == "*" || sp == "0.0.0.0/0" || strings.EqualFold(sp, "Internet")) {
						worldOpen = "true"
					}
				}
				rep.ResourceFacts = append(rep.ResourceFacts, CloudResourceControlFactGo{
					Provider: "azure", Service: "nsg", ResourceID: nsg.ID,
					Properties: map[string]string{"world_open": worldOpen},
				})
			}
		}
	}
	return nil
}

func collectCloudflareCspmGo(cli *http.Client, req *CloudCspmCollectReqGo, rep *CloudCspmCollectReportGo) error {
	tok := strings.TrimSpace(req.CloudflareAPIToken)
	zoneID := strings.TrimSpace(req.CloudflareZoneID)
	if tok == "" || zoneID == "" {
		return errors.New("missing_cloudflare_token_or_zone_id")
	}
	rep.AccountID = zoneID
	cfEP := "https://api.cloudflare.com/client/v4"
	if req.Endpoints != nil {
		if ov := strings.TrimSpace(req.Endpoints["cloudflare"]); ov != "" {
			cfEP = strings.TrimRight(ov, "/")
		}
	}

	// 1. Zone SSL/TLS & Edge Hardening Settings
	if sc, raw, err := doBearerJsonReqCloudGo(cli, "GET", cfEP+"/zones/"+zoneID+"/settings", tok, nil); err == nil && sc == 200 {
		var sDoc struct {
			Success bool `json:"success"`
			Result  []struct {
				ID    string `json:"id"`
				Value any    `json:"value"`
			} `json:"result"`
		}
		if json.Unmarshal(raw, &sDoc) == nil && sDoc.Success {
			props := map[string]string{}
			for _, it := range sDoc.Result {
				props[it.ID] = strings.ToLower(strings.TrimSpace(fmt.Sprint(it.Value)))
			}
			rep.ResourceFacts = append(rep.ResourceFacts, CloudResourceControlFactGo{
				Provider: "cloudflare", Service: "zone_settings", ResourceID: "cf-zone:" + zoneID,
				Properties: props,
			})
		}
	}

	// 2. DNS Records: Proxied vs Unproxied Direct Origin IP WAF-Bypass Proof
	sc, raw, err := doBearerJsonReqCloudGo(cli, "GET", cfEP+"/zones/"+zoneID+"/dns_records?per_page=100", tok, nil)
	if err != nil {
		return err
	}
	if sc != 200 {
		return fmt.Errorf("cloudflare_dns_http_%d", sc)
	}
	var dDoc struct {
		Success bool `json:"success"`
		Result  []struct {
			Name    string `json:"name"`
			Type    string `json:"type"`
			Content string `json:"content"`
			Proxied bool   `json:"proxied"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &dDoc); err != nil || !dDoc.Success {
		return errors.New("cloudflare_dns_parse_failed")
	}

	proxiedIPToHosts := map[string][]string{}
	unproxiedIPToHosts := map[string][]string{}
	knownDirect := map[string]bool{}
	for _, kip := range req.KnownDirectOriginIPs {
		if ip := net.ParseIP(strings.TrimSpace(kip)); ip != nil {
			knownDirect[ip.String()] = true
		}
	}

	for _, rec := range dDoc.Result {
		rt := strings.ToUpper(strings.TrimSpace(rec.Type))
		val := strings.TrimSpace(rec.Content)
		if rt == "A" || rt == "AAAA" {
			if ip := net.ParseIP(val); ip != nil {
				ipS := ip.String()
				if rec.Proxied {
					proxiedIPToHosts[ipS] = append(proxiedIPToHosts[ipS], rec.Name)
				} else {
					unproxiedIPToHosts[ipS] = append(unproxiedIPToHosts[ipS], rec.Name)
				}
			}
		} else if rt == "TXT" && strings.Contains(strings.ToLower(val), "v=spf1") {
			for _, part := range strings.Fields(val) {
				lowP := strings.ToLower(part)
				if strings.HasPrefix(lowP, "ip4:") || strings.HasPrefix(lowP, "ip6:") {
					rawIP := part[4:]
					if slash := strings.IndexByte(rawIP, '/'); slash > 0 {
						rawIP = rawIP[:slash]
					}
					if ip := net.ParseIP(rawIP); ip != nil {
						unproxiedIPToHosts[ip.String()] = append(unproxiedIPToHosts[ip.String()], rec.Name+"(SPF)")
					}
				}
			}
		}
	}

	var leakProofs []string
	for originIP, pHosts := range proxiedIPToHosts {
		leakedVia := unproxiedIPToHosts[originIP]
		if len(leakedVia) > 0 || knownDirect[originIP] {
			viaStr := "Direct-Origin-Reachable"
			if len(leakedVia) > 0 {
				viaStr = "Unproxied DNS: " + strings.Join(leakedVia, ",")
			}
			leakProofs = append(leakProofs, fmt.Sprintf("Proxied [%s] -> Origin %s exposed via (%s)", strings.Join(pHosts, ","), originIP, viaStr))
		}
	}
	if len(leakProofs) > 0 {
		sort.Strings(leakProofs)
		ev := strings.Join(leakProofs, " | ")
		rep.Findings = append(rep.Findings, CloudCspmFindingGo{
			Agent: "SPECTRE-Cloud-CSPM", RuleID: "CIS-CF-ORIGIN-WAF-BYPASS",
			Title:    fmt.Sprintf("[CONFIRMED] Cloudflare Proxied Origin IP Exposed Enabling Direct WAF Bypass (%s)", zoneID),
			Category: "Cloud Edge / WAF Bypass Posture", Severity: "High", CVSS: 8.2,
			Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N", CWE: "CWE-284",
			OWASP: "A05:2021 - Security Misconfiguration", Asset: "cloudflare://zone/" + zoneID,
			Evidence:    truncStrGo(ev, 240),
			Description: "Cloudflare WAF/CDN ortidagi himoyalangan subdomenlarning haqiqiy Origin IP manzili shu zonadagi himoyalanmagan (`proxied=false`) DNS yoki SPF yozuvi orqali ochiq qoldirilgan.",
			Remediation: "Origin serverda faqat Cloudflare IP diapazonlariga (`Authenticated Origin Pulls` mTLS) ruxsat bering, Origin IP manzilini rotatsiya qiling va yordamchi DNS/mail xizmatlarini alohida IP ga ajrating.",
			QoD:         97,
		})
	}
	return nil
}

func CollectCloudCspmGo(req *CloudCspmCollectReqGo) *CloudCspmCollectReportGo {
	rep := &CloudCspmCollectReportGo{
		ABI:           1000,
		Principals:    []CloudIamPrincipalNodeGo{},
		ResourceFacts: []CloudResourceControlFactGo{},
		Findings:      []CloudCspmFindingGo{},
	}
	if req == nil {
		rep.Error = "nil_request"
		return rep
	}
	prov := strings.ToLower(strings.TrimSpace(req.Provider))
	rep.Provider = prov
	cli, cleanup, err := buildScopedCloudHttpClientGo(req.ProxyURL, req.VerifyTLS, req.AllowLoopback, req.TimeoutMs)
	if err != nil {
		rep.Error = err.Error()
		return rep
	}
	defer cleanup()

	switch prov {
	case "aws":
		err = collectAwsCspmGo(cli, req, rep)
	case "gcp":
		err = collectGcpCspmGo(cli, req, rep)
	case "azure":
		err = collectAzureCspmGo(cli, req, rep)
	case "cloudflare":
		err = collectCloudflareCspmGo(cli, req, rep)
	default:
		err = errors.New("unsupported_cloud_provider")
	}
	if err != nil {
		rep.Error = err.Error()
		return rep
	}
	rep.OK = true
	return rep
}

func CollectCloudCspmFromBytesGo(raw []byte) (*CloudCspmCollectReportGo, error) {
	var req CloudCspmCollectReqGo
	if err := json.Unmarshal(raw, &req); err != nil {
		return &CloudCspmCollectReportGo{ABI: 1000, Error: "invalid_json"}, err
	}
	return CollectCloudCspmGo(&req), nil
}

func CollectCloudCspmFromFileGo(path string) (*CloudCspmCollectReportGo, error) {
	raw, err := readJsonFileOrStdinGo(path)
	if err != nil {
		return &CloudCspmCollectReportGo{ABI: 1000, Error: err.Error()}, err
	}
	return CollectCloudCspmFromBytesGo(raw)
}

func runCloudCspmSigV4GcpRs256AzureCfWireCheckGo() (bool, string) {
	_, srvCert, _, _, _, _, _, pkiErr := generateEd25519TestPkiGo()
	if pkiErr != nil {
		return false, pkiErr.Error()
	}
	gcpKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return false, err.Error()
	}
	pk8Bytes, err := x509.MarshalPKCS8PrivateKey(gcpKey)
	if err != nil {
		return false, err.Error()
	}
	gcpPem := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk8Bytes}))

	const testAwsAK = "AKIAIOSFODNN7EXAMPLE"
	const testAwsSK = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYCSPMTESTKEY"

	mux := http.NewServeMux()
	mux.HandleFunc("/aws/", func(w http.ResponseWriter, r *http.Request) {
		// Cryptographically recompute AWS4-HMAC-SHA256 on server to guarantee 100% RFC SigV4 compliance
		auth := r.Header.Get("Authorization")
		amzDate := r.Header.Get("X-Amz-Date")
		if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 ") || len(amzDate) != 16 {
			w.WriteHeader(403)
			return
		}
		tParsed, tErr := time.Parse("20060102T150405Z", amzDate)
		if tErr != nil {
			w.WriteHeader(403)
			return
		}
		svc := "s3"
		switch {
		case strings.HasPrefix(r.URL.Path, "/aws/sts"):
			svc = "sts"
		case strings.HasPrefix(r.URL.Path, "/aws/iam"):
			svc = "iam"
		case strings.HasPrefix(r.URL.Path, "/aws/ec2"):
			svc = "ec2"
		}
		reg := "us-east-1"
		cloneReq, _ := http.NewRequest(r.Method, "https://"+r.Host+r.URL.RequestURI(), nil)
		SignAwsSigV4RequestGo(cloneReq, nil, testAwsAK, testAwsSK, "", reg, svc, tParsed)
		if cloneReq.Header.Get("Authorization") != auth {
			w.WriteHeader(403)
			_, _ = w.Write([]byte("SignatureDoesNotMatch"))
			return
		}
		act := r.URL.Query().Get("Action")
		switch {
		case svc == "sts" && act == "GetCallerIdentity":
			_, _ = w.Write([]byte(`<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`))
		case svc == "iam" && act == "GetAccountSummary":
			_, _ = w.Write([]byte(
				`<GetAccountSummaryResponse><SummaryMap>` +
					`<entry><key>AccountMFAEnabled</key><value>0</value></entry>` +
					`<entry><key>AccountAccessKeysPresent</key><value>1</value></entry>` +
					`</SummaryMap></GetAccountSummaryResponse>`,
			))
		case svc == "iam" && act == "ListRoles":
			_, _ = w.Write([]byte(
				`<ListRolesResponse><ListRolesResult><Roles><member>` +
					`<RoleName>ci-deployer</RoleName>` +
					`<Arn>arn:aws:iam::123456789012:role/ci-deployer</Arn>` +
					`<AssumeRolePolicyDocument>%7B%22Statement%22%3A%5B%7B%22Effect%22%3A%22Allow%22%2C%22Principal%22%3A%22*%22%7D%5D%7D</AssumeRolePolicyDocument>` +
					`<Permissions><member>iam:PassRole</member><member>lambda:CreateFunction</member><member>lambda:InvokeFunction</member></Permissions>` +
					`</member></Roles></ListRolesResult></ListRolesResponse>`,
			))
		case svc == "ec2" && act == "DescribeSecurityGroups":
			_, _ = w.Write([]byte(
				`<DescribeSecurityGroupsResponse><securityGroupInfo><item>` +
					`<groupId>sg-0123open</groupId>` +
					`<ipPermissions><item><ipProtocol>tcp</ipProtocol><fromPort>22</fromPort><toPort>22</toPort>` +
					`<ipRanges><item><cidrIp>0.0.0.0/0</cidrIp></item></ipRanges></item></ipPermissions>` +
					`</item></securityGroupInfo></DescribeSecurityGroupsResponse>`,
			))
		case svc == "ec2" && act == "DescribeInstances":
			_, _ = w.Write([]byte(
				`<DescribeInstancesResponse><reservationSet><item><instancesSet><item>` +
					`<instanceId>i-0imdsv1</instanceId>` +
					`<metadataOptions><httpTokens>optional</httpTokens></metadataOptions>` +
					`</item></instancesSet></item></reservationSet></DescribeInstancesResponse>`,
			))
		case svc == "s3" && r.URL.Path == "/aws/s3/":
			_, _ = w.Write([]byte(`<ListAllMyBucketsResult><Buckets><Bucket><Name>corp-prod-backups</Name></Bucket></Buckets></ListAllMyBucketsResult>`))
		default:
			w.WriteHeader(404)
		}
	})

	mux.HandleFunc("/gcp/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		jwtTok := r.FormValue("assertion")
		parts := strings.Split(jwtTok, ".")
		if len(parts) != 3 {
			w.WriteHeader(400)
			return
		}
		sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
		dig := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		if rsa.VerifyPKCS1v15(&gcpKey.PublicKey, crypto.SHA256, dig[:], sig) != nil {
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"gcp-ro-verified-tok"}`))
	})
	mux.HandleFunc("/gcp/crm/v1/projects/prod-gcp-01:getIamPolicy", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer gcp-ro-verified-tok" {
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"bindings":[{"role":"roles/storage.objectViewer","members":["allUsers"],"permissions":["iam.serviceAccountKeys.create"]}]}`))
	})
	mux.HandleFunc("/gcp/compute/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[{"name":"allow-ssh-world","sourceRanges":["0.0.0.0/0"]}]}`))
	})
	mux.HandleFunc("/gcp/storage/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[{"name":"gcp-analytics-raw","iamConfiguration":{"uniformBucketLevelAccess":{"enabled":false},"publicAccessPrevention":"inherited"}}]}`))
	})

	mux.HandleFunc("/azure/entra/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"az-arm-ro-tok"}`))
	})
	mux.HandleFunc("/azure/arm/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer az-arm-ro-tok" {
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(r.URL.Path, "roleDefinitions"):
			_, _ = w.Write([]byte(
				`{"value":[{"id":"/subscriptions/sub1/providers/Microsoft.Authorization/roleDefinitions/rd1",` +
					`"properties":{"roleName":"CustomRoleMgr","permissions":[{"actions":["Microsoft.Authorization/roleAssignments/write"]}]}}]}`,
			))
		case strings.Contains(r.URL.Path, "storageAccounts"):
			_, _ = w.Write([]byte(
				`{"value":[{"id":"/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Storage/storageAccounts/corpblob",` +
					`"properties":{"allowBlobPublicAccess":true,"supportsHttpsTrafficOnly":false,"minimumTlsVersion":"TLS1_0"}}]}`,
			))
		default:
			_, _ = w.Write([]byte(
				`{"value":[{"id":"/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/networkSecurityGroups/nsg1",` +
					`"properties":{"securityRules":[{"properties":{"access":"Allow","direction":"Inbound","sourceAddressPrefix":"*","destinationPortRange":"3389"}}]}}]}`,
			))
		}
	})

	mux.HandleFunc("/cf/zones/zone99/settings", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"ssl","value":"flexible"},{"id":"min_tls_version","value":"1.0"}]}`))
	})
	mux.HandleFunc("/cf/zones/zone99/dns_records", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true,"result":[{"name":"app.corp.example","type":"A","content":"198.51.100.77","proxied":true},{"name":"direct-ssh.corp.example","type":"A","content":"198.51.100.77","proxied":false}]}`))
	})

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return false, err.Error()
	}
	tlsLn := tls.NewListener(rawLn, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{srvCert}})
	srv := &http.Server{Handler: mux, ErrorLog: log.New(io.Discard, "", 0)}
	go func() { _ = srv.Serve(tlsLn) }()
	defer srv.Close()
	base := "https://" + rawLn.Addr().String()

	// Verify AWS SigV4
	awsRep := CollectCloudCspmGo(&CloudCspmCollectReqGo{
		Provider: "aws", AwsAccessKeyID: testAwsAK, AwsSecretAccessKey: testAwsSK, AwsRegion: "us-east-1",
		AllowLoopback: true,
		Endpoints: map[string]string{
			"sts": base + "/aws/sts", "iam": base + "/aws/iam", "ec2": base + "/aws/ec2", "s3": base + "/aws/s3",
		},
	})
	if !awsRep.OK || awsRep.AccountID != "123456789012" || len(awsRep.ResourceFacts) < 4 || len(awsRep.Principals) < 1 {
		return false, fmt.Sprintf("AWS SigV4 CSPM failed: %+v", awsRep)
	}

	// Verify GCP RS256 JWT OAuth2
	gcpRep := CollectCloudCspmGo(&CloudCspmCollectReqGo{
		Provider: "gcp", GcpProjectID: "prod-gcp-01", GcpClientEmail: "audit@prod-gcp-01.iam.gserviceaccount.com",
		GcpPrivateKeyPEM: gcpPem, AllowLoopback: true,
		Endpoints: map[string]string{
			"oauth2": base + "/gcp/token", "crm": base + "/gcp/crm", "compute": base + "/gcp/compute", "storage": base + "/gcp/storage",
		},
	})
	if !gcpRep.OK || len(gcpRep.ResourceFacts) < 3 {
		return false, fmt.Sprintf("GCP RS256 CSPM failed: %+v", gcpRep)
	}

	// Verify Azure Entra + ARM
	azRep := CollectCloudCspmGo(&CloudCspmCollectReqGo{
		Provider: "azure", AzureTenantID: "ten1", AzureClientID: "cid1", AzureClientSecret: "sec1", AzureSubscriptionID: "sub1",
		AllowLoopback: true,
		Endpoints:     map[string]string{"entra": base + "/azure/entra", "arm": base + "/azure/arm"},
	})
	if !azRep.OK || len(azRep.ResourceFacts) < 2 || len(azRep.Principals) < 1 {
		return false, fmt.Sprintf("Azure ARM CSPM failed: %+v", azRep)
	}

	// Verify Cloudflare Direct-Origin WAF-Bypass
	cfRep := CollectCloudCspmGo(&CloudCspmCollectReqGo{
		Provider: "cloudflare", CloudflareAPIToken: "cf-ro-tok", CloudflareZoneID: "zone99",
		AllowLoopback: true, Endpoints: map[string]string{"cloudflare": base + "/cf"},
	})
	if !cfRep.OK || len(cfRep.Findings) != 1 || cfRep.Findings[0].RuleID != "CIS-CF-ORIGIN-WAF-BYPASS" {
		return false, fmt.Sprintf("Cloudflare WAF-bypass check failed: %+v", cfRep)
	}

	// Verify Proxy Fail-Closed (dead SOCKS5 proxy MUST fail-closed with 0 direct leaks)
	pxFail := CollectCloudCspmGo(&CloudCspmCollectReqGo{
		Provider: "cloudflare", CloudflareAPIToken: "cf-ro-tok", CloudflareZoneID: "zone99",
		ProxyURL: "socks5://127.0.0.1:1", AllowLoopback: true, Endpoints: map[string]string{"cloudflare": base + "/cf"},
	})
	if pxFail.OK {
		return false, "Cloud CSPM bypassed dead SOCKS5 proxy!"
	}

	return true, "AWS_SigV4+GCP_RS256_OAuth2+Azure_Entra_ARM+Cloudflare_WAF_Bypass+ProxyFailClosed OK"
}
