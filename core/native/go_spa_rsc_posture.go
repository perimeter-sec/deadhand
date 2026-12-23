// DEADHAND Native Go Modern SPA Hydration, Next.js RSC Flight-Stream & Server-Actions Verifier (ABI=1000)
// SPDX-License-Identifier: MIT
// Audits Next.js App Router RSC Flight streams (`self.__next_f.push([...])` & `RSC: 1` `text/x-component`),
// `__NEXT_DATA__`, Nuxt 2/3 (`__NUXT_DATA__` devalue index-resolved arrays & `window.__NUXT__`),
// SvelteKit, and Remix hydration payloads, plus Dual-Baseline read-only Next.js Server-Action boundaries.
package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

var (
	reSpaRscNextFPushGo   = regexp.MustCompile(`(?is)__next_f\s*\.\s*push\s*\(\s*\[\s*\d+\s*,\s*("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')`)
	reSpaNuxtDataScriptGo = regexp.MustCompile(`(?is)<script[^>]+id=["']__NUXT_DATA__["'][^>]*>(.*?)</script>`)
	reSpaActionInputGo    = regexp.MustCompile(`(?i)\$ACTION_ID_([0-9a-f]{32,64})`)
	reSpaScriptSrcAttrGo  = regexp.MustCompile(`(?is)<script[^>]+src=["']([^"'>\s]+\.m?js(?:\?[^"'>\s]*)?)["']`)
	reSpaFlightImportGo   = regexp.MustCompile(`(?:^|\n)[0-9a-fA-F]{1,10}:I\[[^\n]*?"((?:/_next/static/|/static/|/assets/)[^"\s]+\.m?js)"`)
	reSpaCreateSrvRefGo   = regexp.MustCompile(`(?:createServerReference|registerServerReference)(?:\$\d+)?\s*\)?\s*\(\s*["']([0-9a-fA-F]{32,64})["'](?:[^()]{0,240}?,\s*["']([A-Za-z0-9_$]{2,80})["']\s*\))?`)
	reSpaRegSrvRefAltGo   = regexp.MustCompile(`registerServerReference(?:\$\d+)?\s*\)?\s*\([^()]{1,120}?,\s*["']([0-9a-fA-F]{32,64})["']`)
	reSpaWinGlobalJsonGo  = regexp.MustCompile(`(?is)(?:window\.)?(__NUXT__|__remixContext|__reactRouterContext)\s*=\s*(?:JSON\.parse\(\s*("(?:\\.|[^"\\])*")\s*\)|(\{.*?\}))\s*;?\s*</script>`)
	reSpaSvelteKitDataGo  = regexp.MustCompile(`(?is)__sveltekit_[A-Za-z0-9_]+\s*.*?data\s*:\s*(\[.*?\])\s*,\s*(?:form|error)\s*:`)
)

type spaPropFindingGo struct {
	RuleID          string
	Framework       string
	CWE             string
	Severity        string
	CVSS            float64
	QoD             int
	KeyPath         string
	RedactedPreview string
	Reason          string
}

type spaActionMetaGo struct {
	ActionID     string
	ExportedName string
	Source       string
}

func shannonEntropyBytesSpaGo(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var freq [256]int
	for _, b := range data {
		freq[b]++
	}
	invN := 1.0 / float64(len(data))
	ent := 0.0
	for _, c := range freq {
		if c > 0 {
			p := float64(c) * invN
			ent -= p * math.Log2(p)
		}
	}
	return ent
}

func redactSpaSensitiveValGo(val string) string {
	t := strings.TrimSpace(val)
	r := []rune(t)
	if len(r) <= 8 {
		return "<REDACTED>"
	}
	if len(r) <= 16 {
		return fmt.Sprintf("<REDACTED> (len=%d)", len(r))
	}
	if len(r) <= 24 {
		return fmt.Sprintf("%s*** (len=%d)", string(r[:3]), len(r))
	}
	return fmt.Sprintf("%s...%s (len=%d)", string(r[:4]), string(r[len(r)-3:]), len(r))
}

func redactSpaPiiValGo(val string) string {
	r := []rune(strings.TrimSpace(val))
	return fmt.Sprintf("<REDACTED_PII> (len=%d)", len(r))
}

func isSpaI18nSegmentGo(segLow string) bool {
	switch segLow {
	case "i18n", "intl", "locale", "locales", "lang", "languages", "translations",
		"translation", "messages", "dictionary", "dict", "labels", "placeholders",
		"copy", "strings", "errors", "validation", "formerrors", "fielderrors",
		"help", "tooltips", "seo", "meta", "opengraph", "theme", "palette",
		"icons", "navigation", "menu", "breadcrumbs", "faq", "nextjsi18n",
		"_nexti18next", "initiali18nstore":
		return true
	}
	return false
}

func hasSpaI18nAncestorGo(ancestors []string) bool {
	for _, anc := range ancestors {
		low := strings.ToLower(strings.TrimSpace(anc))
		if isSpaI18nSegmentGo(low) {
			return true
		}
		var tok strings.Builder
		for i := 0; i <= len(low); i++ {
			if i < len(low) && ((low[i] >= 'a' && low[i] <= 'z') || (low[i] >= '0' && low[i] <= '9')) {
				tok.WriteByte(low[i])
			} else if tok.Len() > 0 {
				if isSpaI18nSegmentGo(tok.String()) {
					return true
				}
				tok.Reset()
			}
		}
	}
	return false
}

func normAlphaNumLowSpaGo(s string) string {
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			sb.WriteByte(c + ('a' - 'A'))
		} else if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			sb.WriteByte(c)
		}
	}
	return sb.String()
}

func isSpaBenignPublicKeyNameGo(keyLow string) bool {
	for _, pfx := range []string{"next_public_", "public_", "vite_public_", "nuxt_public_", "react_app_public_"} {
		if strings.HasPrefix(keyLow, pfx) {
			return true
		}
	}
	switch normAlphaNumLowSpaGo(keyLow) {
	case "publishablekey", "stripepublishablekey", "sitekey", "recaptchasitekey",
		"turnstilesitekey", "clientid", "oauthclientid", "googleclientid",
		"githubclientid", "appid", "firebaseappid", "measurementid", "trackingid",
		"gaid", "gtm", "csrftoken", "xsrftoken", "csrf", "xsrf", "nonce",
		"cspnonce", "state", "pkce", "buildid", "deploymentid", "assetprefix",
		"version", "appversion", "anonkey", "supabaseanonkey", "publickey",
		"vapidpublickey", "sentrydsn", "posthogkey", "algoliaapikey", "searchonlyapikey":
		return true
	}
	return false
}

func isSpaPlaceholderOrProseGo(val string) bool {
	v := strings.TrimSpace(val)
	if len(v) < 10 || len(v) > 4096 {
		return true
	}
	low := strings.ToLower(v)
	if strings.Contains(low, "-----begin ") && strings.Contains(low, "private key-----") {
		return false
	}
	for _, r := range v {
		if unicode.IsSpace(r) {
			return true
		}
	}
	switch low {
	case "undefined", "null", "true", "false":
		return true
	}
	for _, pubPfx := range []string{"pk_live_", "pk_test_", "sk_test_", "rk_test_"} {
		if strings.HasPrefix(low, pubPfx) {
			return true
		}
	}
	for _, m := range []string{
		"example", "placeholder", "dummy", "changeme", "your_", "xxxx", "000000",
		"redacted", "***", "todo", "sample", "test_key", "test-key", "replace_me",
		"mock_", "fake_", "/_next/", "/static/", "/assets/", "sha256-", "sha384-", "sha512-",
	} {
		if strings.Contains(low, m) {
			return true
		}
	}
	return false
}

func isSupabaseServiceRoleJwtSpaGo(val string) bool {
	if !strings.HasPrefix(val, "eyJ") {
		return false
	}
	parts := strings.Split(val, ".")
	if len(parts) != 3 || len(parts[2]) < 8 {
		return false
	}
	dec, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(dec) == 0 {
		return false
	}
	compact := strings.ReplaceAll(strings.ReplaceAll(string(dec), " ", ""), "\n", "")
	return strings.Contains(compact, `"role":"service_role"`)
}

func isPlaceholderDbPasswordSpaGo(user, pw string) bool {
	p := strings.TrimSpace(pw)
	if len(p) < 5 || strings.Contains(p, "*") || strings.HasPrefix(p, "<") || strings.HasPrefix(p, "$") || strings.HasPrefix(p, "{") {
		return true
	}
	pl := strings.ToLower(p)
	if user != "" && pl == strings.ToLower(strings.TrimSpace(user)) {
		return true
	}
	switch pl {
	case "password", "passwd", "secret", "postgres", "root", "admin", "guest", "redis":
		return true
	}
	for _, m := range []string{"example", "placeholder", "dummy", "changeme", "your_", "xxxx", "000000", "replace_me", "redacted"} {
		if strings.Contains(pl, m) {
			return true
		}
	}
	return false
}

func detectSpaCredentialedDbUriGo(val string) string {
	v := strings.TrimSpace(val)
	if len(v) < 14 || len(v) > 4096 {
		return ""
	}
	for _, r := range v {
		if unicode.IsSpace(r) {
			return ""
		}
	}
	low := strings.ToLower(v)
	schemes := [][2]string{
		{"postgres://", "PostgreSQL DSN"},
		{"postgresql://", "PostgreSQL DSN"},
		{"mongodb://", "MongoDB DSN"},
		{"mongodb+srv://", "MongoDB Atlas DSN"},
		{"mysql://", "MySQL DSN"},
		{"mariadb://", "MariaDB DSN"},
		{"redis://", "Redis DSN"},
		{"rediss://", "Redis TLS DSN"},
		{"amqp://", "AMQP Broker DSN"},
		{"amqps://", "AMQPS Broker DSN"},
	}
	for _, sc := range schemes {
		if strings.HasPrefix(low, sc[0]) && len(v) > len(sc[0]) {
			rest := v[len(sc[0]):]
			authPart := rest
			if cut := strings.IndexAny(rest, "/?#"); cut >= 0 {
				authPart = rest[:cut]
			}
			if at := strings.LastIndexByte(authPart, '@'); at > 0 && at+1 < len(authPart) {
				uinfo := authPart[:at]
				hostLow := strings.ToLower(authPart[at+1:])
				if strings.Contains(hostLow, "example.") || strings.HasSuffix(hostLow, ".example") {
					continue
				}
				if col := strings.IndexByte(uinfo, ':'); col >= 0 && col+1 < len(uinfo) {
					u := uinfo[:col]
					pw := uinfo[col+1:]
					if !isPlaceholderDbPasswordSpaGo(u, pw) {
						return sc[1]
					}
				}
			}
		}
	}
	return ""
}

func detectSpaAuthenticSecretFormatGo(val string) string {
	v := strings.TrimSpace(val)
	low := strings.ToLower(v)
	if strings.Contains(low, "-----begin ") && strings.Contains(low, "private key-----") && len(v) >= 64 {
		return "PEM Private Key"
	}
	if dsn := detectSpaCredentialedDbUriGo(v); dsn != "" {
		return dsn
	}
	if isSupabaseServiceRoleJwtSpaGo(v) {
		return "Supabase service_role Admin JWT"
	}
	if (strings.HasPrefix(v, "sk_live_") || strings.HasPrefix(v, "rk_live_")) && len(v) >= 28 {
		return "Stripe Live Secret Key"
	}
	if strings.HasPrefix(v, "sk-ant-api03-") && len(v) >= 36 {
		return "Anthropic API Secret Key"
	}
	if strings.HasPrefix(v, "sk-proj-") && len(v) >= 32 {
		return "OpenAI Project Secret Key"
	}
	if (strings.HasPrefix(v, "AKIA") || strings.HasPrefix(v, "ASIA")) && len(v) == 20 {
		allUp := true
		for i := 4; i < len(v); i++ {
			if !((v[i] >= 'A' && v[i] <= 'Z') || (v[i] >= '0' && v[i] <= '9')) {
				allUp = false
				break
			}
		}
		if allUp {
			return "AWS IAM Access Key ID"
		}
	}
	if (strings.HasPrefix(v, "ghp_") || strings.HasPrefix(v, "ghs_") || strings.HasPrefix(v, "gho_")) && len(v) >= 36 {
		return "GitHub Access Token"
	}
	if (strings.HasPrefix(v, "xoxb-") || strings.HasPrefix(v, "xoxp-")) && len(v) >= 24 {
		return "Slack Bot/User Token"
	}
	return ""
}

func detectSpaPasswordHashGo(val string) string {
	v := strings.TrimSpace(val)
	if (strings.HasPrefix(v, "$2a$") || strings.HasPrefix(v, "$2b$") || strings.HasPrefix(v, "$2y$")) && len(v) >= 59 && len(v) <= 64 {
		return "bcrypt password hash"
	}
	if (strings.HasPrefix(v, "$argon2id$") || strings.HasPrefix(v, "$argon2i$")) && len(v) >= 48 {
		return "Argon2 password hash"
	}
	if strings.HasPrefix(v, "$scrypt$") && len(v) >= 40 {
		return "scrypt password hash"
	}
	if strings.HasPrefix(v, "pbkdf2_sha256$") && strings.Count(v, "$") >= 3 && len(v) >= 48 {
		return "Django PBKDF2-SHA256 password hash"
	}
	return ""
}

func isSpaServerOnlySecretKeyGo(keyLow string) bool {
	switch normAlphaNumLowSpaGo(keyLow) {
	case "databaseurl", "dburl", "dbpassword", "databasepassword", "redisurl",
		"jwtsecret", "authsecret", "nextauthsecret", "sessionsecret",
		"signingsecret", "clientsecret", "oauthclientsecret", "stripesecret",
		"stripesecretkey", "webhooksecret", "privatekey", "masterkey",
		"encryptionkey", "internalapikey", "adminapikey", "servicerolekey",
		"supabaseservicerolekey", "awssecretaccesskey", "smtppassword",
		"sendgridapikey", "openaiapikey", "anthropicapikey":
		return true
	}
	return false
}

func isSpaUserCredOrMfaKeyGo(keyLow string) bool {
	switch normAlphaNumLowSpaGo(keyLow) {
	case "passwordhash", "hashedpassword", "passwdhash", "encryptedpassword",
		"passworddigest", "totpsecret", "mfasecret", "twofactorsecret",
		"otpsecret", "passwordresettoken", "resetpasswordtoken", "magiclinktoken",
		"recoverycode", "recoverysecret":
		return true
	}
	return false
}

func detectSpaStrictPiiGo(keyLow, val string) string {
	v := strings.TrimSpace(val)
	switch normAlphaNumLowSpaGo(keyLow) {
	case "ssn", "socialsecuritynumber":
		if len(v) == 11 && v[3] == '-' && v[6] == '-' && v[:3] != "000" && v[4:6] != "00" {
			ok := true
			for i := 0; i < 11; i++ {
				if i == 3 || i == 6 {
					continue
				}
				if v[i] < '0' || v[i] > '9' {
					ok = false
					break
				}
			}
			if ok {
				return "US SSN serialized in client hydration state"
			}
		}
	case "iban":
		if len(v) >= 15 && len(v) <= 34 && v[0] >= 'A' && v[0] <= 'Z' && v[1] >= 'A' && v[1] <= 'Z' &&
			v[2] >= '0' && v[2] <= '9' && v[3] >= '0' && v[3] <= '9' {
			ok := true
			for i := 4; i < len(v); i++ {
				if !((v[i] >= 'A' && v[i] <= 'Z') || (v[i] >= '0' && v[i] <= '9')) {
					ok = false
					break
				}
			}
			if ok {
				return "Bank IBAN serialized in client hydration state"
			}
		}
	}
	return ""
}

func isHexActionIDSpaGo(s string) bool {
	t := strings.TrimSpace(s)
	if len(t) < 32 || len(t) > 64 {
		return false
	}
	for i := 0; i < len(t); i++ {
		c := t[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

type spaAuditCollectorGo struct {
	frameworks map[string]bool
	actions    map[string]spaActionMetaGo
	seenPropKeys  map[string]bool
	findings   []spaPropFindingGo
}

func newSpaAuditCollectorGo() *spaAuditCollectorGo {
	return &spaAuditCollectorGo{
		frameworks: make(map[string]bool),
		actions:    make(map[string]spaActionMetaGo),
		seenPropKeys:  make(map[string]bool),
	}
}

func (c *spaAuditCollectorGo) addAction(id, name, src string) {
	aid := strings.ToLower(strings.TrimSpace(id))
	if !isHexActionIDSpaGo(aid) || len(c.actions) >= 48 {
		return
	}
	cur, exists := c.actions[aid]
	if !exists || (cur.ExportedName == "" && name != "") {
		c.actions[aid] = spaActionMetaGo{
			ActionID:     aid,
			ExportedName: strings.TrimSpace(name),
			Source:       src,
		}
	}
}

func (c *spaAuditCollectorGo) evalKV(framework string, ancestors []string, key, val string, allowFlightRefID bool) {
	kTrim := strings.TrimSpace(key)
	vTrim := strings.TrimSpace(val)
	if kTrim == "" || vTrim == "" {
		return
	}
	if strings.HasPrefix(vTrim, "$ACTION_ID_") {
		c.addAction(strings.TrimPrefix(vTrim, "$ACTION_ID_"), "", "html_or_flight_action_id")
	} else if (strings.EqualFold(kTrim, "actionId") || strings.EqualFold(kTrim, "serverActionId") || strings.EqualFold(kTrim, "next-action")) &&
		isHexActionIDSpaGo(vTrim) {
		c.addAction(vTrim, "", "hydration_action_prop")
	} else if allowFlightRefID && kTrim == "id" && (len(vTrim) == 40 || len(vTrim) == 42 || len(vTrim) == 64) && isHexActionIDSpaGo(vTrim) {
		c.addAction(vTrim, "", "rsc_flight_server_ref")
	}

	if hasSpaI18nAncestorGo(ancestors) {
		return
	}
	keyLow := strings.ToLower(kTrim)
	if isSpaI18nSegmentGo(keyLow) {
		return
	}
	fullPath := kTrim
	if len(ancestors) > 0 {
		fullPath = strings.Join(ancestors, ".") + "." + kTrim
	}

	if dsnKind := detectSpaCredentialedDbUriGo(vTrim); dsnKind != "" {
		dk := "A1:" + framework + ":" + fullPath
		if len(c.findings) < 32 && !c.seenPropKeys[dk] {
			c.seenPropKeys[dk] = true
			c.findings = append(c.findings, spaPropFindingGo{
				RuleID:          "RSC_SERVER_SECRET_EXPOSURE",
				Framework:       framework,
				CWE:             "CWE-200",
				Severity:        "Critical",
				CVSS:            9.1,
				QoD:             97,
				KeyPath:         fullPath,
				RedactedPreview: redactSpaSensitiveValGo(vTrim),
				Reason:          fmt.Sprintf("%s serialized into public %s hydration/Flight payload", dsnKind, framework),
			})
		}
		return
	}

	if !isSpaPlaceholderOrProseGo(vTrim) {
		if secKind := detectSpaAuthenticSecretFormatGo(vTrim); secKind != "" {
			dk := "A1:" + framework + ":" + fullPath
			if len(c.findings) < 32 && !c.seenPropKeys[dk] {
				c.seenPropKeys[dk] = true
				c.findings = append(c.findings, spaPropFindingGo{
					RuleID:          "RSC_SERVER_SECRET_EXPOSURE",
					Framework:       framework,
					CWE:             "CWE-200",
					Severity:        "Critical",
					CVSS:            9.1,
					QoD:             97,
					KeyPath:         fullPath,
					RedactedPreview: redactSpaSensitiveValGo(vTrim),
					Reason:          fmt.Sprintf("%s serialized into public %s hydration/Flight payload", secKind, framework),
				})
			}
			return
		}
		if hashKind := detectSpaPasswordHashGo(vTrim); hashKind != "" {
			dk := "B1:" + framework + ":" + fullPath
			if len(c.findings) < 32 && !c.seenPropKeys[dk] {
				c.seenPropKeys[dk] = true
				c.findings = append(c.findings, spaPropFindingGo{
					RuleID:          "RSC_USER_CREDENTIAL_HASH_LEAK",
					Framework:       framework,
					CWE:             "CWE-359",
					Severity:        "High",
					CVSS:            8.6,
					QoD:             97,
					KeyPath:         fullPath,
					RedactedPreview: redactSpaSensitiveValGo(vTrim),
					Reason:          fmt.Sprintf("%s leaked via ORM object over-serialization in %s", hashKind, framework),
				})
			}
			return
		}
	}

	if isSpaBenignPublicKeyNameGo(keyLow) {
		return
	}
	if piiReason := detectSpaStrictPiiGo(keyLow, vTrim); piiReason != "" {
		dk := "C1:" + framework + ":" + fullPath
		if len(c.findings) < 32 && !c.seenPropKeys[dk] {
			c.seenPropKeys[dk] = true
			c.findings = append(c.findings, spaPropFindingGo{
				RuleID:          "RSC_SENSITIVE_PII_PROP_OVEREXPOSURE",
				Framework:       framework,
				CWE:             "CWE-359",
				Severity:        "High",
				CVSS:            7.5,
				QoD:             94,
				KeyPath:         fullPath,
				RedactedPreview: redactSpaPiiValGo(vTrim),
				Reason:          piiReason,
			})
		}
		return
	}
	if isSpaPlaceholderOrProseGo(vTrim) {
		return
	}

	hasAlpha := false
	hasDigitOrSym := false
	for i := 0; i < len(vTrim); i++ {
		ch := vTrim[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') {
			hasAlpha = true
		} else if (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' || ch == '+' || ch == '/' || ch == '=' {
			hasDigitOrSym = true
		}
	}
	ent := shannonEntropyBytesSpaGo([]byte(vTrim))
	if isSpaServerOnlySecretKeyGo(keyLow) && len(vTrim) >= 16 && hasAlpha && hasDigitOrSym && ent >= 3.35 {
		dk := "A2:" + framework + ":" + fullPath
		if len(c.findings) < 32 && !c.seenPropKeys[dk] {
			c.seenPropKeys[dk] = true
			c.findings = append(c.findings, spaPropFindingGo{
				RuleID:          "RSC_SERVER_SECRET_EXPOSURE",
				Framework:       framework,
				CWE:             "CWE-200",
				Severity:        "Critical",
				CVSS:            9.1,
				QoD:             96,
				KeyPath:         fullPath,
				RedactedPreview: redactSpaSensitiveValGo(vTrim),
				Reason:          fmt.Sprintf("Server-only secret property %q serialized into %s client payload", kTrim, framework),
			})
		}
		return
	}
	if isSpaUserCredOrMfaKeyGo(keyLow) && len(vTrim) >= 14 && hasAlpha && ent >= 3.10 {
		dk := "B2:" + framework + ":" + fullPath
		if len(c.findings) < 32 && !c.seenPropKeys[dk] {
			c.seenPropKeys[dk] = true
			c.findings = append(c.findings, spaPropFindingGo{
				RuleID:          "RSC_USER_CREDENTIAL_HASH_LEAK",
				Framework:       framework,
				CWE:             "CWE-359",
				Severity:        "High",
				CVSS:            8.4,
				QoD:             95,
				KeyPath:         fullPath,
				RedactedPreview: redactSpaSensitiveValGo(vTrim),
				Reason:          fmt.Sprintf("Sensitive authentication/MFA field %q serialized into %s client props", kTrim, framework),
			})
		}
	}
}

func (c *spaAuditCollectorGo) walkParsedJsonVal(
	framework string,
	val any,
	ancestors []string,
	depth int,
	allowFlightRefID bool,
	budget *int,
) {
	if depth > 24 || *budget <= 0 || val == nil {
		return
	}
	*budget--
	switch v := val.(type) {
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			child := v[k]
			switch cv := child.(type) {
			case string:
				c.evalKV(framework, ancestors, k, cv, allowFlightRefID)
			case map[string]any, []any:
				c.walkParsedJsonVal(framework, cv, append(ancestors, k), depth+1, allowFlightRefID, budget)
			}
		}
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok {
				if strings.HasPrefix(s, "$ACTION_ID_") {
					c.addAction(strings.TrimPrefix(s, "$ACTION_ID_"), "", "flight_array_action_id")
				}
			} else {
				c.walkParsedJsonVal(framework, item, ancestors, depth+1, allowFlightRefID, budget)
			}
		}
	case string:
		if strings.HasPrefix(v, "$ACTION_ID_") {
			c.addAction(strings.TrimPrefix(v, "$ACTION_ID_"), "", "flight_str_action_id")
		}
	}
}

func (c *spaAuditCollectorGo) auditNuxt3DevalueJson(raw []byte) {
	var arr []any
	if json.Unmarshal(raw, &arr) != nil || len(arr) == 0 {
		return
	}
	c.frameworks["Nuxt3-Devalue"] = true

	// Pass 1: Build parent-reference set & transitive i18n-tainted slot closure across Obj and Arr/Reactive tuples
	hasParent := make(map[int]bool, len(arr))
	i18nTainted := make(map[int]bool)
	var i18nQueue []int
	asIdx := func(v any) (int, bool) {
		fv, ok := v.(float64)
		if !ok {
			return -1, false
		}
		idx := int(fv)
		if float64(idx) != fv || idx < 0 || idx >= len(arr) {
			return -1, false
		}
		return idx, true
	}
	for _, slot := range arr {
		switch sv := slot.(type) {
		case map[string]any:
			for k, fv := range sv {
				if tIdx, ok := asIdx(fv); ok {
					hasParent[tIdx] = true
					if hasSpaI18nAncestorGo([]string{k}) && !i18nTainted[tIdx] {
						i18nTainted[tIdx] = true
						i18nQueue = append(i18nQueue, tIdx)
					}
				}
			}
		case []any:
			for _, elem := range sv {
				if tIdx, ok := asIdx(elem); ok {
					hasParent[tIdx] = true
				}
			}
		}
	}
	for len(i18nQueue) > 0 {
		cur := i18nQueue[len(i18nQueue)-1]
		i18nQueue = i18nQueue[:len(i18nQueue)-1]
		switch sv := arr[cur].(type) {
		case map[string]any:
			for _, fv := range sv {
				if cIdx, ok := asIdx(fv); ok && !i18nTainted[cIdx] {
					i18nTainted[cIdx] = true
					i18nQueue = append(i18nQueue, cIdx)
				}
			}
		case []any:
			for _, elem := range sv {
				if cIdx, ok := asIdx(elem); ok && !i18nTainted[cIdx] {
					i18nTainted[cIdx] = true
					i18nQueue = append(i18nQueue, cIdx)
				}
			}
		}
	}

	// Pass 2: Walk strictly from root (index-0 or unreferenced) non-i18n slots and deduplicate by value slot
	activeSlots := make(map[int]bool)
	evaluatedValSlots := make(map[int]bool)
	var walkSlot func(idx, depth int, anc []string)
	walkSlot = func(idx, depth int, anc []string) {
		if depth > 14 || idx < 0 || idx >= len(arr) || i18nTainted[idx] || activeSlots[idx] {
			return
		}
		activeSlots[idx] = true
		defer delete(activeSlots, idx)

		switch sv := arr[idx].(type) {
		case map[string]any:
			keys := make([]string, 0, len(sv))
			for k := range sv {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				if hasSpaI18nAncestorGo([]string{k}) {
					continue
				}
				if tIdx, ok := asIdx(sv[k]); ok {
					if i18nTainted[tIdx] {
						continue
					}
					switch tv := arr[tIdx].(type) {
					case string:
						if !evaluatedValSlots[tIdx] {
							evaluatedValSlots[tIdx] = true
							c.evalKV("Nuxt3-Devalue", anc, k, tv, false)
						}
					case map[string]any, []any:
						walkSlot(tIdx, depth+1, append(anc, k))
					}
				} else if sVal, ok := sv[k].(string); ok {
					c.evalKV("Nuxt3-Devalue", anc, k, sVal, false)
				}
			}
		case []any:
			for _, elem := range sv {
				if tIdx, ok := asIdx(elem); ok && !i18nTainted[tIdx] {
					walkSlot(tIdx, depth+1, anc)
				}
			}
		}
	}
	for i := range arr {
		if (i == 0 || !hasParent[i]) && !i18nTainted[i] {
			walkSlot(i, 0, nil)
		}
	}
}

func skipJsWsAndCommentsSpaGo(src string, i int) int {
	n := len(src)
	for i < n {
		c := src[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			i++
			continue
		}
		if i+1 < n && c == '/' && src[i+1] == '/' {
			i += 2
			for i < n && src[i] != '\n' {
				i++
			}
			continue
		}
		if i+1 < n && c == '/' && src[i+1] == '*' {
			i += 2
			for i+1 < n && !(src[i] == '*' && src[i+1] == '/') {
				i++
			}
			if i+2 <= n {
				i += 2
			} else {
				i = n
			}
			continue
		}
		break
	}
	return i
}

func readJsQuotedStrAtSpaGo(src string, startQ, maxBytes int) (int, string, bool) {
	n := len(src)
	if startQ >= n || (src[startQ] != '"' && src[startQ] != '\'') {
		return startQ, "", false
	}
	q := src[startQ]
	i := startQ + 1
	var sb strings.Builder
	for i < n {
		ch := src[i]
		if ch == q {
			return i + 1, sb.String(), true
		}
		if ch == '\\' && i+1 < n {
			esc := src[i+1]
			switch esc {
			case '"', '\'', '\\', '/':
				if sb.Len() < maxBytes {
					sb.WriteByte(esc)
				}
				i += 2
			case 'n':
				if sb.Len() < maxBytes {
					sb.WriteByte('\n')
				}
				i += 2
			case 'r':
				if sb.Len() < maxBytes {
					sb.WriteByte('\r')
				}
				i += 2
			case 't':
				if sb.Len() < maxBytes {
					sb.WriteByte('\t')
				}
				i += 2
			case 'x':
				if i+3 < n {
					if bv, err := strconv.ParseUint(src[i+2:i+4], 16, 8); err == nil && sb.Len() < maxBytes {
						sb.WriteRune(rune(bv))
					}
					i += 4
				} else {
					i += 2
				}
			case 'u':
				if i+5 < n {
					if uv, err := strconv.ParseUint(src[i+2:i+6], 16, 16); err == nil && sb.Len() < maxBytes {
						sb.WriteRune(rune(uv))
					}
					i += 6
				} else {
					i += 2
				}
			default:
				if sb.Len() < maxBytes {
					sb.WriteByte(esc)
				}
				i += 2
			}
			continue
		}
		if sb.Len() < maxBytes {
			sb.WriteByte(ch)
		}
		i++
	}
	return n, "", false
}

func isJsIdentStartSpaGo(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_' || b == '$'
}

func isJsIdentContSpaGo(b byte) bool {
	return isJsIdentStartSpaGo(b) || (b >= '0' && b <= '9') || b == '-'
}

func indexAsciiFoldSpaGo(hay, needleLow string, start int) int {
	nl := len(needleLow)
	if nl == 0 || start < 0 || start+nl > len(hay) {
		return -1
	}
	lim := len(hay) - nl
	for i := start; i <= lim; i++ {
		ok := true
		for j := 0; j < nl; j++ {
			hb := hay[i+j]
			if hb >= 'A' && hb <= 'Z' {
				hb += 'a' - 'A'
			}
			if hb != needleLow[j] {
				ok = false
				break
			}
		}
		if ok {
			return i
		}
	}
	return -1
}

// Bounded lexical JS/JSON object-literal walker (`depth <= 24`) matching Rust `walk_js_or_json_value` 1:1
// for SvelteKit `data: [{type:"data",data:{...}}]` and Nuxt 2 `window.__NUXT__` unquoted literals.
func (c *spaAuditCollectorGo) walkJsOrJsonLiteralSpaGo(
	framework string,
	src string,
	start, depth int,
	ancestors []string,
	currentKey string,
	hasKey bool,
	budget *int,
) int {
	n := len(src)
	i := skipJsWsAndCommentsSpaGo(src, start)
	if i >= n || depth > 24 || *budget <= 0 {
		return n
	}
	*budget--
	b := src[i]
	if b == '"' || b == '\'' {
		if nxt, valS, ok := readJsQuotedStrAtSpaGo(src, i, 2048); ok {
			if hasKey {
				c.evalKV(framework, ancestors, currentKey, valS, false)
			} else if strings.HasPrefix(valS, "$ACTION_ID_") {
				c.addAction(strings.TrimPrefix(valS, "$ACTION_ID_"), "", "js_lit_action_id")
			}
			return nxt
		}
		return i + 1
	}
	if b == '{' {
		i++
		for i < n && *budget > 0 {
			i = skipJsWsAndCommentsSpaGo(src, i)
			if i >= n {
				break
			}
			if src[i] == '}' {
				return i + 1
			}
			if src[i] == ',' {
				i++
				continue
			}
			var keyName string
			afterK := -1
			if src[i] == '"' || src[i] == '\'' {
				if nk, ks, ok := readJsQuotedStrAtSpaGo(src, i, 128); ok {
					afterK, keyName = nk, ks
				}
			} else if isJsIdentStartSpaGo(src[i]) {
				ke := i + 1
				for ke < n && isJsIdentContSpaGo(src[ke]) {
					ke++
				}
				afterK, keyName = ke, src[i:ke]
			}
			if afterK < 0 {
				i++
				continue
			}
			i = skipJsWsAndCommentsSpaGo(src, afterK)
			if i >= n || src[i] != ':' {
				continue
			}
			i = skipJsWsAndCommentsSpaGo(src, i+1)
			if i < n && (src[i] == '{' || src[i] == '[') {
				nxt := c.walkJsOrJsonLiteralSpaGo(framework, src, i, depth+1, append(ancestors, keyName), "", false, budget)
				if nxt <= i {
					nxt = i + 1
				}
				i = nxt
			} else {
				nxt := c.walkJsOrJsonLiteralSpaGo(framework, src, i, depth+1, ancestors, keyName, true, budget)
				if nxt <= i {
					nxt = i + 1
				}
				i = nxt
			}
		}
		return i
	}
	if b == '[' {
		i++
		for i < n && *budget > 0 {
			i = skipJsWsAndCommentsSpaGo(src, i)
			if i >= n {
				break
			}
			if src[i] == ']' {
				return i + 1
			}
			if src[i] == ',' {
				i++
				continue
			}
			nxt := c.walkJsOrJsonLiteralSpaGo(framework, src, i, depth+1, ancestors, "", false, budget)
			if nxt <= i {
				nxt = i + 1
			}
			i = nxt
		}
		return i
	}
	parenDepth := 0
	for i < n {
		ch := src[i]
		if ch == '"' || ch == '\'' {
			if nxt, _, ok := readJsQuotedStrAtSpaGo(src, i, 256); ok {
				i = nxt
				continue
			}
		}
		if ch == '(' {
			parenDepth++
		} else if ch == ')' {
			if parenDepth > 0 {
				parenDepth--
			} else {
				break
			}
		} else if parenDepth == 0 && (ch == ',' || ch == '}' || ch == ']') {
			break
		}
		i++
	}
	return i
}

func decodeJsQuotedLiteralSpaGo(lit string) string {
	t := strings.TrimSpace(lit)
	if len(t) < 2 {
		return ""
	}
	if t[0] == '"' {
		if u, err := strconv.Unquote(t); err == nil {
			return u
		}
	}
	q := t[0]
	inner := t[1 : len(t)-1]
	var sb strings.Builder
	sb.Grow(len(inner))
	for i := 0; i < len(inner); i++ {
		if inner[i] == '\\' && i+1 < len(inner) {
			i++
			switch inner[i] {
			case 'n':
				sb.WriteByte('\n')
			case 'r':
				sb.WriteByte('\r')
			case 't':
				sb.WriteByte('\t')
			case '\\', '"', '\'', '/':
				sb.WriteByte(inner[i])
			default:
				if inner[i] == q {
					sb.WriteByte(q)
				} else {
					sb.WriteByte('\\')
					sb.WriteByte(inner[i])
				}
			}
			continue
		}
		sb.WriteByte(inner[i])
	}
	return sb.String()
}

func looksLikeRscRowStartSpaGo(s string) bool {
	t := strings.TrimLeft(s, " \t\r")
	col := strings.IndexByte(t, ':')
	if col <= 0 || col > 10 {
		return false
	}
	for i := 0; i < col; i++ {
		ch := t[i]
		if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')) {
			return false
		}
	}
	if col+1 >= len(t) {
		return false
	}
	switch t[col+1] {
	case '[', '{', '"', 'I', 'H', 'T', 'E', 'D', 'J', 'W':
		return true
	}
	return false
}

func isAuthenticRscFlightPayloadGo(ct string, body string) bool {
	ctLow := strings.ToLower(ct)
	if strings.Contains(ctLow, "text/x-component") {
		return looksLikeRscRowStartSpaGo(body)
	}
	if strings.Contains(ctLow, "text/html") {
		return false
	}
	linesOK := 0
	for _, ln := range strings.SplitN(strings.TrimSpace(body), "\n", 6) {
		if looksLikeRscRowStartSpaGo(ln) {
			linesOK++
		}
	}
	return linesOK >= 1
}

func (c *spaAuditCollectorGo) auditRscFlightStreamText(flight string) {
	if strings.TrimSpace(flight) == "" {
		return
	}
	c.frameworks["Next.js-RSC-Flight"] = true
	for _, rawLn := range strings.Split(flight, "\n") {
		ln := strings.TrimSpace(rawLn)
		if ln == "" {
			continue
		}
		col := strings.IndexByte(ln, ':')
		if col <= 0 || col > 10 {
			continue
		}
		validHex := true
		for i := 0; i < col; i++ {
			ch := ln[i]
			if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')) {
				validHex = false
				break
			}
		}
		if !validHex {
			continue
		}
		payload := strings.TrimSpace(ln[col+1:])
		if strings.HasPrefix(payload, "T") {
			if comma := strings.IndexByte(payload, ','); comma > 1 && comma <= 10 {
				isHexLen := true
				for i := 1; i < comma; i++ {
					ch := payload[i]
					if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')) {
						isHexLen = false
						break
					}
				}
				if isHexLen {
					payload = strings.TrimSpace(payload[comma+1:])
				}
			}
		}
		tagLen := 0
		for tagLen < len(payload) && tagLen < 4 && payload[tagLen] >= 'A' && payload[tagLen] <= 'Z' {
			tagLen++
		}
		if tagLen > 0 && tagLen < len(payload) && (payload[tagLen] == '[' || payload[tagLen] == '{') {
			payload = payload[tagLen:]
		}
		if payload == "" || (payload[0] != '[' && payload[0] != '{' && payload[0] != '"') {
			continue
		}
		hasSrvRefHint := strings.Contains(payload, `"bound"`) || strings.Contains(payload, `"$F`) || strings.Contains(payload, `"chunks"`)
		var parsed any
		if json.Unmarshal([]byte(payload), &parsed) == nil {
			budget := 4096
			c.walkParsedJsonVal("Next.js-RSC-Flight", parsed, nil, 0, hasSrvRefHint, &budget)
		}
	}
}

func (c *spaAuditCollectorGo) harvestJsChunkActions(jsText string) {
	for _, m := range reSpaCreateSrvRefGo.FindAllStringSubmatch(jsText, 32) {
		if len(m) >= 2 {
			expName := ""
			if len(m) >= 3 {
				expName = m[2]
			}
			c.addAction(m[1], expName, "js_createServerReference")
		}
	}
	for _, m := range reSpaRegSrvRefAltGo.FindAllStringSubmatch(jsText, 24) {
		if len(m) >= 2 {
			c.addAction(m[1], "", "js_registerServerReference")
		}
	}
	for _, m := range reSpaActionInputGo.FindAllStringSubmatch(jsText, 24) {
		if len(m) >= 2 {
			c.addAction(m[1], "", "js_action_id_literal")
		}
	}
}

func isStrictlyReadOnlyServerActionNameGo(name string) bool {
	n := strings.TrimSpace(name)
	if n == "" {
		return false
	}
	low := strings.ToLower(n)
	for _, mutTok := range []string{
		"delete", "remove", "drop", "purge", "destroy", "wipe", "clear",
		"update", "edit", "modify", "patch", "put", "set", "save", "write",
		"create", "add", "insert", "new", "register", "signup", "login", "logout",
		"reset", "revoke", "rotate", "grant", "assign", "promote", "demote",
		"exec", "execute", "run", "trigger", "dispatch", "send", "mail", "notify",
		"pay", "charge", "refund", "transfer", "checkin", "checkout", "uncheck",
		"order", "submit", "upload", "import", "sync", "enable", "disable", "toggle",
		"approve", "reject", "mutate",
	} {
		if strings.Contains(low, mutTok) {
			return false
		}
	}
	for _, roPfx := range []string{
		"get", "list", "fetch", "read", "load", "find", "query", "search",
		"export", "inspect", "view", "describe", "whoami", "current",
	} {
		if strings.HasPrefix(low, roPfx) {
			return true
		}
	}
	return false
}

func isPrivilegedAdminActionNameGo(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" {
		return false
	}
	for _, privTok := range []string{
		"admin", "superuser", "root", "tenant", "grantrole", "setrole", "revokerole",
		"impersonat", "billing", "apikey", "secret", "systemconfig", "deleteuser",
		"deletetenant", "exportusers", "auditlog", "internal",
	} {
		if strings.Contains(low, privTok) {
			return true
		}
	}
	return false
}

func looksLikeUnauthNextActionDispatcherReachedGo(st int, hdr http.Header, body string, rootSt int, rootBody string) bool {
	if st == 401 || st == 403 || st == 405 || st == 0 {
		return false
	}
	if st >= 300 && st < 400 {
		loc := ""
		if hdr != nil {
			loc = strings.ToLower(hdr.Get("Location"))
		}
		if strings.Contains(loc, "login") || strings.Contains(loc, "signin") || strings.Contains(loc, "auth") || loc != "" {
			return false
		}
	}
	if hdr != nil {
		if strings.TrimSpace(hdr.Get("x-nextjs-action-not-found")) != "" {
			return true
		}
		ct := strings.ToLower(hdr.Get("Content-Type"))
		if strings.Contains(ct, "text/x-component") && looksLikeRscRowStartSpaGo(body) {
			return true
		}
	}
	low := strings.ToLower(body)
	if strings.Contains(low, "server action not found") ||
		strings.Contains(low, "failed to find server action") ||
		strings.Contains(low, "next_rsc_err") {
		if rootSt != st || !strings.Contains(strings.ToLower(rootBody), "server action not found") {
			return true
		}
	}
	return false
}

func (e *webPostureBatchEngine) auditSpaRscAndServerActionsGo(
	tgt WebPostureTargetGo,
	baseURL string,
	stRoot int,
	hdrRoot http.Header,
	bRoot []byte,
	hd *WebPostureHostDataGo,
) {
	if !e.isTargetURLInBatchScopeGo(baseURL) {
		return
	}
	noStoreHdrs := map[string]string{
		"Cache-Control": "no-store, no-cache, max-age=0, private",
		"Pragma":        "no-cache",
	}
	if stRoot == 0 && len(bRoot) == 0 {
		stRoot, hdrRoot, bRoot = e.fetchGo(true, "GET", baseURL, noStoreHdrs, nil, 262144)
	}
	if stRoot <= 0 {
		return
	}

	col := newSpaAuditCollectorGo()
	htmlSample := bRoot
	if len(htmlSample) > 262144 {
		htmlSample = htmlSample[:262144]
	}
	htmlStr := string(htmlSample)

	// 1. Parse inline Next.js App Router `self.__next_f.push([...])` chunks & `$ACTION_ID_` inputs
	var flightBuilder strings.Builder
	for _, m := range reSpaRscNextFPushGo.FindAllStringSubmatch(htmlStr, 128) {
		if len(m) >= 2 {
			dec := decodeJsQuotedLiteralSpaGo(m[1])
			if dec != "" && flightBuilder.Len()+len(dec) < 262144 {
				if flightBuilder.Len() > 0 && !strings.HasSuffix(flightBuilder.String(), "\n") && looksLikeRscRowStartSpaGo(dec) {
					flightBuilder.WriteByte('\n')
				}
				flightBuilder.WriteString(dec)
			}
		}
	}
	for _, am := range reSpaActionInputGo.FindAllStringSubmatch(htmlStr, 32) {
		if len(am) >= 2 {
			col.addAction(am[1], "", "html_form_action_id")
		}
	}
	inlineFlight := flightBuilder.String()
	if inlineFlight != "" {
		col.auditRscFlightStreamText(inlineFlight)
	}

	// 2. Parse Next.js Pages Router `<script id="__NEXT_DATA__">`
	if mNext := reWebNextDataGo.FindSubmatch(htmlSample); len(mNext) >= 2 {
		var nd any
		if json.Unmarshal(mNext[1], &nd) == nil {
			col.frameworks["Next.js-Pages-SSR"] = true
			budget := 6144
			col.walkParsedJsonVal("Next.js-Pages-SSR", nd, nil, 0, false, &budget)
		}
	}

	// 3. Parse Nuxt 3 `<script id="__NUXT_DATA__">` devalue array
	if mNuxt3 := reSpaNuxtDataScriptGo.FindSubmatch(htmlSample); len(mNuxt3) >= 2 {
		col.auditNuxt3DevalueJson(mNuxt3[1])
	}

	// 4. Parse Nuxt 2 / Remix / React-Router window hydration globals (strict JSON + unquoted JS object literals)
	for _, wm := range reSpaWinGlobalJsonGo.FindAllStringSubmatch(htmlStr, 8) {
		if len(wm) >= 4 {
			fwName := "SPA-SSR"
			switch strings.ToLower(wm[1]) {
			case "__nuxt__":
				fwName = "Nuxt-SSR"
			case "__remixcontext":
				fwName = "Remix-SSR"
			case "__reactroutercontext":
				fwName = "ReactRouter-SSR"
			}
			rawJ := wm[3]
			if wm[2] != "" {
				rawJ = decodeJsQuotedLiteralSpaGo(wm[2])
			}
			if rawJ != "" {
				col.frameworks[fwName] = true
				var parsed any
				if json.Unmarshal([]byte(rawJ), &parsed) == nil {
					budget := 4096
					col.walkParsedJsonVal(fwName, parsed, nil, 0, false, &budget)
				} else {
					budget := 4096
					_ = col.walkJsOrJsonLiteralSpaGo(fwName, rawJ, 0, 0, nil, "", false, &budget)
				}
			}
		}
	}

	// 5. Parse SvelteKit `__sveltekit_*` (`data: [...]`) supporting unquoted JS object literals (`1:1` with Rust)
	for locPos := 0; locPos < len(htmlStr); {
		hit := indexAsciiFoldSpaGo(htmlStr, "__sveltekit_", locPos)
		if hit < 0 {
			break
		}
		winEnd := hit + 131072
		if winEnd > len(htmlStr) {
			winEnd = len(htmlStr)
		}
		win := htmlStr[hit:winEnd]
		if dRel := indexAsciiFoldSpaGo(win, "data:", 0); dRel >= 0 {
			p := skipJsWsAndCommentsSpaGo(win, dRel+5)
			if p < len(win) && (win[p] == '[' || win[p] == '{') {
				col.frameworks["SvelteKit"] = true
				budget := 4096
				_ = col.walkJsOrJsonLiteralSpaGo("SvelteKit", win, p, 0, nil, "", false, &budget)
			}
		}
		locPos = hit + 12
	}

	// 6. Detect Next.js App Router signals & probe live read-only `RSC: 1` Flight wire stream
	varyHdr := ""
	xPowered := ""
	hasNextHeader := false
	if hdrRoot != nil {
		varyHdr = strings.ToLower(strings.Join(hdrRoot.Values("Vary"), ","))
		xPowered = strings.ToLower(hdrRoot.Get("X-Powered-By"))
		for hk := range hdrRoot {
			if strings.HasPrefix(strings.ToLower(hk), "x-nextjs-") || strings.EqualFold(hk, "x-matched-path") {
				hasNextHeader = true
				break
			}
		}
	}
	isNextCandidate := inlineFlight != "" ||
		strings.Contains(htmlStr, "/_next/") ||
		strings.Contains(varyHdr, "rsc") ||
		strings.Contains(varyHdr, "next-router-state-tree") ||
		strings.Contains(xPowered, "next.js") ||
		strings.Contains(strings.ToLower(tgt.TechStack), "next") ||
		hasNextHeader

	var liveFlightChunkRefs []string
	if isNextCandidate {
		rscHdrs := map[string]string{
			"RSC":           "1",
			"Accept":        "text/x-component, */*;q=0.5",
			"Cache-Control": "no-store, no-cache, max-age=0, private",
			"Pragma":        "no-cache",
		}
		calGet, okCalGet := e.calibrateRscFlightGo(baseURL, rscHdrs)
		if okCalGet {
			rscRoutes := []string{baseURL}
			for _, ep := range tgt.Endpoints {
				epU := resolvePostureRefURLGo(baseURL, ep)
				if epU != "" && epU != baseURL && e.isTargetURLInBatchScopeGo(epU) && len(rscRoutes) < 4 {
					lowP := strings.ToLower(epU)
					if !strings.HasSuffix(lowP, ".js") && !strings.HasSuffix(lowP, ".css") && !strings.HasSuffix(lowP, ".json") {
						rscRoutes = append(rscRoutes, epU)
					}
				}
			}
			for _, rscURL := range rscRoutes {
				stRsc, hdrRsc, bRsc := e.fetchGo(false, "GET", rscURL, rscHdrs, nil, 262144)
				if stRsc != 200 || len(bRsc) == 0 {
					continue
				}
				sRsc := string(bRsc)
				if isPostureSoft200Go(stRsc, sRsc, calGet) {
					continue
				}
				ctRsc := ""
				if hdrRsc != nil {
					ctRsc = hdrRsc.Get("Content-Type")
				}
				if !isAuthenticRscFlightPayloadGo(ctRsc, sRsc) {
					continue
				}
				col.auditRscFlightStreamText(sRsc)
				for _, im := range reSpaFlightImportGo.FindAllStringSubmatch(sRsc, 12) {
					if len(im) >= 2 {
						liveFlightChunkRefs = append(liveFlightChunkRefs, im[1])
					}
				}
			}
		}
	}

	// 7. Harvest client JS chunks for Next.js `createServerReference` / `$ACTION_ID_`
	chunkCandidates := make([]string, 0, 12)
	seenChunks := make(map[string]bool)
	addChunkRef := func(ref string) {
		full := resolvePostureRefURLGo(baseURL, ref)
		if full == "" || seenChunks[full] || !e.isTargetURLInBatchScopeGo(full) {
			return
		}
		seenChunks[full] = true
		chunkCandidates = append(chunkCandidates, full)
	}
	for _, jsU := range tgt.JsURLs {
		addChunkRef(jsU)
	}
	for _, sm := range reSpaScriptSrcAttrGo.FindAllStringSubmatch(htmlStr, 16) {
		if len(sm) >= 2 {
			addChunkRef(sm[1])
		}
	}
	for _, im := range reSpaFlightImportGo.FindAllStringSubmatch(inlineFlight, 12) {
		if len(im) >= 2 {
			addChunkRef(im[1])
		}
	}
	for _, ref := range liveFlightChunkRefs {
		addChunkRef(ref)
	}

	for i, cu := range chunkCandidates {
		if i >= 6 {
			break
		}
		jb := e.readCachedBodyFromDiskGo(cu)
		if len(jb) == 0 {
			stJ, _, fbJ := e.fetchGo(true, "GET", cu, noStoreHdrs, nil, 262144)
			if stJ == 200 && len(fbJ) > 0 {
				e.cacheBodyToDiskGo(cu, fbJ)
				jb = fbJ
			}
		}
		if len(jb) > 0 {
			if len(jb) > 262144 {
				jb = jb[:262144]
			}
			col.harvestJsChunkActions(string(jb))
		}
	}

	// Emit RSC Flight / SPA Hydration prop-exposure findings
	for _, pf := range col.findings {
		title := fmt.Sprintf("[CONFIRMED] %s Hydration / RSC Prop Secret Exposure (%s)", pf.Framework, pf.KeyPath)
		cat := "Next.js RSC / SPA Hydration Prop Exposure"
		owasp := "A05:2021 - Security Misconfiguration"
		desc := "Server Component yoki SSR hydration daraxtida maxfiy server kaliti yoxud ulanish satri to'g'ridan-to'g'ri mijoz brauzeriga serializatsiya qilingan."
		rem := "React Server Component'dan Client Component'ga faqat minimal DTO obyektini uzating, `import 'server-only'` qo'llang va oshkor bo'lgan kalitni darhol yangilang."
		if pf.RuleID == "RSC_USER_CREDENTIAL_HASH_LEAK" {
			title = fmt.Sprintf("[CONFIRMED] %s User Credential / MFA Prop Over-Serialization (%s)", pf.Framework, pf.KeyPath)
			owasp = "A04:2021 - Insecure Design"
			desc = "ORM foydalanuvchi obyekti filtrlanmasdan Client Component prop'lariga uzatilgani sababli parol xeshi yoki MFA siri oshkor bo'lgan."
		} else if pf.RuleID == "RSC_SENSITIVE_PII_PROP_OVEREXPOSURE" {
			title = fmt.Sprintf("[CONFIRMED] %s Sensitive PII Prop Over-Exposure (%s)", pf.Framework, pf.KeyPath)
			owasp = "A04:2021 - Insecure Design"
			desc = "SSR/RSC hydration yuklamasida yuqori sezgirlikdagi shaxsiy ma'lumot (SSN/IBAN) ochiq serializatsiya qilingan."
		}
		vec := "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"
		if pf.CVSS < 8.0 {
			vec = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
		}
		ev := fmt.Sprintf("Rule=%s | Framework=%s | Path=%s | Value=%s | %s", pf.RuleID, pf.Framework, pf.KeyPath, pf.RedactedPreview, pf.Reason)
		if e.addFindingGo(WebPostureFindingGo{
			Agent:       "DEADHAND-Web (SPA-RSC-Auditor)",
			Title:       title,
			Category:    cat,
			Severity:    pf.Severity,
			CVSS:        pf.CVSS,
			Vector:      vec,
			CWE:         pf.CWE,
			OWASP:       owasp,
			Asset:       baseURL,
			Evidence:    ev,
			Description: desc,
			Remediation: rem,
			QoD:         pf.QoD,
		}) && hd != nil {
			hd.SpaRscFindings++
		}
	}

	// 8. Register discovered Next.js Server Actions & run Dual-Baseline Read-Only Boundary Verification
	if len(col.actions) > 0 {
		actIDs := make([]string, 0, len(col.actions))
		for aid := range col.actions {
			actIDs = append(actIDs, aid)
		}
		sort.Strings(actIDs)

		riskTags := []string{"NEXT_SERVER_ACTION"}
		for i, aid := range actIDs {
			if i >= 16 {
				break
			}
			riskTags = append(riskTags, "next-action:"+aid)
		}
		e.addEndpointGo(WebPostureEndpointGo{
			URL:      baseURL,
			Method:   "POST",
			Category: "api_endpoint",
			RiskTags: riskTags,
			Source:   "nextjs_rsc_action",
		})

		e.verifyNextServerActionsBoundaryReadOnlyGo(baseURL, stRoot, string(htmlSample), col, actIDs, hd)

		if hd != nil {
			limA := len(actIDs)
			if limA > 24 {
				limA = 24
			}
			hd.NextActions = append([]string{}, actIDs[:limA]...)
		}
	}

	if hd != nil && len(col.frameworks) > 0 {
		fws := make([]string, 0, len(col.frameworks))
		for fw := range col.frameworks {
			fws = append(fws, fw)
		}
		sort.Strings(fws)
		hd.SpaFrameworks = fws
	}
}

func buildRscCalibrationURLGo(baseURL, calSuffix string) string {
	pu, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || pu == nil || pu.Host == "" {
		return strings.SplitN(baseURL, "?", 2)[0] + calSuffix
	}
	cp := *pu
	cp.Path = strings.TrimRight(cp.Path, "/") + calSuffix
	cp.RawPath = ""
	cp.RawQuery = ""
	cp.Fragment = ""
	return cp.String()
}

func (e *webPostureBatchEngine) calibrateRscFlightGo(baseURL string, rscHdrs map[string]string) (postureCalProfileGo, bool) {
	u1 := buildRscCalibrationURLGo(baseURL, "/_dh_rsc_cal_91827a")
	u2 := buildRscCalibrationURLGo(baseURL, "/_dh_rsc_cal_47261b")
	st1, _, b1 := e.fetchGo(false, "GET", u1, rscHdrs, nil, 65536)
	if st1 == 0 {
		return postureCalProfileGo{status: -1}, false
	}
	_, _, b2 := e.fetchGo(false, "GET", u2, rscHdrs, nil, 65536)
	s1 := string(b1)
	sample := b1
	if len(sample) > 16384 {
		sample = sample[:16384]
	}
	return postureCalProfileGo{
		status: st1,
		length: len(s1),
		sig16:  postureBodySig16Go(s1),
		skel:   structuralHashWebBfsGo(sample),
		jitter: absIntGo(len(s1) - len(b2)),
	}, true
}

func isRscActionErrorOrAuthRejectionGo(body string) bool {
	low := strings.ToLower(body)
	for _, errSig := range []string{
		`:e{"digest"`, `"digest":`, "next_rsc_err", "next_redirect", "next_not_found",
		"server action not found", "failed to find server action",
		`"unauthorized"`, `"unauthenticated"`, "not authenticated", "authentication required",
		"login required", "please sign in", "access denied", "permission denied",
		`"forbidden"`, "invalid session", "session expired",
	} {
		if strings.Contains(low, errSig) {
			return true
		}
	}
	return false
}

func (e *webPostureBatchEngine) verifyNextServerActionsBoundaryReadOnlyGo(
	baseURL string,
	stRoot int,
	rootBody string,
	col *spaAuditCollectorGo,
	actIDs []string,
	hd *WebPostureHostDataGo,
) {
	// Dual-Baseline calibration with two synthetic non-existent 40-hex canary IDs (`0%` real action execution)
	const canaryID1 = "0000000000000000000000000000000000000001"
	const canaryID2 = "fffffffffffffffffffffffffffffffffffffffe"
	mkActionHdrs := func(aid string) map[string]string {
		return map[string]string{
			"Next-Action":            aid,
			"Accept":                 "text/x-component, application/json;q=0.8",
			"Content-Type":           "text/plain;charset=UTF-8",
			"Next-Router-State-Tree": "%5B%22%22%2C%7B%7D%5D",
			"Cache-Control":          "no-store, no-cache, max-age=0, private",
			"Pragma":                 "no-cache",
		}
	}
	stC1, hdrC1, bC1 := e.fetchGo(false, "POST", baseURL, mkActionHdrs(canaryID1), []byte("[]"), 65536)
	if stC1 == 0 {
		return
	}
	stC2, _, bC2 := e.fetchGo(false, "POST", baseURL, mkActionHdrs(canaryID2), []byte("[]"), 65536)
	sC1 := string(bC1)
	sampleC1 := bC1
	if len(sampleC1) > 16384 {
		sampleC1 = sampleC1[:16384]
	}
	calAct := postureCalProfileGo{
		status: stC1,
		length: len(sC1),
		sig16:  postureBodySig16Go(sC1),
		skel:   structuralHashWebBfsGo(sampleC1),
		jitter: absIntGo(len(sC1) - len(bC2)),
	}
	_ = stC2

	// Phase A: Strictly read-only getter Server Actions (`get*`, `list*`, `fetch*`, `export*` with zero mutating verbs)
	probedGetters := 0
	for _, aid := range actIDs {
		if probedGetters >= 4 {
			break
		}
		meta := col.actions[aid]
		if !isStrictlyReadOnlyServerActionNameGo(meta.ExportedName) {
			continue
		}
		probedGetters++
		stA, hdrA, bA := e.fetchGo(false, "POST", baseURL, mkActionHdrs(aid), []byte("[]"), 131072)
		if stA != 200 || len(bA) < 12 {
			continue
		}
		sA := string(bA)
		if isPostureSoft200Go(stA, sA, calAct) {
			continue
		}
		ctA := ""
		if hdrA != nil {
			ctA = hdrA.Get("Content-Type")
		}
		if !isAuthenticRscFlightPayloadGo(ctA, sA) || isRscActionErrorOrAuthRejectionGo(sA) {
			continue
		}
		// Require structured object/array payload in Flight response (not bare `0:null` or `0:false`)
		if !strings.Contains(sA, `"{`) && !strings.Contains(sA, `:{`) && !strings.Contains(sA, `:[{`) {
			continue
		}

		// Audit returned Flight payload for secrets/hashes and require EITHER secret/PII leak OR privileged/admin getter
		// so public Next.js App Router getters (`getPublicPosts`, `listCategories`) produce 0% False Positives.
		subCol := newSpaAuditCollectorGo()
		subCol.auditRscFlightStreamText(sA)
		isPriv := isPrivilegedAdminActionNameGo(meta.ExportedName)
		if len(subCol.findings) == 0 && !isPriv {
			continue
		}
		sev := "High"
		cvss := 8.2
		extraLeak := ""
		if len(subCol.findings) > 0 {
			sev = "Critical"
			cvss = 9.1
			extraLeak = fmt.Sprintf(" | LeakedProp=%s (%s)", subCol.findings[0].KeyPath, subCol.findings[0].RedactedPreview)
		}

		ev := fmt.Sprintf(
			"Next-Action=%s | Function=%s | HTTP 200 (%s, %dB vs Canary HTTP %d/%dB)%s",
			aid, meta.ExportedName, strings.TrimSpace(ctA), len(bA), stC1, len(bC1), extraLeak,
		)
		if e.addFindingGo(WebPostureFindingGo{
			Agent:       "DEADHAND-Web (Next-Action-Auditor)",
			Title:       fmt.Sprintf("[CONFIRMED] Unauthenticated Next.js Server-Action Data Exposure (%s)", meta.ExportedName),
			Category:    "Next.js Server-Action Authorization Boundary",
			Severity:    sev,
			CVSS:        cvss,
			Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
			CWE:         "CWE-306",
			OWASP:       "A01:2021 - Broken Access Control",
			Asset:       baseURL,
			Evidence:    ev,
			Description: "Next.js `" + meta.ExportedName + "` Server Action autentifikatsiya tekshiruvisiz to'g'ridan-to'g'ri `Next-Action` RPC chaqiruviga maxfiy yoki ichki RSC Flight ma'lumotlarini qaytardi.",
			Remediation: "Har bir `'use server'` funksiyasi boshida `const session = await auth(); if (!session) throw new Error('Unauthorized');` tekshiruvini majburiy bajaring.",
			QoD:         96,
		}) && hd != nil {
			hd.SpaRscFindings++
		}
	}

	// Phase B: Zero-execution boundary check for privileged/mutating admin Server Actions
	// NEVER sends the mutating `Next-Action` ID; uses synthetic canary manifest-lookup proof (`stC1`, `hdrC1`, `sC1`).
	if !looksLikeUnauthNextActionDispatcherReachedGo(stC1, hdrC1, sC1, stRoot, rootBody) {
		return
	}
	var privNames []string
	var privSampleID string
	for _, aid := range actIDs {
		meta := col.actions[aid]
		if isPrivilegedAdminActionNameGo(meta.ExportedName) && !isStrictlyReadOnlyServerActionNameGo(meta.ExportedName) {
			privNames = append(privNames, meta.ExportedName)
			if privSampleID == "" {
				privSampleID = aid
			}
		}
	}
	if len(privNames) == 0 {
		return
	}
	sort.Strings(privNames)
	if len(privNames) > 5 {
		privNames = privNames[:5]
	}
	uHost := baseURL
	if pu, err := url.Parse(baseURL); err == nil && pu != nil && pu.Host != "" {
		uHost = pu.Host
	}
	evDisp := fmt.Sprintf(
		"Unauthenticated Next-Action Dispatcher Reached (Canary HTTP %d) | Exposed Privileged Action Refs: %s (SampleAction=%s)",
		stC1, strings.Join(privNames, ", "), privSampleID,
	)
	if e.addFindingGo(WebPostureFindingGo{
		Agent:       "DEADHAND-Web (Next-Action-Auditor)",
		Title:       fmt.Sprintf("Exposed Privileged Next.js Server-Action RPC Surface Without Edge Auth Gate (%s)", uHost),
		Category:    "Next.js Server-Action Authorization Boundary",
		Severity:    "Medium",
		CVSS:        6.5,
		Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
		CWE:         "CWE-862",
		OWASP:       "A01:2021 - Broken Access Control",
		Asset:       baseURL,
		Evidence:    evDisp,
		Description: "Autentifikatsiyasiz sahifa JS paketlarida imtiyozli admin Server Action identifikatorlari oshkor etilgan va `middleware.ts` qatlamida `Next-Action` RPC sarlavhasi uchun oldindan autentifikatsiya to'sig'i o'rnatilmagan.",
		Remediation: "`middleware.ts` da `request.headers.has('next-action')` so'rovlari uchun sessiya tokenini tekshiring hamda har bir `'use server'` action ichida RBAC avtorizatsiyasini majburiy bajaring.",
		QoD:         90,
	}) && hd != nil {
		hd.SpaRscFindings++
	}
}
