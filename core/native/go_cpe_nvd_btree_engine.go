// DEADHAND Native Go Service/HTTP -> NIST CPE 2.3 -> Full 527k NVD cpeMatch B-Tree Engine (ABI=1000, CGO=0)
// SPDX-License-Identifier: MIT
// Connects port-agnostic TCP/TLS/HTTP service detection, 5,600 protocol_cpe_extractors,
// 1,560 tech_fingerprints, and 540 favicon_mmh3 signatures directly to the 527k+ cve_advisories
// SQLite3 B-Tree (idx_cve_cpe23 + idx_cve_eco_pkg_ci) via O(log N) io.ReaderAt page seeks.
// Enforces Law 10 Distro Backport QoD: 60% calibration and HostKB lsc/verified=true banner suppression.
package main

import (
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const maxSqliteCellPayloadCpeGo = 4 * 1024 * 1024

type sqliteProtoExtractorRowGo struct {
	ExtractorID   string
	Protocol      string
	MatchField    string
	MatchToken    string
	CpePart       string
	CpeVendor     string
	CpeProduct    string
	Cpe23Template string
}

type compiledTechSigGo struct {
	Name     string
	Category string
	Source   string
	Pattern  *regexp.Regexp
	CPE23    string
	Vendor   string
	Product  string
	Part     string
}

type compiledSoftwareAliasGo struct {
	AliasID        string
	VendorTokens   []string
	ProductTokens  []string
	ExcludeTokens  []string
	BundlePrefixes []string
	CpeVendor      string
	CpeProduct     string
}

type compiledSurfaceIntelCacheGo struct {
	dbPath    string
	fileSize  int64
	mtimeNano int64
	techSigs  []compiledTechSigGo
	favicons  map[int32]string
	swAliases []compiledSoftwareAliasGo
}

var (
	surfaceIntelCacheMuGo sync.RWMutex
	surfaceIntelCacheGo   *compiledSurfaceIntelCacheGo
)

type DetectedCpeProductGo struct {
	Host          string `json:"host,omitempty"`
	Port          int    `json:"port,omitempty"`
	Protocol      string `json:"protocol,omitempty"`
	Source        string `json:"source"`
	ProductKey    string `json:"product_key"`
	Vendor        string `json:"vendor"`
	Product       string `json:"product"`
	Part          string `json:"part"`
	Version       string `json:"version"`
	CPE23         string `json:"cpe23"`
	BannerContext string `json:"banner_context,omitempty"`
}

type CpeCveAdvisoryHitGo struct {
	CVE           string  `json:"cve"`
	MinVer        string  `json:"min_ver"`
	MaxVer        string  `json:"max_ver"`
	CVSS          float64 `json:"cvss"`
	Severity      string  `json:"severity"`
	CWE           string  `json:"cwe"`
	IsKEV         bool    `json:"is_kev"`
	EPSS          float64 `json:"epss,omitempty"`
	RansomwareUse string  `json:"ransomware_use,omitempty"`
	Summary       string  `json:"summary"`
	Remediation   string  `json:"remediation"`
}

type CpeServiceVulnerabilityGo struct {
	RuleID                 string                `json:"rule_id"`
	Agent                  string                `json:"agent"`
	Host                   string                `json:"host"`
	Port                   int                   `json:"port,omitempty"`
	Asset                  string                `json:"asset"`
	Protocol               string                `json:"protocol,omitempty"`
	Vendor                 string                `json:"vendor"`
	Product                string                `json:"product"`
	DetectedVersion        string                `json:"detected_version"`
	FixedVersion           string                `json:"fixed_version,omitempty"`
	CPE23                  string                `json:"cpe23"`
	PrimaryCVE             string                `json:"primary_cve"`
	TopCVEs                []string              `json:"top_cves"`
	TotalMatchedCVEs       int                   `json:"total_matched_cves"`
	Severity               string                `json:"severity"`
	CVSS                   float64               `json:"cvss"`
	EPSS                   float64               `json:"epss,omitempty"`
	CWE                    string                `json:"cwe"`
	OWASP                  string                `json:"owasp"`
	HasKEV                 bool                  `json:"has_kev"`
	DistroBackportPossible bool                  `json:"distro_backport_possible"`
	QoD                    int                   `json:"qod"`
	Confidence             string                `json:"confidence"`
	Title                  string                `json:"title"`
	Evidence               string                `json:"evidence"`
	Remediation            string                `json:"remediation"`
	Advisories             []CpeCveAdvisoryHitGo `json:"advisories,omitempty"`
}

type StandaloneCpeResolutionReportGo struct {
	DetectedCPEs    []DetectedCpeProductGo      `json:"detected_cpes"`
	DetectedTech    []string                    `json:"detected_tech,omitempty"`
	Vulnerabilities []CpeServiceVulnerabilityGo `json:"cpe_cve_findings"`
	SuppressedByLSC int                         `json:"suppressed_by_lsc_count"`
}

var (
	reHtmlTitleStripCpeGo = regexp.MustCompile(`(?is)<title\b[^>]*>.*?</title>`)
	reNoiseBracketStripGo = regexp.MustCompile(`(?i)\[(?:http-title|ssl-cert|http-robots\.txt|http-favicon):[^\]]*\]`)
	reHtmlMetaGenTagGo    = regexp.MustCompile(`(?is)<meta\b[^>]*name=["']?generator["']?[^>]*>`)
	reHtmlMetaContentGo   = regexp.MustCompile(`(?is)\bcontent=["']([^"']{1,160})["']`)
	reGitPseudoVerCpeGo   = regexp.MustCompile(`(?i)(?:-\d{12,}-[0-9a-f]{7,40}$|^[0-9a-f]{7,40}$)`)
	reIsoDateVerCpeGo     = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}(?:\b|\.)`)
	rePrereleaseTagCpeGo  = regexp.MustCompile(`(?i)(?:[-.~_]|^|\d)(?:alpha|beta|rc|pre|dev)[._\-]?\d*`)
	reStrictPatchVerCpeGo = regexp.MustCompile(
		`(?i)^(?:\d+:)?v?\d+\.\d+(?:\.\d+|[-_]?p\d+|-h\d+|[rRsS]\d+(?:\.\d+)?|-\d+$)` +
			`(?:[a-z]{1,2}|-h\d+)?(?:[-.~+_][a-z0-9._\-]+)?$`,
	)
	reTwoSegVerCpeGo = regexp.MustCompile(
		`(?i)^(?:\d+:)?v?(\d+)\.(\d+)(?:[-_]?p(\d+)|-h(\d+)|[rRsS](\d+)|([a-z]{1,2}))?(?:[-.~+_][a-z0-9._\-]+)?$`,
	)
	reSemverFullTokenGo = regexp.MustCompile(
		`(?i)^(?:\d+:)?v?(\d+)(?:\.(\d+))?(?:\.(\d+))?` +
			`(?:\.(\d+)|\.v\d{6,10}|(?:[-_]?p|-h)(\d+)|[rRsS](\d+)(?:\.(\d+))?|-(\d+)(?:$|[+~]))?` +
			`(?:[-.~_]?(rc|alpha|beta|pre|dev)[._\-]?(\d*)|([a-z]{1,2}))?` +
			`(?:[+~][a-z0-9._\-]+|-r\d+|-\d+sv|-h\d+)?$`,
	)
	reDistroMarkerCpeGo = regexp.MustCompile(
		`(?i)(?:ubuntu|debian|\+deb\d+|\bdeb\d+u?\d*|\.el(?:7|8|9|10)\b|\.el(?:7|8|9|10)_` +
			`|\bcentos\b|\bfedora\b|\bredhat\b|\bred\s+hat\b|\brocky\b|\balmalinux\b` +
			`|\balpine\b|\bwolfi\b|\bchainguard\b|\bsuse\b|\bopensuse\b|\bamzn\d*|\.amzn\d*)`,
	)
	reUbuntu2404SshBpGo  = regexp.MustCompile(`(?i)9\.6p1\s+ubuntu-\d+ubuntu13\.(\d+)`)
	reUbuntu2204SshBpGo  = regexp.MustCompile(`(?i)8\.9p1\s+ubuntu-\d+ubuntu0\.(\d+)`)
	reDebian12SshBpGo    = regexp.MustCompile(`(?i)9\.2p1[^\r\n]*deb12u(\d+)`)
	reBannerWordTokCpeGo = regexp.MustCompile(`[a-z0-9][a-z0-9._\-]{2,36}`)
	reBitnamiSuffixRemGo = regexp.MustCompile(`(?i)\s*\(Bitnami\)`)
)

var ossEcosystemVendorsGo = map[string]bool{
	"npm": true, "pypi": true, "go": true, "maven": true, "packagist": true,
	"rubygems": true, "crates.io": true, "nuget": true, "pub": true, "hex": true,
	"linux": true, "wolfi": true, "chainguard": true, "github actions": true,
}

var clientSideExcludedProductsGo = map[string]bool{
	"chrome": true, "google_chrome": true, "firefox": true, "mozilla_firefox": true,
	"safari": true, "brave": true, "edge": true, "itunes": true, "os_x": true,
	"macos": true, "http_2": true, "7-zip": true, "winrar": true, "vlc_media_player": true,
	"slack": true, "winscp": true, "putty": true, "wireshark": true, "notepad++": true,
	"acrobat_reader_dc": true, "libreoffice": true, "filezilla_client": true,
}

var genericCpeSkipTokensGo = map[string]bool{
	"http": true, "https": true, "html": true, "head": true, "body": true,
	"server": true, "client": true, "service": true, "version": true, "portal": true,
	"admin": true, "login": true, "welcome": true, "default": true, "status": true,
	"error": true, "json": true, "text": true, "utf-8": true, "charset": true,
	"content": true, "type": true, "date": true, "keep-alive": true, "close": true,
	"connection": true, "cache": true, "control": true, "strict": true, "transport": true,
	"security": true, "linux": true, "windows": true, "ubuntu": true, "debian": true,
}

var osPackagedDaemonProductsGo = map[string]bool{
	"apache": true, "http_server": true, "nginx": true, "openssh": true, "php": true,
	"openssl": true, "postfix": true, "exim": true, "postgresql": true, "mariadb": true,
	"mysql": true, "redis": true, "memcached": true, "proftpd": true, "vsftpd": true,
	"dovecot": true, "bind": true, "squid": true, "varnish": true, "varnish_cache": true,
	"haproxy": true, "lighttpd": true, "tomcat": true, "roundcube": true, "webmail": true,
	"zabbix": true, "dnsmasq": true, "dropbear": true, "dropbear_ssh": true,
	"libssh": true, "samba": true, "cups": true,
}

type canonicalCpeMappingGo struct {
	Part    string
	Vendor  string
	Product string
}

var canonicalCpeMapGo = map[string]canonicalCpeMappingGo{
	"openssh":       {"a", "openbsd", "openssh"},
	"dropbear":      {"a", "dropbear_ssh_project", "dropbear_ssh"},
	"libssh":        {"a", "libssh", "libssh"},
	"routeros":      {"o", "mikrotik", "routeros"},
	"apache":        {"a", "apache", "http_server"},
	"http_server":   {"a", "apache", "http_server"},
	"tomcat":        {"a", "apache", "tomcat"},
	"activemq":      {"a", "apache", "activemq"},
	"kafka":         {"a", "apache", "kafka"},
	"airflow":       {"a", "apache", "airflow"},
	"guacamole":     {"a", "apache", "guacamole"},
	"couchdb":       {"a", "apache", "couchdb"},
	"cassandra":     {"a", "apache", "cassandra"},
	"flink":         {"a", "apache", "flink"},
	"druid":         {"a", "apache", "druid"},
	"superset":      {"a", "apache", "superset"},
	"apisix":        {"a", "apache", "apisix"},
	"struts":        {"a", "apache", "struts"},
	"solr":          {"a", "apache", "solr"},
	"ofbiz":         {"a", "apache", "ofbiz"},
	"hugegraph":     {"a", "apache", "hugegraph"},
	"zookeeper":     {"a", "apache", "zookeeper"},
	"nginx":         {"a", "f5", "nginx"},
	"f5_bigip":      {"a", "f5", "big-ip_access_policy_manager"},
	"php":           {"a", "php", "php"},
	"openssl":       {"a", "openssl", "openssl"},
	"mysql":         {"a", "oracle", "mysql"},
	"weblogic":      {"a", "oracle", "weblogic_server"},
	"mariadb":       {"a", "mariadb", "mariadb"},
	"postgresql":    {"a", "postgresql", "postgresql"},
	"redis":         {"a", "redis", "redis"},
	"memcached":     {"a", "memcached", "memcached"},
	"mongodb":       {"a", "mongodb", "mongodb"},
	"elasticsearch": {"a", "elastic", "elasticsearch"},
	"kibana":        {"a", "elastic", "kibana"},
	"logstash":      {"a", "elastic", "logstash"},
	"opensearch":    {"a", "amazon", "opensearch"},
	"grafana":       {"a", "grafana", "grafana"},
	"loki":          {"a", "grafana", "loki"},
	"prometheus":    {"a", "prometheus", "prometheus"},
	"alertmanager":  {"a", "prometheus", "alertmanager"},
	"gitlab":        {"a", "gitlab", "gitlab"},
	"gitea":         {"a", "gitea", "gitea"},
	"gogs":          {"a", "gogs", "gogs"},
	"forgejo":       {"a", "forgejo", "forgejo"},
	"jenkins":       {"a", "jenkins", "jenkins"},
	"teamcity":      {"a", "jetbrains", "teamcity"},
	"keycloak":      {"a", "redhat", "keycloak"},
	"harbor":        {"a", "linuxfoundation", "harbor"},
	"containerd":    {"a", "linuxfoundation", "containerd"},
	"argocd":        {"a", "argoproj", "argo_cd"},
	"vault":         {"a", "hashicorp", "vault"},
	"consul":        {"a", "hashicorp", "consul"},
	"nomad":         {"a", "hashicorp", "nomad"},
	"boundary":      {"a", "hashicorp", "boundary"},
	"etcd":          {"a", "etcd-io", "etcd"},
	"minio":         {"a", "minio", "minio"},
	"nexus":         {"a", "sonatype", "nexus_repository_manager"},
	"artifactory":   {"a", "jfrog", "artifactory"},
	"sonarqube":     {"a", "sonarsource", "sonarqube"},
	"confluence":    {"a", "atlassian", "confluence_server"},
	"jira":          {"a", "atlassian", "jira_server"},
	"bitbucket":     {"a", "atlassian", "bitbucket"},
	"bamboo":        {"a", "atlassian", "bamboo"},
	"jetty":         {"a", "eclipse", "jetty"},
	"mosquitto":     {"a", "eclipse", "mosquitto"},
	"glassfish":     {"a", "eclipse", "glassfish"},
	"rabbitmq":      {"a", "vmware", "rabbitmq"},
	"esxi":          {"o", "vmware", "esxi"},
	"vcenter":       {"a", "vmware", "vcenter_server"},
	"fortios":       {"o", "fortinet", "fortios"},
	"panos":         {"o", "paloaltonetworks", "pan-os"},
	"junos":         {"o", "juniper", "junos"},
	"cisco_ios_xe":  {"o", "cisco", "ios_xe"},
	"citrix_adc":    {"o", "citrix", "application_delivery_controller"},
	"ivanti_cs":     {"a", "ivanti", "connect_secure"},
	"iis":           {"a", "microsoft", "internet_information_services"},
	"exchange":      {"a", "microsoft", "exchange_server"},
	"sharepoint":    {"a", "microsoft", "sharepoint_server"},
	"mssql":         {"a", "microsoft", "sql_server"},
	"haproxy":       {"a", "haproxy", "haproxy"},
	"envoy":         {"a", "envoyproxy", "envoy"},
	"traefik":       {"a", "traefik", "traefik"},
	"caddy":         {"a", "caddyserver", "caddy"},
	"lighttpd":      {"a", "lighttpd", "lighttpd"},
	"litespeed":     {"a", "litespeedtech", "litespeed_web_server"},
	"squid":         {"a", "squid-cache", "squid"},
	"varnish":       {"a", "varnish-software", "varnish_cache"},
	"exim":          {"a", "exim", "exim"},
	"postfix":       {"a", "postfix", "postfix"},
	"dovecot":       {"a", "dovecot", "dovecot"},
	"vsftpd":        {"a", "vsftpd_project", "vsftpd"},
	"proftpd":       {"a", "proftpd", "proftpd"},
	"pureftpd":      {"a", "pureftpd", "pure-ftpd"},
	"bind":          {"a", "isc", "bind"},
	"dnsmasq":       {"a", "thekelleys", "dnsmasq"},
	"wordpress":     {"a", "wordpress", "wordpress"},
	"drupal":        {"a", "drupal", "drupal"},
	"joomla":        {"a", "joomla", "joomla"},
	"moodle":        {"a", "moodle", "moodle"},
	"phpmyadmin":    {"a", "phpmyadmin", "phpmyadmin"},
	"roundcube":     {"a", "roundcube", "webmail"},
	"nextcloud":     {"a", "nextcloud", "nextcloud_server"},
	"mattermost":    {"a", "mattermost", "mattermost_server"},
	"zabbix":        {"a", "zabbix", "zabbix"},
	"influxdb":      {"a", "influxdata", "influxdb"},
	"clickhouse":    {"a", "clickhouse", "clickhouse"},
	"cockroachdb":   {"a", "cockroachlabs", "cockroachdb"},
	"neo4j":         {"a", "neo4j", "neo4j"},
	"nats":          {"a", "nats", "nats_server"},
	"emqx":          {"a", "emqx", "emqx"},
	"kong":          {"a", "konghq", "kong"},
	"docker":        {"a", "mobyproject", "moby"},
	"kubernetes":    {"a", "kubernetes", "kubernetes"},
	"coredns":       {"a", "coredns", "coredns"},
	"proxmox":       {"a", "proxmox", "virtual_environment"},
	"synology_dsm":  {"a", "synology", "diskstation_manager"},
	"ollama":        {"a", "ollama", "ollama"},
	"vllm":          {"a", "vllm-project", "vllm"},
	"mlflow":        {"a", "lfprojects", "mlflow"},
	"ray":           {"a", "anyscale", "ray"},
	"qdrant":        {"a", "qdrant", "qdrant"},
	"weaviate":      {"a", "weaviate", "weaviate"},
	"milvus":        {"a", "milvus", "milvus"},
	"chromadb":      {"a", "trychroma", "chroma"},
	"litellm":       {"a", "berriai", "litellm"},
	"langflow":      {"a", "langflow", "langflow"},
	"flowise":       {"a", "flowiseai", "flowise"},
	"dify":          {"a", "langgenius", "dify"},
	"gradio":        {"a", "gradio_project", "gradio"},
	"n8n":           {"a", "n8n", "n8n"},
	"metabase":      {"a", "metabase", "metabase"},
}

type productBannerRegexGo struct {
	Key string
	Re  *regexp.Regexp
}

var compiledProductBannerRegexesGo = []productBannerRegexGo{
	{"openssh", regexp.MustCompile(`(?i)\bopenssh(?:_for_windows)?[:/\s=\-_(]+v?(\d+\.\d+(?:\.\d+)?(?:p\d+)?)`)},
	{"dropbear", regexp.MustCompile(`(?i)\bdropbear[:/\s=\-_(]+v?(\d{4}\.\d+|\d+\.\d+(?:\.\d+)?)`)},
	{"libssh", regexp.MustCompile(`(?i)\blibssh[:/\s=\-_(]+v?(\d+\.\d+(?:\.\d+)?)`)},
	{"routeros", regexp.MustCompile(`(?i)\b(?:routeros|mikrotik)[:/\s=\-_(]+v?(\d+\.\d+(?:\.\d+)?)`)},
	{"apache", regexp.MustCompile(`(?i)\bapache(?:[:/\s\-_]+(?:httpd|http[_\s\-]+server))?[:/\s=\-_(]+v?(\d+\.\d+(?:\.\d+)?)`)},
	{"tomcat", regexp.MustCompile(`(?i)\b(?:apache[:/\s\-_]+)?tomcat[:/\s=\-_(]+v?(\d+\.\d+(?:\.\d+)?)`)},
	{"jetty", regexp.MustCompile(`(?i)\bjetty[:/\s=\-_(]+v?(\d+\.\d+\.\d+(?:\.v\d+)?)`)},
	{"nginx", regexp.MustCompile(`(?i)\bnginx[:/\s=\-_(]+v?(\d+\.\d+(?:\.\d+)?)`)},
	{"iis", regexp.MustCompile(`(?i)\bmicrosoft-iis[:/\s=\-_(]+v?(\d+\.\d+(?:\.\d+)?)`)},
	{"lighttpd", regexp.MustCompile(`(?i)\blighttpd[:/\s=\-_(]+v?(\d+\.\d+(?:\.\d+)?)`)},
	{"litespeed", regexp.MustCompile(`(?i)\blitespeed[:/\s=\-_(]+v?(\d+\.\d+(?:\.\d+)?)`)},
	{"caddy", regexp.MustCompile(`(?i)\bcaddy[:/\s=\-_(]+v?(\d+\.\d+(?:\.\d+)?)`)},
	{"haproxy", regexp.MustCompile(`(?i)\bhaproxy[:/\s=\-_(]+v?(\d+\.\d+(?:\.\d+)?)`)},
	{"envoy", regexp.MustCompile(`(?i)\benvoy[:/\s=\-_(]+v?(\d+\.\d+(?:\.\d+)?)`)},
	{"traefik", regexp.MustCompile(`(?i)\btraefik[:/\s=\-_(]+v?(\d+\.\d+(?:\.\d+)?)`)},
	{"squid", regexp.MustCompile(`(?i)\bsquid[:/\s=\-_(]+v?(\d+\.\d+(?:\.\d+)?)`)},
	{"varnish", regexp.MustCompile(`(?i)\bvarnish[:/\s=\-_(]+v?(\d+\.\d+(?:\.\d+)?)`)},
	{"php", regexp.MustCompile(`(?i)\bphp[:/\s=\-_(]+v?(\d+\.\d+\.\d+)`)},
	{"openssl", regexp.MustCompile(`(?i)\bopenssl[:/\s=\-_(]+v?(\d+\.\d+\.\d+[a-z]{0,2})`)},
	{"mariadb", regexp.MustCompile(`(?i)(?:\d+\.\d+\.\d+-)?(\d+\.\d+\.\d+)-mariadb`)},
	{"mariadb", regexp.MustCompile(`(?i)\bmariadb[:/\s=\-_(]+v?(\d+\.\d+\.\d+)`)},
	{"mysql", regexp.MustCompile(`(?i)\bmysql[:/\s=\-_(]+v?(\d+\.\d+\.\d+)`)},
	{"postgresql", regexp.MustCompile(`(?i)\bpostgres(?:ql)?[:/\s=\-_(]+v?(\d+\.\d+(?:\.\d+)?)`)},
	{"redis", regexp.MustCompile(`(?i)\bredis(?:_version)?[:/\s=\-_(]+v?(\d+\.\d+\.\d+)`)},
	{"memcached", regexp.MustCompile(`(?i)\bmemcached[:/\s=\-_(]+v?(\d+\.\d+\.\d+)`)},
	{"mongodb", regexp.MustCompile(`(?i)\bmongod(?:b)?[:/\s=\-_(]+v?(\d+\.\d+\.\d+)`)},
	{"elasticsearch", regexp.MustCompile(`(?i)\belasticsearch[:/\s=\-_(]+v?(\d+\.\d+\.\d+)`)},
	{"kibana", regexp.MustCompile(`(?i)\bkibana[:/\s=\-_(]+v?(\d+\.\d+\.\d+)`)},
	{"opensearch", regexp.MustCompile(`(?i)\bopensearch[:/\s=\-_(]+v?(\d+\.\d+\.\d+)`)},
	{"activemq", regexp.MustCompile(`(?i)\bactivemq[:/\s=\-_(]+v?(\d+\.\d+\.\d+)`)},
	{"rabbitmq", regexp.MustCompile(`(?i)\brabbitmq[:/\s=\-_(]+v?(\d+\.\d+\.\d+)`)},
	{"nats", regexp.MustCompile(`(?i)\bnats(?:-server)?[:/\s=\-_(]+v?(\d+\.\d+\.\d+)`)},
	{"mosquitto", regexp.MustCompile(`(?i)\bmosquitto[:/\s=\-_(]+v?(\d+\.\d+\.\d+)`)},
	{"grafana", regexp.MustCompile(`(?i)(?:"buildInfo"\s*:\s*\{[^}]{0,120}?"version"\s*:\s*"|x-grafana-version\s*:\s*|\bgrafana[:/\s=\-_(]+v?)(\d+\.\d+\.\d+)`)},
	{"gitlab", regexp.MustCompile(`(?i)\bgitlab(?:[\s\-_]+(?:ce|ee))?[:/\s=\-_(]+v?(\d+\.\d+\.\d+)`)},
	{"gitea", regexp.MustCompile(`(?i)\bgitea[:/\s=\-_(]+v?(\d+\.\d+\.\d+)`)},
	{"jenkins", regexp.MustCompile(`(?i)(?:x-jenkins\s*:\s*|\bjenkins[:/\s=\-_(]+v?)(\d+\.\d+(?:\.\d+)?)`)},
	{"teamcity", regexp.MustCompile(`(?i)\bteamcity[:/\s=\-_(]+v?(\d{4}\.\d+(?:\.\d+)?)`)},
	{"keycloak", regexp.MustCompile(`(?i)\bkeycloak[:/\s=\-_(]+v?(\d+\.\d+\.\d+)`)},
	{"harbor", regexp.MustCompile(`(?i)\bharbor[:/\s=\-_(]+v?(\d+\.\d+\.\d+)`)},
	{"argocd", regexp.MustCompile(`(?i)\bargo[\s\-_]?cd[:/\s=\-_(]+v?(\d+\.\d+\.\d+)`)},
	{"vault", regexp.MustCompile(`(?i)\bvault[:/\s=\-_(]+v?(\d+\.\d+\.\d+)`)},
	{"consul", regexp.MustCompile(`(?i)\bconsul[:/\s=\-_(]+v?(\d+\.\d+\.\d+)`)},
	{"etcd", regexp.MustCompile(`(?i)\betcd[:/\s=\-_(]+v?(\d+\.\d+\.\d+)`)},
	{"minio", regexp.MustCompile(`(?i)\bminio[:/\s=\-_(]+v?(\d+\.\d+\.\d+)`)},
	{"sonarqube", regexp.MustCompile(`(?i)\bsonarqube[:/\s=\-_(]+v?(\d+\.\d+(?:\.\d+)?)`)},
	{"nexus", regexp.MustCompile(`(?i)\bnexus[:/\s=\-_(]+v?(\d+\.\d+\.\d+)`)},
	{"confluence", regexp.MustCompile(`(?i)\bconfluence[:/\s=\-_(]+v?(\d+\.\d+\.\d+)`)},
	{"jira", regexp.MustCompile(`(?i)\bjira[:/\s=\-_(]+v?(\d+\.\d+\.\d+)`)},
	{"exim", regexp.MustCompile(`(?i)\bexim[:/\s=\-_(]+v?(\d+\.\d+(?:\.\d+)?)`)},
	{"postfix", regexp.MustCompile(`(?i)\bpostfix[:/\s=\-_(]+v?(\d+\.\d+\.\d+)`)},
	{"dovecot", regexp.MustCompile(`(?i)\bdovecot[:/\s=\-_(]+v?(\d+\.\d+\.\d+(?:\.\d+)?)`)},
	{"vsftpd", regexp.MustCompile(`(?i)\bvsftpd[:/\s=\-_(]+v?(\d+\.\d+\.\d+)`)},
	{"proftpd", regexp.MustCompile(`(?i)\bproftpd[:/\s=\-_(]+v?(\d+\.\d+\.\d+[a-z]?)`)},
	{"bind", regexp.MustCompile(`(?i)\bbind[:/\s=\-_(]+v?(\d+\.\d+\.\d+(?:-[pP]\d+)?)`)},
	{"wordpress", regexp.MustCompile(`(?i)\bwordpress[:/\s=\-_(]+v?(\d+\.\d+(?:\.\d+)?)`)},
	{"drupal", regexp.MustCompile(`(?i)\bdrupal[:/\s=\-_(]+v?(\d+\.\d+(?:\.\d+)?)`)},
	{"moodle", regexp.MustCompile(`(?i)\bmoodle[:/\s=\-_(]+v?(\d+\.\d+(?:\.\d+)?)`)},
	{"phpmyadmin", regexp.MustCompile(`(?i)\bphpmyadmin[:/\s=\-_(]+v?(\d+\.\d+\.\d+)`)},
	{"zabbix", regexp.MustCompile(`(?i)\bzabbix[:/\s=\-_(]+v?(\d+\.\d+\.\d+)`)},
	{"influxdb", regexp.MustCompile(`(?i)\binfluxdb[:/\s=\-_(]+v?(\d+\.\d+\.\d+)`)},
	{"clickhouse", regexp.MustCompile(`(?i)\bclickhouse[:/\s=\-_(]+v?(\d+\.\d+\.\d+(?:\.\d+)?)`)},
	{"cockroachdb", regexp.MustCompile(`(?i)\bcockroach(?:db)?[:/\s=\-_(]+v?(\d+\.\d+\.\d+)`)},
	{"kong", regexp.MustCompile(`(?i)\bkong[:/\s=\-_(]+v?(\d+\.\d+\.\d+)`)},
	{"ollama", regexp.MustCompile(`(?i)\bollama[:/\s=\-_(]+v?(\d+\.\d+\.\d+)`)},
	{"vllm", regexp.MustCompile(`(?i)\bvllm[:/\s=\-_(]+v?(\d+\.\d+\.\d+)`)},
	{"mlflow", regexp.MustCompile(`(?i)\bmlflow[:/\s=\-_(]+v?(\d+\.\d+\.\d+)`)},
	{"ray", regexp.MustCompile(`(?i)\bray[:/\s=\-_(]+v?(\d+\.\d+\.\d+)`)},
	{"qdrant", regexp.MustCompile(`(?i)\bqdrant[:/\s=\-_(]+v?(\d+\.\d+\.\d+)`)},
	{"milvus", regexp.MustCompile(`(?i)\bmilvus[:/\s=\-_(]+v?(\d+\.\d+\.\d+)`)},
	{"litellm", regexp.MustCompile(`(?i)\blitellm[:/\s=\-_(]+v?(\d+\.\d+\.\d+)`)},
	{"fortios", regexp.MustCompile(`(?i)\bfortios[:/\s=\-_(]+v?(\d+\.\d+\.\d+)`)},
	{"panos", regexp.MustCompile(`(?i)\b(?:x-pan-os|pan-os|panos)[:/\s=\-_(]+v?(\d+\.\d+\.\d+(?:-h\d+)?)`)},
	{"junos", regexp.MustCompile(`(?i)\bjunos[:/\s=\-_(]+v?(\d+\.\d+[rRsS]\d+(?:\.\d+)?)`)},
	{"esxi", regexp.MustCompile(`(?i)\besxi[:/\s=\-_(]+v?(\d+\.\d+\.\d+)`)},
	{"vcenter", regexp.MustCompile(`(?i)\bvcenter(?:\s+server)?[:/\s=\-_(]+v?(\d+\.\d+\.\d+)`)},
	{"proxmox", regexp.MustCompile(`(?i)\b(?:proxmox(?:\s+ve)?|pve-manager)[:/\s=\-_(]+v?(\d+\.\d+(?:-\d+|\.\d+)?)`)},
}

var cpeVendorProductAliasGroupsGo = [][][2]string{
	{{"paloaltonetworks", "pan-os"}, {"palo_alto_networks", "pan-os"}, {"palo alto networks", "pan-os"}},
	{
		{"atlassian", "confluence_server"},
		{"atlassian", "confluence_data_center"},
		{"atlassian", "confluence"},
		{"atlassian", "confluence_data_center_and_server"},
		{"atlassian", "confluence_server_and_data_center"},
	},
	{
		{"atlassian", "jira_server"},
		{"atlassian", "jira_data_center"},
		{"atlassian", "jira"},
		{"atlassian", "jira_software_data_center"},
	},
	{
		{"vmware", "rabbitmq"},
		{"pivotal_software", "rabbitmq"},
		{"pivotal", "rabbitmq"},
		{"rabbitmq", "rabbitmq"},
		{"rabbitmq", "rabbitmq-server"},
	},
	{{"f5", "nginx"}, {"nginx", "nginx"}, {"igor_sysoev", "nginx"}},
	{
		{"gitlab", "gitlab"},
		{"gitlab", "gitlab_enterprise"},
		{"gitlab", "gitlab_community_edition"},
		{"gitlab", "gitlab_enterprise_edition"},
	},
	{{"linuxfoundation", "harbor"}, {"vmware", "harbor"}, {"goharbor", "harbor"}},
	{{"redhat", "keycloak"}, {"keycloak", "keycloak"}, {"jboss", "keycloak"}},
	{
		{"ivanti", "connect_secure"},
		{"ivanti", "pulse_connect_secure"},
		{"pulsesecure", "pulse_connect_secure"},
	},
	{
		{"citrix", "application_delivery_controller"},
		{"citrix", "netscaler"},
		{"citrix", "netscaler_adc"},
		{"citrix", "netscaler_gateway"},
		{"citrix", "netscaler_adc_and_netscaler_gateway"},
		{"citrix", "netscaler_adc_and_gateway"},
	},
	{{"alibaba", "nacos"}, {"nacos", "nacos"}},
	{{"hashicorp", "vault"}, {"hashicorp", "vault_enterprise"}},
	{{"hashicorp", "consul"}, {"hashicorp", "consul_enterprise"}},
	{{"elastic", "elasticsearch"}, {"elasticsearch", "elasticsearch"}},
	{{"elastic", "kibana"}, {"elasticsearch", "kibana"}},
	{{"elastic", "logstash"}, {"elasticsearch", "logstash"}},
	{{"sonatype", "nexus_repository_manager"}, {"sonatype", "nexus"}},
	{{"jfrog", "artifactory"}, {"jfrog", "artifactory_pro"}},
	{
		{"adobe", "acrobat_dc"},
		{"adobe", "acrobat_reader_dc"},
		{"adobe", "acrobat"},
		{"adobe", "acrobat_reader"},
		{"adobe", "acrobat_and_reader"},
		{"adobe", "reader_and_acrobat"},
	},
	{
		{"foxitsoftware", "foxit_reader"},
		{"foxit", "foxit_pdf_reader"},
		{"foxitsoftware", "phantompdf"},
		{"foxit", "pdf_editor"},
	},
	{{"rarlab", "winrar"}, {"win.rar", "winrar"}},
	{{"7-zip", "7-zip"}, {"igor_pavlov", "7-zip"}},
	{{"videolan", "vlc_media_player"}, {"videolan", "vlc"}},
	{{"vmware", "vcenter_server"}, {"broadcom", "vcenter_server"}},
	{{"vmware", "esxi"}, {"broadcom", "esxi"}},
	{{"vmware", "workstation"}, {"broadcom", "vmware_workstation"}},
	{{"nextcloud", "nextcloud_server"}, {"nextcloud", "nextcloud"}},
	{{"mattermost", "mattermost_server"}, {"mattermost", "mattermost"}},
	{{"grafana", "grafana"}, {"grafana", "grafana_enterprise"}},
	{{"sonicwall", "sma_100_firmware"}, {"sonicwall", "sma_500v"}, {"sonicwall", "sma_100"}, {"sonicwall", "secure_mobile_access"}},
	{{"redis", "redis"}, {"redislabs", "redis"}},
	{{"mariadb", "mariadb"}, {"mariadb", "mariadb_server"}},
	{{"oracle", "mysql"}, {"mysql", "mysql"}},
}

var bitnamiProductSlugAliasesGo = map[string][]string{
	"http_server":        {"apache"},
	"apache":             {"apache"},
	"argo_cd":            {"argo-cd"},
	"nats_server":        {"nats"},
	"nextcloud_server":   {"nextcloud"},
	"mattermost_server":  {"mattermost"},
	"varnish_cache":      {"varnish"},
	"weblogic_server":    {"weblogic"},
	"nexus_repository_manager": {"sonatype-nexus"},
}

func expandCpeVendorProductAliasesGo(vendor, product, productKey string) [][2]string {
	vNorm := asciiLowerStringGo(strings.TrimSpace(vendor))
	pNorm := asciiLowerStringGo(strings.TrimSpace(product))
	pkNorm := asciiLowerStringGo(strings.TrimSpace(productKey))
	seen := make(map[[2]string]bool, 12)
	var out [][2]string
	addPair := func(v, p string) {
		v = asciiLowerStringGo(strings.TrimSpace(v))
		p = asciiLowerStringGo(strings.TrimSpace(p))
		if v == "" || p == "" || ossEcosystemVendorsGo[v] || strings.Contains(v, ":") {
			return
		}
		for _, vCand := range []string{v, strings.ReplaceAll(v, "_", " "), strings.ReplaceAll(v, " ", "_")} {
			k := [2]string{vCand, p}
			if !seen[k] {
				seen[k] = true
				out = append(out, k)
			}
		}
	}
	addPair(vNorm, pNorm)
	vUnderscore := strings.ReplaceAll(vNorm, " ", "_")
	if pkNorm != "" {
		addPair(vNorm, pkNorm)
		if vUnderscore == pkNorm {
			addPair(pkNorm, pkNorm)
		} else if mp, ok := canonicalCpeMapGo[pkNorm]; ok && mp.Vendor == vUnderscore {
			addPair(pkNorm, pkNorm)
		}
	}
	for _, grp := range cpeVendorProductAliasGroupsGo {
		matched := false
		for _, item := range grp {
			iv := strings.ReplaceAll(item[0], " ", "_")
			if iv == vUnderscore && (item[1] == pNorm || (pkNorm != "" && item[1] == pkNorm)) {
				matched = true
				break
			}
		}
		if matched {
			for _, item := range grp {
				addPair(item[0], item[1])
			}
		}
	}
	return out
}

func allowsBitnamiUpstreamUnionGo(vendor, product, productKey string) bool {
	vLow := strings.ReplaceAll(asciiLowerStringGo(strings.TrimSpace(vendor)), " ", "_")
	pLow := asciiLowerStringGo(strings.TrimSpace(product))
	pkLow := asciiLowerStringGo(strings.TrimSpace(productKey))
	if vLow == "" || ossEcosystemVendorsGo[vLow] || strings.Contains(vLow, ":") {
		return false
	}
	if vLow == pLow || (pkLow != "" && vLow == pkLow) || vLow == "bitnami" {
		return true
	}
	for _, k := range []string{pkLow, pLow} {
		if k == "" {
			continue
		}
		if mp, ok := canonicalCpeMapGo[k]; ok {
			if mp.Vendor == vLow {
				return true
			}
			for _, pair := range expandCpeVendorProductAliasesGo(mp.Vendor, mp.Product, k) {
				if strings.ReplaceAll(pair[0], " ", "_") == vLow {
					return true
				}
			}
		}
	}
	for _, grp := range cpeVendorProductAliasGroupsGo {
		for _, item := range grp {
			if strings.ReplaceAll(item[0], " ", "_") == vLow && (item[1] == pLow || item[1] == pkLow) {
				return true
			}
		}
	}
	return false
}

// asciiLowerStringGo lowercases ASCII 'A'..'Z' only so len(output) == len(input) 1:1 byte-offset parity holds on arbitrary UTF-8.
func asciiLowerStringGo(s string) string {
	hasUpper := false
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			hasUpper = true
			break
		}
	}
	if !hasUpper {
		return s
	}
	b := []byte(s)
	for i := 0; i < len(b); i++ {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 'a' - 'A'
		}
	}
	return string(b)
}

// ============================================================================
// 1. Direct SQLite3 B-Tree Single-Column Index Seekers (O(log N), 0 CGO)
// ============================================================================

func (r *sqliteBTreeReaderGo) decodeSingleTextIndexCellGo(
	page []byte,
	cOff int,
	isInterior bool,
) (uint32, string, int64, bool) {
	pos := cOff
	var leftChild uint32
	if isInterior {
		if pos+4 > r.usableSize {
			return 0, "", 0, false
		}
		leftChild = binary.BigEndian.Uint32(page[pos : pos+4])
		pos += 4
	}
	pLen, n1 := readSqliteVarintGo(page, pos)
	if n1 <= 0 || pLen > maxSqliteCellPayloadCpeGo {
		return 0, "", 0, false
	}
	rec, okP := r.readCellPayloadGo(page, pos+n1, int(pLen), true)
	if !okP {
		return 0, "", 0, false
	}
	cols, okD := decodeSqliteRecordColsGo(rec, 2)
	if !okD || len(cols) < 2 {
		return 0, "", 0, false
	}
	return leftChild, cols[0].asString(), cols[1].asInt64(), true
}

func cmpSingleIndexKeyGo(cellKey string, searchKey string, prefixMode bool, nocase bool) int {
	ck := cellKey
	if prefixMode && len(ck) > len(searchKey) {
		ck = ck[:len(searchKey)]
	}
	if nocase {
		return cmpSqliteAsciiNocaseGo(ck, searchKey)
	}
	return strings.Compare(ck, searchKey)
}

func (r *sqliteBTreeReaderGo) seekIndexSingleTextRowidsGo(
	pgNo uint32,
	searchKey string,
	prefixMode bool,
	nocase bool,
	limit int,
	depth int,
	out *[]int64,
) {
	if depth > 24 || pgNo < 1 || pgNo > r.totalPages || len(*out) >= limit {
		return
	}
	page, ok := r.readPageGo(pgNo)
	if !ok {
		return
	}
	base := 0
	if pgNo == 1 {
		base = 100
	}
	pType := page[base]
	cellCnt := int(binary.BigEndian.Uint16(page[base+3 : base+5]))
	if pType == 0x02 {
		ptrBase := base + 12
		if ptrBase+cellCnt*2 > r.usableSize {
			return
		}
		rightChild := binary.BigEndian.Uint32(page[base+8 : base+12])
		lo, hi := 0, cellCnt
		for lo < hi {
			mid := (lo + hi) / 2
			cOff := int(binary.BigEndian.Uint16(page[ptrBase+mid*2 : ptrBase+mid*2+2]))
			_, kStr, _, okC := r.decodeSingleTextIndexCellGo(page, cOff, true)
			if !okC {
				return
			}
			if cmpSingleIndexKeyGo(kStr, searchKey, prefixMode, nocase) < 0 {
				lo = mid + 1
			} else {
				hi = mid
			}
		}
		for idx := lo; idx < cellCnt && len(*out) < limit; idx++ {
			cOff := int(binary.BigEndian.Uint16(page[ptrBase+idx*2 : ptrBase+idx*2+2]))
			lc, kStr, rid, okC := r.decodeSingleTextIndexCellGo(page, cOff, true)
			if !okC {
				return
			}
			cmp := cmpSingleIndexKeyGo(kStr, searchKey, prefixMode, nocase)
			r.seekIndexSingleTextRowidsGo(lc, searchKey, prefixMode, nocase, limit, depth+1, out)
			if cmp > 0 || len(*out) >= limit {
				return
			}
			if cmp == 0 {
				*out = append(*out, rid)
			}
		}
		if len(*out) < limit {
			r.seekIndexSingleTextRowidsGo(rightChild, searchKey, prefixMode, nocase, limit, depth+1, out)
		}
		return
	}
	if pType == 0x0a {
		ptrBase := base + 8
		if ptrBase+cellCnt*2 > r.usableSize {
			return
		}
		lo, hi := 0, cellCnt
		for lo < hi {
			mid := (lo + hi) / 2
			cOff := int(binary.BigEndian.Uint16(page[ptrBase+mid*2 : ptrBase+mid*2+2]))
			_, kStr, _, okC := r.decodeSingleTextIndexCellGo(page, cOff, false)
			if !okC {
				return
			}
			if cmpSingleIndexKeyGo(kStr, searchKey, prefixMode, nocase) < 0 {
				lo = mid + 1
			} else {
				hi = mid
			}
		}
		for idx := lo; idx < cellCnt && len(*out) < limit; idx++ {
			cOff := int(binary.BigEndian.Uint16(page[ptrBase+idx*2 : ptrBase+idx*2+2]))
			_, kStr, rid, okC := r.decodeSingleTextIndexCellGo(page, cOff, false)
			if !okC {
				return
			}
			cmp := cmpSingleIndexKeyGo(kStr, searchKey, prefixMode, nocase)
			if cmp > 0 {
				break
			}
			if cmp == 0 {
				*out = append(*out, rid)
			}
		}
	}
}

func decodeCveAdvisoryColsGo(cols []sqliteValGo) (sqliteCveRowGo, bool) {
	if len(cols) < 15 {
		return sqliteCveRowGo{}, false
	}
	maxV := strings.TrimSpace(cols[5].asString())
	if maxV == "" || maxV == "*" {
		return sqliteCveRowGo{}, false
	}
	return sqliteCveRowGo{
		CveID:         cols[0].asString(),
		Vendor:        cols[1].asString(),
		Product:       cols[2].asString(),
		CPE23:         cols[3].asString(),
		MinVer:        cols[4].asString(),
		MaxVer:        maxV,
		CVSS:          cols[6].asFloat(),
		Severity:      cols[7].asString(),
		CWE:           cols[8].asString(),
		IsKEV:         cols[9].asInt64() == 1,
		RansomwareUse: cols[10].asString(),
		EPSS:          cols[11].asFloat(),
		Summary:       cols[12].asString(),
		Remediation:   cols[13].asString(),
		SPDX:          cols[14].asString(),
	}, true
}

func (r *sqliteBTreeReaderGo) queryCveRowsDeduplicatedGo(
	cpeTemplates []string,
	vpPairs [][2]string,
	maxRowids int,
) []sqliteCveRowGo {
	tblRoot, okT := r.roots["cve_advisories"]
	if !okT {
		return nil
	}
	if maxRowids <= 0 {
		maxRowids = 4096
	}
	seenRid := make(map[int64]bool, 128)
	var orderedRids []int64
	appendRids := func(rids []int64) {
		for _, rid := range rids {
			if !seenRid[rid] && len(orderedRids) < maxRowids {
				seenRid[rid] = true
				orderedRids = append(orderedRids, rid)
			}
		}
	}
	if idxCpe, okI := r.roots["idx_cve_cpe23"]; okI {
		for _, tpl := range cpeTemplates {
			if len(orderedRids) >= maxRowids || strings.TrimSpace(tpl) == "" {
				continue
			}
			var tmp []int64
			r.seekIndexSingleTextRowidsGo(idxCpe, tpl, false, false, maxRowids, 0, &tmp)
			appendRids(tmp)
		}
	}
	if idxVP, okV := r.roots["idx_cve_eco_pkg_ci"]; okV {
		for _, pair := range vpPairs {
			if len(orderedRids) >= maxRowids || pair[0] == "" || pair[1] == "" {
				continue
			}
			var tmp []int64
			r.seekIndexVendorProdRowidsGo(idxVP, pair[0], pair[1], maxRowids, 0, &tmp)
			appendRids(tmp)
		}
	}
	if len(orderedRids) == 0 {
		return nil
	}
	out := make([]sqliteCveRowGo, 0, len(orderedRids))
	for _, rid := range orderedRids {
		cols, okR := r.seekTableRowByRowidGo(tblRoot, rid, 0)
		if !okR {
			continue
		}
		if row, okD := decodeCveAdvisoryColsGo(cols); okD {
			out = append(out, row)
		}
	}
	return out
}

func (r *sqliteBTreeReaderGo) queryProtoExtractorsByTokenGo(token string, prefixMode bool, limit int) []sqliteProtoExtractorRowGo {
	idxRoot, okI := r.roots["idx_proto_cpe_tok"]
	tblRoot, okT := r.roots["protocol_cpe_extractors"]
	if !okI || !okT || strings.TrimSpace(token) == "" {
		return nil
	}
	var rowids []int64
	r.seekIndexSingleTextRowidsGo(idxRoot, asciiLowerStringGo(strings.TrimSpace(token)), prefixMode, false, limit, 0, &rowids)
	if len(rowids) == 0 {
		return nil
	}
	out := make([]sqliteProtoExtractorRowGo, 0, len(rowids))
	for _, rid := range rowids {
		cols, okR := r.seekTableRowByRowidGo(tblRoot, rid, 0)
		if !okR || len(cols) < 9 {
			continue
		}
		out = append(out, sqliteProtoExtractorRowGo{
			ExtractorID:   cols[0].asString(),
			Protocol:      cols[1].asString(),
			MatchField:    cols[2].asString(),
			MatchToken:    cols[3].asString(),
			CpePart:       cols[4].asString(),
			CpeVendor:     cols[5].asString(),
			CpeProduct:    cols[6].asString(),
			Cpe23Template: cols[7].asString(),
		})
	}
	return out
}

func parseCpe23TemplatePartsGo(cpe23 string) (part string, vendor string, product string) {
	segs := strings.Split(strings.TrimSpace(cpe23), ":")
	if len(segs) >= 5 && segs[0] == "cpe" && segs[1] == "2.3" {
		return asciiLowerStringGo(segs[2]), asciiLowerStringGo(segs[3]), asciiLowerStringGo(segs[4])
	}
	return "a", "", ""
}

func formatCanonicalCpe23Go(part, vendor, product, version string) string {
	p := asciiLowerStringGo(strings.TrimSpace(part))
	if p != "a" && p != "o" && p != "h" {
		p = "a"
	}
	v := sanitizeCpeSlugTokenGo(vendor)
	pr := sanitizeCpeSlugTokenGo(product)
	if v == "" {
		v = pr
	}
	if pr == "" {
		pr = "unknown"
	}
	ver := sanitizeCpeVersionTokenGo(version)
	return fmt.Sprintf("cpe:2.3:%s:%s:%s:%s:*:*:*:*:*:*:*", p, v, pr, ver)
}

func sanitizeCpeSlugTokenGo(raw string) string {
	low := asciiLowerStringGo(strings.TrimSpace(raw))
	if low == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(low))
	for i := 0; i < len(low); i++ {
		c := low[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	return strings.Trim(b.String(), "_")
}

func sanitizeCpeVersionTokenGo(raw string) string {
	t := strings.TrimSpace(raw)
	if t == "" || t == "*" {
		return "*"
	}
	var b strings.Builder
	b.Grow(len(t))
	for i := 0; i < len(t); i++ {
		c := t[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			b.WriteByte(c)
		}
	}
	res := b.String()
	if res == "" {
		return "*"
	}
	return res
}

func loadCachedSurfaceIntelGo(rd *sqliteBTreeReaderGo, dbPath string) *compiledSurfaceIntelCacheGo {
	if rd == nil {
		return nil
	}
	var mtime int64
	var fsize int64 = rd.fileSize
	if st, err := os.Stat(dbPath); err == nil {
		mtime = st.ModTime().UnixNano()
		fsize = st.Size()
	}
	surfaceIntelCacheMuGo.RLock()
	cur := surfaceIntelCacheGo
	if cur != nil && cur.dbPath == dbPath && cur.fileSize == fsize && cur.mtimeNano == mtime {
		surfaceIntelCacheMuGo.RUnlock()
		return cur
	}
	surfaceIntelCacheMuGo.RUnlock()

	built := &compiledSurfaceIntelCacheGo{
		dbPath:    dbPath,
		fileSize:  fsize,
		mtimeNano: mtime,
		favicons:  make(map[int32]string, 560),
	}
	const neutralDecoyHtml = `<!doctype html><html><head><meta charset="utf-8"><link href="/themes/app.css" rel="stylesheet"></head>` +
		`<body><script>const app={"status":"ok","version":"1.2.3","version2": "1.2.3","password":"redacted","protocol":"https","name":"portal"};</script></body></html>`
	const neutralDecoyHeaders = "Content-Type: text/plain; charset=utf-8\nAccept: text/xml\nLink: </themes/main.css>\n" +
		"Set-Cookie: PHPSESSID=0123456789abcdef; JSESSIONID=0123456789ABCDEF; ASP.NET_SessionId=abcdef012345; path=/; HttpOnly; Secure"
	const neutralDecoyCookies = "PHPSESSID=; sessionid=;"

	if tRoot, ok := rd.roots["tech_fingerprints"]; ok {
		rd.walkTablePagesGo(tRoot, 0, func(_ int64, cols []sqliteValGo) bool {
			if len(cols) < 5 {
				return true
			}
			pat := strings.TrimSpace(cols[3].asString())
			if pat == "" || strings.Contains(pat, "root:") {
				return true
			}
			re, err := regexp.Compile(pat)
			if err != nil {
				return true
			}
			srcLow := asciiLowerStringGo(strings.TrimSpace(cols[2].asString()))
			if (srcLow == "html" || srcLow == "body" || srcLow == "meta" || srcLow == "script") && re.MatchString(neutralDecoyHtml) {
				return true
			}
			if (srcLow == "header" || srcLow == "banner") && re.MatchString(neutralDecoyHeaders) {
				return true
			}
			if srcLow == "cookie" && re.MatchString(neutralDecoyCookies) {
				return true
			}
			cpeStr := strings.TrimSpace(cols[4].asString())
			part, vend, prod := parseCpe23TemplatePartsGo(cpeStr)
			built.techSigs = append(built.techSigs, compiledTechSigGo{
				Name:     strings.TrimSpace(cols[0].asString()),
				Category: strings.TrimSpace(cols[1].asString()),
				Source:   srcLow,
				Pattern:  re,
				CPE23:    cpeStr,
				Vendor:   vend,
				Product:  prod,
				Part:     part,
			})
			return true
		})
	}
	if fRoot, ok := rd.roots["favicon_mmh3"]; ok {
		rd.walkTablePagesGo(fRoot, 0, func(_ int64, cols []sqliteValGo) bool {
			if len(cols) >= 2 {
				h := int32(cols[0].asInt64())
				nm := strings.TrimSpace(cols[1].asString())
				if nm != "" {
					built.favicons[h] = nm
				}
			}
			return true
		})
	}
	if swRoot, ok := rd.roots["software_cpe_aliases"]; ok {
		splitPipes := func(raw string) []string {
			if strings.TrimSpace(raw) == "" {
				return nil
			}
			var parts []string
			for _, seg := range strings.Split(raw, "|") {
				t := asciiLowerStringGo(strings.TrimSpace(seg))
				if t != "" {
					parts = append(parts, t)
				}
			}
			return parts
		}
		rd.walkTablePagesGo(swRoot, 0, func(_ int64, cols []sqliteValGo) bool {
			if len(cols) < 7 {
				return true
			}
			cv := asciiLowerStringGo(strings.TrimSpace(cols[5].asString()))
			cp := asciiLowerStringGo(strings.TrimSpace(cols[6].asString()))
			vToks := splitPipes(cols[1].asString())
			pToks := splitPipes(cols[2].asString())
			if cv != "" && cp != "" && len(vToks) > 0 && len(pToks) > 0 {
				built.swAliases = append(built.swAliases, compiledSoftwareAliasGo{
					AliasID:        strings.TrimSpace(cols[0].asString()),
					VendorTokens:   vToks,
					ProductTokens:  pToks,
					ExcludeTokens:  splitPipes(cols[3].asString()),
					BundlePrefixes: splitPipes(cols[4].asString()),
					CpeVendor:      cv,
					CpeProduct:     cp,
				})
			}
			return true
		})
	}

	surfaceIntelCacheMuGo.Lock()
	surfaceIntelCacheGo = built
	surfaceIntelCacheMuGo.Unlock()
	return built
}

// ============================================================================
// 2. Deterministic 5-Tuple SemVer + Patch-Letter + Pre-Release Range Engine
// ============================================================================

type cpeSemverTupleGo [5]int

func allowsTwoSegmentPatchVersionGo(product string, major int, minor int, hasPatchSuffix bool) bool {
	if hasPatchSuffix {
		return true
	}
	switch asciiLowerStringGo(strings.TrimSpace(product)) {
	case "openssh", "dropbear", "dropbear_ssh", "routeros", "junos", "fortios", "pan-os", "panos",
		"exim", "dovecot", "proftpd", "vsftpd", "weblogic", "weblogic_server", "teamcity",
		"proxmox", "virtual_environment", "synology_dsm", "diskstation_manager":
		return true
	case "postgresql":
		return major >= 10
	case "jenkins":
		return major == 2 && minor >= 100
	default:
		return false
	}
}

func isValidDetectedPatchVersionGo(product string, verStr string) bool {
	v := strings.TrimSpace(verStr)
	if v == "" || strings.Contains(v, "*") || reGitPseudoVerCpeGo.MatchString(v) || reIsoDateVerCpeGo.MatchString(v) {
		return false
	}
	if _, ok := parseCpeSemverForProductGo(product, v); !ok {
		return false
	}
	if reStrictPatchVerCpeGo.MatchString(v) {
		return true
	}
	if m := reTwoSegVerCpeGo.FindStringSubmatch(v); len(m) >= 3 {
		maj, e1 := strconv.Atoi(m[1])
		minV, e2 := strconv.Atoi(m[2])
		hasSfx := false
		for gi := 3; gi < len(m); gi++ {
			if m[gi] != "" {
				hasSfx = true
				break
			}
		}
		if e1 == nil && e2 == nil && allowsTwoSegmentPatchVersionGo(product, maj, minV, hasSfx) {
			return true
		}
	}
	return false
}

func parseCpeSemverGo(verStr string) (cpeSemverTupleGo, bool) {
	return parseCpeSemverForProductGo("", verStr)
}

func parseCpeSemverForProductGo(product string, verStr string) (cpeSemverTupleGo, bool) {
	s := strings.TrimSpace(verStr)
	if s == "" || reIsoDateVerCpeGo.MatchString(s) || reGitPseudoVerCpeGo.MatchString(s) {
		return cpeSemverTupleGo{}, false
	}
	m := reSemverFullTokenGo.FindStringSubmatch(s)
	if len(m) < 12 || m[1] == "" {
		return cpeSemverTupleGo{}, false
	}
	maj, err := strconv.Atoi(m[1])
	if err != nil {
		return cpeSemverTupleGo{}, false
	}
	minV := 0
	if m[2] != "" {
		minV, _ = strconv.Atoi(m[2])
	}
	pat := 0
	hasExplicitPat := m[3] != ""
	if hasExplicitPat {
		pat, _ = strconv.Atoi(m[3])
	}
	sub := 0
	isOpenSsh := asciiLowerStringGo(strings.TrimSpace(product)) == "openssh"
	if m[4] != "" {
		sub, _ = strconv.Atoi(m[4])
	} else if m[5] != "" {
		pNum, _ := strconv.Atoi(m[5])
		if isOpenSsh && !hasExplicitPat {
			// OpenSSH Portable p1 is patch-equivalent to base OpenBSD X.Y (9.8 == 9.8p1; 9.3p2 > 9.3p1).
			if pNum > 1 {
				sub = pNum - 1
			} else {
				sub = 0
			}
		} else {
			sub = pNum
		}
	} else if m[6] != "" {
		rNum, _ := strconv.Atoi(m[6])
		if !hasExplicitPat {
			pat = rNum
			if m[7] != "" {
				sub, _ = strconv.Atoi(m[7])
			}
		} else {
			sub = rNum
		}
	} else if m[8] != "" {
		postNum, _ := strconv.Atoi(m[8])
		if !hasExplicitPat {
			pat = postNum
		} else {
			sub = postNum
		}
	}
	if m[11] != "" {
		letterVal := 0
		for _, ch := range asciiLowerStringGo(m[11]) {
			if ch >= 'a' && ch <= 'z' {
				letterVal = letterVal*26 + int(ch-'a'+1)
			}
		}
		if sub == 0 {
			sub = letterVal
		}
	}
	pre := 0
	if m[9] != "" {
		tagBase := -100
		switch asciiLowerStringGo(m[9]) {
		case "dev":
			tagBase = -400
		case "alpha":
			tagBase = -300
		case "beta":
			tagBase = -200
		case "pre":
			tagBase = -150
		case "rc":
			tagBase = -100
		}
		tagNum := 0
		if m[10] != "" {
			tagNum, _ = strconv.Atoi(m[10])
		}
		if tagNum > 89 {
			tagNum = 89
		}
		pre = tagBase + tagNum
	}
	return cpeSemverTupleGo{maj, minV, pat, sub, pre}, true
}

func cmpCpeSemverGo(a, b cpeSemverTupleGo) int {
	for i := 0; i < 5; i++ {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	return 0
}

func checkCpeSemverBoundsGo(verStr string, rawMin string, rawMax string) (bool, string, string) {
	matched, minD, maxD, _, _ := evaluateCpeSemverRangeForProductGo("", verStr, rawMin, rawMax)
	return matched, minD, maxD
}

func evaluateCpeSemverRangeForProductGo(
	product string,
	verStr string,
	rawMin string,
	rawMax string,
) (matched bool, minDisp string, maxDisp string, isSameMinorTrainMax bool, sameMinorTrainPatched bool) {
	sMin := strings.TrimSpace(rawMin)
	sMax := strings.TrimSpace(rawMax)
	if sMax == "" || sMax == "*" || reGitPseudoVerCpeGo.MatchString(sMax) || reIsoDateVerCpeGo.MatchString(sMax) {
		return false, "", "", false, false
	}
	minExc := false
	if strings.HasPrefix(sMin, ">=") {
		sMin = strings.TrimSpace(sMin[2:])
	} else if strings.HasPrefix(sMin, ">") {
		minExc = true
		sMin = strings.TrimSpace(sMin[1:])
	}
	unboundedMin := sMin == "" || sMin == "*" || sMin == "0"
	effMin := sMin
	if unboundedMin {
		effMin = "0.0.0"
	} else if reGitPseudoVerCpeGo.MatchString(effMin) || reIsoDateVerCpeGo.MatchString(effMin) {
		return false, "", "", false, false
	}
	maxInc := false
	if strings.HasPrefix(sMax, "<=") {
		maxInc = true
		sMax = strings.TrimSpace(sMax[2:])
	} else if strings.HasPrefix(sMax, "<") {
		sMax = strings.TrimSpace(sMax[1:])
	}
	if reIsoDateVerCpeGo.MatchString(sMax) {
		return false, "", "", false, false
	}
	if unboundedMin && rePrereleaseTagCpeGo.MatchString(sMax) && !rePrereleaseTagCpeGo.MatchString(verStr) {
		return false, "", "", false, false
	}
	curT, okC := parseCpeSemverForProductGo(product, verStr)
	maxT, okMax := parseCpeSemverForProductGo(product, sMax)
	if !okC || !okMax {
		return false, "", "", false, false
	}
	var minT cpeSemverTupleGo
	if unboundedMin {
		minT = cpeSemverTupleGo{0, 0, 0, 0, -999}
	} else {
		var okMin bool
		minT, okMin = parseCpeSemverForProductGo(product, effMin)
		if !okMin {
			return false, "", "", false, false
		}
	}
	cmpBounds := cmpCpeSemverGo(minT, maxT)
	if (maxInc && cmpBounds > 0) || (!maxInc && cmpBounds >= 0) {
		return false, "", "", false, false
	}
	cmpLow := cmpCpeSemverGo(curT, minT)
	lowOK := (minExc && cmpLow > 0) || (!minExc && cmpLow >= 0)
	cmpHigh := cmpCpeSemverGo(curT, maxT)
	highOK := (maxInc && cmpHigh <= 0) || (!maxInc && cmpHigh < 0)
	maxDisp = sMax
	if maxInc {
		maxDisp = ">" + sMax
	}
	isSameMinorTrainMax = curT[0] == maxT[0] && curT[1] == maxT[1]
	if lowOK && !highOK && isSameMinorTrainMax {
		sameMinorTrainPatched = true
	}
	return lowOK && highOK, effMin, maxDisp, isSameMinorTrainMax, sameMinorTrainPatched
}

// ============================================================================
// 3. Law 10 Distro Backport Guard & HostKB lsc/verified Suppression
// ============================================================================

func isOpenSshCve20246387BackportedGo(rawCtx string) bool {
	if m := reUbuntu2404SshBpGo.FindStringSubmatch(rawCtx); len(m) == 2 {
		if n, err := strconv.Atoi(m[1]); err == nil && n >= 3 {
			return true
		}
	}
	if m := reUbuntu2204SshBpGo.FindStringSubmatch(rawCtx); len(m) == 2 {
		if n, err := strconv.Atoi(m[1]); err == nil && n >= 10 {
			return true
		}
	}
	if m := reDebian12SshBpGo.FindStringSubmatch(rawCtx); len(m) == 2 {
		if n, err := strconv.Atoi(m[1]); err == nil && n >= 3 {
			return true
		}
	}
	return false
}

func isExactUnpatchedDistroOpenSsh6387Go(rawCtx string) bool {
	if isOpenSshCve20246387BackportedGo(rawCtx) {
		return false
	}
	return reUbuntu2404SshBpGo.MatchString(rawCtx) ||
		reUbuntu2204SshBpGo.MatchString(rawCtx) ||
		reDebian12SshBpGo.MatchString(rawCtx)
}

func evaluateDistroBackportLikelyGo(productKey string, cpeProduct string, version string, bannerCtx string, hits []CpeCveAdvisoryHitGo) bool {
	if len(hits) == 0 {
		return false
	}
	allEol := true
	has6387 := false
	for _, h := range hits {
		cUp := strings.ToUpper(strings.TrimSpace(h.CVE))
		if !strings.HasPrefix(cUp, "EOL-") {
			allEol = false
		}
		if cUp == "CVE-2024-6387" {
			has6387 = true
		}
	}
	if allEol {
		return false
	}
	pk := asciiLowerStringGo(strings.TrimSpace(productKey))
	cp := asciiLowerStringGo(strings.TrimSpace(cpeProduct))
	if !osPackagedDaemonProductsGo[pk] && !osPackagedDaemonProductsGo[cp] {
		return false
	}
	if (pk == "apache" || cp == "http_server") && (strings.Contains(version, "2.4.49") || strings.Contains(version, "2.4.50")) {
		return false
	}
	if (pk == "vsftpd" || cp == "vsftpd") && strings.Contains(version, "2.3.4") {
		return false
	}
	if (pk == "openssh" || cp == "openssh") && has6387 && isExactUnpatchedDistroOpenSsh6387Go(bannerCtx) {
		return false
	}
	return reDistroMarkerCpeGo.MatchString(bannerCtx)
}

func parseKbMapStringGo(rawKb string) map[string]string {
	out := make(map[string]string)
	for _, part := range strings.FieldsFunc(rawKb, func(r rune) bool { return r == ';' || r == ',' }) {
		tok := strings.TrimSpace(part)
		if tok == "" {
			continue
		}
		k, v, ok := strings.Cut(tok, "=")
		if !ok {
			out[asciiLowerStringGo(tok)] = "true"
			continue
		}
		out[asciiLowerStringGo(strings.TrimSpace(k))] = strings.TrimSpace(v)
	}
	return out
}

func lookupHostKbInsensitiveGo(hostKB map[string]string, keys ...string) string {
	if len(hostKB) == 0 {
		return ""
	}
	for _, want := range keys {
		if v, ok := hostKB[want]; ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	for k, v := range hostKB {
		kTrim := strings.TrimSpace(k)
		vTrim := strings.TrimSpace(v)
		if vTrim == "" {
			continue
		}
		for _, want := range keys {
			if strings.EqualFold(kTrim, want) {
				return vTrim
			}
		}
	}
	return ""
}

func shouldSuppressBannerByVerifiedLscGo(hostKB map[string]string, productKey string, cpeProduct string) bool {
	val := asciiLowerStringGo(lookupHostKbInsensitiveGo(hostKB, "lsc/verified", "host/lsc_verified"))
	if val == "" || val == "false" || val == "0" || val == "no" {
		return false
	}
	if val == "all" || val == "strict" {
		return true
	}
	pk := asciiLowerStringGo(strings.TrimSpace(productKey))
	cp := asciiLowerStringGo(strings.TrimSpace(cpeProduct))
	return osPackagedDaemonProductsGo[pk] || osPackagedDaemonProductsGo[cp]
}

// ============================================================================
// 4. Multi-Surface Banner / HTTP / B-Tree CPE 2.3 Extraction
// ============================================================================

func sanitizeBannerForCpeGo(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	noTitle := reHtmlTitleStripCpeGo.ReplaceAllString(raw, " ")
	return strings.TrimSpace(reNoiseBracketStripGo.ReplaceAllString(noTitle, " "))
}

func extractStructuredHtmlVersionTokensGo(rawHtml string) string {
	if rawHtml == "" {
		return ""
	}
	capHtml := rawHtml
	if len(capHtml) > 80000 {
		capHtml = capHtml[:80000]
	}
	capHtml = reHtmlTitleStripCpeGo.ReplaceAllString(capHtml, " ")
	var hints []string
	for _, mTag := range reHtmlMetaGenTagGo.FindAllString(capHtml, 6) {
		if cm := reHtmlMetaContentGo.FindStringSubmatch(mTag); len(cm) == 2 {
			hints = append(hints, cm[1])
		}
	}
	low := asciiLowerStringGo(capHtml)
	for _, marker := range []string{"grafanabootdata", `"buildinfo"`} {
		if idx := strings.Index(low, marker); idx >= 0 {
			start := idx - 24
			if start < 0 {
				start = 0
			}
			end := idx + 180
			if end > len(capHtml) {
				end = len(capHtml)
			}
			if start < end {
				hints = append(hints, capHtml[start:end])
			}
		}
	}
	return strings.Join(hints, " | ")
}

func isPathOrIdPrefixCharCpeGo(c byte) bool {
	return c == '/' || c == '-' || c == '_' || c == '.'
}

func extractObservedCpesFromTextGo(
	rd *sqliteBTreeReaderGo,
	rawText string,
	sourceLabel string,
	host string,
	port int,
	protocol string,
) []DetectedCpeProductGo {
	clean := sanitizeBannerForCpeGo(rawText)
	if clean == "" {
		return nil
	}
	if hdrIdx := strings.Index(clean, "\r\n\r\n"); hdrIdx >= 0 {
		bodyLow := asciiLowerStringGo(clean[hdrIdx+4:])
		if strings.Contains(bodyLow, "<html") || strings.Contains(bodyLow, "<body") {
			clean = clean[:hdrIdx]
		}
	}

	type vpVerKey struct {
		vendor  string
		product string
		version string
	}
	seen := make(map[vpVerKey]int)
	var out []DetectedCpeProductGo

	addCandidate := func(pKey, part, vend, prod, ver, ctxWin string) {
		vend = asciiLowerStringGo(strings.TrimSpace(vend))
		prod = asciiLowerStringGo(strings.TrimSpace(prod))
		pKey = asciiLowerStringGo(strings.TrimSpace(pKey))
		ver = strings.TrimSpace(ver)
		if idxCol := strings.IndexByte(ver, ':'); idxCol > 0 {
			allDig := true
			for i := 0; i < idxCol; i++ {
				if ver[i] < '0' || ver[i] > '9' {
					allDig = false
					break
				}
			}
			if allDig {
				ver = ver[idxCol+1:]
			}
		}
		if vend == "" || prod == "" || ossEcosystemVendorsGo[vend] || strings.Contains(vend, ":") {
			return
		}
		if clientSideExcludedProductsGo[prod] || clientSideExcludedProductsGo[pKey] {
			return
		}
		if !isValidDetectedPatchVersionGo(prod, ver) && !isValidDetectedPatchVersionGo(pKey, ver) {
			return
		}
		k := vpVerKey{vendor: vend, product: prod, version: ver}
		if exIdx, exists := seen[k]; exists {
			if ctxWin != "" && !strings.Contains(out[exIdx].BannerContext, ctxWin) {
				out[exIdx].BannerContext = truncStrGo(out[exIdx].BannerContext+" "+ctxWin, 220)
			}
			return
		}
		seen[k] = len(out)
		out = append(out, DetectedCpeProductGo{
			Host:          host,
			Port:          port,
			Protocol:      protocol,
			Source:        sourceLabel,
			ProductKey:    pKey,
			Vendor:        vend,
			Product:       prod,
			Part:          part,
			Version:       ver,
			CPE23:         formatCanonicalCpe23Go(part, vend, prod, ver),
			BannerContext: truncStrGo(ctxWin, 220),
		})
	}

	segments := strings.FieldsFunc(clean, func(r rune) bool {
		return r == '\r' || r == '\n' || r == '|' || r == ';'
	})
	for _, seg := range segments {
		segS := strings.TrimSpace(seg)
		if segS == "" {
			continue
		}
		segLow := asciiLowerStringGo(segS)
		hasMariaDB := strings.Contains(segLow, "mariadb")
		for _, spec := range compiledProductBannerRegexesGo {
			if spec.Key == "mysql" && hasMariaDB {
				continue
			}
			locs := spec.Re.FindAllStringSubmatchIndex(segS, 4)
			for _, loc := range locs {
				if len(loc) < 4 || loc[2] < 0 || loc[3] < 0 {
					continue
				}
				mStart, mEnd := loc[0], loc[1]
				if mStart > 0 && isPathOrIdPrefixCharCpeGo(segS[mStart-1]) {
					pref := segLow[:mStart]
					if !strings.HasSuffix(pref, "ssh-2.0-") && !strings.HasSuffix(pref, "ssh-1.99-") {
						continue
					}
				}
				ver := segS[loc[2]:loc[3]]
				wStart := mStart - 24
				if wStart < 0 {
					wStart = 0
				}
				wEnd := mEnd + 56
				if wEnd > len(segS) {
					wEnd = len(segS)
				}
				if wStart > wEnd {
					continue
				}
				win := strings.TrimSpace(segS[wStart:wEnd])
				if mp, ok := canonicalCpeMapGo[spec.Key]; ok {
					if hasConflictingBannerVendorPrefixGo(rd, segLow[:mStart], spec.Key, mp.Vendor) {
						continue
					}
					addCandidate(spec.Key, mp.Part, mp.Vendor, mp.Product, ver, win)
				}
			}
		}

		// Per-segment O(log N) lookup against 5,600 protocol_cpe_extractors (prevents cross-line context bleed).
		if rd != nil && len(out) < 24 {
			rawWords := reBannerWordTokCpeGo.FindAllString(segLow, 32)
			var tokens []string
			seenTok := make(map[string]bool, 48)
			for i, w := range rawWords {
				if !genericCpeSkipTokensGo[w] && !seenTok[w] {
					seenTok[w] = true
					tokens = append(tokens, w)
				}
				if i+1 < len(rawWords) {
					bigram := w + " " + rawWords[i+1]
					if !seenTok[bigram] {
						seenTok[bigram] = true
						tokens = append(tokens, bigram)
					}
				}
			}
			for _, tok := range tokens {
				if len(out) >= 24 {
					break
				}
				extRows := rd.queryProtoExtractorsByTokenGo(tok, false, 8)
				for _, ex := range extRows {
					exProto := asciiLowerStringGo(strings.TrimSpace(ex.Protocol))
					if exProto == "lsc-software" {
						continue
					}
					mt := asciiLowerStringGo(strings.TrimSpace(ex.MatchToken))
					if mt == "" || mt == "os x" || mt == "http 2" {
						continue
					}
					searchFrom := 0
					for searchFrom < len(segLow) {
						relIdx := strings.Index(segLow[searchFrom:], mt)
						if relIdx < 0 {
							break
						}
						idxMt := searchFrom + relIdx
						afterIdx := idxMt + len(mt)
						searchFrom = afterIdx
						if afterIdx > len(segS) {
							break
						}
						if idxMt > 0 && (isAsciiAlnumCpeGo(segLow[idxMt-1]) || isPathOrIdPrefixCharCpeGo(segLow[idxMt-1])) {
							pref := segLow[:idxMt]
							if !strings.HasSuffix(pref, "ssh-2.0-") && !strings.HasSuffix(pref, "ssh-1.99-") {
								continue
							}
						}
						if afterIdx < len(segLow) && isAsciiAlnumCpeGo(segLow[afterIdx]) {
							continue
						}
						tail := segS[afterIdx:]
						if len(tail) > 40 {
							tail = tail[:40]
						}
						ver := extractAdjacentVersionTokenGo(tail)
						if ver == "" {
							continue
						}
						wStart := idxMt - 16
						if wStart < 0 {
							wStart = 0
						}
						wEnd := afterIdx + len(tail)
						if wEnd > len(segS) {
							wEnd = len(segS)
						}
						if wStart <= wEnd {
							addCandidate(ex.CpeProduct, ex.CpePart, ex.CpeVendor, ex.CpeProduct, ver, segS[wStart:wEnd])
						}
						break
					}
				}
			}
		}
	}
	return out
}

var neutralBannerPrefixLabelsGo = map[string]bool{
	"server": true, "x-powered-by": true, "x-generator": true, "x-pan-os": true,
	"x-panos-version": true, "x-jenkins": true, "x-grafana-version": true,
	"via": true, "techstack": true, "http": true, "https": true, "ssh-2.0": true,
	"ssh-1.99": true, "banner": true, "version": true, "welcome": true, "to": true,
	"running": true, "powered": true, "by": true, "on": true, "with": true, "for": true,
	"the": true, "open": true, "enterprise": true, "community": true,
}

var thirdPartyClientNamespacePrefixesGo = map[string]bool{
	"php": true, "pecl": true, "python": true, "py": true, "ruby": true, "gem": true,
	"perl": true, "cpan": true, "node": true, "npm": true, "rust": true, "cargo": true,
	"dotnet": true, "nuget": true, "makandra": true, "acmecorp": true, "contoso": true,
	"client": true, "driver": true, "connector": true, "extension": true, "module": true,
	"plugin": true, "adapter": true,
}

func hasConflictingBannerVendorPrefixGo(
	rd *sqliteBTreeReaderGo,
	prefixLow string,
	specKey string,
	canonVendor string,
) bool {
	trimmed := strings.TrimRight(prefixLow, " \t:/-_=(")
	if trimmed == "" {
		return false
	}
	lastSep := strings.LastIndexAny(trimmed, " \t,;|()[]")
	prevWord := trimmed
	if lastSep >= 0 {
		prevWord = trimmed[lastSep+1:]
	}
	prevWord = strings.Trim(prevWord, ":/-_=")
	if len(prevWord) < 2 || neutralBannerPrefixLabelsGo[prevWord] ||
		prevWord == canonVendor || prevWord == specKey {
		return false
	}
	if thirdPartyClientNamespacePrefixesGo[prevWord] {
		return true
	}
	if rd != nil {
		for _, ex := range rd.queryProtoExtractorsByTokenGo(prevWord+" "+specKey, false, 4) {
			ev := asciiLowerStringGo(strings.TrimSpace(ex.CpeVendor))
			if ev != "" && ev != canonVendor {
				return true
			}
		}
	}
	return false
}

func isAsciiAlnumCpeGo(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

var reAdjacentVerTokCpeGo = regexp.MustCompile(
	`^[\s/:_\-=vV(]{0,8}(\d+\.\d+(?:\.\d+)?(?:[-_]?[pP]\d+|[rRsS]\d+(?:\.\d+)?|[a-z]{1,2})?(?:[-.~+][a-zA-Z0-9._\-]+)?)`,
)

func extractAdjacentVersionTokenGo(tail string) string {
	m := reAdjacentVerTokCpeGo.FindStringSubmatch(tail)
	if len(m) >= 2 {
		return strings.TrimRight(m[1], ").,;\"'")
	}
	return ""
}

// ============================================================================
// 5. Full 527k NVD cpeMatch B-Tree CVE Resolution (idx_cve_cpe23 + Vendor/Prod)
// ============================================================================

func normalizeCveSeverityLabelGo(rawSev string, cvss float64) string {
	switch asciiLowerStringGo(strings.TrimSpace(rawSev)) {
	case "critical":
		return "Critical"
	case "high":
		return "High"
	case "medium", "moderate":
		return "Medium"
	case "low":
		return "Low"
	}
	if cvss >= 9.0 {
		return "Critical"
	}
	if cvss >= 7.0 {
		return "High"
	}
	if cvss >= 4.0 {
		return "Medium"
	}
	return "Low"
}

func queryAdvisoriesForDetectedCpeGo(
	rd *sqliteBTreeReaderGo,
	det DetectedCpeProductGo,
	maxAdvisories int,
) []CpeCveAdvisoryHitGo {
	if rd == nil || det.Product == "" || det.Version == "" {
		return nil
	}
	if maxAdvisories <= 0 {
		maxAdvisories = 8
	}
	ctxBlob := strings.TrimSpace(det.Version + " " + det.BannerContext)
	sshBp := isOpenSshCve20246387BackportedGo(ctxBlob)

	partsToTry := []string{det.Part}
	if det.Part != "a" {
		partsToTry = append(partsToTry, "a")
	}
	if det.Part != "o" {
		partsToTry = append(partsToTry, "o")
	}

	vpPairs := expandCpeVendorProductAliasesGo(det.Vendor, det.Product, det.ProductKey)
	var cpeTemplates []string
	seenTpl := make(map[string]bool, 16)
	for _, pt := range partsToTry {
		if pt == "" {
			continue
		}
		for _, vp := range vpPairs {
			vc := sanitizeCpeSlugTokenGo(strings.ReplaceAll(vp[0], " ", "_"))
			pc := sanitizeCpeSlugTokenGo(strings.ReplaceAll(vp[1], " ", "_"))
			if vc == "" || vc == "*" || pc == "" || pc == "*" {
				continue
			}
			tpl := fmt.Sprintf("cpe:2.3:%s:%s:%s:*:*:*:*:*:*:*:*", pt, vc, pc)
			if !seenTpl[tpl] {
				seenTpl[tpl] = true
				cpeTemplates = append(cpeTemplates, tpl)
			}
		}
	}

	allRows := rd.queryCveRowsDeduplicatedGo(cpeTemplates, vpPairs, 4096)
	if allowsBitnamiUpstreamUnionGo(det.Vendor, det.Product, det.ProductKey) {
		var bitnamiPairs [][2]string
		seenBp := make(map[string]bool, 12)
		addBp := func(rawSlug string) {
			bp := asciiLowerStringGo(strings.TrimSpace(rawSlug))
			if bp != "" && bp != "*" && !seenBp[bp] {
				seenBp[bp] = true
				bitnamiPairs = append(bitnamiPairs, [2]string{"Bitnami", bp})
			}
		}
		for _, cand := range []string{
			det.Product,
			det.ProductKey,
			strings.ReplaceAll(det.Product, "_", "-"),
			strings.ReplaceAll(det.ProductKey, "_", "-"),
		} {
			addBp(cand)
			for _, mapped := range bitnamiProductSlugAliasesGo[asciiLowerStringGo(strings.TrimSpace(cand))] {
				addBp(mapped)
			}
		}
		for _, vp := range vpPairs {
			addBp(vp[1])
			addBp(strings.ReplaceAll(vp[1], "_", "-"))
		}
		if len(bitnamiPairs) > 0 {
			for _, br := range rd.queryCveRowsDeduplicatedGo(nil, bitnamiPairs, 4096) {
				if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(br.CveID)), "CVE-") {
					allRows = append(allRows, br)
				}
			}
		}
	}

	hitsByCve := make(map[string]CpeCveAdvisoryHitGo)
	evalProduct := det.ProductKey
	if evalProduct == "" {
		evalProduct = det.Product
	}

	// Pre-pass: distinguish same-minor-train vulnerable ranges vs cross-train over-broad NVD ranges.
	// A matching row in curT's own (major, minor) train is never suppressed; only cross-train rows
	// (maxT minor-train != curT minor-train) are suppressed when curT's train is explicitly patched.
	hasSameTrainPatched := make(map[string]bool)
	hasSameTrainVuln := make(map[string]bool)
	for _, r := range allRows {
		vLow := asciiLowerStringGo(strings.TrimSpace(r.Vendor))
		if ossEcosystemVendorsGo[vLow] || strings.Contains(vLow, ":") {
			continue
		}
		cid := strings.ToUpper(strings.TrimSpace(r.CveID))
		if cid == "" {
			continue
		}
		okPre, _, _, sameMinorPre, trainPatchedPre := evaluateCpeSemverRangeForProductGo(
			evalProduct, det.Version, r.MinVer, r.MaxVer,
		)
		if okPre && sameMinorPre {
			hasSameTrainVuln[cid] = true
		}
		if trainPatchedPre {
			hasSameTrainPatched[cid] = true
		}
	}

	for _, r := range allRows {
		vLow := asciiLowerStringGo(strings.TrimSpace(r.Vendor))
		if ossEcosystemVendorsGo[vLow] || strings.Contains(vLow, ":") {
			continue
		}
		cid := strings.ToUpper(strings.TrimSpace(r.CveID))
		if cid == "" {
			continue
		}
		if (det.Product == "openssh" || det.ProductKey == "openssh") && cid == "CVE-2024-6387" && sshBp {
			continue
		}
		okBound, minClean, maxClean, sameMinorMax, _ := evaluateCpeSemverRangeForProductGo(
			evalProduct, det.Version, r.MinVer, r.MaxVer,
		)
		if !okBound {
			continue
		}
		if !sameMinorMax && (hasSameTrainPatched[cid] || hasSameTrainVuln[cid]) {
			continue
		}
		if existing, dup := hitsByCve[cid]; dup {
			updated := false
			if r.IsKEV && !existing.IsKEV {
				existing.IsKEV = true
				updated = true
			}
			if r.CVSS > existing.CVSS {
				existing.CVSS = r.CVSS
				existing.Severity = normalizeCveSeverityLabelGo(r.Severity, r.CVSS)
				updated = true
			}
			if r.EPSS > existing.EPSS {
				existing.EPSS = r.EPSS
				updated = true
			}
			if existing.RansomwareUse == "" && strings.TrimSpace(r.RansomwareUse) != "" {
				existing.RansomwareUse = strings.TrimSpace(r.RansomwareUse)
				updated = true
			}
			if updated {
				hitsByCve[cid] = existing
			}
			continue
		}
		cvss := r.CVSS
		if cvss <= 0 {
			cvss = 7.5
		}
		cwe := strings.ToUpper(strings.TrimSpace(r.CWE))
		if !strings.HasPrefix(cwe, "CWE-") {
			cwe = "CWE-1104"
		}
		rem := strings.TrimSpace(reBitnamiSuffixRemGo.ReplaceAllString(r.Remediation, ""))
		if rem == "" {
			rem = fmt.Sprintf("Upgrade %s:%s from %s to >= %s.", det.Vendor, det.Product, det.Version, maxClean)
		}
		sum := strings.TrimSpace(r.Summary)
		if sum == "" {
			sum = fmt.Sprintf("Outdated %s %s (%s < %s) matches %s.", det.Vendor, det.Product, det.Version, maxClean, cid)
		}
		hitsByCve[cid] = CpeCveAdvisoryHitGo{
			CVE:           cid,
			MinVer:        minClean,
			MaxVer:        maxClean,
			CVSS:          cvss,
			Severity:      normalizeCveSeverityLabelGo(r.Severity, cvss),
			CWE:           cwe,
			IsKEV:         r.IsKEV,
			EPSS:          r.EPSS,
			RansomwareUse: strings.TrimSpace(r.RansomwareUse),
			Summary:       sum,
			Remediation:   rem,
		}
	}

	if len(hitsByCve) == 0 {
		return nil
	}
	ranked := make([]CpeCveAdvisoryHitGo, 0, len(hitsByCve))
	for _, h := range hitsByCve {
		ranked = append(ranked, h)
	}
	sort.Slice(ranked, func(i, j int) bool {
		if ranked[i].IsKEV != ranked[j].IsKEV {
			return ranked[i].IsKEV
		}
		if ranked[i].CVSS != ranked[j].CVSS {
			return ranked[i].CVSS > ranked[j].CVSS
		}
		if ranked[i].EPSS != ranked[j].EPSS {
			return ranked[i].EPSS > ranked[j].EPSS
		}
		return ranked[i].CVE > ranked[j].CVE
	})
	if len(ranked) > maxAdvisories {
		return ranked[:maxAdvisories]
	}
	return ranked
}

func buildVulnerabilityFromCpeHitsGo(
	det DetectedCpeProductGo,
	hits []CpeCveAdvisoryHitGo,
	totalMatched int,
) CpeServiceVulnerabilityGo {
	top := hits[0]
	topIDs := make([]string, 0, minIntGo(len(hits), 6))
	hasKev := false
	maxCvss := 0.0
	maxEpss := 0.0
	evalProduct := det.ProductKey
	if evalProduct == "" {
		evalProduct = det.Product
	}
	bestFix := top.MaxVer
	bestFixT, hasBestFixT := parseCpeSemverForProductGo(evalProduct, strings.TrimPrefix(bestFix, ">"))
	for i, h := range hits {
		if i < 6 {
			topIDs = append(topIDs, h.CVE)
		}
		if h.IsKEV {
			hasKev = true
		}
		if h.CVSS > maxCvss {
			maxCvss = h.CVSS
		}
		if h.EPSS > maxEpss {
			maxEpss = h.EPSS
		}
		candClean := strings.TrimPrefix(h.MaxVer, ">")
		if candT, okT := parseCpeSemverForProductGo(evalProduct, candClean); okT {
			cmp := 1
			if hasBestFixT {
				cmp = cmpCpeSemverGo(candT, bestFixT)
			}
			if !hasBestFixT || cmp > 0 || (cmp == 0 && strings.HasPrefix(h.MaxVer, ">") && !strings.HasPrefix(bestFix, ">")) {
				bestFix = h.MaxVer
				bestFixT = candT
				hasBestFixT = true
			}
		}
	}
	ctxBlob := strings.TrimSpace(det.Version + " " + det.BannerContext)
	bpPossible := evaluateDistroBackportLikelyGo(det.ProductKey, det.Product, det.Version, ctxBlob, hits)
	qod := 88
	conf := "Version-Verified (QoD: 88%)"
	if bpPossible {
		qod = 60
		conf = "Heuristic-Match (QoD: 60% [OS Distro Backport Possible])"
	}
	asset := det.Host
	if det.Port > 0 && det.Host != "" {
		hp := joinDispHostPortGo(det.Host, det.Port)
		protoSch := asciiLowerStringGo(strings.TrimSpace(det.Protocol))
		if protoSch == "http" || protoSch == "https" {
			asset = fmt.Sprintf("%s://%s", protoSch, hp)
		} else {
			asset = fmt.Sprintf("tcp://%s", hp)
		}
	}
	kevTag := ""
	if hasKev {
		kevTag = " [CISA-KEV]"
	}
	bpTag := ""
	if bpPossible {
		bpTag = " [OS Distro Backport Possible]"
	}
	title := fmt.Sprintf(
		"Outdated %s:%s %s (%s)%s%s",
		det.Vendor, det.Product, det.Version, strings.Join(topIDs, ", "), kevTag, bpTag,
	)
	ev := fmt.Sprintf(
		"CPE=%s | Installed=%s < Fixed=%s | MatchedCVEs=%d | MaxCVSS=%.1f | QoD=%d%% | Context=%s",
		det.CPE23, det.Version, bestFix, totalMatched, maxCvss, qod, truncStrGo(det.BannerContext, 140),
	)
	fixTargetExpr := ">= " + bestFix
	if strings.HasPrefix(bestFix, ">") {
		fixTargetExpr = "> " + strings.TrimPrefix(bestFix, ">")
	}
	rem := top.Remediation
	if bestFix != "" && !strings.Contains(rem, strings.TrimPrefix(bestFix, ">")) {
		rem = fmt.Sprintf("Upgrade %s:%s to %s. %s", det.Vendor, det.Product, fixTargetExpr, rem)
	}
	return CpeServiceVulnerabilityGo{
		RuleID:                 fmt.Sprintf("CPE_CVE_%s_%s", strings.ToUpper(det.Vendor), strings.ToUpper(det.Product)),
		Agent:                  "DEADHAND-CPE-BTree",
		Host:                   det.Host,
		Port:                   det.Port,
		Asset:                  asset,
		Protocol:               det.Protocol,
		Vendor:                 det.Vendor,
		Product:                det.Product,
		DetectedVersion:        det.Version,
		FixedVersion:           bestFix,
		CPE23:                  det.CPE23,
		PrimaryCVE:             top.CVE,
		TopCVEs:                topIDs,
		TotalMatchedCVEs:       totalMatched,
		Severity:               normalizeCveSeverityLabelGo("", maxCvss),
		CVSS:                   maxCvss,
		EPSS:                   maxEpss,
		CWE:                    top.CWE,
		OWASP:                  "A06:2021 - Vulnerable and Outdated Components",
		HasKEV:                 hasKev,
		DistroBackportPossible: bpPossible,
		QoD:                    qod,
		Confidence:             conf,
		Title:                  title,
		Evidence:               ev,
		Remediation:            rem,
		Advisories:             hits,
	}
}

// ============================================================================
// 6. Scoped Proxy-Safe HTTP Surface Harvester & End-to-End Target Resolver
// ============================================================================

type harvestedHttpSurfaceGo struct {
	URL         string
	Host        string
	Port        int
	Scheme      string
	StatusCode  int
	HeaderBlock string
	SafeHtmlSig string
	RawHtmlCap  string
	CookieNames string
	FaviconMMH3 int32
	HasFavicon  bool
}

func isAllowedServerVersionHeaderCpeGo(kl string) bool {
	switch kl {
	case "server", "x-powered-by", "x-generator", "x-aspnet-version", "x-aspnetmvc-version",
		"x-jenkins", "x-hudson", "x-grafana-version", "x-drupal-cache", "x-varnish",
		"via", "www-authenticate", "x-harbor-csrf-token", "x-keycloak", "x-sonatype-nexus",
		"x-pan-os", "x-panos-version", "x-atlassian-confluence", "x-confluence-cluster-node",
		"x-gitlab-meta", "x-gitea-version", "x-influxdb-version", "x-sonarqube-version",
		"x-plesk-version", "x-powered-by-plesk", "x-nacos-version", "x-argocd-version",
		"x-vcenter-version", "x-zimbra-version", "x-fortigate":
		return true
	default:
		return false
	}
}

func effectiveUrlOriginKeyCpeGo(u *url.URL) (string, string, int, bool) {
	if u == nil {
		return "", "", 0, false
	}
	sch := asciiLowerStringGo(strings.TrimSpace(u.Scheme))
	if sch != "http" && sch != "https" {
		return "", "", 0, false
	}
	host := asciiLowerStringGo(strings.Trim(strings.TrimSpace(u.Hostname()), "[]"))
	if host == "" {
		return "", "", 0, false
	}
	port := 80
	if sch == "https" {
		port = 443
	}
	if u.Port() != "" {
		p, err := strconv.Atoi(u.Port())
		if err != nil || p <= 0 || p > 65535 {
			return "", "", 0, false
		}
		port = p
	}
	return sch, host, port, true
}

func resolveSameOriginRedirectUrlCpeGo(currURL string, locHdr string) (string, bool) {
	loc := strings.TrimSpace(locHdr)
	if loc == "" {
		return "", false
	}
	baseU, bErr := url.Parse(strings.TrimSpace(currURL))
	relU, rErr := url.Parse(loc)
	if bErr != nil || rErr != nil || baseU == nil || relU == nil {
		return "", false
	}
	nextU := baseU.ResolveReference(relU)
	bSch, bHost, bPort, bOK := effectiveUrlOriginKeyCpeGo(baseU)
	nSch, nHost, nPort, nOK := effectiveUrlOriginKeyCpeGo(nextU)
	if !bOK || !nOK || bSch != nSch || bHost != nHost || bPort != nPort {
		return "", false
	}
	nextStr := nextU.String()
	if nextStr == "" || nextStr == currURL {
		return "", false
	}
	return nextStr, true
}

func isHttpRedirectStatusCpeGo(code int) bool {
	return code == 301 || code == 302 || code == 303 || code == 307 || code == 308
}

func collectAllowedHeadersAndCookiesCpeGo(
	hdr http.Header,
	hdrLines *[]string,
	seenHdr map[string]bool,
	cookieNames *[]string,
	seenCookie map[string]bool,
) {
	if hdr == nil {
		return
	}
	for k, vals := range hdr {
		kl := asciiLowerStringGo(k)
		if kl == "set-cookie" {
			for _, cv := range vals {
				cn, _, hasEq := strings.Cut(cv, "=")
				cn = strings.TrimSpace(cn)
				if cn != "" && hasEq {
					tok := cn + "="
					if !seenCookie[tok] {
						seenCookie[tok] = true
						*cookieNames = append(*cookieNames, tok)
					}
				}
			}
			continue
		}
		if isAllowedServerVersionHeaderCpeGo(kl) {
			line := k + ": " + strings.Join(vals, ", ")
			if !seenHdr[line] {
				seenHdr[line] = true
				*hdrLines = append(*hdrLines, line)
			}
		}
	}
}

func harvestHttpSurfaceForCpeGo(
	targetURL string,
	proxyURL string,
	outOfScope []string,
	timeoutMs int,
) *harvestedHttpSurfaceGo {
	u, err := url.Parse(strings.TrimSpace(targetURL))
	if err != nil || u == nil || u.Hostname() == "" {
		return nil
	}
	sch, host, port, okOrig := effectiveUrlOriginKeyCpeGo(u)
	if !okOrig || isCloudMetadataAddrGo(host) {
		return nil
	}
	if litIP := parseNormalizedIPGo(host); litIP != nil && isSpecialNonRoutableIPGo(litIP) {
		return nil
	}
	if len(outOfScope) > 0 && !isURLInScopeReconGo(targetURL, nil, outOfScope) {
		return nil
	}
	tMs := timeoutMs
	if tMs < 400 || tMs > 10000 {
		tMs = 2500
	}
	tDur := time.Duration(tMs) * time.Millisecond
	dialer := &net.Dialer{Timeout: tDur, KeepAlive: 2 * time.Second}
	dialFn, effPx, _, _, _ := buildScopedSafeDialContextGo(
		dialer, proxyURL, nil, outOfScope, []string{targetURL}, nil,
	)
	tr := &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		DisableKeepAlives: true,
		DialContext:       dialFn,
	}
	configureTransportProxyFailClosedGo(tr, effPx)
	client := &http.Client{
		Timeout:   tDur,
		Transport: tr,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	defer tr.CloseIdleConnections()

	var hdrLines []string
	var cookieNames []string
	seenHdr := make(map[string]bool, 12)
	seenCookie := make(map[string]bool, 12)
	seenHopURL := map[string]bool{strings.TrimSpace(targetURL): true}
	currURL := strings.TrimSpace(targetURL)
	lastStatus := 0
	rawHtml := ""
	gotAny := false

	// Follow <= 2 same-origin (scheme://host:port identical) redirect hops (e.g. GET / -> 302 /login)
	// while strictly blocking all cross-host, cross-scheme, or cross-port redirects (Laws 4 & 5).
	for hop := 0; hop <= 2; hop++ {
		req, rErr := http.NewRequest("GET", currURL, nil)
		if rErr != nil {
			break
		}
		req.Header.Set("User-Agent", "DEADHAND-Compliance-Scanner/0.1.0")
		req.Header.Set("Accept", "text/html,application/json;q=0.9,*/*;q=0.5")
		resp, dErr := client.Do(req)
		if dErr != nil || resp == nil {
			break
		}
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 98304))
		_ = resp.Body.Close()
		gotAny = true
		lastStatus = resp.StatusCode
		rawHtml = string(bodyBytes)
		collectAllowedHeadersAndCookiesCpeGo(resp.Header, &hdrLines, seenHdr, &cookieNames, seenCookie)

		if hop < 2 && isHttpRedirectStatusCpeGo(resp.StatusCode) {
			nextURL, okSame := resolveSameOriginRedirectUrlCpeGo(currURL, resp.Header.Get("Location"))
			if okSame && !seenHopURL[nextURL] {
				seenHopURL[nextURL] = true
				currURL = nextURL
				continue
			}
		}
		break
	}
	if !gotAny {
		return nil
	}

	out := &harvestedHttpSurfaceGo{
		URL:         targetURL,
		Host:        host,
		Port:        port,
		Scheme:      sch,
		StatusCode:  lastStatus,
		HeaderBlock: strings.Join(hdrLines, "\n"),
		SafeHtmlSig: extractStructuredHtmlVersionTokensGo(rawHtml),
		RawHtmlCap:  rawHtml,
		CookieNames: strings.Join(cookieNames, "; "),
	}

	favURL := fmt.Sprintf("%s://%s/favicon.ico", sch, joinDispHostPortGo(host, port))
	if fReq, fErr := http.NewRequest("GET", favURL, nil); fErr == nil {
		fReq.Header.Set("User-Agent", "DEADHAND-Compliance-Scanner/0.1.0")
		if fResp, fdErr := client.Do(fReq); fdErr == nil && fResp != nil {
			fBytes, _ := io.ReadAll(io.LimitReader(fResp.Body, 262144))
			_ = fResp.Body.Close()
			ctLow := asciiLowerStringGo(fResp.Header.Get("Content-Type"))
			if fResp.StatusCode == 200 && len(fBytes) >= 32 &&
				!strings.Contains(ctLow, "text/html") &&
				!bytesHasHtmlPrefixCpeGo(fBytes) {
				out.FaviconMMH3 = computeShodanFaviconHashGo(fBytes)
				out.HasFavicon = true
			}
		}
	}
	return out
}

func bytesHasHtmlPrefixCpeGo(raw []byte) bool {
	s := asciiLowerStringGo(strings.TrimSpace(string(raw[:minIntGo(len(raw), 64)])))
	return strings.HasPrefix(s, "<!doctype html") || strings.HasPrefix(s, "<html")
}

func matchSurfaceTechFingerprintsGo(
	cache *compiledSurfaceIntelCacheGo,
	surf *harvestedHttpSurfaceGo,
	techSet map[string]bool,
) []DetectedCpeProductGo {
	if cache == nil || surf == nil {
		return nil
	}
	addSlugTokens := func(vendor, product string) {
		for _, tok := range []string{vendor, product} {
			t := strings.TrimSpace(asciiLowerStringGo(tok))
			if t != "" && t != "*" && !genericCpeSkipTokensGo[t] {
				techSet[t] = true
			}
		}
	}
	if surf.HasFavicon {
		if prodName, ok := cache.favicons[surf.FaviconMMH3]; ok {
			firstTok := strings.Fields(asciiLowerStringGo(prodName))
			if len(firstTok) > 0 && len(firstTok[0]) >= 3 && !genericCpeSkipTokensGo[firstTok[0]] {
				techSet[firstTok[0]] = true
			}
		}
	}
	hdrBlob := surf.HeaderBlock
	bodyNoTitle := reHtmlTitleStripCpeGo.ReplaceAllString(surf.RawHtmlCap, " ")
	var captured []DetectedCpeProductGo
	for _, sig := range cache.techSigs {
		var hay string
		switch sig.Source {
		case "header", "banner":
			hay = hdrBlob
		case "cookie":
			hay = surf.CookieNames
		case "html", "body", "meta", "script":
			hay = bodyNoTitle
		default:
			hay = hdrBlob + "\n" + bodyNoTitle
		}
		if hay == "" {
			continue
		}
		locs := sig.Pattern.FindAllStringSubmatchIndex(hay, 4)
		if len(locs) == 0 {
			continue
		}
		addSlugTokens(sig.Vendor, sig.Product)
		vend := asciiLowerStringGo(strings.TrimSpace(sig.Vendor))
		prod := asciiLowerStringGo(strings.TrimSpace(sig.Product))
		if vend == "" || vend == "*" || prod == "" || prod == "*" ||
			ossEcosystemVendorsGo[vend] || strings.Contains(vend, ":") ||
			clientSideExcludedProductsGo[prod] {
			continue
		}
		effPart := asciiLowerStringGo(strings.TrimSpace(sig.Part))
		if effPart != "a" && effPart != "o" && effPart != "h" {
			effPart = "a"
		}
		for _, loc := range locs {
			if len(loc) < 4 {
				continue
			}
			for g := 1; g*2+1 < len(loc); g++ {
				gs, ge := loc[g*2], loc[g*2+1]
				if gs < 0 || ge <= gs || ge > len(hay) {
					continue
				}
				candVer := strings.TrimRight(strings.TrimSpace(hay[gs:ge]), ").,;\"'")
				if !isValidDetectedPatchVersionGo(prod, candVer) {
					continue
				}
				wStart := loc[0] - 24
				if wStart < 0 {
					wStart = 0
				}
				wEnd := loc[1] + 40
				if wEnd > len(hay) {
					wEnd = len(hay)
				}
				ctxWin := ""
				if wStart < wEnd {
					ctxWin = strings.TrimSpace(hay[wStart:wEnd])
				}
				captured = append(captured, DetectedCpeProductGo{
					Host:          surf.Host,
					Port:          surf.Port,
					Protocol:      surf.Scheme,
					Source:        "tech_fingerprint",
					ProductKey:    prod,
					Vendor:        vend,
					Product:       prod,
					Part:          effPart,
					Version:       candVer,
					CPE23:         formatCanonicalCpe23Go(effPart, vend, prod, candVer),
					BannerContext: truncStrGo(ctxWin, 220),
				})
				break
			}
		}
	}
	return captured
}

func parseHostKbDetectedCpesGo(rawKbVal string, defaultHost string, defaultPort int, defaultProto string) []DetectedCpeProductGo {
	if defaultProto == "" {
		defaultProto = "https"
	}
	var out []DetectedCpeProductGo
	for _, tok := range strings.FieldsFunc(rawKbVal, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ',' || r == ';' || r == ' ' || r == '\t'
	}) {
		s := strings.TrimSpace(tok)
		if !strings.HasPrefix(strings.ToLower(s), "cpe:2.3:") {
			continue
		}
		parts := strings.Split(s, ":")
		if len(parts) < 6 {
			continue
		}
		part := sanitizeCpeSlugTokenGo(parts[2])
		if part != "a" && part != "o" && part != "h" {
			part = "a"
		}
		vendor := sanitizeCpeSlugTokenGo(parts[3])
		product := sanitizeCpeSlugTokenGo(parts[4])
		ver := sanitizeCpeVersionTokenGo(parts[5])
		if vendor == "" || product == "" || ver == "" || ver == "*" || ver == "-" {
			continue
		}
		out = append(out, DetectedCpeProductGo{
			Host:          defaultHost,
			Port:          defaultPort,
			Protocol:      defaultProto,
			Source:        "nvt_v3_dag",
			ProductKey:    vendor + ":" + product,
			Vendor:        vendor,
			Product:       product,
			Part:          part,
			Version:       ver,
			CPE23:         formatCanonicalCpe23Go(part, vendor, product, ver),
			BannerContext: "NVT v3 HostKB cpe/detected=" + formatCanonicalCpe23Go(part, vendor, product, ver),
		})
	}
	return out
}

func ResolveSocketResultsCpeBTreeGo(
	intelDbPath string,
	host string,
	sockResults []SocketProbeResult,
	hostKB map[string]string,
) StandaloneCpeResolutionReportGo {
	return resolveCpeAdvisoriesBTreeInternalGo(intelDbPath, host, sockResults, nil, hostKB, "", nil, 0, false)
}

func ResolveCpeAdvisoriesBTreeGo(
	intelDbPath string,
	host string,
	sockResults []SocketProbeResult,
	explicitWebURLs []string,
	hostKB map[string]string,
	proxyURL string,
	timeoutMs int,
) StandaloneCpeResolutionReportGo {
	return resolveCpeAdvisoriesBTreeInternalGo(
		intelDbPath, host, sockResults, explicitWebURLs, hostKB, proxyURL, nil, timeoutMs, true,
	)
}

func resolveCpeAdvisoriesBTreeInternalGo(
	intelDbPath string,
	host string,
	sockResults []SocketProbeResult,
	explicitWebURLs []string,
	hostKB map[string]string,
	proxyURL string,
	outOfScope []string,
	timeoutMs int,
	harvestLiveHttp bool,
) StandaloneCpeResolutionReportGo {
	rep := StandaloneCpeResolutionReportGo{}
	dbPath := resolveDefaultIntelDbPathGo(intelDbPath)
	rd, err := openSqliteBTreeReaderGo(dbPath)
	if err != nil {
		return rep
	}
	defer rd.Close()

	surfCache := loadCachedSurfaceIntelGo(rd, dbPath)
	techSet := make(map[string]bool)
	var allDetected []DetectedCpeProductGo
	type cpeDedupKey struct {
		host    string
		port    int
		vendor  string
		product string
		version string
	}
	seenCpe := make(map[cpeDedupKey]int)
	mergeDetected := func(items []DetectedCpeProductGo) {
		for _, it := range items {
			techSet[it.Vendor] = true
			techSet[it.Product] = true
			techSet[it.ProductKey] = true
			k := cpeDedupKey{
				host:    it.Host,
				port:    it.Port,
				vendor:  it.Vendor,
				product: it.Product,
				version: it.Version,
			}
			if idx, ok := seenCpe[k]; ok {
				if it.BannerContext != "" && !strings.Contains(allDetected[idx].BannerContext, it.BannerContext) {
					allDetected[idx].BannerContext = truncStrGo(allDetected[idx].BannerContext+" "+it.BannerContext, 220)
				}
				continue
			}
			seenCpe[k] = len(allDetected)
			allDetected = append(allDetected, it)
		}
	}

	httpURLSet := make(map[string]bool)
	var orderedHttpURLs []string
	addHttpURL := func(rawU string) {
		u := strings.TrimRight(strings.TrimSpace(rawU), "/")
		if u != "" && !httpURLSet[u] {
			httpURLSet[u] = true
			orderedHttpURLs = append(orderedHttpURLs, u)
		}
	}
	for _, wu := range explicitWebURLs {
		addHttpURL(wu)
	}
	if rawKbCpes := lookupHostKbInsensitiveGo(hostKB, "cpe/detected"); strings.TrimSpace(rawKbCpes) != "" {
		defPort := 443
		defProto := "https"
		if rawOrig := lookupHostKbInsensitiveGo(hostKB, "cpe/origin"); strings.TrimSpace(rawOrig) != "" {
			if uOrig, errU := url.Parse(strings.TrimSpace(rawOrig)); errU == nil && uOrig != nil {
				if strings.EqualFold(uOrig.Scheme, "http") {
					defProto = "http"
					defPort = 80
				}
				if uOrig.Port() != "" {
					if pn, errP := strconv.Atoi(uOrig.Port()); errP == nil && pn > 0 && pn <= 65535 {
						defPort = pn
					}
				}
			}
		}
		mergeDetected(parseHostKbDetectedCpesGo(rawKbCpes, strings.Trim(strings.TrimSpace(host), "[]"), defPort, defProto))
	}

	for _, sr := range sockResults {
		effHost := strings.Trim(strings.TrimSpace(sr.Host), "[]")
		if effHost == "" {
			effHost = strings.Trim(strings.TrimSpace(host), "[]")
		}
		proto := asciiLowerStringGo(strings.TrimSpace(sr.ClassifiedService))
		if proto == "" {
			proto = asciiLowerStringGo(strings.TrimSpace(sr.Service))
		}
		isHttpSvc := proto == "http" || proto == "https" || sr.HttpStatus > 0 || sr.HttpServer != "" || sr.HttpTitle != ""
		var obsParts []string
		if isHttpSvc {
			// Never ingest sr.Banner on HTTP services because httpDemuxProbeGo embeds plain-text <title> without HTML tags.
			if sr.HttpServer != "" {
				obsParts = append(obsParts, "Server: "+sr.HttpServer)
			} else if sr.Version != "" && sr.Version != sr.HttpTitle && !strings.HasPrefix(sr.Banner, "HTTP/") {
				obsParts = append(obsParts, sr.Version)
			} else if sr.Banner != "" && sr.HttpTitle == "" && !strings.HasPrefix(sr.Banner, "HTTP/") {
				obsParts = append(obsParts, sr.Banner)
			}
		} else {
			if sr.Version != "" {
				obsParts = append(obsParts, sr.Version)
			}
			if sr.Banner != "" && sr.Banner != sr.Version {
				obsParts = append(obsParts, sr.Banner)
			}
		}
		if len(obsParts) > 0 {
			mergeDetected(extractObservedCpesFromTextGo(
				rd, strings.Join(obsParts, "\n"), "socket_demux", effHost, sr.Port, proto,
			))
		}
		if harvestLiveHttp && sr.Port > 0 && isHttpSvc {
			sch := "http"
			if sr.UseTLS || proto == "https" || sr.Port == 443 || sr.Port == 8443 || sr.Port == 9443 {
				sch = "https"
			}
			addHttpURL(fmt.Sprintf("%s://%s", sch, joinDispHostPortGo(effHost, sr.Port)))
		}
	}

	if harvestLiveHttp {
		for _, wu := range orderedHttpURLs {
			surf := harvestHttpSurfaceForCpeGo(wu, proxyURL, outOfScope, timeoutMs)
			if surf == nil {
				continue
			}
			mergeDetected(matchSurfaceTechFingerprintsGo(surfCache, surf, techSet))
			combinedHttp := strings.TrimSpace(surf.HeaderBlock + "\n" + surf.SafeHtmlSig)
			if combinedHttp != "" {
				mergeDetected(extractObservedCpesFromTextGo(
					rd, combinedHttp, "http_surface", surf.Host, surf.Port, surf.Scheme,
				))
			}
		}
	}

	rep.DetectedCPEs = allDetected
	if len(techSet) > 0 {
		rep.DetectedTech = make([]string, 0, len(techSet))
		for t := range techSet {
			if t != "" {
				rep.DetectedTech = append(rep.DetectedTech, t)
			}
		}
		sort.Strings(rep.DetectedTech)
	}

	for _, det := range allDetected {
		if shouldSuppressBannerByVerifiedLscGo(hostKB, det.ProductKey, det.Product) {
			rep.SuppressedByLSC++
			continue
		}
		allHits := queryAdvisoriesForDetectedCpeGo(rd, det, 64)
		if len(allHits) == 0 {
			continue
		}
		capped := allHits
		if len(capped) > 8 {
			capped = capped[:8]
		}
		rep.Vulnerabilities = append(rep.Vulnerabilities, buildVulnerabilityFromCpeHitsGo(det, capped, len(allHits)))
	}
	sort.Slice(rep.Vulnerabilities, func(i, j int) bool {
		if rep.Vulnerabilities[i].HasKEV != rep.Vulnerabilities[j].HasKEV {
			return rep.Vulnerabilities[i].HasKEV
		}
		if rep.Vulnerabilities[i].CVSS != rep.Vulnerabilities[j].CVSS {
			return rep.Vulnerabilities[i].CVSS > rep.Vulnerabilities[j].CVSS
		}
		return rep.Vulnerabilities[i].PrimaryCVE > rep.Vulnerabilities[j].PrimaryCVE
	})
	return rep
}

func (e *webPostureBatchEngine) evaluateRootHttpCpeBtreeGo(
	tgt WebPostureTargetGo,
	baseURL string,
	stRoot int,
	hdrRoot http.Header,
	bRoot []byte,
	hd *WebPostureHostDataGo,
) {
	if e == nil || hd == nil || (stRoot <= 0 && tgt.Server == "" && tgt.TechStack == "") {
		return
	}
	u, err := url.Parse(strings.TrimSpace(baseURL))
	host := ""
	port := 80
	sch := "http"
	if err == nil && u != nil {
		host = strings.Trim(strings.TrimSpace(u.Hostname()), "[]")
		if strings.EqualFold(u.Scheme, "https") {
			sch = "https"
			port = 443
		}
		if u.Port() != "" {
			if p, pErr := strconv.Atoi(u.Port()); pErr == nil && p > 0 {
				port = p
			}
		}
	}

	var hdrLines []string
	var cookieNames []string
	seenHdr := make(map[string]bool, 12)
	seenCookie := make(map[string]bool, 12)
	collectAllowedHeadersAndCookiesCpeGo(hdrRoot, &hdrLines, seenHdr, &cookieNames, seenCookie)

	effStatus := stRoot
	effBody := bRoot
	if isHttpRedirectStatusCpeGo(stRoot) && hdrRoot != nil {
		currU := strings.TrimSpace(baseURL)
		seenHop := map[string]bool{currU: true}
		currHdr := hdrRoot
		for hop := 0; hop < 2; hop++ {
			nextU, okSame := resolveSameOriginRedirectUrlCpeGo(currU, currHdr.Get("Location"))
			if !okSame || seenHop[nextU] {
				break
			}
			seenHop[nextU] = true
			stNext, hdrNext, bNext := e.fetchGo(true, "GET", nextU, nil, nil, 262144)
			if stNext <= 0 {
				break
			}
			effStatus = stNext
			effBody = bNext
			collectAllowedHeadersAndCookiesCpeGo(hdrNext, &hdrLines, seenHdr, &cookieNames, seenCookie)
			if !isHttpRedirectStatusCpeGo(stNext) || hdrNext == nil {
				break
			}
			currU = nextU
			currHdr = hdrNext
		}
	}

	if strings.TrimSpace(tgt.Server) != "" {
		srvLine := "Server: " + strings.TrimSpace(tgt.Server)
		if !seenHdr[srvLine] {
			hdrLines = append(hdrLines, srvLine)
		}
	}
	if strings.TrimSpace(tgt.TechStack) != "" {
		tsLine := "TechStack: " + strings.TrimSpace(tgt.TechStack)
		if !seenHdr[tsLine] {
			hdrLines = append(hdrLines, tsLine)
		}
	}
	rawHtml := string(effBody)
	surf := &harvestedHttpSurfaceGo{
		URL:         baseURL,
		Host:        host,
		Port:        port,
		Scheme:      sch,
		StatusCode:  effStatus,
		HeaderBlock: strings.Join(hdrLines, "\n"),
		SafeHtmlSig: extractStructuredHtmlVersionTokensGo(rawHtml),
		RawHtmlCap:  rawHtml,
		CookieNames: strings.Join(cookieNames, "; "),
	}
	techSet := make(map[string]bool)
	fpDetected := matchSurfaceTechFingerprintsGo(e.intelCache, surf, techSet)
	for t := range techSet {
		if len(t) >= 3 && !genericCpeSkipTokensGo[t] {
			e.addTechAdditionOnceGo(hd, t)
		}
	}
	var detected []DetectedCpeProductGo
	type vpVerKey struct {
		vendor  string
		product string
		version string
	}
	seenDet := make(map[vpVerKey]bool)
	for _, det := range fpDetected {
		k := vpVerKey{det.Vendor, det.Product, det.Version}
		if !seenDet[k] {
			seenDet[k] = true
			detected = append(detected, det)
		}
	}
	combined := strings.TrimSpace(surf.HeaderBlock + "\n" + surf.SafeHtmlSig)
	if combined != "" {
		for _, det := range extractObservedCpesFromTextGo(e.intelRd, combined, "web_posture", host, port, sch) {
			k := vpVerKey{det.Vendor, det.Product, det.Version}
			if !seenDet[k] {
				seenDet[k] = true
				detected = append(detected, det)
			}
		}
	}
	if len(detected) == 0 {
		return
	}
	seenCpeStr := make(map[string]bool, len(detected))
	var hostKB map[string]string
	if e.req != nil {
		hostKB = e.req.HostKB
	}
	for _, det := range detected {
		if det.CPE23 != "" && !seenCpeStr[det.CPE23] {
			seenCpeStr[det.CPE23] = true
			hd.DetectedCPEs = append(hd.DetectedCPEs, det.CPE23)
		}
		e.addTechAdditionOnceGo(hd, det.Product)
		if e.intelRd == nil || shouldSuppressBannerByVerifiedLscGo(hostKB, det.ProductKey, det.Product) {
			continue
		}
		allHits := queryAdvisoriesForDetectedCpeGo(e.intelRd, det, 64)
		if len(allHits) == 0 {
			continue
		}
		capped := allHits
		if len(capped) > 8 {
			capped = capped[:8]
		}
		vuln := buildVulnerabilityFromCpeHitsGo(det, capped, len(allHits))
		vuln.Asset = baseURL
		hd.CpeAdvisories = append(hd.CpeAdvisories, vuln)
		if e.emitCpeFindings {
			vec := "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L"
			if vuln.CVSS >= 9.0 {
				vec = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
			}
			e.addFindingGo(WebPostureFindingGo{
				Agent:    vuln.Agent,
				Title:    vuln.Title,
				Category: "Outdated Component Advisory (CPE B-Tree)",
				Severity: vuln.Severity,
				CVSS:     vuln.CVSS,
				Vector:   vec,
				CWE:      vuln.CWE,
				OWASP:    vuln.OWASP,
				Asset:    baseURL,
				Evidence: vuln.Evidence,
				Description: fmt.Sprintf(
					"Detected %s:%s %s matching %d NVD/KEV advisories.",
					vuln.Vendor, vuln.Product, vuln.DetectedVersion, vuln.TotalMatchedCVEs,
				),
				Remediation: vuln.Remediation,
				QoD:         vuln.QoD,
			})
		}
	}
}

func containsWordBoundedTokenSwGo(hayLow string, needleLow string) bool {
	if needleLow == "" || len(hayLow) < len(needleLow) {
		return false
	}
	chkLeft := isAsciiAlnumCpeGo(needleLow[0])
	chkRight := isAsciiAlnumCpeGo(needleLow[len(needleLow)-1])
	start := 0
	for start < len(hayLow) {
		rel := strings.Index(hayLow[start:], needleLow)
		if rel < 0 {
			break
		}
		pos := start + rel
		end := pos + len(needleLow)
		leftOK := !chkLeft || pos == 0 || !isAsciiAlnumCpeGo(hayLow[pos-1])
		rightOK := !chkRight || end == len(hayLow) || !isAsciiAlnumCpeGo(hayLow[end])
		if leftOK && rightOK {
			return true
		}
		start = pos + 1
	}
	return false
}

func resolveInstalledSoftwareAliasGo(
	item InstalledSoftwareItemGo,
	aliases []compiledSoftwareAliasGo,
) *compiledSoftwareAliasGo {
	dLow := asciiLowerStringGo(strings.TrimSpace(item.DisplayName))
	pLow := asciiLowerStringGo(strings.TrimSpace(item.Publisher))
	bLow := asciiLowerStringGo(strings.TrimSpace(item.BundleID))
	if dLow == "" {
		return nil
	}
	combVendor := strings.TrimSpace(pLow + " " + dLow)
	if bLow != "" {
		for i := range aliases {
			al := &aliases[i]
			excluded := false
			for _, ex := range al.ExcludeTokens {
				if containsWordBoundedTokenSwGo(dLow, ex) {
					excluded = true
					break
				}
			}
			if excluded {
				continue
			}
			for _, bp := range al.BundlePrefixes {
				if bp != "" && (bLow == bp || strings.HasPrefix(bLow, bp+".")) {
					return al
				}
			}
		}
	}
	for i := range aliases {
		al := &aliases[i]
		excluded := false
		for _, ex := range al.ExcludeTokens {
			if containsWordBoundedTokenSwGo(dLow, ex) {
				excluded = true
				break
			}
		}
		if excluded {
			continue
		}
		matchedPt := ""
		for _, pt := range al.ProductTokens {
			if containsWordBoundedTokenSwGo(dLow, pt) {
				matchedPt = pt
				break
			}
		}
		if matchedPt == "" {
			continue
		}
		vendOK := false
		if pLow != "" {
			for _, vt := range al.VendorTokens {
				if containsWordBoundedTokenSwGo(pLow, vt) {
					vendOK = true
					break
				}
			}
		} else {
			for _, vt := range al.VendorTokens {
				if vt != matchedPt && containsWordBoundedTokenSwGo(combVendor, vt) {
					vendOK = true
					break
				}
			}
		}
		if vendOK {
			return al
		}
	}
	return nil
}

func EvaluateInstalledSoftwareBTreeGo(
	intelDbPath string,
	host string,
	items []InstalledSoftwareItemGo,
) StandaloneCpeResolutionReportGo {
	rep := StandaloneCpeResolutionReportGo{}
	if len(items) == 0 {
		return rep
	}
	dbPath := resolveDefaultIntelDbPathGo(intelDbPath)
	rd, err := openSqliteBTreeReaderGo(dbPath)
	if err != nil {
		return rep
	}
	defer rd.Close()

	cache := loadCachedSurfaceIntelGo(rd, dbPath)
	if cache == nil || len(cache.swAliases) == 0 {
		return rep
	}
	seenCpe := make(map[string]bool, len(items))
	effHost := strings.TrimSpace(host)
	if effHost == "" {
		effHost = "localhost"
	}
	for _, it := range items {
		ver := strings.TrimSpace(it.DisplayVersion)
		if ver == "" {
			continue
		}
		if _, okV := parseCpeSemverGo(ver); !okV {
			continue
		}
		al := resolveInstalledSoftwareAliasGo(it, cache.swAliases)
		if al == nil {
			continue
		}
		cpe23 := formatCanonicalCpe23Go("a", al.CpeVendor, al.CpeProduct, ver)
		if seenCpe[cpe23] {
			continue
		}
		seenCpe[cpe23] = true
		src := strings.TrimSpace(it.Source)
		if src == "" {
			src = "lsc_software_btree"
		}
		det := DetectedCpeProductGo{
			Host:          effHost,
			Protocol:      "lsc",
			Source:        src,
			ProductKey:    al.CpeProduct,
			Vendor:        al.CpeVendor,
			Product:       al.CpeProduct,
			Part:          "a",
			Version:       ver,
			CPE23:         cpe23,
			BannerContext: truncStrGo(it.DisplayName+" | "+it.Publisher, 160),
		}
		rep.DetectedCPEs = append(rep.DetectedCPEs, det)
		allHits := queryAdvisoriesForDetectedCpeGo(rd, det, 64)
		if len(allHits) == 0 {
			continue
		}
		capped := allHits
		if len(capped) > 8 {
			capped = capped[:8]
		}
		vuln := buildVulnerabilityFromCpeHitsGo(det, capped, len(allHits))
		vuln.QoD = 97
		vuln.Confidence = "Authenticated-LSC (QoD: 97%)"
		vuln.DistroBackportPossible = false
		rep.Vulnerabilities = append(rep.Vulnerabilities, vuln)
	}
	return rep
}

func (e *webPostureBatchEngine) addTechAdditionOnceGo(hd *WebPostureHostDataGo, tok string) {
	t := strings.TrimSpace(tok)
	if t == "" || hd == nil {
		return
	}
	for _, ex := range hd.TechAdditions {
		if strings.EqualFold(ex, t) {
			return
		}
	}
	hd.TechAdditions = append(hd.TechAdditions, t)
}

func runDynamicCpe23NvdBtreeAndBackportCheckGo() (bool, string) {
	// 1. UTF-8 multi-byte ToLower expansion (U+023A 'Ⱥ'), URL-path '/', HTML <title> prose, IIS/10.0, and client browser traps
	utf8ExpandPad := strings.Repeat("Ⱥ", 60)
	_ = extractStructuredHtmlVersionTokensGo(utf8ExpandPad + `<html><title>Apache/2.4.49</title><script>window.grafanaBootData={"settings":{"buildInfo":{"version":"8.2.0"}}}</script></html>`)
	utf8Cpes := extractObservedCpesFromTextGo(
		nil, utf8ExpandPad+" SSH-2.0-OpenSSH_9.3", "utf8_check", "::1", 22, "ssh",
	)
	if len(utf8Cpes) != 1 || utf8Cpes[0].Product != "openssh" || utf8Cpes[0].Version != "9.3" {
		return false, fmt.Sprintf("UTF-8 multi-byte ToLower offset parity failed: %+v", utf8Cpes)
	}

	proseCpes := extractObservedCpesFromTextGo(
		nil,
		"<html><head><title>Apache/2.4.49 & OpenSSH_9.3 Advisory</title></head>"+
			"<body>Server: Microsoft-IIS/10.0 | Apache/2.4 | /wordpress/6.4.1/ | Mozilla/5.0 Chrome/120.0.6099.109</body></html>",
		"trap_check", "127.0.0.1", 8080, "http",
	)
	if len(proseCpes) != 0 {
		return false, fmt.Sprintf("expected 0 CPEs on HTML <title>/URL-path/IIS-10/Chrome traps, got %+v", proseCpes)
	}

	// 2. SemVer edge cases: 1.2.3rc1 < 1.2.3, 1.24.0-rc.2 < 1.24.0-rc.3, ISO-date reject, OpenSSH 9.8 == 9.8p1, Proxmox 7.2-2 < 7.2-3, Junos 21.4R3
	if ok, _, _ := checkCpeSemverBoundsGo("1.2.3rc1", "1.0.0", "1.2.3"); !ok {
		return false, "unhyphenated pre-release 1.2.3rc1 < 1.2.3 failed"
	}
	if ok, _, _ := checkCpeSemverBoundsGo("1.2.3", "1.0.0", "1.2.3rc1"); ok {
		return false, "final release 1.2.3 falsely matched < 1.2.3rc1"
	}
	if ok, _, _ := checkCpeSemverBoundsGo("1.24.0-rc.2", "*", "1.24.0-rc.3"); !ok {
		return false, "dot-separated pre-release 1.24.0-rc.2 < 1.24.0-rc.3 failed"
	}
	if ok, _, _ := checkCpeSemverBoundsGo("3.3.0", "*", "2021-09-14.0.0"); ok {
		return false, "ISO date max_ver 2021-09-14.0.0 falsely matched SemVer 3.3.0"
	}
	if ok, _, _, _, _ := evaluateCpeSemverRangeForProductGo("openssh", "9.8", "8.5p1", "9.8p1"); ok {
		return false, "patched OpenBSD OpenSSH 9.8 falsely matched < 9.8p1"
	}
	if ok, _, _, _, _ := evaluateCpeSemverRangeForProductGo("openssh", "7.9p1", "*", "<=7.9"); !ok {
		return false, "unpatched OpenSSH 7.9p1 missed <=7.9 range"
	}
	if ok, _, _ := checkCpeSemverBoundsGo("7.2-2", "7.0", "7.2-3"); !ok {
		return false, "Proxmox post-release 7.2-2 < 7.2-3 failed"
	}
	if !isValidDetectedPatchVersionGo("junos", "21.4R3") {
		return false, "Junos 21.4R3 patch validation failed"
	}

	mariaCpes := extractObservedCpesFromTextGo(
		nil, "5.5.5-10.6.12-MariaDB-0ubuntu0.22.04.1", "socket_demux", "127.0.0.1", 3306, "mysql",
	)
	if len(mariaCpes) != 1 || mariaCpes[0].Product != "mariadb" || mariaCpes[0].Version != "10.6.12" {
		return false, fmt.Sprintf("MariaDB 5.5.5-prefix isolation failed: %+v", mariaCpes)
	}

	dbPath := resolveDefaultIntelDbPathGo("")
	if fi, err := os.Stat(dbPath); err != nil || !fi.Mode().IsRegular() {
		return true, "SemVer + UTF8 + MariaDB/IIS10/<title>/URL-path traps verified (offline DB optional)"
	}

	// 3. Full 527k B-Tree index verification including >1,700-row GitLab 17.3.5, FortiOS 6.4.15 train guard, stripped httpDemux title trap, and IPv6 Asset URI
	socks := []SocketProbeResult{
		{Host: "::1", Port: 2222, Service: "ssh", Version: "SSH-2.0-OpenSSH_9.3", Banner: "SSH-2.0-OpenSSH_9.3"},
		{Host: "127.0.0.1", Port: 2223, Service: "ssh", Version: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10", Banner: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"},
		{Host: "127.0.0.1", Port: 2224, Service: "ssh", Version: "SSH-2.0-OpenSSH_9.8", Banner: "SSH-2.0-OpenSSH_9.8"},
		{Host: "127.0.0.1", Port: 33060, Service: "mysql", Version: "MySQL 8.0.25", Banner: "MySQL 8.0.25"},
		{Host: "127.0.0.1", Port: 54320, Service: "postgresql", Version: "PostgreSQL 15.3", Banner: "PostgreSQL 15.3"},
		{Host: "127.0.0.1", Port: 8081, Service: "http", HttpServer: "Apache/2.4.52 (Ubuntu)", HttpTitle: "Welcome", Banner: "HTTP/200 | Apache/2.4.52 (Ubuntu) | Welcome"},
		{Host: "127.0.0.1", Port: 8082, Service: "http", HttpStatus: 200, HttpServer: "nginx", HttpTitle: "Apache/2.4.49 & OpenSSH_9.3 Advisory", Banner: "HTTP/200 | nginx | Apache/2.4.49 & OpenSSH_9.3 Advisory"},
		{Host: "127.0.0.1", Port: 8083, Service: "http", HttpServer: "GitLab/17.3.4", Banner: "Server: GitLab/17.3.4"},
		{Host: "127.0.0.1", Port: 8084, Service: "http", HttpServer: "GitLab/17.3.5", Banner: "Server: GitLab/17.3.5"},
		{Host: "127.0.0.1", Port: 8443, Service: "https", UseTLS: true, HttpServer: "FortiOS/6.4.15", Banner: "Server: FortiOS/6.4.15"},
		{Host: "127.0.0.1", Port: 1430, Service: "imap", Version: "Dovecot 2.3.4.1 (Debian)", Banner: "Dovecot 2.3.4.1 (Debian)"},
	}

	repOpen := ResolveSocketResultsCpeBTreeGo(dbPath, "127.0.0.1", socks, nil)
	foundSsh6387 := false
	foundMysql := false
	foundPg := false
	foundGitlab17 := false
	apacheBackportQoD60 := false
	for _, v := range repOpen.Vulnerabilities {
		if v.Port == 8082 {
			return false, fmt.Sprintf("httpDemux stripped HttpTitle prose leaked false-positive CVE: %+v", v)
		}
		if v.Port == 2224 {
			for _, c := range v.TopCVEs {
				if c == "CVE-2024-6387" {
					return false, "patched OpenSSH 9.8 leaked CVE-2024-6387"
				}
			}
		}
		if v.Port == 8443 {
			for _, c := range v.TopCVEs {
				if c == "CVE-2024-21762" {
					return false, "patched FortiOS 6.4.15 leaked cross-train CVE-2024-21762"
				}
			}
		}
		if v.Port == 1430 && (v.QoD != 60 || !v.DistroBackportPossible) {
			return false, fmt.Sprintf("Debian Dovecot 2.3.4.1 bypassed Law 10 QoD 60: got QoD=%d", v.QoD)
		}
		if v.Port == 2223 {
			for _, c := range v.TopCVEs {
				if c == "CVE-2024-6387" {
					return false, "Canonical Ubuntu 3ubuntu0.10 backport leaked CVE-2024-6387 FP"
				}
			}
			if v.QoD != 60 || !v.DistroBackportPossible {
				return false, fmt.Sprintf("Ubuntu SSH banner must be QoD 60, got %d", v.QoD)
			}
		}
		if v.Port == 2222 && v.Product == "openssh" && v.QoD == 88 {
			if v.Asset != "tcp://[::1]:2222" {
				return false, fmt.Sprintf("invalid IPv6 Asset URI: %s", v.Asset)
			}
			for _, c := range v.TopCVEs {
				if c == "CVE-2024-6387" {
					foundSsh6387 = true
				}
			}
		}
		if v.Port == 33060 && v.Vendor == "oracle" && v.Product == "mysql" {
			foundMysql = true
			for _, c := range v.TopCVEs {
				if strings.HasPrefix(c, "GHSA-") {
					return false, "npm:mysql GHSA advisory leaked into oracle:mysql"
				}
			}
		}
		if v.Port == 54320 && v.Vendor == "postgresql" && v.Product == "postgresql" {
			foundPg = true
		}
		if v.Port == 8081 && v.Product == "http_server" && v.QoD == 60 && v.DistroBackportPossible {
			apacheBackportQoD60 = true
		}
		if v.Port == 8083 && v.Product == "gitlab" && v.QoD == 88 {
			for _, advHit := range v.Advisories {
				if advHit.CVE == "CVE-2024-9164" {
					foundGitlab17 = true
				}
			}
		}
		if v.Port == 8084 && v.Product == "gitlab" {
			for _, advHit := range v.Advisories {
				if advHit.CVE == "CVE-2024-9164" {
					return false, "patched GitLab 17.3.5 leaked cross-train CVE-2024-9164"
				}
			}
		}
	}
	if !foundSsh6387 || !foundMysql || !foundPg || !foundGitlab17 || !apacheBackportQoD60 {
		return false, fmt.Sprintf(
			"B-Tree resolution mismatch ssh=%v mysql=%v pg=%v gitlab17=%v apacheQoD60=%v",
			foundSsh6387, foundMysql, foundPg, foundGitlab17, apacheBackportQoD60,
		)
	}

	// 4. Case-insensitive HostKB ("LSC/Verified": "true") suppresses OS daemons while preserving GitLab & FortiOS
	repLsc := ResolveSocketResultsCpeBTreeGo(
		dbPath, "127.0.0.1", socks, map[string]string{"LSC/Verified": "true"},
	)
	if repLsc.SuppressedByLSC < 5 {
		return false, fmt.Sprintf("case-insensitive LSC/Verified suppression mismatch: %d", repLsc.SuppressedByLSC)
	}
	for _, v := range repLsc.Vulnerabilities {
		if osPackagedDaemonProductsGo[v.Product] {
			return false, fmt.Sprintf("OS-packaged daemon %s was not suppressed by LSC/Verified=true", v.Product)
		}
	}

	// 5. M-01 Hotfix Regression Proofs: Confluence 8.5.4 same-train CVE-2023-22527 vs 8.5.5, PAN-OS & RabbitMQ alias/Bitnami union,
	//    same-origin 302 /login redirect vs cross-host redirect block, Nacos capture group, and M-02 Software LSC B-Tree
	m01Socks := []SocketProbeResult{
		{Host: "127.0.0.1", Port: 8091, Service: "http", HttpServer: "Confluence/8.5.4", Banner: "Server: Confluence/8.5.4"},
		{Host: "127.0.0.1", Port: 8092, Service: "http", HttpServer: "Confluence/8.5.5", Banner: "Server: Confluence/8.5.5"},
		{Host: "127.0.0.1", Port: 56720, Service: "amqp", Version: "RabbitMQ 3.8.15", Banner: "RabbitMQ 3.8.15"},
		{Host: "127.0.0.1", Port: 8093, Service: "http", HttpServer: "php memcached 1.6.0", Banner: "Server: php memcached 1.6.0"},
		{Host: "127.0.0.1", Port: 8094, Service: "http", HttpServer: "makandra consul 1.15.0", Banner: "Server: makandra consul 1.15.0"},
	}
	repM01 := ResolveSocketResultsCpeBTreeGo(dbPath, "127.0.0.1", m01Socks, nil)
	foundConf22527 := false
	rabbitTotal := 0
	for _, v := range repM01.Vulnerabilities {
		if v.Port == 8093 {
			if v.Vendor != "php" {
				return false, fmt.Sprintf("php memcached 1.6.0 leaked non-php vendor %s: %+v", v.Vendor, v)
			}
			for _, c := range v.TopCVEs {
				if c == "CVE-2023-46852" {
					return false, "php:memcached leaked memcached:memcached daemon CVE-2023-46852"
				}
			}
		}
		if v.Port == 8094 && v.Vendor == "hashicorp" {
			return false, fmt.Sprintf("makandra consul 1.15.0 leaked hashicorp:consul CVE: %+v", v)
		}
		if v.Port == 8091 {
			for _, c := range v.TopCVEs {
				if c == "CVE-2023-22527" {
					foundConf22527 = true
				}
			}
		}
		if v.Port == 8092 {
			for _, c := range v.TopCVEs {
				if c == "CVE-2023-22527" {
					return false, "patched Confluence 8.5.5 falsely matched CVE-2023-22527"
				}
			}
		}
		if v.Port == 56720 && v.Product == "rabbitmq" {
			rabbitTotal = v.TotalMatchedCVEs
		}
	}
	if !foundConf22527 || rabbitTotal < 10 {
		return false, fmt.Sprintf("M-01 Confluence 22527=%v or RabbitMQ Bitnami union=%d failed", foundConf22527, rabbitTotal)
	}

	lnHttp, lErr := net.Listen("tcp", "127.0.0.1:0")
	if lErr == nil {
		srvMux := http.NewServeMux()
		srvMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-PAN-OS", "PAN-OS/10.2.7-h3")
			http.Redirect(w, r, "/login", http.StatusFound)
		})
		srvMux.HandleFunc("/login", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><body><script>window.grafanaBootData={"settings":{"buildInfo":{"version":"8.2.0"}}};</script>{"app":"Nacos","version":"2.1.0"}</body></html>`))
		})
		srvMux.HandleFunc("/xhost", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://cross-origin.example.invalid/login", http.StatusFound)
		})
		httpSrv := &http.Server{Handler: srvMux}
		go func() { _ = httpSrv.Serve(lnHttp) }()
		pHttp := lnHttp.Addr().(*net.TCPAddr).Port
		repLive := ResolveCpeAdvisoriesBTreeGo(
			dbPath, "127.0.0.1", nil, []string{fmt.Sprintf("http://127.0.0.1:%d", pHttp)}, nil, "", 1500,
		)
		repCross := ResolveCpeAdvisoriesBTreeGo(
			dbPath, "127.0.0.1", nil, []string{fmt.Sprintf("http://127.0.0.1:%d/xhost", pHttp)}, nil, "", 1500,
		)
		_ = httpSrv.Close()
		if len(repCross.DetectedCPEs) != 0 {
			return false, fmt.Sprintf("cross-origin 302 redirect leaked CPEs: %+v", repCross.DetectedCPEs)
		}
		gotGraf, gotNac, gotPan := false, false, false
		for _, v := range repLive.Vulnerabilities {
			if v.Product == "grafana" {
				gotGraf = true
			}
			if v.Product == "nacos" {
				gotNac = true
			}
			if v.Product == "pan-os" && v.TotalMatchedCVEs >= 5 {
				gotPan = true
			}
		}
		if !gotGraf || !gotNac || !gotPan {
			return false, fmt.Sprintf("live 302/Nacos/PAN-OS resolution mismatch graf=%v nacos=%v panos=%v", gotGraf, gotNac, gotPan)
		}
	}

	swRep := EvaluateInstalledSoftwareBTreeGo(dbPath, "wks-01", []InstalledSoftwareItemGo{
		{DisplayName: "Foxit PDF Reader", DisplayVersion: "12.0.1", Publisher: "Foxit Software Inc."},
		{DisplayName: "7-Zip 23.01 (x64)", DisplayVersion: "23.01", Publisher: "Igor Pavlov"},
		{DisplayName: "Acme Chrome Theme Pack", DisplayVersion: "1.0.0", Publisher: "Acme Corp"},
		{DisplayName: "Microsoft SQL Server Management Studio", DisplayVersion: "15.0.18424.0", Publisher: "Microsoft Corporation"},
		{DisplayName: "Microsoft OLE DB Driver for SQL Server", DisplayVersion: "15.0.2000.5", Publisher: "Microsoft Corporation"},
		{DisplayName: "Docker CLI", DisplayVersion: "4.10.0", Publisher: "Docker Inc."},
		{DisplayName: "GitHub Desktop", DisplayVersion: "2.20.0", Publisher: "GitHub, Inc."},
		{DisplayName: "Python 3.11 (Microsoft Store)", DisplayVersion: "3.11.9", Publisher: "Microsoft Corporation"},
	})
	if len(swRep.Vulnerabilities) != 2 {
		return false, fmt.Sprintf("M-02 Pure-Go Software LSC expected 2 TPs & 0 decoy FPs, got %d (%+v)", len(swRep.Vulnerabilities), swRep.Vulnerabilities)
	}

	return true, fmt.Sprintf(
		"idx_cve_cpe23 4096-rowid B-Tree (Confluence 22527 + 302/login + Nacos + PAN-OS/Bitnami + SwLSC=%d + LSC=%d) verified",
		len(swRep.Vulnerabilities), repLsc.SuppressedByLSC,
	)
}
