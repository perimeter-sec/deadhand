// DEADHAND Native Go 64-Port Verifier (Part 3: HTTP/HTTPS Cluster, DB & Registry Endpoints)
// SPDX-License-Identifier: MIT
package main

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

var reChVer = regexp.MustCompile(`^\d+\.\d+\.\d+`)

func httpSchemeGo(useTLS bool) string {
	if useTLS {
		return "https"
	}
	return "http"
}

func verifyElasticsearchSocketGo(host string, disp string, port int, cp int, tms int, tlsKnown bool, useTLS bool) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	schemes := []string{"http", "https"}
	if tlsKnown {
		schemes = []string{httpSchemeGo(useTLS)}
	}
	for _, sch := range schemes {
		code, hdr, body, err := httpSocketProbeSniGo(sch, host, disp, cp, "GET", "/", tms)
		if err == nil && code == 200 && isJsonContentTypeGo(hdr, body) && strings.Contains(body, `"cluster_name"`) && strings.Contains(body, `"version"`) {
			var obj map[string]any
			_ = json.Unmarshal([]byte(body), &obj)
			ver := "Elasticsearch"
			if vm, ok := obj["version"].(map[string]any); ok {
				if num, ok2 := vm["number"].(string); ok2 && num != "" {
					ver = "Elasticsearch " + num
				}
			}
			res := makeFindingGo(disp, port, "elasticsearch", ver, truncStrGo(body, 180),
				fmt.Sprintf("[CONFIRMED] Unauthenticated Backend Data Store Access (Elasticsearch on %s)", ap),
				"Database / Cache Exposure", "Critical", 9.4, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
				"CWE-306", "A05:2021 - Security Misconfiguration", fmt.Sprintf("%s://%s/", sch, ap),
				"Elasticsearch "+strings.ToUpper(sch)+" 200 ("+ver+")",
				"Elasticsearch REST API autentifikatsiyasiz tashqi tarmoq uchun ochiq qoldirilgan.",
				"`xpack.security.enabled: true` va `network.host: 127.0.0.1` sozlamalarini yoqing.", 99)
			res.UseTLS = sch == "https"
			return res
		}
	}
	return nil
}

func verifyPrometheusSocketGo(host string, disp string, port int, cp int, tms int, useTLS bool) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	sch := httpSchemeGo(useTLS)
	code, _, body, err := httpSocketProbeSniGo(sch, host, disp, cp, "GET", "/metrics", tms)
	if err == nil && code == 200 && (strings.Contains(body, "node_uname_info") || strings.Contains(body, "process_cpu_seconds_total") || strings.Contains(body, "go_goroutines")) {
		res := makeFindingGo(disp, port, "prometheus-node-exporter", "Node Exporter", "Prometheus /metrics 200",
			fmt.Sprintf("[CONFIRMED] Exposed Prometheus Node Exporter Metrics (%s)", ap),
			"Information Disclosure / Monitoring Exposure", "Medium", 6.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
			"CWE-200", "A05:2021 - Security Misconfiguration", fmt.Sprintf("%s://%s/metrics", sch, ap), "HTTP 200 /metrics active",
			"Prometheus Node Exporter serverning ichki metrikalarini parolsiz oshkor qilmoqda.",
			"Prometheus monitoring portini tashqi interfeysdan Firewall orqali yoping.", 99)
		res.UseTLS = useTLS
		return res
	}
	return nil
}

func verifyDockerSocketGo(host string, disp string, port int, cp int, tms int, useTLS bool) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	sch := httpSchemeGo(useTLS)
	code, hdr, body, err := httpSocketProbeSniGo(sch, host, disp, cp, "GET", "/version", tms)
	if err == nil && code == 200 && isJsonContentTypeGo(hdr, body) && strings.Contains(body, `"ApiVersion"`) && strings.Contains(body, `"Version"`) {
		res := makeFindingGo(disp, port, "docker", "Docker Engine", truncStrGo(body, 160),
			fmt.Sprintf("[CONFIRMED] Unauthenticated Docker Daemon API Exposure (%s)", ap),
			"Container / Infrastructure Exposure", "Critical", 9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
			"CWE-306", "A05:2021 - Security Misconfiguration", fmt.Sprintf("%s://%s/version", sch, ap),
			"HTTP 200 /version: "+truncStrGo(body, 120),
			"Docker Engine API TLS mijoz sertifikatisiz tashqi tarmoqqa ochiq qoldirilgan.",
			"Docker TCP soketini o'chiring yoki `--tlsverify` mTLS yoqing.", 99)
		res.UseTLS = useTLS
		return res
	}
	return nil
}

func verifyKubeletSocketGo(host string, disp string, port int, cp int, tms int, useTLS bool) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	sch := httpSchemeGo(useTLS)
	code, hdr, body, err := httpSocketProbeSniGo(sch, host, disp, cp, "GET", "/pods", tms)
	if err == nil && code == 200 && isJsonContentTypeGo(hdr, body) &&
		(strings.Contains(body, `"PodList"`) || strings.Contains(body, `"apiVersion"`)) &&
		strings.Contains(body, `"items"`) && strings.Contains(body, `"metadata"`) {
		res := makeFindingGo(disp, port, "kubelet", "Kubernetes Kubelet", "Kubelet /pods 200",
			fmt.Sprintf("[CONFIRMED] Unauthenticated Kubernetes Kubelet API (%s)", ap),
			"Container / Cluster Exposure", "Critical", 9.6, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",
			"CWE-306", "A05:2021 - Security Misconfiguration", fmt.Sprintf("%s://%s/pods", sch, ap), "HTTP 200 on Kubelet /pods",
			"Kubernetes Kubelet API anonim so'rovlarga (`--anonymous-auth=true`) ruxsat bermoqda.",
			"`--anonymous-auth=false` va `--authorization-mode=Webhook` yoqing.", 99)
		res.UseTLS = useTLS
		return res
	}
	return nil
}

func verifyK8sApiSocketGo(host string, disp string, port int, cp int, tms int, useTLS bool) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	sch := httpSchemeGo(useTLS)
	code, hdr, body, err := httpSocketProbeSniGo(sch, host, disp, cp, "GET", "/version", tms)
	if err == nil && code == 200 && isJsonContentTypeGo(hdr, body) && strings.Contains(body, `"gitVersion"`) {
		nCode, nHdr, nBody, nErr := httpSocketProbeSniGo(sch, host, disp, cp, "GET", "/api/v1/namespaces", minIntGo(tms, 1200))
		if nErr == nil && nCode == 200 && isJsonContentTypeGo(nHdr, nBody) && strings.Contains(nBody, `"NamespaceList"`) && strings.Contains(nBody, `"apiVersion"`) {
			res := makeFindingGo(disp, port, "kubernetes-api", "Kubernetes API", truncStrGo(nBody, 140),
				fmt.Sprintf("[CONFIRMED] Anonymous Kubernetes API Server Access (%s)", ap),
				"Container / Cluster Exposure", "Critical", 9.6, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",
				"CWE-306", "A05:2021 - Security Misconfiguration", fmt.Sprintf("%s://%s/api/v1/namespaces", sch, ap),
				"Anonymous GET /api/v1/namespaces -> HTTP 200 NamespaceList",
				"Kubernetes API Server (`--anonymous-auth=true`) autentifikatsiyasiz klaster namespace'larini qaytarmoqda.",
				"`--anonymous-auth=false` va `--authorization-mode=Node,RBAC` sozlamalarini yoqing.", 99)
			res.UseTLS = useTLS
			return res
		}
		return &SocketProbeResult{Host: disp, Port: port, Service: "kubernetes-api", Version: "Kubernetes API", Banner: truncStrGo(body, 140), UseTLS: useTLS}
	}
	return nil
}

func verifyEtcdSocketGo(host string, disp string, port int, cp int, tms int, useTLS bool) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	sch := httpSchemeGo(useTLS)
	code, hdr, body, err := httpSocketProbeSniGo(sch, host, disp, cp, "GET", "/version", tms)
	if err == nil && code == 200 && isJsonContentTypeGo(hdr, body) && strings.Contains(body, `"etcdserver"`) {
		res := makeFindingGo(disp, port, "etcd", "etcd", truncStrGo(body, 140),
			fmt.Sprintf("[CONFIRMED] Unauthenticated etcd Cluster Endpoint (%s)", ap),
			"Container / Cluster Exposure", "Critical", 9.4, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
			"CWE-306", "A05:2021 - Security Misconfiguration", fmt.Sprintf("%s://%s/version", sch, ap), truncStrGo(body, 120),
			"etcd kalit-qiymat klasteri mijoz TLS sertifikatisiz tashqi tarmoqqa ochiq qoldirilgan.",
			"`--client-cert-auth=true` yoqing va etcd portini control-plane tugunlariga cheklang.", 99)
		res.UseTLS = useTLS
		return res
	}
	return nil
}

func verifyConsulSocketGo(host string, disp string, port int, cp int, tms int, useTLS bool) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	sch := httpSchemeGo(useTLS)
	code, hdr, body, err := httpSocketProbeSniGo(sch, host, disp, cp, "GET", "/v1/agent/self", tms)
	if err == nil && code == 200 && isJsonContentTypeGo(hdr, body) && strings.Contains(body, `"Config"`) && strings.Contains(body, `"Datacenter"`) {
		res := makeFindingGo(disp, port, "consul", "HashiCorp Consul", "Consul /v1/agent/self 200",
			fmt.Sprintf("[CONFIRMED] Unauthenticated HashiCorp Consul Agent API (%s)", ap),
			"Infrastructure / Service Mesh Exposure", "Critical", 9.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
			"CWE-306", "A05:2021 - Security Misconfiguration", fmt.Sprintf("%s://%s/v1/agent/self", sch, ap), "HTTP 200 Consul /v1/agent/self",
			"HashiCorp Consul API ACL tokensiz klaster ma'lumotlarini qaytarmoqda.",
			"`acl.enabled = true` va `default_policy = \"deny\"` o'rnating.", 99)
		res.UseTLS = useTLS
		return res
	}
	return nil
}

func probeHttpClusterEndpointsGo(host string, disp string, port int, cp int, tms int) *SocketProbeResult {
	switch port {
	case 9200:
		return verifyElasticsearchSocketGo(host, disp, port, cp, tms, false, false)
	case 9100:
		if r := verifyPrometheusSocketGo(host, disp, port, cp, tms, false); r != nil {
			return r
		}
		return verifyHpPjlPrinterSocketGo(host, disp, port, cp, tms)
	case 2375, 2376:
		return verifyDockerSocketGo(host, disp, port, cp, tms, port == 2376)
	case 6443:
		return verifyK8sApiSocketGo(host, disp, port, cp, tms, true)
	case 10250:
		return verifyKubeletSocketGo(host, disp, port, cp, tms, true)
	case 2379:
		return verifyEtcdSocketGo(host, disp, port, cp, tms, false)
	case 8500:
		return verifyConsulSocketGo(host, disp, port, cp, tms, false)
	}
	return probeHttpTsdbAndMgmtGo(host, disp, port, cp, tms)
}

func verifyRabbitmqMgmtSocketGo(host string, disp string, port int, cp int, tms int, useTLS bool) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	sch := httpSchemeGo(useTLS)
	code, hdr, body, err := httpSocketProbeSniGo(sch, host, disp, cp, "GET", "/api/overview", tms)
	if err == nil && code == 200 && isJsonContentTypeGo(hdr, body) && strings.Contains(body, `"rabbitmq_version"`) {
		res := makeFindingGo(disp, port, "rabbitmq-mgmt", "RabbitMQ", truncStrGo(body, 140),
			fmt.Sprintf("[CONFIRMED] Unauthenticated RabbitMQ Management API (%s)", ap),
			"Message Broker Exposure", "High", 8.2, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
			"CWE-306", "A05:2021 - Security Misconfiguration", fmt.Sprintf("%s://%s/api/overview", sch, ap), truncStrGo(body, 120),
			"RabbitMQ Management API autentifikatsiyasiz xabar brokeri ma'lumotlarini qaytarmoqda.",
			"RabbitMQ Management portini ichki tarmoqqa cheklang va guest kirishini o'chiring.", 99)
		res.UseTLS = useTLS
		return res
	}
	return nil
}

func verifyInfluxdbSocketGo(host string, disp string, port int, cp int, tms int, useTLS bool) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	sch := httpSchemeGo(useTLS)
	code, hdr, body, err := httpSocketProbeSniGo(sch, host, disp, cp, "GET", "/query?q=SHOW+DATABASES", tms)
	if err == nil {
		iv := hdr.Get("X-Influxdb-Version")
		if code == 200 && isJsonContentTypeGo(hdr, body) && strings.Contains(body, `"results"`) && strings.Contains(body, `"databases"`) {
			res := makeFindingGo(disp, port, "influxdb", "InfluxDB "+iv, "InfluxDB "+iv,
				fmt.Sprintf("[CONFIRMED] Unauthenticated InfluxDB Database Access (%s)", ap),
				"Database / Cache Exposure", "Critical", 9.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
				"CWE-306", "A05:2021 - Security Misconfiguration", ap, "GET /query?q=SHOW+DATABASES HTTP 200",
				"InfluxDB bazasida HTTP autentifikatsiya o'chirilgan (`auth-enabled = false`).",
				"`[http] auth-enabled = true` sozlamasini yoqing.", 99)
			res.UseTLS = useTLS
			return res
		}
		if iv != "" {
			return &SocketProbeResult{Host: disp, Port: port, Service: "influxdb", Version: "InfluxDB " + iv, Banner: "InfluxDB " + iv, UseTLS: useTLS}
		}
	}
	return nil
}

func verifyClickhouseSocketGo(host string, disp string, port int, cp int, tms int, useTLS bool) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	sch := httpSchemeGo(useTLS)
	code, hdr, body, err := httpSocketProbeSniGo(sch, host, disp, cp, "GET", "/?query=SELECT%20version()", tms)
	if err == nil && code == 200 && hdr.Get("X-Clickhouse-Summary") != "" && reChVer.MatchString(strings.TrimSpace(body)) {
		cv := truncStrGo(body, 24)
		res := makeFindingGo(disp, port, "clickhouse", "ClickHouse "+cv, "ClickHouse "+cv,
			fmt.Sprintf("[CONFIRMED] Unauthenticated ClickHouse SQL Interface (%s)", ap),
			"Database / Cache Exposure", "Critical", 9.4, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
			"CWE-306", "A05:2021 - Security Misconfiguration", ap, "SELECT version() -> ClickHouse "+cv,
			"ClickHouse HTTP SQL interfeysi parolsiz so'rovlarni bajarmoqda.",
			"`users.xml` da `default` foydalanuvchiga parol va IP cheklovi o'rnating.", 99)
		res.UseTLS = useTLS
		return res
	}
	return nil
}

func probeHttpTsdbAndMgmtGo(host string, disp string, port int, cp int, tms int) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	switch port {
	case 15672:
		return verifyRabbitmqMgmtSocketGo(host, disp, port, cp, tms, false)
	case 8086:
		return verifyInfluxdbSocketGo(host, disp, port, cp, tms, false)
	case 8123:
		return verifyClickhouseSocketGo(host, disp, port, cp, tms, false)
	case 5000:
		code, hdr, body, err := httpSocketProbeSniGo("http", host, disp, cp, "GET", "/v2/_catalog", tms)
		if err == nil && code == 200 && isJsonContentTypeGo(hdr, body) && strings.Contains(body, `"repositories"`) {
			return makeFindingGo(disp, port, "docker-registry", "Docker Distribution v2", "Registry /v2/_catalog 200",
				fmt.Sprintf("[CONFIRMED] Unauthenticated Private Docker Registry v2 Catalog (%s)", ap),
				"Container Infrastructure Exposure", "Critical", 9.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
				"CWE-306", "A05:2021 - Security Misconfiguration", ap, "GET /v2/_catalog HTTP 200",
				"Shaxsiy Docker obrazlar reestri autentifikatsiyasiz `/v2/_catalog` ro'yxatini ochiq bermoqda.",
				"Docker Registry uchun token/htpasswd autentifikatsiya va TLS yoqing.", 99)
		}
	case 5985, 5986:
		sch := "http"
		svcLbl := "WinRM HTTP"
		if port == 5986 {
			sch = "https"
			svcLbl = "WinRM HTTPS"
		}
		code, hdr, body, err := httpSocketProbeSniGo(sch, host, disp, cp, "POST", "/wsman", tms)
		if err == nil {
			wa := strings.Join(hdr.Values("WWW-Authenticate"), ", ")
			waLow := strings.ToLower(wa)
			var ntlmInfo *NtlmChallengeInfoGo
			if strings.Contains(waLow, "negotiate") || strings.Contains(waLow, "ntlm") {
				ntlmInfo = probeNtlmHttpChallengeGo(sch, host, disp, cp, "/wsman", tms)
			}
			ntlmTag := ""
			if ntlmInfo != nil {
				if ntlmInfo.DnsDomain != "" {
					ntlmTag += " | AD=" + ntlmInfo.DnsDomain
				} else if ntlmInfo.NetbiosDomain != "" {
					ntlmTag += " | Domain=" + ntlmInfo.NetbiosDomain
				}
				if ntlmInfo.DnsComputer != "" {
					ntlmTag += " | FQDN=" + ntlmInfo.DnsComputer
				}
				if bStr := ntlmInfo.OSBuildString(); bStr != "" {
					ntlmTag += " | OS=" + bStr
				}
			}
			if port == 5985 && ((code == 401 && strings.Contains(waLow, "basic")) || (code == 200 && strings.Contains(strings.ToLower(body), "wsman"))) {
				return makeFindingGo(disp, 5985, "wsman", svcLbl+ntlmTag, "WinRM /wsman"+ntlmTag,
					fmt.Sprintf("[CONFIRMED] Cleartext WinRM Management Service Exposure (%s)", ap),
					"Remote Management Exposure", "High", 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
					"CWE-319", "A02:2021 - Cryptographic Failures", ap, fmt.Sprintf("HTTP %d /wsman | Auth: %s%s", code, truncStrGo(wa, 60), ntlmTag),
					"WinRM (`:5985`) shifrlanmagan HTTP orqali Basic autentifikatsiya yoki ochiq kirishga ruxsat bermoqda.",
					"WinRM HTTPS (`:5986`) ga o'ting va `AllowUnencrypted=false` o'rnating.", 95)
			}
			if port == 5986 && code == 401 && strings.Contains(waLow, "basic") {
				return makeFindingGo(disp, 5986, "wsmans", svcLbl+ntlmTag, "WinRM HTTPS Basic"+ntlmTag,
					fmt.Sprintf("[CONFIRMED] WinRM HTTPS Advertises Weak Basic Authentication (%s)", ap),
					"Remote Management Posture", "Medium", 5.9, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
					"CWE-522", "A07:2021 - Identification and Authentication Failures", ap, "WWW-Authenticate: "+truncStrGo(wa, 80)+ntlmTag,
					"WinRM HTTPS xizmatida Kerberos/Negotiate o'rniga oddiy parolli Basic autentifikatsiya yoqilgan.",
					"WinRM service Auth Basic=false qilib o'chiring va Kerberos/Certificate autentifikatsiyasini qoldiring.", 92)
			}
			if ntlmInfo != nil && ntlmInfo.IsEolWindowsServer() {
				evEol := "NTLMSSP Type-2 Challenge" + ntlmTag
				return makeFindingGo(disp, port, "wsman", svcLbl+ntlmTag, evEol,
					fmt.Sprintf("[CONFIRMED] End-of-Life Windows Server OS Exposed via WinRM NTLMSSP (%s)", ap),
					"Outdated OS / Infrastructure Posture", "High", 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
					"CWE-1104", "A06:2021 - Vulnerable and Outdated Components", ap, evEol,
					"WinRM NTLMSSP Type-2 javobi qo'llab-quvvatlash muddati tugagan (EoL) Windows Server yadro versiyasini tasdiqladi.",
					"Serverni qo'llab-quvvatlanadigan Windows Server 2019/2022/2025 versiyasiga yangilang va WinRM portini faqat ma'muriy VLAN uchun oching.", 98)
			}
			if code == 401 || code == 405 || (code == 200 && strings.Contains(strings.ToLower(body), "wsman")) {
				return &SocketProbeResult{Host: disp, Port: port, Service: "wsman", Version: svcLbl + ntlmTag, Banner: truncStrGo(wa, 64) + ntlmTag}
			}
		}
	case 50070:
		code, hdr, body, err := httpSocketProbeSniGo("http", host, disp, cp, "GET", "/jmx?qry=Hadoop:service=NameNode,name=NameNodeInfo", tms)
		if err == nil && code == 200 && isJsonContentTypeGo(hdr, body) && (strings.Contains(body, "NameNodeInfo") || strings.Contains(body, "ClusterId")) {
			return makeFindingGo(disp, 50070, "hadoop-namenode", "Apache Hadoop NameNode", "NameNode /jmx 200",
				fmt.Sprintf("[CONFIRMED] Unauthenticated Apache Hadoop NameNode JMX Console (%s)", ap),
				"Big Data Cluster Exposure", "High", 8.6, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
				"CWE-306", "A05:2021 - Security Misconfiguration", ap, "GET /jmx NameNodeInfo HTTP 200",
				"Hadoop HDFS NameNode JMX konsoli Kerberos autentifikatsiyasiz ochiq ishlamoqda.",
				"`hadoop.security.authentication=kerberos` sozlamasini yoqing.", 99)
		}
	}
	return probeAdAndCloudNativeSocketsGo(host, disp, port, cp, tms)
}
