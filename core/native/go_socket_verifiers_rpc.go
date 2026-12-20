// DEADHAND Native Go 64-Port Verifier (Part 4: Brokers, Middleware, RPC & Concurrent Dispatcher)
// SPDX-License-Identifier: MIT
package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"
)

func verifyMqttSocketGo(host string, disp string, port int, cp int, tms int, useTLS bool) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	raw, err := tcpExchangeMultiSniGo(host, disp, cp, [][]byte{[]byte("\x10\x10\x00\x04MQTT\x04\x02\x00\x1e\x00\x04spct")}, tms, false, useTLS)
	if err == nil && len(raw) >= 4 && raw[0] == 0x20 && raw[1] == 0x02 {
		svc := "mqtt"
		if useTLS {
			svc = "mqtts"
		}
		if raw[3] == 0x00 {
			res := makeFindingGo(disp, port, svc, "MQTT v3.1.1", "CONNACK rc=0",
				fmt.Sprintf("[CONFIRMED] Unauthenticated MQTT Message Broker Access (%s)", ap),
				"Message Broker Exposure", "High", 8.6, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L",
				"CWE-306", "A05:2021 - Security Misconfiguration", ap, "MQTT v3.1.1 CONNACK returnCode=0x00",
				"MQTT broker parolsiz anonim ulanishga ruxsat bermoqda.",
				"Mosquitto/EMQX da `allow_anonymous false` va TLS + ACL yoqing.", 99)
			res.UseTLS = useTLS
			return res
		}
		return &SocketProbeResult{Host: disp, Port: port, Service: svc, Version: "MQTT v3.1.1", Banner: fmt.Sprintf("CONNACK rc=%d", raw[3]), UseTLS: useTLS}
	}
	return nil
}

func verifyZookeeperSocketGo(host string, disp string, port int, cp int, tms int, useTLS bool) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	raw, err := tcpExchangeMultiSniGo(host, disp, cp, [][]byte{[]byte("envi")}, tms, false, useTLS)
	if err == nil && (bytes.Contains(raw, []byte("Environment:")) || bytes.Contains(raw, []byte("zookeeper.version="))) {
		zv := "Apache ZooKeeper"
		if m := reZkVer.FindStringSubmatch(string(raw)); len(m) > 1 {
			zv = "Apache ZooKeeper " + m[1]
		}
		res := makeFindingGo(disp, port, "zookeeper", zv, truncStrGo(string(raw), 160),
			fmt.Sprintf("[CONFIRMED] Unauthenticated ZooKeeper Cluster Environment Exposure (%s)", ap),
			"Cluster Coordination Exposure", "High", 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
			"CWE-306", "A05:2021 - Security Misconfiguration", ap, "ZooKeeper 'envi' succeeded: "+zv,
			"ZooKeeper 4lw buyrug'i autentifikatsiyasiz muhit ma'lumotlarini oshkor qilmoqda.",
			"`4lw.commands.whitelist` ni cheklang va SASL ACL o'rnating.", 99)
		res.UseTLS = useTLS
		return res
	}
	return nil
}

func verifyNatsSocketGo(host string, disp string, port int, cp int, tms int, useTLS bool) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	raw, err := tcpExchangeMultiSniGo(host, disp, cp, nil, tms, true, useTLS)
	if err == nil && bytes.HasPrefix(raw, []byte("INFO {")) {
		ln := strings.Split(string(raw)[5:], "\n")[0]
		var obj map[string]any
		if json.Unmarshal([]byte(ln), &obj) == nil {
			nv, _ := obj["version"].(string)
			if ar, ok := obj["auth_required"].(bool); ok && !ar {
				res := makeFindingGo(disp, port, "nats", "nats-server "+nv, truncStrGo(string(raw), 140),
					fmt.Sprintf("[CONFIRMED] Unauthenticated NATS Messaging Bus (%s)", ap),
					"Message Broker Exposure", "High", 8.2, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
					"CWE-306", "A05:2021 - Security Misconfiguration", ap, "NATS INFO auth_required=false",
					"NATS xabar almashish shinasida autentifikatsiya o'chirilgan.",
					"NATS konfiguratsiyasida NKey/JWT yoki token autentifikatsiyani yoqing.", 99)
				res.UseTLS = useTLS
				return res
			}
			return &SocketProbeResult{Host: disp, Port: port, Service: "nats", Version: "nats-server " + nv, Banner: truncStrGo(string(raw), 140), UseTLS: useTLS}
		}
	}
	return nil
}

func verifyRdpSocketGo(host string, disp string, port int, cp int, tms int) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	req := []byte("\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x03\x00\x00\x00")
	raw, err := tcpExchangeMultiSniGo(host, disp, cp, [][]byte{req}, tms, false, false)
	if err == nil && len(raw) >= 11 && raw[0] == 0x03 && raw[5] == 0xD0 {
		nlaOff := len(raw) == 11 || (len(raw) >= 19 && raw[11] == 0x02 && binary.LittleEndian.Uint32(raw[15:19]) == 0)
		if nlaOff {
			return makeFindingGo(disp, port, "ms-wbt-server", "RDP (NLA Disabled)", "X.224 CC NLA=0",
				fmt.Sprintf("[CONFIRMED] RDP Exposed Without Network Level Authentication (%s)", ap),
				"Remote Management Exposure", "High", 8.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
				"CWE-287", "A07:2021 - Identification and Authentication Failures", ap, "X.224 Connection Confirm PROTOCOL_RDP (0x00)",
				"RDP xizmati Network Level Authentication (CredSSP/NLA) talabisiz ochiq.",
				"CredSSP / NLA rejimini majburiy qiling va RDP portini VPN ortiga oling.", 95)
		}
		return &SocketProbeResult{Host: disp, Port: port, Service: "ms-wbt-server", Version: "RDP (NLA/TLS)", Banner: "X.224 CC NLA"}
	}
	return nil
}

func verifyJdwpSocketGo(host string, disp string, port int, cp int, tms int) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	raw, err := tcpExchangeMultiSniGo(host, disp, cp, [][]byte{[]byte("JDWP-Handshake")}, tms, false, false)
	if err == nil && len(raw) == 14 && bytes.Equal(raw, []byte("JDWP-Handshake")) {
		return makeFindingGo(disp, port, "jdwp", "Java Debug Wire Protocol", "JDWP-Handshake",
			fmt.Sprintf("[CONFIRMED] Exposed Java Debug Wire Protocol Debugger (%s)", ap),
			"Remote Code / Debug Exposure", "Critical", 9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			"CWE-489", "A05:2021 - Security Misconfiguration", ap, fmt.Sprintf("TCP %d echoed JDWP-Handshake", port),
			"JVM jarayonida autentifikatsiyasiz masofaviy JDWP debagger porti ochiq qoldirilgan.",
			"`-agentlib:jdwp` bayrog'ini olib tashlang yoki `127.0.0.1` ga bog'lang.", 99)
	}
	return nil
}

func verifyActivemqSocketGo(host string, disp string, port int, cp int, tms int) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	raw, err := tcpExchangeMultiSniGo(host, disp, cp, nil, tms, true, false)
	if err == nil && len(raw) >= 13 && raw[4] == 0x01 &&
		binary.BigEndian.Uint32(raw[0:4]) >= 9 && binary.BigEndian.Uint32(raw[0:4]) <= 65536 &&
		bytes.Contains(raw, []byte("ActiveMQ")) {
		av := "OpenWire"
		if m := reAmqVer.FindSubmatch(raw); len(m) > 1 {
			av = string(m[1])
		}
		return makeFindingGo(disp, port, "activemq", "Apache ActiveMQ "+av, "ActiveMQ "+av,
			fmt.Sprintf("[CONFIRMED] Exposed Apache ActiveMQ OpenWire Broker (%s)", ap),
			"Message Broker Exposure", "Critical", 9.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
			"CWE-306", "A05:2021 - Security Misconfiguration", ap, fmt.Sprintf("TCP %d OpenWire ActiveMQ %s", port, av),
			"Apache ActiveMQ OpenWire transport porti tashqi tarmoqqa ochiq qoldirilgan.",
			"`activemq.xml` da JAAS autentifikatsiyasini yoqing va 5.18.3+ ga yangilang.", 99)
	}
	return nil
}

func probeBrokersAndRpcGo(host string, disp string, port int, cp int, tms int) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	switch port {
	case 1883, 8883:
		return verifyMqttSocketGo(host, disp, port, cp, tms, port == 8883)
	case 2181:
		return verifyZookeeperSocketGo(host, disp, port, cp, tms, false)
	case 4222:
		return verifyNatsSocketGo(host, disp, port, cp, tms, false)
	case 5672:
		return verifyAmqpSocketGo(host, disp, port, cp, tms, false)
	case 9092:
		kb := []byte{0x00, 0x00, 0x00, 0x10, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x1e, 0x3e, 0x00, 0x02, 's', 'p', 0x00, 0x00, 0x00, 0x00}
		binary.BigEndian.PutUint32(kb[0:4], uint32(len(kb)-4))
		conn, err := dialSocketTargetGo(host, disp, cp, tms, false)
		if err == nil {
			defer conn.Close()
			_, _ = conn.Write(kb)
			hdr := make([]byte, 12)
			n, _ := conn.Read(hdr)
			if n >= 12 {
				rLen := int32(binary.BigEndian.Uint32(hdr[0:4]))
				corr := int32(binary.BigEndian.Uint32(hdr[4:8]))
				bcnt := int32(binary.BigEndian.Uint32(hdr[8:12]))
				if corr == 7742 && rLen >= 8 && rLen <= 1048576 && bcnt >= 1 && bcnt <= 256 {
					return makeFindingGo(disp, port, "kafka", "Apache Kafka", fmt.Sprintf("Plaintext Brokers=%d", bcnt),
						fmt.Sprintf("[CONFIRMED] Unauthenticated Apache Kafka Broker Metadata Access (%s)", ap),
						"Streaming / Queue Exposure", "High", 8.6, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
						"CWE-306", "A05:2021 - Security Misconfiguration", ap, fmt.Sprintf("Kafka MetadataRequest returned %d broker(s)", bcnt),
						"Apache Kafka SASL autentifikatsiyasiz klaster metama'lumotlarini ochiq qaytarmoqda.",
						"`SASL_SSL` va `AclAuthorizer` ni yoqing.", 99)
				}
			}
		}
	}
	return probeEnterpriseRpcMiddlewareGo(host, disp, port, cp, tms)
}

func probeEnterpriseRpcMiddlewareGo(host string, disp string, port int, cp int, tms int) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	switch port {
	case 1099:
		raw, err := tcpExchangeMultiGo(host, cp, [][]byte{[]byte("JRMI\x00\x02\x4b")}, tms, false, false)
		if err == nil && isValidJrmpProtocolAckGo(raw) {
			return makeFindingGo(disp, port, "java-rmi", "Java JRMP Registry", "JRMI ProtocolAck 0x4E",
				fmt.Sprintf("[CONFIRMED] Exposed Java RMI Registry Service (%s)", ap),
				"RPC / Deserialization Surface", "High", 8.6, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L",
				"CWE-502", "A08:2021 - Software and Data Integrity Failures", ap, "JRMP ProtocolAck (0x4E)",
				"Java RMI reestri tashqi tarmoqqa ochiq qoldirilgan.",
				"`:1099` portini firewallda yoping va JEP 290 filtrini yoqing.", 99)
		}
	case 3389:
		return verifyRdpSocketGo(host, disp, port, cp, tms)
	case 5005:
		return verifyJdwpSocketGo(host, disp, port, cp, tms)
	case 9000:
		raw, err := tcpExchangeMultiGo(host, cp, [][]byte{[]byte("\x01\x09\x00\x00\x00\x00\x00\x00")}, tms, false, false)
		if err == nil && len(raw) >= 8 && raw[0] == 0x01 && (raw[1] == 10 || raw[1] == 11) && raw[2] == 0x00 && raw[3] == 0x00 && raw[7] == 0x00 {
			return makeFindingGo(disp, port, "fastcgi", "FastCGI / PHP-FPM", fmt.Sprintf("FCGI v1 type=%d", raw[1]),
				fmt.Sprintf("[CONFIRMED] Exposed FastCGI / PHP-FPM Daemon Socket (%s)", ap),
				"Application Runtime Exposure", "Critical", 9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
				"CWE-284", "A05:2021 - Security Misconfiguration", ap, fmt.Sprintf("FCGI_GET_VALUES returned type=%d", raw[1]),
				"PHP-FPM / FastCGI ishchi soketi autentifikatsiyasiz tashqi TCP tarmog'iga bog'langan.",
				"`listen = /run/php/php-fpm.sock` yoki `listen.allowed_clients = 127.0.0.1` o'rnating.", 99)
		}
	case 1080:
		raw, err := tcpExchangeMultiGo(host, cp, [][]byte{[]byte("\x05\x01\x00")}, tms, false, false)
		if err == nil && len(raw) == 2 && raw[0] == 0x05 && raw[1] == 0x00 {
			return makeFindingGo(disp, port, "socks5", "SOCKS5 (No-Auth)", "SOCKS5 0x05 0x00",
				fmt.Sprintf("[CONFIRMED] Unauthenticated SOCKS5 Open Proxy (%s)", ap),
				"Network Relay / Proxy Exposure", "High", 8.6, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
				"CWE-287", "A05:2021 - Security Misconfiguration", ap, "RFC 1928 Method 0x00 accepted",
				"SOCKS5 proksi xizmati autentifikatsiyasiz ochiq holatda ishlamoqda.",
				"`:1080` portini yoping va RFC 1929 autentifikatsiyasini majburiy qiling.", 99)
		}
	}
	return probeOracleNfsSipWeblogicGo(host, disp, port, cp, tms)
}

func probeOracleNfsSipWeblogicGo(host string, disp string, port int, cp int, tms int) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	switch port {
	case 1521:
		cmd := []byte("(DESCRIPTION=(CONNECT_DATA=(COMMAND=ping)))")
		pktLen := 58 + len(cmd)
		pkt := make([]byte, pktLen)
		binary.BigEndian.PutUint16(pkt[0:2], uint16(pktLen))
		pkt[4] = 1
		binary.BigEndian.PutUint16(pkt[8:10], 0x0139)
		binary.BigEndian.PutUint16(pkt[10:12], 0x012C)
		binary.BigEndian.PutUint16(pkt[14:16], 2048)
		binary.BigEndian.PutUint16(pkt[16:18], 32767)
		binary.BigEndian.PutUint16(pkt[18:20], 0x4F98)
		binary.BigEndian.PutUint16(pkt[22:24], 1)
		binary.BigEndian.PutUint16(pkt[24:26], uint16(len(cmd)))
		binary.BigEndian.PutUint16(pkt[26:28], 58)
		copy(pkt[58:], cmd)
		raw, err := tcpExchangeMultiGo(host, cp, [][]byte{pkt}, tms, false, false)
		if err == nil && len(raw) >= 8 && (raw[4] == 2 || raw[4] == 4 || raw[4] == 11) &&
			(bytes.Contains(raw, []byte("ERR=0")) || bytes.Contains(raw, []byte("ALIAS=")) || bytes.Contains(raw, []byte("VSNNUM="))) {
			return makeFindingGo(disp, 1521, "oracle-tns", "Oracle TNS Listener", truncStrGo(string(raw[8:]), 80),
				fmt.Sprintf("[CONFIRMED] Exposed Oracle TNS Listener Diagnostics (%s)", ap),
				"Database Listener Exposure", "Medium", 6.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
				"CWE-284", "A05:2021 - Security Misconfiguration", ap, fmt.Sprintf("TNS Connect ping returned type=%d", raw[4]),
				"Oracle TNS Listener Valid Node Checking cheklovisiz diagnostika so'rovlariga javob bermoqda.",
				"`sqlnet.ora` ichida `TCP.VALIDNODE_CHECKING = YES` yoqing.", 95)
		}
	case 2049:
		rpc := make([]byte, 44)
		binary.BigEndian.PutUint32(rpc[0:4], 0x80000028)
		binary.BigEndian.PutUint32(rpc[4:8], 0x53504354)
		binary.BigEndian.PutUint32(rpc[12:16], 2)
		binary.BigEndian.PutUint32(rpc[16:20], 100003)
		binary.BigEndian.PutUint32(rpc[20:24], 4)
		raw, err := tcpExchangeMultiGo(host, cp, [][]byte{rpc}, tms, false, false)
		if err == nil && len(raw) >= 28 && string(raw[4:8]) == "SPCT" &&
			binary.BigEndian.Uint32(raw[8:12]) == 1 && binary.BigEndian.Uint32(raw[12:16]) == 0 {
			return makeFindingGo(disp, 2049, "nfs", "NFSv4 ONC-RPC", "ONC-RPC NFSPROC4_NULL Accepted",
				fmt.Sprintf("[CONFIRMED] Exposed NFSv4 ONC-RPC File Service (%s)", ap),
				"Network File Share Exposure", "High", 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
				"CWE-284", "A05:2021 - Security Misconfiguration", ap, "RFC 5531 ONC-RPC prog=100003 proc=0 MSG_ACCEPTED",
				"NFS tarmoq fayl tizimi tashqi tarmoqdan ochiq RPC chaqiruvlarini qabul qilmoqda.",
				"`:2049` portini firewall orqali yoping va `/etc/exports` da qat'iy subnet qo'llang.", 95)
		}
	case 5060:
		sip := []byte(
			"OPTIONS sip:status@deadhand.local SIP/2.0\r\n" +
				"Via: SIP/2.0/TCP 127.0.0.1:5060;branch=z9hG4bK776\r\n" +
				"Max-Forwards: 0\r\n" +
				"To: <sip:status@deadhand.local>\r\n" +
				"From: <sip:audit@deadhand.local>;tag=19283\r\n" +
				"Call-ID: sp7060check@deadhand.local\r\n" +
				"CSeq: 1 OPTIONS\r\n" +
				"Content-Length: 0\r\n\r\n",
		)
		raw, err := tcpExchangeMultiGo(host, cp, [][]byte{sip}, tms, false, false)
		if err == nil && bytes.HasPrefix(raw, []byte("SIP/2.0 200")) {
			sv := "SIP UAS"
			if m := reSipSrv.FindStringSubmatch(string(raw)); len(m) > 1 {
				sv = truncStrGo(m[1], 72)
			}
			return makeFindingGo(disp, 5060, "sip", sv, "SIP/2.0 200 OK",
				fmt.Sprintf("[CONFIRMED] Unauthenticated SIP Signaling OPTIONS Disclosure (%s)", ap),
				"VoIP / Signaling Exposure", "Medium", 5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
				"CWE-200", "A05:2021 - Security Misconfiguration", ap, "SIP/2.0 200 OK | Agent: "+sv,
				"SIP xizmati autentifikatsiyasiz OPTIONS so'roviga dastur versiyasini ochiq qaytarmoqda.",
				"SIP trunk ACL o'rnating va SIPS TLS (`:5061`) ishlating.", 95)
		}
	}
	return probeWeblogicZabbixActivemqGo(host, disp, port, cp, tms)
}

func probeWeblogicZabbixActivemqGo(host string, disp string, port int, cp int, tms int) *SocketProbeResult {
	ap := joinDispHostPortGo(disp, port)
	switch port {
	case 7001:
		raw, err := tcpExchangeMultiGo(host, cp, [][]byte{[]byte("t3 12.2.1\nAS:255\nHL:19\nMS:10000000\n\n")}, tms, false, false)
		if err == nil && bytes.HasPrefix(raw, []byte("HELO:")) {
			fl := truncStrGo(strings.Split(string(raw), "\n")[0], 80)
			vs := strings.TrimSpace(strings.TrimPrefix(fl, "HELO:"))
			return makeFindingGo(disp, 7001, "weblogic-t3", "WebLogic "+vs, fl,
				fmt.Sprintf("[CONFIRMED] Exposed Oracle WebLogic T3 Protocol Endpoint (%s)", ap),
				"RPC / Deserialization Surface", "Critical", 9.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
				"CWE-502", "A08:2021 - Software and Data Integrity Failures", ap, "WebLogic T3 Handshake: "+fl,
				"Oracle WebLogic T3 kanali ConnectionFilter himoyasisiz tashqi tarmoqqa ochiq.",
				"`ConnectionFilterImpl` orqali T3 protokolini ichki tarmoqqa cheklang.", 99)
		}
	case 10050:
		zreq := make([]byte, 5+8+13)
		copy(zreq[0:5], []byte("ZBXD\x01"))
		binary.LittleEndian.PutUint64(zreq[5:13], 13)
		copy(zreq[13:], []byte("agent.version"))
		raw, err := tcpExchangeMultiGo(host, cp, [][]byte{zreq}, tms, false, false)
		if err == nil && len(raw) > 13 && bytes.HasPrefix(raw, []byte("ZBXD\x01")) {
			zv := truncStrGo(strings.Trim(string(raw[13:]), "\x00\r\n "), 48)
			if zv != "" && !strings.Contains(zv, "ZBX_NOTSUPPORTED") {
				return makeFindingGo(disp, 10050, "zabbix-agent", "Zabbix Agent "+zv, "ZBXD "+zv,
					fmt.Sprintf("[CONFIRMED] Unauthenticated Zabbix Agent Passive Telemetry (%s)", ap),
					"Monitoring Agent Exposure", "Medium", 6.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
					"CWE-284", "A05:2021 - Security Misconfiguration", ap, "ZBXD v1 agent.version="+zv,
					"Zabbix monitoring agenti shifrlashsiz tashqi IP manzillardan so'rovlarni qabul qilmoqda.",
					"`zabbix_agentd.conf` da `Server=` IP cheklovi va `TLSConnect=psk` yoqing.", 99)
			}
		}
	case 61616:
		return verifyActivemqSocketGo(host, disp, port, cp, tms)
	}
	return probeHttpClusterEndpointsGo(host, disp, port, cp, tms)
}

func probeSingleSocketGo(host string, dispHost string, logicalPort int, connectPort int, timeoutMs int, bannerHint string) *SocketProbeResult {
	if connectPort <= 0 {
		connectPort = logicalPort
	}
	if dispHost == "" {
		dispHost = host
	}
	if timeoutMs <= 0 {
		timeoutMs = 2400
	}
	if isCloudMetadataAddrGo(host) || isCloudMetadataAddrGo(dispHost) {
		return nil
	}
	if isCanonicalSupportedSocketPortGo(logicalPort) {
		if fastRes := probeDbMailSshLdapGo(host, dispHost, logicalPort, connectPort, timeoutMs); fastRes != nil {
			if fastRes.ClassifiedService == "" {
				fastRes.ClassifiedService = fastRes.Service
			}
			return fastRes
		}
	}
	_, dynRes := classifyAndVerifyDynamicPortGo(host, dispHost, logicalPort, connectPort, timeoutMs, bannerHint)
	return dynRes
}

func ProbeSingleSocketPortEx(host string, dispHost string, logicalPort int, connectPort int, timeoutMs int) *SocketProbeResult {
	return probeSingleSocketGo(host, dispHost, logicalPort, connectPort, timeoutMs, "")
}

func isNonSimultPortGo(port int) bool {
	switch port {
	case 21, 22, 25, 88, 102, 110, 135, 139, 143, 389, 445, 502, 587, 636, 1022, 1433, 1521, 2404, 3268, 3269, 3306, 3389, 5432, 5900, 5985, 5986, 20000, 44818:
		return true
	}
	return false
}

type rttTrackerGo struct {
	mu         sync.Mutex
	count      int
	sumMs      float64
	sumSqMs    float64
	consecFail int
	anyOpen    bool
}

func (rt *rttTrackerGo) record(elapsedMs float64, gotResp bool) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if gotResp {
		rt.anyOpen = true
		rt.consecFail = 0
		if elapsedMs > 0 && elapsedMs < 2500 {
			rt.count++
			rt.sumMs += elapsedMs
			rt.sumSqMs += elapsedMs * elapsedMs
		}
	} else {
		rt.consecFail++
	}
}

func (rt *rttTrackerGo) adaptiveTimeoutMs(defaultMs int) (int, bool) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if !rt.anyOpen && rt.consecFail >= 8 {
		return 0, true
	}
	if rt.count >= 2 {
		mean := rt.sumMs / float64(rt.count)
		variance := (rt.sumSqMs/float64(rt.count) - mean*mean)
		if variance < 0 {
			variance = 0
		}
		est := int(mean*2.2 + 450.0)
		if variance > 1.0 {
			// Approximate 3*std_dev without math import overhead via Newton step
			sd := variance / 2.0
			for i := 0; i < 6; i++ {
				sd = 0.5 * (sd + variance/sd)
			}
			est = int(mean + 3.0*sd + 350.0)
		}
		if est < 650 {
			est = 650
		}
		if est < defaultMs {
			return est, false
		}
	}
	return defaultMs, false
}

func ProbePortsConcurrentGo(host string, dispHost string, specs []SocketProbeSpec, timeoutMs int) []SocketProbeResult {
	if timeoutMs <= 0 {
		timeoutMs = 2400
	}
	if dispHost == "" {
		dispHost = host
	}
	specs = dedupSocketProbeSpecsGo(specs)
	var rawOut []SocketProbeResult
	var mu sync.Mutex
	var nonSimultMu sync.Mutex
	var wg sync.WaitGroup
	var rtt rttTrackerGo
	sem := make(chan struct{}, 16)
	for _, sp := range specs {
		wg.Add(1)
		go func(s SocketProbeSpec) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			effTms, deadAbort := rtt.adaptiveTimeoutMs(timeoutMs)
			if deadAbort {
				return
			}
			relHeavy, _, pErr := GlobalEngineDaemonStateGo.Congestion.AcquirePortPermit(
				context.Background(), dispHost, s.LogicalPort,
			)
			if pErr != nil {
				return
			}
			defer relHeavy()
			if isNonSimultPortGo(s.LogicalPort) {
				nonSimultMu.Lock()
			}
			t0 := time.Now()
			r := probeSingleSocketGo(host, dispHost, s.LogicalPort, s.ConnectPort, effTms, s.BannerHint)
			elapsed := float64(time.Since(t0).Milliseconds())
			if isNonSimultPortGo(s.LogicalPort) {
				nonSimultMu.Unlock()
			}
			hostAlive := r != nil || elapsed < float64(effTms)*0.85
			rtt.record(elapsed, hostAlive)
			if hostAlive && elapsed > 0 {
				GlobalEngineDaemonStateGo.Congestion.RecordRtt(dispHost, elapsed, 0)
			}
			if r != nil {
				mu.Lock()
				rawOut = append(rawOut, *r)
				mu.Unlock()
			}
		}(sp)
	}
	wg.Wait()
	var out []SocketProbeResult
	var smbHit *SocketProbeResult
	var smbPorts []string
	for i := range rawOut {
		it := rawOut[i]
		if it.HasFinding && it.CWE == "CWE-300" && (it.Port == 445 || it.Port == 139 || it.Port == 137) {
			smbPorts = append(smbPorts, fmt.Sprintf("%d", it.Port))
			if smbHit == nil || it.CVSS > smbHit.CVSS || it.Port == 445 {
				smb445 := joinDispHostPortGo(dispHost, 445)
				cpIt := it
				cpIt.Port = 445
				cpIt.Asset = smb445
				cpIt.Title = fmt.Sprintf("[CONFIRMED] SMB Signing Not Required / Legacy SMBv1 (%s)", smb445)
				if smbHit != nil && smbHit.CVSS > cpIt.CVSS {
					cpIt.Severity = smbHit.Severity
					cpIt.CVSS = smbHit.CVSS
				}
				smbHit = &cpIt
			}
			continue
		}
		out = append(out, it)
	}
	if smbHit != nil {
		if len(smbPorts) > 1 {
			smbHit.Evidence = fmt.Sprintf("SMB Ports (%s) | %s", strings.Join(smbPorts, ", "), smbHit.Evidence)
		}
		out = append(out, *smbHit)
	}
	return out
}
