"""DEADHAND 1-Click Read-Only Verification Reproducer & Auto-Remediation Cookbook."""
from __future__ import annotations

import re
import shlex
import urllib.parse
from typing import Any

_ASSET_SUFFIX_CLEAN_RE = re.compile(
    r"\s*\((?:\+\d+\s+more|@[^)]+|\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]{4,}|\d+\s+(?:hosts?|subdomains?|bundles?|services?|advisories))\)\s*$",
    re.IGNORECASE,
)
_ANSI_CTRL_CLEAN_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|[\x00-\x1f\x7f-\x9f]+")
_URI_USERINFO_STRIP_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.\-]*://)([^/\s@'\"<>]+)@")
_LOCAL_SRC_FILE_RE = re.compile(
    r"(?:\.(?:py|js|jsx|mjs|cjs|ts|tsx|mts|cts|vue|go|java|php|cs|rb|rs|c|cpp|cc|h|hpp|kt|scala|swift|ya?ml|json|toml|xml|tf|hcl|sh|sql|env|ini|conf|gradle|csproj|lock|md)$"
    r"|^(?:dockerfile|jenkinsfile|makefile|gemfile|pipfile)(?:\.[a-z0-9_\-]+)?$)",
    re.IGNORECASE,
)


def _clean_shell_text(val: object) -> str:
    return _ANSI_CTRL_CLEAN_RE.sub(" ", str(val or "")).strip()


def _strip_url_userinfo(raw_url: str) -> str:
    s = (raw_url or "").strip()
    if "://" in s and "@" in s:
        return _URI_USERINFO_STRIP_RE.sub(r"\1", s, count=1)
    return s


def _safe_port_or(parsed: Any, default_port: int) -> int:
    try:
        p = parsed.port
        if p and 1 <= int(p) <= 65535:
            return int(p)
    except Exception:
        pass
    return int(default_port)


def _bracket_host(host: str) -> str:
    h = (host or "").strip()
    if ":" in h and not h.startswith("["):
        return f"[{h}]"
    return h


def _safe_urlparse(raw_u: str) -> urllib.parse.ParseResult:
    s = (raw_u or "").strip()
    if "://" in s:
        sch, rest = s.split("://", 1)
        hp, sep_p, tail = rest.partition("/")
        uinfo, sep_at, host_p = hp.rpartition("@")
        if host_p.count(":") >= 2 and not host_p.startswith("["):
            s = f"{sch}://{uinfo}{sep_at}[{host_p}]{sep_p}{tail}"
    return urllib.parse.urlparse(s)


def _build_nested_diag_json_obj(dotted_key: str, val: str) -> dict[str, Any]:
    segs = [p.strip() for p in dotted_key.split(".") if p.strip()][:5]
    if not segs:
        return {"callback_url": val}
    root: dict[str, Any] = {}
    cur = root
    for sg in segs[:-1]:
        nxt: dict[str, Any] = {}
        cur[sg] = nxt
        cur = nxt
    cur[segs[-1]] = val
    return root


def build_safe_reproducer(finding: dict[str, Any]) -> str:
    """Builds a read-only, copy-pasteable verification command for a finding."""
    raw_asset = _clean_shell_text(finding.get("asset"))
    title = _clean_shell_text(finding.get("title")).lower()
    cat = _clean_shell_text(finding.get("category")).lower()
    cwe_u = _clean_shell_text(finding.get("cwe")).upper()

    asset = _ASSET_SUFFIX_CLEAN_RE.sub("", raw_asset).strip()
    while _ASSET_SUFFIX_CLEAN_RE.search(asset):
        asset = _ASSET_SUFFIX_CLEAN_RE.sub("", asset).strip()
    asset = _strip_url_userinfo(asset)

    if asset.lower().startswith(("http://", "https://")):
        q_top = shlex.quote(asset)
        if "xml parser configuration posture" in cat or ("local canary" in title and cwe_u == "CWE-611"):
            return (
                "curl -isk --max-time 8 -X POST -H 'Cache-Control: no-store' "
                "-H 'Content-Type: application/xml; charset=utf-8' "
                f"-d '<dhPostureCheck><status>ping</status></dhPostureCheck>' -- {q_top}"
            )
        if "outbound egress posture" in cat or ("local canary" in title and cwe_u == "CWE-918"):
            ev_raw = str(finding.get("evidence") or "")
            m_mth = re.search(r"\bMethod=([A-Z]+)\b", ev_raw)
            m_dlv = re.search(r"\bDelivery=([a-z_]+)\b", ev_raw)
            m_prm = re.search(r"\bParam=([^\s|]+)", ev_raw)
            mth_s = (m_mth.group(1) if m_mth else "GET").upper()
            dlv_s = (m_dlv.group(1) if m_dlv else "").lower()
            prm_s = _clean_shell_text(m_prm.group(1)) if m_prm else ""
            diag_cb = "http://127.0.0.1:9/canary-diag"
            if prm_s.startswith("Header:") or dlv_s == "header":
                raw_hn = prm_s[7:] if prm_s.startswith("Header:") else prm_s
                hn_s = re.sub(r"[^!#$%&'*+\-.^_`|~0-9A-Za-z]", "", raw_hn) or "X-Callback-URL"
                if mth_s in ("POST", "PUT", "PATCH"):
                    return (
                        f"curl -isk --max-time 8 -X {mth_s} -H 'Cache-Control: no-store' "
                        f"-H 'Content-Type: application/json' -H {shlex.quote(f'{hn_s}: {diag_cb}')} "
                        f"-d '{{}}' -- {q_top}"
                    )
                return (
                    f"curl -isk --max-time 8 -H 'Cache-Control: no-store' "
                    f"-H {shlex.quote(f'{hn_s}: {diag_cb}')} -- {q_top}"
                )
            use_json_body = dlv_s == "json" or (
                dlv_s != "query" and mth_s in ("POST", "PUT", "PATCH") and prm_s and f"{prm_s}=" not in asset
            )
            if use_json_body and prm_s:
                import json as _json
                j_body = shlex.quote(_json.dumps(_build_nested_diag_json_obj(prm_s, diag_cb)))
                m_eff = mth_s if mth_s in ("POST", "PUT", "PATCH") else "POST"
                return (
                    f"curl -isk --max-time 8 -X {m_eff} -H 'Cache-Control: no-store' "
                    f"-H 'Content-Type: application/json' -d {j_body} -- {q_top}"
                )
            if prm_s:
                sep_q = "&" if "?" in asset else "?"
                enc_kv = f"{urllib.parse.quote(prm_s, safe='')}={urllib.parse.quote(diag_cb, safe='')}"
                q_eg = shlex.quote(f"{asset}{sep_q}{enc_kv}")
                if mth_s in ("POST", "PUT", "PATCH"):
                    return (
                        f"curl -isk --max-time 8 -X {mth_s} -H 'Cache-Control: no-store' "
                        f"-H 'Content-Type: application/json' -d '{{}}' -- {q_eg}"
                    )
                m_fl = f"-X {mth_s} " if mth_s != "GET" else ""
                return f"curl -isk --max-time 8 {m_fl}-H 'Cache-Control: no-store' -- {q_eg}"
            return f"curl -isk --max-time 8 -H 'Cache-Control: no-store' -- {q_top}"

    m_axfr_ns = re.search(r"\(@([^)\s]+)\)", raw_asset)
    if "axfr" in title or "zone transfer" in title or m_axfr_ns:
        dom_a = _ASSET_SUFFIX_CLEAN_RE.sub("", raw_asset).strip().split(":")[0] or "example.org"
        if m_axfr_ns:
            ns_a = m_axfr_ns.group(1)
        else:
            m_en = re.search(r"enabled on\s+([a-z0-9._\-:]+)", title)
            ns_a = m_en.group(1) if m_en else dom_a
        return f"dig @{shlex.quote(ns_a.lstrip('-') or 'ns')} {shlex.quote(dom_a.lstrip('-') or 'target')} AXFR +tcp"

    if asset.startswith("oci-registry://"):
        raw_ref = (asset[len("oci-registry://") :].strip() or "registry.example.org/org/app:latest").lstrip("-")
        if raw_ref.startswith(("http://", "https://")):
            sch_r, rest_r = raw_ref.split("://", 1)
        else:
            sch_r, rest_r = "https", raw_ref
        hp_r, _, repo_tag = rest_r.partition("/")
        if hp_r.count(":") >= 2 and not hp_r.startswith("["):
            hp_r = f"[{hp_r}]"
        if "@" in repo_tag:
            repo_p, ref_p = repo_tag.split("@", 1)
        elif ":" in repo_tag:
            repo_p, ref_p = repo_tag.rsplit(":", 1)
        else:
            repo_p, ref_p = repo_tag or "library/app", "latest"
        manifest_u = f"{sch_r}://{hp_r}/v2/{repo_p}/manifests/{ref_p}"
        return (
            "curl -fsSLI --max-time 10 "
            "-H 'Accept: application/vnd.oci.image.manifest.v1+json, application/vnd.oci.image.index.v1+json' "
            f"-- {shlex.quote(manifest_u)}"
        )

    if asset.startswith("oci://"):
        raw_ar = (asset[6:].strip() or "image.tar").lstrip("-") or "image.tar"
        return f"tar -tf -- {shlex.quote(raw_ar)} | head -n 40"

    if asset.lower().startswith("fleet-agent://"):
        raw_ag = (asset.split("://", 1)[1].strip() or "fleet-node").lstrip("-") or "fleet-node"
        return f"deadhand-agent -print-inventory -agent-id {shlex.quote(raw_ag)} | head -c 600"

    if asset.startswith(("ldap://", "ldaps://")):
        p = _safe_urlparse(asset)
        sch_l = "ldaps" if asset.lower().startswith("ldaps://") else "ldap"
        raw_h = _bracket_host((p.hostname or "dc.example.org").lstrip("-") or "dc.example.org")
        port_l = _safe_port_or(p, 636 if sch_l == "ldaps" else 389)
        uri_q = shlex.quote(f"{sch_l}://{raw_h}:{port_l}")
        return f"ldapsearch -x -H {uri_q} -b '' -s base defaultNamingContext configurationNamingContext"

    if asset.lower().startswith(("postgres://", "postgresql://", "postgress://")):
        p = _safe_urlparse(asset)
        rh = _bracket_host((p.hostname or "db.example.org").lstrip("-") or "db.example.org")
        rp = _safe_port_or(p, 5432)
        return f"psql -h {shlex.quote(rh)} -p {rp} -U postgres -c \"SELECT name, setting FROM pg_settings WHERE name IN ('server_version','ssl','password_encryption');\""

    if asset.lower().startswith(("mysql://", "mariadb://")):
        p = _safe_urlparse(asset)
        rh = _bracket_host((p.hostname or "db.example.org").lstrip("-") or "db.example.org")
        rp = _safe_port_or(p, 3306)
        return f"mysql -h {shlex.quote(rh)} -P {rp} -e 'SELECT @@version, @@local_infile, @@have_ssl;'"

    if asset.lower().startswith(("esxi://", "vcenter://", "vsphere://")):
        p = _safe_urlparse(asset)
        rh = _bracket_host((p.hostname or "esxi.example.org").lstrip("-") or "esxi.example.org")
        rp = _safe_port_or(p, 443)
        return f"curl -isk --max-time 8 -X POST -H 'Content-Type: text/xml; charset=utf-8' -H 'SOAPAction: \"urn:vim25/7.0\"' -- {shlex.quote(f'https://{rh}:{rp}/sdk')}"

    if asset.lower().startswith(("proxmox://", "pve://")):
        p = _safe_urlparse(asset)
        rh = _bracket_host((p.hostname or "pve.example.org").lstrip("-") or "pve.example.org")
        rp = _safe_port_or(p, 8006)
        return f"curl -isk --max-time 8 -H 'Authorization: PVEAPIToken=<TOKEN>' -- {shlex.quote(f'https://{rh}:{rp}/api2/json/version')}"

    if asset.lower().startswith("arn:aws:"):
        if ":s3:::" in asset.lower():
            b_nm = asset.split(":::", 1)[1].split("/", 1)[0]
            return f"aws s3api get-public-access-block --bucket {shlex.quote(b_nm)}"
        return f"aws iam get-account-summary --output json  # Inspect asset: {shlex.quote(asset)}"

    if asset.lower().startswith("gs://") or asset.lower().startswith("projects/"):
        return f"gcloud asset search-all-iam-policies --query={shlex.quote(asset)} --limit=5"

    if asset.lower().startswith("/subscriptions/"):
        return f"az resource show --ids {shlex.quote(asset)} --output json"

    if asset.lower().startswith("cloudflare://zone/"):
        zid = asset.rsplit("/", 1)[-1] or "<ZONE_ID>"
        return f"curl -fsSL -H 'Authorization: Bearer <CF_READONLY_TOKEN>' -- {shlex.quote(f'https://api.cloudflare.com/client/v4/zones/{zid}/dns_records?per_page=100')}"

    if asset.lower().startswith(("winrm://", "winrms://")):
        p = _safe_urlparse(asset)
        is_tls_w = asset.lower().startswith("winrms://")
        raw_h = _bracket_host((p.hostname or "windows.example.org").lstrip("-") or "windows.example.org")
        port_w = _safe_port_or(p, 5986 if is_tls_w else 5985)
        wsman_u = f"{'https' if is_tls_w else 'http'}://{raw_h}:{port_w}/wsman"
        return (
            f"curl -isk --max-time 8 -X POST -H 'Content-Type: application/soap+xml;charset=UTF-8' "
            f"-- {shlex.quote(wsman_u)}  "
            "# PowerShell LSC: Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion' CurrentBuild,UBR; Get-HotFix"
        )

    if asset.lower().startswith(("panos://", "fortios://", "iosxe://", "junos://", "netos://")):
        sch_n, rest_n = asset.split("://", 1)
        sch_n = sch_n.lower().strip()
        rest_n = rest_n.strip()
        if rest_n.startswith("/"):
            return f"grep -nE 'version|allowaccess|telnet|http|community|permitted-ip' -- {shlex.quote(rest_n)} | head -n 40"
        if rest_n.lower().startswith(("http://", "https://")):
            pu_n = _safe_urlparse(rest_n)
            nh = _bracket_host((pu_n.hostname or "device.local").lstrip("-") or "device.local")
            np = _safe_port_or(pu_n, 443 if pu_n.scheme == "https" else 80)
            base_n = f"{pu_n.scheme}://{nh}:{np}"
        else:
            pu_n = _safe_urlparse("https://" + rest_n)
            nh = _bracket_host((pu_n.hostname or "device.local").lstrip("-") or "device.local")
            np = _safe_port_or(pu_n, 443)
            base_n = f"https://{nh}:{np}"
        if sch_n == "panos":
            return f"curl -isk --max-time 8 -H 'X-PAN-KEY: <READONLY_API_KEY>' -- {shlex.quote(base_n + '/api/?type=version')}"
        if sch_n == "fortios":
            return f"curl -isk --max-time 8 -H 'Authorization: Bearer <READONLY_TOKEN>' -- {shlex.quote(base_n + '/api/v2/monitor/system/status')}"
        return (
            "curl -isk --max-time 8 -H 'Accept: application/yang-data+json' "
            f"-H 'Authorization: Bearer <READONLY_TOKEN>' -- {shlex.quote(base_n + '/restconf/data/Cisco-IOS-XE-native:native')}"
        )

    if asset.startswith("ssh://"):
        p = _safe_urlparse(asset)
        raw_h = (p.hostname or "target").lstrip("-") or "target"
        qh = shlex.quote(raw_h)
        qp = str(_safe_port_or(p, 22))
        return (
            f"ssh -o BatchMode=yes -o ConnectTimeout=5 -p {qp} -- {qh} "
            "'uname -sr && (dpkg-query -W openssh-server sudo libc6 2>/dev/null || rpm -q openssh-server sudo glibc)'"
        )

    if asset.startswith(("ws://", "wss://")):
        http_u = ("https://" + asset[6:]) if asset.startswith("wss://") else ("http://" + asset[5:])
        return (
            "curl -i -s -k -m 8 --http1.1 -H 'Connection: Upgrade' -H 'Upgrade: websocket' "
            "-H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' "
            f"-H 'Origin: https://audit-check.example.org' -- {shlex.quote(http_u)}"
        )

    if asset.lower().startswith(("http://", "https://")):
        q_url = shlex.quote(asset)
        cwe_u = str(finding.get("cwe") or "").strip().upper()
        if cwe_u == "CWE-525" or "cache-key discrepancy" in title or "cache key" in cat:
            if "static suffix" in title:
                return f"curl -isk --max-time 8 -H 'Cache-Control: no-store' -- {q_url}"
            sep_c = "&" if "?" in asset else "?"
            q_cb = shlex.quote(f"{asset}{sep_c}_spck=diag1")
            if "x-forwarded-prefix" in title:
                hdr_c = "X-Forwarded-Prefix: /dh-pfx-diag"
            elif "x-forwarded-scheme" in title:
                hdr_c = "X-Forwarded-Scheme: http"
            elif "vary: origin" in title:
                hdr_c = "Origin: https://vary-check.deadhand.invalid"
            else:
                hdr_c = "X-Forwarded-Host: sp-ck-diag.invalid"
            return (
                "curl -isk --max-time 8 "
                "-H 'Cache-Control: no-store, no-cache, max-age=0, private' "
                f"-H {shlex.quote(hdr_c)} -- {q_cb}"
            )
        if "mcp" in title and "tool server" in title:
            if "http+sse" in title or asset.rstrip("/").lower().endswith("/sse"):
                return (
                    "curl -iskN --max-time 5 -H 'Accept: text/event-stream' "
                    f"-H 'Cache-Control: no-store' -- {q_url}"
                )
            return (
                "curl -i -s -k -m 8 -X POST "
                "-H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' "
                "-d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}' "
                f"-- {q_url}"
            )
        if "/v2/vectordb/collections/list" in asset.lower() or ("milvus" in title and "vectordb" in title):
            return (
                "curl -isk --max-time 8 -X POST -H 'Content-Type: application/json' "
                f"-H 'Cache-Control: no-store' -d '{{}}' -- {q_url}"
            )
        if (
            "hydration / rsc" in title
            or "rsc prop" in title
            or "prop over-serialization" in title
            or "prop over-exposure" in title
            or "spa hydration prop exposure" in cat
        ):
            return (
                "curl -isk --max-time 8 -H 'RSC: 1' -H 'Accept: text/x-component, text/html;q=0.8' "
                f"-H 'Cache-Control: no-store' -- {q_url}"
            )
        if (
            "next.js server action" in title
            or "next.js server-action" in title
            or "privileged next.js server-action" in title
            or "next-action" in title
            or "next.js server action" in cat
            or "next.js server-action" in cat
        ):
            ev_s = str(finding.get("evidence") or "")
            m_na = re.search(r"(?:Next-Action|SampleAction)\s*[:=]\s*([0-9a-fA-F]{32,64})", ev_s, re.I) or re.search(
                r"#([0-9a-fA-F]{8,64})\b", str(finding.get("title") or "")
            )
            act_id = (
                "0000000000000000000000000000000000000001"
                if "privileged next.js server-action rpc surface" in title
                else (m_na.group(1) if m_na else "<NEXT_ACTION_ID>")
            )
            auth_h = "-H 'Authorization: Bearer <ROLE_B_TOKEN>' " if ("bola" in title or cwe_u == "CWE-639") else ""
            return (
                "curl -i -s -k -m 8 -X POST -H 'Accept: text/x-component' -H 'Cache-Control: no-store' "
                f"-H 'Content-Type: text/plain;charset=UTF-8' -H 'Next-Action: {act_id}' "
                f"{auth_h}-d '[]' -- {q_url}"
            )
        if cwe_u == "CWE-1385" or "websocket" in title:
            return (
                "curl -i -s -k -m 8 --http1.1 -H 'Connection: Upgrade' -H 'Upgrade: websocket' "
                "-H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' "
                f"-H 'Origin: https://audit-check.deadhand-verify.invalid' -- {q_url}"
            )
        if cwe_u == "CWE-330" or "csp nonce" in title:
            return f"curl -sI -k -m 8 -H 'Cache-Control: no-cache' -- {q_url}"
        if "cors" in title:
            return f"curl -i -s -k -m 8 -H 'Origin: https://audit-check.example.org' -- {q_url}"
        if "x-forwarded-host" in title or cwe_u == "CWE-644":
            return f"curl -i -s -k -m 8 -H 'X-Forwarded-Host: audit-check.example.org' -- {q_url}"
        if cwe_u in ("CWE-693", "CWE-749") or "http trace" in title:
            return f"curl -i -s -k -m 8 -X TRACE -H 'X-DeadHand-Diag: verify' -- {q_url}"
        if "graphql" in title and "batch" in title:
            return (
                f"curl -i -s -k -m 8 -X POST "
                "-H 'Content-Type: application/json' "
                "-d '[{\"query\":\"{__typename}\"},{\"query\":\"{__typename}\"}]' "
                f"-- {q_url}"
            )
        if "trpc" in title or "trpc" in cat:
            auth_h = "-H 'Authorization: Bearer <ROLE_B_TOKEN>' " if ("bola" in title or cwe_u == "CWE-639") else ""
            return f"curl -i -s -k -m 8 -H 'Accept: application/json' {auth_h}-- {q_url}"
        if "grpc-web" in title or "grpc-web" in cat:
            if "reflection" in title:
                return (
                    "curl -i -s -k -m 8 -X POST -H 'X-Grpc-Web: 1' "
                    "-H 'Content-Type: application/grpc-web-text' "
                    f"-H 'Accept: application/grpc-web-text' -d 'AAAAAAM6ASo=' -- {q_url}"
                )
            auth_h = "-H 'Authorization: Bearer <ROLE_B_TOKEN>' " if ("bola" in title or cwe_u == "CWE-639") else ""
            return (
                "curl -i -s -k -m 8 -X POST -H 'X-Grpc-Web: 1' "
                "-H 'Content-Type: application/grpc-web-text' "
                f"-H 'Accept: application/grpc-web-text' {auth_h}-d 'AAAAAAA=' -- {q_url}"
            )
        if "bola" in title or "idor" in title:
            return (
                f"curl -i -s -k -m 8 -H 'Authorization: Bearer <ROLE_B_TOKEN>' -- {q_url}"
            )
        if cwe_u == "CWE-862":
            return f"curl -i -s -k -m 8 -H 'Accept: application/json' -- {q_url}"
        if "bfla" in title or "privilege escalation" in title:
            return (
                f"curl -i -s -k -m 8 -H 'Authorization: Bearer <LOW_PRIV_TOKEN>' -- {q_url}"
            )
        if "oauth2 redirect_uri" in title or "unvalidated oauth2 redirect_uri" in title:
            sep = "&" if "?" in asset else "?"
            q_oa = shlex.quote(f"{asset}{sep}response_type=code&client_id=web&redirect_uri=https://oidc-diag.deadhand.invalid/cb&state=dhdiag1")
            return f"curl -i -s -k -m 8 -- {q_oa}"
        if "proxy routing" in cat or cwe_u == "CWE-436":
            q_pr = shlex.quote(f"{asset.rstrip('/')};dhp=1?_dh_cb=diag1")
            return f"curl -isk --max-time 8 --path-as-is -H 'Cache-Control: no-store' -- {q_pr}"
        if "jose / jwks" in cat or "public jwks" in title or "oauth2 / oidc" in cat or "openid-configuration" in asset:
            return f"curl -isk --max-time 8 -H 'Accept: application/json' -H 'Cache-Control: no-store' -- {q_url}"
        if "jwt / jose signature" in cat or "missing jwt cryptographic signature" in title:
            return (
                "curl -isk --max-time 8 -H 'Accept: application/json' "
                f"-H 'Authorization: Bearer <CORRUPTED_SIG_JWT>' -- {q_url}"
            )
        if "concurrent barrier" in title or str(finding.get("cwe") or "").upper() == "CWE-362":
            return (
                f"seq 1 6 | xargs -n1 -P6 -I{{}} curl -s -o /dev/null -w '%{{http_code}}\\n' -k -m 8 -X POST "
                f"-H 'Authorization: Bearer <ROLE_A_TOKEN>' -- {q_url}"
            )
        if "stateful csrf-session" in title or ("gitlab" in title and "/api/v4/version" in asset):
            parsed_gl = urllib.parse.urlparse(asset)
            gl_origin = f"{parsed_gl.scheme}://{parsed_gl.netloc}" if parsed_gl.netloc else asset
            return (
                f"curl -isk --max-time 8 {shlex.quote(gl_origin + '/users/sign_in')} | grep -i 'csrf-token' && "
                f"curl -isk --max-time 8 -H 'Accept: application/json' -- {q_url}"
            )
        if ("grafana" in title and "/api/health" in asset) or ("harbor" in title and "/api/v2.0/systeminfo" in asset):
            return f"curl -isk --max-time 8 -H 'Accept: application/json' -- {q_url}"
        if asset.rstrip("/").lower().endswith("/sdk") and (
            "vcenter" in title or "retrieveservicecontent" in str(finding.get("evidence") or "").lower()
        ):
            soap_env = (
                "<soapenv:Envelope xmlns:soapenv=\"http://schemas.xmlsoap.org/soap/envelope/\" xmlns:urn=\"urn:vim25\">"
                "<soapenv:Body><urn:RetrieveServiceContent><urn:_this type=\"ServiceInstance\">ServiceInstance</urn:_this>"
                "</urn:RetrieveServiceContent></soapenv:Body></soapenv:Envelope>"
            )
            return (
                "curl -isk --max-time 8 -X POST -H 'Content-Type: text/xml; charset=utf-8' "
                f"-H 'SOAPAction: \"urn:vim25/7.0\"' -d {shlex.quote(soap_env)} -- {q_url}"
            )
        if "clusterrolebinding" in asset.lower() or "rbac.authorization.k8s.io" in asset.lower():
            return f"curl -isk -m 8 -H 'Accept: application/json' -H 'Authorization: Bearer <K8S_READONLY_TOKEN>' -- {q_url}"
        if "/api/v1/namespaces" in asset.lower() or "/api/v1/pods" in asset.lower():
            return f"curl -isk -m 8 -H 'Accept: application/json' -- {q_url}"
        if "tls" in cat or "certificate" in cat or "certificate" in title or cwe_u in ("CWE-295", "CWE-298", "CWE-326"):
            p = urllib.parse.urlparse(asset)
            safe_h = (p.hostname or "target").lstrip("-") or "target"
            t_port = _safe_port_or(p, 443 if p.scheme == "https" else 80)
            hp = f"{_bracket_host(safe_h)}:{t_port}"
            evid_l = str(finding.get("evidence") or "").lower()
            tls_flag = ""
            if "deprecated tls" in title or cwe_u == "CWE-326" or "tlsv1.1" in evid_l or "tlsv1.0" in evid_l:
                tls_flag = " -tls1" if ("tlsv1.0" in evid_l and "tlsv1.1" not in evid_l) else " -tls1_1"
            return f"openssl s_client{tls_flag} -connect {shlex.quote(hp)} -servername {shlex.quote(safe_h)} </dev/null"
        if "outbound egress posture" in cat or ("local canary" in title and cwe_u == "CWE-918"):
            return f"curl -isk --max-time 8 -H 'Cache-Control: no-store' -- {q_url}"
        if "xml parser configuration posture" in cat or ("local canary" in title and cwe_u == "CWE-611"):
            return (
                "curl -isk --max-time 8 -X POST -H 'Cache-Control: no-store' "
                "-H 'Content-Type: application/xml; charset=utf-8' "
                f"-d '<dhPostureCheck><status>ping</status></dhPostureCheck>' -- {q_url}"
            )
        return f"curl -i -s -k -m 8 -- {q_url}"

    if ":" in asset and not asset.endswith("/udp"):
        fpath_cand, ln_cand = asset.rsplit(":", 1)
        if ln_cand.isdigit() and int(ln_cand) >= 1 and (
            "/" in fpath_cand
            or "\\" in fpath_cand
            or bool(_LOCAL_SRC_FILE_RE.search(fpath_cand))
        ):
            ln = int(ln_cand)
            lo = max(1, ln - 3)
            hi = ln + 3
            return f"sed -n '{lo},{hi}p' -- {shlex.quote(fpath_cand)}"

    is_bare_v6 = False
    if ":" in asset and not asset.startswith("[") and not asset.endswith("/udp"):
        try:
            import ipaddress
            ipaddress.IPv6Address(asset.lstrip("-"))
            is_bare_v6 = True
        except ValueError:
            is_bare_v6 = False
    if not is_bare_v6 and ":" in asset and not asset.startswith("/") and (asset.endswith("/udp") or "/" not in asset):
        clean_a = asset[:-4] if asset.endswith("/udp") else asset
        is_udp_a = asset.endswith("/udp")
        host_p, port_p = clean_a.rsplit(":", 1)
        safe_host_re = re.compile(r"^[A-Za-z0-9._:\-\[\]]+$")
        if port_p.isdigit() and 1 <= int(port_p) <= 65535 and " " not in host_p:
            raw_hp = host_p.lstrip("-") or "target"
            if not safe_host_re.match(raw_hp):
                raw_hp = re.sub(r"[^A-Za-z0-9._:\-\[\]]", "", raw_hp).lstrip("-") or "target"
            url_hp = _bracket_host(raw_hp)
            plain_hp = raw_hp.strip("[]") or "target"
            qh = shlex.quote(plain_hp)
            q_conn = shlex.quote(f"{url_hp}:{port_p}")
            if is_udp_a and port_p == "161":
                return f"snmpget -v2c -c public -t 2 -r 1 {qh} 1.3.6.1.2.1.1.1.0"
            if is_udp_a and port_p == "623":
                return f"ipmitool -I lanplus -H {qh} channel authcap 1 4"
            if is_udp_a and port_p == "47808":
                return f"printf '\\x81\\x0a\\x00\\x11\\x01\\x04\\x00\\x05\\x50\\x0c\\x0c\\x02\\x3f\\xff\\xff\\x19\\x4d' | nc -u -w 2 -- {qh} 47808 | xxd"
            if is_udp_a:
                return f"nc -u -vz -w 2 -- {qh} {port_p}"
            if port_p == "102":
                return f"printf '\\x03\\x00\\x00\\x16\\x11\\xe0\\x00\\x00\\x00\\x01\\x00\\xc1\\x02\\x01\\x00\\xc2\\x02\\x01\\x02\\xc0\\x01\\x0a' | nc -w 3 -- {qh} 102 | xxd"
            if port_p == "631":
                return "curl -isk --max-time 6 -H 'Content-Type: application/ipp' -- " + shlex.quote(f"http://{url_hp}:631/printers/")
            if port_p in ("1911", "4911"):
                return f"printf 'fox a 0 -1 fox hello\\n{{\\nfox.version=s:1.0\\nid=i:1\\n}};;\\n' | nc -w 3 -- {qh} {port_p}"
            if port_p == "2404":
                return f"printf '\\x68\\x04\\x43\\x00\\x00\\x00' | nc -w 3 -- {qh} 2404 | xxd"
            if port_p == "4840":
                return f"nc -vz -w 3 -- {qh} 4840  # OPC-UA Read-Only Binary HEL/ACK Endpoint Check"
            if port_p == "9100" and ("pjl" in title or "printer" in cat):
                return f"printf '\\x1b%%-12345X@PJL INFO ID\\r\\n\\x1b%%-12345X' | nc -w 3 -- {qh} 9100"
            if port_p == "20000":
                return f"printf '\\x05\\x64\\x05\\xc9\\x01\\x00\\x00\\x00\\x04\\xe9' | nc -w 3 -- {qh} 20000 | xxd"
            if port_p == "44818":
                return f"printf '\\x63\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00SPCTOT16\\x00\\x00\\x00\\x00' | nc -w 3 -- {qh} 44818 | xxd"
            if port_p == "6379":
                return f"printf 'INFO server\\r\\nQUIT\\r\\n' | nc -w 3 -- {qh} 6379"
            if port_p == "6380":
                return f"printf 'PING\\r\\nQUIT\\r\\n' | openssl s_client -quiet -connect {q_conn} -servername {qh}"
            if "deprecated tls" in title or cwe_u == "CWE-326":
                evid_l = str(finding.get("evidence") or "").lower()
                tls_flag = "-tls1" if ("tlsv1.0" in evid_l and "tlsv1.1" not in evid_l) else "-tls1_1"
                return f"openssl s_client {tls_flag} -connect {q_conn} -servername {qh} </dev/null"
            if port_p in ("465", "5671", "8883", "9443", "15671"):
                return f"openssl s_client -connect {q_conn} -servername {qh} </dev/null 2>/dev/null | openssl x509 -noout -subject -dates"
            if port_p == "10255":
                return "curl -i -s -m 5 -- " + shlex.quote(f"http://{url_hp}:10255/pods")
            if port_p == "9090":
                return "curl -i -s -m 5 -- " + shlex.quote(f"http://{url_hp}:9090/api/v1/status/buildinfo")
            if port_p == "9093":
                return "curl -i -s -m 5 -- " + shlex.quote(f"http://{url_hp}:9093/api/v2/status")
            if port_p == "26257":
                conn_cr = shlex.quote(f"host={plain_hp} port=26257 user=root dbname=defaultdb connect_timeout=4 sslmode=prefer")
                return f"psql {conn_cr} -c 'SELECT version();'"
            if port_p in ("445", "139"):
                return f"smbclient -N -L //{qh} -p {port_p}"
            if port_p in ("389", "3268"):
                return f"ldapsearch -x -H {shlex.quote(f'ldap://{url_hp}:{port_p}')} -b '' -s base namingContexts"
            if port_p == "5432":
                conn_str = shlex.quote(f"host={plain_hp} port=5432 user=postgres connect_timeout=4 sslmode=prefer")
                return f"psql {conn_str} -c 'SELECT version();'"
            if port_p == "3306":
                return f"nc -w 3 -- {qh} 3306 | head -c 128 | strings"
            if port_p == "8123":
                return "curl -i -s -m 5 -- " + shlex.quote(f"http://{url_hp}:8123/?query=SELECT%20version()")
            if port_p == "9200":
                return "curl -i -s -k -m 5 -- " + shlex.quote(f"http://{url_hp}:9200/_cluster/health?pretty")
            if port_p in ("2375", "2376"):
                sch = "https" if port_p == "2376" else "http"
                return "curl -i -s -k -m 5 -- " + shlex.quote(f"{sch}://{url_hp}:{port_p}/version")
            if port_p in ("6443", "10250"):
                return "curl -i -s -k -m 5 -- " + shlex.quote(f"https://{url_hp}:{port_p}/version")
            if port_p == "11434":
                return "curl -i -s -m 5 -- " + shlex.quote(f"http://{url_hp}:11434/api/tags")
            if port_p == "6333":
                return "curl -i -s -m 5 -- " + shlex.quote(f"http://{url_hp}:6333/collections")
            if port_p == "3389":
                return f"openssl s_client -connect {q_conn} </dev/null 2>/dev/null | openssl x509 -noout -subject -dates"
            if port_p in ("5985", "5986"):
                sch_w = "https" if port_p == "5986" else "http"
                ntlm_h = "Authorization: Negotiate TlRMTVNTUAABAAAAB4IIogAAAAAAAAAAAAAAAAAAAAAGAbEdAAAADw=="
                return f"curl -i -s -k -m 5 -X POST -H {shlex.quote(ntlm_h)} -- {shlex.quote(f'{sch_w}://{url_hp}:{port_p}/wsman')}"
            if port_p == "88":
                return f"nc -vz -w 3 -- {qh} 88"
            if port_p == "2049":
                return f"showmount -e -- {qh}"
            if port_p in ("22", "1022"):
                return f"ssh -vvv -o BatchMode=yes -o ConnectTimeout=4 -p {port_p} -- {qh} 2>&1 | grep -i kex"
            if port_p in ("104", "11112", "2575", "3200", "3299", "4100", "8009", "9600", "37777", "50000"):
                return f"nc -vz -w 3 -- {qh} {port_p}"
            if port_p == "5989":
                return "curl -isk --max-time 5 -- " + shlex.quote(f"https://{url_hp}:5989/redfish/v1")
            if port_p == "8006":
                return "curl -isk --max-time 5 -- " + shlex.quote(f"https://{url_hp}:8006/api2/json/version")
            if port_p == "8089":
                return "curl -isk --max-time 5 -- " + shlex.quote(f"https://{url_hp}:8089/services/server/info?output_mode=json")
            if port_p == "16992":
                return "curl -is --max-time 5 -- " + shlex.quote(f"http://{url_hp}:16992/logon.htm")
            if port_p == "554":
                return f"printf 'OPTIONS * RTSP/1.0\\r\\nCSeq: 1\\r\\n\\r\\n' | nc -w 3 -- {qh} 554"
            return f"nc -vz -w 3 -- {qh} {port_p}"

    if ":" in asset and ("/" in asset or "\\" in asset):
        fpath, ln_s = asset.rsplit(":", 1)
        if ln_s.isdigit():
            ln = int(ln_s)
            lo = max(1, ln - 3)
            hi = ln + 3
            return f"sed -n '{lo},{hi}p' -- {shlex.quote(fpath)}"

    if asset:
        if "spf" in title or "dmarc" in title or "mail authentication" in title:
            qh = shlex.quote(asset.lstrip("-") or "target")
            return f"dig +short TXT {qh} && dig +short TXT _dmarc.{qh}"
        is_local_manifest = (
            "/" in asset
            or "\\" in asset
            or "sca" in cat
            or "sast" in cat
            or "iac" in cat
            or asset.endswith(
                (
                    ".json", ".lock", ".txt", ".xml", ".yaml", ".yml", ".tf",
                    ".py", ".js", ".ts", ".go", ".java", ".php", ".cs", ".rb",
                    ".gradle", ".csproj", ".npmrc", ".env", "Dockerfile", "Jenkinsfile",
                )
            )
        )
        clean_host_cand = asset.lstrip("-").strip("[]")
        is_valid_ip_cand = False
        try:
            import ipaddress
            ipaddress.ip_address(clean_host_cand)
            is_valid_ip_cand = True
        except ValueError:
            is_valid_ip_cand = False
        if not is_local_manifest and (is_valid_ip_cand or re.match(r"^[a-zA-Z0-9._\-]+\.[a-zA-Z0-9]{2,}$", asset)):
            url_host_c = _bracket_host(asset.lstrip("-"))
            if str(finding.get("cwe") or "").strip().upper() == "CWE-525":
                return (
                    "curl -isk --max-time 8 "
                    "-H 'Cache-Control: no-store, no-cache, max-age=0, private' "
                    "-H 'X-Forwarded-Host: sp-ck-diag.invalid' "
                    f"-- {shlex.quote('https://' + url_host_c + '/?_spck=diag1')}"
                )
            return f"curl -i -s -k -m 8 -- {shlex.quote('https://' + url_host_c)}"
        return f"ls -la -- {shlex.quote(asset)}"
    return "# Passive correlation finding — inspect linked asset telemetry"


build_verify_curl = build_safe_reproducer


def build_fix_patch_snippet(finding: dict[str, Any]) -> str:
    """Returns a ready-to-apply secure code or infrastructure patch snippet."""
    cwe = str(finding.get("cwe") or "").upper()
    cat = str(finding.get("category") or "").lower()
    title = str(finding.get("title") or "").lower()
    asset_l = str(finding.get("asset") or "").lower()

    if "xml parser configuration posture" in cat or ("local canary" in title and cwe == "CWE-611"):
        return (
            "# Disable External DTD & Network Schema URI Resolution in XML Parser (CWE-611):\n"
            "parser = lxml.etree.XMLParser(resolve_entities=False, no_network=True, dtd_validation=False)\n"
            "# Java JAXP: factory.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, \"\");"
        )
    if "outbound egress posture" in cat or ("local canary" in title and cwe == "CWE-918"):
        return (
            "# Enforce Outbound Hostname Allowlist & Block Loopback/RFC1918/IMDS Ranges in Dialer (CWE-918):\n"
            "if parsed.hostname not in ALLOWED_WEBHOOK_HOSTS or ip.is_private or ip.is_loopback or ip.is_link_local:\n"
            "    raise ValueError('Blocked restricted outbound destination')"
        )

    if "cloud edge / waf bypass" in cat or asset_l.startswith("cloudflare://"):
        return (
            "# Restrict Origin Ingress Strictly to Cloudflare IP Ranges & Enable Authenticated Origin Pulls (mTLS):\n"
            "ssl_client_certificate /etc/nginx/certs/cloudflare-origin-pull-ca.pem;\n"
            "ssl_verify_client on;\n"
            "# Rotate exposed Origin IP and move non-HTTP MX/SSH records to separate dedicated hosts."
        )
    if "cloud cspm" in cat or "cloud iam" in cat or asset_l.startswith(("arn:aws:", "gs://", "projects/", "/subscriptions/")):
        return (
            "# Enforce CIS Cloud Foundations Least-Privilege IAM, Encryption-at-Rest & Public Access Block (Terraform):\n"
            "resource \"aws_s3_account_public_access_block\" \"corp\" {\n"
            "  block_public_acls       = true\n"
            "  block_public_policy     = true\n"
            "  ignore_public_acls      = true\n"
            "  restrict_public_buckets = true\n"
            "}"
        )
    if "healthcare / medical iot" in cat or "dicom" in title or "hl7" in title:
        return (
            "# Enforce Mutual TLS (TLS 1.3 Client Certificates) & Strict AE Title / VLAN Whitelisting:\n"
            "# Orthanc / dcm4chee / Mirth Connect MLLP Configuration:\n"
            "DicomTlsEnabled = true\n"
            "DicomTlsRemoteCertificateRequired = true\n"
            "DicomCheckCalledAet = true"
        )
    if "enterprise erp exposure" in cat or "ajp13" in title or "redfish bmc" in title or "intel amt" in title or "omron fins" in title:
        if "ajp13" in title:
            return (
                "<!-- Disable or Bind Apache Tomcat AJP/1.3 Connector to Loopback with Secret (conf/server.xml): -->\n"
                "<Connector protocol=\"AJP/1.3\" address=\"127.0.0.1\" port=\"8009\" secretRequired=\"true\" secret=\"<STRONG_SECRET>\" />"
            )
        return (
            "# Isolate Out-of-Band BMC / ERP / OT PLC Interface to Dedicated Management VLAN:\n"
            "nft add rule inet filter input tcp dport { 3200, 3299, 5989, 8006, 8089, 9600, 16992, 50000 } ip saddr != 10.250.0.0/24 drop"
        )
    if "3rd-party software cpe audit" in cat or "outdated installed software" in title:
        return (
            "# Upgrade Vulnerable 3rd-Party Enterprise Software via Native Package Manager:\n"
            "winget upgrade --all --silent --accept-package-agreements --accept-source-agreements\n"
            "# macOS Endpoints: brew upgrade && softwareupdate --install --recommended"
        )
    if "database / hypervisor cis posture" in cat or asset_l.startswith(("postgres://", "postgresql://", "mysql://", "mariadb://", "esxi://", "vcenter://", "proxmox://")):
        if asset_l.startswith(("postgres://", "postgresql://")) or "postgresql" in title:
            return (
                "# Enforce CIS PostgreSQL Transport TLS & SCRAM-SHA-256 Hardening (postgresql.conf):\n"
                "ssl = on\n"
                "password_encryption = 'scram-sha-256'\n"
                "log_connections = on\n"
                "log_disconnections = on"
            )
        if asset_l.startswith(("mysql://", "mariadb://")) or "mysql" in title:
            return (
                "# Enforce CIS MySQL/MariaDB Hardening ([mysqld] in my.cnf):\n"
                "local_infile = 0\n"
                "require_secure_transport = ON"
            )
        return (
            "# Apply Vendor Hypervisor Security Patch Baseline (VMware ESXi/vCenter / Proxmox VE):\n"
            "esxcli software profile update -d https://hostupdate.vmware.com/software/VUM/PRODUCTION/main/vmw-depot-index.xml\n"
            "# Proxmox VE: apt-get update && apt-get dist-upgrade -y"
        )

    if asset_l.startswith(("winrm://", "winrms://")) or "windows msrc" in cat or "cis windows" in cat:
        if "windows msrc" in cat or "cumulative" in title:
            return (
                "# Install Missing Microsoft MSRC Cumulative Security Update & Verify Build.UBR:\n"
                "Install-WindowsUpdate -AcceptAll -AutoReboot\n"
                "Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion' -Name CurrentBuild, UBR"
            )
        return (
            "# Enforce CIS Microsoft Windows Server Registry Hardening Baseline:\n"
            "Set-SmbServerConfiguration -EnableSMB1Protocol $false -RequireSecuritySignature $true -Force\n"
            "Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa' -Name 'RunAsPPL' -Value 1 -Type DWord\n"
            "Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa' -Name 'LmCompatibilityLevel' -Value 5 -Type DWord"
        )

    if "ot / ics protocol" in cat:
        return (
            "# Enforce ISA/IEC 62443 Purdue Level 1/2 OT DMZ Segmentation & Protocol Authentication:\n"
            "# 1. Isolate TCP 102/502/1911/2404/4840/20000/44818 & UDP 47808 strictly behind OT Firewall\n"
            "# 2. Enable TIA Portal CPU Full-Protection / CIP Security TLS / OPC-UA Basic256Sha256 SignAndEncrypt"
        )
    if "enterprise printer" in cat or "pjl" in title or ("ipp" in title and "printer" in title):
        return (
            "# Harden Enterprise Network Printer (CUPS IPPS + JetDirect PJL Restriction):\n"
            "# cupsd.conf: DefaultEncryption Required | <Location /printers> AuthType Default; Require valid-user </Location>\n"
            "# Printer EWS: Set PJL Access Password & Restrict TCP/9100 + TCP/631 to Print-Server IP Allowlist"
        )

    if asset_l.startswith(("panos://", "fortios://", "iosxe://", "junos://", "netos://")) or "network os" in cat:
        if asset_l.startswith("fortios://") or "fortios" in title:
            return (
                "# Harden Fortinet FortiOS Management Plane & Apply PSIRT Maintenance Release:\n"
                "config system interface\n"
                "    edit \"wan1\"\n"
                "        set allowaccess ping\n"
                "    next\n"
                "end\n"
                "config system global\n"
                "    set strong-crypto enable\n"
                "    set admin-lockout-threshold 3\n"
                "end"
            )
        if asset_l.startswith("panos://") or "pan-os" in title:
            return (
                "<!-- Harden Palo Alto PAN-OS Management Profile & Enforce Permitted-IP Allowlist -->\n"
                "<interface-management-profile>\n"
                "  <entry name=\"MGMT-STRICT\"><https>yes</https><ssh>yes</ssh><http>no</http><telnet>no</telnet>\n"
                "    <permitted-ip><entry name=\"10.0.0.0/24\"/></permitted-ip>\n"
                "  </entry>\n"
                "</interface-management-profile>"
            )
        if asset_l.startswith("junos://") or "junos" in title:
            return (
                "# Harden Juniper JunOS Management Services & Upgrade to Patched JunOS Release:\n"
                "delete system services telnet\n"
                "delete system services web-management http\n"
                "set system services ssh root-login deny"
            )
        return (
            "! Harden Cisco IOS-XE Control/Management Plane & Upgrade to Patched Train Release:\n"
            "no ip http server\n"
            "no ip http secure-server\n"
            "service password-encryption\n"
            "line vty 0 15\n"
            " transport input ssh"
        )

    if "gitlab" in title and ("version" in title or "cve-2023-7028" in title or "kev" in cat or "devsecops" in cat or "/api/v4/version" in asset_l):
        return (
            "# Upgrade GitLab CE/EE to Patched Release (>= 16.7.2) & Restrict Unauthenticated /api/v4/version:\n"
            "sudo apt-get update && sudo apt-get install --only-upgrade gitlab-ee\n"
            "# Nginx Guard: location = /api/v4/version { allow 10.0.0.0/8; deny all; }"
        )
    if "grafana" in title and ("semver" in title or "health" in title or "cve-2024-9264" in title or "cve-2021-43798" in title or "kev" in cat or "/api/health" in asset_l):
        return (
            "# Upgrade Grafana to Patched Release (>= 10.4.2) & Redact Public Version Metadata in grafana.ini:\n"
            "[security]\n"
            "disable_gravatar = true\n"
            "cookie_secure = true\n"
            "[auth.anonymous]\n"
            "enabled = false"
        )
    if "harbor" in title and ("systeminfo" in title or "cve-2024-22278" in title or "container registry" in cat or "kev" in cat or "/api/v2.0/systeminfo" in asset_l):
        return (
            "# Upgrade Harbor Registry (>= 2.10.2) & Restrict Unauthenticated /api/v2.0/systeminfo at Ingress:\n"
            "# harbor.yml: expose internal system telemetry strictly behind authenticated admin RBAC"
        )
    if "adcs" in title or "certsrv" in title or "/certsrv" in asset_l:
        return (
            "# Harden Microsoft ADCS Web Enrollment (/certsrv/) Against ESC8 NTLM Relay (EPA + HTTPS):\n"
            "Import-Module WebAdministration\n"
            "Set-WebConfigurationProperty -Filter 'system.webServer/security/authentication/windowsAuthentication' "
            "-PSPath 'IIS:\\' -Location 'Default Web Site/CertSrv' -Name 'extendedProtection.tokenChecking' -Value 'Require'\n"
            "Set-WebConfigurationProperty -Filter 'system.webServer/security/access' "
            "-PSPath 'IIS:\\' -Location 'Default Web Site/CertSrv' -Name 'sslFlags' -Value 'Ssl'"
        )
    if "/etc/shadow" in title or "/etc/shadow" in asset_l or "/etc/passwd" in title or "/etc/passwd" in asset_l or "ssh_host_" in title or "cis file permission" in cat:
        return (
            "# Enforce CIS Benchmark POSIX File Ownership & Least-Privilege Mode Bits:\n"
            "sudo chown root:shadow /etc/shadow && sudo chmod 0640 /etc/shadow\n"
            "sudo chown root:root /etc/passwd && sudo chmod 0644 /etc/passwd\n"
            "sudo chown root:root /etc/ssh/ssh_host_*_key 2>/dev/null && sudo chmod 0600 /etc/ssh/ssh_host_*_key 2>/dev/null || true"
        )

    owasp_u = str(finding.get("owasp") or "").strip().upper()
    if (
        cwe != "CWE-74"
        and "indirect prompt" not in title
        and (
            bool(re.search(r"\b(?:ai|llm|llmops|mlops|mcp|rag|agentic)\b", cat))
            or owasp_u.startswith("LLM")
            or "ollama" in title
            or "qdrant" in title
        )
    ):
        if "mcp" in title or "mcp" in cat:
            return (
                "# Bind Local AI/MCP Runtime to Loopback + Enforce OAuth 2.1 Bearer Auth & Strict Origin Validation:\n"
                "OLLAMA_HOST=127.0.0.1:11434\n"
                "# MCP HTTP+SSE (/sse) & Streamable-HTTP (/mcp): validate Origin allowlist & require Authorization: Bearer <OAUTH21_JWT>"
            )
        if "vector" in cat or any(vk in title for vk in ("qdrant", "chroma", "weaviate", "milvus", "meilisearch", "typesense", "vespa", "marqo", "lancedb")):
            return (
                "# Enforce Mandatory RAG Vector Store Authentication & TLS Transport (OWASP LLM08:2025):\n"
                "OLLAMA_HOST=127.0.0.1:11434\n"
                "# Qdrant: service.api_key | ChromaDB: CHROMA_SERVER_AUTHN_CREDENTIALS | Weaviate: AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED=false\n"
                "# Milvus: common.security.authorizationEnabled=true | Meilisearch: MEILI_MASTER_KEY | Typesense: --api-key"
            )
        if "airflow" in title:
            return (
                "# Enforce Authenticated Session / OAuth2 Backend on Apache Airflow REST API (airflow.cfg):\n"
                "[api]\n"
                "auth_backends = airflow.api.auth.backend.session,airflow.api.auth.backend.kerberos_auth"
            )
        if "agentic" in cat or any(ak in title for ak in ("langflow", "flowise", "comfyui", "autogen", "anythingllm", "dify")):
            return (
                "# Lock Down Agentic Workflow Builder & Disable Unauthenticated Auto-Login (OWASP LLM06:2025):\n"
                "LANGFLOW_AUTO_LOGIN=false\n"
                "FLOWISE_USERNAME=<ADMIN_USER>\n"
                "FLOWISE_PASSWORD=<STRONG_SECRET>\n"
                "# ComfyUI / AutoGen Studio: --listen 127.0.0.1 behind corporate SSO / mTLS proxy"
            )
        return (
            "# Bind AI / MLOps / Inference Runtime to Loopback + Enforce API-Key / OAuth2 Ingress (OWASP LLM06/LLM10:2025):\n"
            "OLLAMA_HOST=127.0.0.1:11434  # vLLM / SGLang / Llama.cpp: --api-key <STRONG_TOKEN> --host 127.0.0.1\n"
            "# Nginx / Envoy AI Gateway Guard: if ($http_authorization = '') { return 401; }"
        )

    if (
        "hydration / rsc" in title
        or "rsc prop" in title
        or "prop over-serialization" in title
        or "prop over-exposure" in title
        or "spa hydration prop exposure" in cat
    ):
        return (
            "// Prevent Server Secrets & ORM Fields from Crossing the RSC / SSR Client Boundary:\n"
            "import 'server-only';\n"
            "const safeUserDto = { id: user.id, displayName: user.displayName }; // Never pass raw ORM row or process.env secrets to Client Components"
        )
    if (
        "next.js server action" in title
        or "next.js server-action" in title
        or "privileged next.js server-action" in title
        or "next-action" in title
        or "next.js server action" in cat
        or "next.js server-action" in cat
    ):
        return (
            "// Enforce Session & RBAC Ownership in middleware.ts AND Inside Every 'use server' Action:\n"
            "'use server';\n"
            "const session = await auth();\n"
            "if (!session?.user) throw new Error('Unauthorized');\n"
            "const record = await db.resource.findFirst({ where: { id: inputId, ownerId: session.user.id } });"
        )

    sys_daemons = (
        "openssh", "apache2", "apache http", "httpd", "nginx", "exim", "postfix", "dovecot",
        "vsftpd", "proftpd", "mariadb", "postgresql", "redis", "memcached",
        "bind9", "haproxy", "passive host ip cve",
    )
    if any(sd in title for sd in sys_daemons) or (
        bool(re.search(r"\bapache\b", title))
        and not any(non_h in title for non_h in ("airflow", "activemq", "ofbiz", "solr", "kafka", "spark", "flink", "superset"))
    ):
        pkg_n = (
            "openssh-server"
            if "openssh" in title
            else ("apache2" if ("apache" in title or "httpd" in title) else ("nginx" if "nginx" in title else "<package>"))
        )
        return (
            "# Apply Distro Security Backport Update (Debian/Ubuntu or RHEL/RPM):\n"
            f"sudo apt-get update && sudo apt-get install --only-upgrade {pkg_n}\n"
            f"# RHEL/Rocky/Alma: sudo dnf upgrade --security {pkg_n}"
        )

    if cwe == "CWE-525" or "cache-key discrepancy" in title or "cache key discrepancy" in cat or "vary: origin" in title or "static suffix" in title:
        return (
            "# Pin Canonical Forwarding Headers at Edge & Enforce Explicit Vary / Private Cache-Control:\n"
            "proxy_set_header Host $host;\n"
            "proxy_set_header X-Forwarded-Host $host;\n"
            "proxy_set_header X-Forwarded-Prefix \"\";\n"
            "proxy_set_header X-Forwarded-Scheme $scheme;\n"
            "add_header Vary \"Accept-Encoding, Origin, X-Forwarded-Host\" always;\n"
            "# Dynamic/authenticated routes: add_header Cache-Control \"private, no-store\" always;"
        )
    if cwe == "CWE-89" or "sql injection" in title:
        return (
            "# Parameterized Query Fix (Zero SQL Concatenation):\n"
            "cursor.execute('SELECT id, role FROM accounts WHERE id = %s', (account_id,))"
        )
    if cwe == "CWE-78" or "command injection" in title:
        return (
            "# Safe Subprocess Array Execution (No Shell Interpolation):\n"
            "subprocess.run(['/usr/bin/tool', '--id', str(safe_id)], shell=False, check=True)"
        )
    if "trpc" in title or "trpc" in cat:
        return (
            "// Replace publicProcedure with Session-Verified protectedProcedure & Tenant Filter:\n"
            "export const getInvoice = protectedProcedure.input(z.object({ id: z.string() }))\n"
            "  .query(({ ctx, input }) => ctx.db.invoice.findFirstOrThrow({ where: { id: input.id, userId: ctx.session.user.id } }));"
        )
    if "grpc-web" in title or "grpc-web" in cat:
        return (
            "// Enforce gRPC Unary Auth Interceptor & Disable ServerReflection in Production:\n"
            "grpc.NewServer(grpc.UnaryInterceptor(requireAuthAndTenantInterceptor))\n"
            "// Remove reflection.Register(grpcServer) outside local development environments"
        )
    if (
        cwe == "CWE-79"
        or "xss" in title
        or ("reflection" in title and cwe not in ("CWE-94", "CWE-95", "CWE-470", "CWE-917") and "unsafe reflection" not in title and "class.forname" not in title)
    ):
        return (
            "/* Contextual Output Encoding + CSP */\n"
            "element.textContent = untrustedInput;\n"
            "Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self';"
        )
    if cwe == "CWE-208" or "timing" in title:
        return (
            "# Constant-Time Secret / HMAC Digest Verification:\n"
            "import hmac\n"
            "if not hmac.compare_digest(expected_sig.encode(), provided_sig.encode()):\n"
            "    raise PermissionError('Invalid signature')"
        )
    if cwe == "CWE-362" or "toctou" in title or bool(re.search(r"\brace\b", title)):
        return (
            "-- Atomic Row-Level Balance Guard (Prevents Double-Spend Race):\n"
            "UPDATE wallets SET balance = balance - :amt WHERE user_id = :uid AND balance >= :amt;"
        )
    if cwe in ("CWE-353", "CWE-829") or "subresource integrity" in title or "external script" in title:
        return (
            "<!-- Pin Trusted CDN Script with Subresource Integrity (SRI) & Remove Unregistered Domains -->\n"
            "<script src=\"https://cdn.example.org/lib.min.js\" "
            "integrity=\"sha384-<BASE64_SHA384>\" crossorigin=\"anonymous\"></script>"
        )
    if cwe == "CWE-350" or "broken-link" in cat or "external reference" in cat:
        return (
            "# Audit & Remove Unregistered External Social / Organization Links in Templates:\n"
            "# Reserve official @org / @handle accounts or replace stale external hrefs."
        )
    if cwe == "CWE-330" or "csp nonce" in title:
        return (
            "# Generate Per-Request Cryptographic CSP Nonce (Never Cache or Hardcode):\n"
            "nonce = secrets.token_urlsafe(16)\n"
            "response.headers['Content-Security-Policy'] = f\"script-src 'self' 'nonce-{nonce}'; object-src 'none'\""
        )
    if cwe == "CWE-352" or ("oauth2" in title and "state" in title):
        return (
            "# Enforce Per-Request Cryptographic OAuth2 'state' & PKCE S256:\n"
            "state = secrets.token_urlsafe(24)\n"
            "session['oauth_state'] = state  # Verify hmac.compare_digest on callback"
        )
    if cwe in ("CWE-427", "CWE-494", "CWE-506") or "lifecycle hook" in title or "dependency confusion" in title:
        return (
            "# Lock Supply-Chain Registry & Disable Install Scripts in CI:\n"
            "npm ci --ignore-scripts\n"
            "pip install --index-url https://pypi.internal.example/simple --require-hashes -r requirements.txt"
        )
    if cwe in ("CWE-915", "CWE-770") or "additionalproperties" in title or "maxitems" in title:
        return (
            "# Strict DTO Schema Validation (Reject Unknown Fields & Bound Arrays):\n"
            "{\"type\": \"object\", \"additionalProperties\": false, \"properties\": {\"items\": {\"type\": \"array\", \"maxItems\": 100}}}"
        )
    if cwe == "CWE-732" or "bucket" in title or "cloud storage" in cat:
        return (
            "# Enforce S3 / Cloud Bucket Block-Public-Access & Private ACLs:\n"
            "aws s3api put-public-access-block --bucket <bucket> "
            "--public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"
        )
    if cwe in ("CWE-1188", "CWE-636") or "fail-open" in title:
        return (
            "# Fail-Secure Configuration (Refuse Startup on Missing Secret & Enforce Strict Default):\n"
            "JWT_SECRET = os.environ['JWT_SECRET']  # Raises KeyError if unset\n"
            "VERIFY_SSL = os.getenv('VERIFY_SSL', 'true').lower() in ('true', '1', 'yes')"
        )
    if cwe in ("CWE-74", "CWE-77") or "prompt" in title:
        return (
            "# Isolate Untrusted Event Data & Enforce Read-Only Agent Permissions:\n"
            "permissions:\n  contents: read\n# Never interpolate ${{ github.event.issue.body }} into AI prompt inputs"
        )
    if "clusterrolebinding" in title or "rbac" in cat:
        return (
            "# Remove Wildcard / Anonymous cluster-admin ClusterRoleBinding & Scope via Namespace RoleBinding:\n"
            "kubectl delete clusterrolebinding <overpermissive-binding>\n"
            "# kube-apiserver: --anonymous-auth=false --authorization-mode=Node,RBAC"
        )
    if "iac" in cat or cwe == "CWE-250" or "kubernetes" in title or "container" in title:
        return (
            "securityContext:\n"
            "  runAsNonRoot: true\n"
            "  privileged: false\n"
            "  allowPrivilegeEscalation: false\n"
            "  capabilities: { drop: [\"ALL\"] }"
        )
    if cwe in ("CWE-300", "CWE-345") or "smb signing" in title:
        return (
            "# Enforce Mandatory SMBv3 Signing & Disable Legacy SMBv1:\n"
            "Set-SmbServerConfiguration -RequireSecuritySignature $true -EnableSMB1Protocol $false -Force\n"
            "# Samba smb.conf: server signing = mandatory | server min protocol = SMB2_10"
        )
    if cwe == "CWE-327" and "ssh" in title:
        return (
            "# Harden OpenSSH (>= 9.6 Strict-KEX CVE-2023-48795) in /etc/ssh/sshd_config:\n"
            "KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp256\n"
            "Ciphers aes256-gcm@openssh.com,aes128-gcm@openssh.com\n"
            "MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com"
        )
    if cwe == "CWE-298" or "expiring" in title or "expired ssl" in title:
        return (
            "# Renew X.509 Certificate & Enable Automated ACME / Certbot Renewal Timer:\n"
            "sudo certbot renew --force-renewal && sudo systemctl enable --now certbot.timer"
        )
    if cwe == "CWE-406" or "monlist" in title or "memcached" in title and "udp" in title:
        return (
            "# Disable Unauthenticated UDP Reflection / Amplification Listeners:\n"
            "# Memcached: -U 0 -l 127.0.0.1\n"
            "# NTP ntp.conf: disable monitor\nrestrict default kod nomodify notrap nopeer noquery"
        )
    if "cleartext legacy service" in title or "ftp" in title or "telnet" in title:
        return (
            "# Disable Legacy Cleartext FTP/Telnet & Enforce SFTP (SSH Subsystem):\n"
            "sudo systemctl disable --now vsftpd proftpd inetd.socket 2>/dev/null || true\n"
            "sudo ufw deny 21/tcp && sudo ufw deny 23/tcp"
        )
    if cwe == "CWE-1392" or "snmp" in title:
        return (
            "# Disable SNMPv1/v2c Default Communities & Enforce SNMPv3 USM authPriv (SHA-256 + AES-128):\n"
            "no snmp-server community public\n"
            "snmp-server group SECOPS v3 priv\n"
            "snmp-server user snmp_poller SECOPS v3 auth sha <STRONG_AUTH_KEY> priv aes 128 <STRONG_PRIV_KEY>"
        )
    if cwe == "CWE-436" or "proxy routing" in cat or "path-normalization" in title:
        return (
            "# Align Edge Proxy & Upstream URI Canonicalization and Enforce AuthZ in Application Router:\n"
            "merge_slashes on;\n"
            "proxy_set_header X-Original-URL \"\";\n"
            "proxy_set_header X-Rewrite-URL \"\";\n"
            "if ($request_uri ~* \"(\\.\\.|;|%2e|%3b)\") { return 400; }"
        )
    if "jose / jwks" in cat or "public jwks" in title:
        return (
            "# Export Public-Only JWK Parameters (RSA >= 2048-bit or ES256/EdDSA; Never Serialize 'd'/'p'/'q'/'k'):\n"
            "PUBLIC_JWK_ALLOW = {'kty', 'kid', 'use', 'alg', 'n', 'e', 'crv', 'x', 'y'}\n"
            "safe_jwk = {k: v for k, v in jwk_dict.items() if k in PUBLIC_JWK_ALLOW}"
        )
    if cwe != "CWE-601" and "redirect_uri" not in title and (
        "oauth2 / oidc configuration" in cat
        or "oauth2 / oidc transport" in cat
        or "pkce s256" in title
        or "implicit flow" in title
        or "cleartext http transport" in title
    ):
        return (
            "# Enforce OAuth 2.1 Authorization Code + PKCE S256 Over HTTPS Only (Disable Implicit Token Flow):\n"
            "OAUTH2_CONFIG = {'response_types_supported': ['code'], 'code_challenge_methods_supported': ['S256'], 'require_https': True}"
        )
    if cwe in ("CWE-319", "CWE-326", "CWE-327", "CWE-328", "CWE-295", "CWE-522", "CWE-759", "CWE-916") or "tls" in title:
        return (
            "ssl_protocols TLSv1.2 TLSv1.3;\n"
            "add_header Strict-Transport-Security \"max-age=63072000; includeSubDomains; preload\" always;"
        )
    if cwe in ("CWE-330", "CWE-338") or "prng" in title or "math.random" in title or "math/rand" in title:
        return (
            "# Replace Non-Cryptographic PRNG with CSPRNG for Security Tokens:\n"
            "token = secrets.token_urlsafe(32)  # Go: crypto/rand.Read | Java: SecureRandom | JS: crypto.randomBytes"
        )
    if cwe == "CWE-611" or "xml parser configuration posture" in cat or "xxe" in title or "xml external" in title:
        return (
            "# Disable External XML Schema / Network URI Resolution Before Parsing:\n"
            "parser = etree.XMLParser(resolve_entities=False, no_network=True, dtd_validation=False)\n"
            "# Java JAXP: factory.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, \"\");"
        )
    if cwe in ("CWE-90", "CWE-643", "CWE-943") or "ldap" in title or "xpath" in title or "nosql" in title:
        return (
            "# Enforce Strict Filter Escaping / Parameterized Query Operators:\n"
            "safe_filter = escape_filter_chars(user_input)  # MongoDB: enforce str(user_input) scalar cast"
        )
    if cwe in ("CWE-1333", "CWE-1321", "CWE-113") or "redos" in title or "prototype pollution" in title:
        return (
            "# Reject Dynamic Regex / Unsanitized Object Merge Keys / CRLF Header Characters:\n"
            "re.escape(untrusted_pattern)  # JS merge: block '__proto__', 'constructor', 'prototype'"
        )
    if cwe in ("CWE-917", "CWE-1336") or "template expression" in title or "ssti" in title or "spel" in title or "ognl" in title:
        return (
            "# Pass Untrusted Input as Bound Context (SimpleEvaluationContext), Never Expression/Template Source:\n"
            "EvaluationContext ctx = SimpleEvaluationContext.forReadOnlyDataBinding().build();\n"
            "# Flask/Jinja2: render_template('profile.html', display_name=untrusted_input)"
        )
    if cwe == "CWE-470" or "class.forname" in title or "unsafe reflection" in title:
        return (
            "// Restrict Dynamic Class Loading Strictly to an Explicit Allowlist (CWE-470):\n"
            "if (!ALLOWED_PLUGIN_CLASSES.contains(className)) { throw new SecurityException(\"Blocked class\"); }\n"
            "Class<?> cls = Class.forName(className, false, Thread.currentThread().getContextClassLoader());"
        )
    if cwe == "CWE-918" or "outbound egress posture" in cat or "ssrf" in title or "request forgery" in title:
        return (
            "# Enforce Outbound Host Allowlist & Block Loopback / Private / Link-Local / IMDS IPs:\n"
            "parsed = urllib.parse.urlsplit(target_url)\n"
            "if parsed.scheme != 'https' or parsed.hostname not in ALLOWED_UPSTREAM_HOSTS:\n"
            "    raise PermissionError('Untrusted outbound destination blocked')"
        )
    if cwe in ("CWE-22", "CWE-73", "CWE-98") or "path traversal" in title or "file inclusion" in title:
        return (
            "# Canonicalize & Confine File Path Strictly Within Base Directory:\n"
            "safe_path = (BASE_STORAGE_DIR / os.path.basename(untrusted_name)).resolve()\n"
            "if not safe_path.is_relative_to(BASE_STORAGE_DIR.resolve()):\n"
            "    raise PermissionError('Path traversal blocked')"
        )
    if cwe == "CWE-502" or "deserialization" in title:
        return (
            "# Replace Unsafe Native Object Deserialization with Schema-Validated Safe Parsers:\n"
            "payload = yaml.safe_load(untrusted_stream)  # Or json.loads(...) with strict DTO validation"
        )
    if cwe in ("CWE-1385", "CWE-346", "CWE-644") or "websocket" in title or "x-forwarded-host" in title:
        return (
            "# Enforce Strict Origin & Host Allowlist on Handshake / Proxy Layer:\n"
            "if request.headers.get('Origin') not in ALLOWED_ORIGINS:\n"
            "    return Response(status=403)\n"
            "USE_X_FORWARDED_HOST = False"
        )
    if cwe in ("CWE-693", "CWE-749") or "http trace" in title:
        return (
            "# Disable Diagnostic HTTP TRACE/TRACK Methods on Web Server / Proxy:\n"
            "TraceEnable Off  # Apache\n"
            "if ($request_method = TRACE) { return 405; }  # Nginx"
        )
    if cwe == "CWE-444" or "framing" in title or "transfer-encoding" in title or "cache poisoning" in title:
        return (
            "# Enforce Strict RFC 9112 HTTP/1.1 Framing & Reject Ambiguous CL+TE:\n"
            "ignore_invalid_headers on;\n"
            "proxy_http_version 1.1;\n"
            "proxy_set_header Connection \"\";"
        )
    if cwe == "CWE-862":
        return (
            "# Enforce Explicit Server-Side Authorization & Policy Check (CWE-862):\n"
            "if not current_user.is_authenticated or not policy.can_access(current_user, resource):\n"
            "    raise PermissionError('403 Forbidden: Missing required authorization')"
        )
    if cwe in ("CWE-639", "CWE-285", "CWE-863") or "bola" in title or "bfla" in title:
        return (
            "# Enforce Object Ownership & Role Guard on Every Resource Query:\n"
            "record = db.query(Order).filter_by(id=order_id, owner_id=current_user.id).first_or_404()"
        )
    if cwe == "CWE-915" or "bopla" in title or "mass-assignment" in title or "mass assignment" in title:
        return (
            "# Enforce Strict DTO Field Allowlist & Block Privileged Property Binding (CWE-915):\n"
            "ALLOWED_UPDATE_FIELDS = {'title', 'description'}\n"
            "clean_dto = {k: v for k, v in payload.items() if k in ALLOWED_UPDATE_FIELDS}"
        )
    if cwe in (
        "CWE-119", "CWE-120", "CWE-121", "CWE-122", "CWE-125", "CWE-129", "CWE-131",
        "CWE-134", "CWE-190", "CWE-193", "CWE-242", "CWE-415", "CWE-416", "CWE-467",
        "CWE-476", "CWE-676", "CWE-787",
    ) and "authenticated package audit" not in cat:
        return (
            "/* Enforce Destination Capacity, Element sizeof(T), & Array Upper-Bound Checks: */\n"
            "if (idx < 0 || (size_t)idx >= (sizeof(dst) / sizeof(dst[0]))) { return -1; }\n"
            "snprintf(dst, sizeof(dst), \"%s\", untrusted_input);"
        )
    if cwe in ("CWE-252", "CWE-377", "CWE-732"):
        return (
            "/* Check Privileged Return Codes & Enforce Restrictive 0600 File Permissions: */\n"
            "int fd = mkostemp(tmpl, O_CLOEXEC);\n"
            "if (fd < 0 || fchmod(fd, 0600) != 0) { abort(); }"
        )
    if cwe in ("CWE-614", "CWE-1004") or "cookie" in title:
        return (
            "# Enforce Secure, HttpOnly, and SameSite Attributes on All Session Cookies:\n"
            "Set-Cookie: __Host-sid=<token>; Path=/; Secure; HttpOnly; SameSite=Lax"
        )
    if cwe in ("CWE-200", "CWE-359"):
        if "webview" in title:
            return (
                "// Disable Cross-Origin File & Universal URL Access in Mobile WebViews:\n"
                "webView.settings.allowFileAccess = false\n"
                "webView.settings.allowUniversalAccessFromFileURLs = false"
            )
        return (
            "# Strip Internal Secrets, Password Hashes & Raw PII via Explicit View-DTO Projection:\n"
            "public_dto = UserPublicView(id=user.id, display_name=user.display_name)"
        )
    if cwe == "CWE-521" or ("directory" in title and "password" in title):
        return (
            "# Enforce Enterprise Domain Password & Account Lockout Policy (GPO):\n"
            "Set-ADDefaultDomainPasswordPolicy -Identity <domain> -MinPasswordLength 14 -LockoutThreshold 5 -ComplexityEnabled $true"
        )
    if cwe == "CWE-601" or "redirect_uri" in title or "open redirect" in title:
        return (
            "# Enforce Exact-Match Redirect URI Allowlist:\n"
            "if redirect_uri not in client.registered_redirect_uris:\n"
            "    return Response('invalid_redirect_uri', status=400)"
        )
    if cwe in ("CWE-347", "CWE-501", "CWE-613", "CWE-312") or "jwt" in title or "trust boundary" in title:
        return (
            "# Verify JWT with Strict Algorithm Allowlist, Trusted JWKS & Mandatory Expiration:\n"
            "jwt.decode(token, public_key, algorithms=['RS256', 'EdDSA'], options={'require': ['exp', 'iss', 'sub']})"
        )
    if cwe in ("CWE-94", "CWE-95") or any(k in title for k in ("code injection", "groovy", "mvel", "scriptengine", "stringsubstitutor", "jdbc", "jmx")):
        return (
            "// Eliminate dynamic code/script evaluation & untrusted JDBC/JMX URL parameters:\n"
            "// 1. Disable script/DNS/URL interpolators: new StringSubstitutor(safeMap) (never createInterpolator()).\n"
            "// 2. Replace GroovyShell/MVEL/ScriptEngine.eval(userCode) with an allowlisted strategy Map.\n"
            "// 3. Construct JDBC URLs from static config properties and reject `;`, `autoDeserialize`, `init=`, `socketFactory`."
        )
    if cwe in ("CWE-306", "CWE-287") or "unauthenticated" in title or "oidc" in title:
        return (
            "# Enforce Authentication Middleware & OAuth 2.1 PKCE S256:\n"
            "@require_authenticated_role('member')\n"
            "def protected_handler(request): ...\n"
            "# OIDC: code_challenge_methods_supported = ['S256']"
        )
    if "iam" in title and cwe == "CWE-269":
        return (
            "# Replace Wildcard IAM Policy with Least-Privilege Scoped Actions & ExternalId:\n"
            "{\"Effect\": \"Allow\", \"Action\": [\"s3:GetObject\"], \"Resource\": \"arn:aws:s3:::app-bucket/*\"}"
        )
    if "authenticated package audit" in cat or cwe in ("CWE-269", "CWE-787"):
        return (
            "# Apply Distro Security Backport Update (Debian/Ubuntu or RHEL/RPM):\n"
            "sudo apt-get update && sudo apt-get install --only-upgrade <package>\n"
            "# RHEL/Rocky/Alma: sudo dnf upgrade --security <package>"
        )
    if "nvt v3" in cat or "appliance build-train" in cat or "enterprise gateway" in cat:
        return (
            "# 1. Apply Vendor Security Release Train & Verify Signed Firmware Checksum:\n"
            "#    Schedule maintenance window to upgrade appliance to the vendor-patched train.\n"
            "# 2. Restrict Management & VPN Admin Plane Ingress (Zero-Trust / mTLS):\n"
            "nft add rule inet filter input tcp dport { 443, 8443, 10443 } ip saddr != @mgmt_bastion_cidr drop"
        )
    if cwe in ("CWE-1104", "CWE-1395") or "sca" in cat or "dependencies" in title or "outdated" in title:
        return (
            "# Upgrade Pinned Dependency & Gate CI Pipeline:\n"
            "pip install --upgrade <package> && pip-audit --strict"
        )
    return str(finding.get("remediation") or "Apply vendor security hardening baseline.")


def build_offline_host_playbook(
    host: str,
    ip: str,
    ports: list[int],
    http_urls: list[str],
    findings: list[dict[str, Any]],
) -> str:
    """Generates a deterministic, 100% offline verification playbook for a target host."""
    clean_h = (_clean_shell_text(host or ip) or "target.local").lstrip("-") or "target.local"
    clean_ip = (_clean_shell_text(ip or clean_h) or clean_h).lstrip("-") or clean_h
    qh = shlex.quote(clean_h)
    qip = shlex.quote(clean_ip)
    pset = set(ports or [])
    lines = ["--- 100% OFFLINE DIAGNOSTIC & VERIFICATION PLAYBOOK ---"]
    lines.append(f"# DNS & Origin Tekshiruvi:\ndig +short A AAAA CNAME TXT {qh}")
    if http_urls:
        u0 = shlex.quote(_clean_shell_text(http_urls[0]))
        lines.append(f"# HTTP Security Headers & TLS Sertifikat Tekshiruvi:\ncurl -i -s -k -m 8 -- {u0} | head -n 25")
    if 443 in pset or 8443 in pset:
        tp = 443 if 443 in pset else 8443
        q_tls = shlex.quote(f"{_bracket_host(clean_h)}:{tp}")
        lines.append(f"openssl s_client -connect {q_tls} -servername {qh} </dev/null 2>/dev/null | openssl x509 -noout -subject -issuer -dates")
    if 22 in pset:
        lines.append(f"# SSH KEX & Banner Auditi:\nssh -vvv -o BatchMode=yes -o ConnectTimeout=4 -- {qip} 2>&1 | grep -iE 'remote software|kex'")
    if 445 in pset or 139 in pset:
        lines.append(f"# SMB Null-Session & Signing Tekshiruvi:\nsmbclient -N -L //{qip}")
    if 389 in pset or 3268 in pset or 636 in pset:
        lp = 389 if 389 in pset else (3268 if 3268 in pset else 636)
        lsch = "ldaps" if lp == 636 else "ldap"
        lines.append(
            f"# Active Directory RootDSE, MachineAccountQuota & ADCS PKI Tekshiruvi:\n"
            f"ldapsearch -x -H {shlex.quote(f'{lsch}://{_bracket_host(clean_ip)}:{lp}')} -b '' -s base namingContexts domainFunctionality\n"
            f"curl -i -s -k -m 5 -- {shlex.quote(f'http://{_bracket_host(clean_h)}/certsrv/certfnsh.asp')} | head -n 15"
        )
    if 88 in pset:
        lines.append(f"# Kerberos v5 KDC (88/tcp) Xizmat Tekshiruvi:\nnc -vz -w 3 -- {qip} 88")
    if 5985 in pset or 5986 in pset:
        wp = 5986 if 5986 in pset else 5985
        lines.append("# WinRM NTLMSSP Type-2 OS/Domain Fingerprinting:\n" + build_safe_reproducer({"asset": f"{_bracket_host(clean_ip)}:{wp}", "title": "WinRM"}))
    for db_p, lbl in ((6379, "Redis"), (5432, "PostgreSQL"), (8123, "ClickHouse"), (9200, "Elasticsearch"), (11434, "Ollama AI"), (6333, "Qdrant Vector DB"), (2375, "Docker API"), (6443, "Kubernetes API")):
        if db_p in pset:
            lines.append(f"# {lbl} ({db_p}/tcp) Read-Only Tekshiruvi:\n" + build_safe_reproducer({"asset": f"{_bracket_host(clean_ip)}:{db_p}", "title": lbl}))
    if findings:
        lines.append("# Tasdiqlangan Topilmalar Reproducerlari:")
        for f_it in findings[:5]:
            safe_sev = _clean_shell_text(f_it.get("severity") or "Medium")
            safe_t = _clean_shell_text(f_it.get("title") or "Finding")
            lines.append(f"# [{safe_sev}] {safe_t}\n{build_safe_reproducer(f_it)}")
    return "\n".join(lines)
