//go:build ignore
// DEADHAND C++17 ABI v1000 Static .rodata Shard 2
// SPDX-License-Identifier: MIT
#include "deadhand_nvt_rodata.hpp"
#include <algorithm>
#include <cstring>
#include <mutex>
#include <vector>
namespace deadhand_rodata {
static const NativeNvtSpec kNativeNvtPart2[] = {
    {
        "NVT-KEV-CVE-2024-50302",
        "Linux Kernel (CVE-2024-50302) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/kernel/version", 200,
        "\"kernel\"", "\"linux\"",
        "tech/stack=kernel"
    },
    {
        "NVT-KEV-CVE-2024-4885",
        "Progress WhatsUp Gold (CVE-2024-4885) KEV Surface & Version Metadata E"
        "xposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-22",
        "/api/v1/whatsup-gold/version", 200,
        "\"whatsup-gold\"", "\"progress\"",
        "tech/stack=whatsup\\-gold"
    },
    {
        "NVT-KEV-CVE-2018-8639",
        "Microsoft Windows (CVE-2018-8639) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2022-43769",
        "Hitachi Vantara Pentaho Business Analytics (BA) Server (CVE-2022-43769"
        ") KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/pentaho-business-analytics-ba-server/version", 200,
        "\"pentaho-business-analytics-ba-server\"", "\"hitachi-vantara\"",
        "tech/stack=pentaho\\-business\\-analytics\\-ba\\-server"
    },
    {
        "NVT-KEV-CVE-2022-43939",
        "Hitachi Vantara Pentaho Business Analytics (BA) Server (CVE-2022-43939"
        ") KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/pentaho-business-analytics-ba-server/version", 200,
        "\"pentaho-business-analytics-ba-server\"", "\"hitachi-vantara\"",
        "tech/stack=pentaho\\-business\\-analytics\\-ba\\-server"
    },
    {
        "NVT-KEV-CVE-2023-20118",
        "Cisco Small Business RV Series Routers (CVE-2023-20118) KEV Surface & "
        "Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/small-business-rv-series-routers/version", 200,
        "\"small-business-rv-series-routers\"", "\"cisco\"",
        "tech/stack=small\\-business\\-rv\\-series\\-routers"
    },
    {
        "NVT-KEV-CVE-2023-34192",
        "Synacor Zimbra Collaboration Suite (ZCS) (CVE-2023-34192) KEV Surface "
        "& Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-79",
        "/api/v1/zimbra-collaboration-suite-zcs/version", 200,
        "\"zimbra-collaboration-suite-zcs\"", "\"synacor\"",
        "tech/stack=zimbra\\-collaboration\\-suite\\-zcs"
    },
    {
        "NVT-KEV-CVE-2024-49035",
        "Microsoft Partner Center (CVE-2024-49035) KEV Surface & Version Metada"
        "ta Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-284",
        "/api/v1/partner-center/version", 200,
        "\"partner-center\"", "\"microsoft\"",
        "tech/stack=partner\\-center"
    },
    {
        "NVT-KEV-CVE-2024-20953",
        "Oracle Agile Product Lifecycle Management (PLM) (CVE-2024-20953) KEV S"
        "urface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-502",
        "/api/v1/agile-product-lifecycle-management-p/version", 200,
        "\"agile-product-lifecycle-management-p\"", "\"oracle\"",
        "tech/stack=agile\\-product\\-lifecycle\\-management\\-p"
    },
    {
        "NVT-KEV-CVE-2017-3066",
        "Adobe ColdFusion (CVE-2017-3066) KEV Surface & Version Metadata Exposu"
        "re",
        "CISA KEV Exposure Posture", "High", 88, "CWE-502",
        "/api/v1/coldfusion/version", 200,
        "\"coldfusion\"", "\"adobe\"",
        "tech/stack=coldfusion"
    },
    {
        "NVT-KEV-CVE-2025-24989",
        "Microsoft Power Pages (CVE-2025-24989) KEV Surface & Version Metadata "
        "Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-284",
        "/api/v1/power-pages/version", 200,
        "\"power-pages\"", "\"microsoft\"",
        "tech/stack=power\\-pages"
    },
    {
        "NVT-KEV-CVE-2025-0111",
        "Palo Alto Networks PAN-OS (CVE-2025-0111) KEV Surface & Version Metada"
        "ta Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/pan-os/version", 200,
        "\"pan-os\"", "\"palo-alto-networks\"",
        "tech/stack=pan\\-os"
    },
    {
        "NVT-KEV-CVE-2025-23209",
        "Craft CMS Craft CMS (CVE-2025-23209) KEV Surface & Version Metadata Ex"
        "posure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-94",
        "/api/v1/craft-cms/version", 200,
        "\"craft-cms\"", "\"craft-cms\"",
        "tech/stack=craft\\-cms"
    },
    {
        "NVT-KEV-CVE-2025-0108",
        "Palo Alto Networks PAN-OS (CVE-2025-0108) KEV Surface & Version Metada"
        "ta Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-306",
        "/api/v1/pan-os/version", 200,
        "\"pan-os\"", "\"palo-alto-networks\"",
        "tech/stack=pan\\-os"
    },
    {
        "NVT-KEV-CVE-2024-53704",
        "SonicWall SonicOS (CVE-2024-53704) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-287",
        "/api/v1/sonicos/version", 200,
        "\"sonicos\"", "\"sonicwall\"",
        "tech/stack=sonicos"
    },
    {
        "NVT-KEV-CVE-2024-57727",
        "SimpleHelp SimpleHelp (CVE-2024-57727) KEV Surface & Version Metadata "
        "Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-22",
        "/api/v1/simplehelp/version", 200,
        "\"simplehelp\"", "\"simplehelp\"",
        "tech/stack=simplehelp"
    },
    {
        "NVT-KEV-CVE-2025-24200",
        "Apple iOS and iPadOS (CVE-2025-24200) KEV Surface & Version Metadata E"
        "xposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-284",
        "/api/v1/ios-and-ipados/version", 200,
        "\"ios-and-ipados\"", "\"apple\"",
        "tech/stack=ios\\-and\\-ipados"
    },
    {
        "NVT-KEV-CVE-2024-41710",
        "Mitel SIP Phones (CVE-2024-41710) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/sip-phones/version", 200,
        "\"sip-phones\"", "\"mitel\"",
        "tech/stack=sip\\-phones"
    },
    {
        "NVT-KEV-CVE-2024-40891",
        "Zyxel DSL CPE Devices (CVE-2024-40891) KEV Surface & Version Metadata "
        "Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/dsl-cpe-devices/version", 200,
        "\"dsl-cpe-devices\"", "\"zyxel\"",
        "tech/stack=dsl\\-cpe\\-devices"
    },
    {
        "NVT-KEV-CVE-2024-40890",
        "Zyxel DSL CPE Devices (CVE-2024-40890) KEV Surface & Version Metadata "
        "Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/dsl-cpe-devices/version", 200,
        "\"dsl-cpe-devices\"", "\"zyxel\"",
        "tech/stack=dsl\\-cpe\\-devices"
    },
    {
        "NVT-KEV-CVE-2025-21418",
        "Microsoft Windows (CVE-2025-21418) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2025-21391",
        "Microsoft Windows (CVE-2025-21391) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2025-0994",
        "Trimble Cityworks (CVE-2025-0994) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-502",
        "/api/v1/cityworks/version", 200,
        "\"cityworks\"", "\"trimble\"",
        "tech/stack=cityworks"
    },
    {
        "NVT-KEV-CVE-2020-15069",
        "Sophos XG Firewall (CVE-2020-15069) KEV Surface & Version Metadata Exp"
        "osure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/xg-firewall/version", 200,
        "\"xg-firewall\"", "\"sophos\"",
        "tech/stack=xg\\-firewall"
    },
    {
        "NVT-KEV-CVE-2020-29574",
        "Sophos CyberoamOS (CVE-2020-29574) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-89",
        "/api/v1/cyberoamos/version", 200,
        "\"cyberoamos\"", "\"sophos\"",
        "tech/stack=cyberoamos"
    },
    {
        "NVT-KEV-CVE-2024-21413",
        "Microsoft Office Outlook (CVE-2024-21413) KEV Surface & Version Metada"
        "ta Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/office-outlook/version", 200,
        "\"office-outlook\"", "\"microsoft\"",
        "tech/stack=office\\-outlook"
    },
    {
        "NVT-KEV-CVE-2022-23748",
        "Audinate Dante Discovery (CVE-2022-23748) KEV Surface & Version Metada"
        "ta Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/dante-discovery/version", 200,
        "\"dante-discovery\"", "\"audinate\"",
        "tech/stack=dante\\-discovery"
    },
    {
        "NVT-KEV-CVE-2025-0411",
        "7-Zip 7-Zip (CVE-2025-0411) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/7-zip/version", 200,
        "\"7-zip\"", "\"7-zip\"",
        "tech/stack=7\\-zip"
    },
    {
        "NVT-KEV-CVE-2024-53104",
        "Linux Kernel (CVE-2024-53104) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/kernel/version", 200,
        "\"kernel\"", "\"linux\"",
        "tech/stack=kernel"
    },
    {
        "NVT-KEV-CVE-2018-19410",
        "Paessler PRTG Network Monitor (CVE-2018-19410) KEV Surface & Version M"
        "etadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/prtg-network-monitor/version", 200,
        "\"prtg-network-monitor\"", "\"paessler\"",
        "tech/stack=prtg\\-network\\-monitor"
    },
    {
        "NVT-KEV-CVE-2018-9276",
        "Paessler PRTG Network Monitor (CVE-2018-9276) KEV Surface & Version Me"
        "tadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/prtg-network-monitor/version", 200,
        "\"prtg-network-monitor\"", "\"paessler\"",
        "tech/stack=prtg\\-network\\-monitor"
    },
    {
        "NVT-KEV-CVE-2024-29059",
        "Microsoft .NET Framework (CVE-2024-29059) KEV Surface & Version Metada"
        "ta Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/net-framework/version", 200,
        "\"net-framework\"", "\"microsoft\"",
        "tech/stack=net\\-framework"
    },
    {
        "NVT-KEV-CVE-2024-45195",
        "Apache OFBiz (CVE-2024-45195) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/ofbiz/version", 200,
        "\"ofbiz\"", "\"apache\"",
        "tech/stack=ofbiz"
    },
    {
        "NVT-KEV-CVE-2025-24085",
        "Apple Multiple Products (CVE-2025-24085) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"apple\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2025-23006",
        "SonicWall SMA1000 Appliances (CVE-2025-23006) KEV Surface & Version Me"
        "tadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-502",
        "/api/v1/sma1000-appliances/version", 200,
        "\"sma1000-appliances\"", "\"sonicwall\"",
        "tech/stack=sma1000\\-appliances"
    },
    {
        "NVT-KEV-CVE-2020-11023",
        "JQuery JQuery (CVE-2020-11023) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-79",
        "/api/v1/jquery/version", 200,
        "\"jquery\"", "\"jquery\"",
        "tech/stack=jquery"
    },
    {
        "NVT-KEV-CVE-2024-50603",
        "Aviatrix Controllers (CVE-2024-50603) KEV Surface & Version Metadata E"
        "xposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/controllers/version", 200,
        "\"controllers\"", "\"aviatrix\"",
        "tech/stack=controllers"
    },
    {
        "NVT-KEV-CVE-2025-21335",
        "Microsoft Windows (CVE-2025-21335) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2025-21334",
        "Microsoft Windows (CVE-2025-21334) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2025-21333",
        "Microsoft Windows (CVE-2025-21333) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2024-55591",
        "Fortinet FortiOS and FortiProxy (CVE-2024-55591) KEV Surface & Version"
        " Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-287",
        "/api/v1/fortios-and-fortiproxy/version", 200,
        "\"fortios-and-fortiproxy\"", "\"fortinet\"",
        "tech/stack=fortios\\-and\\-fortiproxy"
    },
    {
        "NVT-KEV-CVE-2023-48365",
        "Qlik Sense (CVE-2023-48365) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/sense/version", 200,
        "\"sense\"", "\"qlik\"",
        "tech/stack=sense"
    },
    {
        "NVT-KEV-CVE-2024-12686",
        "BeyondTrust Privileged Remote Access (PRA) and Remote Support (RS) (CV"
        "E-2024-12686) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/privileged-remote-access-pra-and-rem/version", 200,
        "\"privileged-remote-access-pra-and-rem\"", "\"beyondtrust\"",
        "tech/stack=privileged\\-remote\\-access\\-pra\\-and\\-rem"
    },
    {
        "NVT-KEV-CVE-2025-0282",
        "Ivanti Connect Secure, Policy Secure, and ZTA Gateways (CVE-2025-0282)"
        " KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/connect-secure-policy-secure-and-zta/version", 200,
        "\"connect-secure-policy-secure-and-zta\"", "\"ivanti\"",
        "tech/stack=connect\\-secure\\-policy\\-secure\\-and\\-zta"
    },
    {
        "NVT-KEV-CVE-2020-2883",
        "Oracle WebLogic Server (CVE-2020-2883) KEV Surface & Version Metadata "
        "Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/weblogic-server/version", 200,
        "\"weblogic-server\"", "\"oracle\"",
        "tech/stack=weblogic\\-server"
    },
    {
        "NVT-KEV-CVE-2024-55550",
        "Mitel MiCollab (CVE-2024-55550) KEV Surface & Version Metadata Exposur"
        "e",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-22",
        "/api/v1/micollab/version", 200,
        "\"micollab\"", "\"mitel\"",
        "tech/stack=micollab"
    },
    {
        "NVT-KEV-CVE-2024-41713",
        "Mitel MiCollab (CVE-2024-41713) KEV Surface & Version Metadata Exposur"
        "e",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-22",
        "/api/v1/micollab/version", 200,
        "\"micollab\"", "\"mitel\"",
        "tech/stack=micollab"
    },
    {
        "NVT-KEV-CVE-2024-3393",
        "Palo Alto Networks PAN-OS (CVE-2024-3393) KEV Surface & Version Metada"
        "ta Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/pan-os/version", 200,
        "\"pan-os\"", "\"palo-alto-networks\"",
        "tech/stack=pan\\-os"
    },
    {
        "NVT-KEV-CVE-2021-44207",
        "Acclaim Systems USAHERDS (CVE-2021-44207) KEV Surface & Version Metada"
        "ta Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-798",
        "/api/v1/usaherds/version", 200,
        "\"usaherds\"", "\"acclaim-systems\"",
        "tech/stack=usaherds"
    },
    {
        "NVT-KEV-CVE-2024-12356",
        "BeyondTrust Privileged Remote Access (PRA) and Remote Support (RS) (CV"
        "E-2024-12356) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/privileged-remote-access-pra-and-rem/version", 200,
        "\"privileged-remote-access-pra-and-rem\"", "\"beyondtrust\"",
        "tech/stack=privileged\\-remote\\-access\\-pra\\-and\\-rem"
    },
    {
        "NVT-KEV-CVE-2021-40407",
        "Reolink RLC-410W IP Camera (CVE-2021-40407) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/rlc-410w-ip-camera/version", 200,
        "\"rlc-410w-ip-camera\"", "\"reolink\"",
        "tech/stack=rlc\\-410w\\-ip\\-camera"
    },
    {
        "NVT-KEV-CVE-2019-11001",
        "Reolink Multiple IP Cameras (CVE-2019-11001) KEV Surface & Version Met"
        "adata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/multiple-ip-cameras/version", 200,
        "\"multiple-ip-cameras\"", "\"reolink\"",
        "tech/stack=multiple\\-ip\\-cameras"
    },
    {
        "NVT-KEV-CVE-2022-23227",
        "NUUO NVRmini2 Devices (CVE-2022-23227) KEV Surface & Version Metadata "
        "Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-306",
        "/api/v1/nvrmini2-devices/version", 200,
        "\"nvrmini2-devices\"", "\"nuuo\"",
        "tech/stack=nvrmini2\\-devices"
    },
    {
        "NVT-KEV-CVE-2018-14933",
        "NUUO NVRmini Devices (CVE-2018-14933) KEV Surface & Version Metadata E"
        "xposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/nvrmini-devices/version", 200,
        "\"nvrmini-devices\"", "\"nuuo\"",
        "tech/stack=nvrmini\\-devices"
    },
    {
        "NVT-KEV-CVE-2024-55956",
        "Cleo Multiple Products (CVE-2024-55956) KEV Surface & Version Metadata"
        " Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"cleo\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2024-35250",
        "Microsoft Windows (CVE-2024-35250) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2024-20767",
        "Adobe ColdFusion (CVE-2024-20767) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-284",
        "/api/v1/coldfusion/version", 200,
        "\"coldfusion\"", "\"adobe\"",
        "tech/stack=coldfusion"
    },
    {
        "NVT-KEV-CVE-2024-50623",
        "Cleo Multiple Products (CVE-2024-50623) KEV Surface & Version Metadata"
        " Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"cleo\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2024-49138",
        "Microsoft Windows (CVE-2024-49138) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2024-51378",
        "CyberPersons CyberPanel (CVE-2024-51378) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/cyberpanel/version", 200,
        "\"cyberpanel\"", "\"cyberpersons\"",
        "tech/stack=cyberpanel"
    },
    {
        "NVT-KEV-CVE-2024-11667",
        "Zyxel Multiple Firewalls (CVE-2024-11667) KEV Surface & Version Metada"
        "ta Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-22",
        "/api/v1/multiple-firewalls/version", 200,
        "\"multiple-firewalls\"", "\"zyxel\"",
        "tech/stack=multiple\\-firewalls"
    },
    {
        "NVT-KEV-CVE-2024-11680",
        "ProjectSend ProjectSend (CVE-2024-11680) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-287",
        "/api/v1/projectsend/version", 200,
        "\"projectsend\"", "\"projectsend\"",
        "tech/stack=projectsend"
    },
    {
        "NVT-KEV-CVE-2023-45727",
        "North Grid Proself (CVE-2023-45727) KEV Surface & Version Metadata Exp"
        "osure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/proself/version", 200,
        "\"proself\"", "\"north-grid\"",
        "tech/stack=proself"
    },
    {
        "NVT-KEV-CVE-2023-28461",
        "Array Networks AG/vxAG ArrayOS (CVE-2023-28461) KEV Surface & Version "
        "Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-306",
        "/api/v1/ag-vxag-arrayos/version", 200,
        "\"ag-vxag-arrayos\"", "\"array-networks\"",
        "tech/stack=ag\\-vxag\\-arrayos"
    },
    {
        "NVT-KEV-CVE-2024-21287",
        "Oracle Agile Product Lifecycle Management (PLM) (CVE-2024-21287) KEV S"
        "urface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-284",
        "/api/v1/agile-product-lifecycle-management-p/version", 200,
        "\"agile-product-lifecycle-management-p\"", "\"oracle\"",
        "tech/stack=agile\\-product\\-lifecycle\\-management\\-p"
    },
    {
        "NVT-KEV-CVE-2024-44309",
        "Apple Multiple Products (CVE-2024-44309) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-79",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"apple\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2024-44308",
        "Apple Multiple Products (CVE-2024-44308) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"apple\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2024-38813",
        "VMware vCenter Server (CVE-2024-38813) KEV Surface & Version Metadata "
        "Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/vcenter-server/version", 200,
        "\"vcenter-server\"", "\"vmware\"",
        "tech/stack=vcenter\\-server"
    },
    {
        "NVT-KEV-CVE-2024-38812",
        "VMware vCenter Server (CVE-2024-38812) KEV Surface & Version Metadata "
        "Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/vcenter-server/version", 200,
        "\"vcenter-server\"", "\"vmware\"",
        "tech/stack=vcenter\\-server"
    },
    {
        "NVT-KEV-CVE-2024-9474",
        "Palo Alto Networks PAN-OS (CVE-2024-9474) KEV Surface & Version Metada"
        "ta Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-78",
        "/api/v1/pan-os/version", 200,
        "\"pan-os\"", "\"palo-alto-networks\"",
        "tech/stack=pan\\-os"
    },
    {
        "NVT-KEV-CVE-2024-0012",
        "Palo Alto Networks PAN-OS (CVE-2024-0012) KEV Surface & Version Metada"
        "ta Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-306",
        "/api/v1/pan-os/version", 200,
        "\"pan-os\"", "\"palo-alto-networks\"",
        "tech/stack=pan\\-os"
    },
    {
        "NVT-KEV-CVE-2024-1212",
        "Progress Kemp LoadMaster (CVE-2024-1212) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/kemp-loadmaster/version", 200,
        "\"kemp-loadmaster\"", "\"progress\"",
        "tech/stack=kemp\\-loadmaster"
    },
    {
        "NVT-KEV-CVE-2024-9465",
        "Palo Alto Networks Expedition (CVE-2024-9465) KEV Surface & Version Me"
        "tadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-89",
        "/api/v1/expedition/version", 200,
        "\"expedition\"", "\"palo-alto-networks\"",
        "tech/stack=expedition"
    },
    {
        "NVT-KEV-CVE-2024-9463",
        "Palo Alto Networks Expedition (CVE-2024-9463) KEV Surface & Version Me"
        "tadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/expedition/version", 200,
        "\"expedition\"", "\"palo-alto-networks\"",
        "tech/stack=expedition"
    },
    {
        "NVT-KEV-CVE-2021-26086",
        "Atlassian Jira Server and Data Center (CVE-2021-26086) KEV Surface & V"
        "ersion Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-22",
        "/api/v1/jira-server-and-data-center/version", 200,
        "\"jira-server-and-data-center\"", "\"atlassian\"",
        "tech/stack=jira\\-server\\-and\\-data\\-center"
    },
    {
        "NVT-KEV-CVE-2014-2120",
        "Cisco Adaptive Security Appliance (ASA) (CVE-2014-2120) KEV Surface & "
        "Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-79",
        "/api/v1/adaptive-security-appliance-asa/version", 200,
        "\"adaptive-security-appliance-asa\"", "\"cisco\"",
        "tech/stack=adaptive\\-security\\-appliance\\-asa"
    },
    {
        "NVT-KEV-CVE-2021-41277",
        "Metabase Metabase (CVE-2021-41277) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-200",
        "/api/v1/metabase/version", 200,
        "\"metabase\"", "\"metabase\"",
        "tech/stack=metabase"
    },
    {
        "NVT-KEV-CVE-2024-43451",
        "Microsoft Windows (CVE-2024-43451) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2024-49039",
        "Microsoft Windows (CVE-2024-49039) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-287",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2019-16278",
        "Nostromo nhttpd (CVE-2019-16278) KEV Surface & Version Metadata Exposu"
        "re",
        "CISA KEV Exposure Posture", "High", 88, "CWE-22",
        "/api/v1/nhttpd/version", 200,
        "\"nhttpd\"", "\"nostromo\"",
        "tech/stack=nhttpd"
    },
    {
        "NVT-KEV-CVE-2024-51567",
        "CyberPersons CyberPanel (CVE-2024-51567) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/cyberpanel/version", 200,
        "\"cyberpanel\"", "\"cyberpersons\"",
        "tech/stack=cyberpanel"
    },
    {
        "NVT-KEV-CVE-2024-43093",
        "Android Framework (CVE-2024-43093) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/framework/version", 200,
        "\"framework\"", "\"android\"",
        "tech/stack=framework"
    },
    {
        "NVT-KEV-CVE-2024-5910",
        "Palo Alto Networks Expedition (CVE-2024-5910) KEV Surface & Version Me"
        "tadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-306",
        "/api/v1/expedition/version", 200,
        "\"expedition\"", "\"palo-alto-networks\"",
        "tech/stack=expedition"
    },
    {
        "NVT-KEV-CVE-2024-8956",
        "PTZOptics PT30X-SDI/NDI Cameras (CVE-2024-8956) KEV Surface & Version "
        "Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-287",
        "/api/v1/pt30x-sdi-ndi-cameras/version", 200,
        "\"pt30x-sdi-ndi-cameras\"", "\"ptzoptics\"",
        "tech/stack=pt30x\\-sdi\\-ndi\\-cameras"
    },
    {
        "NVT-KEV-CVE-2024-8957",
        "PTZOptics PT30X-SDI/NDI Cameras (CVE-2024-8957) KEV Surface & Version "
        "Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/pt30x-sdi-ndi-cameras/version", 200,
        "\"pt30x-sdi-ndi-cameras\"", "\"ptzoptics\"",
        "tech/stack=pt30x\\-sdi\\-ndi\\-cameras"
    },
    {
        "NVT-KEV-CVE-2024-37383",
        "Roundcube Webmail (CVE-2024-37383) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-79",
        "/api/v1/webmail/version", 200,
        "\"webmail\"", "\"roundcube\"",
        "tech/stack=webmail"
    },
    {
        "NVT-KEV-CVE-2024-20481",
        "Cisco Adaptive Security Appliance (ASA) and Firepower Threat Defense ("
        "FTD) (CVE-2024-20481) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/adaptive-security-appliance-asa-and-/version", 200,
        "\"adaptive-security-appliance-asa-and-\"", "\"cisco\"",
        "tech/stack=adaptive\\-security\\-appliance\\-asa\\-and\\-"
    },
    {
        "NVT-KEV-CVE-2024-47575",
        "Fortinet FortiManager (CVE-2024-47575) KEV Surface & Version Metadata "
        "Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-306",
        "/api/v1/fortimanager/version", 200,
        "\"fortimanager\"", "\"fortinet\"",
        "tech/stack=fortimanager"
    },
    {
        "NVT-KEV-CVE-2024-38094",
        "Microsoft SharePoint (CVE-2024-38094) KEV Surface & Version Metadata E"
        "xposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-502",
        "/api/v1/sharepoint/version", 200,
        "\"sharepoint\"", "\"microsoft\"",
        "tech/stack=sharepoint"
    },
    {
        "NVT-KEV-CVE-2024-9537",
        "ScienceLogic SL1 (CVE-2024-9537) KEV Surface & Version Metadata Exposu"
        "re",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/sl1/version", 200,
        "\"sl1\"", "\"sciencelogic\"",
        "tech/stack=sl1"
    },
    {
        "NVT-KEV-CVE-2024-40711",
        "Veeam Backup & Replication (CVE-2024-40711) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-502",
        "/api/v1/backup-replication/version", 200,
        "\"backup-replication\"", "\"veeam\"",
        "tech/stack=backup\\-replication"
    },
    {
        "NVT-KEV-CVE-2024-28987",
        "SolarWinds Web Help Desk (CVE-2024-28987) KEV Surface & Version Metada"
        "ta Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-798",
        "/api/v1/web-help-desk/version", 200,
        "\"web-help-desk\"", "\"solarwinds\"",
        "tech/stack=web\\-help\\-desk"
    },
    {
        "NVT-KEV-CVE-2024-9680",
        "Mozilla Firefox (CVE-2024-9680) KEV Surface & Version Metadata Exposur"
        "e",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/firefox/version", 200,
        "\"firefox\"", "\"mozilla\"",
        "tech/stack=firefox"
    },
    {
        "NVT-KEV-CVE-2024-30088",
        "Microsoft Windows (CVE-2024-30088) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2024-9380",
        "Ivanti Cloud Services Appliance (CSA) (CVE-2024-9380) KEV Surface & Ve"
        "rsion Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/cloud-services-appliance-csa/version", 200,
        "\"cloud-services-appliance-csa\"", "\"ivanti\"",
        "tech/stack=cloud\\-services\\-appliance\\-csa"
    },
    {
        "NVT-KEV-CVE-2024-9379",
        "Ivanti Cloud Services Appliance (CSA) (CVE-2024-9379) KEV Surface & Ve"
        "rsion Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-89",
        "/api/v1/cloud-services-appliance-csa/version", 200,
        "\"cloud-services-appliance-csa\"", "\"ivanti\"",
        "tech/stack=cloud\\-services\\-appliance\\-csa"
    },
    {
        "NVT-KEV-CVE-2024-23113",
        "Fortinet Multiple Products (CVE-2024-23113) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"fortinet\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2024-43573",
        "Microsoft Windows (CVE-2024-43573) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-79",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2024-43572",
        "Microsoft Windows (CVE-2024-43572) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2024-43047",
        "Qualcomm Multiple Chipsets (CVE-2024-43047) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/multiple-chipsets/version", 200,
        "\"multiple-chipsets\"", "\"qualcomm\"",
        "tech/stack=multiple\\-chipsets"
    },
    {
        "NVT-KEV-CVE-2024-45519",
        "Synacor Zimbra Collaboration Suite (ZCS) (CVE-2024-45519) KEV Surface "
        "& Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-284",
        "/api/v1/zimbra-collaboration-suite-zcs/version", 200,
        "\"zimbra-collaboration-suite-zcs\"", "\"synacor\"",
        "tech/stack=zimbra\\-collaboration\\-suite\\-zcs"
    },
    {
        "NVT-KEV-CVE-2024-29824",
        "Ivanti Endpoint Manager (EPM) (CVE-2024-29824) KEV Surface & Version M"
        "etadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-89",
        "/api/v1/endpoint-manager-epm/version", 200,
        "\"endpoint-manager-epm\"", "\"ivanti\"",
        "tech/stack=endpoint\\-manager\\-epm"
    },
    {
        "NVT-KEV-CVE-2019-0344",
        "SAP Commerce Cloud (CVE-2019-0344) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-502",
        "/api/v1/commerce-cloud/version", 200,
        "\"commerce-cloud\"", "\"sap\"",
        "tech/stack=commerce\\-cloud"
    },
    {
        "NVT-KEV-CVE-2020-15415",
        "DrayTek Multiple Vigor Routers (CVE-2020-15415) KEV Surface & Version "
        "Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/multiple-vigor-routers/version", 200,
        "\"multiple-vigor-routers\"", "\"draytek\"",
        "tech/stack=multiple\\-vigor\\-routers"
    },
    {
        "NVT-KEV-CVE-2023-25280",
        "D-Link DIR-820 Router (CVE-2023-25280) KEV Surface & Version Metadata "
        "Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/dir-820-router/version", 200,
        "\"dir-820-router\"", "\"d-link\"",
        "tech/stack=dir\\-820\\-router"
    },
    {
        "NVT-KEV-CVE-2024-7593",
        "Ivanti Virtual Traffic Manager (CVE-2024-7593) KEV Surface & Version M"
        "etadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-287",
        "/api/v1/virtual-traffic-manager/version", 200,
        "\"virtual-traffic-manager\"", "\"ivanti\"",
        "tech/stack=virtual\\-traffic\\-manager"
    },
    {
        "NVT-KEV-CVE-2024-8963",
        "Ivanti Cloud Services Appliance (CSA) (CVE-2024-8963) KEV Surface & Ve"
        "rsion Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-22",
        "/api/v1/cloud-services-appliance-csa/version", 200,
        "\"cloud-services-appliance-csa\"", "\"ivanti\"",
        "tech/stack=cloud\\-services\\-appliance\\-csa"
    },
    {
        "NVT-KEV-CVE-2020-14644",
        "Oracle WebLogic Server (CVE-2020-14644) KEV Surface & Version Metadata"
        " Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/weblogic-server/version", 200,
        "\"weblogic-server\"", "\"oracle\"",
        "tech/stack=weblogic\\-server"
    },
    {
        "NVT-KEV-CVE-2022-21445",
        "Oracle ADF Faces (CVE-2022-21445) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-502",
        "/api/v1/adf-faces/version", 200,
        "\"adf-faces\"", "\"oracle\"",
        "tech/stack=adf\\-faces"
    },
    {
        "NVT-KEV-CVE-2020-0618",
        "Microsoft SQL Server (CVE-2020-0618) KEV Surface & Version Metadata Ex"
        "posure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-502",
        "/api/v1/sql-server/version", 200,
        "\"sql-server\"", "\"microsoft\"",
        "tech/stack=sql\\-server"
    },
    {
        "NVT-KEV-CVE-2024-27348",
        "Apache HugeGraph-Server (CVE-2024-27348) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-284",
        "/api/v1/hugegraph-server/version", 200,
        "\"hugegraph-server\"", "\"apache\"",
        "tech/stack=hugegraph\\-server"
    },
    {
        "NVT-KEV-CVE-2014-0502",
        "Adobe Flash Player (CVE-2014-0502) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/flash-player/version", 200,
        "\"flash-player\"", "\"adobe\"",
        "tech/stack=flash\\-player"
    },
    {
        "NVT-KEV-CVE-2013-0648",
        "Adobe Flash Player (CVE-2013-0648) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/flash-player/version", 200,
        "\"flash-player\"", "\"adobe\"",
        "tech/stack=flash\\-player"
    },
    {
        "NVT-KEV-CVE-2013-0643",
        "Adobe Flash Player (CVE-2013-0643) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/flash-player/version", 200,
        "\"flash-player\"", "\"adobe\"",
        "tech/stack=flash\\-player"
    },
    {
        "NVT-KEV-CVE-2014-0497",
        "Adobe Flash Player (CVE-2014-0497) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/flash-player/version", 200,
        "\"flash-player\"", "\"adobe\"",
        "tech/stack=flash\\-player"
    },
    {
        "NVT-KEV-CVE-2024-6670",
        "Progress WhatsUp Gold (CVE-2024-6670) KEV Surface & Version Metadata E"
        "xposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-89",
        "/api/v1/whatsup-gold/version", 200,
        "\"whatsup-gold\"", "\"progress\"",
        "tech/stack=whatsup\\-gold"
    },
    {
        "NVT-KEV-CVE-2024-43461",
        "Microsoft Windows (CVE-2024-43461) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2024-8190",
        "Ivanti Cloud Services Appliance (CVE-2024-8190) KEV Surface & Version "
        "Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/cloud-services-appliance/version", 200,
        "\"cloud-services-appliance\"", "\"ivanti\"",
        "tech/stack=cloud\\-services\\-appliance"
    },
    {
        "NVT-KEV-CVE-2024-38217",
        "Microsoft Windows (CVE-2024-38217) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2024-38014",
        "Microsoft Windows (CVE-2024-38014) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-284",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2024-38226",
        "Microsoft Publisher (CVE-2024-38226) KEV Surface & Version Metadata Ex"
        "posure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/publisher/version", 200,
        "\"publisher\"", "\"microsoft\"",
        "tech/stack=publisher"
    },
    {
        "NVT-KEV-CVE-2024-40766",
        "SonicWall SonicOS (CVE-2024-40766) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-284",
        "/api/v1/sonicos/version", 200,
        "\"sonicos\"", "\"sonicwall\"",
        "tech/stack=sonicos"
    },
    {
        "NVT-KEV-CVE-2017-1000253",
        "Linux Kernel (CVE-2017-1000253) KEV Surface & Version Metadata Exposur"
        "e",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/kernel/version", 200,
        "\"kernel\"", "\"linux\"",
        "tech/stack=kernel"
    },
    {
        "NVT-KEV-CVE-2016-3714",
        "ImageMagick ImageMagick (CVE-2016-3714) KEV Surface & Version Metadata"
        " Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/imagemagick/version", 200,
        "\"imagemagick\"", "\"imagemagick\"",
        "tech/stack=imagemagick"
    },
    {
        "NVT-KEV-CVE-2024-7262",
        "Kingsoft WPS Office (CVE-2024-7262) KEV Surface & Version Metadata Exp"
        "osure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-22",
        "/api/v1/wps-office/version", 200,
        "\"wps-office\"", "\"kingsoft\"",
        "tech/stack=wps\\-office"
    },
    {
        "NVT-KEV-CVE-2021-20124",
        "DrayTek VigorConnect (CVE-2021-20124) KEV Surface & Version Metadata E"
        "xposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-22",
        "/api/v1/vigorconnect/version", 200,
        "\"vigorconnect\"", "\"draytek\"",
        "tech/stack=vigorconnect"
    },
    {
        "NVT-KEV-CVE-2021-20123",
        "DrayTek VigorConnect (CVE-2021-20123) KEV Surface & Version Metadata E"
        "xposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-22",
        "/api/v1/vigorconnect/version", 200,
        "\"vigorconnect\"", "\"draytek\"",
        "tech/stack=vigorconnect"
    },
    {
        "NVT-KEV-CVE-2024-7965",
        "Google Chromium V8 (CVE-2024-7965) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/chromium-v8/version", 200,
        "\"chromium-v8\"", "\"google\"",
        "tech/stack=chromium\\-v8"
    },
    {
        "NVT-KEV-CVE-2024-38856",
        "Apache OFBiz (CVE-2024-38856) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-284",
        "/api/v1/ofbiz/version", 200,
        "\"ofbiz\"", "\"apache\"",
        "tech/stack=ofbiz"
    },
    {
        "NVT-KEV-CVE-2024-7971",
        "Google Chromium V8 (CVE-2024-7971) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/chromium-v8/version", 200,
        "\"chromium-v8\"", "\"google\"",
        "tech/stack=chromium\\-v8"
    },
    {
        "NVT-KEV-CVE-2024-39717",
        "Versa Director (CVE-2024-39717) KEV Surface & Version Metadata Exposur"
        "e",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/director/version", 200,
        "\"director\"", "\"versa\"",
        "tech/stack=director"
    },
    {
        "NVT-KEV-CVE-2021-31196",
        "Microsoft Exchange Server (CVE-2021-31196) KEV Surface & Version Metad"
        "ata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/exchange-server/version", 200,
        "\"exchange-server\"", "\"microsoft\"",
        "tech/stack=exchange\\-server"
    },
    {
        "NVT-KEV-CVE-2022-0185",
        "Linux Kernel (CVE-2022-0185) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/kernel/version", 200,
        "\"kernel\"", "\"linux\"",
        "tech/stack=kernel"
    },
    {
        "NVT-KEV-CVE-2021-33045",
        "Dahua IP Camera Firmware (CVE-2021-33045) KEV Surface & Version Metada"
        "ta Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-287",
        "/api/v1/ip-camera-firmware/version", 200,
        "\"ip-camera-firmware\"", "\"dahua\"",
        "tech/stack=ip\\-camera\\-firmware"
    },
    {
        "NVT-KEV-CVE-2021-33044",
        "Dahua IP Camera Firmware (CVE-2021-33044) KEV Surface & Version Metada"
        "ta Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-287",
        "/api/v1/ip-camera-firmware/version", 200,
        "\"ip-camera-firmware\"", "\"dahua\"",
        "tech/stack=ip\\-camera\\-firmware"
    },
    {
        "NVT-KEV-CVE-2024-23897",
        "Jenkins Jenkins Command Line Interface (CLI) (CVE-2024-23897) KEV Surf"
        "ace & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/jenkins-command-line-interface-cli/version", 200,
        "\"jenkins-command-line-interface-cli\"", "\"jenkins\"",
        "tech/stack=jenkins\\-command\\-line\\-interface\\-cli"
    },
    {
        "NVT-KEV-CVE-2024-28986",
        "SolarWinds Web Help Desk (CVE-2024-28986) KEV Surface & Version Metada"
        "ta Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-502",
        "/api/v1/web-help-desk/version", 200,
        "\"web-help-desk\"", "\"solarwinds\"",
        "tech/stack=web\\-help\\-desk"
    },
    {
        "NVT-KEV-CVE-2024-38107",
        "Microsoft Windows (CVE-2024-38107) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2024-38106",
        "Microsoft Windows (CVE-2024-38106) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2024-38193",
        "Microsoft Windows (CVE-2024-38193) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2024-38213",
        "Microsoft Windows (CVE-2024-38213) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2024-38178",
        "Microsoft Windows (CVE-2024-38178) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2024-38189",
        "Microsoft Project (CVE-2024-38189) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/project/version", 200,
        "\"project\"", "\"microsoft\"",
        "tech/stack=project"
    },
    {
        "NVT-KEV-CVE-2024-32113",
        "Apache OFBiz (CVE-2024-32113) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-22",
        "/api/v1/ofbiz/version", 200,
        "\"ofbiz\"", "\"apache\"",
        "tech/stack=ofbiz"
    },
    {
        "NVT-KEV-CVE-2024-36971",
        "Android Kernel (CVE-2024-36971) KEV Surface & Version Metadata Exposur"
        "e",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/kernel/version", 200,
        "\"kernel\"", "\"android\"",
        "tech/stack=kernel"
    },
    {
        "NVT-KEV-CVE-2018-0824",
        "Microsoft Windows (CVE-2018-0824) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-502",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2024-37085",
        "VMware ESXi (CVE-2024-37085) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/esxi/version", 200,
        "\"esxi\"", "\"vmware\"",
        "tech/stack=esxi"
    },
    {
        "NVT-KEV-CVE-2023-45249",
        "Acronis Cyber Infrastructure (ACI) (CVE-2023-45249) KEV Surface & Vers"
        "ion Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/cyber-infrastructure-aci/version", 200,
        "\"cyber-infrastructure-aci\"", "\"acronis\"",
        "tech/stack=cyber\\-infrastructure\\-aci"
    },
    {
        "NVT-KEV-CVE-2024-5217",
        "ServiceNow Utah, Vancouver, and Washington DC Now Platform (CVE-2024-5"
        "217) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/utah-vancouver-and-washington-dc-now/version", 200,
        "\"utah-vancouver-and-washington-dc-now\"", "\"servicenow\"",
        "tech/stack=utah\\-vancouver\\-and\\-washington\\-dc\\-now"
    },
    {
        "NVT-KEV-CVE-2024-4879",
        "ServiceNow Utah, Vancouver, and Washington DC Now Platform (CVE-2024-4"
        "879) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/utah-vancouver-and-washington-dc-now/version", 200,
        "\"utah-vancouver-and-washington-dc-now\"", "\"servicenow\"",
        "tech/stack=utah\\-vancouver\\-and\\-washington\\-dc\\-now"
    },
    {
        "NVT-KEV-CVE-2024-39891",
        "Twilio Authy (CVE-2024-39891) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/authy/version", 200,
        "\"authy\"", "\"twilio\"",
        "tech/stack=authy"
    },
    {
        "NVT-KEV-CVE-2012-4792",
        "Microsoft Internet Explorer (CVE-2012-4792) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/internet-explorer/version", 200,
        "\"internet-explorer\"", "\"microsoft\"",
        "tech/stack=internet\\-explorer"
    },
    {
        "NVT-KEV-CVE-2022-22948",
        "VMware vCenter Server (CVE-2022-22948) KEV Surface & Version Metadata "
        "Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/vcenter-server/version", 200,
        "\"vcenter-server\"", "\"vmware\"",
        "tech/stack=vcenter\\-server"
    },
    {
        "NVT-KEV-CVE-2024-28995",
        "SolarWinds Serv-U (CVE-2024-28995) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-22",
        "/api/v1/serv-u/version", 200,
        "\"serv-u\"", "\"solarwinds\"",
        "tech/stack=serv\\-u"
    },
    {
        "NVT-KEV-CVE-2024-34102",
        "Adobe Commerce and Magento Open Source (CVE-2024-34102) KEV Surface & "
        "Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/commerce-and-magento-open-source/version", 200,
        "\"commerce-and-magento-open-source\"", "\"adobe\"",
        "tech/stack=commerce\\-and\\-magento\\-open\\-source"
    },
    {
        "NVT-KEV-CVE-2024-36401",
        "OSGeo GeoServer (CVE-2024-36401) KEV Surface & Version Metadata Exposu"
        "re",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/geoserver/version", 200,
        "\"geoserver\"", "\"osgeo\"",
        "tech/stack=geoserver"
    },
    {
        "NVT-KEV-CVE-2024-23692",
        "Rejetto HTTP File Server (CVE-2024-23692) KEV Surface & Version Metada"
        "ta Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/http-file-server/version", 200,
        "\"http-file-server\"", "\"rejetto\"",
        "tech/stack=http\\-file\\-server"
    },
    {
        "NVT-KEV-CVE-2024-38080",
        "Microsoft Windows (CVE-2024-38080) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2024-38112",
        "Microsoft Windows (CVE-2024-38112) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2024-20399",
        "Cisco NX-OS (CVE-2024-20399) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/nx-os/version", 200,
        "\"nx-os\"", "\"cisco\"",
        "tech/stack=nx\\-os"
    },
    {
        "NVT-KEV-CVE-2020-13965",
        "Roundcube Webmail (CVE-2020-13965) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/webmail/version", 200,
        "\"webmail\"", "\"roundcube\"",
        "tech/stack=webmail"
    },
    {
        "NVT-KEV-CVE-2022-2586",
        "Linux Kernel (CVE-2022-2586) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/kernel/version", 200,
        "\"kernel\"", "\"linux\"",
        "tech/stack=kernel"
    },
    {
        "NVT-KEV-CVE-2022-24816",
        "OSGeo JAI-EXT (CVE-2022-24816) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-94",
        "/api/v1/jai-ext/version", 200,
        "\"jai-ext\"", "\"osgeo\"",
        "tech/stack=jai\\-ext"
    },
    {
        "NVT-KEV-CVE-2024-4358",
        "Progress Telerik Report Server (CVE-2024-4358) KEV Surface & Version M"
        "etadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-287",
        "/api/v1/telerik-report-server/version", 200,
        "\"telerik-report-server\"", "\"progress\"",
        "tech/stack=telerik\\-report\\-server"
    },
    {
        "NVT-KEV-CVE-2024-26169",
        "Microsoft Windows (CVE-2024-26169) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-284",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2024-32896",
        "Android Pixel (CVE-2024-32896) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/pixel/version", 200,
        "\"pixel\"", "\"android\"",
        "tech/stack=pixel"
    },
    {
        "NVT-KEV-CVE-2024-4577",
        "PHP Group PHP (CVE-2024-4577) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-78",
        "/api/v1/php/version", 200,
        "\"php\"", "\"php-group\"",
        "tech/stack=php"
    },
    {
        "NVT-KEV-CVE-2024-4610",
        "Arm Mali GPU Kernel Driver (CVE-2024-4610) KEV Surface & Version Metad"
        "ata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/mali-gpu-kernel-driver/version", 200,
        "\"mali-gpu-kernel-driver\"", "\"arm\"",
        "tech/stack=mali\\-gpu\\-kernel\\-driver"
    },
    {
        "NVT-KEV-CVE-2017-3506",
        "Oracle WebLogic Server (CVE-2017-3506) KEV Surface & Version Metadata "
        "Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/weblogic-server/version", 200,
        "\"weblogic-server\"", "\"oracle\"",
        "tech/stack=weblogic\\-server"
    },
    {
        "NVT-KEV-CVE-2024-1086",
        "Linux Kernel (CVE-2024-1086) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/kernel/version", 200,
        "\"kernel\"", "\"linux\"",
        "tech/stack=kernel"
    },
    {
        "NVT-KEV-CVE-2024-24919",
        "Check Point Quantum Security Gateways (CVE-2024-24919) KEV Surface & V"
        "ersion Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-200",
        "/api/v1/quantum-security-gateways/version", 200,
        "\"quantum-security-gateways\"", "\"check-point\"",
        "tech/stack=quantum\\-security\\-gateways"
    },
    {
        "NVT-KEV-CVE-2024-4978",
        "Justice AV Solutions Viewer (CVE-2024-4978) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/viewer/version", 200,
        "\"viewer\"", "\"justice-av-solutions\"",
        "tech/stack=viewer"
    },
    {
        "NVT-KEV-CVE-2024-5274",
        "Google Chromium V8 (CVE-2024-5274) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/chromium-v8/version", 200,
        "\"chromium-v8\"", "\"google\"",
        "tech/stack=chromium\\-v8"
    },
    {
        "NVT-KEV-CVE-2020-17519",
        "Apache Flink (CVE-2020-17519) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/flink/version", 200,
        "\"flink\"", "\"apache\"",
        "tech/stack=flink"
    },
    {
        "NVT-KEV-CVE-2024-4947",
        "Google Chromium V8 (CVE-2024-4947) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/chromium-v8/version", 200,
        "\"chromium-v8\"", "\"google\"",
        "tech/stack=chromium\\-v8"
    },
    {
        "NVT-KEV-CVE-2023-43208",
        "NextGen Healthcare Mirth Connect (CVE-2023-43208) KEV Surface & Versio"
        "n Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-502",
        "/api/v1/mirth-connect/version", 200,
        "\"mirth-connect\"", "\"nextgen-healthcare\"",
        "tech/stack=mirth\\-connect"
    },
    {
        "NVT-KEV-CVE-2024-4761",
        "Google Chromium V8 (CVE-2024-4761) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/chromium-v8/version", 200,
        "\"chromium-v8\"", "\"google\"",
        "tech/stack=chromium\\-v8"
    },
    {
        "NVT-KEV-CVE-2021-40655",
        "D-Link DIR-605 Router (CVE-2021-40655) KEV Surface & Version Metadata "
        "Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-284",
        "/api/v1/dir-605-router/version", 200,
        "\"dir-605-router\"", "\"d-link\"",
        "tech/stack=dir\\-605\\-router"
    },
    {
        "NVT-KEV-CVE-2014-100005",
        "D-Link DIR-600 Router (CVE-2014-100005) KEV Surface & Version Metadata"
        " Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/dir-600-router/version", 200,
        "\"dir-600-router\"", "\"d-link\"",
        "tech/stack=dir\\-600\\-router"
    },
    {
        "NVT-KEV-CVE-2024-30040",
        "Microsoft Windows (CVE-2024-30040) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2024-30051",
        "Microsoft DWM Core Library (CVE-2024-30051) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/dwm-core-library/version", 200,
        "\"dwm-core-library\"", "\"microsoft\"",
        "tech/stack=dwm\\-core\\-library"
    },
    {
        "NVT-KEV-CVE-2024-4671",
        "Google Chromium (CVE-2024-4671) KEV Surface & Version Metadata Exposur"
        "e",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/chromium/version", 200,
        "\"chromium\"", "\"google\"",
        "tech/stack=chromium"
    },
    {
        "NVT-KEV-CVE-2023-7028",
        "GitLab GitLab CE/EE (CVE-2023-7028) KEV Surface & Version Metadata Exp"
        "osure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-284",
        "/api/v1/gitlab-ce-ee/version", 200,
        "\"gitlab-ce-ee\"", "\"gitlab\"",
        "tech/stack=gitlab\\-ce\\-ee"
    },
    {
        "NVT-KEV-CVE-2024-29988",
        "Microsoft SmartScreen Prompt (CVE-2024-29988) KEV Surface & Version Me"
        "tadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/smartscreen-prompt/version", 200,
        "\"smartscreen-prompt\"", "\"microsoft\"",
        "tech/stack=smartscreen\\-prompt"
    },
    {
        "NVT-KEV-CVE-2024-4040",
        "CrushFTP CrushFTP (CVE-2024-4040) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/crushftp/version", 200,
        "\"crushftp\"", "\"crushftp\"",
        "tech/stack=crushftp"
    },
    {
        "NVT-KEV-CVE-2024-20359",
        "Cisco Adaptive Security Appliance (ASA) and Firepower Threat Defense ("
        "FTD) (CVE-2024-20359) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-94",
        "/api/v1/adaptive-security-appliance-asa-and-/version", 200,
        "\"adaptive-security-appliance-asa-and-\"", "\"cisco\"",
        "tech/stack=adaptive\\-security\\-appliance\\-asa\\-and\\-"
    },
    {
        "NVT-KEV-CVE-2024-20353",
        "Cisco Adaptive Security Appliance (ASA) and Firepower Threat Defense ("
        "FTD) (CVE-2024-20353) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/adaptive-security-appliance-asa-and-/version", 200,
        "\"adaptive-security-appliance-asa-and-\"", "\"cisco\"",
        "tech/stack=adaptive\\-security\\-appliance\\-asa\\-and\\-"
    },
    {
        "NVT-KEV-CVE-2022-38028",
        "Microsoft Windows (CVE-2022-38028) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2024-3400",
        "Palo Alto Networks PAN-OS (CVE-2024-3400) KEV Surface & Version Metada"
        "ta Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-78",
        "/api/v1/pan-os/version", 200,
        "\"pan-os\"", "\"palo-alto-networks\"",
        "tech/stack=pan\\-os"
    },
    {
        "NVT-KEV-CVE-2024-3273",
        "D-Link Multiple NAS Devices (CVE-2024-3273) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/multiple-nas-devices/version", 200,
        "\"multiple-nas-devices\"", "\"d-link\"",
        "tech/stack=multiple\\-nas\\-devices"
    },
    {
        "NVT-KEV-CVE-2024-3272",
        "D-Link Multiple NAS Devices (CVE-2024-3272) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-798",
        "/api/v1/multiple-nas-devices/version", 200,
        "\"multiple-nas-devices\"", "\"d-link\"",
        "tech/stack=multiple\\-nas\\-devices"
    },
    {
        "NVT-KEV-CVE-2024-29748",
        "Android Pixel (CVE-2024-29748) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/pixel/version", 200,
        "\"pixel\"", "\"android\"",
        "tech/stack=pixel"
    },
    {
        "NVT-KEV-CVE-2024-29745",
        "Android Pixel (CVE-2024-29745) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/pixel/version", 200,
        "\"pixel\"", "\"android\"",
        "tech/stack=pixel"
    },
    {
        "NVT-KEV-CVE-2023-24955",
        "Microsoft SharePoint Server (CVE-2023-24955) KEV Surface & Version Met"
        "adata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-94",
        "/api/v1/sharepoint-server/version", 200,
        "\"sharepoint-server\"", "\"microsoft\"",
        "tech/stack=sharepoint\\-server"
    },
    {
        "NVT-KEV-CVE-2019-7256",
        "Nice Linear eMerge E3-Series (CVE-2019-7256) KEV Surface & Version Met"
        "adata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/linear-emerge-e3-series/version", 200,
        "\"linear-emerge-e3-series\"", "\"nice\"",
        "tech/stack=linear\\-emerge\\-e3\\-series"
    },
    {
        "NVT-KEV-CVE-2021-44529",
        "Ivanti Endpoint Manager Cloud Service Appliance (EPM CSA) (CVE-2021-44"
        "529) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-94",
        "/api/v1/endpoint-manager-cloud-service-appli/version", 200,
        "\"endpoint-manager-cloud-service-appli\"", "\"ivanti\"",
        "tech/stack=endpoint\\-manager\\-cloud\\-service\\-appli"
    },
    {
        "NVT-KEV-CVE-2023-48788",
        "Fortinet FortiClient EMS (CVE-2023-48788) KEV Surface & Version Metada"
        "ta Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-89",
        "/api/v1/forticlient-ems/version", 200,
        "\"forticlient-ems\"", "\"fortinet\"",
        "tech/stack=forticlient\\-ems"
    },
    {
        "NVT-KEV-CVE-2024-27198",
        "JetBrains TeamCity (CVE-2024-27198) KEV Surface & Version Metadata Exp"
        "osure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-287",
        "/api/v1/teamcity/version", 200,
        "\"teamcity\"", "\"jetbrains\"",
        "tech/stack=teamcity"
    },
    {
        "NVT-KEV-CVE-2024-23225",
        "Apple Multiple Products (CVE-2024-23225) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"apple\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2024-23296",
        "Apple Multiple Products (CVE-2024-23296) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"apple\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2023-21237",
        "Android Pixel (CVE-2023-21237) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-200",
        "/api/v1/pixel/version", 200,
        "\"pixel\"", "\"android\"",
        "tech/stack=pixel"
    },
    {
        "NVT-KEV-CVE-2021-36380",
        "Sunhillo SureLine (CVE-2021-36380) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/sureline/version", 200,
        "\"sureline\"", "\"sunhillo\"",
        "tech/stack=sureline"
    },
    {
        "NVT-KEV-CVE-2024-21338",
        "Microsoft Windows (CVE-2024-21338) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2023-29360",
        "Microsoft Streaming Service (CVE-2023-29360) KEV Surface & Version Met"
        "adata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/streaming-service/version", 200,
        "\"streaming-service\"", "\"microsoft\"",
        "tech/stack=streaming\\-service"
    },
    {
        "NVT-KEV-CVE-2024-1709",
        "ConnectWise ScreenConnect (CVE-2024-1709) KEV Surface & Version Metada"
        "ta Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-287",
        "/api/v1/screenconnect/version", 200,
        "\"screenconnect\"", "\"connectwise\"",
        "tech/stack=screenconnect"
    },
    {
        "NVT-KEV-CVE-2020-3259",
        "Cisco Adaptive Security Appliance (ASA) and Firepower Threat Defense ("
        "FTD) (CVE-2020-3259) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-200",
        "/api/v1/adaptive-security-appliance-asa-and-/version", 200,
        "\"adaptive-security-appliance-asa-and-\"", "\"cisco\"",
        "tech/stack=adaptive\\-security\\-appliance\\-asa\\-and\\-"
    },
    {
        "NVT-KEV-CVE-2024-21410",
        "Microsoft Exchange Server (CVE-2024-21410) KEV Surface & Version Metad"
        "ata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-287",
        "/api/v1/exchange-server/version", 200,
        "\"exchange-server\"", "\"microsoft\"",
        "tech/stack=exchange\\-server"
    },
    {
        "NVT-KEV-CVE-2024-21412",
        "Microsoft Windows (CVE-2024-21412) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2024-21351",
        "Microsoft Windows (CVE-2024-21351) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-94",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2023-43770",
        "Roundcube Webmail (CVE-2023-43770) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-79",
        "/api/v1/webmail/version", 200,
        "\"webmail\"", "\"roundcube\"",
        "tech/stack=webmail"
    },
    {
        "NVT-KEV-CVE-2024-21762",
        "Fortinet FortiOS (CVE-2024-21762) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/fortios/version", 200,
        "\"fortios\"", "\"fortinet\"",
        "tech/stack=fortios"
    },
    {
        "NVT-KEV-CVE-2023-4762",
        "Google Chromium V8 (CVE-2023-4762) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/chromium-v8/version", 200,
        "\"chromium-v8\"", "\"google\"",
        "tech/stack=chromium\\-v8"
    },
    {
        "NVT-KEV-CVE-2022-48618",
        "Apple Multiple Products (CVE-2022-48618) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"apple\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2024-21893",
        "Ivanti Connect Secure, Policy Secure, and Neurons (CVE-2024-21893) KEV"
        " Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-918",
        "/api/v1/connect-secure-policy-secure-and-neu/version", 200,
        "\"connect-secure-policy-secure-and-neu\"", "\"ivanti\"",
        "tech/stack=connect\\-secure\\-policy\\-secure\\-and\\-neu"
    },
    {
        "NVT-KEV-CVE-2023-22527",
        "Atlassian Confluence Data Center and Server (CVE-2023-22527) KEV Surfa"
        "ce & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/confluence-data-center-and-server/version", 200,
        "\"confluence-data-center-and-server\"", "\"atlassian\"",
        "tech/stack=confluence\\-data\\-center\\-and\\-server"
    },
    {
        "NVT-KEV-CVE-2024-23222",
        "Apple Multiple Products (CVE-2024-23222) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"apple\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2023-34048",
        "VMware vCenter Server (CVE-2023-34048) KEV Surface & Version Metadata "
        "Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/vcenter-server/version", 200,
        "\"vcenter-server\"", "\"vmware\"",
        "tech/stack=vcenter\\-server"
    },
    {
        "NVT-KEV-CVE-2023-35082",
        "Ivanti Endpoint Manager Mobile (EPMM) and MobileIron Core (CVE-2023-35"
        "082) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-287",
        "/api/v1/endpoint-manager-mobile-epmm-and-mob/version", 200,
        "\"endpoint-manager-mobile-epmm-and-mob\"", "\"ivanti\"",
        "tech/stack=endpoint\\-manager\\-mobile\\-epmm\\-and\\-mob"
    },
    {
        "NVT-KEV-CVE-2024-0519",
        "Google Chromium V8 (CVE-2024-0519) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/chromium-v8/version", 200,
        "\"chromium-v8\"", "\"google\"",
        "tech/stack=chromium\\-v8"
    },
    {
        "NVT-KEV-CVE-2023-6549",
        "Citrix NetScaler ADC and NetScaler Gateway (CVE-2023-6549) KEV Surface"
        " & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/netscaler-adc-and-netscaler-gateway/version", 200,
        "\"netscaler-adc-and-netscaler-gateway\"", "\"citrix\"",
        "tech/stack=netscaler\\-adc\\-and\\-netscaler\\-gateway"
    },
    {
        "NVT-KEV-CVE-2023-6548",
        "Citrix NetScaler ADC and NetScaler Gateway (CVE-2023-6548) KEV Surface"
        " & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-94",
        "/api/v1/netscaler-adc-and-netscaler-gateway/version", 200,
        "\"netscaler-adc-and-netscaler-gateway\"", "\"citrix\"",
        "tech/stack=netscaler\\-adc\\-and\\-netscaler\\-gateway"
    },
    {
        "NVT-KEV-CVE-2018-15133",
        "Laravel Laravel Framework (CVE-2018-15133) KEV Surface & Version Metad"
        "ata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-502",
        "/api/v1/laravel-framework/version", 200,
        "\"laravel-framework\"", "\"laravel\"",
        "tech/stack=laravel\\-framework"
    },
    {
        "NVT-KEV-CVE-2023-29357",
        "Microsoft SharePoint Server (CVE-2023-29357) KEV Surface & Version Met"
        "adata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/sharepoint-server/version", 200,
        "\"sharepoint-server\"", "\"microsoft\"",
        "tech/stack=sharepoint\\-server"
    },
    {
        "NVT-KEV-CVE-2023-46805",
        "Ivanti Connect Secure and Policy Secure (CVE-2023-46805) KEV Surface &"
        " Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-287",
        "/api/v1/connect-secure-and-policy-secure/version", 200,
        "\"connect-secure-and-policy-secure\"", "\"ivanti\"",
        "tech/stack=connect\\-secure\\-and\\-policy\\-secure"
    },
    {
        "NVT-KEV-CVE-2024-21887",
        "Ivanti Connect Secure and Policy Secure (CVE-2024-21887) KEV Surface &"
        " Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-78",
        "/api/v1/connect-secure-and-policy-secure/version", 200,
        "\"connect-secure-and-policy-secure\"", "\"ivanti\"",
        "tech/stack=connect\\-secure\\-and\\-policy\\-secure"
    },
    {
        "NVT-KEV-CVE-2023-23752",
        "Joomla! Joomla! (CVE-2023-23752) KEV Surface & Version Metadata Exposu"
        "re",
        "CISA KEV Exposure Posture", "High", 88, "CWE-284",
        "/api/v1/joomla/version", 200,
        "\"joomla\"", "\"joomla\"",
        "tech/stack=joomla"
    },
    {
        "NVT-KEV-CVE-2016-20017",
        "D-Link DSL-2750B Devices (CVE-2016-20017) KEV Surface & Version Metada"
        "ta Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/dsl-2750b-devices/version", 200,
        "\"dsl-2750b-devices\"", "\"d-link\"",
        "tech/stack=dsl\\-2750b\\-devices"
    },
    {
        "NVT-KEV-CVE-2023-41990",
        "Apple Multiple Products (CVE-2023-41990) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"apple\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2023-27524",
        "Apache Superset (CVE-2023-27524) KEV Surface & Version Metadata Exposu"
        "re",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/superset/version", 200,
        "\"superset\"", "\"apache\"",
        "tech/stack=superset"
    },
    {
        "NVT-KEV-CVE-2023-29300",
        "Adobe ColdFusion (CVE-2023-29300) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-502",
        "/api/v1/coldfusion/version", 200,
        "\"coldfusion\"", "\"adobe\"",
        "tech/stack=coldfusion"
    },
    {
        "NVT-KEV-CVE-2023-38203",
        "Adobe ColdFusion (CVE-2023-38203) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-502",
        "/api/v1/coldfusion/version", 200,
        "\"coldfusion\"", "\"adobe\"",
        "tech/stack=coldfusion"
    },
    {
        "NVT-KEV-CVE-2023-7101",
        "Spreadsheet::ParseExcel Spreadsheet::ParseExcel (CVE-2023-7101) KEV Su"
        "rface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/spreadsheet-parseexcel/version", 200,
        "\"spreadsheet-parseexcel\"", "\"spreadsheet-parseexcel\"",
        "tech/stack=spreadsheet\\-parseexcel"
    },
    {
        "NVT-KEV-CVE-2023-7024",
        "Google Chromium WebRTC (CVE-2023-7024) KEV Surface & Version Metadata "
        "Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/chromium-webrtc/version", 200,
        "\"chromium-webrtc\"", "\"google\"",
        "tech/stack=chromium\\-webrtc"
    },
    {
        "NVT-KEV-CVE-2023-49897",
        "FXC AE1021, AE1021PE (CVE-2023-49897) KEV Surface & Version Metadata E"
        "xposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/ae1021-ae1021pe/version", 200,
        "\"ae1021-ae1021pe\"", "\"fxc\"",
        "tech/stack=ae1021\\-ae1021pe"
    },
    {
        "NVT-KEV-CVE-2023-47565",
        "QNAP VioStor NVR (CVE-2023-47565) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/viostor-nvr/version", 200,
        "\"viostor-nvr\"", "\"qnap\"",
        "tech/stack=viostor\\-nvr"
    },
    {
        "NVT-KEV-CVE-2023-6448",
        "Unitronics Vision PLC and HMI (CVE-2023-6448) KEV Surface & Version Me"
        "tadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/vision-plc-and-hmi/version", 200,
        "\"vision-plc-and-hmi\"", "\"unitronics\"",
        "tech/stack=vision\\-plc\\-and\\-hmi"
    },
    {
        "NVT-KEV-CVE-2023-41266",
        "Qlik Sense (CVE-2023-41266) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/sense/version", 200,
        "\"sense\"", "\"qlik\"",
        "tech/stack=sense"
    },
    {
        "NVT-KEV-CVE-2023-41265",
        "Qlik Sense (CVE-2023-41265) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/sense/version", 200,
        "\"sense\"", "\"qlik\"",
        "tech/stack=sense"
    },
    {
        "NVT-KEV-CVE-2023-33107",
        "Qualcomm Multiple Chipsets (CVE-2023-33107) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/multiple-chipsets/version", 200,
        "\"multiple-chipsets\"", "\"qualcomm\"",
        "tech/stack=multiple\\-chipsets"
    },
    {
        "NVT-KEV-CVE-2023-33106",
        "Qualcomm Multiple Chipsets (CVE-2023-33106) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/multiple-chipsets/version", 200,
        "\"multiple-chipsets\"", "\"qualcomm\"",
        "tech/stack=multiple\\-chipsets"
    },
    {
        "NVT-KEV-CVE-2023-33063",
        "Qualcomm Multiple Chipsets (CVE-2023-33063) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/multiple-chipsets/version", 200,
        "\"multiple-chipsets\"", "\"qualcomm\"",
        "tech/stack=multiple\\-chipsets"
    },
    {
        "NVT-KEV-CVE-2022-22071",
        "Qualcomm Multiple Chipsets (CVE-2022-22071) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/multiple-chipsets/version", 200,
        "\"multiple-chipsets\"", "\"qualcomm\"",
        "tech/stack=multiple\\-chipsets"
    },
    {
        "NVT-KEV-CVE-2023-42917",
        "Apple Multiple Products (CVE-2023-42917) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"apple\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2023-42916",
        "Apple Multiple Products (CVE-2023-42916) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"apple\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2023-6345",
        "Google Chromium Skia (CVE-2023-6345) KEV Surface & Version Metadata Ex"
        "posure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/chromium-skia/version", 200,
        "\"chromium-skia\"", "\"google\"",
        "tech/stack=chromium\\-skia"
    },
    {
        "NVT-KEV-CVE-2023-49103",
        "ownCloud ownCloud graphapi (CVE-2023-49103) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/owncloud-graphapi/version", 200,
        "\"owncloud-graphapi\"", "\"owncloud\"",
        "tech/stack=owncloud\\-graphapi"
    },
    {
        "NVT-KEV-CVE-2023-4911",
        "GNU GNU C Library (CVE-2023-4911) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/gnu-c-library/version", 200,
        "\"gnu-c-library\"", "\"gnu\"",
        "tech/stack=gnu\\-c\\-library"
    },
    {
        "NVT-KEV-CVE-2023-36584",
        "Microsoft Windows (CVE-2023-36584) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2023-1671",
        "Sophos Web Appliance (CVE-2023-1671) KEV Surface & Version Metadata Ex"
        "posure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/web-appliance/version", 200,
        "\"web-appliance\"", "\"sophos\"",
        "tech/stack=web\\-appliance"
    },
    {
        "NVT-KEV-CVE-2020-2551",
        "Oracle Fusion Middleware (CVE-2020-2551) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/fusion-middleware/version", 200,
        "\"fusion-middleware\"", "\"oracle\"",
        "tech/stack=fusion\\-middleware"
    },
    {
        "NVT-KEV-CVE-2023-36033",
        "Microsoft Windows (CVE-2023-36033) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2023-36025",
        "Microsoft Windows (CVE-2023-36025) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2023-36036",
        "Microsoft Windows (CVE-2023-36036) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2023-47246",
        "SysAid SysAid Server (CVE-2023-47246) KEV Surface & Version Metadata E"
        "xposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-22",
        "/api/v1/sysaid-server/version", 200,
        "\"sysaid-server\"", "\"sysaid\"",
        "tech/stack=sysaid\\-server"
    },
    {
        "NVT-KEV-CVE-2023-36844",
        "Juniper Junos OS (CVE-2023-36844) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/junos-os/version", 200,
        "\"junos-os\"", "\"juniper\"",
        "tech/stack=junos\\-os"
    },
    {
        "NVT-KEV-CVE-2023-36845",
        "Juniper Junos OS (CVE-2023-36845) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/junos-os/version", 200,
        "\"junos-os\"", "\"juniper\"",
        "tech/stack=junos\\-os"
    },
    {
        "NVT-KEV-CVE-2023-36846",
        "Juniper Junos OS (CVE-2023-36846) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-306",
        "/api/v1/junos-os/version", 200,
        "\"junos-os\"", "\"juniper\"",
        "tech/stack=junos\\-os"
    },
    {
        "NVT-KEV-CVE-2023-36847",
        "Juniper Junos OS (CVE-2023-36847) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-306",
        "/api/v1/junos-os/version", 200,
        "\"junos-os\"", "\"juniper\"",
        "tech/stack=junos\\-os"
    },
    {
        "NVT-KEV-CVE-2023-36851",
        "Juniper Junos OS (CVE-2023-36851) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-306",
        "/api/v1/junos-os/version", 200,
        "\"junos-os\"", "\"juniper\"",
        "tech/stack=junos\\-os"
    },
    {
        "NVT-KEV-CVE-2023-29552",
        "IETF Service Location Protocol (SLP) (CVE-2023-29552) KEV Surface & Ve"
        "rsion Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/service-location-protocol-slp/version", 200,
        "\"service-location-protocol-slp\"", "\"ietf\"",
        "tech/stack=service\\-location\\-protocol\\-slp"
    },
    {
        "NVT-KEV-CVE-2023-22518",
        "Atlassian Confluence Data Center and Server (CVE-2023-22518) KEV Surfa"
        "ce & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-284",
        "/api/v1/confluence-data-center-and-server/version", 200,
        "\"confluence-data-center-and-server\"", "\"atlassian\"",
        "tech/stack=confluence\\-data\\-center\\-and\\-server"
    },
    {
        "NVT-KEV-CVE-2023-46604",
        "Apache ActiveMQ (CVE-2023-46604) KEV Surface & Version Metadata Exposu"
        "re",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-502",
        "/api/v1/activemq/version", 200,
        "\"activemq\"", "\"apache\"",
        "tech/stack=activemq"
    },
    {
        "NVT-KEV-CVE-2023-46748",
        "F5 BIG-IP Configuration Utility (CVE-2023-46748) KEV Surface & Version"
        " Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-89",
        "/api/v1/big-ip-configuration-utility/version", 200,
        "\"big-ip-configuration-utility\"", "\"prod-f5\"",
        "tech/stack=big\\-ip\\-configuration\\-utility"
    },
    {
        "NVT-KEV-CVE-2023-46747",
        "F5 BIG-IP Configuration Utility (CVE-2023-46747) KEV Surface & Version"
        " Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-287",
        "/api/v1/big-ip-configuration-utility/version", 200,
        "\"big-ip-configuration-utility\"", "\"prod-f5\"",
        "tech/stack=big\\-ip\\-configuration\\-utility"
    },
    {
        "NVT-KEV-CVE-2023-5631",
        "Roundcube Webmail (CVE-2023-5631) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-79",
        "/api/v1/webmail/version", 200,
        "\"webmail\"", "\"roundcube\"",
        "tech/stack=webmail"
    },
    {
        "NVT-KEV-CVE-2023-20273",
        "Cisco Cisco IOS XE Web UI (CVE-2023-20273) KEV Surface & Version Metad"
        "ata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/cisco-ios-xe-web-ui/version", 200,
        "\"cisco-ios-xe-web-ui\"", "\"cisco\"",
        "tech/stack=cisco\\-ios\\-xe\\-web\\-ui"
    },
    {
        "NVT-KEV-CVE-2023-4966",
        "Citrix NetScaler ADC and NetScaler Gateway (CVE-2023-4966) KEV Surface"
        " & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/netscaler-adc-and-netscaler-gateway/version", 200,
        "\"netscaler-adc-and-netscaler-gateway\"", "\"citrix\"",
        "tech/stack=netscaler\\-adc\\-and\\-netscaler\\-gateway"
    },
    {
        "NVT-KEV-CVE-2023-20198",
        "Cisco IOS XE Web UI (CVE-2023-20198) KEV Surface & Version Metadata Ex"
        "posure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/ios-xe-web-ui/version", 200,
        "\"ios-xe-web-ui\"", "\"cisco\"",
        "tech/stack=ios\\-xe\\-web\\-ui"
    },
    {
        "NVT-KEV-CVE-2023-21608",
        "Adobe Acrobat and Reader (CVE-2023-21608) KEV Surface & Version Metada"
        "ta Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/acrobat-and-reader/version", 200,
        "\"acrobat-and-reader\"", "\"adobe\"",
        "tech/stack=acrobat\\-and\\-reader"
    },
    {
        "NVT-KEV-CVE-2023-20109",
        "Cisco IOS and IOS XE (CVE-2023-20109) KEV Surface & Version Metadata E"
        "xposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/ios-and-ios-xe/version", 200,
        "\"ios-and-ios-xe\"", "\"cisco\"",
        "tech/stack=ios\\-and\\-ios\\-xe"
    },
    {
        "NVT-KEV-CVE-2023-41763",
        "Microsoft Skype for Business (CVE-2023-41763) KEV Surface & Version Me"
        "tadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-918",
        "/api/v1/skype-for-business/version", 200,
        "\"skype-for-business\"", "\"microsoft\"",
        "tech/stack=skype\\-for\\-business"
    },
    {
        "NVT-KEV-CVE-2023-36563",
        "Microsoft WordPad (CVE-2023-36563) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/wordpad/version", 200,
        "\"wordpad\"", "\"microsoft\"",
        "tech/stack=wordpad"
    },
    {
        "NVT-KEV-CVE-2023-44487",
        "IETF HTTP/2 (CVE-2023-44487) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/http-2/version", 200,
        "\"http-2\"", "\"ietf\"",
        "tech/stack=http\\-2"
    },
    {
        "NVT-KEV-CVE-2023-22515",
        "Atlassian Confluence Data Center and Server (CVE-2023-22515) KEV Surfa"
        "ce & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/confluence-data-center-and-server/version", 200,
        "\"confluence-data-center-and-server\"", "\"atlassian\"",
        "tech/stack=confluence\\-data\\-center\\-and\\-server"
    },
    {
        "NVT-KEV-CVE-2023-40044",
        "Progress WS_FTP Server (CVE-2023-40044) KEV Surface & Version Metadata"
        " Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-502",
        "/api/v1/ws-ftp-server/version", 200,
        "\"ws-ftp-server\"", "\"progress\"",
        "tech/stack=ws\\-ftp\\-server"
    },
    {
        "NVT-KEV-CVE-2023-42824",
        "Apple iOS and iPadOS (CVE-2023-42824) KEV Surface & Version Metadata E"
        "xposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/ios-and-ipados/version", 200,
        "\"ios-and-ipados\"", "\"apple\"",
        "tech/stack=ios\\-and\\-ipados"
    },
    {
        "NVT-KEV-CVE-2023-42793",
        "JetBrains TeamCity (CVE-2023-42793) KEV Surface & Version Metadata Exp"
        "osure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-287",
        "/api/v1/teamcity/version", 200,
        "\"teamcity\"", "\"jetbrains\"",
        "tech/stack=teamcity"
    },
    {
        "NVT-KEV-CVE-2023-28229",
        "Microsoft Windows CNG Key Isolation Service (CVE-2023-28229) KEV Surfa"
        "ce & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows-cng-key-isolation-service/version", 200,
        "\"windows-cng-key-isolation-service\"", "\"microsoft\"",
        "tech/stack=windows\\-cng\\-key\\-isolation\\-service"
    },
    {
        "NVT-KEV-CVE-2023-4211",
        "Arm Mali GPU Kernel Driver (CVE-2023-4211) KEV Surface & Version Metad"
        "ata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/mali-gpu-kernel-driver/version", 200,
        "\"mali-gpu-kernel-driver\"", "\"arm\"",
        "tech/stack=mali\\-gpu\\-kernel\\-driver"
    },
    {
        "NVT-KEV-CVE-2023-5217",
        "Google Chromium libvpx (CVE-2023-5217) KEV Surface & Version Metadata "
        "Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/chromium-libvpx/version", 200,
        "\"chromium-libvpx\"", "\"google\"",
        "tech/stack=chromium\\-libvpx"
    },
    {
        "NVT-KEV-CVE-2018-14667",
        "Red Hat JBoss RichFaces Framework (CVE-2018-14667) KEV Surface & Versi"
        "on Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-94",
        "/api/v1/jboss-richfaces-framework/version", 200,
        "\"jboss-richfaces-framework\"", "\"red-hat\"",
        "tech/stack=jboss\\-richfaces\\-framework"
    },
    {
        "NVT-KEV-CVE-2023-41991",
        "Apple Multiple Products (CVE-2023-41991) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"apple\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2023-41992",
        "Apple Multiple Products (CVE-2023-41992) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"apple\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2023-41993",
        "Apple Multiple Products (CVE-2023-41993) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"apple\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2023-41179",
        "Trend Micro Apex One and Worry-Free Business Security (CVE-2023-41179)"
        " KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/apex-one-and-worry-free-business-sec/version", 200,
        "\"apex-one-and-worry-free-business-sec\"", "\"trend-micro\"",
        "tech/stack=apex\\-one\\-and\\-worry\\-free\\-business\\-sec"
    },
    {
        "NVT-KEV-CVE-2023-28434",
        "MinIO MinIO (CVE-2023-28434) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-284",
        "/api/v1/minio/version", 200,
        "\"minio\"", "\"minio\"",
        "tech/stack=minio"
    },
    {
        "NVT-KEV-CVE-2022-22265",
        "Samsung Mobile Devices (CVE-2022-22265) KEV Surface & Version Metadata"
        " Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/mobile-devices/version", 200,
        "\"mobile-devices\"", "\"samsung\"",
        "tech/stack=mobile\\-devices"
    },
    {
        "NVT-KEV-CVE-2014-8361",
        "Realtek SDK (CVE-2014-8361) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/sdk/version", 200,
        "\"sdk\"", "\"realtek\"",
        "tech/stack=sdk"
    },
    {
        "NVT-KEV-CVE-2017-6884",
        "Zyxel EMG2926 Routers (CVE-2017-6884) KEV Surface & Version Metadata E"
        "xposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-78",
        "/api/v1/emg2926-routers/version", 200,
        "\"emg2926-routers\"", "\"zyxel\"",
        "tech/stack=emg2926\\-routers"
    },
    {
        "NVT-KEV-CVE-2021-3129",
        "Laravel Ignition (CVE-2021-3129) KEV Surface & Version Metadata Exposu"
        "re",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/ignition/version", 200,
        "\"ignition\"", "\"laravel\"",
        "tech/stack=ignition"
    },
    {
        "NVT-KEV-CVE-2023-26369",
        "Adobe Acrobat and Reader (CVE-2023-26369) KEV Surface & Version Metada"
        "ta Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/acrobat-and-reader/version", 200,
        "\"acrobat-and-reader\"", "\"adobe\"",
        "tech/stack=acrobat\\-and\\-reader"
    },
    {
        "NVT-KEV-CVE-2023-35674",
        "Android Framework (CVE-2023-35674) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/framework/version", 200,
        "\"framework\"", "\"android\"",
        "tech/stack=framework"
    },
    {
        "NVT-KEV-CVE-2023-20269",
        "Cisco Adaptive Security Appliance and Firepower Threat Defense (CVE-20"
        "23-20269) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-287",
        "/api/v1/adaptive-security-appliance-and-fire/version", 200,
        "\"adaptive-security-appliance-and-fire\"", "\"cisco\"",
        "tech/stack=adaptive\\-security\\-appliance\\-and\\-fire"
    },
    {
        "NVT-KEV-CVE-2023-4863",
        "Google Chromium WebP (CVE-2023-4863) KEV Surface & Version Metadata Ex"
        "posure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/chromium-webp/version", 200,
        "\"chromium-webp\"", "\"google\"",
        "tech/stack=chromium\\-webp"
    },
    {
        "NVT-KEV-CVE-2023-36761",
        "Microsoft Word (CVE-2023-36761) KEV Surface & Version Metadata Exposur"
        "e",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/word/version", 200,
        "\"word\"", "\"microsoft\"",
        "tech/stack=word"
    },
    {
        "NVT-KEV-CVE-2023-36802",
        "Microsoft Streaming Service Proxy (CVE-2023-36802) KEV Surface & Versi"
        "on Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/streaming-service-proxy/version", 200,
        "\"streaming-service-proxy\"", "\"microsoft\"",
        "tech/stack=streaming\\-service\\-proxy"
    },
    {
        "NVT-KEV-CVE-2023-41064",
        "Apple iOS, iPadOS, and macOS (CVE-2023-41064) KEV Surface & Version Me"
        "tadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/ios-ipados-and-macos/version", 200,
        "\"ios-ipados-and-macos\"", "\"apple\"",
        "tech/stack=ios\\-ipados\\-and\\-macos"
    },
    {
        "NVT-KEV-CVE-2023-41061",
        "Apple iOS, iPadOS, and watchOS (CVE-2023-41061) KEV Surface & Version "
        "Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/ios-ipados-and-watchos/version", 200,
        "\"ios-ipados-and-watchos\"", "\"apple\"",
        "tech/stack=ios\\-ipados\\-and\\-watchos"
    },
    {
        "NVT-KEV-CVE-2023-33246",
        "Apache RocketMQ (CVE-2023-33246) KEV Surface & Version Metadata Exposu"
        "re",
        "CISA KEV Exposure Posture", "High", 88, "CWE-94",
        "/api/v1/rocketmq/version", 200,
        "\"rocketmq\"", "\"apache\"",
        "tech/stack=rocketmq"
    },
    {
        "NVT-KEV-CVE-2023-38831",
        "RARLAB WinRAR (CVE-2023-38831) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/winrar/version", 200,
        "\"winrar\"", "\"rarlab\"",
        "tech/stack=winrar"
    },
    {
        "NVT-KEV-CVE-2023-32315",
        "Ignite Realtime Openfire (CVE-2023-32315) KEV Surface & Version Metada"
        "ta Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-22",
        "/api/v1/openfire/version", 200,
        "\"openfire\"", "\"ignite-realtime\"",
        "tech/stack=openfire"
    },
    {
        "NVT-KEV-CVE-2023-38035",
        "Ivanti Sentry (CVE-2023-38035) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-284",
        "/api/v1/sentry/version", 200,
        "\"sentry\"", "\"ivanti\"",
        "tech/stack=sentry"
    },
    {
        "NVT-KEV-CVE-2023-27532",
        "Veeam Backup & Replication (CVE-2023-27532) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-306",
        "/api/v1/backup-replication/version", 200,
        "\"backup-replication\"", "\"veeam\"",
        "tech/stack=backup\\-replication"
    },
    {
        "NVT-KEV-CVE-2023-26359",
        "Adobe ColdFusion (CVE-2023-26359) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-502",
        "/api/v1/coldfusion/version", 200,
        "\"coldfusion\"", "\"adobe\"",
        "tech/stack=coldfusion"
    },
    {
        "NVT-KEV-CVE-2023-24489",
        "Citrix Content Collaboration (CVE-2023-24489) KEV Surface & Version Me"
        "tadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-284",
        "/api/v1/content-collaboration/version", 200,
        "\"content-collaboration\"", "\"citrix\"",
        "tech/stack=content\\-collaboration"
    },
    {
        "NVT-KEV-CVE-2023-38180",
        "Microsoft .NET Core and Visual Studio (CVE-2023-38180) KEV Surface & V"
        "ersion Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/net-core-and-visual-studio/version", 200,
        "\"net-core-and-visual-studio\"", "\"microsoft\"",
        "tech/stack=net\\-core\\-and\\-visual\\-studio"
    },
    {
        "NVT-KEV-CVE-2017-18368",
        "Zyxel P660HN-T1A Routers (CVE-2017-18368) KEV Surface & Version Metada"
        "ta Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/p660hn-t1a-routers/version", 200,
        "\"p660hn-t1a-routers\"", "\"zyxel\"",
        "tech/stack=p660hn\\-t1a\\-routers"
    },
    {
        "NVT-KEV-CVE-2023-35081",
        "Ivanti Endpoint Manager Mobile (EPMM) (CVE-2023-35081) KEV Surface & V"
        "ersion Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-22",
        "/api/v1/endpoint-manager-mobile-epmm/version", 200,
        "\"endpoint-manager-mobile-epmm\"", "\"ivanti\"",
        "tech/stack=endpoint\\-manager\\-mobile\\-epmm"
    },
    {
        "NVT-KEV-CVE-2023-37580",
        "Synacor Zimbra Collaboration Suite (ZCS) (CVE-2023-37580) KEV Surface "
        "& Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-79",
        "/api/v1/zimbra-collaboration-suite-zcs/version", 200,
        "\"zimbra-collaboration-suite-zcs\"", "\"synacor\"",
        "tech/stack=zimbra\\-collaboration\\-suite\\-zcs"
    },
    {
        "NVT-KEV-CVE-2023-38606",
        "Apple Multiple Products (CVE-2023-38606) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"apple\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2023-35078",
        "Ivanti Endpoint Manager Mobile (EPMM) (CVE-2023-35078) KEV Surface & V"
        "ersion Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-287",
        "/api/v1/endpoint-manager-mobile-epmm/version", 200,
        "\"endpoint-manager-mobile-epmm\"", "\"ivanti\"",
        "tech/stack=endpoint\\-manager\\-mobile\\-epmm"
    },
    {
        "NVT-KEV-CVE-2023-29298",
        "Adobe ColdFusion (CVE-2023-29298) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-284",
        "/api/v1/coldfusion/version", 200,
        "\"coldfusion\"", "\"adobe\"",
        "tech/stack=coldfusion"
    },
    {
        "NVT-KEV-CVE-2023-38205",
        "Adobe ColdFusion (CVE-2023-38205) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-284",
        "/api/v1/coldfusion/version", 200,
        "\"coldfusion\"", "\"adobe\"",
        "tech/stack=coldfusion"
    },
    {
        "NVT-KEV-CVE-2023-3519",
        "Citrix NetScaler ADC and NetScaler Gateway (CVE-2023-3519) KEV Surface"
        " & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-94",
        "/api/v1/netscaler-adc-and-netscaler-gateway/version", 200,
        "\"netscaler-adc-and-netscaler-gateway\"", "\"citrix\"",
        "tech/stack=netscaler\\-adc\\-and\\-netscaler\\-gateway"
    },
    {
        "NVT-KEV-CVE-2023-36884",
        "Microsoft Windows (CVE-2023-36884) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2022-29303",
        "SolarView Compact (CVE-2022-29303) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/compact/version", 200,
        "\"compact\"", "\"solarview\"",
        "tech/stack=compact"
    },
    {
        "NVT-KEV-CVE-2023-37450",
        "Apple Multiple Products (CVE-2023-37450) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"apple\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2023-32046",
        "Microsoft Windows (CVE-2023-32046) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2023-32049",
        "Microsoft Windows (CVE-2023-32049) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2023-35311",
        "Microsoft Outlook (CVE-2023-35311) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/outlook/version", 200,
        "\"outlook\"", "\"microsoft\"",
        "tech/stack=outlook"
    },
    {
        "NVT-KEV-CVE-2023-36874",
        "Microsoft Windows (CVE-2023-36874) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2022-31199",
        "Netwrix Auditor (CVE-2022-31199) KEV Surface & Version Metadata Exposu"
        "re",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-502",
        "/api/v1/auditor/version", 200,
        "\"auditor\"", "\"netwrix\"",
        "tech/stack=auditor"
    },
    {
        "NVT-KEV-CVE-2021-29256",
        "Arm Mali Graphics Processing Unit (GPU) (CVE-2021-29256) KEV Surface &"
        " Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/mali-graphics-processing-unit-gpu/version", 200,
        "\"mali-graphics-processing-unit-gpu\"", "\"arm\"",
        "tech/stack=mali\\-graphics\\-processing\\-unit\\-gpu"
    },
    {
        "NVT-KEV-CVE-2019-17621",
        "D-Link DIR-859 Router (CVE-2019-17621) KEV Surface & Version Metadata "
        "Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/dir-859-router/version", 200,
        "\"dir-859-router\"", "\"d-link\"",
        "tech/stack=dir\\-859\\-router"
    },
    {
        "NVT-KEV-CVE-2019-20500",
        "D-Link DWL-2600AP Access Point (CVE-2019-20500) KEV Surface & Version "
        "Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/dwl-2600ap-access-point/version", 200,
        "\"dwl-2600ap-access-point\"", "\"d-link\"",
        "tech/stack=dwl\\-2600ap\\-access\\-point"
    },
    {
        "NVT-KEV-CVE-2021-25487",
        "Samsung Mobile Devices (CVE-2021-25487) KEV Surface & Version Metadata"
        " Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/mobile-devices/version", 200,
        "\"mobile-devices\"", "\"samsung\"",
        "tech/stack=mobile\\-devices"
    },
    {
        "NVT-KEV-CVE-2021-25489",
        "Samsung Mobile Devices (CVE-2021-25489) KEV Surface & Version Metadata"
        " Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/mobile-devices/version", 200,
        "\"mobile-devices\"", "\"samsung\"",
        "tech/stack=mobile\\-devices"
    },
    {
        "NVT-KEV-CVE-2021-25394",
        "Samsung Mobile Devices (CVE-2021-25394) KEV Surface & Version Metadata"
        " Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/mobile-devices/version", 200,
        "\"mobile-devices\"", "\"samsung\"",
        "tech/stack=mobile\\-devices"
    },
    {
        "NVT-KEV-CVE-2021-25395",
        "Samsung Mobile Devices (CVE-2021-25395) KEV Surface & Version Metadata"
        " Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/mobile-devices/version", 200,
        "\"mobile-devices\"", "\"samsung\"",
        "tech/stack=mobile\\-devices"
    },
    {
        "NVT-KEV-CVE-2021-25371",
        "Samsung Mobile Devices (CVE-2021-25371) KEV Surface & Version Metadata"
        " Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/mobile-devices/version", 200,
        "\"mobile-devices\"", "\"samsung\"",
        "tech/stack=mobile\\-devices"
    },
    {
        "NVT-KEV-CVE-2021-25372",
        "Samsung Mobile Devices (CVE-2021-25372) KEV Surface & Version Metadata"
        " Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/mobile-devices/version", 200,
        "\"mobile-devices\"", "\"samsung\"",
        "tech/stack=mobile\\-devices"
    },
    {
        "NVT-KEV-CVE-2023-32434",
        "Apple Multiple Products (CVE-2023-32434) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"apple\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2023-32435",
        "Apple Multiple Products (CVE-2023-32435) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"apple\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2023-32439",
        "Apple Multiple Products (CVE-2023-32439) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"apple\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2023-20867",
        "VMware Tools (CVE-2023-20867) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-287",
        "/api/v1/tools/version", 200,
        "\"tools\"", "\"vmware\"",
        "tech/stack=tools"
    },
    {
        "NVT-KEV-CVE-2023-27992",
        "Zyxel Multiple Network-Attached Storage (NAS) Devices (CVE-2023-27992)"
        " KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/multiple-network-attached-storage-na/version", 200,
        "\"multiple-network-attached-storage-na\"", "\"zyxel\"",
        "tech/stack=multiple\\-network\\-attached\\-storage\\-na"
    },
    {
        "NVT-KEV-CVE-2023-20887",
        "VMware Aria Operations for Networks (CVE-2023-20887) KEV Surface & Ver"
        "sion Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/aria-operations-for-networks/version", 200,
        "\"aria-operations-for-networks\"", "\"vmware\"",
        "tech/stack=aria\\-operations\\-for\\-networks"
    },
    {
        "NVT-KEV-CVE-2020-35730",
        "Roundcube Roundcube Webmail (CVE-2020-35730) KEV Surface & Version Met"
        "adata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-79",
        "/api/v1/roundcube-webmail/version", 200,
        "\"roundcube-webmail\"", "\"roundcube\"",
        "tech/stack=roundcube\\-webmail"
    },
    {
        "NVT-KEV-CVE-2020-12641",
        "Roundcube Roundcube Webmail (CVE-2020-12641) KEV Surface & Version Met"
        "adata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/roundcube-webmail/version", 200,
        "\"roundcube-webmail\"", "\"roundcube\"",
        "tech/stack=roundcube\\-webmail"
    },
    {
        "NVT-KEV-CVE-2021-44026",
        "Roundcube Roundcube Webmail (CVE-2021-44026) KEV Surface & Version Met"
        "adata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-89",
        "/api/v1/roundcube-webmail/version", 200,
        "\"roundcube-webmail\"", "\"roundcube\"",
        "tech/stack=roundcube\\-webmail"
    },
    {
        "NVT-KEV-CVE-2016-9079",
        "Mozilla Firefox, Firefox ESR, and Thunderbird (CVE-2016-9079) KEV Surf"
        "ace & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/firefox-firefox-esr-and-thunderbird/version", 200,
        "\"firefox-firefox-esr-and-thunderbird\"", "\"mozilla\"",
        "tech/stack=firefox\\-firefox\\-esr\\-and\\-thunderbird"
    },
    {
        "NVT-KEV-CVE-2016-0165",
        "Microsoft Win32k (CVE-2016-0165) KEV Surface & Version Metadata Exposu"
        "re",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/win32k/version", 200,
        "\"win32k\"", "\"microsoft\"",
        "tech/stack=win32k"
    },
    {
        "NVT-KEV-CVE-2023-27997",
        "Fortinet FortiOS and FortiProxy SSL-VPN (CVE-2023-27997) KEV Surface &"
        " Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/fortios-and-fortiproxy-ssl-vpn/version", 200,
        "\"fortios-and-fortiproxy-ssl-vpn\"", "\"fortinet\"",
        "tech/stack=fortios\\-and\\-fortiproxy\\-ssl\\-vpn"
    },
    {
        "NVT-KEV-CVE-2023-3079",
        "Google Chromium V8 (CVE-2023-3079) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/chromium-v8/version", 200,
        "\"chromium-v8\"", "\"google\"",
        "tech/stack=chromium\\-v8"
    },
    {
        "NVT-KEV-CVE-2023-33009",
        "Zyxel Multiple Firewalls (CVE-2023-33009) KEV Surface & Version Metada"
        "ta Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/multiple-firewalls/version", 200,
        "\"multiple-firewalls\"", "\"zyxel\"",
        "tech/stack=multiple\\-firewalls"
    },
    {
        "NVT-KEV-CVE-2023-33010",
        "Zyxel Multiple Firewalls (CVE-2023-33010) KEV Surface & Version Metada"
        "ta Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/multiple-firewalls/version", 200,
        "\"multiple-firewalls\"", "\"zyxel\"",
        "tech/stack=multiple\\-firewalls"
    },
    {
        "NVT-KEV-CVE-2023-34362",
        "Progress MOVEit Transfer (CVE-2023-34362) KEV Surface & Version Metada"
        "ta Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-89",
        "/api/v1/moveit-transfer/version", 200,
        "\"moveit-transfer\"", "\"progress\"",
        "tech/stack=moveit\\-transfer"
    },
    {
        "NVT-KEV-CVE-2023-28771",
        "Zyxel Multiple Firewalls (CVE-2023-28771) KEV Surface & Version Metada"
        "ta Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/multiple-firewalls/version", 200,
        "\"multiple-firewalls\"", "\"zyxel\"",
        "tech/stack=multiple\\-firewalls"
    },
    {
        "NVT-KEV-CVE-2023-2868",
        "Barracuda Networks Email Security Gateway (ESG) Appliance (CVE-2023-28"
        "68) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/email-security-gateway-esg-appliance/version", 200,
        "\"email-security-gateway-esg-appliance\"", "\"barracuda-networks\"",
        "tech/stack=email\\-security\\-gateway\\-esg\\-appliance"
    },
    {
        "NVT-KEV-CVE-2023-32409",
        "Apple Multiple Products (CVE-2023-32409) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"apple\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2023-28204",
        "Apple Multiple Products (CVE-2023-28204) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"apple\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2023-32373",
        "Apple Multiple Products (CVE-2023-32373) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"apple\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2004-1464",
        "Cisco IOS (CVE-2004-1464) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/ios/version", 200,
        "\"ios\"", "\"cisco\"",
        "tech/stack=ios"
    },
    {
        "NVT-KEV-CVE-2016-6415",
        "Cisco IOS, IOS XR, and IOS XE (CVE-2016-6415) KEV Surface & Version Me"
        "tadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-200",
        "/api/v1/ios-ios-xr-and-ios-xe/version", 200,
        "\"ios-ios-xr-and-ios-xe\"", "\"cisco\"",
        "tech/stack=ios\\-ios\\-xr\\-and\\-ios\\-xe"
    },
    {
        "NVT-KEV-CVE-2023-21492",
        "Samsung Mobile Devices (CVE-2023-21492) KEV Surface & Version Metadata"
        " Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/mobile-devices/version", 200,
        "\"mobile-devices\"", "\"samsung\"",
        "tech/stack=mobile\\-devices"
    },
    {
        "NVT-KEV-CVE-2023-25717",
        "Ruckus Wireless Multiple Products (CVE-2023-25717) KEV Surface & Versi"
        "on Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-94",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"ruckus-wireless\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2021-3560",
        "Red Hat Polkit (CVE-2021-3560) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-284",
        "/api/v1/polkit/version", 200,
        "\"polkit\"", "\"red-hat\"",
        "tech/stack=polkit"
    },
    {
        "NVT-KEV-CVE-2014-0196",
        "Linux Kernel (CVE-2014-0196) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/kernel/version", 200,
        "\"kernel\"", "\"linux\"",
        "tech/stack=kernel"
    },
    {
        "NVT-KEV-CVE-2010-3904",
        "Linux Kernel (CVE-2010-3904) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/kernel/version", 200,
        "\"kernel\"", "\"linux\"",
        "tech/stack=kernel"
    },
    {
        "NVT-KEV-CVE-2015-5317",
        "Jenkins Jenkins User Interface (UI) (CVE-2015-5317) KEV Surface & Vers"
        "ion Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-200",
        "/api/v1/jenkins-user-interface-ui/version", 200,
        "\"jenkins-user-interface-ui\"", "\"jenkins\"",
        "tech/stack=jenkins\\-user\\-interface\\-ui"
    },
    {
        "NVT-KEV-CVE-2016-3427",
        "Oracle Java SE and JRockit (CVE-2016-3427) KEV Surface & Version Metad"
        "ata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/java-se-and-jrockit/version", 200,
        "\"java-se-and-jrockit\"", "\"oracle\"",
        "tech/stack=java\\-se\\-and\\-jrockit"
    },
    {
        "NVT-KEV-CVE-2016-8735",
        "Apache Tomcat (CVE-2016-8735) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-284",
        "/api/v1/tomcat/version", 200,
        "\"tomcat\"", "\"apache\"",
        "tech/stack=tomcat"
    },
    {
        "NVT-KEV-CVE-2023-29336",
        "Microsoft Win32k (CVE-2023-29336) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/win32k/version", 200,
        "\"win32k\"", "\"microsoft\"",
        "tech/stack=win32k"
    },
    {
        "NVT-KEV-CVE-2023-1389",
        "TP-Link Archer AX21 (CVE-2023-1389) KEV Surface & Version Metadata Exp"
        "osure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/archer-ax21/version", 200,
        "\"archer-ax21\"", "\"tp-link\"",
        "tech/stack=archer\\-ax21"
    },
    {
        "NVT-KEV-CVE-2021-45046",
        "Apache Log4j2 (CVE-2021-45046) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/log4j2/version", 200,
        "\"log4j2\"", "\"apache\"",
        "tech/stack=log4j2"
    },
    {
        "NVT-KEV-CVE-2023-21839",
        "Oracle WebLogic Server (CVE-2023-21839) KEV Surface & Version Metadata"
        " Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/weblogic-server/version", 200,
        "\"weblogic-server\"", "\"oracle\"",
        "tech/stack=weblogic\\-server"
    },
    {
        "NVT-KEV-CVE-2023-28432",
        "MinIO MinIO (CVE-2023-28432) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-200",
        "/api/v1/minio/version", 200,
        "\"minio\"", "\"minio\"",
        "tech/stack=minio"
    },
    {
        "NVT-KEV-CVE-2023-27350",
        "PaperCut MF/NG (CVE-2023-27350) KEV Surface & Version Metadata Exposur"
        "e",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-284",
        "/api/v1/mf-ng/version", 200,
        "\"mf-ng\"", "\"papercut\"",
        "tech/stack=mf\\-ng"
    },
    {
        "NVT-KEV-CVE-2023-2136",
        "Google Chromium Skia (CVE-2023-2136) KEV Surface & Version Metadata Ex"
        "posure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/chromium-skia/version", 200,
        "\"chromium-skia\"", "\"google\"",
        "tech/stack=chromium\\-skia"
    },
    {
        "NVT-KEV-CVE-2017-6742",
        "Cisco IOS and IOS XE Software (CVE-2017-6742) KEV Surface & Version Me"
        "tadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/ios-and-ios-xe-software/version", 200,
        "\"ios-and-ios-xe-software\"", "\"cisco\"",
        "tech/stack=ios\\-and\\-ios\\-xe\\-software"
    },
    {
        "NVT-KEV-CVE-2019-8526",
        "Apple macOS (CVE-2019-8526) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/macos/version", 200,
        "\"macos\"", "\"apple\"",
        "tech/stack=macos"
    },
    {
        "NVT-KEV-CVE-2023-2033",
        "Google Chromium V8 (CVE-2023-2033) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/chromium-v8/version", 200,
        "\"chromium-v8\"", "\"google\"",
        "tech/stack=chromium\\-v8"
    },
    {
        "NVT-KEV-CVE-2023-20963",
        "Android Framework (CVE-2023-20963) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/framework/version", 200,
        "\"framework\"", "\"android\"",
        "tech/stack=framework"
    },
    {
        "NVT-KEV-CVE-2023-29492",
        "Novi Survey Novi Survey (CVE-2023-29492) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-94",
        "/api/v1/novi-survey/version", 200,
        "\"novi-survey\"", "\"novi-survey\"",
        "tech/stack=novi\\-survey"
    },
    {
        "NVT-KEV-CVE-2023-28252",
        "Microsoft Windows (CVE-2023-28252) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2023-28205",
        "Apple Multiple Products (CVE-2023-28205) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"apple\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2023-28206",
        "Apple iOS, iPadOS, and macOS (CVE-2023-28206) KEV Surface & Version Me"
        "tadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/ios-ipados-and-macos/version", 200,
        "\"ios-ipados-and-macos\"", "\"apple\"",
        "tech/stack=ios\\-ipados\\-and\\-macos"
    },
    {
        "NVT-KEV-CVE-2021-27876",
        "Veritas Backup Exec Agent (CVE-2021-27876) KEV Surface & Version Metad"
        "ata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-287",
        "/api/v1/backup-exec-agent/version", 200,
        "\"backup-exec-agent\"", "\"veritas\"",
        "tech/stack=backup\\-exec\\-agent"
    },
    {
        "NVT-KEV-CVE-2021-27877",
        "Veritas Backup Exec Agent (CVE-2021-27877) KEV Surface & Version Metad"
        "ata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-287",
        "/api/v1/backup-exec-agent/version", 200,
        "\"backup-exec-agent\"", "\"veritas\"",
        "tech/stack=backup\\-exec\\-agent"
    },
    {
        "NVT-KEV-CVE-2021-27878",
        "Veritas Backup Exec Agent (CVE-2021-27878) KEV Surface & Version Metad"
        "ata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-287",
        "/api/v1/backup-exec-agent/version", 200,
        "\"backup-exec-agent\"", "\"veritas\"",
        "tech/stack=backup\\-exec\\-agent"
    },
    {
        "NVT-KEV-CVE-2019-1388",
        "Microsoft Windows (CVE-2019-1388) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-284",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2023-26083",
        "Arm Mali Graphics Processing Unit (GPU) (CVE-2023-26083) KEV Surface &"
        " Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/mali-graphics-processing-unit-gpu/version", 200,
        "\"mali-graphics-processing-unit-gpu\"", "\"arm\"",
        "tech/stack=mali\\-graphics\\-processing\\-unit\\-gpu"
    },
    {
        "NVT-KEV-CVE-2022-27926",
        "Synacor Zimbra Collaboration Suite (ZCS) (CVE-2022-27926) KEV Surface "
        "& Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-79",
        "/api/v1/zimbra-collaboration-suite-zcs/version", 200,
        "\"zimbra-collaboration-suite-zcs\"", "\"synacor\"",
        "tech/stack=zimbra\\-collaboration\\-suite\\-zcs"
    },
    {
        "NVT-KEV-CVE-2013-3163",
        "Microsoft Internet Explorer (CVE-2013-3163) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-94",
        "/api/v1/internet-explorer/version", 200,
        "\"internet-explorer\"", "\"microsoft\"",
        "tech/stack=internet\\-explorer"
    },
    {
        "NVT-KEV-CVE-2017-7494",
        "Samba Samba (CVE-2017-7494) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-94",
        "/api/v1/samba/version", 200,
        "\"samba\"", "\"samba\"",
        "tech/stack=samba"
    },
    {
        "NVT-KEV-CVE-2022-42948",
        "Fortra Cobalt Strike (CVE-2022-42948) KEV Surface & Version Metadata E"
        "xposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-79",
        "/api/v1/cobalt-strike/version", 200,
        "\"cobalt-strike\"", "\"fortra\"",
        "tech/stack=cobalt\\-strike"
    },
    {
        "NVT-KEV-CVE-2022-39197",
        "Fortra Cobalt Strike (CVE-2022-39197) KEV Surface & Version Metadata E"
        "xposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-79",
        "/api/v1/cobalt-strike/version", 200,
        "\"cobalt-strike\"", "\"fortra\"",
        "tech/stack=cobalt\\-strike"
    },
    {
        "NVT-KEV-CVE-2021-30900",
        "Apple iOS, iPadOS, and macOS (CVE-2021-30900) KEV Surface & Version Me"
        "tadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/ios-ipados-and-macos/version", 200,
        "\"ios-ipados-and-macos\"", "\"apple\"",
        "tech/stack=ios\\-ipados\\-and\\-macos"
    },
    {
        "NVT-KEV-CVE-2022-38181",
        "Arm Mali Graphics Processing Unit (GPU) (CVE-2022-38181) KEV Surface &"
        " Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/mali-graphics-processing-unit-gpu/version", 200,
        "\"mali-graphics-processing-unit-gpu\"", "\"arm\"",
        "tech/stack=mali\\-graphics\\-processing\\-unit\\-gpu"
    },
    {
        "NVT-KEV-CVE-2023-0266",
        "Linux Kernel (CVE-2023-0266) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/kernel/version", 200,
        "\"kernel\"", "\"linux\"",
        "tech/stack=kernel"
    },
    {
        "NVT-KEV-CVE-2022-3038",
        "Google Chromium Network Service (CVE-2022-3038) KEV Surface & Version "
        "Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/chromium-network-service/version", 200,
        "\"chromium-network-service\"", "\"google\"",
        "tech/stack=chromium\\-network\\-service"
    },
    {
        "NVT-KEV-CVE-2022-22706",
        "Arm Mali Graphics Processing Unit (GPU) (CVE-2022-22706) KEV Surface &"
        " Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/mali-graphics-processing-unit-gpu/version", 200,
        "\"mali-graphics-processing-unit-gpu\"", "\"arm\"",
        "tech/stack=mali\\-graphics\\-processing\\-unit\\-gpu"
    },
    {
        "NVT-KEV-CVE-2023-26360",
        "Adobe ColdFusion (CVE-2023-26360) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-284",
        "/api/v1/coldfusion/version", 200,
        "\"coldfusion\"", "\"adobe\"",
        "tech/stack=coldfusion"
    },
    {
        "NVT-KEV-CVE-2023-23397",
        "Microsoft Office (CVE-2023-23397) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/office/version", 200,
        "\"office\"", "\"microsoft\"",
        "tech/stack=office"
    },
    {
        "NVT-KEV-CVE-2023-24880",
        "Microsoft Windows (CVE-2023-24880) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-284",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2022-41328",
        "Fortinet FortiOS (CVE-2022-41328) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-22",
        "/api/v1/fortios/version", 200,
        "\"fortios\"", "\"fortinet\"",
        "tech/stack=fortios"
    },
    {
        "NVT-KEV-CVE-2021-39144",
        "XStream XStream (CVE-2021-39144) KEV Surface & Version Metadata Exposu"
        "re",
        "CISA KEV Exposure Posture", "High", 88, "CWE-94",
        "/api/v1/xstream/version", 200,
        "\"xstream\"", "\"xstream\"",
        "tech/stack=xstream"
    },
    {
        "NVT-KEV-CVE-2020-5741",
        "Plex Media Server (CVE-2020-5741) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-502",
        "/api/v1/media-server/version", 200,
        "\"media-server\"", "\"plex\"",
        "tech/stack=media\\-server"
    },
    {
        "NVT-KEV-CVE-2022-28810",
        "Zoho ManageEngine (CVE-2022-28810) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/manageengine/version", 200,
        "\"manageengine\"", "\"zoho\"",
        "tech/stack=manageengine"
    },
    {
        "NVT-KEV-CVE-2022-33891",
        "Apache Spark (CVE-2022-33891) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/spark/version", 200,
        "\"spark\"", "\"apache\"",
        "tech/stack=spark"
    },
    {
        "NVT-KEV-CVE-2022-35914",
        "Teclib GLPI (CVE-2022-35914) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/glpi/version", 200,
        "\"glpi\"", "\"teclib\"",
        "tech/stack=glpi"
    },
    {
        "NVT-KEV-CVE-2022-36537",
        "ZK Framework AuUploader (CVE-2022-36537) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/auuploader/version", 200,
        "\"auuploader\"", "\"zk-framework\"",
        "tech/stack=auuploader"
    },
    {
        "NVT-KEV-CVE-2022-47986",
        "IBM Aspera Faspex (CVE-2022-47986) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-502",
        "/api/v1/aspera-faspex/version", 200,
        "\"aspera-faspex\"", "\"ibm\"",
        "tech/stack=aspera\\-faspex"
    },
    {
        "NVT-KEV-CVE-2022-41223",
        "Mitel MiVoice Connect (CVE-2022-41223) KEV Surface & Version Metadata "
        "Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-94",
        "/api/v1/mivoice-connect/version", 200,
        "\"mivoice-connect\"", "\"mitel\"",
        "tech/stack=mivoice\\-connect"
    },
    {
        "NVT-KEV-CVE-2022-40765",
        "Mitel MiVoice Connect (CVE-2022-40765) KEV Surface & Version Metadata "
        "Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-78",
        "/api/v1/mivoice-connect/version", 200,
        "\"mivoice-connect\"", "\"mitel\"",
        "tech/stack=mivoice\\-connect"
    },
    {
        "NVT-KEV-CVE-2022-46169",
        "Cacti Cacti (CVE-2022-46169) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/cacti/version", 200,
        "\"cacti\"", "\"cacti\"",
        "tech/stack=cacti"
    },
    {
        "NVT-KEV-CVE-2023-21715",
        "Microsoft Office (CVE-2023-21715) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-284",
        "/api/v1/office/version", 200,
        "\"office\"", "\"microsoft\"",
        "tech/stack=office"
    },
    {
        "NVT-KEV-CVE-2023-23376",
        "Microsoft Windows (CVE-2023-23376) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2023-23529",
        "Apple Multiple Products (CVE-2023-23529) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"apple\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2023-21823",
        "Microsoft Windows (CVE-2023-21823) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2015-2291",
        "Intel Ethernet Diagnostics Driver for Windows (CVE-2015-2291) KEV Surf"
        "ace & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/ethernet-diagnostics-driver-for-wind/version", 200,
        "\"ethernet-diagnostics-driver-for-wind\"", "\"intel\"",
        "tech/stack=ethernet\\-diagnostics\\-driver\\-for\\-wind"
    },
    {
        "NVT-KEV-CVE-2022-24990",
        "TerraMaster TerraMaster OS (CVE-2022-24990) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-306",
        "/api/v1/terramaster-os/version", 200,
        "\"terramaster-os\"", "\"terramaster\"",
        "tech/stack=terramaster\\-os"
    },
    {
        "NVT-KEV-CVE-2023-0669",
        "Fortra GoAnywhere MFT (CVE-2023-0669) KEV Surface & Version Metadata E"
        "xposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-502",
        "/api/v1/goanywhere-mft/version", 200,
        "\"goanywhere-mft\"", "\"fortra\"",
        "tech/stack=goanywhere\\-mft"
    },
    {
        "NVT-KEV-CVE-2022-21587",
        "Oracle E-Business Suite (CVE-2022-21587) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-306",
        "/api/v1/e-business-suite/version", 200,
        "\"e-business-suite\"", "\"oracle\"",
        "tech/stack=e\\-business\\-suite"
    },
    {
        "NVT-KEV-CVE-2023-22952",
        "SugarCRM Multiple Products (CVE-2023-22952) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"sugarcrm\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2017-11357",
        "Telerik User Interface (UI) for ASP.NET AJAX (CVE-2017-11357) KEV Surf"
        "ace & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/user-interface-ui-for-asp-net-ajax/version", 200,
        "\"user-interface-ui-for-asp-net-ajax\"", "\"telerik\"",
        "tech/stack=user\\-interface\\-ui\\-for\\-asp\\-net\\-ajax"
    },
    {
        "NVT-KEV-CVE-2022-47966",
        "Zoho ManageEngine (CVE-2022-47966) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/manageengine/version", 200,
        "\"manageengine\"", "\"zoho\"",
        "tech/stack=manageengine"
    },
    {
        "NVT-KEV-CVE-2022-44877",
        "CWP Control Web Panel (CVE-2022-44877) KEV Surface & Version Metadata "
        "Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/control-web-panel/version", 200,
        "\"control-web-panel\"", "\"cwp\"",
        "tech/stack=control\\-web\\-panel"
    },
    {
        "NVT-KEV-CVE-2022-41080",
        "Microsoft Exchange Server (CVE-2022-41080) KEV Surface & Version Metad"
        "ata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/exchange-server/version", 200,
        "\"exchange-server\"", "\"microsoft\"",
        "tech/stack=exchange\\-server"
    },
    {
        "NVT-KEV-CVE-2023-21674",
        "Microsoft Windows (CVE-2023-21674) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2018-5430",
        "TIBCO JasperReports (CVE-2018-5430) KEV Surface & Version Metadata Exp"
        "osure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-22",
        "/api/v1/jasperreports/version", 200,
        "\"jasperreports\"", "\"tibco\"",
        "tech/stack=jasperreports"
    },
    {
        "NVT-KEV-CVE-2018-18809",
        "TIBCO JasperReports (CVE-2018-18809) KEV Surface & Version Metadata Ex"
        "posure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-22",
        "/api/v1/jasperreports/version", 200,
        "\"jasperreports\"", "\"tibco\"",
        "tech/stack=jasperreports"
    },
    {
        "NVT-KEV-CVE-2022-42856",
        "Apple iOS (CVE-2022-42856) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/ios/version", 200,
        "\"ios\"", "\"apple\"",
        "tech/stack=ios"
    },
    {
        "NVT-KEV-CVE-2022-42475",
        "Fortinet FortiOS (CVE-2022-42475) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/fortios/version", 200,
        "\"fortios\"", "\"fortinet\"",
        "tech/stack=fortios"
    },
    {
        "NVT-KEV-CVE-2022-44698",
        "Microsoft Defender (CVE-2022-44698) KEV Surface & Version Metadata Exp"
        "osure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/defender/version", 200,
        "\"defender\"", "\"microsoft\"",
        "tech/stack=defender"
    },
    {
        "NVT-KEV-CVE-2022-27518",
        "Citrix Application Delivery Controller (ADC) and Gateway (CVE-2022-275"
        "18) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/application-delivery-controller-adc-/version", 200,
        "\"application-delivery-controller-adc-\"", "\"citrix\"",
        "tech/stack=application\\-delivery\\-controller\\-adc\\-"
    },
    {
        "NVT-KEV-CVE-2022-26500",
        "Veeam Backup & Replication (CVE-2022-26500) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-22",
        "/api/v1/backup-replication/version", 200,
        "\"backup-replication\"", "\"veeam\"",
        "tech/stack=backup\\-replication"
    },
    {
        "NVT-KEV-CVE-2022-26501",
        "Veeam Backup & Replication (CVE-2022-26501) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-306",
        "/api/v1/backup-replication/version", 200,
        "\"backup-replication\"", "\"veeam\"",
        "tech/stack=backup\\-replication"
    },
    {
        "NVT-KEV-CVE-2022-4262",
        "Google Chromium V8 (CVE-2022-4262) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/chromium-v8/version", 200,
        "\"chromium-v8\"", "\"google\"",
        "tech/stack=chromium\\-v8"
    },
    {
        "NVT-KEV-CVE-2021-35587",
        "Oracle Fusion Middleware (CVE-2021-35587) KEV Surface & Version Metada"
        "ta Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-502",
        "/api/v1/fusion-middleware/version", 200,
        "\"fusion-middleware\"", "\"oracle\"",
        "tech/stack=fusion\\-middleware"
    },
    {
        "NVT-KEV-CVE-2022-4135",
        "Google Chromium GPU (CVE-2022-4135) KEV Surface & Version Metadata Exp"
        "osure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/chromium-gpu/version", 200,
        "\"chromium-gpu\"", "\"google\"",
        "tech/stack=chromium\\-gpu"
    },
    {
        "NVT-KEV-CVE-2022-41049",
        "Microsoft Windows (CVE-2022-41049) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2022-41091",
        "Microsoft Windows (CVE-2022-41091) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-284",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2022-41073",
        "Microsoft Windows (CVE-2022-41073) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2022-41125",
        "Microsoft Windows (CVE-2022-41125) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2022-41128",
        "Microsoft Windows (CVE-2022-41128) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2021-25337",
        "Samsung Mobile Devices (CVE-2021-25337) KEV Surface & Version Metadata"
        " Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-284",
        "/api/v1/mobile-devices/version", 200,
        "\"mobile-devices\"", "\"samsung\"",
        "tech/stack=mobile\\-devices"
    },
    {
        "NVT-KEV-CVE-2021-25369",
        "Samsung Mobile Devices (CVE-2021-25369) KEV Surface & Version Metadata"
        " Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-200",
        "/api/v1/mobile-devices/version", 200,
        "\"mobile-devices\"", "\"samsung\"",
        "tech/stack=mobile\\-devices"
    },
    {
        "NVT-KEV-CVE-2021-25370",
        "Samsung Mobile Devices (CVE-2021-25370) KEV Surface & Version Metadata"
        " Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/mobile-devices/version", 200,
        "\"mobile-devices\"", "\"samsung\"",
        "tech/stack=mobile\\-devices"
    },
    {
        "NVT-KEV-CVE-2022-3723",
        "Google Chromium V8 (CVE-2022-3723) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/chromium-v8/version", 200,
        "\"chromium-v8\"", "\"google\"",
        "tech/stack=chromium\\-v8"
    },
    {
        "NVT-KEV-CVE-2022-42827",
        "Apple iOS and iPadOS (CVE-2022-42827) KEV Surface & Version Metadata E"
        "xposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/ios-and-ipados/version", 200,
        "\"ios-and-ipados\"", "\"apple\"",
        "tech/stack=ios\\-and\\-ipados"
    },
    {
        "NVT-KEV-CVE-2020-3433",
        "Cisco AnyConnect Secure (CVE-2020-3433) KEV Surface & Version Metadata"
        " Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/anyconnect-secure/version", 200,
        "\"anyconnect-secure\"", "\"cisco\"",
        "tech/stack=anyconnect\\-secure"
    },
    {
        "NVT-KEV-CVE-2020-3153",
        "Cisco AnyConnect Secure (CVE-2020-3153) KEV Surface & Version Metadata"
        " Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/anyconnect-secure/version", 200,
        "\"anyconnect-secure\"", "\"cisco\"",
        "tech/stack=anyconnect\\-secure"
    },
    {
        "NVT-KEV-CVE-2018-19323",
        "GIGABYTE Multiple Products (CVE-2018-19323) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"gigabyte\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2018-19322",
        "GIGABYTE Multiple Products (CVE-2018-19322) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"gigabyte\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2018-19321",
        "GIGABYTE Multiple Products (CVE-2018-19321) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"gigabyte\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2018-19320",
        "GIGABYTE Multiple Products (CVE-2018-19320) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"gigabyte\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2022-41352",
        "Synacor Zimbra Collaboration Suite (ZCS) (CVE-2022-41352) KEV Surface "
        "& Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-22",
        "/api/v1/zimbra-collaboration-suite-zcs/version", 200,
        "\"zimbra-collaboration-suite-zcs\"", "\"synacor\"",
        "tech/stack=zimbra\\-collaboration\\-suite\\-zcs"
    },
    {
        "NVT-KEV-CVE-2021-3493",
        "Linux Kernel (CVE-2021-3493) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-284",
        "/api/v1/kernel/version", 200,
        "\"kernel\"", "\"linux\"",
        "tech/stack=kernel"
    },
    {
        "NVT-KEV-CVE-2022-40684",
        "Fortinet Multiple Products (CVE-2022-40684) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-287",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"fortinet\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2022-41033",
        "Microsoft Windows COM+ Event System Service (CVE-2022-41033) KEV Surfa"
        "ce & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows-com-event-system-service/version", 200,
        "\"windows-com-event-system-service\"", "\"microsoft\"",
        "tech/stack=windows\\-com\\-event\\-system\\-service"
    },
    {
        "NVT-KEV-CVE-2022-41082",
        "Microsoft Exchange Server (CVE-2022-41082) KEV Surface & Version Metad"
        "ata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-502",
        "/api/v1/exchange-server/version", 200,
        "\"exchange-server\"", "\"microsoft\"",
        "tech/stack=exchange\\-server"
    },
    {
        "NVT-KEV-CVE-2022-41040",
        "Microsoft Exchange Server (CVE-2022-41040) KEV Surface & Version Metad"
        "ata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-918",
        "/api/v1/exchange-server/version", 200,
        "\"exchange-server\"", "\"microsoft\"",
        "tech/stack=exchange\\-server"
    },
    {
        "NVT-KEV-CVE-2022-36804",
        "Atlassian Bitbucket Server and Data Center (CVE-2022-36804) KEV Surfac"
        "e & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/bitbucket-server-and-data-center/version", 200,
        "\"bitbucket-server-and-data-center\"", "\"atlassian\"",
        "tech/stack=bitbucket\\-server\\-and\\-data\\-center"
    },
    {
        "NVT-KEV-CVE-2022-3236",
        "Sophos Firewall (CVE-2022-3236) KEV Surface & Version Metadata Exposur"
        "e",
        "CISA KEV Exposure Posture", "High", 88, "CWE-94",
        "/api/v1/firewall/version", 200,
        "\"firewall\"", "\"sophos\"",
        "tech/stack=firewall"
    },
    {
        "NVT-KEV-CVE-2022-35405",
        "Zoho ManageEngine (CVE-2022-35405) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-502",
        "/api/v1/manageengine/version", 200,
        "\"manageengine\"", "\"zoho\"",
        "tech/stack=manageengine"
    },
    {
        "NVT-KEV-CVE-2022-40139",
        "Trend Micro Apex One and Apex One as a Service (CVE-2022-40139) KEV Su"
        "rface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/apex-one-and-apex-one-as-a-service/version", 200,
        "\"apex-one-and-apex-one-as-a-service\"", "\"trend-micro\"",
        "tech/stack=apex\\-one\\-and\\-apex\\-one\\-as\\-a\\-service"
    },
    {
        "NVT-KEV-CVE-2013-6282",
        "Linux Kernel (CVE-2013-6282) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/kernel/version", 200,
        "\"kernel\"", "\"linux\"",
        "tech/stack=kernel"
    },
    {
        "NVT-KEV-CVE-2013-2597",
        "Code Aurora ACDB Audio Driver (CVE-2013-2597) KEV Surface & Version Me"
        "tadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/acdb-audio-driver/version", 200,
        "\"acdb-audio-driver\"", "\"code-aurora\"",
        "tech/stack=acdb\\-audio\\-driver"
    },
    {
        "NVT-KEV-CVE-2013-2596",
        "Linux Kernel (CVE-2013-2596) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/kernel/version", 200,
        "\"kernel\"", "\"linux\"",
        "tech/stack=kernel"
    },
    {
        "NVT-KEV-CVE-2013-2094",
        "Linux Kernel (CVE-2013-2094) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/kernel/version", 200,
        "\"kernel\"", "\"linux\"",
        "tech/stack=kernel"
    },
    {
        "NVT-KEV-CVE-2010-2568",
        "Microsoft Windows (CVE-2010-2568) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2022-37969",
        "Microsoft Windows (CVE-2022-37969) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2022-32917",
        "Apple iOS, iPadOS, and macOS (CVE-2022-32917) KEV Surface & Version Me"
        "tadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/ios-ipados-and-macos/version", 200,
        "\"ios-ipados-and-macos\"", "\"apple\"",
        "tech/stack=ios\\-ipados\\-and\\-macos"
    },
    {
        "NVT-KEV-CVE-2022-3075",
        "Google Chromium Mojo (CVE-2022-3075) KEV Surface & Version Metadata Ex"
        "posure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/chromium-mojo/version", 200,
        "\"chromium-mojo\"", "\"google\"",
        "tech/stack=chromium\\-mojo"
    },
    {
        "NVT-KEV-CVE-2022-27593",
        "QNAP Photo Station (CVE-2022-27593) KEV Surface & Version Metadata Exp"
        "osure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/photo-station/version", 200,
        "\"photo-station\"", "\"qnap\"",
        "tech/stack=photo\\-station"
    },
    {
        "NVT-KEV-CVE-2022-26258",
        "D-Link DIR-820L (CVE-2022-26258) KEV Surface & Version Metadata Exposu"
        "re",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/dir-820l/version", 200,
        "\"dir-820l\"", "\"d-link\"",
        "tech/stack=dir\\-820l"
    },
    {
        "NVT-KEV-CVE-2020-9934",
        "Apple iOS, iPadOS, and macOS (CVE-2020-9934) KEV Surface & Version Met"
        "adata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/ios-ipados-and-macos/version", 200,
        "\"ios-ipados-and-macos\"", "\"apple\"",
        "tech/stack=ios\\-ipados\\-and\\-macos"
    },
    {
        "NVT-KEV-CVE-2018-7445",
        "MikroTik RouterOS (CVE-2018-7445) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/routeros/version", 200,
        "\"routeros\"", "\"mikrotik\"",
        "tech/stack=routeros"
    },
    {
        "NVT-KEV-CVE-2018-6530",
        "D-Link Multiple Routers (CVE-2018-6530) KEV Surface & Version Metadata"
        " Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-78",
        "/api/v1/multiple-routers/version", 200,
        "\"multiple-routers\"", "\"d-link\"",
        "tech/stack=multiple\\-routers"
    },
    {
        "NVT-KEV-CVE-2018-2628",
        "Oracle WebLogic Server (CVE-2018-2628) KEV Surface & Version Metadata "
        "Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-502",
        "/api/v1/weblogic-server/version", 200,
        "\"weblogic-server\"", "\"oracle\"",
        "tech/stack=weblogic\\-server"
    },
    {
        "NVT-KEV-CVE-2018-13374",
        "Fortinet FortiOS and FortiADC (CVE-2018-13374) KEV Surface & Version M"
        "etadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/fortios-and-fortiadc/version", 200,
        "\"fortios-and-fortiadc\"", "\"fortinet\"",
        "tech/stack=fortios\\-and\\-fortiadc"
    },
    {
        "NVT-KEV-CVE-2017-5521",
        "NETGEAR Multiple Devices (CVE-2017-5521) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-200",
        "/api/v1/multiple-devices/version", 200,
        "\"multiple-devices\"", "\"netgear\"",
        "tech/stack=multiple\\-devices"
    },
    {
        "NVT-KEV-CVE-2011-4723",
        "D-Link DIR-300 Router (CVE-2011-4723) KEV Surface & Version Metadata E"
        "xposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/dir-300-router/version", 200,
        "\"dir-300-router\"", "\"d-link\"",
        "tech/stack=dir\\-300\\-router"
    },
    {
        "NVT-KEV-CVE-2011-1823",
        "Android Android OS (CVE-2011-1823) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/android-os/version", 200,
        "\"android-os\"", "\"android\"",
        "tech/stack=android\\-os"
    },
    {
        "NVT-KEV-CVE-2022-26352",
        "dotCMS dotCMS (CVE-2022-26352) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-22",
        "/api/v1/dotcms/version", 200,
        "\"dotcms\"", "\"dotcms\"",
        "tech/stack=dotcms"
    },
    {
        "NVT-KEV-CVE-2022-24706",
        "Apache CouchDB (CVE-2022-24706) KEV Surface & Version Metadata Exposur"
        "e",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/couchdb/version", 200,
        "\"couchdb\"", "\"apache\"",
        "tech/stack=couchdb"
    },
    {
        "NVT-KEV-CVE-2022-24112",
        "Apache APISIX (CVE-2022-24112) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-287",
        "/api/v1/apisix/version", 200,
        "\"apisix\"", "\"apache\"",
        "tech/stack=apisix"
    },
    {
        "NVT-KEV-CVE-2022-22963",
        "VMware Tanzu Spring Cloud (CVE-2022-22963) KEV Surface & Version Metad"
        "ata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-94",
        "/api/v1/spring-cloud/version", 200,
        "\"spring-cloud\"", "\"vmware-tanzu\"",
        "tech/stack=spring\\-cloud"
    },
    {
        "NVT-KEV-CVE-2022-2294",
        "WebRTC WebRTC (CVE-2022-2294) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/webrtc/version", 200,
        "\"webrtc\"", "\"webrtc\"",
        "tech/stack=webrtc"
    },
    {
        "NVT-KEV-CVE-2021-39226",
        "Grafana Labs Grafana (CVE-2021-39226) KEV Surface & Version Metadata E"
        "xposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-287",
        "/api/v1/grafana/version", 200,
        "\"grafana\"", "\"grafana-labs\"",
        "tech/stack=grafana"
    },
    {
        "NVT-KEV-CVE-2021-38406",
        "Delta Electronics DOPSoft 2 (CVE-2021-38406) KEV Surface & Version Met"
        "adata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/dopsoft-2/version", 200,
        "\"dopsoft-2\"", "\"delta-electronics\"",
        "tech/stack=dopsoft\\-2"
    },
    {
        "NVT-KEV-CVE-2021-31010",
        "Apple iOS, macOS, watchOS (CVE-2021-31010) KEV Surface & Version Metad"
        "ata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-502",
        "/api/v1/ios-macos-watchos/version", 200,
        "\"ios-macos-watchos\"", "\"apple\"",
        "tech/stack=ios\\-macos\\-watchos"
    },
    {
        "NVT-KEV-CVE-2020-36193",
        "PEAR Archive_Tar (CVE-2020-36193) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-22",
        "/api/v1/archive-tar/version", 200,
        "\"archive-tar\"", "\"pear\"",
        "tech/stack=archive\\-tar"
    },
    {
        "NVT-KEV-CVE-2020-28949",
        "PEAR Archive_Tar (CVE-2020-28949) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/archive-tar/version", 200,
        "\"archive-tar\"", "\"pear\"",
        "tech/stack=archive\\-tar"
    },
    {
        "NVT-KEV-CVE-2022-0028",
        "Palo Alto Networks PAN-OS (CVE-2022-0028) KEV Surface & Version Metada"
        "ta Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/pan-os/version", 200,
        "\"pan-os\"", "\"palo-alto-networks\"",
        "tech/stack=pan\\-os"
    },
    {
        "NVT-KEV-CVE-2022-22536",
        "SAP Multiple Products (CVE-2022-22536) KEV Surface & Version Metadata "
        "Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"sap\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2022-32894",
        "Apple iOS and macOS (CVE-2022-32894) KEV Surface & Version Metadata Ex"
        "posure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/ios-and-macos/version", 200,
        "\"ios-and-macos\"", "\"apple\"",
        "tech/stack=ios\\-and\\-macos"
    },
    {
        "NVT-KEV-CVE-2022-32893",
        "Apple iOS and macOS (CVE-2022-32893) KEV Surface & Version Metadata Ex"
        "posure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/ios-and-macos/version", 200,
        "\"ios-and-macos\"", "\"apple\"",
        "tech/stack=ios\\-and\\-macos"
    },
    {
        "NVT-KEV-CVE-2022-2856",
        "Google Chromium Intents (CVE-2022-2856) KEV Surface & Version Metadata"
        " Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/chromium-intents/version", 200,
        "\"chromium-intents\"", "\"google\"",
        "tech/stack=chromium\\-intents"
    },
    {
        "NVT-KEV-CVE-2022-26923",
        "Microsoft Active Directory (CVE-2022-26923) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/active-directory/version", 200,
        "\"active-directory\"", "\"microsoft\"",
        "tech/stack=active\\-directory"
    },
    {
        "NVT-KEV-CVE-2022-21971",
        "Microsoft Windows (CVE-2022-21971) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2017-15944",
        "Palo Alto Networks PAN-OS (CVE-2017-15944) KEV Surface & Version Metad"
        "ata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/pan-os/version", 200,
        "\"pan-os\"", "\"palo-alto-networks\"",
        "tech/stack=pan\\-os"
    },
    {
        "NVT-KEV-CVE-2022-27925",
        "Synacor Zimbra Collaboration Suite (ZCS) (CVE-2022-27925) KEV Surface "
        "& Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-22",
        "/api/v1/zimbra-collaboration-suite-zcs/version", 200,
        "\"zimbra-collaboration-suite-zcs\"", "\"synacor\"",
        "tech/stack=zimbra\\-collaboration\\-suite\\-zcs"
    },
    {
        "NVT-KEV-CVE-2022-37042",
        "Synacor Zimbra Collaboration Suite (ZCS) (CVE-2022-37042) KEV Surface "
        "& Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/zimbra-collaboration-suite-zcs/version", 200,
        "\"zimbra-collaboration-suite-zcs\"", "\"synacor\"",
        "tech/stack=zimbra\\-collaboration\\-suite\\-zcs"
    },
    {
        "NVT-KEV-CVE-2022-34713",
        "Microsoft Windows (CVE-2022-34713) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2022-30333",
        "RARLAB UnRAR (CVE-2022-30333) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-22",
        "/api/v1/unrar/version", 200,
        "\"unrar\"", "\"rarlab\"",
        "tech/stack=unrar"
    },
    {
        "NVT-KEV-CVE-2022-27924",
        "Synacor Zimbra Collaboration Suite (ZCS) (CVE-2022-27924) KEV Surface "
        "& Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/zimbra-collaboration-suite-zcs/version", 200,
        "\"zimbra-collaboration-suite-zcs\"", "\"synacor\"",
        "tech/stack=zimbra\\-collaboration\\-suite\\-zcs"
    },
    {
        "NVT-KEV-CVE-2022-26138",
        "Atlassian Confluence (CVE-2022-26138) KEV Surface & Version Metadata E"
        "xposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-798",
        "/api/v1/confluence/version", 200,
        "\"confluence\"", "\"atlassian\"",
        "tech/stack=confluence"
    },
    {
        "NVT-KEV-CVE-2022-22047",
        "Microsoft Windows (CVE-2022-22047) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2022-26925",
        "Microsoft Windows (CVE-2022-26925) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-306",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2022-29499",
        "Mitel MiVoice Connect (CVE-2022-29499) KEV Surface & Version Metadata "
        "Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/mivoice-connect/version", 200,
        "\"mivoice-connect\"", "\"mitel\"",
        "tech/stack=mivoice\\-connect"
    },
    {
        "NVT-KEV-CVE-2021-30533",
        "Google Chromium PopupBlocker (CVE-2021-30533) KEV Surface & Version Me"
        "tadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-284",
        "/api/v1/chromium-popupblocker/version", 200,
        "\"chromium-popupblocker\"", "\"google\"",
        "tech/stack=chromium\\-popupblocker"
    },
    {
        "NVT-KEV-CVE-2021-4034",
        "Red Hat Polkit (CVE-2021-4034) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/polkit/version", 200,
        "\"polkit\"", "\"red-hat\"",
        "tech/stack=polkit"
    },
    {
        "NVT-KEV-CVE-2021-30983",
        "Apple iOS and iPadOS (CVE-2021-30983) KEV Surface & Version Metadata E"
        "xposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/ios-and-ipados/version", 200,
        "\"ios-and-ipados\"", "\"apple\"",
        "tech/stack=ios\\-and\\-ipados"
    },
    {
        "NVT-KEV-CVE-2020-3837",
        "Apple Multiple Products (CVE-2020-3837) KEV Surface & Version Metadata"
        " Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"apple\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2020-9907",
        "Apple Multiple Products (CVE-2020-9907) KEV Surface & Version Metadata"
        " Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"apple\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2019-8605",
        "Apple Multiple Products (CVE-2019-8605) KEV Surface & Version Metadata"
        " Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"apple\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2018-4344",
        "Apple Multiple Products (CVE-2018-4344) KEV Surface & Version Metadata"
        " Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"apple\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2022-30190",
        "Microsoft Windows (CVE-2022-30190) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2021-38163",
        "SAP NetWeaver (CVE-2021-38163) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/netweaver/version", 200,
        "\"netweaver\"", "\"sap\"",
        "tech/stack=netweaver"
    },
    {
        "NVT-KEV-CVE-2016-2386",
        "SAP NetWeaver (CVE-2016-2386) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-89",
        "/api/v1/netweaver/version", 200,
        "\"netweaver\"", "\"sap\"",
        "tech/stack=netweaver"
    },
    {
        "NVT-KEV-CVE-2016-2388",
        "SAP NetWeaver (CVE-2016-2388) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-200",
        "/api/v1/netweaver/version", 200,
        "\"netweaver\"", "\"sap\"",
        "tech/stack=netweaver"
    },
    {
        "NVT-KEV-CVE-2019-7195",
        "QNAP Photo Station (CVE-2019-7195) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-22",
        "/api/v1/photo-station/version", 200,
        "\"photo-station\"", "\"qnap\"",
        "tech/stack=photo\\-station"
    },
    {
        "NVT-KEV-CVE-2019-7194",
        "QNAP Photo Station (CVE-2019-7194) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-22",
        "/api/v1/photo-station/version", 200,
        "\"photo-station\"", "\"qnap\"",
        "tech/stack=photo\\-station"
    },
    {
        "NVT-KEV-CVE-2019-7193",
        "QNAP QTS (CVE-2019-7193) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/qts/version", 200,
        "\"qts\"", "\"qnap\"",
        "tech/stack=qts"
    },
    {
        "NVT-KEV-CVE-2019-7192",
        "QNAP Photo Station (CVE-2019-7192) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-284",
        "/api/v1/photo-station/version", 200,
        "\"photo-station\"", "\"qnap\"",
        "tech/stack=photo\\-station"
    },
    {
        "NVT-KEV-CVE-2019-5825",
        "Google Chromium V8 (CVE-2019-5825) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/chromium-v8/version", 200,
        "\"chromium-v8\"", "\"google\"",
        "tech/stack=chromium\\-v8"
    },
    {
        "NVT-KEV-CVE-2019-15271",
        "Cisco RV Series Routers (CVE-2019-15271) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-502",
        "/api/v1/rv-series-routers/version", 200,
        "\"rv-series-routers\"", "\"cisco\"",
        "tech/stack=rv\\-series\\-routers"
    },
    {
        "NVT-KEV-CVE-2018-6065",
        "Google Chromium V8 (CVE-2018-6065) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/chromium-v8/version", 200,
        "\"chromium-v8\"", "\"google\"",
        "tech/stack=chromium\\-v8"
    },
    {
        "NVT-KEV-CVE-2018-4990",
        "Adobe Acrobat and Reader (CVE-2018-4990) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/acrobat-and-reader/version", 200,
        "\"acrobat-and-reader\"", "\"adobe\"",
        "tech/stack=acrobat\\-and\\-reader"
    },
    {
        "NVT-KEV-CVE-2018-17480",
        "Google Chromium V8 (CVE-2018-17480) KEV Surface & Version Metadata Exp"
        "osure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/chromium-v8/version", 200,
        "\"chromium-v8\"", "\"google\"",
        "tech/stack=chromium\\-v8"
    },
    {
        "NVT-KEV-CVE-2018-17463",
        "Google Chromium V8 (CVE-2018-17463) KEV Surface & Version Metadata Exp"
        "osure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/chromium-v8/version", 200,
        "\"chromium-v8\"", "\"google\"",
        "tech/stack=chromium\\-v8"
    },
    {
        "NVT-KEV-CVE-2017-6862",
        "NETGEAR Multiple Devices (CVE-2017-6862) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/multiple-devices/version", 200,
        "\"multiple-devices\"", "\"netgear\"",
        "tech/stack=multiple\\-devices"
    },
    {
        "NVT-KEV-CVE-2017-5070",
        "Google Chromium V8 (CVE-2017-5070) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/chromium-v8/version", 200,
        "\"chromium-v8\"", "\"google\"",
        "tech/stack=chromium\\-v8"
    },
    {
        "NVT-KEV-CVE-2017-5030",
        "Google Chromium V8 (CVE-2017-5030) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/chromium-v8/version", 200,
        "\"chromium-v8\"", "\"google\"",
        "tech/stack=chromium\\-v8"
    },
    {
        "NVT-KEV-CVE-2016-5198",
        "Google Chromium V8 (CVE-2016-5198) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/chromium-v8/version", 200,
        "\"chromium-v8\"", "\"google\"",
        "tech/stack=chromium\\-v8"
    },
    {
        "NVT-KEV-CVE-2016-1646",
        "Google Chromium V8 (CVE-2016-1646) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/chromium-v8/version", 200,
        "\"chromium-v8\"", "\"google\"",
        "tech/stack=chromium\\-v8"
    },
    {
        "NVT-KEV-CVE-2013-1331",
        "Microsoft Office (CVE-2013-1331) KEV Surface & Version Metadata Exposu"
        "re",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/office/version", 200,
        "\"office\"", "\"microsoft\"",
        "tech/stack=office"
    },
    {
        "NVT-KEV-CVE-2012-5054",
        "Adobe Flash Player (CVE-2012-5054) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/flash-player/version", 200,
        "\"flash-player\"", "\"adobe\"",
        "tech/stack=flash\\-player"
    },
    {
        "NVT-KEV-CVE-2012-4969",
        "Microsoft Internet Explorer (CVE-2012-4969) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/internet-explorer/version", 200,
        "\"internet-explorer\"", "\"microsoft\"",
        "tech/stack=internet\\-explorer"
    },
    {
        "NVT-KEV-CVE-2012-1889",
        "Microsoft XML Core Services (CVE-2012-1889) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/xml-core-services/version", 200,
        "\"xml-core-services\"", "\"microsoft\"",
        "tech/stack=xml\\-core\\-services"
    },
    {
        "NVT-KEV-CVE-2012-0767",
        "Adobe Flash Player (CVE-2012-0767) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-79",
        "/api/v1/flash-player/version", 200,
        "\"flash-player\"", "\"adobe\"",
        "tech/stack=flash\\-player"
    },
    {
        "NVT-KEV-CVE-2012-0754",
        "Adobe Flash Player (CVE-2012-0754) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/flash-player/version", 200,
        "\"flash-player\"", "\"adobe\"",
        "tech/stack=flash\\-player"
    },
    {
        "NVT-KEV-CVE-2012-0151",
        "Microsoft Windows (CVE-2012-0151) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2011-2462",
        "Adobe Reader and Acrobat (CVE-2011-2462) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/reader-and-acrobat/version", 200,
        "\"reader-and-acrobat\"", "\"adobe\"",
        "tech/stack=reader\\-and\\-acrobat"
    },
    {
        "NVT-KEV-CVE-2011-0609",
        "Adobe Flash Player (CVE-2011-0609) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/flash-player/version", 200,
        "\"flash-player\"", "\"adobe\"",
        "tech/stack=flash\\-player"
    },
    {
        "NVT-KEV-CVE-2010-2883",
        "Adobe Acrobat and Reader (CVE-2010-2883) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/acrobat-and-reader/version", 200,
        "\"acrobat-and-reader\"", "\"adobe\"",
        "tech/stack=acrobat\\-and\\-reader"
    },
    {
        "NVT-KEV-CVE-2010-2572",
        "Microsoft PowerPoint (CVE-2010-2572) KEV Surface & Version Metadata Ex"
        "posure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/powerpoint/version", 200,
        "\"powerpoint\"", "\"microsoft\"",
        "tech/stack=powerpoint"
    },
    {
        "NVT-KEV-CVE-2010-1297",
        "Adobe Flash Player (CVE-2010-1297) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/flash-player/version", 200,
        "\"flash-player\"", "\"adobe\"",
        "tech/stack=flash\\-player"
    },
    {
        "NVT-KEV-CVE-2009-4324",
        "Adobe Acrobat and Reader (CVE-2009-4324) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/acrobat-and-reader/version", 200,
        "\"acrobat-and-reader\"", "\"adobe\"",
        "tech/stack=acrobat\\-and\\-reader"
    },
    {
        "NVT-KEV-CVE-2009-3953",
        "Adobe Acrobat and Reader (CVE-2009-3953) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/acrobat-and-reader/version", 200,
        "\"acrobat-and-reader\"", "\"adobe\"",
        "tech/stack=acrobat\\-and\\-reader"
    },
    {
        "NVT-KEV-CVE-2009-1862",
        "Adobe Acrobat and Reader, Flash Player (CVE-2009-1862) KEV Surface & V"
        "ersion Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-94",
        "/api/v1/acrobat-and-reader-flash-player/version", 200,
        "\"acrobat-and-reader-flash-player\"", "\"adobe\"",
        "tech/stack=acrobat\\-and\\-reader\\-flash\\-player"
    },
    {
        "NVT-KEV-CVE-2009-0563",
        "Microsoft Office (CVE-2009-0563) KEV Surface & Version Metadata Exposu"
        "re",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/office/version", 200,
        "\"office\"", "\"microsoft\"",
        "tech/stack=office"
    },
    {
        "NVT-KEV-CVE-2009-0557",
        "Microsoft Office (CVE-2009-0557) KEV Surface & Version Metadata Exposu"
        "re",
        "CISA KEV Exposure Posture", "High", 88, "CWE-94",
        "/api/v1/office/version", 200,
        "\"office\"", "\"microsoft\"",
        "tech/stack=office"
    },
    {
        "NVT-KEV-CVE-2008-0655",
        "Adobe Acrobat and Reader (CVE-2008-0655) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/acrobat-and-reader/version", 200,
        "\"acrobat-and-reader\"", "\"adobe\"",
        "tech/stack=acrobat\\-and\\-reader"
    },
    {
        "NVT-KEV-CVE-2007-5659",
        "Adobe Acrobat and Reader (CVE-2007-5659) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/acrobat-and-reader/version", 200,
        "\"acrobat-and-reader\"", "\"adobe\"",
        "tech/stack=acrobat\\-and\\-reader"
    },
    {
        "NVT-KEV-CVE-2006-2492",
        "Microsoft Word (CVE-2006-2492) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/word/version", 200,
        "\"word\"", "\"microsoft\"",
        "tech/stack=word"
    },
    {
        "NVT-KEV-CVE-2022-26134",
        "Atlassian Confluence Server/Data Center (CVE-2022-26134) KEV Surface &"
        " Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/confluence-server-data-center/version", 200,
        "\"confluence-server-data-center\"", "\"atlassian\"",
        "tech/stack=confluence\\-server\\-data\\-center"
    },
    {
        "NVT-KEV-CVE-2019-3010",
        "Oracle Solaris (CVE-2019-3010) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/solaris/version", 200,
        "\"solaris\"", "\"oracle\"",
        "tech/stack=solaris"
    },
    {
        "NVT-KEV-CVE-2016-3393",
        "Microsoft Windows (CVE-2016-3393) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-284",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2016-7256",
        "Microsoft Windows (CVE-2016-7256) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-284",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2016-1010",
        "Adobe Flash Player and AIR (CVE-2016-1010) KEV Surface & Version Metad"
        "ata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/flash-player-and-air/version", 200,
        "\"flash-player-and-air\"", "\"adobe\"",
        "tech/stack=flash\\-player\\-and\\-air"
    },
    {
        "NVT-KEV-CVE-2016-0984",
        "Adobe Flash Player and AIR (CVE-2016-0984) KEV Surface & Version Metad"
        "ata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/flash-player-and-air/version", 200,
        "\"flash-player-and-air\"", "\"adobe\"",
        "tech/stack=flash\\-player\\-and\\-air"
    },
    {
        "NVT-KEV-CVE-2016-0034",
        "Microsoft Silverlight (CVE-2016-0034) KEV Surface & Version Metadata E"
        "xposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/silverlight/version", 200,
        "\"silverlight\"", "\"microsoft\"",
        "tech/stack=silverlight"
    },
    {
        "NVT-KEV-CVE-2015-0310",
        "Adobe Flash Player (CVE-2015-0310) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/flash-player/version", 200,
        "\"flash-player\"", "\"adobe\"",
        "tech/stack=flash\\-player"
    },
    {
        "NVT-KEV-CVE-2015-0016",
        "Microsoft Windows (CVE-2015-0016) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-22",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2015-0071",
        "Microsoft Internet Explorer (CVE-2015-0071) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/internet-explorer/version", 200,
        "\"internet-explorer\"", "\"microsoft\"",
        "tech/stack=internet\\-explorer"
    },
    {
        "NVT-KEV-CVE-2015-2360",
        "Microsoft Win32k (CVE-2015-2360) KEV Surface & Version Metadata Exposu"
        "re",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/win32k/version", 200,
        "\"win32k\"", "\"microsoft\"",
        "tech/stack=win32k"
    },
    {
        "NVT-KEV-CVE-2015-2425",
        "Microsoft Internet Explorer (CVE-2015-2425) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/internet-explorer/version", 200,
        "\"internet-explorer\"", "\"microsoft\"",
        "tech/stack=internet\\-explorer"
    },
    {
        "NVT-KEV-CVE-2015-1769",
        "Microsoft Windows (CVE-2015-1769) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2015-4495",
        "Mozilla Firefox (CVE-2015-4495) KEV Surface & Version Metadata Exposur"
        "e",
        "CISA KEV Exposure Posture", "High", 88, "CWE-200",
        "/api/v1/firefox/version", 200,
        "\"firefox\"", "\"mozilla\"",
        "tech/stack=firefox"
    },
    {
        "NVT-KEV-CVE-2015-8651",
        "Adobe Flash Player (CVE-2015-8651) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/flash-player/version", 200,
        "\"flash-player\"", "\"adobe\"",
        "tech/stack=flash\\-player"
    },
    {
        "NVT-KEV-CVE-2015-6175",
        "Microsoft Windows (CVE-2015-6175) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2015-1671",
        "Microsoft Windows (CVE-2015-1671) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2014-4148",
        "Microsoft Windows (CVE-2014-4148) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-94",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2014-8439",
        "Adobe Flash Player (CVE-2014-8439) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/flash-player/version", 200,
        "\"flash-player\"", "\"adobe\"",
        "tech/stack=flash\\-player"
    },
    {
        "NVT-KEV-CVE-2014-4123",
        "Microsoft Internet Explorer (CVE-2014-4123) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/internet-explorer/version", 200,
        "\"internet-explorer\"", "\"microsoft\"",
        "tech/stack=internet\\-explorer"
    },
    {
        "NVT-KEV-CVE-2014-0546",
        "Adobe Reader and Acrobat (CVE-2014-0546) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/reader-and-acrobat/version", 200,
        "\"reader-and-acrobat\"", "\"adobe\"",
        "tech/stack=reader\\-and\\-acrobat"
    },
    {
        "NVT-KEV-CVE-2014-2817",
        "Microsoft Internet Explorer (CVE-2014-2817) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/internet-explorer/version", 200,
        "\"internet-explorer\"", "\"microsoft\"",
        "tech/stack=internet\\-explorer"
    },
    {
        "NVT-KEV-CVE-2014-4077",
        "Microsoft Input Method Editor (IME) Japanese (CVE-2014-4077) KEV Surfa"
        "ce & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/input-method-editor-ime-japanese/version", 200,
        "\"input-method-editor-ime-japanese\"", "\"microsoft\"",
        "tech/stack=input\\-method\\-editor\\-ime\\-japanese"
    },
    {
        "NVT-KEV-CVE-2014-3153",
        "Linux Kernel (CVE-2014-3153) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-284",
        "/api/v1/kernel/version", 200,
        "\"kernel\"", "\"linux\"",
        "tech/stack=kernel"
    },
    {
        "NVT-KEV-CVE-2013-7331",
        "Microsoft Internet Explorer (CVE-2013-7331) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-200",
        "/api/v1/internet-explorer/version", 200,
        "\"internet-explorer\"", "\"microsoft\"",
        "tech/stack=internet\\-explorer"
    },
    {
        "NVT-KEV-CVE-2013-3993",
        "IBM InfoSphere BigInsights (CVE-2013-3993) KEV Surface & Version Metad"
        "ata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/infosphere-biginsights/version", 200,
        "\"infosphere-biginsights\"", "\"ibm\"",
        "tech/stack=infosphere\\-biginsights"
    },
    {
        "NVT-KEV-CVE-2013-3896",
        "Microsoft Silverlight (CVE-2013-3896) KEV Surface & Version Metadata E"
        "xposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/silverlight/version", 200,
        "\"silverlight\"", "\"microsoft\"",
        "tech/stack=silverlight"
    },
    {
        "NVT-KEV-CVE-2013-2423",
        "Oracle Java Runtime Environment (JRE) (CVE-2013-2423) KEV Surface & Ve"
        "rsion Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/java-runtime-environment-jre/version", 200,
        "\"java-runtime-environment-jre\"", "\"oracle\"",
        "tech/stack=java\\-runtime\\-environment\\-jre"
    },
    {
        "NVT-KEV-CVE-2013-0431",
        "Oracle Java Runtime Environment (JRE) (CVE-2013-0431) KEV Surface & Ve"
        "rsion Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/java-runtime-environment-jre/version", 200,
        "\"java-runtime-environment-jre\"", "\"oracle\"",
        "tech/stack=java\\-runtime\\-environment\\-jre"
    },
    {
        "NVT-KEV-CVE-2013-0422",
        "Oracle Java Runtime Environment (JRE) (CVE-2013-0422) KEV Surface & Ve"
        "rsion Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/java-runtime-environment-jre/version", 200,
        "\"java-runtime-environment-jre\"", "\"oracle\"",
        "tech/stack=java\\-runtime\\-environment\\-jre"
    },
    {
        "NVT-KEV-CVE-2013-0074",
        "Microsoft Silverlight (CVE-2013-0074) KEV Surface & Version Metadata E"
        "xposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/silverlight/version", 200,
        "\"silverlight\"", "\"microsoft\"",
        "tech/stack=silverlight"
    },
    {
        "NVT-KEV-CVE-2012-1710",
        "Oracle Fusion Middleware (CVE-2012-1710) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/fusion-middleware/version", 200,
        "\"fusion-middleware\"", "\"oracle\"",
        "tech/stack=fusion\\-middleware"
    },
    {
        "NVT-KEV-CVE-2010-1428",
        "Red Hat JBoss (CVE-2010-1428) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/jboss/version", 200,
        "\"jboss\"", "\"red-hat\"",
        "tech/stack=jboss"
    },
    {
        "NVT-KEV-CVE-2010-0840",
        "Oracle Java Runtime Environment (JRE) (CVE-2010-0840) KEV Surface & Ve"
        "rsion Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/java-runtime-environment-jre/version", 200,
        "\"java-runtime-environment-jre\"", "\"oracle\"",
        "tech/stack=java\\-runtime\\-environment\\-jre"
    },
    {
        "NVT-KEV-CVE-2010-0738",
        "Red Hat JBoss (CVE-2010-0738) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/jboss/version", 200,
        "\"jboss\"", "\"red-hat\"",
        "tech/stack=jboss"
    },
    {
        "NVT-KEV-CVE-2018-8611",
        "Microsoft Windows (CVE-2018-8611) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2018-19953",
        "QNAP Network Attached Storage (NAS) (CVE-2018-19953) KEV Surface & Ver"
        "sion Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-79",
        "/api/v1/network-attached-storage-nas/version", 200,
        "\"network-attached-storage-nas\"", "\"qnap\"",
        "tech/stack=network\\-attached\\-storage\\-nas"
    },
    {
        "NVT-KEV-CVE-2018-19949",
        "QNAP Network Attached Storage (NAS) (CVE-2018-19949) KEV Surface & Ver"
        "sion Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-78",
        "/api/v1/network-attached-storage-nas/version", 200,
        "\"network-attached-storage-nas\"", "\"qnap\"",
        "tech/stack=network\\-attached\\-storage\\-nas"
    },
    {
        "NVT-KEV-CVE-2018-19943",
        "QNAP Network Attached Storage (NAS) (CVE-2018-19943) KEV Surface & Ver"
        "sion Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-79",
        "/api/v1/network-attached-storage-nas/version", 200,
        "\"network-attached-storage-nas\"", "\"qnap\"",
        "tech/stack=network\\-attached\\-storage\\-nas"
    },
    {
        "NVT-KEV-CVE-2017-0147",
        "Microsoft SMBv1 server (CVE-2017-0147) KEV Surface & Version Metadata "
        "Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-200",
        "/api/v1/smbv1-server/version", 200,
        "\"smbv1-server\"", "\"microsoft\"",
        "tech/stack=smbv1\\-server"
    },
    {
        "NVT-KEV-CVE-2017-0022",
        "Microsoft XML Core Services (CVE-2017-0022) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-200",
        "/api/v1/xml-core-services/version", 200,
        "\"xml-core-services\"", "\"microsoft\"",
        "tech/stack=xml\\-core\\-services"
    },
    {
        "NVT-KEV-CVE-2017-0005",
        "Microsoft Windows (CVE-2017-0005) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2017-0149",
        "Microsoft Internet Explorer (CVE-2017-0149) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/internet-explorer/version", 200,
        "\"internet-explorer\"", "\"microsoft\"",
        "tech/stack=internet\\-explorer"
    },
    {
        "NVT-KEV-CVE-2017-0210",
        "Microsoft Internet Explorer (CVE-2017-0210) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/internet-explorer/version", 200,
        "\"internet-explorer\"", "\"microsoft\"",
        "tech/stack=internet\\-explorer"
    },
    {
        "NVT-KEV-CVE-2017-8291",
        "Artifex Ghostscript (CVE-2017-8291) KEV Surface & Version Metadata Exp"
        "osure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/ghostscript/version", 200,
        "\"ghostscript\"", "\"artifex\"",
        "tech/stack=ghostscript"
    },
    {
        "NVT-KEV-CVE-2017-8543",
        "Microsoft Windows (CVE-2017-8543) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2017-18362",
        "Kaseya Virtual System/Server Administrator (VSA) (CVE-2017-18362) KEV "
        "Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-89",
        "/api/v1/virtual-system-server-administrator-/version", 200,
        "\"virtual-system-server-administrator-\"", "\"kaseya\"",
        "tech/stack=virtual\\-system\\-server\\-administrator\\-"
    },
    {
        "NVT-KEV-CVE-2016-0162",
        "Microsoft Internet Explorer (CVE-2016-0162) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-200",
        "/api/v1/internet-explorer/version", 200,
        "\"internet-explorer\"", "\"microsoft\"",
        "tech/stack=internet\\-explorer"
    },
    {
        "NVT-KEV-CVE-2016-3351",
        "Microsoft Internet Explorer and Edge (CVE-2016-3351) KEV Surface & Ver"
        "sion Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-200",
        "/api/v1/internet-explorer-and-edge/version", 200,
        "\"internet-explorer-and-edge\"", "\"microsoft\"",
        "tech/stack=internet\\-explorer\\-and\\-edge"
    },
    {
        "NVT-KEV-CVE-2016-4655",
        "Apple iOS (CVE-2016-4655) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-200",
        "/api/v1/ios/version", 200,
        "\"ios\"", "\"apple\"",
        "tech/stack=ios"
    },
    {
        "NVT-KEV-CVE-2016-4656",
        "Apple iOS (CVE-2016-4656) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/ios/version", 200,
        "\"ios\"", "\"apple\"",
        "tech/stack=ios"
    },
    {
        "NVT-KEV-CVE-2016-4657",
        "Apple iOS (CVE-2016-4657) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/ios/version", 200,
        "\"ios\"", "\"apple\"",
        "tech/stack=ios"
    },
    {
        "NVT-KEV-CVE-2016-6366",
        "Cisco Adaptive Security Appliance (ASA) (CVE-2016-6366) KEV Surface & "
        "Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/adaptive-security-appliance-asa/version", 200,
        "\"adaptive-security-appliance-asa\"", "\"cisco\"",
        "tech/stack=adaptive\\-security\\-appliance\\-asa"
    },
    {
        "NVT-KEV-CVE-2016-6367",
        "Cisco Adaptive Security Appliance (ASA) (CVE-2016-6367) KEV Surface & "
        "Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/adaptive-security-appliance-asa/version", 200,
        "\"adaptive-security-appliance-asa\"", "\"cisco\"",
        "tech/stack=adaptive\\-security\\-appliance\\-asa"
    },
    {
        "NVT-KEV-CVE-2016-3298",
        "Microsoft Internet Explorer (CVE-2016-3298) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-200",
        "/api/v1/internet-explorer/version", 200,
        "\"internet-explorer\"", "\"microsoft\"",
        "tech/stack=internet\\-explorer"
    },
    {
        "NVT-KEV-CVE-2022-20821",
        "Cisco IOS XR (CVE-2022-20821) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/ios-xr/version", 200,
        "\"ios-xr\"", "\"cisco\"",
        "tech/stack=ios\\-xr"
    },
    {
        "NVT-KEV-CVE-2021-1048",
        "Android Kernel (CVE-2021-1048) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/kernel/version", 200,
        "\"kernel\"", "\"android\"",
        "tech/stack=kernel"
    },
    {
        "NVT-KEV-CVE-2021-0920",
        "Android Kernel (CVE-2021-0920) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/kernel/version", 200,
        "\"kernel\"", "\"android\"",
        "tech/stack=kernel"
    },
    {
        "NVT-KEV-CVE-2021-30883",
        "Apple Multiple Products (CVE-2021-30883) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"apple\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2020-1027",
        "Microsoft Windows (CVE-2020-1027) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2020-0638",
        "Microsoft Update Notification Manager (CVE-2020-0638) KEV Surface & Ve"
        "rsion Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/update-notification-manager/version", 200,
        "\"update-notification-manager\"", "\"microsoft\"",
        "tech/stack=update\\-notification\\-manager"
    },
    {
        "NVT-KEV-CVE-2019-7286",
        "Apple Multiple Products (CVE-2019-7286) KEV Surface & Version Metadata"
        " Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"apple\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2019-7287",
        "Apple iOS (CVE-2019-7287) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/ios/version", 200,
        "\"ios\"", "\"apple\"",
        "tech/stack=ios"
    },
    {
        "NVT-KEV-CVE-2019-0676",
        "Microsoft Internet Explorer (CVE-2019-0676) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/internet-explorer/version", 200,
        "\"internet-explorer\"", "\"microsoft\"",
        "tech/stack=internet\\-explorer"
    },
    {
        "NVT-KEV-CVE-2019-5786",
        "Google Chrome Blink (CVE-2019-5786) KEV Surface & Version Metadata Exp"
        "osure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/chrome-blink/version", 200,
        "\"chrome-blink\"", "\"google\"",
        "tech/stack=chrome\\-blink"
    },
    {
        "NVT-KEV-CVE-2019-0703",
        "Microsoft Windows (CVE-2019-0703) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2019-0880",
        "Microsoft Windows (CVE-2019-0880) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2019-13720",
        "Google Chrome WebAudio (CVE-2019-13720) KEV Surface & Version Metadata"
        " Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/chrome-webaudio/version", 200,
        "\"chrome-webaudio\"", "\"google\"",
        "tech/stack=chrome\\-webaudio"
    },
    {
        "NVT-KEV-CVE-2019-11707",
        "Mozilla Firefox and Thunderbird (CVE-2019-11707) KEV Surface & Version"
        " Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/firefox-and-thunderbird/version", 200,
        "\"firefox-and-thunderbird\"", "\"mozilla\"",
        "tech/stack=firefox\\-and\\-thunderbird"
    },
    {
        "NVT-KEV-CVE-2019-11708",
        "Mozilla Firefox and Thunderbird (CVE-2019-11708) KEV Surface & Version"
        " Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/firefox-and-thunderbird/version", 200,
        "\"firefox-and-thunderbird\"", "\"mozilla\"",
        "tech/stack=firefox\\-and\\-thunderbird"
    },
    {
        "NVT-KEV-CVE-2019-8720",
        "WebKitGTK WebKitGTK (CVE-2019-8720) KEV Surface & Version Metadata Exp"
        "osure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/webkitgtk/version", 200,
        "\"webkitgtk\"", "\"webkitgtk\"",
        "tech/stack=webkitgtk"
    },
    {
        "NVT-KEV-CVE-2019-18426",
        "Meta Platforms WhatsApp (CVE-2019-18426) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-79",
        "/api/v1/whatsapp/version", 200,
        "\"whatsapp\"", "\"meta-platforms\"",
        "tech/stack=whatsapp"
    },
    {
        "NVT-KEV-CVE-2019-1385",
        "Microsoft Windows (CVE-2019-1385) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2019-1130",
        "Microsoft Windows (CVE-2019-1130) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2018-5002",
        "Adobe Flash Player (CVE-2018-5002) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/flash-player/version", 200,
        "\"flash-player\"", "\"adobe\"",
        "tech/stack=flash\\-player"
    },
    {
        "NVT-KEV-CVE-2018-8589",
        "Microsoft Win32k (CVE-2018-8589) KEV Surface & Version Metadata Exposu"
        "re",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/win32k/version", 200,
        "\"win32k\"", "\"microsoft\"",
        "tech/stack=win32k"
    },
    {
        "NVT-KEV-CVE-2022-30525",
        "Zyxel Multiple Firewalls (CVE-2022-30525) KEV Surface & Version Metada"
        "ta Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/multiple-firewalls/version", 200,
        "\"multiple-firewalls\"", "\"zyxel\"",
        "tech/stack=multiple\\-firewalls"
    },
    {
        "NVT-KEV-CVE-2022-22947",
        "VMware Spring Cloud Gateway (CVE-2022-22947) KEV Surface & Version Met"
        "adata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-94",
        "/api/v1/spring-cloud-gateway/version", 200,
        "\"spring-cloud-gateway\"", "\"vmware\"",
        "tech/stack=spring\\-cloud\\-gateway"
    },
    {
        "NVT-KEV-CVE-2022-1388",
        "F5 BIG-IP (CVE-2022-1388) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-306",
        "/api/v1/big-ip/version", 200,
        "\"big-ip\"", "\"prod-f5\"",
        "tech/stack=big\\-ip"
    },
    {
        "NVT-KEV-CVE-2021-1789",
        "Apple Multiple Products (CVE-2021-1789) KEV Surface & Version Metadata"
        " Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"apple\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2019-8506",
        "Apple Multiple Products (CVE-2019-8506) KEV Surface & Version Metadata"
        " Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"apple\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2014-4113",
        "Microsoft Win32k (CVE-2014-4113) KEV Surface & Version Metadata Exposu"
        "re",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/win32k/version", 200,
        "\"win32k\"", "\"microsoft\"",
        "tech/stack=win32k"
    },
    {
        "NVT-KEV-CVE-2014-0322",
        "Microsoft Internet Explorer (CVE-2014-0322) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/internet-explorer/version", 200,
        "\"internet-explorer\"", "\"microsoft\"",
        "tech/stack=internet\\-explorer"
    },
    {
        "NVT-KEV-CVE-2014-0160",
        "OpenSSL OpenSSL (CVE-2014-0160) KEV Surface & Version Metadata Exposur"
        "e",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/openssl/version", 200,
        "\"openssl\"", "\"openssl\"",
        "tech/stack=openssl"
    },
    {
        "NVT-KEV-CVE-2022-29464",
        "WSO2 Multiple Products (CVE-2022-29464) KEV Surface & Version Metadata"
        " Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-22",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"wso2\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2022-26904",
        "Microsoft Windows (CVE-2022-26904) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2022-21919",
        "Microsoft Windows (CVE-2022-21919) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2022-0847",
        "Linux Kernel (CVE-2022-0847) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/kernel/version", 200,
        "\"kernel\"", "\"linux\"",
        "tech/stack=kernel"
    },
    {
        "NVT-KEV-CVE-2021-41357",
        "Microsoft Win32k (CVE-2021-41357) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/win32k/version", 200,
        "\"win32k\"", "\"microsoft\"",
        "tech/stack=win32k"
    },
    {
        "NVT-KEV-CVE-2021-40450",
        "Microsoft Win32k (CVE-2021-40450) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/win32k/version", 200,
        "\"win32k\"", "\"microsoft\"",
        "tech/stack=win32k"
    },
    {
        "NVT-KEV-CVE-2019-1003029",
        "Jenkins Script Security Plugin (CVE-2019-1003029) KEV Surface & Versio"
        "n Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/script-security-plugin/version", 200,
        "\"script-security-plugin\"", "\"jenkins\"",
        "tech/stack=script\\-security\\-plugin"
    },
    {
        "NVT-KEV-CVE-2018-6882",
        "Synacor Zimbra Collaboration Suite (ZCS) (CVE-2018-6882) KEV Surface &"
        " Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-79",
        "/api/v1/zimbra-collaboration-suite-zcs/version", 200,
        "\"zimbra-collaboration-suite-zcs\"", "\"synacor\"",
        "tech/stack=zimbra\\-collaboration\\-suite\\-zcs"
    },
    {
        "NVT-KEV-CVE-2019-3568",
        "Meta Platforms WhatsApp (CVE-2019-3568) KEV Surface & Version Metadata"
        " Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/whatsapp/version", 200,
        "\"whatsapp\"", "\"meta-platforms\"",
        "tech/stack=whatsapp"
    },
    {
        "NVT-KEV-CVE-2022-22718",
        "Microsoft Windows (CVE-2022-22718) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2022-22960",
        "VMware Multiple Products (CVE-2022-22960) KEV Surface & Version Metada"
        "ta Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"vmware\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2022-1364",
        "Google Chromium V8 (CVE-2022-1364) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/chromium-v8/version", 200,
        "\"chromium-v8\"", "\"google\"",
        "tech/stack=chromium\\-v8"
    },
    {
        "NVT-KEV-CVE-2019-3929",
        "Crestron Multiple Products (CVE-2019-3929) KEV Surface & Version Metad"
        "ata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-79",
        "/api/v1/multiple-products/version", 200,
        "\"multiple-products\"", "\"crestron\"",
        "tech/stack=multiple\\-products"
    },
    {
        "NVT-KEV-CVE-2019-16057",
        "D-Link DNS-320 Storage Device (CVE-2019-16057) KEV Surface & Version M"
        "etadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-78",
        "/api/v1/dns-320-storage-device/version", 200,
        "\"dns-320-storage-device\"", "\"d-link\"",
        "tech/stack=dns\\-320\\-storage\\-device"
    },
    {
        "NVT-KEV-CVE-2018-7841",
        "Schneider Electric U.motion Builder (CVE-2018-7841) KEV Surface & Vers"
        "ion Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-89",
        "/api/v1/u-motion-builder/version", 200,
        "\"u-motion-builder\"", "\"schneider-electric\"",
        "tech/stack=u\\-motion\\-builder"
    },
    {
        "NVT-KEV-CVE-2016-4523",
        "Trihedral VTScada (formerly VTS) (CVE-2016-4523) KEV Surface & Version"
        " Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/vtscada-formerly-vts/version", 200,
        "\"vtscada-formerly-vts\"", "\"trihedral\"",
        "tech/stack=vtscada\\-formerly\\-vts"
    },
    {
        "NVT-KEV-CVE-2014-0780",
        "InduSoft Web Studio (CVE-2014-0780) KEV Surface & Version Metadata Exp"
        "osure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-22",
        "/api/v1/web-studio/version", 200,
        "\"web-studio\"", "\"indusoft\"",
        "tech/stack=web\\-studio"
    },
    {
        "NVT-KEV-CVE-2010-5330",
        "Ubiquiti AirOS (CVE-2010-5330) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/airos/version", 200,
        "\"airos\"", "\"ubiquiti\"",
        "tech/stack=airos"
    },
    {
        "NVT-KEV-CVE-2007-3010",
        "Alcatel OmniPCX Enterprise (CVE-2007-3010) KEV Surface & Version Metad"
        "ata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/omnipcx-enterprise/version", 200,
        "\"omnipcx-enterprise\"", "\"alcatel\"",
        "tech/stack=omnipcx\\-enterprise"
    },
    {
        "NVT-KEV-CVE-2022-22954",
        "VMware Workspace ONE Access and Identity Manager (CVE-2022-22954) KEV "
        "Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-94",
        "/api/v1/workspace-one-access-and-identity-ma/version", 200,
        "\"workspace-one-access-and-identity-ma\"", "\"vmware\"",
        "tech/stack=workspace\\-one\\-access\\-and\\-identity\\-ma"
    },
    {
        "NVT-KEV-CVE-2022-24521",
        "Microsoft Windows (CVE-2022-24521) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2018-7602",
        "Drupal Core (CVE-2018-7602) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/core/version", 200,
        "\"core\"", "\"drupal\"",
        "tech/stack=core"
    },
    {
        "NVT-KEV-CVE-2018-20753",
        "Kaseya Virtual System/Server Administrator (VSA) (CVE-2018-20753) KEV "
        "Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/virtual-system-server-administrator-/version", 200,
        "\"virtual-system-server-administrator-\"", "\"kaseya\"",
        "tech/stack=virtual\\-system\\-server\\-administrator\\-"
    },
    {
        "NVT-KEV-CVE-2015-5123",
        "Adobe Flash Player (CVE-2015-5123) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/flash-player/version", 200,
        "\"flash-player\"", "\"adobe\"",
        "tech/stack=flash\\-player"
    },
    {
        "NVT-KEV-CVE-2015-5122",
        "Adobe Flash Player (CVE-2015-5122) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/flash-player/version", 200,
        "\"flash-player\"", "\"adobe\"",
        "tech/stack=flash\\-player"
    },
    {
        "NVT-KEV-CVE-2015-3113",
        "Adobe Flash Player (CVE-2015-3113) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/flash-player/version", 200,
        "\"flash-player\"", "\"adobe\"",
        "tech/stack=flash\\-player"
    },
    {
        "NVT-KEV-CVE-2015-2502",
        "Microsoft Internet Explorer (CVE-2015-2502) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/internet-explorer/version", 200,
        "\"internet-explorer\"", "\"microsoft\"",
        "tech/stack=internet\\-explorer"
    },
    {
        "NVT-KEV-CVE-2015-0313",
        "Adobe Flash Player (CVE-2015-0313) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/flash-player/version", 200,
        "\"flash-player\"", "\"adobe\"",
        "tech/stack=flash\\-player"
    },
    {
        "NVT-KEV-CVE-2015-0311",
        "Adobe Flash Player (CVE-2015-0311) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/flash-player/version", 200,
        "\"flash-player\"", "\"adobe\"",
        "tech/stack=flash\\-player"
    },
    {
        "NVT-KEV-CVE-2014-9163",
        "Adobe Flash Player (CVE-2014-9163) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/flash-player/version", 200,
        "\"flash-player\"", "\"adobe\"",
        "tech/stack=flash\\-player"
    },
    {
        "NVT-KEV-CVE-2022-23176",
        "WatchGuard Firebox and XTM (CVE-2022-23176) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/firebox-and-xtm/version", 200,
        "\"firebox-and-xtm\"", "\"watchguard\"",
        "tech/stack=firebox\\-and\\-xtm"
    },
    {
        "NVT-KEV-CVE-2021-42287",
        "Microsoft Active Directory (CVE-2021-42287) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-284",
        "/api/v1/active-directory/version", 200,
        "\"active-directory\"", "\"microsoft\"",
        "tech/stack=active\\-directory"
    },
    {
        "NVT-KEV-CVE-2021-42278",
        "Microsoft Active Directory (CVE-2021-42278) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/active-directory/version", 200,
        "\"active-directory\"", "\"microsoft\"",
        "tech/stack=active\\-directory"
    },
    {
        "NVT-KEV-CVE-2021-39793",
        "Google Pixel (CVE-2021-39793) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/pixel/version", 200,
        "\"pixel\"", "\"google\"",
        "tech/stack=pixel"
    },
    {
        "NVT-KEV-CVE-2021-27852",
        "Checkbox Checkbox Survey (CVE-2021-27852) KEV Surface & Version Metada"
        "ta Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-502",
        "/api/v1/checkbox-survey/version", 200,
        "\"checkbox-survey\"", "\"checkbox\"",
        "tech/stack=checkbox\\-survey"
    },
    {
        "NVT-KEV-CVE-2021-22600",
        "Linux Kernel (CVE-2021-22600) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/kernel/version", 200,
        "\"kernel\"", "\"linux\"",
        "tech/stack=kernel"
    },
    {
        "NVT-KEV-CVE-2020-2509",
        "QNAP QNAP Network-Attached Storage (NAS) (CVE-2020-2509) KEV Surface &"
        " Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/qnap-network-attached-storage-nas/version", 200,
        "\"qnap-network-attached-storage-nas\"", "\"qnap\"",
        "tech/stack=qnap\\-network\\-attached\\-storage\\-nas"
    },
    {
        "NVT-KEV-CVE-2017-11317",
        "Telerik User Interface (UI) for ASP.NET AJAX (CVE-2017-11317) KEV Surf"
        "ace & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/user-interface-ui-for-asp-net-ajax/version", 200,
        "\"user-interface-ui-for-asp-net-ajax\"", "\"telerik\"",
        "tech/stack=user\\-interface\\-ui\\-for\\-asp\\-net\\-ajax"
    },
    {
        "NVT-KEV-CVE-2021-3156",
        "Sudo Sudo (CVE-2021-3156) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/sudo/version", 200,
        "\"sudo\"", "\"sudo\"",
        "tech/stack=sudo"
    },
    {
        "NVT-KEV-CVE-2021-31166",
        "Microsoft HTTP Protocol Stack (CVE-2021-31166) KEV Surface & Version M"
        "etadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/http-protocol-stack/version", 200,
        "\"http-protocol-stack\"", "\"microsoft\"",
        "tech/stack=http\\-protocol\\-stack"
    },
    {
        "NVT-KEV-CVE-2017-0148",
        "Microsoft SMBv1 server (CVE-2017-0148) KEV Surface & Version Metadata "
        "Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/smbv1-server/version", 200,
        "\"smbv1-server\"", "\"microsoft\"",
        "tech/stack=smbv1\\-server"
    },
    {
        "NVT-KEV-CVE-2022-22965",
        "VMware Spring Framework (CVE-2022-22965) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-94",
        "/api/v1/spring-framework/version", 200,
        "\"spring-framework\"", "\"vmware\"",
        "tech/stack=spring\\-framework"
    },
    {
        "NVT-KEV-CVE-2022-22675",
        "Apple macOS (CVE-2022-22675) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/macos/version", 200,
        "\"macos\"", "\"apple\"",
        "tech/stack=macos"
    },
    {
        "NVT-KEV-CVE-2022-22674",
        "Apple macOS (CVE-2022-22674) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/macos/version", 200,
        "\"macos\"", "\"apple\"",
        "tech/stack=macos"
    },
    {
        "NVT-KEV-CVE-2021-45382",
        "D-Link Multiple Routers (CVE-2021-45382) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/multiple-routers/version", 200,
        "\"multiple-routers\"", "\"d-link\"",
        "tech/stack=multiple\\-routers"
    },
    {
        "NVT-KEV-CVE-2022-26871",
        "Trend Micro Apex Central (CVE-2022-26871) KEV Surface & Version Metada"
        "ta Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/apex-central/version", 200,
        "\"apex-central\"", "\"trend-micro\"",
        "tech/stack=apex\\-central"
    },
    {
        "NVT-KEV-CVE-2022-1040",
        "Sophos Firewall (CVE-2022-1040) KEV Surface & Version Metadata Exposur"
        "e",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/firewall/version", 200,
        "\"firewall\"", "\"sophos\"",
        "tech/stack=firewall"
    },
    {
        "NVT-KEV-CVE-2021-34484",
        "Microsoft Windows (CVE-2021-34484) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-284",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2021-28799",
        "QNAP Network Attached Storage (NAS) (CVE-2021-28799) KEV Surface & Ver"
        "sion Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-284",
        "/api/v1/network-attached-storage-nas/version", 200,
        "\"network-attached-storage-nas\"", "\"qnap\"",
        "tech/stack=network\\-attached\\-storage\\-nas"
    },
    {
        "NVT-KEV-CVE-2021-21551",
        "Dell dbutil Driver (CVE-2021-21551) KEV Surface & Version Metadata Exp"
        "osure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/dbutil-driver/version", 200,
        "\"dbutil-driver\"", "\"dell\"",
        "tech/stack=dbutil\\-driver"
    },
    {
        "NVT-KEV-CVE-2018-10562",
        "Dasan Gigabit Passive Optical Network (GPON) Routers (CVE-2018-10562) "
        "KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-78",
        "/api/v1/gigabit-passive-optical-network-gpon/version", 200,
        "\"gigabit-passive-optical-network-gpon\"", "\"dasan\"",
        "tech/stack=gigabit\\-passive\\-optical\\-network\\-gpon"
    },
    {
        "NVT-KEV-CVE-2018-10561",
        "Dasan Gigabit Passive Optical Network (GPON) Routers (CVE-2018-10561) "
        "KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-287",
        "/api/v1/gigabit-passive-optical-network-gpon/version", 200,
        "\"gigabit-passive-optical-network-gpon\"", "\"dasan\"",
        "tech/stack=gigabit\\-passive\\-optical\\-network\\-gpon"
    },
    {
        "NVT-KEV-CVE-2022-1096",
        "Google Chromium V8 (CVE-2022-1096) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/chromium-v8/version", 200,
        "\"chromium-v8\"", "\"google\"",
        "tech/stack=chromium\\-v8"
    },
    {
        "NVT-KEV-CVE-2022-0543",
        "Redis Debian-specific Redis Servers (CVE-2022-0543) KEV Surface & Vers"
        "ion Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-284",
        "/api/v1/debian-specific-redis-servers/version", 200,
        "\"debian-specific-redis-servers\"", "\"redis\"",
        "tech/stack=debian\\-specific\\-redis\\-servers"
    },
    {
        "NVT-KEV-CVE-2021-38646",
        "Microsoft Office (CVE-2021-38646) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/office/version", 200,
        "\"office\"", "\"microsoft\"",
        "tech/stack=office"
    },
    {
        "NVT-KEV-CVE-2021-34486",
        "Microsoft Windows (CVE-2021-34486) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2021-26085",
        "Atlassian Confluence Server (CVE-2021-26085) KEV Surface & Version Met"
        "adata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/confluence-server/version", 200,
        "\"confluence-server\"", "\"atlassian\"",
        "tech/stack=confluence\\-server"
    },
    {
        "NVT-KEV-CVE-2021-20028",
        "SonicWall Secure Remote Access (SRA) (CVE-2021-20028) KEV Surface & Ve"
        "rsion Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-89",
        "/api/v1/secure-remote-access-sra/version", 200,
        "\"secure-remote-access-sra\"", "\"sonicwall\"",
        "tech/stack=secure\\-remote\\-access\\-sra"
    },
    {
        "NVT-KEV-CVE-2019-7483",
        "SonicWall SMA100 (CVE-2019-7483) KEV Surface & Version Metadata Exposu"
        "re",
        "CISA KEV Exposure Posture", "High", 88, "CWE-22",
        "/api/v1/sma100/version", 200,
        "\"sma100\"", "\"sonicwall\"",
        "tech/stack=sma100"
    },
    {
        "NVT-KEV-CVE-2018-8440",
        "Microsoft Windows (CVE-2018-8440) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2018-8406",
        "Microsoft DirectX Graphics Kernel (DXGKRNL) (CVE-2018-8406) KEV Surfac"
        "e & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/directx-graphics-kernel-dxgkrnl/version", 200,
        "\"directx-graphics-kernel-dxgkrnl\"", "\"microsoft\"",
        "tech/stack=directx\\-graphics\\-kernel\\-dxgkrnl"
    },
    {
        "NVT-KEV-CVE-2018-8405",
        "Microsoft DirectX Graphics Kernel (DXGKRNL) (CVE-2018-8405) KEV Surfac"
        "e & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/directx-graphics-kernel-dxgkrnl/version", 200,
        "\"directx-graphics-kernel-dxgkrnl\"", "\"microsoft\"",
        "tech/stack=directx\\-graphics\\-kernel\\-dxgkrnl"
    },
    {
        "NVT-KEV-CVE-2017-0213",
        "Microsoft Windows (CVE-2017-0213) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2017-0059",
        "Microsoft Internet Explorer (CVE-2017-0059) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-200",
        "/api/v1/internet-explorer/version", 200,
        "\"internet-explorer\"", "\"microsoft\"",
        "tech/stack=internet\\-explorer"
    },
    {
        "NVT-KEV-CVE-2017-0037",
        "Microsoft Edge and Internet Explorer (CVE-2017-0037) KEV Surface & Ver"
        "sion Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/edge-and-internet-explorer/version", 200,
        "\"edge-and-internet-explorer\"", "\"microsoft\"",
        "tech/stack=edge\\-and\\-internet\\-explorer"
    },
    {
        "NVT-KEV-CVE-2016-7201",
        "Microsoft Edge (CVE-2016-7201) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/edge/version", 200,
        "\"edge\"", "\"microsoft\"",
        "tech/stack=edge"
    },
    {
        "NVT-KEV-CVE-2016-7200",
        "Microsoft Edge (CVE-2016-7200) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/edge/version", 200,
        "\"edge\"", "\"microsoft\"",
        "tech/stack=edge"
    },
    {
        "NVT-KEV-CVE-2016-0189",
        "Microsoft Internet Explorer (CVE-2016-0189) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/internet-explorer/version", 200,
        "\"internet-explorer\"", "\"microsoft\"",
        "tech/stack=internet\\-explorer"
    },
    {
        "NVT-KEV-CVE-2016-0151",
        "Microsoft Client-Server Run-time Subsystem (CSRSS) (CVE-2016-0151) KEV"
        " Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/client-server-run-time-subsystem-csr/version", 200,
        "\"client-server-run-time-subsystem-csr\"", "\"microsoft\"",
        "tech/stack=client\\-server\\-run\\-time\\-subsystem\\-csr"
    },
    {
        "NVT-KEV-CVE-2016-0040",
        "Microsoft Windows (CVE-2016-0040) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2015-2426",
        "Microsoft Windows (CVE-2015-2426) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2015-2419",
        "Microsoft Internet Explorer (CVE-2015-2419) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/internet-explorer/version", 200,
        "\"internet-explorer\"", "\"microsoft\"",
        "tech/stack=internet\\-explorer"
    },
    {
        "NVT-KEV-CVE-2015-1770",
        "Microsoft Office (CVE-2015-1770) KEV Surface & Version Metadata Exposu"
        "re",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/office/version", 200,
        "\"office\"", "\"microsoft\"",
        "tech/stack=office"
    },
    {
        "NVT-KEV-CVE-2013-3660",
        "Microsoft Win32k (CVE-2013-3660) KEV Surface & Version Metadata Exposu"
        "re",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/win32k/version", 200,
        "\"win32k\"", "\"microsoft\"",
        "tech/stack=win32k"
    },
    {
        "NVT-KEV-CVE-2013-2729",
        "Adobe Reader and Acrobat (CVE-2013-2729) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/reader-and-acrobat/version", 200,
        "\"reader-and-acrobat\"", "\"adobe\"",
        "tech/stack=reader\\-and\\-acrobat"
    },
    {
        "NVT-KEV-CVE-2013-2551",
        "Microsoft Internet Explorer (CVE-2013-2551) KEV Surface & Version Meta"
        "data Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/internet-explorer/version", 200,
        "\"internet-explorer\"", "\"microsoft\"",
        "tech/stack=internet\\-explorer"
    },
    {
        "NVT-KEV-CVE-2013-2465",
        "Oracle Java SE (CVE-2013-2465) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/java-se/version", 200,
        "\"java-se\"", "\"oracle\"",
        "tech/stack=java\\-se"
    },
    {
        "NVT-KEV-CVE-2013-1690",
        "Mozilla Firefox and Thunderbird (CVE-2013-1690) KEV Surface & Version "
        "Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/firefox-and-thunderbird/version", 200,
        "\"firefox-and-thunderbird\"", "\"mozilla\"",
        "tech/stack=firefox\\-and\\-thunderbird"
    },
    {
        "NVT-KEV-CVE-2012-5076",
        "Oracle Java SE (CVE-2012-5076) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/java-se/version", 200,
        "\"java-se\"", "\"oracle\"",
        "tech/stack=java\\-se"
    },
    {
        "NVT-KEV-CVE-2012-2539",
        "Microsoft Word (CVE-2012-2539) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/word/version", 200,
        "\"word\"", "\"microsoft\"",
        "tech/stack=word"
    },
    {
        "NVT-KEV-CVE-2012-2034",
        "Adobe Flash Player (CVE-2012-2034) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/flash-player/version", 200,
        "\"flash-player\"", "\"adobe\"",
        "tech/stack=flash\\-player"
    },
    {
        "NVT-KEV-CVE-2012-0518",
        "Oracle Fusion Middleware (CVE-2012-0518) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/fusion-middleware/version", 200,
        "\"fusion-middleware\"", "\"oracle\"",
        "tech/stack=fusion\\-middleware"
    },
    {
        "NVT-KEV-CVE-2011-2005",
        "Microsoft Ancillary Function Driver (afd.sys) (CVE-2011-2005) KEV Surf"
        "ace & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/ancillary-function-driver-afd-sys/version", 200,
        "\"ancillary-function-driver-afd-sys\"", "\"microsoft\"",
        "tech/stack=ancillary\\-function\\-driver\\-afd\\-sys"
    },
    {
        "NVT-KEV-CVE-2010-4398",
        "Microsoft Windows (CVE-2010-4398) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2022-26318",
        "WatchGuard Firebox and XTM Appliances (CVE-2022-26318) KEV Surface & V"
        "ersion Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/firebox-and-xtm-appliances/version", 200,
        "\"firebox-and-xtm-appliances\"", "\"watchguard\"",
        "tech/stack=firebox\\-and\\-xtm\\-appliances"
    },
    {
        "NVT-KEV-CVE-2022-26143",
        "Mitel MiCollab, MiVoice Business Express (CVE-2022-26143) KEV Surface "
        "& Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-306",
        "/api/v1/micollab-mivoice-business-express/version", 200,
        "\"micollab-mivoice-business-express\"", "\"mitel\"",
        "tech/stack=micollab\\-mivoice\\-business\\-express"
    },
    {
        "NVT-KEV-CVE-2022-21999",
        "Microsoft Windows (CVE-2022-21999) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2021-42237",
        "Sitecore XP (CVE-2021-42237) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-502",
        "/api/v1/prod-xp/version", 200,
        "\"prod-xp\"", "\"sitecore\"",
        "tech/stack=prod\\-xp"
    },
    {
        "NVT-KEV-CVE-2021-22941",
        "Citrix ShareFile (CVE-2021-22941) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-284",
        "/api/v1/sharefile/version", 200,
        "\"sharefile\"", "\"citrix\"",
        "tech/stack=sharefile"
    },
    {
        "NVT-KEV-CVE-2020-9377",
        "D-Link DIR-610 Devices (CVE-2020-9377) KEV Surface & Version Metadata "
        "Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/dir-610-devices/version", 200,
        "\"dir-610-devices\"", "\"d-link\"",
        "tech/stack=dir\\-610\\-devices"
    },
    {
        "NVT-KEV-CVE-2020-9054",
        "Zyxel Multiple Network-Attached Storage (NAS) Devices (CVE-2020-9054) "
        "KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/multiple-network-attached-storage-na/version", 200,
        "\"multiple-network-attached-storage-na\"", "\"zyxel\"",
        "tech/stack=multiple\\-network\\-attached\\-storage\\-na"
    },
    {
        "NVT-KEV-CVE-2020-7247",
        "OpenBSD OpenSMTPD (CVE-2020-7247) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/opensmtpd/version", 200,
        "\"opensmtpd\"", "\"openbsd\"",
        "tech/stack=opensmtpd"
    },
    {
        "NVT-KEV-CVE-2020-5410",
        "VMware Tanzu Spring Cloud Configuration (Config) Server (CVE-2020-5410"
        ") KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/spring-cloud-configuration-config-se/version", 200,
        "\"spring-cloud-configuration-config-se\"", "\"vmware-tanzu\"",
        "tech/stack=spring\\-cloud\\-configuration\\-config\\-se"
    },
    {
        "NVT-KEV-CVE-2020-25223",
        "Sophos SG UTM (CVE-2020-25223) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/sg-utm/version", 200,
        "\"sg-utm\"", "\"sophos\"",
        "tech/stack=sg\\-utm"
    },
    {
        "NVT-KEV-CVE-2020-2506",
        "QNAP Systems Helpdesk (CVE-2020-2506) KEV Surface & Version Metadata E"
        "xposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-284",
        "/api/v1/helpdesk/version", 200,
        "\"helpdesk\"", "\"qnap-systems\"",
        "tech/stack=helpdesk"
    },
    {
        "NVT-KEV-CVE-2020-2021",
        "Palo Alto Networks PAN-OS (CVE-2020-2021) KEV Surface & Version Metada"
        "ta Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/pan-os/version", 200,
        "\"pan-os\"", "\"palo-alto-networks\"",
        "tech/stack=pan\\-os"
    },
    {
        "NVT-KEV-CVE-2020-1956",
        "Apache Kylin (CVE-2020-1956) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/kylin/version", 200,
        "\"kylin\"", "\"apache\"",
        "tech/stack=kylin"
    },
    {
        "NVT-KEV-CVE-2020-1631",
        "Juniper Junos OS (CVE-2020-1631) KEV Surface & Version Metadata Exposu"
        "re",
        "CISA KEV Exposure Posture", "High", 88, "CWE-22",
        "/api/v1/junos-os/version", 200,
        "\"junos-os\"", "\"juniper\"",
        "tech/stack=junos\\-os"
    },
    {
        "NVT-KEV-CVE-2019-6340",
        "Drupal Core (CVE-2019-6340) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-502",
        "/api/v1/core/version", 200,
        "\"core\"", "\"drupal\"",
        "tech/stack=core"
    },
    {
        "NVT-KEV-CVE-2019-2616",
        "Oracle BI Publisher (Formerly XML Publisher) (CVE-2019-2616) KEV Surfa"
        "ce & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/bi-publisher-formerly-xml-publisher/version", 200,
        "\"bi-publisher-formerly-xml-publisher\"", "\"oracle\"",
        "tech/stack=bi\\-publisher\\-formerly\\-xml\\-publisher"
    },
    {
        "NVT-KEV-CVE-2019-16920",
        "D-Link Multiple Routers (CVE-2019-16920) KEV Surface & Version Metadat"
        "a Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/multiple-routers/version", 200,
        "\"multiple-routers\"", "\"d-link\"",
        "tech/stack=multiple\\-routers"
    },
    {
        "NVT-KEV-CVE-2019-15107",
        "Webmin Webmin (CVE-2019-15107) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-78",
        "/api/v1/webmin/version", 200,
        "\"webmin\"", "\"webmin\"",
        "tech/stack=webmin"
    },
    {
        "NVT-KEV-CVE-2019-12991",
        "Citrix SD-WAN and NetScaler (CVE-2019-12991) KEV Surface & Version Met"
        "adata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/sd-wan-and-netscaler/version", 200,
        "\"sd-wan-and-netscaler\"", "\"citrix\"",
        "tech/stack=sd\\-wan\\-and\\-netscaler"
    },
    {
        "NVT-KEV-CVE-2019-12989",
        "Citrix SD-WAN and NetScaler (CVE-2019-12989) KEV Surface & Version Met"
        "adata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-89",
        "/api/v1/sd-wan-and-netscaler/version", 200,
        "\"sd-wan-and-netscaler\"", "\"citrix\"",
        "tech/stack=sd\\-wan\\-and\\-netscaler"
    },
    {
        "NVT-KEV-CVE-2019-11043",
        "PHP FastCGI Process Manager (FPM) (CVE-2019-11043) KEV Surface & Versi"
        "on Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-1104",
        "/api/v1/fastcgi-process-manager-fpm/version", 200,
        "\"fastcgi-process-manager-fpm\"", "\"php\"",
        "tech/stack=fastcgi\\-process\\-manager\\-fpm"
    },
    {
        "NVT-KEV-CVE-2019-10068",
        "Kentico Xperience (CVE-2019-10068) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-502",
        "/api/v1/xperience/version", 200,
        "\"xperience\"", "\"kentico\"",
        "tech/stack=xperience"
    },
    {
        "NVT-KEV-CVE-2019-1003030",
        "Jenkins Matrix Project Plugin (CVE-2019-1003030) KEV Surface & Version"
        " Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/matrix-project-plugin/version", 200,
        "\"matrix-project-plugin\"", "\"jenkins\"",
        "tech/stack=matrix\\-project\\-plugin"
    },
    {
        "NVT-KEV-CVE-2019-0903",
        "Microsoft Graphics Device Interface (GDI) (CVE-2019-0903) KEV Surface "
        "& Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/graphics-device-interface-gdi/version", 200,
        "\"graphics-device-interface-gdi\"", "\"microsoft\"",
        "tech/stack=graphics\\-device\\-interface\\-gdi"
    },
    {
        "NVT-KEV-CVE-2018-8414",
        "Microsoft Windows (CVE-2018-8414) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/windows/version", 200,
        "\"windows\"", "\"microsoft\"",
        "tech/stack=windows"
    },
    {
        "NVT-KEV-CVE-2018-8373",
        "Microsoft Internet Explorer Scripting Engine (CVE-2018-8373) KEV Surfa"
        "ce & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/internet-explorer-scripting-engine/version", 200,
        "\"internet-explorer-scripting-engine\"", "\"microsoft\"",
        "tech/stack=internet\\-explorer\\-scripting\\-engine"
    },
    {
        "NVT-KEV-CVE-2018-6961",
        "VMware SD-WAN Edge (CVE-2018-6961) KEV Surface & Version Metadata Expo"
        "sure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/sd-wan-edge/version", 200,
        "\"sd-wan-edge\"", "\"vmware\"",
        "tech/stack=sd\\-wan\\-edge"
    },
    {
        "NVT-KEV-CVE-2018-14839",
        "LG N1A1 NAS (CVE-2018-14839) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/n1a1-nas/version", 200,
        "\"n1a1-nas\"", "\"prod-lg\"",
        "tech/stack=n1a1\\-nas"
    },
    {
        "NVT-KEV-CVE-2018-1273",
        "VMware Tanzu Spring Data Commons (CVE-2018-1273) KEV Surface & Version"
        " Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-94",
        "/api/v1/spring-data-commons/version", 200,
        "\"spring-data-commons\"", "\"vmware-tanzu\"",
        "tech/stack=spring\\-data\\-commons"
    },
    {
        "NVT-KEV-CVE-2018-11138",
        "Quest KACE System Management Appliance (CVE-2018-11138) KEV Surface & "
        "Version Metadata Exposure",
        "CISA KEV Exposure Posture", "Critical", 98, "CWE-78",
        "/api/v1/kace-system-management-appliance/version", 200,
        "\"kace-system-management-appliance\"", "\"quest\"",
        "tech/stack=kace\\-system\\-management\\-appliance"
    },
    {
        "NVT-KEV-CVE-2018-0147",
        "Cisco Secure Access Control System (ACS) (CVE-2018-0147) KEV Surface &"
        " Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/secure-access-control-system-acs/version", 200,
        "\"secure-access-control-system-acs\"", "\"cisco\"",
        "tech/stack=secure\\-access\\-control\\-system\\-acs"
    },
    {
        "NVT-KEV-CVE-2018-0125",
        "Cisco VPN Routers (CVE-2018-0125) KEV Surface & Version Metadata Expos"
        "ure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/vpn-routers/version", 200,
        "\"vpn-routers\"", "\"cisco\"",
        "tech/stack=vpn\\-routers"
    },
    {
        "NVT-KEV-CVE-2017-6334",
        "NETGEAR DGN2200 Devices (CVE-2017-6334) KEV Surface & Version Metadata"
        " Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-78",
        "/api/v1/dgn2200-devices/version", 200,
        "\"dgn2200-devices\"", "\"netgear\"",
        "tech/stack=dgn2200\\-devices"
    },
    {
        "NVT-KEV-CVE-2017-6316",
        "Citrix NetScaler SD-WAN Enterprise, CloudBridge Virtual WAN, and XenMo"
        "bile Server (CVE-2017-6316) KEV Surface & Version Metadata Exposure",
        "CISA KEV Exposure Posture", "High", 88, "CWE-1104",
        "/api/v1/netscaler-sd-wan-enterprise-cloudbri/version", 200,
        "\"netscaler-sd-wan-enterprise-cloudbri\"", "\"citrix\"",
        "tech/stack=netscaler\\-sd\\-wan\\-enterprise\\-cloudbri"
    },
};
uint32_t nvt_part2_count() {
    return static_cast<uint32_t>(sizeof(kNativeNvtPart2) / sizeof(kNativeNvtPart2[0]));
}
static std::once_flag g_nvt2_sort_once;
static std::vector<const NativeNvtSpec*> g_nvt2_sorted;

const NativeNvtSpec* lookup_nvt_part2(const char* nvt_id) {
    if (!nvt_id || !*nvt_id) return nullptr;
    std::call_once(g_nvt2_sort_once, []() {
        const size_t n = sizeof(kNativeNvtPart2) / sizeof(kNativeNvtPart2[0]);
        g_nvt2_sorted.reserve(n);
        for (size_t i = 0; i < n; ++i) {
            g_nvt2_sorted.push_back(&kNativeNvtPart2[i]);
        }
        std::sort(g_nvt2_sorted.begin(), g_nvt2_sorted.end(),
            [](const NativeNvtSpec* a, const NativeNvtSpec* b) {
                return std::strcmp(a->id, b->id) < 0;
            });
    });
    auto it = std::lower_bound(g_nvt2_sorted.begin(), g_nvt2_sorted.end(), nvt_id,
        [](const NativeNvtSpec* a, const char* k) {
            return std::strcmp(a->id, k) < 0;
        });
    if (it != g_nvt2_sorted.end() && std::strcmp((*it)->id, nvt_id) == 0) {
        return *it;
    }
    return nullptr;
}
} // namespace deadhand_rodata
