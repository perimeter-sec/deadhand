// DEADHAND Pure-Go Windows MSRC Multi-Hop KB Supersedence DAG & PE GDR/LDR Build-Branch Verifier (ABI=1000, CGO=0)
// SPDX-License-Identifier: MIT
// Direct O(log N) SQLite3 B-Tree integer seeker on idx_win_msrc_build (windows_msrc_lsc) + 256-hop cycle-safe
// transitive KB supersedence evaluator + dual GDR vs LDR/QFE watermark & Pending-Reboot compliance verifier.
package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strings"
)

type winEditionRoleGo int

const (
	winRoleAnyGo winEditionRoleGo = iota
	winRoleServerGo
	winRoleClientGo
)

type WindowsMsrcMissingPatchGo struct {
	RuleID      string   `json:"rule_id"`
	CVE         string   `json:"cve"`
	Title       string   `json:"title"`
	Severity    string   `json:"severity"`
	CVSS        float64  `json:"cvss"`
	CWE         string   `json:"cwe"`
	IsKEV       bool     `json:"is_kev"`
	QoD         int      `json:"qod"`
	Asset       string   `json:"asset"`
	CPE23       string   `json:"cpe23"`
	BuildBranch string   `json:"build_branch"`
	FixingKB    string   `json:"fixing_kb"`
	FixingKBs   []string `json:"fixing_kbs,omitempty"`
	MinFixedUBR int      `json:"min_fixed_ubr"`
	Evidence    string   `json:"evidence"`
	Remediation string   `json:"remediation"`
}

type msrcFlexBoolGo bool

func parseWinPendingFlagGo(raw string) bool {
	s := strings.ToLower(strings.Trim(strings.TrimSpace(raw), `"`))
	if s == "" {
		return false
	}
	if strings.HasPrefix(s, "0x") {
		var hv uint64
		if _, err := fmt.Sscanf(s[2:], "%x", &hv); err == nil {
			return hv != 0
		}
	}
	allDigits := true
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		var dv uint64
		if _, err := fmt.Sscanf(s, "%d", &dv); err == nil {
			return dv != 0
		}
	}
	return s == "true" || s == "yes"
}

func (fb *msrcFlexBoolGo) UnmarshalJSON(raw []byte) error {
	*fb = msrcFlexBoolGo(parseWinPendingFlagGo(string(raw)))
	return nil
}

type WindowsMsrcEvalReqGo struct {
	IntelDBPath     string                    `json:"intel_db_path,omitempty"`
	Host            string                    `json:"host,omitempty"`
	AssetURI        string                    `json:"asset_uri,omitempty"`
	ProductName     string                    `json:"product_name,omitempty"`
	BuildMajor      int                       `json:"build_major"`
	UBR             int                       `json:"ubr"`
	BuildBranch     string                    `json:"build_branch,omitempty"`
	BuildLabEx      string                    `json:"build_lab_ex,omitempty"`
	FileVersion     string                    `json:"file_version,omitempty"`
	RebootPending   msrcFlexBoolGo            `json:"reboot_pending,omitempty"`
	InstalledKBs    []string                  `json:"installed_kbs,omitempty"`
	Registry        map[string]string         `json:"registry,omitempty"`
	ExtraAdvisories []WindowsMsrcCsafRecordGo `json:"extra_advisories,omitempty"`
}

type WindowsMsrcEvalReportGo struct {
	ABI                 int                         `json:"abi"`
	OK                  bool                        `json:"ok"`
	Host                string                      `json:"host"`
	CPE23               string                      `json:"cpe23"`
	BuildMajor          int                         `json:"build_major"`
	EffectiveBuildMajor int                         `json:"effective_build_major"`
	EffectiveUBR        int                         `json:"effective_ubr"`
	EffectiveGdrUBR     int                         `json:"effective_gdr_ubr"`
	EffectiveLdrUBR     int                         `json:"effective_ldr_ubr"`
	BuildBranch         string                      `json:"build_branch"`
	RebootPending       bool                        `json:"reboot_pending"`
	AdvisoriesEvaluated int                         `json:"advisories_evaluated"`
	MissingPatches      []WindowsMsrcMissingPatchGo `json:"missing_patches"`
	Error               string                      `json:"error,omitempty"`
}

type winKnownKbUbrSpecGo struct {
	build int
	kb    string
	ubr   int
}

var winKnownRollupKbUbrGo = []winKnownKbUbrSpecGo{
	{14393, "KB5041773", 7259}, {14393, "KB5044293", 7428}, {14393, "KB5046612", 7515},
	{14393, "KB5048652", 7606}, {14393, "KB5050013", 7699},
	{17763, "KB5009557", 2452}, {17763, "KB5034768", 5458}, {17763, "KB5041578", 6189},
	{17763, "KB5044277", 6414}, {17763, "KB5046615", 6532}, {17763, "KB5048685", 6659},
	{17763, "KB5050008", 6775},
	{19045, "KB5034763", 4046}, {19045, "KB5041580", 4780}, {19045, "KB5044273", 5011},
	{19045, "KB5046613", 5131}, {19045, "KB5048652", 5247},
	{20348, "KB5009555", 469}, {20348, "KB5022291", 1487}, {20348, "KB5034770", 2322},
	{20348, "KB5036894", 2402}, {20348, "KB5041575", 2655}, {20348, "KB5044281", 2762},
	{20348, "KB5046616", 2849}, {20348, "KB5048661", 2966}, {20348, "KB5049983", 3091},
	{20348, "KB5051979", 3207},
	{22621, "KB5022303", 1105}, {22621, "KB5034765", 3155}, {22621, "KB5041585", 4037},
	{22621, "KB5044285", 4317}, {22621, "KB5046633", 4460}, {22621, "KB5048685", 4602},
	{22631, "KB5034765", 3155}, {22631, "KB5041585", 4037}, {22631, "KB5044285", 4317},
	{22631, "KB5046633", 4460}, {22631, "KB5048685", 4602},
	{26100, "KB5041571", 1457}, {26100, "KB5044284", 2033}, {26100, "KB5046617", 2314},
	{26100, "KB5048667", 2605},
}

var winMsrcBaselineRulesGo = []WindowsMsrcCsafRecordGo{
	{CveID: "CVE-2024-38063", BuildMajor: 14393, MinFixedUBR: 7259, FixingKB: "KB5041773", CVSS: 9.8, CWE: "CWE-190", IsKEV: true, Summary: "Windows TCP/IP IPv6 Stack Missing Cumulative Security Update"},
	{CveID: "CVE-2024-38063", BuildMajor: 17763, MinFixedUBR: 6189, FixingKB: "KB5041578", CVSS: 9.8, CWE: "CWE-190", IsKEV: true, Summary: "Windows TCP/IP IPv6 Stack Missing Cumulative Security Update"},
	{CveID: "CVE-2024-38063", BuildMajor: 19045, MinFixedUBR: 4780, FixingKB: "KB5041580", CVSS: 9.8, CWE: "CWE-190", IsKEV: true, Summary: "Windows TCP/IP IPv6 Stack Missing Cumulative Security Update"},
	{CveID: "CVE-2024-38063", BuildMajor: 20348, MinFixedUBR: 2655, FixingKB: "KB5041575", CVSS: 9.8, CWE: "CWE-190", IsKEV: true, Summary: "Windows TCP/IP IPv6 Stack Missing Cumulative Security Update"},
	{CveID: "CVE-2024-38063", BuildMajor: 22621, MinFixedUBR: 4037, FixingKB: "KB5041585", CVSS: 9.8, CWE: "CWE-190", IsKEV: true, Summary: "Windows TCP/IP IPv6 Stack Missing Cumulative Security Update"},
	{CveID: "CVE-2024-38063", BuildMajor: 22631, MinFixedUBR: 4037, FixingKB: "KB5041585", CVSS: 9.8, CWE: "CWE-190", IsKEV: true, Summary: "Windows TCP/IP IPv6 Stack Missing Cumulative Security Update"},
	{CveID: "CVE-2024-43572", BuildMajor: 14393, MinFixedUBR: 7428, FixingKB: "KB5044293", CVSS: 7.8, CWE: "CWE-94", IsKEV: true, Summary: "Windows Management Console (MMC) Missing Cumulative Update"},
	{CveID: "CVE-2024-43572", BuildMajor: 17763, MinFixedUBR: 6414, FixingKB: "KB5044277", CVSS: 7.8, CWE: "CWE-94", IsKEV: true, Summary: "Windows Management Console (MMC) Missing Cumulative Update"},
	{CveID: "CVE-2024-43572", BuildMajor: 19045, MinFixedUBR: 5011, FixingKB: "KB5044273", CVSS: 7.8, CWE: "CWE-94", IsKEV: true, Summary: "Windows Management Console (MMC) Missing Cumulative Update"},
	{CveID: "CVE-2024-43572", BuildMajor: 20348, MinFixedUBR: 2762, FixingKB: "KB5044281", CVSS: 7.8, CWE: "CWE-94", IsKEV: true, Summary: "Windows Management Console (MMC) Missing Cumulative Update"},
	{CveID: "CVE-2024-43572", BuildMajor: 22621, MinFixedUBR: 4317, FixingKB: "KB5044285", CVSS: 7.8, CWE: "CWE-94", IsKEV: true, Summary: "Windows Management Console (MMC) Missing Cumulative Update"},
	{CveID: "CVE-2024-43572", BuildMajor: 22631, MinFixedUBR: 4317, FixingKB: "KB5044285", CVSS: 7.8, CWE: "CWE-94", IsKEV: true, Summary: "Windows Management Console (MMC) Missing Cumulative Update"},
	{CveID: "CVE-2024-43572", BuildMajor: 26100, MinFixedUBR: 2033, FixingKB: "KB5044284", CVSS: 7.8, CWE: "CWE-94", IsKEV: true, Summary: "Windows Management Console (MMC) Missing Cumulative Update"},
	{CveID: "CVE-2024-43451", BuildMajor: 14393, MinFixedUBR: 7515, FixingKB: "KB5046612", CVSS: 6.5, CWE: "CWE-200", IsKEV: true, Summary: "Windows NTLM Authentication Stack Missing Cumulative Update"},
	{CveID: "CVE-2024-43451", BuildMajor: 17763, MinFixedUBR: 6532, FixingKB: "KB5046615", CVSS: 6.5, CWE: "CWE-200", IsKEV: true, Summary: "Windows NTLM Authentication Stack Missing Cumulative Update"},
	{CveID: "CVE-2024-43451", BuildMajor: 19045, MinFixedUBR: 5131, FixingKB: "KB5046613", CVSS: 6.5, CWE: "CWE-200", IsKEV: true, Summary: "Windows NTLM Authentication Stack Missing Cumulative Update"},
	{CveID: "CVE-2024-43451", BuildMajor: 20348, MinFixedUBR: 2849, FixingKB: "KB5046616", CVSS: 6.5, CWE: "CWE-200", IsKEV: true, Summary: "Windows NTLM Authentication Stack Missing Cumulative Update"},
	{CveID: "CVE-2024-43451", BuildMajor: 22621, MinFixedUBR: 4460, FixingKB: "KB5046633", CVSS: 6.5, CWE: "CWE-200", IsKEV: true, Summary: "Windows NTLM Authentication Stack Missing Cumulative Update"},
	{CveID: "CVE-2024-43451", BuildMajor: 22631, MinFixedUBR: 4460, FixingKB: "KB5046633", CVSS: 6.5, CWE: "CWE-200", IsKEV: true, Summary: "Windows NTLM Authentication Stack Missing Cumulative Update"},
	{CveID: "CVE-2024-43451", BuildMajor: 26100, MinFixedUBR: 2314, FixingKB: "KB5046617", CVSS: 6.5, CWE: "CWE-200", IsKEV: true, Summary: "Windows NTLM Authentication Stack Missing Cumulative Update"},
	{CveID: "CVE-2024-21338", BuildMajor: 17763, MinFixedUBR: 5458, FixingKB: "KB5034768", CVSS: 7.8, CWE: "CWE-269", IsKEV: true, Summary: "Windows Kernel AppLocker Driver Missing Security Update"},
	{CveID: "CVE-2024-21338", BuildMajor: 20348, MinFixedUBR: 2322, FixingKB: "KB5034770", CVSS: 7.8, CWE: "CWE-269", IsKEV: true, Summary: "Windows Kernel AppLocker Driver Missing Security Update"},
	{CveID: "CVE-2024-21338", BuildMajor: 19045, MinFixedUBR: 4046, FixingKB: "KB5034763", CVSS: 7.8, CWE: "CWE-269", IsKEV: true, Summary: "Windows Kernel AppLocker Driver Missing Security Update"},
	{CveID: "CVE-2024-21338", BuildMajor: 22621, MinFixedUBR: 3155, FixingKB: "KB5034765", CVSS: 7.8, CWE: "CWE-269", IsKEV: true, Summary: "Windows Kernel AppLocker Driver Missing Security Update"},
	{CveID: "CVE-2024-21338", BuildMajor: 22631, MinFixedUBR: 3155, FixingKB: "KB5034765", CVSS: 7.8, CWE: "CWE-269", IsKEV: true, Summary: "Windows Kernel AppLocker Driver Missing Security Update"},
	{CveID: "CVE-2023-21768", BuildMajor: 20348, MinFixedUBR: 1487, FixingKB: "KB5022291", CVSS: 7.8, CWE: "CWE-269", IsKEV: true, Summary: "Windows Ancillary Function Driver (AFD.sys) Missing Security Update"},
	{CveID: "CVE-2022-21907", BuildMajor: 17763, MinFixedUBR: 2452, FixingKB: "KB5009557", CVSS: 9.8, CWE: "CWE-400", IsKEV: true, Summary: "Windows HTTP.sys Protocol Stack Missing Security Update"},
	{CveID: "CVE-2022-21907", BuildMajor: 20348, MinFixedUBR: 469, FixingKB: "KB5009555", CVSS: 9.8, CWE: "CWE-400", IsKEV: true, Summary: "Windows HTTP.sys Protocol Stack Missing Security Update"},
}

func normalizeWinServicingBuildGo(buildMajor int, productName string) int {
	pLow := strings.ToLower(strings.TrimSpace(productName))
	if buildMajor >= 19041 && buildMajor <= 19043 {
		if strings.Contains(pLow, "21h2") {
			return 19044
		}
		return 19045
	}
	if buildMajor == 22621 && strings.Contains(pLow, "23h2") {
		return 22631
	}
	return buildMajor
}

func detectWinEditionRoleGo(productName string, effBuild int, rawUbr int) winEditionRoleGo {
	pLow := strings.ToLower(strings.TrimSpace(productName))
	if strings.Contains(pLow, "server") {
		return winRoleServerGo
	}
	if strings.Contains(pLow, "windows 10") ||
		strings.Contains(pLow, "windows 11") ||
		strings.Contains(pLow, "windows 8") ||
		strings.Contains(pLow, "windows rt") ||
		strings.Contains(pLow, "enterprise") ||
		strings.Contains(pLow, "professional") ||
		strings.Contains(pLow, "education") ||
		strings.Contains(pLow, "home") {
		return winRoleClientGo
	}
	if effBuild == 26100 && rawUbr >= 32000 {
		return winRoleServerGo
	}
	if effBuild == 26100 && rawUbr >= 8800 && rawUbr < 20000 {
		return winRoleClientGo
	}
	return winRoleAnyGo
}

func classifyWinUbrBranchGo(effBuild int, ubr int, _ winEditionRoleGo) string {
	if ubr <= 0 {
		return "UNKNOWN"
	}
	if (effBuild >= 10240 && ubr >= 20000 && ubr < 30000) ||
		(effBuild > 0 && effBuild < 10240 && ubr >= 30000 && ubr < 40000) {
		return "LDR"
	}
	return "GDR"
}

func detectHostServicingBranchGo(
	effBuild int,
	rawUbr int,
	role winEditionRoleGo,
	branchHint string,
	buildLabEx string,
) string {
	bLow := strings.ToLower(strings.TrimSpace(branchHint))
	switch bLow {
	case "ldr", "qfe", "hotpatch", "limited":
		return "LDR"
	case "gdr", "general":
		return "GDR"
	}
	labLow := strings.ToLower(strings.TrimSpace(buildLabEx))
	if strings.Contains(labLow, "_ldr") ||
		strings.Contains(labLow, "_qfe") ||
		strings.Contains(labLow, ".ldr.") ||
		strings.Contains(labLow, ".qfe.") ||
		strings.Contains(labLow, "svc_hotpatch") ||
		strings.Contains(labLow, "hotpatch") {
		return "LDR"
	}
	if strings.Contains(labLow, "_gdr") || strings.Contains(labLow, ".gdr.") {
		return "GDR"
	}
	return classifyWinUbrBranchGo(effBuild, rawUbr, role)
}

func normalizeMsrcKbTokenGo(raw string) string {
	t := strings.ToUpper(strings.TrimSpace(raw))
	if t == "" {
		return ""
	}
	if strings.HasPrefix(t, "KB") {
		return t
	}
	allDigits := len(t) >= 5
	for i := 0; i < len(t) && allDigits; i++ {
		if t[i] < '0' || t[i] > '9' {
			allDigits = false
		}
	}
	if allDigits {
		return "KB" + t
	}
	return t
}

var win9600SecurityOnlyKbsGo = map[string]bool{
	"KB5003220": true, "KB5003681": true, "KB5004285": true, "KB5005106": true,
	"KB5005627": true, "KB5006729": true, "KB5007255": true, "KB5008285": true,
	"KB5009595": true, "KB5010395": true, "KB5011564": true, "KB5012639": true,
	"KB5014001": true, "KB5014746": true, "KB5015877": true, "KB5016683": true,
	"KB5017365": true, "KB5018476": true, "KB5019958": true, "KB5020010": true,
	"KB5021296": true, "KB5022346": true, "KB5022894": true, "KB5023764": true,
	"KB5025288": true, "KB5026409": true, "KB5027282": true, "KB5028223": true,
	"KB5029304": true, "KB5030287": true, "KB5031407": true,
}

func isDualEditionWinBuildGo(effBuild int) bool {
	return effBuild == 9600 || effBuild == 14393 || effBuild == 17763 || effBuild == 26100
}

func normalizeWinRegValMsrcGo(raw string) string {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		var hv uint64
		if _, err := fmt.Sscanf(s[2:], "%x", &hv); err == nil {
			return fmt.Sprintf("%d", hv)
		}
	}
	return s
}

func isAlwaysNonCumulativeKbGo(kb string, summaryLow string) bool {
	switch kb {
	case "KB890830", "KB2267602", "KB915597", "KB4052623", "KB5007651":
		return true
	}
	if win9600SecurityOnlyKbsGo[kb] {
		return true
	}
	return strings.Contains(summaryLow, "security only") ||
		strings.Contains(summaryLow, "security-only")
}

func isUtilityRowSummaryGo(summaryLow string) bool {
	return strings.Contains(summaryLow, "servicing stack") ||
		strings.Contains(summaryLow, "malicious software removal") ||
		strings.Contains(summaryLow, "security intelligence update") ||
		strings.Contains(summaryLow, "defender antivirus")
}

func isSubcomponentProductFamilyGo(pfLow string) bool {
	return strings.HasPrefix(pfLow, "microsoft .net") ||
		strings.HasPrefix(pfLow, ".net framework") ||
		strings.HasPrefix(pfLow, "internet explorer") ||
		strings.HasPrefix(pfLow, "microsoft defender") ||
		strings.HasPrefix(pfLow, "microsoft edge")
}

func isKbSatisfiedByMultihopDagGo(
	fixingKB string,
	installed map[string]bool,
	supGraph map[string][]string,
) bool {
	if fixingKB == "" {
		return false
	}
	if installed[fixingKB] {
		return true
	}
	type bfsNode struct {
		kb    string
		depth int
	}
	visited := map[string]bool{fixingKB: true}
	queue := []bfsNode{{kb: fixingKB, depth: 0}}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if cur.depth >= 256 {
			continue
		}
		for _, nxt := range supGraph[cur.kb] {
			if installed[nxt] {
				return true
			}
			if !visited[nxt] {
				visited[nxt] = true
				queue = append(queue, bfsNode{kb: nxt, depth: cur.depth + 1})
			}
		}
	}
	return false
}

// --- Direct SQLite3 B-Tree Single-Integer Index Seeker (idx_win_msrc_build, O(log N), CGO=0) ---

func (r *sqliteBTreeReaderGo) decodeSingleIntIndexCellGo(
	page []byte,
	cOff int,
	isInterior bool,
) (uint32, int64, bool, int64, bool) {
	pos := cOff
	var leftChild uint32
	if isInterior {
		if pos+4 > r.usableSize {
			return 0, 0, false, 0, false
		}
		leftChild = binary.BigEndian.Uint32(page[pos : pos+4])
		pos += 4
	}
	pLen, n1 := readSqliteVarintGo(page, pos)
	if n1 <= 0 || pLen > maxSqliteCellPayloadCpeGo {
		return 0, 0, false, 0, false
	}
	rec, okP := r.readCellPayloadGo(page, pos+n1, int(pLen), true)
	if !okP {
		return 0, 0, false, 0, false
	}
	cols, okD := decodeSqliteRecordColsGo(rec, 2)
	if !okD || len(cols) < 2 {
		return 0, 0, false, 0, false
	}
	return leftChild, cols[0].asInt64(), cols[0].isNull, cols[1].asInt64(), true
}

func cmpSqliteIntIndexKeyGo(cellVal int64, cellNull bool, target int64) int {
	if cellNull {
		return -1
	}
	if cellVal < target {
		return -1
	}
	if cellVal > target {
		return 1
	}
	return 0
}

func (r *sqliteBTreeReaderGo) seekIndexSingleInt64RowidsGo(
	pgNo uint32,
	targetKey int64,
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
			_, kVal, kNull, _, okC := r.decodeSingleIntIndexCellGo(page, cOff, true)
			if !okC {
				return
			}
			if cmpSqliteIntIndexKeyGo(kVal, kNull, targetKey) < 0 {
				lo = mid + 1
			} else {
				hi = mid
			}
		}
		for idx := lo; idx < cellCnt && len(*out) < limit; idx++ {
			cOff := int(binary.BigEndian.Uint16(page[ptrBase+idx*2 : ptrBase+idx*2+2]))
			lc, kVal, kNull, rid, okC := r.decodeSingleIntIndexCellGo(page, cOff, true)
			if !okC {
				return
			}
			cmp := cmpSqliteIntIndexKeyGo(kVal, kNull, targetKey)
			r.seekIndexSingleInt64RowidsGo(lc, targetKey, limit, depth+1, out)
			if cmp > 0 || len(*out) >= limit {
				return
			}
			if cmp == 0 {
				*out = append(*out, rid)
			}
		}
		if len(*out) < limit {
			r.seekIndexSingleInt64RowidsGo(rightChild, targetKey, limit, depth+1, out)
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
			_, kVal, kNull, _, okC := r.decodeSingleIntIndexCellGo(page, cOff, false)
			if !okC {
				return
			}
			if cmpSqliteIntIndexKeyGo(kVal, kNull, targetKey) < 0 {
				lo = mid + 1
			} else {
				hi = mid
			}
		}
		for idx := lo; idx < cellCnt && len(*out) < limit; idx++ {
			cOff := int(binary.BigEndian.Uint16(page[ptrBase+idx*2 : ptrBase+idx*2+2]))
			_, kVal, kNull, rid, okC := r.decodeSingleIntIndexCellGo(page, cOff, false)
			if !okC {
				return
			}
			cmp := cmpSqliteIntIndexKeyGo(kVal, kNull, targetKey)
			if cmp > 0 {
				break
			}
			if cmp == 0 {
				*out = append(*out, rid)
			}
		}
	}
}

func (r *sqliteBTreeReaderGo) queryWindowsMsrcRowsByBuildGo(effBuild int, maxRows int) []WindowsMsrcCsafRecordGo {
	tblRoot, okT := r.roots["windows_msrc_lsc"]
	if !okT || effBuild <= 0 {
		return nil
	}
	if maxRows <= 0 {
		maxRows = 32768
	}
	decodeCols := func(cols []sqliteValGo) (WindowsMsrcCsafRecordGo, bool) {
		if len(cols) < 10 {
			return WindowsMsrcCsafRecordGo{}, false
		}
		cid := strings.ToUpper(strings.TrimSpace(cols[0].asString()))
		if cid == "" {
			return WindowsMsrcCsafRecordGo{}, false
		}
		spdx := "US-Gov-Public-Domain"
		if len(cols) >= 11 && cols[10].asString() != "" {
			spdx = cols[10].asString()
		}
		return WindowsMsrcCsafRecordGo{
			CveID:          cid,
			ProductFamily:  cols[1].asString(),
			BuildMajor:     int(cols[2].asInt64()),
			MinFixedUBR:    int(cols[3].asInt64()),
			FixingKB:       cols[4].asString(),
			SupersededByKB: cols[5].asString(),
			CVSS:           cols[6].asFloat(),
			CWE:            cols[7].asString(),
			IsKEV:          cols[8].asInt64() == 1,
			Summary:        cols[9].asString(),
			SpdxLicense:    spdx,
		}, true
	}

	if idxRoot, okI := r.roots["idx_win_msrc_build"]; okI {
		var rids []int64
		r.seekIndexSingleInt64RowidsGo(idxRoot, int64(effBuild), maxRows, 0, &rids)
		if len(rids) == 0 {
			return nil
		}
		out := make([]WindowsMsrcCsafRecordGo, 0, len(rids))
		seenRid := make(map[int64]bool, len(rids))
		for _, rid := range rids {
			if seenRid[rid] {
				continue
			}
			seenRid[rid] = true
			cols, okR := r.seekTableRowByRowidGo(tblRoot, rid, 0)
			if !okR {
				continue
			}
			if rec, okD := decodeCols(cols); okD {
				out = append(out, rec)
			}
		}
		return out
	}

	var out []WindowsMsrcCsafRecordGo
	r.walkTablePagesGo(tblRoot, 0, func(_ int64, cols []sqliteValGo) bool {
		if rec, okD := decodeCols(cols); okD && rec.BuildMajor == effBuild {
			out = append(out, rec)
			if len(out) >= maxRows {
				return false
			}
		}
		return true
	})
	return out
}

func windowsCpe23ForBuildGo(effBuild int, ubr int, role winEditionRoleGo) string {
	isClient := role == winRoleClientGo
	ntVer := "10.0"
	prod := "windows"
	switch {
	case effBuild == 9200:
		ntVer = "6.2"
		if isClient {
			prod = "windows_8"
		} else {
			prod = "windows_server_2012"
		}
	case effBuild == 9600:
		ntVer = "6.3"
		if isClient {
			prod = "windows_8.1"
		} else {
			prod = "windows_server_2012_r2"
		}
	case effBuild == 14393:
		if isClient {
			prod = "windows_10_1607"
		} else {
			prod = "windows_server_2016"
		}
	case effBuild == 17763:
		if isClient {
			prod = "windows_10_1809"
		} else {
			prod = "windows_server_2019"
		}
	case effBuild == 20348:
		prod = "windows_server_2022"
	case effBuild == 26100:
		if isClient {
			prod = "windows_11_24h2"
		} else {
			prod = "windows_server_2025"
		}
	case effBuild == 19044:
		prod = "windows_10_21h2"
	case effBuild >= 19041 && effBuild <= 19045:
		prod = "windows_10_22h2"
	case effBuild == 22621:
		prod = "windows_11_22h2"
	case effBuild == 22631:
		prod = "windows_11_23h2"
	}
	return fmt.Sprintf("cpe:2.3:o:microsoft:%s:%s.%d.%d:*:*:*:*:*:*:*", prod, ntVer, effBuild, ubr)
}

func EvaluateWindowsMsrcLscBTreeGo(intelDbPath string, req WindowsMsrcEvalReqGo) WindowsMsrcEvalReportGo {
	host := strings.TrimSpace(req.Host)
	if host == "" {
		host = "windows-host"
	}
	asset := strings.TrimSpace(req.AssetURI)
	if asset == "" {
		asset = host
	}
	prodName := strings.TrimSpace(req.ProductName)
	if prodName == "" {
		prodName = "Microsoft Windows"
	}
	rawBuild := req.BuildMajor
	effBuild := normalizeWinServicingBuildGo(rawBuild, prodName)
	rawUbr := req.UBR
	labEx := strings.TrimSpace(req.BuildLabEx)
	if labEx == "" {
		labEx = strings.TrimSpace(req.FileVersion)
	}
	hostRole := detectWinEditionRoleGo(prodName, effBuild, rawUbr)

	rebootPending := bool(req.RebootPending)
	for rk, rv := range req.Registry {
		kl := strings.ToLower(strings.TrimSpace(rk))
		if kl == "rebootpending" || kl == "cbsrebootpending" {
			if parseWinPendingFlagGo(rv) {
				rebootPending = true
			}
		} else if kl == "pendingfilerenameoperations" {
			vl := strings.ToLower(normalizeWinRegValMsrcGo(rv))
			if vl != "" && vl != "0" {
				rebootPending = true
			}
		}
	}

	installedKBs := make(map[string]bool, len(req.InstalledKBs))
	for _, k := range req.InstalledKBs {
		nk := normalizeMsrcKbTokenGo(k)
		if nk != "" {
			installedKBs[nk] = true
		}
	}

	var advRows []WindowsMsrcCsafRecordGo
	if len(req.ExtraAdvisories) > 0 {
		advRows = append(advRows, req.ExtraAdvisories...)
	}
	dbPath := strings.TrimSpace(intelDbPath)
	if dbPath == "" {
		dbPath = strings.TrimSpace(req.IntelDBPath)
	}
	if len(advRows) == 0 && dbPath != "" && effBuild > 0 {
		if rd, err := openSqliteBTreeReaderGo(dbPath); err == nil {
			advRows = rd.queryWindowsMsrcRowsByBuildGo(effBuild, 32768)
			_ = rd.Close()
		}
	}

	knownRollupKBs := make(map[string]bool, 32)
	kbGdrUbr := make(map[string]int, 128)
	kbLdrUbr := make(map[string]int, 32)
	supGraph := make(map[string][]string, 256)
	hasIncomingSup := make(map[string]bool, 256)

	addSupEdge := func(fromKB, toKB string) {
		if fromKB == "" || toKB == "" || fromKB == toKB {
			return
		}
		for _, ex := range supGraph[fromKB] {
			if ex == toKB {
				hasIncomingSup[toKB] = true
				return
			}
		}
		supGraph[fromKB] = append(supGraph[fromKB], toKB)
		hasIncomingSup[toKB] = true
	}

	prevBuiltin := ""
	for _, sp := range winKnownRollupKbUbrGo {
		if sp.build == effBuild || (effBuild == 19044 && sp.build == 19045) {
			knownRollupKBs[sp.kb] = true
			kbGdrUbr[sp.kb] = sp.ubr
			if prevBuiltin != "" {
				addSupEdge(prevBuiltin, sp.kb)
			}
			prevBuiltin = sp.kb
		}
	}

	type aggMsrcAdv struct {
		cve       string
		gdrMinUbr int
		ldrMinUbr int
		gdrKB     string
		ldrKB     string
		fixingKBs []string
		isOsAdv   bool
		cvss      float64
		cwe       string
		isKEV     bool
		title     string
	}
	var aggList []aggMsrcAdv
	cveIdx := make(map[string]int, 1024)

	upsertAdv := func(cve string, minUbr int, fixKB string, isOsRow bool, cvss float64, cwe string, isKEV bool, title string) {
		br := classifyWinUbrBranchGo(effBuild, minUbr, hostRole)
		if idx, ok := cveIdx[cve]; ok {
			ent := &aggList[idx]
			if br == "LDR" {
				if minUbr > 0 && (ent.ldrMinUbr == 0 || minUbr < ent.ldrMinUbr) {
					ent.ldrMinUbr = minUbr
					if fixKB != "" {
						ent.ldrKB = fixKB
					}
				}
			} else if minUbr > 0 && (ent.gdrMinUbr == 0 || minUbr < ent.gdrMinUbr) {
				ent.gdrMinUbr = minUbr
				if fixKB != "" {
					ent.gdrKB = fixKB
				}
			}
			if fixKB != "" {
				dup := false
				for _, k := range ent.fixingKBs {
					if k == fixKB {
						dup = true
						break
					}
				}
				if !dup {
					ent.fixingKBs = append(ent.fixingKBs, fixKB)
				}
			}
			if isOsRow {
				ent.isOsAdv = true
			}
			if isKEV {
				ent.isKEV = true
			}
			if cvss > ent.cvss {
				ent.cvss = cvss
			}
			return
		}
		cveIdx[cve] = len(aggList)
		var gU, lU int
		var gK, lK string
		if br == "LDR" {
			lU, lK = minUbr, fixKB
		} else {
			gU, gK = minUbr, fixKB
		}
		var fkbs []string
		if fixKB != "" {
			fkbs = []string{fixKB}
		}
		if cwe == "" {
			cwe = "CWE-1104"
		}
		if cvss <= 0 {
			cvss = 7.8
		}
		aggList = append(aggList, aggMsrcAdv{
			cve: cve, gdrMinUbr: gU, ldrMinUbr: lU, gdrKB: gK, ldrKB: lK,
			fixingKBs: fkbs, isOsAdv: isOsRow, cvss: cvss, cwe: cwe, isKEV: isKEV, title: title,
		})
	}

	for _, brRule := range winMsrcBaselineRulesGo {
		if brRule.BuildMajor == effBuild || (effBuild == 19044 && brRule.BuildMajor == 19045) {
			upsertAdv(brRule.CveID, brRule.MinFixedUBR, brRule.FixingKB, true, brRule.CVSS, brRule.CWE, brRule.IsKEV, brRule.Summary)
		}
	}

	srvCnt, cliCnt := 0, 0
	kbHasSrv := make(map[string]bool)
	kbHasCli := make(map[string]bool)
	if isDualEditionWinBuildGo(effBuild) && hostRole != winRoleAnyGo {
		for _, ex := range advRows {
			pfLow := strings.ToLower(strings.TrimSpace(ex.ProductFamily))
			if pfLow == "" || pfLow == "microsoft defender" {
				continue
			}
			fkb := normalizeMsrcKbTokenGo(ex.FixingKB)
			if strings.Contains(pfLow, "server") {
				srvCnt++
				if fkb != "" {
					kbHasSrv[fkb] = true
				}
			} else {
				cliCnt++
				if fkb != "" {
					kbHasCli[fkb] = true
				}
			}
		}
	}
	minRoleRows := 1
	if len(advRows) >= 64 {
		minRoleRows = 8
	}
	hasRoleSpecific := isDualEditionWinBuildGo(effBuild) &&
		hostRole != winRoleAnyGo &&
		srvCnt >= minRoleRows &&
		cliCnt >= minRoleRows

	nonLcuKBs := make(map[string]bool)
	kbHasOsRow := make(map[string]bool)
	for k := range knownRollupKBs {
		kbHasOsRow[k] = true
	}
	kbHasSubcompRow := make(map[string]bool)
	type supEdgePair struct{ from, to string }
	var deferredEdges []supEdgePair

	for _, ex := range advRows {
		exBm := normalizeWinServicingBuildGo(ex.BuildMajor, prodName)
		if exBm != 0 && exBm != effBuild && ex.BuildMajor != rawBuild {
			continue
		}
		pfLow := strings.ToLower(strings.TrimSpace(ex.ProductFamily))
		fixKB := normalizeMsrcKbTokenGo(ex.FixingKB)
		if hasRoleSpecific {
			if hostRole == winRoleServerGo &&
				(strings.Contains(pfLow, "windows rt") || strings.Contains(pfLow, "on windows 8.1")) {
				continue
			}
			if fixKB != "" && (kbHasSrv[fixKB] || kbHasCli[fixKB]) {
				wantKB := kbHasCli[fixKB]
				if hostRole == winRoleServerGo {
					wantKB = kbHasSrv[fixKB]
				}
				if !wantKB {
					continue
				}
			} else if pfLow != "" && pfLow != "microsoft defender" {
				isSrv := strings.Contains(pfLow, "server")
				if (hostRole == winRoleServerGo) != isSrv {
					continue
				}
			}
		}
		cve := strings.ToUpper(strings.TrimSpace(ex.CveID))
		if cve == "" {
			continue
		}
		sum := strings.TrimSpace(ex.Summary)
		if sum == "" {
			sum = "Windows MSRC Cumulative Security Update Missing"
		}
		sumLow := strings.ToLower(sum)
		isSubcompOrUtil := (pfLow != "" && isSubcomponentProductFamilyGo(pfLow)) || isUtilityRowSummaryGo(sumLow)
		isAlwaysNonLcu := fixKB != "" && isAlwaysNonCumulativeKbGo(fixKB, sumLow)
		if fixKB != "" {
			if isAlwaysNonLcu {
				nonLcuKBs[fixKB] = true
			} else if isSubcompOrUtil {
				kbHasSubcompRow[fixKB] = true
			} else {
				kbHasOsRow[fixKB] = true
			}
		}
		if fixKB != "" && ex.MinFixedUBR > 0 && !nonLcuKBs[fixKB] {
			if classifyWinUbrBranchGo(effBuild, ex.MinFixedUBR, hostRole) == "LDR" {
				if ex.MinFixedUBR > kbLdrUbr[fixKB] {
					kbLdrUbr[fixKB] = ex.MinFixedUBR
				}
			} else if ex.MinFixedUBR > kbGdrUbr[fixKB] {
				kbGdrUbr[fixKB] = ex.MinFixedUBR
			}
		}
		for _, tok := range strings.FieldsFunc(ex.SupersededByKB, func(r rune) bool {
			return r == ',' || r == ';' || r == ' ' || r == '\t'
		}) {
			supKB := normalizeMsrcKbTokenGo(tok)
			if fixKB != "" && supKB != "" {
				deferredEdges = append(deferredEdges, supEdgePair{from: fixKB, to: supKB})
			}
		}
		upsertAdv(cve, ex.MinFixedUBR, fixKB, !isSubcompOrUtil, ex.CVSS, strings.TrimSpace(ex.CWE), ex.IsKEV, sum)
	}

	for _, ed := range deferredEdges {
		toSubOnly := kbHasSubcompRow[ed.to] && !kbHasOsRow[ed.to]
		if kbHasOsRow[ed.from] && (toSubOnly || nonLcuKBs[ed.to]) {
			continue
		}
		addSupEdge(ed.from, ed.to)
	}

	osInstalledKBs := make(map[string]bool, len(installedKBs))
	for ikb := range installedKBs {
		subOnly := kbHasSubcompRow[ikb] && !kbHasOsRow[ikb]
		if !subOnly && !nonLcuKBs[ikb] {
			osInstalledKBs[ikb] = true
		}
	}

	hostBranch := detectHostServicingBranchGo(effBuild, rawUbr, hostRole, req.BuildBranch, labEx)
	effGdrUbr := 0
	effLdrUbr := 0
	if hostBranch == "GDR" {
		effGdrUbr = rawUbr
	} else if hostBranch == "LDR" {
		effLdrUbr = rawUbr
	}

	if !rebootPending {
		for ikb := range installedKBs {
			if nonLcuKBs[ikb] || (kbHasSubcompRow[ikb] && !kbHasOsRow[ikb]) {
				continue
			}
			canAdvance := knownRollupKBs[ikb] || hasIncomingSup[ikb] || effBuild >= 10240
			if !canAdvance {
				continue
			}
			if gu := kbGdrUbr[ikb]; gu > effGdrUbr {
				effGdrUbr = gu
			}
			if lu := kbLdrUbr[ikb]; lu > effLdrUbr {
				effLdrUbr = lu
			}
		}
	}
	if hostBranch == "UNKNOWN" {
		if effLdrUbr > 0 && effGdrUbr == 0 {
			hostBranch = "LDR"
		} else if effGdrUbr > 0 {
			hostBranch = "GDR"
		}
	}
	effUbr := rawUbr
	if hostBranch == "LDR" && effLdrUbr > 0 {
		effUbr = effLdrUbr
	} else if effGdrUbr > 0 {
		effUbr = effGdrUbr
	}

	dispBuild := rawBuild
	if dispBuild <= 0 {
		dispBuild = effBuild
	}
	cpe23 := windowsCpe23ForBuildGo(effBuild, effUbr, hostRole)
	missing := make([]WindowsMsrcMissingPatchGo, 0)

	if effBuild > 0 {
		for _, adv := range aggList {
			if adv.gdrMinUbr == 0 && adv.ldrMinUbr == 0 && len(adv.fixingKBs) == 0 {
				continue
			}
			if adv.gdrMinUbr == 0 && adv.ldrMinUbr > 0 && hostBranch == "GDR" && effLdrUbr == 0 {
				continue
			}
			patchedByUbr := (adv.gdrMinUbr > 0 && effGdrUbr >= adv.gdrMinUbr) ||
				(adv.ldrMinUbr > 0 && effLdrUbr >= adv.ldrMinUbr)
			patchedByDag := false
			if !rebootPending {
				for _, fkb := range adv.fixingKBs {
					if installedKBs[fkb] {
						patchedByDag = true
						break
					}
					effSet := installedKBs
					if adv.isOsAdv {
						effSet = osInstalledKBs
					}
					if isKbSatisfiedByMultihopDagGo(fkb, effSet, supGraph) {
						patchedByDag = true
						break
					}
				}
			}
			if patchedByUbr || patchedByDag {
				continue
			}
			targetUbr := adv.gdrMinUbr
			targetKB := adv.gdrKB
			if hostBranch == "LDR" && adv.ldrMinUbr > 0 {
				targetUbr = adv.ldrMinUbr
				targetKB = adv.ldrKB
			} else if targetUbr == 0 {
				targetUbr = adv.ldrMinUbr
			}
			if targetKB == "" && len(adv.fixingKBs) > 0 {
				targetKB = adv.fixingKBs[0]
			}
			sev := "Medium"
			switch {
			case adv.cvss >= 9.0:
				sev = "Critical"
			case adv.cvss >= 7.0:
				sev = "High"
			case adv.cvss < 4.0:
				sev = "Low"
			}
			kevLbl := ""
			if adv.isKEV {
				kevLbl = " [CISA-KEV]"
			}
			rbNote := ""
			if rebootPending {
				rbNote = " [Reboot Pending]"
			}
			ev := fmt.Sprintf(
				"OS: %s (Build %d.%d [%s]%s) < Fixed %d.%d (%s) | %s",
				prodName, dispBuild, effUbr, hostBranch, rbNote, effBuild, targetUbr, targetKB, cpe23,
			)
			remKB := targetKB
			if remKB == "" {
				remKB = "latest MSRC rollup"
			}
			rem := fmt.Sprintf(
				"Microsoft Windows Update yig'ma yangilanishini (%s yoki Build >=%d.%d) o'rnating va serverni qayta yuklang.",
				remKB, effBuild, targetUbr,
			)
			missing = append(missing, WindowsMsrcMissingPatchGo{
				RuleID:      "DEADHAND-WIN-MSRC-" + adv.cve,
				CVE:         adv.cve,
				Title:       fmt.Sprintf("%s (%s)%s", adv.title, adv.cve, kevLbl),
				Severity:    sev,
				CVSS:        adv.cvss,
				CWE:         adv.cwe,
				IsKEV:       adv.isKEV,
				QoD:         99,
				Asset:       asset,
				CPE23:       cpe23,
				BuildBranch: hostBranch,
				FixingKB:    targetKB,
				FixingKBs:   adv.fixingKBs,
				MinFixedUBR: targetUbr,
				Evidence:    ev,
				Remediation: rem,
			})
		}
	}

	return WindowsMsrcEvalReportGo{
		ABI:                 1000,
		OK:                  effBuild > 0,
		Host:                host,
		CPE23:               cpe23,
		BuildMajor:          dispBuild,
		EffectiveBuildMajor: effBuild,
		EffectiveUBR:        effUbr,
		EffectiveGdrUBR:     effGdrUbr,
		EffectiveLdrUBR:     effLdrUbr,
		BuildBranch:         hostBranch,
		RebootPending:       rebootPending,
		AdvisoriesEvaluated: len(aggList),
		MissingPatches:      missing,
	}
}

func EvaluateWindowsMsrcLscFromFileGo(pathOrStdin string, explicitCliDbPath string) (WindowsMsrcEvalReportGo, error) {
	raw, err := readJsonFileOrStdinGo(pathOrStdin)
	if err != nil {
		return WindowsMsrcEvalReportGo{ABI: 1000, Error: err.Error()}, err
	}
	var req WindowsMsrcEvalReqGo
	if err := json.Unmarshal(raw, &req); err != nil {
		return WindowsMsrcEvalReportGo{ABI: 1000, Error: err.Error()}, err
	}
	dbPath := strings.TrimSpace(explicitCliDbPath)
	if dbPath == "" {
		dbPath = strings.TrimSpace(req.IntelDBPath)
	}
	if dbPath == "" {
		dbPath = resolveDefaultIntelDbPathGo("")
	}
	return EvaluateWindowsMsrcLscBTreeGo(dbPath, req), nil
}

// --- 65th Go Wire & Binary Self-Test: Multi-Hop KB DAG (24+ hops + Cycle) & PE VS_FIXEDFILEINFO GDR/LDR ---

func buildSyntheticPeVersionBufferGo(maj, minV, bld, ubr int, fileFlags uint32, utf16Lab string) []byte {
	var fixed [52]byte
	copy(fixed[0:8], []byte{0xbd, 0x04, 0xef, 0xfe, 0x00, 0x00, 0x01, 0x00})
	binary.LittleEndian.PutUint32(fixed[8:12], (uint32(maj)<<16)|uint32(minV&0xffff))
	binary.LittleEndian.PutUint32(fixed[12:16], (uint32(bld)<<16)|uint32(ubr&0xffff))
	binary.LittleEndian.PutUint32(fixed[24:28], 0x0000003f)
	binary.LittleEndian.PutUint32(fixed[28:32], fileFlags)
	out := make([]byte, 0, 128+len(utf16Lab)*2)
	out = append(out, []byte("MZ\x90\x00VS_VERSION_INFO\x00")...)
	out = append(out, fixed[:]...)
	out = append(out, 0, 0)
	if utf16Lab != "" {
		out = append(out, utf16LeCredGo(utf16Lab)...)
		out = append(out, 0, 0)
	}
	return out
}

func runWindowsMsrcMultihopDagAndPeGdrLdrCheckGo() (bool, string) {
	// 1. PE VS_FIXEDFILEINFO + UTF-16LE StringFileInfo GDR vs LDR/QFE + VS_FF_PRIVATEBUILD verification
	peGdr := buildSyntheticPeVersionBufferGo(10, 0, 26100, 10251, 0x0, "10.0.26100.10251 (WinBuild.160101.0800) ge_release_svc_prod1_gdr")
	_, _, b1, u1, br1, lab1, ok1 := extractPeFixedFileVersionAndBranchGo(peGdr)
	if !ok1 || b1 != 26100 || u1 != 10251 || br1 != "GDR" || !strings.Contains(lab1, "_gdr") {
		return false, fmt.Sprintf("PE GDR parse mismatch: ok=%v b=%d u=%d br=%s lab=%s", ok1, b1, u1, br1, lab1)
	}

	peLdrLowUbr := buildSyntheticPeVersionBufferGo(10, 0, 20348, 1850, 0x0, "20348.1850.amd64fre.fe_release_svc_prod2_ldr.240201-1200")
	_, _, b2, u2, br2, _, ok2 := extractPeFixedFileVersionAndBranchGo(peLdrLowUbr)
	if !ok2 || b2 != 20348 || u2 != 1850 || br2 != "LDR" {
		return false, fmt.Sprintf("PE UTF-16LE _ldr low-UBR parse mismatch: b=%d u=%d br=%s", b2, u2, br2)
	}

	pePrivFlag := buildSyntheticPeVersionBufferGo(10, 0, 17763, 2400, 0x08, "")
	_, _, _, _, br3, _, ok3 := extractPeFixedFileVersionAndBranchGo(pePrivFlag)
	if !ok3 || br3 != "LDR" {
		return false, fmt.Sprintf("PE VS_FF_PRIVATEBUILD flag failed to classify LDR: br=%s", br3)
	}

	// 2. 24-Hop Chronological Multi-Hop KB Supersedence DAG + Cycle Resilience + N-1 TP Precision
	chainRows := make([]WindowsMsrcCsafRecordGo, 0, 26)
	for step := 1; step <= 24; step++ {
		kb := fmt.Sprintf("KB5900%02d", step)
		chainRows = append(chainRows, WindowsMsrcCsafRecordGo{
			CveID:         fmt.Sprintf("CVE-2025-99%02d", step),
			ProductFamily: "Windows Server 2019",
			BuildMajor:    17763,
			MinFixedUBR:   7000 + step*100,
			FixingKB:      kb,
			CVSS:          8.8,
			CWE:           "CWE-1104",
			IsKEV:         step == 24,
			Summary:       fmt.Sprintf("Synthetic Multi-Hop Cumulative Rollup Step %d", step),
		})
	}
	resolveCumulativeMsrcSupersedenceGo(chainRows)
	// Confirm resolveCumulativeMsrcSupersedenceGo linked multi-hop KB590001 -> KB590002 -> ... -> KB590024 (NOT flat star!)
	if chainRows[0].SupersededByKB != "KB590002" || chainRows[22].SupersededByKB != "KB590024" || chainRows[23].SupersededByKB != "" {
		return false, fmt.Sprintf("multi-hop compiler produced star instead of chain: hop0=%s hop22=%s", chainRows[0].SupersededByKB, chainRows[22].SupersededByKB)
	}
	// Inject an adversarial cycle KB599901 <-> KB599902 to prove 256-hop cycle safety
	chainRows = append(chainRows,
		WindowsMsrcCsafRecordGo{
			CveID: "CVE-2025-9991", ProductFamily: "Windows Server 2019", BuildMajor: 17763,
			MinFixedUBR: 9900, FixingKB: "KB599901", SupersededByKB: "KB599902", CVSS: 7.5,
		},
		WindowsMsrcCsafRecordGo{
			CveID: "CVE-2025-9992", ProductFamily: "Windows Server 2019", BuildMajor: 17763,
			MinFixedUBR: 9950, FixingKB: "KB599902", SupersededByKB: "KB599901", CVSS: 7.5,
		},
	)

	// Host with N-1 KB590023 installed (and raw UBR=0) MUST suppress steps 1..23 (0 FP) and flag ONLY step 24 + cycle KBs!
	repN1 := EvaluateWindowsMsrcLscBTreeGo("", WindowsMsrcEvalReqGo{
		Host: "srv2019.internal", ProductName: "Windows Server 2019", BuildMajor: 17763, UBR: 0,
		InstalledKBs: []string{"KB5050008", "KB590023"}, ExtraAdvisories: chainRows,
	})
	if len(repN1.MissingPatches) != 3 || repN1.MissingPatches[0].CVE != "CVE-2025-9924" {
		return false, fmt.Sprintf("24-hop N-1 KB DAG failed: got %d missing (%+v)", len(repN1.MissingPatches), repN1.MissingPatches)
	}

	// 3. Pending Reboot Guard: staged KB590024 with RebootPending=true MUST NOT mask unpatched live kernel UBR 7050!
	repRb := EvaluateWindowsMsrcLscBTreeGo("", WindowsMsrcEvalReqGo{
		Host: "srv2019-rb.internal", ProductName: "Windows Server 2019", BuildMajor: 17763, UBR: 7050,
		RebootPending: true, InstalledKBs: []string{"KB590024", "KB599902"}, ExtraAdvisories: chainRows,
	})
	if !repRb.RebootPending || len(repRb.MissingPatches) < 24 {
		return false, fmt.Sprintf("RebootPending guard failed to keep staged KBs active: missing=%d", len(repRb.MissingPatches))
	}

	// 4. LDR/QFE 20xxx Unpatched Isolation + Enablement Base-Build 19041->19045 + Win11 26100 GDR vs Server 2025 32xxx
	repLdr := EvaluateWindowsMsrcLscBTreeGo("", WindowsMsrcEvalReqGo{
		Host: "srv2022-ldr.internal", ProductName: "Windows Server 2022", BuildMajor: 20348, UBR: 20100,
		ExtraAdvisories: []WindowsMsrcCsafRecordGo{
			{CveID: "CVE-2024-38063", ProductFamily: "Windows Server 2022", BuildMajor: 20348, MinFixedUBR: 2655, FixingKB: "KB5041575", CVSS: 9.8, IsKEV: true},
		},
	})
	if repLdr.BuildBranch != "LDR" || len(repLdr.MissingPatches) < 6 {
		return false, fmt.Sprintf("unpatched LDR 20348.20100 bypassed GDR advisory: br=%s missing=%d", repLdr.BuildBranch, len(repLdr.MissingPatches))
	}

	rep19041 := EvaluateWindowsMsrcLscBTreeGo("", WindowsMsrcEvalReqGo{
		Host: "win10-pe.internal", ProductName: "Microsoft Windows NT Kernel (10.0.19041.3500)", BuildMajor: 19041, UBR: 3500,
		ExtraAdvisories: []WindowsMsrcCsafRecordGo{
			{CveID: "CVE-2024-38063", ProductFamily: "Windows 10 Version 22H2", BuildMajor: 19045, MinFixedUBR: 4780, FixingKB: "KB5041580", CVSS: 9.8, IsKEV: true},
		},
	})
	if rep19041.EffectiveBuildMajor != 19045 || len(rep19041.MissingPatches) < 4 {
		return false, fmt.Sprintf("PE base build 19041->19045 normalization failed: eff=%d missing=%d", rep19041.EffectiveBuildMajor, len(rep19041.MissingPatches))
	}

	rep26100Client := EvaluateWindowsMsrcLscBTreeGo("", WindowsMsrcEvalReqGo{
		Host: "win11-24h2.internal", ProductName: "Windows 11 Version 24H2", BuildMajor: 26100, UBR: 10251,
		ExtraAdvisories: []WindowsMsrcCsafRecordGo{
			{CveID: "CVE-2026-0386", ProductFamily: "Windows 11 Version 24H2", BuildMajor: 26100, MinFixedUBR: 10251, FixingKB: "KB5143579", CVSS: 9.8},
			{CveID: "CVE-2026-0386", ProductFamily: "Windows Server 2025", BuildMajor: 26100, MinFixedUBR: 34034, FixingKB: "KB5143580", CVSS: 9.8},
		},
	})
	if len(rep26100Client.MissingPatches) != 0 {
		return false, fmt.Sprintf("Win11 26100.10251 GDR suffered Server 2025 34034 FP: %+v", rep26100Client.MissingPatches)
	}

	var xmlRep1, xmlRep2 WindowsPostureCollectReportGo
	parseWsmanSoapPostureXmlGo([]byte(`<Posture><CurrentBuildNumber>17763</CurrentBuildNumber><UBR>1000</UBR><Registry><CBSRebootPending>True</CBSRebootPending></Registry></Posture>`), &xmlRep1)
	parseWsmanSoapPostureXmlGo([]byte(`<Posture><CurrentBuildNumber>17763</CurrentBuildNumber><UBR>1000</UBR><CBSRebootPending>0x0001</CBSRebootPending></Posture>`), &xmlRep2)
	if !xmlRep1.RebootPending || !xmlRep2.RebootPending {
		return false, fmt.Sprintf("WS-Man XML RebootPending parse failed: reg=%v top=%v", xmlRep1.RebootPending, xmlRep2.RebootPending)
	}

	return true, "PE_VS_VERSIONINFO_GDR_LDR+24Hop_CycleSafe_KB_DAG+RebootPending+Enablement19041+26100_RoleBranch OK"
}
