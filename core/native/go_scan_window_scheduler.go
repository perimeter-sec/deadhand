// DEADHAND Bosqich 6: Business-Hour Blackout Window Checkpoint Scheduler
// & Outbound mTLS 1.3 Zone Relay CIDR Sharding Engine (`CGO_ENABLED=0`, ABI=1000)
// SPDX-License-Identifier: MIT
package main

import (
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

type BlackoutWindowRuleGo struct {
	RuleID           string   `json:"rule_id"`
	DaysOfWeek       []string `json:"days_of_week"`       // e.g. ["Mon","Tue","Wed","Thu","Fri"]
	StartHHMM        string   `json:"start_hhmm"`         // e.g. "08:00"
	EndHHMM          string   `json:"end_hhmm"`           // e.g. "20:00"
	UTCOffsetMinutes int      `json:"utc_offset_minutes"` // e.g. +300 for UTC+05:00
	Reason           string   `json:"reason,omitempty"`
}

type ZoneRelayDescriptorGo struct {
	ZoneID          string   `json:"zone_id"`
	RelayNodes      []string `json:"relay_nodes"`
	AuthorizedCIDRs []string `json:"authorized_cidrs"`
}

type ScanWindowEvalReqGo struct {
	EvalTimestampRFC3339 string                  `json:"eval_timestamp_rfc3339,omitempty"`
	BlackoutWindows      []BlackoutWindowRuleGo  `json:"blackout_windows,omitempty"`
	TargetCIDRs          []string                `json:"target_cidrs,omitempty"`
	MaxShardPrefixLen    int                     `json:"max_shard_prefix_len,omitempty"` // default 24 (/24 = 256 IPs)
	TcpPorts             []int                   `json:"tcp_ports,omitempty"`
	ZoneRelays           []ZoneRelayDescriptorGo `json:"zone_relays,omitempty"`
	SigningPrivKeyHex    string                  `json:"signing_privkey_hex,omitempty"`
}

type AssignedZoneShardJobGo struct {
	RelayNode string        `json:"relay_node"`
	ShardCIDR string        `json:"shard_cidr"`
	Job       ZoneScanJobGo `json:"job"`
}

type ScanWindowEvalRespGo struct {
	ABI                  int                      `json:"abi"`
	OK                   bool                     `json:"ok"`
	EvaluatedAtRFC3339   string                   `json:"evaluated_at_rfc3339"`
	InBlackout           bool                     `json:"in_blackout"`
	RecommendedAction    string                   `json:"recommended_action"` // PAUSE_AT_CHECKPOINT | ALLOW_SCAN
	MatchedRuleID        string                   `json:"matched_rule_id,omitempty"`
	MatchedReason        string                   `json:"matched_reason,omitempty"`
	NextResumeAtRFC3339  string                   `json:"next_resume_at_rfc3339,omitempty"`
	AssignedShardJobs    []AssignedZoneShardJobGo `json:"assigned_shard_jobs,omitempty"`
	UnroutableCIDRs      []string                 `json:"unroutable_cidrs,omitempty"`
	Error                string                   `json:"error,omitempty"`
}

func parseDayOfWeekTokenGo(tok string) (time.Weekday, bool) {
	switch strings.ToLower(strings.TrimSpace(tok)) {
	case "sun", "sunday", "0", "7":
		return time.Sunday, true
	case "mon", "monday", "1":
		return time.Monday, true
	case "tue", "tues", "tuesday", "2":
		return time.Tuesday, true
	case "wed", "wednesday", "3":
		return time.Wednesday, true
	case "thu", "thur", "thurs", "thursday", "4":
		return time.Thursday, true
	case "fri", "friday", "5":
		return time.Friday, true
	case "sat", "saturday", "6":
		return time.Saturday, true
	default:
		return time.Sunday, false
	}
}

func parseHHMMMinutesGo(hhmm string) (int, error) {
	parts := strings.Split(strings.TrimSpace(hhmm), ":")
	if len(parts) != 2 {
		return 0, errors.New("invalid_hhmm")
	}
	var h, m int
	if _, err := fmt.Sscanf(parts[0], "%d", &h); err != nil {
		return 0, err
	}
	if _, err := fmt.Sscanf(parts[1], "%d", &m); err != nil {
		return 0, err
	}
	if h == 24 && m == 0 {
		return 1440, nil
	}
	if h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, errors.New("out_of_range_hhmm")
	}
	return h*60 + m, nil
}

func isInstantInsideBlackoutRuleGo(tsUTC time.Time, rule BlackoutWindowRuleGo) (bool, time.Time) {
	loc := time.FixedZone("rule_tz", rule.UTCOffsetMinutes*60)
	localTs := tsUTC.In(loc)
	startMin, err1 := parseHHMMMinutesGo(rule.StartHHMM)
	endMin, err2 := parseHHMMMinutesGo(rule.EndHHMM)
	if err1 != nil || err2 != nil || startMin == endMin {
		return false, time.Time{}
	}
	allowedDays := make(map[time.Weekday]bool, 7)
	if len(rule.DaysOfWeek) == 0 {
		for d := time.Sunday; d <= time.Saturday; d++ {
			allowedDays[d] = true
		}
	} else {
		for _, tok := range rule.DaysOfWeek {
			if wd, ok := parseDayOfWeekTokenGo(tok); ok {
				allowedDays[wd] = true
			}
		}
	}
	curMin := localTs.Hour()*60 + localTs.Minute()
	dayStart := time.Date(localTs.Year(), localTs.Month(), localTs.Day(), 0, 0, 0, 0, loc)

	if startMin < endMin {
		if allowedDays[localTs.Weekday()] && curMin >= startMin && curMin < endMin {
			resumeLocal := dayStart.Add(time.Duration(endMin) * time.Minute)
			return true, resumeLocal.UTC()
		}
		return false, time.Time{}
	}
	// Overnight window (e.g. 22:00 -> 06:00 next day)
	if allowedDays[localTs.Weekday()] && curMin >= startMin {
		resumeLocal := dayStart.AddDate(0, 0, 1).Add(time.Duration(endMin) * time.Minute)
		return true, resumeLocal.UTC()
	}
	prevDay := localTs.AddDate(0, 0, -1).Weekday()
	if allowedDays[prevDay] && curMin < endMin {
		resumeLocal := dayStart.Add(time.Duration(endMin) * time.Minute)
		return true, resumeLocal.UTC()
	}
	return false, time.Time{}
}

func splitIPv4SupernetGo(cidrStr string, targetPrefix int) ([]*net.IPNet, error) {
	_, ipNet, err := net.ParseCIDR(strings.TrimSpace(cidrStr))
	if err != nil {
		return nil, err
	}
	ip4 := ipNet.IP.To4()
	if ip4 == nil {
		return []*net.IPNet{ipNet}, nil
	}
	ones, bits := ipNet.Mask.Size()
	if bits != 32 || targetPrefix <= ones || targetPrefix > 30 {
		return []*net.IPNet{ipNet}, nil
	}
	count := 1 << (targetPrefix - ones)
	if count > 4096 {
		targetPrefix = ones + 12
		count = 4096
	}
	step := uint32(1) << uint(32-targetPrefix)
	base := binary.BigEndian.Uint32(ip4)
	mask := net.CIDRMask(targetPrefix, 32)
	out := make([]*net.IPNet, 0, count)
	for i := 0; i < count; i++ {
		cur := base + uint32(i)*step
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], cur)
		out = append(out, &net.IPNet{IP: net.IPv4(b[0], b[1], b[2], b[3]).To4(), Mask: mask})
	}
	return out, nil
}

func ipNetContainedInGo(parent, child *net.IPNet) bool {
	pOnes, pBits := parent.Mask.Size()
	cOnes, cBits := child.Mask.Size()
	if pBits != cBits || pOnes > cOnes {
		return false
	}
	return parent.Contains(child.IP)
}

func EvaluateScanWindowAndZoneShardsGo(req ScanWindowEvalReqGo) ScanWindowEvalRespGo {
	resp := ScanWindowEvalRespGo{
		ABI:               1000,
		OK:                true,
		RecommendedAction: "ALLOW_SCAN",
	}
	evalTs := time.Now().UTC()
	if strings.TrimSpace(req.EvalTimestampRFC3339) != "" {
		parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(req.EvalTimestampRFC3339))
		if err != nil {
			resp.OK = false
			resp.Error = "invalid_eval_timestamp_rfc3339"
			return resp
		}
		evalTs = parsed.UTC()
	}
	resp.EvaluatedAtRFC3339 = evalTs.Format(time.RFC3339)

	var latestResume time.Time
	for idx, rule := range req.BlackoutWindows {
		inWin, resumeUTC := isInstantInsideBlackoutRuleGo(evalTs, rule)
		if inWin {
			resp.InBlackout = true
			resp.RecommendedAction = "PAUSE_AT_CHECKPOINT"
			rID := strings.TrimSpace(rule.RuleID)
			if rID == "" {
				rID = fmt.Sprintf("blackout_%d", idx+1)
			}
			if resp.MatchedRuleID == "" {
				resp.MatchedRuleID = rID
				resp.MatchedReason = strings.TrimSpace(rule.Reason)
			}
			if resumeUTC.After(latestResume) {
				latestResume = resumeUTC
			}
		}
	}
	if resp.InBlackout && !latestResume.IsZero() {
		resp.NextResumeAtRFC3339 = latestResume.Format(time.RFC3339)
	}

	if len(req.TargetCIDRs) == 0 {
		return resp
	}

	maxPfx := req.MaxShardPrefixLen
	if maxPfx <= 0 || maxPfx > 30 {
		maxPfx = 24
	}
	ports := req.TcpPorts
	if len(ports) == 0 {
		ports = []int{22, 80, 443, 445, 3389}
	}

	var privKey ed25519.PrivateKey
	if strings.TrimSpace(req.SigningPrivKeyHex) != "" {
		rawKey, kErr := hex.DecodeString(strings.TrimSpace(req.SigningPrivKeyHex))
		if kErr != nil || (len(rawKey) != ed25519.PrivateKeySize && len(rawKey) != ed25519.SeedSize) {
			resp.OK = false
			resp.Error = "invalid_ed25519_signing_privkey_hex"
			return resp
		}
		if len(rawKey) == ed25519.SeedSize {
			privKey = ed25519.NewKeyFromSeed(rawKey)
		} else {
			privKey = ed25519.PrivateKey(rawKey)
		}
	}

	type parsedZone struct {
		desc     ZoneRelayDescriptorGo
		authNets []*net.IPNet
		rrIdx    int
	}
	zones := make([]*parsedZone, 0, len(req.ZoneRelays))
	for _, zr := range req.ZoneRelays {
		if strings.TrimSpace(zr.ZoneID) == "" || len(zr.RelayNodes) == 0 {
			continue
		}
		pz := &parsedZone{desc: zr}
		for _, ac := range zr.AuthorizedCIDRs {
			if _, an, err := net.ParseCIDR(strings.TrimSpace(ac)); err == nil {
				pz.authNets = append(pz.authNets, an)
			}
		}
		zones = append(zones, pz)
	}

	issuedUnix := evalTs.Unix()
	seq := 0
	for _, rawTargetCidr := range req.TargetCIDRs {
		shards, err := splitIPv4SupernetGo(rawTargetCidr, maxPfx)
		if err != nil {
			resp.UnroutableCIDRs = append(resp.UnroutableCIDRs, strings.TrimSpace(rawTargetCidr))
			continue
		}
		for _, sh := range shards {
			shStr := sh.String()
			var matchedZone *parsedZone
			for _, pz := range zones {
				for _, an := range pz.authNets {
					if ipNetContainedInGo(an, sh) {
						matchedZone = pz
						break
					}
				}
				if matchedZone != nil {
					break
				}
			}
			if matchedZone == nil {
				resp.UnroutableCIDRs = append(resp.UnroutableCIDRs, shStr)
				continue
			}
			seq++
			relay := matchedZone.desc.RelayNodes[matchedZone.rrIdx%len(matchedZone.desc.RelayNodes)]
			matchedZone.rrIdx++
			job := ZoneScanJobGo{
				ABI:             1000,
				JobID:           fmt.Sprintf("shard_%04d", seq),
				ZoneID:          matchedZone.desc.ZoneID,
				AuthorizedCIDRs: append([]string{}, matchedZone.desc.AuthorizedCIDRs...),
				Targets:         []string{shStr},
				TcpPorts:        append([]int{}, ports...),
				TimeoutMs:       1800,
				IssuedAt:        issuedUnix,
				ExpiresAt:       issuedUnix + 3600,
			}
			if len(privKey) == ed25519.PrivateKeySize {
				if sErr := SignZoneScanJobEd25519Go(&job, privKey); sErr != nil {
					resp.OK = false
					resp.Error = sErr.Error()
					return resp
				}
			}
			resp.AssignedShardJobs = append(resp.AssignedShardJobs, AssignedZoneShardJobGo{
				RelayNode: relay,
				ShardCIDR: shStr,
				Job:       job,
			})
		}
	}
	return resp
}
