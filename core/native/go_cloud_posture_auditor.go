// DEADHAND Native Go Cloud IAM, Storage Bucket & Metadata Posture Auditor (ABI=1000)
// SPDX-License-Identifier: MIT
// Read-only defensive auditor for AWS/GCP/Azure IAM policy JSON, Terraform (.tf),
// S3/GCS/MinIO XML ACLs (suppressing <Code>AccessDenied</Code>), and IMDSv1 hop-limit posture.
package main

import (
	"encoding/json"
	"strings"
)

type CloudPostureInput struct {
	Asset   string `json:"asset"`
	Kind    string `json:"kind"` // "iam_json", "terraform", "bucket_xml"
	Content string `json:"content"`
}

type CloudPostureFinding struct {
	Asset         string `json:"asset"`
	RuleID        string `json:"rule_id"`
	CWE           string `json:"cwe"`
	Severity      string `json:"severity"`
	ConfidenceQoD int    `json:"confidence_qod"`
	Detail        string `json:"detail"`
}

func stringOrSliceHasStarGo(val any) bool {
	switch v := val.(type) {
	case string:
		t := strings.TrimSpace(v)
		return t == "*" || strings.HasSuffix(t, ":*")
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok {
				t := strings.TrimSpace(s)
				if t == "*" || strings.HasSuffix(t, ":*") {
					return true
				}
			}
		}
	}
	return false
}

func stringOrSliceContainsGo(val any, needle string) bool {
	nl := strings.ToLower(needle)
	switch v := val.(type) {
	case string:
		return strings.Contains(strings.ToLower(v), nl)
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && strings.Contains(strings.ToLower(s), nl) {
				return true
			}
		}
	}
	return false
}

func auditIamJsonGo(asset string, content string) []CloudPostureFinding {
	var res []CloudPostureFinding
	var doc map[string]any
	if err := json.Unmarshal([]byte(content), &doc); err != nil {
		return nil
	}
	stmts, ok := doc["Statement"].([]any)
	if !ok {
		if singleStmt, sOk := doc["Statement"].(map[string]any); sOk {
			stmts = []any{singleStmt}
			ok = true
		}
	}
	if !ok {
		if bindings, bok := doc["bindings"].([]any); bok {
			for _, rawB := range bindings {
				bm, mok := rawB.(map[string]any)
				if !mok {
					continue
				}
				role, _ := bm["role"].(string)
				members := bm["members"]
				if stringOrSliceContainsGo(members, "allUsers") || stringOrSliceContainsGo(members, "allAuthenticatedUsers") {
					res = append(res, CloudPostureFinding{
						Asset:         asset,
						RuleID:        "CLOUD_GCP_IAM_PUBLIC_BINDING",
						CWE:           "CWE-284",
						Severity:      "High",
						ConfidenceQoD: 95,
						Detail:        "GCP IAM binding grants role " + role + " to allUsers / allAuthenticatedUsers",
					})
				}
			}
		}
		return res
	}
	for _, rawSt := range stmts {
		st, ok := rawSt.(map[string]any)
		if !ok {
			continue
		}
		eff, _ := st["Effect"].(string)
		if !strings.EqualFold(strings.TrimSpace(eff), "Allow") {
			continue
		}
		act := st["Action"]
		rsc := st["Resource"]
		if stringOrSliceHasStarGo(act) && stringOrSliceHasStarGo(rsc) {
			res = append(res, CloudPostureFinding{
				Asset:         asset,
				RuleID:        "CLOUD_IAM_WILDCARD_ADMIN",
				CWE:           "CWE-269",
				Severity:      "Critical",
				ConfidenceQoD: 95,
				Detail:        "IAM Policy grants Effect=Allow with Action=* and Resource=*",
			})
		}
		hasExactAssumeRole := false
		switch av := act.(type) {
		case string:
			al := strings.ToLower(strings.TrimSpace(av))
			hasExactAssumeRole = al == "sts:assumerole" || al == "sts:*"
		case []any:
			for _, elem := range av {
				if es, ok := elem.(string); ok {
					al := strings.ToLower(strings.TrimSpace(es))
					if al == "sts:assumerole" || al == "sts:*" {
						hasExactAssumeRole = true
						break
					}
				}
			}
		}
		if hasExactAssumeRole {
			cond, hasCond := st["Condition"].(map[string]any)
			condTxt := ""
			if hasCond {
				cb, _ := json.Marshal(cond)
				condTxt = strings.ToLower(string(cb))
			}
			hasConfusedDeputyGuard := strings.Contains(condTxt, "sts:externalid") ||
				strings.Contains(condTxt, "aws:principalorgid") ||
				strings.Contains(condTxt, "aws:sourceaccount") ||
				strings.Contains(condTxt, "aws:sourcearn")
			if prStr, isStrPr := st["Principal"].(string); isStrPr && strings.TrimSpace(prStr) == "*" && !hasConfusedDeputyGuard {
				res = append(res, CloudPostureFinding{
					Asset:         asset,
					RuleID:        "CLOUD_IAM_ASSUMEROLE_CONFUSED_DEPUTY",
					CWE:           "CWE-863",
					Severity:      "Critical",
					ConfidenceQoD: 96,
					Detail:        "Wildcard Principal=* sts:AssumeRole trust policy lacks org/ExternalId restriction",
				})
			} else if pr, hasPr := st["Principal"].(map[string]any); hasPr {
				awsPr, hasAwsPr := pr["AWS"]
				if hasAwsPr {
					pb, _ := json.Marshal(awsPr)
					pLow := strings.ToLower(string(pb))
					isWildcardAws := stringOrSliceHasStarGo(awsPr)
					if (isWildcardAws || strings.Contains(pLow, "arn:aws:iam::")) && !hasConfusedDeputyGuard {
						sev := "High"
						if isWildcardAws {
							sev = "Critical"
						}
						res = append(res, CloudPostureFinding{
							Asset:         asset,
							RuleID:        "CLOUD_IAM_ASSUMEROLE_CONFUSED_DEPUTY",
							CWE:           "CWE-863",
							Severity:      sev,
							ConfidenceQoD: 88,
							Detail:        "Cross-account or wildcard sts:AssumeRole trust policy lacks sts:ExternalId condition",
						})
					}
				}
			}
		}
	}
	return res
}

func AuditCloudPostureGo(items []CloudPostureInput) []CloudPostureFinding {
	var out []CloudPostureFinding
	for _, it := range items {
		low := strings.ToLower(it.Content)
		switch strings.ToLower(strings.TrimSpace(it.Kind)) {
		case "iam_json":
			out = append(out, auditIamJsonGo(it.Asset, it.Content)...)
		case "bucket_xml":
			trimLow := strings.TrimSpace(low)
			if strings.HasPrefix(trimLow, "<!doctype html") || strings.HasPrefix(trimLow, "<html") || !strings.HasPrefix(trimLow, "<") {
				continue
			}
			if strings.Contains(low, "<code") && (strings.Contains(low, "accessdenied") || strings.Contains(low, "resourcenotfound") || strings.Contains(low, "publicaccessnotpermitted") || strings.Contains(low, "authenticationfailed")) {
				continue
			}
			if strings.Contains(low, "<listbucketresult") && strings.Contains(low, "<contents>") {
				out = append(out, CloudPostureFinding{
					Asset:         it.Asset,
					RuleID:        "CLOUD_BUCKET_PUBLIC_LISTING",
					CWE:           "CWE-284",
					Severity:      "High",
					ConfidenceQoD: 96,
					Detail:        "Unauthenticated S3/GCS/MinIO ListBucketResult exposes bucket objects",
				})
			}
			if strings.Contains(low, "<enumerationresults") && strings.Contains(low, "<blobs>") && strings.Contains(low, "<blob>") {
				out = append(out, CloudPostureFinding{
					Asset:         it.Asset,
					RuleID:        "CLOUD_AZURE_BLOB_PUBLIC_CONTAINER",
					CWE:           "CWE-284",
					Severity:      "High",
					ConfidenceQoD: 96,
					Detail:        "Unauthenticated Azure Blob Storage EnumerationResults exposes container blobs",
				})
			}
			if strings.Contains(low, "<accesscontrolpolicy") && (strings.Contains(low, "groups/global/allusers") || strings.Contains(low, "groups/global/authenticatedusers")) {
				hasPubWrite := false
				hasPubRead := false
				grants := strings.Split(low, "<grant>")
				if len(grants) <= 1 {
					grants = []string{low}
				}
				for _, gBlk := range grants {
					if endIdx := strings.Index(gBlk, "</grant>"); endIdx >= 0 {
						gBlk = gBlk[:endIdx]
					}
					if !strings.Contains(gBlk, "groups/global/allusers") && !strings.Contains(gBlk, "groups/global/authenticatedusers") {
						continue
					}
					if strings.Contains(gBlk, "<permission>write</permission>") || strings.Contains(gBlk, "<permission>full_control</permission>") || strings.Contains(gBlk, "<permission>write_acp</permission>") {
						hasPubWrite = true
					} else if strings.Contains(gBlk, "<permission>read</permission>") || strings.Contains(gBlk, "<permission>read_acp</permission>") {
						hasPubRead = true
					}
				}
				if hasPubWrite {
					out = append(out, CloudPostureFinding{
						Asset:         it.Asset,
						RuleID:        "CLOUD_BUCKET_PUBLIC_WRITE_ACL",
						CWE:           "CWE-732",
						Severity:      "Critical",
						ConfidenceQoD: 98,
						Detail:        "S3 AccessControlPolicy grants AllUsers/AuthenticatedUsers WRITE or FULL_CONTROL permission",
					})
				} else if hasPubRead {
					out = append(out, CloudPostureFinding{
						Asset:         it.Asset,
						RuleID:        "CLOUD_BUCKET_PUBLIC_READ_ACL",
						CWE:           "CWE-284",
						Severity:      "High",
						ConfidenceQoD: 95,
						Detail:        "S3 AccessControlPolicy grants AllUsers/AuthenticatedUsers READ/READ_ACP permission",
					})
				}
			}
		default:
			var cleanLines []string
			for _, rawLn := range strings.Split(low, "\n") {
				ln := strings.TrimSpace(rawLn)
				if strings.HasPrefix(ln, "#") || strings.HasPrefix(ln, "//") {
					continue
				}
				if idx := strings.Index(ln, " #"); idx >= 0 {
					ln = ln[:idx]
				}
				if idx := strings.Index(ln, " //"); idx >= 0 {
					ln = ln[:idx]
				}
				if ln != "" {
					cleanLines = append(cleanLines, ln)
				}
			}
			iacLow := strings.Join(cleanLines, "\n")
			if strings.Contains(iacLow, `acl = "public-read`) || strings.Contains(iacLow, `acl="public-read`) ||
				strings.Contains(iacLow, `"allusers"`) || strings.Contains(iacLow, "'allusers'") ||
				strings.Contains(iacLow, ":allusers") || strings.Contains(iacLow, "/allusers") ||
				strings.Contains(iacLow, `"allauthenticatedusers"`) || strings.Contains(iacLow, "'allauthenticatedusers'") {
				out = append(out, CloudPostureFinding{
					Asset:         it.Asset,
					RuleID:        "CLOUD_STORAGE_PUBLIC_ACL_IAC",
					CWE:           "CWE-284",
					Severity:      "High",
					ConfidenceQoD: 92,
					Detail:        "Cloud storage IaC grants public-read / allUsers access",
				})
			}
			if strings.Contains(iacLow, `http_tokens = "optional"`) || strings.Contains(iacLow, `http_tokens="optional"`) {
				out = append(out, CloudPostureFinding{
					Asset:         it.Asset,
					RuleID:        "CLOUD_IMDSV1_TOKEN_OPTIONAL",
					CWE:           "CWE-918",
					Severity:      "Medium",
					ConfidenceQoD: 90,
					Detail:        "Compute instance metadata allows unauthenticated IMDSv1 (http_tokens = optional)",
				})
			}
		}
	}
	return out
}

func RunCloudPostureFromFileGo(jsonPath string) ([]CloudPostureFinding, error) {
	raw, err := readJsonFileOrStdinGo(jsonPath)
	if err != nil {
		return nil, err
	}
	var items []CloudPostureInput
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, err
	}
	return AuditCloudPostureGo(items), nil
}

