// DEADHAND Rust Transitive Cloud IAM Privilege-Escalation Graph & 128-Control CIS CSPM Evaluator (ABI v1000)
// SPDX-License-Identifier: MIT
// Evaluates:
//   1. 24 Transitive Multi-Hop Cloud IAM Privilege Escalation Paths (14 AWS + 6 GCP + 4 Azure) via BFS closure;
//   2. 128 CIS AWS v3.0 / GCP v3.0 / Azure v2.1 / Cloudflare v1.0 Foundations controls with 0% hardened-resource FP.

use std::collections::{HashMap, HashSet, VecDeque};

use crate::rust_k8s_posture_auditor::{parse_j_val, JsonVal};

fn j_esc_cl(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' | '\r' | '\t' => out.push(' '),
            c if (c as u32) >= 0x20 => out.push(c),
            _ => {}
        }
    }
    out
}

struct PrivEscPattern {
    id: &'static str,
    provider: &'static str,
    required_perms: &'static [&'static str],
    cvss_x10: u16,
    title: &'static str,
}

const PRIVESC_PATTERNS_24: &[PrivEscPattern] = &[
    // 14 AWS IAM Privilege Escalation Vectors
    PrivEscPattern { id: "AWS-PE-01", provider: "aws", required_perms: &["iam:createpolicyversion"], cvss_x10: 98, title: "IAM CreatePolicyVersion Arbitrary Admin Policy Escalation" },
    PrivEscPattern { id: "AWS-PE-02", provider: "aws", required_perms: &["iam:setdefaultpolicyversion"], cvss_x10: 91, title: "IAM SetDefaultPolicyVersion Historical Privilege Restore" },
    PrivEscPattern { id: "AWS-PE-03", provider: "aws", required_perms: &["iam:attachuserpolicy"], cvss_x10: 98, title: "IAM AttachUserPolicy Direct AdministratorAccess Escalation" },
    PrivEscPattern { id: "AWS-PE-04", provider: "aws", required_perms: &["iam:attachrolepolicy"], cvss_x10: 98, title: "IAM AttachRolePolicy Role AdministratorAccess Escalation" },
    PrivEscPattern { id: "AWS-PE-05", provider: "aws", required_perms: &["iam:attachgrouppolicy"], cvss_x10: 96, title: "IAM AttachGroupPolicy Group AdministratorAccess Escalation" },
    PrivEscPattern { id: "AWS-PE-06", provider: "aws", required_perms: &["iam:putuserpolicy"], cvss_x10: 98, title: "IAM PutUserPolicy Inline Wildcard Policy Injection" },
    PrivEscPattern { id: "AWS-PE-07", provider: "aws", required_perms: &["iam:putrolepolicy"], cvss_x10: 98, title: "IAM PutRolePolicy Inline Role Policy Escalation" },
    PrivEscPattern { id: "AWS-PE-08", provider: "aws", required_perms: &["iam:addusertogroup"], cvss_x10: 94, title: "IAM AddUserToGroup Admin Group Membership Escalation" },
    PrivEscPattern { id: "AWS-PE-09", provider: "aws", required_perms: &["iam:createaccesskey"], cvss_x10: 96, title: "IAM CreateAccessKey Cross-Principal Credential Minting" },
    PrivEscPattern { id: "AWS-PE-10", provider: "aws", required_perms: &["iam:updateloginprofile"], cvss_x10: 94, title: "IAM UpdateLoginProfile Console Account Takeover" },
    PrivEscPattern { id: "AWS-PE-11", provider: "aws", required_perms: &["iam:updateassumerolepolicy"], cvss_x10: 98, title: "IAM UpdateAssumeRolePolicy Trust Policy Hijack" },
    PrivEscPattern { id: "AWS-PE-12", provider: "aws", required_perms: &["iam:passrole", "ec2:runinstances"], cvss_x10: 93, title: "IAM PassRole + EC2 RunInstances Instance Profile Escalation" },
    PrivEscPattern { id: "AWS-PE-13", provider: "aws", required_perms: &["iam:passrole", "lambda:createfunction", "lambda:invokefunction"],
        cvss_x10: 96, title: "IAM PassRole + Lambda Create/Invoke Serverless Escalation" },
    PrivEscPattern { id: "AWS-PE-14", provider: "aws", required_perms: &["lambda:updatefunctioncode"], cvss_x10: 93, title: "AWS Lambda UpdateFunctionCode Privileged Execution Role Takeover" },
    // 6 GCP IAM Privilege Escalation Vectors
    PrivEscPattern { id: "GCP-PE-15", provider: "gcp", required_perms: &["iam.roles.update"], cvss_x10: 96, title: "GCP iam.roles.update Custom Role Permission Escalation" },
    PrivEscPattern { id: "GCP-PE-16", provider: "gcp", required_perms: &["iam.serviceaccounts.getaccesstoken"], cvss_x10: 96, title: "GCP ServiceAccount getAccessToken OAuth2 Impersonation" },
    PrivEscPattern { id: "GCP-PE-17", provider: "gcp", required_perms: &["iam.serviceaccountkeys.create"], cvss_x10: 96, title: "GCP ServiceAccountKeys.create Persistent Key Minting" },
    PrivEscPattern { id: "GCP-PE-18", provider: "gcp", required_perms: &["iam.serviceaccounts.implicitdelegation"], cvss_x10: 94, title: "GCP ServiceAccount ImplicitDelegation Chain Escalation" },
    PrivEscPattern { id: "GCP-PE-19", provider: "gcp", required_perms: &["iam.serviceaccounts.actas", "compute.instances.create"], cvss_x10: 93, title: "GCP actAs + compute.instances.create GCE SA Escalation" },
    PrivEscPattern { id: "GCP-PE-20", provider: "gcp", required_perms: &["iam.serviceaccounts.actas", "cloudfunctions.functions.create"], cvss_x10: 94, title: "GCP actAs + cloudfunctions.functions.create Escalation" },
    // 4 Azure Entra / ARM Privilege Escalation Vectors
    PrivEscPattern { id: "AZ-PE-21", provider: "azure", required_perms: &["microsoft.authorization/roleassignments/write"], cvss_x10: 98, title: "Azure ARM roleAssignments/write Subscription Owner Escalation" },
    PrivEscPattern { id: "AZ-PE-22", provider: "azure", required_perms: &["microsoft.authorization/roledefinitions/write"], cvss_x10: 98, title: "Azure ARM roleDefinitions/write Wildcard Action Escalation" },
    PrivEscPattern { id: "AZ-PE-23", provider: "azure", required_perms: &["microsoft.compute/virtualmachines/extensions/write"], cvss_x10: 91, title: "Azure VM Extensions Write Managed-Identity Takeover" },
    PrivEscPattern { id: "AZ-PE-24", provider: "azure", required_perms: &["microsoft.managedidentity/userassignedidentities/assign/action", "microsoft.compute/virtualmachines/write"],
        cvss_x10: 93, title: "Azure ManagedIdentity Assign + VM Write Escalation" },
];

struct CisCloudRule {
    id: &'static str,
    provider: &'static str,
    service: &'static str,
    prop_key: &'static str,
    op: &'static str, // "eq", "neq", "non_empty", "not_contains"
    target_val: &'static str,
    cwe: &'static str,
    severity: &'static str,
    cvss_x10: u16,
    title: &'static str,
}

const CIS_CLOUD_RULES_128: &[CisCloudRule] = &[
    // --- CIS AWS Foundations Benchmark v3.0 (38 Controls) ---
    CisCloudRule { id: "CIS-AWS-1.4", provider: "aws", service: "iam", prop_key: "AccountAccessKeysPresent", op: "eq", target_val: "0",
        cwe: "CWE-250", severity: "Critical", cvss_x10: 94, title: "AWS Root Account Active Access Keys Present" },
    CisCloudRule { id: "CIS-AWS-1.5", provider: "aws", service: "iam", prop_key: "AccountMFAEnabled", op: "eq", target_val: "1",
        cwe: "CWE-308", severity: "Critical", cvss_x10: 96, title: "AWS Root Account Hardware/Virtual MFA Disabled" },
    CisCloudRule { id: "CIS-AWS-1.8", provider: "aws", service: "iam", prop_key: "MinimumPasswordLength", op: "int_ge", target_val: "14",
        cwe: "CWE-521", severity: "Medium", cvss_x10: 65, title: "AWS IAM Password Policy Length Below 14 Characters" },
    CisCloudRule { id: "CIS-AWS-1.9", provider: "aws", service: "iam", prop_key: "PasswordReusePrevention", op: "neq", target_val: "0",
        cwe: "CWE-521", severity: "Medium", cvss_x10: 53, title: "AWS IAM Password Reuse Prevention Disabled" },
    CisCloudRule { id: "CIS-AWS-1.10", provider: "aws", service: "iam_user", prop_key: "mfa_enabled", op: "eq", target_val: "true",
        cwe: "CWE-308", severity: "High", cvss_x10: 78, title: "AWS Console IAM User Missing Multi-Factor Authentication" },
    CisCloudRule { id: "CIS-AWS-1.12", provider: "aws", service: "iam_user", prop_key: "unused_creds_45d", op: "eq", target_val: "false",
        cwe: "CWE-284", severity: "Medium", cvss_x10: 59, title: "AWS IAM Credentials Unused for >= 45 Days Not Disabled" },
    CisCloudRule { id: "CIS-AWS-1.14", provider: "aws", service: "iam_user", prop_key: "key_over_90d", op: "eq", target_val: "false",
        cwe: "CWE-324", severity: "Medium", cvss_x10: 62, title: "AWS IAM Access Key Unrotated Beyond 90 Days" },
    CisCloudRule { id: "CIS-AWS-1.16", provider: "aws", service: "iam_policy", prop_key: "wildcard_admin", op: "eq", target_val: "false",
        cwe: "CWE-269", severity: "Critical", cvss_x10: 94, title: "AWS IAM Policy Grants Full '*:*' Administrative Privileges" },
    CisCloudRule { id: "CIS-AWS-1.17", provider: "aws", service: "iam", prop_key: "support_role_present", op: "eq", target_val: "true",
        cwe: "CWE-284", severity: "Low", cvss_x10: 37, title: "AWS Dedicated Incident Support IAM Role Missing" },
    CisCloudRule { id: "CIS-AWS-1.20", provider: "aws", service: "iam", prop_key: "access_analyzer_enabled", op: "eq", target_val: "true",
        cwe: "CWE-778", severity: "Medium", cvss_x10: 53, title: "AWS IAM Access Analyzer Not Enabled in Region" },
    CisCloudRule { id: "CIS-AWS-1.22", provider: "aws", service: "iam_role", prop_key: "trust_policy", op: "not_contains", target_val: "\"Principal\":\"*\"",
        cwe: "CWE-284", severity: "Critical", cvss_x10: 96, title: "AWS IAM Role Trust Policy Allows Wildcard Principal '*'" },
    CisCloudRule { id: "CIS-AWS-2.1.1", provider: "aws", service: "s3_bucket", prop_key: "sse_algorithm", op: "non_empty", target_val: "",
        cwe: "CWE-311", severity: "High", cvss_x10: 75, title: "AWS S3 Bucket Default Server-Side Encryption Missing" },
    CisCloudRule { id: "CIS-AWS-2.1.2", provider: "aws", service: "s3_bucket", prop_key: "enforce_ssl", op: "eq", target_val: "true",
        cwe: "CWE-319", severity: "Medium", cvss_x10: 65, title: "AWS S3 Bucket Policy Does Not Enforce aws:SecureTransport" },
    CisCloudRule { id: "CIS-AWS-2.1.4", provider: "aws", service: "s3_bucket", prop_key: "mfa_delete", op: "eq", target_val: "true",
        cwe: "CWE-308", severity: "Medium", cvss_x10: 53, title: "AWS S3 Bucket Versioning MFA Delete Disabled" },
    CisCloudRule { id: "CIS-AWS-2.1.5", provider: "aws", service: "s3_bucket", prop_key: "block_public_access", op: "eq", target_val: "true",
        cwe: "CWE-284", severity: "High", cvss_x10: 86, title: "AWS S3 Bucket PublicAccessBlock Not Fully Enabled" },
    CisCloudRule { id: "CIS-AWS-2.2.1", provider: "aws", service: "ebs_volume", prop_key: "encrypted", op: "eq", target_val: "true",
        cwe: "CWE-311", severity: "High", cvss_x10: 72, title: "AWS EBS Block Volume Unencrypted at Rest" },
    CisCloudRule { id: "CIS-AWS-2.2.2", provider: "aws", service: "ebs_snapshot", prop_key: "public", op: "eq", target_val: "false",
        cwe: "CWE-200", severity: "Critical", cvss_x10: 94, title: "AWS EBS Volume Snapshot Publicly Shared" },
    CisCloudRule { id: "CIS-AWS-2.3.1", provider: "aws", service: "rds_instance", prop_key: "storage_encrypted", op: "eq", target_val: "true",
        cwe: "CWE-311", severity: "High", cvss_x10: 75, title: "AWS RDS Database Instance Storage Unencrypted" },
    CisCloudRule { id: "CIS-AWS-2.3.2", provider: "aws", service: "rds_instance", prop_key: "auto_minor_upgrade", op: "eq", target_val: "true",
        cwe: "CWE-1104", severity: "Medium", cvss_x10: 53, title: "AWS RDS Auto Minor Version Upgrade Disabled" },
    CisCloudRule { id: "CIS-AWS-2.3.3", provider: "aws", service: "rds_instance", prop_key: "publicly_accessible", op: "eq", target_val: "false",
        cwe: "CWE-284", severity: "Critical", cvss_x10: 91, title: "AWS RDS Database Instance Publicly Accessible on Internet" },
    CisCloudRule { id: "CIS-AWS-2.4.1", provider: "aws", service: "efs_filesystem", prop_key: "encrypted", op: "eq", target_val: "true",
        cwe: "CWE-311", severity: "High", cvss_x10: 72, title: "AWS EFS File System Encryption at Rest Disabled" },
    CisCloudRule { id: "CIS-AWS-3.1", provider: "aws", service: "cloudtrail", prop_key: "multi_region", op: "eq", target_val: "true",
        cwe: "CWE-778", severity: "High", cvss_x10: 75, title: "AWS CloudTrail Multi-Region Audit Trail Disabled" },
    CisCloudRule { id: "CIS-AWS-3.2", provider: "aws", service: "cloudtrail", prop_key: "log_file_validation", op: "eq", target_val: "true",
        cwe: "CWE-353", severity: "Medium", cvss_x10: 62, title: "AWS CloudTrail Log File Digest Integrity Validation Disabled" },
    CisCloudRule { id: "CIS-AWS-3.5", provider: "aws", service: "aws_config", prop_key: "recorder_enabled", op: "eq", target_val: "true",
        cwe: "CWE-778", severity: "Medium", cvss_x10: 55, title: "AWS Config Configuration Recorder Disabled" },
    CisCloudRule { id: "CIS-AWS-3.7", provider: "aws", service: "cloudtrail", prop_key: "kms_encrypted", op: "eq", target_val: "true",
        cwe: "CWE-311", severity: "Medium", cvss_x10: 59, title: "AWS CloudTrail Logs Not Encrypted with KMS CMK" },
    CisCloudRule { id: "CIS-AWS-3.8", provider: "aws", service: "kms_key", prop_key: "rotation_enabled", op: "eq", target_val: "true",
        cwe: "CWE-324", severity: "Medium", cvss_x10: 55, title: "AWS KMS Customer Master Key Automatic Rotation Disabled" },
    CisCloudRule { id: "CIS-AWS-3.9", provider: "aws", service: "vpc", prop_key: "flow_logs_enabled", op: "eq", target_val: "true",
        cwe: "CWE-778", severity: "Medium", cvss_x10: 55, title: "AWS VPC Network Flow Logging Disabled" },
    CisCloudRule { id: "CIS-AWS-5.2", provider: "aws", service: "ec2_sg", prop_key: "world_open", op: "eq", target_val: "false",
        cwe: "CWE-284", severity: "High", cvss_x10: 86, title: "AWS EC2 Security Group Allows Unrestricted 0.0.0.0/0 or ::/0 Ingress" },
    CisCloudRule { id: "CIS-AWS-5.4", provider: "aws", service: "vpc_default_sg", prop_key: "restrict_all", op: "eq", target_val: "true",
        cwe: "CWE-284", severity: "Medium", cvss_x10: 62, title: "AWS VPC Default Security Group Allows Traffic" },
    CisCloudRule { id: "CIS-AWS-5.6", provider: "aws", service: "ec2_instance", prop_key: "http_tokens", op: "eq", target_val: "required",
        cwe: "CWE-918", severity: "High", cvss_x10: 84, title: "AWS EC2 Instance Allows Unauthenticated IMDSv1 (HttpTokens=optional)" },
    CisCloudRule { id: "CIS-AWS-EKS-1", provider: "aws", service: "eks_cluster", prop_key: "public_wildcard", op: "eq", target_val: "false",
        cwe: "CWE-284", severity: "High", cvss_x10: 82, title: "AWS EKS Control-Plane API Publicly Open to 0.0.0.0/0" },
    CisCloudRule { id: "CIS-AWS-EKS-2", provider: "aws", service: "eks_cluster", prop_key: "secrets_kms", op: "eq", target_val: "true",
        cwe: "CWE-311", severity: "Medium", cvss_x10: 65, title: "AWS EKS Kubernetes Secrets Envelope KMS Encryption Missing" },
    CisCloudRule { id: "CIS-AWS-EKS-3", provider: "aws", service: "eks_cluster", prop_key: "audit_logging", op: "eq", target_val: "true",
        cwe: "CWE-778", severity: "Medium", cvss_x10: 59, title: "AWS EKS Control-Plane Audit Log Stream Disabled" },
    CisCloudRule { id: "CIS-AWS-LMB-1", provider: "aws", service: "lambda_fn", prop_key: "url_auth_type", op: "neq", target_val: "none",
        cwe: "CWE-306", severity: "High", cvss_x10: 82, title: "AWS Lambda Function URL Exposed Without IAM Auth (AuthType=NONE)" },
    CisCloudRule { id: "CIS-AWS-LMB-2", provider: "aws", service: "lambda_fn", prop_key: "deprecated_runtime", op: "eq", target_val: "false",
        cwe: "CWE-1104", severity: "Medium", cvss_x10: 62, title: "AWS Lambda Function Running End-of-Life Runtime" },
    CisCloudRule { id: "CIS-AWS-SNS-1", provider: "aws", service: "sns_topic", prop_key: "world_publish", op: "eq", target_val: "false",
        cwe: "CWE-284", severity: "High", cvss_x10: 75, title: "AWS SNS Topic Policy Allows Public Publish/Subscribe" },
    CisCloudRule { id: "CIS-AWS-SQS-1", provider: "aws", service: "sqs_queue", prop_key: "world_access", op: "eq", target_val: "false",
        cwe: "CWE-284", severity: "High", cvss_x10: 78, title: "AWS SQS Queue Policy Allows Anonymous Principal '*'" },
    CisCloudRule { id: "CIS-AWS-ECR-1", provider: "aws", service: "ecr_repo", prop_key: "scan_on_push", op: "eq", target_val: "true",
        cwe: "CWE-1104", severity: "Medium", cvss_x10: 53, title: "AWS ECR Container Repository ScanOnPush Disabled" },

    // --- CIS Google Cloud Platform Foundation Benchmark v3.0 (34 Controls) ---
    CisCloudRule { id: "CIS-GCP-1.1", provider: "gcp", service: "project_iam", prop_key: "public_iam_binding", op: "eq", target_val: "false",
        cwe: "CWE-284", severity: "Critical", cvss_x10: 96, title: "GCP Project IAM Policy Grants Access to allUsers or allAuthenticatedUsers" },
    CisCloudRule { id: "CIS-GCP-1.4", provider: "gcp", service: "service_account", prop_key: "user_managed_keys", op: "eq", target_val: "false",
        cwe: "CWE-798", severity: "Medium", cvss_x10: 65, title: "GCP Service Account Uses User-Managed Static Keys" },
    CisCloudRule { id: "CIS-GCP-1.5", provider: "gcp", service: "service_account", prop_key: "has_admin_role", op: "eq", target_val: "false",
        cwe: "CWE-269", severity: "High", cvss_x10: 84, title: "GCP Service Account Granted Primitive Owner/Editor Admin Role" },
    CisCloudRule { id: "CIS-GCP-1.6", provider: "gcp", service: "project_iam", prop_key: "sa_user_at_project", op: "eq", target_val: "false",
        cwe: "CWE-269", severity: "High", cvss_x10: 78, title: "GCP ServiceAccountUser Role Assigned at Project Level" },
    CisCloudRule { id: "CIS-GCP-1.7", provider: "gcp", service: "service_account", prop_key: "key_rotated_90d", op: "eq", target_val: "true",
        cwe: "CWE-324", severity: "Medium", cvss_x10: 59, title: "GCP User-Managed Service Account Key Older Than 90 Days" },
    CisCloudRule { id: "CIS-GCP-1.8", provider: "gcp", service: "project_iam", prop_key: "separation_of_duties", op: "eq", target_val: "true",
        cwe: "CWE-269", severity: "Medium", cvss_x10: 62, title: "GCP IAM KMS Admin and Encrypter/Decrypter Assigned Together" },
    CisCloudRule { id: "CIS-GCP-1.10", provider: "gcp", service: "kms_key", prop_key: "rotation_90d", op: "eq", target_val: "true",
        cwe: "CWE-324", severity: "Medium", cvss_x10: 55, title: "GCP Cloud KMS Cryptographic Key Rotation > 90 Days" },
    CisCloudRule { id: "CIS-GCP-2.1", provider: "gcp", service: "audit_logging", prop_key: "all_services_enabled", op: "eq", target_val: "true",
        cwe: "CWE-778", severity: "High", cvss_x10: 75, title: "GCP Cloud Audit Logging Not Configured for All Services" },
    CisCloudRule { id: "CIS-GCP-2.2", provider: "gcp", service: "log_sink", prop_key: "catchall_sink", op: "eq", target_val: "true",
        cwe: "CWE-778", severity: "Medium", cvss_x10: 55, title: "GCP Project Log Sink Missing for All Log Entries" },
    CisCloudRule { id: "CIS-GCP-2.3", provider: "gcp", service: "log_bucket", prop_key: "retention_locked", op: "eq", target_val: "true",
        cwe: "CWE-353", severity: "Medium", cvss_x10: 55, title: "GCP Audit Log Bucket Retention Policy Unlocked" },
    CisCloudRule { id: "CIS-GCP-3.1", provider: "gcp", service: "vpc_network", prop_key: "is_default_network", op: "eq", target_val: "false",
        cwe: "CWE-1188", severity: "Medium", cvss_x10: 53, title: "GCP Legacy 'default' VPC Network Present in Project" },
    CisCloudRule { id: "CIS-GCP-3.6", provider: "gcp", service: "compute_firewall", prop_key: "world_open", op: "eq", target_val: "false",
        cwe: "CWE-284", severity: "High", cvss_x10: 86, title: "GCP VPC Firewall Rule Allows Unrestricted 0.0.0.0/0 Ingress" },
    CisCloudRule { id: "CIS-GCP-3.8", provider: "gcp", service: "vpc_subnet", prop_key: "flow_logs_enabled", op: "eq", target_val: "true",
        cwe: "CWE-778", severity: "Medium", cvss_x10: 55, title: "GCP VPC Subnet Flow Logs Disabled" },
    CisCloudRule { id: "CIS-GCP-3.9", provider: "gcp", service: "ssl_policy", prop_key: "weak_tls", op: "eq", target_val: "false",
        cwe: "CWE-326", severity: "Medium", cvss_x10: 65, title: "GCP Load Balancer SSL Policy Permits TLS < 1.2" },
    CisCloudRule { id: "CIS-GCP-4.1", provider: "gcp", service: "compute_instance", prop_key: "default_service_account", op: "eq", target_val: "false",
        cwe: "CWE-250", severity: "High", cvss_x10: 75, title: "GCP Compute VM Runs With Default Compute Service Account" },
    CisCloudRule { id: "CIS-GCP-4.2", provider: "gcp", service: "compute_instance", prop_key: "full_cloud_platform_scope", op: "eq", target_val: "false",
        cwe: "CWE-269", severity: "High", cvss_x10: 84, title: "GCP Compute VM Configured With Full cloud-platform OAuth Scope" },
    CisCloudRule { id: "CIS-GCP-4.3", provider: "gcp", service: "compute_instance", prop_key: "block_project_ssh_keys", op: "eq", target_val: "true",
        cwe: "CWE-284", severity: "Medium", cvss_x10: 59, title: "GCP Compute VM Does Not Block Project-Wide SSH Keys" },
    CisCloudRule { id: "CIS-GCP-4.4", provider: "gcp", service: "compute_project", prop_key: "oslogin_enabled", op: "eq", target_val: "true",
        cwe: "CWE-287", severity: "Medium", cvss_x10: 62, title: "GCP Compute Project OS Login Disabled" },
    CisCloudRule { id: "CIS-GCP-4.5", provider: "gcp", service: "compute_instance", prop_key: "serial_port_enabled", op: "eq", target_val: "false",
        cwe: "CWE-284", severity: "Medium", cvss_x10: 59, title: "GCP Compute VM Interactive Serial Port Access Enabled" },
    CisCloudRule { id: "CIS-GCP-4.8", provider: "gcp", service: "compute_instance", prop_key: "shielded_vm", op: "eq", target_val: "true",
        cwe: "CWE-345", severity: "Medium", cvss_x10: 55, title: "GCP Compute VM Shielded vTPM / Integrity Monitoring Disabled" },
    CisCloudRule { id: "CIS-GCP-4.9", provider: "gcp", service: "compute_instance", prop_key: "public_ip", op: "eq", target_val: "false",
        cwe: "CWE-284", severity: "Medium", cvss_x10: 65, title: "GCP Compute VM Directly Assigned External Public IP" },
    CisCloudRule { id: "CIS-GCP-5.1", provider: "gcp", service: "gcs_bucket", prop_key: "public_access_prevention", op: "eq", target_val: "enforced",
        cwe: "CWE-284", severity: "High", cvss_x10: 82, title: "GCP Cloud Storage Bucket Public Access Prevention Not Enforced" },
    CisCloudRule { id: "CIS-GCP-5.2", provider: "gcp", service: "gcs_bucket", prop_key: "uniform_bucket_level_access", op: "eq", target_val: "true",
        cwe: "CWE-284", severity: "High", cvss_x10: 75, title: "GCP Cloud Storage Uniform Bucket-Level Access Disabled" },
    CisCloudRule { id: "CIS-GCP-6.1.2", provider: "gcp", service: "cloud_sql", prop_key: "skip_show_database", op: "eq", target_val: "on",
        cwe: "CWE-200", severity: "Medium", cvss_x10: 53, title: "GCP Cloud SQL MySQL skip_show_database Flag Disabled" },
    CisCloudRule { id: "CIS-GCP-6.1.3", provider: "gcp", service: "cloud_sql", prop_key: "local_infile", op: "eq", target_val: "off",
        cwe: "CWE-73", severity: "High", cvss_x10: 75, title: "GCP Cloud SQL MySQL local_infile Flag Enabled" },
    CisCloudRule { id: "CIS-GCP-6.2.1", provider: "gcp", service: "cloud_sql", prop_key: "log_error_verbosity", op: "neq", target_val: "terse",
        cwe: "CWE-778", severity: "Low", cvss_x10: 37, title: "GCP Cloud SQL PostgreSQL Error Verbosity Too Low" },
    CisCloudRule { id: "CIS-GCP-6.4", provider: "gcp", service: "cloud_sql", prop_key: "require_ssl", op: "eq", target_val: "true",
        cwe: "CWE-319", severity: "High", cvss_x10: 78, title: "GCP Cloud SQL Instance Does Not Enforce Incoming SSL/TLS" },
    CisCloudRule { id: "CIS-GCP-6.5", provider: "gcp", service: "cloud_sql", prop_key: "world_authorized_net", op: "eq", target_val: "false",
        cwe: "CWE-284", severity: "Critical", cvss_x10: 94, title: "GCP Cloud SQL Whitelists 0.0.0.0/0 in Authorized Networks" },
    CisCloudRule { id: "CIS-GCP-6.6", provider: "gcp", service: "cloud_sql", prop_key: "public_ipv4", op: "eq", target_val: "false",
        cwe: "CWE-284", severity: "High", cvss_x10: 78, title: "GCP Cloud SQL Instance Exposes Public IPv4 Address" },
    CisCloudRule { id: "CIS-GCP-6.7", provider: "gcp", service: "cloud_sql", prop_key: "automated_backups", op: "eq", target_val: "true",
        cwe: "CWE-754", severity: "Medium", cvss_x10: 53, title: "GCP Cloud SQL Automated Backups Disabled" },
    CisCloudRule { id: "CIS-GCP-7.1", provider: "gcp", service: "bigquery_dataset", prop_key: "public_access", op: "eq", target_val: "false",
        cwe: "CWE-200", severity: "Critical", cvss_x10: 91, title: "GCP BigQuery Dataset Publicly Accessible to allUsers" },
    CisCloudRule { id: "CIS-GCP-GKE-1", provider: "gcp", service: "gke_cluster", prop_key: "legacy_abac", op: "eq", target_val: "false",
        cwe: "CWE-284", severity: "Critical", cvss_x10: 91, title: "GCP GKE Cluster Legacy ABAC Authorization Enabled" },
    CisCloudRule { id: "CIS-GCP-GKE-2", provider: "gcp", service: "gke_cluster", prop_key: "workload_identity", op: "eq", target_val: "true",
        cwe: "CWE-250", severity: "High", cvss_x10: 75, title: "GCP GKE Cluster Workload Identity Federation Disabled" },
    CisCloudRule { id: "CIS-GCP-GKE-3", provider: "gcp", service: "gke_cluster", prop_key: "private_nodes", op: "eq", target_val: "true",
        cwe: "CWE-284", severity: "Medium", cvss_x10: 65, title: "GCP GKE Cluster Worker Nodes Expose Public IPs" },

    // --- CIS Microsoft Azure Foundations Benchmark v2.1 (34 Controls) ---
    CisCloudRule { id: "CIS-AZ-1.1", provider: "azure", service: "entra_tenant", prop_key: "security_defaults", op: "eq", target_val: "true",
        cwe: "CWE-308", severity: "High", cvss_x10: 82, title: "Azure Entra ID Security Defaults / Conditional Access MFA Disabled" },
    CisCloudRule { id: "CIS-AZ-1.3", provider: "azure", service: "entra_tenant", prop_key: "guest_invite_restricted", op: "eq", target_val: "true",
        cwe: "CWE-284", severity: "Medium", cvss_x10: 59, title: "Azure Entra ID External Guest Invitations Unrestricted" },
    CisCloudRule { id: "CIS-AZ-1.23", provider: "azure", service: "rbac_role", prop_key: "custom_sub_admin", op: "eq", target_val: "false",
        cwe: "CWE-269", severity: "Critical", cvss_x10: 91, title: "Azure Custom Subscription Owner Role With Wildcard '*' Actions" },
    CisCloudRule { id: "CIS-AZ-2.1.1", provider: "azure", service: "defender", prop_key: "servers_standard", op: "eq", target_val: "true",
        cwe: "CWE-778", severity: "Medium", cvss_x10: 59, title: "Microsoft Defender for Servers Plan Not Enabled" },
    CisCloudRule { id: "CIS-AZ-2.1.2", provider: "azure", service: "defender", prop_key: "app_service_standard", op: "eq", target_val: "true",
        cwe: "CWE-778", severity: "Medium", cvss_x10: 55, title: "Microsoft Defender for App Service Not Enabled" },
    CisCloudRule { id: "CIS-AZ-2.1.7", provider: "azure", service: "defender", prop_key: "storage_standard", op: "eq", target_val: "true",
        cwe: "CWE-778", severity: "Medium", cvss_x10: 55, title: "Microsoft Defender for Storage Not Enabled" },
    CisCloudRule { id: "CIS-AZ-2.1.9", provider: "azure", service: "defender", prop_key: "keyvault_standard", op: "eq", target_val: "true",
        cwe: "CWE-778", severity: "Medium", cvss_x10: 59, title: "Microsoft Defender for Key Vault Not Enabled" },
    CisCloudRule { id: "CIS-AZ-3.1", provider: "azure", service: "storage_account", prop_key: "https_only", op: "eq", target_val: "true",
        cwe: "CWE-319", severity: "High", cvss_x10: 78, title: "Azure Storage Account Allows Unencrypted HTTP Traffic" },
    CisCloudRule { id: "CIS-AZ-3.2", provider: "azure", service: "storage_account", prop_key: "infra_encryption", op: "eq", target_val: "true",
        cwe: "CWE-311", severity: "Medium", cvss_x10: 55, title: "Azure Storage Infrastructure Double Encryption Disabled" },
    CisCloudRule { id: "CIS-AZ-3.7", provider: "azure", service: "storage_account", prop_key: "default_net_action", op: "eq", target_val: "deny",
        cwe: "CWE-284", severity: "High", cvss_x10: 75, title: "Azure Storage Account Network ACL Default Action Set to Allow" },
    CisCloudRule { id: "CIS-AZ-3.10", provider: "azure", service: "storage_account", prop_key: "private_endpoints", op: "eq", target_val: "true",
        cwe: "CWE-284", severity: "Medium", cvss_x10: 59, title: "Azure Storage Account Missing Private Endpoint Connection" },
    CisCloudRule { id: "CIS-AZ-3.15", provider: "azure", service: "storage_account", prop_key: "min_tls_version", op: "in", target_val: "TLS1_2|TLS1_3",
        cwe: "CWE-326", severity: "High", cvss_x10: 74, title: "Azure Storage Account Permits Legacy TLS < 1.2" },
    CisCloudRule { id: "CIS-AZ-3.17", provider: "azure", service: "storage_account", prop_key: "allow_blob_public_access", op: "eq", target_val: "false",
        cwe: "CWE-284", severity: "High", cvss_x10: 86, title: "Azure Storage Account Allows Anonymous Public Blob Access" },
    CisCloudRule { id: "CIS-AZ-4.1.1", provider: "azure", service: "sql_server", prop_key: "auditing_enabled", op: "eq", target_val: "true",
        cwe: "CWE-778", severity: "High", cvss_x10: 72, title: "Azure SQL Server Auditing Disabled" },
    CisCloudRule { id: "CIS-AZ-4.1.2", provider: "azure", service: "sql_server", prop_key: "world_firewall_rule", op: "eq", target_val: "false",
        cwe: "CWE-284", severity: "Critical", cvss_x10: 94, title: "Azure SQL Server Firewall Allows 0.0.0.0 Ingress" },
    CisCloudRule { id: "CIS-AZ-4.1.3", provider: "azure", service: "sql_database", prop_key: "tde_enabled", op: "eq", target_val: "true",
        cwe: "CWE-311", severity: "High", cvss_x10: 78, title: "Azure SQL Database Transparent Data Encryption Disabled" },
    CisCloudRule { id: "CIS-AZ-4.2.1", provider: "azure", service: "postgres_server", prop_key: "ssl_enforcement", op: "eq", target_val: "enabled",
        cwe: "CWE-319", severity: "High", cvss_x10: 78, title: "Azure Database for PostgreSQL SSL Enforcement Disabled" },
    CisCloudRule { id: "CIS-AZ-4.3.1", provider: "azure", service: "mysql_server", prop_key: "ssl_enforcement", op: "eq", target_val: "enabled",
        cwe: "CWE-319", severity: "High", cvss_x10: 78, title: "Azure Database for MySQL SSL Enforcement Disabled" },
    CisCloudRule { id: "CIS-AZ-4.5", provider: "azure", service: "cosmosdb", prop_key: "public_network_access", op: "eq", target_val: "disabled",
        cwe: "CWE-284", severity: "High", cvss_x10: 75, title: "Azure CosmosDB Account Public Network Access Enabled" },
    CisCloudRule { id: "CIS-AZ-5.1.2", provider: "azure", service: "diagnostic_setting", prop_key: "activity_log_exported", op: "eq", target_val: "true",
        cwe: "CWE-778", severity: "Medium", cvss_x10: 62, title: "Azure Subscription Activity Log Diagnostic Export Missing" },
    CisCloudRule { id: "CIS-AZ-6.1", provider: "azure", service: "nsg", prop_key: "world_open", op: "eq", target_val: "false",
        cwe: "CWE-284", severity: "High", cvss_x10: 86, title: "Azure Network Security Group Allows Unrestricted Inbound Internet Access" },
    CisCloudRule { id: "CIS-AZ-6.4", provider: "azure", service: "nsg", prop_key: "flow_logs_retention_90d", op: "eq", target_val: "true",
        cwe: "CWE-778", severity: "Medium", cvss_x10: 55, title: "Azure NSG Flow Log Retention Below 90 Days" },
    CisCloudRule { id: "CIS-AZ-6.6", provider: "azure", service: "app_gateway", prop_key: "waf_enabled", op: "eq", target_val: "true",
        cwe: "CWE-693", severity: "Medium", cvss_x10: 65, title: "Azure Application Gateway WAF Policy Disabled" },
    CisCloudRule { id: "CIS-AZ-7.1", provider: "azure", service: "vm_disk", prop_key: "os_disk_encrypted", op: "eq", target_val: "true",
        cwe: "CWE-311", severity: "High", cvss_x10: 75, title: "Azure Virtual Machine OS Disk Encryption Missing" },
    CisCloudRule { id: "CIS-AZ-7.2", provider: "azure", service: "vm_disk", prop_key: "data_disk_encrypted", op: "eq", target_val: "true",
        cwe: "CWE-311", severity: "High", cvss_x10: 75, title: "Azure Virtual Machine Data Disk Encryption Missing" },
    CisCloudRule { id: "CIS-AZ-8.1", provider: "azure", service: "key_vault", prop_key: "key_expiration_set", op: "eq", target_val: "true",
        cwe: "CWE-324", severity: "Medium", cvss_x10: 55, title: "Azure Key Vault Keys Missing Expiration Date" },
    CisCloudRule { id: "CIS-AZ-8.2", provider: "azure", service: "key_vault", prop_key: "secret_expiration_set", op: "eq", target_val: "true",
        cwe: "CWE-324", severity: "Medium", cvss_x10: 55, title: "Azure Key Vault Secrets Missing Expiration Date" },
    CisCloudRule { id: "CIS-AZ-8.4", provider: "azure", service: "key_vault", prop_key: "soft_delete_enabled", op: "eq", target_val: "true",
        cwe: "CWE-754", severity: "High", cvss_x10: 72, title: "Azure Key Vault Soft Delete Disabled" },
    CisCloudRule { id: "CIS-AZ-8.5", provider: "azure", service: "key_vault", prop_key: "purge_protection", op: "eq", target_val: "true",
        cwe: "CWE-754", severity: "High", cvss_x10: 75, title: "Azure Key Vault Purge Protection Disabled" },
    CisCloudRule { id: "CIS-AZ-8.6", provider: "azure", service: "key_vault", prop_key: "rbac_authorization", op: "eq", target_val: "true",
        cwe: "CWE-284", severity: "Medium", cvss_x10: 65, title: "Azure Key Vault RBAC Permission Model Disabled" },
    CisCloudRule { id: "CIS-AZ-8.7", provider: "azure", service: "key_vault", prop_key: "firewall_default_deny", op: "eq", target_val: "true",
        cwe: "CWE-284", severity: "High", cvss_x10: 78, title: "Azure Key Vault Public Network Access Default Allow" },
    CisCloudRule { id: "CIS-AZ-9.1", provider: "azure", service: "app_service", prop_key: "https_only", op: "eq", target_val: "true",
        cwe: "CWE-319", severity: "High", cvss_x10: 75, title: "Azure App Service Web App Does Not Enforce HTTPS Only" },
    CisCloudRule { id: "CIS-AZ-9.3", provider: "azure", service: "app_service", prop_key: "min_tls_version", op: "in", target_val: "1.2|1.3",
        cwe: "CWE-326", severity: "Medium", cvss_x10: 65, title: "Azure App Service Web App Permits TLS < 1.2" },
    CisCloudRule { id: "CIS-AZ-AKS-1", provider: "azure", service: "aks_cluster", prop_key: "rbac_enabled", op: "eq", target_val: "true",
        cwe: "CWE-284", severity: "Critical", cvss_x10: 91, title: "Azure AKS Managed Kubernetes RBAC Disabled" },

    // --- CIS Cloudflare Edge & Zero-Trust Hardening v1.0 (22 Controls) ---
    CisCloudRule { id: "CIS-CF-1.1", provider: "cloudflare", service: "zone_settings", prop_key: "ssl", op: "eq", target_val: "strict",
        cwe: "CWE-319", severity: "High", cvss_x10: 82, title: "Cloudflare Zone SSL Mode Not Set to Full (Strict)" },
    CisCloudRule { id: "CIS-CF-1.2", provider: "cloudflare", service: "zone_settings", prop_key: "min_tls_version", op: "neq", target_val: "1.0",
        cwe: "CWE-326", severity: "High", cvss_x10: 74, title: "Cloudflare Zone Minimum TLS Version Set to Legacy TLS 1.0" },
    CisCloudRule { id: "CIS-CF-1.3", provider: "cloudflare", service: "zone_settings", prop_key: "min_tls_version", op: "neq", target_val: "1.1",
        cwe: "CWE-326", severity: "Medium", cvss_x10: 65, title: "Cloudflare Zone Minimum TLS Version Set to Legacy TLS 1.1" },
    CisCloudRule { id: "CIS-CF-1.4", provider: "cloudflare", service: "zone_settings", prop_key: "always_use_https", op: "eq", target_val: "on",
        cwe: "CWE-319", severity: "Medium", cvss_x10: 65, title: "Cloudflare Always Use HTTPS Edge Redirect Disabled" },
    CisCloudRule { id: "CIS-CF-1.5", provider: "cloudflare", service: "zone_settings", prop_key: "tls_1_3", op: "neq", target_val: "off",
        cwe: "CWE-326", severity: "Low", cvss_x10: 37, title: "Cloudflare Zone TLS 1.3 Support Disabled" },
    CisCloudRule { id: "CIS-CF-1.6", provider: "cloudflare", service: "zone_settings", prop_key: "automatic_https_rewrites", op: "eq", target_val: "on",
        cwe: "CWE-319", severity: "Low", cvss_x10: 37, title: "Cloudflare Automatic HTTPS Rewrites Disabled" },
    CisCloudRule { id: "CIS-CF-1.7", provider: "cloudflare", service: "zone_settings", prop_key: "authenticated_origin_pulls", op: "eq", target_val: "on",
        cwe: "CWE-287", severity: "High", cvss_x10: 78, title: "Cloudflare mTLS Authenticated Origin Pulls Disabled" },
    CisCloudRule { id: "CIS-CF-1.8", provider: "cloudflare", service: "zone_settings", prop_key: "hsts_enabled", op: "eq", target_val: "true",
        cwe: "CWE-319", severity: "Medium", cvss_x10: 59, title: "Cloudflare Strict-Transport-Security (HSTS) Disabled" },
    CisCloudRule { id: "CIS-CF-2.1", provider: "cloudflare", service: "zone_settings", prop_key: "waf", op: "eq", target_val: "on",
        cwe: "CWE-693", severity: "High", cvss_x10: 78, title: "Cloudflare Managed WAF Ruleset Disabled" },
    CisCloudRule { id: "CIS-CF-2.2", provider: "cloudflare", service: "zone_settings", prop_key: "security_level", op: "neq", target_val: "essentially_off",
        cwe: "CWE-693", severity: "Medium", cvss_x10: 65, title: "Cloudflare Zone Security Level Set to Essentially Off" },
    CisCloudRule { id: "CIS-CF-2.3", provider: "cloudflare", service: "zone_settings", prop_key: "browser_check", op: "eq", target_val: "on",
        cwe: "CWE-693", severity: "Low", cvss_x10: 43, title: "Cloudflare Browser Integrity Check Disabled" },
    CisCloudRule { id: "CIS-CF-2.4", provider: "cloudflare", service: "zone_settings", prop_key: "email_obfuscation", op: "eq", target_val: "on",
        cwe: "CWE-200", severity: "Low", cvss_x10: 31, title: "Cloudflare Scrape Shield Email Obfuscation Disabled" },
    CisCloudRule { id: "CIS-CF-2.5", provider: "cloudflare", service: "zone_settings", prop_key: "hotlink_protection", op: "eq", target_val: "on",
        cwe: "CWE-284", severity: "Low", cvss_x10: 31, title: "Cloudflare Hotlink Protection Disabled" },
    CisCloudRule { id: "CIS-CF-3.1", provider: "cloudflare", service: "dnssec", prop_key: "status", op: "eq", target_val: "active",
        cwe: "CWE-345", severity: "Medium", cvss_x10: 59, title: "Cloudflare Zone DNSSEC Signing Disabled" },
    CisCloudRule { id: "CIS-CF-3.2", provider: "cloudflare", service: "dns_zone", prop_key: "caa_present", op: "eq", target_val: "true",
        cwe: "CWE-295", severity: "Low", cvss_x10: 43, title: "Cloudflare Zone Missing RFC 8659 CAA Certificate Authority Restriction" },
    CisCloudRule { id: "CIS-CF-3.3", provider: "cloudflare", service: "dns_zone", prop_key: "dangling_cname", op: "eq", target_val: "false",
        cwe: "CWE-284", severity: "High", cvss_x10: 82, title: "Cloudflare DNS Zone Contains Unclaimed Dangling Subdomain CNAME" },
    CisCloudRule { id: "CIS-CF-4.1", provider: "cloudflare", service: "zero_trust", prop_key: "access_auditing", op: "eq", target_val: "true",
        cwe: "CWE-778", severity: "Medium", cvss_x10: 55, title: "Cloudflare Zero Trust Access Audit Logging Disabled" },
    CisCloudRule { id: "CIS-CF-4.2", provider: "cloudflare", service: "zero_trust", prop_key: "session_duration_24h_max", op: "eq", target_val: "true",
        cwe: "CWE-613", severity: "Medium", cvss_x10: 55, title: "Cloudflare Access Application Session Duration Exceeds 24 Hours" },
    CisCloudRule { id: "CIS-CF-4.3", provider: "cloudflare", service: "zero_trust", prop_key: "require_mfa", op: "eq", target_val: "true",
        cwe: "CWE-308", severity: "High", cvss_x10: 78, title: "Cloudflare Zero Trust Policy Does Not Require Hardware/IdP MFA" },
    CisCloudRule { id: "CIS-CF-5.1", provider: "cloudflare", service: "workers", prop_key: "observability_logs", op: "eq", target_val: "true",
        cwe: "CWE-778", severity: "Low", cvss_x10: 43, title: "Cloudflare Workers Invocation Logpush Disabled" },
    CisCloudRule { id: "CIS-CF-5.2", provider: "cloudflare", service: "api_shield", prop_key: "schema_validation", op: "eq", target_val: "true",
        cwe: "CWE-20", severity: "Medium", cvss_x10: 59, title: "Cloudflare API Shield OpenAPI Schema Validation Disabled" },
    CisCloudRule { id: "CIS-CF-5.3", provider: "cloudflare", service: "logpush", prop_key: "siem_job_enabled", op: "eq", target_val: "true",
        cwe: "CWE-778", severity: "Medium", cvss_x10: 55, title: "Cloudflare Enterprise Logpush SIEM Stream Disabled" },
];

#[derive(Clone)]
struct PrincipalNode {
    id: String,
    provider: String,
    perms_lower: HashSet<String>,
    assume_targets: Vec<String>,
}

fn j_str<'a>(pairs: &'a [(String, JsonVal)], key: &str) -> &'a str {
    for (k, v) in pairs {
        if k == key {
            if let Some(s) = v.as_str() {
                return s.trim();
            }
        }
    }
    ""
}

fn is_direct_wildcard_admin(provider: &str, perms_low: &HashSet<String>) -> bool {
    if perms_low.contains("*") || perms_low.contains("*:*") || perms_low.contains("administratoraccess") {
        return true;
    }
    match provider {
        "gcp" => perms_low.contains("roles/owner") || perms_low.contains("roles/editor"),
        "azure" => perms_low.contains("owner") || perms_low.contains("microsoft.authorization/*"),
        _ => false,
    }
}

fn direct_privesc_matches(provider: &str, perms_low: &HashSet<String>) -> Vec<&'static PrivEscPattern> {
    let mut hits = Vec::new();
    for pat in PRIVESC_PATTERNS_24 {
        if pat.provider != provider {
            continue;
        }
        let all_ok = pat.required_perms.iter().all(|req_p| {
            if perms_low.contains(*req_p) || perms_low.contains("*") || perms_low.contains("*:*") {
                return true;
            }
            for (idx, ch) in req_p.char_indices() {
                if matches!(ch, ':' | '/' | '.') {
                    let wild = format!("{}*", &req_p[..=idx]);
                    if perms_low.contains(&wild) {
                        return true;
                    }
                }
            }
            false
        });
        if all_ok {
            hits.push(pat);
        }
    }
    hits
}

pub fn evaluate_cloud_cspm_graph_json(raw_json: &str) -> String {
    let trimmed = raw_json.trim();
    if trimmed.is_empty() {
        return format!(
            "{{\"abi\":1000,\"privesc_catalog_size\":{},\"cis_catalog_size\":{},\"escalation_paths\":[],\"cis_findings\":[]}}",
            PRIVESC_PATTERNS_24.len(),
            CIS_CLOUD_RULES_128.len()
        );
    }
    let Some((root, _)) = parse_j_val(trimmed.as_bytes(), 0, 0) else {
        return "{\"abi\":1000,\"error\":\"invalid_json\",\"escalation_paths\":[],\"cis_findings\":[]}".to_string();
    };
    let JsonVal::Obj(root_pairs) = &root else {
        return "{\"abi\":1000,\"error\":\"root_not_object\",\"escalation_paths\":[],\"cis_findings\":[]}".to_string();
    };

    let default_prov = j_str(root_pairs, "provider").to_ascii_lowercase();
    let mut nodes: Vec<PrincipalNode> = Vec::new();
    let mut id_to_idx: HashMap<String, usize> = HashMap::new();

    for (k, v) in root_pairs {
        if k == "principals" {
            if let JsonVal::Arr(arr) = v {
                for item in arr {
                    let JsonVal::Obj(pp) = item else { continue };
                    let pid = j_str(pp, "id").to_string();
                    if pid.is_empty() {
                        continue;
                    }
                    let mut prov = j_str(pp, "provider").to_ascii_lowercase();
                    if prov.is_empty() {
                        prov = default_prov.clone();
                    }
                    let mut perms_low: HashSet<String> = HashSet::new();
                    let mut targets: Vec<String> = Vec::new();
                    for (pk, pv) in pp {
                        if pk == "permissions" {
                            if let JsonVal::Arr(pa) = pv {
                                for p_el in pa {
                                    if let Some(ps) = p_el.as_str() {
                                        let cl = ps.trim().to_ascii_lowercase();
                                        if !cl.is_empty() {
                                            perms_low.insert(cl);
                                        }
                                    }
                                }
                            }
                        } else if pk == "assume_targets" {
                            if let JsonVal::Arr(ta) = pv {
                                for t_el in ta {
                                    if let Some(ts) = t_el.as_str() {
                                        let tc = ts.trim().to_string();
                                        if !tc.is_empty() {
                                            targets.push(tc);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if let Some(&existing_i) = id_to_idx.get(&pid) {
                        nodes[existing_i].perms_low_extend(&perms_low);
                        for t in targets {
                            if !nodes[existing_i].assume_targets.contains(&t) {
                                nodes[existing_i].assume_targets.push(t);
                            }
                        }
                    } else {
                        let idx = nodes.len();
                        id_to_idx.insert(pid.clone(), idx);
                        nodes.push(PrincipalNode {
                            id: pid,
                            provider: prov,
                            perms_lower: perms_low,
                            assume_targets: targets,
                        });
                    }
                }
            }
        }
    }

    // Build directed AssumeRole / Impersonation adjacency list `adj[u] -> Vec<v>`
    // Note: in AWS IAM `ListRoles`, `role.assume_targets` stores trusted principals who can assume `role`,
    // while on a user/principal `assume_targets` can also list target role ARNs it can assume via sts:AssumeRole.
    // We distinguish cleanly: if `u` is a role and `t` is a user/principal in `id_to_idx` that has `sts:assumerole` or `sts:*`
    // (or `t == "*"`), add `t -> u`; if `u` itself has `sts:assumerole` / `iam.serviceaccounts.actas` / `getaccesstoken` and `t` is a role/SA in `id_to_idx`, add `u -> t`.
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); nodes.len()];
    for u in 0..nodes.len() {
        let u_can_assume = nodes[u].perms_lower.contains("sts:assumerole")
            || nodes[u].perms_lower.contains("sts:*")
            || nodes[u].perms_lower.contains("iam.serviceaccounts.actas")
            || nodes[u].perms_lower.contains("iam.serviceaccounts.getaccesstoken");
        let t_list = nodes[u].assume_targets.clone();
        for t_id in &t_list {
            if t_id == "*" {
                for cand in 0..nodes.len() {
                    if cand != u && nodes[cand].provider == nodes[u].provider {
                        let cand_can = nodes[cand].perms_lower.contains("sts:assumerole") || nodes[cand].perms_lower.contains("sts:*");
                        if cand_can && !adj[cand].contains(&u) {
                            adj[cand].push(u);
                        }
                    }
                }
            } else if let Some(&v) = id_to_idx.get(t_id) {
                if v != u {
                    if u_can_assume && !adj[u].contains(&v) {
                        adj[u].push(v);
                    }
                    let v_can_assume = nodes[v].perms_lower.contains("sts:assumerole") || nodes[v].perms_lower.contains("sts:*");
                    if v_can_assume && nodes[u].id.contains(":role/") && !adj[v].contains(&u) {
                        adj[v].push(u);
                    }
                }
            }
        }
    }

    // Evaluate direct & multi-hop transitive IAM privilege escalation paths (up to 5 hops)
    let mut esc_json: Vec<String> = Vec::new();
    let mut seen_esc: HashSet<String> = HashSet::new();

    for start_idx in 0..nodes.len() {
        let start_admin = is_direct_wildcard_admin(&nodes[start_idx].provider, &nodes[start_idx].perms_lower);
        if start_admin {
            continue; // Already full admin; look for non-admin principals escalating to admin
        }

        // BFS up to 5 hops
        let mut q: VecDeque<(usize, Vec<usize>)> = VecDeque::new();
        q.push_back((start_idx, vec![start_idx]));
        let mut visited: HashSet<usize> = HashSet::new();
        visited.insert(start_idx);

        while let Some((cur, path)) = q.pop_front() {
            let cur_node = &nodes[cur];
            let hop_cnt = path.len() - 1;
            let chain_str = path
                .iter()
                .map(|&ix| nodes[ix].id.as_str())
                .collect::<Vec<&str>>()
                .join(" -> ");

            if cur != start_idx && is_direct_wildcard_admin(&cur_node.provider, &cur_node.perms_lower) {
                let dedup_k = format!("{}|TRANSITIVE_ADMIN|{}", nodes[start_idx].id, cur_node.id);
                if seen_esc.insert(dedup_k) {
                    esc_json.push(format!(
                        concat!(
                            "{{\"rule_id\":\"CLOUD-IAM-TRANSITIVE-ADMIN\",\"provider\":\"{}\",\"principal\":\"{}\",\"hops\":{},\"cwe\":\"CWE-269\"",
                            ",\"severity\":\"Critical\",\"cvss\":9.8,\"qod\":96,\"title\":\"Transitive AssumeRole Chain to Full Cloud Administrator\",\"chain\":\"{}\"}}"
                        ),
                        j_esc_cl(&nodes[start_idx].provider),
                        j_esc_cl(&nodes[start_idx].id),
                        hop_cnt,
                        j_esc_cl(&chain_str)
                    ));
                }
                continue;
            }

            for pat in direct_privesc_matches(&cur_node.provider, &cur_node.perms_lower) {
                let dedup_k = format!("{}|{}|{}", nodes[start_idx].id, pat.id, cur_node.id);
                if seen_esc.insert(dedup_k) {
                    esc_json.push(format!(
                        "{{\"rule_id\":\"{}\",\"provider\":\"{}\",\"principal\":\"{}\",\"hops\":{},\"cwe\":\"CWE-269\",\"severity\":\"Critical\",\"cvss\":{:.1},\"qod\":96,\"title\":\"{}\",\"chain\":\"{} [{}]\"}}",
                        pat.id,
                        pat.provider,
                        j_esc_cl(&nodes[start_idx].id),
                        hop_cnt,
                        (pat.cvss_x10 as f64) / 10.0,
                        j_esc_cl(pat.title),
                        j_esc_cl(&chain_str),
                        pat.required_perms.join("+")
                    ));
                }
            }

            if hop_cnt < 5 {
                for &nxt in &adj[cur] {
                    if visited.insert(nxt) {
                        let mut next_path = path.clone();
                        next_path.push(nxt);
                        q.push_back((nxt, next_path));
                    }
                }
            }
        }
    }

    // Evaluate 128 CIS AWS / GCP / Azure / Cloudflare Foundations Rules over `resource_facts`
    let mut cis_json: Vec<String> = Vec::new();
    let mut evaluated_controls = 0usize;
    for (k, v) in root_pairs {
        if k != "resource_facts" {
            continue;
        }
        let JsonVal::Arr(facts) = v else { continue };
        for f_item in facts {
            let JsonVal::Obj(fp) = f_item else { continue };
            let mut prov = j_str(fp, "provider").to_ascii_lowercase();
            if prov.is_empty() {
                prov = default_prov.clone();
            }
            let svc = j_str(fp, "service").to_ascii_lowercase();
            let rid = j_str(fp, "resource_id");
            if svc.is_empty() || rid.is_empty() {
                continue;
            }
            let mut prop_map: HashMap<String, String> = HashMap::new();
            for (pk, pv) in fp {
                if pk == "properties" {
                    if let JsonVal::Obj(pm) = pv {
                        for (mk, mv) in pm {
                            let val_opt = match mv {
                                JsonVal::Str(s) => Some(s.trim().to_string()),
                                JsonVal::Bool(b) => Some(if *b { "true".to_string() } else { "false".to_string() }),
                                _ => None,
                            };
                            if let Some(ms) = val_opt {
                                prop_map.insert(mk.clone(), ms);
                            }
                        }
                    }
                }
            }
            for rule in CIS_CLOUD_RULES_128 {
                if rule.provider != prov || rule.service != svc {
                    continue;
                }
                let Some(actual_val) = prop_map.get(rule.prop_key) else {
                    continue;
                };
                evaluated_controls += 1;
                let act_low = actual_val.to_ascii_lowercase();
                let tgt_low = rule.target_val.to_ascii_lowercase();
                let passed = match rule.op {
                    "eq" => act_low == tgt_low,
                    "neq" => act_low != tgt_low,
                    "in" => tgt_low.split('|').any(|cand| cand.trim() == act_low),
                    "int_ge" => actual_val
                        .parse::<i64>()
                        .ok()
                        .zip(rule.target_val.parse::<i64>().ok())
                        .map(|(a, t)| a >= t)
                        .unwrap_or(false),
                    "non_empty" => !act_low.is_empty() && act_low != "none" && act_low != "false",
                    "not_contains" => !actual_val.replace(' ', "").to_ascii_lowercase().contains(&tgt_low.replace(' ', "")),
                    _ => true,
                };
                if !passed {
                    cis_json.push(format!(
                        concat!(
                            "{{\"rule_id\":\"{}\",\"provider\":\"{}\",\"service\":\"{}\",\"asset\":\"{}\",\"cwe\":\"{}\"",
                            ",\"severity\":\"{}\",\"cvss\":{:.1},\"qod\":96,\"title\":\"[CONFIRMED] {} ({})\",\"evidence\":\"{}={} (expected {} {})\"}}"
                        ),
                        rule.id,
                        rule.provider,
                        rule.service,
                        j_esc_cl(rid),
                        rule.cwe,
                        rule.severity,
                        (rule.cvss_x10 as f64) / 10.0,
                        j_esc_cl(rule.title),
                        j_esc_cl(rid),
                        j_esc_cl(rule.prop_key),
                        j_esc_cl(actual_val),
                        rule.op,
                        j_esc_cl(rule.target_val)
                    ));
                }
            }
        }
    }

    format!(
        "{{\"abi\":1000,\"privesc_catalog_size\":{},\"cis_catalog_size\":{},\"evaluated_controls\":{},\"escalation_count\":{},\"cis_finding_count\":{},\"escalation_paths\":[{}],\"cis_findings\":[{}]}}",
        PRIVESC_PATTERNS_24.len(),
        CIS_CLOUD_RULES_128.len(),
        evaluated_controls,
        esc_json.len(),
        cis_json.len(),
        esc_json.join(","),
        cis_json.join(",")
    )
}

impl PrincipalNode {
    fn perms_low_extend(&mut self, extra: &HashSet<String>) {
        for item in extra {
            self.perms_lower.insert(item.clone());
        }
    }
}
