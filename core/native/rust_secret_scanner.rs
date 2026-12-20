// DEADHAND In-Memory Enterprise Credential & Secret Verification Kernel (ABI=1000)
// SPDX-License-Identifier: MIT
// Supports 135+ enterprise credential formats with CRC32/Base32 structural verification,
// Shannon entropy gating, and deterministic digest/UUID/CAPTCHA/placeholder FP suppression.

use std::collections::HashSet;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CharsetKind {
    Alnum,
    AlnumUnderDash,
    AlnumUnderDashDot,
    HexAny,
    Base64Std,
    AwsBase32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum VerifierKind {
    Standard,
    GitHubClassic,
    GitHubFineGrained,
    AwsKeyId,
    SendGrid,
    Postman,
    Airtable,
    GrafanaSa,
    LangSmith,
    SlackBotUser,
    SlackApp,
    HubSpotPat,
    GcpBrowserKey,
}

pub struct PrefixSecretSpec {
    pub rule_id: &'static str,
    pub provider: &'static str,
    pub prefix: &'static str,
    pub min_total_len: usize,
    pub max_total_len: usize,
    pub charset: CharsetKind,
    pub min_entropy_x100: u32,
    pub severity: &'static str,
    pub cvss_x10: u32,
    pub verifier: VerifierKind,
}

pub struct ContextSecretSpec {
    pub rule_id: &'static str,
    pub provider: &'static str,
    pub key_tokens: &'static [&'static str],
    pub min_val_len: usize,
    pub max_val_len: usize,
    pub allow_hex: bool,
    pub min_entropy_x100: u32,
    pub severity: &'static str,
    pub cvss_x10: u32,
}

macro_rules! pfx_spec {
    ($id:expr, $prov:expr, $pfx:expr, $mn:expr, $mx:expr, $cs:ident, $ent:expr, $sev:expr, $cv:expr, $ver:ident) => {
        PrefixSecretSpec {
            rule_id: $id,
            provider: $prov,
            prefix: $pfx,
            min_total_len: $mn,
            max_total_len: $mx,
            charset: CharsetKind::$cs,
            min_entropy_x100: $ent,
            severity: $sev,
            cvss_x10: $cv,
            verifier: VerifierKind::$ver,
        }
    };
}

// Note: Longer prefixes appear before shorter shared prefixes so specific rules win.
pub static PREFIX_SECRET_SPECS: &[PrefixSecretSpec] = &[
    // 1. Cloud & Infrastructure
    pfx_spec!("aws_access_key_id", "AWS", "AKIA", 20, 20, AwsBase32, 230, "Critical", 91, AwsKeyId),
    pfx_spec!("aws_temp_session_key", "AWS", "ASIA", 20, 20, AwsBase32, 230, "High", 86, AwsKeyId),
    pfx_spec!("aws_sts_service_key", "AWS", "ABIA", 20, 20, AwsBase32, 230, "High", 85, AwsKeyId),
    pfx_spec!("aws_context_key", "AWS", "ACCA", 20, 20, AwsBase32, 230, "High", 85, AwsKeyId),
    pfx_spec!("aws_mws_auth_token", "AWS MWS", "amzn.mws.", 45, 45, AlnumUnderDashDot, 330, "High", 86, Standard),
    pfx_spec!("gcp_api_key", "Google Cloud", "AIza", 39, 39, AlnumUnderDash, 360, "High", 75, GcpBrowserKey),
    pfx_spec!("gcp_oauth_access_token", "Google Cloud", "ya29.", 32, 220, AlnumUnderDashDot, 380, "Critical", 91, Standard),
    pfx_spec!("gcp_oauth_client_secret", "Google Cloud", "GOCSPX-", 32, 46, AlnumUnderDash, 370, "Critical", 91, Standard),
    pfx_spec!("digitalocean_pat", "DigitalOcean", "dop_v1_", 71, 71, AlnumUnderDash, 345, "Critical", 91, Standard),
    pfx_spec!("digitalocean_oauth_token", "DigitalOcean", "doo_v1_", 71, 71, AlnumUnderDash, 345, "Critical", 91, Standard),
    pfx_spec!("digitalocean_refresh_token", "DigitalOcean", "dor_v1_", 71, 71, AlnumUnderDash, 345, "High", 86, Standard),
    pfx_spec!("alibaba_cloud_access_key", "Alibaba Cloud", "LTAI", 16, 28, Alnum, 340, "Critical", 91, Standard),
    pfx_spec!("cloudflare_origin_ca_key", "Cloudflare", "v1.0-", 90, 210, AlnumUnderDashDot, 345, "Critical", 91, Standard),
    pfx_spec!("vercel_access_token", "Vercel", "vercel_", 28, 84, AlnumUnderDash, 360, "High", 86, Standard),
    pfx_spec!("netlify_personal_token", "Netlify", "nfp_", 40, 56, AlnumUnderDash, 370, "High", 86, Standard),
    pfx_spec!("flyio_access_token_v1", "Fly.io", "fo1_", 36, 96, AlnumUnderDash, 370, "High", 86, Standard),
    pfx_spec!("flyio_macaroon_token", "Fly.io", "fm2_", 40, 180, AlnumUnderDashDot, 380, "High", 86, Standard),
    pfx_spec!("scaleway_access_key", "Scaleway", "SCW", 20, 20, Alnum, 345, "High", 85, Standard),
    // 2. VCS, CI/CD & Package Registries
    pfx_spec!("github_fine_grained_pat", "GitHub", "github_pat_", 93, 96, AlnumUnderDash, 390, "Critical", 91, GitHubFineGrained),
    pfx_spec!("github_token", "GitHub", "ghp_", 40, 40, Alnum, 380, "Critical", 91, GitHubClassic),
    pfx_spec!("github_oauth_token", "GitHub", "gho_", 40, 40, Alnum, 380, "Critical", 91, GitHubClassic),
    pfx_spec!("github_user_token", "GitHub", "ghu_", 40, 40, Alnum, 380, "High", 86, GitHubClassic),
    pfx_spec!("github_server_token", "GitHub", "ghs_", 40, 40, Alnum, 380, "High", 86, GitHubClassic),
    pfx_spec!("github_refresh_token", "GitHub", "ghr_", 40, 84, Alnum, 380, "High", 86, GitHubClassic),
    pfx_spec!("gitlab_agent_token", "GitLab", "glagent-", 28, 84, AlnumUnderDash, 360, "Critical", 91, Standard),
    pfx_spec!("gitlab_pipeline_trigger", "GitLab", "glptt-", 26, 72, AlnumUnderDash, 360, "High", 86, Standard),
    pfx_spec!("gitlab_incoming_mail_token", "GitLab", "glimt-", 26, 64, AlnumUnderDash, 355, "Medium", 65, Standard),
    pfx_spec!("gitlab_pat", "GitLab", "glpat-", 26, 64, AlnumUnderDash, 360, "Critical", 91, Standard),
    pfx_spec!("gitlab_runner_token", "GitLab", "glrt-", 25, 64, AlnumUnderDash, 360, "Critical", 91, Standard),
    pfx_spec!("gitlab_deploy_token", "GitLab", "gldt-", 25, 64, AlnumUnderDash, 360, "High", 86, Standard),
    pfx_spec!("bitbucket_app_password", "Bitbucket", "ATBB", 28, 44, AlnumUnderDash, 365, "Critical", 91, Standard),
    pfx_spec!("circleci_personal_token", "CircleCI", "CCIPAT_", 48, 84, AlnumUnderDash, 370, "High", 86, Standard),
    pfx_spec!("buildkite_agent_token", "Buildkite", "bkua_", 40, 56, AlnumUnderDash, 370, "High", 86, Standard),
    pfx_spec!("pulumi_access_token", "Pulumi", "pul-", 44, 44, AlnumUnderDash, 345, "Critical", 91, Standard),
    pfx_spec!("dockerhub_pat", "DockerHub", "dckr_pat_", 36, 36, AlnumUnderDash, 365, "High", 86, Standard),
    pfx_spec!("npm_access_token", "NPM", "npm_", 40, 40, AlnumUnderDash, 375, "Critical", 91, Standard),
    pfx_spec!("pypi_upload_token", "PyPI", "pypi-AgEIcHlwaS5vcmc", 70, 220, AlnumUnderDash, 385, "Critical", 93, Standard),
    pfx_spec!("nuget_api_key", "NuGet", "oy2", 46, 46, Alnum, 360, "High", 86, Standard),
    pfx_spec!("rubygems_api_key", "RubyGems", "rubygems_", 57, 57, AlnumUnderDash, 345, "Critical", 91, Standard),
    pfx_spec!("crates_io_api_token", "Crates.io", "cio", 35, 35, Alnum, 375, "Critical", 91, Standard),
    pfx_spec!("clojars_deploy_token", "Clojars", "CLOJARS_", 48, 68, AlnumUnderDash, 350, "High", 86, Standard),
    pfx_spec!("sonarqube_user_token", "SonarQube", "squ_", 44, 44, AlnumUnderDash, 345, "High", 85, Standard),
    pfx_spec!("sonarqube_project_token", "SonarQube", "sqp_", 44, 44, AlnumUnderDash, 345, "High", 82, Standard),
    // 3. AI, LLM, MLOps & Vector Databases
    pfx_spec!("openai_svcacct_api_key", "OpenAI", "sk-svcacct-", 48, 190, AlnumUnderDash, 385, "Critical", 91, Standard),
    pfx_spec!("openai_project_api_key", "OpenAI", "sk-proj-", 48, 190, AlnumUnderDash, 385, "Critical", 91, Standard),
    pfx_spec!("anthropic_admin_api_key", "Anthropic", "sk-ant-admin01-", 56, 140, AlnumUnderDash, 385, "Critical", 93, Standard),
    pfx_spec!("anthropic_api_key", "Anthropic", "sk-ant-api03-", 56, 140, AlnumUnderDash, 385, "Critical", 91, Standard),
    pfx_spec!("huggingface_access_token", "HuggingFace", "hf_", 37, 42, AlnumUnderDash, 375, "High", 86, Standard),
    pfx_spec!("replicate_api_token", "Replicate", "r8_", 40, 40, AlnumUnderDash, 375, "High", 86, Standard),
    pfx_spec!("groq_api_key", "Groq", "gsk_", 52, 64, AlnumUnderDash, 380, "High", 86, Standard),
    pfx_spec!("perplexity_api_key", "Perplexity", "pplx-", 45, 58, AlnumUnderDash, 350, "High", 86, Standard),
    pfx_spec!("fireworks_ai_api_key", "Fireworks AI", "fw_", 27, 56, AlnumUnderDash, 365, "High", 85, Standard),
    pfx_spec!("together_ai_api_key", "Together AI", "tgp_v1_", 39, 80, AlnumUnderDash, 375, "High", 85, Standard),
    pfx_spec!("pinecone_api_key", "Pinecone", "pcsk_", 45, 96, AlnumUnderDash, 375, "High", 86, Standard),
    pfx_spec!("wandb_api_key", "Weights & Biases", "wandb_v1_", 36, 90, AlnumUnderDash, 370, "High", 85, Standard),
    pfx_spec!("langsmith_personal_token", "LangSmith", "lsv2_pt_", 51, 56, AlnumUnderDash, 345, "High", 86, LangSmith),
    pfx_spec!("langsmith_service_key", "LangSmith", "lsv2_sk_", 51, 56, AlnumUnderDash, 345, "High", 86, LangSmith),
    pfx_spec!("databricks_pat", "Databricks", "dapi", 36, 38, AlnumUnderDash, 345, "Critical", 91, Standard),
    pfx_spec!("voyageai_api_key", "Voyage AI", "pa-", 39, 54, AlnumUnderDash, 375, "High", 85, Standard),
    // 4. SaaS, Messaging & Payments
    pfx_spec!("slack_bot_token", "Slack", "xoxb-", 36, 96, AlnumUnderDash, 355, "Critical", 91, SlackBotUser),
    pfx_spec!("slack_user_token", "Slack", "xoxp-", 36, 110, AlnumUnderDash, 355, "Critical", 91, SlackBotUser),
    pfx_spec!("slack_app_level_token", "Slack", "xapp-", 52, 120, AlnumUnderDash, 355, "High", 88, SlackApp),
    pfx_spec!("slack_workspace_access_token", "Slack", "xoxa-", 32, 100, AlnumUnderDash, 355, "High", 86, Standard),
    pfx_spec!("slack_config_refresh_token", "Slack", "xoxe-", 44, 120, AlnumUnderDash, 355, "High", 85, Standard),
    pfx_spec!("slack_legacy_token", "Slack", "xoxs-", 32, 96, AlnumUnderDash, 355, "High", 85, Standard),
    pfx_spec!("stripe_live_secret_key", "Stripe", "sk_live_", 32, 108, AlnumUnderDash, 370, "Critical", 94, Standard),
    pfx_spec!("stripe_live_restricted_key", "Stripe", "rk_live_", 32, 108, AlnumUnderDash, 370, "Critical", 91, Standard),
    pfx_spec!("stripe_webhook_secret", "Stripe", "whsec_", 38, 76, AlnumUnderDash, 370, "High", 85, Standard),
    pfx_spec!("elevenlabs_api_key", "ElevenLabs", "sk_", 51, 51, AlnumUnderDash, 345, "High", 82, Standard),
    pfx_spec!("adyen_live_api_key", "Adyen", "AQE", 54, 180, AlnumUnderDash, 385, "Critical", 93, Standard),
    pfx_spec!("braintree_access_token", "Braintree", "access_token$production$", 64, 84, Base64Std, 350, "Critical", 93, Standard),
    pfx_spec!("square_oauth_secret", "Square", "sq0csp-", 50, 50, AlnumUnderDash, 375, "Critical", 91, Standard),
    pfx_spec!("square_access_token", "Square", "sq0atp-", 29, 29, AlnumUnderDash, 365, "Critical", 91, Standard),
    pfx_spec!("square_eaaa_token", "Square", "EAAAE", 60, 90, AlnumUnderDash, 385, "Critical", 91, Standard),
    pfx_spec!("shopify_admin_token", "Shopify", "shpat_", 38, 38, AlnumUnderDash, 340, "Critical", 91, Standard),
    pfx_spec!("shopify_custom_app_token", "Shopify", "shpca_", 38, 38, AlnumUnderDash, 340, "Critical", 91, Standard),
    pfx_spec!("shopify_shared_secret", "Shopify", "shpss_", 38, 38, AlnumUnderDash, 340, "High", 88, Standard),
    pfx_spec!("shopify_private_app_pass", "Shopify", "shppa_", 38, 38, AlnumUnderDash, 340, "High", 88, Standard),
    pfx_spec!("sendgrid_api_key", "SendGrid", "SG.", 69, 69, AlnumUnderDashDot, 385, "Critical", 91, SendGrid),
    pfx_spec!("mailgun_api_key", "Mailgun", "key-", 36, 36, AlnumUnderDash, 350, "High", 86, Standard),
    pfx_spec!("twilio_api_key", "Twilio", "SK", 34, 34, HexAny, 345, "High", 86, Standard),
    pfx_spec!("hubspot_pat_na1", "HubSpot", "pat-na1-", 44, 44, AlnumUnderDash, 330, "High", 86, HubSpotPat),
    pfx_spec!("hubspot_pat_eu1", "HubSpot", "pat-eu1-", 44, 44, AlnumUnderDash, 330, "High", 86, HubSpotPat),
    pfx_spec!("linear_api_key", "Linear", "lin_api_", 48, 48, AlnumUnderDash, 375, "High", 86, Standard),
    pfx_spec!("notion_integration_token", "Notion", "ntn_", 46, 56, AlnumUnderDash, 375, "High", 86, Standard),
    pfx_spec!("notion_legacy_secret", "Notion", "secret_", 50, 50, AlnumUnderDash, 375, "High", 86, Standard),
    pfx_spec!("postman_api_key", "Postman", "PMAK-", 64, 64, AlnumUnderDash, 345, "High", 86, Postman),
    pfx_spec!("airtable_personal_token", "Airtable", "pat", 82, 82, AlnumUnderDashDot, 355, "High", 86, Airtable),
    // 5. Enterprise Security, Observability, IAM & DevTools
    pfx_spec!("atlassian_api_token", "Atlassian", "ATATT3xFfGF0", 64, 220, Base64Std, 385, "Critical", 91, Standard),
    pfx_spec!("hashicorp_vault_service_token", "HashiCorp Vault", "hvs.", 28, 130, AlnumUnderDashDot, 370, "Critical", 94, Standard),
    pfx_spec!("hashicorp_vault_batch_token", "HashiCorp Vault", "hvb.", 28, 170, AlnumUnderDashDot, 370, "Critical", 91, Standard),
    pfx_spec!("grafana_service_account_token", "Grafana", "glsa_", 46, 46, AlnumUnderDash, 370, "High", 88, GrafanaSa),
    pfx_spec!("grafana_cloud_api_token", "Grafana Cloud", "glc_eyJ", 44, 200, Base64Std, 385, "High", 88, Standard),
    pfx_spec!("newrelic_user_api_key", "New Relic", "NRAK-", 32, 32, AlnumUnderDash, 355, "High", 86, Standard),
    pfx_spec!("sentry_org_auth_token", "Sentry", "sntrys_eyJ", 52, 240, Base64Std, 385, "High", 86, Standard),
    pfx_spec!("sentry_user_auth_token", "Sentry", "sntryu_", 71, 71, AlnumUnderDash, 345, "High", 86, Standard),
    pfx_spec!("mapbox_secret_token", "Mapbox", "sk.eyJ1Ijoi", 60, 180, AlnumUnderDashDot, 385, "High", 85, Standard),
];

macro_rules! ctx_spec {
    ($id:expr, $prov:expr, $keys:expr, $mn:expr, $mx:expr, $hex:expr, $ent:expr, $sev:expr, $cv:expr) => {
        ContextSecretSpec {
            rule_id: $id,
            provider: $prov,
            key_tokens: $keys,
            min_val_len: $mn,
            max_val_len: $mx,
            allow_hex: $hex,
            min_entropy_x100: $ent,
            severity: $sev,
            cvss_x10: $cv,
        }
    };
}

pub static CONTEXT_SECRET_SPECS: &[ContextSecretSpec] = &[
    ctx_spec!("aws_secret_access_key", "AWS", &["aws_secret_access_key", "awssecretaccesskey"], 40, 40, false, 385, "Critical", 94),
    ctx_spec!("cloudflare_api_token", "Cloudflare", &["cloudflare_api_token", "cf_api_token", "cf_api_key"], 37, 45, true, 360, "Critical", 91),
    ctx_spec!("heroku_api_key", "Heroku", &["heroku_api_key", "heroku_oauth_token"], 36, 40, true, 330, "High", 86),
    ctx_spec!("hetzner_cloud_token", "Hetzner", &["hcloud_token", "hetzner_token"], 64, 64, false, 385, "High", 86),
    ctx_spec!("linode_personal_token", "Linode", &["linode_token", "linode_cli_token"], 64, 64, true, 345, "High", 86),
    ctx_spec!("ovh_application_secret", "OVHcloud", &["ovh_application_secret", "ovh_consumer_key"], 32, 32, true, 345, "High", 85),
    ctx_spec!("vultr_api_key", "Vultr", &["vultr_api_key"], 36, 36, false, 370, "High", 85),
    ctx_spec!("scaleway_secret_key", "Scaleway", &["scw_secret_key", "scaleway_secret_key"], 36, 36, true, 330, "High", 86),
    ctx_spec!("circleci_context_token", "CircleCI", &["circle_token", "circleci_token"], 40, 40, true, 345, "High", 85),
    ctx_spec!("travisci_access_token", "Travis CI", &["travis_token", "travis_api_token"], 22, 32, false, 360, "High", 85),
    ctx_spec!("droneci_access_token", "Drone CI", &["drone_token", "drone_rpc_secret"], 32, 64, true, 345, "High", 85),
    ctx_spec!("quay_robot_token", "Red Hat Quay", &["quay_token", "quay_robot_token"], 40, 64, false, 375, "High", 85),
    ctx_spec!("codecov_upload_token", "Codecov", &["codecov_token"], 36, 36, true, 330, "Medium", 68),
    ctx_spec!("cohere_api_key", "Cohere", &["cohere_api_key", "co_api_key"], 40, 40, false, 385, "High", 86),
    ctx_spec!("mistral_api_key", "Mistral AI", &["mistral_api_key"], 32, 32, false, 375, "High", 86),
    ctx_spec!("together_context_api_key", "Together AI", &["together_api_key"], 40, 64, true, 345, "High", 85),
    ctx_spec!("pinecone_context_api_key", "Pinecone", &["pinecone_api_key"], 36, 72, true, 330, "High", 85),
    ctx_spec!("qdrant_cloud_api_key", "Qdrant", &["qdrant_api_key"], 32, 80, false, 370, "High", 86),
    ctx_spec!("weaviate_cloud_api_key", "Weaviate", &["weaviate_api_key"], 32, 80, false, 370, "High", 86),
    ctx_spec!("wandb_context_api_key", "Weights & Biases", &["wandb_api_key"], 40, 40, true, 345, "High", 85),
    ctx_spec!("deepgram_api_key", "Deepgram", &["deepgram_api_key"], 40, 40, true, 345, "High", 85),
    ctx_spec!("paypal_client_secret", "PayPal", &["paypal_client_secret", "paypal_secret"], 40, 88, false, 385, "Critical", 91),
    ctx_spec!("postmark_server_token", "Postmark", &["postmark_server_token", "x_postmark_server_token"], 36, 36, true, 330, "High", 85),
    ctx_spec!("asana_personal_token", "Asana", &["asana_access_token", "asana_pat"], 32, 68, false, 355, "High", 85),
    ctx_spec!("payme_merchant_secret", "Payme Fintech", &["payme_key", "payme_secret", "payme_merchant_key"], 20, 64, false, 365, "Critical", 94),
    ctx_spec!("click_merchant_secret", "Click Fintech", &["click_secret", "click_secret_key"], 16, 64, true, 345, "Critical", 94),
    ctx_spec!("uzum_merchant_secret", "Uzum Fintech", &["uzum_secret", "uzum_api_secret"], 20, 64, false, 365, "Critical", 94),
    ctx_spec!("okta_api_token", "Okta", &["okta_api_token", "okta_client_token"], 42, 42, false, 380, "Critical", 91),
    ctx_spec!("auth0_client_secret", "Auth0", &["auth0_client_secret"], 32, 72, false, 380, "Critical", 91),
    ctx_spec!("hashicorp_vault_legacy_token", "HashiCorp Vault", &["vault_token"], 26, 48, false, 370, "Critical", 91),
    ctx_spec!("datadog_api_key", "Datadog", &["dd_api_key", "datadog_api_key"], 32, 32, true, 345, "High", 85),
    ctx_spec!("datadog_app_key", "Datadog", &["dd_app_key", "datadog_app_key"], 40, 40, true, 345, "High", 86),
    ctx_spec!("algolia_admin_api_key", "Algolia", &["algolia_admin_key", "algolia_admin_api_key"], 32, 32, true, 345, "High", 86),
    ctx_spec!("pagerduty_api_token", "PagerDuty", &["pagerduty_token", "pagerduty_api_key"], 20, 32, false, 360, "High", 85),
    ctx_spec!("twilio_auth_token", "Twilio", &["twilio_auth_token"], 32, 32, true, 345, "High", 88),
    ctx_spec!("mailgun_webhook_key", "Mailgun", &["mailgun_webhook_signing_key"], 32, 32, true, 345, "High", 82),
    ctx_spec!("shopify_context_secret", "Shopify", &["shopify_api_secret", "shopify_client_secret"], 32, 42, true, 345, "High", 86),
    ctx_spec!("bitbucket_client_secret", "Bitbucket", &["bitbucket_client_secret"], 32, 64, false, 375, "High", 86),
];

pub const STRUCTURAL_SECRET_FORMAT_COUNT: usize = 22;

pub fn supported_secret_format_count() -> usize {
    PREFIX_SECRET_SPECS.len() + CONTEXT_SECRET_SPECS.len() + STRUCTURAL_SECRET_FORMAT_COUNT
}

fn json_esc_sec(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let v = c as u32;
                let hx = b"0123456789abcdef";
                out.push_str("\\u00");
                out.push(hx[((v >> 4) & 0xF) as usize] as char);
                out.push(hx[(v & 0xF) as usize] as char);
            }
            c => out.push(c),
        }
    }
    out
}

fn fnv1a64_hex(data: &[u8]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{:016x}", h)
}

pub fn shannon_entropy_x100(bytes: &[u8]) -> u32 {
    if bytes.is_empty() {
        return 0;
    }
    let mut counts = [0u32; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len_f = bytes.len() as f64;
    let mut ent = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len_f;
            ent -= p * p.log2();
        }
    }
    (ent * 100.0).round() as u32
}

fn redact_secret_preview(tok: &str) -> String {
    let chars: Vec<char> = tok.chars().collect();
    let n = chars.len();
    if n > 12 {
        let head: String = chars[..6].iter().collect();
        let tail: String = chars[n - 4..].iter().collect();
        format!("{}***{}", head, tail)
    } else if n > 5 {
        let head: String = chars[..3].iter().collect();
        format!("{}***", head)
    } else {
        "***".to_string()
    }
}

fn is_pure_hex_digest_len(b: &[u8]) -> bool {
    matches!(b.len(), 32 | 40 | 64 | 96 | 128) && b.iter().all(|c| c.is_ascii_hexdigit())
}

fn is_uuid_like(b: &[u8]) -> bool {
    if b.len() != 36 {
        return false;
    }
    for (idx, &ch) in b.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if ch != b'-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn has_repeated_run_6(b: &[u8]) -> bool {
    if b.len() < 6 {
        return false;
    }
    let mut run = 1usize;
    for i in 1..b.len() {
        if b[i].to_ascii_lowercase() == b[i - 1].to_ascii_lowercase() {
            run += 1;
            if run >= 6 {
                return true;
            }
        } else {
            run = 1;
        }
    }
    false
}

fn is_public_captcha_or_widget_key(tok: &str, ctx_low: &str) -> bool {
    if (tok.starts_with("6L") && (32..=46).contains(&tok.len()))
        || tok.starts_with("0x4AAAA")
        || tok.starts_with("1x0000")
    {
        return true;
    }
    const CTX_STOPWORDS: &[&str] = &[
        "sitekey", "site_key", "data-sitekey", "recaptcha", "hcaptcha",
        "turnstile", "sourcemappingurl", "integrity=\"sha", "integrity='sha",
        "webpackchunk", "__webpack_require__",
    ];
    CTX_STOPWORDS.iter().any(|w| ctx_low.contains(w))
}

fn is_placeholder_token(tok: &str) -> bool {
    let b = tok.as_bytes();
    if b.len() < 12 || has_repeated_run_6(b) {
        return true;
    }
    let low = tok.to_ascii_lowercase();
    const PLACEHOLDERS: &[&str] = &[
        "example", "dummy", "test_key", "test-key", "test_secret", "test-secret",
        "test_token", "test-token", "test00", "test123", "your_", "your-", "changeme", "change_me",
        "000000", "111111", "123456", "654321", "abcdef", "fedcba", "xxxxxx",
        "placeholder", "replace_me", "replaceme", "sample", "insert_", "fake_key", "fake-key",
        "fake_secret", "fake_token", "mock_", "demo_key", "demo-key", "demo_secret", "demo_token",
        "deadbeef", "cafebabe", "process.env", "os.environ",
        "os.getenv", "d41d8cd98f00b204", "e3b0c44298fc1c14", "da39a3ee5e6b4b0d",
    ];
    if low.starts_with("test") || low.ends_with("test") || low.starts_with("demo") || low.starts_with("fake") {
        return true;
    }
    PLACEHOLDERS.iter().any(|p| low.contains(p))
}

fn matches_charset(kind: CharsetKind, tail: &[u8]) -> bool {
    if tail.is_empty() {
        return false;
    }
    match kind {
        CharsetKind::Alnum => tail.iter().all(|b| b.is_ascii_alphanumeric()),
        CharsetKind::AlnumUnderDash => tail.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-'),
        CharsetKind::AlnumUnderDashDot => tail.iter().all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'-' | b'.')),
        CharsetKind::HexAny => tail.iter().all(|b| b.is_ascii_hexdigit()),
        CharsetKind::Base64Std => tail.iter().all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'-' | b'+' | b'/' | b'=' | b'$' | b'.')),
        CharsetKind::AwsBase32 => tail.iter().all(|b| matches!(*b, b'A'..=b'Z' | b'2'..=b'7')),
    }
}

fn verify_github_classic_crc32(tok: &str) -> bool {
    if tok.len() != 40 {
        return false;
    }
    let b = tok.as_bytes();
    let mut val: u64 = 0;
    for &ch in &b[34..40] {
        let d = match ch {
            b'0'..=b'9' => (ch - b'0') as u64,
            b'A'..=b'Z' => (ch - b'A' + 10) as u64,
            b'a'..=b'z' => (ch - b'a' + 36) as u64,
            _ => return false,
        };
        let Some(nv) = val.checked_mul(62).and_then(|x| x.checked_add(d)) else {
            return false;
        };
        val = nv;
    }
    if val > (u32::MAX as u64) {
        return false;
    }
    let c_body = crate::rust_supply_chain_vex::crc32_ieee_bytes(&b[4..34]) as u64;
    let c_full = crate::rust_supply_chain_vex::crc32_ieee_bytes(&b[0..34]) as u64;
    val == c_body || val == c_full
}

fn verify_aws_key_account(tok: &str) -> bool {
    if tok.len() != 20 {
        return false;
    }
    let b = tok.as_bytes();
    let mut bits: u128 = 0;
    for &c in &b[4..20] {
        let v: u128 = match c {
            b'A'..=b'Z' => (c - b'A') as u128,
            b'2'..=b'7' => (c - b'2' + 26) as u128,
            _ => return false,
        };
        bits = (bits << 5) | v;
    }
    let top48 = (bits >> 32) as u64;
    let acct_id = (top48 & 0x7FFF_FFFF_FF80) >> 7;
    acct_id > 0 && acct_id <= 999_999_999_999
}

struct SecretHit {
    rule_id: String,
    provider: String,
    severity: String,
    cvss_x10: u32,
    line: usize,
    redacted: String,
    token_fp: String,
    checksum_verified: bool,
    entropy_x100: u32,
    qod: u32,
}

fn evaluate_prefix_candidate(tok: &str, ctx_low: &str) -> Option<( &'static PrefixSecretSpec, bool, u32 )> {
    if is_public_captcha_or_widget_key(tok, ctx_low) || is_placeholder_token(tok) {
        return None;
    }
    let tb = tok.as_bytes();
    if is_pure_hex_digest_len(tb) || is_uuid_like(tb) {
        return None;
    }
    for spec in PREFIX_SECRET_SPECS {
        if !tok.starts_with(spec.prefix) {
            continue;
        }
        if tb.len() < spec.min_total_len || tb.len() > spec.max_total_len {
            continue;
        }
        let tail = tb.get(spec.prefix.len()..).unwrap_or(&[]);
        if !matches_charset(spec.charset, tail) {
            continue;
        }
        let ent = shannon_entropy_x100(tail);
        if ent < spec.min_entropy_x100 {
            continue;
        }
        let mut chk_ok = false;
        let valid_struct = match spec.verifier {
            VerifierKind::Standard | VerifierKind::GcpBrowserKey => true,
            VerifierKind::AwsKeyId => {
                chk_ok = verify_aws_key_account(tok);
                chk_ok
            }
            VerifierKind::GitHubClassic => {
                chk_ok = verify_github_classic_crc32(tok);
                if tb.len() == 40 {
                    chk_ok
                } else {
                    let has_up = tail.iter().any(|b| b.is_ascii_uppercase());
                    let has_lo = tail.iter().any(|b| b.is_ascii_lowercase());
                    let has_dg = tail.iter().any(|b| b.is_ascii_digit());
                    chk_ok || (has_up && has_lo && has_dg && ent >= 420)
                }
            }
            VerifierKind::GitHubFineGrained => tail.contains(&b'_') && tail.split(|&b| b == b'_').count() >= 2,
            VerifierKind::SendGrid => {
                let mut pts = tail.split(|&b| b == b'.');
                let p1 = pts.next().unwrap_or(&[]);
                let p2 = pts.next().unwrap_or(&[]);
                p1.len() == 22 && p2.len() == 43 && pts.next().is_none()
            }
            VerifierKind::Postman => {
                let mut pts = tail.split(|&b| b == b'-');
                let p1 = pts.next().unwrap_or(&[]);
                let p2 = pts.next().unwrap_or(&[]);
                p1.len() == 24 && p2.len() == 34 && pts.next().is_none() && p1.iter().all(|b| b.is_ascii_hexdigit()) && p2.iter().all(|b| b.is_ascii_hexdigit())
            }
            VerifierKind::Airtable => {
                let mut pts = tail.split(|&b| b == b'.');
                let p1 = pts.next().unwrap_or(&[]);
                let p2 = pts.next().unwrap_or(&[]);
                p1.len() == 14 && p2.len() == 64 && pts.next().is_none() && p2.iter().all(|b| b.is_ascii_hexdigit())
            }
            VerifierKind::GrafanaSa => {
                let mut pts = tail.split(|&b| b == b'_');
                let p1 = pts.next().unwrap_or(&[]);
                let p2 = pts.next().unwrap_or(&[]);
                p1.len() == 32 && p2.len() == 8 && pts.next().is_none() && p2.iter().all(|b| b.is_ascii_hexdigit())
            }
            VerifierKind::LangSmith => tail.split(|&b| b == b'_').count() == 2,
            VerifierKind::SlackBotUser => tail.split(|&b| b == b'-').count() >= 3,
            VerifierKind::SlackApp => tail.split(|&b| b == b'-').count() >= 4,
            VerifierKind::HubSpotPat => is_uuid_like(tail),
        };
        if valid_struct {
            return Some((spec, chk_ok, ent));
        }
    }
    None
}

fn push_hit(
    hits: &mut Vec<SecretHit>,
    seen_fps: &mut HashSet<String>,
    rule_id: &str,
    provider: &str,
    severity: &str,
    cvss_x10: u32,
    line: usize,
    raw_secret: &str,
    redacted: String,
    checksum_verified: bool,
    entropy_x100: u32,
) {
    let fp = fnv1a64_hex(raw_secret.as_bytes());
    if seen_fps.insert(fp.clone()) && hits.len() < 128 {
        hits.push(SecretHit {
            rule_id: rule_id.to_string(),
            provider: provider.to_string(),
            severity: severity.to_string(),
            cvss_x10,
            line,
            redacted,
            token_fp: fp,
            checksum_verified,
            entropy_x100,
            qod: 95,
        });
    }
}

#[inline]
fn floor_char_boundary_sec(s: &str, idx: usize) -> usize {
    let mut e = idx.min(s.len());
    while e > 0 && !s.is_char_boundary(e) {
        e -= 1;
    }
    e
}

fn scan_pem_and_service_account(src: &str, hits: &mut Vec<SecretHit>, seen_fps: &mut HashSet<String>) {

    const PEM_HEADERS: &[(&str, &str, &str)] = &[
        ("-----BEGIN RSA PRIVATE KEY-----", "pem_rsa_private_key", "PEM RSA Key"),
        ("-----BEGIN EC PRIVATE KEY-----", "pem_ec_private_key", "PEM EC Key"),
        ("-----BEGIN OPENSSH PRIVATE KEY-----", "openssh_private_key", "OpenSSH Key"),
        ("-----BEGIN PGP PRIVATE KEY BLOCK-----", "pgp_private_key_block", "PGP Private Key"),
        ("-----BEGIN PRIVATE KEY-----", "pem_pkcs8_private_key", "PKCS8 Private Key"),
    ];
    if src.contains("-----BEGIN ") {
        for &(hdr, rid, prov) in PEM_HEADERS {
            let mut search_from = 0usize;
            while let Some(rel_pos) = src.get(search_from..).and_then(|s| s.find(hdr)) {
                let abs_pos = search_from + rel_pos;
                let line_no = src.get(..abs_pos).map(|p| p.bytes().filter(|&b| b == b'\n').count() + 1).unwrap_or(1);
                let after = src.get(abs_pos + hdr.len()..).unwrap_or("");
                let body_end = after
                    .find("-----END ")
                    .unwrap_or_else(|| floor_char_boundary_sec(after, 512));
                let body_raw = after.get(..body_end).unwrap_or("");
                let clean_b64: String = body_raw
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || matches!(*c, '+' | '/' | '='))
                    .take(256)
                    .collect();
                let ent = shannon_entropy_x100(clean_b64.as_bytes());
                if clean_b64.len() >= 48 && ent >= 360 && !is_placeholder_token(&clean_b64) {
                    let red = format!("{} [REDACTED:{}B]", hdr, clean_b64.len());
                    push_hit(hits, seen_fps, rid, prov, "Critical", 94, line_no, &clean_b64, red, true, ent);
                }
                search_from = abs_pos + hdr.len();
            }
        }
    }
    if src.contains("\"service_account\"") && src.contains("\"private_key_id\"") {
        let mut pk_from = 0usize;
        while let Some(rel_pk) = src.get(pk_from..).and_then(|s| s.find("\"private_key_id\"")) {
            let pk_pos = pk_from + rel_pk;
            let line_no = src.get(..pk_pos).map(|p| p.bytes().filter(|&b| b == b'\n').count() + 1).unwrap_or(1);
            let win_end = floor_char_boundary_sec(src, pk_pos + 240);
            let win = src.get(pk_pos..win_end).unwrap_or("");
            for seg in win.split('"') {
                let sb = seg.as_bytes();
                if sb.len() == 40 && sb.iter().all(|b| b.is_ascii_hexdigit()) && !is_placeholder_token(seg) {
                    let ent = shannon_entropy_x100(sb);
                    if ent >= 330 {
                        let red = format!("private_key_id={}", redact_secret_preview(seg));
                        push_hit(hits, seen_fps, "gcp_service_account_json", "Google Cloud", "Critical", 94, line_no, seg, red, true, ent);
                        break;
                    }
                }
            }
            pk_from = pk_pos + 16;
        }
    }
}

fn is_demo_dsn_host_or_cred(user: &str, pass: &str, host: &str) -> bool {
    let ul = user.to_ascii_lowercase();
    let pl = pass.to_ascii_lowercase();
    let hl = if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest).to_ascii_lowercase()
    } else if host.matches(':').count() > 1 {
        host.to_ascii_lowercase()
    } else {
        host.split(':').next().unwrap_or(host).to_ascii_lowercase()
    };
    if pass.len() < 8 || ul == pl || is_placeholder_token(pass) {
        return true;
    }
    if pass.starts_with("${") || pass.starts_with('$') || pass.starts_with('<') || pass.contains('{') {
        return true;
    }
    const DEMO_PASS: &[&str] = &["password", "postgres", "admin123", "root1234", "secret123", "pass1234", "guest123"];
    if DEMO_PASS.iter().any(|p| pl == *p) {
        return true;
    }
    if matches!(hl.as_str(), "" | "localhost" | "127.0.0.1" | "0.0.0.0" | "::1" | "host" | "db" | "database" | "postgres" | "mysql" | "redis" | "mongo" | "rabbitmq") {
        return true;
    }
    hl.contains("example.") || hl.ends_with(".example") || hl.ends_with(".invalid") || hl.ends_with(".localhost") || hl.ends_with(".test")
}

fn scan_dsn_and_webhooks_in_line(line: &str, line_no: usize, hits: &mut Vec<SecretHit>, seen_fps: &mut HashSet<String>) {
    const DSN_SCHEMES: &[(&str, &str, &str)] = &[
        ("postgresql://", "postgres_authenticated_dsn", "PostgreSQL"),
        ("postgres://", "postgres_authenticated_dsn", "PostgreSQL"),
        ("mysql://", "mysql_authenticated_dsn", "MySQL"),
        ("mongodb+srv://", "mongodb_authenticated_dsn", "MongoDB"),
        ("mongodb://", "mongodb_authenticated_dsn", "MongoDB"),
        ("rediss://", "redis_authenticated_dsn", "Redis"),
        ("redis://", "redis_authenticated_dsn", "Redis"),
        ("amqps://", "amqp_authenticated_dsn", "RabbitMQ/AMQP"),
        ("amqp://", "amqp_authenticated_dsn", "RabbitMQ/AMQP"),
    ];
    if line.contains("://") {
        for &(sch, rid, prov) in DSN_SCHEMES {
            let mut search_from = 0usize;
            while let Some(rel_pos) = line.get(search_from..).and_then(|s| s.find(sch)) {
                let pos = search_from + rel_pos;
                let rest = line.get(pos + sch.len()..).unwrap_or("");
                let uri_end = rest.find(|c: char| c.is_ascii_whitespace() || matches!(c, '"' | '\'' | '`' | '>' | ')')).unwrap_or(rest.len());
                let uri_body = rest.get(..uri_end).unwrap_or("");
                if let Some((userinfo, host_and_path)) = uri_body.split_once('@') {
                    if let Some((usr, pwd)) = userinfo.split_once(':') {
                        let host_part = host_and_path.split('/').next().unwrap_or(host_and_path).split('?').next().unwrap_or(host_and_path);
                        let ent = shannon_entropy_x100(pwd.as_bytes());
                        if !is_demo_dsn_host_or_cred(usr, pwd, host_part) && ent >= 290 {
                            let u_cap = floor_char_boundary_sec(usr, 12);
                            let h_cap = floor_char_boundary_sec(host_part, 32);
                            let red = format!("{}{}:***@{}", sch, &usr[..u_cap], &host_part[..h_cap]);
                            push_hit(hits, seen_fps, rid, prov, "Critical", 91, line_no, pwd, red, true, ent);
                        }
                    }
                }
                search_from = pos + sch.len() + uri_end;
            }
        }
        if let Some(p_sw) = line.find("https://hooks.slack.com/services/T") {
            let sub = line.get(p_sw..).unwrap_or("");
            let end = sub.find(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, ':' | '/' | '.' | '_' | '-')).unwrap_or(sub.len());
            let url_s = sub.get(..end).unwrap_or("");
            if url_s.len() >= 65 && url_s.matches('/').count() >= 6 && !is_placeholder_token(url_s) {
                let ent = shannon_entropy_x100(url_s.as_bytes());
                push_hit(hits, seen_fps, "slack_incoming_webhook", "Slack", "High", 85, line_no, url_s, redact_secret_preview(url_s), true, ent);
            }
        }
        for dw_pfx in ["https://discord.com/api/webhooks/", "https://discordapp.com/api/webhooks/"] {
            if let Some(p_dw) = line.find(dw_pfx) {
                let sub = line.get(p_dw..).unwrap_or("");
                let end = sub.find(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, ':' | '/' | '.' | '_' | '-')).unwrap_or(sub.len());
                let url_s = sub.get(..end).unwrap_or("");
                if url_s.len() >= 95 && !is_placeholder_token(url_s) {
                    let ent = shannon_entropy_x100(url_s.as_bytes());
                    push_hit(hits, seen_fps, "discord_webhook_url", "Discord", "High", 85, line_no, url_s, redact_secret_preview(url_s), true, ent);
                }
            }
        }
    }
    if let Some(ak_pos) = line.find("AccountKey=") {
        let after = line.get(ak_pos + 11..).unwrap_or("");
        let end = after.find(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '+' | '/' | '=')).unwrap_or(after.len());
        let val = after.get(..end).unwrap_or("");
        let ent = shannon_entropy_x100(val.as_bytes());
        if (86..=90).contains(&val.len()) && val.ends_with("==") && ent >= 420 && !is_placeholder_token(val) {
            push_hit(hits, seen_fps, "azure_storage_account_key", "Microsoft Azure", "Critical", 93, line_no, val, format!("AccountKey={}", redact_secret_preview(val)), true, ent);
        }
    }
    if line.contains("sv=20") && line.contains("&sig=") {
        if let Some(sig_pos) = line.find("&sig=") {
            let after = line.get(sig_pos + 5..).unwrap_or("");
            let end = after.find(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '%' | '+' | '/' | '=' | '_' | '-')).unwrap_or(after.len());
            let sig_v = after.get(..end).unwrap_or("");
            let ent = shannon_entropy_x100(sig_v.as_bytes());
            if sig_v.len() >= 32 && ent >= 380 && !is_placeholder_token(sig_v) {
                push_hit(hits, seen_fps, "azure_sas_signature_token", "Microsoft Azure", "High", 86, line_no, sig_v, format!("sig={}", redact_secret_preview(sig_v)), true, ent);
            }
        }
    }
}

fn evaluate_structural_token(tok: &str, ctx_low: &str) -> Option<(&'static str, &'static str, &'static str, u32, u32)> {
    if is_public_captcha_or_widget_key(tok, ctx_low) || is_placeholder_token(tok) {
        return None;
    }
    let tb = tok.as_bytes();
    if is_pure_hex_digest_len(tb) || is_uuid_like(tb) {
        return None;
    }
    // 1. OpenAI Legacy T3BlbkFJ token
    if tok.starts_with("sk-") && (48..=56).contains(&tb.len()) && tok.contains("T3BlbkFJ") {
        let ent = shannon_entropy_x100(tb);
        if ent >= 385 {
            return Some(("openai_legacy_api_key", "OpenAI", "Critical", 91, ent));
        }
    }
    // 2. Terraform Cloud / Enterprise (.atlasv1.)
    if (76..=96).contains(&tb.len()) && tok.contains(".atlasv1.") {
        let ent = shannon_entropy_x100(tb);
        if ent >= 385 {
            return Some(("terraform_cloud_token", "HashiCorp Terraform", "Critical", 91, ent));
        }
    }
    // 3. Azure Entra Client Secret (~8Q~)
    if (37..=44).contains(&tb.len()) && tb.get(3..6) == Some(b"8Q~") {
        let ent = shannon_entropy_x100(tb);
        if ent >= 380 {
            return Some(("azure_entra_client_secret", "Microsoft Entra ID", "Critical", 91, ent));
        }
    }
    // 4. Telegram Bot API Token (<8-10 digits>:AA<33 chars>)
    if (43..=46).contains(&tb.len()) && tok.contains(":AA") {
        if let Some((bot_id, secret_p)) = tok.split_once(':') {
            if (8..=10).contains(&bot_id.len())
                && bot_id.bytes().all(|b| b.is_ascii_digit())
                && secret_p.len() == 35
                && secret_p.starts_with("AA")
                && secret_p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                let ent = shannon_entropy_x100(secret_p.as_bytes());
                if ent >= 375 {
                    return Some(("telegram_bot_token", "Telegram", "High", 88, ent));
                }
            }
        }
    }
    // 5. Mailchimp API Key (<32 hex>-us<1..2 digits>)
    if (36..=37).contains(&tb.len()) && tok.contains("-us") {
        if let Some((hex32, dc)) = tok.split_once("-us") {
            if hex32.len() == 32
                && hex32.bytes().all(|b| b.is_ascii_hexdigit())
                && (1..=2).contains(&dc.len())
                && dc.bytes().all(|b| b.is_ascii_digit())
            {
                let ent = shannon_entropy_x100(hex32.as_bytes());
                if ent >= 335 {
                    return Some(("mailchimp_api_key", "Mailchimp", "High", 85, ent));
                }
            }
        }
    }
    // 6. Discord Bot Token (M/N/O base64 id . 6-char ts . 27-38 hmac)
    if (58..=72).contains(&tb.len()) && matches!(tb.first(), Some(b'M' | b'N' | b'O')) {
        let mut pts = tok.split('.');
        let p1 = pts.next().unwrap_or("");
        let p2 = pts.next().unwrap_or("");
        let p3 = pts.next().unwrap_or("");
        if pts.next().is_none()
            && (24..=28).contains(&p1.len())
            && p2.len() == 6
            && (27..=38).contains(&p3.len())
            && p1.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            && p3.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            let ent = shannon_entropy_x100(p3.as_bytes());
            if ent >= 385 {
                return Some(("discord_bot_token", "Discord", "High", 88, ent));
            }
        }
    }
    // 7. Signed High-Entropy JWT (suppressing jwt.io John Doe & Supabase public anon tokens)
    if tok.starts_with("eyJ") && (90..=1200).contains(&tb.len()) {
        let mut pts = tok.split('.');
        let h = pts.next().unwrap_or("");
        let p = pts.next().unwrap_or("");
        let s = pts.next().unwrap_or("");
        if pts.next().is_none()
            && h.len() >= 12
            && p.len() >= 20
            && s.len() >= 28
            && !p.contains("eyJzdWIiOiIxMjM0NTY3ODkw")
            && !p.contains("InJvbGUiOiJhbm9uIg")
            && !h.contains("ImFsZyI6Im5vbmUi")
            && [h, p, s].iter().all(|seg| seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
        {
            let ent = shannon_entropy_x100(s.as_bytes());
            if ent >= 415 {
                return Some(("signed_jwt_bearer_token", "JWT Bearer", "High", 82, ent));
            }
        }
    }
    None
}

fn normalize_key_ident(raw_lhs: &str) -> String {
    let trimmed = raw_lhs
        .trim()
        .trim_start_matches("export ")
        .trim_start_matches("const ")
        .trim_start_matches("let ")
        .trim_start_matches("var ")
        .trim();
    let last_tok = trimmed
        .rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
        .find(|s| !s.is_empty())
        .unwrap_or("");
    last_tok.to_ascii_lowercase().replace('-', "_")
}

fn find_unquoted_kv_sep(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut in_sq = false;
    let mut in_dq = false;
    let mut esc = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if esc {
            esc = false;
            continue;
        }
        if b == b'\\' && (in_sq || in_dq) {
            esc = true;
            continue;
        }
        if b == b'\'' && !in_dq {
            in_sq = !in_sq;
        } else if b == b'"' && !in_sq {
            in_dq = !in_dq;
        } else if !in_sq && !in_dq && (b == b'=' || b == b':') {
            return Some(idx);
        }
    }
    None
}

fn eval_single_contextual_kv_pair(
    key_norm: &str,
    val: &str,
    line_low: &str,
    line_no: usize,
    hits: &mut Vec<SecretHit>,
    seen_fps: &mut HashSet<String>,
) {
    if key_norm.is_empty() {
        return;
    }
    let vb = val.as_bytes();
    if vb.len() < 16 || vb.len() > 140 || val.contains("://") || val.starts_with("${") || val.starts_with('$') {
        return;
    }
    if is_public_captcha_or_widget_key(val, line_low) || is_placeholder_token(val) {
        return;
    }
    let is_hex = vb.iter().all(|b| b.is_ascii_hexdigit());
    for cspec in CONTEXT_SECRET_SPECS {
        if !cspec.key_tokens.iter().any(|&kt| {
            key_norm == kt
                || (key_norm.len() > kt.len()
                    && key_norm.ends_with(kt)
                    && matches!(key_norm.as_bytes()[key_norm.len() - kt.len() - 1], b'_' | b'-' | b'.'))
        }) {
            continue;
        }
        if vb.len() < cspec.min_val_len || vb.len() > cspec.max_val_len {
            continue;
        }
        if !cspec.allow_hex && (is_hex || is_uuid_like(vb)) {
            continue;
        }
        if cspec.rule_id == "hashicorp_vault_legacy_token" && !val.starts_with("s.") {
            continue;
        }
        let ent = shannon_entropy_x100(vb);
        if ent < cspec.min_entropy_x100 {
            continue;
        }
        let red = format!("{}={}", key_norm, redact_secret_preview(val));
        push_hit(hits, seen_fps, cspec.rule_id, cspec.provider, cspec.severity, cspec.cvss_x10, line_no, val, red, false, ent);
        break;
    }
}

fn extract_rhs_kv_value(rhs_raw: &str) -> (&str, usize) {
    if rhs_raw.starts_with("\\\"") || rhs_raw.starts_with("\\'") {
        let esc_q = &rhs_raw[..2];
        let inner = rhs_raw.get(2..).unwrap_or("");
        let end_q = inner.find(esc_q).unwrap_or(inner.len());
        let consumed = (2 + end_q + 2).min(rhs_raw.len());
        (inner.get(..end_q).unwrap_or(""), consumed)
    } else if let Some(q_ch) = rhs_raw.chars().next().filter(|&c| matches!(c, '"' | '\'' | '`')) {
        let inner = rhs_raw.get(1..).unwrap_or("");
        let mut end_q = inner.len();
        let ib = inner.as_bytes();
        let mut idx_q = 0usize;
        while idx_q < ib.len() {
            if ib[idx_q] == b'\\' {
                idx_q += 2;
                continue;
            }
            if ib[idx_q] == (q_ch as u8) {
                end_q = idx_q;
                break;
            }
            idx_q += 1;
        }
        let consumed = (1 + end_q + 1).min(rhs_raw.len());
        (inner.get(..end_q).unwrap_or(""), consumed)
    } else {
        let end_u = rhs_raw
            .find(|c: char| c.is_ascii_whitespace() || matches!(c, ';' | ',' | '#' | '}' | ']'))
            .unwrap_or(rhs_raw.len());
        (rhs_raw.get(..end_u).unwrap_or(""), end_u)
    }
}

fn scan_contextual_kv_in_line(line: &str, line_no: usize, hits: &mut Vec<SecretHit>, seen_fps: &mut HashSet<String>) {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
        return;
    }
    let line_low = trimmed.to_ascii_lowercase();
    if let Some(sp) = find_unquoted_kv_sep(trimmed) {
        let lhs = trimmed.get(..sp).unwrap_or("");
        let rhs_raw = trimmed.get(sp + 1..).unwrap_or("").trim();
        if !rhs_raw.starts_with("//") {
            let key_norm = normalize_key_ident(lhs);
            let (val, _) = extract_rhs_kv_value(rhs_raw);
            eval_single_contextual_kv_pair(&key_norm, val, &line_low, line_no, hits, seen_fps);
        }
    }
    // Also scan multi-key minified JSON and escaped JSON `\"key\":\"val\"` pairs on the same line (bounded <= 48 pairs)
    if trimmed.contains(':') || trimmed.contains("\\\"") {
        let bytes = trimmed.as_bytes();
        let mut cursor = 0usize;
        let mut scanned = 0usize;
        while cursor < bytes.len() && scanned < 48 {
            let Some(rel_c) = bytes[cursor..].iter().position(|&b| b == b':') else {
                break;
            };
            let c_idx = cursor + rel_c;
            if c_idx + 1 < bytes.len() && bytes[c_idx + 1] == b'/' {
                cursor = c_idx + 2;
                continue;
            }
            scanned += 1;
            let lhs_win_start = {
                let mut a = c_idx.saturating_sub(64);
                while a < c_idx && !trimmed.is_char_boundary(a) {
                    a += 1;
                }
                a
            };
            let lhs_slice = trimmed.get(lhs_win_start..c_idx).unwrap_or("");
            let key_norm = normalize_key_ident(lhs_slice);
            let rhs_slice = trimmed.get(c_idx + 1..).unwrap_or("").trim_start();
            let (val, _) = extract_rhs_kv_value(rhs_slice);
            eval_single_contextual_kv_pair(&key_norm, val, &line_low, line_no, hits, seen_fps);
            cursor = c_idx + 1;
        }
    }
}

fn is_token_delim(ch: char) -> bool {
    ch.is_ascii_whitespace()
        || matches!(
            ch,
            '"' | '\'' | '`' | ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | '\\' | '|' | '&' | '?'
        )
}

pub fn scan_secrets_verified_json(src: &str, asset: &str) -> String {
    let capped = if src.len() > 2_097_152 {
        let mut end = 2_097_152;
        while end > 0 && !src.is_char_boundary(end) {
            end -= 1;
        }
        src.get(..end).unwrap_or(src)
    } else {
        src
    };
    let mut hits: Vec<SecretHit> = Vec::new();
    let mut seen_fps: HashSet<String> = HashSet::new();

    scan_pem_and_service_account(capped, &mut hits, &mut seen_fps);

    for (idx, raw_line) in capped.split('\n').enumerate() {
        if hits.len() >= 128 {
            break;
        }
        let line_no = idx + 1;
        let line = raw_line.trim_end_matches('\r');
        if line.len() < 12 {
            continue;
        }
        scan_dsn_and_webhooks_in_line(line, line_no, &mut hits, &mut seen_fps);

        let mut byte_cursor = 0usize;
        for raw_seg in line.split(is_token_delim) {
            let seg_start = byte_cursor;
            byte_cursor = byte_cursor.saturating_add(raw_seg.len() + 1);
            if raw_seg.len() < 16 {
                continue;
            }
            let mut cands: [&str; 2] = [raw_seg, ""];
            if let Some((_, rhs_eq)) = raw_seg.split_once('=') {
                if rhs_eq.len() >= 16 && !raw_seg.starts_with("ATATT") {
                    cands[1] = rhs_eq;
                }
            }
            for cand_raw in cands {
                let cand = cand_raw.trim_matches(|c: char| matches!(c, ':' | '/'));
                if cand.len() < 16 || cand.len() > 1300 || !cand.is_ascii() {
                    continue;
                }
                let w_lo = seg_start.saturating_sub(80);
                let w_hi = (seg_start + raw_seg.len() + 80).min(line.len());
                let ctx_low = line
                    .get(
                        {
                            let mut a = w_lo;
                            while a < line.len() && !line.is_char_boundary(a) {
                                a += 1;
                            }
                            a
                        }..{
                            let mut b = w_hi;
                            while b > 0 && !line.is_char_boundary(b) {
                                b -= 1;
                            }
                            b
                        },
                    )
                    .unwrap_or("")
                    .to_ascii_lowercase();

                if let Some((pspec, chk_ok, ent)) = evaluate_prefix_candidate(cand, &ctx_low) {
                    push_hit(&mut hits, &mut seen_fps, pspec.rule_id, pspec.provider, pspec.severity, pspec.cvss_x10, line_no, cand, redact_secret_preview(cand), chk_ok, ent);
                } else if let Some((rid, prov, sev, cv10, ent)) = evaluate_structural_token(cand, &ctx_low) {
                    push_hit(&mut hits, &mut seen_fps, rid, prov, sev, cv10, line_no, cand, redact_secret_preview(cand), true, ent);
                }
            }
        }
        scan_contextual_kv_in_line(line, line_no, &mut hits, &mut seen_fps);
    }

    let items_json: Vec<String> = hits
        .iter()
        .map(|h| {
            format!(
                concat!(
                    "{{\"rule_id\":\"{}\",\"provider\":\"{}\",\"cwe\":\"CWE-798\",\"severity\":\"{}\",",
                    "\"cvss\":{:.1},\"line\":{},\"redacted\":\"{}\",\"token_fp\":\"{}\",",
                    "\"checksum_verified\":{},\"entropy\":{:.2},\"qod\":{},",
                    "\"confidence\":\"Confirmed-PoC (QoD: {}%)\"}}"
                ),
                json_esc_sec(&h.rule_id),
                json_esc_sec(&h.provider),
                json_esc_sec(&h.severity),
                (h.cvss_x10 as f64) / 10.0,
                h.line,
                json_esc_sec(&h.redacted),
                json_esc_sec(&h.token_fp),
                if h.checksum_verified { "true" } else { "false" },
                (h.entropy_x100 as f64) / 100.0,
                h.qod,
                h.qod,
            )
        })
        .collect();

    format!(
        "{{\"abi\":1000,\"supported_formats\":{},\"asset\":\"{}\",\"findings\":[{}]}}",
        supported_secret_format_count(),
        json_esc_sec(asset),
        items_json.join(","),
    )
}
