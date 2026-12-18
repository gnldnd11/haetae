"""Token formats of other vendors, from the gitleaks rule set.

Copyright (c) 2019 Zachary Rice, MIT License (LICENSE-MIT-gitleaks). github.com/gitleaks/gitleaks

Each entry is (name, hints, [(regex, needs_end), ...]). Hints are lowercase text every match contains;
needs_end adds the gitleaks end boundary (a quote, a space, ; or the end of the line).
The comment on each line names its gitleaks rule; watch/secret-rules.txt marks those rules covered.
Rules that need a keyword nearby (asana, twilio, ...) are not here: in a diff they match ordinary hex.
"""
import re

END = r"(?:[`'\"\s;]|\\[nr]|$)"

VENDOR_TOKENS = [
    ('1Password key', ('a3-', 'ops_'), [
        (r"\bA3-[A-Z0-9]{6}-(?:(?:[A-Z0-9]{11})|(?:[A-Z0-9]{6}-[A-Z0-9]{5}))-[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}\b", False),  # 1password-secret-key
        (r"ops_eyJ[a-zA-Z0-9+/]{250,}={0,3}", False),  # 1password-service-account-token
    ]),
    ('Adobe client secret', ('p8e-',), [
        (r"\b(p8e-[A-Za-z0-9]{32})", True),  # adobe-client-secret
    ]),
    ('age secret key', ('age-secret-key-1',), [
        (r"AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}", False),  # age-secret-key
    ]),
    ('Airtable token', ('pat',), [
        (r"\b(pat[A-Za-z0-9]{14}\.[a-f0-9]{64})\b", False),  # airtable-personnal-access-token
    ]),
    ('Alibaba Cloud access key', ('ltai',), [
        (r"\b(LTAI[A-Za-z0-9]{20})", True),  # alibaba-access-key-id
    ]),
    ('Amazon Bedrock API key', ('absk', 'bedrock-api-key-'), [
        (r"\b(ABSK[A-Za-z0-9+/]{109,269}={0,2})", True),  # aws-amazon-bedrock-api-key-long-lived
        (r"bedrock-api-key-YmVkcm9jay5hbWF6b25hd3MuY29[t]", False),  # aws-amazon-bedrock-api-key-short-lived ([t] keeps this file clean)
    ]),
    ('Artifactory token', ('akcp', 'cmvmd'), [
        (r"\bAKCp[A-Za-z0-9]{69}\b", False),  # artifactory-api-key
        (r"\bcmVmd[A-Za-z0-9]{59}\b", False),  # artifactory-reference-token
    ]),
    ('Authress key', ('.acc_', '.acc-'), [
        (r"\b((?:sc|ext|scauth|authress)_[A-Za-z0-9]{5,30}\.[A-Za-z0-9]{4,6}\.acc[_-][A-Za-z0-9-]{10,32}\.[A-Za-z0-9+/_=-]{30,120})", True),  # authress-service-client-access-key
    ]),
    ('Azure AD client secret', ('q~',), [
        (r"""(?:^|[\\'"`\s>=:(,)])([a-zA-Z0-9_~.]{3}\dQ~[a-zA-Z0-9_~.-]{31,34})(?:$|[\\'"`\s<),])""", False),  # azure-ad-client-secret
    ]),
    ('Brevo (Sendinblue) key', ('xkeysib-',), [
        (r"\b(xkeysib-[a-f0-9]{64}\-[A-Za-z0-9]{16})", True),  # sendinblue-api-token
    ]),
    ('ClickHouse Cloud key', ('4b1d',), [
        (r"\b(4b1d[A-Za-z0-9]{38})\b", False),  # clickhouse-cloud-api-secret-key
    ]),
    ('Clojars token', ('clojars_',), [
        (r"(?i:CLOJARS_[a-z0-9]{60})", False),  # clojars-api-token
    ]),
    ('Cloudflare Origin CA key', ('v1.0-',), [
        (r"\b(v1\.0-[a-f0-9]{24}-[a-f0-9]{146})", True),  # cloudflare-origin-ca-key
    ]),
    ('Databricks token', ('dapi',), [
        (r"\b(dapi[a-f0-9]{32}(?:-\d)?)", True),  # databricks-api-token
    ]),
    ('DigitalOcean token', ('doo_v1_', 'dop_v1_', 'dor_v1_'), [
        (r"\b(doo_v1_[a-f0-9]{64})", True),  # digitalocean-access-token
        (r"\b(dop_v1_[a-f0-9]{64})", True),  # digitalocean-pat
        (r"(?i:\b(dor_v1_[a-f0-9]{64}))", True),  # digitalocean-refresh-token
    ]),
    ('Doppler token', ('dp.pt.',), [
        (r"dp\.pt\.[A-Za-z0-9]{43}", False),  # doppler-api-token
    ]),
    ('Duffel token', ('duffel_',), [
        (r"duffel_(?:test|live)_[A-Za-z0-9_\-=]{43}", False),  # duffel-api-token
    ]),
    ('Dynatrace token', ('dt0c01.',), [
        (r"dt0c01\.[A-Za-z0-9]{24}\.[A-Za-z0-9]{64}", False),  # dynatrace-api-token
    ]),
    ('EasyPost key', ('ezak', 'eztk'), [
        (r"\bEZAK[A-Za-z0-9]{54}\b", False),  # easypost-api-token
        (r"\bEZTK[A-Za-z0-9]{54}\b", False),  # easypost-test-api-token
    ]),
    ('Facebook page token', ('eaam', 'eaac'), [
        (r"\b(EAA[MC][A-Za-z0-9]{100,})", True),  # facebook-page-access-token
    ]),
    ('Flutterwave key', ('flwseck_test', 'flwpubk_test'), [
        (r"FLWSECK_TEST-[A-Ha-h0-9]{12}", False),  # flutterwave-encryption-key
        (r"FLWPUBK_TEST-[A-Ha-h0-9]{32}-X", False),  # flutterwave-public-key
        (r"FLWSECK_TEST-[A-Ha-h0-9]{32}-X", False),  # flutterwave-secret-key
    ]),
    ('Fly.io token', ('fo1_', 'fm1', 'fm2_'), [
        (r"\b((?:fo1_[\w-]{43}|fm1[ar]_[a-zA-Z0-9+\/]{100,}={0,3}|fm2_[a-zA-Z0-9+\/]{100,}={0,3}))", True),  # flyio-access-token
    ]),
    ('Frame.io token', ('fio-u-',), [
        (r"fio-u-[A-Za-z0-9\-_=]{64}", False),  # frameio-api-token
    ]),
    ('Freemius secret key', ('secret_key',), [
        (r"""(?i:["']secret_key["']\s*=>\s*["'](sk_\S{29})["'])""", False),  # freemius-secret-key
    ]),
    ('GitLab CI, deploy or runner token', ('glcbt-', 'gldt-', 'glffct-', 'glft-', 'glimt-', 'glagent-', 'gloas-', 'glptt-', 'gr1348941', 'glrt-', 'glsoat-', '_gitlab_session='), [
        (r"glcbt-[0-9a-zA-Z]{1,5}_[0-9a-zA-Z_-]{20}", False),  # gitlab-cicd-job-token
        (r"gldt-[0-9a-zA-Z_\-]{20}", False),  # gitlab-deploy-token
        (r"glffct-[0-9a-zA-Z_\-]{20}", False),  # gitlab-feature-flag-client-token
        (r"glft-[0-9a-zA-Z_\-]{20}", False),  # gitlab-feed-token
        (r"glimt-[0-9a-zA-Z_\-]{25}", False),  # gitlab-incoming-mail-token
        (r"glagent-[0-9a-zA-Z_\-]{50}", False),  # gitlab-kubernetes-agent-token
        (r"gloas-[0-9a-zA-Z_\-]{64}", False),  # gitlab-oauth-app-secret
        (r"glptt-[0-9a-f]{40}", False),  # gitlab-ptt
        (r"GR1348941[\w-]{20}", False),  # gitlab-rrt
        (r"glrt-[0-9a-zA-Z_\-]{20}", False),  # gitlab-runner-authentication-token
        (r"\bglrt-t\d_[0-9a-zA-Z_\-]{27,300}\.[0-9a-z]{2}[0-9a-z]{7}\b", False),  # gitlab-runner-authentication-token-routable
        (r"glsoat-[0-9a-zA-Z_\-]{20}", False),  # gitlab-scim-token
        (r"_gitlab_session=[0-9a-z]{32}", False),  # gitlab-session-cookie
    ]),
    ('Grafana token', ('eyjrijoi', 'glc_', 'glsa_'), [
        (r"(?i:\b(eyJrIjoi[A-Za-z0-9]{70,400}={0,3}))", True),  # grafana-api-key
        (r"(?i:\b(glc_[A-Za-z0-9+/]{32,400}={0,3}))", True),  # grafana-cloud-api-token
        (r"(?i:\b(glsa_[A-Za-z0-9]{32}_[A-Fa-f0-9]{8}))", True),  # grafana-service-account-token
    ]),
    ('Harness key', ('pat.', 'sat.'), [
        (r"(?:pat|sat)\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9]{24}\.[a-zA-Z0-9]{20}", False),  # harness-api-key
    ]),
    ('Heroku API key', ('hrku-aa',), [
        (r"\b((HRKU-AA[0-9a-zA-Z_-]{58}))", True),  # heroku-api-key-v2
    ]),
    ('Hugging Face token', ('hf_', 'api_org_'), [
        (r"\b(hf_[A-Za-z]{34})", True),  # huggingface-access-token
        (r"\b(api_org_[A-Za-z]{34})", True),  # huggingface-organization-api-token
    ]),
    ('Infracost token', ('ico-',), [
        (r"\b(ico-[a-zA-Z0-9]{32})", True),  # infracost-api-token
    ]),
    ('42 Intra client secret', ('s-s4t2',), [
        (r"\b(s-s4t2(?:ud|af)-[a-fA-F0-9]{64})", True),  # intra42-client-secret
    ]),
    ('Linear API key', ('lin_api_',), [
        (r"lin_api_[A-Za-z0-9]{40}", False),  # linear-api-key
    ]),
    ('MaxMind license key', ('_mmk',), [
        (r"\b([A-Za-z0-9]{6}_[A-Za-z0-9]{29}_mmk)", True),  # maxmind-license-key
    ]),
    ('Microsoft Teams webhook', ('webhook.office.com',), [
        (r"https://[a-z0-9]+\.webhook\.office\.com/webhookb2/[a-z0-9]{8}-(?:[a-z0-9]{4}-){3}[a-z0-9]{12}@[a-z0-9]{8}-(?:[a-z0-9]{4}-){3}[a-z0-9]{12}/IncomingWebhook/[a-z0-9]{32}/[a-z0-9]{8}-(?:[a-z0-9]{4}-){3}[a-z0-9]{12}", False),  # microsoft-teams-webhook
    ]),
    ('Notion token', ('ntn_',), [
        (r"\b(ntn_[0-9]{11}[A-Za-z0-9]{32}[A-Za-z0-9]{3})", True),  # notion-api-token
    ]),
    ('npm token', ('npm_',), [
        (r"(?i:\b(npm_[a-z0-9]{36}))", True),  # npm-access-token
    ]),
    ('NuGet password', ('<add key=',), [
        (r'(?i:<add key="(?:(?:ClearText)?Password)"\s*value="(?!%\S+%"|\$\()(.{8,})"\s*/>)', False),  # nuget-config-password (gitleaks allows %VAR%)
    ]),
    ('Octopus Deploy key', ('api-',), [
        (r"\b(API-[A-Z0-9]{26})", True),  # octopus-deploy-api-key
    ]),
    ('OpenShift token', ('sha256~',), [
        (r"\b(sha256~[\w-]{43})(?:[^\w-]|\Z)", False),  # openshift-user-token
    ]),
    ('Perplexity API key', ('pplx-',), [
        (r"\b(pplx-[a-zA-Z0-9]{48})\b", False),  # perplexity-api-key (gitleaks ends it at a word boundary too)
    ]),
    ('PlanetScale token', ('pscale_tkn_', 'pscale_oauth_', 'pscale_pw_'), [
        (r"\b(pscale_tkn_[\w=\.-]{32,64})", True),  # planetscale-api-token
        (r"\b(pscale_oauth_[\w=\.-]{32,64})", True),  # planetscale-oauth-token
        (r"(?i:\b(pscale_pw_[\w=\.-]{32,64}))", True),  # planetscale-password
    ]),
    ('Postman key', ('pmak-',), [
        (r"\b(PMAK-[A-Fa-f0-9]{24}\-[A-Fa-f0-9]{34})", True),  # postman-api-token
    ]),
    ('Prefect token', ('pnu_',), [
        (r"\b(pnu_[a-zA-Z0-9]{36})", True),  # prefect-api-token
    ]),
    ('Pulumi token', ('pul-',), [
        (r"\b(pul-[a-f0-9]{40})", True),  # pulumi-api-token
    ]),
    ('PyPI token', ('pypi-ageichlwas5vcmc',), [
        (r"pypi-AgEIcHlwaS5vcmc[\w-]{50,1000}", False),  # pypi-upload-token
    ]),
    ('ReadMe token', ('rdme_',), [
        (r"\b(rdme_[a-z0-9]{70})", True),  # readme-api-token
    ]),
    ('RubyGems token', ('rubygems_',), [
        (r"\b(rubygems_[a-f0-9]{48})", True),  # rubygems-api-token
    ]),
    ('Scalingo token', ('tk-us-',), [
        (r"\b(tk-us-[\w-]{48})", True),  # scalingo-api-token
    ]),
    ('SendGrid key', ('sg.',), [
        (r"\b(SG\.[A-Za-z0-9=_\-\.]{66})", True),  # sendgrid-api-token
    ]),
    ('Sentry token', ('sntrys_eyjpyxqio', 'sntryu_'), [
        (r"\bsntrys_eyJpYXQiO[a-zA-Z0-9+/]{10,200}(?:LCJyZWdpb25fdXJs|InJlZ2lvbl91cmwi|cmVnaW9uX3VybCI6)[a-zA-Z0-9+/]{10,200}={0,2}_[a-zA-Z0-9+/]{43}(?:[^a-zA-Z0-9+/]|\Z)", False),  # sentry-org-token
        (r"\b(sntryu_[a-f0-9]{64})", True),  # sentry-user-token
    ]),
    ('SettleMint token', ('sm_aat', 'sm_pat', 'sm_sat'), [
        (r"\b(sm_aat_[a-zA-Z0-9]{16})", True),  # settlemint-application-access-token
        (r"\b(sm_pat_[a-zA-Z0-9]{16})", True),  # settlemint-personal-access-token
        (r"\b(sm_sat_[a-zA-Z0-9]{16})", True),  # settlemint-service-access-token
    ]),
    ('Shippo token', ('shippo_',), [
        (r"\b(shippo_(?:live|test)_[a-fA-F0-9]{40})", True),  # shippo-api-token
    ]),
    ('Shopify token', ('shpat_', 'shpca_', 'shppa_', 'shpss_'), [
        (r"shpat_[a-fA-F0-9]{32}", False),  # shopify-access-token
        (r"shpca_[a-fA-F0-9]{32}", False),  # shopify-custom-access-token
        (r"shppa_[a-fA-F0-9]{32}", False),  # shopify-private-app-access-token
        (r"shpss_[a-fA-F0-9]{32}", False),  # shopify-shared-secret
    ]),
    ('Sidekiq credentials in a URL', ('contribsys.com',), [
        (r"(?i:\bhttps?://([a-f0-9]{8}:[a-f0-9]{8})@(?:gems\.contribsys\.com|enterprise\.contribsys\.com)(?:[\/|\#|\?|:]|$))", False),  # sidekiq-sensitive-url
    ]),
    ('Slack app or config token', ('xapp', 'xoxe', 'xoxe-'), [
        (r"(?i:xapp-\d-[A-Z0-9]+-\d+-[a-z0-9]+)", False),  # slack-app-token
        (r"(?i:xoxe\.xox[bp]-\d-[A-Z0-9]{163,166})", False),  # slack-config-access-token
        (r"(?i:xoxe-\d-[A-Z0-9]{146})", False),  # slack-config-refresh-token
    ]),
    ('Slack webhook', ('hooks.slack.com',), [
        (r"(?:https?://)?hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9+/]{43,56}", False),  # slack-webhook-url
    ]),
    ('Square token', ('sq0atp-', 'eaaa'), [
        (r"\b((?:EAAA|sq0atp-)[\w-]{22,60})", True),  # square-access-token
    ]),
    ('Terraform Cloud token', ('atlasv1',), [
        (r"(?i:[a-z0-9]{14}\.atlasv1\.[a-z0-9\-_=]{60,70})", False),  # hashicorp-tf-api-token
    ]),
    ('Vault token', ('hvb.', 'hvs.'), [
        (r"\b(hvb\.[\w-]{138,300})", True),  # vault-batch-token
        (r"\b(hvs\.[\w-]{90,120})", True),  # vault-service-token
    ]),
]


def compiled():
    """[(name, compiled regex, hints)] for every vendor."""
    out = []
    for name, hints, forms in VENDOR_TOKENS:
        alts = ["(?:%s)" % (rx + (END if end else "")) for rx, end in forms]
        out.append((name, re.compile("|".join(alts), re.ASCII), hints))  # \b and \w as in Go: 토큰hf_... counts
    return out
