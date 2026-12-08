# Terraform CI that survives a stolen-secrets attack

AWS CDK reference project inspired by Aikido's write-up
[Stolen HashiCorp release keys put Terraform and Vault users at risk](https://www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk).

In that incident, attackers pushed branches with GitHub Actions workflows that dumped
`toJSON(secrets)`, requested GitHub OIDC tokens (including for `sts.amazonaws.com`) and tried
to assume cloud roles. This repo applies the AWS-side defenses.

| Stack | What it does | Attack step it addresses |
|---|---|---|
| `CiIdentity` | GitHub OIDC provider + deploy role. Trust pinned to `aud=sts.amazonaws.com` and `sub=repo:ORG/REPO:environment:ENV`. Permission boundary, 1 h sessions, S3-only permissions. | Token from a `probe-*` branch has a different `sub`, so STS denies it. No static AWS keys exist to steal. |
| `ProviderMirror` | Private S3 + CloudFront (OAC, TLS only) Terraform network mirror. | A newly published, possibly tampered provider release cannot reach CI until someone reviews and uploads it. |
| `CiDetection` | EventBridge rules on CloudTrail `AssumeRoleWithWebIdentity` (denied, or unexpected `sub`) -> SNS. | You learn that someone is probing your role. |

Not covered: a malicious release signed with stolen keys that you then adopt. Pin exact versions,
commit `.terraform.lock.hcl`, and verify new releases against HashiCorp's channels before uploading to the mirror.

## Use

```bash
npm ci
# edit cdk.json context: githubOrg, githubRepo, githubEnvironment, alertEmail
npm test
npx cdk synth --strict
npx cdk bootstrap && npx cdk deploy --all
```

Then set repo variables `AWS_DEPLOY_ROLE_ARN`, `AWS_REGION`, `MIRROR_BUCKET`, and create a GitHub
Environment named like `githubEnvironment` with required reviewers.

CloudTrail must be enabled. STS events are logged in the region where the call is made, so deploy
`CiDetection` in the region your workflows use.

Point Terraform at the mirror (`~/.terraformrc` or `TF_CLI_CONFIG_FILE`):

```hcl
provider_installation {
  network_mirror {
    url = "https://<distribution>.cloudfront.net/providers/"
  }
}
```

Populate it with `scripts/mirror-providers.sh <terraform-dir>`.

## Demo

1. Copy `demo/attacker-probe.yml.example` to `.github/workflows/probe-demo.yml` on branch `probe-demo-1` and push.
2. The job requests an OIDC token and tries to assume the role. Expect `AccessDenied`.
3. Within minutes the `DeniedWebIdentity` rule publishes to SNS.

## Other guardrails

- `scripts/check-ioc.sh`: scans for Aikido's published branch, file and network indicators.
- `guardrails.yml`: runs the scan, blocks unapproved lock-file changes, runs tests and `cdk synth --strict` (cdk-nag AwsSolutions).

## Known limits

- The CloudFront default domain pins TLSv1 (nag rule CFR4 is suppressed with a reason). Use a custom domain and ACM certificate in production.
- The deploy role can only write to the mirror bucket. Widen it per environment, always inside the permission boundary.
