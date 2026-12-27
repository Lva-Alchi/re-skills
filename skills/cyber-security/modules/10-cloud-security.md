# Module 10 — Cloud Security

## Why this matters

Cloud moves the perimeter from the network cable to the API. The failure modes change with it: there is no firewall to walk past, but there is a storage bucket with public read, an IAM role with `*:*`, and a metadata endpoint that hands out credentials. Most cloud breaches are misconfiguration, not exploitation — which means most are preventable by the person reading this module.

## Objectives

By the end of this module you can:

- Explain the shared responsibility model and place a given control on the right side of it.
- Distinguish IaaS, PaaS, and SaaS by what you still have to secure.
- Audit an object storage bucket and an IAM policy, and fix what you find.
- Explain the risks of IaC and serverless that do not exist on-premises.
- Compare private, public, and hybrid cloud models for a stated constraint.

## Key concepts

**Shared responsibility.** The provider secures *of* the cloud (hardware, hypervisor, physical, managed-service internals). You secure *in* the cloud (identity, configuration, data, network rules, patching of your own workloads). The boundary moves: in IaaS you patch the OS; in PaaS you do not; in SaaS you mostly own identity and data classification. **Every cloud incident starts with someone assuming the boundary was further down than it was.**

**Service models.** *IaaS* — VMs, networks, storage (EC2, GCE). You own OS upward. *PaaS* — managed runtime and database (App Engine, RDS, Heroku). You own app and data. *SaaS* — finished product (M365, Salesforce, Google Workspace). You own identity, configuration, and data governance.

**Deployment models.** *Public* — multi-tenant, provider-operated, elastic, cheapest to start. *Private* — single-tenant, maximum control, highest cost. *Hybrid* — steady-state on-prem plus elastic cloud, hardest to secure consistently because you now have two control planes and one identity problem.

**Cloud environments.** AWS, GCP, Azure. Each has the same primitives under different names: compute (EC2 / Compute Engine / VM), object storage (S3 / Cloud Storage / Blob), identity (IAM / Cloud IAM / Entra ID), network (VPC / VPC / VNet), audit log (CloudTrail / Cloud Audit Logs / Activity Log). Learn the primitive, then the vendor name.

**Common cloud storage.** S3, Google Drive, Dropbox, Box, OneDrive, iCloud. Security relevance: *sharing defaults* and *link permissions* are the leak path. A file shared "anyone with the link" is public, permanently, regardless of intent.

**Infrastructure as Code.** Terraform, CloudFormation, Pulumi. Benefits: reviewable, reproducible, drift-detectable. Risks: a misconfiguration is now *reproducible at scale* — one bad module deploys the same hole to 200 accounts. IaC must be scanned in CI (`tfsec`, `checkov`, `tflint`) before apply.

**Serverless.** Functions (Lambda, Cloud Functions) with no server to patch, but: over-privileged execution roles, event-injection risks, cold-start secrets in env vars, and per-function blast radius that is hard to see. Least-privilege per function is the control.

**Cloud identity is the new perimeter.** Long-lived access keys, roles with wildcard actions, and unrotated credentials cause more breaches than network exposure. Prefer short-lived credentials (instance roles, OIDC federation) over static keys.

**Logging.** CloudTrail / Audit Logs / Activity Log record the API calls — including the attacker's. Enable it in every region, ship it out of the account, and alert on identity and policy changes.

## Lab — Audit and harden a bucket + an IAM policy (≈2 hours)

**Goal:** find two real misconfigurations and fix them with evidence.

**Use a sandbox account you own. Never run these checks against an account you do not control.**

1. **Storage audit** — find buckets with public access:
   ```bash
   aws s3api list-buckets --query 'Buckets[].Name' --output text | tr '\t' '\n' | while read b; do
     pab=$(aws s3api get-public-access-block --bucket "$b" \
       --query 'PublicAccessBlockConfiguration' --output json 2>/dev/null || echo "NONE")
     echo "$b -> $pab"
   done
   ```
2. **Object-level check** — confirm whether anonymous read actually works:
   ```bash
   curl -s -o /dev/null -w "%{http_code}\n" https://<bucket>.s3.amazonaws.com/<known-object>
   ```
   `200` without credentials = public read. That is the finding.
3. **Fix** — enable all four public-access blocks and, if a bucket policy grants `Principal: "*"`, remove it:
   ```bash
   aws s3api put-public-access-block --bucket <bucket> \
     --public-access-block-configuration \
     "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"
   ```
4. **IAM audit** — find policies with wildcard actions:
   ```bash
   aws iam list-policies --scope Local --query 'Policies[].Arn' --output text | tr '\t' '\n' | while read p; do
     aws iam get-policy-version --policy-arn "$p" --version-id "$(aws iam get-policy --policy-arn "$p" --query 'Policy.DefaultVersionId' --output text)" \
       --query 'PolicyVersion.Document' --output json | grep -q '"\*"' && echo "WILDCARD: $p"
   done
   ```
5. **Fix** — rewrite the policy to named actions and named resources (see worked example).
6. **Verify** — re-run steps 1, 2, and 4 and record the before/after.

## Worked example

See [Example 06 — Cloud hardening (AWS S3 + IAM)](../examples/06-cloud-hardening-aws.md) for the complete audit transcript, the hardened policy, and the retest.

Expected audit output before hardening:

```
$ aws s3api list-buckets ... (audit loop)
reports-prod-2026 -> NONE
assets-public-cdn -> {"BlockPublicAcls":false,"IgnorePublicAcls":false,"BlockPublicPolicy":false,"RestrictPublicBuckets":false}

$ curl -s -o /dev/null -w "%{http_code}\n" https://reports-prod-2026.s3.amazonaws.com/q4-financials.xlsx
200
```

Two findings in one line each: a bucket with **no** public-access block configured at all, and a real object readable by anyone on the internet. The `200` is the proof — configuration findings without proof get argued about.

Expected IAM finding:

```
$ ... (wildcard scan)
WILDCARD: arn:aws:iam::123456789012:policy/AppRuntimePolicy
```

The offending document:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": "*",
    "Resource": "*"
  }]
}
```

That is an administrator policy wearing an application name. Any code execution in the app is now account takeover.

The hardened policy:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReadOwnReportsOnly",
      "Effect": "Allow",
      "Action": ["s3:GetObject"],
      "Resource": "arn:aws:s3:::reports-prod-2026/tenant/${aws:PrincipalTag/tenant}/*"
    },
    {
      "Sid": "WriteAuditPrefix",
      "Effect": "Allow",
      "Action": ["s3:PutObject"],
      "Resource": "arn:aws:s3:::reports-prod-2026/audit/*",
      "Condition": {"StringEquals": {"s3:x-amz-server-side-encryption": "AES256"}}
    }
  ]
}
```

Three properties make this least-privilege: named actions, named resource prefixes, and a condition (tenant tag scoping plus mandatory encryption). Note what it no longer allows: listing every bucket, deleting anything, or touching any other service.

Expected verification after the fix:

```
$ curl -s -o /dev/null -w "%{http_code}\n" https://reports-prod-2026.s3.amazonaws.com/q4-financials.xlsx
403

$ aws s3api get-public-access-block --bucket reports-prod-2026
{"PublicAccessBlockConfiguration": {"BlockPublicAcls": true, "IgnorePublicAcls": true, "BlockPublicPolicy": true, "RestrictPublicBuckets": true}}

$ ... (wildcard scan)
(no output)
```

`403` for anonymous access plus four `true` blocks plus an empty wildcard scan is the pass condition. The audit record:

```
Account:   123456789012 (sandbox)
Findings:  2  (F1 public object read — High; F2 IAM wildcard — Critical)
Fixed:     F1 public-access block + bucket policy scoped to OIDC role
           F2 policy rewritten to named actions + tenant-tag condition
Residual:  CloudTrail enabled in 1 region only -> action: enable all regions
Evidence:  before/after transcripts above, dated 2026-01-12
```

## Checkpoint

1. In PaaS, which of these is yours: the runtime patch, the application code, the hypervisor, the physical host?
2. Why is an IaC misconfiguration worse than a console misconfiguration?
3. A bucket is private but a role in another account can read it. Is that a finding, and what do you check?

Artefact: the before/after audit transcripts, the hardened policy JSON, and the audit record with a residual-risk line.

## Common mistakes

- **Assuming the provider secures your data.** They secure the building, not your bucket policy.
- **Enabling public-access blocks but leaving a bucket policy with `Principal: "*"`.** The block prevents *new* public policies; an existing one still needs removal.
- **Long-lived access keys in CI.** Use OIDC federation to short-lived roles.
- **One wildcard role for every service.** Per-function, per-service roles with named actions.
- **CloudTrail in one region.** Attackers work in the regions you are not watching.

## Next

- **Module 08 — Incident Response & Threat Intel** (cloud incidents need the same lifecycle)
- **Module 07 — Hardening & Endpoint Defense** (the same discipline, different control plane)
