# Example 06 — Cloud Hardening (AWS S3 + IAM)

**Pairs with:** Module 10 (Cloud Security)
**Time:** ~2 hours · **Artefact:** audit transcript, hardened policy, retest evidence

> Run this only against a sandbox account you own. The commands below read and change real configuration.

## Task

Audit a sandbox AWS account for the two highest-impact cloud misconfigurations — a publicly readable bucket and an over-privileged IAM policy — then fix both and prove the fix.

## Part A — Storage audit

```bash
aws s3api list-buckets --query 'Buckets[].Name' --output text | tr '\t' '\n' | while read b; do
  pab=$(aws s3api get-public-access-block --bucket "$b" \
    --query 'PublicAccessBlockConfiguration' --output json 2>/dev/null || echo "NONE")
  echo "$b -> $pab"
done
```

**Output:**

```
reports-prod-2026 -> NONE
assets-public-cdn -> {"BlockPublicAcls":false,"IgnorePublicAcls":false,"BlockPublicPolicy":false,"RestrictPublicBuckets":false}
backup-internal   -> {"BlockPublicAcls":true,"IgnorePublicAcls":true,"BlockPublicPolicy":true,"RestrictPublicBuckets":true}
```

Two findings already: `reports-prod-2026` has **no** public-access block configured at all, and `assets-public-cdn` has one configured but fully disabled.

## Part B — Prove the exposure

Configuration findings get argued about. An anonymous `200` does not.

```bash
curl -s -o /dev/null -w "%{http_code}\n" https://reports-prod-2026.s3.amazonaws.com/q4-financials.xlsx
curl -s -o /dev/null -w "%{http_code}\n" https://backup-internal.s3.amazonaws.com/db.sql.gz
```

**Output:**

```
200
403
```

`200` without credentials = anyone on the internet can read that object. `403` on the control bucket confirms the test itself is valid — it is not that curl always succeeds.

Check whether it is object-level or policy-level:

```bash
aws s3api get-bucket-policy --bucket reports-prod-2026 --query Policy --output text | python3 -m json.tool | head -20
```

**Output:**

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "LegacyPublicRead",
      "Effect": "Allow",
      "Principal": "*",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::reports-prod-2026/*"
    }
  ]
}
```

`"Principal": "*"` with `s3:GetObject` is the whole breach: anonymous read on every object in the bucket. It was almost certainly added for a CDN and never scoped.

## Part C — Fix the bucket

```bash
aws s3api put-public-access-block --bucket reports-prod-2026 \
  --public-access-block-configuration \
  "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"

aws s3api delete-bucket-policy --bucket reports-prod-2026

# replace the anonymous policy with one scoped to a specific role
aws s3api put-bucket-policy --bucket reports-prod-2026 --policy '{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "ReportingServiceReadOnly",
    "Effect": "Allow",
    "Principal": {"AWS": "arn:aws:iam::123456789012:role/ReportingServiceRole"},
    "Action": ["s3:GetObject"],
    "Resource": "arn:aws:s3:::reports-prod-2026/*"
  }]
}'
```

**Retest:**

```
$ curl -s -o /dev/null -w "%{http_code}\n" https://reports-prod-2026.s3.amazonaws.com/q4-financials.xlsx
403

$ aws s3api get-public-access-block --bucket reports-prod-2026 --query 'PublicAccessBlockConfiguration'
{
    "BlockPublicAcls": true,
    "IgnorePublicAcls": true,
    "BlockPublicPolicy": true,
    "RestrictPublicBuckets": true
}
```

Two things to note: the public-access block **prevents future public policies** but does not remove an existing one — that is why `delete-bucket-policy` is a separate step. And the replacement policy names a principal, an action, and a resource prefix; nothing is wildcarded.

## Part D — IAM audit

```bash
aws iam list-policies --scope Local --query 'Policies[].Arn' --output text | tr '\t' '\n' | while read p; do
  vid=$(aws iam get-policy --policy-arn "$p" --query 'Policy.DefaultVersionId' --output text)
  doc=$(aws iam get-policy-version --policy-arn "$p" --version-id "$vid" --query 'PolicyVersion.Document' --output json)
  echo "$doc" | grep -q '"Action": *"\*"' && echo "WILDCARD ACTION: $p"
  echo "$doc" | grep -q '"Resource": *"\*"' && echo "WILDCARD RESOURCE: $p"
done
```

**Output:**

```
WILDCARD ACTION: arn:aws:iam::123456789012:policy/AppRuntimePolicy
WILDCARD RESOURCE: arn:aws:iam::123456789012:policy/AppRuntimePolicy
WILDCARD ACTION: arn:aws:iam::123456789012:policy/LegacyDeployPolicy
WILDCARD RESOURCE: arn:aws:iam::123456789012:policy/LegacyDeployPolicy
```

The offending document:

```json
{
  "Version": "2012-10-17",
  "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
}
```

That is an administrator policy wearing an application name. Any code execution in the app — an SSRF, a dependency compromise, a leaked env var — becomes full account takeover.

## Part E — Harden the policy

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReadOwnTenantReports",
      "Effect": "Allow",
      "Action": ["s3:GetObject"],
      "Resource": "arn:aws:s3:::reports-prod-2026/tenant/${aws:PrincipalTag/tenant}/*"
    },
    {
      "Sid": "WriteAuditPrefixEncrypted",
      "Effect": "Allow",
      "Action": ["s3:PutObject"],
      "Resource": "arn:aws:s3:::reports-prod-2026/audit/*",
      "Condition": {"StringEquals": {"s3:x-amz-server-side-encryption": "AES256"}}
    },
    {
      "Sid": "DescribeOwnBucketOnly",
      "Effect": "Allow",
      "Action": ["s3:ListBucket"],
      "Resource": "arn:aws:s3:::reports-prod-2026",
      "Condition": {"StringLike": {"s3:prefix": ["tenant/${aws:PrincipalTag/tenant}/*"]}}
    }
  ]
}
```

Three properties make this least-privilege:

- **Named actions** — `s3:GetObject`, not `*`. No delete, no IAM, no other service.
- **Named resources with a tag condition** — a tenant can only read its own prefix, enforced by the policy engine rather than by application code.
- **A condition** — writes must be encrypted, so a misconfigured client cannot store plaintext.

**Retest:**

```
$ ... (wildcard scan)
(no output)

$ aws s3 cp test.txt s3://other-tenant-bucket/x.txt --profile app-role
upload failed: ... An error occurred (AccessDenied) when calling the PutObject operation
```

The empty wildcard scan plus a real `AccessDenied` on an out-of-scope action is the pass condition: the policy is restrictive *and* the app still works for its own resources.

## Audit record

```
Account:   123456789012 (sandbox)
Date:      2026-01-12

Findings
  F1  Public object read on reports-prod-2026        Critical
      evidence: anonymous GET -> 200; bucket policy Principal "*"
      fix: public-access block (4/4) + policy scoped to ReportingServiceRole
      retest: anonymous GET -> 403

  F2  IAM wildcard action + resource on AppRuntimePolicy   Critical
      evidence: policy document Action "*" Resource "*"
      fix: named actions, tenant-tag resource condition, encryption condition
      retest: wildcard scan empty; cross-tenant PutObject -> AccessDenied

  F3  assets-public-cdn block configured but all four flags false   High
      fix: enable all four; keep public read only via CloudFront OAC
      retest: direct S3 GET -> 403, CDN GET -> 200

Residual risk
  CloudTrail enabled in us-east-1 only. Attacker activity in other regions
  is unlogged. Action: enable organisation trail, all regions, log to a
  separate account. Owner: platform. Due: 2026-01-26.
```

## What this example demonstrates

- **Prove exposure, do not assert it.** A `200` from an unauthenticated request ends the debate that a configuration dump starts.
- **The public-access block is not a cleanup tool.** It blocks *new* public policies; existing ones must be deleted separately. Getting this wrong is why "we enabled the block and it is still public" happens.
- **Wildcards are the cloud's privilege escalation.** `Action: "*"` on an app role converts any app-level bug into account takeover.
- **Conditions are where least-privilege actually lives.** Named actions alone still let a tenant read another tenant's prefix; the tag condition is the control.
- **Residual risk belongs in the record.** F3's fix and the CloudTrail gap are both stated, with an owner and a date.
