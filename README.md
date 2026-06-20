# S3-KMS-Data-Protection-Audit

> Auditing S3 bucket security across a live AWS account, correcting a Block Public Access misconfiguration, closing a documentation gap between recorded and actual KMS encryption, and identifying a wildcard decrypt principal in a CloudTrail key policy — verified end-to-end with Amazon Macie. Built as part of a hands-on cloud security engineering roadmap.

---

## Overview

Week 11 shifts from network-level defense (Week 10) to data-level protection. Where Week 10 was about what traffic can reach the infrastructure, Week 11 is about what happens to the data once it's resting inside it — who can actually read it, what's encrypting it, and whether the protections documented months ago still match what's deployed today.

This week's audit started from a position of confidence — five buckets, all believed to be correctly configured. That confidence didn't survive first contact with the console. Account-level Block Public Access was found fully disabled. Two CloudTrail log buckets were running SSE-S3 despite Week 7's documentation explicitly recording SSE-KMS as configured. And the KMS key policy governing those same logs turned out to grant decrypt access to a wildcard account principal. This week's lab didn't simulate misconfigurations — a real audit on a real account surfaced real gaps.

---

## Architecture — The Access Control Hierarchy

```
Account-Level Block Public Access (BPA)
    ↓ enforcement ceiling — governs every bucket below, no exceptions
    │
    ├── geoffrey-website-2026 ───────────→ Scoped Exception → Public GetObject (static site)
    ├── geoffrey-iam-test-2026 ──────────→ Scoped Exception → Public GetObject (IAM lab + 2nd site)
    ├── atlas-cloudtrail-logs-* ─────────→ Fully Private → SSE-KMS
    ├── aws-cloudtrail-logs-*-af674d83 ──→ Fully Private → SSE-KMS
    └── do-not-delete-ssm-diagnosis ─────→ Fully Private → AWS-managed, pre-hardened

atlas-cloudtrail-key (KMS Customer-Managed Key)
    ├── Consumer: CloudTrail ─────→ Trail-level log file encryption (Week 7)
    ├── Consumer: S3 ─────────────→ Bucket default encryption (this week's fix)
    └── Key Policy: kms:Decrypt → Principal "AWS:*" ── flagged, Week 12 carry-forward
```

Account-level BPA sits above every bucket as a hard ceiling — bucket-level settings can only operate within whatever it allows, never beyond it. One KMS key now serves two consumers across the same security boundary. Two buckets carry deliberate, narrowly-scoped public exceptions; everything else is fully private.

---

## Services Deployed

### Amazon S3 — Block Public Access & Bucket Policy

S3 access control operates across four independent layers, and most real-world misconfigurations come from a gap between them, not a single broken setting.

| Layer | Scope | Role |
|---|---|---|
| Account-level BPA | Entire account | Hard ceiling — overrides every bucket-level setting below it |
| Bucket-level BPA | Single bucket | Can only loosen restrictions within what account-level BPA permits |
| Bucket Policy | Single bucket | Grants or denies access by principal, action, and condition |
| ACLs | Bucket or object | Legacy — disabled account-wide via bucket-owner-enforced ownership |

The account-level setting behaves the same way a Service Control Policy does at the org level: it defines the maximum possible permission boundary. Nothing below it — not a bucket policy, not an ACL — can exceed what it allows.

### AWS KMS — Key Management Service

KMS doesn't encrypt data directly — it encrypts the key that encrypts the data (envelope encryption). Every CMK ships with its own resource-based **key policy**, which takes precedence over IAM. An IAM policy granting `kms:Decrypt` does nothing unless the key policy independently grants the same principal access.

| Key Type | Who Controls It | Rotation |
|---|---|---|
| AWS Managed Key | AWS | Automatic, annual, no configuration |
| Customer Managed Key (CMK) | You | Automatic (annual) or manual, your choice |
| AWS Owned Key | AWS — fully invisible | N/A |

`atlas-cloudtrail-key` is a CMK, originally provisioned in Week 7 for CloudTrail log file encryption at the trail level. One key, multiple consumers — same security boundary, independently logged per service.

### Amazon Macie — Sensitive Data Discovery

Macie returns two distinct finding categories, and conflating them is a common misread of its output. **Policy findings** assess bucket configuration — public access, encryption status, external sharing — independent of what's stored inside. **Sensitive data findings** scan actual object content for PII, financial data, and credentials. A bucket can be perfectly locked down and still return a sensitive data finding if someone uploads the wrong file into it.

<p align="center">
  <img src="screenshots/06-macie-verification.png" width="650" alt="Macie account-wide summary across all 5 buckets">
</p>
<p align="center"><i>Macie summary across the full 5-bucket inventory — public access, encryption posture, and sharing status, evaluated independently of the manual audit.</i></p>

---

## Live Evidence — Real Findings From a Live Audit

### Finding 1 — Account-Level Block Public Access Disabled

All four account-level BPA settings were confirmed disabled on first check — new ACLs, existing ACLs, new public bucket policies, and cross-account public policy access were all unrestricted. With this ceiling absent, every bucket in the account depended entirely on its own individual policy to stay private, with no account-wide backstop in place.

**Fix applied:** two of the four settings were enabled — blocking public access via new and existing ACLs. The remaining two were deliberately left off, because `geoffrey-website-2026` and `geoffrey-iam-test-2026` both have a genuine requirement for public read access via bucket policy. Full enforcement would have overridden both bucket-level exceptions entirely, with no granular override available above the bucket level once those settings are enforced account-wide.

```
Before: Block all public access ......................... OFF (all 4 settings)
After:  Block new/existing public ACLs .................. ON
        Block new public bucket/access point policies ... OFF (deliberate)
        Block public/cross-account via any policy ....... OFF (deliberate)
```

<p align="center">
  <img src="screenshots/01-account-level-bpa.png" width="700" alt="Account-level Block Public Access settings, post-remediation">
</p>
<p align="center"><i>Account-level BPA following remediation — ACL-blocking enabled, public-policy-blocking deliberately left off. Partial enforcement, not an oversight.</i></p>

---

### Finding 2 — CloudTrail Buckets Using SSE-S3 Instead of Documented SSE-KMS

Both CloudTrail log delivery buckets were found using SSE-S3, despite Week 7 documentation specifically recording SSE-KMS as configured using `atlas-cloudtrail-key`. SSE-S3 gives zero audit visibility into who's encrypting or decrypting — AWS manages the keys entirely, no CloudTrail entry generated either way. SSE-KMS logs every `kms:Decrypt`, `kms:GenerateDataKey`, and `kms:DescribeKey` call. For the bucket holding the account's own audit trail, that gap in visibility mattered more than it would anywhere else.

**Fix applied:** default encryption on both buckets switched to SSE-KMS using the existing `atlas-cloudtrail-key`.

<p align="center">
  <img src="screenshots/02-cloudtrail-sse-kms.png" width="700" alt="CloudTrail bucket default encryption confirmed as SSE-KMS">
</p>
<p align="center"><i>Default encryption confirmed as SSE-KMS using atlas-cloudtrail-key, Bucket Keys enabled to reduce KMS call costs. Identical on both CloudTrail buckets.</i></p>

---

### Finding 3 — KMS Key Policy: Wildcard Decrypt Principal

Review of the `atlas-cloudtrail-key` policy surfaced a statement granting `kms:Decrypt` and `kms:ReEncryptFrom` to a wildcard account principal, gated only by an account-ID condition — not a named list of authorised roles or users:

```json
{
  "Sid": "Allow principals in the account to decrypt log files",
  "Effect": "Allow",
  "Principal": { "AWS": "*" },
  "Action": ["kms:Decrypt", "kms:ReEncryptFrom"],
  "Resource": "*",
  "Condition": {
    "StringEquals": { "kms:CallerAccount": "[account-id]" },
    "StringLike": { "kms:EncryptionContext:aws:cloudtrail:arn": "arn:aws:cloudtrail:*:[account-id]:trail/*" }
  }
}
```

This is AWS's own default key policy template, auto-generated during CloudTrail trail setup — not a manual misconfiguration. But this account intentionally maintains a zero-policy IAM test identity (`atlas-attacker`) for ongoing privilege escalation lab work, and the key policy provides no second layer of restriction beyond "anywhere in this account." If that identity — or any future test user — is ever granted `kms:Decrypt` in its own IAM policy, even temporarily, this key policy already permits it through.

**Disposition:** documented as an accepted risk, not remediated this week. Exploitation requires a second, independent precondition that doesn't exist today. The fix — replacing the wildcard with an explicit principal list — is scoped and scheduled for Week 12, alongside the GuardDuty/CloudTrail correlation work planned for that phase.

<p align="center">
  <img src="screenshots/03-kms-key-policy-wildcard.png" width="700" alt="KMS key policy showing wildcard AWS principal on decrypt statements">
</p>
<p align="center"><i>Key policy statement granting kms:Decrypt to Principal "AWS": "*", scoped only by account-ID and encryption-context conditions.</i></p>

---

### Verified — Scoped Public Exceptions Confirmed Correct

Two buckets in this account are intentionally public, and confirming that distinction is as much a part of this audit as the findings above. `geoffrey-website-2026` and `geoffrey-iam-test-2026` both carry a scoped bucket-level BPA exception — ACL-blocking enabled, policy-blocking disabled — paired with a bucket policy granting `s3:GetObject` only, no write, no delete, no list:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "PublicReadGetObject",
      "Effect": "Allow",
      "Principal": "*",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::geoffrey-website-2026/*"
    }
  ]
}
```

<p align="center">
  <img src="screenshots/04-scoped-bucket-bpa.png" width="650" alt="Scoped bucket-level Block Public Access exception">
</p>
<p align="center"><i>Bucket-level BPA exception, confirmed identical on both public buckets.</i></p>

<p align="center">
  <img src="screenshots/05-scoped-bucket-policy.png" width="650" alt="Bucket policy scoped to GetObject only">
</p>
<p align="center"><i>Bucket policy scoped strictly to s3:GetObject on /* — no broader grant present.</i></p>

The fifth bucket, `do-not-delete-ssm-diagnosis`, is AWS-managed for SSM Session Manager diagnostics. Full BPA enabled, bucket-owner-enforced, versioned, with a policy denying both non-TLS requests and legacy (non-SigV4) request signing. No changes required.

---

## Account BPA vs Bucket Policy vs KMS Key Policy — The Complete Access Control Model

This audit relied on three separate, independently-evaluated control layers — no single one provides complete coverage on its own:

```
WHAT'S BEING DECIDED                  WHO ACTUALLY DECIDES IT
──────────────────────────────────────────────────────────────────
Can ANY bucket in the account         Account-level BPA ✅ (the ceiling)
ever be made public?                  Bucket policy ❌ (irrelevant if BPA blocks it)

Is THIS specific bucket public?       Bucket-level BPA ✅
                                       Bucket policy ✅ (only matters if BPA allows it)

Who can decrypt CloudTrail logs?      KMS key policy ✅ (primary, non-negotiable gate)
                                       IAM policy ❌ (powerless without key policy delegation)

Does sensitive data exist inside      Amazon Macie ✅ (content-level scan)
a bucket, regardless of its config?   Bucket policy ❌ (config only — blind to contents)
```

No single control answers all four questions. Account BPA governs eligibility, bucket policy governs intent, KMS key policy governs decryption independent of IAM, and Macie governs content — each one catching what the others structurally cannot see.

---

## Key Conceptual Anchors

- Account-level BPA is a ceiling, not a delegation mechanism — bucket-level settings can only operate within it, never above it, exactly like a Service Control Policy at the org level
- KMS key policies gate access independently of IAM — an IAM allow means nothing if the key policy doesn't also permit it
- SSE-S3 and SSE-KMS both encrypt at rest — only SSE-KMS logs every encrypt/decrypt call to CloudTrail, which matters most on the bucket holding your own audit trail
- Object Lock can be enabled retroactively on an existing, live bucket — provided versioning is enabled first or simultaneously. It does not require enablement at original bucket creation
- Documentation drift is itself a finding — Week 7 documented SSE-KMS; the account was actually running SSE-S3. What's recorded and what's deployed are two different things until verified
- A true positive with negligible real-world impact is not a false positive — Macie correctly flagged two public buckets that posed zero risk because of what they contained, and the two outcomes are not the same thing
- AWS's own default key policy templates aren't automatically appropriate for every threat model — especially an account that deliberately maintains an active, evolving red-team test identity

---

## AWS Services Used

- **Amazon S3** — Bucket-level and account-level Block Public Access, bucket policies, default encryption, versioning, Object Lock
- **AWS KMS** — Customer-managed key (CMK) review, key policy analysis, envelope encryption applied to CloudTrail buckets
- **Amazon Macie** — Sensitive data discovery and independent bucket security posture verification
- **AWS CloudTrail** — Audit log encryption target for the SSE-KMS remediation
- **AWS IAM** — Principal scoping reviewed across every bucket policy and the KMS key policy

---

## Part of the AWS Cloud Security Roadmap

This project is Week 11 of a structured 6-month AWS Cloud Security Engineering program.

| Week | Topic | Deliverable |
|---|---|---|
| 1 | Cloud Foundations, Shared Responsibility | [Cloud-Foundations-Shared-Responsibility-Model](https://github.com/Atlas-Ghostshell/Cloud-Foundations-Shared-Responsibility-Model) |
| 2 | VPC & Networking | [VPC-Networking-Fundamentals](https://github.com/Atlas-Ghostshell/VPC-Networking-Fundamentals) |
| 3 | IAM Deep Dive | [IAM-Least-Privilege-S3-Access-Control](https://github.com/Atlas-Ghostshell/IAM-Least-Privilege-S3-Access-Control) |
| 4 | Cloud Storage & S3 | [S3-Static-Website-Versioning-Data-Protection](https://github.com/Atlas-Ghostshell/S3-Static-Website-Versioning-Data-Protection) |
| 5 | EC2 Hardening & IMDSv2 | [Hardened-EC2-Web-Server](https://github.com/Atlas-Ghostshell/Hardened-EC2-Web-Server) |
| 6 | VPC Deep Dive — 3-Tier Architecture | [Secure-3-Tier-VPC-Architecture](https://github.com/Atlas-Ghostshell/Secure-3-Tier-VPC-Architecture) |
| 7 | CloudTrail, CloudWatch, Root Detection | [CloudTrail-CloudWatch-Root-Detection](https://github.com/Atlas-Ghostshell/CloudTrail-CloudWatch-Root-Detection) |
| 8 | GuardDuty, Security Hub, Inspector | [GuardDuty-SecurityHub-Inspector-ThreatDetection](https://github.com/Atlas-Ghostshell/GuardDuty-SecurityHub-Inspector-ThreatDetection) |
| 9 | IAM Privilege Escalation Lab | [IAM-Privilege-Escalation-Lab](https://github.com/Atlas-Ghostshell/IAM-Privilege-Escalation-Lab) |
| 10 | Network Security — WAF, Shield, VPC Flow Logs | [Network-Security-WAF-Shield-VPC-Flow-Logs](https://github.com/Atlas-Ghostshell/Network-Security-WAF-Shield-VPC-Flow-Logs) |
| **11** | **Data Protection — S3 Audit, KMS, Macie** | **This repository** |
| 12 | Threat Detection & IR — GuardDuty + CloudTrail Correlation | Coming soon |

---

*Geoffrey Muriuki Mwangi · [GitHub: Atlas-Ghostshell](https://github.com/Atlas-Ghostshell) · [LinkedIn](https://linkedin.com/in/geoffrey-muriuki-b4ba71306)*
