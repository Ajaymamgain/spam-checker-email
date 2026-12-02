# Zura Email QA — Production Technical Specification

**Version:** 1.0 · **Date:** 1 December 2026 · **Audience:** Developer and Marketing Operations owner

## 1. Build brief

Build an internal web application that analyzes actual campaign test emails and original EML uploads. For each scan, show the email authentication observed during receipt, SpamAssassin’s local rules and scores, and the reputation status of relevant domains when a licensed provider is configured. Tie evidence to a campaign, asset revision, and variant so an owner can fix an issue, retest, and approve the corrected version.

**First acceptance scenario:** A marketer sends an event invitation from Marketo to a generated test address. The report identifies the visible sender, observed authentication, branded tracking host, and any third-party event host present in the message. The marketer fixes an issue, sends a new revision to the test address issued for that revision, compares the reports, and records approval.

### Release scope

| Deliver in v1 | Subsequent releases |
|---|---|
| Single organization with authenticated team access | Client workspaces, usage quotas, customer billing |
| Generated test address and original EML upload | Gmail and Outlook seed mailbox observations |
| SpamAssassin, trusted receipt authentication and domain inventory | Additional scanning engines and automated incident monitoring |
| Optional licensed Spamhaus reputation adapter | Customer-facing reputation reports subject to licensing |
| Manual Marketo campaign metadata, comparisons and approvals | Read-only Marketo connector, Salesforce campaign status and Slack notifications |

**Initial sizing:** 1,000 QA messages/month, 5 concurrent arrivals as an initial load-test target, 5 MiB maximum per message, 7-day raw-message retention, 90-day redacted report retention. These are proposed defaults. Approval is an internal record in v1. Campaign scheduling and execution remain in Marketo or the sending platform.

## 2. Architecture and repository

Use TypeScript, Fastify, React, PostgreSQL, private SpamAssassin/spamd, and Docker Compose on a Singapore Linux VPS. Use AWS SES inbound email, private S3, SNS and SQS in Singapore. Manage AWS infrastructure with Terraform or equivalent infrastructure as code. Use the organization’s existing OIDC identity provider for login.

```mermaid
flowchart TD
  A["Marketo or outreach test send"] --> B["SES receipt rule"]
  B --> C["Private S3 raw message"]
  B --> D["SNS receipt metadata"]
  D --> E["SQS and dead-letter queue"]
  F["EML upload via API"] --> C
  F --> G["PostgreSQL job"]
  C --> H["Analysis worker"]
  E --> H
  G --> H
  H --> I["Private SpamAssassin"]
  H --> J["Licensed reputation adapter"]
  H --> K["PostgreSQL findings and approvals"]
  K --> L["Fastify API and React dashboard"]
```

Suggested layout:

```text
apps/web/                 Report, run setup, comparison and approval
apps/api/                 Authentication, run and upload endpoints
apps/worker/              Queue intake, parsing, orchestration and retries
packages/contracts/       Request/response schemas and state types
packages/analysis/        Check adapters, evidence mapping and policy evaluation
db/migrations/            Schema and constraints
infra/aws/                SES, S3, SNS, SQS and IAM
infra/compose/            API, worker, PostgreSQL, proxy and private scanner
fixtures/                 Synthetic EML and provider response fixtures
docs/runbooks/            Deployment, replay, rollback and restore
```

## 3. Implement the receipt and scan pipeline

1. Create a run for one campaign asset revision and variant. Generate a lowercase random address token with at least 128 bits of entropy. Use addresses such as `run-<token>@qa.zuradigital.com`. Store the token hash and expiry (24 hours by default). Use the envelope recipient from trusted SES receipt metadata to match a run, including BCC sends. The visible To header is display data.
2. Verify the receiving subdomain and configure its MX for SES in `ap-southeast-1`. Apply a domain-scoped rule with an S3 action and SNS receipt notification. Wire SNS to a restricted SQS queue with a dead-letter queue. In staging, confirm that the selected action exposes the expected raw object pointer, recipient list and authentication verdicts. Unknown recipients are discarded from application processing. Use bucket lifecycle and monitor unexpected inbound volume because the domain rule may still capture those messages.
3. Validate the notification shape and expected source. Retrieve raw bytes from the configured bucket and prefix. Enforce the size cap before parsing. Persist trusted metadata, receipt ID, content hash, and raw object reference. Create the durable analysis job in the same database transaction as the receipt. Acknowledge SQS only after that transaction commits. Use a unique constraint on provider plus receipt ID and make repeated notifications return the existing result.
4. Accept an authenticated multipart EML upload against an existing run. Write to the private upload prefix and create a stored receipt and job. Hash the actual bytes before parsing. Use an idempotency key scoped to the run and caller. For duplicate keys with different bytes, return a conflict. Let lifecycle rules remove orphan objects if the database step fails.
5. Claim durable jobs with a database lease. Limit worker concurrency initially to two and tune from measured CPU and RAM use. Persist attempts and retry time. Retry transient errors with backoff and jitter up to three attempts. Use the lease identifier when publishing results so an expired worker cannot overwrite a newer result. Save final results and readiness in a transaction.
6. Preserve one primary receipt per run for comparison and approval. Additional distinct emails to the same address should be recorded as duplicate submissions and visible to the operator. Create a new run for each retest. Preserve a server-side history of approvals and their evidence.

## 4. Analysis contracts and campaign decisions

| Check | Inputs and evidence | Failure behavior |
|---|---|---|
| SpamAssassin | Scan original bytes using a dedicated `spamd` instance and the diagnostic `spamc -R` output. Record rule names, available weights, total score, configured threshold, engine version and configuration fingerprint. Disable safe fallback for the diagnostic client. Treat invalid output as an engine error. | Timeout, over-limit message or scan error produces an incomplete engine check. |
| Receipt authentication | Use SES metadata for SPF, DKIM and DMARC verdicts. Record the original verdict plus source and timestamp. Capture validated identities only where evidence supports them. | For uploads, preserve declared headers as historical evidence with provenance marked unverified unless independently established. A configured DNS record alone does not establish authentication for the message. |
| Domain inventory | Parse HTML links and external resources plus plain text links. Retain normalized hostname, resource type and location. Include sender identities separately when available. Strip paths, query strings and fragments from persistent link findings by default. Convert Unicode hostnames to ASCII for lookup and preserve role attribution. | If a domain or URL cannot be parsed, record the limitation. Keep the observed tracking hostname even when the ultimate destination is unavailable. |
| Reputation | Use a provider adapter with dataset-specific lookup rules, return-code mapping, timeout, bounded concurrency and provider-permitted caching. DBL accepts domain inputs. IP reputation, if enabled, requires a verified sending IP and a suitable dataset. | Distinguish listed, not listed, timeout, provider error and not checked. Treat access errors and unknown return codes as indeterminate. |
| Campaign QA | Unresolved user-facing tokens, visible unsubscribe and relevant headers where policy applies, intended sender, and expected tracking host where provided. | Record missing information explicitly. Evaluate only the policies applicable to the campaign type. |

Keep live Spamhaus checks disabled until the agreed subscription covers outbound campaign QA. Audit scanner configuration for default external checks as well as the application adapter. Use provider fixtures in development. When live access is enabled, store the dataset, lookup target, category and timestamp. Treat the same reputation finding from two sources as one issue with multiple evidence entries. The report may show the engine’s published total alongside that issue. It should never invent a historical trigger domain from a current lookup.

Configure SpamAssassin in scan-only mode with automatic learning disabled, controlled DNS access, and HTTP redirect fetching disabled. Use a fixed executable and flags with input over stdin and a timeout. Update rules through a staged job that verifies updates, checks configuration and runs representative fixtures before deployment. Preserve the previous working ruleset for rollback.

For each check, distinguish the original receiver’s evidence, trusted observations from your SES receipt, and the current local scan. For example, if `URIBL_DBL_SPAM` exists in an uploaded original but no triggering host was supplied, display “Original triggering domain unknown.” A current reputation lookup has its own timestamp and result. Inbox placement requires an observation from the specific seed mailbox concerned.

Apply a versioned readiness policy. Keep processing status separate from readiness.

| Priority | Decision | Rule |
|---|---|---|
| 1 | `hold` | At least one confirmed blocking finding. Examples are a verified DMARC failure on a direct campaign test or a confirmed listed primary CTA domain under the configured policy. |
| 2 | `incomplete` | Required evidence missing or a required check unavailable. |
| 3 | `review` | A nonblocking finding needs interpretation, such as a configured SpamAssassin threshold hit or an unresolved token. |
| 4 | `ready` | Required evidence complete and no higher-priority decision applies. |

A confirmed hold still displays every incomplete check. When licensed reputation is disabled, show “Not checked” and state whether the active policy requires it. Set a policy that requires actual-send evidence for production approval. Use upload runs for investigation and sample runs for content QA. Record the policy version and approval actor and timestamp. Do not approve a different revision using an older run.

## 5. Data and API

| Entity | Minimum fields and constraints |
|---|---|
| `runs` | UUID, organization ID, source mode, platform, program/campaign ID, asset ID, revision ID, variant, owner, token hash, expires at, processing status, readiness, active scan ID |
| `receipts` | Run ID, provider and receipt ID with unique constraint, source type, received at, trusted metadata JSON, raw object reference, SHA-256, raw expiry |
| `jobs` | Receipt ID, operation, attempt, status, lease token and expiry, next eligible time, latest redacted error code |
| `scans` | Receipt ID, started/completed at, scanner/ruleset version, score, threshold, policy version, check statuses |
| `findings` | Scan ID, stable fingerprint, check ID, severity, resource role, normalized resource, typed evidence, remediation, assigned owner |
| `approvals` | Run and scan IDs, campaign revision and variant, policy version, actor and timestamp. Keep an audit trail of approvals and revocations. |

Add organization filters to every authenticated query. Store UTC timestamps and render in the user’s chosen time zone. Treat revision IDs as operator-supplied in v1. Approval is trustworthy only to the extent that the supplied ID identifies the tested asset. Allow a snapshot reference when available.

| Endpoint | Request and behavior |
|---|---|
| `POST /v1/runs` | JSON with source mode (`actual_send`, `sample_send`, or `upload`), platform, campaign ID, asset ID, revision ID and variant. Optionally accept expected sender and tracking host. Returns 201 with run ID and, for either send mode, a test address and expiry. |
| `POST /v1/runs/{id}/eml` | Multipart upload with idempotency key. Returns 202 after persisting the job. Return 413 for oversized uploads and 409 for key mismatch or an incompatible run mode. |
| `GET /v1/runs/{id}` | Returns processing status, readiness, report, applicable check statuses and current approval. |
| `GET /v1/runs` | Cursor pagination, filtering by campaign, owner and status. |
| `GET /v1/runs/{id}/compare?baseline={runId}` | Returns new, resolved and persistent findings and indicates differences in scan settings. Check access to both runs. |
| `POST /v1/runs/{id}/approve` | Accepts the expected scan ID. Require an approver role and current readiness. Use a transaction and return 409 if the scan changed or the run is ineligible. |

Processing states: `waiting_for_email`, `queued`, `scanning`, `completed`, `failed`, `expired`. A completed scan may be incomplete under the readiness policy. Avoid putting credentials, raw bodies, addresses or token-bearing URLs in application logs.

## 6. Operator workflow

1. Create a run with the Marketo program ID, asset ID, revision and variant. Select sample, controlled campaign send or incident upload.
2. Send a real campaign only to seeded internal test records for production-path approval. Exclude them from lead scoring, routing and reporting. Use Marketo sample sends for content and personalization QA. Sample tracking behavior can differ from normal sends.
3. Open the report. Show readiness and missing evidence at the top. List each finding with affected resource, evidence source, timestamp and suggested owner. Display links as inert text and use a text-only message summary.
4. Create and compare a retest after edits. Highlight fixed findings and show any differences in rules or policy. Approve the tested revision and variant.
5. Add Salesforce integration after the internal pilot. Map the Marketo program to a Salesforce Campaign and sync the latest QA report link, status, checked time and approved revision. Use a read-only Marketo connector initially if you need asset metadata. Keep send execution outside the connector.

## 7. Deployment and operations

- Deploy separate staging and production stacks with distinct receiving subdomains, queues, storage and credentials. Require OIDC sign-in, organization membership, and server-side role checks for scanning and approval. Apply API quotas and upload limits.
- Keep S3 private and encrypted with automatic raw-object expiry. Scope worker credentials to the configured queue and object prefixes. Put API behind TLS. Keep PostgreSQL and spamd on private networking. Disable remote browser loads and automatic link visits, including unsubscribe endpoints.
- Deploy immutable application images. Back up PostgreSQL off host, encrypt backup copies and test restore before launch. Use backward-compatible migrations so the prior application image can run after a rollback. A single VPS has a recovery window. Start with a proposed 24-hour database recovery point objective and four-hour recovery time objective, then validate both in a drill.
- Monitor queue age, dead-letter count, scan duration, engine errors, lookup error rate, inbound volume and backup age. Proposed pilot target is p95 under 60 seconds from accepted receipt or upload to a completed report at the stated load. Measure mailbox transit separately. Page or notify the owner for sustained delay or failed backups.
- Record a short runbook for retrying failed jobs, replaying dead-letter events, recovering from an expired raw object, rolling back configuration and restoring the database. Require the UI to show the raw message expiry time.

## 8. Build milestones and release acceptance

| Milestone | Estimate | Deliverable |
|---|---:|---|
| 1. Local analysis | 20–30 h | EML upload, versioned SpamAssassin report and MIME/domain inventory |
| 2. Email receipt | 20–30 h | Singapore SES pipeline, actual-send runs, duplicate event protection and replay |
| 3. Evidence and policy | 20–30 h | Trusted verdicts, licensed adapter interface, fixtures and decision policy |
| 4. Marketo workflow | 20–30 h | Campaign references and seed tests across representative variants |
| 5. Dashboard and approval | 20–30 h | Findings, comparison, expiry, approval history and role checks |
| 6. Hardening and pilot | 20–30 h | Backups, alerts, restore drill, deployment docs and ten real QA variants |

Release acceptance checklist:

- [ ] Receive and scan a controlled campaign send using the envelope recipient, even when To differs. Show auth verdicts from trusted SES metadata.
- [ ] Upload an EML with a forged authentication header. Present it as unverified historical evidence.
- [ ] Replay the same SNS/SQS event and verify one durable job and one report. Verify a worker restart after claim eventually completes the job.
- [ ] Simulate absent mail, invalid MIME, oversized upload, scanner timeout, and DNS/provider access errors. Confirm that none earns a Ready decision.
- [ ] Verify domain attribution with tracking host, third-party CTA, and image-host fixtures. Simulate a documented listing and distinguish it from a provider or resolver error.
- [ ] Compare two revisions and verify approval is tied to the exact scan and revision. Attempt approval as a user lacking the approver role and confirm rejection.
- [ ] Upload HTML with a remote resource. Confirm opening the report issues no request to that resource.
- [ ] Restore from backup in staging and verify access control, retention and replay. Record performance against the stated sizing assumptions.

## 9. Cost and decisions for the owner

| Item | Planning amount |
|---|---:|
| Infrastructure for one team | S$70–110/month budget, excluding Spamhaus, tax and exchange-rate variation |
| Implementation | 120–180 engineering hours, or S$9,600–14,400 at an illustrative S$80/hour |
| Initial maintenance | 3–6 hours/month, or S$240–480 at the same illustrative rate |
| Spamhaus commercial access | Vendor quote for intended outbound QA usage, query volume, peak rate and permitted customer-facing display |

The prior infrastructure estimate used a Singapore VPS at US$57.99/month and a US$5–20 allowance for storage, queue, backups and operating extras. Check the VPS price at checkout and include a small inbound SES usage line. Existing infrastructure can reduce incremental spend if the scanner has spare memory and CPU. The hosting budget assumes a single application server and excludes paid placement-testing services. Confirm the receiving subdomain, AWS account, VPS, identity provider, retention defaults and approval owner before production setup. The developer can build and test the pipeline with synthetic EML and fixture responses while the reputation quote is pending.

## Official references

- [AWS SES receiving endpoints and quotas](https://docs.aws.amazon.com/general/latest/gr/ses.html)
- [AWS SES inbound email and receipt rules](https://docs.aws.amazon.com/ses/latest/dg/receiving-email.html)
- [AWS SES pricing](https://aws.amazon.com/ses/pricing/)
- [Apache SpamAssassin spamc documentation](https://spamassassin.apache.org/full/4.0.x/doc/spamc.html)
- [Apache SpamAssassin rules update documentation](https://spamassassin.apache.org/full/4.0.x/doc/sa-update.html)
- [Spamhaus DBL and return codes](https://check.spamhaus.org/faqs/domain-blocklist/)
- [Spamhaus DQS integration](https://github.com/spamhaus/spamassassin-dqs)
- [Spamhaus commercial plugin pricing](https://www.spamhaus.com/data-access/spamassassin-plugin/)
- [Spamhaus public mirror terms](https://www.spamhaus.org/blocklists/dnsbl-fair-use-policy/)
- [Adobe Marketo sample sends](https://experienceleague.adobe.com/en/docs/marketo/using/product-docs/email-marketing/general/creating-an-email/send-a-sample-email)
- [Adobe Marketo tracking behavior](https://experienceleague.adobe.com/en/docs/marketo/using/product-docs/administration/email-setup/email-tracking-at-person-level)
- [Hetzner cloud price reference](https://docs.hetzner.com/general/infrastructure-and-availability/price-adjustment/)
