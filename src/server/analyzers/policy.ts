import crypto from 'node:crypto';
import type {
  CheckStatus,
  Finding,
  ReadinessDecision,
  ReceiptRecord,
  ReputationMode,
  ReputationResult,
  ScanRecord,
  SourceMode,
  SpamAssassinReport,
} from '../../shared/types.ts';
import type { ParsedEmailResult } from './emlParser.ts';

export const ACTIVE_POLICY_VERSION = 'zura-qa-policy-v1.2';

function makeFingerprint(parts: string[]): string {
  return crypto.createHash('sha256').update(parts.join('|')).digest('hex').slice(0, 16);
}

export function evaluateScanPolicy(params: {
  scanId: string;
  runId: string;
  receipt: ReceiptRecord;
  sourceMode: SourceMode;
  reputationMode: ReputationMode;
  owner: string;
  parsed: ParsedEmailResult;
  spamAssassin: SpamAssassinReport;
  reputationResults: ReputationResult[];
  startedAt: string;
}): ScanRecord {
  const {
    scanId,
    runId,
    receipt,
    sourceMode,
    reputationMode,
    owner,
    parsed,
    spamAssassin,
    reputationResults,
    startedAt,
  } = params;

  const completedAt = new Date().toISOString();
  const findings: Finding[] = [];
  const missingEvidence: string[] = [];
  const reputationRequiredByPolicy = sourceMode === 'actual_send';

  // 1. MIME validity check
  if (!parsed.messageSummary.mimeValid) {
    missingEvidence.push('Valid RFC 5322 / MIME message structure is required.');
    findings.push({
      id: `fnd-${findings.length + 1}`,
      fingerprint: makeFingerprint(['mime_invalid']),
      checkId: 'domain_inventory',
      severity: 'incomplete',
      title: 'Invalid or corrupted MIME structure',
      resourceRole: 'message',
      normalizedResource: receipt.rawObjectRef,
      evidence: [
        {
          source: 'MIME Parser',
          provenance: 'current_local_scan',
          detail: parsed.messageSummary.mimeError || 'Unable to parse headers and body.',
          timestamp: completedAt,
        },
      ],
      remediation: 'Export the original raw RFC 5322 .eml message and upload again.',
      assignedOwner: owner,
    });
  }

  // 2. Receipt Authentication Provenance & Verdicts
  let receiptAuthStatus: CheckStatus = 'pass';
  const spf = parsed.authResults.find((a) => a.mechanism === 'SPF');
  const dkim = parsed.authResults.find((a) => a.mechanism === 'DKIM');
  const dmarc = parsed.authResults.find((a) => a.mechanism === 'DMARC');

  if (sourceMode === 'upload') {
    receiptAuthStatus = 'incomplete';
    missingEvidence.push(
      'Production approval requires actual-send evidence from a trusted SES receipt (uploaded EML headers are unverified historical evidence).'
    );
    findings.push({
      id: `fnd-${findings.length + 1}`,
      fingerprint: makeFingerprint(['upload_unverified_auth']),
      checkId: 'receipt_auth',
      severity: 'incomplete',
      title: 'Uploaded EML authentication headers are unverified historical evidence',
      resourceRole: 'header',
      normalizedResource: 'Authentication-Results',
      evidence: [
        {
          source: 'EML Upload Intake',
          provenance: 'unverified_uploaded_header',
          detail: `Declared headers show SPF=${spf?.verdict ?? 'none'}, DKIM=${dkim?.verdict ?? 'none'}, DMARC=${dmarc?.verdict ?? 'none'}, but uploaded headers can be forged and do not prove SMTP delivery authentication.`,
          timestamp: receipt.receivedAt,
        },
      ],
      remediation:
        'Use upload runs for incident investigation only. Create an actual_send run and send to the generated QA address for production approval.',
      assignedOwner: owner,
    });
  } else {
    // Trusted SES receipt checks
    if (dmarc?.verdict === 'fail') {
      receiptAuthStatus = 'fail';
      findings.push({
        id: `fnd-${findings.length + 1}`,
        fingerprint: makeFingerprint(['ses_dmarc_fail', dmarc.identity || 'unknown']),
        checkId: 'receipt_auth',
        severity: sourceMode === 'actual_send' ? 'blocking' : 'warning',
        title: `Verified DMARC failure on ${dmarc.identity || 'sender domain'}`,
        resourceRole: 'visible_sender',
        normalizedResource: dmarc.identity || parsed.messageSummary.from,
        evidence: [
          {
            source: dmarc.source,
            provenance: 'trusted_ses_receipt',
            detail: 'Trusted SES ingress observed DMARC=fail (header From alignment failed).',
            timestamp: dmarc.timestamp,
          },
        ],
        remediation:
          'Verify DKIM signing domain (d=) or SPF Return-Path domain aligns with the visible From domain in Marketo/SES.',
        assignedOwner: 'Email Infrastructure',
      });
    }

    if (spf?.verdict === 'fail' || dkim?.verdict === 'fail') {
      const bothFailed = spf?.verdict === 'fail' && dkim?.verdict === 'fail';
      if (receiptAuthStatus !== 'fail') receiptAuthStatus = bothFailed ? 'fail' : 'warn';
      findings.push({
        id: `fnd-${findings.length + 1}`,
        fingerprint: makeFingerprint(['ses_spf_dkim_issue', spf?.verdict || '', dkim?.verdict || '']),
        checkId: 'receipt_auth',
        severity: bothFailed && sourceMode === 'actual_send' ? 'blocking' : 'warning',
        title: `Authentication issue observed on SES receipt (SPF=${spf?.verdict}, DKIM=${dkim?.verdict})`,
        resourceRole: 'envelope_sender',
        normalizedResource: spf?.identity || dkim?.identity || 'sender',
        evidence: [
          {
            source: 'AWS SES Receipt (ap-southeast-1)',
            provenance: 'trusted_ses_receipt',
            detail: `SPF verdict: ${spf?.verdict} (${spf?.identity || 'n/a'}) · DKIM verdict: ${dkim?.verdict} (${dkim?.identity || 'n/a'}).`,
            timestamp: receipt.receivedAt,
          },
        ],
        remediation: 'Confirm SPF include records and active Marketo DKIM key selector in DNS.',
        assignedOwner: 'Email Infrastructure',
      });
    }
  }

  // 3. Historical X-Spam-Status check for unknown triggering domain (Spec Section 4)
  if (
    sourceMode === 'upload' &&
    parsed.messageSummary.historicalSpamHeader &&
    /URIBL_DBL/i.test(parsed.messageSummary.historicalSpamHeader)
  ) {
    const anyCurrentListed = reputationResults.some((r) => r.status === 'listed');
    findings.push({
      id: `fnd-${findings.length + 1}`,
      fingerprint: makeFingerprint(['historical_uribl_dbl_unknown']),
      checkId: 'reputation',
      severity: 'info',
      title: 'Original triggering domain unknown (historical URIBL_DBL hit in uploaded header)',
      resourceRole: 'header',
      normalizedResource: 'X-Spam-Status',
      evidence: [
        {
          source: 'Uploaded Original X-Spam-Status Header',
          provenance: 'unverified_uploaded_header',
          detail: `Original receiver recorded URIBL_DBL hit without identifying the triggering domain. ${
            anyCurrentListed
              ? 'Current reputation checks were executed independently with their own timestamps.'
              : 'Current reputation lookup did not reproduce a listing; never infer a historical trigger from a later lookup.'
          }`,
          timestamp: receipt.receivedAt,
        },
      ],
      remediation:
        'Inspect the Domain Inventory below and verify current Spamhaus DBL lookup timestamps separately from the original receiver header.',
      assignedOwner: owner,
    });
  }

  // 4. Reputation & SpamAssassin URIBL Deduplication (Spec Section 4)
  // "Treat the same reputation finding from two sources as one issue with multiple evidence entries."
  let reputationStatus: CheckStatus = 'pass';

  if (reputationMode === 'disabled') {
    reputationStatus = 'not_checked';
    if (reputationRequiredByPolicy) {
      missingEvidence.push(
        'Spamhaus reputation feed is currently disabled (Not checked), which is required for actual-send production approval under active policy.'
      );
    }
  } else {
    const listedItems = reputationResults.filter((r) => r.status === 'listed');
    const indeterminateItems = reputationResults.filter(
      (r) => r.status === 'timeout' || r.status === 'provider_error' || r.status === 'indeterminate'
    );

    if (listedItems.length > 0) {
      reputationStatus = 'fail';
      for (const item of listedItems) {
        const domainInfo = parsed.domains.find((d) => d.asciiHostname === item.target);
        const role = domainInfo?.role || (item.targetType === 'ip' ? 'envelope_sender' : 'other_link');
        const isBlockingRole =
          role === 'primary_cta' ||
          role === 'third_party_event_host' ||
          role === 'visible_sender' ||
          role === 'tracking_host' ||
          role === 'envelope_sender';

        // Correlate matching SpamAssassin URIBL/RCVD_IN_ZEN rules into the same finding
        const matchingSaRules = spamAssassin.rules.filter(
          (r) =>
            (r.rule.startsWith('URIBL_DBL') || r.rule === 'RCVD_IN_ZEN') &&
            r.description.toLowerCase().includes(item.target.toLowerCase())
        );

        const evidenceEntries: Finding['evidence'] = [
          {
            source: `Spamhaus ${item.dataset} (${item.mode})`,
            provenance: item.provenance,
            detail: `Listed: ${item.categories.join('; ')} (return code ${item.returnCodes.join(', ')})`,
            timestamp: item.checkedAt,
            dataset: item.dataset,
            returnCode: item.returnCodes.join(', '),
          },
        ];

        for (const saRule of matchingSaRules) {
          evidenceEntries.push({
            source: `SpamAssassin (${saRule.rule})`,
            provenance: 'current_local_scan',
            detail: `Rule ${saRule.rule} (+${saRule.score.toFixed(1)} pts): ${saRule.description}`,
            timestamp: spamAssassin.scannedAt,
          });
        }

        findings.push({
          id: `fnd-${findings.length + 1}`,
          fingerprint: makeFingerprint(['reputation_listed', item.dataset, item.target]),
          checkId: 'reputation',
          severity: isBlockingRole ? 'blocking' : 'warning',
          title: `Spamhaus ${item.dataset} listing on ${item.target} (${item.categories[0] || 'Listed'})`,
          resourceRole: role,
          normalizedResource: item.target,
          evidence: evidenceEntries,
          remediation:
            role === 'third_party_event_host' || role === 'primary_cta'
              ? `Replace the listed ${role.replace(/_/g, ' ')} domain (${item.target}) with a verified Zura-controlled or clean partner domain and retest.`
              : `Investigate Spamhaus ${item.dataset} delisting or remove references to ${item.target} before campaign send.`,
          assignedOwner: role === 'envelope_sender' ? 'Email Infrastructure' : owner,
        });
      }
    }

    if (indeterminateItems.length > 0) {
      if (reputationStatus !== 'fail') reputationStatus = 'indeterminate';
      for (const item of indeterminateItems) {
        missingEvidence.push(
          `Spamhaus ${item.dataset} check for ${item.target} returned ${item.status} (indeterminate).`
        );
        findings.push({
          id: `fnd-${findings.length + 1}`,
          fingerprint: makeFingerprint(['reputation_indeterminate', item.dataset, item.target]),
          checkId: 'reputation',
          severity: 'incomplete',
          title: `Indeterminate Spamhaus ${item.dataset} lookup for ${item.target} (${item.status})`,
          resourceRole: 'other_link',
          normalizedResource: item.target,
          evidence: [
            {
              source: `Spamhaus ${item.dataset} (${item.mode})`,
              provenance: item.provenance,
              detail: item.note || `Lookup returned ${item.status} with codes: ${item.returnCodes.join(', ') || 'none'}.`,
              timestamp: item.checkedAt,
              dataset: item.dataset,
              returnCode: item.returnCodes.join(', ') || undefined,
            },
          ],
          remediation:
            'Verify private recursive resolver or Spamhaus DQS key configuration and re-run scan. Indeterminate reputation checks cannot earn Ready status.',
          assignedOwner: 'Email Infrastructure',
        });
      }
    }
  }

  // 5. SpamAssassin Score & Engine Status
  if (spamAssassin.status === 'incomplete') {
    missingEvidence.push(
      `SpamAssassin scan incomplete (${spamAssassin.errorCode || 'ENGINE_ERROR'}): ${spamAssassin.errorMessage || 'Unavailable'}`
    );
    findings.push({
      id: `fnd-${findings.length + 1}`,
      fingerprint: makeFingerprint(['sa_engine_incomplete', spamAssassin.errorCode || 'err']),
      checkId: 'spamassassin',
      severity: 'incomplete',
      title: `SpamAssassin engine incomplete (${spamAssassin.errorCode || 'ERROR'})`,
      resourceRole: 'message',
      normalizedResource: spamAssassin.engineVersion,
      evidence: [
        {
          source: spamAssassin.engineVersion,
          provenance: 'current_local_scan',
          detail: spamAssassin.errorMessage || 'Scanner failed to produce a valid diagnostic report.',
          timestamp: spamAssassin.scannedAt,
        },
      ],
      remediation: 'Inspect private spamd daemon health and message size/timeout settings, then create a new retest run.',
      assignedOwner: 'Email Infrastructure',
    });
  } else if (spamAssassin.score !== null && spamAssassin.score >= spamAssassin.threshold) {
    findings.push({
      id: `fnd-${findings.length + 1}`,
      fingerprint: makeFingerprint(['sa_threshold_exceeded']),
      checkId: 'spamassassin',
      severity: 'warning',
      title: `SpamAssassin score ${spamAssassin.score.toFixed(1)} exceeds threshold ${spamAssassin.threshold.toFixed(1)}`,
      resourceRole: 'message',
      normalizedResource: `Score ${spamAssassin.score.toFixed(1)} / ${spamAssassin.threshold.toFixed(1)}`,
      evidence: [
        {
          source: spamAssassin.engineVersion,
          provenance: 'current_local_scan',
          detail: `Top triggered rules: ${spamAssassin.rules
            .filter((r) => r.score > 0)
            .slice(0, 4)
            .map((r) => `${r.rule} (+${r.score.toFixed(1)})`)
            .join(', ')}`,
          timestamp: spamAssassin.scannedAt,
        },
      ],
      remediation: 'Review high-scoring rules in the SpamAssassin breakdown below and resolve content or domain triggers.',
      assignedOwner: owner,
    });
  }

  // 6. Domain Inventory limitations
  let domainInventoryStatus: CheckStatus = parsed.messageSummary.mimeValid ? 'pass' : 'incomplete';
  if (parsed.parseLimitations.length > 0) {
    domainInventoryStatus = 'warn';
    findings.push({
      id: `fnd-${findings.length + 1}`,
      fingerprint: makeFingerprint(['domain_parse_limitations']),
      checkId: 'domain_inventory',
      severity: 'warning',
      title: `Domain parser recorded ${parsed.parseLimitations.length} URL/hostname limitation(s)`,
      resourceRole: 'message',
      normalizedResource: 'HTML / Text links',
      evidence: [
        {
          source: 'Domain Inventory Extractor',
          provenance: 'current_local_scan',
          detail: parsed.parseLimitations.slice(0, 3).join(' · '),
          timestamp: completedAt,
        },
      ],
      remediation: 'Check malformed href/src attributes in the Marketo email template.',
      assignedOwner: owner,
    });
  }

  // 7. Campaign QA checks
  let campaignQaStatus: CheckStatus = 'pass';

  if (parsed.campaignQa.unresolvedTokens.length > 0) {
    campaignQaStatus = 'warn';
    findings.push({
      id: `fnd-${findings.length + 1}`,
      fingerprint: makeFingerprint(['campaign_unresolved_tokens', ...parsed.campaignQa.unresolvedTokens.sort()]),
      checkId: 'campaign_qa',
      severity: 'warning',
      title: `Unresolved personalization token(s) found (${parsed.campaignQa.unresolvedTokens.join(', ')})`,
      resourceRole: 'message',
      normalizedResource: parsed.campaignQa.unresolvedTokens.join(', '),
      evidence: [
        {
          source: 'Campaign QA Validator',
          provenance: 'current_local_scan',
          detail: `User-facing email body or subject contains unresolved template token(s): ${parsed.campaignQa.unresolvedTokens.join(', ')}.`,
          timestamp: completedAt,
        },
      ],
      remediation: 'Populate the missing Marketo Program My-Token or lead fallback value and send a new revision.',
      assignedOwner: owner,
    });
  }

  if (parsed.campaignQa.senderMatchesExpected === false) {
    campaignQaStatus = 'warn';
    findings.push({
      id: `fnd-${findings.length + 1}`,
      fingerprint: makeFingerprint(['campaign_sender_mismatch', parsed.campaignQa.expectedSender || '']),
      checkId: 'campaign_qa',
      severity: 'warning',
      title: `Visible sender does not match expected sender (${parsed.campaignQa.expectedSender})`,
      resourceRole: 'visible_sender',
      normalizedResource: parsed.campaignQa.visibleSender || 'unknown',
      evidence: [
        {
          source: 'Campaign QA Validator',
          provenance: 'current_local_scan',
          detail: `Observed From: ${parsed.campaignQa.visibleSender}, expected: ${parsed.campaignQa.expectedSender}.`,
          timestamp: completedAt,
        },
      ],
      remediation: 'Update the Marketo email From Address setting to match the approved campaign sender.',
      assignedOwner: owner,
    });
  }

  if (parsed.campaignQa.trackingHostMatchesExpected === false) {
    campaignQaStatus = 'warn';
    findings.push({
      id: `fnd-${findings.length + 1}`,
      fingerprint: makeFingerprint(['campaign_tracking_mismatch', parsed.campaignQa.expectedTrackingHost || '']),
      checkId: 'campaign_qa',
      severity: 'warning',
      title: `Expected branded tracking host (${parsed.campaignQa.expectedTrackingHost}) not observed`,
      resourceRole: 'tracking_host',
      normalizedResource: parsed.campaignQa.observedTrackingHosts[0] || 'none observed',
      evidence: [
        {
          source: 'Campaign QA Validator',
          provenance: 'current_local_scan',
          detail: `Expected tracking host ${parsed.campaignQa.expectedTrackingHost}. Observed tracking hosts: ${
            parsed.campaignQa.observedTrackingHosts.join(', ') || 'none'
          }.${sourceMode === 'sample_send' ? ' Note: Marketo sample sends can alter link tracking behavior.' : ''}`,
          timestamp: completedAt,
        },
      ],
      remediation:
        sourceMode === 'sample_send'
          ? 'Run a controlled actual_send test to verify production Marketo link branding.'
          : 'Confirm Marketo CNAME tracking domain configuration for this workspace.',
      assignedOwner: owner,
    });
  }

  if (!parsed.campaignQa.hasVisibleUnsubscribe || !parsed.campaignQa.hasListUnsubscribeHeader) {
    campaignQaStatus = 'warn';
    findings.push({
      id: `fnd-${findings.length + 1}`,
      fingerprint: makeFingerprint(['campaign_unsubscribe_missing']),
      checkId: 'campaign_qa',
      severity: 'warning',
      title: 'Incomplete unsubscribe compliance (missing visible link or List-Unsubscribe header)',
      resourceRole: 'header',
      normalizedResource: 'List-Unsubscribe',
      evidence: [
        {
          source: 'Campaign QA Validator',
          provenance: 'current_local_scan',
          detail: `Visible unsubscribe text: ${parsed.campaignQa.hasVisibleUnsubscribe ? 'Present' : 'Missing'} · List-Unsubscribe header: ${
            parsed.campaignQa.hasListUnsubscribeHeader ? 'Present' : 'Missing'
          }.`,
          timestamp: completedAt,
        },
      ],
      remediation: 'Ensure Marketo operational/marketing footer includes a visible unsubscribe link and RFC 2369 List-Unsubscribe header.',
      assignedOwner: owner,
    });
  }

  if (sourceMode === 'sample_send') {
    missingEvidence.push(
      'Sample sends verify content and tokens only; production approval requires a controlled actual_send run.'
    );
  }

  // Versioned Readiness Priority Decision (Spec Section 4)
  // Priority 1: hold -> Priority 2: incomplete -> Priority 3: review -> Priority 4: ready
  const hasBlocking = findings.some((f) => f.severity === 'blocking');
  const hasIncomplete =
    findings.some((f) => f.severity === 'incomplete') ||
    missingEvidence.length > 0 ||
    spamAssassin.status === 'incomplete';
  const hasWarning = findings.some((f) => f.severity === 'warning');

  let readiness: ReadinessDecision;
  if (hasBlocking) {
    readiness = 'hold';
  } else if (hasIncomplete) {
    readiness = 'incomplete';
  } else if (hasWarning) {
    readiness = 'review';
  } else {
    readiness = 'ready';
  }

  return {
    id: scanId,
    runId,
    receiptId: receipt.id,
    startedAt,
    completedAt,
    policyVersion: ACTIVE_POLICY_VERSION,
    reputationMode,
    reputationRequiredByPolicy,
    scannerVersion: spamAssassin.engineVersion,
    rulesetFingerprint: spamAssassin.configFingerprint,
    score: spamAssassin.score,
    threshold: spamAssassin.threshold,
    readiness,
    missingEvidence,
    checkStatuses: {
      spamassassin: spamAssassin.status,
      receiptAuth: receiptAuthStatus,
      domainInventory: domainInventoryStatus,
      reputation: reputationStatus,
      campaignQa: campaignQaStatus,
    },
    messageSummary: parsed.messageSummary,
    authResults: parsed.authResults,
    spamAssassin,
    domains: parsed.domains,
    reputationResults,
    campaignQa: parsed.campaignQa,
    findings,
  };
}
