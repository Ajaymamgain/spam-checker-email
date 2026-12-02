export type SourceMode = 'actual_send' | 'sample_send' | 'upload';

export type ProcessingStatus =
  | 'waiting_for_email'
  | 'queued'
  | 'scanning'
  | 'completed'
  | 'failed'
  | 'expired';

export type ReadinessDecision = 'hold' | 'incomplete' | 'review' | 'ready';

export type CheckStatus =
  | 'pass'
  | 'warn'
  | 'fail'
  | 'incomplete'
  | 'not_checked'
  | 'indeterminate';

export type ReputationMode = 'fixture' | 'disabled' | 'public_dnsbl' | 'dqs_live';

export type ActorRole = 'reviewer' | 'approver' | 'admin';

export interface SessionActor {
  id: string;
  name: string;
  email: string;
  role: ActorRole;
  organizationId: string;
  organizationName: string;
}

export type AuthVerdict = 'pass' | 'fail' | 'softfail' | 'neutral' | 'none' | 'temperror' | 'permerror' | 'unknown';

export type EvidenceProvenance =
  | 'trusted_ses_receipt'
  | 'unverified_uploaded_header'
  | 'current_local_scan'
  | 'live_dns_observation'
  | 'licensed_reputation_feed'
  | 'fixture_reputation_feed';

export interface AuthMechanismResult {
  mechanism: 'SPF' | 'DKIM' | 'DMARC';
  verdict: AuthVerdict;
  identity: string | null;
  source: string;
  provenance: EvidenceProvenance;
  timestamp: string;
  note?: string;
}

export interface SpamAssassinRuleHit {
  score: number;
  rule: string;
  description: string;
}

export interface SpamAssassinReport {
  status: CheckStatus;
  engineMode: 'spamd_tcp' | 'builtin_ruleset';
  engineVersion: string;
  configFingerprint: string;
  score: number | null;
  threshold: number;
  isSpam: boolean | null;
  rules: SpamAssassinRuleHit[];
  errorCode?: string;
  errorMessage?: string;
  scannedAt: string;
}

export type DomainRole =
  | 'visible_sender'
  | 'envelope_sender'
  | 'dkim_signer'
  | 'tracking_host'
  | 'primary_cta'
  | 'third_party_event_host'
  | 'image_host'
  | 'unsubscribe_host'
  | 'other_link';

export interface DomainInventoryItem {
  id: string;
  rawHostname: string;
  asciiHostname: string;
  isIdna: boolean;
  role: DomainRole;
  resourceType: 'link' | 'image' | 'stylesheet' | 'sender_header' | 'dkim_header' | 'plain_text_url';
  location: string;
  occurrences: number;
  strippedPathNotice: boolean;
  parseLimitation?: string;
}

export type ReputationLookupStatus =
  | 'listed'
  | 'not_listed'
  | 'timeout'
  | 'provider_error'
  | 'indeterminate'
  | 'not_checked';

export interface ReputationResult {
  target: string;
  targetType: 'domain' | 'ip';
  dataset: 'DBL' | 'ZEN' | 'ZRD';
  mode: ReputationMode;
  status: ReputationLookupStatus;
  returnCodes: string[];
  categories: string[];
  queryHost?: string;
  latencyMs: number;
  checkedAt: string;
  provenance: EvidenceProvenance;
  note?: string;
}

export interface FindingEvidence {
  source: string;
  provenance: EvidenceProvenance;
  detail: string;
  timestamp: string;
  dataset?: string;
  returnCode?: string;
}

export interface Finding {
  id: string;
  fingerprint: string;
  checkId: 'spamassassin' | 'receipt_auth' | 'domain_inventory' | 'reputation' | 'campaign_qa';
  severity: 'blocking' | 'warning' | 'info' | 'incomplete';
  title: string;
  resourceRole: DomainRole | 'message' | 'header';
  normalizedResource: string;
  evidence: FindingEvidence[];
  remediation: string;
  assignedOwner: string;
}

export interface CampaignQaSummary {
  unresolvedTokens: string[];
  hasVisibleUnsubscribe: boolean;
  hasListUnsubscribeHeader: boolean;
  hasListUnsubscribePostHeader: boolean;
  visibleSender: string | null;
  expectedSender: string | null;
  senderMatchesExpected: boolean | null;
  observedTrackingHosts: string[];
  expectedTrackingHost: string | null;
  trackingHostMatchesExpected: boolean | null;
  thirdPartyHosts: string[];
  remoteResourceCount: number;
}

export interface MessageSummary {
  subject: string;
  from: string;
  to: string;
  envelopeRecipient: string | null;
  envelopeMismatch: boolean;
  date: string | null;
  messageId: string | null;
  returnPath: string | null;
  marketoId: string | null;
  plainTextPreview: string;
  byteSize: number;
  sha256: string;
  mimeValid: boolean;
  mimeError?: string;
  historicalSpamHeader?: string | null;
}

export interface ReceiptRecord {
  id: string;
  runId: string;
  provider: 'ses_ap_southeast_1' | 'multipart_upload';
  providerReceiptId: string;
  sourceType: SourceMode;
  receivedAt: string;
  rawExpiryAt: string;
  rawObjectRef: string;
  sha256: string;
  byteSize: number;
  isPrimary: boolean;
  envelopeRecipient: string | null;
  sendingIp: string | null;
  trustedSesVerdicts?: {
    spf: AuthVerdict;
    dkim: AuthVerdict;
    dmarc: AuthVerdict;
    dkimDomain?: string;
    spfDomain?: string;
  };
}

export interface ScanRecord {
  id: string;
  runId: string;
  receiptId: string;
  startedAt: string;
  completedAt: string;
  policyVersion: string;
  reputationMode: ReputationMode;
  reputationRequiredByPolicy: boolean;
  scannerVersion: string;
  rulesetFingerprint: string;
  score: number | null;
  threshold: number;
  readiness: ReadinessDecision;
  missingEvidence: string[];
  checkStatuses: {
    spamassassin: CheckStatus;
    receiptAuth: CheckStatus;
    domainInventory: CheckStatus;
    reputation: CheckStatus;
    campaignQa: CheckStatus;
  };
  messageSummary: MessageSummary;
  authResults: AuthMechanismResult[];
  spamAssassin: SpamAssassinReport;
  domains: DomainInventoryItem[];
  reputationResults: ReputationResult[];
  campaignQa: CampaignQaSummary;
  findings: Finding[];
}

export interface ApprovalEvent {
  id: string;
  runId: string;
  scanId: string;
  action: 'approved' | 'revoked';
  campaignId: string;
  assetId: string;
  revisionId: string;
  variant: string;
  policyVersion: string;
  actorId: string;
  actorName: string;
  actorEmail: string;
  note: string;
  timestamp: string;
}

export interface QaRun {
  id: string;
  organizationId: string;
  sourceMode: SourceMode;
  platform: 'Marketo' | 'Outreach' | 'SES Direct' | 'Other';
  campaignId: string;
  campaignName: string;
  assetId: string;
  revisionId: string;
  variant: string;
  owner: string;
  expectedSender: string | null;
  expectedTrackingHost: string | null;
  testAddress: string | null;
  tokenHash: string | null;
  expiresAt: string;
  createdAt: string;
  updatedAt: string;
  processingStatus: ProcessingStatus;
  readiness: ReadinessDecision | null;
  activeScanId: string | null;
  duplicateSubmissionsCount: number;
  approvalStatus: 'unapproved' | 'approved' | 'revoked';
}

export interface QaRunDetailResponse {
  run: QaRun;
  primaryReceipt: ReceiptRecord | null;
  duplicateReceipts: ReceiptRecord[];
  activeScan: ScanRecord | null;
  approvals: ApprovalEvent[];
  currentApproval: ApprovalEvent | null;
  policyNote: string;
}

export interface RunComparisonResponse {
  targetRun: QaRun;
  baselineRun: QaRun;
  targetScan: ScanRecord | null;
  baselineScan: ScanRecord | null;
  scoreDelta: number | null;
  resolvedFindings: Finding[];
  newFindings: Finding[];
  persistentFindings: Finding[];
  settingDifferences: string[];
}

export interface IntelStatusResponse {
  spamassassin: {
    spamdConfigured: boolean;
    spamdHost: string;
    spamdPort: number;
    spamdReachable: boolean;
    engineVersion: string;
    threshold: number;
    protocol: string;
  };
  spamhaus: {
    defaultMode: ReputationMode;
    dqsConfigured: boolean;
    apiTokenConfigured: boolean;
    datasets: string[];
    dqsFormat: string;
    publicMirrorNote: string;
  };
  receivingDomain: string;
  maxUploadBytes: number;
  rawRetentionDays: number;
  policyVersion: string;
}

export interface LiveIntelLookupResponse {
  target: string;
  targetType: 'domain' | 'ip';
  mode: ReputationMode;
  reputation: ReputationResult[];
  dnsAuth?: {
    spfRecords: string[];
    dmarcRecords: string[];
    mxRecords: string[];
    checkedAt: string;
    note: string;
  };
}

export interface FixtureSummary {
  id: string;
  name: string;
  description: string;
  recommendedMode: SourceMode;
  campaignId: string;
  campaignName: string;
  assetId: string;
  revisionId: string;
  variant: string;
  expectedSender: string;
  expectedTrackingHost: string;
}

export interface VolumeDataPoint {
  timestamp: string;
  hourLabel: string;
  legitimate: number;
  blockedSpam: number;
  quarantinedReview: number;
  spamhausBlocks: number;
  spamassassinBlocks: number;
  blockRatePct: number;
}

export interface VolumeTelemetryResponse {
  updatedAt: string;
  windowHours: number;
  totals: {
    totalProcessed: number;
    legitimate: number;
    blockedSpam: number;
    quarantinedReview: number;
    blockRatePct: number;
    spamhausHits: number;
    spamassassinHits: number;
  };
  series: VolumeDataPoint[];
}

