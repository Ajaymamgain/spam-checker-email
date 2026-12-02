import crypto from 'node:crypto';
import type {
  ActorRole,
  ApprovalEvent,
  QaRun,
  QaRunDetailResponse,
  ReceiptRecord,
  ReputationMode,
  RunComparisonResponse,
  ScanRecord,
  SessionActor,
  SourceMode,
  VolumeDataPoint,
  VolumeTelemetryResponse,
} from '../shared/types.ts';
import { parseEmlMessage } from './analyzers/emlParser.ts';
import { evaluateScanPolicy, ACTIVE_POLICY_VERSION } from './analyzers/policy.ts';
import { runSpamAssassinScan } from './analyzers/spamassassin.ts';
import { batchLookupReputation, getDefaultReputationMode } from './analyzers/spamhaus.ts';
import { SAMPLE_FIXTURES, getFixtureById } from './fixtures/sampleEmls.ts';

export const ACTORS: Record<ActorRole, SessionActor> = {
  reviewer: {
    id: 'usr-rev-01',
    name: 'Maya Chen',
    email: 'maya.chen@zuradigital.com',
    role: 'reviewer',
    organizationId: 'org-zura',
    organizationName: 'Zura Digital',
  },
  approver: {
    id: 'usr-app-02',
    name: 'David Lim',
    email: 'david.lim@zuradigital.com',
    role: 'approver',
    organizationId: 'org-zura',
    organizationName: 'Zura Digital',
  },
  admin: {
    id: 'usr-adm-03',
    name: 'Ajay Mamgain',
    email: 'ajay.mamgain@zuradigital.com',
    role: 'admin',
    organizationId: 'org-zura',
    organizationName: 'Zura Digital',
  },
};

export const RECEIVING_DOMAIN = (process.env.QA_RECEIVING_DOMAIN || 'qa.zuradigital.com').trim();
export const MAX_UPLOAD_BYTES = 10 * 1024 * 1024; // 10 MB

class EmailQaStore {
  private runs = new Map<string, QaRun>();
  private receipts = new Map<string, ReceiptRecord[]>();
  private scans = new Map<string, ScanRecord>();
  private approvals = new Map<string, ApprovalEvent[]>();
  private rawBuffers = new Map<string, Buffer>();
  private volumeSeries: VolumeDataPoint[] = [];
  private initialized = false;

  async init(): Promise<void> {
    if (this.initialized) return;
    this.initialized = true;
    this.seed24hVolumeSeries();
    await this.seedInitialRuns();
  }

  private seed24hVolumeSeries(): void {
    const now = new Date();
    now.setMinutes(0, 0, 0);
    const series: VolumeDataPoint[] = [];

    // Realistic hourly enterprise campaign & inbound gateway pattern over last 24 hours
    const baseProfile = [
      { leg: 420, spam: 64, rev: 18 },
      { leg: 380, spam: 71, rev: 15 },
      { leg: 340, spam: 89, rev: 14 },
      { leg: 310, spam: 112, rev: 21 },
      { leg: 355, spam: 94, rev: 19 },
      { leg: 490, spam: 78, rev: 24 },
      { leg: 680, spam: 105, rev: 31 },
      { leg: 920, spam: 142, rev: 38 },
      { leg: 1240, spam: 186, rev: 44 },
      { leg: 1490, spam: 234, rev: 52 },
      { leg: 1620, spam: 268, rev: 49 },
      { leg: 1540, spam: 210, rev: 41 },
      { leg: 1380, spam: 195, rev: 36 },
      { leg: 1460, spam: 248, rev: 47 },
      { leg: 1590, spam: 312, rev: 58 },
      { leg: 1710, spam: 276, rev: 51 },
      { leg: 1430, spam: 204, rev: 39 },
      { leg: 1180, spam: 168, rev: 34 },
      { leg: 960, spam: 139, rev: 29 },
      { leg: 810, spam: 124, rev: 25 },
      { leg: 720, spam: 118, rev: 22 },
      { leg: 640, spam: 134, rev: 26 },
      { leg: 590, spam: 146, rev: 28 },
      { leg: 685, spam: 162, rev: 31 },
    ];

    for (let i = 0; i < 24; i++) {
      const bucketDate = new Date(now.getTime() - (23 - i) * 3600 * 1000);
      const hh = String(bucketDate.getHours()).padStart(2, '0');
      const p = baseProfile[i];
      const spamhausBlocks = Math.round(p.spam * 0.62);
      const spamassassinBlocks = p.spam - spamhausBlocks;
      const total = p.leg + p.spam + p.rev;
      series.push({
        timestamp: bucketDate.toISOString(),
        hourLabel: `${hh}:00`,
        legitimate: p.leg,
        blockedSpam: p.spam,
        quarantinedReview: p.rev,
        spamhausBlocks,
        spamassassinBlocks,
        blockRatePct: Number(((p.spam / total) * 100).toFixed(1)),
      });
    }
    this.volumeSeries = series;
  }

  private recordScanIntoVolume(scan: ScanRecord): void {
    if (this.volumeSeries.length === 0) return;
    const latest = this.volumeSeries[this.volumeSeries.length - 1];
    const hasSpamhaus = scan.reputationResults.some((r) => r.status === 'listed');
    const hasHighSa = (scan.spamAssassin.score ?? 0) >= scan.spamAssassin.threshold;

    if (scan.readiness === 'hold') {
      latest.blockedSpam += 1;
      if (hasSpamhaus) latest.spamhausBlocks += 1;
      else if (hasHighSa) latest.spamassassinBlocks += 1;
      else latest.spamassassinBlocks += 1;
    } else if (scan.readiness === 'review' || scan.readiness === 'incomplete') {
      latest.quarantinedReview += 1;
    } else {
      latest.legitimate += 1;
    }
    const total = latest.legitimate + latest.blockedSpam + latest.quarantinedReview;
    latest.blockRatePct = total > 0 ? Number(((latest.blockedSpam / total) * 100).toFixed(1)) : 0;
  }

  getVolumeTelemetry(includeLiveTick = false): VolumeTelemetryResponse {
    if (includeLiveTick && this.volumeSeries.length > 0) {
      // Simulate realistic live gateway flow in the active current-hour bucket
      const latest = this.volumeSeries[this.volumeSeries.length - 1];
      const legDelta = 4 + Math.floor(Math.random() * 14);
      const spamDelta = 1 + Math.floor(Math.random() * 5);
      const revDelta = Math.random() > 0.65 ? 1 : 0;
      const shDelta = Math.round(spamDelta * 0.6);

      latest.legitimate += legDelta;
      latest.blockedSpam += spamDelta;
      latest.quarantinedReview += revDelta;
      latest.spamhausBlocks += shDelta;
      latest.spamassassinBlocks += spamDelta - shDelta;
      const total = latest.legitimate + latest.blockedSpam + latest.quarantinedReview;
      latest.blockRatePct = Number(((latest.blockedSpam / total) * 100).toFixed(1));
    }

    const totals = this.volumeSeries.reduce(
      (acc, pt) => {
        acc.legitimate += pt.legitimate;
        acc.blockedSpam += pt.blockedSpam;
        acc.quarantinedReview += pt.quarantinedReview;
        acc.spamhausHits += pt.spamhausBlocks;
        acc.spamassassinHits += pt.spamassassinBlocks;
        return acc;
      },
      {
        totalProcessed: 0,
        legitimate: 0,
        blockedSpam: 0,
        quarantinedReview: 0,
        blockRatePct: 0,
        spamhausHits: 0,
        spamassassinHits: 0,
      }
    );

    totals.totalProcessed = totals.legitimate + totals.blockedSpam + totals.quarantinedReview;
    totals.blockRatePct =
      totals.totalProcessed > 0
        ? Number(((totals.blockedSpam / totals.totalProcessed) * 100).toFixed(1))
        : 0;

    return {
      updatedAt: new Date().toISOString(),
      windowHours: 24,
      totals,
      series: this.volumeSeries.map((pt) => ({ ...pt })),
    };
  }

  private async seedInitialRuns(): Promise<void> {
    for (const fixture of SAMPLE_FIXTURES) {
      const run = this.createRun({
        sourceMode: fixture.recommendedMode,
        platform: fixture.id.includes('marketo') ? 'Marketo' : 'SES Direct',
        campaignId: fixture.campaignId,
        campaignName: fixture.campaignName,
        assetId: fixture.assetId,
        revisionId: fixture.revisionId,
        variant: fixture.variant,
        owner: 'Maya Chen',
        expectedSender: fixture.expectedSender,
        expectedTrackingHost: fixture.expectedTrackingHost,
      });

      await this.ingestMessage({
        runId: run.id,
        rawBuffer: Buffer.from(fixture.rawEml, 'utf8'),
        reputationMode: 'fixture',
        provider: fixture.recommendedMode === 'upload' ? 'multipart_upload' : 'ses_ap_southeast_1',
        sendingIp: fixture.defaultSendingIp,
        trustedSesVerdicts:
          fixture.recommendedMode === 'upload' ? undefined : fixture.defaultSesVerdicts,
      });
    }
  }

  createRun(input: {
    sourceMode: SourceMode;
    platform: QaRun['platform'];
    campaignId: string;
    campaignName: string;
    assetId: string;
    revisionId: string;
    variant: string;
    owner: string;
    expectedSender?: string | null;
    expectedTrackingHost?: string | null;
  }): QaRun {
    const id = `run-${crypto.randomBytes(4).toString('hex')}`;
    const now = new Date();
    const expiresAt = new Date(now.getTime() + 72 * 3600 * 1000).toISOString();
    const rawToken = crypto.randomBytes(6).toString('hex');
    const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex').slice(0, 16);
    const testAddress =
      input.sourceMode === 'upload' ? null : `run-${rawToken}@${RECEIVING_DOMAIN}`;

    const run: QaRun = {
      id,
      organizationId: 'org-zura',
      sourceMode: input.sourceMode,
      platform: input.platform,
      campaignId: input.campaignId.trim() || 'CAMP-UNSPECIFIED',
      campaignName: input.campaignName.trim() || 'Untitled Campaign QA',
      assetId: input.assetId.trim() || 'ASSET-01',
      revisionId: input.revisionId.trim() || 'rev-1',
      variant: input.variant.trim() || 'Default',
      owner: input.owner.trim() || 'Maya Chen',
      expectedSender: input.expectedSender?.trim() || null,
      expectedTrackingHost: input.expectedTrackingHost?.trim() || null,
      testAddress,
      tokenHash: input.sourceMode === 'upload' ? null : tokenHash,
      expiresAt,
      createdAt: now.toISOString(),
      updatedAt: now.toISOString(),
      processingStatus: 'waiting_for_email',
      readiness: null,
      activeScanId: null,
      duplicateSubmissionsCount: 0,
      approvalStatus: 'unapproved',
    };

    this.runs.set(id, run);
    this.receipts.set(id, []);
    this.approvals.set(id, []);
    return run;
  }

  async ingestMessage(params: {
    runId: string;
    rawBuffer: Buffer;
    reputationMode?: ReputationMode;
    provider?: ReceiptRecord['provider'];
    sendingIp?: string | null;
    trustedSesVerdicts?: ReceiptRecord['trustedSesVerdicts'];
    simulateFault?: 'timeout' | 'engine_error' | null;
  }): Promise<QaRunDetailResponse> {
    const run = this.runs.get(params.runId);
    if (!run) {
      throw new Error('QA run not found');
    }

    const startedAt = new Date().toISOString();
    const existingReceipts = this.receipts.get(run.id) || [];
    const isPrimary = existingReceipts.length === 0;
    const receiptId = `rcpt-${crypto.randomBytes(4).toString('hex')}`;
    const sha256 = crypto.createHash('sha256').update(params.rawBuffer).digest('hex');
    const receivedAt = new Date().toISOString();
    const rawExpiryAt = new Date(Date.now() + 7 * 24 * 3600 * 1000).toISOString();

    const provider: ReceiptRecord['provider'] =
      params.provider || (run.sourceMode === 'upload' ? 'multipart_upload' : 'ses_ap_southeast_1');

    const receipt: ReceiptRecord = {
      id: receiptId,
      runId: run.id,
      provider,
      providerReceiptId:
        provider === 'ses_ap_southeast_1'
          ? `ses-ap-se1-${crypto.randomBytes(6).toString('hex')}`
          : `upload-${crypto.randomBytes(6).toString('hex')}`,
      sourceType: run.sourceMode,
      receivedAt,
      rawExpiryAt,
      rawObjectRef: `s3://zura-email-qa-raw/${run.id}/${receiptId}.eml`,
      sha256,
      byteSize: params.rawBuffer.length,
      isPrimary,
      envelopeRecipient: run.testAddress,
      sendingIp: params.sendingIp || (provider === 'ses_ap_southeast_1' ? '199.15.214.18' : null),
      trustedSesVerdicts:
        provider === 'ses_ap_southeast_1'
          ? params.trustedSesVerdicts || {
              spf: 'pass',
              dkim: 'pass',
              dmarc: 'pass',
              dkimDomain: run.expectedSender?.split('@')[1] || 'zuradigital.com',
              spfDomain: 'em.zuradigital.com',
            }
          : undefined,
    };

    existingReceipts.push(receipt);
    this.receipts.set(run.id, existingReceipts);
    this.rawBuffers.set(receiptId, params.rawBuffer);

    if (!isPrimary) {
      run.duplicateSubmissionsCount = existingReceipts.length - 1;
      run.updatedAt = new Date().toISOString();
      return this.getRunDetail(run.id)!;
    }

    run.processingStatus = 'scanning';
    run.updatedAt = new Date().toISOString();

    const parsed = parseEmlMessage({
      rawBuffer: params.rawBuffer,
      sourceMode: run.sourceMode,
      receipt,
      expectedSender: run.expectedSender,
      expectedTrackingHost: run.expectedTrackingHost,
    });

    const reputationMode = params.reputationMode || getDefaultReputationMode();
    const extractedDomains = Array.from(new Set(parsed.domains.map((d) => d.asciiHostname)));

    const reputationResults = await batchLookupReputation({
      domains: extractedDomains,
      verifiedSendingIp: provider === 'ses_ap_southeast_1' ? receipt.sendingIp : null,
      mode: reputationMode,
    });

    const spamAssassin = await runSpamAssassinScan({
      rawBuffer: params.rawBuffer,
      parsed,
      reputationResults,
      simulateFault: params.simulateFault,
    });

    const scanId = `scan-${crypto.randomBytes(4).toString('hex')}`;
    const scanRecord = evaluateScanPolicy({
      scanId,
      runId: run.id,
      receipt,
      sourceMode: run.sourceMode,
      reputationMode,
      owner: run.owner,
      parsed,
      spamAssassin,
      reputationResults,
      startedAt,
    });

    this.scans.set(scanId, scanRecord);
    run.activeScanId = scanId;
    run.readiness = scanRecord.readiness;
    run.processingStatus = 'completed';
    run.updatedAt = new Date().toISOString();

    this.recordScanIntoVolume(scanRecord);

    return this.getRunDetail(run.id)!;
  }

  async rescanRun(
    runId: string,
    reputationMode: ReputationMode,
    simulateFault?: 'timeout' | 'engine_error' | null
  ): Promise<QaRunDetailResponse> {
    const run = this.runs.get(runId);
    if (!run) throw new Error('QA run not found');
    const receipts = this.receipts.get(runId) || [];
    const primary = receipts.find((r) => r.isPrimary);
    if (!primary) throw new Error('No ingested message available to rescan');
    const rawBuffer = this.rawBuffers.get(primary.id);
    if (!rawBuffer) throw new Error('Raw message retention expired');

    const startedAt = new Date().toISOString();
    const parsed = parseEmlMessage({
      rawBuffer,
      sourceMode: run.sourceMode,
      receipt: primary,
      expectedSender: run.expectedSender,
      expectedTrackingHost: run.expectedTrackingHost,
    });

    const extractedDomains = Array.from(new Set(parsed.domains.map((d) => d.asciiHostname)));
    const reputationResults = await batchLookupReputation({
      domains: extractedDomains,
      verifiedSendingIp: primary.provider === 'ses_ap_southeast_1' ? primary.sendingIp : null,
      mode: reputationMode,
    });

    const spamAssassin = await runSpamAssassinScan({
      rawBuffer,
      parsed,
      reputationResults,
      simulateFault,
    });

    const scanId = `scan-${crypto.randomBytes(4).toString('hex')}`;
    const scanRecord = evaluateScanPolicy({
      scanId,
      runId: run.id,
      receipt: primary,
      sourceMode: run.sourceMode,
      reputationMode,
      owner: run.owner,
      parsed,
      spamAssassin,
      reputationResults,
      startedAt,
    });

    this.scans.set(scanId, scanRecord);
    run.activeScanId = scanId;
    run.readiness = scanRecord.readiness;
    run.updatedAt = new Date().toISOString();

    // If previously approved and readiness drops from ready, mark revoked automatically
    if (run.approvalStatus === 'approved' && scanRecord.readiness !== 'ready') {
      run.approvalStatus = 'revoked';
    }

    this.recordScanIntoVolume(scanRecord);

    return this.getRunDetail(run.id)!;
  }

  listRuns(): QaRun[] {
    return Array.from(this.runs.values()).sort(
      (a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime()
    );
  }

  getRunDetail(runId: string): QaRunDetailResponse | null {
    const run = this.runs.get(runId);
    if (!run) return null;
    const allReceipts = this.receipts.get(runId) || [];
    const primaryReceipt = allReceipts.find((r) => r.isPrimary) || null;
    const duplicateReceipts = allReceipts.filter((r) => !r.isPrimary);
    const activeScan = run.activeScanId ? this.scans.get(run.activeScanId) || null : null;
    const approvals = this.approvals.get(runId) || [];
    const latestApproval = approvals.length > 0 ? approvals[approvals.length - 1] : null;
    const currentApproval =
      latestApproval && latestApproval.action === 'approved' ? latestApproval : null;

    let policyNote =
      'Production approval requires an actual_send run with Ready status (no blocking findings, no incomplete checks).';
    if (run.sourceMode === 'upload') {
      policyNote =
        'Upload mode is for incident investigation only. Declared headers are unverified historical evidence and cannot be approved for production send.';
    } else if (run.sourceMode === 'sample_send') {
      policyNote =
        'Sample send verifies content and personalization tokens. Run a controlled actual_send test for production approval.';
    } else if (activeScan?.readiness === 'ready') {
      policyNote =
        'All mandatory checks passed with verified SES receipt provenance. Eligible for gated production approval by an Approver or Admin.';
    }

    return {
      run,
      primaryReceipt,
      duplicateReceipts,
      activeScan,
      approvals,
      currentApproval,
      policyNote,
    };
  }

  approveRun(runId: string, actor: SessionActor, note: string): QaRunDetailResponse {
    if (actor.role !== 'approver' && actor.role !== 'admin') {
      throw new Error('Only Approver or Admin roles can approve a campaign QA run.');
    }
    const detail = this.getRunDetail(runId);
    if (!detail || !detail.activeScan) {
      throw new Error('Run has no completed scan to approve.');
    }
    if (detail.run.sourceMode !== 'actual_send') {
      throw new Error('Only actual_send runs with trusted SES receipts can be approved for production.');
    }
    if (detail.activeScan.readiness !== 'ready') {
      throw new Error(
        `Cannot approve a run with readiness "${detail.activeScan.readiness}". Resolve all blocking, incomplete, and review findings first.`
      );
    }

    const event: ApprovalEvent = {
      id: `appr-${crypto.randomBytes(4).toString('hex')}`,
      runId: detail.run.id,
      scanId: detail.activeScan.id,
      action: 'approved',
      campaignId: detail.run.campaignId,
      assetId: detail.run.assetId,
      revisionId: detail.run.revisionId,
      variant: detail.run.variant,
      policyVersion: ACTIVE_POLICY_VERSION,
      actorId: actor.id,
      actorName: actor.name,
      actorEmail: actor.email,
      note: note.trim() || 'Verified all SpamAssassin, Spamhaus, and authentication checks.',
      timestamp: new Date().toISOString(),
    };

    const list = this.approvals.get(runId) || [];
    list.push(event);
    this.approvals.set(runId, list);
    detail.run.approvalStatus = 'approved';
    detail.run.updatedAt = event.timestamp;

    return this.getRunDetail(runId)!;
  }

  revokeApproval(runId: string, actor: SessionActor, note: string): QaRunDetailResponse {
    if (actor.role !== 'approver' && actor.role !== 'admin') {
      throw new Error('Only Approver or Admin roles can revoke an approval.');
    }
    const detail = this.getRunDetail(runId);
    if (!detail || !detail.activeScan) {
      throw new Error('Run not found.');
    }

    const event: ApprovalEvent = {
      id: `appr-${crypto.randomBytes(4).toString('hex')}`,
      runId: detail.run.id,
      scanId: detail.activeScan.id,
      action: 'revoked',
      campaignId: detail.run.campaignId,
      assetId: detail.run.assetId,
      revisionId: detail.run.revisionId,
      variant: detail.run.variant,
      policyVersion: ACTIVE_POLICY_VERSION,
      actorId: actor.id,
      actorName: actor.name,
      actorEmail: actor.email,
      note: note.trim() || 'Approval revoked for revision update.',
      timestamp: new Date().toISOString(),
    };

    const list = this.approvals.get(runId) || [];
    list.push(event);
    this.approvals.set(runId, list);
    detail.run.approvalStatus = 'revoked';
    detail.run.updatedAt = event.timestamp;

    return this.getRunDetail(runId)!;
  }

  compareRuns(targetRunId: string, baselineRunId: string): RunComparisonResponse {
    const targetDetail = this.getRunDetail(targetRunId);
    const baselineDetail = this.getRunDetail(baselineRunId);
    if (!targetDetail || !baselineDetail) {
      throw new Error('Both target and baseline runs must exist to compare.');
    }

    const targetScan = targetDetail.activeScan;
    const baselineScan = baselineDetail.activeScan;

    const scoreDelta =
      targetScan?.score !== null &&
      targetScan?.score !== undefined &&
      baselineScan?.score !== null &&
      baselineScan?.score !== undefined
        ? Number((targetScan.score - baselineScan.score).toFixed(2))
        : null;

    const baseMap = new Map((baselineScan?.findings || []).map((f) => [f.fingerprint, f]));
    const targetMap = new Map((targetScan?.findings || []).map((f) => [f.fingerprint, f]));

    const resolvedFindings = (baselineScan?.findings || []).filter(
      (f) => !targetMap.has(f.fingerprint)
    );
    const newFindings = (targetScan?.findings || []).filter((f) => !baseMap.has(f.fingerprint));
    const persistentFindings = (targetScan?.findings || []).filter((f) =>
      baseMap.has(f.fingerprint)
    );

    const settingDifferences: string[] = [];
    if (targetDetail.run.sourceMode !== baselineDetail.run.sourceMode) {
      settingDifferences.push(
        `Source mode changed: ${baselineDetail.run.sourceMode} → ${targetDetail.run.sourceMode}`
      );
    }
    if (targetScan && baselineScan && targetScan.reputationMode !== baselineScan.reputationMode) {
      settingDifferences.push(
        `Reputation mode changed: ${baselineScan.reputationMode} → ${targetScan.reputationMode}`
      );
    }
    if (targetScan && baselineScan && targetScan.policyVersion !== baselineScan.policyVersion) {
      settingDifferences.push(
        `Policy version changed: ${baselineScan.policyVersion} → ${targetScan.policyVersion}`
      );
    }
    if (targetDetail.run.revisionId !== baselineDetail.run.revisionId) {
      settingDifferences.push(
        `Revision updated: ${baselineDetail.run.revisionId} → ${targetDetail.run.revisionId}`
      );
    }

    return {
      targetRun: targetDetail.run,
      baselineRun: baselineDetail.run,
      targetScan,
      baselineScan,
      scoreDelta,
      resolvedFindings,
      newFindings,
      persistentFindings,
      settingDifferences,
    };
  }

  getFixtureList() {
    return SAMPLE_FIXTURES.map(({ rawEml: _r, defaultSesVerdicts: _v, defaultSendingIp: _ip, ...rest }) => rest);
  }

  getFixtureRaw(id: string) {
    return getFixtureById(id);
  }
}

export const qaStore = new EmailQaStore();
