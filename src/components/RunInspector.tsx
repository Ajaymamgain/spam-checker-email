import { useState } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  Copy,
  Download,
  FileWarning,
  GitCompare,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import type {
  ActorRole,
  CheckStatus,
  FixtureSummary,
  QaRunDetailResponse,
  ReadinessDecision,
  ReputationMode,
} from '../shared/types';

interface RunInspectorProps {
  detail: QaRunDetailResponse;
  actorRole: ActorRole;
  fixtures: FixtureSummary[];
  busy: boolean;
  onBack: () => void;
  onRescan: (mode: ReputationMode, fault?: 'timeout' | 'engine_error' | null) => Promise<void>;
  onSimulateReceipt: (fixtureId: string, mode: ReputationMode) => Promise<void>;
  onUploadFile: (file: File, mode: ReputationMode) => Promise<void>;
  onApprove: (note: string) => Promise<void>;
  onRevoke: (note: string) => Promise<void>;
  onCompareClick: (runId: string) => void;
}

function readinessMeta(decision: ReadinessDecision | null) {
  switch (decision) {
    case 'ready':
      return {
        label: 'Ready for Production Approval',
        short: 'Ready',
        textClass: 'text-emerald-800',
        bgClass: 'bg-emerald-50 border-emerald-200',
        icon: ShieldCheck,
      };
    case 'review':
      return {
        label: 'Review Required — Warnings Present',
        short: 'Review',
        textClass: 'text-amber-800',
        bgClass: 'bg-amber-50 border-amber-200',
        icon: AlertTriangle,
      };
    case 'incomplete':
      return {
        label: 'Incomplete Evidence — Cannot Approve',
        short: 'Incomplete',
        textClass: 'text-slate-800',
        bgClass: 'bg-slate-100 border-slate-300',
        icon: FileWarning,
      };
    case 'hold':
      return {
        label: 'Hold — Blocking Security Findings',
        short: 'Hold',
        textClass: 'text-red-800',
        bgClass: 'bg-red-50 border-red-200',
        icon: ShieldAlert,
      };
    default:
      return {
        label: 'Waiting for Email Ingestion',
        short: 'Pending',
        textClass: 'text-slate-700',
        bgClass: 'bg-slate-50 border-slate-200',
        icon: FileWarning,
      };
  }
}

function checkStatusLabel(status: CheckStatus): { text: string; colorClass: string } {
  switch (status) {
    case 'pass':
      return { text: 'Pass', colorClass: 'text-emerald-700' };
    case 'warn':
      return { text: 'Warning', colorClass: 'text-amber-700' };
    case 'fail':
      return { text: 'Fail', colorClass: 'text-red-700' };
    case 'incomplete':
      return { text: 'Incomplete', colorClass: 'text-slate-700' };
    case 'indeterminate':
      return { text: 'Indeterminate', colorClass: 'text-amber-700' };
    case 'not_checked':
      return { text: 'Not checked', colorClass: 'text-slate-500' };
  }
}

export function RunInspector({
  detail,
  actorRole,
  fixtures,
  busy,
  onBack,
  onRescan,
  onSimulateReceipt,
  onUploadFile,
  onApprove,
  onRevoke,
  onCompareClick,
}: RunInspectorProps) {
  const { run, activeScan, primaryReceipt, duplicateReceipts, approvals, currentApproval, policyNote } =
    detail;

  const [rescanMode, setRescanMode] = useState<ReputationMode>(
    activeScan?.reputationMode || 'fixture'
  );
  const [approvalNote, setApprovalNote] = useState('');
  const [selectedFixtureId, setSelectedFixtureId] = useState(
    fixtures[1]?.id || 'marketo-event-rev2-ready'
  );
  const [copiedAddr, setCopiedAddr] = useState(false);

  const meta = readinessMeta(activeScan?.readiness || run.readiness);
  const BannerIcon = meta.icon;

  const canApproveRole = actorRole === 'approver' || actorRole === 'admin';
  const eligibleForApproval =
    run.sourceMode === 'actual_send' && activeScan?.readiness === 'ready';

  const handleCopyAddress = () => {
    if (!run.testAddress) return;
    navigator.clipboard?.writeText(run.testAddress).catch(() => {});
    setCopiedAddr(true);
    setTimeout(() => setCopiedAddr(false), 1800);
  };

  const handleExportJson = () => {
    const blob = new Blob([JSON.stringify(detail, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `zura-qa-${run.campaignId}-${run.revisionId}-${run.id}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      {/* Top Action Row */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <button
            type="button"
            onClick={onBack}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-md hover:bg-slate-50 transition-colors cursor-pointer"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            <span>All QA Runs</span>
          </button>
          <div>
            <h1 className="text-lg font-semibold text-slate-900">{run.campaignName}</h1>
            <div className="text-xs text-slate-500 flex flex-wrap items-center gap-2">
              <span className="font-mono">{run.campaignId}</span>
              <span aria-hidden="true">·</span>
              <span>Asset {run.assetId}</span>
              <span aria-hidden="true">·</span>
              <span>Revision {run.revisionId}</span>
              <span aria-hidden="true">·</span>
              <span>Mode: {run.sourceMode.replace('_', ' ')}</span>
              <span aria-hidden="true">·</span>
              <span>Owner: {run.owner}</span>
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => onCompareClick(run.id)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-md hover:bg-slate-50 transition-colors cursor-pointer whitespace-nowrap"
          >
            <GitCompare className="w-3.5 h-3.5" />
            <span>Compare Revision</span>
          </button>
          <button
            type="button"
            onClick={handleExportJson}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-md hover:bg-slate-50 transition-colors cursor-pointer whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export JSON</span>
          </button>
        </div>
      </div>

      {/* Waiting for Email Intake Panel */}
      {!activeScan && (
        <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-5">
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              {run.sourceMode === 'upload'
                ? 'Upload Raw RFC 5322 (.eml) Message'
                : 'Waiting for Email Delivery to Dedicated QA Address'}
            </h2>
            <p className="text-sm text-slate-600 mt-1">{policyNote}</p>
          </div>

          {run.testAddress && (
            <div className="p-4 bg-slate-50 border border-slate-200 rounded-md flex flex-wrap items-center justify-between gap-3">
              <div>
                <div className="text-xs text-slate-500">Generated QA Run Address (Single-Use)</div>
                <div className="text-sm font-mono font-semibold text-slate-900 mt-0.5">
                  {run.testAddress}
                </div>
              </div>
              <button
                type="button"
                onClick={handleCopyAddress}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-md hover:bg-slate-50 cursor-pointer"
              >
                <Copy className="w-3.5 h-3.5" />
                <span>{copiedAddr ? 'Copied' : 'Copy Address'}</span>
              </button>
            </div>
          )}

          {run.sourceMode === 'upload' ? (
            <div className="flex flex-wrap items-center gap-3">
              <label className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-white bg-slate-900 rounded-md hover:bg-slate-800 cursor-pointer">
                <Upload className="w-3.5 h-3.5" />
                <span>Select .eml File to Scan</span>
                <input
                  type="file"
                  accept=".eml,.txt,message/rfc822"
                  className="hidden"
                  onChange={(e) => {
                    const file = e.target.files?.[0];
                    if (file) void onUploadFile(file, rescanMode);
                  }}
                />
              </label>
            </div>
          ) : (
            <div className="pt-3 border-t border-slate-200 flex flex-wrap items-end gap-3">
              <div className="flex-1 min-w-[260px]">
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  Simulate SES ap-southeast-1 Receipt Delivery (Test Fixture)
                </label>
                <select
                  value={selectedFixtureId}
                  onChange={(e) => setSelectedFixtureId(e.target.value)}
                  className="w-full px-3 py-2 text-xs bg-white border border-slate-200 rounded-md text-slate-900"
                >
                  {fixtures.map((f) => (
                    <option key={f.id} value={f.id}>
                      {f.name}
                    </option>
                  ))}
                </select>
              </div>
              <button
                type="button"
                disabled={busy}
                onClick={() => void onSimulateReceipt(selectedFixtureId, rescanMode)}
                className="px-4 py-2 text-xs font-medium text-white bg-blue-600 rounded-md hover:bg-blue-700 disabled:opacity-50 cursor-pointer whitespace-nowrap"
              >
                {busy ? 'Scanning...' : 'Deliver & Scan Message'}
              </button>
            </div>
          )}
        </section>
      )}

      {/* Main Scan Results */}
      {activeScan && (
        <>
          {/* Readiness Decision Banner */}
          <section className={`border rounded-lg p-5 ${meta.bgClass}`}>
            <div className="flex flex-wrap items-start justify-between gap-4">
              <div className="flex items-start gap-3">
                <BannerIcon className={`w-5 h-5 mt-0.5 shrink-0 ${meta.textClass}`} />
                <div>
                  <h2 className={`text-base font-semibold ${meta.textClass}`}>{meta.label}</h2>
                  <p className="text-xs text-slate-700 mt-1 max-w-3xl">{policyNote}</p>
                  {activeScan.missingEvidence.length > 0 && (
                    <ul className="mt-2 space-y-1 text-xs text-slate-700 list-disc pl-4">
                      {activeScan.missingEvidence.map((item, idx) => (
                        <li key={idx}>{item}</li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>

              {/* Rescan controls */}
              <div className="flex flex-wrap items-center gap-2">
                <select
                  aria-label="Spamhaus Feed Mode"
                  value={rescanMode}
                  onChange={(e) => setRescanMode(e.target.value as ReputationMode)}
                  className="px-2.5 py-1.5 text-xs bg-white border border-slate-300 rounded-md text-slate-900"
                >
                  <option value="fixture">Spamhaus: Fixture Dataset</option>
                  <option value="dqs_live">Spamhaus: Live DQS Key</option>
                  <option value="public_dnsbl">Spamhaus: Public DNSBL</option>
                  <option value="disabled">Spamhaus: Disabled</option>
                </select>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void onRescan(rescanMode, null)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-900 bg-white border border-slate-300 rounded-md hover:bg-slate-50 disabled:opacity-50 cursor-pointer whitespace-nowrap"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${busy ? 'animate-spin' : ''}`} />
                  <span>Rescan</span>
                </button>
              </div>
            </div>
          </section>

          {/* 5-Check Summary Strip */}
          <section className="bg-white border border-slate-200 rounded-lg grid grid-cols-2 md:grid-cols-5 divide-y md:divide-y-0 md:divide-x divide-slate-200">
            {[
              {
                label: 'SpamAssassin Score',
                status: activeScan.checkStatuses.spamassassin,
                detail:
                  activeScan.score !== null
                    ? `${activeScan.score.toFixed(2)} / ${activeScan.threshold.toFixed(1)}`
                    : activeScan.spamAssassin.errorCode || 'Incomplete',
              },
              {
                label: 'Receipt Auth (SPF/DKIM/DMARC)',
                status: activeScan.checkStatuses.receiptAuth,
                detail:
                  run.sourceMode === 'upload'
                    ? 'Unverified upload'
                    : 'Trusted SES ingress',
              },
              {
                label: 'Spamhaus Reputation',
                status: activeScan.checkStatuses.reputation,
                detail: `Mode: ${activeScan.reputationMode}`,
              },
              {
                label: 'Domain Inventory',
                status: activeScan.checkStatuses.domainInventory,
                detail: `${activeScan.domains.length} normalized host(s)`,
              },
              {
                label: 'Campaign QA',
                status: activeScan.checkStatuses.campaignQa,
                detail:
                  activeScan.campaignQa.unresolvedTokens.length > 0
                    ? `${activeScan.campaignQa.unresolvedTokens.length} unresolved token(s)`
                    : 'Tokens & footer checked',
              },
            ].map((item) => {
              const st = checkStatusLabel(item.status);
              return (
                <div key={item.label} className="p-4">
                  <div className="text-xs text-slate-500">{item.label}</div>
                  <div className={`text-sm font-semibold mt-1 ${st.colorClass}`}>{st.text}</div>
                  <div className="text-xs text-slate-500 font-mono tabular-nums mt-0.5 truncate">
                    {item.detail}
                  </div>
                </div>
              );
            })}
          </section>

          {/* Findings List with Multi-Source Deduplicated Evidence */}
          <section className="bg-white border border-slate-200 rounded-lg">
            <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
              <div>
                <h3 className="text-sm font-semibold text-slate-900">
                  Security &amp; QA Findings ({activeScan.findings.length})
                </h3>
                <p className="text-xs text-slate-500 mt-0.5">
                  Duplicate hits from Spamhaus DBL/ZEN and SpamAssassin URIBL are consolidated into single findings with provenance timestamps.
                </p>
              </div>
              <span className="text-xs text-slate-500 font-mono">{activeScan.policyVersion}</span>
            </div>

            {activeScan.findings.length === 0 ? (
              <div className="px-6 py-8 text-center">
                <CheckCircle2 className="w-6 h-6 text-emerald-600 mx-auto mb-2" />
                <div className="text-sm font-medium text-slate-900">
                  No security or deliverability issues detected
                </div>
                <p className="text-xs text-slate-500 mt-1">
                  All SpamAssassin rules, Spamhaus datasets, authentication verdicts, and Marketo checks passed.
                </p>
              </div>
            ) : (
              <div className="divide-y divide-slate-200">
                {activeScan.findings.map((finding) => {
                  const sevColor =
                    finding.severity === 'blocking'
                      ? 'text-red-700'
                      : finding.severity === 'warning'
                      ? 'text-amber-700'
                      : finding.severity === 'incomplete'
                      ? 'text-slate-700'
                      : 'text-blue-700';

                  return (
                    <div key={finding.id} className="px-6 py-4 space-y-2.5">
                      <div className="flex flex-wrap items-baseline justify-between gap-2">
                        <div className="flex flex-wrap items-baseline gap-2">
                          <span className={`text-xs font-semibold uppercase tracking-wide ${sevColor}`}>
                            {finding.severity}
                          </span>
                          <span aria-hidden="true" className="text-slate-300">·</span>
                          <h4 className="text-sm font-semibold text-slate-900">{finding.title}</h4>
                        </div>
                        <div className="text-xs text-slate-500 font-mono">
                          Role: {finding.resourceRole} · Owner: {finding.assignedOwner}
                        </div>
                      </div>

                      <div className="space-y-1.5 pl-3 border-l border-slate-200">
                        {finding.evidence.map((ev, i) => (
                          <div key={i} className="text-xs text-slate-700">
                            <span className="font-medium text-slate-900">{ev.source}</span>
                            <span className="text-slate-400"> · </span>
                            <span className="text-slate-500 font-mono">
                              {ev.provenance.replace(/_/g, ' ')}
                            </span>
                            {ev.returnCode && (
                              <>
                                <span className="text-slate-400"> · </span>
                                <span className="font-mono text-red-700">{ev.returnCode}</span>
                              </>
                            )}
                            <span className="text-slate-400"> — </span>
                            <span>{ev.detail}</span>
                          </div>
                        ))}
                      </div>

                      <div className="text-xs text-slate-600">
                        <span className="font-medium text-slate-900">Remediation: </span>
                        {finding.remediation}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </section>

          {/* 2-Column Technical Evidence Grid: SpamAssassin & Authentication Provenance */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 items-stretch">
            {/* SpamAssassin Rules Breakdown */}
            <section className="bg-white border border-slate-200 rounded-lg flex flex-col">
              <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between gap-2">
                <div>
                  <h3 className="text-sm font-semibold text-slate-900">SpamAssassin Diagnostic Report</h3>
                  <p className="text-xs text-slate-500 font-mono mt-0.5">
                    {activeScan.spamAssassin.engineVersion}
                  </p>
                </div>
                <div className="text-right font-mono tabular-nums">
                  <div className="text-sm font-semibold text-slate-900">
                    {activeScan.spamAssassin.score !== null
                      ? `${activeScan.spamAssassin.score.toFixed(2)} / ${activeScan.spamAssassin.threshold.toFixed(1)}`
                      : 'N/A'}
                  </div>
                  <div className="text-xs text-slate-500">
                    {activeScan.spamAssassin.engineMode === 'spamd_tcp' ? 'SPAMC/1.5 TCP' : 'Local Ruleset'}
                  </div>
                </div>
              </div>

              <div className="overflow-x-auto flex-1">
                {activeScan.spamAssassin.rules.length === 0 ? (
                  <div className="p-5 text-xs text-slate-500">
                    {activeScan.spamAssassin.errorMessage || 'No SpamAssassin rules triggered.'}
                  </div>
                ) : (
                  <table className="w-full text-xs text-left">
                    <thead className="bg-slate-50 border-b border-slate-200 text-slate-500">
                      <tr>
                        <th className="py-2.5 px-4 font-medium w-20 text-right">Pts</th>
                        <th className="py-2.5 px-4 font-medium">Rule Name</th>
                        <th className="py-2.5 px-4 font-medium">Description</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {activeScan.spamAssassin.rules.map((r, idx) => (
                        <tr key={`${r.rule}-${idx}`} className="hover:bg-slate-50/70">
                          <td
                            className={`py-2.5 px-4 text-right font-mono tabular-nums font-medium ${
                              r.score >= 2
                                ? 'text-red-700'
                                : r.score > 0
                                ? 'text-amber-700'
                                : 'text-emerald-700'
                            }`}
                          >
                            {r.score > 0 ? `+${r.score.toFixed(1)}` : r.score.toFixed(1)}
                          </td>
                          <td className="py-2.5 px-4 font-mono text-slate-900 whitespace-nowrap">
                            {r.rule}
                          </td>
                          <td className="py-2.5 px-4 text-slate-600">{r.description}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            </section>

            {/* Authentication Provenance */}
            <section className="bg-white border border-slate-200 rounded-lg flex flex-col">
              <div className="px-5 py-3.5 border-b border-slate-200">
                <h3 className="text-sm font-semibold text-slate-900">
                  Receipt &amp; Authentication Provenance
                </h3>
                <p className="text-xs text-slate-500 mt-0.5">
                  Strict separation between trusted SES ingress verdicts and unverified uploaded headers.
                </p>
              </div>

              <div className="divide-y divide-slate-100 flex-1">
                {activeScan.authResults.map((auth) => {
                  const verdictColor =
                    auth.provenance === 'unverified_uploaded_header'
                      ? 'text-slate-600'
                      : auth.verdict === 'pass'
                      ? 'text-emerald-700'
                      : auth.verdict === 'fail'
                      ? 'text-red-700'
                      : 'text-amber-700';

                  return (
                    <div key={auth.mechanism} className="px-5 py-3.5">
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <span className="text-xs font-semibold font-mono text-slate-900">
                            {auth.mechanism}
                          </span>
                          <span aria-hidden="true" className="text-slate-300">·</span>
                          <span className={`text-xs font-semibold uppercase ${verdictColor}`}>
                            {auth.verdict}
                            {auth.provenance === 'unverified_uploaded_header'
                              ? ' (Unverified)'
                              : ''}
                          </span>
                        </div>
                        <span className="text-xs font-mono text-slate-500">
                          {auth.identity || 'n/a'}
                        </span>
                      </div>
                      <div className="text-xs text-slate-500 mt-1">
                        Source: {auth.source} · {auth.note}
                      </div>
                    </div>
                  );
                })}

                {primaryReceipt && (
                  <div className="px-5 py-3.5 bg-slate-50/50 text-xs text-slate-600 space-y-1">
                    <div className="flex justify-between gap-4">
                      <span>Receipt Provider</span>
                      <span className="font-mono text-slate-900">{primaryReceipt.provider}</span>
                    </div>
                    <div className="flex justify-between gap-4">
                      <span>Sending IP</span>
                      <span className="font-mono text-slate-900">
                        {primaryReceipt.sendingIp || 'Not verified'}
                      </span>
                    </div>
                    <div className="flex justify-between gap-4">
                      <span>SHA-256 Digest</span>
                      <span className="font-mono text-slate-900">
                        {primaryReceipt.sha256.slice(0, 20)}…
                      </span>
                    </div>
                    {duplicateReceipts.length > 0 && (
                      <div className="flex justify-between gap-4 text-amber-700">
                        <span>Duplicate Submissions Ignored</span>
                        <span className="font-mono">{duplicateReceipts.length}</span>
                      </div>
                    )}
                  </div>
                )}
              </div>
            </section>
          </div>

          {/* Spamhaus Reputation & Domain Inventory Table */}
          <section className="bg-white border border-slate-200 rounded-lg">
            <div className="px-6 py-4 border-b border-slate-200 flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold text-slate-900">
                  Domain Inventory &amp; Spamhaus DBL / ZEN Lookups
                </h3>
                <p className="text-xs text-slate-500 mt-0.5">
                  URL paths, query strings, and fragments are stripped prior to lookup. Remote images are blocked from loading.
                </p>
              </div>
              <span className="text-xs font-mono text-slate-500">
                {activeScan.reputationResults.length} lookup record(s)
              </span>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-xs text-left">
                <thead className="bg-slate-50 border-b border-slate-200 text-slate-500">
                  <tr>
                    <th className="py-2.5 px-5 font-medium">Target Host / IP</th>
                    <th className="py-2.5 px-4 font-medium">Role &amp; Source</th>
                    <th className="py-2.5 px-4 font-medium">Dataset</th>
                    <th className="py-2.5 px-4 font-medium">Status</th>
                    <th className="py-2.5 px-4 font-medium">Return Code &amp; Category</th>
                    <th className="py-2.5 px-5 font-medium text-right">Latency</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {activeScan.reputationResults.map((rep, idx) => {
                    const dom = activeScan.domains.find((d) => d.asciiHostname === rep.target);
                    const statusColor =
                      rep.status === 'listed'
                        ? 'text-red-700 font-semibold'
                        : rep.status === 'not_listed'
                        ? 'text-emerald-700 font-medium'
                        : 'text-amber-700 font-medium';

                    return (
                      <tr key={`${rep.target}-${rep.dataset}-${idx}`} className="hover:bg-slate-50/60">
                        <td className="py-2.5 px-5 font-mono text-slate-900">
                          <div>{rep.target}</div>
                          {rep.queryHost && (
                            <div className="text-[11px] text-slate-400">{rep.queryHost}</div>
                          )}
                        </td>
                        <td className="py-2.5 px-4 text-slate-600">
                          <div>{dom ? dom.role.replace(/_/g, ' ') : rep.targetType === 'ip' ? 'verified sending IP' : 'extracted host'}</div>
                          {dom && (
                            <div className="text-[11px] text-slate-400">
                              {dom.location} · {dom.occurrences}×
                            </div>
                          )}
                        </td>
                        <td className="py-2.5 px-4 font-mono text-slate-700">{rep.dataset}</td>
                        <td className={`py-2.5 px-4 ${statusColor}`}>
                          {rep.status.replace(/_/g, ' ')}
                        </td>
                        <td className="py-2.5 px-4 text-slate-600">
                          {rep.returnCodes.length > 0 ? (
                            <div>
                              <span className="font-mono text-red-700">
                                {rep.returnCodes.join(', ')}
                              </span>
                              <span className="text-slate-400"> — </span>
                              <span>{rep.categories.join('; ')}</span>
                            </div>
                          ) : (
                            <span className="text-slate-500">{rep.note || 'Clean'}</span>
                          )}
                        </td>
                        <td className="py-2.5 px-5 text-right font-mono tabular-nums text-slate-500">
                          {rep.latencyMs}ms
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </section>

          {/* Safe Plain-Text Preview & Gated Approval Workflow */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 items-stretch">
            {/* Safe Preview */}
            <section className="bg-white border border-slate-200 rounded-lg flex flex-col">
              <div className="px-5 py-3.5 border-b border-slate-200">
                <h3 className="text-sm font-semibold text-slate-900">Safe Plain-Text Preview</h3>
                <p className="text-xs text-slate-500 mt-0.5">
                  HTML is never executed; remote images and tracking pixels are blocked ({activeScan.campaignQa.remoteResourceCount} blocked).
                </p>
              </div>
              <div className="p-5 space-y-3 text-xs flex-1">
                <div className="grid grid-cols-[72px_1fr] gap-y-1 text-slate-600 pb-3 border-b border-slate-100">
                  <span className="text-slate-400">Subject</span>
                  <span className="font-medium text-slate-900">{activeScan.messageSummary.subject}</span>
                  <span className="text-slate-400">From</span>
                  <span className="font-mono text-slate-800">{activeScan.messageSummary.from}</span>
                  <span className="text-slate-400">To</span>
                  <span className="font-mono text-slate-800">{activeScan.messageSummary.to}</span>
                </div>
                <pre className="whitespace-pre-wrap font-mono text-[11px] leading-relaxed text-slate-700 bg-slate-50 border border-slate-200 rounded-md p-3.5 max-h-[240px] overflow-y-auto">
                  {activeScan.messageSummary.plainTextPreview}
                </pre>
              </div>
            </section>

            {/* Gated Production Approval */}
            <section className="bg-white border border-slate-200 rounded-lg flex flex-col">
              <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
                <div>
                  <h3 className="text-sm font-semibold text-slate-900">Gated Campaign Approval</h3>
                  <p className="text-xs text-slate-500 mt-0.5">
                    Binds approval to campaign ID, asset ID, revision, scan ID, and policy version.
                  </p>
                </div>
                <span
                  className={`text-xs font-semibold uppercase ${
                    run.approvalStatus === 'approved'
                      ? 'text-emerald-700'
                      : run.approvalStatus === 'revoked'
                      ? 'text-red-700'
                      : 'text-slate-500'
                  }`}
                >
                  {run.approvalStatus}
                </span>
              </div>

              <div className="p-5 space-y-4 flex-1 flex flex-col justify-between">
                <div className="space-y-3">
                  {currentApproval ? (
                    <div className="p-3.5 bg-emerald-50 border border-emerald-200 rounded-md text-xs text-emerald-900 space-y-1">
                      <div className="font-semibold">
                        Approved by {currentApproval.actorName} ({currentApproval.actorEmail})
                      </div>
                      <div className="text-emerald-800">{currentApproval.note}</div>
                      <div className="font-mono text-[11px] text-emerald-700">
                        Scan {currentApproval.scanId} · {currentApproval.policyVersion} ·{' '}
                        {new Date(currentApproval.timestamp).toLocaleString()}
                      </div>
                    </div>
                  ) : (
                    <div className="text-xs text-slate-600">
                      {!eligibleForApproval
                        ? 'Approval is locked until this run is an actual_send with Ready status.'
                        : !canApproveRole
                        ? 'Switch your session role in the sidebar to Approver or Admin to sign off.'
                        : 'This revision meets all policy gates and is ready for production sign-off.'}
                    </div>
                  )}

                  <div>
                    <label className="block text-xs font-medium text-slate-700 mb-1">
                      Approval / Revocation Audit Note
                    </label>
                    <input
                      type="text"
                      value={approvalNote}
                      onChange={(e) => setApprovalNote(e.target.value)}
                      placeholder="e.g., Verified rev-2 clean DBL + SES DMARC pass for APAC send"
                      className="w-full px-3 py-2 text-xs bg-white border border-slate-200 rounded-md text-slate-900 focus:outline-none focus:border-blue-500"
                    />
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      disabled={busy || !canApproveRole || !eligibleForApproval || Boolean(currentApproval)}
                      onClick={async () => {
                        await onApprove(approvalNote);
                        setApprovalNote('');
                      }}
                      className="px-4 py-2 text-xs font-medium text-white bg-emerald-600 rounded-md hover:bg-emerald-700 disabled:opacity-45 disabled:cursor-not-allowed cursor-pointer"
                    >
                      Approve Revision for Send
                    </button>

                    {currentApproval && (
                      <button
                        type="button"
                        disabled={busy || !canApproveRole}
                        onClick={async () => {
                          await onRevoke(approvalNote);
                          setApprovalNote('');
                        }}
                        className="px-4 py-2 text-xs font-medium text-red-700 bg-white border border-red-200 rounded-md hover:bg-red-50 disabled:opacity-45 cursor-pointer"
                      >
                        Revoke Approval
                      </button>
                    )}
                  </div>
                </div>

                {approvals.length > 0 && (
                  <div className="pt-3 border-t border-slate-100">
                    <div className="text-xs font-medium text-slate-700 mb-1.5">Audit History</div>
                    <div className="space-y-1.5 max-h-28 overflow-y-auto">
                      {approvals.map((ev) => (
                        <div key={ev.id} className="text-[11px] text-slate-600 flex justify-between gap-2">
                          <span>
                            <strong className="uppercase text-slate-800">{ev.action}</strong> by {ev.actorName}:{' '}
                            {ev.note}
                          </span>
                          <span className="font-mono text-slate-400 shrink-0">
                            {new Date(ev.timestamp).toLocaleTimeString()}
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            </section>
          </div>
        </>
      )}
    </div>
  );
}
