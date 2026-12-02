import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  GitCompare,
  ListChecks,
  Plus,
  Search,
  Shield,
  SlidersHorizontal,
} from 'lucide-react';
import {
  approveRun,
  createQaRun,
  fetchFixtures,
  fetchIntelStatus,
  fetchRunDetail,
  fetchRuns,
  fetchVolumeTelemetry,
  rescanRun,
  revokeRunApproval,
  simulateReceipt,
  uploadEmlForRun,
} from './lib/api';
import type {
  ActorRole,
  FixtureSummary,
  IntelStatusResponse,
  QaRun,
  QaRunDetailResponse,
  ReadinessDecision,
  ReputationMode,
  SourceMode,
  VolumeTelemetryResponse,
} from './shared/types';
import { VolumeTrafficChart } from './components/VolumeTrafficChart';
import { RunInspector } from './components/RunInspector';
import { NewRunModal } from './components/NewRunModal';
import { CompareRevisionsView } from './components/CompareRevisionsView';
import { ThreatIntelLookupView } from './components/ThreatIntelLookupView';

type NavSection = 'overview' | 'runs' | 'compare' | 'intel';

function readinessTextClass(r: ReadinessDecision | null): string {
  switch (r) {
    case 'ready':
      return 'text-emerald-700 font-semibold';
    case 'review':
      return 'text-amber-700 font-semibold';
    case 'hold':
      return 'text-red-700 font-semibold';
    case 'incomplete':
      return 'text-slate-600 font-medium';
    default:
      return 'text-slate-500';
  }
}

export default function App() {
  const [activeNav, setActiveNav] = useState<NavSection>('overview');
  const [actorRole, setActorRole] = useState<ActorRole>('approver');

  const [runs, setRuns] = useState<QaRun[]>([]);
  const [fixtures, setFixtures] = useState<FixtureSummary[]>([]);
  const [intelStatus, setIntelStatus] = useState<IntelStatusResponse | null>(null);
  const [volumeData, setVolumeData] = useState<VolumeTelemetryResponse | null>(null);
  const [volumeLoading, setVolumeLoading] = useState(true);
  const [livePolling, setLivePolling] = useState(true);

  const [selectedRunDetail, setSelectedRunDetail] = useState<QaRunDetailResponse | null>(null);
  const [compareTargetId, setCompareTargetId] = useState<string | null>(null);

  const [searchQuery, setSearchQuery] = useState('');
  const [readinessFilter, setReadinessFilter] = useState<'all' | ReadinessDecision>('all');

  const [newRunOpen, setNewRunOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [toastError, setToastError] = useState<string | null>(null);

  const refreshCoreData = useCallback(async () => {
    const [runsRes, fixturesRes, statusRes, volRes] = await Promise.all([
      fetchRuns(),
      fetchFixtures(),
      fetchIntelStatus(),
      fetchVolumeTelemetry(false),
    ]);
    setRuns(runsRes.runs);
    setFixtures(fixturesRes.fixtures);
    setIntelStatus(statusRes);
    setVolumeData(volRes);
    setVolumeLoading(false);
  }, []);

  useEffect(() => {
    void refreshCoreData().catch((err) => {
      setToastError(err instanceof Error ? err.message : 'Failed to load workspace data');
      setVolumeLoading(false);
    });
  }, [refreshCoreData]);

  // Real-time 24h volume telemetry polling every 5 seconds when active
  useEffect(() => {
    if (!livePolling) return;
    const interval = setInterval(() => {
      void fetchVolumeTelemetry(true)
        .then((res) => setVolumeData(res))
        .catch(() => {});
    }, 5000);
    return () => clearInterval(interval);
  }, [livePolling]);

  const handleOpenRun = async (runId: string) => {
    setBusy(true);
    setToastError(null);
    try {
      const detail = await fetchRunDetail(runId);
      setSelectedRunDetail(detail);
      setActiveNav('runs');
    } catch (err) {
      setToastError(err instanceof Error ? err.message : 'Unable to open run');
    } finally {
      setBusy(false);
    }
  };

  const handleCreateRun = async (payload: {
    sourceMode: SourceMode;
    platform: QaRun['platform'];
    campaignId: string;
    campaignName: string;
    assetId: string;
    revisionId: string;
    variant: string;
    owner: string;
    expectedSender?: string;
    expectedTrackingHost?: string;
    reputationMode: ReputationMode;
    fixtureId?: string;
    rawEml?: string;
  }) => {
    setBusy(true);
    setToastError(null);
    try {
      const created = await createQaRun(payload, actorRole);
      setNewRunOpen(false);
      setSelectedRunDetail(created);
      setActiveNav('runs');
      await refreshCoreData();
    } catch (err) {
      setToastError(err instanceof Error ? err.message : 'Failed to create QA run');
    } finally {
      setBusy(false);
    }
  };

  const filteredRuns = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return runs.filter((r) => {
      if (readinessFilter !== 'all' && r.readiness !== readinessFilter) return false;
      if (!q) return true;
      return (
        r.campaignName.toLowerCase().includes(q) ||
        r.campaignId.toLowerCase().includes(q) ||
        r.assetId.toLowerCase().includes(q) ||
        r.revisionId.toLowerCase().includes(q) ||
        r.owner.toLowerCase().includes(q)
      );
    });
  }, [runs, searchQuery, readinessFilter]);

  const breadcrumbText = useMemo(() => {
    if (activeNav === 'overview') return 'Zura Email QA / Overview & 24h Traffic';
    if (activeNav === 'runs' && selectedRunDetail) {
      return `Zura Email QA / QA Runs / ${selectedRunDetail.run.campaignId} (${selectedRunDetail.run.revisionId})`;
    }
    if (activeNav === 'runs') return 'Zura Email QA / QA Runs';
    if (activeNav === 'compare') return 'Zura Email QA / Compare Revisions';
    return 'Zura Email QA / Threat Intel Lookup';
  }, [activeNav, selectedRunDetail]);

  return (
    <div className="min-h-screen flex bg-[#F8FAFC] text-[#0F172A]">
      {/* Left Sidebar (248px) */}
      <aside className="hidden md:flex md:flex-col w-[248px] shrink-0 bg-white border-r border-slate-200">
        <div className="h-14 px-5 flex items-center gap-2.5 border-b border-slate-200">
          <Shield className="w-5 h-5 text-blue-600 shrink-0" />
          <span className="font-semibold tracking-tight text-slate-900 whitespace-nowrap">
            Zura Email QA
          </span>
        </div>

        <nav className="flex-1 p-3 space-y-1">
          {[
            { id: 'overview' as const, label: 'Overview & 24h Traffic', icon: Activity },
            { id: 'runs' as const, label: 'QA Runs & Reports', icon: ListChecks },
            { id: 'compare' as const, label: 'Compare Revisions', icon: GitCompare },
            { id: 'intel' as const, label: 'Threat Intel Lookup', icon: Search },
          ].map((item) => {
            const Icon = item.icon;
            const active = activeNav === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  setActiveNav(item.id);
                  if (item.id !== 'runs') setSelectedRunDetail(null);
                }}
                className={`w-full flex items-center gap-2.5 px-3 py-2 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  active
                    ? 'bg-slate-900 text-white'
                    : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        {/* Session Role Selector for RBAC Gated Approval testing */}
        <div className="p-4 border-t border-slate-200 space-y-2">
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-slate-500">
            <SlidersHorizontal className="w-3.5 h-3.5" />
            <span>Active Session Role</span>
          </div>
          <select
            aria-label="Session Role"
            value={actorRole}
            onChange={(e) => setActorRole(e.target.value as ActorRole)}
            className="w-full px-2.5 py-1.5 text-xs bg-slate-50 border border-slate-200 rounded-md text-slate-900"
          >
            <option value="approver">Approver (David Lim)</option>
            <option value="reviewer">Reviewer (Maya Chen)</option>
            <option value="admin">Admin (Ajay Mamgain)</option>
          </select>
          <p className="text-[11px] text-slate-500 leading-snug">
            {actorRole === 'reviewer'
              ? 'Can inspect & rescan runs. Cannot sign off approvals.'
              : 'Authorized to approve or revoke Ready actual-send runs.'}
          </p>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Bar Contract: Breadcrumbs left, 1 primary action right */}
        <header className="h-14 bg-white border-b border-slate-200 px-6 flex items-center justify-between gap-6 sticky top-0 z-20">
          <div className="text-xs font-medium text-slate-600 truncate">{breadcrumbText}</div>

          <div className="flex items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={() => setNewRunOpen(true)}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-blue-600 rounded-md hover:bg-blue-700 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>New QA Run</span>
            </button>
          </div>
        </header>

        {/* Mobile Nav Bar */}
        <div className="md:hidden bg-white border-b border-slate-200 px-4 py-2 flex items-center gap-1 overflow-x-auto">
          {(
            [
              { id: 'overview', label: 'Overview' },
              { id: 'runs', label: 'QA Runs' },
              { id: 'compare', label: 'Compare' },
              { id: 'intel', label: 'Threat Intel' },
            ] as const
          ).map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => {
                setActiveNav(item.id);
                if (item.id !== 'runs') setSelectedRunDetail(null);
              }}
              className={`px-3 py-1.5 text-xs font-medium rounded-md whitespace-nowrap shrink-0 ${
                activeNav === item.id ? 'bg-slate-900 text-white' : 'text-slate-600'
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>

        {/* Viewport Body */}
        <main className="flex-1 p-6 max-w-[1320px] w-full mx-auto space-y-6">
          {toastError && (
            <div className="p-3.5 bg-red-50 border border-red-200 rounded-lg text-xs text-red-800 flex items-center justify-between gap-3">
              <span>{toastError}</span>
              <button
                type="button"
                onClick={() => setToastError(null)}
                className="font-medium underline cursor-pointer"
              >
                Dismiss
              </button>
            </div>
          )}

          {/* OVERVIEW TAB */}
          {activeNav === 'overview' && (
            <>
              <div className="flex flex-wrap items-end justify-between gap-4">
                <div>
                  <h1 className="text-xl font-semibold text-slate-900">
                    Email Security &amp; Pre-Send QA Overview
                  </h1>
                  <p className="text-xs text-slate-500 mt-1">
                    Live blocked spam vs. legitimate traffic telemetry alongside SpamAssassin and Spamhaus DBL/ZEN campaign QA gates.
                  </p>
                </div>
                {intelStatus && (
                  <div className="text-xs text-slate-500 font-mono">
                    Policy {intelStatus.policyVersion} · Spamhaus {intelStatus.spamhaus.defaultMode}
                  </div>
                )}
              </div>

              {/* Real-Time Recharts 24h Traffic Visualization */}
              <VolumeTrafficChart
                data={volumeData}
                loading={volumeLoading}
                livePolling={livePolling}
                onToggleLive={() => setLivePolling((p) => !p)}
                onManualRefresh={() => {
                  void fetchVolumeTelemetry(true).then((res) => setVolumeData(res));
                }}
              />

              {/* Campaign QA Runs Table */}
              <section className="bg-white border border-slate-200 rounded-lg">
                <div className="px-6 py-4 border-b border-slate-200 flex flex-wrap items-center justify-between gap-4">
                  <div>
                    <h2 className="text-base font-semibold text-slate-900">Recent Campaign QA Runs</h2>
                    <p className="text-xs text-slate-500 mt-0.5">
                      Click any run to inspect SpamAssassin rule hits, Spamhaus DBL/ZEN evidence, and gated approvals.
                    </p>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <input
                      type="search"
                      value={searchQuery}
                      onChange={(e) => setSearchQuery(e.target.value)}
                      placeholder="Filter campaign, asset, owner..."
                      className="px-3 py-1.5 text-xs bg-white border border-slate-200 rounded-md text-slate-900 w-52 focus:outline-none focus:border-blue-500"
                    />
                    <div className="inline-flex items-center p-0.5 bg-slate-100 rounded-md border border-slate-200">
                      {(['all', 'hold', 'incomplete', 'review', 'ready'] as const).map((status) => (
                        <button
                          key={status}
                          type="button"
                          onClick={() => setReadinessFilter(status)}
                          className={`px-2.5 py-1 text-xs font-medium rounded capitalize transition-colors cursor-pointer whitespace-nowrap ${
                            readinessFilter === status
                              ? 'bg-white text-slate-900 shadow-xs'
                              : 'text-slate-600 hover:text-slate-900'
                          }`}
                        >
                          {status}
                        </button>
                      ))}
                    </div>
                  </div>
                </div>

                <div className="overflow-x-auto">
                  <table className="w-full text-xs text-left">
                    <thead className="bg-slate-50 border-b border-slate-200 text-slate-500">
                      <tr>
                        <th className="py-2.5 px-6 font-medium">Campaign &amp; Asset</th>
                        <th className="py-2.5 px-4 font-medium">Revision</th>
                        <th className="py-2.5 px-4 font-medium">Source Mode</th>
                        <th className="py-2.5 px-4 font-medium">Readiness</th>
                        <th className="py-2.5 px-4 font-medium">Approval</th>
                        <th className="py-2.5 px-6 font-medium text-right">Action</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {filteredRuns.length === 0 ? (
                        <tr>
                          <td colSpan={6} className="py-8 px-6 text-center text-slate-500">
                            No QA runs match the current filter.
                          </td>
                        </tr>
                      ) : (
                        filteredRuns.map((run) => (
                          <tr
                            key={run.id}
                            onClick={() => void handleOpenRun(run.id)}
                            className="hover:bg-slate-50/80 transition-colors cursor-pointer"
                          >
                            <td className="py-3 px-6">
                              <div className="font-medium text-slate-900">{run.campaignName}</div>
                              <div className="text-[11px] text-slate-500 font-mono">
                                {run.campaignId} · {run.assetId} · {run.platform}
                              </div>
                            </td>
                            <td className="py-3 px-4 font-mono text-slate-700">
                              {run.revisionId}
                            </td>
                            <td className="py-3 px-4 text-slate-600">
                              {run.sourceMode.replace('_', ' ')}
                            </td>
                            <td className={`py-3 px-4 uppercase ${readinessTextClass(run.readiness)}`}>
                              {run.readiness || 'waiting'}
                            </td>
                            <td className="py-3 px-4 text-slate-600 capitalize">
                              {run.approvalStatus}
                            </td>
                            <td className="py-3 px-6 text-right">
                              <span className="text-blue-600 font-medium hover:underline">
                                Inspect
                              </span>
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </section>
            </>
          )}

          {/* QA RUNS & INSPECTOR TAB */}
          {activeNav === 'runs' && selectedRunDetail && (
            <RunInspector
              detail={selectedRunDetail}
              actorRole={actorRole}
              fixtures={fixtures}
              busy={busy}
              onBack={() => setSelectedRunDetail(null)}
              onRescan={async (mode, fault) => {
                setBusy(true);
                setToastError(null);
                try {
                  const updated = await rescanRun(selectedRunDetail.run.id, mode, fault);
                  setSelectedRunDetail(updated);
                  await refreshCoreData();
                } catch (err) {
                  setToastError(err instanceof Error ? err.message : 'Rescan failed');
                } finally {
                  setBusy(false);
                }
              }}
              onSimulateReceipt={async (fixtureId, mode) => {
                setBusy(true);
                setToastError(null);
                try {
                  const updated = await simulateReceipt(selectedRunDetail.run.id, {
                    fixtureId,
                    reputationMode: mode,
                  });
                  setSelectedRunDetail(updated);
                  await refreshCoreData();
                } catch (err) {
                  setToastError(err instanceof Error ? err.message : 'Receipt simulation failed');
                } finally {
                  setBusy(false);
                }
              }}
              onUploadFile={async (file, mode) => {
                setBusy(true);
                setToastError(null);
                try {
                  const updated = await uploadEmlForRun(selectedRunDetail.run.id, file, mode);
                  setSelectedRunDetail(updated);
                  await refreshCoreData();
                } catch (err) {
                  setToastError(err instanceof Error ? err.message : 'EML upload failed');
                } finally {
                  setBusy(false);
                }
              }}
              onApprove={async (note) => {
                setBusy(true);
                setToastError(null);
                try {
                  const updated = await approveRun(selectedRunDetail.run.id, note, actorRole);
                  setSelectedRunDetail(updated);
                  await refreshCoreData();
                } catch (err) {
                  setToastError(err instanceof Error ? err.message : 'Approval rejected');
                } finally {
                  setBusy(false);
                }
              }}
              onRevoke={async (note) => {
                setBusy(true);
                setToastError(null);
                try {
                  const updated = await revokeRunApproval(selectedRunDetail.run.id, note, actorRole);
                  setSelectedRunDetail(updated);
                  await refreshCoreData();
                } catch (err) {
                  setToastError(err instanceof Error ? err.message : 'Revocation rejected');
                } finally {
                  setBusy(false);
                }
              }}
              onCompareClick={(runId) => {
                setCompareTargetId(runId);
                setActiveNav('compare');
              }}
            />
          )}

          {activeNav === 'runs' && !selectedRunDetail && (
            <section className="bg-white border border-slate-200 rounded-lg">
              <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
                <div>
                  <h1 className="text-base font-semibold text-slate-900">All Campaign QA Runs</h1>
                  <p className="text-xs text-slate-500 mt-0.5">
                    Select any run to view SpamAssassin scoring, Spamhaus reputation evidence, and approvals.
                  </p>
                </div>
                <span className="text-xs font-mono text-slate-500">{runs.length} total</span>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-xs text-left">
                  <thead className="bg-slate-50 border-b border-slate-200 text-slate-500">
                    <tr>
                      <th className="py-2.5 px-6 font-medium">Campaign &amp; Asset</th>
                      <th className="py-2.5 px-4 font-medium">Revision</th>
                      <th className="py-2.5 px-4 font-medium">Mode</th>
                      <th className="py-2.5 px-4 font-medium">Readiness</th>
                      <th className="py-2.5 px-4 font-medium">Approval</th>
                      <th className="py-2.5 px-6 font-medium text-right">Owner</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {runs.map((run) => (
                      <tr
                        key={run.id}
                        onClick={() => void handleOpenRun(run.id)}
                        className="hover:bg-slate-50/80 transition-colors cursor-pointer"
                      >
                        <td className="py-3 px-6">
                          <div className="font-medium text-slate-900">{run.campaignName}</div>
                          <div className="text-[11px] text-slate-500 font-mono">
                            {run.campaignId} · {run.assetId}
                          </div>
                        </td>
                        <td className="py-3 px-4 font-mono">{run.revisionId}</td>
                        <td className="py-3 px-4 text-slate-600">
                          {run.sourceMode.replace('_', ' ')}
                        </td>
                        <td className={`py-3 px-4 uppercase ${readinessTextClass(run.readiness)}`}>
                          {run.readiness || 'waiting'}
                        </td>
                        <td className="py-3 px-4 capitalize text-slate-600">{run.approvalStatus}</td>
                        <td className="py-3 px-6 text-right text-slate-600">{run.owner}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          {/* COMPARE REVISIONS TAB */}
          {activeNav === 'compare' && (
            <CompareRevisionsView runs={runs} initialTargetId={compareTargetId} />
          )}

          {/* THREAT INTEL LOOKUP TAB */}
          {activeNav === 'intel' && <ThreatIntelLookupView intelStatus={intelStatus} />}
        </main>
      </div>

      {/* Create New QA Run Modal */}
      <NewRunModal
        open={newRunOpen}
        fixtures={fixtures}
        busy={busy}
        onClose={() => setNewRunOpen(false)}
        onSubmit={handleCreateRun}
      />
    </div>
  );
}
