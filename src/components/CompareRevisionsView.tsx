import { useEffect, useState } from 'react';
import { ArrowRight, CheckCircle2, ShieldAlert } from 'lucide-react';
import { compareRuns } from '../lib/api';
import type { QaRun, RunComparisonResponse } from '../shared/types';

interface CompareRevisionsViewProps {
  runs: QaRun[];
  initialTargetId?: string | null;
}

export function CompareRevisionsView({ runs, initialTargetId }: CompareRevisionsViewProps) {
  const [baselineId, setBaselineId] = useState<string>(runs[0]?.id || '');
  const [targetId, setTargetId] = useState<string>(
    initialTargetId || runs[1]?.id || runs[0]?.id || ''
  );
  const [comparison, setComparison] = useState<RunComparisonResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    // Prefer matching Rev 1 vs Rev 2 if available on first load
    if (!initialTargetId && runs.length >= 2) {
      const rev1 = runs.find((r) => r.revisionId === 'rev-1');
      const rev2 = runs.find((r) => r.revisionId === 'rev-2');
      if (rev1 && rev2) {
        setBaselineId(rev1.id);
        setTargetId(rev2.id);
      }
    }
  }, [runs, initialTargetId]);

  useEffect(() => {
    if (!baselineId || !targetId) return;
    let cancelled = false;
    setLoading(true);
    setError(null);
    compareRuns(targetId, baselineId)
      .then((res) => {
        if (!cancelled) setComparison(res);
      })
      .catch((err) => {
        if (!cancelled) setError(err instanceof Error ? err.message : 'Failed to compare runs');
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [baselineId, targetId]);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-lg font-semibold text-slate-900">Compare Campaign Revisions</h1>
        <p className="text-xs text-slate-500 mt-0.5">
          Verify resolved Spamhaus DBL/ZEN hits, SpamAssassin score deltas, and setting differences across email revisions.
        </p>
      </div>

      {/* Selector Bar */}
      <section className="bg-white border border-slate-200 rounded-lg p-5">
        <div className="grid grid-cols-1 md:grid-cols-[1fr_auto_1fr] gap-4 items-end">
          <div>
            <label className="block text-xs font-medium text-slate-700 mb-1">
              Baseline Revision (Before)
            </label>
            <select
              value={baselineId}
              onChange={(e) => setBaselineId(e.target.value)}
              className="w-full px-3 py-2 text-xs bg-white border border-slate-200 rounded-md text-slate-900"
            >
              {runs.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.campaignName} ({r.revisionId}) · {r.readiness || 'pending'}
                </option>
              ))}
            </select>
          </div>

          <div className="hidden md:flex items-center justify-center pb-2 text-slate-400">
            <ArrowRight className="w-4 h-4" />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-700 mb-1">
              Target Revision (After)
            </label>
            <select
              value={targetId}
              onChange={(e) => setTargetId(e.target.value)}
              className="w-full px-3 py-2 text-xs bg-white border border-slate-200 rounded-md text-slate-900"
            >
              {runs.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.campaignName} ({r.revisionId}) · {r.readiness || 'pending'}
                </option>
              ))}
            </select>
          </div>
        </div>
      </section>

      {error && (
        <div className="p-4 bg-red-50 border border-red-200 rounded-lg text-xs text-red-800">
          {error}
        </div>
      )}

      {loading && !comparison && (
        <div className="bg-white border border-slate-200 rounded-lg p-6 text-xs text-slate-500">
          Comparing revisions...
        </div>
      )}

      {comparison && (
        <>
          {/* Summary Strip */}
          <section className="bg-white border border-slate-200 rounded-lg grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-slate-200">
            <div className="p-4">
              <div className="text-xs text-slate-500">Readiness Transition</div>
              <div className="text-sm font-semibold text-slate-900 mt-1 uppercase font-mono">
                {comparison.baselineRun.readiness || 'n/a'} → {comparison.targetRun.readiness || 'n/a'}
              </div>
            </div>
            <div className="p-4">
              <div className="text-xs text-slate-500">SpamAssassin Score Delta</div>
              <div
                className={`text-sm font-semibold mt-1 font-mono tabular-nums ${
                  comparison.scoreDelta !== null && comparison.scoreDelta < 0
                    ? 'text-emerald-700'
                    : comparison.scoreDelta !== null && comparison.scoreDelta > 0
                    ? 'text-red-700'
                    : 'text-slate-900'
                }`}
              >
                {comparison.scoreDelta === null
                  ? 'N/A'
                  : `${comparison.scoreDelta > 0 ? '+' : ''}${comparison.scoreDelta.toFixed(2)} pts`}
              </div>
              <div className="text-[11px] text-slate-500 font-mono tabular-nums">
                {comparison.baselineScan?.score?.toFixed(2) ?? 'n/a'} →{' '}
                {comparison.targetScan?.score?.toFixed(2) ?? 'n/a'}
              </div>
            </div>
            <div className="p-4">
              <div className="text-xs text-slate-500">Resolved Findings</div>
              <div className="text-sm font-semibold text-emerald-700 mt-1 font-mono tabular-nums">
                {comparison.resolvedFindings.length}
              </div>
            </div>
            <div className="p-4">
              <div className="text-xs text-slate-500">New / Persistent Findings</div>
              <div className="text-sm font-semibold text-slate-900 mt-1 font-mono tabular-nums">
                {comparison.newFindings.length} new · {comparison.persistentFindings.length} persistent
              </div>
            </div>
          </section>

          {comparison.settingDifferences.length > 0 && (
            <section className="bg-white border border-slate-200 rounded-lg px-5 py-4 text-xs text-slate-700">
              <div className="font-semibold text-slate-900 mb-1.5">Run Metadata &amp; Setting Changes</div>
              <ul className="list-disc pl-4 space-y-1">
                {comparison.settingDifferences.map((diff, i) => (
                  <li key={i}>{diff}</li>
                ))}
              </ul>
            </section>
          )}

          {/* Resolved vs New Findings */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 items-stretch">
            <section className="bg-white border border-slate-200 rounded-lg flex flex-col">
              <div className="px-5 py-3.5 border-b border-slate-200 flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 text-emerald-600" />
                <h3 className="text-sm font-semibold text-slate-900">
                  Resolved Findings ({comparison.resolvedFindings.length})
                </h3>
              </div>
              <div className="divide-y divide-slate-100 flex-1">
                {comparison.resolvedFindings.length === 0 ? (
                  <div className="p-5 text-xs text-slate-500">No findings were resolved between these runs.</div>
                ) : (
                  comparison.resolvedFindings.map((f) => (
                    <div key={f.id} className="px-5 py-3.5 text-xs">
                      <div className="font-semibold text-slate-900">{f.title}</div>
                      <div className="text-slate-500 font-mono mt-0.5">
                        {f.severity} · {f.normalizedResource}
                      </div>
                    </div>
                  ))
                )}
              </div>
            </section>

            <section className="bg-white border border-slate-200 rounded-lg flex flex-col">
              <div className="px-5 py-3.5 border-b border-slate-200 flex items-center gap-2">
                <ShieldAlert className="w-4 h-4 text-red-600" />
                <h3 className="text-sm font-semibold text-slate-900">
                  New &amp; Persistent Findings ({comparison.newFindings.length + comparison.persistentFindings.length})
                </h3>
              </div>
              <div className="divide-y divide-slate-100 flex-1">
                {comparison.newFindings.length + comparison.persistentFindings.length === 0 ? (
                  <div className="p-5 text-xs text-emerald-700 font-medium">
                    Target revision is clean with zero active findings.
                  </div>
                ) : (
                  <>
                    {comparison.newFindings.map((f) => (
                      <div key={`new-${f.id}`} className="px-5 py-3.5 text-xs">
                        <div className="flex items-center gap-2">
                          <span className="font-semibold text-red-700 uppercase">New</span>
                          <span className="font-semibold text-slate-900">{f.title}</span>
                        </div>
                        <div className="text-slate-500 font-mono mt-0.5">
                          {f.severity} · {f.normalizedResource}
                        </div>
                      </div>
                    ))}
                    {comparison.persistentFindings.map((f) => (
                      <div key={`pers-${f.id}`} className="px-5 py-3.5 text-xs">
                        <div className="flex items-center gap-2">
                          <span className="font-semibold text-amber-700 uppercase">Persistent</span>
                          <span className="font-semibold text-slate-900">{f.title}</span>
                        </div>
                        <div className="text-slate-500 font-mono mt-0.5">
                          {f.severity} · {f.normalizedResource}
                        </div>
                      </div>
                    ))}
                  </>
                )}
              </div>
            </section>
          </div>
        </>
      )}
    </div>
  );
}
