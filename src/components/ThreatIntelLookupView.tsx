import { useState } from 'react';
import { Search } from 'lucide-react';
import { lookupThreatIntel } from '../lib/api';
import type {
  IntelStatusResponse,
  LiveIntelLookupResponse,
  ReputationMode,
} from '../shared/types';

interface ThreatIntelLookupViewProps {
  intelStatus: IntelStatusResponse | null;
}

const QUICK_PROBES = [
  { label: 'dbltest.com (DBL Spam Test)', value: 'dbltest.com', mode: 'fixture' as ReputationMode },
  {
    label: 'phish-event-register.example (Phishing)',
    value: 'phish-event-register.example',
    mode: 'fixture' as ReputationMode,
  },
  { label: '127.0.0.2 (ZEN SBL Test IP)', value: '127.0.0.2', mode: 'fixture' as ReputationMode },
  { label: 'zuradigital.com (Clean + DNS)', value: 'zuradigital.com', mode: 'fixture' as ReputationMode },
];

export function ThreatIntelLookupView({ intelStatus }: ThreatIntelLookupViewProps) {
  const [target, setTarget] = useState('dbltest.com');
  const [mode, setMode] = useState<ReputationMode>(
    intelStatus?.spamhaus.defaultMode || 'fixture'
  );
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<LiveIntelLookupResponse | null>(null);

  const runLookup = async (queryTarget: string, queryMode: ReputationMode) => {
    setLoading(true);
    setError(null);
    try {
      const res = await lookupThreatIntel(queryTarget, queryMode);
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Threat intelligence lookup failed');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-lg font-semibold text-slate-900">
          Spamhaus DBL/ZEN &amp; SpamAssassin Threat Feeds
        </h1>
        <p className="text-xs text-slate-500 mt-0.5">
          Query domains or IPv4 addresses against Spamhaus DNSBL/DQS and inspect live SPF, DMARC, and MX DNS records.
        </p>
      </div>

      {/* Live Lookup Form */}
      <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-4">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void runLookup(target, mode);
          }}
          className="flex flex-wrap items-end gap-3"
        >
          <div className="flex-1 min-w-[240px]">
            <label className="block text-xs font-medium text-slate-700 mb-1">
              Domain or IPv4 Address
            </label>
            <input
              required
              type="text"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder="e.g., dbltest.com or 127.0.0.2"
              className="w-full px-3 py-2 text-xs font-mono border border-slate-200 rounded-md text-slate-900 focus:outline-none focus:border-blue-500"
            />
          </div>

          <div className="w-60">
            <label className="block text-xs font-medium text-slate-700 mb-1">
              Spamhaus Adapter Mode
            </label>
            <select
              value={mode}
              onChange={(e) => setMode(e.target.value as ReputationMode)}
              className="w-full px-3 py-2 text-xs bg-white border border-slate-200 rounded-md text-slate-900"
            >
              <option value="fixture">Fixture Dataset (Offline Safe)</option>
              <option value="dqs_live">Live Spamhaus DQS (Commercial Key)</option>
              <option value="public_dnsbl">Public Spamhaus DNSBL</option>
              <option value="disabled">Disabled</option>
            </select>
          </div>

          <button
            type="submit"
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-blue-600 rounded-md hover:bg-blue-700 disabled:opacity-50 cursor-pointer whitespace-nowrap"
          >
            <Search className="w-3.5 h-3.5" />
            <span>{loading ? 'Querying...' : 'Run Lookup'}</span>
          </button>
        </form>

        <div className="flex flex-wrap items-center gap-2 pt-1 text-xs">
          <span className="text-slate-500">Quick test targets:</span>
          {QUICK_PROBES.map((probe) => (
            <button
              key={probe.value}
              type="button"
              onClick={() => {
                setTarget(probe.value);
                setMode(probe.mode);
                void runLookup(probe.value, probe.mode);
              }}
              className="px-2.5 py-1 text-xs text-slate-700 bg-slate-100 hover:bg-slate-200 rounded transition-colors cursor-pointer"
            >
              {probe.label}
            </button>
          ))}
        </div>

        {error && (
          <div className="p-3 bg-red-50 border border-red-200 rounded-md text-xs text-red-800">
            {error}
          </div>
        )}
      </section>

      {/* Lookup Results */}
      {result && (
        <section className="bg-white border border-slate-200 rounded-lg divide-y divide-slate-200">
          <div className="px-6 py-4 flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 font-mono">
                {result.target}
              </h2>
              <div className="text-xs text-slate-500">
                Type: {result.targetType.toUpperCase()} · Mode: {result.mode}
              </div>
            </div>
          </div>

          <div className="p-6 space-y-5">
            {result.reputation.map((rep, idx) => (
              <div key={idx} className="space-y-1.5 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="font-semibold text-slate-900 font-mono">
                      Spamhaus {rep.dataset}
                    </span>
                    <span className="text-slate-300">·</span>
                    <span
                      className={`font-semibold uppercase ${
                        rep.status === 'listed'
                          ? 'text-red-700'
                          : rep.status === 'not_listed'
                          ? 'text-emerald-700'
                          : 'text-amber-700'
                      }`}
                    >
                      {rep.status.replace(/_/g, ' ')}
                    </span>
                  </div>
                  <span className="font-mono text-slate-500">{rep.latencyMs}ms</span>
                </div>
                {rep.queryHost && (
                  <div className="font-mono text-[11px] text-slate-500">
                    DNS Query Host: {rep.queryHost}
                  </div>
                )}
                {rep.returnCodes.length > 0 && (
                  <div className="text-red-700 font-mono">
                    Return Code(s): {rep.returnCodes.join(', ')} — {rep.categories.join('; ')}
                  </div>
                )}
                {rep.note && <div className="text-slate-600">{rep.note}</div>}
              </div>
            ))}

            {result.dnsAuth && (
              <div className="pt-4 border-t border-slate-200 space-y-2 text-xs">
                <div className="font-semibold text-slate-900">
                  Live DNS Authentication Observation
                </div>
                <p className="text-slate-500">{result.dnsAuth.note}</p>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-4 pt-1">
                  <div>
                    <div className="text-slate-500 font-medium mb-1">SPF TXT Records</div>
                    <div className="font-mono text-[11px] text-slate-800 break-all">
                      {result.dnsAuth.spfRecords.length > 0
                        ? result.dnsAuth.spfRecords.join('\n')
                        : 'No SPF record found'}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500 font-medium mb-1">DMARC TXT Records</div>
                    <div className="font-mono text-[11px] text-slate-800 break-all">
                      {result.dnsAuth.dmarcRecords.length > 0
                        ? result.dnsAuth.dmarcRecords.join('\n')
                        : 'No _dmarc record found'}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500 font-medium mb-1">MX Records</div>
                    <div className="font-mono text-[11px] text-slate-800 break-all">
                      {result.dnsAuth.mxRecords.length > 0
                        ? result.dnsAuth.mxRecords.join('\n')
                        : 'No MX records found'}
                    </div>
                  </div>
                </div>
              </div>
            )}
          </div>
        </section>
      )}

      {/* Feed Integration Architecture & Official API Reference */}
      {intelStatus && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 items-stretch">
          <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-3 text-xs">
            <h2 className="text-sm font-semibold text-slate-900">
              Apache SpamAssassin Integration (SPAMC/1.5)
            </h2>
            <p className="text-slate-600 leading-relaxed">
              SpamAssassin does not offer a hosted public REST API. Production systems run a private{' '}
              <span className="font-mono text-slate-900">spamd</span> daemon on TCP port 783 and query it using the{' '}
              <span className="font-mono text-slate-900">REPORT SPAMC/1.5</span> protocol. This server includes a native TCP SPAMC/1.5 client with automatic fallback to our local SpamAssassin 4.0 diagnostic ruleset when{' '}
              <span className="font-mono">SPAMD_HOST</span> is unset.
            </p>
            <div className="pt-2 border-t border-slate-100 space-y-1.5 font-mono text-[11px]">
              <div className="flex justify-between gap-2">
                <span className="text-slate-500">Active Engine</span>
                <span className="text-slate-900">{intelStatus.spamassassin.engineVersion}</span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-slate-500">TCP spamd Target</span>
                <span className="text-slate-900">
                  {intelStatus.spamassassin.spamdConfigured
                    ? `${intelStatus.spamassassin.spamdHost}:${intelStatus.spamassassin.spamdPort} (${
                        intelStatus.spamassassin.spamdReachable ? 'Reachable' : 'Unreachable'
                      })`
                    : 'Local ruleset mode'}
                </span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-slate-500">Score Threshold</span>
                <span className="text-slate-900">{intelStatus.spamassassin.threshold.toFixed(1)}</span>
              </div>
            </div>
          </section>

          <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-3 text-xs">
            <h2 className="text-sm font-semibold text-slate-900">
              Spamhaus Data Query Service (DQS) &amp; DNSBL
            </h2>
            <p className="text-slate-600 leading-relaxed">
              Spamhaus provides commercial real-time threat intelligence over authenticated DNS (DQS) and the Spamhaus Intelligence API. Configure{' '}
              <span className="font-mono text-slate-900">SPAMHAUS_DQS_KEY</span> in server environment secrets to query{' '}
              <span className="font-mono text-slate-900">
                &lt;domain&gt;.&lt;KEY&gt;.dbl.dq.spamhaus.net
              </span>{' '}
              and{' '}
              <span className="font-mono text-slate-900">
                &lt;rev-ip&gt;.&lt;KEY&gt;.zen.dq.spamhaus.net
              </span>
              .
            </p>
            <div className="pt-2 border-t border-slate-100 space-y-1.5 font-mono text-[11px]">
              <div className="flex justify-between gap-2">
                <span className="text-slate-500">Default Adapter Mode</span>
                <span className="text-slate-900">{intelStatus.spamhaus.defaultMode}</span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-slate-500">DQS Key Configured</span>
                <span className="text-slate-900">
                  {intelStatus.spamhaus.dqsConfigured ? 'Configured (server-side)' : 'Not set (using fixtures)'}
                </span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-slate-500">Active Policy Version</span>
                <span className="text-slate-900">{intelStatus.policyVersion}</span>
              </div>
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
