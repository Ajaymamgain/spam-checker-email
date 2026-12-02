import { useState } from 'react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { Pause, Play, RefreshCw } from 'lucide-react';
import type { VolumeDataPoint, VolumeTelemetryResponse } from '../shared/types';

interface VolumeTrafficChartProps {
  data: VolumeTelemetryResponse | null;
  loading: boolean;
  livePolling: boolean;
  onToggleLive: () => void;
  onManualRefresh: () => void;
}

type ChartMode = 'area' | 'stacked_bar' | 'feed_split';

function formatNumber(n: number): string {
  return n.toLocaleString('en-US');
}

interface CustomTooltipProps {
  active?: boolean;
  payload?: Array<{ payload: VolumeDataPoint }>;
  chartMode: ChartMode;
}

function CustomVolumeTooltip({ active, payload, chartMode }: CustomTooltipProps) {
  if (!active || !payload || payload.length === 0) return null;
  const point = payload[0].payload;
  const total = point.legitimate + point.blockedSpam + point.quarantinedReview;

  return (
    <div className="bg-white border border-slate-200 rounded-md shadow-sm px-3.5 py-2.5 text-xs text-slate-900 min-w-[210px]">
      <div className="flex items-center justify-between gap-4 pb-1.5 mb-1.5 border-b border-slate-100">
        <span className="font-semibold text-slate-900 font-mono tabular-nums">
          {point.hourLabel} UTC
        </span>
        <span className="text-slate-500 font-mono tabular-nums">
          {formatNumber(total)} msgs
        </span>
      </div>
      {chartMode === 'feed_split' ? (
        <div className="space-y-1">
          <div className="flex items-center justify-between gap-4">
            <span className="text-slate-600">Spamhaus DBL/ZEN</span>
            <span className="font-mono tabular-nums font-semibold text-red-700">
              {formatNumber(point.spamhausBlocks)}
            </span>
          </div>
          <div className="flex items-center justify-between gap-4">
            <span className="text-slate-600">SpamAssassin Rules</span>
            <span className="font-mono tabular-nums font-semibold text-amber-700">
              {formatNumber(point.spamassassinBlocks)}
            </span>
          </div>
          <div className="flex items-center justify-between gap-4 pt-1 border-t border-slate-100">
            <span className="text-slate-600">Total Blocked</span>
            <span className="font-mono tabular-nums font-semibold text-slate-900">
              {formatNumber(point.blockedSpam)} ({point.blockRatePct}%)
            </span>
          </div>
        </div>
      ) : (
        <div className="space-y-1">
          <div className="flex items-center justify-between gap-4">
            <span className="text-slate-600">Legitimate (Clean)</span>
            <span className="font-mono tabular-nums font-semibold text-emerald-700">
              {formatNumber(point.legitimate)}
            </span>
          </div>
          <div className="flex items-center justify-between gap-4">
            <span className="text-slate-600">Blocked Spam</span>
            <span className="font-mono tabular-nums font-semibold text-red-700">
              {formatNumber(point.blockedSpam)}
            </span>
          </div>
          <div className="flex items-center justify-between gap-4">
            <span className="text-slate-600">Quarantined Review</span>
            <span className="font-mono tabular-nums font-semibold text-amber-700">
              {formatNumber(point.quarantinedReview)}
            </span>
          </div>
          <div className="flex items-center justify-between gap-4 pt-1 border-t border-slate-100">
            <span className="text-slate-500">Block Rate</span>
            <span className="font-mono tabular-nums font-medium text-slate-900">
              {point.blockRatePct}%
            </span>
          </div>
        </div>
      )}
    </div>
  );
}

export function VolumeTrafficChart({
  data,
  loading,
  livePolling,
  onToggleLive,
  onManualRefresh,
}: VolumeTrafficChartProps) {
  const [chartMode, setChartMode] = useState<ChartMode>('area');

  if (loading && !data) {
    return (
      <section className="bg-white border border-slate-200 rounded-lg p-6">
        <div className="h-6 w-64 bg-slate-100 rounded mb-4" />
        <div className="h-[300px] w-full bg-slate-50 rounded" />
      </section>
    );
  }

  const series = data?.series || [];
  const totals = data?.totals;

  return (
    <section className="bg-white border border-slate-200 rounded-lg">
      {/* Header row */}
      <div className="px-6 py-4 border-b border-slate-200 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-semibold text-slate-900">
            24-Hour Email Volume: Blocked Spam vs. Legitimate Traffic
          </h2>
          <p className="text-xs text-slate-500 mt-0.5 flex flex-wrap items-center gap-2">
            <span>Rolling 24h hourly ingress telemetry</span>
            <span aria-hidden="true">·</span>
            <span>Spamhaus DBL/ZEN &amp; SpamAssassin 4.0</span>
            {data?.updatedAt && (
              <>
                <span aria-hidden="true">·</span>
                <span className="font-mono tabular-nums">
                  Updated {new Date(data.updatedAt).toLocaleTimeString()}
                </span>
              </>
            )}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {/* Segmented view switcher */}
          <div className="inline-flex items-center p-0.5 bg-slate-100 rounded-md border border-slate-200">
            <button
              type="button"
              onClick={() => setChartMode('area')}
              className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                chartMode === 'area'
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              Area Trend
            </button>
            <button
              type="button"
              onClick={() => setChartMode('stacked_bar')}
              className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                chartMode === 'stacked_bar'
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              Hourly Bars
            </button>
            <button
              type="button"
              onClick={() => setChartMode('feed_split')}
              className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                chartMode === 'feed_split'
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              Feed Attribution
            </button>
          </div>

          <button
            type="button"
            onClick={onToggleLive}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              livePolling
                ? 'bg-slate-900 text-white border-slate-900 hover:bg-slate-800'
                : 'bg-white text-slate-700 border-slate-200 hover:bg-slate-50'
            }`}
          >
            {livePolling ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
            <span>{livePolling ? 'Live Stream On' : 'Stream Paused'}</span>
          </button>

          <button
            type="button"
            onClick={onManualRefresh}
            title="Refresh telemetry"
            className="inline-flex items-center justify-center p-1.5 text-slate-600 bg-white border border-slate-200 rounded-md hover:bg-slate-50 hover:text-slate-900 transition-colors cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      {/* Inline KPI Strip */}
      {totals && (
        <div className="grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-slate-200 border-b border-slate-200 bg-slate-50/50">
          <div className="px-6 py-3.5">
            <div className="text-xs text-slate-500">Legitimate Delivered (24h)</div>
            <div className="mt-1 flex items-baseline gap-2">
              <span className="text-xl font-semibold text-slate-900 font-mono tabular-nums">
                {formatNumber(totals.legitimate)}
              </span>
              <span className="text-xs font-medium text-emerald-700 font-mono tabular-nums">
                {totals.totalProcessed > 0
                  ? ((totals.legitimate / totals.totalProcessed) * 100).toFixed(1)
                  : '0.0'}
                % clean
              </span>
            </div>
          </div>

          <div className="px-6 py-3.5">
            <div className="text-xs text-slate-500">Blocked Spam (24h)</div>
            <div className="mt-1 flex items-baseline gap-2">
              <span className="text-xl font-semibold text-slate-900 font-mono tabular-nums">
                {formatNumber(totals.blockedSpam)}
              </span>
              <span className="text-xs font-medium text-red-700 font-mono tabular-nums">
                {totals.blockRatePct}% block rate
              </span>
            </div>
          </div>

          <div className="px-6 py-3.5">
            <div className="text-xs text-slate-500">Spamhaus DBL / ZEN Blocks</div>
            <div className="mt-1 flex items-baseline gap-2">
              <span className="text-xl font-semibold text-slate-900 font-mono tabular-nums">
                {formatNumber(totals.spamhausHits)}
              </span>
              <span className="text-xs text-slate-500 font-mono tabular-nums">
                {totals.blockedSpam > 0
                  ? Math.round((totals.spamhausHits / totals.blockedSpam) * 100)
                  : 0}
                % of blocks
              </span>
            </div>
          </div>

          <div className="px-6 py-3.5">
            <div className="text-xs text-slate-500">SpamAssassin &amp; Review Queue</div>
            <div className="mt-1 flex items-baseline gap-2">
              <span className="text-xl font-semibold text-slate-900 font-mono tabular-nums">
                {formatNumber(totals.spamassassinHits)}
              </span>
              <span className="text-xs text-amber-700 font-mono tabular-nums">
                + {formatNumber(totals.quarantinedReview)} held for review
              </span>
            </div>
          </div>
        </div>
      )}

      {/* Recharts Canvas */}
      <div className="p-6">
        <div className="flex flex-wrap items-center justify-between gap-3 mb-4 text-xs text-slate-600">
          {chartMode === 'feed_split' ? (
            <div className="flex items-center gap-5">
              <span className="inline-flex items-center gap-2">
                <span className="w-2.5 h-2.5 rounded-xs bg-[#DC2626]" />
                Spamhaus DBL / ZEN Blocks
              </span>
              <span className="inline-flex items-center gap-2">
                <span className="w-2.5 h-2.5 rounded-xs bg-[#D97706]" />
                SpamAssassin Ruleset Blocks
              </span>
            </div>
          ) : (
            <div className="flex items-center gap-5">
              <span className="inline-flex items-center gap-2">
                <span className="w-2.5 h-2.5 rounded-xs bg-[#16A34A]" />
                Legitimate Email Volume
              </span>
              <span className="inline-flex items-center gap-2">
                <span className="w-2.5 h-2.5 rounded-xs bg-[#DC2626]" />
                Blocked Spam Volume
              </span>
              <span className="inline-flex items-center gap-2">
                <span className="w-2.5 h-2.5 rounded-xs bg-[#D97706]" />
                Quarantined Review
              </span>
            </div>
          )}
          <span className="text-slate-500">
            New QA scans update the current hourly bucket in real time
          </span>
        </div>

        <div className="h-[300px] w-full">
          <ResponsiveContainer width="100%" height="100%">
            {chartMode === 'area' ? (
              <AreaChart data={series} margin={{ top: 8, right: 12, left: 0, bottom: 0 }}>
                <defs>
                  <linearGradient id="legitFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#16A34A" stopOpacity={0.22} />
                    <stop offset="95%" stopColor="#16A34A" stopOpacity={0.02} />
                  </linearGradient>
                  <linearGradient id="spamFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#DC2626" stopOpacity={0.26} />
                    <stop offset="95%" stopColor="#DC2626" stopOpacity={0.03} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" vertical={false} />
                <XAxis
                  dataKey="hourLabel"
                  tick={{ fontSize: 11, fill: '#64748B', fontFamily: 'JetBrains Mono, monospace' }}
                  axisLine={{ stroke: '#CBD5E1' }}
                  tickLine={false}
                  interval={2}
                />
                <YAxis
                  tick={{ fontSize: 11, fill: '#64748B', fontFamily: 'JetBrains Mono, monospace' }}
                  axisLine={false}
                  tickLine={false}
                  width={46}
                />
                <Tooltip content={<CustomVolumeTooltip chartMode="area" />} />
                <Area
                  type="monotone"
                  dataKey="legitimate"
                  name="Legitimate Email"
                  stroke="#16A34A"
                  strokeWidth={2}
                  fill="url(#legitFill)"
                  isAnimationActive={false}
                />
                <Area
                  type="monotone"
                  dataKey="blockedSpam"
                  name="Blocked Spam"
                  stroke="#DC2626"
                  strokeWidth={2}
                  fill="url(#spamFill)"
                  isAnimationActive={false}
                />
                <Area
                  type="monotone"
                  dataKey="quarantinedReview"
                  name="Quarantined Review"
                  stroke="#D97706"
                  strokeWidth={1.5}
                  fill="transparent"
                  strokeDasharray="4 3"
                  isAnimationActive={false}
                />
              </AreaChart>
            ) : chartMode === 'stacked_bar' ? (
              <BarChart data={series} margin={{ top: 8, right: 12, left: 0, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" vertical={false} />
                <XAxis
                  dataKey="hourLabel"
                  tick={{ fontSize: 11, fill: '#64748B', fontFamily: 'JetBrains Mono, monospace' }}
                  axisLine={{ stroke: '#CBD5E1' }}
                  tickLine={false}
                  interval={2}
                />
                <YAxis
                  tick={{ fontSize: 11, fill: '#64748B', fontFamily: 'JetBrains Mono, monospace' }}
                  axisLine={false}
                  tickLine={false}
                  width={46}
                />
                <Tooltip content={<CustomVolumeTooltip chartMode="stacked_bar" />} />
                <Bar dataKey="legitimate" stackId="a" fill="#16A34A" radius={[0, 0, 0, 0]} isAnimationActive={false} />
                <Bar dataKey="quarantinedReview" stackId="a" fill="#D97706" isAnimationActive={false} />
                <Bar dataKey="blockedSpam" stackId="a" fill="#DC2626" radius={[2, 2, 0, 0]} isAnimationActive={false} />
              </BarChart>
            ) : (
              <BarChart data={series} margin={{ top: 8, right: 12, left: 0, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" vertical={false} />
                <XAxis
                  dataKey="hourLabel"
                  tick={{ fontSize: 11, fill: '#64748B', fontFamily: 'JetBrains Mono, monospace' }}
                  axisLine={{ stroke: '#CBD5E1' }}
                  tickLine={false}
                  interval={2}
                />
                <YAxis
                  tick={{ fontSize: 11, fill: '#64748B', fontFamily: 'JetBrains Mono, monospace' }}
                  axisLine={false}
                  tickLine={false}
                  width={46}
                />
                <Tooltip content={<CustomVolumeTooltip chartMode="feed_split" />} />
                <Bar dataKey="spamhausBlocks" stackId="b" fill="#DC2626" isAnimationActive={false} />
                <Bar dataKey="spamassassinBlocks" stackId="b" fill="#D97706" radius={[2, 2, 0, 0]} isAnimationActive={false} />
              </BarChart>
            )}
          </ResponsiveContainer>
        </div>
      </div>
    </section>
  );
}
