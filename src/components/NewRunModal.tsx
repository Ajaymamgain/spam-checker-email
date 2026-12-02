import { useState } from 'react';
import { X } from 'lucide-react';
import type { FixtureSummary, QaRun, ReputationMode, SourceMode } from '../shared/types';

interface NewRunModalProps {
  open: boolean;
  fixtures: FixtureSummary[];
  busy: boolean;
  onClose: () => void;
  onSubmit: (payload: {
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
  }) => Promise<void>;
}

export function NewRunModal({ open, fixtures, busy, onClose, onSubmit }: NewRunModalProps) {
  const [sourceMode, setSourceMode] = useState<SourceMode>('actual_send');
  const [platform, setPlatform] = useState<QaRun['platform']>('Marketo');
  const [campaignId, setCampaignId] = useState('MKTO-2026-Q4-LAUNCH');
  const [campaignName, setCampaignName] = useState('Q4 Enterprise Security Launch');
  const [assetId, setAssetId] = useState('EM-LAUNCH-01');
  const [revisionId, setRevisionId] = useState('rev-1');
  const [variant, setVariant] = useState('A-Primary');
  const [owner, setOwner] = useState('Maya Chen');
  const [expectedSender, setExpectedSender] = useState('events@zuradigital.com');
  const [expectedTrackingHost, setExpectedTrackingHost] = useState('click.zuradigital.com');
  const [reputationMode, setReputationMode] = useState<ReputationMode>('fixture');
  const [intakeOption, setIntakeOption] = useState<'fixture' | 'paste' | 'address_only'>('fixture');
  const [fixtureId, setFixtureId] = useState(fixtures[0]?.id || 'marketo-event-rev1-hold');
  const [rawEml, setRawEml] = useState('');

  if (!open) return null;

  const handleApplyFixtureMeta = (id: string) => {
    setFixtureId(id);
    const f = fixtures.find((item) => item.id === id);
    if (f) {
      setCampaignId(f.campaignId);
      setCampaignName(f.campaignName);
      setAssetId(f.assetId);
      setRevisionId(f.revisionId);
      setVariant(f.variant);
      setExpectedSender(f.expectedSender);
      setExpectedTrackingHost(f.expectedTrackingHost);
      setSourceMode(f.recommendedMode);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    await onSubmit({
      sourceMode,
      platform,
      campaignId,
      campaignName,
      assetId,
      revisionId,
      variant,
      owner,
      expectedSender,
      expectedTrackingHost,
      reputationMode,
      fixtureId: intakeOption === 'fixture' ? fixtureId : undefined,
      rawEml: intakeOption === 'paste' ? rawEml : undefined,
    });
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/45 p-4">
      <div className="bg-white border border-slate-200 rounded-lg shadow-lg w-full max-w-2xl max-h-[90vh] overflow-y-auto">
        <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
          <div>
            <h2 className="text-base font-semibold text-slate-900">Create Email Security QA Run</h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Scan a campaign message with SpamAssassin &amp; Spamhaus DBL/ZEN feeds.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 text-slate-500 hover:text-slate-900 rounded-md hover:bg-slate-100 cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-6 space-y-5 text-xs">
          {/* Source Mode */}
          <div>
            <label className="block font-medium text-slate-700 mb-1.5">Evidence Source Mode</label>
            <div className="grid grid-cols-3 gap-2">
              {(
                [
                  { id: 'actual_send', label: 'Actual Send', desc: 'Trusted SES receipt · Approvable' },
                  { id: 'sample_send', label: 'Sample Send', desc: 'Content & token QA only' },
                  { id: 'upload', label: 'EML Upload', desc: 'Incident investigation only' },
                ] as const
              ).map((opt) => (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => setSourceMode(opt.id)}
                  className={`p-3 text-left border rounded-md transition-colors cursor-pointer ${
                    sourceMode === opt.id
                      ? 'border-blue-600 bg-blue-50/50 text-slate-900'
                      : 'border-slate-200 bg-white text-slate-600 hover:bg-slate-50'
                  }`}
                >
                  <div className="font-semibold">{opt.label}</div>
                  <div className="text-[11px] text-slate-500 mt-0.5">{opt.desc}</div>
                </button>
              ))}
            </div>
          </div>

          {/* Campaign Metadata Grid */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block font-medium text-slate-700 mb-1">Campaign Name</label>
              <input
                required
                type="text"
                value={campaignName}
                onChange={(e) => setCampaignName(e.target.value)}
                className="w-full px-3 py-2 border border-slate-200 rounded-md text-slate-900"
              />
            </div>
            <div>
              <label className="block font-medium text-slate-700 mb-1">Campaign ID</label>
              <input
                required
                type="text"
                value={campaignId}
                onChange={(e) => setCampaignId(e.target.value)}
                className="w-full px-3 py-2 border border-slate-200 rounded-md font-mono text-slate-900"
              />
            </div>
            <div>
              <label className="block font-medium text-slate-700 mb-1">Asset ID &amp; Revision</label>
              <div className="grid grid-cols-2 gap-2">
                <input
                  required
                  type="text"
                  value={assetId}
                  onChange={(e) => setAssetId(e.target.value)}
                  placeholder="Asset ID"
                  className="w-full px-3 py-2 border border-slate-200 rounded-md font-mono text-slate-900"
                />
                <input
                  required
                  type="text"
                  value={revisionId}
                  onChange={(e) => setRevisionId(e.target.value)}
                  placeholder="rev-1"
                  className="w-full px-3 py-2 border border-slate-200 rounded-md font-mono text-slate-900"
                />
              </div>
            </div>
            <div>
              <label className="block font-medium text-slate-700 mb-1">Platform &amp; Owner</label>
              <div className="grid grid-cols-2 gap-2">
                <select
                  value={platform}
                  onChange={(e) => setPlatform(e.target.value as QaRun['platform'])}
                  className="w-full px-3 py-2 border border-slate-200 rounded-md bg-white text-slate-900"
                >
                  <option value="Marketo">Marketo</option>
                  <option value="Outreach">Outreach</option>
                  <option value="SES Direct">SES Direct</option>
                  <option value="Other">Other</option>
                </select>
                <input
                  type="text"
                  value={owner}
                  onChange={(e) => setOwner(e.target.value)}
                  className="w-full px-3 py-2 border border-slate-200 rounded-md text-slate-900"
                />
              </div>
            </div>
            <div>
              <label className="block font-medium text-slate-700 mb-1">Expected Sender</label>
              <input
                type="text"
                value={expectedSender}
                onChange={(e) => setExpectedSender(e.target.value)}
                className="w-full px-3 py-2 border border-slate-200 rounded-md font-mono text-slate-900"
              />
            </div>
            <div>
              <label className="block font-medium text-slate-700 mb-1">Expected Tracking Host</label>
              <input
                type="text"
                value={expectedTrackingHost}
                onChange={(e) => setExpectedTrackingHost(e.target.value)}
                className="w-full px-3 py-2 border border-slate-200 rounded-md font-mono text-slate-900"
              />
            </div>
          </div>

          {/* Threat Intel Feed Mode */}
          <div>
            <label className="block font-medium text-slate-700 mb-1">Spamhaus Feed Adapter Mode</label>
            <select
              value={reputationMode}
              onChange={(e) => setReputationMode(e.target.value as ReputationMode)}
              className="w-full px-3 py-2 border border-slate-200 rounded-md bg-white text-slate-900"
            >
              <option value="fixture">Development Fixture Dataset (DBL + ZEN test entries)</option>
              <option value="dqs_live">Live Spamhaus DQS (requires SPAMHAUS_DQS_KEY)</option>
              <option value="public_dnsbl">Public Spamhaus DNSBL (dbl.spamhaus.org / zen.spamhaus.org)</option>
              <option value="disabled">Disabled (returns Not Checked / Incomplete)</option>
            </select>
          </div>

          {/* Intake Payload Option */}
          <div className="pt-3 border-t border-slate-200 space-y-3">
            <div className="flex items-center gap-2">
              {(
                [
                  { id: 'fixture', label: 'Run with Test Fixture' },
                  { id: 'paste', label: 'Paste Raw RFC 5322 EML' },
                  { id: 'address_only', label: 'Generate QA Address Only' },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setIntakeOption(tab.id)}
                  className={`px-3 py-1.5 font-medium rounded-md border cursor-pointer ${
                    intakeOption === tab.id
                      ? 'bg-slate-900 text-white border-slate-900'
                      : 'bg-white text-slate-600 border-slate-200 hover:bg-slate-50'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            {intakeOption === 'fixture' && (
              <div>
                <select
                  value={fixtureId}
                  onChange={(e) => handleApplyFixtureMeta(e.target.value)}
                  className="w-full px-3 py-2 border border-slate-200 rounded-md bg-white text-slate-900"
                >
                  {fixtures.map((f) => (
                    <option key={f.id} value={f.id}>
                      {f.name}
                    </option>
                  ))}
                </select>
                <p className="text-[11px] text-slate-500 mt-1">
                  {fixtures.find((f) => f.id === fixtureId)?.description}
                </p>
              </div>
            )}

            {intakeOption === 'paste' && (
              <textarea
                rows={6}
                required
                value={rawEml}
                onChange={(e) => setRawEml(e.target.value)}
                placeholder={'From: sender@example.com\nTo: qa@zuradigital.com\nSubject: Test\n\nBody text with https://dbltest.com'}
                className="w-full px-3 py-2 border border-slate-200 rounded-md font-mono text-[11px] text-slate-900"
              />
            )}

            {intakeOption === 'address_only' && (
              <p className="text-slate-600">
                Creates a waiting run with a single-use <span className="font-mono">run-&lt;token&gt;@qa.zuradigital.com</span> address so you can upload an .eml file or simulate SES receipt later.
              </p>
            )}
          </div>

          <div className="pt-3 border-t border-slate-200 flex items-center justify-end gap-2">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2 font-medium text-slate-700 bg-white border border-slate-200 rounded-md hover:bg-slate-50 cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={busy}
              className="px-4 py-2 font-medium text-white bg-blue-600 rounded-md hover:bg-blue-700 disabled:opacity-50 cursor-pointer"
            >
              {busy ? 'Creating & Scanning...' : 'Create QA Run'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
