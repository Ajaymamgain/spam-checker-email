import 'dotenv/config';
import express from 'express';
import multer from 'multer';
import path from 'node:path';
import { createServer as createViteServer } from 'vite';
import type { ActorRole, ReputationMode, SourceMode } from './src/shared/types.ts';
import { ACTIVE_POLICY_VERSION } from './src/server/analyzers/policy.ts';
import { getSpamdConfig, pingSpamd } from './src/server/analyzers/spamassassin.ts';
import {
  getDefaultReputationMode,
  isValidDomain,
  isValidIpv4,
  runLiveIntelLookup,
} from './src/server/analyzers/spamhaus.ts';
import { ACTORS, MAX_UPLOAD_BYTES, qaStore, RECEIVING_DOMAIN } from './src/server/store.ts';

const PORT = Number(process.env.PORT || 3000);
const isProduction = process.env.NODE_ENV === 'production';

const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: MAX_UPLOAD_BYTES,
    files: 1,
  },
});

function resolveActor(req: express.Request) {
  const roleHeader = String(req.header('x-actor-role') || 'approver').toLowerCase() as ActorRole;
  return ACTORS[roleHeader] || ACTORS.approver;
}

function parseReputationMode(val: unknown): ReputationMode {
  const s = String(val || '').trim().toLowerCase();
  if (s === 'fixture' || s === 'disabled' || s === 'public_dnsbl' || s === 'dqs_live') {
    return s;
  }
  return getDefaultReputationMode();
}

function parseSourceMode(val: unknown): SourceMode {
  const s = String(val || '').trim().toLowerCase();
  if (s === 'actual_send' || s === 'sample_send' || s === 'upload') return s;
  return 'actual_send';
}

async function startServer() {
  await qaStore.init();

  const app = express();
  app.use(express.json({ limit: '12mb' }));

  // Threat intelligence engine status (never exposes secrets)
  app.get('/api/intel/status', async (_req, res) => {
    const spamdCfg = getSpamdConfig();
    const spamdPing = await pingSpamd();
    res.json({
      spamassassin: {
        spamdConfigured: Boolean(spamdCfg.host),
        spamdHost: spamdCfg.host || 'Local Ruleset (set SPAMD_HOST for TCP spamd)',
        spamdPort: spamdCfg.port,
        spamdReachable: spamdPing.reachable,
        engineVersion: spamdPing.version || 'SpamAssassin 4.0.1 (Diagnostic Ruleset)',
        threshold: spamdCfg.threshold,
        protocol: 'SPAMC/1.5 TCP REPORT (scan-only, no autolearn)',
      },
      spamhaus: {
        defaultMode: getDefaultReputationMode(),
        dqsConfigured: Boolean(process.env.SPAMHAUS_DQS_KEY),
        apiTokenConfigured: Boolean(process.env.SPAMHAUS_API_TOKEN),
        datasets: ['DBL (Domain Block List)', 'ZEN (SBL + CSS + XBL + PBL)'],
        dqsFormat: '<domain>.<SPAMHAUS_DQS_KEY>.dbl.dq.spamhaus.net',
        publicMirrorNote:
          'Public Spamhaus mirrors reject queries from shared/open cloud resolvers (127.255.255.254). Use SPAMHAUS_DQS_KEY or Fixture mode.',
      },
      receivingDomain: RECEIVING_DOMAIN,
      maxUploadBytes: MAX_UPLOAD_BYTES,
      rawRetentionDays: 7,
      policyVersion: ACTIVE_POLICY_VERSION,
    });
  });

  // Real-time 24h blocked spam vs legitimate email volume telemetry for Recharts
  app.get('/api/telemetry/volume-24h', (req, res) => {
    const liveTick = req.query.tick === '1';
    res.json(qaStore.getVolumeTelemetry(liveTick));
  });

  // Live Spamhaus DBL/ZEN + DNS SPF/DMARC/MX Lookup
  app.post('/api/intel/lookup', async (req, res) => {
    const target = String(req.body?.target || '').trim().toLowerCase();
    const mode = parseReputationMode(req.body?.mode);

    if (!target || (!isValidDomain(target) && !isValidIpv4(target))) {
      res.status(400).json({ error: 'Provide a valid domain name (e.g., dbltest.com) or IPv4 address.' });
      return;
    }

    try {
      const result = await runLiveIntelLookup(target, mode);
      res.json(result);
    } catch (err: unknown) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Lookup failed' });
    }
  });

  // List sample fixtures
  app.get('/api/fixtures', (_req, res) => {
    res.json({ fixtures: qaStore.getFixtureList() });
  });

  // List QA runs
  app.get('/api/runs', (_req, res) => {
    res.json({ runs: qaStore.listRuns() });
  });

  // Create a new QA run (and optionally ingest raw EML or fixture immediately)
  app.post('/api/runs', async (req, res) => {
    try {
      const sourceMode = parseSourceMode(req.body?.sourceMode);
      const platformRaw = String(req.body?.platform || 'Marketo');
      const platform = (['Marketo', 'Outreach', 'SES Direct', 'Other'].includes(platformRaw)
        ? platformRaw
        : 'Marketo') as 'Marketo' | 'Outreach' | 'SES Direct' | 'Other';

      const run = qaStore.createRun({
        sourceMode,
        platform,
        campaignId: String(req.body?.campaignId || 'MKTO-2026-NEW'),
        campaignName: String(req.body?.campaignName || 'New Campaign QA Run'),
        assetId: String(req.body?.assetId || 'EM-01'),
        revisionId: String(req.body?.revisionId || 'rev-1'),
        variant: String(req.body?.variant || 'Default'),
        owner: String(req.body?.owner || resolveActor(req).name),
        expectedSender: req.body?.expectedSender ? String(req.body.expectedSender) : null,
        expectedTrackingHost: req.body?.expectedTrackingHost
          ? String(req.body.expectedTrackingHost)
          : null,
      });

      const reputationMode = parseReputationMode(req.body?.reputationMode);
      const fixtureId = req.body?.fixtureId ? String(req.body.fixtureId) : null;
      const rawEml = req.body?.rawEml ? String(req.body.rawEml) : null;
      const simulateFault =
        req.body?.simulateFault === 'timeout' || req.body?.simulateFault === 'engine_error'
          ? req.body.simulateFault
          : null;

      if (fixtureId) {
        const fixture = qaStore.getFixtureRaw(fixtureId);
        if (!fixture) {
          res.status(404).json({ error: 'Selected fixture not found.' });
          return;
        }
        const detail = await qaStore.ingestMessage({
          runId: run.id,
          rawBuffer: Buffer.from(fixture.rawEml, 'utf8'),
          reputationMode,
          provider: sourceMode === 'upload' ? 'multipart_upload' : 'ses_ap_southeast_1',
          sendingIp: fixture.defaultSendingIp,
          trustedSesVerdicts: sourceMode === 'upload' ? undefined : fixture.defaultSesVerdicts,
          simulateFault,
        });
        res.status(201).json(detail);
        return;
      }

      if (rawEml && rawEml.trim().length > 0) {
        const buf = Buffer.from(rawEml, 'utf8');
        if (buf.length > MAX_UPLOAD_BYTES) {
          res.status(413).json({ error: 'EML payload exceeds 10 MB safety limit.' });
          return;
        }
        const detail = await qaStore.ingestMessage({
          runId: run.id,
          rawBuffer: buf,
          reputationMode,
          provider: sourceMode === 'upload' ? 'multipart_upload' : 'ses_ap_southeast_1',
          simulateFault,
        });
        res.status(201).json(detail);
        return;
      }

      res.status(201).json(qaStore.getRunDetail(run.id));
    } catch (err: unknown) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Failed to create run' });
    }
  });

  // Upload a raw .eml file for an existing run (multipart/form-data)
  app.post('/api/runs/:id/upload', upload.single('eml'), async (req, res) => {
    try {
      const file = req.file;
      if (!file) {
        res.status(400).json({ error: 'No .eml file uploaded.' });
        return;
      }
      const reputationMode = parseReputationMode(req.body?.reputationMode);
      const detail = await qaStore.ingestMessage({
        runId: req.params.id,
        rawBuffer: file.buffer,
        reputationMode,
        provider: 'multipart_upload',
      });
      res.json(detail);
    } catch (err: unknown) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Upload ingestion failed' });
    }
  });

  // Simulate SES receipt delivery to a waiting run's generated QA address
  app.post('/api/runs/:id/simulate-receipt', async (req, res) => {
    try {
      const fixtureId = String(req.body?.fixtureId || 'marketo-event-rev2-ready');
      const rawEml = req.body?.rawEml ? String(req.body.rawEml) : null;
      const reputationMode = parseReputationMode(req.body?.reputationMode);

      let buffer: Buffer;
      let sendingIp: string | null = '199.15.214.18';
      let verdicts = {
        spf: 'pass' as const,
        dkim: 'pass' as const,
        dmarc: 'pass' as const,
        dkimDomain: 'zuradigital.com',
        spfDomain: 'em.zuradigital.com',
      };

      if (rawEml && rawEml.trim().length > 0) {
        buffer = Buffer.from(rawEml, 'utf8');
      } else {
        const fixture = qaStore.getFixtureRaw(fixtureId);
        if (!fixture) {
          res.status(404).json({ error: 'Fixture not found.' });
          return;
        }
        buffer = Buffer.from(fixture.rawEml, 'utf8');
        sendingIp = fixture.defaultSendingIp;
        verdicts = fixture.defaultSesVerdicts as typeof verdicts;
      }

      const detail = await qaStore.ingestMessage({
        runId: req.params.id,
        rawBuffer: buffer,
        reputationMode,
        provider: 'ses_ap_southeast_1',
        sendingIp,
        trustedSesVerdicts: verdicts,
      });
      res.json(detail);
    } catch (err: unknown) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Simulation failed' });
    }
  });

  // Rescan an existing run with a different Spamhaus mode or fault simulation
  app.post('/api/runs/:id/rescan', async (req, res) => {
    try {
      const reputationMode = parseReputationMode(req.body?.reputationMode);
      const simulateFault =
        req.body?.simulateFault === 'timeout' || req.body?.simulateFault === 'engine_error'
          ? req.body.simulateFault
          : null;
      const detail = await qaStore.rescanRun(req.params.id, reputationMode, simulateFault);
      res.json(detail);
    } catch (err: unknown) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Rescan failed' });
    }
  });

  // Get detailed QA run report
  app.get('/api/runs/:id', (req, res) => {
    const detail = qaStore.getRunDetail(req.params.id);
    if (!detail) {
      res.status(404).json({ error: 'QA run not found' });
      return;
    }
    res.json(detail);
  });

  // Approve QA run (enforces Approver/Admin RBAC and Ready + actual_send gating)
  app.post('/api/runs/:id/approve', (req, res) => {
    try {
      const actor = resolveActor(req);
      const note = String(req.body?.note || '');
      const detail = qaStore.approveRun(req.params.id, actor, note);
      res.json(detail);
    } catch (err: unknown) {
      res.status(403).json({ error: err instanceof Error ? err.message : 'Approval rejected' });
    }
  });

  // Revoke approval
  app.post('/api/runs/:id/revoke', (req, res) => {
    try {
      const actor = resolveActor(req);
      const note = String(req.body?.note || '');
      const detail = qaStore.revokeApproval(req.params.id, actor, note);
      res.json(detail);
    } catch (err: unknown) {
      res.status(403).json({ error: err instanceof Error ? err.message : 'Revocation rejected' });
    }
  });

  // Compare two revisions
  app.get('/api/compare', (req, res) => {
    const targetId = String(req.query.target || '');
    const baselineId = String(req.query.baseline || '');
    if (!targetId || !baselineId) {
      res.status(400).json({ error: 'Provide both target and baseline run IDs.' });
      return;
    }
    try {
      const comparison = qaStore.compareRuns(targetId, baselineId);
      res.json(comparison);
    } catch (err: unknown) {
      res.status(404).json({ error: err instanceof Error ? err.message : 'Comparison failed' });
    }
  });

  // Mount Vite middleware in dev or serve static dist in production
  if (!isProduction) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Zura Email QA server running on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
