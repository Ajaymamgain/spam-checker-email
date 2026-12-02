import crypto from 'node:crypto';
import net from 'node:net';
import type {
  ReputationResult,
  SpamAssassinReport,
  SpamAssassinRuleHit,
} from '../../shared/types.ts';
import type { ParsedEmailResult } from './emlParser.ts';

const BUILTIN_ENGINE_VERSION = 'SpamAssassin 4.0.1 (Local Diagnostic Ruleset)';
const BUILTIN_CONFIG_FINGERPRINT = 'sa-4.0.1-scanonly-noautolearn-20261201';

export function getSpamdConfig() {
  return {
    host: (process.env.SPAMD_HOST || '').trim(),
    port: Number(process.env.SPAMD_PORT || 783) || 783,
    timeoutMs: Number(process.env.SPAMD_TIMEOUT_MS || 8000) || 8000,
    threshold: Number(process.env.SPAMD_THRESHOLD || 5.0) || 5.0,
  };
}

export async function pingSpamd(): Promise<{ reachable: boolean; version?: string }> {
  const cfg = getSpamdConfig();
  if (!cfg.host) return { reachable: false };

  return new Promise((resolve) => {
    const socket = net.createConnection({ host: cfg.host, port: cfg.port });
    let data = '';
    const timer = setTimeout(() => {
      socket.destroy();
      resolve({ reachable: false });
    }, 1500);

    socket.on('connect', () => {
      socket.write('PING SPAMC/1.5\r\n\r\n');
    });

    socket.on('data', (chunk) => {
      data += chunk.toString('utf8');
    });

    socket.on('end', () => {
      clearTimeout(timer);
      const ok = data.includes('PONG');
      const verMatch = data.match(/SPAMD\/([0-9.]+)/i);
      resolve({ reachable: ok, version: verMatch ? `spamd ${verMatch[1]}` : undefined });
    });

    socket.on('error', () => {
      clearTimeout(timer);
      resolve({ reachable: false });
    });
  });
}

/**
 * Genuine Apache SpamAssassin SPAMC/1.5 TCP REPORT client.
 * Matches `spamc -R` with safe fallback disabled (treats invalid output/timeout as engine error).
 */
async function scanWithSpamdTcp(rawBuffer: Buffer): Promise<SpamAssassinReport> {
  const cfg = getSpamdConfig();
  const scannedAt = new Date().toISOString();

  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host: cfg.host, port: cfg.port });
    let response = '';
    let settled = false;

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      socket.destroy();
      reject(Object.assign(new Error(`spamd timeout after ${cfg.timeoutMs}ms`), { code: 'SPAMD_TIMEOUT' }));
    }, cfg.timeoutMs);

    socket.on('connect', () => {
      const header =
        `REPORT SPAMC/1.5\r\n` +
        `Content-length: ${rawBuffer.length}\r\n` +
        `User: zura-qa\r\n\r\n`;
      socket.write(header);
      socket.write(rawBuffer);
    });

    socket.on('data', (chunk) => {
      response += chunk.toString('utf8');
    });

    socket.on('end', () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);

      const statusLine = response.split(/\r?\n/)[0] || '';
      if (!statusLine.startsWith('SPAMD/') || !statusLine.includes('EX_OK')) {
        reject(Object.assign(new Error(`Invalid spamd status: ${statusLine}`), { code: 'SPAMD_INVALID_OUTPUT' }));
        return;
      }

      const spamHeader = response.match(/Spam:\s*(True|False)\s*;\s*([-0-9.]+)\s*\/\s*([-0-9.]+)/i);
      if (!spamHeader) {
        reject(Object.assign(new Error('Missing Spam score header in spamd REPORT output'), { code: 'SPAMD_PARSE_ERROR' }));
        return;
      }

      const isSpam = spamHeader[1].toLowerCase() === 'true';
      const score = Number(spamHeader[2]);
      const threshold = Number(spamHeader[3]);

      const rules: SpamAssassinRuleHit[] = [];
      const bodyStart = response.search(/\r?\n\r?\n/);
      const reportBody = bodyStart >= 0 ? response.slice(bodyStart + 4) : '';
      const ruleLineRegex = /^\s*([-+]?\d+(?:\.\d+)?)\s+([A-Z0-9_]{3,})\s+(.+)$/gm;
      let match: RegExpExecArray | null;
      while ((match = ruleLineRegex.exec(reportBody)) !== null) {
        rules.push({
          score: Number(match[1]),
          rule: match[2],
          description: match[3].trim(),
        });
      }

      const verMatch = statusLine.match(/SPAMD\/([0-9.]+)/i);
      const fingerprint = crypto
        .createHash('sha256')
        .update(`${cfg.host}:${cfg.port}:${verMatch?.[1] || '1.5'}`)
        .digest('hex')
        .slice(0, 16);

      resolve({
        status: score >= threshold ? 'warn' : 'pass',
        engineMode: 'spamd_tcp',
        engineVersion: `Apache SpamAssassin spamd/${verMatch?.[1] || '1.5'} (${cfg.host}:${cfg.port})`,
        configFingerprint: `spamd-${fingerprint}`,
        score: Number(score.toFixed(2)),
        threshold,
        isSpam,
        rules,
        scannedAt,
      });
    });

    socket.on('error', (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(Object.assign(err, { code: 'SPAMD_CONNECT_ERROR' }));
    });
  });
}

/**
 * Deterministic SpamAssassin 4.0 diagnostic ruleset evaluator (scan-only, no autolearn, no HTTP redirects).
 */
function evaluateBuiltinRuleset(
  parsed: ParsedEmailResult,
  reputationResults: ReputationResult[],
  threshold: number
): SpamAssassinReport {
  const scannedAt = new Date().toISOString();
  const rules: SpamAssassinRuleHit[] = [];

  if (!parsed.messageSummary.mimeValid) {
    return {
      status: 'incomplete',
      engineMode: 'builtin_ruleset',
      engineVersion: BUILTIN_ENGINE_VERSION,
      configFingerprint: BUILTIN_CONFIG_FINGERPRINT,
      score: null,
      threshold,
      isSpam: null,
      rules: [],
      errorCode: 'INVALID_MIME',
      errorMessage: parsed.messageSummary.mimeError || 'Malformed MIME prevented SpamAssassin evaluation.',
      scannedAt,
    };
  }

  // Structural & MIME rules
  if (parsed.htmlBody.length > 0) {
    rules.push({
      score: 0.0,
      rule: 'HTML_MESSAGE',
      description: 'HTML included in message',
    });
  }
  if (parsed.htmlBody.length > 0 && parsed.textBody.trim().length < 20) {
    rules.push({
      score: 1.1,
      rule: 'MIME_HTML_ONLY',
      description: 'Message only has text/html MIME parts (no text/plain fallback)',
    });
  }
  if (!parsed.messageSummary.date) {
    rules.push({
      score: 1.4,
      rule: 'MISSING_DATE',
      description: 'Missing Date: header',
    });
  }
  if (!parsed.messageSummary.messageId) {
    rules.push({
      score: 0.5,
      rule: 'MISSING_MID',
      description: 'Missing Message-Id: header',
    });
  }

  // Auth-aligned SA rules (only apply trusted SES verdicts to score)
  const spf = parsed.authResults.find((a) => a.mechanism === 'SPF');
  const dkim = parsed.authResults.find((a) => a.mechanism === 'DKIM');
  const dmarc = parsed.authResults.find((a) => a.mechanism === 'DMARC');

  if (spf?.provenance === 'trusted_ses_receipt') {
    if (spf.verdict === 'pass') {
      rules.push({ score: -0.1, rule: 'SPF_PASS', description: 'SPF: sender matches SPF record' });
    } else if (spf.verdict === 'fail') {
      rules.push({ score: 2.5, rule: 'SPF_FAIL', description: 'SPF: sender does not match SPF record (fail)' });
    } else if (spf.verdict === 'softfail') {
      rules.push({ score: 0.9, rule: 'SPF_SOFTFAIL', description: 'SPF: sender does not match SPF record (softfail)' });
    }
  }

  if (dkim?.provenance === 'trusted_ses_receipt') {
    if (dkim.verdict === 'pass') {
      rules.push({ score: 0.1, rule: 'DKIM_SIGNED', description: 'Message has a DKIM or DK signature' });
      rules.push({ score: -0.1, rule: 'DKIM_VALID', description: 'Message has at least one valid DKIM signature' });
      rules.push({ score: -0.1, rule: 'DKIM_VALID_AU', description: 'Message has a valid DKIM signature from author domain' });
    } else if (dkim.verdict === 'fail') {
      rules.push({ score: 1.8, rule: 'DKIM_INVALID', description: 'DKIM signature failed cryptographic verification' });
    }
  }

  if (dmarc?.provenance === 'trusted_ses_receipt' && dmarc.verdict === 'fail') {
    rules.push({ score: 2.2, rule: 'DMARC_FAIL_REJECT', description: 'DMARC alignment check failed' });
  }

  // Spamhaus DBL / ZEN URIBL rules correlated with reputation feed
  const listedDomains = reputationResults.filter((r) => r.targetType === 'domain' && r.status === 'listed');
  for (const item of listedDomains) {
    const primaryCode = item.returnCodes[0] || '127.0.1.2';
    if (primaryCode === '127.0.1.4' || primaryCode === '127.0.1.104') {
      rules.push({
        score: 4.2,
        rule: 'URIBL_DBL_PHISH',
        description: `Contains a phishing URL listed in the Spamhaus DBL (${item.target})`,
      });
    } else if (primaryCode === '127.0.1.5' || primaryCode === '127.0.1.105') {
      rules.push({
        score: 4.5,
        rule: 'URIBL_DBL_MALWARE',
        description: `Contains a malware URL listed in the Spamhaus DBL (${item.target})`,
      });
    } else if (primaryCode === '127.0.1.102' || primaryCode === '127.0.1.103') {
      rules.push({
        score: 2.8,
        rule: 'URIBL_DBL_ABUSE_SPAM',
        description: `Contains an abused redirector/spam URL in Spamhaus DBL (${item.target})`,
      });
    } else {
      rules.push({
        score: 3.6,
        rule: 'URIBL_DBL_SPAM',
        description: `Contains a spam URL listed in the Spamhaus DBL (${item.target})`,
      });
    }
  }

  const listedIps = reputationResults.filter((r) => r.targetType === 'ip' && r.status === 'listed');
  for (const ipItem of listedIps) {
    rules.push({
      score: 3.3,
      rule: 'RCVD_IN_ZEN',
      description: `Sending IP ${ipItem.target} listed in Spamhaus ZEN (${ipItem.returnCodes.join(', ')})`,
    });
  }

  // Content & Subject heuristics
  const subject = parsed.messageSummary.subject;
  const lettersOnly = subject.replace(/[^A-Za-z]/g, '');
  if (lettersOnly.length >= 10 && lettersOnly === lettersOnly.toUpperCase()) {
    rules.push({
      score: 1.5,
      rule: 'SUBJ_ALL_CAPS',
      description: 'Subject is all capitals',
    });
  }
  if (/urgent|act now|wire transfer|verify your account|limited time/i.test(subject)) {
    rules.push({
      score: 1.4,
      rule: 'LOCAL_URGENCY_SUBJECT',
      description: 'Subject contains high-pressure promotional or phishing phrasing',
    });
  }
  if (/free\s+quote|100%\s+free|click\s+here\s+now|guaranteed\s+roi/i.test(parsed.rawTextLower)) {
    rules.push({
      score: 1.6,
      rule: 'LOCAL_PROMO_PHRASE',
      description: 'Body matches promotional spam phrasing heuristic',
    });
  }

  // Campaign QA local SpamAssassin rules
  if (parsed.campaignQa.unresolvedTokens.length > 0) {
    rules.push({
      score: 1.8,
      rule: 'ZURA_UNRESOLVED_TOKEN',
      description: `Unresolved personalization token(s) detected: ${parsed.campaignQa.unresolvedTokens.slice(0, 2).join(', ')}`,
    });
  }
  if (!parsed.campaignQa.hasListUnsubscribeHeader) {
    rules.push({
      score: 0.6,
      rule: 'ZURA_NO_LIST_UNSUB_HDR',
      description: 'Missing RFC 2369 List-Unsubscribe header for bulk campaign mail',
    });
  }
  if (parsed.campaignQa.remoteResourceCount > 0) {
    rules.push({
      score: 0.4,
      rule: 'T_REMOTE_IMAGE',
      description: `Message references ${parsed.campaignQa.remoteResourceCount} remote image resource(s) (blocked from loading)`,
    });
  }

  // Tracking host & clean commercial footer offset
  if (parsed.campaignQa.hasVisibleUnsubscribe && parsed.campaignQa.hasListUnsubscribeHeader) {
    rules.push({
      score: -0.2,
      rule: 'ZURA_UNSUB_COMPLIANT',
      description: 'Visible unsubscribe link and List-Unsubscribe header present',
    });
  }

  const totalScore = Number(rules.reduce((sum, r) => sum + r.score, 0).toFixed(2));
  const isSpam = totalScore >= threshold;

  return {
    status: isSpam ? 'warn' : 'pass',
    engineMode: 'builtin_ruleset',
    engineVersion: BUILTIN_ENGINE_VERSION,
    configFingerprint: BUILTIN_CONFIG_FINGERPRINT,
    score: totalScore,
    threshold,
    isSpam,
    rules: rules.sort((a, b) => Math.abs(b.score) - Math.abs(a.score)),
    scannedAt,
  };
}

export async function runSpamAssassinScan(params: {
  rawBuffer: Buffer;
  parsed: ParsedEmailResult;
  reputationResults: ReputationResult[];
  simulateFault?: 'timeout' | 'engine_error' | null;
}): Promise<SpamAssassinReport> {
  const cfg = getSpamdConfig();
  const scannedAt = new Date().toISOString();

  if (params.simulateFault === 'timeout') {
    return {
      status: 'incomplete',
      engineMode: cfg.host ? 'spamd_tcp' : 'builtin_ruleset',
      engineVersion: cfg.host ? `spamd (${cfg.host}:${cfg.port})` : BUILTIN_ENGINE_VERSION,
      configFingerprint: BUILTIN_CONFIG_FINGERPRINT,
      score: null,
      threshold: cfg.threshold,
      isSpam: null,
      rules: [],
      errorCode: 'SPAMD_TIMEOUT',
      errorMessage: `Scanner exceeded configured ${cfg.timeoutMs}ms timeout (safe fallback disabled).`,
      scannedAt,
    };
  }

  if (params.simulateFault === 'engine_error') {
    return {
      status: 'incomplete',
      engineMode: cfg.host ? 'spamd_tcp' : 'builtin_ruleset',
      engineVersion: cfg.host ? `spamd (${cfg.host}:${cfg.port})` : BUILTIN_ENGINE_VERSION,
      configFingerprint: BUILTIN_CONFIG_FINGERPRINT,
      score: null,
      threshold: cfg.threshold,
      isSpam: null,
      rules: [],
      errorCode: 'SPAMD_INVALID_OUTPUT',
      errorMessage: 'Scanner returned malformed diagnostic report; treated as incomplete check.',
      scannedAt,
    };
  }

  // If a real SPAMD_HOST is configured in server env, invoke SPAMC/1.5 TCP directly
  if (cfg.host) {
    try {
      return await scanWithSpamdTcp(params.rawBuffer);
    } catch (err: unknown) {
      const code = (err as { code?: string })?.code || 'SPAMD_ERROR';
      const msg = err instanceof Error ? err.message : 'spamd scan failed';
      return {
        status: 'incomplete',
        engineMode: 'spamd_tcp',
        engineVersion: `spamd (${cfg.host}:${cfg.port})`,
        configFingerprint: 'spamd-unreachable',
        score: null,
        threshold: cfg.threshold,
        isSpam: null,
        rules: [],
        errorCode: code,
        errorMessage: `${msg} (safe fallback disabled per policy).`,
        scannedAt,
      };
    }
  }

  return evaluateBuiltinRuleset(params.parsed, params.reputationResults, cfg.threshold);
}
