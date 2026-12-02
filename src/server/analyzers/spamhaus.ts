import dns from 'node:dns/promises';
import type {
  LiveIntelLookupResponse,
  ReputationLookupStatus,
  ReputationMode,
  ReputationResult,
} from '../../shared/types.ts';

const DBL_RETURN_CODES: Record<string, { category: string; isError?: boolean }> = {
  '127.0.1.2': { category: 'Spam domain (DBL)' },
  '127.0.1.4': { category: 'Phishing domain (DBL)' },
  '127.0.1.5': { category: 'Malware domain (DBL)' },
  '127.0.1.6': { category: 'Botnet C&C domain (DBL)' },
  '127.0.1.102': { category: 'Abused legit spam domain (DBL)' },
  '127.0.1.103': { category: 'Abused spammed redirector (DBL)' },
  '127.0.1.104': { category: 'Abused legit phishing domain (DBL)' },
  '127.0.1.105': { category: 'Abused legit malware domain (DBL)' },
  '127.0.1.106': { category: 'Abused legit botnet C&C (DBL)' },
  '127.0.1.254': { category: 'Query via public/open resolver rejected', isError: true },
  '127.0.1.255': { category: 'IP address queried in DBL or excessive queries', isError: true },
  '127.255.255.252': { category: 'Typing error in DNSBL name', isError: true },
  '127.255.255.254': { category: 'Anonymous query through public resolver', isError: true },
  '127.255.255.255': { category: 'Excessive number of queries', isError: true },
};

const ZEN_RETURN_CODES: Record<string, { category: string; isError?: boolean }> = {
  '127.0.0.2': { category: 'SBL — Spamhaus Block List' },
  '127.0.0.3': { category: 'CSS — Snowshoe Spam List' },
  '127.0.0.4': { category: 'XBL — Exploits Block List (CBL)' },
  '127.0.0.9': { category: 'SBL — DROP/EDROP Advisory' },
  '127.0.0.10': { category: 'PBL — ISP Policy Block List' },
  '127.0.0.11': { category: 'PBL — Spamhaus Policy Block List' },
  '127.255.255.252': { category: 'Typing error in DNSBL name', isError: true },
  '127.255.255.254': { category: 'Anonymous query through public resolver', isError: true },
  '127.255.255.255': { category: 'Excessive number of queries', isError: true },
};

// Deterministic development fixtures (Spec Section 4 & Section 8)
const FIXTURE_DBL_ENTRIES: Record<
  string,
  { status: ReputationLookupStatus; codes: string[]; categories: string[]; note: string }
> = {
  'dbltest.com': {
    status: 'listed',
    codes: ['127.0.1.2'],
    categories: ['Spam domain (DBL)'],
    note: 'Official Spamhaus DBL test domain fixture.',
  },
  'phish-event-register.example': {
    status: 'listed',
    codes: ['127.0.1.4'],
    categories: ['Phishing domain (DBL)'],
    note: 'Fixture third-party event registration host listed on Spamhaus DBL.',
  },
  'abused-tracker.example': {
    status: 'listed',
    codes: ['127.0.1.102'],
    categories: ['Abused legit spam domain (DBL)'],
    note: 'Fixture abused tracking redirector.',
  },
  'malware-cdn.example': {
    status: 'listed',
    codes: ['127.0.1.5'],
    categories: ['Malware domain (DBL)'],
    note: 'Fixture malware asset host.',
  },
  'timeout-probe.example': {
    status: 'timeout',
    codes: [],
    categories: [],
    note: 'Simulated DNS/provider query timeout (must not yield Ready).',
  },
  'error-probe.example': {
    status: 'indeterminate',
    codes: ['127.255.255.254'],
    categories: ['Anonymous query through public resolver'],
    note: 'Simulated open resolver rejection treated as indeterminate.',
  },
};

const FIXTURE_ZEN_ENTRIES: Record<
  string,
  { status: ReputationLookupStatus; codes: string[]; categories: string[]; note: string }
> = {
  '127.0.0.2': {
    status: 'listed',
    codes: ['127.0.0.2'],
    categories: ['SBL — Spamhaus Block List'],
    note: 'Official Spamhaus ZEN/SBL test IP fixture.',
  },
  '198.51.100.42': {
    status: 'listed',
    codes: ['127.0.0.3'],
    categories: ['CSS — Snowshoe Spam List'],
    note: 'Fixture compromised snowshoe relay IP.',
  },
};

const DOMAIN_REGEX = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const IPV4_REGEX = /^(?:(?:25[0-5]|2[0-4]\d|1?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|1?\d\d?)$/;

export function isValidDomain(input: string): boolean {
  return DOMAIN_REGEX.test(input.trim().toLowerCase());
}

export function isValidIpv4(input: string): boolean {
  return IPV4_REGEX.test(input.trim());
}

function reverseIpv4(ip: string): string {
  return ip.trim().split('.').reverse().join('.');
}

export function getDefaultReputationMode(): ReputationMode {
  const configured = (process.env.SPAMHAUS_MODE || '').trim().toLowerCase();
  if (configured === 'dqs_live' && process.env.SPAMHAUS_DQS_KEY) return 'dqs_live';
  if (configured === 'public_dnsbl') return 'public_dnsbl';
  if (configured === 'disabled') return 'disabled';
  if (process.env.SPAMHAUS_DQS_KEY) return 'dqs_live';
  return 'fixture';
}

function withTimeout<T>(promise: Promise<T>, ms: number): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(Object.assign(new Error('DNS_TIMEOUT'), { code: 'ETIMEOUT' }));
    }, ms);
    promise
      .then((val) => {
        clearTimeout(timer);
        resolve(val);
      })
      .catch((err) => {
        clearTimeout(timer);
        reject(err);
      });
  });
}

async function queryDnsbl(
  queryHost: string,
  returnCodeMap: Record<string, { category: string; isError?: boolean }>,
  timeoutMs = 3500
): Promise<{
  status: ReputationLookupStatus;
  returnCodes: string[];
  categories: string[];
  note?: string;
}> {
  try {
    const addresses = await withTimeout(dns.resolve4(queryHost), timeoutMs);
    if (!addresses || addresses.length === 0) {
      return { status: 'not_listed', returnCodes: [], categories: [] };
    }

    const categories: string[] = [];
    let hasKnownListing = false;
    let hasErrorOrUnknown = false;

    for (const code of addresses) {
      const mapping = returnCodeMap[code];
      if (!mapping) {
        hasErrorOrUnknown = true;
        categories.push(`Unknown return code (${code})`);
      } else if (mapping.isError) {
        hasErrorOrUnknown = true;
        categories.push(mapping.category);
      } else {
        hasKnownListing = true;
        categories.push(mapping.category);
      }
    }

    if (hasErrorOrUnknown && !hasKnownListing) {
      return {
        status: 'indeterminate',
        returnCodes: addresses,
        categories,
        note: 'Spamhaus returned an access/resolver error or unknown return code. Treated as indeterminate per policy.',
      };
    }

    return {
      status: hasKnownListing ? 'listed' : 'not_listed',
      returnCodes: addresses,
      categories,
    };
  } catch (err: unknown) {
    const code = (err as { code?: string })?.code;
    if (code === 'ENOTFOUND' || code === 'ENODATA') {
      return { status: 'not_listed', returnCodes: [], categories: [] };
    }
    if (code === 'ETIMEOUT' || code === 'TIMEOUT') {
      return {
        status: 'timeout',
        returnCodes: [],
        categories: [],
        note: `DNS lookup exceeded ${timeoutMs}ms timeout.`,
      };
    }
    return {
      status: 'provider_error',
      returnCodes: [],
      categories: [],
      note: `Resolver error (${code || 'UNKNOWN'}). Treated as indeterminate.`,
    };
  }
}

export async function lookupSpamhausDomain(
  domain: string,
  mode: ReputationMode
): Promise<ReputationResult> {
  const normalized = domain.trim().toLowerCase();
  const checkedAt = new Date().toISOString();
  const start = Date.now();

  if (mode === 'disabled') {
    return {
      target: normalized,
      targetType: 'domain',
      dataset: 'DBL',
      mode,
      status: 'not_checked',
      returnCodes: [],
      categories: [],
      latencyMs: 0,
      checkedAt,
      provenance: 'fixture_reputation_feed',
      note: 'Live Spamhaus checks are disabled pending commercial subscription.',
    };
  }

  if (!isValidDomain(normalized)) {
    return {
      target: normalized,
      targetType: 'domain',
      dataset: 'DBL',
      mode,
      status: 'indeterminate',
      returnCodes: [],
      categories: [],
      latencyMs: 0,
      checkedAt,
      provenance: mode === 'fixture' ? 'fixture_reputation_feed' : 'licensed_reputation_feed',
      note: 'Invalid domain format; skipped DBL lookup.',
    };
  }

  if (mode === 'fixture') {
    const entry = FIXTURE_DBL_ENTRIES[normalized];
    if (entry) {
      return {
        target: normalized,
        targetType: 'domain',
        dataset: 'DBL',
        mode,
        status: entry.status,
        returnCodes: entry.codes,
        categories: entry.categories,
        queryHost: `${normalized}.dbl.fixture.local`,
        latencyMs: 4,
        checkedAt,
        provenance: 'fixture_reputation_feed',
        note: entry.note,
      };
    }
    return {
      target: normalized,
      targetType: 'domain',
      dataset: 'DBL',
      mode,
      status: 'not_listed',
      returnCodes: [],
      categories: [],
      queryHost: `${normalized}.dbl.fixture.local`,
      latencyMs: 2,
      checkedAt,
      provenance: 'fixture_reputation_feed',
      note: 'Not listed in development DBL fixture dataset.',
    };
  }

  // Live DQS or Public DNSBL
  const dqsKey = (process.env.SPAMHAUS_DQS_KEY || '').trim();
  if (mode === 'dqs_live' && !dqsKey) {
    return {
      target: normalized,
      targetType: 'domain',
      dataset: 'DBL',
      mode,
      status: 'indeterminate',
      returnCodes: [],
      categories: [],
      latencyMs: 0,
      checkedAt,
      provenance: 'licensed_reputation_feed',
      note: 'SPAMHAUS_DQS_KEY is not configured in server environment variables.',
    };
  }

  // Mask DQS key in queryHost exposed to UI so secrets never leak
  const realQueryHost =
    mode === 'dqs_live'
      ? `${normalized}.${dqsKey}.dbl.dq.spamhaus.net`
      : `${normalized}.dbl.spamhaus.org`;
  const redactedQueryHost =
    mode === 'dqs_live'
      ? `${normalized}.<DQS_KEY>.dbl.dq.spamhaus.net`
      : `${normalized}.dbl.spamhaus.org`;

  const result = await queryDnsbl(realQueryHost, DBL_RETURN_CODES);
  return {
    target: normalized,
    targetType: 'domain',
    dataset: 'DBL',
    mode,
    status: result.status,
    returnCodes: result.returnCodes,
    categories: result.categories,
    queryHost: redactedQueryHost,
    latencyMs: Date.now() - start,
    checkedAt,
    provenance: 'licensed_reputation_feed',
    note: result.note,
  };
}

export async function lookupSpamhausIp(
  ip: string,
  mode: ReputationMode
): Promise<ReputationResult> {
  const normalized = ip.trim();
  const checkedAt = new Date().toISOString();
  const start = Date.now();

  if (mode === 'disabled') {
    return {
      target: normalized,
      targetType: 'ip',
      dataset: 'ZEN',
      mode,
      status: 'not_checked',
      returnCodes: [],
      categories: [],
      latencyMs: 0,
      checkedAt,
      provenance: 'fixture_reputation_feed',
      note: 'Spamhaus ZEN IP lookup disabled.',
    };
  }

  if (!isValidIpv4(normalized)) {
    return {
      target: normalized,
      targetType: 'ip',
      dataset: 'ZEN',
      mode,
      status: 'indeterminate',
      returnCodes: [],
      categories: [],
      latencyMs: 0,
      checkedAt,
      provenance: mode === 'fixture' ? 'fixture_reputation_feed' : 'licensed_reputation_feed',
      note: 'Invalid IPv4 address.',
    };
  }

  if (mode === 'fixture') {
    const entry = FIXTURE_ZEN_ENTRIES[normalized];
    if (entry) {
      return {
        target: normalized,
        targetType: 'ip',
        dataset: 'ZEN',
        mode,
        status: entry.status,
        returnCodes: entry.codes,
        categories: entry.categories,
        queryHost: `${reverseIpv4(normalized)}.zen.fixture.local`,
        latencyMs: 4,
        checkedAt,
        provenance: 'fixture_reputation_feed',
        note: entry.note,
      };
    }
    return {
      target: normalized,
      targetType: 'ip',
      dataset: 'ZEN',
      mode,
      status: 'not_listed',
      returnCodes: [],
      categories: [],
      queryHost: `${reverseIpv4(normalized)}.zen.fixture.local`,
      latencyMs: 2,
      checkedAt,
      provenance: 'fixture_reputation_feed',
      note: 'Not listed in development ZEN fixture dataset.',
    };
  }

  const dqsKey = (process.env.SPAMHAUS_DQS_KEY || '').trim();
  if (mode === 'dqs_live' && !dqsKey) {
    return {
      target: normalized,
      targetType: 'ip',
      dataset: 'ZEN',
      mode,
      status: 'indeterminate',
      returnCodes: [],
      categories: [],
      latencyMs: 0,
      checkedAt,
      provenance: 'licensed_reputation_feed',
      note: 'SPAMHAUS_DQS_KEY is not configured in server environment variables.',
    };
  }

  const rev = reverseIpv4(normalized);
  const realQueryHost =
    mode === 'dqs_live'
      ? `${rev}.${dqsKey}.zen.dq.spamhaus.net`
      : `${rev}.zen.spamhaus.org`;
  const redactedQueryHost =
    mode === 'dqs_live'
      ? `${rev}.<DQS_KEY>.zen.dq.spamhaus.net`
      : `${rev}.zen.spamhaus.org`;

  const result = await queryDnsbl(realQueryHost, ZEN_RETURN_CODES);
  return {
    target: normalized,
    targetType: 'ip',
    dataset: 'ZEN',
    mode,
    status: result.status,
    returnCodes: result.returnCodes,
    categories: result.categories,
    queryHost: redactedQueryHost,
    latencyMs: Date.now() - start,
    checkedAt,
    provenance: 'licensed_reputation_feed',
    note: result.note,
  };
}

export async function batchLookupReputation(params: {
  domains: string[];
  verifiedSendingIp: string | null;
  mode: ReputationMode;
}): Promise<ReputationResult[]> {
  const uniqueDomains = Array.from(new Set(params.domains.map((d) => d.toLowerCase()))).slice(0, 15);
  const results: ReputationResult[] = [];

  // Bounded concurrency (4 at a time)
  const chunkSize = 4;
  for (let i = 0; i < uniqueDomains.length; i += chunkSize) {
    const batch = uniqueDomains.slice(i, i + chunkSize);
    const settled = await Promise.all(batch.map((d) => lookupSpamhausDomain(d, params.mode)));
    results.push(...settled);
  }

  if (params.verifiedSendingIp && isValidIpv4(params.verifiedSendingIp)) {
    const ipResult = await lookupSpamhausIp(params.verifiedSendingIp, params.mode);
    results.push(ipResult);
  }

  return results;
}

export async function runLiveIntelLookup(
  target: string,
  mode: ReputationMode
): Promise<LiveIntelLookupResponse> {
  const trimmed = target.trim().toLowerCase();
  if (isValidIpv4(trimmed)) {
    const zen = await lookupSpamhausIp(trimmed, mode);
    return {
      target: trimmed,
      targetType: 'ip',
      mode,
      reputation: [zen],
    };
  }

  const dbl = await lookupSpamhausDomain(trimmed, mode);
  const checkedAt = new Date().toISOString();
  let spfRecords: string[] = [];
  let dmarcRecords: string[] = [];
  let mxRecords: string[] = [];

  if (isValidDomain(trimmed)) {
    try {
      const txts = await withTimeout(dns.resolveTxt(trimmed), 3000);
      spfRecords = txts.map((r) => r.join('')).filter((t) => t.toLowerCase().startsWith('v=spf1'));
    } catch {
      spfRecords = [];
    }
    try {
      const dmarcTxts = await withTimeout(dns.resolveTxt(`_dmarc.${trimmed}`), 3000);
      dmarcRecords = dmarcTxts
        .map((r) => r.join(''))
        .filter((t) => t.toLowerCase().startsWith('v=dmarc1'));
    } catch {
      dmarcRecords = [];
    }
    try {
      const mxs = await withTimeout(dns.resolveMx(trimmed), 3000);
      mxRecords = mxs
        .sort((a, b) => a.priority - b.priority)
        .map((m) => `${m.priority} ${m.exchange}`);
    } catch {
      mxRecords = [];
    }
  }

  return {
    target: trimmed,
    targetType: 'domain',
    mode,
    reputation: [dbl],
    dnsAuth: {
      spfRecords,
      dmarcRecords,
      mxRecords,
      checkedAt,
      note: 'Live DNS configuration check only — DNS records alone do not prove authentication for an uploaded email.',
    },
  };
}
