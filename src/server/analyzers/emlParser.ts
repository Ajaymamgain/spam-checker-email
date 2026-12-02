import crypto from 'node:crypto';
import { domainToASCII } from 'node:url';
import type {
  AuthMechanismResult,
  AuthVerdict,
  CampaignQaSummary,
  DomainInventoryItem,
  DomainRole,
  MessageSummary,
  ReceiptRecord,
  SourceMode,
} from '../../shared/types.ts';

export interface ParsedEmailResult {
  headers: Record<string, string[]>;
  messageSummary: MessageSummary;
  authResults: AuthMechanismResult[];
  domains: DomainInventoryItem[];
  campaignQa: CampaignQaSummary;
  htmlBody: string;
  textBody: string;
  rawTextLower: string;
  sendingIpCandidate: string | null;
  parseLimitations: string[];
}

function decodeQuotedPrintable(input: string): string {
  return input
    .replace(/=\r?\n/g, '')
    .replace(/=([0-9A-Fa-f]{2})/g, (_, hex: string) =>
      String.fromCharCode(parseInt(hex, 16))
    );
}

function decodeBody(raw: string, encoding?: string): string {
  const enc = (encoding || '').trim().toLowerCase();
  if (enc === 'quoted-printable') {
    return decodeQuotedPrintable(raw);
  }
  if (enc === 'base64') {
    try {
      const cleaned = raw.replace(/\s+/g, '');
      return Buffer.from(cleaned, 'base64').toString('utf8');
    } catch {
      return raw;
    }
  }
  return raw;
}

function parseHeadersBlock(headerBlock: string): Record<string, string[]> {
  const unfolded = headerBlock.replace(/\r?\n([ \t]+)/g, ' ');
  const lines = unfolded.split(/\r?\n/);
  const headers: Record<string, string[]> = {};

  for (const line of lines) {
    const colonIdx = line.indexOf(':');
    if (colonIdx <= 0) continue;
    const key = line.slice(0, colonIdx).trim().toLowerCase();
    const val = line.slice(colonIdx + 1).trim();
    if (!headers[key]) headers[key] = [];
    headers[key].push(val);
  }
  return headers;
}

function getHeader(headers: Record<string, string[]>, name: string): string | null {
  const vals = headers[name.toLowerCase()];
  return vals && vals.length > 0 ? vals[0] : null;
}

function extractEmailDomain(headerValue: string | null): string | null {
  if (!headerValue) return null;
  const match = headerValue.match(/([A-Za-z0-9._%+-]+)@([A-Za-z0-9.-]+\.[A-Za-z\u0080-\uffff]{2,})/);
  if (!match) return null;
  return match[2].toLowerCase().replace(/\.$/, '');
}

function extractEmailAddress(headerValue: string | null): string | null {
  if (!headerValue) return null;
  const angle = headerValue.match(/<([^>\s]+@[^>\s]+)>/);
  if (angle) return angle[1].toLowerCase();
  const plain = headerValue.match(/([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})/);
  return plain ? plain[1].toLowerCase() : null;
}

function stripHtmlToSafeText(html: string): string {
  return html
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/(p|div|tr|h1|h2|h3|h4|li)>/gi, '\n')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/[ \t]+/g, ' ')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

function extractMultipartBodies(
  rawBody: string,
  contentType: string,
  transferEncoding?: string
): { html: string; text: string } {
  const boundaryMatch = contentType.match(/boundary=(?:"([^"]+)"|([^;\s]+))/i);
  if (!boundaryMatch) {
    const decoded = decodeBody(rawBody, transferEncoding);
    if (contentType.toLowerCase().includes('text/html')) {
      return { html: decoded, text: '' };
    }
    return { html: '', text: decoded };
  }

  const boundary = boundaryMatch[1] || boundaryMatch[2];
  const parts = rawBody.split(`--${boundary}`);
  let html = '';
  let text = '';

  for (const part of parts.slice(1)) {
    const trimmed = part.trim();
    if (!trimmed || trimmed === '--') continue;

    const splitIdx = part.search(/\r?\n\r?\n/);
    if (splitIdx === -1) continue;

    const partHeaderBlock = part.slice(0, splitIdx);
    const partBodyRaw = part.slice(splitIdx).replace(/^\r?\n\r?\n/, '').replace(/\r?\n--$/, '');
    const partHeaders = parseHeadersBlock(partHeaderBlock);
    const partCt = (getHeader(partHeaders, 'content-type') || 'text/plain').toLowerCase();
    const partEnc = getHeader(partHeaders, 'content-transfer-encoding') || undefined;

    if (partCt.includes('multipart/')) {
      const nested = extractMultipartBodies(partBodyRaw, partCt, partEnc);
      if (nested.html && !html) html = nested.html;
      if (nested.text && !text) text = nested.text;
    } else if (partCt.includes('text/html')) {
      html += (html ? '\n' : '') + decodeBody(partBodyRaw, partEnc);
    } else if (partCt.includes('text/plain')) {
      text += (text ? '\n' : '') + decodeBody(partBodyRaw, partEnc);
    }
  }

  return { html, text };
}

function normalizeHost(rawHost: string): { raw: string; ascii: string; isIdna: boolean } | null {
  const cleaned = rawHost.trim().toLowerCase().replace(/\.$/, '').replace(/^\[|\]$/g, '');
  if (!cleaned || cleaned.includes(' ') || !cleaned.includes('.')) return null;
  const ascii = domainToASCII(cleaned);
  if (!ascii) return null;
  return {
    raw: cleaned,
    ascii: ascii.toLowerCase(),
    isIdna: ascii.toLowerCase() !== cleaned,
  };
}

function classifyLinkRole(
  hostname: string,
  anchorText: string,
  resourceType: DomainInventoryItem['resourceType'],
  expectedTrackingHost: string | null,
  senderDomain: string | null
): DomainRole {
  if (resourceType === 'image' || resourceType === 'stylesheet') {
    return 'image_host';
  }
  const lowerHost = hostname.toLowerCase();
  const lowerText = anchorText.toLowerCase();

  if (lowerText.includes('unsubscribe') || lowerText.includes('manage preferences') || lowerHost.includes('unsub')) {
    return 'unsubscribe_host';
  }
  if (
    (expectedTrackingHost && lowerHost === expectedTrackingHost.toLowerCase()) ||
    lowerHost.startsWith('click.') ||
    lowerHost.startsWith('go.') ||
    lowerHost.startsWith('track.') ||
    lowerHost.includes('mktotracking') ||
    lowerHost.includes('em-click')
  ) {
    return 'tracking_host';
  }
  if (
    lowerHost.includes('event') ||
    lowerHost.includes('register') ||
    lowerHost.includes('webinar') ||
    lowerHost.includes('zoom') ||
    lowerHost.includes('cvent') ||
    lowerHost.includes('luma')
  ) {
    if (senderDomain && lowerHost.endsWith(senderDomain)) {
      return 'primary_cta';
    }
    return 'third_party_event_host';
  }
  if (
    lowerText.includes('register') ||
    lowerText.includes('rsvp') ||
    lowerText.includes('reserve') ||
    lowerText.includes('join') ||
    lowerText.includes('get started') ||
    lowerText.includes('book')
  ) {
    return 'primary_cta';
  }
  return 'other_link';
}

function parseAuthVerdict(value: string | undefined): AuthVerdict {
  if (!value) return 'unknown';
  const v = value.toLowerCase();
  if (v === 'pass') return 'pass';
  if (v === 'fail' || v === 'hardfail') return 'fail';
  if (v === 'softfail') return 'softfail';
  if (v === 'neutral') return 'neutral';
  if (v === 'none') return 'none';
  if (v === 'temperror') return 'temperror';
  if (v === 'permerror') return 'permerror';
  return 'unknown';
}

export function parseEmlMessage(params: {
  rawBuffer: Buffer;
  sourceMode: SourceMode;
  receipt: ReceiptRecord;
  expectedSender: string | null;
  expectedTrackingHost: string | null;
}): ParsedEmailResult {
  const { rawBuffer, sourceMode, receipt, expectedSender, expectedTrackingHost } = params;
  const rawString = rawBuffer.toString('utf8');
  const sha256 = crypto.createHash('sha256').update(rawBuffer).digest('hex');
  const nowIso = new Date().toISOString();

  const headerEndIdx = rawString.search(/\r?\n\r?\n/);
  const parseLimitations: string[] = [];

  if (headerEndIdx === -1 || !rawString.includes(':')) {
    return {
      headers: {},
      messageSummary: {
        subject: '(Invalid MIME message)',
        from: '(Unknown)',
        to: '(Unknown)',
        envelopeRecipient: receipt.envelopeRecipient,
        envelopeMismatch: false,
        date: null,
        messageId: null,
        returnPath: null,
        marketoId: null,
        plainTextPreview: 'Unable to parse RFC 5322 headers or MIME body structure.',
        byteSize: rawBuffer.length,
        sha256,
        mimeValid: false,
        mimeError: 'Missing RFC 5322 header separator or malformed MIME syntax.',
        historicalSpamHeader: null,
      },
      authResults: [],
      domains: [],
      campaignQa: {
        unresolvedTokens: [],
        hasVisibleUnsubscribe: false,
        hasListUnsubscribeHeader: false,
        hasListUnsubscribePostHeader: false,
        visibleSender: null,
        expectedSender,
        senderMatchesExpected: expectedSender ? false : null,
        observedTrackingHosts: [],
        expectedTrackingHost,
        trackingHostMatchesExpected: expectedTrackingHost ? false : null,
        thirdPartyHosts: [],
        remoteResourceCount: 0,
      },
      htmlBody: '',
      textBody: '',
      rawTextLower: rawString.toLowerCase(),
      sendingIpCandidate: receipt.sendingIp,
      parseLimitations: ['Invalid MIME structure prevented header and URL extraction.'],
    };
  }

  const headerBlock = rawString.slice(0, headerEndIdx);
  const bodyBlock = rawString.slice(headerEndIdx).replace(/^\r?\n\r?\n/, '');
  const headers = parseHeadersBlock(headerBlock);

  const subject = getHeader(headers, 'subject') || '(No Subject)';
  const from = getHeader(headers, 'from') || '(Missing From)';
  const to = getHeader(headers, 'to') || '(Undisclosed Recipients)';
  const date = getHeader(headers, 'date');
  const messageId = getHeader(headers, 'message-id');
  const returnPath = getHeader(headers, 'return-path');
  const marketoId = getHeader(headers, 'x-marketo-id') || getHeader(headers, 'x-mkto-id');
  const contentType = getHeader(headers, 'content-type') || 'text/plain';
  const transferEncoding = getHeader(headers, 'content-transfer-encoding') || undefined;
  const historicalSpamHeader = getHeader(headers, 'x-spam-status');

  const { html, text } = extractMultipartBodies(bodyBlock, contentType, transferEncoding);
  const plainFromHtml = html ? stripHtmlToSafeText(html) : '';
  const combinedPlainText = (text || plainFromHtml || '').trim();
  const plainTextPreview = combinedPlainText.slice(0, 1400);

  // Extract sending IP from trusted receipt or Received header (only verified when SES receipt provides it)
  let sendingIpCandidate: string | null = receipt.sendingIp || null;
  if (!sendingIpCandidate && headers['received']) {
    for (const r of headers['received']) {
      const ipMatch = r.match(/\[(\d{1,3}(?:\.\d{1,3}){3})\]/);
      if (ipMatch && !ipMatch[1].startsWith('10.') && !ipMatch[1].startsWith('127.') && !ipMatch[1].startsWith('192.168.')) {
        sendingIpCandidate = ipMatch[1];
        break;
      }
    }
  }

  // Envelope vs visible To check
  const visibleToAddr = extractEmailAddress(to);
  const envelopeMismatch = Boolean(
    receipt.envelopeRecipient &&
    visibleToAddr &&
    receipt.envelopeRecipient.toLowerCase() !== visibleToAddr.toLowerCase()
  );

  // Authentication Provenance Separation (Spec Section 4)
  const authResults: AuthMechanismResult[] = [];
  const visibleSenderDomain = extractEmailDomain(from);
  const envelopeSenderDomain = extractEmailDomain(returnPath);
  const dkimHeader = getHeader(headers, 'dkim-signature');
  const dkimDomainMatch = dkimHeader?.match(/\bd=([A-Za-z0-9.-]+)/i);
  const dkimDomain = dkimDomainMatch ? dkimDomainMatch[1].toLowerCase() : null;

  if (receipt.provider === 'ses_ap_southeast_1' && receipt.trustedSesVerdicts) {
    const v = receipt.trustedSesVerdicts;
    authResults.push(
      {
        mechanism: 'SPF',
        verdict: v.spf,
        identity: v.spfDomain || envelopeSenderDomain || visibleSenderDomain,
        source: 'AWS SES Receipt (ap-southeast-1)',
        provenance: 'trusted_ses_receipt',
        timestamp: receipt.receivedAt,
        note: 'Observed directly from trusted SES receipt metadata at SMTP ingress.',
      },
      {
        mechanism: 'DKIM',
        verdict: v.dkim,
        identity: v.dkimDomain || dkimDomain,
        source: 'AWS SES Receipt (ap-southeast-1)',
        provenance: 'trusted_ses_receipt',
        timestamp: receipt.receivedAt,
        note: 'Cryptographic signature verdict from SES ingress.',
      },
      {
        mechanism: 'DMARC',
        verdict: v.dmarc,
        identity: visibleSenderDomain,
        source: 'AWS SES Receipt (ap-southeast-1)',
        provenance: 'trusted_ses_receipt',
        timestamp: receipt.receivedAt,
        note: 'Header From alignment evaluated by SES ingress.',
      }
    );
  } else {
    // Upload mode: preserve declared headers strictly as UNVERIFIED historical evidence
    const authResHeaders = headers['authentication-results'] || [];
    const joinedAuth = authResHeaders.join('; ');
    const spfMatch = joinedAuth.match(/spf=([a-z]+)/i) || (getHeader(headers, 'received-spf') || '').match(/^([a-z]+)/i);
    const dkimMatch = joinedAuth.match(/dkim=([a-z]+)/i);
    const dmarcMatch = joinedAuth.match(/dmarc=([a-z]+)/i);

    const unverifiedNote =
      'Declared header from uploaded EML file. Unverified historical evidence — headers in uploaded files can be forged and do not establish delivery authentication.';

    authResults.push(
      {
        mechanism: 'SPF',
        verdict: spfMatch ? parseAuthVerdict(spfMatch[1]) : 'none',
        identity: envelopeSenderDomain || visibleSenderDomain,
        source: authResHeaders.length > 0 ? 'Uploaded Authentication-Results header' : 'Not declared in upload',
        provenance: 'unverified_uploaded_header',
        timestamp: receipt.receivedAt,
        note: unverifiedNote,
      },
      {
        mechanism: 'DKIM',
        verdict: dkimMatch ? parseAuthVerdict(dkimMatch[1]) : dkimDomain ? 'unknown' : 'none',
        identity: dkimDomain,
        source: authResHeaders.length > 0 ? 'Uploaded Authentication-Results header' : dkimDomain ? 'Declared DKIM-Signature header' : 'Not declared in upload',
        provenance: 'unverified_uploaded_header',
        timestamp: receipt.receivedAt,
        note: unverifiedNote,
      },
      {
        mechanism: 'DMARC',
        verdict: dmarcMatch ? parseAuthVerdict(dmarcMatch[1]) : 'none',
        identity: visibleSenderDomain,
        source: authResHeaders.length > 0 ? 'Uploaded Authentication-Results header' : 'Not declared in upload',
        provenance: 'unverified_uploaded_header',
        timestamp: receipt.receivedAt,
        note: unverifiedNote,
      }
    );
  }

  // Domain Inventory Extraction (Spec Section 4: strip paths/queries/fragments, convert IDNA to ASCII)
  const domainMap = new Map<string, DomainInventoryItem>();
  const addDomain = (
    rawHost: string,
    role: DomainRole,
    resourceType: DomainInventoryItem['resourceType'],
    location: string,
    strippedPathNotice: boolean
  ) => {
    const norm = normalizeHost(rawHost);
    if (!norm) {
      parseLimitations.push(`Unparseable hostname encountered in ${location}: "${rawHost.slice(0, 60)}"`);
      return;
    }
    const key = `${norm.ascii}|${role}|${resourceType}`;
    const existing = domainMap.get(key);
    if (existing) {
      existing.occurrences += 1;
      return;
    }
    domainMap.set(key, {
      id: `dom-${domainMap.size + 1}`,
      rawHostname: norm.raw,
      asciiHostname: norm.ascii,
      isIdna: norm.isIdna,
      role,
      resourceType,
      location,
      occurrences: 1,
      strippedPathNotice,
    });
  };

  if (visibleSenderDomain) {
    addDomain(visibleSenderDomain, 'visible_sender', 'sender_header', 'Header: From', false);
  }
  if (envelopeSenderDomain && envelopeSenderDomain !== visibleSenderDomain) {
    addDomain(envelopeSenderDomain, 'envelope_sender', 'sender_header', 'Header: Return-Path', false);
  }
  if (dkimDomain) {
    addDomain(dkimDomain, 'dkim_signer', 'dkim_header', 'Header: DKIM-Signature (d=)', false);
  }

  let remoteResourceCount = 0;

  // HTML <a href="...">
  const anchorRegex = /<a\b[^>]*href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi;
  let m: RegExpExecArray | null;
  while ((m = anchorRegex.exec(html)) !== null) {
    const rawUrl = m[1].trim();
    const anchorText = stripHtmlToSafeText(m[2]);
    if (rawUrl.startsWith('mailto:') || rawUrl.startsWith('#') || rawUrl.startsWith('tel:')) continue;
    try {
      const parsed = new URL(rawUrl);
      const role = classifyLinkRole(parsed.hostname, anchorText, 'link', expectedTrackingHost, visibleSenderDomain);
      const hasStrippedParts = Boolean(
        (parsed.pathname && parsed.pathname !== '/') || parsed.search || parsed.hash
      );
      addDomain(parsed.hostname, role, 'link', 'HTML body <a href>', hasStrippedParts);
    } catch {
      parseLimitations.push(`Malformed link URL in HTML body: "${rawUrl.slice(0, 60)}"`);
    }
  }

  // HTML <img src="..."> (Never loaded remotely; tracked as inert inventory)
  const imgRegex = /<img\b[^>]*src=["']([^"']+)["'][^>]*>/gi;
  while ((m = imgRegex.exec(html)) !== null) {
    const rawUrl = m[1].trim();
    if (rawUrl.startsWith('cid:') || rawUrl.startsWith('data:')) continue;
    remoteResourceCount += 1;
    try {
      const parsed = new URL(rawUrl);
      const hasStrippedParts = Boolean(
        (parsed.pathname && parsed.pathname !== '/') || parsed.search || parsed.hash
      );
      addDomain(parsed.hostname, 'image_host', 'image', 'HTML body <img src> (blocked)', hasStrippedParts);
    } catch {
      parseLimitations.push(`Malformed image URL in HTML body: "${rawUrl.slice(0, 60)}"`);
    }
  }

  // Plain-text URLs
  const urlRegex = /https?:\/\/[^\s<>"')]+/gi;
  const textToScan = text || '';
  while ((m = urlRegex.exec(textToScan)) !== null) {
    const rawUrl = m[0].replace(/[.,;!?]+$/, '');
    try {
      const parsed = new URL(rawUrl);
      const role = classifyLinkRole(parsed.hostname, '', 'plain_text_url', expectedTrackingHost, visibleSenderDomain);
      const hasStrippedParts = Boolean(
        (parsed.pathname && parsed.pathname !== '/') || parsed.search || parsed.hash
      );
      addDomain(parsed.hostname, role, 'plain_text_url', 'Plain-text body', hasStrippedParts);
    } catch {
      parseLimitations.push(`Malformed plain-text URL: "${rawUrl.slice(0, 60)}"`);
    }
  }

  const domains = Array.from(domainMap.values());

  // Campaign QA checks (Spec Section 4)
  const tokenMatches = new Set<string>();
  const combinedForTokens = `${subject}\n${combinedPlainText}\n${html}`;
  const tokenRegex = /(\{\{[^}]{1,80}\}\}|%%[A-Za-z0-9_.-]{1,60}%%|\$\{[A-Za-z0-9_.-]{1,60}\})/g;
  while ((m = tokenRegex.exec(combinedForTokens)) !== null) {
    tokenMatches.add(m[1]);
  }

  const listUnsubHeader = getHeader(headers, 'list-unsubscribe');
  const listUnsubPostHeader = getHeader(headers, 'list-unsubscribe-post');
  const hasVisibleUnsubscribe = /unsubscribe|opt[\s-]?out|manage\s+preferences/i.test(
    `${combinedPlainText} ${html}`
  );

  const visibleSenderEmail = extractEmailAddress(from);
  const senderMatchesExpected = expectedSender
    ? visibleSenderEmail === expectedSender.toLowerCase() ||
      visibleSenderDomain === expectedSender.toLowerCase().replace(/^.*@/, '')
    : null;

  const observedTrackingHosts = Array.from(
    new Set(domains.filter((d) => d.role === 'tracking_host').map((d) => d.asciiHostname))
  );
  const trackingHostMatchesExpected = expectedTrackingHost
    ? observedTrackingHosts.includes(expectedTrackingHost.toLowerCase())
    : null;

  const thirdPartyHosts = Array.from(
    new Set(
      domains
        .filter((d) => d.role === 'third_party_event_host' || d.role === 'primary_cta')
        .map((d) => d.asciiHostname)
        .filter((h) => !visibleSenderDomain || !h.endsWith(visibleSenderDomain))
    )
  );

  return {
    headers,
    messageSummary: {
      subject,
      from,
      to,
      envelopeRecipient: receipt.envelopeRecipient,
      envelopeMismatch,
      date,
      messageId,
      returnPath,
      marketoId,
      plainTextPreview: plainTextPreview || '(Empty message body)',
      byteSize: rawBuffer.length,
      sha256,
      mimeValid: true,
      historicalSpamHeader,
    },
    authResults,
    domains,
    campaignQa: {
      unresolvedTokens: Array.from(tokenMatches),
      hasVisibleUnsubscribe,
      hasListUnsubscribeHeader: Boolean(listUnsubHeader),
      hasListUnsubscribePostHeader: Boolean(listUnsubPostHeader),
      visibleSender: visibleSenderEmail || from,
      expectedSender,
      senderMatchesExpected,
      observedTrackingHosts,
      expectedTrackingHost,
      trackingHostMatchesExpected,
      thirdPartyHosts,
      remoteResourceCount,
    },
    htmlBody: html,
    textBody: text,
    rawTextLower: rawString.toLowerCase(),
    sendingIpCandidate,
    parseLimitations,
  };
}
