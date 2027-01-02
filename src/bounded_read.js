/** Shared streaming byte-bounded readers and strict HTTP header parsers for Request and Response bodies. */
const DEC = new TextDecoder();
const ENC = new TextEncoder();
const STRICT_DECIMAL_CL_RE = /^[ \t]*([0-9]+)[ \t]*$/;
const HTTP_MONTHS = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };
const IMF_FIXDATE_RE = /^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), (\d{2}) (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) (\d{4}) (\d{2}):(\d{2}):(\d{2}) GMT$/;
const RFC850_DATE_RE = /^(?:Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday), (\d{2})-(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)-(\d{2}) (\d{2}):(\d{2}):(\d{2}) GMT$/;
const ASCTIME_DATE_RE = /^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) (?: (\d)|(\d{2})) (\d{2}):(\d{2}):(\d{2}) (\d{4})$/;

/** Strict RFC 9110 §8.6 ASCII-decimal Content-Length parser rejecting hex, non-ASCII, and conflicting comma-joined duplicates. */
export function parseStrictContentLength(headers) {
  const raw = headers?.get?.('content-length');
  if (raw === null || raw === undefined) return { present: false, valid: true, value: null };
  if (typeof raw !== 'string') return { present: true, valid: false, value: null };
  const parts = raw.split(',');
  let parsed = null;
  for (let i = 0; i < parts.length; i++) {
    const m = STRICT_DECIMAL_CL_RE.exec(parts[i]);
    if (!m) return { present: true, valid: false, value: null };
    const n = Number(m[1]);
    if (!Number.isSafeInteger(n) || n < 0) return { present: true, valid: false, value: null };
    if (parsed === null) parsed = n;
    else if (parsed !== n) return { present: true, valid: false, value: null };
  }
  return { present: true, valid: true, value: parsed };
}

function isUncompressed(headers) {
  const ce = headers?.get?.('content-encoding');
  if (ce === null || ce === undefined) return true;
  const trimmed = String(ce).trim().toLowerCase();
  return trimmed === '' || trimmed === 'identity';
}

function parseStrictUtcCalendar(year, monthIdx, day, hh, mm, ss) {
  if (hh > 23 || mm > 59 || ss > 59 || day < 1 || day > 31) return null;
  const ms = Date.UTC(year, monthIdx, day, hh, mm, ss);
  if (!Number.isFinite(ms)) return null;
  const d = new Date(ms);
  if (d.getUTCFullYear() !== year || d.getUTCMonth() !== monthIdx || d.getUTCDate() !== day) return null;
  return ms;
}

/** Strict RFC 9110 §10.2.3 Retry-After parser: integer delta-seconds or RFC 9110 §5.6.7 HTTP-date, capped at maxMs. */
export function parseRetryAfterMs(headerValue, maxMs = 1200, nowMs = Date.now()) {
  if (typeof headerValue !== 'string' || !Number.isFinite(maxMs) || maxMs < 0) return null;
  const trimmed = headerValue.trim();
  if (!trimmed) return null;
  if (/^\d+$/.test(trimmed)) {
    const sec = Number(trimmed);
    return Number.isFinite(sec) ? Math.min(maxMs, sec * 1000) : maxMs;
  }
  if (!Number.isFinite(nowMs)) return null;
  let at = null;
  let m;
  if ((m = IMF_FIXDATE_RE.exec(trimmed))) {
    at = parseStrictUtcCalendar(Number(m[3]), HTTP_MONTHS[m[2]], Number(m[1]), Number(m[4]), Number(m[5]), Number(m[6]));
  } else if ((m = RFC850_DATE_RE.exec(trimmed))) {
    const nowDate = new Date(nowMs);
    const nowYear = nowDate.getUTCFullYear();
    const century = Math.floor(nowYear / 100) * 100;
    let year = century + Number(m[3]);
    const monthIdx = HTTP_MONTHS[m[2]];
    const day = Number(m[1]);
    const hh = Number(m[4]);
    const mm = Number(m[5]);
    const ss = Number(m[6]);
    const cmpTuple = (a, b) => {
      for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return a[i] - b[i];
      return 0;
    };
    const nowTail = [nowDate.getUTCMonth(), nowDate.getUTCDate(), nowDate.getUTCHours(), nowDate.getUTCMinutes(), nowDate.getUTCSeconds()];
    if (cmpTuple([year, monthIdx, day, hh, mm, ss], [nowYear + 50, ...nowTail]) > 0) year -= 100;
    else if (cmpTuple([year, monthIdx, day, hh, mm, ss], [nowYear - 50, ...nowTail]) <= 0) year += 100;
    at = parseStrictUtcCalendar(year, monthIdx, day, hh, mm, ss);
  } else if ((m = ASCTIME_DATE_RE.exec(trimmed))) {
    at = parseStrictUtcCalendar(Number(m[7]), HTTP_MONTHS[m[1]], Number(m[2] ?? m[3]), Number(m[4]), Number(m[5]), Number(m[6]));
  }
  if (at === null) return null;
  return Math.min(maxMs, Math.max(0, at - nowMs));
}

export async function readBoundedBytes(msg, maxBytes) {
  const cl = parseStrictContentLength(msg?.headers);
  if (cl.present && (!cl.valid || cl.value > maxBytes)) {
    msg?.body?.cancel?.().catch?.(() => {});
    return null;
  }
  const verifyLength = cl.present && isUncompressed(msg?.headers);
  if (!msg?.body || typeof msg.body.getReader !== 'function') {
    let buf;
    if (typeof msg?.arrayBuffer === 'function') {
      buf = new Uint8Array(await msg.arrayBuffer());
    } else {
      const text = await msg.text();
      buf = ENC.encode(text);
    }
    if (buf.byteLength > maxBytes) return null;
    if (verifyLength && buf.byteLength !== cl.value) return null;
    return buf;
  }
  const reader = msg.body.getReader();
  const chunks = [];
  let received = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value?.byteLength) continue;
      received += value.byteLength;
      if (received > maxBytes) {
        await reader.cancel().catch(() => {});
        return null;
      }
      chunks.push(value);
    }
  } catch (err) {
    await reader.cancel().catch(() => {});
    throw err;
  } finally {
    reader.releaseLock?.();
  }
  if (verifyLength && received !== cl.value) return null;
  const merged = new Uint8Array(received);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return merged;
}

export async function readBoundedJson(resp, maxBytes, limitMsg = 'Response exceeds size limit') {
  const buf = await readBoundedBytes(resp, maxBytes);
  if (buf === null) throw new Error(limitMsg);
  return JSON.parse(DEC.decode(buf));
}
