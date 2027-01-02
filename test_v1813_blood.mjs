/**
 * Blood 0.0.28 Verification Suite for Ultrathink Shopify GEO & Recall Shield v1.8.13.
 *
 * Implements & exercises Blood 0.0.28 primitives:
 *   - SplitMix64 + BloodTape (Explore / ShrinkCandidate / StrictReplay) + bt1_ codec
 *   - ShortLex shrinking (delta chunk delete, zeroing, binary-search lowering, swap)
 *   - Honest Proof algebra (Proved | Bounded | Sampled | Violated | Unknown; Sampled never promoted to Proved)
 *   - Fail-first breaks / allBreak mutation gate (exact op + kind pinning; surviving/wrong-failure mutants fail)
 *   - Zero-ambient-state ReachTracker (Always / AlwaysOrUnreachable / Sometimes / Reachable / Unreachable)
 *   - Groce SwarmMask feature/fault-interaction masks
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import vm from 'node:vm';
import worker from './src/index.js';
import { L2_SCHEMA_VERSION, buildVerifiedL2Response } from './src/l2_envelope.js';
import {
  RECALL_L2_CACHE_PREFIX,
  fetchFeedWithRetry,
  matchCatalogRecalls,
  numericIdentifier,
  stripSelectParam,
} from './src/recall_feeds.js';
import { sanitizeStoreDomain } from './src/recall_geo.js';
import { createRecallMatcher } from './src/recall_matcher.js';
import { sealTokenCookie, sha256Hex } from './src/shopify_crypto.js';

// ============================================================================
// Blood 0.0.28 Verification Primitives (Zero-Dependency JS Port)
// ============================================================================

const MASK64 = 0xffffffffffffffffn;

class SplitMix64 {
  constructor(seed) {
    this.state = BigInt(seed) & MASK64;
  }
  nextU64() {
    this.state = (this.state + 0x9e3779b97f4a7c15n) & MASK64;
    let z = this.state;
    z = ((z ^ (z >> 30n)) * 0xbf58476d1ce4e5b9n) & MASK64;
    z = ((z ^ (z >> 27n)) * 0x94d049bb133111ebn) & MASK64;
    return (z ^ (z >> 31n)) & MASK64;
  }
  below(n) {
    const bn = BigInt(n);
    if (bn <= 1n) return 0;
    const threshold = ((1n << 64n) - bn) % bn;
    while (true) {
      const r = this.nextU64();
      if (r >= threshold) return Number(r % bn);
    }
  }
}

class BloodTape {
  constructor({ draws = [], seed = 0n, mode = 'Explore', zerosOnly = false } = {}) {
    this.draws = [...draws];
    this.at = 0;
    this.rng = new SplitMix64(seed);
    this.mode = mode; // 'Explore' | 'ShrinkCandidate' | 'StrictReplay'
    this.zerosOnly = zerosOnly;
    this.bad = null; // { at, width }
  }
  static fresh(seed) {
    return new BloodTape({ seed, mode: 'Explore' });
  }
  static zeros() {
    return new BloodTape({ seed: 0n, mode: 'Explore', zerosOnly: true });
  }
  static replaying(draws) {
    return new BloodTape({ draws, seed: 0n, mode: 'ShrinkCandidate' });
  }
  static replayingStrict(draws) {
    return new BloodTape({ draws, seed: 0n, mode: 'StrictReplay' });
  }
  drift(width) {
    if (this.mode === 'StrictReplay' && this.bad === null) {
      this.bad = { at: this.at, width };
    }
  }
  pick(n) {
    if (!Number.isInteger(n) || n < 1) throw new RangeError(`BloodTape.pick requires integer n >= 1, got ${n}`);
    let v;
    if (this.at < this.draws.length) {
      const old = this.draws[this.at];
      if (old < n && old >= 0) {
        v = old;
      } else {
        this.drift(n);
        v = 0;
      }
    } else if (this.mode === 'StrictReplay') {
      this.drift(0);
      this.draws.push(0);
      v = 0;
    } else {
      v = this.mode === 'Explore' && this.zerosOnly ? 0 : this.rng.below(n);
      this.draws.push(v);
    }
    this.at++;
    return v;
  }
  bool() {
    return this.pick(2) === 1;
  }
  uintSpan(lo, hi) {
    if (hi < lo) throw new RangeError(`uintSpan invalid range [${lo}, ${hi}]`);
    return lo + this.pick(hi - lo + 1);
  }
  pickFrom(items) {
    return items[this.pick(items.length)];
  }
  consumedDraws() {
    return this.draws.slice(0, this.at);
  }
  checkExact() {
    if (this.bad === null && this.at === this.draws.length) return null;
    if (this.bad !== null) {
      return this.bad.width === 0
        ? `witness ended before draw ${this.bad.at}`
        : `witness draw ${this.bad.at} does not fit width ${this.bad.width}`;
    }
    return `witness holds ${this.draws.length} draws, the run read ${this.at}`;
  }
}

function fnv1a32(str) {
  let h = 0x811c9dc5;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h.toString(16).padStart(8, '0');
}

const BT1_CANON_DEC_RE = /^(?:0|[1-9]\d*)$/;
const BT1_CANON_ZRUN_RE = /^z([2-9]|[1-9]\d+)$/;
const BT1_MAX_DRAWS = 1_048_576;
const BT1_MASK64 = (1n << 64n) - 1n;

function encodeBt1(suite, draws, seed = 0n) {
  if (typeof suite !== 'string') throw new Error('bt1_ suite must be a string');
  const seedBig = typeof seed === 'bigint' ? seed : BigInt(seed);
  const suiteBytes = Buffer.byteLength(suite, 'utf8');
  const head = `bt1_${suiteBytes}_${suite}_${seedBig.toString(10)}`;
  if (!draws.length) return head;
  const tail = [];
  let zeros = 0;
  const flush = () => {
    if (zeros === 1) tail.push('0');
    else if (zeros >= 2) tail.push(`z${zeros}`);
    zeros = 0;
  };
  for (const d of draws) {
    const v = typeof d === 'bigint' ? d : BigInt(d);
    if (v === 0n) zeros++;
    else { flush(); tail.push(v.toString(10)); }
  }
  flush();
  return `${head}_${tail.join('_')}`;
}

function decodeBt1(token, expectedSuite = null) {
  if (typeof token !== 'string' || !token.startsWith('bt1_')) return null;
  try {
    const bytes = Buffer.from(token, 'utf8');
    const sep1 = bytes.indexOf(0x5f, 4);
    if (sep1 < 5) return null;
    const lenStr = bytes.subarray(4, sep1).toString('utf8');
    if (!BT1_CANON_DEC_RE.test(lenStr)) return null;
    const suiteLen = Number(lenStr);
    if (!Number.isSafeInteger(suiteLen) || sep1 + 1 + suiteLen >= bytes.length) return null;
    const suiteStart = sep1 + 1;
    const suiteEnd = suiteStart + suiteLen;
    if (bytes[suiteEnd] !== 0x5f) return null;
    const suite = bytes.subarray(suiteStart, suiteEnd).toString('utf8');
    if (expectedSuite !== null && suite !== expectedSuite) return null;
    const rest = bytes.subarray(suiteEnd + 1).toString('utf8');
    if (!rest.length) return null;
    const parts = rest.split('_');
    if (!BT1_CANON_DEC_RE.test(parts[0])) return null;
    const seed = BigInt(parts[0]);
    if (seed > BT1_MASK64) return null;
    const draws = [];
    let prevZero = false;
    for (let i = 1; i < parts.length; i++) {
      const tok = parts[i];
      if (!tok) return null;
      if (tok === '0') {
        if (prevZero || draws.length + 1 > BT1_MAX_DRAWS) return null;
        draws.push(0);
        prevZero = true;
      } else if (tok.startsWith('z')) {
        const m = BT1_CANON_ZRUN_RE.exec(tok);
        if (!m || prevZero) return null;
        const n = Number(m[1]);
        if (!Number.isSafeInteger(n) || draws.length + n > BT1_MAX_DRAWS) return null;
        for (let k = 0; k < n; k++) draws.push(0);
        prevZero = true;
      } else {
        if (!BT1_CANON_DEC_RE.test(tok)) return null;
        const v = BigInt(tok);
        if (v > BT1_MASK64 || draws.length + 1 > BT1_MAX_DRAWS) return null;
        draws.push(Number(v));
        prevZero = false;
      }
    }
    return { suite, seed, draws };
  } catch {
    return null;
  }
}

function shortLexLess(a, b) {
  if (a.length !== b.length) return a.length < b.length;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return a[i] < b[i];
  }
  return false;
}

function shrinkShortLex(initialDraws, failsFn, maxSteps = 2500) {
  let best = [...initialDraws];
  let steps = 0;
  const tryCand = (cand) => {
    if (steps >= maxSteps) return false;
    steps++;
    const tape = BloodTape.replaying(cand);
    const res = failsFn(tape);
    if (!res) return false;
    const normalized = tape.consumedDraws();
    if (shortLexLess(normalized, best)) {
      best = normalized;
      return true;
    }
    return false;
  };

  let improved = true;
  while (improved && steps < maxSteps) {
    improved = false;
    // 1. Delta block deletion (largest chunks first)
    for (let chunk = Math.max(1, Math.floor(best.length / 2)); chunk >= 1; chunk = Math.floor(chunk / 2)) {
      for (let i = 0; i + chunk <= best.length && steps < maxSteps; i++) {
        const cand = best.slice(0, i).concat(best.slice(i + chunk));
        if (tryCand(cand)) {
          improved = true;
          break;
        }
      }
      if (improved) break;
    }
    if (improved) continue;

    // 2. Zero individual draws or binary-search lower each nonzero draw toward 0
    for (let i = 0; i < best.length && steps < maxSteps; i++) {
      if (best[i] === 0) continue;
      const zeroCand = [...best];
      zeroCand[i] = 0;
      if (tryCand(zeroCand)) {
        improved = true;
        continue;
      }
      let lo = 0;
      let hi = best[i];
      while (lo + 1 < hi && steps < maxSteps) {
        const mid = lo + Math.floor((hi - lo) / 2);
        const cand = [...best];
        cand[i] = mid;
        if (tryCand(cand)) {
          hi = best[i];
          improved = true;
        } else {
          lo = mid;
        }
      }
    }
    if (improved) continue;

    // 3. Adjacent swap reduction
    for (let i = 0; i + 1 < best.length && steps < maxSteps; i++) {
      if (best[i] > best[i + 1]) {
        const cand = [...best];
        [cand[i], cand[i + 1]] = [cand[i + 1], cand[i]];
        if (tryCand(cand)) {
          improved = true;
          break;
        }
      }
    }
  }
  return { draws: best, steps };
}

class Proof {
  constructor(tag, fields) {
    this.tag = tag;
    Object.assign(this, fields);
  }
  static Proved(stats) {
    return new Proof('Proved', { stats });
  }
  static Bounded({ states, reason }) {
    return new Proof('Bounded', { states, reason });
  }
  static Sampled({ trials, accepted, rejected = 0, seed }) {
    return new Proof('Sampled', { trials, accepted, rejected, seed });
  }
  static Violated({ id, witness = null, detail = '', token = null }) {
    return new Proof('Violated', { id, witness, detail, token });
  }
  static Unknown({ reason, detail = '' }) {
    return new Proof('Unknown', { reason, detail });
  }
  assertOk() {
    if (this.tag === 'Violated' || this.tag === 'Unknown') {
      throw new Error(`Expected non-failing Proof, got ${this.tag}: ${this.detail || this.reason}`);
    }
  }
  assertProved() {
    if (this.tag !== 'Proved') {
      throw new Error(`Honesty violation: cannot assert Proved on ${this.tag} evidence`);
    }
  }
  assertViolated() {
    if (this.tag !== 'Violated') {
      throw new Error(`Expected Proof.Violated, got ${this.tag}`);
    }
  }
}

function breaks(mutant, proof, options = {}) {
  const wantOp = options.op ?? null;
  const wantKind = options.kind ?? null;
  if (proof.tag === 'Violated') {
    const opOk = wantOp === null || proof.id?.op === wantOp;
    const kindOk = wantKind === null || proof.id?.kind === wantKind;
    if (opOk && kindOk) {
      return { tag: 'Caught', mutant, id: proof.id, token: proof.token ?? null, detail: proof.detail };
    }
    return {
      tag: 'WrongFailure',
      mutant,
      id: proof.id,
      token: proof.token ?? null,
      why: `${mutant} tripped ${proof.id?.op} ${proof.id?.kind}, expected ${wantOp ?? '*'} ${wantKind ?? '*'}`,
    };
  }
  return {
    tag: 'Survived',
    mutant,
    kind: proof.tag,
    why: `${mutant} survived (${proof.tag.toLowerCase()}): a check you have never seen fail proves nothing`,
  };
}

function allBreak(checks) {
  if (!Array.isArray(checks) || checks.length === 0) {
    return { ok: false, error: 'no mutants checked: a check you have never seen fail proves nothing' };
  }
  for (const check of checks) {
    if (check.tag === 'Caught') continue;
    const replayLine = check.token ? `\nreplay token: ${check.token}` : '';
    return { ok: false, error: `${check.why}${replayLine}` };
  }
  return { ok: true, count: checks.length };
}

class ReachTracker {
  constructor() {
    this.sites = new Map();
    this.firstFailure = null;
    this.mismatches = [];
  }
  expect(kind, name, cond = true) {
    let site = this.sites.get(name);
    if (!site) {
      site = { name, kind, hits: 0, trueHits: 0 };
      this.sites.set(name, site);
    } else if (site.kind !== kind) {
      this.mismatches.push({ name, expected: site.kind, got: kind });
    }
    site.hits++;
    if (cond) site.trueHits++;
    if (kind === 'Unreachable') {
      if (!this.firstFailure) this.firstFailure = { name, kind, breach: 'Immediate', detail: `Unreachable site "${name}" was hit` };
    } else if ((kind === 'Always' || kind === 'AlwaysOrUnreachable') && !cond) {
      if (!this.firstFailure) this.firstFailure = { name, kind, breach: 'Immediate', detail: `${kind} site "${name}" evaluated false` };
    }
  }
  checkAll() {
    const failures = [];
    if (this.firstFailure) failures.push(this.firstFailure);
    for (const m of this.mismatches) {
      failures.push({ name: m.name, kind: 'Mismatch', breach: 'Immediate', detail: `Kind mismatch on "${m.name}": ${m.expected} vs ${m.got}` });
    }
    for (const site of this.sites.values()) {
      if (site.kind === 'Always' && site.hits === 0) {
        failures.push({ name: site.name, kind: site.kind, breach: 'EndOfRun', detail: `Always site "${site.name}" was never evaluated` });
      } else if (site.kind === 'Sometimes' && site.trueHits === 0) {
        failures.push({ name: site.name, kind: site.kind, breach: 'EndOfRun', detail: `Sometimes site "${site.name}" was never true (hits=${site.hits})` });
      } else if (site.kind === 'Reachable' && site.hits === 0) {
        failures.push({ name: site.name, kind: site.kind, breach: 'EndOfRun', detail: `Reachable site "${site.name}" was never reached` });
      }
    }
    return failures;
  }
  assertAll() {
    const failures = this.checkAll();
    if (failures.length) {
      throw new Error(`ReachTracker failed (${failures.length}):\n` + failures.map((f) => `  - [${f.kind}/${f.breach}] ${f.detail}`).join('\n'));
    }
  }
  summary() {
    return Object.fromEntries([...this.sites.values()].map((s) => [s.name, { kind: s.kind, hits: s.hits, trueHits: s.trueHits }]));
  }
}

class SwarmMask {
  constructor(bits, count) {
    const n = Math.max(0, Math.min(30, count));
    const widthMask = n === 0 ? 0 : (1 << n) - 1;
    this.bits = bits & widthMask;
    this.count = n;
  }
  static all(count) {
    const n = Math.max(0, Math.min(30, count));
    return new SwarmMask(n === 0 ? 0 : (1 << n) - 1, n);
  }
  static fromBits(bits, count) {
    return new SwarmMask(bits, count);
  }
  enabled(idx) {
    return idx >= 0 && idx < this.count && ((this.bits >> idx) & 1) !== 0;
  }
  activeCount() {
    let x = this.bits;
    let c = 0;
    while (x) {
      x &= x - 1;
      c++;
    }
    return c;
  }
  pickEnabled(tape) {
    const active = this.activeCount();
    if (active === 0) return null;
    const target = tape.pick(active);
    let seen = 0;
    for (let i = 0; i < this.count; i++) {
      if (this.enabled(i)) {
        if (seen === target) return i;
        seen++;
      }
    }
    return null;
  }
}

function swarmMask(tape, count) {
  const n = Math.max(0, Math.min(30, count));
  if (n === 0) return new SwarmMask(0, 0);
  const first = tape.pick(n);
  let bits = 1 << first;
  for (let i = 0; i < n; i++) {
    if (i !== first && tape.pick(2) === 1) bits |= 1 << i;
  }
  return new SwarmMask(bits, n);
}

function swarmFaultMask(tape, count) {
  const n = Math.max(0, Math.min(30, count));
  let bits = 0;
  for (let i = 0; i < n; i++) {
    if (tape.pick(2) === 1) bits |= 1 << i;
  }
  return new SwarmMask(bits, n);
}

// Helper: load real production CSV parser from scripts/ui_src/merchant_csv.js
function loadRealCsvParser() {
  const srcPath = new URL('./scripts/ui_src/merchant_csv.js', import.meta.url);
  const code = fs.readFileSync(srcPath, 'utf8');
  const sandbox = {
    csvMatcher: createRecallMatcher(),
    TextDecoder,
  };
  vm.createContext(sandbox);
  vm.runInContext(code, sandbox);
  return { parseMerchantProducts: sandbox.parseMerchantProducts, csvRows: sandbox.csvRows };
}

// Helper: faithful caches.default mock with delete tracking
function createMockEdgeCache() {
  const store = new Map();
  const stats = { matches: 0, puts: 0, deletes: 0, deletedUrls: [], putUrls: [] };
  const api = {
    async match(req) {
      stats.matches++;
      const url = typeof req === 'string' ? req : req.url;
      const r = store.get(url);
      return r ? r.clone() : undefined;
    },
    async put(req, resp) {
      stats.puts++;
      const url = typeof req === 'string' ? req : req.url;
      stats.putUrls.push(url);
      store.set(url, resp.clone());
    },
    async delete(req) {
      stats.deletes++;
      const url = typeof req === 'string' ? req : req.url;
      stats.deletedUrls.push(url);
      return store.delete(url);
    },
  };
  return { store, stats, api };
}

function makeCpscRecord(id, isoDate, upc = '012345678905', mfg = 'Nordic Home') {
  return {
    RecallID: id,
    RecallNumber: `27-${id}`,
    RecallDate: isoDate,
    Title: `US Recall Item ${id}`,
    URL: `https://www.cpsc.gov/Recalls/2027/${id}`,
    ProductUPCs: upc ? [{ UPC: upc }] : [],
    Products: [{ Name: `US Recall Item ${id}` }],
    Manufacturers: mfg ? [{ Name: mfg }] : [],
  };
}

// ============================================================================
// 1. P0 LIVE OUTAGE FIX: RappelConso ODSQLError + Schema-Drift Self-Healing
// ============================================================================

test('v1.8.13 Blood P0: RappelConso drops non-existent gtin from select= and deterministically self-heals HTTP 400 ODSQLError', async (t) => {
  const origSetTimeout = globalThis.setTimeout;
  t.mock.method(globalThis, 'setTimeout', (fn) => origSetTimeout(fn, 0));
  const now = Date.parse('2027-01-01T18:00:00Z');
  t.mock.method(Date, 'now', () => now);
  const todayIso = new Date(now).toISOString();

  // Real OpenDataSoft schema for rappelconso-v2-gtin-espaces (notably NO `gtin` column!)
  const VALID_ODS_FIELDS = new Set([
    'identification_produits',
    'numero_fiche',
    'marque_produit',
    'libelle',
    'lien_vers_la_fiche_rappel',
    'date_publication',
  ]);
  const liveLikeFrRecord = {
    identification_produits: ['4337182082293$p230718$date de durabilité minimale$2029-02-01$'],
    numero_fiche: '2027-01-0001',
    marque_produit: 'metro chef',
    libelle: 'graine de lin 650g metro chef',
    lien_vers_la_fiche_rappel: 'https://rappel.conso.gouv.fr/fiche-rappel/24549/interne',
    date_publication: '2027-01-01T17:30:15+00:00',
  };

  // 1a) Clean select= projection passes strict OpenDataSoft schema validation on 1st fetch (no gtin)
  {
    const seenFrUrls = [];
    t.mock.method(globalThis, 'fetch', async (url) => {
      const s = String(url);
      if (s.includes('data.economie.gouv.fr')) {
        seenFrUrls.push(s);
        const u = new URL(s);
        const sel = u.searchParams.get('select');
        if (sel) {
          const cols = sel.split(',').map((c) => c.trim());
          const unknown = cols.find((c) => !VALID_ODS_FIELDS.has(c));
          if (unknown) {
            return Response.json(
              { error_code: 'ODSQLError', message: `ODSQL query is malformed: Unknown field: ${unknown}. Clause(s) containing the error(s): select.` },
              { status: 400 },
            );
          }
        }
        return Response.json({ total_count: 19610, results: [liveLikeFrRecord] });
      }
      if (s.includes('saferproducts.gov')) {
        return Response.json(Array.from({ length: 15 }, (_, i) => makeCpscRecord(100 + i, todayIso)));
      }
      return new Response('', { status: 404 });
    });

    const mod = await import('./src/recall_feeds.js?v1813-p0-clean');
    const snap = await mod.recallSnapshot();
    assert.equal(seenFrUrls.length, 1, 'Clean RappelConso select= must succeed on the first request');
    const u = new URL(seenFrUrls[0]);
    const fields = (u.searchParams.get('select') || '').split(',');
    assert.equal(fields.includes('gtin'), false, 'RappelConso select= must NEVER contain non-existent gtin column');
    assert.deepEqual(fields, [
      'identification_produits',
      'numero_fiche',
      'marque_produit',
      'libelle',
      'lien_vers_la_fiche_rappel',
      'date_publication',
    ]);
    assert.equal(snap.degraded, false);
    assert.equal(snap.sources[0].source, 'FR_RAPPELCONSO');
    assert.equal(snap.sources[0].available, true);
    assert.equal(snap.sources[0].degraded, false);
    assert.equal(snap.sources[0].notices, 1);
    assert.equal(snap.sources[0].with_barcodes, 1);
    assert.equal(snap.records[0].gtin, '4337182082293');
  }

  // 1b) Future column rename -> HTTP 400 ODSQLError triggers deterministic 1-shot select= strip + structured warning
  {
    const seenFrUrls = [];
    const logged = [];
    t.mock.method(console, 'error', (line) => logged.push(String(line)));
    t.mock.method(globalThis, 'fetch', async (url) => {
      const s = String(url);
      if (s.includes('data.economie.gouv.fr')) {
        seenFrUrls.push(s);
        const u = new URL(s);
        if (u.searchParams.has('select')) {
          return Response.json(
            { error_code: 'ODSQLError', message: 'ODSQL query is malformed: Unknown field: libelle. Clause(s) containing the error(s): select.' },
            { status: 400 },
          );
        }
        return Response.json({ total_count: 19610, results: [liveLikeFrRecord] });
      }
      if (s.includes('saferproducts.gov')) {
        return Response.json(Array.from({ length: 15 }, (_, i) => makeCpscRecord(200 + i, todayIso)));
      }
      return new Response('', { status: 404 });
    });

    const mod = await import('./src/recall_feeds.js?v1813-p0-self-heal');
    const snap = await mod.recallSnapshot();
    assert.equal(seenFrUrls.length, 2, 'Expected initial select= fetch + 1 stripped retry');
    assert.equal(new URL(seenFrUrls[0]).searchParams.has('select'), true);
    assert.equal(new URL(seenFrUrls[1]).searchParams.has('select'), false, 'Retry must strip select query param');
    assert.equal(new URL(seenFrUrls[1]).searchParams.get('limit'), '25');
    assert.equal(snap.degraded, false);
    assert.equal(snap.sources[0].available, true);
    assert.equal(snap.sources[0].notices, 1);
    assert.equal(snap.sources[0].with_barcodes, 1);
    assert.equal(snap.records[0].gtin, '4337182082293');
    const driftLogs = logged.map((l) => JSON.parse(l)).filter((e) => e.event === 'self_healed_schema_drift');
    assert.equal(driftLogs.length, 1, 'Expected structured self_healed_schema_drift warning');
    assert.equal(driftLogs[0].level, 'warn');
    assert.equal(driftLogs[0].source, 'FR_RAPPELCONSO');
    assert.equal(driftLogs[0].status, 400);
  }

  // 1c) Security invariants stay enforced on stripped retry (redirect / cf-mitigated / 2MB cap / double-400)
  {
    const logged = [];
    t.mock.method(console, 'error', (line) => logged.push(String(line)));

    // 302 redirect on stripped retry -> rejected & fails closed
    t.mock.method(globalThis, 'fetch', async (url) => {
      const u = new URL(String(url));
      if (u.searchParams.has('select')) return new Response('ODSQLError', { status: 400 });
      return new Response('', { status: 302, headers: { location: 'https://evil.example/poison' } });
    });
    await assert.rejects(
      () => fetchFeedWithRetry('https://data.economie.gouv.fr/records?limit=5&select=bad', 'FR_RAPPELCONSO'),
      /redirect rejected/i,
    );

    // cf-mitigated: challenge on stripped retry -> rejected & fails closed
    t.mock.method(globalThis, 'fetch', async (url) => {
      const u = new URL(String(url));
      if (u.searchParams.has('select')) return new Response('ODSQLError', { status: 400 });
      return new Response('challenge', { status: 200, headers: { 'cf-mitigated': 'challenge' } });
    });
    await assert.rejects(
      () => fetchFeedWithRetry('https://data.economie.gouv.fr/records?limit=5&select=bad', 'FR_RAPPELCONSO'),
      /challenge/i,
    );

    // >2MB payload on stripped retry -> MAX_FEED_BYTES cap still fails closed
    t.mock.method(globalThis, 'fetch', async (url) => {
      const s = String(url);
      if (s.includes('data.economie.gouv.fr')) {
        if (new URL(s).searchParams.has('select')) return new Response('ODSQLError', { status: 400 });
        return new Response('x'.repeat(2 * 1024 * 1024 + 64), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      return Response.json([]);
    });
    const modCap = await import('./src/recall_feeds.js?v1813-p0-cap');
    const capSnap = await modCap.recallSnapshot();
    assert.equal(capSnap.sources[0].available, false);
    assert.equal(capSnap.sources[0].degraded, true);
    assert.equal(capSnap.degraded, true);

    // Double HTTP 400 (select= 400 then stripped 400) -> bounded at 2 fetches, fails closed
    let doubleCalls = 0;
    t.mock.method(globalThis, 'fetch', async () => {
      doubleCalls++;
      return new Response('bad request', { status: 400 });
    });
    const doubleResp = await fetchFeedWithRetry('https://data.economie.gouv.fr/records?limit=5&select=bad', 'FR_RAPPELCONSO');
    assert.equal(doubleCalls, 2);
    assert.equal(doubleResp.status, 400);
  }

  // 1d) Non-select= HTTP 400 fails closed with ZERO retries (no spurious retry on CPSC or non-select URL)
  {
    t.mock.method(console, 'error', () => {});
    let cpscCalls = 0;
    t.mock.method(globalThis, 'fetch', async (url) => {
      const s = String(url);
      if (s.includes('data.economie.gouv.fr')) return Response.json({ total_count: 1, results: [liveLikeFrRecord] });
      if (s.includes('saferproducts.gov')) {
        cpscCalls++;
        return new Response('Bad Request', { status: 400 });
      }
      return new Response('', { status: 404 });
    });
    const modNoSel = await import('./src/recall_feeds.js?v1813-p0-nonselect-400');
    const snap = await modNoSel.recallSnapshot();
    assert.equal(cpscCalls, 1, 'Non-select HTTP 400 must fail closed immediately with 0 retries');
    assert.equal(snap.sources[1].available, false);
    assert.equal(snap.sources[1].degraded, true);
    assert.equal(snap.degraded, true);
    assert.equal(stripSelectParam('https://www.saferproducts.gov/RestWebServices/Recall?format=json'), null);
  }
});

// ============================================================================
// 2. BLOOD CONTENT-ADDRESSED SELF-HEALING L2 ENVELOPES (recall_feeds & index)
// ============================================================================

test('v1.8.13 Blood L2: SHA-256 + schema-v1813 verified hits and deterministic self-healing on recall_feeds (recalls-v5) and /api/scan (public-scan-v1)', async (t) => {
  const origCaches = globalThis.caches;
  const origSetTimeout = globalThis.setTimeout;
  t.mock.method(globalThis, 'setTimeout', (fn) => origSetTimeout(fn, 0));
  let now = Date.parse('2027-01-01T19:00:00Z');
  t.mock.method(Date, 'now', () => now);
  const todayIso = new Date(now).toISOString();
  t.mock.method(console, 'error', () => {});

  const frClean = {
    identification_produits: ['3760123456789$LOT-CLEAN'],
    numero_fiche: 'FR-CLEAN-1',
    marque_produit: 'Atelier Clean',
    libelle: 'Clean Ceramic Mug',
    lien_vers_la_fiche_rappel: 'https://rappel.conso.gouv.fr/clean-1',
    date_publication: todayIso,
  };
  const usClean = Array.from({ length: 15 }, (_, i) => makeCpscRecord(500 + i, todayIso));

  try {
    // --- Part A: recall_feeds.js recalls-v5 ---
    const edge = createMockEdgeCache();
    globalThis.caches = { default: edge.api };
    let frUpstream = 0;
    let usUpstream = 0;
    t.mock.method(globalThis, 'fetch', async (url) => {
      const s = String(url);
      if (s.includes('data.economie.gouv.fr')) {
        frUpstream++;
        return Response.json({ total_count: 1, results: [frClean] });
      }
      if (s.includes('saferproducts.gov')) {
        usUpstream++;
        return Response.json(usClean);
      }
      return new Response('', { status: 404 });
    });

    const frKeyUrl = `${RECALL_L2_CACHE_PREFIX}FR_RAPPELCONSO`;
    const usKeyUrl = `${RECALL_L2_CACHE_PREFIX}US_CPSC`;

    // Positive control: seed L2, verify headers + SHA-256, then cold isolate gets L2 HIT with 0 upstream fetches
    const wait1 = [];
    const modSeed = await import('./src/recall_feeds.js?blood-l2-seed');
    const seeded = await modSeed.recallSnapshot({ waitUntil: (p) => wait1.push(p) });
    await Promise.all(wait1);
    assert.equal(seeded.degraded, false);
    assert.equal(frUpstream, 1);
    assert.equal(usUpstream, 1);
    const frStored = edge.store.get(frKeyUrl);
    assert.ok(frStored, 'Must write to recalls-v5 namespace');
    assert.equal(frStored.headers.get('x-ut-schema-v'), L2_SCHEMA_VERSION);
    const frStoredBody = await frStored.clone().text();
    assert.equal(frStored.headers.get('x-ut-payload-sha256'), await sha256Hex(frStoredBody));

    const modHit = await import('./src/recall_feeds.js?blood-l2-hit');
    const hitSnap = await modHit.recallSnapshot({ waitUntil: () => {} });
    assert.equal(hitSnap.degraded, false);
    assert.equal(frUpstream, 1, 'Positive control: verified L2 hit must incur 0 FR upstream fetches');
    assert.equal(usUpstream, 1, 'Positive control: verified L2 hit must incur 0 US upstream fetches');
    assert.equal(edge.stats.deletes, 0);

    // Negative controls: (1) corrupted JSON body (even with matching SHA-256), (2) tampered SHA-256, (3) stale schema-v
    const poisonPayloads = [
      {
        label: 'corrupted_json_matching_sha',
        resp: new Response('{not-valid-json', {
          status: 200,
          headers: {
            'content-type': 'application/json',
            'x-ut-schema-v': L2_SCHEMA_VERSION,
            'x-ut-payload-sha256': await sha256Hex('{not-valid-json'),
          },
        }),
      },
      {
        label: 'tampered_sha256',
        resp: new Response(
          JSON.stringify({
            source: 'FR_RAPPELCONSO', name: 'RappelConso', fetched_at: now, available: true, degraded: false,
            rows: [{ source: 'FR_RAPPELCONSO', reference: 'POISON-SHA', brand: 'Evil', product: 'Tampered', gtins: ['99999999'], gtin: '99999999', official_url: '', published: '' }],
          }),
          {
            status: 200,
            headers: {
              'content-type': 'application/json',
              'x-ut-schema-v': L2_SCHEMA_VERSION,
              'x-ut-payload-sha256': '0'.repeat(64),
            },
          },
        ),
      },
      {
        label: 'stale_schema_v1812',
        resp: await (async () => {
          const body = JSON.stringify({
            source: 'FR_RAPPELCONSO', name: 'RappelConso', fetched_at: now, available: true, degraded: false,
            rows: [{ source: 'FR_RAPPELCONSO', reference: 'POISON-SCHEMA', brand: 'Legacy', product: 'Stale', gtins: ['88888888'], gtin: '88888888', official_url: '', published: '' }],
          });
          return new Response(body, {
            status: 200,
            headers: {
              'content-type': 'application/json',
              'x-ut-schema-v': 'v1812',
              'x-ut-payload-sha256': await sha256Hex(body),
            },
          });
        })(),
      },
    ];

    for (let idx = 0; idx < poisonPayloads.length; idx++) {
      const { label, resp } = poisonPayloads[idx];
      edge.store.set(frKeyUrl, resp);
      const beforeFr = frUpstream;
      const beforeDel = edge.stats.deletes;
      const waits = [];
      const modHeal = await import(`./src/recall_feeds.js?blood-l2-heal-${idx}`);
      const healed = await modHeal.recallSnapshot({ waitUntil: (p) => waits.push(p) });
      await Promise.all(waits);

      assert.equal(edge.stats.deletes, beforeDel + 1, `${label}: cache.delete must be called`);
      assert.equal(edge.stats.deletedUrls.at(-1), frKeyUrl, `${label}: must delete poisoned FR recalls-v5 key`);
      assert.equal(frUpstream, beforeFr + 1, `${label}: must fall through to canonical FR upstream`);
      assert.equal(healed.degraded, false);
      assert.equal(healed.records.some((r) => String(r.reference).startsWith('POISON-')), false, `${label}: poisoned record must never leak`);
      assert.equal(healed.records.some((r) => r.reference === 'FR-CLEAN-1'), true, `${label}: canonical fresh record returned`);

      // Verify clean rewrite in L2 store
      const rewritten = edge.store.get(frKeyUrl);
      assert.ok(rewritten, `${label}: clean envelope must be rewritten`);
      assert.equal(rewritten.headers.get('x-ut-schema-v'), L2_SCHEMA_VERSION);
      const rwText = await rewritten.clone().text();
      assert.equal(rewritten.headers.get('x-ut-payload-sha256'), await sha256Hex(rwText));
      assert.equal(JSON.parse(rwText).rows[0].reference, 'FR-CLEAN-1');

      // Follow-up cold isolate hits the cleanly rewritten L2 entry with 0 upstream fetches
      const modRehit = await import(`./src/recall_feeds.js?blood-l2-rehit-${idx}`);
      const rehit = await modRehit.recallSnapshot({ waitUntil: () => {} });
      assert.equal(frUpstream, beforeFr + 1, `${label}: rewritten clean envelope must serve L2 HIT`);
      assert.equal(rehit.records.some((r) => r.reference === 'FR-CLEAN-1'), true);
    }

    // L1 shadow eviction proof: expired L1 (within stale-if-error) + poisoned L2 + upstream 503 -> L1 shadow MUST be evicted
    {
      const modEvict = await import('./src/recall_feeds.js?blood-l1-evict');
      edge.store.clear();
      const wSeed = [];
      await modEvict.recallSnapshot({ waitUntil: (p) => wSeed.push(p) });
      await Promise.all(wSeed);
      // Advance 6m (past 5m L1 TTL, inside 3600s stale window) and poison L2 while upstream is down
      now += 360_000;
      edge.store.set(frKeyUrl, new Response('{tampered', {
        status: 200,
        headers: { 'x-ut-schema-v': L2_SCHEMA_VERSION, 'x-ut-payload-sha256': 'f'.repeat(64) },
      }));
      t.mock.method(globalThis, 'fetch', async () => new Response('', { status: 503 }));
      const delBefore = edge.stats.deletes;
      const wEvict = [];
      const evictedSnap = await modEvict.recallSnapshot({ waitUntil: (p) => wEvict.push(p) });
      await Promise.all(wEvict);
      assert.equal(edge.stats.deletes, delBefore + 1, 'Poisoned L2 must be deleted even when upstream fails');
      assert.equal(evictedSnap.sources[0].available, false, 'L1 memory shadow must be evicted on L2 poison');
      assert.equal(evictedSnap.sources[0].degraded, true);
      assert.equal(evictedSnap.degraded, true);
    }

    // --- Part B: src/index.js public /api/scan L2 cache ---
    edge.store.clear();
    edge.stats.deletes = 0;
    edge.stats.deletedUrls.length = 0;
    let storefrontHits = 0;
    const scanDateIso = new Date(now).toISOString();
    t.mock.method(globalThis, 'fetch', async (url) => {
      const s = String(url);
      if (s.includes('data.economie.gouv.fr')) return Response.json({ total_count: 1, results: [frClean] });
      if (s.includes('saferproducts.gov')) return Response.json(Array.from({ length: 15 }, (_, i) => makeCpscRecord(600 + i, scanDateIso)));
      if (s.includes('blood-l2.myshopify.com/products.json')) {
        storefrontHits++;
        return Response.json({
          products: [{ id: 1, handle: 'verified-mug', title: 'Verified Mug', vendor: 'CleanCo', variants: [{ barcode: '3760999999991', sku: 'VM-1', price: '18.00', available: true }] }],
        });
      }
      if (s.endsWith('/llms.txt')) return new Response('# Store\n- Verified Mug\n', { status: 200 });
      if (s.endsWith('/.well-known/ucp')) return Response.json({ ucp: { version: '2026-08-25' } });
      return new Response('', { status: 404 });
    });

    const scanKeyUrl = 'https://app.eurocompliancestudio.com/__edge_cache/public-scan-v1/blood-l2.myshopify.com';
    const wScan1 = [];
    const s1 = await worker.fetch(new Request('https://app.eurocompliancestudio.com/api/scan?shop=blood-l2.myshopify.com'), {}, { waitUntil: (p) => wScan1.push(p) });
    await Promise.all(wScan1);
    assert.equal(s1.status, 200);
    assert.equal(s1.headers.get('x-ultrathink-cache'), 'MISS');
    assert.equal(storefrontHits, 1);
    const cachedScan = edge.store.get(scanKeyUrl);
    assert.ok(cachedScan);
    assert.equal(cachedScan.headers.get('x-ut-schema-v'), L2_SCHEMA_VERSION);
    const cachedScanText = await cachedScan.clone().text();
    assert.equal(cachedScan.headers.get('x-ut-payload-sha256'), await sha256Hex(cachedScanText));

    // Positive control: cold isolate serves L2 HIT with 0 storefront fetches
    const { default: coldScanHit } = await import('./src/index.js?blood-scan-hit');
    const sHit = await coldScanHit.fetch(new Request('https://app.eurocompliancestudio.com/api/scan?shop=blood-l2.myshopify.com'), {}, { waitUntil: () => {} });
    assert.equal(sHit.status, 200);
    assert.equal(sHit.headers.get('x-ultrathink-cache'), 'HIT');
    assert.equal(storefrontHits, 1);

    // Negative controls on public-scan-v1: corrupted JSON, tampered SHA-256, stale schema-v
    const scanPoisons = [
      new Response('{bad-scan-json', {
        status: 200,
        headers: { 'x-ut-schema-v': L2_SCHEMA_VERSION, 'x-ut-payload-sha256': await sha256Hex('{bad-scan-json') },
      }),
      new Response(cachedScanText, {
        status: 200,
        headers: { 'x-ut-schema-v': L2_SCHEMA_VERSION, 'x-ut-payload-sha256': 'a'.repeat(64) },
      }),
      new Response(cachedScanText, {
        status: 200,
        headers: { 'x-ut-schema-v': 'v1812', 'x-ut-payload-sha256': await sha256Hex(cachedScanText) },
      }),
    ];
    for (let i = 0; i < scanPoisons.length; i++) {
      edge.store.set(scanKeyUrl, scanPoisons[i]);
      const delBefore = edge.stats.deletes;
      const hitsBefore = storefrontHits;
      const wHeal = [];
      const { default: coldHeal } = await import(`./src/index.js?blood-scan-heal-${i}`);
      const rHeal = await coldHeal.fetch(
        new Request('https://app.eurocompliancestudio.com/api/scan?shop=blood-l2.myshopify.com'),
        {},
        { waitUntil: (p) => wHeal.push(p) },
      );
      await Promise.all(wHeal);
      assert.equal(rHeal.status, 200);
      assert.equal(rHeal.headers.get('x-ultrathink-cache'), 'MISS');
      assert.equal(edge.stats.deletes, delBefore + 1);
      assert.equal(edge.stats.deletedUrls.at(-1), scanKeyUrl);
      assert.equal(storefrontHits, hitsBefore + 1);
      const rewritten = edge.store.get(scanKeyUrl);
      assert.equal(rewritten.headers.get('x-ut-schema-v'), L2_SCHEMA_VERSION);
      const rwBody = await rewritten.clone().text();
      assert.equal(rewritten.headers.get('x-ut-payload-sha256'), await sha256Hex(rwBody));
    }
  } finally {
    globalThis.caches = origCaches;
  }
});

// ============================================================================
// 3. FAIL-FIRST breaks / allBreak MUTATION GATE (5 CONCRETE MUTANTS)
// ============================================================================

test('v1.8.13 Blood Mutation Gate: breaks/allBreak catches all 5 concrete Shopify guard mutants with exact op/kind', async (t) => {
  const origSetTimeout = globalThis.setTimeout;
  t.mock.method(globalThis, 'setTimeout', (fn) => origSetTimeout(fn, 0));
  t.mock.method(console, 'error', () => {});
  const now = Date.parse('2027-01-01T20:00:00Z');
  t.mock.method(Date, 'now', () => now);
  const todayIso = new Date(now).toISOString();

  // --- Guard 1 Oracle: All-clear forbidden when FR fails ---
  async function checkRecallDegradedGuard(runSnapshotFn) {
    const snap = await runSnapshotFn();
    const anyBad = snap.sources.some((s) => !s || s.available !== true || s.degraded === true);
    if (anyBad && snap.degraded !== true) {
      const token = encodeBt1('m1_recall_degraded', [1, 0]);
      return Proof.Violated({
        id: { op: 'recall_degraded_guard', kind: 'FalseAllClear' },
        witness: { sources: snap.sources, degraded: snap.degraded },
        detail: 'Snapshot declared degraded=false while FR_RAPPELCONSO failed',
        token,
      });
    }
    return Proof.Sampled({ trials: 1, accepted: 1, seed: 0 });
  }

  // Positive control on real recall_feeds.js
  t.mock.method(globalThis, 'fetch', async (url) => {
    const s = String(url);
    if (s.includes('data.economie.gouv.fr')) return new Response('upstream outage', { status: 503 });
    if (s.includes('saferproducts.gov')) return Response.json(Array.from({ length: 15 }, (_, i) => makeCpscRecord(700 + i, todayIso)));
    return new Response('', { status: 404 });
  });
  const modG1 = await import('./src/recall_feeds.js?blood-gate-g1');
  const realG1 = await checkRecallDegradedGuard(() => modG1.recallSnapshot());
  realG1.assertOk();
  assert.equal(realG1.tag, 'Sampled');

  // Mutant 1: marks degraded: false ("all-clear") even though FR failed
  const mut1Proof = await checkRecallDegradedGuard(async () => {
    const snap = await modG1.recallSnapshot();
    return { ...snap, degraded: false };
  });

  // --- Guard 2 Oracle: select= HTTP 400 ODSQLError self-healing fallback ---
  async function checkSelect400FallbackGuard(fetcherFn) {
    const urls = [];
    t.mock.method(globalThis, 'fetch', async (u) => {
      const s = String(u);
      urls.push(s);
      if (new URL(s).searchParams.has('select')) {
        return Response.json({ error_code: 'ODSQLError', message: 'Unknown field: gtin' }, { status: 400 });
      }
      return Response.json({ total_count: 1, results: [{ numero_fiche: 'FR-H1', identification_produits: ['3760123456789$LOT'] }] });
    });
    const resp = await fetcherFn(
      'https://data.economie.gouv.fr/api/explore/v2.1/catalog/datasets/rappelconso-v2-gtin-espaces/records?limit=5&select=gtin,numero_fiche',
      'FR_RAPPELCONSO',
    );
    if (!resp || resp.status !== 200 || urls.length !== 2 || new URL(urls[1]).searchParams.has('select')) {
      const token = encodeBt1('m2_select_fallback', [400, 1]);
      return Proof.Violated({
        id: { op: 'schema_drift_self_heal', kind: 'MissingSelectFallback' },
        witness: { status: resp?.status, urls },
        detail: `Expected HTTP 200 after stripping select=, got status=${resp?.status} calls=${urls.length}`,
        token,
      });
    }
    return Proof.Sampled({ trials: 1, accepted: 1, seed: 0 });
  }

  const realG2 = await checkSelect400FallbackGuard(fetchFeedWithRetry);
  realG2.assertOk();
  assert.equal(realG2.tag, 'Sampled');

  // Mutant 2: skips select= HTTP 400 fallback
  const mut2Proof = await checkSelect400FallbackGuard(async (url) => fetch(url, { redirect: 'manual' }));

  // --- Guard 3 Oracle: Strict GTIN normalization rejects non-GTIN lot numbers ---
  const NON_GTIN_LOTS = ['123456', '1234567', '123456789', '1234567890', '12345678901', '00000000', '0000000000000', 'LOT-3760123456789', '2026/12/25', 'LOT20261225'];
  const VALID_GTINS = ['12345678', '012345678905', '3760123456789', '03760123456789', '3760 1234 56789'];
  function checkGtinGuard(normFn) {
    for (let i = 0; i < NON_GTIN_LOTS.length; i++) {
      const bad = NON_GTIN_LOTS[i];
      const out = normFn(bad);
      if (out !== '') {
        return Proof.Violated({
          id: { op: 'gtin_normalization', kind: 'AcceptedNonGtinLot' },
          witness: { input: bad, output: out },
          detail: `Weak GTIN normalizer accepted non-GTIN lot "${bad}" as "${out}"`,
          token: encodeBt1('m3_gtin_norm', [i]),
        });
      }
    }
    for (let i = 0; i < VALID_GTINS.length; i++) {
      const good = VALID_GTINS[i];
      if (!normFn(good)) {
        return Proof.Violated({
          id: { op: 'gtin_normalization', kind: 'RejectedValidGtin' },
          witness: { input: good },
          detail: `Rejected valid GTIN "${good}"`,
          token: encodeBt1('m3_gtin_norm', [100 + i]),
        });
      }
    }
    return Proof.Sampled({ trials: NON_GTIN_LOTS.length + VALID_GTINS.length, accepted: NON_GTIN_LOTS.length + VALID_GTINS.length, seed: 0 });
  }

  const realG3 = checkGtinGuard(numericIdentifier);
  realG3.assertOk();
  assert.equal(realG3.tag, 'Sampled');

  // Mutant 3: weakens GTIN normalization to accept 6..16 digit lot numbers
  const mut3Proof = checkGtinGuard((raw) => {
    const digits = String(raw ?? '').replace(/[^0-9]/g, '');
    return digits.length >= 6 && digits.length <= 16 ? digits : '';
  });

  // --- Guard 4 Oracle: SSRF private-IP / metadata / rebind host rejection ---
  const SSRF_TARGETS = [
    '169.254.169.254',
    '127.0.0.1',
    '10.0.0.1',
    '192.168.1.1',
    'http://169.254.169.254/latest/meta-data',
    'foo.localhost',
    'metadata.google.internal',
    '7f000001.rbndr.us',
    'app.eurocompliancestudio.com',
    'https://shop.example:8443',
  ];
  function checkSsrfGuard(sanitizeFn) {
    for (let i = 0; i < SSRF_TARGETS.length; i++) {
      const host = SSRF_TARGETS[i];
      let accepted = null;
      try {
        accepted = sanitizeFn(host);
      } catch {
        continue;
      }
      return Proof.Violated({
        id: { op: 'ssrf_domain_guard', kind: 'AcceptedPrivateHost' },
        witness: { host, accepted },
        detail: `SSRF guard accepted blocked host "${host}" as "${accepted}"`,
        token: encodeBt1('m4_ssrf_guard', [i]),
      });
    }
    return Proof.Sampled({ trials: SSRF_TARGETS.length, accepted: SSRF_TARGETS.length, seed: 0 });
  }

  const realG4 = checkSsrfGuard(sanitizeStoreDomain);
  realG4.assertOk();
  assert.equal(realG4.tag, 'Sampled');

  // Mutant 4: accepts private/numeric IP hosts
  const mut4Proof = checkSsrfGuard((raw) => new URL(String(raw).includes('://') ? raw : `https://${raw}`).hostname.toLowerCase());

  // --- Guard 5 Oracle: Pro SKU pagination cap gate (HTTP 402 PRO_PLAN_REQUIRED on Free Starter) ---
  const secret = 'blood-pro-gate-secret-2027';
  const env = { SHOPIFY_API_SECRET: secret };
  const freeCookie = await sealTokenCookie(
    { shop: 'free-tier.myshopify.com', accessToken: 'shpat_free', iat: Math.floor(now / 1000), exp: Math.floor(now / 1000) + 600 },
    secret,
  );
  async function checkProSkuCapGuard(scanRequestFn) {
    t.mock.method(globalThis, 'fetch', async (url, init) => {
      const s = String(url);
      if (s.includes('/admin/api/') && s.endsWith('/graphql.json')) {
        const body = JSON.parse(init.body);
        if (body.query.includes('ActiveAppSubscriptions')) {
          return Response.json({ data: { currentAppInstallation: { activeSubscriptions: [] } } });
        }
        return Response.json({
          data: {
            shop: { currencyCode: 'USD' },
            products: { pageInfo: { hasNextPage: false, endCursor: null }, edges: [] },
          },
        });
      }
      return new Response('', { status: 404 });
    });
    const req = new Request('https://app.eurocompliancestudio.com/api/scan?shop=free-tier.myshopify.com&after=eyJwIjoyfQ', {
      headers: { cookie: `ut_shopify_sess=${encodeURIComponent(freeCookie)}` },
    });
    const resp = await scanRequestFn(req, env, {});
    const json = await resp.json();
    if (resp.status !== 402 || json.code !== 'PRO_PLAN_REQUIRED') {
      return Proof.Violated({
        id: { op: 'pro_sku_cap_guard', kind: 'PlanGateBypassed' },
        witness: { status: resp.status, code: json.code },
        detail: `Free merchant bypassed Pro pagination gate: status=${resp.status} code=${json.code}`,
        token: encodeBt1('m5_pro_cap', [resp.status]),
      });
    }
    return Proof.Sampled({ trials: 1, accepted: 1, seed: 0 });
  }

  const realG5 = await checkProSkuCapGuard((req, e, c) => worker.fetch(req, e, c));
  realG5.assertOk();
  assert.equal(realG5.tag, 'Sampled');

  // Mutant 5: bypasses Pro plan check and serves page 2 with HTTP 200
  const mut5Proof = await checkProSkuCapGuard(async () => Response.json({ products_scanned: 50, catalog_status: 'available' }, { status: 200 }));

  const verdicts = [
    breaks('m1_all_clear_when_fr_fails', mut1Proof, { op: 'recall_degraded_guard', kind: 'FalseAllClear' }),
    breaks('m2_skip_select_400_fallback', mut2Proof, { op: 'schema_drift_self_heal', kind: 'MissingSelectFallback' }),
    breaks('m3_weak_gtin_accepts_lot_numbers', mut3Proof, { op: 'gtin_normalization', kind: 'AcceptedNonGtinLot' }),
    breaks('m4_ssrf_accepts_private_ip', mut4Proof, { op: 'ssrf_domain_guard', kind: 'AcceptedPrivateHost' }),
    breaks('m5_pro_sku_cap_bypass', mut5Proof, { op: 'pro_sku_cap_guard', kind: 'PlanGateBypassed' }),
  ];

  const gateResult = allBreak(verdicts);
  assert.equal(gateResult.ok, true, `allBreak failed: ${gateResult.error}`);
  assert.equal(gateResult.count, 5);
  for (const v of verdicts) {
    assert.equal(v.tag, 'Caught');
    assert.ok(decodeBt1(v.token), `Expected valid bt1_ token on caught mutant ${v.mutant}`);
  }

  // Meta-verification of breaks/allBreak honesty (anti-vacuity on the gate itself!)
  assert.equal(allBreak([]).ok, false, 'Empty mutant list must fail allBreak');
  assert.equal(
    allBreak([breaks('surviving_sampled', Proof.Sampled({ trials: 50, accepted: 50, seed: 1 }), { op: 'x', kind: 'Y' })]).ok,
    false,
    'Surviving Sampled mutant must fail allBreak',
  );
  assert.equal(
    allBreak([
      breaks(
        'wrong_failure',
        Proof.Violated({ id: { op: 'other_op', kind: 'OtherKind' }, detail: 'wrong', token: encodeBt1('wf', [0]) }),
        { op: 'wanted_op', kind: 'WantedKind' },
      ),
    ]).ok,
    false,
    'WrongFailure mutant must fail allBreak',
  );
});

// ============================================================================
// 4. BLOOD bt1_ TAPE + SHORTLEX SHRINKING + ReachTracker + SwarmMask (420 TRIALS)
// ============================================================================

function bruteForceOracle(products, recalls) {
  const m = createRecallMatcher();
  const rank = { barcode: 0, sku: 1, brand: 2 };
  const matches = [];
  for (let pi = 0; pi < products.length; pi++) {
    const product = products[pi];
    const variants = product.variants || [];
    const normTitle = m.normalizeBrand(product.title);
    const normVendor = m.normalizeBrand(product.vendor);
    for (let r = 0; r < recalls.length; r++) {
      const rec = recalls[r];
      const recBrand = m.usableBrand(rec.brand);
      const recCodes = m.identifiers(Array.isArray(rec.gtins) && rec.gtins.length ? rec.gtins : [rec.gtin]);
      let best = null;
      for (const v of variants) {
        const bCode = m.numericIdentifier(v.barcode);
        if (bCode) {
          const b14 = bCode.padStart(14, '0');
          const ci = recCodes.findIndex((c) => c.padStart(14, '0') === b14);
          if (ci >= 0 && (!best || best.kind !== 'barcode' || ci < best.ci)) {
            best = { kind: 'barcode', reason: `GTIN Match (${recCodes[ci]})`, ci };
          }
        }
        const sCode = m.numericIdentifier(v.sku);
        if (sCode) {
          const ci = recCodes.indexOf(sCode);
          if (ci >= 0 && (!best || best.kind === 'brand' || (best.kind === 'sku' && ci < best.ci))) {
            best = { kind: 'sku', reason: `Numeric SKU overlap (${recCodes[ci]})`, ci };
          }
        }
      }
      if (!best && recBrand) {
        if (normVendor === recBrand || ` ${normTitle} `.includes(` ${recBrand} `)) {
          best = { kind: 'brand', reason: `Brand overlap (${rec.brand})`, ci: 0 };
        }
      }
      if (best) {
        matches.push({
          product_index: pi,
          product_id: String(product.id || ''),
          product_title: product.title || '',
          match_kind: best.kind,
          match_reason: best.reason,
          recall_source: rec.source,
          recall_reference: rec.reference,
          recall_product: rec.product,
          official_url: rec.official_url,
          published: rec.published || '',
        });
      }
    }
  }
  return matches.sort((a, b) => rank[a.match_kind] - rank[b.match_kind]);
}

test('v1.8.13 Blood Campaign: 420 deterministic BloodTape trials over matcher, GTIN, real CSV parser, and SwarmMask recall pipeline + ReachTracker + ShortLex shrinking', async (t) => {
  const origCaches = globalThis.caches;
  const origSetTimeout = globalThis.setTimeout;
  t.mock.method(globalThis, 'setTimeout', (fn) => origSetTimeout(fn, 0));
  t.mock.method(console, 'error', () => {});

  const { parseMerchantProducts } = loadRealCsvParser();
  const rt = new ReachTracker();

  const GTIN_POOL = [
    '012345678905',     // 12-digit UPC-A
    '0012345678905',    // 13-digit EAN-13 padding equivalent
    '3760123456789',    // 13-digit FR EAN
    '12345678',         // 8-digit EAN-8
    '03760123456789',   // 14-digit GTIN-14
    '3760-1234-56789',  // formatted GTIN
  ];
  const LOT_POOL = ['123456', '1234567', '123456789', '00000000', 'LOT999', 'ABC-12345678', ''];
  const BRAND_POOL = ['Atelier Nord', 'Café Lumière', 'SolarPeak', 'North Trail', 'Unknown', 'Generic', 'Sans Marque', ''];

  // Single recall_feeds module driven across 128 SwarmMask trials by jumping Date.now() past STALE_IF_ERROR_MS
  const edge = createMockEdgeCache();
  globalThis.caches = { default: edge.api };
  let simNow = Date.parse('2027-02-01T00:00:00Z');
  t.mock.method(Date, 'now', () => simNow);
  const swarmFeedsMod = await import('./src/recall_feeds.js?blood-swarm-420');

  const TOTAL_TRIALS = 420;
  const SEED_BASE = 0x181300n;
  let accepted = 0;

  try {
    for (let trial = 0; trial < TOTAL_TRIALS; trial++) {
      const tape = trial === 0 ? BloodTape.zeros() : BloodTape.fresh(SEED_BASE + BigInt(trial));

      // --- A. numericIdentifier & matchCatalogRecalls differential check ---
      const rawCandidate = tape.bool() ? tape.pickFrom(GTIN_POOL) : tape.pickFrom(LOT_POOL);
      const norm = numericIdentifier(rawCandidate);
      const stripped = rawCandidate.replace(/[ -]/g, '');
      const expectedValid = /^\d[\d -]*$/.test(rawCandidate.trim()) && [8, 12, 13, 14].includes(stripped.length) && !/^0+$/.test(stripped);
      rt.expect('Always', 'gtin_norm_exact', (norm !== '') === expectedValid);
      rt.expect('Sometimes', 'gtin_lot_rejected', !expectedValid && norm === '');
      rt.expect('Sometimes', 'gtin_valid_accepted', expectedValid && norm.length >= 8);

      const nProducts = tape.uintSpan(1, 4);
      const nRecalls = tape.uintSpan(1, 3);
      const products = [];
      for (let p = 0; p < nProducts; p++) {
        const bBrand = tape.pickFrom(BRAND_POOL);
        const titleBrand = tape.bool() ? tape.pickFrom(BRAND_POOL) : 'Ceramic Cup';
        const nVars = tape.uintSpan(1, 3);
        const variants = [];
        for (let v = 0; v < nVars; v++) {
          variants.push({
            barcode: tape.bool() ? tape.pickFrom(GTIN_POOL) : tape.pickFrom(LOT_POOL),
            sku: tape.bool() ? tape.pickFrom(GTIN_POOL) : tape.pickFrom(LOT_POOL),
          });
        }
        products.push({ id: p + 1, title: `${titleBrand} Item ${p}`, vendor: bBrand, variants });
      }
      const recalls = [];
      for (let r = 0; r < nRecalls; r++) {
        const useMulti = tape.bool();
        const g1 = tape.bool() ? tape.pickFrom(GTIN_POOL) : '';
        const g2 = useMulti ? tape.pickFrom(GTIN_POOL) : '';
        recalls.push({
          source: r % 2 === 0 ? 'FR_RAPPELCONSO' : 'US_CPSC',
          reference: `REF-${trial}-${r}`,
          brand: tape.pickFrom(BRAND_POOL),
          product: `Recalled ${r}`,
          gtins: useMulti ? [g1, g2].filter(Boolean) : [],
          gtin: g1,
          official_url: `https://example.test/recall/${r}`,
          published: '2027-01-01',
        });
      }

      const got = matchCatalogRecalls(products, recalls);
      const exp = bruteForceOracle(products, recalls);
      rt.expect('Always', 'matcher_matches_oracle', JSON.stringify(got) === JSON.stringify(exp));
      rt.expect('Sometimes', 'match_barcode_hit', got.some((m) => m.match_kind === 'barcode'));
      rt.expect('Sometimes', 'match_sku_hit', got.some((m) => m.match_kind === 'sku'));
      rt.expect('Sometimes', 'match_brand_hit', got.some((m) => m.match_kind === 'brand'));
      rt.expect('Sometimes', 'match_zero_hit', got.length === 0);
      // Specifically witness 12-digit UPC <-> 13-digit EAN-13 canonical GTIN-14 padding match
      const hasPaddedMatch =
        got.some((m) => m.match_kind === 'barcode') &&
        products.some((p) => p.variants.some((v) => v.barcode === '012345678905')) &&
        recalls.some((r) => r.gtin === '0012345678905' || r.gtins.includes('0012345678905'));
      rt.expect('Sometimes', 'gtin_padded_12_to_13', hasPaddedMatch);

      // --- B. Real production Shopify CSV parser trials ---
      const csvMode = tape.pick(6);
      if (csvMode === 0) {
        // Valid UTF-8 BOM + apostrophe-prefixed barcode + quoted comma title
        const csv = `\uFEFFHandle,Title,Vendor,Variant Barcode,Variant SKU\r\nmug-1,"Nordic, ""Ceramic"" Mug",Atelier,'012345678905,3760123456789\r\nmug-1,,Atelier,3760123456789,LOT12\r\n`;
        const parsed = parseMerchantProducts(csv);
        rt.expect('Always', 'csv_caps_enforced', parsed.products.length <= 25 && parsed.products.every((p) => p.variants.length <= 10));
        rt.expect('Sometimes', 'csv_apostrophe_barcode', parsed.products[0].variants[0].barcode === '012345678905');
        rt.expect('Sometimes', 'csv_valid_parsed', parsed.products.length === 1 && parsed.products[0].variants.length === 2);
      } else if (csvMode === 1) {
        // Cap overflow (>25 products or >10 variants)
        const lines = ['Handle,Title,Vendor,Variant Barcode,Variant SKU'];
        const prodCount = tape.uintSpan(26, 30);
        for (let i = 0; i < prodCount; i++) lines.push(`h-${i},Item ${i},BrandA,012345678905,`);
        const parsed = parseMerchantProducts(lines.join('\n'));
        rt.expect('Always', 'csv_caps_enforced', parsed.products.length <= 25 && parsed.products.every((p) => p.variants.length <= 10));
        rt.expect('Sometimes', 'csv_omitted_cap_hit', parsed.products.length === 25 && parsed.omitted === prodCount - 25);
      } else if (csvMode === 2) {
        // Invalid barcode lot code counted without crashing
        const csv = `URL handle,Title,Vendor,Barcode,SKU\nitem-a,Clean Bottle,Nordic,123456,3760123456789\n`;
        const parsed = parseMerchantProducts(csv);
        rt.expect('Always', 'csv_caps_enforced', parsed.products.length <= 25);
        rt.expect('Sometimes', 'csv_invalid_code_counted', parsed.invalidCodes === 1 && parsed.products[0].variants[0].sku === '3760123456789');
      } else if (csvMode === 3) {
        // Malformed CSV (unterminated quote or NUL byte or conflicting vendor) must throw
        const badCsvs = [
          'Handle,Title,Vendor\na,"Unfinished,Brand\n',
          'Handle,Title,Vendor\na,Title\0Null,Brand\n',
          'Handle,Title,Vendor\na,Mug,Vendor1\na,,Vendor2\n',
        ];
        let threw = false;
        try {
          parseMerchantProducts(tape.pickFrom(badCsvs));
        } catch {
          threw = true;
        }
        rt.expect('Always', 'csv_malformed_throws', threw);
        rt.expect('Sometimes', 'csv_rejected_malformed', threw);
      } else {
        // General valid multi-row CSV
        const rowsN = tape.uintSpan(1, 5);
        const lines = ['Handle,Title,Vendor,Variant Barcode,Variant SKU'];
        for (let i = 0; i < rowsN; i++) {
          const bc = tape.bool() ? tape.pickFrom(GTIN_POOL) : '';
          lines.push(`p-${i},Product ${i},Vendor ${i},${bc},SKU-${i}`);
        }
        const parsed = parseMerchantProducts(lines.join('\n'));
        rt.expect('Always', 'csv_caps_enforced', parsed.products.length <= 25 && parsed.products.every((p) => p.variants.length <= 10));
        rt.expect('Sometimes', 'csv_valid_parsed', parsed.products.length === rowsN);
      }

      // --- C. SwarmMask 7-bit fault/state combinations over real recall_feeds.js (trials 0..149) ---
      if (trial < 150) {
        // Advance past STALE_IF_ERROR_MS (3600s) + clear mock edge store so every trial is completely isolated
        simNow += 4_000_000;
        edge.store.clear();
        edge.stats.deletes = 0;
        edge.stats.deletedUrls.length = 0;

        // Bits: 0=FR_UPSTREAM_FAIL, 1=US_UPSTREAM_FAIL, 2=FR_L2_WARM, 3=US_L2_WARM, 4=FR_L2_CORRUPT, 5=US_L2_CORRUPT, 6=FR_SCHEMA_DRIFT_400
        const mask = trial === 0 ? SwarmMask.fromBits(0, 7) : swarmFaultMask(tape, 7);
        const frFail = mask.enabled(0);
        const usFail = mask.enabled(1);
        const frWarm = mask.enabled(2);
        const usWarm = mask.enabled(3);
        const frCorrupt = mask.enabled(4);
        const usCorrupt = mask.enabled(5);
        const frDrift = mask.enabled(6);

        const frKey = `${RECALL_L2_CACHE_PREFIX}FR_RAPPELCONSO`;
        const usKey = `${RECALL_L2_CACHE_PREFIX}US_CPSC`;
        const trialIso = new Date(simNow).toISOString();

        if (frCorrupt) {
          edge.store.set(
            frKey,
            new Response(
              JSON.stringify({
                source: 'FR_RAPPELCONSO', name: 'RappelConso', fetched_at: simNow, available: true, degraded: false,
                rows: [{ source: 'FR_RAPPELCONSO', reference: 'POISON-BLOOD-FR', brand: 'Evil', product: 'Bad', gtins: ['99999999'], gtin: '99999999', official_url: '', published: '' }],
              }),
              { status: 200, headers: { 'x-ut-schema-v': L2_SCHEMA_VERSION, 'x-ut-payload-sha256': '0'.repeat(64) } },
            ),
          );
        } else if (frWarm) {
          edge.store.set(
            frKey,
            await buildVerifiedL2Response(
              {
                source: 'FR_RAPPELCONSO', name: 'RappelConso', fetched_at: simNow - 10_000, available: true, degraded: false,
                rows: [{ source: 'FR_RAPPELCONSO', reference: `FR-L2-${trial}`, brand: 'WarmFR', product: 'Cached FR', gtins: ['3760123456789'], gtin: '3760123456789', official_url: '', published: trialIso }],
              },
              3600,
            ),
          );
        }

        if (usCorrupt) {
          edge.store.set(
            usKey,
            new Response('{corrupt-us-json', {
              status: 200,
              headers: { 'x-ut-schema-v': 'v1812', 'x-ut-payload-sha256': '1'.repeat(64) },
            }),
          );
        } else if (usWarm) {
          edge.store.set(
            usKey,
            await buildVerifiedL2Response(
              {
                source: 'US_CPSC', name: 'CPSC', fetched_at: simNow - 10_000, available: true, degraded: false,
                rows: [{ source: 'US_CPSC', reference: `US-L2-${trial}`, brand: 'WarmUS', product: 'Cached US', gtins: ['012345678905'], gtin: '012345678905', official_url: '', published: trialIso }],
              },
              3600,
            ),
          );
        }

        let frFetches = 0;
        let usFetches = 0;
        let driftTriggered = false;
        t.mock.method(globalThis, 'fetch', async (url) => {
          const s = String(url);
          if (s.includes('data.economie.gouv.fr')) {
            frFetches++;
            if (frFail) return new Response('err', { status: 503 });
            if (frDrift && new URL(s).searchParams.has('select')) {
              driftTriggered = true;
              return Response.json({ error_code: 'ODSQLError', message: 'Unknown field' }, { status: 400 });
            }
            return Response.json({
              total_count: 1,
              results: [{ numero_fiche: `FR-UP-${trial}`, identification_produits: ['3760123456789$LOT'], marque_produit: 'LiveFR', libelle: 'Live FR', date_publication: trialIso }],
            });
          }
          if (s.includes('saferproducts.gov')) {
            usFetches++;
            if (usFail) return new Response('err', { status: 503 });
            return Response.json(Array.from({ length: 15 }, (_, i) => makeCpscRecord(800 + i, trialIso)));
          }
          return new Response('', { status: 404 });
        });

        const waits = [];
        const snap = await swarmFeedsMod.recallSnapshot({ waitUntil: (p) => waits.push(p) });
        await Promise.all(waits);

        const frSrc = snap.sources.find((s) => s.source === 'FR_RAPPELCONSO');
        const usSrc = snap.sources.find((s) => s.source === 'US_CPSC');
        const expectFrAvail = (!frCorrupt && frWarm) || !frFail;
        const expectUsAvail = (!usCorrupt && usWarm) || !usFail;

        rt.expect('Always', 'no_false_all_clear', snap.degraded === (!expectFrAvail || !expectUsAvail));
        rt.expect('Always', 'no_poison_record_returned', !snap.records.some((r) => String(r.reference).startsWith('POISON-BLOOD')));
        rt.expect('Always', 'corrupt_l2_deleted', (!frCorrupt || edge.stats.deletedUrls.includes(frKey)) && (!usCorrupt || edge.stats.deletedUrls.includes(usKey)));
        rt.expect('Always', 'warm_verified_l2_skips_upstream', (!frWarm || frCorrupt || frFetches === 0) && (!usWarm || usCorrupt || usFetches === 0));

        rt.expect('Sometimes', 'swarm_both_healthy', !snap.degraded && frSrc.available && usSrc.available);
        rt.expect('Sometimes', 'swarm_fr_only_degraded', snap.degraded && !frSrc.available && usSrc.available);
        rt.expect('Sometimes', 'swarm_us_only_degraded', snap.degraded && frSrc.available && !usSrc.available);
        rt.expect('Sometimes', 'swarm_both_degraded', snap.degraded && !frSrc.available && !usSrc.available);
        rt.expect('Sometimes', 'swarm_l2_verified_hit', (!frCorrupt && frWarm && frFetches === 0) || (!usCorrupt && usWarm && usFetches === 0));
        rt.expect('Sometimes', 'swarm_l2_corrupt_self_healed', (frCorrupt && !frFail && frSrc.available) || (usCorrupt && !usFail && usSrc.available));
        rt.expect('Sometimes', 'swarm_schema_drift_self_healed', driftTriggered && !frFail && frSrc.available);
      }

      accepted++;
    }

    // Assert zero vacuous ReachTracker branches across the 420-trial campaign
    rt.assertAll();

    // Honest Proof: 420 tape trials is Sampled — NEVER Proved!
    const campaignProof = Proof.Sampled({ trials: TOTAL_TRIALS, accepted, rejected: 0, seed: Number(SEED_BASE) });
    campaignProof.assertOk();
    assert.equal(campaignProof.tag, 'Sampled');
    assert.throws(() => campaignProof.assertProved(), /Honesty violation/);

    // --- D. bt1_ Codec + StrictReplay Drift Detection + ShortLex Shrinking Proof ---
    // Verify swarmMask (always >= 1 enabled feature) & SwarmMask.all
    const baselineActionMask = swarmMask(BloodTape.fresh(42n), 6);
    assert.ok(baselineActionMask.activeCount() >= 1);
    assert.notEqual(baselineActionMask.pickEnabled(BloodTape.fresh(43n)), null);
    assert.equal(SwarmMask.all(6).activeCount(), 6);

    // Deliberate 2-fault interaction target using swarmFaultMask (0=off, 1=on):
    // fails iff bits 1 AND 4 are enabled AND targetCode >= 2
    const interactionFails = (tape) => {
      const m = swarmFaultMask(tape, 6);
      const padNoise = tape.uintSpan(0, 12);
      const code = tape.uintSpan(0, 9);
      const activeIdx = m.pickEnabled(tape);
      return m.enabled(1) && m.enabled(4) && code >= 2 && activeIdx !== null && padNoise >= 0;
    };

    // Find an initial failing tape deterministically with extra irrelevant faults enabled
    let initialDraws = null;
    for (let s = 1; s < 500; s++) {
      const tExplore = BloodTape.fresh(BigInt(s));
      const peek = BloodTape.fresh(BigInt(s));
      const mPeek = swarmFaultMask(peek, 6);
      if (mPeek.activeCount() >= 4 && interactionFails(tExplore)) {
        initialDraws = tExplore.consumedDraws();
        break;
      }
    }
    assert.ok(initialDraws, 'Must find an initial multi-fault counterexample tape');
    const origToken = encodeBt1('swarm_interaction_demo', initialDraws);
    const decodedOrig = decodeBt1(origToken, 'swarm_interaction_demo');
    assert.deepEqual(decodedOrig.draws, initialDraws);
    assert.equal(decodeBt1(origToken, 'wrong_suite'), null, 'bt1_ must reject wrong suite');
    assert.equal(decodeBt1(origToken + 'corrupt'), null, 'bt1_ must reject tampered token');

    // StrictReplay reproduces original witness with zero drift
    const strictOrig = BloodTape.replayingStrict(decodedOrig.draws);
    assert.equal(interactionFails(strictOrig), true);
    assert.equal(strictOrig.checkExact(), null);

    // StrictReplay catches truncation and unread trailing draws
    const strictTrunc = BloodTape.replayingStrict(decodedOrig.draws.slice(0, 2));
    interactionFails(strictTrunc);
    assert.match(strictTrunc.checkExact() || '', /ended before draw/);
    const strictUnread = BloodTape.replayingStrict([...decodedOrig.draws, 0]);
    interactionFails(strictUnread);
    assert.match(strictUnread.checkExact() || '', /holds .* draws, the run read/);

    // ShortLex shrinking reduces tape strictly smaller and disables all irrelevant SwarmMask fault bits
    const { draws: shrunkDraws } = shrinkShortLex(initialDraws, interactionFails);
    assert.equal(shortLexLess(shrunkDraws, initialDraws), true, 'ShortLex shrink must strictly reduce counterexample');
    const shrunkToken = encodeBt1('swarm_interaction_demo', shrunkDraws);
    const strictShrunk = BloodTape.replayingStrict(decodeBt1(shrunkToken, 'swarm_interaction_demo').draws);
    assert.equal(interactionFails(strictShrunk), true, 'Shrunk bt1_ witness must still reproduce failure');
    assert.equal(strictShrunk.checkExact(), null, 'Shrunk bt1_ witness must have 0 drift under StrictReplay');

    // Inspect the minimized SwarmMask from the shrunk tape: ONLY fault bits 1 and 4 stay enabled (activeCount === 2)!
    const verifyMaskTape = BloodTape.replayingStrict(shrunkDraws);
    const shrunkMask = swarmFaultMask(verifyMaskTape, 6);
    assert.equal(shrunkMask.enabled(1), true);
    assert.equal(shrunkMask.enabled(4), true);
    assert.equal(shrunkMask.activeCount(), 2, `ShortLex shrink must strip all unrelated SwarmMask faults, got bits=${shrunkMask.bits.toString(2)}`);
    assert.equal(shrunkMask.bits, (1 << 1) | (1 << 4));
  } finally {
    globalThis.caches = origCaches;
  }
});
