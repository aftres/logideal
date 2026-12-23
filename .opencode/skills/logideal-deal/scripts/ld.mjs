#!/usr/bin/env node
// LogiDeal deal operator helper — zero dependencies, Node 18+.
//
// Thin JSON wrapper around a running LogiDeal REST API for AI agents.
// It never edits cards, signs anything itself, or touches wallet files.
// Every command prints one compact JSON line on stdout (ok:true / ok:false).
//
// Usage: node ld.mjs [--base URL] [--wallet ID] <command> [args] [--flags]
// Env:   LD_BASE (default http://127.0.0.1:8787), LD_WALLET, LD_TIMEOUT_MS
import { writeFileSync, readFileSync, existsSync, mkdirSync, openSync, closeSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { inflateRawSync } from 'node:zlib';
import { basename, dirname, join, resolve } from 'node:path';
import { homedir } from 'node:os';
import { spawn } from 'node:child_process';
import { createServer } from 'node:net';
import { fileURLToPath } from 'node:url';

const BOOL_FLAGS = new Set(['auto-confirm', 'no-auto-confirm', 'public', 'help', 'first-line', 'no-deadlines', 'default', 'no-return', 'no-probe', 'probe', 'accept', 'no-task']);
const argv = process.argv.slice(2);
const flags = {};
const pos = [];
for (let i = 0; i < argv.length; i++) {
  const a = argv[i];
  if (a.startsWith('--')) {
    const name = a.slice(2);
    if (BOOL_FLAGS.has(name)) flags[name] = true;
    else flags[name] = argv[++i];
  } else pos.push(a);
}
const cmd = pos[0];
const arg1 = pos[1];
const arg2 = pos[2];
const statePath = process.env.LD_STATE || join(homedir(), '.logideal', 'ld.json');
function readState() {
  try { return JSON.parse(readFileSync(statePath, 'utf8')); } catch { return null; }
}
let state = readState();
let base = String(flags.base || process.env.LD_BASE || state?.base || 'http://127.0.0.1:8787').replace(/\/+$/, '');
const PAIR_TOKEN_PREFIX = 'logideal-pair:v1:';
const TASK_TOKEN_PREFIX = 'logideal-task:v1:';
const timeoutMs = Number(process.env.LD_TIMEOUT_MS || 120000);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const iso = (ms) => new Date(ms).toISOString();
const num = (v, d) => (v === undefined ? d : Number(v));

function cleanPaste(raw) {
  let s = String(raw ?? '').trim();
  const fence = s.match(/^```[a-zA-Z0-9_-]*\s*\n?([\s\S]*?)\n?```$/);
  if (fence) s = fence[1].trim();
  if (s.length >= 2 && s.startsWith('`') && s.endsWith('`')) s = s.slice(1, -1).trim();
  return s;
}
function isTaskTokenInput(raw) {
  return cleanPaste(raw).toLowerCase().startsWith(TASK_TOKEN_PREFIX);
}
function decodePairInput(raw) {
  const s = cleanPaste(raw);
  if (!s.toLowerCase().startsWith(PAIR_TOKEN_PREFIX)) return s;
  const body = s.slice(PAIR_TOKEN_PREFIX.length).replace(/\s+/g, '');
  try {
    const obj = JSON.parse(inflateRawSync(Buffer.from(body, 'base64url')).toString('utf8'));
    if (!obj || obj.type !== 'pair-card') throw new Error('not a pair-card');
    return JSON.stringify(obj);
  } catch {
    throw new Error('pair invite token is invalid or corrupted (copy it again, or paste the full pair card JSON)');
  }
}
function explicitWallet() {
  if (flags.wallet) return String(flags.wallet);
  if (process.env.LD_WALLET) return String(process.env.LD_WALLET);
  return null;
}
function rememberTask(dealId, code) {
  if (!state || typeof state !== 'object') return;
  state.lastDealId = dealId;
  if (code) state.lastTaskCode = code;
  try {
    mkdirSync(dirname(statePath), { recursive: true });
    writeFileSync(statePath, JSON.stringify(state, null, 2), { mode: 0o600 });
  } catch { /* state cache is optional */ }
}
function validAppDir(d) {
  if (!d) return null;
  if (existsSync(join(d, 'bin', 'logideal.js'))) return d;
  const nested = join(d, 'logideal');
  if (existsSync(join(nested, 'bin', 'logideal.js'))) return nested;
  return null;
}
function findAppDir() {
  const candidates = [];
  if (flags.app) candidates.push(resolve(String(flags.app)));
  if (process.env.LOGIDEAL_APP) candidates.push(resolve(process.env.LOGIDEAL_APP));
  if (state?.appDir) candidates.push(resolve(state.appDir));
  try { candidates.push(resolve(dirname(fileURLToPath(import.meta.url)), '../../../..', 'logideal')); } catch { /* ignore */ }
  candidates.push(resolve(process.cwd(), 'logideal'), resolve(process.cwd()));
  for (const d of candidates) { const ok = validAppDir(d); if (ok) return ok; }
  return null;
}
function portFree(port) {
  return new Promise((res) => {
    const srv = createServer();
    srv.once('error', () => res(false));
    srv.once('listening', () => srv.close(() => res(true)));
    srv.listen(port, '127.0.0.1');
  });
}
async function checkHealth(origin) {
  try {
    const r = await fetch(`${origin}/health`, { signal: AbortSignal.timeout(1200) });
    if (!r.ok) return null;
    const j = await r.json();
    return j && j.name === 'logideal' ? j : null;
  } catch { return null; }
}

function out(obj) {
  console.log(JSON.stringify(obj));
}

async function api(method, path, body, { raw = false } = {}) {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), timeoutMs);
  let res;
  try {
    res = await fetch(base + path, {
      method,
      headers: body !== undefined ? { 'content-type': 'application/json' } : undefined,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal: ctl.signal,
    });
  } catch (e) {
    throw new Error(`${method} ${path} failed: ${e.message}`);
  } finally {
    clearTimeout(timer);
  }
  if (raw) return res;
  const text = await res.text();
  let data;
  try { data = JSON.parse(text); } catch { data = { raw: text }; }
  if (!res.ok) {
    const msg = data?.error || data?.raw || text;
    const err = new Error(`${method} ${path} -> ${res.status}: ${String(msg).slice(0, 600)}`);
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return data;
}

async function resolveWallet(required = true) {
  if (flags.wallet) return String(flags.wallet);
  if (process.env.LD_WALLET) return String(process.env.LD_WALLET);
  const list = await api('GET', '/wallets');
  const arr = Array.isArray(list) ? list : [];
  const def = arr.find((w) => w.default) || arr[0];
  if (!def) {
    if (required) throw new Error('no wallet yet: run `wallet-add <name>`');
    return null;
  }
  return def.walletId;
}

function summarize(d) {
  if (!d || typeof d !== 'object') return d;
  return {
    id: d.id,
    title: d.title,
    state: d.state,
    client: d.client ?? null,
    hero: d.hero ?? null,
    designatedHero: d.designatedHero ?? null,
    assetSha256: d.asset?.sha256 ?? null,
    assetName: d.asset?.name ?? null,
    assetBytes: d.asset?.size ?? null,
    assetPeerRef: d.asset?.peerRef ?? null,
    deadlines: d.deadlines ?? null,
    delivery: d.delivery ?? null,
    verdict: d.verdict ?? null,
    recordHash: d.recordHash ?? null,
    real: d.record?.real ?? null,
  };
}

function getPath(obj, path) {
  return String(path).split('.').reduce((o, k) => (o == null ? undefined : o[k]), obj);
}

function checkCondition(deal, cond) {
  if (cond === 'visible') return !!deal;
  const eq = cond.indexOf('=');
  if (eq < 0) {
    const v = getPath(deal, cond);
    return !!v;
  }
  const key = cond.slice(0, eq);
  const want = cond.slice(eq + 1);
  const got = getPath(deal, key);
  if (want === 'set') return got !== undefined && got !== null && got !== '';
  if (want === 'unset') return got === undefined || got === null || got === '';
  if (want === 'true') return got === true || got === 'true';
  if (want === 'false') return got === false || got === 'false';
  if (got !== null && typeof got === 'object') return JSON.stringify(got) === want;
  return String(got) === want;
}

async function fetchDeal(id, wallet) {
  const q = wallet ? `?wallet=${encodeURIComponent(wallet)}` : '';
  return api('GET', `/deals/${encodeURIComponent(id)}${q}`);
}

// One paste/scan code: auto-pick the matching wallet, pair, auto-return our
// pair card, wait for the poster's software to deliver the deal card, then
// optionally accept it.
async function runTaskCode(code) {
  const waitSec = Math.max(0, Math.min(60, num(flags['wait-sec'], 30)));
  const body = { code: cleanPaste(code), waitSec };
  const w = explicitWallet();
  if (w) body.wallet = w;
  const r = await api('POST', '/tasks/import', body);
  if (!r.delivered) {
    // Pairing may have succeeded while the poster's app is offline or slow;
    // report a non-zero JSON result instead of pretending the task arrived.
    out({
      ok: false,
      error: `task code paired but the signed deal card did not arrive within ${r.waitedSec ?? waitSec}s; keep the app running on the poster side, then retry task or wait for auto-sync`,
      dealId: r.dealId,
      wallet: r.wallet,
      walletName: r.walletName ?? null,
      delivered: false,
      returned: r.returned ?? null,
      waitedSec: r.waitedSec ?? waitSec,
      accepted: null,
      deal: null,
    });
    process.exitCode = 1;
    return;
  }
  let accepted = null;
  if (flags.accept) {
    const a = await api('POST', `/deals/${encodeURIComponent(r.dealId)}/accept`, { wallet: r.wallet });
    accepted = { state: a.state ?? null, hero: a.hero ?? null, push: a.push ?? null };
  }
  out({
    ok: true,
    dealId: r.dealId,
    wallet: r.wallet,
    walletName: r.walletName ?? null,
    delivered: true,
    returned: r.returned ?? null,
    waitedSec: r.waitedSec ?? waitSec,
    accepted,
    deal: r.deal ? summarize(r.deal) : null,
  });
}

async function runCommand(c) {
  switch (c) {
    case 'help':
      out({
        ok: true,
        usage: 'node ld.mjs [--base URL] [--wallet ID] <command> [args] [--flags]',
        env: { LD_BASE: 'API base (default http://127.0.0.1:8787)', LD_WALLET: 'wallet id or name', LD_STATE: 'state file (default ~/.logideal/ld.json)' },
        commands: [
          'init [--data DIR] [--port N] [--app DIR] [--no-probe] [--relays url,url]  (start/reuse API, save base)',
          'health', 'wallets', 'wallet-add <name> [--default]', 'wallet-default <id|name>',
          'pair-card', 'pair <invite-token|task-code|card-json>', 'pair --card-file <path> [--no-return]', 'wait-peer [--timeout 120]', 'peers', 'status', 'pull',
          'task-code [dealId]   (poster: arm deal + print one combined task code; defaults to last posted deal)',
          'task <task-code> [--wait-sec 30] [--accept]   (hero: auto-pick wallet + pair + wait for deal; --accept takes it)',
          'list', 'show <dealId>', 'verify <dealId>',
          'wait <dealId> --for <cond> [--timeout 300] [--interval 3]',
          'post --title T --terms T (--file /abs/path | --content "text" --filename f.txt) [--hero W] [--to W] [--face "1 unit"] [--accept-in 3600] [--deliver-in 7200] [--review 0] [--objection 3600] [--grace 86400] [--no-auto-confirm] [--no-task]  (default review 0 = immediate release on delivery; --review >0 sets a custom confirmation window)',
          'accept <dealId>',
          'send-file <dealId>',
          'deliver <dealId> [--note "..."]',
          'object <dealId> --reason "..."',
          'settle <dealId> --outcome release|refund --reason "..."',
          'confirm <dealId>',
          'download <dealId> [--out /abs/path]',
          'resend <dealId> --kind deal|file|accept|deliver|verdict|confirm [--to W]',
          'show-card <dealId> --kind <kind>   (export without pushing, body.push=false)',
        ],
        wait_conditions: 'state=accepted | state=settled | hero=<walletId> | delivery.at | asset.peerRef | record.real=true | recordHash=set | visible',
      });
      return;

    case 'init': {
      const dataDir = resolve(String(flags.data || process.env.LOGIDEAL_DATA || state?.dataDir || join(homedir(), '.logideal', 'data')));
      const appDir = findAppDir();
      if (!appDir) throw new Error('cannot find the LogiDeal app dir (pass --app <dir> containing bin/logideal.js, or set LOGIDEAL_APP)');
      let reused = false;
      let child = null;
      let port = null;
      let origin = null;
      if (state?.base && state?.dataDir && resolve(state.dataDir) === dataDir && await checkHealth(state.base)) {
        reused = true;
        origin = state.base;
        port = Number(state.port) || null;
      } else {
        if (flags.port !== undefined) port = Number(flags.port);
        if (!port) {
          for (let p = 8787; p < 8820; p += 1) {
            if (await portFree(p)) { port = p; break; }
          }
        }
        if (!port) throw new Error('no free local port found (pass --port)');
        mkdirSync(dataDir, { recursive: true });
        mkdirSync(dirname(statePath), { recursive: true });
        const logPath = join(dataDir, 'logideal.log');
        const fd = openSync(logPath, 'a');
        child = spawn(process.execPath, [join(appDir, 'bin', 'logideal.js'), '--data', dataDir], {
          env: { ...process.env, PORT: String(port) },
          detached: true,
          stdio: ['ignore', fd, fd],
          windowsHide: true,
        });
        child.unref();
        try { closeSync(fd); } catch { /* ignore */ }
        origin = `http://127.0.0.1:${port}`;
        const deadline = Date.now() + 15000;
        let h = null;
        while (Date.now() < deadline) {
          h = await checkHealth(origin);
          if (h) break;
          await sleep(150);
        }
        if (!h) throw new Error(`LogiDeal API did not start on ${origin} within 15s (see ${logPath})`);
      }
      base = origin;
      let wallets = await api('GET', '/wallets');
      if (!Array.isArray(wallets) || wallets.length === 0) {
        const w = await api('POST', '/wallets', { name: 'me' });
        if (w?.walletId) { try { await api('POST', `/wallets/${encodeURIComponent(w.walletId)}/default`, {}); } catch { /* ignore */ } }
        wallets = await api('GET', '/wallets');
      }
      const def = wallets.find((w) => w.default) || wallets[0] || null;
      const walletId = def?.walletId || null;
      const q = walletId ? `?wallet=${encodeURIComponent(walletId)}` : '';
      let st = await api('GET', `/transport/status${q}`);
      const explicitRelays = flags.relays ? String(flags.relays).split(',').map((x) => x.trim()).filter(Boolean) : null;
      let configured = null;
      const needProbe = !flags['no-probe'] && (flags.probe || !st.ready || !Array.isArray(st.relays) || st.relays.length === 0);
      if (explicitRelays?.length) {
        configured = await api('POST', '/transport/configure', { wallet: walletId, relays: explicitRelays });
      } else if (needProbe && st.inbox?.kind !== 'folder') {
        try { configured = await api('POST', '/transport/configure', { wallet: walletId, probe: true }); } catch { configured = null; }
      }
      const saved = {
        base,
        port: Number(port) || null,
        dataDir,
        appDir,
        pid: child?.pid ?? state?.pid ?? null,
        startedAt: reused ? (state?.startedAt ?? new Date().toISOString()) : new Date().toISOString(),
      };
      mkdirSync(dirname(statePath), { recursive: true });
      writeFileSync(statePath, JSON.stringify(saved, null, 2), { mode: 0o600 });
      state = saved;
      const finalStatus = configured || st;
      out({
        ok: true, base, port: saved.port, dataDir, appDir, walletId,
        relays: finalStatus?.relays ?? [],
        inbox: finalStatus?.inbox ?? null,
        reused,
      });
      return;
    }

    case 'health':
      out(await api('GET', '/health'));
      return;

    case 'wallets':
      out({ ok: true, wallets: await api('GET', '/wallets') });
      return;

    case 'wallet-add': {
      if (!arg1) throw new Error('wallet-add requires a name');
      const w = await api('POST', '/wallets', { name: arg1 });
      if (flags.default) await api('POST', `/wallets/${encodeURIComponent(w.walletId)}/default`, {});
      out({ ok: true, wallet: w });
      return;
    }

    case 'wallet-default': {
      if (!arg1) throw new Error('wallet-default requires a wallet id or name');
      out({ ok: true, wallet: await api('POST', `/wallets/${encodeURIComponent(arg1)}/default`, {}) });
      return;
    }

    case 'pair-card': {
      const wallet = await resolveWallet();
      out(await api('GET', `/peers/card?wallet=${encodeURIComponent(wallet)}`));
      return;
    }

    case 'pair': {
      const wallet = await resolveWallet();
      let card = arg1;
      if (flags['card-file']) {
        const { readFileSync } = await import('node:fs');
        card = readFileSync(flags['card-file'], 'utf8').trim();
      }
      if (!card) throw new Error('pair requires the peer pair-card JSON string, invite token, task code, or --card-file');
      if (isTaskTokenInput(card)) {
        await runTaskCode(card);
        return;
      }
      card = decodePairInput(card);
      const r = await api('POST', '/peers', { wallet, card });
      // Auto-return: push our own pair card to the peer's mailbox so the peer's
      // live watch (or next startup pull) imports it; no card needs to be copied back.
      let returned = null;
      if (!flags['no-return']) {
        try {
          const own = await api('GET', `/peers/card?wallet=${encodeURIComponent(wallet)}`);
          returned = await api('POST', '/transport/send', { wallet, to: r.walletId, card: own.card });
        } catch (e) {
          returned = { ok: false, error: String(e?.message ?? e) };
        }
      }
      out({ ...r, returned });
      return;
    }

    case 'task-code': {
      if (isTaskTokenInput(arg1)) {
        await runTaskCode(arg1);
        return;
      }
      const wallet = await resolveWallet();
      const dealId = arg1 || state?.lastDealId;
      if (!dealId) throw new Error('task-code requires a dealId (or run post first)');
      const r = await api('POST', `/deals/${encodeURIComponent(dealId)}/task-code`, { wallet });
      rememberTask(r.dealId, r.code);
      out({
        ok: true, dealId: r.dealId, title: r.title ?? null, wallet: r.wallet, walletName: r.walletName ?? null,
        hero: r.hero ?? null, armedAt: r.armedAt ?? null, pair: r.pair ?? null, code: r.code,
      });
      return;
    }

    case 'task': {
      let code = arg1;
      if (!code && flags.file) {
        const { readFileSync } = await import('node:fs');
        code = readFileSync(flags.file, 'utf8').trim();
      }
      if (!code) throw new Error('task requires a combined task code (or --file <path>)');
      await runTaskCode(code);
      return;
    }

    case 'wait-peer': {
      const wallet = await resolveWallet();
      const timeoutSec = num(flags.timeout, 120);
      const intervalMs = Math.max(1000, num(flags.interval, 3) * 1000);
      const end = Date.now() + timeoutSec * 1000;
      let last = [];
      while (Date.now() < end) {
        try {
          const r = await api('GET', `/peers?wallet=${encodeURIComponent(wallet)}`);
          last = r.peers || [];
          if (last.length) {
            out({ ok: true, peers: last });
            return;
          }
        } catch { /* retry */ }
        await sleep(intervalMs);
      }
      out({ ok: false, error: `timeout after ${timeoutSec}s waiting for a peer pair card`, peers: last });
      process.exitCode = 1;
      return;
    }

    case 'peers': {
      const wallet = await resolveWallet();
      out(await api('GET', `/peers?wallet=${encodeURIComponent(wallet)}`));
      return;
    }

    case 'status': {
      const wallet = await resolveWallet();
      const s = await api('GET', `/transport/status?wallet=${encodeURIComponent(wallet)}`);
      out({
        ok: true,
        wallet: s.wallet,
        ready: s.ready,
        identity: s.identity,
        relays: s.relays,
        inbox: s.inbox,
        peers: s.peers,
        watch: s.watch ?? null,
      });
      return;
    }

    case 'pull': {
      const wallet = await resolveWallet();
      out(await api('POST', '/transport/pull', { wallet }));
      return;
    }

    case 'list': {
      const wallet = await resolveWallet();
      const list = await api('GET', `/deals?wallet=${encodeURIComponent(wallet)}`);
      const arr = Array.isArray(list) ? list : [];
      out({ ok: true, deals: arr.map(summarize) });
      return;
    }

    case 'show': {
      if (!arg1) throw new Error('show requires a dealId');
      const wallet = await resolveWallet();
      out({ ok: true, deal: summarize(await fetchDeal(arg1, wallet)) });
      return;
    }

    case 'verify': {
      if (!arg1) throw new Error('verify requires a dealId');
      const wallet = await resolveWallet();
      const d = await fetchDeal(arg1, wallet);
      const checks = {
        stateSettled: d.state === 'settled',
        realTrue: d.record?.real === true,
        hasRecordHash: !!d.recordHash,
        heroDownloadable: d.state === 'settled' && !!d.asset?.sha256,
      };
      out({ ok: Object.values(checks).every(Boolean), checks, deal: summarize(d) });
      return;
    }

    case 'wait': {
      if (!arg1) throw new Error('wait requires a dealId');
      const cond = flags.for;
      if (!cond) throw new Error('wait requires --for <condition>');
      const wallet = await resolveWallet();
      const timeoutSec = num(flags.timeout, 300);
      const intervalMs = Math.max(500, num(flags.interval, 3) * 1000);
      const end = Date.now() + timeoutSec * 1000;
      let last = null;
      let lastErr = null;
      while (Date.now() < end) {
        try {
          if (cond === 'visible') {
            const list = await api('GET', `/deals?wallet=${encodeURIComponent(wallet)}`);
            last = (Array.isArray(list) ? list : []).find((x) => x.id === arg1) || null;
          } else {
            last = await fetchDeal(arg1, wallet);
          }
          lastErr = null;
          if (checkCondition(last, cond)) {
            out({ ok: true, condition: cond, deal: summarize(last) });
            return;
          }
        } catch (e) {
          lastErr = e.message;
        }
        await sleep(intervalMs);
      }
      out({ ok: false, error: `timeout after ${timeoutSec}s waiting for ${cond}`, condition: cond, lastError: lastErr, deal: summarize(last) });
      process.exitCode = 1;
      return;
    }

    case 'post': {
      const wallet = await resolveWallet();
      if (!flags.title) throw new Error('post requires --title');
      if (!flags.terms) throw new Error('post requires --terms');
      const body = {
        wallet,
        title: flags.title,
        terms: flags.terms,
        faceValue: flags.face ?? '1 unit',
        rail: flags.rail ?? 'file',
      };
      if (flags.file) body.filePath = String(flags.file);
      else if (flags.content !== undefined) {
        if (!flags.filename) throw new Error('--content needs --filename');
        body.filename = String(flags.filename);
        body.contentBase64 = Buffer.from(String(flags.content), 'utf8').toString('base64');
      } else {
        throw new Error('post requires --file /abs/path (or --content with --filename)');
      }
      if (flags.hero) body.designatedHero = String(flags.hero);
      if (flags.to) body.pushTo = String(flags.to);
      if (!flags['no-deadlines']) {
        const now = Date.now();
        const acceptIn = num(flags['accept-in'], 3600);
        const deliverIn = num(flags['deliver-in'], Math.max(7200, acceptIn + 3600));
        body.deadlines = {
          acceptBy: iso(now + acceptIn * 1000),
          deliverBy: iso(now + deliverIn * 1000),
          reviewSec: num(flags.review, 0),
          objectionSec: num(flags.objection, 3600),
          deliveryGraceSec: num(flags.grace, 86400),
          autoConfirm: !flags['no-auto-confirm'],
        };
      }
      const r = await api('POST', '/deals', body);
      let taskCode = null;
      if (!flags['no-task']) {
        try {
          const tc = await api('POST', `/deals/${encodeURIComponent(r.id)}/task-code`, { wallet });
          rememberTask(r.id, tc.code);
          taskCode = {
            code: tc.code, pair: tc.pair ?? null, hero: tc.hero ?? null, armedAt: tc.armedAt ?? null,
          };
        } catch (e) {
          taskCode = { ok: false, error: String(e?.message ?? e) };
        }
      }
      out({
        ok: true, dealId: r.id, state: r.state, push: r.push ?? null,
        code: taskCode?.code ?? null, taskCode, deal: summarize(r),
      });
      return;
    }

    case 'accept': {
      if (!arg1) throw new Error('accept requires a dealId');
      const wallet = await resolveWallet();
      const r = await api('POST', `/deals/${encodeURIComponent(arg1)}/accept`, { wallet });
      out({ ok: true, dealId: r.id, state: r.state, hero: r.hero, push: r.push ?? null, deal: summarize(r) });
      return;
    }

    case 'send-file': {
      if (!arg1) throw new Error('send-file requires a dealId');
      const wallet = await resolveWallet();
      const r = await api('POST', `/deals/${encodeURIComponent(arg1)}/export`, { wallet, kind: 'file' });
      out({ ok: true, dealId: r.dealId, kind: 'file', pushed: r.push ?? null, cardBytes: r.card ? r.card.length : 0 });
      return;
    }

    case 'deliver': {
      if (!arg1) throw new Error('deliver requires a dealId');
      const wallet = await resolveWallet();
      const r = await api('POST', `/deals/${encodeURIComponent(arg1)}/deliver`, { wallet, note: flags.note ?? '' });
      out({ ok: true, dealId: r.id, state: r.state, delivery: r.delivery ?? null, push: r.push ?? null });
      return;
    }

    case 'object': {
      if (!arg1) throw new Error('object requires a dealId');
      const wallet = await resolveWallet();
      if (!flags.reason) throw new Error('object requires --reason');
      const r = await api('POST', `/deals/${encodeURIComponent(arg1)}/object`, { wallet, reason: flags.reason });
      out({ ok: true, dealId: r.id, state: r.state, push: r.push ?? null });
      return;
    }

    case 'settle': {
      if (!arg1) throw new Error('settle requires a dealId');
      const wallet = await resolveWallet();
      const outcome = flags.outcome || 'release';
      if (!['release', 'refund'].includes(outcome)) throw new Error('--outcome must be release or refund');
      if (!flags.reason) throw new Error('settle requires --reason');
      const r = await api('POST', `/deals/${encodeURIComponent(arg1)}/settle`, {
        wallet,
        adjudicator: flags.adjudicator || 'manual',
        outcome,
        reason: flags.reason,
        party: wallet,
      });
      out({
        ok: true,
        dealId: r.id,
        state: r.state,
        verdict: r.verdict ?? null,
        recordHash: r.recordHash ?? null,
        real: r.record?.real ?? null,
        push: r.push ?? null,
      });
      return;
    }

    case 'confirm': {
      if (!arg1) throw new Error('confirm requires a dealId');
      const wallet = await resolveWallet();
      const r = await api('POST', `/deals/${encodeURIComponent(arg1)}/confirm`, { wallet });
      out({ ok: true, dealId: r.dealId, recordHash: r.recordHash, real: r.real, push: r.push ?? null });
      return;
    }

    case 'download': {
      if (!arg1) throw new Error('download requires a dealId');
      const wallet = await resolveWallet();
      const d = await fetchDeal(arg1, wallet);
      const res = await api('GET', `/deals/${encodeURIComponent(arg1)}/download?party=${encodeURIComponent(wallet)}`, undefined, { raw: true });
      if (!res.ok) {
        const text = await res.text();
        let msg = text;
        try { msg = JSON.parse(text).error || text; } catch { /* keep raw */ }
        const err = new Error(`download -> ${res.status}: ${String(msg).slice(0, 400)}`);
        err.status = res.status;
        throw err;
      }
      const buf = Buffer.from(await res.arrayBuffer());
      const sha256 = createHash('sha256').update(buf).digest('hex');
      let savedTo = null;
      if (flags.out) {
        writeFileSync(flags.out, buf);
        savedTo = flags.out;
      }
      const firstLine = buf.toString('utf8').split(/\r?\n/)[0].slice(0, 200);
      out({
        ok: true,
        status: 200,
        bytes: buf.length,
        sha256,
        match: sha256 === d.asset?.sha256,
        savedTo,
        fileName: d.asset?.name ? basename(d.asset.name) : null,
        firstLine,
      });
      return;
    }

    case 'resend': {
      if (!arg1) throw new Error('resend requires a dealId');
      const wallet = await resolveWallet();
      const kind = flags.kind;
      if (!kind) throw new Error('resend requires --kind');
      const body = { wallet, kind };
      if (flags.to) body.to = String(flags.to);
      const r = await api('POST', `/deals/${encodeURIComponent(arg1)}/export`, body);
      out({ ok: true, dealId: r.dealId, kind, pushed: r.push ?? null });
      return;
    }

    case 'show-card': {
      if (!arg1) throw new Error('show-card requires a dealId');
      const wallet = await resolveWallet();
      const kind = flags.kind;
      if (!kind) throw new Error('show-card requires --kind');
      const r = await api('POST', `/deals/${encodeURIComponent(arg1)}/export`, { wallet, kind, push: false });
      out({ ok: true, dealId: r.dealId, kind, card: r.card });
      return;
    }

    default:
      throw new Error(`unknown command "${c || ''}" (try: help)`);
  }
}

try {
  await runCommand(cmd);
} catch (e) {
  out({ ok: false, error: String(e?.message ?? e) });
  process.exitCode = 1;
}
