// Vyline relay Worker with a built-in password gate + TOTP 2FA (hardened).
//
// Source file. Deployable bundle is worker.js, built with:
//   npm install && npm run build   (esbuild bundles otpauth + jose)
// Do not edit worker.js by hand.
//
// Front door: fixed workers.dev URL -> current Quick Tunnel origin.
// The origin (https://<random>.trycloudflare.com) is stored in KV key
// "origin" and updated by the phone-side script whenever the tunnel
// restarts.
//
// Login flow:
//  1. Password (Worker secret GATE_PASSWORD; never stored in KV/code).
//  2. If the device is not recognised (no valid trusted-device cookie)
//     and TOTP is configured (Worker secret TOTP_SECRET), a 6-digit
//     authenticator code is required (verified with the OTPAuth
//     library). Success sets a trusted-device cookie (90 days) so the
//     same device skips step 2 next time. A session cookie (7 days,
//     rotated daily) is issued at the end of a full login; valid
//     sessions bypass every gate control, so the owner is never locked
//     out by an attack in progress.
//
// Token storage: session / trust / pending tokens are stored in KV
// under the SHA-256 hash of the token ("sess:<sha256>", ...), never
// under the token itself, so a KV key listing is not a credential
// list. Legacy plaintext keys from before 2026-12-26 are still read
// once and migrated to hashed keys on first use (no forced logout);
// legacy keys are deleted at migration.
//
// Brute-force defences (OWASP-style, layered; shared by both steps):
//  Counters live in a single Durable Object (GateCounter, SQLite
//  backend, Workers Free plan) so increments are atomic and an
//  attacker cannot burn the daily KV write quota. If the Durable
//  Object binding is missing, login attempts fail closed (existing
//  sessions keep relaying).
//  - Progressive refractory delay per IP: 2s, 4s, 8s, ... up to 5min.
//  - Escalating lockout per IP: 5 failures within 15 minutes lock
//    the IP out; repeat lockouts escalate 15min -> 1h -> 6h -> 24h.
//  - Turnstile: after 3 failures from an IP (or 30 failures globally
//    within an hour), both forms require a Turnstile token, verified
//    server-side BEFORE the credential is evaluated.
//  - Global failure counter (1h window): single "account" gate.
//  - Credential evaluations are reserved in the DO before checking
//    (max 3 in flight per IP, 30 globally, 20 attempts/IP/hour), so
//    parallel batches cannot bypass the sequential lockout, and DO
//    mutations are serialized with blockConcurrencyWhile.
//  - TOTP codes are single-use (used counters recorded in the DO).
//  - Tarpit: failed responses are delayed 1-3s and are uniform.
//  - Logging: structured console.log (Workers Logs). No KV log
//    writes, so log volume cannot exhaust the KV quota.
//
// Gate assertion (design stage 1): when a relayed request carries
// both a valid session and a valid trusted-device cookie, the Worker
// attaches a short-lived Ed25519 JWT (jose, secret
// GATE_ASSERTION_PRIVATE_KEY) as "x-vyline-gate-assertion". Vyline
// verifies it with the matching public key and, only then, lets that
// browser self-pair as a subdevice. Any client-supplied assertion
// header is stripped. Without the secret, no assertion is issued
// (self-pairing unavailable; the gate itself is unaffected).
//
// Cloudflare Access support (DORMANT: migration cancelled by the
// owner on 2026-12-26; do not enable or re-register Zero Trust
// without a fresh owner order). The code path below only activates
// if ACCESS_TEAM_DOMAIN + ACCESS_AUD are set, which they must not
// be: the password gate + TOTP above is the entrance. Kept so the
// option can be revisited by explicit decision, not by drift.
//
// Device revocation: /__devices (valid session + trusted device
// required) lists sessions / trusted devices and revokes them.
// /__logout revokes the current session (optionally the trust too).
import * as OTPAuth from "otpauth";
import { SignJWT, importJWK, jwtVerify, createRemoteJWKSet } from "jose";
import { parseCookie, stringifySetCookie } from "cookie";

const COOKIE_NAME = "vyline_gate";
const TRUST_COOKIE_NAME = "vyline_trust";
const PENDING_COOKIE_NAME = "vyline_pending";
const SESSION_TTL_SECONDS = 7 * 24 * 60 * 60;
const SESSION_ROTATE_AFTER_MS = 24 * 60 * 60 * 1000;
const ROTATION_GRACE_SECONDS = 300;
const TRUST_TTL_SECONDS = 90 * 24 * 60 * 60;
const LEGACY_TRUST_MAX_TTL_SECONDS = 180 * 24 * 60 * 60;
const PENDING_TTL_SECONDS = 10 * 60;
const ASSERTION_TTL_SECONDS = 5 * 60;
const ASSERTION_HEADER = "x-vyline-gate-assertion";
const TURNSTILE_SITE_KEY = "0x4AAAAAAGaOFxq9RIPgU7w3"; // public site key

const FAIL_WINDOW_MS = 15 * 60 * 1000;
const FAILS_BEFORE_LOCK = 5;
const FAILS_BEFORE_TURNSTILE = 3;
const LOCK_DURATIONS_MS = [15 * 60, 60 * 60, 6 * 60 * 60, 24 * 60 * 60].map((s) => s * 1000);
const LOCK_LEVEL_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const DELAY_BASE_MS = 2000;
const DELAY_MAX_MS = 5 * 60 * 1000;
const GLOBAL_WINDOW_MS = 60 * 60 * 1000;
const GLOBAL_FAILS_TURNSTILE = 30;
// Parallel credential evaluations are reserved in the counter DO
// before the credential is checked, so a parallel batch cannot
// evaluate more guesses than the sequential lockout would allow.
// Attempts per IP are also capped per hour (successes included) so
// pending/session issuance cannot burn the daily KV write quota.
const MAX_INFLIGHT_PER_IP = 3;
const MAX_INFLIGHT_GLOBAL = 30;
const MAX_ATTEMPTS_PER_IP_HOUR = 20;
const ATTEMPT_WINDOW_MS = 60 * 60 * 1000;
const INFLIGHT_TTL_MS = 60 * 1000;
const MAX_FORM_BYTES = 16 * 1024;
const GATE_COOKIE_NAMES = new Set([COOKIE_NAME, TRUST_COOKIE_NAME, PENDING_COOKIE_NAME]);
const SECURITY_HEADERS = {
  "content-security-policy":
    "default-src 'none'; style-src 'unsafe-inline'; " +
    "script-src https://challenges.cloudflare.com; " +
    "frame-src https://challenges.cloudflare.com; " +
    "form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "cache-control": "no-store",
  "x-robots-tag": "noindex, nofollow",
  "permissions-policy": "camera=(), microphone=(), geolocation=(), payment=()",
  "cross-origin-opener-policy": "same-origin",
  "cross-origin-resource-policy": "same-origin",
};

function randomHex(bytes) {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return [...buf].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// Compare secrets without leaking length or content through timing:
// hash both sides to a fixed size, then use the platform constant-time
// comparison (Cloudflare Workers crypto.subtle.timingSafeEqual).
// The XOR loop is only a fallback for runtimes without that extension
// (local Node tests); it still runs over fixed-size hashes.
async function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const enc = new TextEncoder();
  const [ah, bh] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(a)),
    crypto.subtle.digest("SHA-256", enc.encode(b)),
  ]);
  if (typeof crypto.subtle.timingSafeEqual === "function") {
    return crypto.subtle.timingSafeEqual(ah, bh);
  }
  const ab = new Uint8Array(ah);
  const bb = new Uint8Array(bh);
  let diff = 0;
  for (let i = 0; i < ab.length; i++) diff |= ab[i] ^ bb[i];
  return diff === 0;
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function clientIp(request) {
  // CF sets this header; bound its length anyway so it can never
  // become an unbounded Durable Object key or log field.
  return (request.headers.get("CF-Connecting-IP") || "unknown").slice(0, 64);
}

function cookieValue(request, name) {
  // Parse with the cookie library (jshttp/cookie), then keep the strict
  // token shape check: only a bare 64-char lowercase hex token counts.
  // Quoted, duplicated-with-junk, or malformed values fail closed.
  let parsed;
  try {
    parsed = parseCookie(request.headers.get("Cookie") || "");
  } catch {
    return null;
  }
  const value = parsed[name];
  return typeof value === "string" && /^[0-9a-f]{64}$/.test(value) ? value : null;
}

function logEvent(request, event, detail) {
  // Workers Logs only. Never log secrets, tokens, or codes.
  console.log(JSON.stringify({
    event,
    detail: detail || "",
    ip: clientIp(request),
    country: request.cf?.country || "unknown",
    ua: (request.headers.get("User-Agent") || "").slice(0, 200),
  }));
}

function pageShell(action, inner) {
  return `<!DOCTYPE html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<link rel="icon" href="data:,">
<title></title>
<style>
  body { font-family: sans-serif; background: #111; color: #eee;
         display: flex; align-items: center; justify-content: center;
         min-height: 100vh; margin: 0; }
  form, .box { background: #1d1d1f; padding: 2rem; border-radius: 12px;
         width: min(90vw, 420px); }
  h1 { font-size: 1.1rem; margin: 0 0 1rem; font-weight: 600; }
  p { font-size: 0.9rem; color: #bbb; margin: 0 0 1rem; }
  input { width: 100%; box-sizing: border-box; padding: 0.6rem;
          border-radius: 8px; border: 1px solid #444; background: #000;
          color: #fff; margin-bottom: 1rem; }
  button { width: 100%; padding: 0.6rem; border: 0; border-radius: 8px;
           background: #2f7cf6; color: #fff; font-size: 1rem; }
  .err { color: #ff6b6b; margin-bottom: 1rem; font-size: 0.9rem; }
  .row { display: flex; justify-content: space-between; gap: 1rem;
         align-items: center; padding: 0.5rem 0; border-top: 1px solid #333;
         font-size: 0.85rem; }
  .row form { padding: 0; width: auto; background: none; }
  .row button { width: auto; padding: 0.3rem 0.8rem; background: #a33; }
  .muted { color: #999; }
</style>
</head>
<body>
${action ? `<form method="POST" action="${action}">${inner}</form>` : `<div class="box">${inner}</div>`}
</body>
</html>`;
}

function turnstileWidget(needTurnstile) {
  return needTurnstile && TURNSTILE_SITE_KEY
    ? `<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>
  <div class="cf-turnstile" data-sitekey="${TURNSTILE_SITE_KEY}" style="margin-bottom:1rem"></div>`
    : "";
}

function gatePage({ error, needTurnstile }) {
  const html = pageShell("/__gate", `
  ${error ? '<div class="err">合言葉が違います</div>' : ""}
  ${turnstileWidget(needTurnstile)}
  <input type="password" name="password" placeholder="合言葉" autofocus autocomplete="current-password">
  <button type="submit">入る</button>`);
  return new Response(html, {
    status: error ? 401 : 200,
    headers: { "content-type": "text/html; charset=utf-8", ...SECURITY_HEADERS },
  });
}

function totpPage({ error, needTurnstile }) {
  const html = pageShell("/__totp", `
  <p>初めての端末です。認証アプリの6桁コードを入力してください。</p>
  ${error ? '<div class="err">コードが違います</div>' : ""}
  ${turnstileWidget(needTurnstile)}
  <input type="text" name="code" placeholder="123456" inputmode="numeric" autocomplete="one-time-code" autofocus>
  <button type="submit">確認</button>`);
  return new Response(html, {
    status: error ? 401 : 200,
    headers: { "content-type": "text/html; charset=utf-8", ...SECURITY_HEADERS },
  });
}

function plain(status, text) {
  return new Response(text, {
    status,
    headers: { "content-type": "text/plain; charset=utf-8", ...SECURITY_HEADERS },
  });
}

function originDownPage() {
  const html = `<!DOCTYPE html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta http-equiv="refresh" content="30">
<meta name="robots" content="noindex, nofollow">
<link rel="icon" href="data:,">
<title></title>
</head>
<body>
<p>接続できません。このページは30秒ごとに自動で再読み込みされます。</p>
</body>
</html>`;
  return new Response(html, {
    status: 503,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "retry-after": "30",
      ...SECURITY_HEADERS,
    },
  });
}

// ---------------------------------------------------------------------------
// Durable Object counters. One instance ("gate") serializes every
// counter mutation, so concurrent attacks cannot lose increments.
// Storage values carry their own expiry; expired entries are pruned
// on access. Only authentication attempts touch the DO; relayed
// traffic with a valid session never does.
// ---------------------------------------------------------------------------
export class GateCounter {
  constructor(ctx) {
    this.ctx = ctx;
    this.storage = ctx.storage;
    // In-flight reservations and hourly attempt counts live in
    // memory only: this is a single DO instance, so memory is
    // coherent, and a flood of credential POSTs cannot burn the
    // DO storage write quota. Eviction resets them, which only
    // momentarily relaxes the parallel cap; lockouts, failure
    // counts, and TOTP claims below stay in storage.
    this.inflight = new Map(); // ip -> reservation timestamps
    this.inflightGlobal = [];
    this.attempts = new Map(); // ip -> { count, expiresAt }
  }

  async read(key, now) {
    const value = await this.storage.get(key);
    if (!value) return null;
    if (value.expiresAt && value.expiresAt <= now) {
      await this.storage.delete(key);
      return null;
    }
    return value;
  }

  async check(ip) {
    const now = Date.now();
    const lock = await this.read(`lock:${ip}`, now);
    const delay = await this.read(`delay:${ip}`, now);
    const fail = await this.read(`fail:${ip}`, now);
    const global = await this.read("fail:global", now);
    return {
      blocked: Boolean((lock && lock.until > now) || (delay && delay.until > now)),
      turnstileRequired:
        (fail?.count || 0) >= FAILS_BEFORE_TURNSTILE ||
        (global?.count || 0) >= GLOBAL_FAILS_TURNSTILE,
    };
  }

  async failure(ip) {
    const now = Date.now();
    const fail = await this.read(`fail:${ip}`, now);
    const count = (fail?.count || 0) + 1;
    const global = await this.read("fail:global", now);
    const globalCount = (global?.count || 0) + 1;
    await this.storage.put("fail:global", {
      count: globalCount,
      expiresAt: global?.expiresAt || now + GLOBAL_WINDOW_MS,
    });
    const delayMs = Math.min(DELAY_BASE_MS * 2 ** (count - 1), DELAY_MAX_MS);
    await this.storage.put(`delay:${ip}`, {
      until: now + delayMs,
      expiresAt: now + delayMs + 60_000,
    });
    let lockoutLevel = 0;
    if (count >= FAILS_BEFORE_LOCK) {
      const lock = await this.read(`lock:${ip}`, now);
      const level = Math.min(lock?.level || 0, LOCK_DURATIONS_MS.length - 1);
      lockoutLevel = level + 1;
      await this.storage.put(`lock:${ip}`, {
        until: now + LOCK_DURATIONS_MS[level],
        level: level + 1,
        expiresAt: now + LOCK_LEVEL_TTL_MS,
      });
      await this.storage.delete(`fail:${ip}`);
    } else {
      await this.storage.put(`fail:${ip}`, {
        count,
        expiresAt: fail?.expiresAt || now + FAIL_WINDOW_MS,
      });
    }
    return { count, globalCount, lockoutLevel };
  }

  async clear(ip) {
    await this.storage.delete(`fail:${ip}`);
    await this.storage.delete(`delay:${ip}`);
  }

  // Atomically reserve one credential evaluation. Without this, a
  // parallel batch all passes the lockout check before any failure
  // is recorded and evaluates unlimited guesses at once. The
  // reservation is held through the tarpit and released afterwards;
  // a leaked reservation expires on its own.
  async begin(ip) {
    const now = Date.now();
    const state = await this.check(ip);
    if (state.blocked) return { ...state, reserved: false };
    const prune = (list) => list.filter((t) => now - t < INFLIGHT_TTL_MS);
    const inflightIp = prune(this.inflight.get(ip) || []);
    this.inflightGlobal = prune(this.inflightGlobal);
    if (inflightIp.length >= MAX_INFLIGHT_PER_IP ||
        this.inflightGlobal.length >= MAX_INFLIGHT_GLOBAL) {
      this.inflight.set(ip, inflightIp);
      return { blocked: true, reserved: false, turnstileRequired: state.turnstileRequired };
    }
    let attempts = this.attempts.get(ip);
    if (attempts && attempts.expiresAt <= now) {
      this.attempts.delete(ip);
      attempts = undefined;
    }
    if ((attempts?.count || 0) >= MAX_ATTEMPTS_PER_IP_HOUR) {
      return { blocked: true, reserved: false, turnstileRequired: state.turnstileRequired };
    }
    if (this.attempts.size >= 20000 && !attempts) {
      // Bound memory under a distributed flood: drop expired
      // windows; if still full, admit without recording rather
      // than locking out a fresh owner IP (lockout and in-flight
      // caps still apply).
      for (const [key, entry] of this.attempts) {
        if (entry.expiresAt <= now) this.attempts.delete(key);
      }
    }
    if (attempts || this.attempts.size < 20000) {
      this.attempts.set(ip, {
        count: (attempts?.count || 0) + 1,
        expiresAt: attempts?.expiresAt || now + ATTEMPT_WINDOW_MS,
      });
    }
    inflightIp.push(now);
    this.inflight.set(ip, inflightIp);
    this.inflightGlobal.push(now);
    return { blocked: false, reserved: true, turnstileRequired: state.turnstileRequired };
  }

  async release(ip) {
    const inflightIp = this.inflight.get(ip) || [];
    inflightIp.shift();
    if (inflightIp.length) this.inflight.set(ip, inflightIp);
    else this.inflight.delete(ip);
    this.inflightGlobal.shift();
    return {};
  }

  // Atomically claim a TOTP counter. Returns true if it was unused.
  async claimTotpCounter(counter) {
    const now = Date.now();
    const key = `totp-used:${counter}`;
    if (await this.read(key, now)) return false;
    await this.storage.put(key, { expiresAt: now + 180_000 });
    return true;
  }

  async fetch(request) {
    // Serialize every read-modify-write. Durable Objects interleave
    // concurrent events at await points, so without the input gate
    // parallel failures lose increments and a TOTP counter can be
    // claimed twice.
    const run = async () => {
      const body = await request.json().catch(() => ({}));
      const ipOk = typeof body.ip === "string" &&
        body.ip.length > 0 && body.ip.length <= 64;
      let result;
      if (body.action === "check" && ipOk) result = await this.check(body.ip);
      else if (body.action === "begin" && ipOk) result = await this.begin(body.ip);
      else if (body.action === "release" && ipOk) result = await this.release(body.ip);
      else if (body.action === "failure" && ipOk) result = await this.failure(body.ip);
      else if (body.action === "clear" && ipOk) {
        result = await this.clear(body.ip).then(() => ({}));
      } else if (body.action === "claim-totp" && Number.isInteger(body.counter)) {
        result = { claimed: await this.claimTotpCounter(body.counter) };
      } else {
        return Response.json({ ok: false }, { status: 400 });
      }
      return Response.json({ ok: true, ...result });
    };
    if (this.ctx.blockConcurrencyWhile) {
      return this.ctx.blockConcurrencyWhile(run);
    }
    return run();
  }
}

async function counterCall(env, body) {
  if (!env.GATE_COUNTER) return null;
  try {
    const stub = env.GATE_COUNTER.get(env.GATE_COUNTER.idFromName("gate"));
    const resp = await stub.fetch("https://gate-counter.internal/", {
      method: "POST",
      body: JSON.stringify(body),
    });
    if (!resp.ok) return null;
    return await resp.json();
  } catch {
    // Counter outage must fail closed (callers turn null into 503 /
    // rejection), never bubble up as an unhandled 500.
    return null;
  }
}

// Parses a credential form body with a hard size cap, enforced
// while streaming so a chunked body without Content-Length cannot
// make the Worker buffer an unbounded submission. Returns
// { form }, { form: null } for malformed submissions, or
// { tooLarge: true }.
async function readForm(request) {
  const declared = Number(request.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > MAX_FORM_BYTES) {
    try {
      await request.body?.cancel();
    } catch { /* already closed */ }
    return { tooLarge: true };
  }
  try {
    if (!request.body) return { form: await request.formData() };
    const reader = request.body.getReader();
    const chunks = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > MAX_FORM_BYTES) {
        await reader.cancel().catch(() => {});
        return { tooLarge: true };
      }
      chunks.push(value);
    }
    const bytes = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.byteLength;
    }
    const form = await new Response(bytes, {
      headers: { "content-type": request.headers.get("content-type") || "" },
    }).formData();
    return { form };
  } catch {
    return { form: null };
  }
}

function gateConfigured(env) {
  // Fail closed: a missing secret must never silently disable a layer.
  return !!(env.GATE_PASSWORD && env.TOTP_SECRET && env.TURNSTILE_SECRET);
}

async function verifyTurnstile(env, request, token) {
  if (!env.TURNSTILE_SECRET) return false;
  if (!token) return false;
  try {
    const res = await fetch(
      "https://challenges.cloudflare.com/turnstile/v0/siteverify",
      {
        method: "POST",
        body: new URLSearchParams({
          secret: env.TURNSTILE_SECRET,
          response: token,
          remoteip: clientIp(request),
        }),
      },
    );
    const outcome = await res.json();
    return outcome.success === true;
  } catch {
    return false; // verification outage fails closed
  }
}

// Returns the matched TOTP time counter, or null (OTPAuth library).
function verifyTotp(env, code) {
  if (!env.TOTP_SECRET) return null;
  const provided = String(code || "").replace(/\s/g, "");
  if (!/^\d{6}$/.test(provided)) return null;
  let totp;
  try {
    totp = new OTPAuth.TOTP({
      secret: OTPAuth.Secret.fromBase32(env.TOTP_SECRET),
      digits: 6,
      period: 30,
      algorithm: "SHA1",
    });
  } catch {
    return null;
  }
  const delta = totp.validate({ token: provided, window: 1 });
  if (delta === null) return null;
  return Math.floor(Date.now() / 30000) + delta;
}

// ---------------------------------------------------------------------------
// Hashed token storage with legacy migration.
// ---------------------------------------------------------------------------
async function hashedKey(prefix, token) {
  return `${prefix}${await sha256Hex(token)}`;
}

function parseRecord(raw) {
  if (!raw) return null;
  try {
    const value = JSON.parse(raw);
    return value && typeof value === "object" ? value : {};
  } catch {
    return {};
  }
}

function recordCreatedMs(record) {
  if (typeof record?.created === "number") return record.created;
  const parsed = Date.parse(record?.created || "");
  return Number.isFinite(parsed) ? parsed : 0;
}

async function putToken(env, prefix, token, record, ttlSeconds) {
  await env.ORIGIN_KV.put(await hashedKey(prefix, token), JSON.stringify(record), {
    expirationTtl: ttlSeconds,
    metadata: {
      created: recordCreatedMs(record),
      ip: record.ip || "",
      ua: (record.ua || "").slice(0, 200),
    },
  });
}

// Reads a token record. Legacy plaintext keys are migrated to the
// hashed key on first use and then deleted, so existing sessions and
// trusted devices survive the upgrade without a forced logout.
// `legacyTtlSeconds(record)` caps the migrated lifetime.
async function getToken(env, prefix, token, legacyTtlSeconds) {
  if (!token) return null;
  const key = await hashedKey(prefix, token);
  const raw = await env.ORIGIN_KV.get(key);
  if (raw !== null) return { record: parseRecord(raw), legacy: false, key };
  const legacyRaw = await env.ORIGIN_KV.get(`${prefix}${token}`);
  if (legacyRaw === null) return null;
  const record = parseRecord(legacyRaw);
  const ttl = Math.max(60, Math.floor(legacyTtlSeconds(record)));
  await putToken(env, prefix, token, record, ttl);
  await env.ORIGIN_KV.delete(`${prefix}${token}`);
  return { record, legacy: true, key };
}

async function deleteToken(env, prefix, token) {
  if (!token) return;
  await env.ORIGIN_KV.delete(await hashedKey(prefix, token));
  await env.ORIGIN_KV.delete(`${prefix}${token}`);
}

function legacySessionTtl(record) {
  const created = recordCreatedMs(record);
  if (!created) return SESSION_TTL_SECONDS;
  return Math.min(
    SESSION_TTL_SECONDS,
    (created + 30 * 24 * 60 * 60 * 1000 - Date.now()) / 1000,
  );
}

function legacyTrustTtl(record) {
  const created = recordCreatedMs(record);
  if (!created) return TRUST_TTL_SECONDS;
  return Math.min(
    TRUST_TTL_SECONDS,
    (created + LEGACY_TRUST_MAX_TTL_SECONDS * 1000 - Date.now()) / 1000,
  );
}

function getSession(env, token) {
  return getToken(env, "sess:", token, legacySessionTtl);
}
function getTrust(env, token) {
  return getToken(env, "trust:", token, legacyTrustTtl);
}
function getPending(env, token) {
  return getToken(env, "pending:", token, () => PENDING_TTL_SECONDS);
}

function cookieHeader(name, token, ttlSeconds) {
  return stringifySetCookie({
    name, value: token, httpOnly: true, secure: true,
    sameSite: "lax", maxAge: ttlSeconds, path: "/",
  });
}

function clearCookieHeader(name) {
  return stringifySetCookie({
    name, value: "", httpOnly: true, secure: true,
    sameSite: "lax", maxAge: 0, path: "/",
  });
}

function newRecord(request) {
  return {
    created: Date.now(),
    ip: clientIp(request),
    ua: (request.headers.get("User-Agent") || "").slice(0, 200),
  };
}

async function issueSession(env, request, extraCookies) {
  const token = randomHex(32);
  await putToken(env, "sess:", token, newRecord(request), SESSION_TTL_SECONDS);
  const headers = new Headers({ Location: "/", ...SECURITY_HEADERS });
  headers.append("Set-Cookie", cookieHeader(COOKIE_NAME, token, SESSION_TTL_SECONDS));
  for (const c of extraCookies || []) headers.append("Set-Cookie", c);
  return new Response(null, { status: 303, headers });
}

// Rotates a session older than a day (or a just-migrated legacy
// session). The old hashed key stays valid for a short grace period
// so parallel in-flight requests do not bounce to the gate page.
// Returns the Set-Cookie value for the new token, or null.
// One replacement per old session per isolate: parallel tabs
// presenting the same day-old (or legacy) token during the grace
// window must not each mint a fresh 7-day session that revoking
// the original would not reach. The in-flight promise is cached
// synchronously, before any await, so parallel calls share it.
const rotationCache = new Map();
async function maybeRotateSession(env, request, token, found) {
  const age = Date.now() - recordCreatedMs(found.record);
  if (!found.legacy && age < SESSION_ROTATE_AFTER_MS) return null;
  if (request.method !== "GET") return null;
  if (!(request.headers.get("Accept") || "").includes("text/html")) return null;
  const cacheKey = `${found.key}:${recordCreatedMs(found.record)}`;
  const cached = rotationCache.get(cacheKey);
  if (cached && cached.expiresAt > Date.now()) {
    return cached.promise.catch(() => null);
  }
  const promise = (async () => {
    const next = randomHex(32);
    await putToken(env, "sess:", next, newRecord(request), SESSION_TTL_SECONDS);
    await env.ORIGIN_KV.put(found.key, JSON.stringify(found.record), {
      expirationTtl: ROTATION_GRACE_SECONDS,
    });
    logEvent(request, "gate_session_rotated");
    return cookieHeader(COOKIE_NAME, next, SESSION_TTL_SECONDS);
  })();
  if (rotationCache.size >= 1000) {
    for (const [key, entry] of rotationCache) {
      if (entry.expiresAt <= Date.now()) rotationCache.delete(key);
    }
    if (rotationCache.size >= 1000) {
      rotationCache.delete(rotationCache.keys().next().value);
    }
  }
  rotationCache.set(cacheKey, {
    promise,
    expiresAt: Date.now() + ROTATION_GRACE_SECONDS * 1000,
  });
  try {
    return await promise;
  } catch {
    // Rotation is best-effort: a KV hiccup must not turn a good
    // relayed response into an error. The old session still works.
    rotationCache.delete(cacheKey);
    return null;
  }
}

let assertionKeyCache = null;
async function gateAssertion(env, trustToken) {
  if (!env.GATE_ASSERTION_PRIVATE_KEY || !trustToken) return null;
  try {
    if (!assertionKeyCache || assertionKeyCache.raw !== env.GATE_ASSERTION_PRIVATE_KEY) {
      const jwk = JSON.parse(env.GATE_ASSERTION_PRIVATE_KEY);
      assertionKeyCache = {
        raw: env.GATE_ASSERTION_PRIVATE_KEY,
        key: await importJWK(jwk, "EdDSA"),
        kid: jwk.kid,
      };
    }
    const now = Math.floor(Date.now() / 1000);
    return await new SignJWT({ trusted: true })
      .setProtectedHeader({ alg: "EdDSA", kid: assertionKeyCache.kid })
      .setIssuer("vyline-gate")
      .setAudience("vyline")
      .setSubject((await sha256Hex(trustToken)).slice(0, 32))
      .setIssuedAt(now)
      .setExpirationTime(now + ASSERTION_TTL_SECONDS)
      .setJti(randomHex(16))
      .sign(assertionKeyCache.key);
  } catch {
    return null;
  }
}

let accessJwksCache = null;
async function verifyAccessJwt(request, env) {
  const teamDomain = env.ACCESS_TEAM_DOMAIN?.replace(/\/+$/, "");
  const aud = env.ACCESS_AUD;
  if (!teamDomain || !aud) return null;
  const token = request.headers.get("cf-access-jwt-assertion");
  if (!token) return null;
  try {
    if (!accessJwksCache || accessJwksCache.teamDomain !== teamDomain) {
      accessJwksCache = {
        teamDomain,
        jwks: createRemoteJWKSet(new URL(`${teamDomain}/cdn-cgi/access/certs`)),
      };
    }
    const { payload } = await jwtVerify(token, accessJwksCache.jwks, {
      algorithms: ["RS256"],
      issuer: teamDomain,
      audience: aud,
    });
    return payload.email || payload.sub ? { token, payload } : null;
  } catch {
    return null;
  }
}

async function handleGate(request, env) {
  if (!gateConfigured(env)) return plain(503, "Gate is not configured.");
  // A cross-origin form must not spend the owner's lockout budget
  // or mint pending/session cookies in the owner's browser.
  if (!sameOriginPost(request)) return plain(403, "Forbidden.");
  const ip = clientIp(request);
  const { form, tooLarge } = await readForm(request);
  if (tooLarge) return plain(413, "Bad request.");
  if (!form) return plain(400, "Bad request.");
  const check = await counterCall(env, { action: "begin", ip });
  if (!check) return plain(503, "Gate is not configured.");
  if (check.blocked || !check.reserved) {
    return plain(429, "Too many attempts. Try again later.");
  }
  try {
  if (check.turnstileRequired) {
    const token = form.get("cf-turnstile-response") || "";
    if (!(await verifyTurnstile(env, request, token))) {
      logEvent(request, "gate_turnstile_failure");
      await sleep(1000 + Math.random() * 2000);
      return gatePage({ error: true, needTurnstile: true });
    }
  }

  const password = form.get("password") || "";
  if (!(await timingSafeEqual(password, env.GATE_PASSWORD))) {
    const failure = await counterCall(env, { action: "failure", ip });
    logEvent(request, "gate_failure", `count=${failure?.count}`);
    if (failure?.lockoutLevel) {
      logEvent(request, "gate_lockout_started", `level=${failure.lockoutLevel}`);
    }
    await sleep(1000 + Math.random() * 2000);
    return gatePage({
      error: true,
      needTurnstile: check.turnstileRequired ||
        (failure?.count || 0) >= FAILS_BEFORE_TURNSTILE,
    });
  }

  logEvent(request, "gate_password_ok");

  // Trusted device -> straight to a session. The trust token itself
  // is rotated on every login; the old one gets a short grace period.
  const trustToken = cookieValue(request, TRUST_COOKIE_NAME);
  const trust = await getTrust(env, trustToken);
  if (trust) {
    await counterCall(env, { action: "clear", ip });
    const nextTrust = randomHex(32);
    await putToken(env, "trust:", nextTrust, newRecord(request), TRUST_TTL_SECONDS);
    await env.ORIGIN_KV.put(trust.key, JSON.stringify(trust.record), {
      expirationTtl: ROTATION_GRACE_SECONDS,
    });
    logEvent(request, "gate_success");
    return issueSession(env, request, [
      cookieHeader(TRUST_COOKIE_NAME, nextTrust, TRUST_TTL_SECONDS),
    ]);
  }

  // New device -> TOTP challenge (pending login, 10 minutes, bound
  // to the IP and browser that passed the password step).
  const pending = randomHex(32);
  await putToken(env, "pending:", pending, newRecord(request), PENDING_TTL_SECONDS);
  logEvent(request, "totp_challenge_issued");
  const headers = new Headers({ Location: "/__totp", ...SECURITY_HEADERS });
  headers.append("Set-Cookie", cookieHeader(PENDING_COOKIE_NAME, pending, PENDING_TTL_SECONDS));
  return new Response(null, { status: 303, headers });
  } finally {
    await counterCall(env, { action: "release", ip });
  }
}

async function handleTotp(request, env) {
  if (!gateConfigured(env)) return plain(503, "Gate is not configured.");
  if (!sameOriginPost(request)) return plain(403, "Forbidden.");
  const pendingToken = cookieValue(request, PENDING_COOKIE_NAME);
  const pending = await getPending(env, pendingToken);
  if (!pending) return gatePage({ error: false, needTurnstile: false });
  const ip = clientIp(request);
  const { form, tooLarge } = await readForm(request);
  if (tooLarge) return plain(413, "Bad request.");
  if (!form) return plain(400, "Bad request.");
  const check = await counterCall(env, { action: "begin", ip });
  if (!check) return plain(503, "Gate is not configured.");
  if (check.blocked || !check.reserved) {
    return plain(429, "Too many attempts. Try again later.");
  }
  try {
  if (check.turnstileRequired) {
    const token = form.get("cf-turnstile-response") || "";
    if (!(await verifyTurnstile(env, request, token))) {
      logEvent(request, "totp_turnstile_failure");
      await sleep(1000 + Math.random() * 2000);
      return totpPage({ error: true, needTurnstile: true });
    }
  }

  // The pending login is bound to the IP/browser from step 1.
  const bound = pending.record.ip === ip &&
    pending.record.ua === (request.headers.get("User-Agent") || "").slice(0, 200);
  const counter = bound ? verifyTotp(env, form.get("code") || "") : null;
  let claimed = false;
  if (counter !== null) {
    const claim = await counterCall(env, { action: "claim-totp", counter });
    claimed = claim?.claimed === true;
  }
  if (!claimed) {
    const failure = await counterCall(env, { action: "failure", ip });
    logEvent(request, "totp_failure", `count=${failure?.count}`);
    await sleep(1000 + Math.random() * 2000);
    return totpPage({ error: true, needTurnstile: check.turnstileRequired });
  }

  await deleteToken(env, "pending:", pendingToken);
  await counterCall(env, { action: "clear", ip });

  const trust = randomHex(32);
  await putToken(env, "trust:", trust, newRecord(request), TRUST_TTL_SECONDS);
  logEvent(request, "totp_success");
  logEvent(request, "gate_success");
  return issueSession(env, request, [
    cookieHeader(TRUST_COOKIE_NAME, trust, TRUST_TTL_SECONDS),
    clearCookieHeader(PENDING_COOKIE_NAME),
  ]);
  } finally {
    await counterCall(env, { action: "release", ip });
  }
}

// ---------------------------------------------------------------------------
// Device list / revocation / logout. Requires a valid session AND a
// valid trusted-device cookie, so a stolen session alone cannot list
// or revoke devices. POSTs additionally require a same-origin
// Origin / Sec-Fetch-Site when those headers are present.
// ---------------------------------------------------------------------------
function escapeHtml(text) {
  return String(text).replace(/[&<>"']/g, (ch) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  })[ch]);
}

async function deviceIdForKey(key) {
  // Never render a key suffix: for legacy keys it is the token
  // itself. A hash of the full key name identifies the entry for
  // revocation without exposing any credential.
  return (await sha256Hex(key)).slice(0, 16);
}

async function listDevices(env, prefix) {
  // Page through every key: revocation must not silently stop at
  // the first 100 sessions/trust entries.
  const devices = [];
  let cursor;
  do {
    const listed = await env.ORIGIN_KV.list({ prefix, limit: 100, cursor });
    for (const entry of listed.keys) {
      devices.push({
        key: entry.name,
        id: await deviceIdForKey(entry.name),
        created: entry.metadata?.created || 0,
        ip: entry.metadata?.ip || "",
        ua: entry.metadata?.ua || "",
      });
    }
    cursor = listed.list_complete ? undefined : listed.cursor;
  } while (cursor);
  devices.sort((a, b) => b.created - a.created);
  return devices;
}

async function requireSessionAndTrust(request, env) {
  const sessionToken = cookieValue(request, COOKIE_NAME);
  const trustToken = cookieValue(request, TRUST_COOKIE_NAME);
  const session = await getSession(env, sessionToken);
  if (!session) return null;
  const trust = await getTrust(env, trustToken);
  if (!trust) return null;
  return { sessionToken, trustToken, session, trust };
}

function sameOriginPost(request) {
  const origin = request.headers.get("Origin");
  if (origin) {
    try {
      if (new URL(origin).host !== new URL(request.url).host) return false;
    } catch {
      return false;
    }
  }
  const site = request.headers.get("Sec-Fetch-Site");
  if (site && site !== "same-origin" && site !== "none") return false;
  return true;
}

async function handleDevices(request, env) {
  const auth = await requireSessionAndTrust(request, env);
  if (!auth) return gatePage({ error: false, needTurnstile: false });
  const [sessions, trusts] = await Promise.all([
    listDevices(env, "sess:"),
    listDevices(env, "trust:"),
  ]);
  const ownSessionId = await deviceIdForKey(auth.session.key);
  const ownTrustId = await deviceIdForKey(auth.trust.key);
  const row = (kind, device, ownId) => `
    <div class="row">
      <div>${device.id === ownId ? "<strong>この端末</strong> " : ""}${escapeHtml(device.id)}
        <div class="muted">${device.created ? new Date(device.created).toISOString() : ""} ${escapeHtml(device.ip)}</div>
        <div class="muted">${escapeHtml(device.ua.slice(0, 80))}</div>
      </div>
      <form method="POST" action="/__devices/revoke">
        <input type="hidden" name="kind" value="${kind}">
        <input type="hidden" name="id" value="${device.id}">
        <button type="submit">取り消す</button>
      </form>
    </div>`;
  const html = pageShell(null, `
  <h1>端末の管理</h1>
  <p>ログイン中のセッション</p>
  ${sessions.map((d) => row("sess", d, ownSessionId)).join("") || "<p>なし</p>"}
  <p style="margin-top:1.5rem">信頼済み端末</p>
  ${trusts.map((d) => row("trust", d, ownTrustId)).join("") || "<p>なし</p>"}
  <form method="POST" action="/__logout" style="padding:0;background:none;width:auto;margin-top:1.5rem">
    <button type="submit">ログアウト</button>
  </form>
  <form method="POST" action="/__logout" style="padding:0;background:none;width:auto;margin-top:0.5rem">
    <input type="hidden" name="trust" value="1">
    <button type="submit" style="background:#a33">この端末の信頼も取り消してログアウト</button>
  </form>`);
  return new Response(html, {
    headers: { "content-type": "text/html; charset=utf-8", ...SECURITY_HEADERS },
  });
}

async function handleRevoke(request, env) {
  const auth = await requireSessionAndTrust(request, env);
  if (!auth) return gatePage({ error: false, needTurnstile: false });
  if (!sameOriginPost(request)) return plain(403, "Forbidden.");
  const { form, tooLarge } = await readForm(request);
  if (tooLarge) return plain(413, "Bad request.");
  if (!form) return plain(400, "Bad request.");
  const kind = form.get("kind");
  const id = form.get("id");
  if (kind !== "sess" && kind !== "trust") return plain(400, "Bad request.");
  const devices = await listDevices(env, `${kind}:`);
  const target = devices.find((d) => d.id === id);
  if (target) {
    await env.ORIGIN_KV.delete(target.key);
    logEvent(request, "gate_device_revoked", `kind=${kind} id=${id}`);
  }
  const headers = new Headers({ Location: "/__devices", ...SECURITY_HEADERS });
  // Revoking your own session/trust logs this browser out.
  if (kind === "sess" && target?.key === auth.session.key) {
    headers.set("Location", "/");
    headers.append("Set-Cookie", clearCookieHeader(COOKIE_NAME));
  }
  if (kind === "trust" && target?.key === auth.trust.key) {
    headers.append("Set-Cookie", clearCookieHeader(TRUST_COOKIE_NAME));
  }
  return new Response(null, { status: 303, headers });
}

async function handleLogout(request, env) {
  if (!sameOriginPost(request)) return plain(403, "Forbidden.");
  const { form } = await readForm(request);
  await deleteToken(env, "sess:", cookieValue(request, COOKIE_NAME));
  const headers = new Headers({ Location: "/", ...SECURITY_HEADERS });
  headers.append("Set-Cookie", clearCookieHeader(COOKIE_NAME));
  if (form?.get("trust") === "1") {
    await deleteToken(env, "trust:", cookieValue(request, TRUST_COOKIE_NAME));
    headers.append("Set-Cookie", clearCookieHeader(TRUST_COOKIE_NAME));
  }
  logEvent(request, "gate_logout");
  return new Response(null, { status: 303, headers });
}

// The KV origin is only ever the exact form the phone script
// writes: https://<label>.trycloudflare.com with an optional
// trailing slash. Anything else (another host, a port, userinfo,
// a path, api.trycloudflare.com) means the KV value was poisoned
// or misregistered, and relaying would hand the authenticated
// request and app cookies to the wrong host. Fail closed instead.
const ORIGIN_PATTERN =
  /^https:\/\/[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.trycloudflare\.com\/?$/;
function validOrigin(origin) {
  if (typeof origin !== "string" || !ORIGIN_PATTERN.test(origin)) return null;
  let originUrl;
  try {
    originUrl = new URL(origin);
  } catch {
    return null;
  }
  if (originUrl.hostname === "api.trycloudflare.com") return null;
  return originUrl.origin;
}

// Builds the relay target with the host pinned to the KV origin.
function buildRelayTarget(origin, url) {
  const pinned = validOrigin(origin);
  if (!pinned) return null;
  if (/^\/(?:[/\\]|%2f|%5c)/i.test(url.pathname)) return null;
  const target = new URL(pinned);
  target.pathname = url.pathname;
  target.search = url.search;
  if (target.protocol !== "https:" ||
      target.host !== new URL(pinned).host) {
    return null;
  }
  return target;
}

// Gate cookies must never reach the Vyline backend (or anywhere
// else). Drop not only well-formed gate cookie pairs but any
// cookie part that embeds a gate cookie name or one of the actual
// token values (comma/tab/quoted embeddings a downstream parser
// might split differently). Clean app cookies pass unchanged.
function stripGateCookies(request, tokenValues) {
  const cookie = request.headers.get("Cookie");
  if (!cookie) return;
  const tokens = (tokenValues || []).filter(Boolean);
  const kept = cookie.split(";").map((part) => part.trim()).filter((part) => {
    if (!part) return false;
    const name = part.split("=", 1)[0].trim();
    if (GATE_COOKIE_NAMES.has(name)) return false;
    const lower = part.toLowerCase();
    for (const gateName of GATE_COOKIE_NAMES) {
      if (lower.includes(`${gateName}=`)) return false;
    }
    for (const token of tokens) {
      if (part.includes(token)) return false;
    }
    return true;
  });
  if (kept.length) {
    request.headers.set("Cookie", kept.join("; "));
  } else {
    request.headers.delete("Cookie");
  }
}

// Client-supplied forwarding/identity headers must not reach the
// backend, where they could be mistaken for proxy assertions
// (local-request flags, forwarded client IP/host, original URL).
// The only forwarding facts forwarded are the ones we set here.
function stripSpoofableHeaders(relayRequest, requestUrl) {
  for (const name of [...relayRequest.headers.keys()]) {
    const lower = name.toLowerCase();
    if (lower.startsWith("x-vyline-") || lower.startsWith("cf-") ||
        lower.startsWith("x-forwarded-") ||
        lower === "forwarded" || lower === "x-real-ip" ||
        lower === "true-client-ip" || lower === "x-original-url" ||
        lower === "x-rewrite-url" || lower === "x-host") {
      relayRequest.headers.delete(name);
    }
  }
  relayRequest.headers.set("x-forwarded-host", requestUrl.host);
  relayRequest.headers.set("x-forwarded-proto", "https");
}

// The origin must not leak its tunnel host to the browser (a
// redirect there would bypass the gate and expose the direct
// address), overwrite gate cookies, or plant Domain cookies that
// other workers under the account subdomain would receive.
function sanitizeRelayResponse(resp, requestUrl, origin) {
  if (resp.status === 101) return resp;
  const headers = new Headers(resp.headers);
  const location = headers.get("Location");
  if (location) {
    try {
      const parsed = new URL(location, origin);
      if (parsed.host === new URL(origin).host) {
        headers.set("Location",
          `${requestUrl.origin}${parsed.pathname}${parsed.search}${parsed.hash}`);
      }
    } catch {
      headers.delete("Location");
    }
  }
  for (const name of ["link", "refresh"]) {
    const value = headers.get(name);
    if (value && value.includes(origin)) {
      headers.set(name, value.split(origin).join(requestUrl.origin));
    }
  }
  const setCookies = typeof resp.headers.getSetCookie === "function"
    ? resp.headers.getSetCookie() : [];
  if (setCookies.length) {
    headers.delete("set-cookie");
    for (const cookie of setCookies) {
      const name = cookie.split("=", 1)[0].trim().toLowerCase();
      if (GATE_COOKIE_NAMES.has(name)) continue;
      const attrs = cookie.split(";").map((part) => part.trim()).filter((part, i) =>
        i === 0 || part.split("=", 1)[0].trim().toLowerCase() !== "domain");
      headers.append("Set-Cookie", attrs.join("; "));
    }
  }
  const nullBody = [204, 205, 304].includes(resp.status);
  return new Response(nullBody ? null : resp.body, {
    status: resp.status,
    statusText: resp.statusText,
    headers,
  });
}

async function handleRequest(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/__gate" && request.method === "POST") {
      return handleGate(request, env);
    }
    if (url.pathname === "/__totp" && request.method === "GET") {
      const pending = await getPending(env, cookieValue(request, PENDING_COOKIE_NAME));
      if (pending) {
        const check = await counterCall(env, {
          action: "check", ip: clientIp(request),
        });
        return totpPage({
          error: false,
          needTurnstile: check?.turnstileRequired === true,
        });
      }
      return gatePage({ error: false, needTurnstile: false });
    }
    if (url.pathname === "/__totp" && request.method === "POST") {
      return handleTotp(request, env);
    }
    if (url.pathname === "/__devices" && request.method === "GET") {
      return handleDevices(request, env);
    }
    if (url.pathname === "/__devices/revoke" && request.method === "POST") {
      return handleRevoke(request, env);
    }
    if (url.pathname === "/__logout" && request.method === "POST") {
      return handleLogout(request, env);
    }

    const access = await verifyAccessJwt(request, env);
    const sessionToken = cookieValue(request, COOKIE_NAME);
    const session = access ? { record: {}, legacy: false, key: "" }
      : await getSession(env, sessionToken);
    if (!session) {
      if (env.ACCESS_MODE === "access-only") {
        return plain(403, "Forbidden.");
      }
      if (url.pathname === "/favicon.ico") {
        return new Response(null, { status: 204, headers: SECURITY_HEADERS });
      }
      if (url.pathname === "/robots.txt") {
        return plain(200, "User-agent: *\nDisallow: /\n");
      }
      const check = await counterCall(env, {
        action: "check", ip: clientIp(request),
      });
      return gatePage({
        error: false,
        needTurnstile: check?.turnstileRequired === true,
      });
    }

    const origin = validOrigin(await env.ORIGIN_KV.get("origin"));
    if (!origin) {
      logEvent(request, "origin_invalid");
      return originDownPage();
    }
    const target = buildRelayTarget(origin, url);
    if (!target) {
      return plain(400, "Bad request.");
    }
    // Cross-site WebSocket hijacking: an upgrade from another
    // origin must not ride the owner's session.
    if ((request.headers.get("Upgrade") || "").toLowerCase() === "websocket" &&
        !sameOriginPost(request)) {
      return plain(403, "Forbidden.");
    }
    const relayRequest = new Request(target, request);
    stripGateCookies(relayRequest, [
      sessionToken,
      cookieValue(request, TRUST_COOKIE_NAME),
      cookieValue(request, PENDING_COOKIE_NAME),
    ]);
    stripSpoofableHeaders(relayRequest, url);
    // Never forward a client-supplied assertion; only ours counts.
    relayRequest.headers.delete(ASSERTION_HEADER);
    // Least privilege: the assertion is attached only to the
    // self-pairing endpoint that consumes it, not to all traffic.
    if (url.pathname === "/api/auth/subdevices/self-pairing" &&
        request.method === "POST") {
      if (access) {
        // Mainline: Vyline verifies the Access JWT itself.
        relayRequest.headers.set("cf-access-jwt-assertion", access.token);
      } else {
        const trustToken = cookieValue(request, TRUST_COOKIE_NAME);
        const trust = await getTrust(env, trustToken);
        if (trust) {
          const assertion = await gateAssertion(env, trustToken);
          if (assertion) relayRequest.headers.set(ASSERTION_HEADER, assertion);
        }
      }
    } else {
      // Least privilege: do not forward Access JWTs to other paths.
      relayRequest.headers.delete("cf-access-jwt-assertion");
    }
    let resp;
    try {
      resp = await fetch(relayRequest);
    } catch {
      logEvent(request, "origin_down", "fetch threw");
      return originDownPage();
    }
    if (resp.status === 530) {
      logEvent(request, "origin_down", "status=530");
      return originDownPage();
    }
    const rotated = access ? null
      : await maybeRotateSession(env, request, sessionToken, session);
    const sanitized = sanitizeRelayResponse(resp, url, origin);
    if (rotated && resp.status !== 101) {
      const headers = new Headers(sanitized.headers);
      headers.append("Set-Cookie", rotated);
      const nullBody = [204, 205, 304].includes(sanitized.status);
      return new Response(nullBody ? null : sanitized.body, {
        status: sanitized.status,
        statusText: sanitized.statusText,
        headers,
      });
    }
    return sanitized;
}

export default {
  async fetch(request, env) {
    try {
      return await handleRequest(request, env);
    } catch {
      // Fail closed with a generic page: an unhandled error must
      // never surface a platform error page or relay anything.
      try {
        logEvent(request, "gate_internal_error");
      } catch { /* logging must not mask the failure response */ }
      return plain(503, "Service unavailable.");
    }
  },
};
