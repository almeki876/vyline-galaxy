// Vyline relay Worker with a built-in password gate + TOTP 2FA (hardened).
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
//     authenticator code is required. Success sets a trusted-device
//     cookie (KV "trust:<token>", 180 days) so the same device skips
//     step 2 next time. A session cookie (KV "sess:<token>", 30 days)
//     is issued at the end of a full login; valid sessions bypass
//     every gate control, so the owner is never locked out by an
//     attack in progress.
//
// Brute-force defences (OWASP-style, layered; shared by both steps):
//  - Progressive refractory delay per IP: after each failure, attempts
//    from that IP are refused (not even evaluated) for 2s, 4s, 8s, ...
//    doubling up to 5 minutes (KV "delay:<ip>").
//  - Escalating lockout per IP: 5 failures within 15 minutes lock the
//    IP out; repeat lockouts escalate 15min -> 1h -> 6h -> 24h
//    (KV "lock:<ip>", level kept 7 days).
//  - Turnstile: after 3 failures from an IP (or 30 failures globally
//    within an hour), the password form requires a Turnstile token,
//    verified server-side via siteverify BEFORE the password is
//    evaluated and before any counter is touched. Needs the Worker
//    secret TURNSTILE_SECRET and the public TURNSTILE_SITE_KEY below.
//  - Global failure counter (KV "fail:global", 1h window): the gate
//    has a single "account", so per-account limiting == global.
//  - Tarpit: failed responses are delayed by a random 1-3 seconds and
//    are uniform to avoid leaking information.
//  - Logging: every gate event (password/TOTP success and failure,
//    challenges issued, refractory hits, lockouts) is written to KV
//    as "log:<ISO timestamp>:<rand>" with time, event, IP, country, UA.
const COOKIE_NAME = "vyline_gate";
const TRUST_COOKIE_NAME = "vyline_trust";
const PENDING_COOKIE_NAME = "vyline_pending";
const SESSION_TTL_SECONDS = 30 * 24 * 60 * 60;
const TRUST_TTL_SECONDS = 180 * 24 * 60 * 60;
const PENDING_TTL_SECONDS = 10 * 60;
const TURNSTILE_SITE_KEY = "0x4AAAAAAGaOFxq9RIPgU7w3"; // public site key; set when enabling Turnstile

const FAIL_WINDOW_SECONDS = 15 * 60;
const FAILS_BEFORE_LOCK = 5;
const FAILS_BEFORE_TURNSTILE = 3;
const LOCK_DURATIONS_SECONDS = [15 * 60, 60 * 60, 6 * 60 * 60, 24 * 60 * 60];
const LOCK_LEVEL_TTL_SECONDS = 7 * 24 * 60 * 60;
const DELAY_BASE_MS = 2000;
const DELAY_MAX_MS = 5 * 60 * 1000;
const GLOBAL_WINDOW_SECONDS = 60 * 60;
const GLOBAL_FAILS_TURNSTILE = 30;
const LOG_TTL_SECONDS = 30 * 24 * 60 * 60;
const GATE_COOKIE_NAMES = new Set([
  COOKIE_NAME, TRUST_COOKIE_NAME, PENDING_COOKIE_NAME,
]);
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
};

function randomHex(bytes) {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return [...buf].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const enc = new TextEncoder();
  const ab = enc.encode(a);
  const bb = enc.encode(b);
  if (ab.length !== bb.length) return false;
  let diff = 0;
  for (let i = 0; i < ab.length; i++) diff |= ab[i] ^ bb[i];
  return diff === 0;
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function clientIp(request) {
  return request.headers.get("CF-Connecting-IP") || "unknown";
}

function cookieValue(request, name) {
  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.match(new RegExp(`(?:^|;\\s*)${name}=([0-9a-f]{64})`));
  return match ? match[1] : null;
}

async function writeLog(env, request, event, detail) {
  const key = `log:${new Date().toISOString()}:${randomHex(2)}`;
  const value = JSON.stringify({
    event,
    detail: detail || "",
    ip: clientIp(request),
    country: request.cf?.country || "unknown",
    ua: request.headers.get("User-Agent") || "",
  });
  try {
    await env.ORIGIN_KV.put(key, value, { expirationTtl: LOG_TTL_SECONDS });
  } catch {
    // Logging is best-effort; auth counters and session issuance are
    // separate KV writes and still fail closed if KV is unavailable.
  }
}

function pageShell(title, inner) {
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
  form { background: #1d1d1f; padding: 2rem; border-radius: 12px;
         width: min(90vw, 320px); }
  h1 { font-size: 1.1rem; margin: 0 0 1rem; font-weight: 600; }
  p { font-size: 0.9rem; color: #bbb; margin: 0 0 1rem; }
  input { width: 100%; box-sizing: border-box; padding: 0.6rem;
          border-radius: 8px; border: 1px solid #444; background: #000;
          color: #fff; margin-bottom: 1rem; }
  button { width: 100%; padding: 0.6rem; border: 0; border-radius: 8px;
           background: #2f7cf6; color: #fff; font-size: 1rem; }
  .err { color: #ff6b6b; margin-bottom: 1rem; font-size: 0.9rem; }
</style>
</head>
<body>
<form method="POST" action="${title === "gate" ? "/__gate" : "/__totp"}">
  ${inner}
</form>
</body>
</html>`;
}

function gatePage({ error, needTurnstile }) {
  const turnstile = needTurnstile && TURNSTILE_SITE_KEY
    ? `<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>
  <div class="cf-turnstile" data-sitekey="${TURNSTILE_SITE_KEY}" style="margin-bottom:1rem"></div>`
    : "";
  const html = pageShell("gate", `
  ${error ? '<div class="err">合言葉が違います</div>' : ""}
  ${turnstile}
  <input type="password" name="password" placeholder="合言葉" autofocus autocomplete="current-password">
  <button type="submit">入る</button>`);
  return new Response(html, {
    status: error ? 401 : 200,
    headers: { "content-type": "text/html; charset=utf-8", ...SECURITY_HEADERS },
  });
}

function totpPage({ error, needTurnstile }) {
  const turnstile = needTurnstile && TURNSTILE_SITE_KEY
    ? `<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>
  <div class="cf-turnstile" data-sitekey="${TURNSTILE_SITE_KEY}" style="margin-bottom:1rem"></div>`
    : "";
  const html = pageShell("totp", `
  <p>初めての端末です。認証アプリの6桁コードを入力してください。</p>
  ${error ? '<div class="err">コードが違います</div>' : ""}
  ${turnstile}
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

// Shown when the phone-side tunnel is (temporarily) unreachable, in
// place of the raw Cloudflare error page. Deliberately plain: one
// factual line, auto-reload every 30s.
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

async function getJson(env, key) {
  const raw = await env.ORIGIN_KV.get(key);
  if (!raw) return null;
  try { return JSON.parse(raw); } catch { return null; }
}

// Returns a 429 Response if this IP is currently locked out or inside
// its refractory delay; otherwise null.
async function throttleBlock(env, request) {
  const ip = clientIp(request);
  const now = Date.now();
  const lock = await getJson(env, `lock:${ip}`);
  if (lock && lock.until > now) {
    // No KV log write here: an attacker must not be able to burn the
    // daily KV write quota by hammering a locked-out gate.
    return plain(429, "Too many attempts. Try again later.");
  }
  const delayUntil = parseInt((await env.ORIGIN_KV.get(`delay:${ip}`)) || "0", 10);
  if (delayUntil > now) {
    return plain(429, "Too many attempts. Try again later.");
  }
  return null;
}

// Registers one failed attempt for this IP: counters, progressive
// delay, escalating lockout, logging. Returns the new failure count.
async function registerFailure(env, request, kind) {
  const ip = clientIp(request);
  const now = Date.now();
  const failCount = parseInt((await env.ORIGIN_KV.get(`fail:${ip}`)) || "0", 10);
  const globalFails = parseInt((await env.ORIGIN_KV.get("fail:global")) || "0", 10);
  const newCount = failCount + 1;
  await env.ORIGIN_KV.put(`fail:${ip}`, String(newCount), {
    expirationTtl: FAIL_WINDOW_SECONDS,
  });
  await env.ORIGIN_KV.put("fail:global", String(globalFails + 1), {
    expirationTtl: GLOBAL_WINDOW_SECONDS,
  });

  const delayMs = Math.min(DELAY_BASE_MS * 2 ** (newCount - 1), DELAY_MAX_MS);
  await env.ORIGIN_KV.put(`delay:${ip}`, String(now + delayMs), {
    expirationTtl: Math.ceil(delayMs / 1000) + 60,
  });

  if (newCount >= FAILS_BEFORE_LOCK) {
    const lock = await getJson(env, `lock:${ip}`);
    const level = Math.min(lock?.level || 0, LOCK_DURATIONS_SECONDS.length - 1);
    const duration = LOCK_DURATIONS_SECONDS[level];
    await env.ORIGIN_KV.put(
      `lock:${ip}`,
      JSON.stringify({ until: now + duration * 1000, level: level + 1 }),
      { expirationTtl: LOCK_LEVEL_TTL_SECONDS },
    );
    await env.ORIGIN_KV.delete(`fail:${ip}`);
    await writeLog(env, request, "gate_lockout_started", `level=${level + 1}`);
  }

  await writeLog(env, request, `${kind}_failure`, `count=${newCount}`);
  return newCount;
}

async function clearFailures(env, request) {
  const ip = clientIp(request);
  await env.ORIGIN_KV.delete(`fail:${ip}`);
  await env.ORIGIN_KV.delete(`delay:${ip}`);
}

function gateConfigured(env) {
  // Fail closed: a missing secret must never silently disable a layer.
  return !!(env.GATE_PASSWORD && env.TOTP_SECRET && env.TURNSTILE_SECRET);
}

async function turnstileRequired(env, request) {
  const ip = clientIp(request);
  const failCount = parseInt((await env.ORIGIN_KV.get(`fail:${ip}`)) || "0", 10);
  const globalFails = parseInt((await env.ORIGIN_KV.get("fail:global")) || "0", 10);
  return failCount >= FAILS_BEFORE_TURNSTILE ||
    globalFails >= GLOBAL_FAILS_TURNSTILE;
}

async function verifyTurnstile(env, request, token) {
  if (!env.TURNSTILE_SECRET) return false;
  if (!token) return false;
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
}

function base32Decode(text) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const clean = text.toUpperCase().replace(/[^A-Z2-7]/g, "");
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of clean) {
    value = (value << 5) | alphabet.indexOf(ch);
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

async function totpCode(secretBytes, counter) {
  const msg = new ArrayBuffer(8);
  const view = new DataView(msg);
  view.setUint32(4, counter, false);
  const key = await crypto.subtle.importKey(
    "raw", secretBytes, { name: "HMAC", hash: "SHA-1" }, false, ["sign"],
  );
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, msg));
  const offset = sig[sig.length - 1] & 0x0f;
  const binary =
    ((sig[offset] & 0x7f) << 24) |
    ((sig[offset + 1] & 0xff) << 16) |
    ((sig[offset + 2] & 0xff) << 8) |
    (sig[offset + 3] & 0xff);
  return String(binary % 1000000).padStart(6, "0");
}

// Returns the matched time counter, or null. The caller records the
// counter so the same code cannot be replayed inside its window.
async function verifyTotp(env, code) {
  if (!env.TOTP_SECRET) return null;
  const provided = String(code || "").replace(/\s/g, "");
  if (!/^\d{6}$/.test(provided)) return null;
  const secretBytes = base32Decode(env.TOTP_SECRET);
  const counter = Math.floor(Date.now() / 30000);
  for (const delta of [-1, 0, 1]) {
    const expected = await totpCode(secretBytes, counter + delta);
    if (timingSafeEqual(provided, expected)) return counter + delta;
  }
  return null;
}

async function issueSession(env, request, extraCookies) {
  const token = randomHex(32);
  await env.ORIGIN_KV.put(
    `sess:${token}`,
    JSON.stringify({
      created: new Date().toISOString(),
      ip: clientIp(request),
      ua: request.headers.get("User-Agent") || "",
    }),
    { expirationTtl: SESSION_TTL_SECONDS },
  );
  const headers = new Headers({ Location: "/" });
  headers.append(
    "Set-Cookie",
    `${COOKIE_NAME}=${token}; HttpOnly; Secure; SameSite=Lax; ` +
    `Max-Age=${SESSION_TTL_SECONDS}; Path=/`,
  );
  for (const c of extraCookies || []) headers.append("Set-Cookie", c);
  return new Response(null, { status: 303, headers });
}

async function hasKvToken(request, env, cookieName, prefix) {
  const token = cookieValue(request, cookieName);
  if (!token) return false;
  return (await env.ORIGIN_KV.get(`${prefix}${token}`)) !== null;
}

async function handleGate(request, env) {
  if (!gateConfigured(env)) return plain(503, "Gate is not configured.");
  const blocked = await throttleBlock(env, request);
  if (blocked) return blocked;

  const ip = clientIp(request);
  const needTurnstile = await turnstileRequired(env, request);

  const form = await request.formData();

  // Verify Turnstile BEFORE evaluating the password or touching any
  // failure counter.
  if (needTurnstile) {
    const token = form.get("cf-turnstile-response") || "";
    if (!(await verifyTurnstile(env, request, token))) {
      await writeLog(env, request, "gate_turnstile_failure");
      await sleep(1000 + Math.random() * 2000);
      return gatePage({ error: true, needTurnstile: true });
    }
  }

  const password = form.get("password") || "";
  if (!env.GATE_PASSWORD || !timingSafeEqual(password, env.GATE_PASSWORD)) {
    const newCount = await registerFailure(env, request, "gate");
    await sleep(1000 + Math.random() * 2000);
    return gatePage({
      error: true,
      needTurnstile: needTurnstile || newCount >= FAILS_BEFORE_TURNSTILE,
    });
  }

  await writeLog(env, request, "gate_password_ok");

  // Trusted device -> straight to a session.
  if (await hasKvToken(request, env, TRUST_COOKIE_NAME, "trust:")) {
    await clearFailures(env, request);
    await writeLog(env, request, "gate_success");
    return issueSession(env, request);
  }

  // New device -> TOTP challenge (pending login, 10 minutes).
  const pending = randomHex(32);
  await env.ORIGIN_KV.put(
    `pending:${pending}`,
    JSON.stringify({
      created: new Date().toISOString(),
      ip,
      ua: request.headers.get("User-Agent") || "",
    }),
    { expirationTtl: PENDING_TTL_SECONDS },
  );
  await writeLog(env, request, "totp_challenge_issued");
  const headers = new Headers({ Location: "/__totp" });
  headers.append(
    "Set-Cookie",
    `${PENDING_COOKIE_NAME}=${pending}; HttpOnly; Secure; SameSite=Lax; ` +
    `Max-Age=${PENDING_TTL_SECONDS}; Path=/`,
  );
  return new Response(null, { status: 303, headers });
}

async function handleTotp(request, env) {
  if (!gateConfigured(env)) return plain(503, "Gate is not configured.");
  if (!(await hasKvToken(request, env, PENDING_COOKIE_NAME, "pending:"))) {
    return gatePage({ error: false, needTurnstile: false });
  }
  const blocked = await throttleBlock(env, request);
  if (blocked) return blocked;

  const needTurnstile = await turnstileRequired(env, request);
  const form = await request.formData();
  if (needTurnstile) {
    const token = form.get("cf-turnstile-response") || "";
    if (!(await verifyTurnstile(env, request, token))) {
      await writeLog(env, request, "totp_turnstile_failure");
      await sleep(1000 + Math.random() * 2000);
      return totpPage({ error: true, needTurnstile: true });
    }
  }
  const code = form.get("code") || "";
  const counter = await verifyTotp(env, code);
  const replayed = counter !== null &&
    (await env.ORIGIN_KV.get(`totp-used:${counter}`)) !== null;
  if (counter === null || replayed) {
    await registerFailure(env, request, "totp");
    await sleep(1000 + Math.random() * 2000);
    return totpPage({ error: true, needTurnstile });
  }
  await env.ORIGIN_KV.put(`totp-used:${counter}`, "1", {
    expirationTtl: 180,
  });

  // Success: consume the pending login, trust this device, open a session.
  const pending = cookieValue(request, PENDING_COOKIE_NAME);
  if (pending) await env.ORIGIN_KV.delete(`pending:${pending}`);
  await clearFailures(env, request);

  const trust = randomHex(32);
  await env.ORIGIN_KV.put(
    `trust:${trust}`,
    JSON.stringify({
      created: new Date().toISOString(),
      ip: clientIp(request),
      ua: request.headers.get("User-Agent") || "",
    }),
    { expirationTtl: TRUST_TTL_SECONDS },
  );
  await writeLog(env, request, "totp_success");
  await writeLog(env, request, "gate_success");
  return issueSession(env, request, [
    `${TRUST_COOKIE_NAME}=${trust}; HttpOnly; Secure; SameSite=Lax; ` +
    `Max-Age=${TRUST_TTL_SECONDS}; Path=/`,
    `${PENDING_COOKIE_NAME}=; HttpOnly; Secure; SameSite=Lax; Max-Age=0; Path=/`,
  ]);
}

// Builds the relay target with the host pinned to the KV origin.
// Returns null for paths that could swap the host (//host, /\host,
// encoded separators) or for a malformed/non-HTTPS origin. The path
// and query are loaded onto the origin URL; the final host is then
// verified mechanically before any fetch happens.
function buildRelayTarget(origin, url) {
  let originUrl;
  try {
    originUrl = new URL(origin);
  } catch {
    return null;
  }
  if (originUrl.protocol !== "https:" || !originUrl.host) return null;
  if (/^\/(?:[/\\]|%2f|%5c)/i.test(url.pathname)) return null;
  const target = new URL(originUrl.origin);
  target.pathname = url.pathname;
  target.search = url.search;
  if (target.protocol !== originUrl.protocol ||
      target.host !== originUrl.host) {
    return null;
  }
  return target;
}

// Gate cookies must never reach the Vyline backend (or anywhere
// else). Subdevice and other app cookies pass through unchanged.
function stripGateCookies(request) {
  const cookie = request.headers.get("Cookie");
  if (!cookie) return;
  const kept = cookie.split(";").map((part) => part.trim()).filter((part) => {
    const name = part.split("=", 1)[0].trim();
    return part && !GATE_COOKIE_NAMES.has(name);
  });
  if (kept.length) {
    request.headers.set("Cookie", kept.join("; "));
  } else {
    request.headers.delete("Cookie");
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/__gate" && request.method === "POST") {
      return handleGate(request, env);
    }
    if (url.pathname === "/__totp" && request.method === "GET") {
      if (await hasKvToken(request, env, PENDING_COOKIE_NAME, "pending:")) {
        return totpPage({
          error: false,
          needTurnstile: await turnstileRequired(env, request),
        });
      }
      return gatePage({ error: false, needTurnstile: false });
    }
    if (url.pathname === "/__totp" && request.method === "POST") {
      return handleTotp(request, env);
    }

    if (!(await hasKvToken(request, env, COOKIE_NAME, "sess:"))) {
      // No identifying marks before authentication: blank favicon,
      // robots disallow, and a generic gate page.
      if (url.pathname === "/favicon.ico") {
        return new Response(null, { status: 204, headers: SECURITY_HEADERS });
      }
      if (url.pathname === "/robots.txt") {
        return plain(200, "User-agent: *\nDisallow: /\n");
      }
      return gatePage({
        error: false,
        needTurnstile: await turnstileRequired(env, request),
      });
    }

    const origin = await env.ORIGIN_KV.get("origin");
    if (!origin) {
      return originDownPage();
    }
    const target = buildRelayTarget(origin, url);
    if (!target) {
      return plain(400, "Bad request.");
    }
    // Cloning the request onto the pinned target preserves method,
    // headers, body and WebSocket upgrades (required for Vyline
    // calls); gate cookies are stripped before relaying.
    const relayRequest = new Request(target, request);
    stripGateCookies(relayRequest);
    let resp;
    try {
      resp = await fetch(relayRequest);
    } catch (e) {
      await writeLog(env, request, "origin_down", "fetch threw");
      return originDownPage();
    }
    // A dead Quick Tunnel hostname surfaces as a Cloudflare origin
    // error (HTTP 530; the visitor-facing pages say Error 1016/1033).
    // Vyline itself never emits 530, so only that status is replaced
    // with a calm "reconnecting" page; every genuine Vyline response
    // (including its own 503s and WebSocket 101 upgrades) passes
    // through untouched.
    if (resp.status === 530) {
      await writeLog(env, request, "origin_down", "status=530");
      return originDownPage();
    }
    return resp;
  },
};
