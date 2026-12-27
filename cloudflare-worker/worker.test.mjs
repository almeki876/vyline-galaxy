// Mechanical bypass tests for the Vyline gate Worker.
// Run: npm install && npm test
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import * as OTPAuth from "otpauth";
import { generateKeyPair, exportJWK, jwtVerify } from "jose";
import worker, { GateCounter } from "./worker.src.js";

const SESS = "a".repeat(64);
const TRUST = "b".repeat(64);
const PENDING = "c".repeat(64);
const ORIGIN = "https://origin-xyz.trycloudflare.com";
const sha = (t) => createHash("sha256").update(t).digest("hex");

function makeCounterNamespace() {
  const storage = new Map();
  // Simulate the Durable Object input gate: blockConcurrencyWhile
  // serializes whole callbacks, as in production.
  let chain = Promise.resolve();
  const instance = new GateCounter({
    storage: {
      async get(k) { return storage.get(k); },
      async put(k, v) { storage.set(k, v); },
      async delete(k) { storage.delete(k); },
    },
    blockConcurrencyWhile(fn) {
      const run = chain.then(fn, fn);
      chain = run.catch(() => {});
      return run;
    },
  });
  return {
    storage,
    idFromName: () => "gate",
    get: () => ({ fetch: (url, init) => instance.fetch(new Request(url, init)) }),
  };
}

function makeEnv(overrides = {}) {
  const now = Date.now();
  const store = new Map([
    [`sess:${sha(SESS)}`, JSON.stringify({ created: now, ip: "203.0.113.1", ua: "test" })],
    [`trust:${sha(TRUST)}`, JSON.stringify({ created: now, ip: "203.0.113.1", ua: "test" })],
    [`pending:${sha(PENDING)}`, JSON.stringify({ created: now, ip: "203.0.113.1", ua: "test" })],
    ["origin", ORIGIN],
  ]);
  const metadata = new Map();
  const puts = [];
  const env = {
    GATE_PASSWORD: "test-password",
    TOTP_SECRET: "JBSWY3DPEHPK3PXP",
    TURNSTILE_SECRET: "test-turnstile-secret",
    GATE_COUNTER: makeCounterNamespace(),
    ORIGIN_KV: {
      async get(k) { return store.has(k) ? store.get(k) : null; },
      async put(k, v, opts) {
        puts.push({ k, opts });
        store.set(k, v);
        if (opts?.metadata) metadata.set(k, opts.metadata);
      },
      async delete(k) { store.delete(k); metadata.delete(k); },
      async list({ prefix, limit = 1000, cursor }) {
        // Mirror KV pagination: at most `limit` keys, then a cursor.
        const names = [...store.keys()].filter((k) => k.startsWith(prefix)).sort();
        const start = cursor ? Number(cursor) : 0;
        const page = names.slice(start, start + limit);
        const complete = start + limit >= names.length;
        return {
          keys: page.map((name) => ({ name, metadata: metadata.get(name) })),
          list_complete: complete,
          cursor: complete ? undefined : String(start + limit),
        };
      },
    },
    ...overrides,
  };
  return { env, store, puts };
}

let fetchCalls;
function stubFetch() {
  fetchCalls = [];
  globalThis.fetch = async (input, init) => {
    const req = input instanceof Request ? input : new Request(input, init);
    if (req.url.includes("challenges.cloudflare.com")) {
      return Response.json({ success: true });
    }
    fetchCalls.push(req);
    return new Response("origin-ok", { status: 200 });
  };
}

function authedRequest(path, extra = {}) {
  return new Request(`https://gate.example${path}`, {
    headers: {
      Cookie: `vyline_gate=${SESS}; vyline_trust=${TRUST}; ` +
        `vyline_pending=${PENDING}; vyline-subdevice-session=keep-me`,
      "CF-Connecting-IP": "203.0.113.1",
      "User-Agent": "test",
      ...extra,
    },
  });
}

function gateForm(password, ip, ua = "test") {
  const form = new FormData();
  form.set("password", password);
  form.set("cf-turnstile-response", "test-token");
  return new Request("https://gate.example/__gate", {
    method: "POST", body: form,
    headers: { "CF-Connecting-IP": ip, "User-Agent": ua },
  });
}

for (const path of [
  "//evil.example/steal",
  "///evil.example/steal",
  "////evil.example/steal",
  "/\\/evil.example/steal",
  "/\\evil.example/steal",
  "/\\\\evil.example/steal",
  "/%2f%2fevil.example/steal",
  "/%2Fevil.example/steal",
  "/%5cevil.example/steal",
  "/%5C%5Cevil.example/steal",
  "/%5c/evil.example/steal",
  "/%2f\\evil.example/steal",
  "/\\%2fevil.example/steal",
  "/%252f%252fevil.example/steal",
  "/%255cevil.example/steal",
  "/https://evil.example/steal",
  "/https%3a%2f%2fevil.example/steal",
  "/..//evil.example/steal",
  "/....//evil.example/steal",
  "/%2e%2e//evil.example/steal",
  "/%09/evil.example/steal",
  "/%0a/evil.example/steal",
  "/%20/evil.example/steal",
  "/evil.example/steal",
  "/x?next=//evil.example/steal",
  "/x?next=https://evil.example/steal",
]) {
  test(`relay never leaves origin host: ${path}`, async () => {
    stubFetch();
    const { env } = makeEnv();
    const resp = await worker.fetch(authedRequest(path), env);
    for (const req of fetchCalls) {
      assert.equal(new URL(req.url).host, "origin-xyz.trycloudflare.com");
      const cookie = req.headers.get("Cookie") || "";
      assert.ok(!cookie.includes("vyline_gate="), "gate cookie leaked");
      assert.ok(!cookie.includes("vyline_trust="), "trust cookie leaked");
      assert.ok(!cookie.includes("vyline_pending="), "pending cookie leaked");
      // The token values themselves must not ride along under any name.
      assert.ok(!cookie.includes(SESS), "session token leaked");
      assert.ok(!cookie.includes(TRUST), "trust token leaked");
      assert.ok(!cookie.includes(PENDING), "pending token leaked");
    }
    assert.ok(resp.status === 200 || resp.status === 400);
    if (resp.status === 400) {
      assert.equal(fetchCalls.length, 0, "rejected path must not fetch at all");
    }
  });
}

test("host-confusion headers and POST crafted path never leave origin host", async () => {
  stubFetch();
  const { env } = makeEnv();
  for (const extra of [
    { Host: "evil.example" },
    { "X-Forwarded-Host": "evil.example" },
    { "X-Original-URL": "//evil.example/steal" },
  ]) {
    fetchCalls = [];
    const resp = await worker.fetch(authedRequest("/api/line/chats", extra), env);
    assert.equal(resp.status, 200);
    assert.equal(fetchCalls.length, 1);
    assert.equal(new URL(fetchCalls[0].url).host, "origin-xyz.trycloudflare.com");
  }
  fetchCalls = [];
  const resp = await worker.fetch(new Request("https://gate.example//evil.example/steal", {
    method: "POST", body: "{}",
    headers: {
      Cookie: `vyline_gate=${SESS}; vyline_trust=${TRUST}; vyline_pending=${PENDING}`,
      "CF-Connecting-IP": "203.0.113.1", "User-Agent": "test",
    },
  }), env);
  assert.equal(resp.status, 400);
  assert.equal(fetchCalls.length, 0);
});

test("normal relay keeps subdevice cookie, strips gate cookies and client assertion", async () => {
  stubFetch();
  const { env } = makeEnv();
  const resp = await worker.fetch(
    authedRequest("/api/line/chats?x=1", { "x-vyline-gate-assertion": "forged" }), env);
  assert.equal(resp.status, 200);
  assert.equal(fetchCalls[0].url, `${ORIGIN}/api/line/chats?x=1`);
  const cookie = fetchCalls[0].headers.get("Cookie") || "";
  assert.ok(cookie.includes("vyline-subdevice-session=keep-me"));
  assert.ok(!cookie.includes("vyline_gate="));
  assert.equal(fetchCalls[0].headers.get("x-vyline-gate-assertion"), null);
});

test("unauthenticated request gets gate page, no relay, no identifying marks", async () => {
  stubFetch();
  const { env } = makeEnv();
  const resp = await worker.fetch(
    new Request("https://gate.example/", {
      headers: { "CF-Connecting-IP": "203.0.113.2" },
    }), env);
  assert.equal(resp.status, 200);
  const html = await resp.text();
  assert.match(html, /合言葉/);
  assert.ok(!/vyline/i.test(html));
  assert.equal(fetchCalls.length, 0);
  assert.match(resp.headers.get("content-security-policy") || "", /frame-ancestors 'none'/);
});

test("legacy plaintext session key migrates to hashed key and rotates", async () => {
  stubFetch();
  const { env, store } = makeEnv();
  store.delete(`sess:${sha(SESS)}`);
  store.set(`sess:${SESS}`, JSON.stringify({
    created: new Date().toISOString(), ip: "203.0.113.1", ua: "test",
  }));
  const resp = await worker.fetch(
    authedRequest("/", { Accept: "text/html" }), env);
  assert.equal(resp.status, 200);
  assert.ok(!store.has(`sess:${SESS}`), "legacy plaintext key must be deleted");
  assert.ok(store.has(`sess:${sha(SESS)}`), "hashed grace key expected");
  const setCookie = resp.headers.get("set-cookie") || "";
  assert.match(setCookie, /vyline_gate=[0-9a-f]{64}/);
  assert.ok(!setCookie.includes(SESS), "session must rotate");
  assert.match(setCookie, /Max-Age=604800/);
});

test("legacy session continues: old token works in grace, rotated token works", async () => {
  stubFetch();
  const { env, store } = makeEnv();
  store.delete(`sess:${sha(SESS)}`);
  store.set(`sess:${SESS}`, JSON.stringify({
    created: new Date().toISOString(), ip: "203.0.113.1", ua: "test",
  }));
  // First use migrates and rotates; the request itself is relayed,
  // not bounced to the gate page (no forced logout).
  let resp = await worker.fetch(authedRequest("/", { Accept: "text/html" }), env);
  assert.equal(resp.status, 200);
  assert.equal(await resp.text(), "origin-ok");
  const rotated = (resp.headers.get("set-cookie") || "")
    .match(/vyline_gate=([0-9a-f]{64})/)[1];
  assert.notEqual(rotated, SESS);
  // Old token still accepted during the grace window.
  fetchCalls = [];
  resp = await worker.fetch(authedRequest("/api/line/chats"), env);
  assert.equal(resp.status, 200);
  assert.equal(fetchCalls.length, 1);
  // Rotated token accepted too.
  fetchCalls = [];
  resp = await worker.fetch(new Request("https://gate.example/api/line/chats", {
    headers: {
      Cookie: `vyline_gate=${rotated}; vyline_trust=${TRUST}`,
      "CF-Connecting-IP": "203.0.113.1", "User-Agent": "test",
    },
  }), env);
  assert.equal(resp.status, 200);
  assert.equal(fetchCalls.length, 1);
});

test("legacy trust and pending keys continue without forced re-enrollment", async () => {
  stubFetch();
  // Legacy trust: password login from the trusted device succeeds
  // (no TOTP step), trust migrates and rotates, no plaintext key left.
  const { env, store } = makeEnv();
  store.delete(`trust:${sha(TRUST)}`);
  store.set(`trust:${TRUST}`, JSON.stringify({
    created: new Date().toISOString(), ip: "203.0.113.1", ua: "test",
  }));
  const form = new FormData();
  form.set("password", "test-password");
  let resp = await worker.fetch(new Request("https://gate.example/__gate", {
    method: "POST", body: form,
    headers: {
      Cookie: `vyline_trust=${TRUST}`,
      "CF-Connecting-IP": "203.0.113.1", "User-Agent": "test",
    },
  }), env);
  assert.equal(resp.status, 303);
  const cookies = resp.headers.getSetCookie().join("\n");
  assert.match(cookies, /vyline_gate=[0-9a-f]{64}/);
  assert.ok(!cookies.includes(`vyline_trust=${TRUST};`), "trust must rotate");
  assert.ok(!store.has(`trust:${TRUST}`), "legacy trust key must be deleted");
  for (const key of store.keys()) {
    assert.ok(!key.includes(TRUST), `plaintext trust token in KV key: ${key}`);
  }

  // Legacy pending: the TOTP page is reachable and the key migrates.
  const pendingEnv = makeEnv();
  pendingEnv.store.delete(`pending:${sha(PENDING)}`);
  pendingEnv.store.set(`pending:${PENDING}`, JSON.stringify({
    created: Date.now(), ip: "203.0.113.1", ua: "test",
  }));
  fetchCalls = [];
  resp = await worker.fetch(new Request("https://gate.example/__totp", {
    headers: {
      Cookie: `vyline_pending=${PENDING}`,
      "CF-Connecting-IP": "203.0.113.1", "User-Agent": "test",
    },
  }), pendingEnv.env);
  assert.equal(resp.status, 200);
  assert.ok(!pendingEnv.store.has(`pending:${PENDING}`),
    "legacy pending key must be deleted");
  assert.ok(pendingEnv.store.has(`pending:${sha(PENDING)}`),
    "hashed pending key expected");
  assert.equal(fetchCalls.length, 0);
});

test("fresh session does not rotate; day-old session rotates with grace", async () => {
  stubFetch();
  const { env, store } = makeEnv();
  let resp = await worker.fetch(authedRequest("/", { Accept: "text/html" }), env);
  assert.equal(resp.headers.get("set-cookie"), null);
  store.set(`sess:${sha(SESS)}`, JSON.stringify({
    created: Date.now() - 25 * 60 * 60 * 1000, ip: "203.0.113.1", ua: "test",
  }));
  resp = await worker.fetch(authedRequest("/", { Accept: "text/html" }), env);
  assert.match(resp.headers.get("set-cookie") || "", /vyline_gate=[0-9a-f]{64}/);
  assert.ok(store.has(`sess:${sha(SESS)}`), "old key kept for grace period");
});

test("trusted login rotates trust, stores only hashed keys, 7d session / 90d trust", async () => {
  stubFetch();
  const { env, store } = makeEnv();
  const form = new FormData();
  form.set("password", "test-password");
  const resp = await worker.fetch(new Request("https://gate.example/__gate", {
    method: "POST", body: form,
    headers: {
      Cookie: `vyline_trust=${TRUST}`,
      "CF-Connecting-IP": "203.0.113.1", "User-Agent": "test",
    },
  }), env);
  assert.equal(resp.status, 303);
  const cookies = resp.headers.getSetCookie().join("\n");
  assert.match(cookies, /vyline_gate=[0-9a-f]{64};[^]*Max-Age=604800/);
  assert.match(cookies, /vyline_trust=[0-9a-f]{64};[^]*Max-Age=7776000/);
  assert.ok(!cookies.includes(`vyline_trust=${TRUST};`), "trust must rotate");
  for (const key of store.keys()) {
    assert.ok(!key.includes(SESS) && !key.includes(TRUST),
      `plaintext token in KV key: ${key}`);
  }
});

test("failures use Durable Object counters, write no KV counters or logs, then lock out", async () => {
  stubFetch();
  const { env, puts } = makeEnv();
  // Pre-seed the DO past the refractory delay by clearing it between
  // attempts, simulating an attacker waiting out each delay.
  for (let i = 0; i < 5; i++) {
    const resp = await worker.fetch(gateForm("wrong", "203.0.113.9"), env);
    assert.equal(resp.status, 401);
    env.GATE_COUNTER.storage.delete("delay:203.0.113.9");
  }
  const blocked = await worker.fetch(gateForm("test-password", "203.0.113.9"), env);
  assert.equal(blocked.status, 429);
  assert.equal(puts.filter((p) =>
    /^(log|fail|delay|lock):/.test(p.k)).length, 0, "KV counter/log write found");
});

test("missing secrets and missing counter binding fail closed for login", async () => {
  stubFetch();
  for (const overrides of [
    { TOTP_SECRET: "" }, { TURNSTILE_SECRET: "" }, { GATE_COUNTER: undefined },
  ]) {
    const { env } = makeEnv(overrides);
    const resp = await worker.fetch(gateForm("test-password", "203.0.113.5"), env);
    assert.notEqual(resp.status, 303);
  }
  // Existing sessions still relay when the counter binding is gone.
  const { env } = makeEnv({ GATE_COUNTER: undefined });
  const resp = await worker.fetch(authedRequest("/api/line/chats"), env);
  assert.equal(resp.status, 200);
});

function totpCode() {
  return new OTPAuth.TOTP({
    secret: OTPAuth.Secret.fromBase32("JBSWY3DPEHPK3PXP"),
    digits: 6, period: 30, algorithm: "SHA1",
  }).generate();
}

function totpForm(code, ip = "203.0.113.1", ua = "test") {
  const form = new FormData();
  form.set("code", code);
  return new Request("https://gate.example/__totp", {
    method: "POST", body: form,
    headers: {
      Cookie: `vyline_pending=${PENDING}`,
      "CF-Connecting-IP": ip, "User-Agent": ua,
    },
  });
}

test("TOTP success issues hashed trust+session; same code cannot be replayed", async () => {
  stubFetch();
  const { env, store } = makeEnv();
  const code = totpCode();
  const resp = await worker.fetch(totpForm(code), env);
  assert.equal(resp.status, 303);
  for (const key of store.keys()) {
    assert.ok(!key.includes(PENDING), `plaintext pending token in KV key: ${key}`);
  }
  // New pending login, same code: replay must be rejected.
  store.set(`pending:${sha(PENDING)}`, JSON.stringify({
    created: Date.now(), ip: "203.0.113.1", ua: "test",
  }));
  const replay = await worker.fetch(totpForm(code), env);
  assert.equal(replay.status, 401);
});

test("pending login is bound to IP and browser", async () => {
  stubFetch();
  const { env } = makeEnv();
  const resp = await worker.fetch(totpForm(totpCode(), "198.51.100.7"), env);
  assert.equal(resp.status, 401);
});

test("gate assertion: only self-pairing path, only with trust, verifiable JWT", async () => {
  stubFetch();
  const { publicKey, privateKey } = await generateKeyPair("EdDSA", { extractable: true });
  const privateJwk = await exportJWK(privateKey);
  privateJwk.kid = "test-key";
  const { env } = makeEnv({
    GATE_ASSERTION_PRIVATE_KEY: JSON.stringify(privateJwk),
  });
  const resp = await worker.fetch(new Request(
    "https://gate.example/api/auth/subdevices/self-pairing", {
      method: "POST",
      body: "{}",
      headers: {
        Cookie: `vyline_gate=${SESS}; vyline_trust=${TRUST}`,
        "CF-Connecting-IP": "203.0.113.1", "User-Agent": "test",
        "x-vyline-gate-assertion": "forged",
      },
    }), env);
  assert.equal(resp.status, 200);
  const assertion = fetchCalls[0].headers.get("x-vyline-gate-assertion");
  assert.ok(assertion && assertion !== "forged");
  const { payload } = await jwtVerify(assertion, publicKey, {
    issuer: "vyline-gate", audience: "vyline",
  });
  assert.equal(payload.trusted, true);
  assert.ok(payload.exp - payload.iat <= 300);

  // Without trust cookie: no assertion.
  fetchCalls = [];
  await worker.fetch(new Request(
    "https://gate.example/api/auth/subdevices/self-pairing", {
      method: "POST", body: "{}",
      headers: {
        Cookie: `vyline_gate=${SESS}`,
        "CF-Connecting-IP": "203.0.113.1", "User-Agent": "test",
      },
    }), env);
  assert.equal(fetchCalls[0].headers.get("x-vyline-gate-assertion"), null);
});

test("devices page requires session+trust; revocation and logout work", async () => {
  stubFetch();
  const { env, store } = makeEnv();
  const otherTrust = "d".repeat(64);
  store.set(`trust:${sha(otherTrust)}`, JSON.stringify({
    created: Date.now(), ip: "198.51.100.1", ua: "other",
  }));
  // Session without trust: gate page, no list.
  let resp = await worker.fetch(new Request("https://gate.example/__devices", {
    headers: {
      Cookie: `vyline_gate=${SESS}`,
      "CF-Connecting-IP": "203.0.113.1", "User-Agent": "test",
    },
  }), env);
  assert.match(await resp.text(), /合言葉/);

  resp = await worker.fetch(authedRequest("/__devices"), env);
  const html = await resp.text();
  assert.match(html, /端末の管理/);
  assert.ok(!html.includes(otherTrust), "token rendered in devices page");
  assert.ok(!html.includes(TRUST), "token rendered in devices page");

  const otherId = sha(`trust:${sha(otherTrust)}`).slice(0, 16);
  const form = new FormData();
  form.set("kind", "trust");
  form.set("id", otherId);
  resp = await worker.fetch(new Request("https://gate.example/__devices/revoke", {
    method: "POST", body: form,
    headers: {
      Cookie: `vyline_gate=${SESS}; vyline_trust=${TRUST}`,
      Origin: "https://gate.example",
      "CF-Connecting-IP": "203.0.113.1", "User-Agent": "test",
    },
  }), env);
  assert.equal(resp.status, 303);
  assert.ok(!store.has(`trust:${sha(otherTrust)}`), "revoked trust still present");

  // Cross-origin revoke is refused.
  const form2 = new FormData();
  form2.set("kind", "trust");
  form2.set("id", sha(`trust:${sha(TRUST)}`).slice(0, 16));
  resp = await worker.fetch(new Request("https://gate.example/__devices/revoke", {
    method: "POST", body: form2,
    headers: {
      Cookie: `vyline_gate=${SESS}; vyline_trust=${TRUST}`,
      Origin: "https://evil.example",
      "CF-Connecting-IP": "203.0.113.1", "User-Agent": "test",
    },
  }), env);
  assert.equal(resp.status, 403);
  assert.ok(store.has(`trust:${sha(TRUST)}`));

  // Logout revokes the session.
  resp = await worker.fetch(new Request("https://gate.example/__logout", {
    method: "POST", body: new FormData(),
    headers: {
      Cookie: `vyline_gate=${SESS}; vyline_trust=${TRUST}`,
      Origin: "https://gate.example",
      "CF-Connecting-IP": "203.0.113.1", "User-Agent": "test",
    },
  }), env);
  assert.equal(resp.status, 303);
  assert.ok(!store.has(`sess:${sha(SESS)}`));
});

test("Cloudflare Access JWT bypasses legacy gate and is forwarded only to self-pairing", async () => {
  const { generateKeyPair: genRsa, exportJWK: expJwk, SignJWT: Sign } =
    await import("jose");
  const { publicKey, privateKey } = await genRsa("RS256", { extractable: true });
  const publicJwk = await expJwk(publicKey);
  publicJwk.kid = "access-test-key";
  publicJwk.alg = "RS256";
  const team = "https://example.cloudflareaccess.com";
  const makeToken = (aud) => new Sign({ email: "owner@example.com" })
    .setProtectedHeader({ alg: "RS256", kid: "access-test-key" })
    .setIssuer(team).setAudience(aud).setSubject("user-1")
    .setIssuedAt().setExpirationTime("1h").sign(privateKey);
  const token = await makeToken("test-aud");
  fetchCalls = [];
  globalThis.fetch = async (input, init) => {
    const req = input instanceof Request ? input : new Request(input, init);
    if (req.url === `${team}/cdn-cgi/access/certs`) {
      return Response.json({ keys: [publicJwk] });
    }
    fetchCalls.push(req);
    return new Response("origin-ok", { status: 200 });
  };
  const { env } = makeEnv({ ACCESS_TEAM_DOMAIN: team, ACCESS_AUD: "test-aud" });

  // No gate session at all: Access alone relays.
  let resp = await worker.fetch(new Request("https://gate.example/api/line/chats", {
    headers: { "cf-access-jwt-assertion": token, "CF-Connecting-IP": "203.0.113.1" },
  }), env);
  assert.equal(resp.status, 200);
  assert.equal(fetchCalls[0].headers.get("cf-access-jwt-assertion"), null,
    "Access JWT must not be forwarded to ordinary paths");

  fetchCalls = [];
  resp = await worker.fetch(new Request(
    "https://gate.example/api/auth/subdevices/self-pairing", {
      method: "POST", body: "{}",
      headers: { "cf-access-jwt-assertion": token, "CF-Connecting-IP": "203.0.113.1" },
    }), env);
  assert.equal(resp.status, 200);
  assert.equal(fetchCalls[0].headers.get("cf-access-jwt-assertion"), token);

  // Wrong audience: falls back to the legacy gate page in coexist mode.
  const wrongAud = await makeToken("other-aud");
  resp = await worker.fetch(new Request("https://gate.example/", {
    headers: { "cf-access-jwt-assertion": wrongAud, "CF-Connecting-IP": "203.0.113.1" },
  }), env);
  assert.match(await resp.text(), /合言葉/);

  // Access-only cutover: no legacy gate page.
  const { env: accessOnlyEnv } = makeEnv({
    ACCESS_TEAM_DOMAIN: team, ACCESS_AUD: "test-aud", ACCESS_MODE: "access-only",
  });
  resp = await worker.fetch(new Request("https://gate.example/", {
    headers: { "CF-Connecting-IP": "203.0.113.1" },
  }), accessOnlyEnv);
  assert.equal(resp.status, 403);
});

test("forged, quoted, duplicated, or malformed gate cookies never relay", async () => {
  stubFetch();
  const { env } = makeEnv();
  const cases = [
    `vyline_gate=${"d".repeat(64)}`, // well-formed but unknown token
    `vyline_gate="${SESS}"`, // quoted form must not be unwrapped
    `vyline_gate=${"d".repeat(64)}; vyline_gate=${SESS}`, // first wins: forged
    `vyline_gate=${SESS.toUpperCase()}`, // shape check is lowercase hex only
    `vyline_gate=${SESS}extra`,
    `vyline_gate=%zz`,
    `xvyline_gate=${SESS}`,
  ];
  for (const cookie of cases) {
    fetchCalls = [];
    const resp = await worker.fetch(new Request("https://gate.example/", {
      headers: { Cookie: cookie, "CF-Connecting-IP": "203.0.113.3" },
    }), env);
    assert.match(await resp.text(), /合言葉/, `cookie must not authenticate: ${cookie}`);
    assert.equal(fetchCalls.length, 0, `no relay for: ${cookie}`);
  }
});

test("password check rejects wrong length and near-miss, accepts exact", async () => {
  stubFetch();
  const { env } = makeEnv();
  for (const [i, pw] of ["x", "test-passwor", "test-passwordx", "test-passwore", ""].entries()) {
    const resp = await worker.fetch(gateForm(pw, `203.0.113.${20 + i}`), env);
    assert.ok(!resp.headers.get("set-cookie")?.includes("vyline_gate=") ||
      resp.headers.get("set-cookie").includes("Max-Age=0"),
      `wrong password must not issue a session: ${JSON.stringify(pw)}`);
  }
  // Correct password from a trusted device issues a session cookie with
  // the hardened attributes (serialized by the cookie library).
  const resp = await worker.fetch(new Request("https://gate.example/__gate", {
    method: "POST",
    body: (() => { const f = new FormData(); f.set("password", "test-password"); return f; })(),
    headers: {
      Cookie: `vyline_trust=${TRUST}`,
      "CF-Connecting-IP": "203.0.113.30", "User-Agent": "test",
    },
  }), env);
  const setCookie = resp.headers.get("set-cookie") || "";
  assert.match(setCookie, /vyline_gate=[0-9a-f]{64}/);
  assert.match(setCookie, /HttpOnly/);
  assert.match(setCookie, /Secure/);
  assert.match(setCookie, /SameSite=Lax/);
  assert.match(setCookie, /Max-Age=604800/);
  assert.match(setCookie, /Path=\//);
});

test("malformed form, counter failure, and Turnstile outage fail closed, not 500", async () => {
  stubFetch();
  const { env } = makeEnv();
  // Non-form body to the gate endpoint: must be a clean rejection.
  let resp = await worker.fetch(new Request("https://gate.example/__gate", {
    method: "POST", body: "not-a-form",
    headers: { "content-type": "text/plain", "CF-Connecting-IP": "203.0.113.40" },
  }), env);
  assert.equal(resp.status, 400);
  assert.ok(!/vyline/i.test(await resp.text()));

  // Durable Object stub throwing: login must fail closed with 503.
  const brokenCounter = makeEnv({
    GATE_COUNTER: {
      idFromName: () => "gate",
      get: () => ({ fetch: async () => { throw new Error("DO down"); } }),
    },
  }).env;
  resp = await worker.fetch(gateForm("test-password", "203.0.113.41"), brokenCounter);
  assert.equal(resp.status, 503);
  assert.ok(!resp.headers.get("set-cookie")?.includes("vyline_gate="));

  // Turnstile verification endpoint unreachable: reject, never throw,
  // and never evaluate the password into a session.
  const turnstileEnv = makeEnv({
    GATE_COUNTER: {
      idFromName: () => "gate",
      get: () => ({
        fetch: async () => Response.json({
          ok: true, blocked: false, turnstileRequired: true, reserved: true,
        }),
      }),
    },
  }).env;
  globalThis.fetch = async () => { throw new Error("network down"); };
  resp = await worker.fetch(gateForm("test-password", "203.0.113.42"), turnstileEnv);
  assert.equal(resp.status, 401);
  assert.ok(!resp.headers.get("set-cookie")?.includes("vyline_gate="));
});

test("devices page lists and can revoke beyond the first 100 KV keys", async () => {
  stubFetch();
  const { env, store } = makeEnv();
  for (let i = 0; i < 105; i++) {
    store.set(`sess:${sha(`extra-${i}`)}`,
      JSON.stringify({ created: Date.now() - i, ip: "203.0.113.1", ua: "test" }));
  }
  const resp = await worker.fetch(authedRequest("/__devices"), env);
  assert.equal(resp.status, 200);
  const html = await resp.text();
  const rows = html.match(/action="\/__devices\/revoke"/g) || [];
  // 106 sessions (own + 105) + 1 trust entry.
  assert.equal(rows.length, 107);
});

// ---------------------------------------------------------------------------
// Latent-root-cause sweep (2026-12-27): parallel lockout bypass, DO
// read-modify-write races, origin pinning, huge form bodies, KV failure
// fail-open, relay header/cookie sanitization, cross-origin credential
// POSTs, WebSocket origin, redirect caching, rotation proliferation.
// ---------------------------------------------------------------------------

test("parallel wrong passwords cannot bypass per-IP lockout or global cap", async () => {
  stubFetch();
  const { env } = makeEnv();
  const res = await Promise.all(
    Array.from({ length: 12 }, () => worker.fetch(gateForm("wrong", "203.0.113.60"), env)));
  const evaluated = res.filter((r) => r.status === 401).length;
  assert.ok(evaluated <= 3, `12 parallel guesses: ${evaluated} evaluated, want <= 3`);
  assert.equal(res.filter((r) => r.status === 429).length, 12 - evaluated);

  // Distributed parallel batch: global in-flight cap bounds evaluation.
  const dist = makeEnv();
  const res2 = await Promise.all(
    Array.from({ length: 40 }, (_, i) =>
      worker.fetch(gateForm("wrong", `198.51.100.${i + 1}`), dist.env)));
  const evaluated2 = res2.filter((r) => r.status === 401).length;
  assert.ok(evaluated2 <= 30, `40 distributed guesses: ${evaluated2} evaluated, want <= 30`);
});

test("counter mutations are serialized: TOTP claim and failure counts cannot race", async () => {
  const m = new Map();
  let chain = Promise.resolve();
  const slow = new GateCounter({
    storage: {
      async get(k) { await new Promise((r) => setTimeout(r, 10)); return m.get(k); },
      async put(k, v) { await new Promise((r) => setTimeout(r, 10)); m.set(k, v); },
      async delete(k) { m.delete(k); },
    },
    blockConcurrencyWhile(fn) {
      const run = chain.then(fn, fn);
      chain = run.catch(() => {});
      return run;
    },
  });
  const claim = (counter) => slow.fetch(new Request("https://gate-counter.internal/", {
    method: "POST", body: JSON.stringify({ action: "claim-totp", counter }),
  })).then((r) => r.json());
  const claims = await Promise.all([claim(424242), claim(424242)]);
  assert.equal(claims.filter((c) => c.claimed).length, 1,
    "same TOTP counter claimed twice in parallel");

  const fail = () => slow.fetch(new Request("https://gate-counter.internal/", {
    method: "POST", body: JSON.stringify({ action: "failure", ip: "203.0.113.61" }),
  })).then((r) => r.json());
  const fails = await Promise.all(Array.from({ length: 5 }, fail));
  assert.deepEqual(fails.map((f) => f.count).sort(), [1, 2, 3, 4, 5],
    "parallel failure increments were lost");
  assert.ok(m.get("lock:203.0.113.61"), "5 parallel failures must lock");
  assert.equal(m.get("fail:global")?.count, 5);
});

test("credential attempts per IP are capped per hour even when password is correct", async () => {
  stubFetch();
  const { env } = makeEnv();
  // Correct password without trust issues a pending login each time;
  // unbounded issuance would burn the daily KV write quota.
  for (let i = 0; i < 20; i++) {
    const resp = await worker.fetch(gateForm("test-password", "203.0.113.62"), env);
    assert.equal(resp.status, 303, `attempt ${i + 1}`);
  }
  const over = await worker.fetch(gateForm("test-password", "203.0.113.62"), env);
  assert.equal(over.status, 429, "21st credential attempt within an hour must be capped");
});

test("relay origin is pinned to a Quick Tunnel host; poisoned KV origin never relays", async () => {
  stubFetch();
  for (const origin of [
    "https://evil.example",
    "https://origin-xyz.trycloudflare.com.evil.example",
    "https://eviltrycloudflare.com",
    "https://api.trycloudflare.com",
    "https://trycloudflare.com",
    "http://origin-xyz.trycloudflare.com",
    "https://origin-xyz.trycloudflare.com:8443",
    "https://user:pass@origin-xyz.trycloudflare.com",
    "https://origin-xyz.trycloudflare.com/path",
    "https://origin-xyz.trycloudflare.com/?q=1",
    "https://origin-xyz.trycloudflare.com#frag",
    "https://origin_xyz.trycloudflare.com",
    " https://origin-xyz.trycloudflare.com ",
  ]) {
    const { env, store } = makeEnv();
    store.set("origin", origin);
    fetchCalls = [];
    const resp = await worker.fetch(authedRequest("/api/line/chats"), env);
    assert.equal(fetchCalls.length, 0, `poisoned origin relayed: ${origin}`);
    assert.equal(resp.status, 503, `poisoned origin: ${origin}`);
    assert.ok(!/vyline/i.test(await resp.text()));
  }
  // The exact form the phone script writes (optional trailing slash) works.
  const { env, store } = makeEnv();
  store.set("origin", "https://origin-xyz.trycloudflare.com/");
  fetchCalls = [];
  const resp = await worker.fetch(authedRequest("/api/line/chats"), env);
  assert.equal(resp.status, 200);
  assert.equal(fetchCalls[0].url, `${ORIGIN}/api/line/chats`);
});

test("huge credential form bodies are rejected before parsing", async () => {
  stubFetch();
  const { env } = makeEnv();
  let resp = await worker.fetch(new Request("https://gate.example/__gate", {
    method: "POST", body: "password=" + "x".repeat(200000),
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      "CF-Connecting-IP": "203.0.113.63", "User-Agent": "test",
    },
  }), env);
  assert.equal(resp.status, 413);
  assert.ok(!resp.headers.get("set-cookie")?.includes("vyline_gate="));

  // Chunked / no Content-Length must be capped while streaming too.
  const big = "password=" + "y".repeat(200000);
  resp = await worker.fetch(new Request("https://gate.example/__gate", {
    method: "POST",
    body: new ReadableStream({
      pull(controller) {
        if (this.sent) {
          controller.close();
        } else {
          this.sent = true;
          controller.enqueue(new TextEncoder().encode(big));
        }
      },
    }),
    duplex: "half",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      "CF-Connecting-IP": "203.0.113.64", "User-Agent": "test",
    },
  }), env);
  assert.equal(resp.status, 413);
});

test("KV failure fails closed with a generic 503, never an unhandled error", async () => {
  stubFetch();
  const { env } = makeEnv();
  env.ORIGIN_KV.get = async () => { throw new Error("kv down"); };
  const resp = await worker.fetch(authedRequest("/api/line/chats"), env);
  assert.equal(resp.status, 503);
  assert.ok(!/vyline/i.test(await resp.text()));
  assert.equal(fetchCalls.length, 0);
  assert.equal(resp.headers.get("cache-control"), "no-store");
});

test("relay response cannot leak origin host or overwrite gate cookies", async () => {
  const { env } = makeEnv();
  fetchCalls = [];
  globalThis.fetch = async (input, init) => {
    const req = input instanceof Request ? input : new Request(input, init);
    fetchCalls.push(req);
    const headers = new Headers({
      Location: "https://origin-xyz.trycloudflare.com/next?x=1",
    });
    headers.append("Set-Cookie", "vyline_gate=evil; Path=/");
    headers.append("Set-Cookie", "Vyline_Trust=evil; Path=/");
    headers.append("Set-Cookie", "app=1; Domain=slimy-avatar935.workers.dev; Path=/");
    headers.append("Set-Cookie", "app2=keep; Path=/; HttpOnly");
    return new Response("ok", { status: 302, headers });
  };
  const resp = await worker.fetch(authedRequest("/api/line/chats"), env);
  assert.equal(resp.status, 302);
  assert.equal(resp.headers.get("location"), "https://gate.example/next?x=1");
  const cookies = resp.headers.getSetCookie().join("\n");
  assert.ok(!/vyline_gate=evil/i.test(cookies), "origin overwrote gate session cookie");
  assert.ok(!/vyline_trust=evil/i.test(cookies), "origin overwrote trust cookie");
  assert.ok(!/Domain=/i.test(cookies), "relayed cookie kept a Domain attribute");
  assert.match(cookies, /app=1/);
  assert.match(cookies, /app2=keep/);
});

test("spoofable forwarding headers and embedded gate tokens never reach origin", async () => {
  stubFetch();
  const { env } = makeEnv();
  const resp = await worker.fetch(new Request("https://gate.example/api/line/chats", {
    headers: {
      Cookie: `vyline_gate=${SESS}; app=1, vyline_trust=${TRUST}; ` +
        `other="x vyline_pending=${PENDING}"; clean=keep-me`,
      "CF-Connecting-IP": "203.0.113.1", "User-Agent": "test",
      "x-vyline-local-request": "1",
      "x-forwarded-for": "127.0.0.1",
      "x-forwarded-host": "evil.example",
      "x-original-url": "/admin",
      "x-rewrite-url": "/admin",
      forwarded: "for=127.0.0.1",
      "x-real-ip": "127.0.0.1",
      "true-client-ip": "127.0.0.1",
    },
  }), env);
  assert.equal(resp.status, 200);
  const sent = fetchCalls[0];
  for (const name of ["x-vyline-local-request", "x-forwarded-for", "x-original-url",
    "x-rewrite-url", "forwarded", "x-real-ip", "true-client-ip"]) {
    assert.equal(sent.headers.get(name), null, `${name} forwarded to origin`);
  }
  // x-forwarded-host, if present at all, must be the gate host we set.
  const xfh = sent.headers.get("x-forwarded-host");
  assert.ok(xfh === null || xfh === "gate.example", `x-forwarded-host=${xfh}`);
  const cookie = sent.headers.get("Cookie") || "";
  assert.ok(!cookie.includes(TRUST), "embedded trust token forwarded");
  assert.ok(!cookie.includes(PENDING), "embedded pending token forwarded");
  assert.ok(!cookie.includes(SESS), "session token forwarded");
  assert.ok(cookie.includes("clean=keep-me"), "clean app cookie must pass");
});

test("cross-origin credential POSTs are refused; same-origin login redirects are no-store", async () => {
  stubFetch();
  const { env, store } = makeEnv();
  const gatePost = (extra) => {
    const form = new FormData();
    form.set("password", "test-password");
    return new Request("https://gate.example/__gate", {
      method: "POST", body: form,
      headers: {
        Cookie: `vyline_trust=${TRUST}`,
        "CF-Connecting-IP": "203.0.113.1", "User-Agent": "test", ...extra,
      },
    });
  };
  let resp = await worker.fetch(gatePost({ Origin: "https://evil.example" }), env);
  assert.equal(resp.status, 403, "cross-origin password POST must be refused");
  assert.ok(!resp.headers.get("set-cookie")?.includes("vyline_gate="));
  resp = await worker.fetch(gatePost({ "Sec-Fetch-Site": "cross-site" }), env);
  assert.equal(resp.status, 403);

  // TOTP POST cross-origin: refused, pending login survives for the owner.
  const code = totpCode();
  const form = new FormData();
  form.set("code", code);
  resp = await worker.fetch(new Request("https://gate.example/__totp", {
    method: "POST", body: form,
    headers: {
      Cookie: `vyline_pending=${PENDING}`, Origin: "https://evil.example",
      "CF-Connecting-IP": "203.0.113.1", "User-Agent": "test",
    },
  }), env);
  assert.equal(resp.status, 403, "cross-origin TOTP POST must be refused");
  assert.ok(store.has(`pending:${sha(PENDING)}`), "pending must survive CSRF attempt");

  resp = await worker.fetch(gatePost({ Origin: "https://gate.example" }), env);
  assert.equal(resp.status, 303);
  assert.equal(resp.headers.get("cache-control"), "no-store");
  assert.equal(resp.headers.get("referrer-policy"), "no-referrer");
  assert.equal(resp.headers.get("x-robots-tag"), "noindex, nofollow");
});

test("cross-origin WebSocket upgrade is refused; same-origin upgrade relays without gate cookies", async () => {
  stubFetch();
  const { env } = makeEnv();
  let resp = await worker.fetch(authedRequest("/ws", {
    Upgrade: "websocket", Origin: "https://evil.example",
  }), env);
  assert.equal(resp.status, 403);
  assert.equal(fetchCalls.length, 0);
  resp = await worker.fetch(authedRequest("/ws", {
    Upgrade: "websocket", Origin: "https://gate.example",
  }), env);
  assert.equal(resp.status, 200);
  assert.equal(fetchCalls.length, 1);
  assert.ok(!(fetchCalls[0].headers.get("Cookie") || "").includes("vyline_gate="));
});

test("parallel rotation of one session mints a single replacement", async () => {
  stubFetch();
  const { env, store } = makeEnv();
  store.set(`sess:${sha(SESS)}`, JSON.stringify({
    created: Date.now() - 25 * 60 * 60 * 1000 - 12345,
    ip: "203.0.113.1", ua: "test",
  }));
  const res = await Promise.all(
    Array.from({ length: 5 }, () =>
      worker.fetch(authedRequest("/", { Accept: "text/html" }), env)));
  const tokens = res.map((r) =>
    (r.headers.get("set-cookie") || "").match(/vyline_gate=([0-9a-f]{64})/)?.[1]);
  assert.ok(tokens.every(Boolean), "every parallel request gets the rotated cookie");
  assert.equal(new Set(tokens).size, 1, "parallel rotation minted multiple sessions");
  const sessKeys = [...store.keys()].filter((k) => k.startsWith("sess:"));
  assert.equal(sessKeys.length, 2, "old grace key + one replacement only");
});

test("extra crafted paths, gate-path variants, methods, and self-pairing variants stay closed", async () => {
  stubFetch();
  const { env } = makeEnv();
  for (const path of [
    "/%2e%2e%5cevil.example/steal",
    "/..%2fevil.example/steal",
    "/%c0%af%2fevil.example/steal",
    "/@evil.example/steal",
    "/%09%2fevil.example/steal",
    "/api/%2e%2e/%2e%2e/admin",
    "/%e2%88%95%2fevil.example/steal",
  ]) {
    fetchCalls = [];
    const resp = await worker.fetch(authedRequest(path), env);
    for (const req of fetchCalls) {
      assert.equal(new URL(req.url).host, "origin-xyz.trycloudflare.com", path);
    }
    assert.ok(resp.status === 200 || resp.status === 400, path);
  }
  // Gate endpoint spelling variants must not authenticate or relay.
  for (const path of ["/__gate/", "/__GATE", "/%5f%5fgate", "/__gate%2f", "/__totp/"]) {
    fetchCalls = [];
    const form = new FormData();
    form.set("password", "test-password");
    const resp = await worker.fetch(new Request(`https://gate.example${path}`, {
      method: "POST", body: form,
      headers: { "CF-Connecting-IP": "203.0.113.65", "User-Agent": "test" },
    }), env);
    assert.ok(!resp.headers.get("set-cookie")?.includes("vyline_gate="), path);
    assert.equal(fetchCalls.length, 0, path);
  }
  // Unauthenticated non-GET methods get the gate page, never a relay.
  for (const method of ["PUT", "DELETE", "PATCH", "OPTIONS"]) {
    fetchCalls = [];
    const resp = await worker.fetch(new Request("https://gate.example/api/line/chats", {
      method, headers: { "CF-Connecting-IP": "203.0.113.66" },
    }), env);
    assert.match(await resp.text(), /合言葉/, method);
    assert.equal(fetchCalls.length, 0, method);
  }
  // Self-pairing spelling variants carry no assertion (forged one stripped).
  for (const path of [
    "/api/auth/subdevices/self-pairing/",
    "/api/auth/subdevices/%73elf-pairing",
    "/api/auth/subdevices/self-pairing/extra",
  ]) {
    fetchCalls = [];
    const resp = await worker.fetch(new Request(`https://gate.example${path}`, {
      method: "POST", body: "{}",
      headers: {
        Cookie: `vyline_gate=${SESS}; vyline_trust=${TRUST}`,
        "CF-Connecting-IP": "203.0.113.1", "User-Agent": "test",
        "x-vyline-gate-assertion": "forged",
      },
    }), env);
    assert.equal(resp.status, 200, path);
    assert.equal(fetchCalls[0].headers.get("x-vyline-gate-assertion"), null, path);
  }
  // Gate page hardening headers.
  const resp = await worker.fetch(new Request("https://gate.example/", {
    headers: { "CF-Connecting-IP": "203.0.113.67" },
  }), env);
  assert.match(resp.headers.get("permissions-policy") || "", /camera=\(\)/);
  assert.equal(resp.headers.get("cross-origin-opener-policy"), "same-origin");
  assert.equal(resp.headers.get("cache-control"), "no-store");
});
