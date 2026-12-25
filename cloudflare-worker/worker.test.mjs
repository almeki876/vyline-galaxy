// Mechanical bypass tests for the Vyline gate Worker.
// Run: node --test worker.test.mjs
import test from "node:test";
import assert from "node:assert/strict";
import worker from "./worker.js";

const SESS = "a".repeat(64);
const TRUST = "b".repeat(64);
const PENDING = "c".repeat(64);
const ORIGIN = "https://origin-xyz.trycloudflare.com";

function makeEnv(overrides = {}) {
  const store = new Map([
    [`sess:${SESS}`, "{}"],
    [`trust:${TRUST}`, "{}"],
    [`pending:${PENDING}`, "{}"],
    ["origin", ORIGIN],
  ]);
  const puts = [];
  const env = {
    GATE_PASSWORD: "test-password",
    TOTP_SECRET: "JBSWY3DPEHPK3PXP",
    TURNSTILE_SECRET: "test-turnstile-secret",
    ORIGIN_KV: {
      async get(k) { return store.has(k) ? store.get(k) : null; },
      async put(k, v, opts) { puts.push({ k, opts }); store.set(k, v); },
      async delete(k) { store.delete(k); },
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
    fetchCalls.push(req);
    return new Response("origin-ok", { status: 200 });
  };
}

function authedRequest(path) {
  return new Request(`https://gate.example${path}`, {
    headers: {
      Cookie: `vyline_gate=${SESS}; vyline_trust=${TRUST}; ` +
        `vyline_pending=${PENDING}; vyline-subdevice-session=keep-me`,
      "CF-Connecting-IP": "203.0.113.1",
    },
  });
}

for (const path of [
  "//evil.example/steal",
  "///evil.example/steal",
  "/\\/evil.example/steal",
  "/%2f%2fevil.example/steal",
  "/%5cevil.example/steal",
  "/https://evil.example/steal",
]) {
  test(`relay never leaves origin host: ${path}`, async () => {
    stubFetch();
    const { env } = makeEnv();
    const resp = await worker.fetch(authedRequest(path), env);
    for (const req of fetchCalls) {
      assert.equal(new URL(req.url).host, "origin-xyz.trycloudflare.com",
        `relayed to ${req.url}`);
      const cookie = req.headers.get("Cookie") || "";
      assert.ok(!cookie.includes("vyline_gate="), "gate cookie leaked");
      assert.ok(!cookie.includes("vyline_trust="), "trust cookie leaked");
      assert.ok(!cookie.includes("vyline_pending="), "pending cookie leaked");
    }
    assert.ok(resp.status === 200 || resp.status === 400,
      `unexpected status ${resp.status}`);
  });
}

test("normal relay keeps subdevice cookie, strips gate cookies", async () => {
  stubFetch();
  const { env } = makeEnv();
  const resp = await worker.fetch(authedRequest("/api/line/chats?x=1"), env);
  assert.equal(resp.status, 200);
  assert.equal(fetchCalls.length, 1);
  assert.equal(fetchCalls[0].url, `${ORIGIN}/api/line/chats?x=1`);
  const cookie = fetchCalls[0].headers.get("Cookie") || "";
  assert.ok(cookie.includes("vyline-subdevice-session=keep-me"));
  assert.ok(!cookie.includes("vyline_gate="));
  assert.ok(!cookie.includes("vyline_trust="));
  assert.ok(!cookie.includes("vyline_pending="));
});

test("POST relay preserves method and body", async () => {
  stubFetch();
  const { env } = makeEnv();
  const req = new Request("https://gate.example/api/line/send", {
    method: "POST",
    body: JSON.stringify({ text: "hello" }),
    headers: {
      Cookie: `vyline_gate=${SESS}`,
      "Content-Type": "application/json",
      "CF-Connecting-IP": "203.0.113.1",
    },
  });
  const resp = await worker.fetch(req, env);
  assert.equal(resp.status, 200);
  assert.equal(fetchCalls[0].method, "POST");
  assert.equal(await fetchCalls[0].text(), JSON.stringify({ text: "hello" }));
});

test("unauthenticated request gets gate page, no relay", async () => {
  stubFetch();
  const { env } = makeEnv();
  const resp = await worker.fetch(
    new Request("https://gate.example/", {
      headers: { "CF-Connecting-IP": "203.0.113.2" },
    }), env);
  assert.equal(resp.status, 200);
  assert.match(await resp.text(), /合言葉/);
  assert.equal(fetchCalls.length, 0);
  assert.match(resp.headers.get("content-security-policy") || "",
    /frame-ancestors 'none'/);
});

test("locked-out access writes no KV log", async () => {
  stubFetch();
  const { env, store, puts } = makeEnv();
  store.set("lock:203.0.113.3",
    JSON.stringify({ until: Date.now() + 60000, level: 1 }));
  const form = new FormData();
  form.set("password", "wrong");
  const resp = await worker.fetch(new Request("https://gate.example/__gate", {
    method: "POST", body: form,
    headers: { "CF-Connecting-IP": "203.0.113.3" },
  }), env);
  assert.equal(resp.status, 429);
  assert.equal(puts.filter((p) => p.k.startsWith("log:")).length, 0);
});

test("gate logs carry an expiration TTL", async () => {
  stubFetch();
  const { env, puts } = makeEnv();
  const form = new FormData();
  form.set("password", "wrong");
  await worker.fetch(new Request("https://gate.example/__gate", {
    method: "POST", body: form,
    headers: { "CF-Connecting-IP": "203.0.113.4" },
  }), env);
  const logs = puts.filter((p) => p.k.startsWith("log:"));
  assert.ok(logs.length > 0);
  for (const log of logs) {
    assert.ok(log.opts?.expirationTtl > 0, "log without TTL");
  }
});

test("missing TOTP secret fails closed (no session issued)", async () => {
  stubFetch();
  const { env, store } = makeEnv({ TOTP_SECRET: "" });
  const form = new FormData();
  form.set("password", "test-password");
  const resp = await worker.fetch(new Request("https://gate.example/__gate", {
    method: "POST", body: form,
    headers: { "CF-Connecting-IP": "203.0.113.5" },
  }), env);
  assert.notEqual(resp.status, 303);
  assert.ok(![...store.keys()].some((k) => k.startsWith("sess:") && k !== `sess:${SESS}`));
});

test("missing Turnstile secret fails closed", async () => {
  stubFetch();
  const { env } = makeEnv({ TURNSTILE_SECRET: "" });
  const form = new FormData();
  form.set("password", "test-password");
  const resp = await worker.fetch(new Request("https://gate.example/__gate", {
    method: "POST", body: form,
    headers: { "CF-Connecting-IP": "203.0.113.6" },
  }), env);
  assert.notEqual(resp.status, 303);
});

test("TOTP page requires Turnstile after global failures", async () => {
  stubFetch();
  const { env, store } = makeEnv();
  store.set("fail:global", "30");
  const resp = await worker.fetch(new Request("https://gate.example/__totp", {
    headers: {
      Cookie: `vyline_pending=${PENDING}`,
      "CF-Connecting-IP": "203.0.113.7",
    },
  }), env);
  assert.match(await resp.text(), /cf-turnstile/);
});

test("gate pages carry no identifying marks", async () => {
  stubFetch();
  const { env, store } = makeEnv();
  const pages = [];
  // Password gate (unauthenticated).
  pages.push(await worker.fetch(new Request("https://gate.example/", {
    headers: { "CF-Connecting-IP": "203.0.113.8" },
  }), env));
  // TOTP page (pending login).
  pages.push(await worker.fetch(new Request("https://gate.example/__totp", {
    headers: {
      Cookie: `vyline_pending=${PENDING}`,
      "CF-Connecting-IP": "203.0.113.8",
    },
  }), env));
  // Waiting page (authenticated, no origin configured).
  store.delete("origin");
  pages.push(await worker.fetch(authedRequest("/"), env));
  for (const resp of pages) {
    const html = await resp.text();
    assert.ok(!/vyline/i.test(html), "identifying text in gate page");
    assert.match(html, /noindex/);
    assert.match(resp.headers.get("x-robots-tag") || "", /noindex/);
  }
});

test("favicon and robots are generic before authentication", async () => {
  stubFetch();
  const { env } = makeEnv();
  const favicon = await worker.fetch(
    new Request("https://gate.example/favicon.ico"), env);
  assert.equal(favicon.status, 204);
  const robots = await worker.fetch(
    new Request("https://gate.example/robots.txt"), env);
  assert.match(await robots.text(), /Disallow: \//);
  assert.equal(fetchCalls.length, 0);
});
