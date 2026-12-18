
/**
 * Boutique Ahlem: admin sign-in API.
 * Cloudflare Pages Function, served at /api (POST only).
 *
 * What it does:
 * - Keeps the admin account in Cloudflare KV.
 * - Stores the password as a salted PBKDF2 hash.
 * - Signs the owner in with a secure session cookie.
 * - Lets the owner change the password.
 * - Lets the owner reset a forgotten password using the private setup key.
 *
 * Required Cloudflare settings:
 * KV binding: ADMIN_KV
 * Secret: ADMIN_SETUP_KEY
 * Secret: SESSION_SECRET
 *
 * Actions:
 * status
 * setup
 * login
 * logout
 * change
 * reset
 */

const ITERATIONS = 100000;
const COOKIE = "ba_session";
const SHORT_SESSION_MS = 12 * 60 * 60 * 1000;
const LONG_SESSION_MS = 30 * 24 * 60 * 60 * 1000;
const MAX_FAILS = 10;
const FAIL_WINDOW_S = 15 * 60;

const enc = new TextEncoder();
const dec = new TextDecoder();

/* ---------- small helpers ---------- */

const b64 = (buf) => {
  let s = "";
  for (const x of new Uint8Array(buf)) {
    s += String.fromCharCode(x);
  }
  return btoa(s);
};

const unb64 = (s) =>
  Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

const b64u = (buf) =>
  b64(buf).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

const unb64u = (s) =>
  unb64(
    s.replace(/-/g, "+").replace(/_/g, "/") +
    "=".repeat((4 - (s.length % 4)) % 4)
  );

const randomB64 = (n) =>
  b64(crypto.getRandomValues(new Uint8Array(n)));

const normId = (s) =>
  String(s || "").trim().toLowerCase().replace(/[\s-]/g, "");

function same(a, b) {
  a = String(a);
  b = String(b);

  if (a.length !== b.length) return false;

  let d = 0;

  for (let i = 0; i < a.length; i++) {
    d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }

  return d === 0;
}

function json(data, status = 200, extraHeaders) {
  const h = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
  });

  if (extraHeaders) {
    for (const [k, v] of extraHeaders) {
      h.append(k, v);
    }
  }

  return new Response(JSON.stringify(data), {
    status,
    headers: h,
  });
}

const fail = (message, status = 400, field) =>
  json({ error: message, field }, status);

/* ---------- password hashing ---------- */

async function pbkdf2(password, saltB64, iterations) {
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      hash: "SHA-256",
      salt: unb64(saltB64),
      iterations,
    },
    key,
    256
  );

  return b64(bits);
}

async function makeCred(login, password) {
  const salt = randomB64(16);

  return {
    login,
    salt,
    iter: ITERATIONS,
    hash: await pbkdf2(password, salt, ITERATIONS),
    v: randomB64(9),
  };
}

function passwordProblem(password, login) {
  if (typeof password !== "string" || password.length < 8) {
    return "Use at least 8 characters.";
  }

  if (password.length > 200) {
    return "That password is too long.";
  }

  if (!/[A-Za-z]/.test(password) || !/\d/.test(password)) {
    return "Include at least one letter and one number.";
  }

  if (login && normId(password) === normId(login)) {
    return "The password must be different from your email or phone.";
  }

  return null;
}

function loginProblem(login) {
  const n = normId(login);

  if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(n) && n.length <= 120) {
    return null;
  }

  if (/^\+?\d{8,15}$/.test(n)) {
    return null;
  }

  return "Enter a valid email address or phone number.";
}

/* ---------- signed session cookie ---------- */

const hmacKey = (secret) =>
  crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );

async function signToken(secret, payload) {
  const body = b64u(enc.encode(JSON.stringify(payload)));

  const sig = b64u(
    await crypto.subtle.sign(
      "HMAC",
      await hmacKey(secret),
      enc.encode(body)
    )
  );

  return body + "." + sig;
}

async function readToken(secret, token) {
  const [body, sig] = String(token || "").split(".");

  if (!body || !sig) return null;

  try {
    const ok = await crypto.subtle.verify(
      "HMAC",
      await hmacKey(secret),
      unb64u(sig),
      enc.encode(body)
    );

    if (!ok) return null;

    const p = JSON.parse(dec.decode(unb64u(body)));

    return p && p.exp > Date.now() ? p : null;
  } catch {
    return null;
  }
}

function cookieValue(request) {
  const m = /(?:^|;\s*)ba_session=([^;]+)/.exec(
    request.headers.get("Cookie") || ""
  );

  return m ? m[1] : "";
}

async function sessionCookie(env, cred, remember) {
  const ms = remember ? LONG_SESSION_MS : SHORT_SESSION_MS;

  const token = await signToken(env.SESSION_SECRET, {
    v: cred.v,
    exp: Date.now() + ms,
  });

  let c = `${COOKIE}=${token}; Path=/api; HttpOnly; Secure; SameSite=Strict`;

  if (remember) {
    c += `; Max-Age=${Math.floor(ms / 1000)}`;
  }

  return ["Set-Cookie", c];
}

const clearCookie = [
  "Set-Cookie",
  `${COOKIE}=; Path=/api; HttpOnly; Secure; SameSite=Strict; Max-Age=0`,
];

async function currentSession(request, env, cred) {
  if (!cred) return null;

  const p = await readToken(
    env.SESSION_SECRET,
    cookieValue(request)
  );

  return p && p.v === cred.v ? p : null;
}

/* ---------- attempt limiter ---------- */

async function tooMany(env, ip, bucket) {
  return Number(
    (await env.ADMIN_KV.get(`rl:${bucket}:${ip}`)) || 0
  ) >= MAX_FAILS;
}

async function addFail(env, ip, bucket) {
  const k = `rl:${bucket}:${ip}`;

  const n = Number(
    (await env.ADMIN_KV.get(k)) || 0
  ) + 1;

  await env.ADMIN_KV.put(k, String(n), {
    expirationTtl: FAIL_WINDOW_S,
  });
}

const clearFails = (env, ip, bucket) =>
  env.ADMIN_KV.delete(`rl:${bucket}:${ip}`);

/* ---------- handler ---------- */

export async function onRequest({ request, env }) {
  if (request.method !== "POST") {
    return fail("Use POST.", 405);
  }

  const origin = request.headers.get("Origin");

  if (origin && origin !== new URL(request.url).origin) {
    return fail("Forbidden.", 403);
  }

  if (
    !(request.headers.get("Content-Type") || "")
      .includes("application/json")
  ) {
    return fail("Unsupported request.", 415);
  }
const missing = [];

if (!env.ADMIN_KV) missing.push("ADMIN_KV");
if (!env.ADMIN_SETUP_KEY) missing.push("ADMIN_SETUP_KEY");
if (!env.SESSION_SECRET) missing.push("SESSION_SECRET");

if (missing.length) {
  return fail(
    "Missing configuration: " + missing.join(", "),
    500
  );
}
  

  let body;

  try {
    const text = await request.text();

    if (text.length > 4096) {
      return fail("Request too large.", 413);
    }

    body = JSON.parse(text);
  } catch {
    return fail("Invalid request.", 400);
  }

  const action = body && body.action;
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";

  const cred = await env.ADMIN_KV.get("admin", {
    type: "json",
  });

  const session = await currentSession(request, env, cred);

  if (action === "status") {
    return json({
      configured: !!cred,
      authenticated: !!session,
      login: session ? cred.login : undefined,
    });
  }

  if (action === "setup") {
    if (cred) {
      return fail("An admin account already exists.", 409);
    }

    if (await tooMany(env, ip, "key")) {
      return fail(
        "Too many attempts. Try again in 15 minutes.",
        429,
        "setupKey"
      );
    }

    if (!same(String(body.setupKey || ""), env.ADMIN_SETUP_KEY)) {
      await addFail(env, ip, "key");

      return fail(
        "The setup key is not correct.",
        401,
        "setupKey"
      );
    }

    const lp = loginProblem(body.login);

    if (lp) {
      return fail(lp, 400, "login");
    }

    const pp = passwordProblem(body.password, body.login);

    if (pp) {
      return fail(pp, 400, "password");
    }

    const created = await makeCred(
      String(body.login).trim(),
      body.password
    );

    await env.ADMIN_KV.put(
      "admin",
      JSON.stringify(created)
    );

    await clearFails(env, ip, "key");

    return json(
      { ok: true, login: created.login },
      200,
      [await sessionCookie(env, created, false)]
    );
  }

  if (action === "login") {
    if (!cred) {
      return fail("No admin account yet.", 409);
    }

    if (await tooMany(env, ip, "login")) {
      return fail(
        "Too many attempts. Try again in 15 minutes.",
        429,
        "password"
      );
    }

    let ok = false;

    try {
      const h = await pbkdf2(
        String(body.password || ""),
        cred.salt,
        cred.iter
      );

      ok =
        same(h, cred.hash) &&
        normId(body.login) === normId(cred.login);
    } catch {
      ok = false;
    }

    if (!ok) {
      await addFail(env, ip, "login");

      return fail(
        "Incorrect email, phone or password.",
        401,
        "password"
      );
    }

    await clearFails(env, ip, "login");

    return json(
      { ok: true, login: cred.login },
      200,
      [await sessionCookie(env, cred, !!body.remember)]
    );
  }

  if (action === "logout") {
    return json(
      { ok: true },
      200,
      [clearCookie]
    );
  }

  if (action === "change") {
    if (!session) {
      return fail("Please sign in again.", 401);
    }

    if (await tooMany(env, ip, "login")) {
      return fail(
        "Too many attempts. Try again in 15 minutes.",
        429,
        "current"
      );
    }

    let ok = false;

    try {
      ok = same(
        await pbkdf2(
          String(body.current || ""),
          cred.salt,
          cred.iter
        ),
        cred.hash
      );
    } catch {
      ok = false;
    }

    if (!ok) {
      await addFail(env, ip, "login");

      return fail(
        "Your current password is not correct.",
        401,
        "current"
      );
    }

    if (body.password === body.current) {
      return fail(
        "Choose a password different from the current one.",
        400,
        "password"
      );
    }

    const pp = passwordProblem(body.password, cred.login);

    if (pp) {
      return fail(pp, 400, "password");
    }

    const next = await makeCred(
      cred.login,
      body.password
    );

    await env.ADMIN_KV.put(
      "admin",
      JSON.stringify(next)
    );

    return json(
      { ok: true },
      200,
      [await sessionCookie(env, next, !!body.remember)]
    );
  }

  if (action === "reset") {
    if (!cred) {
      return fail("No admin account yet.", 409);
    }

    if (await tooMany(env, ip, "key")) {
      return fail(
        "Too many attempts. Try again in 15 minutes.",
        429,
        "setupKey"
      );
    }

    if (!same(String(body.setupKey || ""), env.ADMIN_SETUP_KEY)) {
      await addFail(env, ip, "key");

      return fail(
        "The setup key is not correct.",
        401,
        "setupKey"
      );
    }

    const pp = passwordProblem(body.password, cred.login);

    if (pp) {
      return fail(pp, 400, "password");
    }

    const next = await makeCred(
      cred.login,
      body.password
    );

    await env.ADMIN_KV.put(
      "admin",
      JSON.stringify(next)
    );

    await clearFails(env, ip, "key");
    await clearFails(env, ip, "login");

    return json(
      { ok: true, login: next.login },
      200,
      [await sessionCookie(env, next, false)]
    );
  }

  return fail("Unknown action.", 400);
}
