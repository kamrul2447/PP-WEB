const ADMIN_DEFAULT_ORIGIN = "https://ppadmin.netlify.app";
const TOKEN_TTL_SECONDS = 8 * 60 * 60;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_MAX_ATTEMPTS = 8;
const encoder = new TextEncoder();

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", ...headers },
  });
}
function fail(message, status = 400, headers = {}) { return json({ error: message }, status, headers); }
function clean(value, max = 500) { return typeof value === "string" ? value.trim().slice(0, max) : ""; }
function sameSecret(a, b) {
  const left = encoder.encode(String(a || "")), right = encoder.encode(String(b || ""));
  let diff = left.length ^ right.length;
  for (let i = 0; i < Math.max(left.length, right.length); i++) diff |= (left[i] || 0) ^ (right[i] || 0);
  return diff === 0;
}
function deviceIdValid(value) { return /^[a-f0-9]{32}$/i.test(String(value || "")); }
function httpsUrl(value) {
  try { const url = new URL(clean(value, 2000)); return url.protocol === "https:" ? url.toString() : ""; }
  catch { return ""; }
}
function base64url(bytes) {
  let value = "";
  for (const byte of bytes) value += String.fromCharCode(byte);
  return btoa(value).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}
function unbase64url(value) {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(normalized + "=".repeat((4 - normalized.length % 4) % 4));
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}
async function signingKey(env) {
  const secret = clean(env.AUTH_SECRET, 500);
  if (secret.length < 32) throw new Error("AUTH_SECRET must contain at least 32 characters.");
  return crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}
async function createToken(env) {
  const payload = base64url(encoder.encode(JSON.stringify({
    role: "admin",
    exp: Math.floor(Date.now() / 1000) + TOKEN_TTL_SECONDS,
    nonce: base64url(crypto.getRandomValues(new Uint8Array(12))),
  })));
  const signature = await crypto.subtle.sign("HMAC", await signingKey(env), encoder.encode(payload));
  return payload + "." + base64url(new Uint8Array(signature));
}
async function adminAuthenticated(request, env) {
  const parts = (request.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "").split(".");
  if (parts.length !== 2 || !parts[0] || !parts[1]) return false;
  try {
    const valid = await crypto.subtle.verify("HMAC", await signingKey(env), unbase64url(parts[1]), encoder.encode(parts[0]));
    if (!valid) return false;
    const payload = JSON.parse(new TextDecoder().decode(unbase64url(parts[0])));
    return payload.role === "admin" && Number(payload.exp) > Math.floor(Date.now() / 1000);
  } catch { return false; }
}
function appAuthenticated(request, env) {
  const expected = clean(env.APP_API_KEY, 500);
  return expected.length >= 24 && sameSecret(expected, request.headers.get("X-App-Key"));
}
function corsHeaders(request, env) {
  const origin = request.headers.get("Origin");
  const allowed = clean(env.ADMIN_ORIGIN, 300) || ADMIN_DEFAULT_ORIGIN;
  if (origin && origin !== allowed) return null;
  const headers = { Vary: "Origin" };
  if (origin === allowed) {
    headers["Access-Control-Allow-Origin"] = allowed;
    headers["Access-Control-Allow-Methods"] = "GET,POST,PUT,OPTIONS";
    headers["Access-Control-Allow-Headers"] = "Content-Type,Authorization";
    headers["Access-Control-Max-Age"] = "600";
  }
  return headers;
}
function apiPath(url) {
  const path = url.pathname.replace(/\/+$/, "") || "/";
  return path.startsWith("/api/") ? path.slice(4) : path === "/api" ? "/" : path;
}
async function bodyJson(request) {
  const raw = await request.text();
  if (encoder.encode(raw).length > 1000000) throw Object.assign(new Error("Request body is too large."), { status: 413 });
  if (!raw) return {};
  try { return JSON.parse(raw); }
  catch { throw Object.assign(new Error("Request body must be valid JSON."), { status: 400 }); }
}
function randomUserId() {
  const bytes = crypto.getRandomValues(new Uint32Array(1));
  return String(10000000 + (bytes[0] % 90000000));
}
const defaultConfig = {
  latestVersion: "1.1", latestVersionCode: 17, minimumSupportedVersionCode: 0,
  apkUrl: "", apkSha256: "", apkSize: 0, releaseNotes: "",
  premiumPriceBdt: 50, subscriptionDays: 30, maintenanceMode: false,
  maintenanceMessage: "", paymentMethods: [], announcements: [],
};
function normalizeConfig(input = {}) {
  const value = input && typeof input === "object" ? input : {};
  const sha = clean(value.apkSha256, 64).toLowerCase();
  const paymentMethods = Array.isArray(value.paymentMethods) ? value.paymentMethods.slice(0, 20).map(item => ({
    id: clean(item?.id, 100) || crypto.randomUUID(),
    name: clean(item?.name, 80), type: clean(item?.type, 30) || "manual",
    accountNumber: clean(item?.accountNumber, 120), instructions: clean(item?.instructions, 1000),
    enabled: item?.enabled !== false,
  })).filter(item => item.name) : [];
  const announcements = Array.isArray(value.announcements) ? value.announcements.slice(0, 30).map(item => ({
    id: clean(item?.id, 100) || crypto.randomUUID(), title: clean(item?.title, 120),
    message: clean(item?.message || item?.body, 2000),
    createdAt: clean(item?.createdAt, 50) || new Date().toISOString(),
    expiresAt: clean(item?.expiresAt, 50),
  })).filter(item => item.title && item.message) : [];
  return {
    latestVersion: clean(value.latestVersion, 40) || defaultConfig.latestVersion,
    latestVersionCode: Math.max(0, Number(value.latestVersionCode) || defaultConfig.latestVersionCode),
    minimumSupportedVersionCode: Math.max(0, Number(value.minimumSupportedVersionCode) || 0),
    apkUrl: httpsUrl(value.apkUrl), apkSha256: /^[a-f0-9]{64}$/.test(sha) ? sha : "",
    apkSize: Math.max(0, Number(value.apkSize) || 0), releaseNotes: clean(value.releaseNotes, 5000),
    premiumPriceBdt: Math.max(1, Math.min(100000, Number(value.premiumPriceBdt) || 50)),
    subscriptionDays: Math.max(1, Math.min(3650, Number(value.subscriptionDays) || 30)),
    maintenanceMode: value.maintenanceMode === true, maintenanceMessage: clean(value.maintenanceMessage, 500),
    paymentMethods, announcements, updatedAt: new Date().toISOString(),
  };
}
async function getConfig(db) {
  const row = await db.prepare("SELECT config FROM pp_app_settings WHERE id='default'").first();
  if (!row?.config) {
    const value = normalizeConfig(defaultConfig);
    await db.prepare("INSERT OR IGNORE INTO pp_app_settings (id,config,updated_at) VALUES ('default',?,?)")
      .bind(JSON.stringify(value), value.updatedAt).run();
    return value;
  }
  try { return normalizeConfig(JSON.parse(row.config)); }
  catch { return normalizeConfig(defaultConfig); }
}
async function saveConfig(db, input) {
  const value = normalizeConfig(input);
  await db.prepare("INSERT INTO pp_app_settings (id,config,updated_at) VALUES ('default',?,?) ON CONFLICT(id) DO UPDATE SET config=excluded.config,updated_at=excluded.updated_at")
    .bind(JSON.stringify(value), value.updatedAt).run();
  return value;
}
async function getDevice(db, id) {
  return db.prepare("SELECT * FROM pp_devices WHERE device_id=?").bind(id).first();
}
async function allocateUserId(db) {
  for (let i = 0; i < 40; i++) {
    const value = randomUserId();
    if (!await db.prepare("SELECT 1 AS found FROM pp_devices WHERE user_id=?").bind(value).first()) return value;
  }
  throw new Error("Could not allocate a unique user ID.");
}
function premium(device) {
  return !!device && (device.subscription_type === "lifetime" ||
    (device.subscription_type === "custom" && Date.parse(device.premium_until || "") > Date.now()));
}
function toPublicDevice(device) {
  const active = premium(device);
  return {
    device_id: device.device_id, deviceId: device.device_id, user_id: device.user_id,
    display_name: device.display_name || "Pulse Player device", app_version: device.app_version || "",
    platform: device.platform || "android", created_at: device.created_at, last_seen_at: device.last_seen_at,
    banned: Boolean(device.banned), ban_reason: device.ban_reason || "",
    subscription: { active, type: active ? device.subscription_type : "free", expiresAt: active ? device.premium_until : null },
  };
}
function toAdminDevice(device) {
  const active = premium(device), seenAt = Date.parse(device.last_seen_at || "") || 0;
  return {
    id: device.device_id, userId: device.user_id, name: device.display_name || "Pulse Player device",
    online: Date.now() - seenAt < 300000, premium: active, expiry: active ? device.premium_until : null,
    seen: device.last_seen_at || "Never", banned: Boolean(device.banned),
    appVersion: device.app_version || "", platform: device.platform || "android",
  };
}
async function grant(db, device, plan, days) {
  const now = new Date().toISOString();
  let type = "free", started = null, expires = null;
  if (plan === "lifetime") { type = "lifetime"; started = now; }
  else if (plan === "30d" || plan === "custom") {
    const count = plan === "30d" ? 30 : Number(days);
    if (!Number.isInteger(count) || count < 1 || count > 3650) throw Object.assign(new Error("Days must be a whole number from 1 to 3650."), { status: 400 });
    type = "custom"; started = now; expires = new Date(Date.now() + count * 86400000).toISOString();
  } else if (plan !== "disabled") throw Object.assign(new Error("Unknown subscription plan."), { status: 400 });
  await db.prepare("UPDATE pp_devices SET subscription_type=?,subscription_started_at=?,premium_until=? WHERE device_id=?")
    .bind(type, started, expires, device.device_id).run();
  await db.prepare("INSERT INTO pp_admin_audit (action,device_id,details,created_at) VALUES (?,?,?,?)")
    .bind("subscription_" + plan, device.device_id, JSON.stringify({ days: Number(days) || null }), now).run();
  return getDevice(db, device.device_id);
}
async function allowLogin(db, ip) {
  const now = Date.now();
  const row = await db.prepare("SELECT window_started_at,attempts FROM pp_login_attempts WHERE ip=?").bind(ip).first();
  if (!row || now - Number(row.window_started_at) > LOGIN_WINDOW_MS) {
    await db.prepare("INSERT INTO pp_login_attempts (ip,window_started_at,attempts) VALUES (?,?,1) ON CONFLICT(ip) DO UPDATE SET window_started_at=excluded.window_started_at,attempts=1")
      .bind(ip, now).run();
    return true;
  }
  if (Number(row.attempts) >= LOGIN_MAX_ATTEMPTS) return false;
  await db.prepare("UPDATE pp_login_attempts SET attempts=attempts+1 WHERE ip=?").bind(ip).run();
  return true;
}

async function route(request, env, cors) {
  const url = new URL(request.url), path = apiPath(url), method = request.method.toUpperCase();
  if (method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
  if (!env.DB) return fail("Cloudflare D1 binding DB is not configured.", 503, cors);

  if (path === "/health" && method === "GET") {
    if (!appAuthenticated(request, env) && !await adminAuthenticated(request, env)) return fail("Authentication required.", 401, cors);
    return json({ ok: true, service: "pulse-player-cloudflare-api", time: new Date().toISOString() }, 200, cors);
  }
  if (path === "/admin/login" && method === "POST") {
    const ip = request.headers.get("CF-Connecting-IP") || "unknown";
    if (!await allowLogin(env.DB, ip)) return fail("Too many login attempts. Try again later.", 429, cors);
    const input = await bodyJson(request), password = clean(env.ADMIN_PASSWORD, 500);
    if (!password || !sameSecret(clean(input.password, 500), password)) return fail("Invalid administrator password.", 401, cors);
    await env.DB.prepare("DELETE FROM pp_login_attempts WHERE ip=?").bind(ip).run();
    return json({ token: await createToken(env), expiresIn: TOKEN_TTL_SECONDS }, 200, cors);
  }

  if (path.startsWith("/admin/")) {
    if (!await adminAuthenticated(request, env)) return fail("Administrator session expired. Sign in again.", 401, cors);
    if (path === "/admin/state" && method === "GET") {
      const config = await getConfig(env.DB);
      const devices = await env.DB.prepare("SELECT * FROM pp_devices ORDER BY last_seen_at DESC LIMIT 5000").all();
      const requests = await env.DB.prepare("SELECT * FROM pp_subscription_requests WHERE status='pending' ORDER BY created_at DESC LIMIT 500").all();
      return json({
        config, devices: (devices.results || []).map(toAdminDevice),
        subscriptionRequests: (requests.results || []).map(item => ({
          id: item.id, deviceId: item.user_id || item.device_id, paymentMethodName: item.payment_method_name,
          payerPhone: item.payer_phone, transactionId: item.transaction_id, status: item.status,
          createdAt: item.created_at, reviewedAt: item.reviewed_at,
        })),
      }, 200, cors);
    }
    if (path === "/admin/config" && method === "PUT") {
      const config = await saveConfig(env.DB, await bodyJson(request));
      await env.DB.prepare("INSERT INTO pp_admin_audit (action,details,created_at) VALUES ('config_updated',?,?)")
        .bind(JSON.stringify({ updatedAt: config.updatedAt }), new Date().toISOString()).run();
      return json({ config }, 200, cors);
    }
    const deviceMatch = path.match(/^\/admin\/devices\/([a-f0-9]{32})\/subscription$/i);
    if (deviceMatch && method === "POST") {
      const device = await getDevice(env.DB, deviceMatch[1].toLowerCase());
      if (!device) return fail("Device not found.", 404, cors);
      const input = await bodyJson(request);
      return json({ device: toPublicDevice(await grant(env.DB, device, clean(input.plan, 20), input.days)) }, 200, cors);
    }
    const requestMatch = path.match(/^\/admin\/subscription-requests\/([0-9a-f-]+)\/status$/i);
    if (requestMatch && method === "POST") {
      const input = await bodyJson(request);
      if (!["approved", "rejected"].includes(input.status)) return fail("Invalid request status.", 400, cors);
      const row = await env.DB.prepare("SELECT * FROM pp_subscription_requests WHERE id=?").bind(requestMatch[1]).first();
      if (!row) return fail("Request not found.", 404, cors);
      if (row.status !== "pending") return fail("This request has already been reviewed.", 409, cors);
      if (input.status === "approved") {
        const device = await getDevice(env.DB, row.device_id);
        if (!device) return fail("Device not found.", 404, cors);
        const plan = input.plan === "lifetime" ? "lifetime" : input.plan === "custom" ? "custom" : "30d";
        await grant(env.DB, device, plan, input.days || 30);
      }
      const now = new Date().toISOString();
      await env.DB.prepare("UPDATE pp_subscription_requests SET status=?,plan=?,reviewed_at=? WHERE id=? AND status='pending'")
        .bind(input.status, clean(input.plan, 20) || "30d", now, row.id).run();
      await env.DB.prepare("INSERT INTO pp_admin_audit (action,device_id,details,created_at) VALUES (?,?,?,?)")
        .bind("payment_request_" + input.status, row.device_id, JSON.stringify({ requestId: row.id }), now).run();
      return json({ success: true }, 200, cors);
    }
    return fail("Admin endpoint not found.", 404, cors);
  }

  const appRoutes = ["/device-register", "/device-heartbeat", "/install-event", "/app-config", "/subscription/request"];
  if (appRoutes.includes(path)) {
    if (!appAuthenticated(request, env)) return fail("Invalid app client credentials.", 401, cors);
    if (method !== "POST") return fail("Method not allowed.", 405, cors);
    const input = await bodyJson(request), id = clean(input.device_id, 64).toLowerCase();
    if (!deviceIdValid(id)) return fail("Invalid installation ID.", 400, cors);
    const now = new Date().toISOString();

    if (path === "/device-register") {
      let device = await getDevice(env.DB, id);
      if (!device) {
        const userId = await allocateUserId(env.DB);
        await env.DB.prepare("INSERT OR IGNORE INTO pp_devices (device_id,user_id,display_name,platform,app_version,created_at,last_seen_at,banned,subscription_type) VALUES (?,?,?,?,?,?,?,0,'free')")
          .bind(id, userId, clean(input.display_name, 80) || "Pulse Player device", clean(input.platform, 20) || "android", clean(input.app_version, 40), now, now).run();
        device = await getDevice(env.DB, id);
        if (!device) return fail("Device registration failed. Retry the request.", 503, cors);
      } else {
        await env.DB.prepare("UPDATE pp_devices SET app_version=?,last_seen_at=? WHERE device_id=?")
          .bind(clean(input.app_version, 40), now, id).run();
        device = await getDevice(env.DB, id);
      }
      return json(toPublicDevice(device), 200, cors);
    }

    const device = await getDevice(env.DB, id);
    if (!device) return fail("Device is not registered.", 404, cors);
    if (path === "/device-heartbeat") {
      await env.DB.prepare("UPDATE pp_devices SET app_version=?,last_seen_at=? WHERE device_id=?")
        .bind(clean(input.app_version, 40), now, id).run();
      return json({ success: true }, 200, cors);
    }
    if (path === "/install-event") {
      const eventId = clean(input.event_id, 160);
      if (!eventId) return fail("Event ID is required.", 400, cors);
      await env.DB.prepare("INSERT OR IGNORE INTO pp_install_events (device_id,event_id,app_version,created_at) VALUES (?,?,?,?)")
        .bind(id, eventId, clean(input.app_version, 40), now).run();
      return json({ success: true }, 200, cors);
    }
    if (path === "/app-config") {
      await env.DB.prepare("UPDATE pp_devices SET last_seen_at=? WHERE device_id=?").bind(now, id).run();
      const config = await getConfig(env.DB);
      return json({
        settings: {
          maintenance_mode: config.maintenanceMode, maintenance_message: config.maintenanceMessage,
          minimum_supported_version_code: config.minimumSupportedVersionCode,
          config: { premiumPriceBdt: config.premiumPriceBdt, subscriptionDays: config.subscriptionDays },
        },
        latest_release: {
          id: "latest", version_name: config.latestVersion, version_code: config.latestVersionCode,
          minimum_supported_version_code: config.minimumSupportedVersionCode, download_url: config.apkUrl,
          sha256: config.apkSha256, file_size_bytes: config.apkSize, created_at: config.updatedAt,
          release_notes: config.releaseNotes,
        },
        entitlement: {
          is_premium: premium(device), premium_until: premium(device) ? device.premium_until : null,
          subscription_type: premium(device) ? device.subscription_type : "free",
        },
        payment_methods: config.paymentMethods.map(item => ({
          id: item.id, name: item.name, provider: item.type, is_active: item.enabled,
          account_number: item.accountNumber, instructions: item.instructions,
        })),
        announcements: config.announcements.filter(item => !item.expiresAt || Date.parse(item.expiresAt) > Date.now()).map(item => ({
          id: item.id, title: item.title, message: item.message, created_at: item.createdAt,
          expires_at: item.expiresAt, audience: "all",
        })),
      }, 200, cors);
    }
    if (path === "/subscription/request") {
      if (device.banned) return fail(device.ban_reason || "Device is blocked.", 403, cors);
      const methodId = clean(input.payment_method_id, 100), phone = clean(input.payer_phone, 40);
      const transactionId = clean(input.transaction_id, 120).toUpperCase();
      if (!methodId || phone.length < 6 || transactionId.length < 4) return fail("Payment method, payer phone and transaction ID are required.", 400, cors);
      const config = await getConfig(env.DB);
      const payment = config.paymentMethods.find(item => item.id === methodId && item.enabled);
      if (!payment) return fail("Payment method is unavailable.", 400, cors);
      const duplicate = await env.DB.prepare("SELECT id FROM pp_subscription_requests WHERE transaction_id=?").bind(transactionId).first();
      if (duplicate) return fail("This transaction ID has already been submitted.", 409, cors);
      const idForRequest = crypto.randomUUID();
      try {
        await env.DB.prepare("INSERT INTO pp_subscription_requests (id,device_id,user_id,payment_method_id,payment_method_name,payer_phone,transaction_id,app_version,status,created_at) VALUES (?,?,?,?,?,?,?,?, 'pending',?)")
          .bind(idForRequest, id, device.user_id, methodId, payment.name, phone, transactionId, clean(input.app_version, 40), now).run();
      } catch {
        return fail("This transaction ID may already have been submitted.", 409, cors);
      }
      return json({ success: true, request_id: idForRequest, status: "pending" }, 200, cors);
    }
  }
  return fail("Endpoint not found.", 404, cors);
}

export default {
  async fetch(request, env) {
    const cors = corsHeaders(request, env);
    if (!cors) return fail("Origin is not allowed.", 403);
    try {
      return await route(request, env, cors);
    } catch (cause) {
      console.error("Pulse Player API error:", cause);
      const status = Number(cause?.status) || 500;
      return fail(status >= 500 ? "The Pulse Player service encountered an internal error." : String(cause.message || "Request failed."), status, cors);
    }
  },
};
