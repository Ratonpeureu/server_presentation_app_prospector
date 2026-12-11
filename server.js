"use strict";
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

// ── À REMPLIR ──
const REDIRECT_URI = "https://server-presentation-app-prospector.onrender.com/oauth/callback";
const SITE_URL = "https://server-presentation-app-prospector.onrender.com/";

// ── Clés (réglages du serveur Render, jamais dans le code) ──
const PRIVATE_KEY = process.env.APPSUMO_PRIVATE_KEY || "";
const CLIENT_ID = process.env.APPSUMO_CLIENT_ID || "";
const CLIENT_SECRET = process.env.APPSUMO_CLIENT_SECRET || "";

// ── Stockage des licences ──
const DATA_FILE = fs.existsSync("/var/data") ? "/var/data/licenses.json" : path.join(__dirname, "licenses.json");
let db = {};
try { db = JSON.parse(fs.readFileSync(DATA_FILE, "utf8")); } catch { db = {}; }
function save() {
  fs.writeFileSync(DATA_FILE + ".tmp", JSON.stringify(db));
  fs.renameSync(DATA_FILE + ".tmp", DATA_FILE);
}

const RANK = { purchase: 0, activate: 1, upgrade: 1, downgrade: 1, migrate: 1, deactivate: 2 };
const KEY_RE = /^[A-Za-z0-9._-]{8,100}$/;

function isLaterOrEqual(row, createdAt, rank) {
  if (!row || row.last_created_at == null) return true;
  if (row.last_created_at < createdAt) return true;
  return row.last_created_at === createdAt && row.last_rank <= rank;
}

function applyEvent(p) {
  const rank = RANK[p.event];
  const cur = db[p.license_key];
  if (!isLaterOrEqual(cur, p.created_at, rank)) return false;

  let status;
  if (p.event === "purchase") status = "inactive";
  else if (p.event === "deactivate") status = "deactivated";
  else if (p.event === "migrate") status = p.license_status === "active" ? "active" : p.license_status === "deactivated" ? "deactivated" : (cur ? cur.status : "inactive");
  else status = "active";

  if ((p.event === "upgrade" || p.event === "downgrade") && p.prev_license_key) {
    const prev = db[p.prev_license_key] || (db[p.prev_license_key] = { license_key: p.prev_license_key });
    if (isLaterOrEqual(prev, p.created_at, 1)) {
      prev.status = "deactivated";
      prev.last_created_at = p.created_at;
      prev.last_rank = 1;
    }
  }

  db[p.license_key] = Object.assign({}, cur, {
    license_key: p.license_key,
    status,
    tier: Number.isInteger(p.tier) ? p.tier : (cur ? cur.tier : null),
    parent_license_key: p.parent_license_key || (cur ? cur.parent_license_key : null) || null,
    prev_license_key: p.prev_license_key || (cur ? cur.prev_license_key : null) || null,
    test: p.test === true,
    last_event: p.event,
    last_created_at: p.created_at,
    last_rank: rank
  });
  save();
  return true;
}

function send(res, code, type, body) {
  res.writeHead(code, { "Content-Type": type });
  res.end(body);
}
const json = (res, code, obj) => send(res, code, "application/json", JSON.stringify(obj));
const esc = s => String(s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const html = (title, body) => `<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)}</title></head><body style="font-family:system-ui,sans-serif;max-width:520px;margin:15vh auto;padding:0 20px"><h1>${esc(title)}</h1>${body}</body></html>`;

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = []; let size = 0;
    req.on("data", c => { size += c.length; if (size > 262144) { reject(new Error("too_large")); req.destroy(); } else chunks.push(c); });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

// ── WEBHOOK ──
async function webhook(req, res) {
  try {
    const raw = await readBody(req);
    const ts = req.headers["x-appsumo-timestamp"] || "";
    const sig = String(req.headers["x-appsumo-signature"] || "").toLowerCase();

    if (!PRIVATE_KEY) {
      console.log("webhook REJET: APPSUMO_PRIVATE_KEY absente");
      return json(res, 401, { success: false });
    }
    if (!/^\d{10,16}$/.test(ts) || Math.abs(Date.now() - Number(ts)) > 300000) {
      console.log("webhook REJET: timestamp invalide", ts);
      return json(res, 401, { success: false });
    }

    const expected = crypto.createHmac("sha256", PRIVATE_KEY).update(ts).update(raw).digest("hex");
    if (!/^[0-9a-f]{64}$/.test(sig) || !crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(sig))) {
      console.log("webhook REJET: signature invalide");
      return json(res, 401, { success: false });
    }

    let p;
    try { p = JSON.parse(raw.toString("utf8")); } catch {
      console.log("webhook REJET: JSON invalide");
      return json(res, 400, { success: false });
    }

    // ── BYPASS TEST APPSUMO (payload de test sans license_key) ──
    if (p && p.test === true) {
      console.log("webhook TEST OK", p.event || "(no event)");
      return json(res, 200, { success: true, event: p.event || "test" });
    }
    // ── fin bypass ──

    if (!p || typeof p.license_key !== "string" || !KEY_RE.test(p.license_key) || !Number.isInteger(p.created_at)) {
      console.log("webhook REJET: payload invalide", JSON.stringify(p).slice(0, 200));
      return json(res, 400, { success: false });
    }
    if (!(p.event in RANK)) return json(res, 200, { success: true, event: String(p.event) });

    const applied = applyEvent(p);
    console.log("webhook", p.event, p.license_key, applied ? "applied" : "ignored");
    return json(res, 200, { success: true, event: p.event });
  } catch (e) {
    console.log("webhook error", e.message);
    return json(res, 500, { success: false });
  }
}

// ── OAUTH CALLBACK ──
async function oauth(req, res, url) {
  const code = url.searchParams.get("code") || "";
  if (!code) return send(res, 200, "text/html; charset=utf-8", html("Activation AppSumo", "<p>Point de retour OAuth actif.</p>"));
  if (!/^[A-Za-z0-9_-]{8,256}$/.test(code)) return send(res, 400, "text/html; charset=utf-8", html("Lien invalide", "<p>Relancez l'activation depuis AppSumo.</p>"));
  if (!CLIENT_ID || !CLIENT_SECRET) return send(res, 503, "text/html; charset=utf-8", html("Configuration incomplète", "<p>Réessayez plus tard.</p>"));

  try {
    const t = await fetch("https://appsumo.com/openid/token/", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ client_id: CLIENT_ID, client_secret: CLIENT_SECRET, code, redirect_uri: REDIRECT_URI, grant_type: "authorization_code" }),
      signal: AbortSignal.timeout(10000)
    });
    const tok = await t.json().catch(() => ({}));
    if (!t.ok || !tok.access_token) return send(res, 502, "text/html; charset=utf-8", html("Activation impossible", "<p>Relancez l'activation depuis AppSumo.</p>"));

    const l = await fetch("https://appsumo.com/openid/license_key/?access_token=" + encodeURIComponent(tok.access_token), { signal: AbortSignal.timeout(10000) });
    const lic = await l.json().catch(() => ({}));
    if (!l.ok || typeof lic.license_key !== "string" || !KEY_RE.test(lic.license_key))
      return send(res, 502, "text/html; charset=utf-8", html("Activation impossible", "<p>Licence illisible. Réessayez.</p>"));

    if (!db[lic.license_key]) { db[lic.license_key] = { license_key: lic.license_key, status: "inactive", last_created_at: null, last_rank: null }; save(); }
    console.log("oauth ok", lic.license_key);
    return send(res, 200, "text/html; charset=utf-8", html("Licence activée ✓", `<p>Votre licence AppSumo est reconnue.</p><p><a href="${esc(SITE_URL)}">Continuer</a></p>`));
  } catch (e) {
    console.log("oauth error", e.message);
    return send(res, 502, "text/html; charset=utf-8", html("Activation impossible", "<p>Service indisponible. Réessayez.</p>"));
  }
}

// ── SERVEUR ──
http.createServer((req, res) => {
  const url = new URL(req.url, "http://localhost");

  // Route racine (évite le 404 quand on ouvre le domaine dans un navigateur)
  if (url.pathname === "/" && req.method === "GET") {
    return send(res, 200, "text/plain", "Service de licences AppSumo actif.");
  }

  if (url.pathname === "/webhook" && req.method === "POST") return webhook(req, res);
  if (url.pathname === "/webhook" && req.method === "GET")
    return send(res, 405, "text/plain", "Méthode non autorisée : utilisez POST (AppSumo envoie des POST signés).");
  if (url.pathname === "/oauth/callback" && req.method === "GET") return oauth(req, res, url);
  send(res, 404, "text/plain", "not found");
}).listen(process.env.PORT || 3000, () => {
  console.log("Serveur démarré sur le port", process.env.PORT || 3000);
  console.log("REDIRECT_URI =", REDIRECT_URI);
  console.log("APPSUMO_PRIVATE_KEY présente :", !!PRIVATE_KEY);
  console.log("APPSUMO_CLIENT_ID présente :", !!CLIENT_ID);
  console.log("APPSUMO_CLIENT_SECRET présente :", !!CLIENT_SECRET);
  console.log("Fichier de données :", DATA_FILE);
});