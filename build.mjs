#!/usr/bin/env node
// =====================================================================================
//  Самообновляющаяся VPN-подписка для GitHub (Node.js + GitHub Actions).
//  Сгенерировано ботом «Реконструктор подписок». Логика та же, что и в версии для
//  Cloudflare Workers, но результат — статические файлы в папке dist/, которые
//  обновляет по расписанию GitHub Actions (см. .github/workflows/update.yml).
// =====================================================================================
import fs from "node:fs/promises";
import path from "node:path";

const SPEC = {
 "generatedAt": "2026-12-05 17:15 UTC",
 "meta": {
  "name": "💎❄️МАРУСЯ ВПН❄️💎",
  "description": "",
  "author": "https://t.me/marusayvpn",
  "support": "https://t.me/marusayvpn",
  "updateHours": 6
 },
 "sources": [
  {
   "id": "s2",
   "name": "raw.githubusercontent.com",
   "url": "https://raw.githubusercontent.com/4harbediayartem-cmd/CEZMEGA/refs/heads/main/%D0%A6%D0%B5%D0%B7%D0%B0%D1%80%D1%8C%20%D0%9B%D1%83%D1%87%D1%88%D0%B8%D0%B9%20%D0%B1%D1%8B%D1%81%D1%82%D1%80%D1%8B%D0%B9%20%D0%B2%D0%BF%D0%BD",
   "ua": "v2rayNG/1.10.5"
  }
 ],
 "users": {
  "829d4bab125bd5e50818dc4ce01b900a": {
   "name": "2355533",
   "expires": "2222-02-22",
   "blocked": false
  }
 },
 "template": null,
 "configs": [
  {
   "name": "🇩🇪Германия",
   "desc": "",
   "mode": "auto",
   "strategy": "leastPing",
   "tiers": [
    {
     "rules": [
      {
       "src": "s1",
       "names": [
        "🇬🇪Грузия",
        "🇪🇺Автоподбор",
        "🇷🇺Россия",
        "🇳🇱 Нидерланды [50 Мбит]",
        "🇮🇹Италия",
        "🇩🇪Германия",
        "🇵🇱Польша",
        "🇬🇧Великобритания",
        "🇷🇺LTE📶",
        "🇷🇺LTE",
        "🇪🇺Ютуб",
        "🇪🇺Обход",
        "🇪🇺Обход"
       ]
      }
     ]
    }
   ]
  }
 ]
};
const TZ = "+03:00";
const OUT_DIR = "dist";

// ===================== ЯДРО: разбор подписок, загрузка, правила поиска =====================
const norm = (s) => String(s == null ? "" : s).toLowerCase().replace(/ё/g, "е").replace(/\s+/g, " ").trim();
const canon = (s) => norm(s).replace(/[\ufe0f\u200d]/g, "");
const clone = (x) => JSON.parse(JSON.stringify(x));
const SERVICE = ["freedom", "blackhole", "dns", "loopback"];
const utf8b64 = (s) => { const b = new TextEncoder().encode(s); let bin = ""; for (const x of b) bin += String.fromCharCode(x); return btoa(bin); };

// ---------- разбор ссылок (vless/vmess/trojan/ss) в outbound Xray ----------
const b64dec = (s) => {
  let b = s.replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
  while (b.length % 4) b += "=";
  return new TextDecoder().decode(Uint8Array.from(atob(b), (c) => c.charCodeAt(0)));
};

function buildStream(net, sec, g) {
  net = net || "tcp";
  sec = sec || "none";
  const ss = { network: net === "splithttp" ? "xhttp" : net, security: sec };
  const path = g("path"), host = g("host");
  if (net === "ws") ss.wsSettings = { path: path || "/", headers: host ? { Host: host } : {} };
  else if (net === "grpc") ss.grpcSettings = { serviceName: g("serviceName") || "", multiMode: g("mode") === "multi", authority: g("authority") || "" };
  else if (net === "xhttp" || net === "splithttp") {
    ss.xhttpSettings = { path: path || "/", host: host || "", mode: g("mode") || "auto" };
    const extra = g("extra");
    if (extra) { try { ss.xhttpSettings.extra = JSON.parse(extra); } catch (_) {} }
  } else if (net === "httpupgrade") ss.httpupgradeSettings = { path: path || "/", host: host || "" };
  else if (net === "kcp") ss.kcpSettings = { header: { type: g("headerType") || "none" }, seed: g("seed") || undefined };
  else ss.tcpSettings = {};

  if (sec === "tls") {
    ss.tlsSettings = { serverName: g("sni") || host || "", fingerprint: g("fp") || "chrome" };
    if (g("alpn")) ss.tlsSettings.alpn = g("alpn").split(",");
    if (g("allowInsecure") === "1") ss.tlsSettings.allowInsecure = true;
  } else if (sec === "reality") {
    ss.realitySettings = { serverName: g("sni") || "", fingerprint: g("fp") || "chrome", publicKey: g("pbk") || "", shortId: g("sid") || "", spiderX: g("spx") || "/" };
  }
  return ss;
}

// Возвращает { remarks, outbounds:[...] } или null, если протокол не поддержан
function parseLink(link) {
  const proto = link.slice(0, link.indexOf(":")).toLowerCase();
  const hashAt = link.indexOf("#");
  let name = "";
  try { name = hashAt === -1 ? "" : decodeURIComponent(link.slice(hashAt + 1)); } catch (_) { name = link.slice(hashAt + 1); }

  try {
    if (proto === "vmess") {
      const j = JSON.parse(b64dec(link.slice(8)));
      const g = (k) => ({ path: j.path, host: j.host, sni: j.sni || j.host, fp: j.fp, alpn: j.alpn, headerType: j.type, serviceName: j.path }[k]);
      return {
        remarks: j.ps || name,
        outbounds: [{
          protocol: "vmess",
          settings: { vnext: [{ address: j.add, port: Number(j.port), users: [{ id: j.id, alterId: Number(j.aid || 0), security: j.scy || "auto" }] }] },
          streamSettings: buildStream(j.net, j.tls === "tls" ? "tls" : "none", g),
        }],
      };
    }

    if (proto === "ss") {
      let body = link.slice(5, hashAt === -1 ? undefined : hashAt);
      const q = body.indexOf("?");
      if (q !== -1) body = body.slice(0, q);
      let creds, hostport;
      if (body.includes("@")) {
        const at = body.lastIndexOf("@");
        creds = body.slice(0, at);
        hostport = body.slice(at + 1);
        if (!creds.includes(":")) creds = b64dec(decodeURIComponent(creds));
        else creds = decodeURIComponent(creds);
      } else {
        const dec = b64dec(body);
        const at = dec.lastIndexOf("@");
        creds = dec.slice(0, at);
        hostport = dec.slice(at + 1);
      }
      const c = creds.indexOf(":");
      const pi = hostport.lastIndexOf(":");
      return {
        remarks: name,
        outbounds: [{
          protocol: "shadowsocks",
          settings: { servers: [{ address: hostport.slice(0, pi).replace(/^\[|\]$/g, ""), port: Number(hostport.slice(pi + 1)), method: creds.slice(0, c), password: creds.slice(c + 1) }] },
          streamSettings: { network: "tcp", security: "none" },
        }],
      };
    }

    if (proto === "vless" || proto === "trojan") {
      const u = new URL(link);
      const g = (k) => u.searchParams.get(k) || undefined;
      const address = u.hostname.replace(/^\[|\]$/g, "");
      const port = Number(u.port || 443);
      const user = decodeURIComponent(u.username);
      const stream = buildStream(g("type"), g("security") || (proto === "trojan" ? "tls" : "none"), g);
      if (proto === "vless") {
        return {
          remarks: name,
          outbounds: [{
            protocol: "vless",
            settings: { vnext: [{ address, port, users: [{ id: user, encryption: g("encryption") || "none", flow: g("flow") || "" }] }] },
            streamSettings: stream,
          }],
        };
      }
      return { remarks: name, outbounds: [{ protocol: "trojan", settings: { servers: [{ address, port, password: user }] }, streamSettings: stream }] };
    }
  } catch (_) {}
  return null;
}



// hysteria2:// → outbound Xray
function parseHy2(link) {
  const hashAt = link.indexOf("#");
  let name = "";
  try { name = hashAt === -1 ? "" : decodeURIComponent(link.slice(hashAt + 1)); } catch (_) { name = link.slice(hashAt + 1); }
  try {
    const u = new URL(link.replace(/^hy2:/i, "hysteria2:"));
    const g = (k) => u.searchParams.get(k) || "";
    const tls = { serverName: g("sni") || u.hostname, alpn: ["h3"], fingerprint: g("fp") || "chrome", enableSessionResumption: false };
    if (g("insecure") === "1") tls.allowInsecure = true;
    return { remarks: name, outbounds: [{ protocol: "hysteria", settings: { address: u.hostname.replace(/^\[|\]$/g, ""), port: Number(u.port || 443), version: 2 }, streamSettings: { network: "hysteria", hysteriaSettings: { version: 2, auth: decodeURIComponent(u.username + (u.password ? ":" + u.password : "")) }, security: "tls", tlsSettings: tls } }] };
  } catch (_) { return null; }
}
const parseAnyLink = (link) => (/^(hysteria2|hy2):/i.test(link) ? parseHy2(link) : parseLink(link));

// Вспомогательные outbound'ы (fragment, цепочки), на которые ссылается сервер
const refTags = (o) => [o.streamSettings && o.streamSettings.sockopt && o.streamSettings.sockopt.dialerProxy, o.proxySettings && o.proxySettings.tag].filter(Boolean);
function bundlesOf(cfg) {
  const out = [];
  const all = (cfg && cfg.outbounds) || [];
  const byTag = new Map(all.filter((o) => o.tag).map((o) => [o.tag, o]));
  const helperTags = new Set();
  for (const o of all) for (const t of refTags(o)) helperTags.add(t);
  for (const o of all) {
    if (o.tag && helperTags.has(o.tag)) continue;
    if (SERVICE.includes(o.protocol)) continue;
    const helpers = [], seen = new Set(), queue = refTags(o);
    while (queue.length) {
      const t = queue.shift();
      if (seen.has(t) || !byTag.has(t)) continue;
      seen.add(t);
      helpers.push(clone(byTag.get(t)));
      queue.push(...refTags(byTag.get(t)));
    }
    out.push({ main: clone(o), helpers });
  }
  return out;
}

// Текст подписки → { format, skipped, items:[{name, bundles, full}] } | null
function parseSource(text) {
  text = String(text || "").trim();
  const isLinkLine = (l) => /^(vless|vmess|trojan|ss|hysteria2?|hy2):\/\//i.test(l);
  const fromText = (t, wasB64) => {
    t = t.trim();
    if (t[0] === "[" || t[0] === "{") {
      const data = JSON.parse(t);
      const list = (Array.isArray(data) ? data : [data]).filter((c) => c && typeof c === "object");
      return { format: "Xray JSON", skipped: 0, items: list.map((c) => ({ name: String(c.remarks || "без названия"), bundles: bundlesOf(c), full: Array.isArray(c.inbounds) && Array.isArray(c.outbounds) ? c : null })) };
    }
    const lines = t.split(/\r?\n/).map((l) => l.trim()).filter(isLinkLine);
    if (!lines.length) return null;
    const items = [];
    let skipped = 0;
    for (const l of lines) {
      const it = parseAnyLink(l);
      if (it && it.outbounds && it.outbounds[0]) items.push({ name: String(it.remarks || "без названия"), bundles: [{ main: it.outbounds[0], helpers: [] }], full: null });
      else skipped++;
    }
    return { format: wasB64 ? "ссылки (base64)" : "ссылки", skipped, items };
  };
  let out = null;
  try { out = fromText(text, false); } catch (_) {}
  if (!out) { try { out = fromText(b64dec(text), true); } catch (_) {} }
  return out;
}

// ---------- загрузка источника: перебор User-Agent, таймаут, защита от 429 ----------
const UA_LIST = ["v2rayNG/1.10.5", "Happ/2.7.0", "Streisand/1.6.0", "Hiddify/2.0.5", "v2rayN/7.12.5", "sing-box/1.11.4", "ClashMeta/1.19"];
const FETCH_TIMEOUT_MS = 12000;
async function fetchRaw(url, ua) {
  let res;
  try {
    res = await fetch(url, {
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
      headers: { "User-Agent": ua, Accept: "*/*", "x-hwid": "5f0c2d9e8a7b4c31", "x-device-os": "Android", "x-ver-os": "14", "x-device-model": "Pixel 7" },
    });
  } catch (e) {
    throw Object.assign(new Error(e && e.name === "TimeoutError" ? `таймаут ${FETCH_TIMEOUT_MS / 1000} с` : "сеть: " + String(e).slice(0, 80)), { network: true });
  }
  if (!res.ok) throw Object.assign(new Error("HTTP " + res.status + (res.status === 429 ? " (слишком много запросов)" : "")), { status: res.status, stop: res.status === 429 || res.status === 404 });
  return await res.text();
}
const isStubItems = (items) => items.length === 1 && /не поддерж|not supported|unsupported/.test(norm(items[0].name));
// src: { url?, text?, ua? }. Возвращает { format, skipped, items, ua, attempts }
async function loadSource(src) {
  if (!src.url) {
    const p = parseSource(src.text || "");
    if (!p || !p.items.length) throw new Error("в тексте нет серверов");
    return { ...p, ua: "", attempts: [] };
  }
  const uas = [src.ua, ...UA_LIST].filter((u, i, a) => u && a.indexOf(u) === i).slice(0, src.maxTries || 99);
  const attempts = [];
  let stub = false, lastErr = null;
  for (const ua of uas) {
    try {
      const raw = await fetchRaw(src.url, ua);
      const p = parseSource(raw);
      if (!p || !p.items.length) { attempts.push({ ua, result: "формат не распознан" }); lastErr = new Error("формат не распознан. Начало ответа: " + JSON.stringify(raw.slice(0, 80))); continue; }
      if (isStubItems(p.items)) { stub = true; attempts.push({ ua, result: "заглушка «приложение не поддерживается»" }); continue; }
      attempts.push({ ua, result: "ok", items: p.items.length });
      return { ...p, ua, attempts };
    } catch (e) {
      attempts.push({ ua, result: String(e.message || e) });
      lastErr = e;
      if (e.network || e.stop) break;
    }
  }
  throw Object.assign(lastErr && !stub ? lastErr : new Error(stub ? "сайт отдаёт заглушку «приложение не поддерживается» для всех User-Agent" : "нет ответа"), { attempts });
}

// ---------- правила поиска серверов ----------
const sigOf = (b) => JSON.stringify([b.main.protocol, b.main.settings, b.main.streamSettings]);
function dedupe(bundles) {
  const seen = new Set();
  return bundles.filter((b) => { const k = sigOf(b); if (seen.has(k)) return false; seen.add(k); return true; });
}
const escRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
// Слово: «=бс» — только целое слово; иначе — подстрока
function kwMatch(n, w) {
  if (w[0] === "=") { const x = w.slice(1); return !!x && new RegExp("(^|[^а-яa-z0-9])" + escRe(x) + "($|[^а-яa-z0-9])").test(n); }
  return n.includes(w);
}
// Фраза: части через «+» должны найтись все
const phraseMatch = (n, phrase) => { const parts = canon(phrase).split("+").map((x) => x.trim()).filter(Boolean); return parts.length > 0 && parts.every((w) => kwMatch(n, w)); };
// Правило: { src?: id|"*", names?: [точные названия], include?: [фразы], exclude?: [фразы] }
function matchItem(item, srcId, rule) {
  if (rule.src && rule.src !== "*" && rule.src !== srcId) return false;
  const n = canon(item.name);
  if (rule.names && rule.names.length) return rule.names.some((x) => canon(x) === n);
  if ((rule.exclude || []).some((p) => phraseMatch(n, p))) return false;
  return (rule.include || []).some((p) => phraseMatch(n, p));
}
// sources: [{ id, items }]. Возвращает элементы подписок, подошедшие под правила уровня
function collectItems(tier, sources) {
  const out = [];
  for (const rule of tier.rules || []) for (const s of sources) for (const it of s.items) if (matchItem(it, s.id, rule) && !out.includes(it)) out.push(it);
  return out;
}
function collectServers(tier, sources) {
  const out = [];
  for (const it of collectItems(tier, sources)) it.bundles.forEach((b) => out.push({ ...b, name: it.name + (it.bundles.length > 1 ? " · " + (b.main.tag || "") : "") }));
  return dedupe(out);
}

// ---------- адреса и нормализация через ссылки ----------
const addrOf = (o) => { const s = (o && o.settings) || {}; const v = (s.vnext && s.vnext[0]) || (s.servers && s.servers[0]) || s; return String(v.address || ""); };
const portOf = (o) => { const s = (o && o.settings) || {}; const v = (s.vnext && s.vnext[0]) || (s.servers && s.servers[0]) || s; return Number(v.port || 0); };
/* ---------- outbound → ссылка ---------- */
function streamQuery(st, q) {
  st = st || {};
  const net = st.network || "tcp";
  q.set("type", net);
  const sec = st.security || "none";
  q.set("security", sec);
  if (sec === "tls") {
    const t = st.tlsSettings || {};
    if (t.serverName) q.set("sni", t.serverName);
    if (t.fingerprint) q.set("fp", t.fingerprint);
    if (t.alpn) q.set("alpn", [].concat(t.alpn).join(","));
    if (t.allowInsecure) q.set("allowInsecure", "1");
  } else if (sec === "reality") {
    const r = st.realitySettings || {};
    if (r.serverName) q.set("sni", r.serverName);
    if (r.fingerprint) q.set("fp", r.fingerprint);
    if (r.publicKey) q.set("pbk", r.publicKey);
    if (r.shortId) q.set("sid", r.shortId);
    if (r.spiderX) q.set("spx", r.spiderX);
  }
  if (net === "ws") { const w = st.wsSettings || {}; if (w.path) q.set("path", w.path); const h = w.host || (w.headers && w.headers.Host); if (h) q.set("host", h); }
  else if (net === "grpc") { const g = st.grpcSettings || {}; if (g.serviceName) q.set("serviceName", g.serviceName); if (g.multiMode) q.set("mode", "multi"); if (g.authority) q.set("authority", g.authority); }
  else if (net === "xhttp" || net === "splithttp") { const x = st.xhttpSettings || {}; if (x.path) q.set("path", x.path); if (x.host) q.set("host", x.host); if (x.mode) q.set("mode", x.mode); if (x.extra) q.set("extra", JSON.stringify(x.extra)); }
  else if (net === "httpupgrade") { const x = st.httpupgradeSettings || {}; if (x.path) q.set("path", x.path); if (x.host) q.set("host", x.host); }
  else if (net === "kcp") { const k = st.kcpSettings || {}; if (k.header && k.header.type) q.set("headerType", k.header.type); if (k.seed) q.set("seed", k.seed); }
}
function outboundToLink(o, name) {
  try {
    const s = o.settings || {};
    const v = (s.vnext && s.vnext[0]) || (s.servers && s.servers[0]) || s;
    const u = (v.users && v.users[0]) || v;
    const host = String(v.address || "");
    const hostp = host.includes(":") ? "[" + host + "]" : host;
    const port = v.port;
    const frag = "#" + encodeURIComponent(name || "");
    const st = o.streamSettings || {};
    if (o.protocol === "vless") {
      const q = new URLSearchParams();
      q.set("encryption", u.encryption || "none");
      if (u.flow) q.set("flow", u.flow);
      streamQuery(st, q);
      return `vless://${encodeURIComponent(u.id || "")}@${hostp}:${port}?${q}${frag}`;
    }
    if (o.protocol === "trojan") {
      const q = new URLSearchParams();
      streamQuery(st, q);
      return `trojan://${encodeURIComponent(v.password || u.password || "")}@${hostp}:${port}?${q}${frag}`;
    }
    if (o.protocol === "vmess") {
      const net = st.network || "tcp";
      const w = st.wsSettings || {};
      const j = { v: "2", ps: name || "", add: host, port: String(port), id: u.id || "", aid: String(u.alterId || 0), scy: u.security || "auto", net, type: "none", host: w.host || (w.headers && w.headers.Host) || "", path: w.path || (st.grpcSettings && st.grpcSettings.serviceName) || "", tls: st.security === "tls" ? "tls" : "", sni: (st.tlsSettings && st.tlsSettings.serverName) || "", alpn: st.tlsSettings && st.tlsSettings.alpn ? [].concat(st.tlsSettings.alpn).join(",") : "", fp: (st.tlsSettings && st.tlsSettings.fingerprint) || "" };
      return "vmess://" + utf8b64(JSON.stringify(j));
    }
    if (o.protocol === "shadowsocks") {
      return `ss://${utf8b64((v.method || "") + ":" + (v.password || ""))}@${hostp}:${port}${frag}`;
    }
    if (o.protocol === "hysteria") {
      const h = st.hysteriaSettings || {};
      const t = st.tlsSettings || {};
      const q = new URLSearchParams();
      if (t.serverName) q.set("sni", t.serverName);
      if (t.allowInsecure) q.set("insecure", "1");
      return `hysteria2://${encodeURIComponent(h.auth || "")}@${hostp}:${port}?${q}${frag}`;
    }
  } catch (_) {}
  return null;
}


// Личность сервера: адрес, порт, идентификатор/пароль. Если после «перевода в ссылку и обратно» она совпала, берём «чистую» версию.
const identOf = (o) => { const s = (o && o.settings) || {}; const v = (s.vnext && s.vnext[0]) || (s.servers && s.servers[0]) || s; const u = (v.users && v.users[0]) || v; return [o.protocol, addrOf(o).toLowerCase(), portOf(o), u.id || u.password || (o.streamSettings && o.streamSettings.hysteriaSettings && o.streamSettings.hysteriaSettings.auth) || ""].join("|"); };
function normalizeBundle(b) {
  if (b.helpers.length) return false; // цепочки и fragment в ссылку не переводятся
  try {
    const link = outboundToLink(b.main, "n");
    const back = link && parseAnyLink(link);
    const o = back && back.outbounds && back.outbounds[0];
    if (!o || !addrOf(o) || !portOf(o) || identOf(o) !== identOf(b.main)) return false;
    if (b.main.tag) o.tag = b.main.tag;
    b.main = o;
    return true;
  } catch (_) { return false; }
}

/* ---------- общие помощники сборки Xray-конфигов (используются и движком, и утилитами бота) ---------- */
const stripTag = (o) => { const { tag, ...rest } = o; return rest; };
const BUILTIN = {
  dns: { servers: ["1.1.1.1", "1.0.0.1"], queryStrategy: "UseIP" },
  inbounds: [
    { tag: "socks", port: 10808, listen: "127.0.0.1", protocol: "socks", settings: { udp: true, auth: "noauth" }, sniffing: { enabled: true, routeOnly: false, destOverride: ["http", "tls", "quic"] } },
    { tag: "http", port: 10809, listen: "127.0.0.1", protocol: "http", settings: { allowTransparent: false }, sniffing: { enabled: true, routeOnly: false, destOverride: ["http", "tls", "quic"] } },
  ],
  service: [
    { tag: "direct", protocol: "freedom", streamSettings: { sockopt: { happyEyeballs: { tryDelayMs: 250 }, domainStrategy: "ForceIPv4" } } },
    { tag: "block", protocol: "blackhole" },
  ],
  rules: [
    { type: "field", network: "udp", port: "443", outboundTag: "block" },
    { type: "field", ip: ["geoip:private"], outboundTag: "direct" },
    { type: "field", protocol: ["bittorrent"], outboundTag: "direct" },
  ],
  routing: { domainStrategy: "IPIfNonMatch" },
};
// Из готового конфига берём «оболочку»: порты, DNS, правила direct/block
function templateFrom(cfg) {
  const r = cfg.routing || {};
  const rules = (r.rules || []).filter((x) => !x.balancerTag && !x.inboundTag && (x.outboundTag === "direct" || x.outboundTag === "block"));
  const service = (cfg.outbounds || []).filter((o) => (o.tag === "direct" && o.protocol === "freedom") || (o.tag === "block" && o.protocol === "blackhole"));
  const routing = {};
  for (const k of ["domainStrategy", "domainMatcher"]) if (r[k] !== undefined) routing[k] = r[k];
  const inb = (cfg.inbounds || []).filter((i) => i.protocol === "socks" || i.protocol === "http");
  return {
    dns: clone(cfg.dns || BUILTIN.dns),
    inbounds: inb.length ? clone(inb) : clone(BUILTIN.inbounds),
    service: service.length === 2 ? clone(service) : clone(BUILTIN.service),
    rules: clone(rules),
    routing: Object.keys(routing).length ? routing : clone(BUILTIN.routing),
  };
}
const STRATEGIES = {
  leastPing: () => ({ type: "leastPing" }),
  leastLoad: () => ({ type: "leastLoad", settings: { maxRTT: "2s", expected: 3, baselines: ["400ms", "1s"], tolerance: 0.3 } }),
  random: () => ({ type: "random" }),
  roundRobin: () => ({ type: "roundRobin" }),
};
// spec: { name, desc, strategy, tiers:[[ {name, bundle:{main,helpers}} ]] }
function buildXray(spec, tplIn) {
  const tpl = tplIn || BUILTIN;
  const tiers = (spec.tiers || []).filter((t) => t && t.length);
  if (!tiers.length) throw new Error("в конфиге нет серверов");
  const multi = tiers.length > 1 || tiers[0].length > 1;
  const strat = STRATEGIES[spec.strategy] ? spec.strategy : "leastPing";
  const outbounds = [];
  const tagsByTier = [];
  tiers.forEach((tier, ti) => {
    const tags = [];
    tier.forEach((srv, si) => {
      const mainTag = `t${ti + 1}-${si + 1}`;
      const map = new Map();
      if (srv.bundle.main.tag) map.set(srv.bundle.main.tag, mainTag);
      srv.bundle.helpers.forEach((h, k) => { if (h.tag) map.set(h.tag, `h${k + 1}-${mainTag}`); });
      const one = (o, newTag) => {
        const c = clone(o);
        c.tag = newTag;
        const sk = c.streamSettings && c.streamSettings.sockopt;
        if (sk && map.has(sk.dialerProxy)) sk.dialerProxy = map.get(sk.dialerProxy);
        if (c.proxySettings && map.has(c.proxySettings.tag)) c.proxySettings.tag = map.get(c.proxySettings.tag);
        return c;
      };
      outbounds.push(one(srv.bundle.main, mainTag));
      srv.bundle.helpers.forEach((h, k) => outbounds.push(one(h, `h${k + 1}-${mainTag}`)));
      tags.push(mainTag);
    });
    tagsByTier.push(tags);
  });
  outbounds.push(...clone(tpl.service));
  const inbounds = clone(tpl.inbounds && tpl.inbounds.length ? tpl.inbounds : BUILTIN.inbounds);
  const rules = [];
  const balancers = [];
  if (multi) {
    const used = new Set(inbounds.map((i) => i.port));
    tiers.forEach((_, ti) => {
      const n = ti + 1;
      const last = ti === tiers.length - 1;
      balancers.push({ tag: `b-t${n}`, selector: [`t${n}-`], strategy: STRATEGIES[strat](), fallbackTag: last ? tagsByTier[ti][0] : `to-t${n + 1}` });
      if (n >= 2) {
        let port = 10829 + n;
        while (used.has(port)) port++;
        used.add(port);
        inbounds.push({ tag: `in-t${n}`, port, listen: "127.0.0.1", protocol: "dokodemo-door", settings: { network: "tcp,udp", followRedirect: true }, sniffing: { enabled: true, routeOnly: true, destOverride: ["http", "tls", "quic"] } });
        outbounds.push({ tag: `to-t${n}`, protocol: "loopback", settings: { inboundTag: `in-t${n}` } });
        rules.push({ type: "field", inboundTag: [`in-t${n}`], balancerTag: `b-t${n}` });
      }
    });
  }
  rules.push(...clone(tpl.rules || []));
  rules.push(multi ? { type: "field", network: "tcp,udp", balancerTag: "b-t1" } : { type: "field", network: "tcp,udp", outboundTag: tagsByTier[0][0] });
  const cfg = { remarks: spec.name, log: { loglevel: "warning" }, dns: clone(tpl.dns || BUILTIN.dns), inbounds, outbounds, routing: { ...clone(tpl.routing || BUILTIN.routing), rules } };
  if (balancers.length) cfg.routing.balancers = balancers;
  if (multi && (strat === "leastPing" || strat === "leastLoad")) {
    cfg.burstObservatory = { subjectSelector: tiers.map((_, ti) => `t${ti + 1}-`), pingConfig: { destination: "https://www.gstatic.com/generate_204", interval: tiers.reduce((a, t) => a + t.length, 0) > 40 ? "10m" : "5m", sampling: 1, timeout: "5s", connectivity: "" } };
  }
  return cfg;
}
// Проверка ссылок между тегами: конфиг с ошибкой не сохраняется
function validateXray(cfg) {
  const problems = [];
  const tags = new Map();
  for (const o of cfg.outbounds || []) { if (o.tag) { if (tags.has(o.tag)) problems.push(`тег ${o.tag} повторяется`); tags.set(o.tag, o); } }
  const inb = new Set((cfg.inbounds || []).map((i) => i.tag));
  const ports = (cfg.inbounds || []).map((i) => i.port);
  if (new Set(ports).size !== ports.length) problems.push("порты входящих повторяются");
  const r = cfg.routing || {};
  const bt = new Set((r.balancers || []).map((b) => b.tag));
  for (const b of r.balancers || []) {
    const members = [...tags.keys()].filter((t) => (b.selector || []).some((p) => t.startsWith(p)));
    if (!members.length) problems.push(`балансировщик ${b.tag}: нет серверов`);
    if (b.fallbackTag && !tags.has(b.fallbackTag)) problems.push(`балансировщик ${b.tag}: нет запасного ${b.fallbackTag}`);
    for (const t of members) if (SERVICE.includes(tags.get(t).protocol)) problems.push(`в балансировщике ${b.tag} служебный ${t}`);
  }
  for (const ru of r.rules || []) {
    if (ru.balancerTag && !bt.has(ru.balancerTag)) problems.push(`правило ссылается на несуществующий балансировщик ${ru.balancerTag}`);
    if (ru.outboundTag && !tags.has(ru.outboundTag)) problems.push(`правило ссылается на несуществующий ${ru.outboundTag}`);
    for (const t of ru.inboundTag || []) if (!inb.has(t)) problems.push(`правило ссылается на несуществующий вход ${t}`);
  }
  for (const o of cfg.outbounds || []) {
    if (o.protocol === "loopback" && !inb.has(o.settings && o.settings.inboundTag)) problems.push(`loopback ${o.tag}: нет входа`);
    const d = o.streamSettings && o.streamSettings.sockopt && o.streamSettings.sockopt.dialerProxy;
    if (d && !tags.has(d)) problems.push(`${o.tag}: нет dialerProxy ${d}`);
  }
  return problems;
}

// Собирает конфиг по правилам. Возвращает { cfg, names } или null, если серверов нет


function buildConfig(spec, loaded, tpl) {
  if (spec.mode === "asis") {
    for (const t of spec.tiers || []) {
      const it = collectItems(t, loaded).find((x) => x.full);
      if (it) { const cfg = clone(it.full); cfg.remarks = spec.name; return { cfg, names: [it.name] }; }
    }
    return null;
  }
  let tiers = (spec.tiers || []).map((t) => collectServers(t, loaded)).filter((t) => t.length);
  if (!tiers.length) return null;
  if (spec.mode === "single") tiers = [[tiers[0][0]]];
  const cfg = buildXray({ name: spec.name, strategy: spec.strategy, tiers: tiers.map((t) => t.map((b) => ({ name: b.name, bundle: b }))) }, tpl);
  return { cfg, names: tiers.flat().map((b) => b.name) };
}
const depsOf = (spec, all) => { const s = new Set(); if (spec.type === "all" || spec.type === "cluster") { if (!spec.src || spec.src === "*") all.forEach((x) => s.add(x)); else s.add(spec.src); return s; } for (const t of spec.tiers || []) for (const r of t.rules || []) { if (!r.src || r.src === "*") all.forEach((x) => s.add(x)); else s.add(r.src); } return s; };

// ---------- кластеры: страны, метки, слияние в автоподбор ----------
const FLAG_RE = /^\s*([\u{1F1E6}-\u{1F1FF}]{2})\s*/u;
// слова-пометки, которыми заканчивается название страны («Россия БС», «Германия VIP»)
const STOP_WORDS = new Set(["бс", "lte", "pro", "vip", "белый", "белые", "белых", "список", "списки", "списков", "обход", "wifi", "game", "youtube", "ютуб", "reality", "ws", "grpc", "xhttp"]);
// «🇷🇺 Россия • Москва • Белый список #36 ▶️» → { flag: "🇷🇺", country: "Россия" }
function countryOf(name) {
  const m = FLAG_RE.exec(String(name));
  if (!m) return null;
  const words = [];
  for (const tok of String(name).slice(m[0].length).split(/\s+/)) {
    const punct = /[,.;:]$/.test(tok);
    const t = tok.replace(/[,.;:]+$/, "");
    if (!/^[A-Za-zА-Яа-яЁё]+(?:-[A-Za-zА-Яа-яЁё]+)*$/.test(t) || STOP_WORDS.has(canon(t))) break;
    words.push(t);
    if (punct) break;
  }
  if (!words.length) return null;
  const country = words.join(" ");
  return { flag: m[1], country, key: m[1] + canon(country) };
}
// filter: { any:[фразы], none:[фразы], plain:true }. plain — в названии нет значков, кроме флага и 🟢
function clusterMatch(name, f) {
  const n = canon(name);
  if ((f.none || []).some((p) => phraseMatch(n, p))) return false;
  if (f.plain && /\p{Extended_Pictographic}/u.test(n.replace(/[\u{1F1E6}-\u{1F1FF}]/gu, "").replace(/\u{1F7E2}/gu, ""))) return false;
  if ((f.any || []).length && !f.any.some((p) => phraseMatch(n, p))) return false;
  return true;
}
const headerItem = (entry) => ({ name: entry.title || entry.name, cfg: stubConfig(entry.title || entry.name, entry.desc || ""), names: [], kind: "header" });
function produce(entry, loaded, tpl) {
  const type = entry.type || "rules";
  if (type === "rules") {
    const built = buildConfig(entry, loaded, tpl);
    if (!built) return null;
    if (entry.desc) built.cfg.meta = { ...(built.cfg.meta || {}), serverDescription: entry.desc };
    return [{ name: entry.name, cfg: built.cfg, names: built.names, kind: "rules" }];
  }
  if (type === "all") {
    let servers = dedupe(loaded.flatMap((s) => (!entry.src || entry.src === "*" || entry.src === s.id ? s.items : []).flatMap((it) => it.bundles.map((b) => ({ ...b, name: it.name })))));
    if (entry.limit) servers = servers.slice(0, entry.limit);
    if (!servers.length) return null;
    const cfg = buildXray({ name: entry.name, strategy: entry.strategy || "leastPing", tiers: [servers.map((b) => ({ name: b.name, bundle: b }))] }, tpl);
    if (entry.desc) cfg.meta = { serverDescription: entry.desc };
    return [{ name: entry.name, cfg, names: servers.map((b) => b.name), kind: servers.length > 1 ? "auto" : "single" }];
  }
  if (type === "cluster") {
    const groups = new Map();
    for (const s of loaded) {
      if (entry.src && entry.src !== "*" && entry.src !== s.id) continue;
      for (const it of s.items) {
        const c = countryOf(it.name);
        if (!c || !clusterMatch(it.name, entry.filter || {})) continue;
        let g = groups.get(c.key);
        if (!g) groups.set(c.key, (g = { ...c, servers: [] }));
        it.bundles.forEach((b) => g.servers.push({ ...b, name: it.name }));
      }
    }
    const out = [];
    const mark = entry.mark ? " " + entry.mark : "";
    for (const g of [...groups.values()].sort((a, b) => a.country.localeCompare(b.country, "ru"))) {
      const servers = dedupe(g.servers); // одинаковые серверы в одном конфиге не повторяются
      if (!servers.length) continue;
      const name = `${g.flag} ${g.country}${mark}`;
      const cfg = buildXray({ name, strategy: entry.strategy || "leastPing", tiers: [servers.map((b) => ({ name: b.name, bundle: b }))] }, tpl);
      cfg.meta = { serverDescription: entry.title };
      out.push({ name, cfg, names: servers.map((b) => b.name), kind: servers.length > 1 ? "auto" : "single" });
    }
    return out.length ? [headerItem(entry), ...out] : null;
  }
  return null;
}

// ---------- время ----------

function expiryMs(user) {
  if (!user.expires) return null;
  const str = /^\d{4}-\d{2}-\d{2}$/.test(user.expires) ? `${user.expires}T23:59:59${TZ}` : user.expires;
  const t = Date.parse(str);
  return Number.isNaN(t) ? null : t;
}
const stubConfig = (remarks, desc) => ({ remarks, dns: BUILTIN.dns, inbounds: BUILTIN.inbounds, outbounds: [{ tag: "block", protocol: "blackhole" }], routing: { rules: [{ type: "field", network: "tcp,udp", outboundTag: "block" }] }, meta: desc ? { serverDescription: desc } : undefined });
// Готовый текст подписки. Данные читаются из KV как текст, без разбора: так выдача быстрая даже для большой подписки.

async function loadPrevItems() {
  try { return JSON.parse(await fs.readFile(path.join(OUT_DIR, "_state.json"), "utf8")).items || []; }
  catch (_) { return []; }
}

async function build() {
  const started = Date.now();
  const report = { version: "github · " + SPEC.generatedAt, startedAt: new Date(started).toISOString(), sources: {}, configs: {} };
  const loaded = await Promise.all(SPEC.sources.map(async (s) => {
    try {
      const r = await loadSource(s);
      report.sources[s.id] = { name: s.name, ok: true, items: r.items.length, format: r.format, ua: r.ua };
      return { id: s.id, items: r.items, ok: true };
    } catch (e) {
      report.sources[s.id] = { name: s.name, ok: false, error: String((e && e.message) || e).slice(0, 200) };
      return { id: s.id, items: [], ok: false };
    }
  }));

  let tpl = null;
  if (SPEC.template) {
    const src = loaded.find((x) => x.id === SPEC.template.src);
    const it = src && src.items.find((i) => i.full && (SPEC.template.first ? i.full.routing && (i.full.inbounds || []).length : canon(i.name) === canon(SPEC.template.name)));
    if (it) { tpl = templateFrom(it.full); report.template = "из конфига: " + it.name; }
    else report.template = "встроенный (в источнике нет подходящего конфига)";
  }

  const okIds = new Set(loaded.filter((x) => x.ok).map((x) => x.id));
  const allIds = SPEC.sources.map((s) => s.id);
  const prevItems = await loadPrevItems();
  const items = [];
  SPEC.configs.forEach((entry, idx) => {
    const label = entry.name || entry.title || "конфиг " + (idx + 1);
    const prev = prevItems.filter((x) => x.e === idx);
    try {
      let made;
      if (entry.type === "header") made = [headerItem(entry)];
      else {
        const missing = [...depsOf(entry, allIds)].filter((id) => !okIds.has(id));
        if (missing.length && prev.length) { report.configs[label] = "источник недоступен, оставлена прошлая версия"; items.push(...prev); return; }
        made = produce(entry, loaded.filter((x) => x.ok), tpl || BUILTIN);
        if (!made || !made.length) { report.configs[label] = "подходящих серверов не найдено" + (prev.length ? ", оставлена прошлая версия" : ""); items.push(...prev); return; }
      }
      const bad = made.map((m) => [m.name, validateXray(m.cfg)]).filter((x) => x[1].length);
      if (bad.length) { report.configs[label] = "не сохранён: " + bad.map((x) => x[0] + " (" + x[1].join("; ") + ")").join(", "); items.push(...prev); return; }
      items.push(...made.map((m) => ({ ...m, e: idx })));
      report.configs[label] = `обновлён, конфигов: ${made.filter((m) => m.kind !== "header").length}`;
    } catch (e) { report.configs[label] = "ошибка: " + String((e && e.message) || e); items.push(...prev); }
  });

  await fs.mkdir(OUT_DIR, { recursive: true });
  await fs.writeFile(path.join(OUT_DIR, "_state.json"), JSON.stringify({ items }));

  const users = [];
  for (const [token, u] of Object.entries(SPEC.users)) {
    const exp = expiryMs(u);
    const expired = exp !== null && Date.now() > exp;
    const body = u.blocked
      ? [stubConfig("⛔ Доступ закрыт", SPEC.meta.support ? "Обратитесь: " + SPEC.meta.support : "")]
      : expired
      ? [stubConfig("⛔ Подписка истекла " + u.expires, SPEC.meta.support ? "Продлить: " + SPEC.meta.support : "")]
      : items.length
      ? items.map((x) => x.cfg)
      : [stubConfig("⏳ Подписка ещё не собрана, подождите следующего обновления", "")];
    await fs.writeFile(path.join(OUT_DIR, token + ".json"), JSON.stringify(body, null, 1));
    users.push({ name: u.name, token, expires: u.expires, blocked: !!u.blocked, expired });
  }

  report.finishedAt = new Date().toISOString();
  report.durationSec = Number(((Date.now() - started) / 1000).toFixed(1));
  report.users = users;
  await fs.writeFile(path.join(OUT_DIR, "_status.json"), JSON.stringify(report, null, 1));

  const lines = [
    `# ${SPEC.meta.name || "VPN"}`, "",
    SPEC.meta.description ? SPEC.meta.description : "", "",
    `Последнее обновление: ${report.finishedAt} (заняло ${report.durationSec} с)`, "",
    "## Источники", ...Object.entries(report.sources).map(([id, s]) => `- ${s.ok ? "✅" : "❌"} **${s.name}** (${id}): ` + (s.ok ? `${s.items} элементов, формат ${s.format}` : s.error)), "",
    "## Конфиги", ...Object.entries(report.configs).map(([name, st]) => `- ${name}: ${st}`), "",
    "## Ссылки пользователей", "Подставьте вместо `<RAW>` адрес вида `https://raw.githubusercontent.com/<логин>/<репозиторий>/<ветка>/dist/` или адрес GitHub Pages — см. README.md.", "",
    ...users.map((u) => `- **${u.name}**${u.blocked ? " (заблокирован)" : u.expired ? " (срок истёк)" : ""}: \`<RAW>${u.token}.json\``),
  ].filter((x, i, a) => x !== "" || a[i - 1] !== "");
  await fs.writeFile(path.join(OUT_DIR, "STATUS.md"), lines.join("\n") + "\n");

  console.log(JSON.stringify(report, null, 1));
}

await build();
