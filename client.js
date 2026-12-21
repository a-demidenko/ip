// ip — клиентская часть. Одна страница: мой IP (/) и поиск (/?q=...).
// Открытые источники с CORS браузер спрашивает сам (DoH, RIPEstat, RDAP, Shodan, CT, bash.ws,
// /cdn-cgi/trace сервисов, speed.cloudflare.com). Воркер — только там, где браузер не может:
// /rep (ключ proxycheck), /scan, /whois, /site, /axfr.
// Файл попадает в воркер строкой (см. wrangler.toml), поэтому без import/export.
(() => {
"use strict";
const S = window.WHOIP || {};
const $ = (id) => document.getElementById(id);

// ─── Помощники ─────────────────────────────────────────────
const esc = (s) => String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
const st = (level, s) => '<span class="s-' + level + '">' + s + "</span>";
const lnk = (q, text) => '<a href="/?q=' + encodeURIComponent(q) + '">' + esc(text ?? q) + "</a>";
// Ссылка наружу — только http(s): адреса из PeeringDB, proxycheck, sitemap приходят от чужих серверов
const safeUrl = (url) => { try { const u = new URL(url); return u.protocol === "https:" || u.protocol === "http:" ? u.href : null; } catch { return null; } };
const ext = (url, text) => { const u = safeUrl(url); return u ? '<a href="' + esc(u) + '" target="_blank" rel="noopener">' + esc(text) + "</a>" : esc(text); };
const tag = (s) => '<span class="tag">' + esc(s) + "</span>";
// Отчёт наружу — без точных адресов: последний октет IPv4 и хвост IPv6 скрыты
const maskIp = (s) => String(s ?? "")
  .replace(/\b(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}\b/g, "$1.x")
  .replace(/\b[0-9a-f]{1,4}(?::[0-9a-f]{0,4}){2,7}/gi, (m) => m.split(":").slice(0, 2).filter(Boolean).join(":") + "::x");
const LEVEL_TEXT = { ok: "норма", warn: "внимание", bad: "проблема", info: "нет данных", wait: "проверяется" };
const muted = (s) => '<span class="empty">' + esc(s) + "</span>";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const errText = (e) => (e && e.name === "TimeoutError") ? "нет ответа" : ((e && e.message) || "ошибка");
const kv = (rows) => "<table>" + rows.filter((r) => r && r[1] != null && r[1] !== "")
  .map((r) => '<tr><td class="k">' + r[0] + '</td><td class="v">' + r[1] + "</td></tr>").join("") + "</table>";
const list = (items) => items.length ? '<div class="list">' + items.join("<br>") + "</div>" : muted("пусто");
const fold = (title, html, open) => "<details" + (open ? " open" : "") + "><summary>" + title + "</summary>" + html + "</details>";
const hint = (s) => '<p class="hint">' + s + "</p>";
const isDomain = (s) => /^(?=.{1,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/i.test(s);
const stripAnsi = (s) => s.replace(/\x1b\[[0-9;]*m/g, "");
const host = (s) => String(s).replace(/\.$/, "");
const pool = async (items, n, fn) => {
  let i = 0;
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, async () => { while (i < items.length) await fn(items[i++]); }));
};
let regionNames = null;
try { regionNames = new Intl.DisplayNames(["ru"], { type: "region" }); } catch {}
const country = (cc) => { if (!cc) return ""; try { return regionNames ? regionNames.of(cc.toUpperCase()) : cc; } catch { return cc; } };
const place = (cc, city) => country(cc) + (city ? ", " + city : "");
// Флаг страны — только в строке под IP; единственное эмодзи на странице (владелец, 19.10.2026)
const flag = (cc) => { cc = String(cc || "").toUpperCase(); return /^[A-Z]{2}$/.test(cc) && cc !== "XX" ? String.fromCodePoint(...[...cc].map((c) => 0x1f1a5 + c.charCodeAt(0))) + " " : ""; };
const offsetOf = (zone) => {
  try {
    return new Intl.DateTimeFormat("en-US", { timeZone: zone, timeZoneName: "longOffset" })
      .formatToParts(new Date()).find((p) => p.type === "timeZoneName").value.replace("GMT", "UTC");
  } catch { return null; }
};
const daysLeft = (date) => Math.floor((new Date(date) - Date.now()) / 86400000);
const fmtLeft = (date) => {
  const n = daysLeft(date);
  const s = esc(String(date).slice(0, 10)) + (n < 0 ? " — истёк " + -n + " дн. назад" : " — через " + n + " дн.");
  return st(n < 0 ? "bad" : n < 30 ? "warn" : "ok", s);
};
const arpa = (ip) => {
  if (!ip.includes(":")) return ip.split(".").reverse().join(".") + ".in-addr.arpa";
  const [l, r = ""] = ip.split("::");
  const left = l ? l.split(":") : [], right = r ? r.split(":") : [];
  const full = [...left, ...Array(8 - left.length - right.length).fill("0"), ...right].map((g) => g.padStart(4, "0")).join("");
  return full.split("").reverse().join(".") + ".ip6.arpa";
};

// ─── Сеть ──────────────────────────────────────────────────
const getJSON = async (url, ms = 8000, opts = {}) => {
  const r = await fetch(url, { signal: AbortSignal.timeout(ms), cache: "no-store", ...opts });
  if (!r.ok) throw new Error("HTTP " + r.status);
  return r.json();
};
const getText = async (url, ms = 8000) => {
  const r = await fetch(url, { signal: AbortSignal.timeout(ms), cache: "no-store" });
  if (!r.ok) throw new Error("HTTP " + r.status);
  return r.text();
};
const parseTrace = (t) => Object.fromEntries(t.trim().split("\n").map((l) => [l.slice(0, l.indexOf("=")), l.slice(l.indexOf("=") + 1)]));
const TYPE = { A: 1, NS: 2, CNAME: 5, SOA: 6, PTR: 12, MX: 15, TXT: 16, AAAA: 28, SRV: 33, DS: 43, DNSKEY: 48, HTTPS: 65, CAA: 257 };
const dohRaw = (name, type, resolver) => getJSON((resolver || "https://cloudflare-dns.com/dns-query") + "?name=" + encodeURIComponent(name) + "&type=" + type, 6000,
  { headers: { Accept: "application/dns-json" } });
const doh = async (name, type) => ((await dohRaw(name, type)).Answer || []).map((a) => ({ type: a.type, data: a.data, ttl: a.TTL }));
const dohOf = (name, type) => doh(name, type).then((a) => a.filter((x) => x.type === TYPE[type]).map((x) => x.data));
const ripe = (call, res, extra) => getJSON("https://stat.ripe.net/data/" + call + "/data.json?resource=" + encodeURIComponent(res) + (extra || ""), 15000).then((j) => j.data);
// Репутация — вызов воркера и квота proxycheck; ответ держим в вкладке 30 минут
const proxycheck = async (ip) => {
  const key = "ip.rep." + ip;
  try { const c = JSON.parse(sessionStorage.getItem(key) || "null"); if (c && Date.now() - c.t < 1800000) return c.v; } catch {}
  const r = await fetch("/rep?ip=" + encodeURIComponent(ip), { signal: AbortSignal.timeout(12000), cache: "no-store" });
  const j = await r.json();
  if (!r.ok || j.error) throw new Error(j.error || "нет ответа");
  try { sessionStorage.setItem(key, JSON.stringify({ t: Date.now(), v: j })); } catch {}
  return j;
};
// Типы сетей proxycheck.io по-русски
const PC_TYPE = { Residential: "домашняя сеть", Business: "бизнес", Wireless: "мобильная сеть", Hosting: "хостинг", TOR: "Tor", VPN: "VPN" };
const pcType = (t) => t && (PC_TYPE[t] || t);
const repRows = (p) => [
  ["Тип сети", esc(pcType(p.type) || "—")],
  ["VPN", p.vpn === "yes" ? st("bad", "да") : st("ok", "нет")],
  ["Прокси", p.proxy === "yes" ? st("bad", "да") : st("ok", "нет")],
  ["Оператор", p.operator ? esc(p.operator.name) + (p.operator.url ? " " + ext(p.operator.url, "сайт") : "") : null],
];
const REP_DENIED = "proxycheck.io не ответил";

// Чёрные списки: reversed-ip.<зона> через DoH, любой ответ 127.0.0.x = числится.
// Только IPv4. Spamhaus через публичные резолверы отдаёт 127.255.255.x (отказ) — его не берём.
const DNSBL = [["Barracuda", "b.barracudacentral.org"], ["UCEPROTECT-1", "dnsbl-1.uceprotect.net"],
  ["PSBL", "psbl.surriel.com"], ["DroneBL", "dnsbl.dronebl.org"], ["S5H", "all.s5h.net"]];
const revv4 = (ip) => ip.split(".").reverse().join(".");
const dnsblCheck = (ip) => ip.includes(":") ? Promise.resolve(null) : Promise.all(DNSBL.map(async ([name, zone]) => {
  try { const a = (await dohOf(revv4(ip) + "." + zone, "A")).filter((x) => !/^127\.255\.255\./.test(x)); return { name, listed: a.length > 0, codes: a }; }
  catch { return { name, error: true }; }
}));
const torExit = async (ip) => { if (ip.includes(":")) return false; try { return (await dohOf(revv4(ip) + ".dnsel.torproject.org", "A")).length > 0; } catch { return null; } };
const rpki = (asn, prefix) => ripe("rpki-validation", "AS" + String(asn).replace(/^AS/i, ""), "&prefix=" + encodeURIComponent(prefix)).then((d) => d.status).catch(() => null);
const peeringdb = (asn) => getJSON("https://www.peeringdb.com/api/net?asn=" + String(asn).replace(/^AS/i, "") + "&fields=name,info_type,info_scope,info_traffic,website", 12000).then((j) => (j.data || [])[0] || null).catch(() => null);
const PDB_TYPE = { "NSP": "магистральный провайдер", "Content": "контент", "Cable/DSL/ISP": "домашний ISP", "Enterprise": "предприятие", "Educational/Research": "наука", "Non-Profit": "НКО", "Route Server": "route server", "Network Services": "сетевые услуги" };
// Globalping: проба с чужих узлов (есть российские), 250 тестов в час без ключа
const globalping = async (type, target, opts, country = "RU", limit = 3) => {
  const r = await fetch("https://api.globalping.io/v1/measurements", { method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ type, target, locations: [{ country, limit }], measurementOptions: opts || {} }), signal: AbortSignal.timeout(10000) });
  if (!r.ok) throw new Error(r.status === 429 ? "лимит исчерпан" : "HTTP " + r.status);
  const { id } = await r.json();
  for (let i = 0; i < 20; i++) { await sleep(1200); const m = await getJSON("https://api.globalping.io/v1/measurements/" + id, 8000); if (m.status !== "in-progress") return m; }
  throw new Error("таймаут");
};

// Выход к сервисам: /cdn-cgi/trace на сайтах за Cloudflare отдаёт CORS * — браузер сам видит,
// с какого адреса и из какой страны к сервису приходит его запрос. 0 вызовов воркера.
const SERVICES_TRACE = [["Claude", "claude.ai"], ["Claude API", "api.anthropic.com"], ["ChatGPT", "chatgpt.com"], ["OpenAI API", "api.openai.com"]];
// Страны, где Anthropic и OpenAI обычно не обслуживают
const AI_BLOCKED = new Set(["RU", "BY", "CN", "HK", "MO", "IR", "KP", "CU", "SY"]);
// Chromium с версии 131 по умолчанию договаривается о ключе X25519MLKEM768
const chromiumMajor = () => {
  const m = /"Chromium";v="(\d+)"/.exec(S.http && S.http.secChUa || "") || /Chrome\/(\d+)/.exec(S.http && S.http.userAgent || "");
  return m && !/Firefox|FxiOS/.test(S.http.userAgent || "") ? Number(m[1]) : null;
};

// ─── Элементы страницы ─────────────────────────────────────
const hero = {
  title: (html) => { $("h-title").innerHTML = html; },
  sub: (parts) => { $("h-sub").innerHTML = parts.filter(Boolean).map((p) => "<span>" + p + "</span>").join(""); },
};
const verdicts = $("verdict"), rowsEl = $("rows");
// Сводка «что не сходится» — первой строкой; пересчитывается при каждом вердикте
let summary = null;
const verdictList = [];
const renderSummary = () => {
  if (!summary) return;
  const live = verdictList.filter((v) => v.li.isConnected);
  const bad = live.filter((v) => v.level === "warn" || v.level === "bad");
  const wait = live.filter((v) => v.level === "wait").length;
  const unknown = live.filter((v) => v.level === "info").map((v) => v.label);
  if (bad.length) summary.set(bad.some((v) => v.level === "bad") ? "bad" : "warn", "Не сходится: " + esc(bad.map((v) => v.label).join(", ")) + (wait ? " (ещё проверяю)" : ""));
  else if (wait) summary.set("wait", "Сводка: проверяю, готово " + (live.length - wait) + " из " + live.length);
  else summary.set("ok", "Всё сходится: " + (live.length - unknown.length) + " проверок" + (unknown.length ? ", не проверено: " + esc(unknown.join(", ")) : ""));
};
function verdict(text, isSummary) {
  const li = document.createElement("li");
  li.className = "wait";
  li.innerHTML = '<span class="dot"></span><span>' + esc(text) + "</span>";
  verdicts.append(li);
  const v = { li, label: text.split(":")[0], level: "wait" };
  const api = {
    set: (level, html) => { li.className = level; li.lastChild.innerHTML = html; v.level = level; if (!isSummary) renderSummary(); },
    remove: () => { li.remove(); renderSummary(); },
  };
  if (!isSummary) verdictList.push(v);
  return api;
}
function row(id, label, hintText) {
  const sec = document.createElement("section");
  sec.className = "row";
  sec.innerHTML = '<button class="head" type="button" aria-expanded="false"><span class="label">' + esc(label) +
    '</span><span class="sum"><span>…</span></span><span class="chev"></span></button><div class="body"></div>';
  const sum = sec.querySelector(".sum"), body = sec.querySelector(".body"), head = sec.querySelector(".head");
  const key = "ip.open." + id;
  let lazy = null; // загрузка по первому раскрытию: тяжёлые части стоят вызовов воркера
  const open = (on) => { sec.classList.toggle("open", on); head.setAttribute("aria-expanded", on); try { localStorage.setItem(key, on ? "1" : ""); } catch {} if (on && lazy) { const f = lazy; lazy = null; f(); } };
  head.onclick = () => open(!sec.classList.contains("open"));
  try { if (localStorage.getItem(key) === "1") open(true); } catch {}
  rowsEl.append(sec);
  let parts = [], content = muted("загружаю");
  const render = () => { body.innerHTML = content + (hintText ? hint(hintText) : ""); };
  render();
  return {
    sum: (p) => { parts = p.filter(Boolean); sum.innerHTML = parts.map((x) => "<span>" + x + "</span>").join("") || "<span>—</span>"; },
    body: (html) => { content = html; render(); },
    fail: (e) => { content = muted(errText(e)); render(); sum.innerHTML = "<span>" + esc(errText(e)) + "</span>"; },
    open,
    // fn — при первом раскрытии; раздел уже открыт (запомнен браузером) — сразу
    onOpen: (fn, note) => { if (sec.classList.contains("open")) { fn(); return; } lazy = fn; parts = [note || "раскрыть, чтобы проверить"]; sum.innerHTML = "<span>" + esc(parts[0]) + "</span>"; content = muted(parts[0]); render(); },
  };
}
const fill = (r, fn) => fn().catch((e) => r.fail(e));
const reset = () => { verdicts.innerHTML = ""; rowsEl.innerHTML = ""; summary = null; verdictList.length = 0; };

// ═══════ Мой IP ════════════════════════════════════════════
function mine() {
  const ip = S.ip.connecting, cfV6 = !!(ip && ip.includes(":"));
  // По HTTP/3 Cloudflare отдаёт clientTcpRtt: 0, а замер — в clientQuicRtt; ноль — «нет данных»
  const quic = !S.tls.clientTcpRtt && !!S.tls.clientQuicRtt;
  const edgeRtt = S.tls.clientTcpRtt || S.tls.clientQuicRtt || null;
  document.title = (ip || "ip") + " — ip";
  hero.title(esc(ip || "—"));
  const subBase = [esc(S.ip.family), S.geo.country ? flag(S.geo.country) + esc(place(S.geo.country, S.geo.city)) : null, S.network.asn ? "AS" + esc(S.network.asn) + " " + esc(S.network.org) : null];
  hero.sub(subBase);

  summary = verdict("Сводка: проверяю", true);
  const vSvc = verdict("Выход к сервисам: проверяю");
  const vRtc = verdict("WebRTC: проверяю");
  const vProxy = verdict("Посредник между браузером и Cloudflare: проверяю");
  const vTls = verdict("TLS: проверяю");
  const vLine = verdict("Связь с Cloudflare: проверяю");
  const vRoute = verdict("Маршрут IPv4 и IPv6: проверяю");
  const vTz = verdict("Часовой пояс: проверяю");
  const vDns = verdict("DNS-резолверы: проверяю");
  const vRep = verdict("Репутация адреса: проверяю");

  // RTT браузера: requestStart→responseStart навигации ≈ один круг браузер↔Cloudflare
  const nav0 = performance.getEntriesByType("navigation")[0];
  const navRtt = nav0 && nav0.responseStart ? Math.round(nav0.responseStart - nav0.requestStart) : null;
  const rConn = row("conn", "Соединение", "IPv4 и IPv6 — запрос на 1.1.1.1 и 2606:4700:4700::1111 по адресу, без DNS: браузер не может подменить протокол. RTT Cloudflare — до того, кто открыл соединение; RTT браузера — до самого браузера. Потери и ретрансмиты — по замеру speed.cloudflare.com (заголовок Server-Timing).");
  const rSvc = row("svc", "Сервисы", "Адрес и страна, которые видят сами сервисы: запрос из браузера к /cdn-cgi/trace на их домене. Разный адрес у разных сервисов — раздельная маршрутизация по доменам.");
  const rCmp = row("cmp", "Отчёт и сравнение", "Запомнить замер — до включения VPN или на одном выходе. Затем включить VPN или сменить выход и открыть страницу заново: таблица покажет, что изменилось, а что осталось прежним. Замер хранится только в этом браузере. Отчёт — текст без точных адресов, чтобы переслать.");
  const rStab = row("stab", "Стабильность линии", "20 запросов подряд к speed.cloudflare.com: время каждого запроса из браузера (это не ICMP ping), медиана, p95, разброс и таймауты. Потери и ретрансмиты — TCP со стороны Cloudflare. Удобно сравнивать выходы VPN: проверить, запомнить замер, переключить выход, проверить снова.");
  // Текущий замер: из него — сравнение с запомненным и отчёт
  const cur = { ip, country: S.geo.country, asn: S.network.asn ? "AS" + S.network.asn + " " + (S.network.org || "") : null,
    proto: S.http.protocol, edgeRtt, navRtt, kex: S.tls.keyExchangeGroup || null };
  const rNet = row("net", "Сеть");
  const rGeo = row("geo", "Гео и время", "Страна и город — по базе Cloudflare для адреса соединения.");
  const rRep = row("rep", "Репутация", "proxycheck.io через воркер (ключ серверный): тип сети, признак VPN и прокси, оператор. Домашний адрес с пометкой «прокси» — признак прокси-SDK на каком-то устройстве в сети.");
  const rRtc = row("rtc", "WebRTC", "srflx — адрес, который STUN-сервер увидел снаружи. Если он не совпадает с адресом соединения, WebRTC идёт мимо прокси. host .local — mDNS, норма.");
  const rDns = row("dns", "DNS-резолверы", "Браузер резолвит уникальные имена bash.ws, сервис показывает, какие серверы пришли за ними.");
  const rBrowser = row("browser", "Браузер");
  const rHeaders = row("headers", "Заголовки запроса");

  // Связь с Cloudflare: 64 КБ со speed.cloudflare.com (CORS *, 0 вызовов воркера). Server-Timing cfL4 — RTT,
  // потери и ретрансмиты TCP со стороны кромки. Обрыв на ~16 КБ — провайдер режет соединения с Cloudflare.
  const lineDone = (async () => {
    const SIZE = 65536;
    let got = 0, q = null;
    try {
      const r = await fetch("https://speed.cloudflare.com/__down?bytes=" + SIZE, { cache: "no-store", signal: AbortSignal.timeout(10000) });
      const l4 = /cfL4;desc="\?([^"]+)"/.exec(r.headers.get("server-timing") || "");
      q = l4 ? Object.fromEntries(new URLSearchParams(l4[1])) : null;
      const reader = r.body.getReader();
      for (;;) { const { done, value } = await reader.read(); if (done) break; got += value.length; }
    } catch (e) {
      const kb = Math.round(got / 1024);
      if (got >= 8192 && got < 40960) vLine.set("bad", "Связь с Cloudflare обрывается после " + kb + " КБ: провайдер ограничивает соединения с Cloudflare");
      else if (got) vLine.set("warn", "Связь с Cloudflare: получено " + kb + " КБ из 64, дальше " + esc(errText(e)));
      else vLine.set("info", "Связь с Cloudflare: speed.cloudflare.com не ответил (" + esc(errText(e)) + ")");
      return muted("получено " + kb + " КБ из 64: " + errText(e));
    }
    const rtt = q && q.rtt ? Math.round(q.rtt / 1000) : null, lost = q ? Number(q.lost || 0) : 0, retrans = q ? Number(q.retrans || 0) : 0;
    const l4txt = q ? "RTT " + rtt + " мс, мин. " + Math.round((q.min_rtt || 0) / 1000) + " мс, потерь " + lost + ", ретрансмитов " + retrans : "без Server-Timing";
    // Один-два повтора на старте соединения — норма; потеря или много повторов — линия шумит
    if (lost || retrans >= 3) vLine.set("warn", "Связь с Cloudflare: 64 КБ получены, но есть потери или повторы — " + esc(l4txt));
    else vLine.set("ok", "Связь с Cloudflare: 64 КБ получены без обрыва" + (rtt != null ? ", RTT " + rtt + " мс, потерь нет" : ""));
    cur.line = rtt != null ? "RTT " + rtt + " мс, потерь " + lost + ", ретрансмитов " + retrans : null;
    return "64 КБ получены, " + esc(l4txt);
  })();

  // Соединение: IPv4, IPv6, PTR, WARP. Общий промис ждут WebRTC и репутация.
  const probes = (async () => {
    const probe = async (traceHost, fallback) => {
      try { const t = parseTrace(await getText("https://" + traceHost + "/cdn-cgi/trace", 5000)); return { ip: t.ip, warp: t.warp, src: traceHost }; }
      catch { try { return { ip: (await getText(fallback, 5000)).trim(), src: new URL(fallback).hostname }; } catch (e) { return { error: errText(e) }; } }
    };
    const [v4, v6] = await Promise.all([probe("1.1.1.1", "https://api.ipify.org"), probe("[2606:4700:4700::1111]", "https://api6.ipify.org")]);
    const ptrIp = ip || v4.ip || v6.ip; // PTR адреса соединения: его и показываем под заголовком
    let ptr = null;
    if (ptrIp) { try { const a = await dohOf(arpa(ptrIp), "PTR"); ptr = a[0] ? host(a[0]) : null; } catch {} } // DoH из браузера: без вызова воркера
    const warp = v4.warp ?? v6.warp;
    rConn.sum([esc(S.http.protocol), esc(S.tls.version), edgeRtt != null ? edgeRtt + " мс" : null, esc(S.network.colo), v6.ip ? "IPv6 есть" : "IPv6 нет"]);
    rConn.body(kv([
      ["Адрес соединения", esc(ip) + (S.ip.family ? tag(S.ip.family) : "")],
      ["IPv4", v4.ip ? esc(v4.ip) + (v4.src !== "1.1.1.1" ? tag("через " + v4.src) : "") : muted("нет: " + v4.error)],
      ["IPv6", v6.ip ? esc(v6.ip) + (v6.src && !v6.src.startsWith("[") ? tag("через " + v6.src) : "") : muted("нет: " + v6.error)],
      ["PTR", ptr ? esc(ptr) + ' <span class="empty">(' + esc(ptrIp) + ")</span>" : muted("нет для " + ptrIp)],
      ["Протокол", esc(S.http.protocol)],
      ["TLS", esc(S.tls.version) + (S.tls.cipher ? ", " + esc(S.tls.cipher) : "") + (S.tls.keyExchangeGroup ? ", ключ " + esc(S.tls.keyExchangeGroup) : "")],
      ["ClientHello", S.tls.helloLength ? esc(S.tls.helloLength) + " байт, шифры " + esc(S.tls.ciphersSha1) + ", расширения " + esc(S.tls.extensionsSha1) : null],
      ["RTT Cloudflare", edgeRtt != null ? edgeRtt + " мс" + (quic ? " (QUIC)" : "") : null],
      ["RTT браузера", navRtt != null ? navRtt + " мс" : null],
      ["Линия (speed.cloudflare.com)", '<span id="line-l4">…</span>'],
      ["Датацентр Cloudflare", esc(S.network.colo)],
      ["CF-Ray", esc(S.ip.cfRay)],
      ["X-Forwarded-For", S.ip.xForwardedFor.length ? esc(S.ip.xForwardedFor.join(" → ")) : null],
      ["Cloudflare WARP", warp === "on" ? st("ok", "включён") : warp === "plus" ? st("ok", "WARP+") : warp === "off" ? "выключен" : null],
    ]));
    hero.sub([...subBase, ptr ? esc(ptr) : null]);
    lineDone.then((t) => { const el = $("line-l4"); if (el) el.innerHTML = t; });
    cur.v4 = v4.ip || "нет"; cur.v6 = v6.ip || "нет";
    return { v4: v4.ip || null, v6: v6.ip || null, v4src: v4.src, v6src: v6.src, warp };
  })();

  // Чья сеть у адреса — по маршрутам BGP; один запрос на адрес
  const asnCache = new Map();
  const asnOf = (a) => {
    if (!a) return Promise.resolve(null);
    if (!asnCache.has(a)) asnCache.set(a, ripe("prefix-overview", a).then((d) => { const x = (d.asns || [])[0]; return x ? "AS" + x.asn + " " + x.holder : null; }).catch(() => null));
    return asnCache.get(a);
  };

  // Маршрут: до воркера и до 1.1.1.1 трафик может идти разными путями (обход по списку адресов);
  // IPv6 может выходить через другую сеть, чем IPv4.
  (async () => {
    const p = await probes;
    const direct = cfV6 ? p.v6 : p.v4;
    const viaCf = (cfV6 ? p.v6src : p.v4src) === (cfV6 ? "[2606:4700:4700::1111]" : "1.1.1.1");
    if (direct && ip && direct !== ip) {
      const [a1, a2] = await Promise.all([asnOf(ip), asnOf(direct)]);
      vRoute.set("warn", "Трафик идёт разными путями: до воркера с " + esc(ip) + (a1 ? " (" + esc(a1) + ")" : "") +
        ", до " + (viaCf ? "1.1.1.1" : esc(cfV6 ? p.v6src : p.v4src)) + " с " + esc(direct) + (a2 ? " (" + esc(a2) + ")" : "") + " — обход действует не на весь трафик");
      return;
    }
    if (p.v4 && p.v6) {
      const [a4, a6] = await Promise.all([asnOf(p.v4), asnOf(p.v6)]);
      if (a4 && a6 && a4.split(" ")[0] !== a6.split(" ")[0]) vRoute.set("warn", "IPv6 выходит через другую сеть: " + esc(a6) + ", а IPv4 — " + esc(a4));
      else vRoute.set("ok", "IPv4 и IPv6 выходят через одну сеть" + (a4 ? ": " + esc(a4) : ""));
      return;
    }
    if (!direct) { vRoute.set("info", "Маршрут не проверить: проба " + (cfV6 ? "IPv6" : "IPv4") + " до 1.1.1.1 не ответила"); return; }
    vRoute.set("ok", p.v6 ? "Один маршрут, только IPv6" : "Один маршрут, IPv6 нет");
  })();

  // Выход к сервисам: какой адрес и страну видят Claude и OpenAI
  const svcDone = fill(rSvc, async () => {
    const res = await Promise.all(SERVICES_TRACE.map(async ([name, h]) => {
      try { return { name, h, t: parseTrace(await getText("https://" + h + "/cdn-cgi/trace", 6000)) }; }
      catch (e) { return { name, h, error: errText(e) }; }
    }));
    const okRes = res.filter((x) => x.t && x.t.ip);
    const p = await probes;
    const mineSet = new Set([ip, p.v4, p.v6].filter(Boolean));
    const where = (x) => esc(x.t.ip) + " (" + esc(country(x.t.loc) || x.t.loc || "?") + ")";
    rSvc.sum([okRes.length + " из " + res.length + " ответили", ...[...new Set(okRes.map((x) => x.t.loc))].map((cc) => esc(country(cc)))]);
    rSvc.body(kv(res.map((x) => [esc(x.name) + tag(x.h), x.t
      ? esc(x.t.ip) + (mineSet.has(x.t.ip) ? "" : tag("другой адрес")) + ", " + esc(country(x.t.loc) || x.t.loc) +
        (AI_BLOCKED.has(x.t.loc) ? " " + st("bad", "сервис здесь не работает") : "") +
        '<br><span class="empty">' + esc([x.t.colo, x.t.http, x.t.tls, x.t.kex, x.t.warp && x.t.warp !== "off" ? "WARP " + x.t.warp : null].filter(Boolean).join(", ")) + "</span>"
      : muted("нет ответа: " + x.error)])));
    cur.svc = okRes.length ? [...new Set(okRes.map((x) => x.t.ip + " (" + x.t.loc + ")"))].sort().join(", ") : null;
    const failed = res.length - okRes.length;
    const tail = failed ? " (" + failed + " не ответили)" : "";
    if (!okRes.length) { vSvc.set("info", "Выход к сервисам не проверить: Claude и OpenAI не ответили"); return; }
    const blocked = okRes.filter((x) => AI_BLOCKED.has(x.t.loc));
    const other = okRes.filter((x) => !mineSet.has(x.t.ip));
    if (blocked.length) vSvc.set("bad", "Сервис видит страну, где он не работает: " + blocked.map((x) => esc(x.name) + " — " + where(x)).join(", ") + tail);
    else if (other.length) vSvc.set("warn", "Сервисы видят другой адрес, чем эта страница: " + other.map((x) => esc(x.name) + " — " + where(x)).join(", ") + " — раздельная маршрутизация по доменам" + tail);
    else vSvc.set("ok", "Claude и OpenAI видят тот же адрес: " + [...new Set(okRes.map(where))].join(", ") + tail);
  });

  // TLS: Chromium 131+ договаривается о постквантовом ключе. Другая группа — TLS открыл не браузер
  (() => {
    const kex = S.tls.keyExchangeGroup, cm = chromiumMajor();
    if (!kex) { vTls.remove(); return; }
    const pq = /MLKEM|Kyber/i.test(kex);
    if (cm && cm >= 131 && !pq) vTls.set("warn", "TLS-соединение открыл не браузер: Chromium " + cm + " договаривается о X25519MLKEM768, а пришёл " + esc(kex) + " — посредник с расшифровкой (антивирус, SSL-инспекция) или постквантовый обмен выключен политикой");
    else if (pq) vTls.set("ok", "TLS открыл сам браузер: постквантовый обмен ключом " + esc(kex));
    else vTls.set("info", "TLS: обмен ключом " + esc(kex) + " — для этого браузера сравнить не с чем");
  })();

  // Сеть
  fill(rNet, async () => {
    rNet.sum([S.network.asn ? "AS" + esc(S.network.asn) : null, esc(S.network.org)]);
    let prefix = null, abuse = null;
    if (ip) {
      const [po, ab] = await Promise.allSettled([ripe("prefix-overview", ip), ripe("abuse-contact-finder", ip)]);
      if (po.status === "fulfilled" && po.value.announced) prefix = po.value.resource;
      if (ab.status === "fulfilled") abuse = (ab.value.abuse_contacts || [])[0];
    }
    rNet.body(kv([
      ["ASN", S.network.asn ? lnk("AS" + S.network.asn) : null],
      ["Организация", esc(S.network.org)],
      ["Префикс", prefix ? esc(prefix) : null],
      ["Abuse", abuse ? esc(abuse) : null],
      ["Подробно", ip ? lnk(ip, "всё об адресе " + ip) : null],
    ]));
  });

  // Гео и часовой пояс
  (() => {
    const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || null;
    const a = tz ? offsetOf(tz) : null, b = S.geo.timezone ? offsetOf(S.geo.timezone) : null;
    if (!tz || !b) vTz.set("info", "Часовой пояс: нет данных для сравнения");
    else if (tz === S.geo.timezone || a === b) vTz.set("ok", "Часовой пояс браузера совпадает со страной адреса: " + esc(a));
    else vTz.set("warn", "Часовой пояс браузера " + esc(a) + ", у страны адреса " + esc(b) + " — браузер выдаёт реальное местоположение");
    const langs = navigator.languages || [navigator.language];
    rGeo.sum([esc(place(S.geo.country, S.geo.city)), b ? esc(b) : null]);
    rGeo.body(kv([
      ["Страна", esc(country(S.geo.country)) + (S.geo.isEU ? tag("ЕС") : "")],
      ["Регион", S.geo.region ? esc(S.geo.region) + (S.geo.regionCode ? " (" + esc(S.geo.regionCode) + ")" : "") : null],
      ["Город", esc(S.geo.city)],
      ["Индекс", esc(S.geo.postalCode)],
      ["Координаты", S.geo.latitude ? ext("https://www.google.com/maps?q=" + S.geo.latitude + "," + S.geo.longitude, S.geo.latitude + ", " + S.geo.longitude) : null],
      ["Пояс адреса", S.geo.timezone ? esc(S.geo.timezone) + (b ? " (" + esc(b) + ")" : "") : null],
      ["Пояс браузера", tz ? esc(tz) + (a ? " (" + esc(a) + ")" : "") : null],
      ["Языки браузера", esc(langs.join(", "))],
    ]));
  })();

  // Разрыв RTT: requestStart→responseStart навигации ≈ один круг браузер↔Cloudflare
  (() => {
    if (navRtt == null) { vProxy.set("info", "Посредник: нет Navigation Timing"); return; }
    const br = navRtt;
    if (edgeRtt == null) { vProxy.set("info", "Посредник: Cloudflare не отдал RTT"); return; }
    const gap = br - edgeRtt;
    if (gap > 30 && br > 2 * edgeRtt) vProxy.set("warn", "Соединение с Cloudflare открыл посредник: RTT браузера " + br + " мс против " + edgeRtt + " мс у кромки — прокси (VLESS, SOCKS, HTTP)");
    // QUIC шифруется из конца в конец: прокси, который пересылает UDP, круг не разрывает
    else vProxy.set("ok", "Посредника между браузером и Cloudflare нет: разрыв RTT " + Math.max(gap, 0) + " мс" + (quic ? " (HTTP/3: прокси, пересылающий UDP, так не виден)" : ""));
  })();

  // DNS-утечка
  const dnsDone = (async () => {
    try {
      const id = (await getText("https://bash.ws/id", 6000)).trim();
      for (let i = 1; i <= 6; i++) new Image().src = "https://" + i + "." + id + ".bash.ws/";
      await sleep(3000);
      const dns = (await getJSON("https://bash.ws/dnsleak/test/" + id + "?json", 8000)).filter((x) => x.type === "dns");
      if (!dns.length) { vDns.set("info", "DNS-резолверы не ответили: имена не резолвятся или закэшированы"); rDns.sum(["нет данных"]); rDns.body(muted("резолверы не пришли")); return; }
      const ccs = [...new Set(dns.map((x) => (x.country || "").toUpperCase()).filter(Boolean))];
      const orgs = [...new Set(dns.map((x) => x.org))];
      const asnNum = (s) => (/AS(\d+)/.exec(s || "") || [])[1] || null;
      const resAsns = new Set(dns.map((x) => asnNum(x.asn)).filter(Boolean));
      const isPublic = /cloudflare|google|quad9|opendns|cisco|yandex|adguard|nextdns|controld/i.test(orgs.join(" "));
      // Утечка — когда DNS уходит в сеть прямого выхода, а соединение идёт через другую
      const p = await probes;
      const direct = cfV6 ? p.v6 : p.v4;
      const directAsn = direct && direct !== ip ? asnNum(await asnOf(direct)) : null;
      const where = esc(orgs.join(", ")) + " (" + esc(ccs.map(country).join(", ")) + ")";
      if (directAsn && resAsns.has(directAsn) && String(S.network.asn) !== directAsn) vDns.set("bad", "DNS уходит к провайдеру напрямую, мимо туннеля: " + where);
      else if (S.network.asn && resAsns.has(String(S.network.asn))) vDns.set("ok", "DNS-резолверы в сети адреса соединения: " + where);
      else if (isPublic) vDns.set("ok", "DNS через публичный резолвер: " + where);
      else if (ccs.length && !ccs.includes((S.geo.country || "").toUpperCase())) vDns.set("warn", "DNS-резолверы в другой стране, чем адрес соединения: " + where);
      else vDns.set("ok", "DNS-резолверы: " + where);
      cur.dns = orgs.slice().sort().join(", ") + " (" + ccs.slice().sort().join(", ") + ")";
      rDns.sum([dns.length + " сервер" + (dns.length === 1 ? "" : dns.length < 5 ? "а" : "ов"), esc(orgs.join(", ")), esc(ccs.join(", "))]);
      rDns.body(kv(dns.map((x) => [esc(x.ip), esc(x.asn || x.org || "") + " " + tag(country(x.country))])));
    } catch (e) {
      vDns.set("info", "DNS-резолверы: bash.ws недоступен (" + esc(errText(e)) + ")");
      rDns.sum(["bash.ws недоступен"]); rDns.body(muted(errText(e)));
    }
  })();

  // Репутация
  (async () => {
    let rows, summary;
    try {
      const p = await proxycheck(ip);
      rows = repRows(p);
      const flags = [pcType(p.type), p.vpn === "yes" ? "VPN" : null, p.proxy === "yes" ? "прокси" : null].filter(Boolean);
      summary = flags.map(esc);
      const badFlag = p.vpn === "yes" || p.proxy === "yes";
      vRep.set(badFlag ? "warn" : "ok", "Адрес числится как " + esc(flags.join(", ")) + (p.operator ? " (" + esc(p.operator.name) + ")" : ""));
    } catch (e) {
      rows = [["proxycheck.io", st("warn", "отказ") + ' <span class="empty">' + esc(errText(e)) + "</span>"]];
      summary = ["proxycheck.io отказал"];
      vRep.set("info", "Репутация: " + REP_DENIED);
    }
    const p = await probes;
    rows.push(["Cloudflare WARP", p.warp === "on" ? st("ok", "включён") : p.warp === "plus" ? st("ok", "WARP+") : p.warp === "off" ? "выключен" : muted("нет данных")]);
    rRep.sum(summary); rRep.body(kv(rows));
  })();

  // WebRTC
  const rtcDone = (async () => {
    const cands = [];
    try {
      const pc = new RTCPeerConnection({ iceServers: [{ urls: "stun:stun.cloudflare.com:3478" }] });
      pc.createDataChannel("");
      await pc.setLocalDescription(await pc.createOffer());
      await new Promise((resolve) => {
        const done = () => { pc.onicecandidate = null; resolve(); };
        pc.onicecandidate = (e) => {
          if (!e.candidate) return done();
          const p = e.candidate.candidate.split(" "); // RFC 5245: ... address port typ TYPE
          if (p[4] && p[7]) cands.push({ address: p[4], port: p[5], type: p[7] });
        };
        setTimeout(done, 3500);
      });
      pc.close();
    } catch (e) {
      vRtc.set("info", "WebRTC: ошибка " + esc(e.message)); rRtc.sum(["ошибка"]); rRtc.body(muted(e.message)); return;
    }
    if (!cands.length) { vRtc.set("info", "WebRTC выключен или заблокирован: кандидатов нет"); rRtc.sum(["кандидатов нет"]); rRtc.body(muted("WebRTC заблокирован?")); return; }
    const seen = new Set();
    const uniq = cands.filter((c) => { const k = c.address + "|" + c.type; if (seen.has(k)) return false; seen.add(k); return true; });
    const isPrivate = (a) => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|fc|fd)/.test(a) || a === "::1";
    rRtc.body(kv(uniq.map((c) => [esc(c.type) + (c.address.endsWith(".local") ? tag("mDNS") : isPrivate(c.address) ? tag("локальный") : c.type === "srflx" ? tag("публичный") : ""), esc(c.address + ":" + c.port)])));
    const srflx = uniq.filter((c) => c.type === "srflx").map((c) => c.address);
    cur.rtc = srflx.length ? srflx.slice().sort().join(", ") : "нет публичного";
    rRtc.sum([srflx.length ? esc(srflx.join(", ")) : "публичного адреса нет", uniq.length + " кандидат" + (uniq.length === 1 ? "" : uniq.length < 5 ? "а" : "ов")]);
    if (!srflx.length) { vRtc.set("ok", "WebRTC не раскрывает публичный адрес"); return; }
    // srflx того же семейства должен совпасть с адресом соединения; другое семейство — с прямым замером
    const p = await probes;
    const mineSet = new Set([ip, cfV6 ? p.v4 : p.v6].filter(Boolean));
    const leaked = srflx.filter((a) => !mineSet.has(a));
    if (leaked.length) vRtc.set("bad", "WebRTC выдаёт " + esc(leaked.join(", ")) + " — не адрес соединения, прокси обходится");
    else vRtc.set("ok", "WebRTC показывает адрес соединения, утечки нет");
  })();

  // ─── Сравнение «до и после», отчёт, стабильность ─────────
  const SNAP_KEY = "ip.snap";
  const FIELDS = [["ip", "Адрес соединения"], ["country", "Страна"], ["asn", "Сеть"], ["v4", "IPv4"], ["v6", "IPv6"],
    ["dns", "DNS-резолверы"], ["rtc", "WebRTC"], ["svc", "Claude и OpenAI видят"], ["proto", "Протокол"],
    ["edgeRtt", "RTT Cloudflare, мс"], ["line", "Линия"], ["stab", "Стабильность"]];
  // Если сменился адрес соединения, эти поля тоже должны смениться; прежние значения — трафик мимо нового выхода
  const MUST_CHANGE = ["v6", "dns", "rtc", "svc"];
  const NONE = new Set(["нет", "нет публичного"]);
  const loadSnap = () => { try { return JSON.parse(localStorage.getItem(SNAP_KEY) || "null"); } catch { return null; } };
  const fmtTime = (t) => new Date(t).toLocaleString("ru-RU", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" });
  const saved = loadSnap();
  const vCmp = saved ? verdict("Сравнение: проверяю") : null;
  let ready = false;

  const compare = () => {
    if (!saved) return null;
    const changedIp = saved.data.ip !== cur.ip;
    const same = MUST_CHANGE.filter((k) => saved.data[k] && cur[k] && !NONE.has(cur[k]) && saved.data[k] === cur[k]);
    return { changedIp, same };
  };
  const renderCmp = () => {
    const btns = '<div class="ctl"><button id="cmp-save" type="button"' + (ready ? "" : " disabled") + ">Запомнить этот замер</button>" +
      (saved ? '<button id="cmp-forget" type="button">Забыть замер</button>' : "") +
      '<button id="cmp-report" type="button"' + (ready ? "" : " disabled") + ">Скопировать отчёт</button></div>";
    let table = "";
    if (saved) {
      const cell = (v) => v == null || v === "" ? muted("нет данных") : esc(v);
      table = hint("Замер от " + esc(fmtTime(saved.t)) + " → сейчас") + kv(FIELDS.map(([k, label]) => {
        const a = saved.data[k], b = cur[k];
        if (a == null && b == null) return null;
        const mark = a == null || b == null ? "" : String(a) === String(b) ? tag("то же") : st("warn", " изменилось");
        return [esc(label), cell(a) + " → " + cell(b) + " " + mark];
      }).filter(Boolean));
    }
    rCmp.body(btns + table + '<pre id="cmp-out" hidden></pre>');
    const c = compare();
    rCmp.sum([saved ? "замер от " + esc(fmtTime(saved.t)) : "замера нет", c ? (c.changedIp ? "адрес сменился" : "адрес тот же") : null, c && c.changedIp && c.same.length ? st("warn", "прежними: " + c.same.length) : null]);
    $("cmp-save").onclick = () => {
      try { localStorage.setItem(SNAP_KEY, JSON.stringify({ t: Date.now(), data: cur })); } catch {}
      $("cmp-save").textContent = "Запомнено — смените сеть и откройте страницу заново";
    };
    if ($("cmp-forget")) $("cmp-forget").onclick = () => { try { localStorage.removeItem(SNAP_KEY); } catch {} $("cmp-forget").textContent = "Забыто"; };
    $("cmp-report").onclick = copyReport;
  };
  const labelOf = (k) => (FIELDS.find((f) => f[0] === k) || [k, k])[1];
  const cmpVerdict = () => {
    const c = compare();
    if (!c) return;
    const when = " (замер от " + esc(fmtTime(saved.t)) + ")";
    if (!c.changedIp) vCmp.set("info", "Сравнение: адрес соединения тот же, что в замере" + when + " — сеть не менялась?");
    else if (c.same.length) vCmp.set("warn", "После смены адреса прежними остались: " + esc(c.same.map(labelOf).join(", ")) + when + " — этот трафик идёт мимо нового выхода" + (c.same.includes("dns") ? "; одинаковый DNS — норма, если в браузере свой DoH" : ""));
    else vCmp.set("ok", "После смены адреса сменилось и остальное: IPv6, DNS, WebRTC, выход к сервисам" + when);
  };

  const report = () => {
    const lines = ["ip — диагностика, " + new Date().toLocaleString("ru-RU", { dateStyle: "short", timeStyle: "short" }) + " (время браузера)",
      "Соединение: " + [S.ip.family, country(S.geo.country), cur.asn, S.http.protocol, edgeRtt != null ? "RTT Cloudflare " + edgeRtt + " мс" : null].filter(Boolean).join(", "), ""];
    for (const li of verdicts.querySelectorAll("li")) lines.push("[" + (LEVEL_TEXT[li.className] || li.className) + "] " + li.lastChild.textContent);
    if (cur.stab) lines.push("", "Стабильность линии: " + cur.stab);
    lines.push("", "Адреса скрыты: последний октет IPv4 и хвост IPv6.");
    return maskIp(lines.join("\n"));
  };
  const copyReport = async () => {
    const text = report(), out = $("cmp-out"), b = $("cmp-report");
    out.textContent = text; out.hidden = false; // текст виден сразу: буфер обмена может спросить разрешение
    try { await navigator.clipboard.writeText(text); b.textContent = "Отчёт скопирован"; }
    catch { b.textContent = "Скопировать не удалось — текст ниже"; }
  };
  renderCmp();
  // Кнопки — не позже 8 с: bash.ws (DNS) бывает долгим. Вердикт сравнения — когда готово всё
  const allDone = Promise.allSettled([probes, dnsDone, rtcDone, svcDone, lineDone]);
  Promise.race([allDone, sleep(8000)]).then(() => { ready = true; renderCmp(); });
  allDone.then(() => { renderCmp(); cmpVerdict(); });

  // Стабильность: по кнопке, 1 разогрев + 20 запросов к speed.cloudflare.com
  rStab.sum(["не проверялась"]);
  rStab.body('<div class="ctl"><button id="st-go" type="button">Проверить: 20 запросов</button></div><div id="st-out"></div>');
  $("st-go").onclick = async () => {
    const b = $("st-go"), out = $("st-out");
    b.disabled = true;
    const times = []; let timeouts = 0, q = null;
    for (let i = 0; i <= 20; i++) {
      const t0 = performance.now();
      try {
        const r = await fetch("https://speed.cloudflare.com/__down?bytes=0", { cache: "no-store", signal: AbortSignal.timeout(3000) });
        await r.arrayBuffer();
        if (i) times.push(performance.now() - t0); // первый — разогрев: DNS, TCP, TLS
        const m = /cfL4;desc="\?([^"]+)"/.exec(r.headers.get("server-timing") || "");
        if (m) q = Object.fromEntries(new URLSearchParams(m[1]));
      } catch { if (i) timeouts++; }
      out.textContent = "запрос " + i + " из 20";
    }
    b.disabled = false; b.textContent = "Проверить ещё раз";
    if (!times.length) { rStab.sum([st("bad", "все 20 запросов без ответа")]); out.innerHTML = muted("speed.cloudflare.com не ответил"); return; }
    const s = times.slice().sort((x, y) => x - y), at = (p) => s[Math.min(s.length - 1, Math.ceil(p * s.length) - 1)];
    const med = Math.round(at(0.5)), p95 = Math.round(at(0.95)), min = Math.round(s[0]);
    let jit = 0; for (let i = 1; i < times.length; i++) jit += Math.abs(times[i] - times[i - 1]);
    jit = times.length > 1 ? Math.round(jit / (times.length - 1)) : 0;
    const lost = q ? Number(q.lost || 0) : null, retrans = q ? Number(q.retrans || 0) : null;
    const bad = timeouts > 0 || lost > 0, shaky = jit > 30 || p95 > 2 * med + 20;
    cur.stab = "медиана " + med + " мс, p95 " + p95 + " мс, разброс " + jit + " мс, таймаутов " + timeouts + (lost != null ? ", потерь TCP " + lost : "");
    rStab.sum([st(bad ? "bad" : shaky ? "warn" : "ok", "медиана " + med + " мс"), "p95 " + p95 + " мс", "разброс " + jit + " мс", timeouts ? st("bad", "таймаутов " + timeouts) : null]);
    out.innerHTML = kv([
      ["Запросов", times.length + " из 20" + (timeouts ? ", " + st("bad", "таймаутов " + timeouts) : "")],
      ["Минимум", min + " мс"], ["Медиана", med + " мс"], ["p95", p95 + " мс"],
      ["Разброс (jitter)", st(jit > 30 ? "warn" : "ok", jit + " мс")],
      ["TCP со стороны Cloudflare", q ? "RTT " + Math.round(q.rtt / 1000) + " мс, мин. " + Math.round(q.min_rtt / 1000) + " мс, отправлено пакетов " + esc(q.sent) + ", потерь " + lost + ", ретрансмитов " + retrans : muted("нет Server-Timing")],
    ]);
    renderCmp();
  };

  // Браузер
  (() => {
    const c = navigator.connection || navigator.mozConnection || navigator.webkitConnection;
    const nav = performance.getEntriesByType("navigation")[0];
    const ms = (v) => (v != null && v >= 0) ? Math.round(v) + " мс" : null;
    // Sec-CH-UA: "Google Chrome";v="155", "Chromium";v="155", "Not;A=Brand";v="99"
    const brand = [...(S.http.secChUa || "").matchAll(/"([^"]+)";v="([^"]+)"/g)].map((m) => [m[1], m[2]]).find(([n]) => !/Not.A.Brand|Chromium/i.test(n));
    const uaBrand = brand ? brand[0].replace("Google ", "") + " " + brand[1] : ((/(Firefox|Safari|Edg|Chrome)\/([\d.]+)/.exec(S.http.userAgent || "") || []).slice(1).join(" ") || null);
    rBrowser.sum([esc(uaBrand || (S.http.userAgent || "").slice(0, 40)), esc((S.http.secChUaPlatform || navigator.platform || "").replace(/"/g, "")), screen.width + "×" + screen.height, esc((navigator.languages || [])[0])]);
    rBrowser.body(kv([
      ["User-Agent", esc(S.http.userAgent)],
      ["Client Hints", [S.http.secChUa, S.http.secChUaPlatform, S.http.secChUaMobile].filter(Boolean).map(esc).join(" ") || null],
      ["Accept-Language", esc(S.http.acceptLanguage)],
      ["Платформа", esc(navigator.platform)],
      ["Ядра, память", navigator.hardwareConcurrency + (navigator.deviceMemory ? ", " + navigator.deviceMemory + " ГБ" : "")],
      ["Экран", screen.width + "×" + screen.height + ", окно " + innerWidth + "×" + innerHeight + ", DPR " + devicePixelRatio + ", " + screen.colorDepth + " бит"],
      ["Cookies", navigator.cookieEnabled ? "включены" : "выключены"],
      ["Сеть (Network Information)", c ? [c.effectiveType, c.downlink != null ? c.downlink + " Мбит/с" : null, c.rtt != null ? "RTT " + c.rtt + " мс" : null, c.saveData ? "экономия трафика" : null].filter(Boolean).map(esc).join(", ") : muted("API нет в этом браузере")],
      ["Загрузка страницы", nav ? ["DNS " + ms(nav.domainLookupEnd - nav.domainLookupStart), "TCP " + ms(nav.connectEnd - nav.connectStart), nav.secureConnectionStart ? "TLS " + ms(nav.connectEnd - nav.secureConnectionStart) : null, "TTFB " + ms(nav.responseStart - nav.requestStart), "всего " + ms(nav.responseEnd - nav.requestStart)].filter((x) => x && !x.endsWith("null")).join(", ") : null],
    ]));
  })();

  // Заголовки
  const hs = Object.entries(S.headers || {});
  rHeaders.sum([hs.length + " шт."]);
  rHeaders.body(kv(hs.map(([k, v]) => [esc(k), esc(v)])));
}

// ═══════ IP ════════════════════════════════════════════════
function ipLookup(ip) {
  document.title = ip + " — ip";
  hero.title(esc(ip));
  hero.sub([muted("загружаю")]);
  const sub = { ptr: null, asn: null, geo: null, rep: null };
  const paint = () => hero.sub([sub.asn && esc(sub.asn), sub.geo && esc(sub.geo), sub.ptr && esc(sub.ptr), sub.rep && esc(sub.rep)]);

  const vRep = verdict("Репутация: проверяю");
  const vList = verdict("Чёрные списки: проверяю");
  const vShodan = verdict("Shodan: проверяю");
  const rNet = row("ip-net", "Сеть", "Префикс и AS — по данным RIPEstat (маршруты BGP), контакт abuse — из базы RIR. RPKI — подпись маршрута владельцем сети. Тип сети — PeeringDB.");
  const rOwner = row("ip-owner", "Владелец", "Запись RDAP у регионального регистратора.");
  const rGeo = row("ip-geo", "Гео и репутация", "Гео — MaxMind GeoLite через RIPEstat; репутация — proxycheck.io через воркер.");
  const rList = row("ip-list", "Чёрные списки", "Запрос reversed-ip.<зона> через DoH к пяти DNSBL и к Tor DNSEL. Листинг чаще про рассылку спама с адреса, чем про сам сервер.");
  const rShodan = row("ip-shodan", "Shodan", "Что Shodan видел при своих обходах. Это не наш скан, данные бывают старыми.");
  const rDoms = row("ip-doms", "Домены на адресе", "HackerTarget и ip.thc.org — пассивный DNS, Shodan — имена из сертификатов. Полного списка не даёт никто.");
  const rHist = row("ip-hist", "Маршруты", "История анонсов префикса по данным RIPE RIS: кто и когда. Смена origin AS — смена владельца или хостера.");
  scanRow(ip);

  fill(rNet, async () => {
    const [ptr, po, ab] = await Promise.all([dohOf(arpa(ip), "PTR").catch(() => []), ripe("prefix-overview", ip), ripe("abuse-contact-finder", ip).catch(() => null)]);
    const a = (po.asns || [])[0];
    sub.ptr = ptr[0] ? host(ptr[0]) : null;
    sub.asn = a ? "AS" + a.asn + " " + a.holder : (po.announced ? null : "не анонсируется");
    paint();
    rNet.sum([a ? "AS" + a.asn : "не анонсируется", po.announced ? esc(po.resource) : null, ptr[0] ? esc(host(ptr[0])) : null]);
    const [roa, pdb] = await Promise.all([a && po.announced ? rpki(a.asn, po.resource) : null, a ? peeringdb(a.asn) : null]);
    const roaFmt = roa === "valid" ? st("ok", "valid — маршрут подписан владельцем") : roa === "invalid" ? st("bad", "invalid — анонс не совпадает с ROA, риск перехвата") : roa === "unknown" ? "unknown — префикс без ROA" : null;
    rNet.body(kv([
      ["PTR", ptr.length ? ptr.map((p) => lnk(host(p))).join("<br>") : muted("нет")],
      ["Префикс", po.announced ? esc(po.resource) : muted("не анонсирован" + (po.resource ? ", блок " + po.resource : ""))],
      ["ASN", (po.asns || []).length ? po.asns.map((x) => lnk("AS" + x.asn) + " " + esc(x.holder)).join("<br>") : null],
      ["RPKI", roaFmt],
      ["Тип сети", pdb ? esc(PDB_TYPE[pdb.info_type] || pdb.info_type || "") + (pdb.info_traffic ? ", трафик " + esc(pdb.info_traffic) : "") + (pdb.website ? " " + ext(pdb.website, "сайт") : "") : null],
      ["Блок RIR", po.block ? esc(po.block.desc || po.block.name || "") : null],
      ["Abuse", ab && (ab.abuse_contacts || []).length ? esc(ab.abuse_contacts.join(", ")) : null],
      ["Подробно", ext("https://bgp.tools/prefix/" + (po.resource || ip), "bgp.tools") + ", " + ext("https://bgp.he.net/ip/" + ip, "bgp.he.net")],
    ]));
  });

  fill(rList, async () => {
    if (ip.includes(":")) { vList.set("info", "Чёрные списки: для IPv6 не проверяются"); rList.sum(["IPv6 не проверяется"]); rList.body(muted("DNSBL работают по IPv4")); return; }
    const [bl, tor] = await Promise.all([dnsblCheck(ip), torExit(ip)]);
    const listed = bl.filter((x) => x.listed);
    const errs = bl.filter((x) => x.error).length, answered = bl.length - errs;
    const flags = [...listed.map((x) => x.name), tor ? "Tor exit" : null].filter(Boolean);
    if (flags.length) vList.set("warn", "Адрес числится: " + esc(flags.join(", ")));
    else if (!answered) vList.set("info", "Чёрные списки не проверить: ни один из " + bl.length + " не ответил");
    else vList.set("ok", "В чёрных списках не числится: проверено " + answered + " из " + bl.length + (tor === null ? ", Tor DNSEL не ответил" : ""));
    rList.sum([listed.length ? st("warn", listed.length + " из " + bl.length) : answered ? "чист, " + answered + " из " + bl.length : "нет ответа", tor ? st("warn", "Tor exit") : null]);
    rList.body(kv([...bl.map((x) => [esc(x.name), x.error ? muted("нет ответа") : x.listed ? st("warn", "числится " + esc(x.codes.join(", "))) : st("ok", "нет")]),
      ["Tor exit node", tor ? st("warn", "да") : tor === null ? muted("нет ответа") : st("ok", "нет")]]));
  });

  fill(rOwner, async () => {
    const r = await getJSON("https://rdap.org/ip/" + encodeURIComponent(ip), 25000);
    const ents = [];
    const walk = (xs) => (xs || []).forEach((e) => {
      const v = (e.vcardArray && e.vcardArray[1]) || [];
      const get = (k) => (v.find((x) => x[0] === k) || [])[3];
      if (get("fn") || get("email")) ents.push([esc((e.roles || []).join(", ") || "контакт"), esc(get("fn") || e.handle || "") + (get("email") ? ", " + esc(get("email")) : "")]);
      walk(e.entities);
    });
    walk(r.entities);
    const remarks = (r.remarks || []).flatMap((x) => x.description || []).join(" ");
    rOwner.sum([esc(r.name), r.country ? esc(country(r.country)) : null, esc(r.type)]);
    rOwner.body(kv([
      ["Сеть", esc([r.name, r.handle].filter(Boolean).join(", "))],
      ["Диапазон", esc((r.startAddress || "") + " – " + (r.endAddress || ""))],
      ["Тип", esc(r.type)],
      ["Страна", r.country ? esc(country(r.country)) : null],
      ...ents.slice(0, 8),
      ["Примечания", remarks ? esc(remarks.slice(0, 400)) : null],
    ]));
  });

  fill(rGeo, async () => {
    const [g, p] = await Promise.allSettled([ripe("maxmind-geo-lite", ip), proxycheck(ip)]);
    const loc = g.status === "fulfilled" ? (((g.value.located_resources || [])[0] || {}).locations || [])[0] : null;
    const rows = [];
    if (loc) {
      sub.geo = flag(loc.country) + place(loc.country, loc.city);
      rows.push(["Место", esc(place(loc.country, loc.city))]);
      if (loc.latitude) rows.push(["Координаты", ext("https://www.google.com/maps?q=" + loc.latitude + "," + loc.longitude, loc.latitude + ", " + loc.longitude)]);
    } else rows.push(["Гео", muted(g.status === "fulfilled" ? "нет данных" : errText(g.reason))]);
    if (p.status === "fulfilled") {
      const x = p.value, flags = [pcType(x.type), x.vpn === "yes" ? "VPN" : null, x.proxy === "yes" ? "прокси" : null].filter(Boolean);
      rows.push(...repRows(x));
      sub.rep = flags.join(", ");
      vRep.set(x.vpn === "yes" || x.proxy === "yes" ? "warn" : "ok", "Адрес числится как " + esc(flags.join(", ")) + (x.operator ? " (" + esc(x.operator.name) + ")" : ""));
    } else {
      rows.push(["proxycheck.io", st("warn", "отказ")]);
      vRep.set("info", "Репутация: " + REP_DENIED);
    }
    paint();
    rGeo.sum([loc ? esc(place(loc.country, loc.city)) : null, sub.rep ? esc(sub.rep) : "репутация неизвестна"]);
    rGeo.body(kv(rows));
  });

  const shodan = fetch("https://internetdb.shodan.io/" + encodeURIComponent(ip), { signal: AbortSignal.timeout(10000) })
    .then((r) => r.status === 404 ? null : r.ok ? r.json() : Promise.reject(new Error("HTTP " + r.status)));
  fill(rShodan, async () => {
    const s = await shodan;
    if (!s) { vShodan.set("info", "Shodan этот адрес не видел"); rShodan.sum(["адрес не встречался"]); rShodan.body(muted("Shodan этот адрес не видел")); return; }
    const vulns = s.vulns || [], ports = s.ports || [];
    vShodan.set(vulns.length ? "bad" : "ok", vulns.length ? "Shodan: " + vulns.length + " известных уязвимостей, порты " + esc(ports.join(", ")) : "Shodan: уязвимостей не числится" + (ports.length ? ", порты " + esc(ports.join(", ")) : ""));
    rShodan.sum([ports.length ? "порты " + esc(ports.join(", ")) : "портов нет", vulns.length ? st("bad", vulns.length + " CVE") : null, ...(s.tags || []).map(esc)]);
    rShodan.body(kv([
      ["Порты", ports.length ? esc(ports.join(", ")) : muted("нет")],
      ["Имена", (s.hostnames || []).length ? s.hostnames.map((h) => lnk(h)).join("<br>") : null],
      ["Метки", (s.tags || []).length ? esc(s.tags.join(", ")) : null],
      ["ПО (CPE)", (s.cpes || []).length ? s.cpes.map(esc).join("<br>") : null],
      ["Уязвимости", vulns.length ? vulns.slice(0, 20).map((v) => ext("https://nvd.nist.gov/vuln/detail/" + v, v)).join(", ") : st("ok", "известных нет")],
    ]));
  });
  shodan.catch(() => vShodan.set("info", "Shodan недоступен"));

  fill(rDoms, async () => {
    const textOf = (url) => fetch(url, { signal: AbortSignal.timeout(12000) }).then((r) => r.text());
    const [ht, thc, sh] = await Promise.allSettled([
      textOf("https://api.hackertarget.com/reverseiplookup/?q=" + encodeURIComponent(ip)),
      textOf("https://ip.thc.org/" + encodeURIComponent(ip) + "?l=100"),
      shodan,
    ]);
    const names = new Map(), notes = [];
    const add = (n, src) => { n = n.trim().toLowerCase().replace(/\.$/, ""); if (isDomain(n)) (names.get(n) || names.set(n, new Set()).get(n)).add(src); };
    if (ht.status === "fulfilled") {
      const lines = ht.value.trim().split("\n");
      if (lines.some((l) => isDomain(l.trim()))) lines.forEach((l) => add(l, "hackertarget")); else notes.push("HackerTarget: " + ht.value.trim().slice(0, 100));
    } else notes.push("HackerTarget: " + errText(ht.reason));
    if (thc.status === "fulfilled") stripAnsi(thc.value).split("\n").filter((l) => !l.startsWith(";")).forEach((l) => add(l, "thc")); else notes.push("ip.thc.org: " + errText(thc.reason));
    if (sh.status === "fulfilled" && sh.value) (sh.value.hostnames || []).forEach((h) => add(h, "shodan"));
    rDoms.sum([names.size ? names.size + " имён" : "имён не найдено"]);
    rDoms.body(list([...names].sort().map(([n, src]) => lnk(n) + [...src].map(tag).join(""))) + (notes.length ? '<p class="hint">' + esc(notes.join("; ")) + "</p>" : ""));
  });

  fill(rHist, async () => {
    const d = await ripe("routing-history", ip, "&starttime=2005-01-01T00:00");
    const rows = [];
    for (const o of d.by_origin || []) for (const p of o.prefixes || []) {
      const t = p.timelines || [];
      if (!t.length) continue;
      rows.push({ prefix: p.prefix, len: Number(p.prefix.split("/")[1]), origin: o.origin, from: t[0].starttime.slice(0, 10), to: t[t.length - 1].endtime.slice(0, 10) });
    }
    rows.sort((a, b) => b.len - a.len || a.from.localeCompare(b.from));
    if (!rows.length) { rHist.sum(["маршрутов не было"]); rHist.body(muted("RIS не видел анонсов этого адреса")); return; }
    const cur = rows[0];
    rHist.sum(["анонс с " + esc(cur.from), lnk("AS" + cur.origin), rows.length > 1 ? rows.length + " записей" : null]);
    rHist.body(kv(rows.slice(0, 12).map((r) => [esc(r.prefix), lnk("AS" + r.origin) + " с " + esc(r.from) + " по " + esc(r.to)])));
  });
}

// ═══════ Сканер портов (воркер) ════════════════════════════
const PRESETS = {
  "Типовые (40)": "21,22,23,53,80,81,110,135,139,143,443,445,465,587,853,993,995,1080,1194,1433,1723,2000,3128,3306,3389,5000,5001,5432,5900,6379,8000,8080,8291,8443,8728,8729,8888,9000,9100,10050",
  "MikroTik": "21,22,23,53,80,443,1723,2000,8080,8291,8728,8729",
  "Веб": "80,81,443,3000,5000,8000,8008,8080,8081,8088,8443,8888,9000,9443",
  "NAS Synology": "21,22,80,139,443,445,548,873,2023,5000,5001,5005,5006,6690",
  "VPN и прокси": "443,1080,1194,1723,2053,2083,2087,2096,3128,8080,8388,8443,50000,54321",
  "1–1024": "1-1024",
};
const SERVICES = { 21: "FTP", 22: "SSH", 23: "Telnet", 53: "DNS", 80: "HTTP", 81: "HTTP", 110: "POP3", 135: "MS RPC", 139: "NetBIOS", 143: "IMAP",
  443: "HTTPS", 445: "SMB", 465: "SMTPS", 548: "AFP", 587: "SMTP submission", 853: "DNS over TLS", 873: "rsync", 993: "IMAPS", 995: "POP3S",
  1080: "SOCKS", 1194: "OpenVPN", 1433: "MS SQL", 1723: "PPTP", 2000: "MikroTik bandwidth-test", 2023: "SFTP NAS", 3128: "HTTP-прокси",
  3306: "MySQL", 3389: "RDP", 5000: "DSM HTTP", 5001: "DSM HTTPS", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 6690: "Synology Drive",
  8080: "HTTP alt", 8291: "WinBox", 8443: "HTTPS alt", 8728: "RouterOS API", 8729: "RouterOS API-SSL", 9100: "принтер", 10050: "Zabbix agent", 27017: "MongoDB", 54321: "x-ui" };

function scanRow(target) {
  const me = S.ip && S.ip.connecting;
  const r = row("scan", "Порты", "TCP connect с кромки Cloudflare — так порт видит интернет. UDP (WireGuard, DNS) так не проверить. " +
    "Без ключа сканируется только свой адрес" + (me ? " (" + esc(me) + ")" : "") + ", чужой — с ключом. Порт 25 и адреса Cloudflare закрыты. Каждые 40 портов — один вызов воркера.");
  let key = ""; try { key = localStorage.getItem("ip.scanKey") || ""; } catch {}
  r.sum(["не проверялись"]);
  r.body('<div class="ctl"><select id="sc-preset">' + Object.keys(PRESETS).map((k) => "<option>" + esc(k) + "</option>").join("") + "<option>свои</option></select>" +
    '<input id="sc-ports" style="flex:3 1 260px" value="' + PRESETS["Типовые (40)"] + '">' +
    '<input id="sc-key" type="password" placeholder="ключ для чужих адресов" value="' + esc(key) + '">' +
    '<button id="sc-go" type="button">Сканировать</button></div><div id="sc-out"></div>');
  $("sc-preset").onchange = (e) => { if (PRESETS[e.target.value]) $("sc-ports").value = PRESETS[e.target.value]; };
  $("sc-go").onclick = () => runScan(target, r);
}

async function runScan(target, r) {
  const key = $("sc-key").value.trim();
  try { localStorage.setItem("ip.scanKey", key); } catch {}
  const ports = [];
  for (const part of $("sc-ports").value.split(/[\s,]+/).filter(Boolean)) {
    const [a, b = a] = part.split("-").map(Number);
    for (let p = a; p <= b && ports.length < 2048; p++) if (p >= 1 && p <= 65535 && !ports.includes(p)) ports.push(p);
  }
  if (!ports.length) return;
  const batches = [];
  for (let i = 0; i < ports.length; i += 40) batches.push(ports.slice(i, i + 40));
  const results = [];
  let done = 0, fail = null;
  const name = (p) => p + (SERVICES[p] ? " " + SERVICES[p] : "");
  const render = () => {
    const by = (s) => results.filter((x) => x.state === s);
    const open = by("open").sort((a, b) => a.port - b.port);
    r.sum([done < ports.length ? "проверено " + done + " из " + ports.length : ports.length + " проверено", open.length ? st(open.length ? "warn" : "ok", "открыто " + open.length) : (done ? "открытых нет" : null)]);
    $("sc-out").innerHTML =
      (fail ? '<p class="hint">' + st("bad", esc(fail)) + "</p>" : "") +
      (open.length ? kv(open.map((x) => [esc(name(x.port)), st("ok", "открыт") + ", " + x.ms + " мс" + (x.banner ? "<br>" + esc(x.banner) : "")])) : (done >= ports.length && !fail ? muted("открытых портов нет") : "")) +
      (results.length ? fold("все порты: закрыто " + by("closed").length + ", без ответа " + by("filtered").length,
        kv(results.slice().sort((a, b) => a.port - b.port).map((x) => [esc(name(x.port)), esc(x.state === "open" ? "открыт" : x.state === "closed" ? "закрыт" : x.state === "filtered" ? "без ответа" : "запрещён") + (x.note ? ' <span class="empty">' + esc(x.note) + "</span>" : "")]))) : "");
  };
  $("sc-go").disabled = true;
  render();
  let next = 0;
  await Promise.all([0, 1].map(async () => {
    while (next < batches.length && !fail) {
      const b = batches[next++];
      try {
        const res = await fetch("/scan?host=" + encodeURIComponent(target) + "&ports=" + b.join(","), { headers: key ? { "X-Scan-Key": key } : {}, signal: AbortSignal.timeout(60000) });
        const j = await res.json();
        if (!res.ok) fail = j.error || "HTTP " + res.status; else results.push(...j.results);
      } catch (e) { fail = errText(e); }
      done += b.length;
      render();
    }
  }));
  $("sc-go").disabled = false;
}

// ═══════ AS ════════════════════════════════════════════════
function asnLookup(as) {
  const n = as.slice(2);
  document.title = as + " — ip";
  hero.title(esc(as));
  hero.sub([muted("загружаю")]);
  const rOv = row("as-ov", "Обзор");
  const rPref = row("as-pref", "Префиксы", "Что AS анонсирует в BGP сейчас, по данным RIPE RIS.");
  const rNb = row("as-nb", "Соседи", "Апстримы — через кого AS выходит в мир, клиенты — кто выходит через неё.");
  fill(rOv, async () => {
    const [d, pdb] = await Promise.all([ripe("as-overview", as), peeringdb(as)]);
    hero.sub([esc(d.holder), pdb ? esc(PDB_TYPE[pdb.info_type] || pdb.info_type) : null, d.announced ? "анонсируется" : "не анонсируется"]);
    rOv.sum([esc(d.holder), pdb ? esc(PDB_TYPE[pdb.info_type] || pdb.info_type) : null]);
    rOv.body(kv([["Владелец", esc(d.holder)], ["Анонсируется", d.announced ? st("ok", "да") : st("warn", "нет")],
      ["Тип сети", pdb ? esc(PDB_TYPE[pdb.info_type] || pdb.info_type || "") : null],
      ["Охват, трафик", pdb ? esc([pdb.info_scope, pdb.info_traffic].filter(Boolean).join(", ")) : null],
      ["Сайт", pdb && pdb.website ? ext(pdb.website, pdb.website) : null],
      ["Блок", d.block ? esc(d.block.desc || "") : null],
      ["Подробно", ext("https://bgp.tools/as/" + n, "bgp.tools") + ", " + ext("https://bgp.he.net/AS" + n, "bgp.he.net") + ", " + ext("https://www.peeringdb.com/asn/" + n, "PeeringDB")]]));
  });
  fill(rPref, async () => {
    const p = ((await ripe("announced-prefixes", as)).prefixes || []).map((x) => x.prefix);
    const v4 = p.filter((x) => !x.includes(":")).length;
    rPref.sum([p.length + " префиксов", v4 ? v4 + " IPv4" : null, p.length - v4 ? (p.length - v4) + " IPv6" : null]);
    rPref.body(list(p.map((x) => lnk(x.split("/")[0], x))));
  });
  fill(rNb, async () => {
    const ns = (await ripe("asn-neighbours", as)).neighbours || [];
    const g = (t) => ns.filter((x) => x.type === t).sort((a, b) => b.power - a.power).slice(0, 40).map((x) => lnk("AS" + x.asn)).join(", ") || muted("нет");
    rNb.sum([ns.filter((x) => x.type === "left").length + " апстримов", ns.filter((x) => x.type === "right").length + " клиентов"]);
    rNb.body(kv([["Апстримы", g("left")], ["Клиенты", g("right")], ["Не определено", g("uncertain")]]));
  });
}

// ═══════ Домен ═════════════════════════════════════════════
const WORDS = ("www mail smtp imap pop pop3 webmail mx autodiscover autoconfig ftp sftp ssh vpn vpn1 vpn2 remote rdp owa exchange " +
  "cpanel panel admin dashboard portal api app apps dev test stage staging beta demo old new m mobile shop store blog news forum " +
  "wiki docs help support status monitor grafana git gitlab jenkins ci cdn static img images media files download upload backup " +
  "db mysql sql ns ns1 ns2 dns cloud crm erp intranet proxy gw gateway router office lk my account login auth sso id pay billing " +
  "cabinet nas cam video stream chat bot tg").split(" ");
const DKIM = ["default", "mail", "dkim", "google", "selector1", "selector2", "k1", "s1", "s2", "mailru", "yandex", "smtp", "mx"];
const TXTV = (s) => s.replace(/^"|"$/g, "").replace(/" "/g, "");

// Диапазоны Cloudflare — чтобы отличить проксированный адрес от реального origin
const ip2int = (ip) => ip.split(".").reduce((a, o) => ((a * 256 + (+o)) >>> 0), 0);
const CF4 = ["173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22"]
  .map((c) => { const [n, b] = c.split("/"); return [ip2int(n), (-1 << (32 - +b)) >>> 0]; });
const CF6 = ["2400:cb00", "2606:4700", "2803:f800", "2405:b500", "2405:8100", "2a06:98c", "2c0f:f248"];
const inCloudflare = (ip) => ip.includes(":") ? CF6.some((p) => ip.toLowerCase().startsWith(p)) : (() => { const x = ip2int(ip); return CF4.some(([n, m]) => ((x & m) >>> 0) === n); })();
// Сервисы, где брошенный CNAME даёт захват поддомена
const TAKEOVER = /(github\.io|herokuapp\.com|herokudns\.com|wordpress\.com|pantheonsite\.io|s3[.-][\w-]*amazonaws\.com|cloudfront\.net|azurewebsites\.net|cloudapp\.net|trafficmanager\.net|blob\.core\.windows\.net|bitbucket\.io|fastly\.net|ghost\.io|zendesk\.com|surge\.sh|netlify\.(app|com)|readthedocs\.io|unbouncepages\.com|wixdns\.net|helpscoutdocs\.com|statuspage\.io|launchrock\.com|tumblr\.com|myshopify\.com|bigcartel\.com|cargocollective\.com|readme\.io|uservoice\.com|fly\.dev)/i;

function domainLookup(d) {
  document.title = d + " — ip";
  hero.title(esc(d));
  hero.sub([muted("загружаю")]);
  const sub = { ip: null, host: null, ns: null, reg: null };
  const paint = () => hero.sub([sub.ip && esc(sub.ip), sub.host && esc(sub.host), sub.ns && esc(sub.ns), sub.reg && esc(sub.reg)]);

  const vWhois = verdict("Регистрация: проверяю");
  const vMail = verdict("Почта: проверяю");
  const vSec = verdict("DNSSEC: проверяю");
  const vHttp = verdict("Сайт: проверяю");
  const vRu = verdict("Доступность из РФ: проверяю");
  const vOrigin = verdict("Origin за Cloudflare: проверяю");
  const vTake = verdict("Захват поддомена: проверяю");

  const rDns = row("d-dns", "DNS", "DoH Cloudflare из браузера. Это записи имени " + esc(d) + "; все записи зоны без AXFR не отдаёт ни один сервер.");
  const rRu = row("d-ru", "Доступность из РФ", "HTTPS-запрос к сайту с узлов Globalping в России. Отвечает на главный вопрос нашей экологии: открывается ли сайт у абонентов в РФ и какой адрес выдаёт их DNS.");
  const rAddr = row("d-addr", "Адреса", "Чей каждый адрес — по маршрутам BGP (RIPEstat).");
  const rMail = row("d-mail", "Почта");
  const rWhois = row("d-whois", "Whois", "Через воркер, TCP 43: у .ru нет RDAP. Геодомены (spb.ru, msk.ru) ведёт RU-CENTER.");
  const rHttp = row("d-http", "Сайт", "Запрос с кромки Cloudflare, не из РФ. «За Cloudflare» — по адресам в DNS; Server — отдельным сырым запросом: в ответе fetch() его подменяет рантайм воркеров.");
  const rCert = row("d-cert", "Сертификаты", "Выпуски по журналам Certificate Transparency (Cert Spotter), действующие.");
  const rSub = row("d-sub", "Поддомены", "Журналы сертификатов, ip.thc.org и перебор " + WORDS.length + " частых имён. Внутренние имена без сертификатов так не найти.");
  const rOrigin = row("d-origin", "Origin за Cloudflare", "Если апекс проксируется Cloudflare, реальный сервер иногда виден через поддомены на прямом адресе. Из уже собранных поддоменов, без новых запросов.");
  const rTake = row("d-take", "Захват поддомена", "CNAME на внешний сервис (GitHub Pages, Heroku, S3 и др.), который перестал резолвиться, — брошенная запись: сервис можно занять и отвечать от имени поддомена.");
  const rAxfr = row("d-axfr", "Перенос зоны (AXFR)", "Попытка выгрузить зону целиком с каждого NS по TCP 53. Почти всегда запрещён; если открыт — вся зона видна снаружи, грубая ошибка настройки DNS. Через воркер, по раскрытию раздела.");
  const rUrl = row("d-url", "Адреса страниц", "Ссылки с главной, sitemap из robots.txt и Web Archive. Sitemap и Web Archive — два вызова воркера, по раскрытию раздела.");
  const rHist = row("d-hist", "История", "Год регистрации по whois, снимки Web Archive по годам — возраст сайта и перерывы.");

  const zone = dohRaw(d, "SOA").then((j) => { const soa = (j.Answer || []).concat(j.Authority || []).find((a) => a.type === 6); return soa ? host(soa.name) : d; }).catch(() => d);
  const TYPES = ["A", "AAAA", "CNAME", "NS", "SOA", "MX", "TXT", "CAA", "HTTPS", "DS", "DNSKEY"];
  const dns = Promise.all(TYPES.map((t) => dohRaw(d, t).then((j) => [t, j]).catch(() => [t, null]))).then(Object.fromEntries);
  const recs = (r, t) => r[t] ? (r[t].Answer || []).filter((x) => x.type === TYPE[t]).map((x) => x.data) : [];

  fill(rDns, async () => {
    const r = await dns, z = await zone;
    const a = recs(r, "A"), aaaa = recs(r, "AAAA"), cname = recs(r, "CNAME"), ns = recs(r, "NS"), ds = recs(r, "DS");
    const ad = r.A && r.A.AD;
    sub.ip = a[0] || aaaa[0] || (cname[0] ? "CNAME " + host(cname[0]) : "адреса нет");
    const nsHost = (ns.length ? ns : recs(r, "SOA")).map((x) => host(x.split(" ")[0]));
    const nsOrg = nsHost[0] ? nsHost[0].split(".").slice(-2).join(".") : null;
    sub.ns = nsOrg ? "NS " + nsOrg : null;
    paint();
    // Второй резолвер: расхождение — DNS ещё расходится или отдаёт разное по регионам
    let google = null;
    try { google = ((await dohRaw(d, "A", "https://dns.google/resolve")).Answer || []).filter((x) => x.type === 1).map((x) => x.data).sort(); } catch {}
    const same = google ? JSON.stringify(google) === JSON.stringify(a.slice().sort()) : null;
    vSec.set(ds.length ? (ad ? "ok" : "warn") : "info", ds.length ? (ad ? "DNSSEC: зона подписана, подпись проверена" : "DNSSEC: DS есть, но резолвер подпись не подтвердил") : "DNSSEC не включён");
    const fmt = { A: lnk, AAAA: lnk, CNAME: (v) => lnk(host(v)), NS: (v) => lnk(host(v)), MX: (v) => { const [p, h] = v.split(" "); return esc(p) + " " + lnk(host(h || "")); }, TXT: (v) => esc(TXTV(v)) };
    const rows = TYPES.filter((t) => recs(r, t).length).map((t) => [t, t === "DNSKEY" ? recs(r, t).length + " ключа" : recs(r, t).map((v) => (fmt[t] || esc)(v)).join("<br>")]);
    rows.push(["DNSSEC", ds.length ? st(ad ? "ok" : "warn", ad ? "подписана, проверена" : "DS есть, подпись не подтверждена") : "нет"]);
    rows.push(["Google DNS", google === null ? muted("нет ответа") : same ? st("ok", "те же адреса") : st("warn", "другие: " + esc(google.join(", ") || "пусто"))]);
    if (z !== d) rows.push(["Зона", lnk(z)]);
    rDns.sum([a.length ? a.length + " A" : null, aaaa.length ? aaaa.length + " AAAA" : null, cname.length ? "CNAME" : null, recs(r, "MX").length ? recs(r, "MX").length + " MX" : null, recs(r, "TXT").length ? recs(r, "TXT").length + " TXT" : null, ds.length ? "DNSSEC" : null, same === false ? st("warn", "резолверы расходятся") : null]);
    rDns.body(kv(rows));
  });

  fill(rAddr, async () => {
    const r = await dns;
    const ips = recs(r, "A").concat(recs(r, "AAAA")).slice(0, 12);
    if (!ips.length) { rAddr.sum(["адресов нет"]); rAddr.body(muted("у имени нет A и AAAA")); return; }
    const rows = await Promise.all(ips.map(async (ip) => {
      try { const po = await ripe("prefix-overview", ip); const a = (po.asns || [])[0]; return [lnk(ip), a ? lnk("AS" + a.asn) + " " + esc(a.holder) : muted("не анонсирован"), a ? a.holder : null]; }
      catch (e) { return [lnk(ip), muted(errText(e)), null]; }
    }));
    const holders = [...new Set(rows.map((x) => x[2]).filter(Boolean))];
    sub.host = holders[0] || null; paint();
    rAddr.sum([ips.length + " адрес" + (ips.length === 1 ? "" : ips.length < 5 ? "а" : "ов"), ...holders.map(esc)]);
    rAddr.body(kv(rows.map((x) => [x[0], x[1]])));
  });

  fill(rMail, async () => {
    const r = await dns;
    const txt = (name) => dohOf(name, "TXT").then((a) => a.map(TXTV)).catch(() => []);
    const [dmarc, sts, rpt, ...dkim] = await Promise.all([txt("_dmarc." + d), txt("_mta-sts." + d), txt("_smtp._tls." + d), ...DKIM.map((s) => txt(s + "._domainkey." + d).then((v) => v.length ? s : null))]);
    const mx = recs(r, "MX"), spf = recs(r, "TXT").map(TXTV).filter((s) => s.startsWith("v=spf1"));
    const dm = dmarc.find((s) => s.startsWith("v=DMARC1")), pol = dm && (/p=(\w+)/.exec(dm) || [])[1];
    const sel = dkim.filter(Boolean);
    const mxHost = mx[0] ? host(mx[0].split(" ")[1] || "") : null;
    if (!mx.length) vMail.set("info", "Почта: MX нет, домен письма не принимает" + (spf.length ? ", SPF есть" : ""));
    else {
      const bad = [!spf.length ? "нет SPF" : spf.length > 1 ? "два SPF" : null, !dm ? "нет DMARC" : (pol !== "reject" && pol !== "quarantine") ? "DMARC только наблюдает" : null].filter(Boolean);
      vMail.set(bad.length ? "warn" : "ok", "Почта на " + esc(mxHost) + (bad.length ? ": " + esc(bad.join(", ")) : ": SPF и DMARC p=" + esc(pol) + " на месте"));
    }
    rMail.sum([mxHost ? esc(mxHost) : "MX нет", spf.length ? "SPF" : st("warn", "без SPF"), dm ? "DMARC " + esc(pol || "?") : (mx.length ? st("warn", "без DMARC") : null), sel.length ? "DKIM" : null]);
    rMail.body(kv([
      ["MX", mx.length ? mx.map((v) => { const [p, h] = v.split(" "); return esc(p) + " " + lnk(host(h || "")); }).join("<br>") : muted("нет")],
      ["SPF", spf.length ? (spf.length > 1 ? st("bad", "записей " + spf.length + " — по стандарту ошибка") + "<br>" : "") + spf.map(esc).join("<br>") : muted("нет")],
      ["DMARC", dm ? esc(dm) : muted("нет")],
      ["DKIM", sel.length ? "селекторы " + esc(sel.join(", ")) : muted("из " + DKIM.length + " частых селекторов ни одного")],
      ["MTA-STS", sts.length ? esc(sts.join(" ")) : null],
      ["TLS-RPT", rpt.length ? esc(rpt.join(" ")) : null],
    ]));
  });

  const whois = zone.then((z) => getJSON("/whois?q=" + encodeURIComponent(z), 30000));
  const whoisInfo = whois.then((j) => {
    const t = j.text || "";
    const pick = (re) => (re.exec(t) || [])[1];
    const norm = (s) => s && s.trim().replace(/^(\d{4})\.(\d{2})\.(\d{2})/, "$1-$2-$3").slice(0, 10);
    return { query: j.query, servers: j.servers || [], text: t,
      reg: (pick(/^\s*(?:registrar|Registrar|Sponsoring Registrar):\s*(.+)$/m) || "").trim() || null,
      created: norm(pick(/^\s*(?:created|Creation Date|Created On|Registered on):\s*(.+)$/im)),
      exp: norm(pick(/^\s*(?:paid-till|Registry Expiry Date|Registrar Registration Expiration Date|Expiration Date|Expiry Date):\s*(.+)$/im)),
      ns: [...t.matchAll(/^\s*(?:nserver|Name Server):\s*(\S+)/gim)].map((m) => m[1].toLowerCase()),
      state: pick(/^\s*state:\s*(.+)$/im) };
  });
  fill(rWhois, async () => {
    const w = await whoisInfo;
    sub.reg = w.reg || null; paint();
    if (w.exp) { const n = daysLeft(w.exp); vWhois.set(n < 0 ? "bad" : n < 30 ? "warn" : "ok", (n < 0 ? "Регистрация истекла " + -n + " дн. назад" : "Регистрация оплачена ещё на " + n + " дн., до " + esc(w.exp)) + (w.reg ? " (" + esc(w.reg) + ")" : "")); }
    else vWhois.set("info", "Регистрация: срок в whois не указан" + (w.reg ? ", регистратор " + esc(w.reg) : ""));
    rWhois.sum([w.reg ? esc(w.reg) : null, w.created ? "с " + esc(w.created) : null, w.exp ? "до " + esc(w.exp) : null]);
    rWhois.body(kv([
      ["Домен", lnk(w.query)], ["Регистратор", esc(w.reg)], ["Создан", esc(w.created)], ["Оплачен до", w.exp ? fmtLeft(w.exp) : null],
      ["Состояние", esc(w.state)], ["NS", w.ns.length ? w.ns.map((h) => lnk(h)).join("<br>") : null], ["Серверы whois", esc(w.servers.join(" → "))],
    ]) + fold("полный ответ", "<pre>" + esc(w.text) + "</pre>"));
  });
  whois.catch(() => vWhois.set("info", "Регистрация: whois не ответил"));

  const site = (what) => getJSON("/site?d=" + encodeURIComponent(d) + "&what=" + what, 40000);
  const home = site("home");
  fill(rHttp, async () => {
    const h = await home;
    if (h.error) throw new Error(h.error);
    const H = h.headers || {}, last = h.chain[h.chain.length - 1];
    const https = last.url.startsWith("https://"), hsts = !!H["strict-transport-security"];
    // «За Cloudflare» — по DNS конечного хоста: server и cf-ray в ответе воркеру подставляет рантайм
    const fin = new URL(last.url).hostname, r = await dns;
    const ips = fin === d ? recs(r, "A").concat(recs(r, "AAAA"))
      : (await Promise.all(["A", "AAAA"].map((t) => doh(fin, t).catch(() => [])))).flat().filter((x) => x.type === 1 || x.type === 28).map((x) => x.data);
    const cf = ips.length > 0 && ips.every(inCloudflare);
    const srv = H.server || (cf ? "cloudflare" : null);
    vHttp.set(h.status >= 200 && h.status < 400 ? (https && hsts ? "ok" : "warn") : "bad",
      h.status >= 400 ? "Сайт отвечает " + h.status : "Сайт отвечает " + h.status + (https ? " по HTTPS" : st("warn", " без HTTPS")) + (hsts ? ", HSTS есть" : ", HSTS нет") + (srv ? ", " + esc(srv) : "") + (cf ? ", за Cloudflare" : ""));
    rHttp.sum([esc(h.status), srv ? esc(srv) : null, cf ? "Cloudflare" : null, hsts ? "HSTS" : null, H["alt-svc"] && H["alt-svc"].includes("h3") ? "HTTP/3" : null]);
    rHttp.body(kv([
      ["Редиректы", h.chain.map((x) => esc(x.status + " " + x.url)).join("<br>")],
      ["Заголовок страницы", esc(h.title)],
      ["Сервер", srv ? esc(srv) + (cf ? tag("за Cloudflare") : "") : null],
      ["X-Powered-By", H["x-powered-by"] ? st("warn", esc(H["x-powered-by"])) : null],
      ["HSTS", hsts ? esc(H["strict-transport-security"]) : muted("нет")],
      ["CSP", H["content-security-policy"] ? "есть" : muted("нет")],
      ["HTTP/3", H["alt-svc"] && H["alt-svc"].includes("h3") ? "объявлен" : muted("нет")],
      ["Внешние ссылки", h.external.length ? h.external.slice(0, 40).map((x) => lnk(x)).join(", ") : null],
    ]) + fold("все заголовки", kv(Object.entries(H).map(([k, v]) => [esc(k), esc(v)]))));
  });
  home.catch(() => vHttp.set("bad", "Сайт не ответил с кромки Cloudflare"));

  (async () => {
    try {
      const m = await globalping("http", d, { request: { method: "HEAD", path: "/" }, protocol: "HTTPS" });
      const res = (m.results || []).map((r) => ({ city: r.probe.city, net: r.probe.network, st: r.result.status, code: r.result.statusCode, ip: r.result.resolvedAddress, ms: (r.result.timings || {}).total }));
      const okN = res.filter((r) => r.code >= 200 && r.code < 400).length;
      const ips = [...new Set(res.map((r) => r.ip).filter(Boolean))];
      if (!res.length) { vRu.set("info", "Доступность из РФ: узлов нет"); rRu.sum(["узлов нет"]); rRu.body(muted("Globalping не дал проб")); return; }
      vRu.set(okN === res.length ? "ok" : okN ? "warn" : "bad",
        okN === res.length ? "Сайт открывается из РФ со всех " + res.length + " узлов, DNS РФ выдаёт " + esc(ips.join(", ")) :
        okN ? "Сайт открывается из РФ не везде: " + okN + " из " + res.length + " узлов" :
        "Сайт из РФ не открывается ни с одного из " + res.length + " узлов");
      rRu.sum([okN + "/" + res.length + " открыли", ...ips.map(esc)]);
      rRu.body(kv(res.map((r) => [esc(r.city + (r.net ? ", " + r.net : "")),
        (r.code ? st(r.code < 400 ? "ok" : "warn", "HTTP " + r.code) : st("bad", "нет: " + esc(r.st))) + (r.ip ? " → " + lnk(r.ip) : "") + (r.ms != null ? " " + Math.round(r.ms) + " мс" : "")])) +
        '<p class="hint">' + ext("https://globalping.io", "globalping.io") + ", лимит 250 тестов в час на адрес сети</p>");
    } catch (e) {
      vRu.set("info", "Доступность из РФ: Globalping " + esc(errText(e)));
      rRu.sum([esc(errText(e))]); rRu.body(muted("Globalping: " + errText(e)));
    }
  })();


  const cs = zone.then((z) => getJSON("https://api.certspotter.com/v1/issuances?domain=" + encodeURIComponent(z) + "&include_subdomains=true&expand=dns_names&expand=issuer", 20000));
  fill(rCert, async () => {
    const all = (await cs).slice().sort((a, b) => (b.not_before > a.not_before ? 1 : -1));
    const issuers = [...new Set(all.map((c) => c.issuer && (c.issuer.friendly_name || c.issuer.name)).filter(Boolean))];
    rCert.sum([all.length ? all.length + " действующих" : "нет", ...issuers.slice(0, 3).map(esc)]);
    rCert.body(all.length ? kv(all.slice(0, 15).map((c) => [esc((c.dns_names || []).slice(0, 3).join(", ") + ((c.dns_names || []).length > 3 ? " +" + (c.dns_names.length - 3) : "")),
      esc((c.issuer && (c.issuer.friendly_name || c.issuer.name)) || "") + ", до " + fmtLeft(c.not_after)])) : muted("действующих сертификатов в журналах нет"));
  });

  // Поддомены резолвим один раз; origin и захват переиспустят эти же данные
  let resolveSub;
  const subData = new Promise((r) => { resolveSub = r; });
  (async () => {
    let out = { records: [], wildcard: false, failed: 0 };
    try {
      const z = await zone;
      const names = new Map(), notes = [];
      const add = (n, src) => { n = n.trim().toLowerCase().replace(/^\*\./, "").replace(/\.$/, ""); if ((n === z || n.endsWith("." + z)) && isDomain(n)) (names.get(n) || names.set(n, new Set()).get(n)).add(src); };
      const progress = () => rSub.sum([names.size + " имён"]);
      const [c, t] = await Promise.allSettled([cs, fetch("https://ip.thc.org/sb/" + encodeURIComponent(z) + "?l=100", { signal: AbortSignal.timeout(12000) }).then((r) => r.text())]);
      if (c.status === "fulfilled") c.value.forEach((x) => (x.dns_names || []).forEach((n) => add(n, "CT"))); else notes.push("Cert Spotter: " + errText(c.reason));
      if (t.status === "fulfilled") stripAnsi(t.value).split("\n").filter((l) => !l.startsWith(";")).forEach((l) => add(l, "thc")); else notes.push("ip.thc.org: " + errText(t.reason));
      progress();
      out.wildcard = (await doh("wq" + Math.random().toString(36).slice(2, 10) + "." + z, "A").catch(() => [])).length > 0;
      if (out.wildcard) notes.push("в зоне wildcard: любое имя резолвится, перебор пропущен");
      else await pool(WORDS, 10, async (w) => { if ((await doh(w + "." + z, "A").catch(() => [])).length) { add(w + "." + z, "перебор"); progress(); } });
      const all = [...names.keys()].sort().slice(0, 300), where = {}, recs2 = [];
      await pool(all, 10, async (n) => {
        const a = await doh(n, "A").catch(() => { out.failed++; return []; });
        const cname = a.filter((x) => x.type === 5).map((x) => host(x.data)), ips = a.filter((x) => x.type === 1).map((x) => x.data);
        if (!ips.length && !cname.length) ips.push(...(await doh(n, "AAAA").catch(() => [])).filter((x) => x.type === 28).map((x) => x.data));
        where[n] = (cname.length ? "→ " + cname.map((x) => lnk(x)).join(" → ") + " " : "") + ips.map((x) => lnk(x)).join(", ");
        recs2.push({ name: n, cnames: cname, ips });
      });
      out.records = recs2;
      progress();
      rSub.body((all.length ? kv(all.map((n) => [lnk(n) + [...names.get(n)].map(tag).join(""), where[n] || muted("не резолвится")])) : muted("не найдено")) + (notes.length ? '<p class="hint">' + esc(notes.join("; ")) + "</p>" : ""));
    } catch (e) { rSub.fail(e); }
    finally { resolveSub(out); }
  })();

  // Origin за Cloudflare: если апекс проксируется, ищем в поддоменах и MX реальные (не-Cloudflare) адреса
  (async () => {
    const [r, { records, failed }] = await Promise.all([dns, subData]);
    const apex = recs(r, "A").concat(recs(r, "AAAA"));
    const apexCF = apex.length && apex.every(inCloudflare);
    if (!apex.length) { vOrigin.set("info", "Origin: у апекса нет A/AAAA"); rOrigin.sum(["нет адреса"]); rOrigin.body(muted("у апекса нет A/AAAA")); return; }
    if (!apexCF) { vOrigin.set("ok", "Сайт не за Cloudflare — origin и так виден: " + esc(apex.join(", "))); rOrigin.sum(["не за Cloudflare"]); rOrigin.body(kv([["Апекс", apex.map((x) => lnk(x)).join(", ")]])); return; }
    const leaks = [];
    for (const rec of records) for (const ip of rec.ips) if (!inCloudflare(ip) && !/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|::1|fc|fd)/.test(ip)) leaks.push([rec.name, ip]);
    const uniqIps = [...new Set(leaks.map((x) => x[1]))];
    if (!uniqIps.length && failed && failed * 2 >= records.length) { vOrigin.set("info", "Origin не проверить: DoH не ответил на " + failed + " из " + records.length + " имён"); rOrigin.sum(["нет данных"]); rOrigin.body(muted("DNS-запросы не прошли")); return; }
    if (uniqIps.length) {
      vOrigin.set("warn", "Origin может утекать мимо Cloudflare: " + esc(uniqIps.slice(0, 4).join(", ")) + " — проверь, не наш ли это реальный сервер");
      rOrigin.sum([st("warn", uniqIps.length + " кандидат" + (uniqIps.length === 1 ? "" : uniqIps.length < 5 ? "а" : "ов"))]);
      rOrigin.body(kv(leaks.slice(0, 30).map(([n, ip]) => [esc(n), lnk(ip)])) + '<p class="hint">Поддомен или почтовый узел на прямом адресе выдаёт сервер, который прячет Cloudflare. Если адрес отвечает тем же сайтом — защита кромки обходится по IP.</p>');
    } else {
      vOrigin.set("ok", "Origin за Cloudflare не светится: прямых адресов среди поддоменов нет");
      rOrigin.sum(["origin не светится"]); rOrigin.body(muted("среди поддоменов прямых (не-Cloudflare) адресов не найдено"));
    }
  })();

  // Захват поддомена: CNAME на известный сервис, а имя не резолвится (брошенная запись)
  (async () => {
    const { records, wildcard, failed } = await subData;
    if (wildcard) { vTake.set("info", "Захват: в зоне wildcard, проверка ненадёжна"); rTake.sum(["wildcard"]); rTake.body(muted("любое имя резолвится — висячий CNAME так не отличить")); return; }
    if (failed && failed * 2 >= records.length) { vTake.set("info", "Захват не проверить: DoH не ответил на " + failed + " из " + records.length + " имён"); rTake.sum(["нет данных"]); rTake.body(muted("DNS-запросы не прошли")); return; }
    const dangling = records.filter((rec) => rec.cnames.some((c) => TAKEOVER.test(c)) && !rec.ips.length);
    const prone = records.filter((rec) => rec.cnames.some((c) => TAKEOVER.test(c)));
    if (dangling.length) {
      vTake.set("bad", "Возможен захват поддомена: " + esc(dangling.map((r) => r.name).join(", ")) + " — CNAME на сервис, который не резолвится");
      rTake.sum([st("bad", dangling.length + " висячих")]);
    } else {
      vTake.set("ok", "Висячих CNAME не найдено" + (prone.length ? " (" + prone.length + " на внешних сервисах — резолвятся)" : ""));
      rTake.sum([prone.length ? prone.length + " на внешних сервисах" : "висячих нет"]);
    }
    rTake.body(prone.length ? kv(prone.map((rec) => [lnk(rec.name), "→ " + esc(rec.cnames.join(" → ")) + " " + (rec.ips.length ? st("ok", "резолвится") : st("bad", "НЕ резолвится — висячий"))])) : muted("CNAME на внешние сервисы не найдены"));
  })();

  // Перенос зоны (AXFR) — через воркер, TCP 53 к каждому NS; по раскрытию раздела, вердикт — после проверки
  let vAxfr = null;
  rAxfr.onOpen(async () => {
    vAxfr = verdict("Перенос зоны (AXFR): проверяю");
    rAxfr.sum(["проверяю"]); rAxfr.body(muted("проверяю"));
    try {
      const j = await getJSON("/axfr?d=" + encodeURIComponent(await zone), 45000);
      const srv = j.servers || [];
      if (!srv.length) { vAxfr.set("info", "Перенос зоны: " + esc(j.error || "NS не найдены")); rAxfr.sum([esc(j.error || "NS нет")]); rAxfr.body(muted(j.error || "NS не найдены")); return; }
      const open = srv.filter((s) => s.ok);
      const refused = srv.filter((s) => s.refused);
      const cell = (s) => s.ok ? st("bad", "открыт, " + s.count + " записей") : s.refused ? st("ok", "запрещён") : muted(esc(s.error));
      if (open.length) {
        vAxfr.set("bad", "Перенос зоны открыт на " + esc(open.map((s) => s.server).join(", ")) + " — вся зона видна снаружи");
        rAxfr.sum([st("bad", "открыт на " + open.length + " из " + srv.length)]);
        const dump = open[0];
        rAxfr.body(kv(srv.map((s) => [esc(s.server), cell(s)])) +
          fold("записи зоны (" + dump.count + ")", kv((dump.records || []).map((r) => [esc(r.name) + " " + tag(r.type), esc(r.data)]))));
      } else if (refused.length) {
        vAxfr.set("ok", "Перенос зоны запрещён" + (refused.length === srv.length ? " на всех " + srv.length + " NS" : " (часть NS недоступна)"));
        rAxfr.sum(["запрещён" + (refused.length < srv.length ? ", " + (srv.length - refused.length) + " недоступны" : " на всех " + srv.length)]);
        rAxfr.body(kv(srv.map((s) => [esc(s.server), cell(s)])));
      } else {
        vAxfr.set("info", "Перенос зоны не проверить: к NS не подключиться (часто NS на Cloudflare)");
        rAxfr.sum(["не проверить"]);
        rAxfr.body(kv(srv.map((s) => [esc(s.server), muted(esc(s.error))])));
      }
    } catch (e) {
      vAxfr.set("info", "Перенос зоны: " + esc(errText(e)));
      rAxfr.sum([esc(errText(e))]); rAxfr.body(muted(errText(e)));
    }
  }, "раскрыть, чтобы проверить (1 вызов воркера)");

  // Адреса страниц: три источника, показываем по мере готовности
  const parts = { home: null, sitemap: null, wayback: null };
  let urlOpen = false;
  const renderUrls = () => {
    if (!urlOpen) return;
    const all = new Set();
    const sec = (title, key, urls, extra) => {
      const p = parts[key];
      if (p === null) return fold(title + " — загружаю", "");
      if (p.error) return fold(title + " — " + esc(p.error), "");
      urls.forEach((u) => all.add(u));
      return fold(title + " (" + urls.length + ")", (extra || "") + list(urls.slice(0, 3000).map((u) => ext(u, u))));
    };
    const sm = parts.sitemap && !parts.sitemap.error ? parts.sitemap : null;
    const smExtra = sm ? '<p class="hint">robots.txt ' + esc(sm.robots.status) + ", sitemap-файлов " + sm.files.length + (sm.skipped ? ", не прочитано " + sm.skipped : "") +
      (sm.robots.disallow.length ? "<br>Disallow: " + esc(sm.robots.disallow.slice(0, 40).join("  ")) : "") + "</p>" : "";
    const html = sec("Ссылки с главной", "home", parts.home && !parts.home.error ? parts.home.internal : []) +
      sec("Sitemap", "sitemap", sm ? sm.urls : [], smExtra) +
      sec("Web Archive", "wayback", parts.wayback && !parts.wayback.error ? parts.wayback.urls : []);
    const pending = Object.values(parts).some((p) => p === null);
    rUrl.sum([all.size + " уникальных", pending ? "загружаю" : null]);
    rUrl.body(html + (all.size ? '<div class="ctl"><button id="url-copy" type="button">Скопировать все ' + all.size + "</button></div>" : ""));
    const b = $("url-copy");
    if (b) b.onclick = () => navigator.clipboard.writeText([...all].sort().join("\n")).then(() => { b.textContent = "Скопировано"; });
  };
  renderUrls();
  const take = (key, p) => p.then((v) => { parts[key] = v; }, (e) => { parts[key] = { error: errText(e) }; }).then(renderUrls);
  take("home", home);
  // Sitemap и Web Archive — по раскрытию «Адресов страниц» или «Истории»: по вызову воркера каждый
  let wayback = null;
  const loadWayback = () => { if (!wayback) { wayback = site("wayback"); take("wayback", wayback); } return wayback; };
  let sitemapAsked = false;
  rUrl.onOpen(() => { urlOpen = true; renderUrls(); if (!sitemapAsked) { sitemapAsked = true; take("sitemap", site("sitemap")); } loadWayback(); }, "раскрыть: ссылки с главной, sitemap и Web Archive (2 вызова воркера)");
  rHist.onOpen(() => fill(rHist, histFill), "раскрыть: возраст домена и Web Archive (1 вызов воркера)");

  async function histFill() {
    const [w, wb] = await Promise.allSettled([whoisInfo, loadWayback()]);
    const created = w.status === "fulfilled" ? w.value.created : null;
    const years = wb.status === "fulfilled" ? (wb.value.years || []) : [];
    const ys = years.map((y) => y.year);
    const first = ys[0], lastY = ys[ys.length - 1];
    const gaps = [];
    for (let i = 1; i < ys.length; i++) if (ys[i] - ys[i - 1] > 1) gaps.push((+ys[i - 1] + 1) + (ys[i] - ys[i - 1] > 2 ? "–" + (ys[i] - 1) : ""));
    rHist.sum([created ? "домен с " + esc(created.slice(0, 4)) : null, first ? "в архиве с " + esc(first) : (wb.status === "fulfilled" ? "в архиве нет" : null), gaps.length ? "пропуски: " + esc(gaps.join(", ")) : null]);
    rHist.body(kv([
      ["Домен создан", esc(created)],
      ["Web Archive", first ? "снимки с " + esc(first) + " по " + esc(lastY) + ", " + ys.length + " лет" : (wb.status === "fulfilled" ? muted("снимков нет") : muted(errText(wb.reason)))],
      ["Пропуски в архиве", gaps.length ? esc(gaps.join(", ")) : null],
      ["По годам", years.length ? years.map((y) => esc(y.year) + (y.status && y.status !== "200" && y.status !== "-" ? " (" + esc(y.status) + ")" : "")).join(", ") : null],
      ["Смотреть", ext("https://web.archive.org/web/*/" + d, "web.archive.org")],
    ]));
  }
}

// ═══════ Маршрутизация ═════════════════════════════════════
function classify(raw) {
  const s = raw.trim();
  if (!s) return null;
  if (/^(as)?\d{1,10}$/i.test(s)) return { kind: "asn", value: "AS" + s.replace(/^as/i, "") };
  const asIp = (h) => { const x = h.replace(/^\[|\]$/g, "").toLowerCase(); return /^\d{1,3}(\.\d{1,3}){3}$/.test(x) || (x.includes(":") && /^[0-9a-f:.]+$/.test(x)) ? x : null; };
  const ip = asIp(s.split("/")[0]);
  if (ip) return { kind: "ip", value: ip };
  try {
    const u = new URL(s.includes("://") ? s : "http://" + s), h = u.hostname.replace(/\.$/, "");
    if (asIp(h)) return { kind: "ip", value: asIp(h) };
    if (isDomain(h)) return { kind: "domain", value: h };
  } catch {}
  return null;
}
// Мой IP после поиска — только перезагрузкой: адрес, гео и RTT в WHOIP сняты при загрузке
// и устарели, если с тех пор сменился VPN или сеть. Так работают и кнопка «Мой IP», и «Назад».
let loaded = false;
function route() {
  const q = (new URLSearchParams(location.search).get("q") || "").trim();
  if (!q && loaded) { location.reload(); return; }
  loaded = true;
  reset();
  $("q").value = q;
  if (!q) { mine(); return; }
  const t = classify(q);
  if (!t) { hero.title(esc(q)); hero.sub([muted("не понял: нужен IP, домен, адрес страницы или AS")]); document.title = "ip"; return; }
  if (t.kind === "ip") ipLookup(t.value); else if (t.kind === "asn") asnLookup(t.value); else domainLookup(t.value);
}
const go = (q) => { if (!q) { location.assign("/"); return; } history.pushState(null, "", "/?q=" + encodeURIComponent(q)); route(); scrollTo(0, 0); };
$("f").onsubmit = (e) => { e.preventDefault(); go($("q").value.trim()); };
window.onpopstate = route;
document.addEventListener("click", (e) => {
  const a = e.target.closest('a[href^="/?q="]');
  if (!a || e.ctrlKey || e.metaKey || e.shiftKey || e.button) return;
  e.preventDefault();
  go(new URL(a.href).searchParams.get("q") || "");
});
route();
})();
