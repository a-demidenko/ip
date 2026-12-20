// ============================================================
//  Серверная часть инструментов — только то, чего не может браузер:
//  /scan  — TCP-сканер портов с кромки Cloudflare (cloudflare:sockets)
//  /whois — whois по TCP 43 (у .ru нет RDAP)
//  /site  — URL домена: главная, robots.txt + sitemap, Wayback
//  /axfr  — перенос зоны по TCP 53
//  /rep   — репутация proxycheck.io с серверным ключом
//  Всё, на что есть публичный API с CORS, страница спрашивает сама.
// ============================================================

import { connect } from "cloudflare:sockets";

const MAX_PORTS = 50; // Free: 50 подзапросов на вызов
const PARALLEL = 6;   // Free: 6 одновременных соединений на вызов
const UA = "Mozilla/5.0 (compatible; ip/1.0)";

const json = (data, status = 200) =>
  new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Access-Control-Allow-Origin": "*" },
  });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ─── /scan?host=&ports=22,80,8000-8010&t=2000 ──────────────
// Ключ — заголовком X-Scan-Key (страница) или ?key= (curl)
export async function scan(request, env) {
  const url = new URL(request.url);
  const me = request.headers.get("CF-Connecting-IP") ?? "";
  const host = (url.searchParams.get("host") || me).trim().toLowerCase();
  // Без ключа — только свой IP. Открытый сканер чужих адресов на аккаунте,
  // где живут DNS всех зон, — повод для жалобы и блокировки аккаунта.
  const key = request.headers.get("X-Scan-Key") ?? url.searchParams.get("key");
  const keyOk = Boolean(env.SCAN_KEY) && key === env.SCAN_KEY;
  if (host !== me && !keyOk) return json({ error: "без ключа сканируется только свой IP", me }, 403);

  const ports = parsePorts(url.searchParams.get("ports") ?? "");
  if (!ports.length || ports.length > MAX_PORTS) return json({ error: `порты: от 1 до ${MAX_PORTS} за запрос` }, 400);
  const timeout = Math.min(Math.max(Number(url.searchParams.get("t")) || 2000, 500), 5000);

  const results = [];
  let next = 0;
  await Promise.all(Array.from({ length: PARALLEL }, async () => {
    while (next < ports.length) results.push(await probe(host, ports[next++], timeout));
  }));
  results.sort((a, b) => a.port - b.port);
  return json({ host, results });
}

function parsePorts(s) {
  const out = new Set();
  for (const part of s.split(/[\s,]+/).filter(Boolean)) {
    const [a, b = a] = part.split("-").map(Number);
    if (!Number.isInteger(a) || !Number.isInteger(b) || a < 1 || b > 65535 || a > b) return [];
    for (let p = a; p <= b && out.size <= MAX_PORTS; p++) out.add(p);
  }
  return [...out];
}

async function probe(hostname, port, timeout) {
  if (port === 25) return { port, state: "blocked", note: "Cloudflare не пускает на порт 25" };
  const t0 = Date.now();
  let socket;
  try {
    socket = connect({ hostname, port });
    const opened = socket.opened.then(() => "open");
    opened.catch(() => {}); // отказ после таймаута не должен всплыть необработанным
    const state = await Promise.race([opened, sleep(timeout).then(() => "filtered")]);
    if (state === "filtered") return { port, state };
    return { port, state, ms: Date.now() - t0, banner: await readBanner(socket, 800) };
  } catch (e) {
    // На кромке отказ в соединении и запрет адреса дают одну фразу — не различить
    const msg = String(e?.message ?? e);
    const note = /proxy request failed/i.test(msg) ? "отказ (или адрес закрыт для Cloudflare)" : msg.slice(0, 120);
    return { port, state: "closed", note };
  } finally {
    socket?.close().catch(() => {});
  }
}

// Первые байты от сервера: SSH, FTP, SMTP, MySQL представляются сами
async function readBanner(socket, ms) {
  const reader = socket.readable.getReader();
  try {
    const r = await Promise.race([reader.read(), sleep(ms).then(() => null)]);
    if (!r?.value) return null;
    return new TextDecoder().decode(r.value.slice(0, 200)).replace(/[^\x20-\x7e]+/g, " ").trim() || null;
  } catch {
    return null;
  } finally {
    reader.cancel().catch(() => {});
  }
}

// ─── /whois?q=домен|IP ─────────────────────────────────────
// IANA → сервер зоны → сервер регистратора. Геодомены (spb.ru, msk.ru)
// реестр .ru не знает — их держит RU-CENTER.
export async function whois(url) {
  let q = (url.searchParams.get("q") ?? "").trim().toLowerCase();
  if (!q.includes(":")) {
    try { q = new URL("http://" + q).hostname; } catch { return json({ error: "нужен домен или IP" }, 400); }
  }
  if (!/^[a-z0-9.:-]+$/.test(q)) return json({ error: "нужен домен или IP" }, 400);

  const servers = [];
  let server = "whois.iana.org";
  let text = "";
  try {
    for (let hop = 0; hop < 3 && server; hop++) {
      text = await whoisQuery(server, q);
      servers.push(server);
      let nextServer = /^\s*(?:refer|whois|ReferralServer|Registrar WHOIS Server):\s*(?:r?whois:\/\/)?([\w.-]+)/im.exec(text)?.[1]?.toLowerCase() ?? null;
      if (!nextServer && server === "whois.tcinet.ru" && /No entries found/i.test(text)) nextServer = "whois.nic.ru";
      server = nextServer && !servers.includes(nextServer) ? nextServer : null;
    }
  } catch (e) {
    return json({ query: q, servers, error: String(e?.message ?? e), text }, 502);
  }
  return json({ query: q, servers, text });
}

async function whoisQuery(hostname, q) {
  const socket = connect({ hostname, port: 43 });
  try {
    const w = socket.writable.getWriter();
    await w.write(new TextEncoder().encode(q + "\r\n"));
    w.releaseLock();
    const text = await Promise.race([new Response(socket.readable).text(), sleep(8000).then(() => null)]);
    if (text === null) throw new Error(`${hostname}: таймаут`);
    return text;
  } finally {
    socket.close().catch(() => {});
  }
}

// ─── /site?d=домен&what=home|sitemap|wayback ───────────────
// Три части — три вызова: так каждый укладывается в 10 мс CPU тарифа Free,
// а страница показывает результат по мере готовности.
export async function site(url) {
  let d;
  try {
    const raw = (url.searchParams.get("d") ?? "").trim();
    d = new URL(raw.includes("://") ? raw : "https://" + raw).hostname;
  } catch {
    return json({ error: "нужен домен" }, 400);
  }
  const what = url.searchParams.get("what");
  try {
    if (what === "home") return json(await home(d));
    if (what === "sitemap") return json(await sitemap(d));
    if (what === "wayback") return json(await wayback(d));
  } catch (e) {
    return json({ error: String(e?.message ?? e) }, 502);
  }
  return json({ error: "what=home|sitemap|wayback" }, 400);
}

const fetchT = (u, ms, opts = {}) =>
  fetch(u, { headers: { "User-Agent": UA }, signal: AbortSignal.timeout(ms), ...opts });

// Цепочка редиректов, заголовки, title, ссылки главной
async function home(d) {
  const chain = [];
  let u = `https://${d}/`;
  let r;
  for (let i = 0; i < 8; i++) {
    r = await fetchT(u, 8000, { redirect: "manual" });
    chain.push({ url: u, status: r.status });
    const loc = r.headers.get("location");
    if (r.status < 300 || r.status >= 400 || !loc) break;
    await r.body?.cancel(); // непрочитанное тело держит соединение, а их всего 6
    u = new URL(loc, u).href;
  }
  const headers = Object.fromEntries(r.headers);
  // Рантайм воркеров дописывает к ответу любого fetch() server: cloudflare, cf-ray и
  // cf-cache-status, настоящий Server затирается. Убираем их, Server читаем сырым запросом.
  delete headers.server; delete headers["cf-ray"]; delete headers["cf-cache-status"];
  const realServer = rawServer(u);
  const finalHost = new URL(u).hostname;
  const internal = new Set();
  const external = new Set();
  let title = "";
  if ((headers["content-type"] ?? "").includes("html")) {
    await new HTMLRewriter()
      .on("title", { text(t) { if (title.length < 300) title += t.text; } })
      .on("a[href]", {
        element(el) {
          try {
            const link = new URL(el.getAttribute("href"), u);
            if (!link.protocol.startsWith("http")) return;
            link.hash = "";
            const h = link.hostname;
            if (h === finalHost || h.endsWith("." + d) || h === d) internal.add(link.href);
            else external.add(h);
          } catch {}
        },
      })
      .transform(r)
      .arrayBuffer();
  } else {
    await r.body?.cancel();
  }
  const srv = await realServer;
  if (srv) headers.server = srv;
  return { chain, status: r.status, headers, title: title.trim(), internal: [...internal], external: [...external] };
}

// Настоящий Server — HTTP/1.1 по TLS-сокету, мимо обработки fetch(). К адресам Cloudflare
// сокет не пускает: тогда null, а «за Cloudflare» страница определяет по DNS.
async function rawServer(u) {
  const { hostname, pathname, search } = new URL(u);
  let socket;
  try {
    socket = connect({ hostname, port: 443 }, { secureTransport: "on" });
    const w = socket.writable.getWriter();
    await w.write(new TextEncoder().encode(`GET ${pathname}${search} HTTP/1.1\r\nHost: ${hostname}\r\nUser-Agent: ${UA}\r\nAccept: */*\r\nConnection: close\r\n\r\n`));
    w.releaseLock();
    const reader = socket.readable.getReader();
    const dec = new TextDecoder();
    let text = "";
    const deadline = Date.now() + 5000;
    while (Date.now() < deadline && !text.includes("\r\n\r\n") && text.length < 65536) {
      const r = await Promise.race([reader.read(), sleep(deadline - Date.now()).then(() => ({ timeout: true }))]);
      if (r.timeout || r.done) break;
      text += dec.decode(r.value, { stream: true });
    }
    reader.cancel().catch(() => {});
    const m = /^server:[ \t]*(.+?)\s*$/im.exec(text.split("\r\n\r\n")[0]);
    return m ? m[1] : null;
  } catch {
    return null;
  } finally {
    socket?.close().catch(() => {});
  }
}

// robots.txt → Sitemap: (или /sitemap.xml) → индексы sitemap рекурсивно
async function sitemap(d) {
  const MAX_FILES = 10, MAX_URLS = 3000, MAX_BYTES = 3_000_000;
  let robots = null;
  try {
    const r = await fetchT(`https://${d}/robots.txt`, 8000);
    if (!r.ok) await r.body?.cancel();
    robots = { status: r.status, text: r.ok ? (await r.text()).slice(0, 20000) : "" };
  } catch (e) {
    robots = { status: 0, error: String(e?.message ?? e), text: "" };
  }
  const fromRobots = [...robots.text.matchAll(/^\s*sitemap:\s*(\S+)/gim)].map((m) => m[1]);
  const disallow = [...robots.text.matchAll(/^\s*disallow:\s*(\S+)/gim)].map((m) => m[1]);

  const queue = fromRobots.length ? [...fromRobots] : [`https://${d}/sitemap.xml`];
  const files = [];
  const urls = new Set();
  let bytes = 0;
  while (queue.length && files.length < MAX_FILES && urls.size < MAX_URLS && bytes < MAX_BYTES) {
    const sm = queue.shift();
    try {
      const r = await fetchT(sm, 10000);
      if (!r.ok) { await r.body?.cancel(); files.push({ url: sm, status: r.status }); continue; }
      const body = sm.endsWith(".gz") ? r.body.pipeThrough(new DecompressionStream("gzip")) : r.body;
      const text = (await new Response(body).text()).slice(0, MAX_BYTES - bytes);
      bytes += text.length;
      const locs = [...text.matchAll(/<loc>\s*(?:<!\[CDATA\[)?\s*([^<\]\s]+)/g)].map((m) => m[1].replace(/&amp;/g, "&"));
      const isIndex = /<sitemapindex/i.test(text);
      files.push({ url: sm, status: r.status, index: isIndex, count: locs.length });
      if (isIndex) queue.push(...locs);
      else for (const l of locs) { if (urls.size >= MAX_URLS) break; urls.add(l); }
    } catch (e) {
      files.push({ url: sm, error: String(e?.message ?? e) });
    }
  }
  return {
    robots: { status: robots.status, error: robots.error, sitemaps: fromRobots, disallow },
    files,
    skipped: queue.length,
    urls: [...urls],
  };
}

// Что знает Web Archive. Из РФ web.archive.org часто недоступен — поэтому через воркер.
// years — по одному снимку главной на год: возраст сайта и пробелы в истории.
async function wayback(d) {
  const cdx = "https://web.archive.org/cdx/search/cdx?output=json&url=" + encodeURIComponent(d);
  const [u, y] = await Promise.all([
    fetchT(`${cdx}/*&fl=original&collapse=urlkey&limit=2000`, 20000),
    fetchT(`${cdx}&fl=timestamp,statuscode&collapse=timestamp:4`, 20000),
  ]);
  if (!u.ok) { await y.body?.cancel(); throw new Error(`web.archive.org: HTTP ${u.status}`); }
  const urls = (await u.json()).slice(1).map((x) => x[0]);
  const years = y.ok ? (await y.json()).slice(1).map(([ts, st]) => ({ year: ts.slice(0, 4), status: st })) : [];
  return { urls, years };
}

// ─── /axfr?d=домен ─────────────────────────────────────────
// Перенос зоны (AXFR) с каждого NS по TCP 53. Почти всегда отказ; если открыт — вся зона
// видна снаружи (грубая ошибка настройки). NS берём через DoH, адрес резолвит сам connect().
export async function axfr(url) {
  let d;
  try { const raw = (url.searchParams.get("d") ?? "").trim(); d = new URL(raw.includes("://") ? raw : "https://" + raw).hostname; }
  catch { return json({ error: "нужен домен" }, 400); }
  if (!d) return json({ error: "нужен домен" }, 400);
  let ns = [];
  try {
    const r = await fetchT(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(d)}&type=NS`, 6000, { headers: { Accept: "application/dns-json" } });
    ns = ((await r.json()).Answer || []).filter((a) => a.type === 2).map((a) => a.data.replace(/\.$/, ""));
  } catch {}
  if (!ns.length) return json({ domain: d, servers: [], error: "NS не найдены" });
  const servers = [];
  for (const s of ns.slice(0, 6)) servers.push(await tryAxfr(s, d));
  return json({ domain: d, servers });
}

async function tryAxfr(server, zone) {
  let socket;
  try {
    socket = connect({ hostname: server, port: 53 });
    const msg = dnsQuery(zone, 252); // AXFR
    const framed = new Uint8Array(2 + msg.length);
    new DataView(framed.buffer).setUint16(0, msg.length);
    framed.set(msg, 2);
    const w = socket.writable.getWriter();
    await w.write(framed);
    w.releaseLock();
    const reader = socket.readable.getReader();
    const chunks = [];
    let total = 0;
    const deadline = Date.now() + 6000;
    while (Date.now() < deadline && total < 2_000_000) {
      const left = deadline - Date.now();
      const r = await Promise.race([reader.read(), sleep(left).then(() => ({ timeout: true }))]);
      if (r.timeout || r.done) break;
      if (r.value) { chunks.push(r.value); total += r.value.length; }
    }
    reader.cancel().catch(() => {});
    const recs = parseAxfr(concat(chunks, total));
    // Подключились и прочитали ответ, но это не перенос → сервер отказал
    if (!recs) return { server, ok: false, refused: true, error: "перенос запрещён" };
    return { server, ok: true, count: recs.length, records: recs.slice(0, 3000) };
  } catch (e) {
    // Не удалось подключиться: отказ TCP, разрыв или блок адресов Cloudflare с кромки
    const m = String(e?.message ?? e);
    // proxy request failed / Stream was cancelled — воркеру закрыт TCP к адресам Cloudflare
    const note = /proxy request failed|stream was cancelled/i.test(m) ? "NS на Cloudflare — с кромки не проверить" : m.slice(0, 80);
    return { server, ok: false, refused: false, error: note };
  } finally {
    socket?.close().catch(() => {});
  }
}

function concat(chunks, total) {
  const out = new Uint8Array(total);
  let o = 0;
  for (const c of chunks) { out.set(c, o); o += c.length; }
  return out;
}

// Запрос DNS по проводу: заголовок + один вопрос
function dnsQuery(name, qtype) {
  const parts = [];
  for (const l of name.split(".").filter(Boolean)) { const b = new TextEncoder().encode(l); parts.push(b.length, ...b); }
  parts.push(0);
  const q = new Uint8Array(12 + parts.length + 4);
  const dv = new DataView(q.buffer);
  dv.setUint16(0, (Math.random() * 65535) | 0);
  dv.setUint16(4, 1); // qdcount
  q.set(parts, 12);
  const off = 12 + parts.length;
  dv.setUint16(off, qtype);
  dv.setUint16(off + 2, 1); // class IN
  return q;
}

const RRTYPE = { 1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 43: "DS", 48: "DNSKEY", 257: "CAA" };
const DEC = new TextDecoder();

// Имя с учётом компрессии; возвращает [имя, позиция после имени в потоке сообщения]
function readName(msg, pos) {
  const labels = [];
  let p = pos, next = -1, safety = 0;
  while (safety++ < 128 && p < msg.length) {
    const len = msg[p];
    if (len === 0) { if (next < 0) next = p + 1; break; }
    if ((len & 0xc0) === 0xc0) { if (next < 0) next = p + 2; p = ((len & 0x3f) << 8) | msg[p + 1]; continue; }
    labels.push(DEC.decode(msg.subarray(p + 1, p + 1 + len))); p += 1 + len;
  }
  return [labels.join("."), next < 0 ? p : next];
}

function ipv6(rd) {
  const g = [];
  for (let i = 0; i < 16; i += 2) g.push(((rd[i] << 8) | rd[i + 1]).toString(16));
  return g.join(":").replace(/(^|:)0(:0)+(:|$)/, "::").replace(/:::+/, "::");
}

function decodeRdata(type, rd, msg, start) {
  const dv = new DataView(msg.buffer, msg.byteOffset, msg.byteLength);
  switch (type) {
    case 1: return rd.length === 4 ? Array.from(rd).join(".") : "";
    case 28: return rd.length === 16 ? ipv6(rd) : "";
    case 2: case 5: case 12: return readName(msg, start)[0];
    case 15: return dv.getUint16(start) + " " + readName(msg, start + 2)[0];
    case 16: { let o = 0; const out = []; while (o < rd.length) { const l = rd[o++]; out.push(DEC.decode(rd.subarray(o, o + l))); o += l; } return out.join(""); }
    case 6: { const [m, p1] = readName(msg, start); const [rn, p2] = readName(msg, p1); return m + " " + rn + " " + dv.getUint32(p2); }
    case 33: return dv.getUint16(start) + " " + dv.getUint16(start + 2) + " " + dv.getUint16(start + 4) + " " + readName(msg, start + 6)[0];
    default: return "[" + rd.length + " байт]";
  }
}

// Разбор потока length-prefixed сообщений AXFR
function parseAxfr(buf) {
  if (!buf.length) return null;
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const records = [];
  let off = 0, soa = 0, sawMsg = false;
  while (off + 2 <= buf.length) {
    const mlen = dv.getUint16(off); off += 2;
    if (mlen < 12 || off + mlen > buf.length) break;
    const msg = buf.subarray(off, off + mlen); off += mlen;
    sawMsg = true;
    const mdv = new DataView(msg.buffer, msg.byteOffset, msg.byteLength);
    const rcode = mdv.getUint16(2) & 0x0f;
    if (rcode !== 0) { if (!records.length) return null; break; }
    const qd = mdv.getUint16(4), an = mdv.getUint16(6);
    let p = 12;
    for (let i = 0; i < qd; i++) { p = readName(msg, p)[1] + 4; }
    for (let i = 0; i < an && p + 10 <= msg.length; i++) {
      const [name, np] = readName(msg, p); p = np;
      if (p + 10 > msg.length) break;
      const type = mdv.getUint16(p), ttl = mdv.getUint32(p + 4), rdlen = mdv.getUint16(p + 8);
      p += 10;
      const rd = msg.subarray(p, p + rdlen);
      records.push({ name, type: RRTYPE[type] || String(type), ttl, data: decodeRdata(type, rd, msg, p) });
      if (type === 6) soa++;
      p += rdlen;
    }
    if (soa >= 2) break;
  }
  return sawMsg && records.length ? records : null;
}

// ─── /rep?ip= — репутация через proxycheck.io с ключом ──────
// Браузеру proxycheck не отдаёт CORS и без ключа отказывает «подозрительным» адресам.
// Через воркер ключ остаётся серверным, а ответ приходит всегда.
// Квота ключа — 1000 запросов в сутки: только один корректный IP и только со своей страницы
// (браузер шлёт Sec-Fetch-Site; чужой сайт получит отказ, CORS для /rep не отдаём).
const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const isIp = (s) => IPV4.test(s) || (s.includes(":") && /^[0-9a-f:.]{2,45}$/i.test(s) && s.split("::").length <= 2);
const repJson = (data, status = 200) =>
  new Response(JSON.stringify(data), { status, headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "private, max-age=1800" } });
export async function rep(request, env) {
  const url = new URL(request.url);
  const site = request.headers.get("Sec-Fetch-Site");
  if (site && site !== "same-origin") return repJson({ error: "только со своей страницы" }, 403);
  const ip = (url.searchParams.get("ip") ?? "").trim().toLowerCase();
  if (!isIp(ip)) return repJson({ error: "нужен один IP" }, 400);
  if (!env.PROXYCHECK_KEY) return repJson({ error: "ключ не задан" }, 503);
  try {
    const r = await fetchT(`https://proxycheck.io/v2/${encodeURIComponent(ip)}?vpn=3&asn=1&key=${env.PROXYCHECK_KEY}`, 10000);
    const j = await r.json();
    if (j.status !== "ok" || !j[ip]) return repJson({ error: j.message || "нет данных" }, 502);
    return repJson(j[ip]);
  } catch (e) {
    return repJson({ error: String(e?.message ?? e) }, 502);
  }
}
