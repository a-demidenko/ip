// ============================================================
//  ip — Network Diagnostic Worker
//  Главная задача: IP (dual-stack) + детекция прокси/VPN/утечек
//  Одна страница: / — мой IP, /?q= — поиск по IP, домену, AS (client.js)
//  /scan, /whois, /site — серверная часть инструментов (net.js)
// ============================================================

import { page } from "./page.js";
import { scan, whois, site, axfr, rep } from "./net.js";

const json = (data, extra = {}) =>
  new Response(JSON.stringify(data, null, 2), {
    headers: { "Content-Type": "application/json; charset=utf-8", "Access-Control-Allow-Origin": "*", ...extra },
  });

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // --- PTR lookup по произвольному IP (для клиентского dual-stack probe) ---
    if (url.pathname === "/ptr") {
      const ip = url.searchParams.get("ip") ?? "";
      if (!ip) return new Response("missing ip", { status: 400 });
      return json({ ip, ptr: await reverseDns(ip) }, { "Cache-Control": "public, max-age=300" });
    }

    // --- favicon (боты/прямые запросы) ---
    if (url.pathname === "/favicon.ico") {
      return new Response(null, { status: 204 });
    }

    // --- JSON API (полный дамп) ---
    if (url.pathname === "/api") {
      return json(await collectInfo(request, true));
    }

    // --- Только IP (для curl/скриптов) ---
    if (url.pathname === "/ip") {
      const ip = request.headers.get("CF-Connecting-IP") ?? "unknown";
      return new Response(ip + "\n", {
        headers: { "Content-Type": "text/plain; charset=utf-8" },
      });
    }

    // --- Инструменты ---
    if (url.pathname === "/scan") return scan(request, env);
    if (url.pathname === "/whois") return whois(url);
    if (url.pathname === "/site") return site(url);
    if (url.pathname === "/axfr") return axfr(url);
    if (url.pathname === "/rep") return rep(request, env);

    // --- Прежний адрес инструментов ---
    if (url.pathname === "/x") {
      return Response.redirect(url.origin + "/" + (url.search || ""), 301);
    }

    // --- Страница: без серверного PTR, чтобы пришла сразу ---
    const info = await collectInfo(request, false);
    return new Response(page(info), {
      headers: { "Content-Type": "text/html; charset=utf-8" },
    });
  },
};

// ─── Сбор серверной информации ─────────────────────────────
async function collectInfo(request, withPtr) {
  const cf = request.cf ?? {};
  const h = (n) => request.headers.get(n);
  const connecting = h("CF-Connecting-IP");
  const isV6 = connecting?.includes(":") ?? false;
  const xff = h("X-Forwarded-For");

  // Reverse DNS (PTR) через Cloudflare DoH — только для /api, страница спрашивает сама
  const ptr = withPtr && connecting ? await reverseDns(connecting) : null;

  return {
    ip: {
      connecting,
      family: connecting ? (isV6 ? "IPv6" : "IPv4") : null,
      ptr,                                                 // reverse DNS
      trueClientIp: h("True-Client-IP"),
      xForwardedFor: xff ? xff.split(",").map((s) => s.trim()) : [],
      cfRay: h("CF-Ray"),
    },
    geo: {
      country: cf.country ?? null,
      continent: cf.continent ?? null,
      city: cf.city ?? null,
      region: cf.region ?? null,
      regionCode: cf.regionCode ?? null,
      postalCode: cf.postalCode ?? null,
      latitude: cf.latitude ?? null,
      longitude: cf.longitude ?? null,
      timezone: cf.timezone ?? null,
      isEU: cf.isEUCountry === "1" || cf.isEUCountry === true,  // "1" или поле отсутствует
    },
    network: {
      asn: cf.asn ?? null,
      org: cf.asOrganization ?? null,
      colo: cf.colo ?? null,                         // IATA-код датацентра CF (AMS, LHR, ...)
    },
    tls: {
      version: cf.tlsVersion ?? null,
      cipher: cf.tlsCipher ?? null,
      clientTcpRtt: cf.clientTcpRtt ?? null,         // HTTP/1, HTTP/2
      clientQuicRtt: cf.clientQuicRtt ?? null,       // HTTP/3
      helloLength: cf.tlsClientHelloLength ?? null,
      ciphersSha1: cf.tlsClientCiphersSha1 ?? null,
      extensionsSha1: cf.tlsClientExtensionsSha1 ?? null,
      keyExchangeGroup: cf.tlsClientKeyExchangeGroup ?? null, // X25519MLKEM768 у Chromium 131+
    },
    http: {
      protocol: cf.httpProtocol ?? null,
      method: request.method,
      userAgent: h("User-Agent"),
      acceptLanguage: h("Accept-Language"),
      acceptEncoding: h("Accept-Encoding"),
      dnt: h("DNT"),
      secFetchSite: h("Sec-Fetch-Site"),
      secChUa: h("Sec-CH-UA"),
      secChUaPlatform: h("Sec-CH-UA-Platform"),
      secChUaMobile: h("Sec-CH-UA-Mobile"),
    },
    headers: Object.fromEntries(
      [...request.headers].sort((a, b) => a[0].localeCompare(b[0]))
    ),
  };
}

// ─── Reverse DNS через Cloudflare DNS-over-HTTPS ──────────
async function reverseDns(ip) {
  try {
    const name = ip.includes(":") ? ipv6ToArpa(ip) : ipv4ToArpa(ip);
    const r = await fetch(
      `https://cloudflare-dns.com/dns-query?name=${name}&type=PTR`,
      { headers: { Accept: "application/dns-json" }, signal: AbortSignal.timeout(3000) }
    );
    if (!r.ok) return null;
    const j = await r.json();
    return j.Answer?.[0]?.data?.replace(/\.$/, "") ?? null;
  } catch {
    return null;
  }
}

function ipv4ToArpa(ip) {
  return ip.split(".").reverse().join(".") + ".in-addr.arpa";
}

function ipv6ToArpa(ip) {
  // Раскрываем :: в полную форму
  const parts = ip.split("::");
  const left = parts[0] ? parts[0].split(":") : [];
  const right = parts[1] ? parts[1].split(":") : [];
  const missing = 8 - left.length - right.length;
  const full = [...left, ...Array(missing).fill("0"), ...right]
    .map((g) => g.padStart(4, "0"))
    .join("");
  return full.split("").reverse().join(".") + ".ip6.arpa";
}
