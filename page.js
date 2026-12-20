// ============================================================
//  Оболочка страницы. IP и его контекст отрисованы на сервере:
//  главное видно сразу, остальное дорисовывает client.js.
// ============================================================

import css from "./style.css";
import client from "./client.js";

export function escHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

// Флаг страны: две буквы кода → два regional indicator. Единственное эмодзи на странице (владелец, 19.10.2026)
const flag = (cc) => /^[A-Z]{2}$/.test(cc) && cc !== "XX" ? String.fromCodePoint(...[...cc].map((c) => 0x1f1a5 + c.charCodeAt(0))) + " " : "";

export function page(info) {
  const ip = info.ip.connecting ?? "—";
  const sub = [
    info.ip.family,
    info.geo.country ? `${flag(info.geo.country)}<span data-cc="${escHtml(info.geo.country)}">${escHtml(info.geo.country)}</span>${info.geo.city ? ", " + escHtml(info.geo.city) : ""}` : null,
    info.network.asn ? `AS${escHtml(info.network.asn)} ${escHtml(info.network.org ?? "")}` : null,
  ].filter(Boolean).map((s) => `<span>${s}</span>`).join("");

  return `<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escHtml(ip)} — ip</title>
<meta name="robots" content="noindex">
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Ccircle cx='16' cy='16' r='9' fill='none' stroke='%2386b5ff' stroke-width='2.5'/%3E%3Ccircle cx='16' cy='16' r='3' fill='%2386b5ff'/%3E%3C/svg%3E">
<style>${css}</style>
</head>
<body>
<header>
  <a class="brand" href="/" title="Проверить мой IP заново">Мой IP</a>
  <form id="f" action="/">
    <input id="q" name="q" placeholder="IP, домен, адрес страницы или AS" autocomplete="off" spellcheck="false">
    <button type="submit">Проверить</button>
  </form>
</header>
<main>
  <section class="hero">
    <div class="big" id="h-title">${escHtml(ip)}</div>
    <div class="sub" id="h-sub">${sub}</div>
  </section>
  <ul class="verdict" id="verdict"></ul>
  <div class="rows" id="rows"></div>
</main>
<footer>
  <a href="/api">JSON</a>
  <a href="/ip">только IP</a>
  <span>Запросы к открытым источникам идут из браузера; воркер только сканирует порты, спрашивает whois и репутацию, читает сайты и проверяет перенос зоны.</span>
</footer>
<script>window.WHOIP = ${JSON.stringify(info).replace(/</g, "\\u003c")};</script>
<script>${client.replace(/<\/script/gi, "<\\/script")}</script>
</body>
</html>`;
}
