<div align="center">

<img src="docs/images/banner.webp" alt="ip" width="100%">

Страница сетевой диагностики на Cloudflare Workers: мой IP, утечки, IP, домен, AS.

[![Cloudflare Workers](https://img.shields.io/badge/Cloudflare-Workers-F38020?logo=cloudflare&logoColor=white)](https://developers.cloudflare.com/workers/)
[![JavaScript](https://img.shields.io/badge/JavaScript-без%20зависимостей-F7DF1E?logo=javascript&logoColor=black)](client.js)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

🇷🇺 **Русский** · 🇬🇧 [English](README.en.md) · 🇨🇳 [中文](README.zh-CN.md)

</div>

---

Один экран. Сверху — главное значение крупно, под ним вердикт (цветная точка и фраза), ниже — разделы с
подробностями, раскрываются по клику. Тема — по системе, шрифты системные, внешних запросов ради вида нет.

## Что проверяет

**Мой IP** (`/`)

- сводка первой строкой: всё сходится или что именно не сходится;
- какой адрес и страну видят Claude и OpenAI: браузер спрашивает `/cdn-cgi/trace` на их доменах;
- IPv4 и IPv6, страна, город, AS, PTR; адрес отрисован на сервере и виден до загрузки скриптов;
- утечка WebRTC;
- DNS-резолверы и утечка DNS: резолвер в сети провайдера, а соединение идёт через другую сеть;
- посредник между браузером и Cloudflare: разрыв RTT кромки и RTT браузера;
- раздельный маршрут: до воркера и до `1.1.1.1` с разных адресов, IPv6 через другую сеть;
- часовой пояс браузера против гео адреса;
- связь с Cloudflare: 64 КБ со `speed.cloudflare.com`, RTT, потери и ретрансмиты, обрыв на ~16 КБ;
- TLS-посредник: Chromium 131+ без постквантового ключа `X25519MLKEM768`;
- сравнение «до и после»: запомнить замер, сменить сеть или выход VPN, открыть страницу заново — видно, что осталось
  прежним (IPv6, DNS, WebRTC, выход к сервисам). Замер хранится только в браузере;
- стабильность линии по кнопке: 20 запросов к `speed.cloudflare.com`, медиана, p95, разброс, таймауты;
- отчёт одной кнопкой: текст без точных адресов, чтобы переслать;
- репутация адреса (proxycheck.io), TLS, HTTP-версия.

**Поиск** (`/?q=`) — IP, домен, URL или AS, без перезагрузки страницы:

- IP: сеть, RPKI, PeeringDB, Shodan InternetDB, чёрные списки DNSBL, Tor, репутация, сканер портов;
- домен: whois, срок оплаты, SPF и DMARC, DNSSEC, поддомены по CT, ответ сайта, robots и sitemap, Web Archive,
  доступность с узлов Globalping, origin за Cloudflare, захват поддомена, перенос зоны (AXFR);
- AS: префиксы, соседи, PeeringDB.

## Как устроено

Всё, на что есть публичный API с CORS, браузер спрашивает сам: DoH Cloudflare, RIPEstat, RDAP, Shodan InternetDB,
Cert Spotter, PeeringDB, Globalping, DNSBL через DoH, `/cdn-cgi/trace` сервисов, `speed.cloudflare.com`. Воркер делает только то, что браузеру недоступно: TCP-сокеты,
запросы с ключом и сайты без CORS. Тяжёлые части поиска по домену (sitemap, Web Archive, AXFR) запускаются только
при раскрытии раздела. Так страница укладывается в бесплатный тариф.

| Роут | Что | Вызовов воркера |
|---|---|---|
| `/` | страница «мой IP» | 2 (`/`, `/rep`) |
| `/?q=` | поиск; переход внутри страницы — `history.pushState` | 0 |
| `/ip` | только IP строкой — для `curl` | 1 |
| `/api` | данные `/` в JSON | 1 |
| `/ptr?ip=` | PTR произвольного IP | 1 |
| `/rep?ip=` | репутация proxycheck.io | 1 |
| `/whois?q=` | whois по TCP 43: IANA → сервер зоны → регистратор | 1 |
| `/site?d=&what=home\|sitemap\|wayback` | главная сайта; robots и sitemap, Web Archive — по раскрытию | 1 на часть |
| `/axfr?d=` | перенос зоны по TCP 53 с каждого NS, по раскрытию | 1 |
| `/scan?host=&ports=` | TCP-сканер с кромки, до 50 портов | 1 на 40 портов |

```bash
curl https://ip.<your-subdomain>.workers.dev/ip
```

| Файл | Что |
|---|---|
| [`worker.js`](worker.js) | роутер, серверные данные (`request.cf`, заголовки) |
| [`page.js`](page.js) | оболочка страницы |
| [`client.js`](client.js) | логика страницы; в воркер попадает строкой (правило `Text` в `wrangler.toml`) |
| [`net.js`](net.js) | `/scan`, `/whois`, `/site`, `/axfr`, `/rep` |
| [`style.css`](style.css) | стили |

## Выкладка

Node.js 22+. `account_id` в [`wrangler.toml`](wrangler.toml) — свой или удалить строку.

### 1. Wrangler

```bash
git clone https://github.com/a-demidenko/ip.git
cd ip
npm ci
npx wrangler login
npx wrangler deploy
```

Локально: `npx wrangler dev` → `http://localhost:8787`.

### 2. GitHub Actions

[`deploy.yml`](.github/workflows/deploy.yml) выполняет `wrangler deploy` при push в `main`, если изменён код или
`wrangler.toml`. Нужен секрет репозитория `CLOUDFLARE_API_TOKEN` (шаблон токена **Edit Cloudflare Workers**).
Ручной запуск: *Actions → Run workflow*.

### Секреты воркера

Оба необязательны:

```bash
npx wrangler secret put SCAN_KEY        # ключ сканера для чужих адресов
npx wrangler secret put PROXYCHECK_KEY  # ключ proxycheck.io, Free — 1000 запросов в сутки
```

- Без `SCAN_KEY` сканер проверяет только адрес, с которого пришёл запрос. Ключ вводится в разделе «Порты» и
  хранится в браузере; для `curl` — `?key=`.
- Без `PROXYCHECK_KEY` раздел «Репутация» пуст.

## Ограничения

- Workers Free: 100 000 вызовов в сутки на аккаунт, общий лимит всех воркеров.
- Placement не задан намеренно: воркер выполняется в точке, ближайшей к клиенту. От неё зависят RTT и вид сканера.
- Сканер Cloudflare не пускает к UDP, порту 25, адресам Cloudflare и частным сетям. Отказ соединения и запрет
  адреса на кромке выглядят одинаково.
- AXFR к NS на Cloudflare с кромки не проверить: TCP к адресам Cloudflare закрыт.
- Рантайм дописывает к ответу `fetch()` заголовки `server: cloudflare` и `cf-ray`. Настоящий `Server` воркер
  читает отдельно, сырым HTTP по TLS-сокету.

## Лицензия

[MIT](LICENSE)
