<div align="center">

<img src="docs/images/banner.webp" alt="ip" width="100%">

A network diagnostics page on Cloudflare Workers: my IP, leaks, IP, domain, AS.

[![Cloudflare Workers](https://img.shields.io/badge/Cloudflare-Workers-F38020?logo=cloudflare&logoColor=white)](https://developers.cloudflare.com/workers/)
[![JavaScript](https://img.shields.io/badge/JavaScript-no%20dependencies-F7DF1E?logo=javascript&logoColor=black)](client.js)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

🇷🇺 [Русский](README.md) · 🇬🇧 **English** · 🇨🇳 [中文](README.zh-CN.md)

</div>

---

One screen. The main value is shown large at the top, a verdict below it (a colored dot and a phrase), then
sections with details that expand on click. The theme follows the system, fonts are system fonts, and nothing
is loaded from third parties for looks. The interface is in Russian.

## What it checks

**My IP** (`/`)

- a summary line first: everything matches, or exactly what does not;
- the address and country Claude and OpenAI see: the browser asks `/cdn-cgi/trace` on their domains;
- IPv4 and IPv6, country, city, AS, PTR; the address is rendered on the server and visible before scripts load;
- WebRTC leak;
- DNS resolvers and DNS leak: the resolver sits in the ISP network while the connection goes through another network;
- an intermediary between the browser and Cloudflare: the gap between edge RTT and browser RTT;
- split routing: the Worker and `1.1.1.1` see different addresses, IPv6 goes through another network;
- browser time zone vs. IP geolocation;
- link to Cloudflare: 64 KB from `speed.cloudflare.com`, RTT, loss and retransmits, a cut-off at ~16 KB;
- TLS intermediary: Chromium 131+ without the post-quantum key `X25519MLKEM768`;
- before/after comparison: save a measurement, switch the network or VPN exit, reload — you see what stayed the same
  (IPv6, DNS, WebRTC, the address services see). The measurement stays in the browser;
- link stability on demand: 20 requests to `speed.cloudflare.com`, median, p95, jitter, timeouts;
- one-click report: plain text without exact addresses, ready to share;
- address reputation (proxycheck.io), TLS, HTTP version.

**Search** (`/?q=`) — IP, domain, URL or AS, without reloading the page:

- IP: network, RPKI, PeeringDB, Shodan InternetDB, DNSBL blocklists, Tor, reputation, port scanner;
- domain: whois, expiry, SPF and DMARC, DNSSEC, subdomains from CT logs, site response, robots and sitemap,
  Web Archive, reachability from Globalping probes, origin behind Cloudflare, subdomain takeover, zone transfer (AXFR);
- AS: prefixes, neighbours, PeeringDB.

## How it works

Everything that has a public API with CORS is queried by the browser itself: Cloudflare DoH, RIPEstat, RDAP,
Shodan InternetDB, Cert Spotter, PeeringDB, Globalping, DNSBL over DoH, services' `/cdn-cgi/trace`, `speed.cloudflare.com`. The Worker does only what the browser
cannot: TCP sockets, requests that need a key, and sites without CORS. Heavy parts of a domain search (sitemap,
Web Archive, AXFR) run only when their section is expanded. This keeps the page on the free plan.

| Route | What | Worker calls |
|---|---|---|
| `/` | "my IP" page | 2 (`/`, `/rep`) |
| `/?q=` | search; in-page navigation uses `history.pushState` | 0 |
| `/ip` | IP as a single line — for `curl` | 1 |
| `/api` | data of `/` as JSON | 1 |
| `/ptr?ip=` | PTR of any IP | 1 |
| `/rep?ip=` | proxycheck.io reputation | 1 |
| `/whois?q=` | whois over TCP 43: IANA → TLD server → registrar | 1 |
| `/site?d=&what=home\|sitemap\|wayback` | site home page; robots and sitemap, Web Archive — on expand | 1 per part |
| `/axfr?d=` | zone transfer over TCP 53 from every NS, on expand | 1 |
| `/scan?host=&ports=` | TCP scanner from the edge, up to 50 ports | 1 per 40 ports |

```bash
curl https://ip.<your-subdomain>.workers.dev/ip
```

| File | What |
|---|---|
| [`worker.js`](worker.js) | router, server-side data (`request.cf`, headers) |
| [`page.js`](page.js) | page shell |
| [`client.js`](client.js) | page logic; bundled as a string (`Text` rule in `wrangler.toml`) |
| [`net.js`](net.js) | `/scan`, `/whois`, `/site`, `/axfr`, `/rep` |
| [`style.css`](style.css) | styles |

## Deploy

Node.js 22+. Put your own `account_id` in [`wrangler.toml`](wrangler.toml) or remove the line.

### 1. Wrangler

```bash
git clone https://github.com/a-demidenko/ip.git
cd ip
npm ci
npx wrangler login
npx wrangler deploy
```

Local run: `npx wrangler dev` → `http://localhost:8787`.

### 2. GitHub Actions

[`deploy.yml`](.github/workflows/deploy.yml) runs `wrangler deploy` on push to `main` when the code or
`wrangler.toml` changes. It needs the repository secret `CLOUDFLARE_API_TOKEN` (token template
**Edit Cloudflare Workers**). Manual run: *Actions → Run workflow*.

### Worker secrets

Both are optional:

```bash
npx wrangler secret put SCAN_KEY        # scanner key for third-party addresses
npx wrangler secret put PROXYCHECK_KEY  # proxycheck.io key, Free — 1,000 queries a day
```

- Without `SCAN_KEY` the scanner checks only the address the request came from. The key is entered in the
  "Ports" section and kept in the browser; for `curl` use `?key=`.
- Without `PROXYCHECK_KEY` the "Reputation" section is empty.

## Limitations

- Workers Free: 100,000 calls a day per account, shared by all Workers.
- Placement is deliberately unset: the Worker runs at the location nearest to the client. RTT and the scanner
  view depend on it.
- Cloudflare does not let the scanner reach UDP, port 25, Cloudflare addresses or private networks. A refused
  connection and a blocked address look the same at the edge.
- AXFR against Cloudflare-hosted NS cannot be checked from the edge: TCP to Cloudflare addresses is closed.
- The runtime adds `server: cloudflare` and `cf-ray` to `fetch()` responses. The Worker reads the real `Server`
  separately, with raw HTTP over a TLS socket.

## License

[MIT](LICENSE)
