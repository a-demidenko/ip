<div align="center">

<img src="docs/images/banner.webp" alt="ip" width="100%">

基于 Cloudflare Workers 的网络诊断页面：我的 IP、泄漏检测、IP、域名、AS 查询。

[![Cloudflare Workers](https://img.shields.io/badge/Cloudflare-Workers-F38020?logo=cloudflare&logoColor=white)](https://developers.cloudflare.com/workers/)
[![JavaScript](https://img.shields.io/badge/JavaScript-无依赖-F7DF1E?logo=javascript&logoColor=black)](client.js)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

🇷🇺 [Русский](README.md) · 🇬🇧 [English](README.en.md) · 🇨🇳 **中文**

</div>

---

单屏页面。顶部大字显示主要结果，下方是结论（彩色圆点加一句话），再往下是详细分区，点击展开。主题跟随系统，
使用系统字体，不为外观加载任何第三方资源。界面语言为俄语。

## 检测内容

**我的 IP**（`/`）

- 第一行是汇总：一切一致，或具体哪些不一致；
- Claude 和 OpenAI 看到的地址和国家：浏览器请求它们域名上的 `/cdn-cgi/trace`；
- IPv4 和 IPv6、国家、城市、AS、PTR；地址在服务器端渲染，脚本加载前即可看到；
- WebRTC 泄漏；
- DNS 解析器与 DNS 泄漏：解析器位于运营商网络，而连接经由另一个网络；
- 浏览器与 Cloudflare 之间的中间节点：边缘 RTT 与浏览器 RTT 的差距；
- 分流路由：Worker 与 `1.1.1.1` 看到的地址不同，IPv6 走另一个网络；
- 浏览器时区与 IP 地理位置对比；
- 与 Cloudflare 的链路：从 `speed.cloudflare.com` 下载 64 KB，RTT、丢包和重传，约 16 KB 处断开；
- TLS 中间人：Chromium 131+ 却没有后量子密钥 `X25519MLKEM768`；
- 前后对比：保存一次测量，切换网络或 VPN 出口后重新打开页面，即可看到哪些没有变化（IPv6、DNS、WebRTC、服务看到的地址）。测量只保存在浏览器中；
- 按需测试链路稳定性：向 `speed.cloudflare.com` 发送 20 个请求，显示中位数、p95、抖动、超时；
- 一键报告：不含完整地址的纯文本，便于转发；
- 地址信誉（proxycheck.io）、TLS、HTTP 版本。

**搜索**（`/?q=`）— IP、域名、URL 或 AS，不刷新页面：

- IP：网络、RPKI、PeeringDB、Shodan InternetDB、DNSBL 黑名单、Tor、信誉、端口扫描；
- 域名：whois、到期时间、SPF 与 DMARC、DNSSEC、CT 日志中的子域名、网站响应、robots 与 sitemap、
  Web Archive、Globalping 探针可达性、Cloudflare 背后的源站、子域名接管、区域传送（AXFR）；
- AS：前缀、邻居、PeeringDB。

## 工作原理

凡是提供带 CORS 的公共 API 的数据，都由浏览器直接请求：Cloudflare DoH、RIPEstat、RDAP、Shodan InternetDB、
Cert Spotter、PeeringDB、Globalping、经 DoH 查询的 DNSBL、各服务的 `/cdn-cgi/trace`、`speed.cloudflare.com`。Worker 只做浏览器做不到的事：TCP 套接字、需要密钥
的请求、没有 CORS 的网站。域名搜索中较重的部分（sitemap、Web Archive、AXFR）只在展开对应分区时运行。因此页面可以留在免费套餐内。

| 路由 | 内容 | Worker 调用次数 |
|---|---|---|
| `/` | “我的 IP”页面 | 2（`/`、`/rep`） |
| `/?q=` | 搜索；页内跳转使用 `history.pushState` | 0 |
| `/ip` | 单行 IP，供 `curl` 使用 | 1 |
| `/api` | `/` 的数据，JSON 格式 | 1 |
| `/ptr?ip=` | 任意 IP 的 PTR | 1 |
| `/rep?ip=` | proxycheck.io 信誉 | 1 |
| `/whois?q=` | 经 TCP 43 的 whois：IANA → 顶级域服务器 → 注册商 | 1 |
| `/site?d=&what=home\|sitemap\|wayback` | 网站首页；robots 与 sitemap、Web Archive 在展开时加载 | 每部分 1 |
| `/axfr?d=` | 经 TCP 53 向每个 NS 发起区域传送，展开时运行 | 1 |
| `/scan?host=&ports=` | 从边缘发起的 TCP 端口扫描，最多 50 个端口 | 每 40 个端口 1 |

```bash
curl https://ip.<your-subdomain>.workers.dev/ip
```

| 文件 | 内容 |
|---|---|
| [`worker.js`](worker.js) | 路由、服务器端数据（`request.cf`、请求头） |
| [`page.js`](page.js) | 页面外壳 |
| [`client.js`](client.js) | 页面逻辑；以字符串形式打包（`wrangler.toml` 中的 `Text` 规则） |
| [`net.js`](net.js) | `/scan`、`/whois`、`/site`、`/axfr`、`/rep` |
| [`style.css`](style.css) | 样式 |

## 部署

需要 Node.js 22+。将 [`wrangler.toml`](wrangler.toml) 中的 `account_id` 改为自己的，或删除该行。

### 1. Wrangler

```bash
git clone https://github.com/a-demidenko/ip.git
cd ip
npm ci
npx wrangler login
npx wrangler deploy
```

本地运行：`npx wrangler dev` → `http://localhost:8787`。

### 2. GitHub Actions

当代码或 `wrangler.toml` 变更并推送到 `main` 时，[`deploy.yml`](.github/workflows/deploy.yml) 会执行
`wrangler deploy`。需要仓库密钥 `CLOUDFLARE_API_TOKEN`（令牌模板 **Edit Cloudflare Workers**）。
手动运行：*Actions → Run workflow*。

### Worker 密钥

两者均为可选：

```bash
npx wrangler secret put SCAN_KEY        # 扫描第三方地址所需的密钥
npx wrangler secret put PROXYCHECK_KEY  # proxycheck.io 密钥，免费版每天 1000 次
```

- 未设置 `SCAN_KEY` 时，扫描器只检查请求来源地址。密钥在“端口”分区中输入并保存在浏览器中；`curl` 使用 `?key=`。
- 未设置 `PROXYCHECK_KEY` 时，“信誉”分区为空。

## 限制

- Workers 免费版：每个账户每天 100,000 次调用，由所有 Worker 共享。
- 有意不设置 Placement：Worker 在离客户端最近的位置运行，RTT 和扫描视角都取决于此。
- Cloudflare 不允许扫描 UDP、25 端口、Cloudflare 自身地址和私有网络。在边缘上，连接被拒绝与地址被禁止看起来相同。
- 无法从边缘检查托管在 Cloudflare 上的 NS 的 AXFR：到 Cloudflare 地址的 TCP 被关闭。
- 运行时会给 `fetch()` 的响应加上 `server: cloudflare` 和 `cf-ray`。Worker 通过 TLS 套接字发送原始 HTTP 单独读取真实的 `Server`。

## 许可证

[MIT](LICENSE)
