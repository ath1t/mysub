![MySub](assets/mysub-banner.png)

<div align="center">

# 🌐 MySub — Free Proxy Subscription Collection

Public proxy node subscriptions collected on a schedule. TCP connect checks from GitHub runners where possible; UDP nodes are DNS-checked only — neither proves a node will work from your network.

**Myanmar-first:** the [Web UI](https://mysub.ath1t.workers.dev/) features a **Myanmar nearby (SG)** filter for Singapore nodes and a **Top 100** list, ready to import into Hiddify, v2rayNG, or Shadowrocket.

[![Auto Update](https://img.shields.io/badge/Auto%20Update-Scheduled-brightgreen?style=flat-square&logo=github)](https://github.com/ath1t/mysub/actions)
[![Web UI](https://img.shields.io/badge/Web%20UI-Workers-blue?style=flat-square&logo=cloudflare)](https://mysub.ath1t.workers.dev/)
[![License](https://img.shields.io/badge/License-MIT-blue.svg?style=flat-square)](LICENSE)

</div>

## Overview

**MySub** is an open-source project that aggregates and updates on a schedule free public proxy subscriptions on a scheduled basis. It highlights **Singapore (SG)** nodes suited for Myanmar users alongside a **Top 100** list ranked by lowest TCP latency.

All listed nodes are third-party servers. Country is GeoIP of the ingress IP, not a guaranteed exit location. Latency is TCP connect time from GitHub Actions runners, not your local network; nodes with `allowInsecure`/`insecure` TLS settings are dropped. Actual speeds from your device may vary. Avoid sending sensitive or personal data over public proxies.

## Live Web UI

Browse and copy links directly in the browser: **[mysub.ath1t.workers.dev](https://mysub.ath1t.workers.dev/)**

> **In Myanmar?** The Web UI may not load without a VPN. You don't need it — copy a direct or mirror subscription link below and paste it into your app (Hiddify, v2rayNG, Shadowrocket, Clash, or sing-box).

## Direct Subscription Links

| Category | URL |
| :--- | :--- |
| Top 100 Lowest GitHub-Measured TCP Latency (Base64) | https://raw.githubusercontent.com/ath1t/mysub/main/top100.txt |
| All Nodes (Base64) | https://raw.githubusercontent.com/ath1t/mysub/main/sub/base64.txt |
| All Nodes (Plain text) | https://raw.githubusercontent.com/ath1t/mysub/main/nodes.txt |
| Clash (Top 100 subset) | https://raw.githubusercontent.com/ath1t/mysub/main/clash.yaml |
| sing-box (Top 100 subset) | https://raw.githubusercontent.com/ath1t/mysub/main/singbox.json |
| Shadowsocks (Base64) | https://raw.githubusercontent.com/ath1t/mysub/main/sub/ss.txt |
| VLESS (Base64) | https://raw.githubusercontent.com/ath1t/mysub/main/sub/vless.txt |
| VMess (Base64) | https://raw.githubusercontent.com/ath1t/mysub/main/sub/vmess.txt |
| Trojan (Base64) | https://raw.githubusercontent.com/ath1t/mysub/main/sub/trojan.txt |
| Hysteria2 (Base64) | https://raw.githubusercontent.com/ath1t/mysub/main/sub/hysteria2.txt |
| Xray — VLESS & VMess (Base64) | https://raw.githubusercontent.com/ath1t/mysub/main/sub/xray.txt |
| Shadowrocket (Base64) | https://raw.githubusercontent.com/ath1t/mysub/main/sub/shadowrocket.txt |
| Quantumult X (up to 100 compatible nodes) | https://raw.githubusercontent.com/ath1t/mysub/main/sub/quantumultx.txt |
| Surge (up to 100 compatible nodes) | https://raw.githubusercontent.com/ath1t/mysub/main/sub/surge.conf |
| Singapore Nodes (Base64) | https://raw.githubusercontent.com/ath1t/mysub/main/sub/country/SG.txt |
| WARP (Hiddify) | https://raw.githubusercontent.com/ath1t/mysub/main/warp.txt |
| Latency Ranking | [TOP100.md](TOP100.md) |
| Countries Index | [COUNTRIES.md](COUNTRIES.md) |

### Mirror Links (jsDelivr)

If `raw.githubusercontent.com` or the Web UI won't load on your network, the same files are mirrored through jsDelivr. The mirror may update a little later than the raw links above, so prefer raw when it works.

| Category | Mirror URL |
| :--- | :--- |
| All Nodes (Base64) | https://cdn.jsdelivr.net/gh/ath1t/mysub@main/sub/base64.txt |
| Top 100 (Base64) | https://cdn.jsdelivr.net/gh/ath1t/mysub@main/top100.txt |
| Singapore Nodes (Base64) | https://cdn.jsdelivr.net/gh/ath1t/mysub@main/sub/country/SG.txt |
| Clash (Top 100 subset) | https://cdn.jsdelivr.net/gh/ath1t/mysub@main/clash.yaml |
| sing-box (Top 100 subset) | https://cdn.jsdelivr.net/gh/ath1t/mysub@main/singbox.json |
| WARP (Hiddify) | https://cdn.jsdelivr.net/gh/ath1t/mysub@main/warp.txt |

Any other file above mirrors the same way: replace `https://raw.githubusercontent.com/ath1t/mysub/main/` with `https://cdn.jsdelivr.net/gh/ath1t/mysub@main/`.

### Usage Notes
- **Base64 links:** Paste directly into your client's subscription manager.
- **Plain text & client configs:** `nodes.txt` (along with `sub/all.txt` and `sub/mixed.txt`) provides raw node URIs, while `sub/surge.conf` and `sub/quantumultx.txt` target Surge and Quantumult X respectively.
- **Per-country feeds:** `sub/country/<CC>.txt` splits Base64 subscriptions by ISO country code (`SG.txt` above; see [COUNTRIES.md](COUNTRIES.md) for the full list).
- **Mirror paths:** `sub/clash.yaml` and `sub/singbox.json` mirror the root `clash.yaml` and `singbox.json` files.
- **Config scope:** Clash and sing-box configs contain a Top 100 subset (lowest GitHub-measured TCP latency; nodes a format cannot represent faithfully are skipped and backfilled from the ranked list), not all nodes. Quantumult X and Surge contain up to 100 compatible Shadowsocks/VMess/Trojan nodes. Per-country lists are capped at 100 nodes per country.

## Freshness

Scheduled workflows on GitHub can occasionally be delayed or skipped, and a run with no output changes will not create a commit. Always check the latest commit timestamp if you need to verify how recent the list is.

## Latency

Reported latency reflects **TCP connection time** measured from GitHub Actions runners—not ICMP ping and not your local device or ISP route. A low number on a distant region simply means that endpoint is close to the GitHub Actions runner. UDP-only nodes are excluded from TCP probing, so always test nodes inside your own client.

## Security

Use at your own risk. All nodes are operated by third parties, may log traffic, and can go offline or change geolocation without notice. Avoid sending sensitive credentials or personal data over public nodes, and follow applicable local laws.

## Sources

Nodes are aggregated from public GitHub repositories and community feeds listed in `sources.txt`. Sources track active branches rather than pinned commits so scheduled runs pick up fresh nodes automatically. This repository does not host or operate any of the listed proxy servers.

Source licenses, as evidenced upstream: [barry-far/V2ray-config](https://github.com/barry-far/V2ray-config) (MIT), [Au1rxx/free-vpn-subscriptions](https://github.com/Au1rxx/free-vpn-subscriptions) (MIT), [Danialsamadi/v2go](https://github.com/Danialsamadi/v2go) (GPL-3.0 per upstream metadata). No license was found upstream for zhuhaiuk/free-nodes or Pawdroid/Free-servers; their content remains their respective owners'. Node lists are aggregated third-party content and are not covered by this repository's MIT license (see `LICENSE`).

IP geolocation uses the [IPinfo](https://ipinfo.io) country database, licensed under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/); country assignments derived from it are shared under the same license. The web UI's Myanmar text uses the Pyidaungsu font (SIL Open Font License), loaded from a CDN and not bundled in this repository.

## Local Development

Requires **Python 3.12**. Run from the repository root:

```bash
python -m pip install -r requirements.txt pytest==8.3.5 PyYAML==6.0.2
python -m py_compile update.py
pytest -q
python -m http.server 8000
```
