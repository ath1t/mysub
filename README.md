![MySub](assets/mysub-banner.jpg)

<div align="center">

# 🌐 MySub — Free Proxy Subscription Collection

Curated public proxy node subscriptions, updated on a schedule with TCP latency checks.

**Myanmar-first:** the [Web UI](https://mysub.ath1t.workers.dev/) features a **Myanmar nearby (SG)** filter for Singapore nodes and a **Top 100** list, ready to import into Hiddify, v2rayNG, or Shadowrocket.

[![Auto Update](https://img.shields.io/badge/Auto%20Update-Scheduled-brightgreen?style=flat-square&logo=github)](https://github.com/ath1t/mysub/actions)
[![Web UI](https://img.shields.io/badge/Web%20UI-Workers-blue?style=flat-square&logo=cloudflare)](https://mysub.ath1t.workers.dev/)
[![License](https://img.shields.io/badge/License-MIT-blue.svg?style=flat-square)](LICENSE)

</div>

## မြန်မာဘာသာ အကျဉ်းချုပ်

**MySub** သည် အခမဲ့ proxy subscription များကို အလိုအလျောက် စုစည်း၊ စစ်ဆေးပြီး ပုံမှန် အပ်ဒိတ်လုပ်ပေးသည့် open-source ပရောဂျက်ဖြစ်သည်။ မြန်မာအသုံးပြုသူများအတွက် Singapore (SG) node များနှင့် latency အနည်းဆုံး Top 100 စာရင်းကို အလွယ်တကူ ရယူနိုင်ပါသည်။

Node များသည် ပြင်ပဆာဗာများဖြစ်ပြီး latency ကို GitHub Actions runner များမှ တိုင်းတာထားသောကြောင့် မိမိအင်တာနက်လိုင်းမှ အမှန်တကယ်ရရှိမည့် မြန်နှုန်းကို အာမမခံနိုင်ပါ။ အရေးကြီးသော ကိုယ်ရေးကိုယ်တာ အချက်အလက်များအတွက် အသုံးမပြုသင့်ပါ။

## Live Web UI

Browse and copy links directly in the browser: **[mysub.ath1t.workers.dev](https://mysub.ath1t.workers.dev/)**

## Direct Subscription Links

| Category | URL |
| :--- | :--- |
| Top 100 Fastest Nodes (Base64) | https://raw.githubusercontent.com/ath1t/mysub/main/top100.txt |
| All Nodes (Base64) | https://raw.githubusercontent.com/ath1t/mysub/main/sub/base64.txt |
| All Nodes (Plain text) | https://raw.githubusercontent.com/ath1t/mysub/main/nodes.txt |
| Clash | https://raw.githubusercontent.com/ath1t/mysub/main/clash.yaml |
| sing-box | https://raw.githubusercontent.com/ath1t/mysub/main/singbox.json |
| Shadowsocks (Base64) | https://raw.githubusercontent.com/ath1t/mysub/main/sub/ss.txt |
| VLESS (Base64) | https://raw.githubusercontent.com/ath1t/mysub/main/sub/vless.txt |
| VMess (Base64) | https://raw.githubusercontent.com/ath1t/mysub/main/sub/vmess.txt |
| Trojan (Base64) | https://raw.githubusercontent.com/ath1t/mysub/main/sub/trojan.txt |
| Hysteria2 (Base64) | https://raw.githubusercontent.com/ath1t/mysub/main/sub/hysteria2.txt |
| Xray — VLESS & VMess (Base64) | https://raw.githubusercontent.com/ath1t/mysub/main/sub/xray.txt |
| Shadowrocket (Base64) | https://raw.githubusercontent.com/ath1t/mysub/main/sub/shadowrocket.txt |
| Quantumult X | https://raw.githubusercontent.com/ath1t/mysub/main/sub/quantumultx.txt |
| Surge | https://raw.githubusercontent.com/ath1t/mysub/main/sub/surge.conf |
| Singapore Nodes (Base64) | https://raw.githubusercontent.com/ath1t/mysub/main/sub/country/SG.txt |
| Latency Ranking | [TOP100.md](TOP100.md) |
| Countries Index | [COUNTRIES.md](COUNTRIES.md) |

### Usage Notes
- **Base64 links:** Paste directly into your client's subscription manager.
- **Plain text & client configs:** `nodes.txt` (along with `sub/all.txt` and `sub/mixed.txt`) provides raw node URIs, while `sub/surge.conf` and `sub/quantumultx.txt` target Surge and Quantumult X respectively.
- **Per-country feeds:** `sub/country/<CC>.txt` splits Base64 subscriptions by ISO country code (`SG.txt` above; see [COUNTRIES.md](COUNTRIES.md) for the full list).
- **Mirror paths:** `sub/clash.yaml` and `sub/singbox.json` mirror the root `clash.yaml` and `singbox.json` files.

## Freshness

Scheduled workflows on GitHub can occasionally be delayed or skipped, and a run with no output changes will not create a commit. Always check the latest commit timestamp if you need to verify how recent the list is.

## Latency

Reported latency reflects **TCP connection time** measured from GitHub Actions runners—not ICMP ping and not your local device or ISP route. A low number on a distant region simply means that endpoint is close to the GitHub Actions runner. UDP-only nodes are excluded from TCP probing, so always test nodes inside your own client.

## Security

Use at your own risk. All nodes are operated by third parties, may log traffic, and can go offline or change geolocation without notice. Avoid sending sensitive credentials or personal data over public nodes, and follow applicable local laws.

## Sources

Nodes are aggregated from public GitHub repositories and community feeds listed in `sources.txt`. Sources track active branches rather than pinned commits so scheduled runs pick up fresh nodes automatically. IP geolocation uses the ipinfo country database (`https://ipinfo.zip/download/country.mmdb`). This repository does not host or operate any of the listed proxy servers.

## Local Development

Requires **Python 3.12**. Run from the repository root:

```bash
python -m pip install -r requirements.txt pytest==8.3.5 PyYAML==6.0.2
python -m py_compile update.py
pytest -q
python -m http.server 8000