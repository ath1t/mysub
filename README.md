![MySub](assets/mysub-banner.jpg)

<div align="center">

# 🌐 MySub — Free Proxy Subscription Collection

Public proxy node subscriptions, automatically updated every 6 hours with TCP latency tests.

**Myanmar-first:** the [Web UI](https://mysub.ath1t.workers.dev/) has a “Myanmar nearby (SG)” shortcut — Singapore nodes chosen for Myanmar users — and a Top 100 list, ready to paste into Hiddify, v2rayNG, or Shadowrocket.

[![Auto Update](https://img.shields.io/badge/Auto%20Update-Every%206%20Hours-brightgreen?style=flat-square&logo=github)](https://github.com/ath1t/mysub/actions)
[![Web UI](https://img.shields.io/badge/Web%20UI-Workers-blue?style=flat-square&logo=cloudflare)](https://mysub.ath1t.workers.dev/)
[![License](https://img.shields.io/badge/License-MIT-blue.svg?style=flat-square)](LICENSE)

</div>

## မြန်မာဘာသာ အကျဉ်းချုပ်

**MySub** သည် အခမဲ့ proxy subscription များကို အလိုအလျောက် စုစည်း၊ စစ်ဆေးပြီး ၆ နာရီတစ်ကြိမ် အပ်ဒိတ်လုပ်ပေးသည့် open-source ပရောဂျက်ဖြစ်သည်။ မြန်မာအသုံးပြုသူများအတွက် Singapore node များနှင့် အမြန်ဆုံး node ၁၀၀ စာရင်းကို ရယူနိုင်ပါသည်။

Node များသည် ပြင်ပဆာဗာများဖြစ်ပြီး latency ကို GitHub Actions မှ တိုင်းတာထားသောကြောင့် မြန်မာနိုင်ငံအတွင်းမှ အမြန်နှုန်းကို အာမမခံနိုင်ပါ။ အရေးကြီးသော ကိုယ်ရေးကိုယ်တာ အချက်အလက်များအတွက် အသုံးမပြုသင့်ပါ။

## Live Web UI
https://mysub.ath1t.workers.dev/

## Direct Subscription Links
| Category | URL |
| :--- | :--- |
| Top 100 Fastest Nodes (Base64) | https://raw.githubusercontent.com/ath1t/mysub/main/top100.txt |
| All Nodes (Base64) | https://raw.githubusercontent.com/ath1t/mysub/main/sub/base64.txt |
| All Nodes (plain text) | https://raw.githubusercontent.com/ath1t/mysub/main/nodes.txt |
| All Nodes (plain text, sub/all.txt) | https://raw.githubusercontent.com/ath1t/mysub/main/sub/all.txt |
| All Nodes (plain text, sub/mixed.txt) | https://raw.githubusercontent.com/ath1t/mysub/main/sub/mixed.txt |
| Clash | https://raw.githubusercontent.com/ath1t/mysub/main/clash.yaml |
| Clash (sub/clash.yaml) | https://raw.githubusercontent.com/ath1t/mysub/main/sub/clash.yaml |
| sing-box | https://raw.githubusercontent.com/ath1t/mysub/main/singbox.json |
| sing-box (sub/singbox.json) | https://raw.githubusercontent.com/ath1t/mysub/main/sub/singbox.json |
| Shadowsocks (Base64) | https://raw.githubusercontent.com/ath1t/mysub/main/sub/ss.txt |
| VLESS (Base64) | https://raw.githubusercontent.com/ath1t/mysub/main/sub/vless.txt |
| VMess (Base64) | https://raw.githubusercontent.com/ath1t/mysub/main/sub/vmess.txt |
| Trojan (Base64) | https://raw.githubusercontent.com/ath1t/mysub/main/sub/trojan.txt |
| Hysteria2 (Base64) | https://raw.githubusercontent.com/ath1t/mysub/main/sub/hysteria2.txt |
| Xray, VLESS and VMess (Base64) | https://raw.githubusercontent.com/ath1t/mysub/main/sub/xray.txt |
| Shadowrocket (Base64) | https://raw.githubusercontent.com/ath1t/mysub/main/sub/shadowrocket.txt |
| Quantumult X | https://raw.githubusercontent.com/ath1t/mysub/main/sub/quantumultx.txt |
| Surge | https://raw.githubusercontent.com/ath1t/mysub/main/sub/surge.conf |
| Country nodes (Base64, sub/country/) | https://raw.githubusercontent.com/ath1t/mysub/main/sub/country/SG.txt |
| Countries | [COUNTRIES.md](COUNTRIES.md) |
| Latency Ranking | [TOP100.md](TOP100.md) |

Paste Base64 links into your client subscription settings. `nodes.txt`, `sub/all.txt`, and `sub/mixed.txt` are plain link lists. `sub/surge.conf` is a Surge config and `sub/quantumultx.txt` is a Quantumult X list. `sub/country/` has one Base64 file per country code (`CC.txt`); the Singapore file is linked above. [COUNTRIES.md](COUNTRIES.md) indexes the matching `country/CC.txt` files. `sub/clash.yaml` and `sub/singbox.json` match the Clash and sing-box files at the repository root.

## Freshness
Updates are scheduled every 6 hours, but GitHub scheduled workflows can be delayed or dropped, and a run with no output changes creates no commit. Check the latest commit time before assuming nodes are fresh.

## Latency
Latency is TCP connection time measured from GitHub Actions servers, not your device/ISP and not ICMP ping. A few milliseconds on a far-away country means that address is close to the GitHub Actions runner, not the speed you would see from home. UDP nodes are excluded from TCP testing. Test in your own client.

## Security
Use at your own risk. Nodes are third-party operated and may log traffic; avoid sensitive data. Availability and geolocation are not guaranteed. Comply with local laws.

## Sources
Public GitHub repositories/community feeds. The URLs in `sources.txt` track each project's branch so the scheduled update can pick up new nodes. Pinning them to a commit would freeze the feed. IP geolocation: the ipinfo country database downloaded from `https://ipinfo.zip/download/country.mmdb`. This repo does not operate the listed servers.

## Local development

Python 3.12. From the repository root:

```bash
python -m pip install -r requirements.txt pytest==8.3.5 PyYAML==6.0.2
python -m py_compile update.py
pytest -q
python -m http.server 8000
```

Open `http://127.0.0.1:8000/`. The page still loads subscription data from the published GitHub files.

`python update.py` fetches the public sources, probes every node, and needs `geo.mmdb` (the workflow downloads it). `python update.py --emit-local` only rewrites `clash.yaml`, `singbox.json`, and `sub/` from the files already in the repo.
