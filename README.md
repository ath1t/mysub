![MySub](assets/mysub-banner.jpg)

<div align="center">

# 🌐 MySub — Free Proxy Subscription Collection

Public proxy node subscriptions, automatically updated every 6 hours with TCP latency tests.

**Myanmar-first:** built for Myanmar users — the [Web UI](https://ath1t-mysub.vercel.app) has a “Myanmar nearby (SG)” shortcut (Singapore nodes picked for Myanmar users) plus a Top 100 list, ready to paste into Hiddify, v2rayNG, or Shadowrocket.

[![Auto Update](https://img.shields.io/badge/Auto%20Update-Every%206%20Hours-brightgreen?style=flat-square&logo=github)](https://github.com/ath1t/mysub/actions)
[![Web UI](https://img.shields.io/badge/Web%20UI-Vercel-blue?style=flat-square&logo=vercel)](https://ath1t-mysub.vercel.app)
[![License](https://img.shields.io/badge/License-MIT-blue.svg?style=flat-square)](LICENSE)

</div>

## မြန်မာဘာသာ အကျဉ်းချုပ်

**MySub** သည် အခမဲ့ proxy subscription များကို အလိုအလျောက် စုစည်း၊ စစ်ဆေးပြီး ၆ နာရီတစ်ကြိမ် အပ်ဒိတ်လုပ်ရန် စီစဉ်ထားသော open-source project တစ်ခုဖြစ်သည်။ မြန်မာအသုံးပြုသူများအတွက် အသုံးဝင်နိုင်မည့် Singapore node များနှင့် အမြန်ဆုံး node ၁၀၀ စာရင်းကို ရယူနိုင်သည်။

Node များသည် third-party server များဖြစ်ပြီး latency ကို GitHub Actions မှ တိုင်းတာထားခြင်းဖြစ်သောကြောင့် မြန်မာနိုင်ငံအတွင်း အမြန်နှုန်းကို အာမမခံနိုင်ပါ။ အရေးကြီးသော ကိုယ်ရေးကိုယ်တာအချက်အလက်များအတွက် အသုံးမပြုသင့်ပါ။

## Live Web UI
https://ath1t-mysub.vercel.app

## Direct Subscription Links
| Category | URL |
| :--- | :--- |
| Top 100 Fastest Nodes (Base64) | https://raw.githubusercontent.com/ath1t/mysub/main/top100.txt |
| All Nodes (Base64) | https://raw.githubusercontent.com/ath1t/mysub/main/sub/base64.txt |
| All Nodes (plain text) | https://raw.githubusercontent.com/ath1t/mysub/main/nodes.txt |
| Clash | https://raw.githubusercontent.com/ath1t/mysub/main/clash.yaml |
| sing-box | https://raw.githubusercontent.com/ath1t/mysub/main/singbox.json |
| Countries | [COUNTRIES.md](COUNTRIES.md) |
| Latency Ranking | [TOP100.md](TOP100.md) |

Paste Base64 links into your client subscription settings.

## Freshness
Updates are scheduled every 6 hours, but GitHub scheduled workflows can be delayed or dropped, and a run with no output changes creates no commit. Check the latest commit time before assuming nodes are fresh.

## Latency
Latency is TCP connection time measured from GitHub Actions servers, not your device/ISP and not ICMP ping. A few milliseconds next to a far-away country means the address is near that runner, not the speed you would see from home. UDP nodes are excluded from TCP testing. Test in your own client.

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
