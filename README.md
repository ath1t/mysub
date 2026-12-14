![MySub](assets/mysub-banner.jpg)

<div align="center">

# 🌐 Free Proxy Subscription Collection

Public proxy node subscriptions, automatically updated every 6 hours with TCP latency tests.

[![Auto Update](https://img.shields.io/badge/Auto%20Update-Every%206%20Hours-brightgreen?style=flat-square&logo=github)](https://github.com/ath1t/mysub/actions)
[![Web UI](https://img.shields.io/badge/Web%20UI-Vercel-blue?style=flat-square&logo=vercel)](https://ath1t-mysub.vercel.app)
[![License](https://img.shields.io/badge/License-MIT-blue.svg?style=flat-square)](LICENSE)

</div>

## Live Web UI
https://ath1t-mysub.vercel.app

## Direct Subscription Links
| Category | URL |
| :--- | :--- |
| Top 100 Fastest Nodes (Base64) | https://raw.githubusercontent.com/ath1t/mysub/main/top100.txt |
| All Nodes (Base64) | https://raw.githubusercontent.com/ath1t/mysub/main/sub |
| All Nodes (plain text) | https://raw.githubusercontent.com/ath1t/mysub/main/nodes.txt |
| Countries | [COUNTRIES.md](COUNTRIES.md) |
| Latency Ranking | [TOP100.md](TOP100.md) |

Paste Base64 links into your client subscription settings.

## Freshness
Updates are scheduled every 6 hours, but GitHub scheduled workflows can be delayed or dropped, and a run with no output changes creates no commit. Check the latest commit time before assuming nodes are fresh.

## Latency
Latency is TCP connection time measured from GitHub Actions servers, not your device/ISP and not ICMP ping. UDP nodes are excluded from TCP testing. Test in your own client.

## Security
Use at your own risk. Nodes are third-party operated and may log traffic; avoid sensitive data. Availability and geolocation are not guaranteed. Comply with local laws.

## Sources
Public GitHub repositories/community feeds. IP geolocation: MaxMind GeoLite2 via P3TERX mirror. This repo does not operate the listed servers.
