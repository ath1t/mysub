<div align="center">

# 🌐 Free Public Proxy Subscription Collection

A curated collection of publicly available proxy node subscriptions, automatically updated every 3 hours with automated TCP latency tests.

[![Auto Update](https://img.shields.io/badge/Auto%20Update-Every%203%20Hours-brightgreen?style=flat-square&logo=github)](https://github.com/ath1t/mysub/actions)
[![Web UI](https://img.shields.io/badge/Web%20UI-Vercel-blue?style=flat-square&logo=vercel)](https://ath1t-mysub.vercel.app)
[![License](https://img.shields.io/badge/License-MIT-blue.svg?style=flat-square)](LICENSE)

</div>

---

## 📋 Overview

This project automatically aggregates, validates, and organizes public proxy subscriptions from various open-source repositories. It runs TCP connection latency checks, removes nodes that fail to connect, and sorts the active servers by geographic location.

---

## 🌐 Live Web UI Dashboard

> 🚀 **Access the Web Dashboard:** [https://ath1t-mysub.vercel.app](https://ath1t-mysub.vercel.app)
>
> *Visit the live web app to view the latency distribution chart, copy country-specific subscription links, scan QR codes, and read step-by-step usage guides.*

---

## 🔗 Direct Subscription Links

| Category | Subscription URL |
| :--- | :--- |
| **Top 100 Fastest Nodes** (Base64) | [🔗 top100.txt](https://raw.githubusercontent.com/ath1t/mysub/main/top100.txt) |
| **All Nodes** (Base64) | [🔗 sub](https://raw.githubusercontent.com/ath1t/mysub/main/sub) |
| **All Nodes** (plain text, for viewing) | [🔗 nodes.txt](https://raw.githubusercontent.com/ath1t/mysub/main/nodes.txt) |
| **Available Countries** | [📂 View Country List](COUNTRIES.md) |
| **Latency Ranking** | [📊 TOP100.md](TOP100.md) |

Paste the **Base64** links into your client's subscription settings. The plain-text file is for reading only.

---

## 🚀 Getting Started

1. **Install a compatible client:**
   * **Android:** [v2rayNG](https://github.com/2dust/v2rayNG) or [NekoBox](https://github.com/MatsuriDayo/NekoBoxForAndroid)
   * **Windows:** [v2rayN](https://github.com/2dust/v2rayN)
   * **Cross-platform:** [Hiddify](https://github.com/Hiddify/hiddify-app)
   * **iOS:** Shadowrocket (App Store) or Stash
2. **Import the subscription:** Copy the Top 100 or a country-specific subscription URL (or scan the QR code from the Web UI) and add it to your client's subscription settings.
3. **Update & sync:** Refresh the subscription to fetch the latest nodes.
4. **Test & connect:** Pick a node with low latency and connect.

---

## ⏱️ About the Latency Numbers

Latency is the **TCP connection time measured from GitHub Actions servers**, not from your device or ISP, and it is not ICMP ping. Use it to compare nodes roughly, then test in your own client to find what works best on your network.

---

## ⚠️ Security & Legal Disclaimer

**Use these subscriptions at your own risk.**

* **Third-Party Infrastructure:** All nodes are operated by third-party providers. Operators may monitor or log network traffic. Avoid transmitting sensitive or personal data through public nodes.
* **Node Availability:** Public nodes can become unstable, slow, or decommissioned without prior notice.
* **Geolocation Accuracy:** Country classifications are determined via IP geolocation. Nodes using CDNs or reverse proxies might appear under incorrect regions.
* **Legal Compliance:** Proxy and VPN tool usage is subject to local laws and regulations. You are solely responsible for ensuring compliance within your jurisdiction.
* **No Warranty:** This project is provided "as is" without any guarantees regarding uptime, performance, security, or reliability.

---

## 📚 Data Sources & Attribution

* **Node Aggregation:** Public GitHub repositories and open community subscription feeds.
* **IP Geolocation:** [MaxMind GeoLite2](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data)
* **GeoIP Database Mirror:** [P3TERX/GeoLite.mmdb](https://github.com/P3TERX/GeoLite.mmdb)

---

## 📄 Project Disclaimer

This repository does not own, manage, or operate any of the listed proxy servers. It exclusively aggregates and organizes publicly available data for educational and accessibility purposes. Users are expected to evaluate security and legality independently.
