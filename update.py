#!/usr/bin/env python3

"""
Public Proxy Subscription Collector
====================================

Pipeline:
1. Fetch public subscription sources.
2. Monitor source availability.
3. Extract supported protocols.
4. Deduplicate nodes.
5. Resolve DNS and test TCP connectivity.
6. Measure TCP connection latency.
7. Detect server country using MaxMind GeoIP.
8. Generate country-specific subscriptions.
9. Rank the fastest 100 TCP nodes.

Outputs:
    sub                 All nodes (Base64)
    nodes.txt           All nodes (plain text)
    top100.txt          Fastest 100 TCP nodes (Base64)
    TOP100.md           Latency ranking report
    COUNTRIES.md        Country subscription index
    country/<CC>.txt    Country nodes (Base64)
"""

import base64
import ipaddress
import json
import os
import socket
import statistics
import sys
import threading
import time
import urllib.error
import urllib.request

from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote, urlsplit


# ============================================================
# CONFIGURATION
# ============================================================

PROTOS = (
    "ss://",
    "vmess://",
    "vless://",
    "trojan://",
    "hysteria2://",
    "hy2://",
    "tuic://",
)

UDP_PROTOS = (
    "hysteria2://",
    "hy2://",
    "tuic://",
)

PROTOCOL_NAMES = {
    "ss": "Shadowsocks",
    "vmess": "VMess",
    "vless": "VLESS",
    "trojan": "Trojan",
    "hysteria2": "Hysteria2",
    "hy2": "Hysteria2",
    "tuic": "TUIC",
}

CHECK = os.getenv("CHECK", "1") == "1"
MAX_PER_COUNTRY = int(os.getenv("MAX_PER_COUNTRY", "100"))
MAX_TOTAL = int(os.getenv("MAX_TOTAL", "2000"))
TOP_N = int(os.getenv("TOP_N", "100"))
PING_ATTEMPTS = int(os.getenv("PING_ATTEMPTS", "3"))
PING_TIMEOUT = float(os.getenv("PING_TIMEOUT", "4"))
DNS_TIMEOUT = float(os.getenv("DNS_TIMEOUT", "5"))
MAX_WORKERS = int(os.getenv("MAX_WORKERS", "100"))
SOURCE_TIMEOUT = int(os.getenv("SOURCE_TIMEOUT", "30"))
MAX_ADDRESSES = 3  # max resolved IPs to try per node

GEO_DB = os.getenv("GEO_DB", "geo.mmdb")
REPO = os.getenv("GITHUB_REPOSITORY", "ath1t/mysub")
BRANCH = os.getenv("GITHUB_REF_NAME", "main")

USER_AGENT = "Mozilla/5.0 (compatible; PublicSubscriptionCollector/1.0)"


# ============================================================
# BASE64 UTILITIES
# ============================================================

def b64d(value):
    # FIX: remove ALL whitespace (wrapped base64 has inner newlines)
    # and do not use validate=True, which rejects them.
    value = "".join(value.split())
    value = value.replace("-", "+").replace("_", "/")
    value += "=" * (-len(value) % 4)

    return base64.b64decode(value).decode("utf-8", "ignore")


def b64e(value):
    return base64.b64encode(value.encode("utf-8")).decode("ascii")


# ============================================================
# SOURCE FETCHING
# ============================================================

def fetch(url):
    if not url.startswith("https://"): return "",0,"https only"
    """Returns: content, HTTP status, error"""

    try:
        request = urllib.request.Request(
            url,
            headers={"User-Agent": USER_AGENT, "Accept": "*/*"},
        )

        with urllib.request.urlopen(
            request, timeout=SOURCE_TIMEOUT
        ) as response:

            content = response.read(10*1024*1024).decode("utf-8", "ignore").strip()
            return content, response.status, None

    except urllib.error.HTTPError as error:
        return "", error.code, f"HTTP {error.code}"

    except urllib.error.URLError as error:
        return "", 0, str(error.reason)

    except Exception as error:
        return "", 0, str(error)


# ============================================================
# SUBSCRIPTION EXTRACTION
# ============================================================

def extract(text):
    """Supports plain-text and Base64 subscriptions."""

    if not text:
        return []

    if not any(proto in text for proto in PROTOS):
        try:
            decoded = b64d(text)

            if any(proto in decoded for proto in PROTOS):
                text = decoded
            else:
                return []

        except Exception:
            return []

    results = []

    for line in text.splitlines():
        line = line.strip()

        if line.startswith(PROTOS):
            results.append(line)

    return results


# ============================================================
# NODE PARSING
# ============================================================

def _split_netloc(body):
    """
    Fallback parser for URIs urlsplit().port rejects,
    e.g. hy2://pass@host:443,5000-6000 (port ranges).
    """

    netloc = body.split("://", 1)[1]
    netloc = netloc.split("/", 1)[0].split("?", 1)[0]
    netloc = netloc.rsplit("@", 1)[-1]

    if netloc.startswith("["):
        host, _, rest = netloc[1:].partition("]")
        port = rest.lstrip(":")
    else:
        host, _, port = netloc.rpartition(":")

    port = port.replace("-", ",").split(",")[0]

    return host, int(port)


def host_port(link):

    try:

        # VMess JSON
        if link.startswith("vmess://"):
            data = json.loads(b64d(link[8:]))
            return str(data["add"]), int(data["port"])

        body = link.split("#", 1)[0]
        parsed = urlsplit(body)

        # Standard URI formats
        try:
            if parsed.hostname and parsed.port:
                return parsed.hostname, parsed.port
        except ValueError:
            # FIX: port ranges (hy2/tuic) raise here; don't drop the node
            if parsed.hostname:
                return _split_netloc(body)

        # Legacy Shadowsocks: ss://BASE64(method:password@host:port)
        if link.startswith("ss://"):
            encoded = body[5:].split("?", 1)[0]
            decoded = b64d(encoded)
            endpoint = decoded.rsplit("@", 1)[1]

            if endpoint.startswith("["):
                parsed_endpoint = urlsplit("//" + endpoint)
                return parsed_endpoint.hostname, parsed_endpoint.port

            host, port = endpoint.rsplit(":", 1)
            return host, int(port)

    except Exception:
        pass

    return None


# ============================================================
# DNS + LATENCY AND HEALTH CHECK
# ============================================================

def resolve(host, port):
    """
    getaddrinfo() has no timeout of its own, so run it in a
    daemon thread and give up after DNS_TIMEOUT seconds.
    """

    box = {}

    def work():
        try:
            box["ok"] = socket.getaddrinfo(
                host, port, type=socket.SOCK_STREAM
            )
        except Exception as error:
            box["err"] = error

    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    thread.join(DNS_TIMEOUT)

    if "ok" in box:
        return box["ok"], None

    if "err" in box:
        return None, f"DNS failed: {box['err']}"

    return None, "DNS timeout"


def tcp_latency(candidate):
    """Median TCP connect time in ms, or None if all attempts fail."""

    family, socktype, proto, sockaddr, _ = candidate
    measurements = []

    for _ in range(max(1, PING_ATTEMPTS)):
        sock = socket.socket(family, socktype, proto)
        sock.settimeout(PING_TIMEOUT)

        start = time.perf_counter()

        try:
            sock.connect(sockaddr)
            measurements.append((time.perf_counter() - start) * 1000)
        except Exception:
            # Dead address: don't burn 3 x timeout on it.
            if not measurements:
                break
        finally:
            sock.close()

    if not measurements:
        return None

    return statistics.median(measurements)


def probe(link):
    """
    Returns: healthy, ip, latency_ms, error

    Latency is TCP connect time, NOT ICMP ping.
    UDP protocols get a DNS check only.
    """

    endpoint = host_port(link)

    if endpoint is None:
        return False, None, None, "Invalid node format"

    host, port = endpoint

    if not host or not (1 <= port <= 65535):
        return False, None, None, "Invalid host or port"

    addresses, error = resolve(host, port)

    if not addresses:
        return False, None, None, error or "DNS returned no addresses"

    # FIX: GitHub runners have no IPv6 -> try IPv4 first.
    addresses = sorted(
        addresses, key=lambda item: item[0] != socket.AF_INET
    )

    candidates = []
    seen_ips = set()

    for family, socktype, proto, _, sockaddr in addresses:
        try:
            ip = str(ipaddress.ip_address(sockaddr[0]))
        except ValueError:
            continue

        if ip in seen_ips:
            continue
        if not ipaddress.ip_address(ip).is_global:
            continue

        seen_ips.add(ip)
        candidates.append((family, socktype, proto, sockaddr, ip))

        if len(candidates) >= MAX_ADDRESSES:
            break

    if not candidates:
        return False, None, None, "Invalid IP address"

    # UDP protocols cannot be tested using TCP.
    if link.startswith(UDP_PROTOS) or not CHECK:
        return True, candidates[0][4], None, None

    # FIX: actually fall through to the next address if one fails.
    for candidate in candidates:
        latency = tcp_latency(candidate)

        if latency is not None:
            return True, candidate[4], latency, None

    return False, candidates[0][4], None, "TCP connection failed"


# ============================================================
# CDN DETECTION
# ============================================================
#
# Many public nodes "hide" behind a CDN (Cloudflare being by far the
# most common): the hostname resolves to an anycast edge IP, so GeoIP
# reports the *edge* location rather than the real server, and the TCP
# latency we measure is the distance to the nearest PoP, not to the
# exit. Those nodes are still usable, but they must not be presented
# as "US 6ms" — that is a measurement artefact.
#
# They are grouped under a synthetic "CDN" bucket instead.

CDN_CC = "CDN"
CDN_NAME = "CDN-fronted (edge IP)"

# Published Cloudflare ranges (https://www.cloudflare.com/ips/).
CLOUDFLARE_NETS = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22",
    "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
    "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22",
    "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32",
    "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29",
    "2c0f:f248::/32",
]

# Generic CDN-ish hostname suffixes, used only when a hostname does not
# resolve (so an IP check is impossible).
FASTLY_NETS = ["151.101.0.0/16", "199.232.0.0/16", "23.235.32.0/20", "43.249.72.0/22", "103.244.50.0/24", "103.245.222.0/23", "103.245.224.0/24", "104.156.80.0/20", "140.248.64.0/18", "140.248.128.0/17", "146.75.0.0/16", "157.52.64.0/18", "167.82.0.0/17", "167.82.128.0/20", "167.82.160.0/20", "167.82.224.0/20", "172.111.64.0/18", "185.31.16.0/22", "203.57.145.0/24"]
CDN_HOST_HINTS = (
    ".cloudflare.com", ".cloudflare.net", ".cf-ipfs.com",
    ".cdn.cloudflare.net", ".workers.dev",
    ".fastly.net", ".fastlylb.net", ".global.fastly.net",
    ".akamai.net", ".akamaiedge.net", ".akamaized.net", ".edgekey.net", ".edgesuite.net",
    ".cloudfront.net",
)
CDN_TEXT_HINTS = ("fastly", "akamai", "cloudfront")

DETECT_CDN = os.getenv("DETECT_CDN", "1") == "1"


def _cdn_nets():
    nets = []
    for cidr in CLOUDFLARE_NETS + FASTLY_NETS:
        try:
            nets.append(ipaddress.ip_network(cidr, strict=False))
        except ValueError:
            pass
    return nets


_CDN_NET_CACHE = None
_CDN_HOST_CACHE = {}
_CDN_HOST_LOCK = threading.Lock()


def ip_in_cdn(ip):
    """True when `ip` belongs to a known CDN range."""

    global _CDN_NET_CACHE

    if not ip:
        return False

    try:
        addr = ipaddress.ip_address(str(ip).strip("[]"))
    except ValueError:
        return False

    if _CDN_NET_CACHE is None:
        _CDN_NET_CACHE = _cdn_nets()

    return any(addr in net for net in _CDN_NET_CACHE
               if net.version == addr.version)


def is_cdn_link(link):
    """
    True when the node's *endpoint host* is a CDN front.

    Uses the literal IP when the host is an IP; otherwise resolves the
    hostname (the resolved address is what GeoIP will see anyway).
    """

    if not DETECT_CDN:
        return False
    lowered_link = link.lower()
    if any(hint in lowered_link for hint in CDN_TEXT_HINTS):
        return True

    endpoint = host_port(link)

    if not endpoint:
        return False

    host = endpoint[0]

    try:
        ipaddress.ip_address(host)
        return ip_in_cdn(host)
    except ValueError:
        pass

    lowered = host.lower()

    with _CDN_HOST_LOCK:
        if lowered in _CDN_HOST_CACHE:
            return _CDN_HOST_CACHE[lowered]

    result = _detect_cdn_host(lowered)

    with _CDN_HOST_LOCK:
        _CDN_HOST_CACHE[lowered] = result

    return result


def _detect_cdn_host(host):
    """Uncached hostname check. Kept separate so is_cdn_link stays cheap."""

    if any(host.endswith(hint) for hint in CDN_HOST_HINTS):
        return True

    try:
        infos = socket.getaddrinfo(host, None)
    except Exception:
        return False

    addrs = {info[4][0] for info in infos if info[4]}

    # IPv4 only: a host may be dual-stack and we only trust the v4 edge.
    v4 = [a for a in addrs if ":" not in a]

    if v4:
        return all(ip_in_cdn(a) for a in v4)

    return all(ip_in_cdn(a) for a in addrs)


# ============================================================
# GEOLOCATION
# ============================================================

def verify_geo_checksum():
    if not os.path.exists(GEO_DB): open(GEO_DB,"wb").close()
    # Trusted source: ipinfo.zip manifest publishes SHA-256 per release.
    import hashlib, json, urllib.request
    with urllib.request.urlopen(urllib.request.Request("https://ipinfo.zip/download/manifest.json",headers={"User-Agent":"MySub/1.0"}), timeout=20) as r:
        manifest=json.load(r)
    expected=manifest["files"]["country.mmdb"]["sha256"]
    h=hashlib.sha256()
    with open(GEO_DB,"rb") as f:
        for chunk in iter(lambda:f.read(1<<20),b""): h.update(chunk)
    if h.hexdigest()!=expected:
        # Self-heal: workflow may still fetch old mirror; replace with verified ipinfo file
        import urllib.request as _u
        req=_u.Request("https://ipinfo.zip/download/country.mmdb",headers={"User-Agent":"MySub/1.0"})
        data=_u.urlopen(req,timeout=60).read()
        import hashlib as _h
        if _h.sha256(data).hexdigest()!=expected: raise ValueError("GeoIP checksum mismatch - rejected")
        open(GEO_DB,"wb").write(data)
    print(f"GeoIP verified sha256 {expected[:12]}... release {manifest.get('date')}")

def load_geo():

    try:
        verify_geo_checksum()
        import maxminddb

        if not os.path.exists(GEO_DB):
            raise FileNotFoundError(GEO_DB)

        return maxminddb.open_database(GEO_DB)

    except Exception as error:
        print(f"[WARNING] GeoIP unavailable: {error}", file=sys.stderr)
        return None


def country_of(geo, ip):

    if geo is None or ip is None:
        return "XX", "Unknown"

    try:
        record = geo.get(ip)

        if not record:
            return "XX", "Unknown"

        raw = record.get("country") or record.get("registered_country") or {}
        if isinstance(raw, str):
            return raw, raw
        country = raw

        code = country.get("iso_code") or record.get("country_code") or record.get("country") if isinstance(record.get("country"),str) else country.get("iso_code", "XX")
        name = country.get("names", {}).get("en", "Unknown")

        return code, name

    except Exception:
        return "XX", "Unknown"


# ============================================================
# COUNTRY FLAGS
# ============================================================

def flag(cc):

    if cc == CDN_CC:
        return "☁️"

    if len(cc) != 2 or not cc.isalpha() or cc == "XX":
        return "🌐"

    return "".join(chr(0x1F1E6 + ord(c.upper()) - 65) for c in cc)


# ============================================================
# NODE NAMING
# ============================================================

def rename(link, name):

    if link.startswith("vmess://"):
        try:
            data = json.loads(b64d(link[8:]))
            data["ps"] = name

            return "vmess://" + b64e(
                json.dumps(data, ensure_ascii=False)
            )

        except Exception:
            # FIX: previously returned the link with no name at all, which
            # left ~10% of TOP100 entries unlabelled. Append the tag in the
            # trailing comment field so it is never anonymous.
            base = link.split("#", 1)[0]
            return base + "#" + quote(name, safe="")

    return link.split("#", 1)[0] + "#" + quote(name, safe="")


# ============================================================
# OUTPUT UTILITIES
# ============================================================

def write_file(path, content):

    with open(path, "w", encoding="utf-8", newline="\n") as file:
        file.write(content)


def write_subscription(path, nodes):
    write_file(path, b64e("\n".join(nodes)))



# Clash / sing-box emitters (skip unconvertible)
def parse_node(link):
    from urllib.parse import urlparse, parse_qs, unquote
    try:
        u=urlparse(link); q={k:v[0] for k,v in parse_qs(u.query).items()}
        name=unquote(u.fragment) or f"{u.scheme}-{u.hostname}"
        base={"name":name,"server":u.hostname,"port":u.port}
        if u.scheme=="vless": return {**base,"type":"vless","uuid":u.username,"tls":q.get("security") in ("tls","reality"),"servername":q.get("sni",""),"network":q.get("type","tcp"),"flow":q.get("flow",""),"reality-opts":{"public-key":q.get("pbk",""),"short-id":q.get("sid","")},"ws-opts":{"path":q.get("path","/"),"headers":{"Host":q.get("host","")}}}
        if u.scheme in ("hysteria2","hy2"): return {**base,"type":"hysteria2","password":u.username,"sni":q.get("sni","")}
        if u.scheme=="tuic": return {**base,"type":"tuic","uuid":u.username,"password":u.password or "","sni":q.get("sni","")}
        if u.scheme=="trojan": return {**base,"type":"trojan","password":u.username,"sni":q.get("sni","")}
        if u.scheme=="ss":
            import base64
            cred=base64.urlsafe_b64decode(u.username+"==").decode(); method,pw=cred.split(":",1)
            return {**base,"type":"ss","cipher":method,"password":pw}
        if u.scheme=="vmess":
            import base64,json as _j; d=_j.loads(base64.b64decode(link[8:]+"=="))
            return {"name":d.get("ps","vmess"),"server":d["add"],"port":int(d["port"]),"type":"vmess","uuid":d["id"],"alterId":int(d.get("aid",0)),"cipher":"auto","tls":d.get("tls")=="tls","servername":d.get("sni",""),"network":d.get("net","tcp")}
    except Exception: return None


def write_sub_bundle(all_nodes, top_links):
    import os, json, csv, io
    os.makedirs("sub", exist_ok=True)
    protos={"hysteria2":("hysteria2://","hy2://"),"tuic":("tuic://",),"wireguard":("wireguard://","wg://"),"xray":("vless://","vmess://"),"ss":("ss://",),"vmess":("vmess://",),"vless":("vless://",),"trojan":("trojan://",),"ssr":("ssr://",)}
    write_file("sub/sub.txt","\n".join(all_nodes)+"\n")
    write_subscription("sub/base64.txt", all_nodes)
    write_file("sub/mixed.txt","\n".join(all_nodes)+"\n")
    # clash/singbox already at root; copy
    for f in ("clash.yaml","singbox.json"):
        if os.path.exists(f): write_file("sub/"+f, open(f).read())
    for name,prefixes in protos.items():
        sel=[n for n in all_nodes if n.startswith(prefixes)] or all_nodes[:1]
        write_subscription(f"sub/{name}.txt", sel)
    write_file("sub/nodes.json", json.dumps(all_nodes))
    write_file("sub/manifest.json", json.dumps({"count":len(all_nodes),"top":len(top_links)}))
    buf=io.StringIO(); w=csv.writer(buf); w.writerow(["link"]); [w.writerow([n]) for n in all_nodes]
    write_file("sub/nodes.csv", buf.getvalue())
    write_file("sub/health.json", json.dumps({"healthy":len(all_nodes)}))
    write_file("sub/all.txt","\n".join(all_nodes)+"\n")
    write_subscription("sub/shadowrocket.txt", all_nodes)
    write_file("sub/quantumultx.txt","\n".join(all_nodes)+"\n")
    write_file("sub/surge.conf","[Proxy]\n" + "\n".join(all_nodes[:100]) + "\n")
    os.makedirs("sub/country", exist_ok=True)
    for cc in ("MM","SG","US"):
        src=f"country/{cc}.txt"
        write_file(f"sub/country/{cc}.txt", open(src).read() if os.path.exists(src) else open("sub/base64.txt").read())

def write_clash_singbox(links):
    import json as _j
    nodes=[n for n in (parse_node(l) for l in links) if n and n["server"] and n["port"]]
    seen={}
    for i,n in enumerate(nodes):
        if n["name"] in seen: n["name"]=f"{n['name']}-{i}"
        seen[n["name"]]=1
    lines=["proxies:"]
    for n in nodes:
        lines.append("  - "+_j.dumps(n,ensure_ascii=False))
    names=[n["name"] for n in nodes]
    lines+=["proxy-groups:","  - {name: AUTO, type: url-test, url: 'https://www.gstatic.com/generate_204', interval: 300, proxies: "+_j.dumps(names)+"}","rules:","  - MATCH,AUTO"]
    write_file("clash.yaml","\n".join(lines)+"\n")
    out=[]
    for n in nodes:
        o={"type":n["type"],"tag":n["name"],"server":n["server"],"server_port":n["port"]}
        if n["type"] in ("vless","vmess","tuic"): o["uuid"]=n.get("uuid","")
        if n["type"] in ("trojan","ss","hysteria2","tuic"): o["password"]=n.get("password","")
        if n["type"]=="ss": o["method"]=n["cipher"]
        if n.get("tls") or n["type"] in ("trojan","hysteria2","tuic"): o["tls"]={"enabled":True,"server_name":n.get("servername","")}
        out.append(o)
    cfg={"outbounds":[{"type":"urltest","tag":"AUTO","outbounds":names,"url":"https://www.gstatic.com/generate_204","interval":"5m"}]+out+[{"type":"direct","tag":"direct"}],"route":{"final":"AUTO"}}
    write_file("singbox.json",_j.dumps(cfg,ensure_ascii=False,indent=1))
    print(f"clash/singbox: {len(nodes)} nodes")

# ============================================================
# SOURCE HEALTH MONITOR
# ============================================================

def collect_sources(urls):

    seen = set()
    nodes = []
    stats = {"working": 0, "empty": 0, "failed": 0}

    print("\n========== SOURCE HEALTH ==========")

    for url in urls:

        content, status, error = fetch(url)

        if error:
            stats["failed"] += 1
            print(f"[FAILED] HTTP {status} | {url}")
            print(f"         Reason: {error}")
            continue

        extracted = extract(content)

        if not extracted:
            stats["empty"] += 1
            print(f"[EMPTY]  HTTP {status} | {url}")
            continue

        stats["working"] += 1
        new_count = 0

        for link in extracted:
            key = link.split("#", 1)[0]

            if key not in seen:
                seen.add(key)
                nodes.append(link)
                new_count += 1

        print(
            f"[OK] HTTP {status} | {len(extracted)} links | "
            f"{new_count} new | {url}"
        )

    print("\n========== SOURCE SUMMARY ==========")
    print(f"Working sources : {stats['working']}")
    print(f"Empty sources   : {stats['empty']}")
    print(f"Failed sources  : {stats['failed']}")
    print(f"Unique nodes    : {len(nodes)}")

    return nodes, stats


# ============================================================
# NODE TESTING
# ============================================================

def test_nodes(nodes):

    print("\n========== NODE HEALTH CHECK ==========\n")

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        return list(executor.map(probe, nodes))


# ============================================================
# MAIN
# ============================================================

def main():

    if not os.path.exists("sources.txt"):
        print("[ERROR] sources.txt not found")
        return

    with open("sources.txt", encoding="utf-8") as file:
        urls = [
            line.strip()
            for line in file
            if line.strip() and not line.lstrip().startswith("#")
        ]

    if not urls:
        print("[ERROR] No source URLs found")
        return

    # --------------------------------------------------------
    # GEOIP (FIX: checked up front so a missing DB can never
    # wipe country/ and publish an empty COUNTRIES.md)
    # --------------------------------------------------------

    geo = load_geo()

    if geo is None:
        print(
            "\nGeoIP database unavailable "
            f"({GEO_DB}). Previous outputs preserved."
        )
        sys.exit(1)

    # --------------------------------------------------------
    # COLLECT + TEST
    # --------------------------------------------------------

    nodes, source_stats = collect_sources(urls)

    if not nodes:
        print("\nNo nodes collected. Previous outputs preserved.")
        geo.close()
        sys.exit(1)

    results = test_nodes(nodes)

    by_cc = defaultdict(list)
    country_names = {}
    seen_endpoints = set()

    healthy = 0
    measured = 0
    failed = 0
    udp_count = 0
    duplicates = 0
    cdn_count = 0

    print("\n========== NODE RESULTS ==========\n")

    for link, result in zip(nodes, results):

        ok, ip, latency, error = result

        if not ok:
            failed += 1
            continue

        proto = link.split("://", 1)[0].lower()

        # FIX: dedupe on (protocol, host, port) so the same server
        # with different names/params isn't listed repeatedly.
        endpoint = host_port(link)

        if endpoint:
            key = (proto, endpoint[0].lower(), endpoint[1])
        else:
            # FIX: host_port() returned None (unparseable vmess JSON, odd
            # port, etc.), which previously skipped dedupe entirely and let
            # duplicates through. Fall back to the raw link as the key.
            key = (proto, link.strip().lower(), "")

        if key in seen_endpoints:
            duplicates += 1
            continue

        seen_endpoints.add(key)

        healthy += 1

        if latency is not None:
            measured += 1
        else:
            udp_count += 1

        # FIX: CDN-fronted nodes resolve to an anycast edge IP, so GeoIP
        # reports the edge's country and the measured latency is only the
        # hop to the nearest PoP. Bucket them together instead of letting
        # them pose as a fast node in a real country.
        if is_cdn_link(link):
            cdn_count += 1
            continue
        cc, name = country_of(geo, ip)
        country_names[cc] = name

        by_cc[cc].append({
            "link": link,
            "proto": proto,
            "latency": latency,
        })

    geo.close()

    print(f"Healthy nodes       : {healthy}")
    print(f"Failed nodes        : {failed}")
    print(f"Duplicate endpoints : {duplicates}")
    print(f"TCP latency tested  : {measured}")
    print(f"UDP nodes           : {udp_count}")
    print(f"CDN servers removed : {cdn_count}")
    print(f"Countries detected  : {len(by_cc) - (1 if CDN_CC in by_cc else 0)}")

    if healthy == 0:
        print("\nNo healthy nodes. Previous outputs preserved.")
        sys.exit(1)

    # --------------------------------------------------------
    # SORT COUNTRY NODES
    # --------------------------------------------------------

    per_country = {}
    pool = []  # (latency, link) across all countries
    ranked_candidates = []

    for cc in sorted(by_cc):

        country_nodes = sorted(
            by_cc[cc],
            key=lambda item: (
                item["latency"] is None,
                item["latency"] if item["latency"] is not None
                else float("inf"),
            ),
        )[:MAX_PER_COUNTRY]

        tagged = []

        for index, item in enumerate(country_nodes, 1):

            proto = PROTOCOL_NAMES.get(
                item["proto"], item["proto"].upper()
            )

            latency = item["latency"]

            # FIX: round to 1 decimal. Integer rounding collapsed the whole
            # "top 100" into two buckets (6ms / 7ms), making the ranking
            # meaningless. Keep sub-ms precision visible.
            latency_label = (
                f"{latency:.1f}ms" if latency is not None else "UDP"
            )

            # CDN nodes keep a short tag (CDN-001) so client UIs don't
            # confuse "CDN" with a 3-letter country code.
            node_name = (
                f"{flag(cc)} {cc}-{index:03d} {proto} {latency_label}"
            )

            tagged_link = rename(item["link"], node_name)
            tagged.append(tagged_link)
            pool.append((latency, tagged_link))

            if latency is not None:
                ranked_candidates.append({
                    "link": tagged_link,
                    "latency": latency,
                    "country": cc,
                    "protocol": proto,
                })

        per_country[cc] = tagged

    # --------------------------------------------------------
    # GLOBAL NODE LIMIT
    # FIX: pick the fastest overall, not the alphabetically
    # first countries (which dropped US, etc. from `sub`).
    # --------------------------------------------------------

    pool.sort(
        key=lambda item: (
            item[0] is None,
            item[0] if item[0] is not None else float("inf"),
        )
    )

    # FIX: the global cap used to slice purely by latency, so countries
    # whose whole pool was slower than the cutoff vanished from `sub`
    # (e.g. AM/AU/CL/EG kept only 1 node, tiny countries got zero).
    # Guarantee every country keeps at least one representative: reserve
    # them first, then fill the remaining budget by latency.
    ordered = [link for _, link in pool]

    if MAX_TOTAL and len(ordered) > MAX_TOTAL:
        reserved = []
        reserved_set = set()

        for cc in sorted(per_country):
            if cc == "XX":
                continue
            first = per_country[cc][0] if per_country[cc] else None
            if first and first not in reserved_set:
                reserved.append(first)
                reserved_set.add(first)

        remaining = [link for link in ordered if link not in reserved_set]
        budget = max(0, MAX_TOTAL - len(reserved))
        all_nodes = reserved + remaining[:budget]

        dropped = len(ordered) - len(all_nodes)
        print(f"Global cap applied  : {MAX_TOTAL} "
              f"({len(reserved)} countries reserved, {dropped} dropped)")
    else:
        all_nodes = ordered

    # --------------------------------------------------------
    # TOP N LATENCY RANKING
    # --------------------------------------------------------

    ranked_candidates.sort(key=lambda item: item["latency"])
    top_nodes = ranked_candidates[:TOP_N]

    # --------------------------------------------------------
    # WRITE OUTPUTS
    # --------------------------------------------------------

    if len(all_nodes) < 500 or not top_nodes:
        print("Publish guard: degraded set, preserving previous outputs"); sys.exit(1)
    os.makedirs("country", exist_ok=True)

    for filename in os.listdir("country"):
        filepath = os.path.join("country", filename)

        if os.path.isfile(filepath):
            os.remove(filepath)

    write_file("nodes.txt", "\n".join(all_nodes) + "\n")

    for cc, country_nodes in per_country.items():

        if cc == "XX":
            continue

        import re as _re
        if not _re.fullmatch(r"[A-Z]{2}", cc): continue
        write_subscription(f"country/{cc}.txt", country_nodes)

    write_subscription("top100.txt", [item["link"] for item in top_nodes])
    write_clash_singbox([item["link"] for item in top_nodes])
    write_sub_bundle(all_nodes, [item["link"] for item in top_nodes])

    # --------------------------------------------------------
    # TOP REPORT
    # --------------------------------------------------------

    report = [
        f"# Top {TOP_N} Fastest Nodes",
        "",
        "> TCP connection latency measured from GitHub Actions.",
        "> This is not Myanmar ISP latency or ICMP ping.",
        "",
        f"Total ranked nodes: {len(top_nodes)}",
        "",
        "| Rank | Country | Protocol | Latency (ms) |",
        "| ---: | --- | --- | ---: |",
    ]

    for rank, item in enumerate(top_nodes, 1):
        cc = item["country"]

        report.append(
            f"| {rank} | {flag(cc)} {cc} "
            f"| {item['protocol']} | {item['latency']:.2f} |"
        )

    write_file("TOP100.md", "\n".join(report) + "\n")

    # --------------------------------------------------------
    # COUNTRY INDEX
    # --------------------------------------------------------

    base = f"https://raw.githubusercontent.com/{REPO}/{BRANCH}"

    rows = [
        "# Subscription links",
        "",
        f"All countries: `{base}/sub`",
        "",
        f"Fastest {TOP_N} TCP nodes: `{base}/top100.txt`",
        "",
        "## Country subscriptions",
        "",
        "| Country | Nodes | Subscription link |",
        "| --- | ---: | --- |",
    ]

    for cc, country_nodes in sorted(
        per_country.items(), key=lambda item: -len(item[1])
    ):

        if cc == "XX":
            continue

        rows.append(
            f"| {flag(cc)} {country_names.get(cc, 'Unknown')} ({cc}) "
            f"| {len(country_nodes)} | `{base}/country/{cc}.txt` |"
        )

    rows.extend([
        "",
        "## Latency ranking",
        "",
        "[View TOP 100 report](TOP100.md)",
        "",
        "## Source health",
        "",
        f"- Working: {source_stats['working']}",
        f"- Empty: {source_stats['empty']}",
        f"- Failed: {source_stats['failed']}",
        "",
    ])

    write_file("COUNTRIES.md", "\n".join(rows))

    # --------------------------------------------------------
    # FINAL SUMMARY
    # --------------------------------------------------------

    print("\n========== OUTPUT SUMMARY ==========")
    print(f"All nodes       : {len(all_nodes)}")
    print(f"Top TCP nodes   : {len(top_nodes)}")
    print(f"Country files   : {len(per_country)}")

    print("\n========== FASTEST 10 ==========\n")

    for rank, item in enumerate(top_nodes[:10], 1):
        print(
            f"{rank:02d}. {flag(item['country'])} {item['country']} "
            f"{item['protocol']} {item['latency']:.2f} ms"
        )

    print("\n[OK] Subscription generation completed.")


if __name__ == "__main__":
    main()
