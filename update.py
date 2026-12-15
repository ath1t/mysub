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
import re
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
MAX_SOURCE_BYTES = int(os.getenv("MAX_SOURCE_BYTES", str(10 * 1024 * 1024)))
MAX_COLLECTED_NODES = int(os.getenv("MAX_COLLECTED_NODES", "10000"))
MAX_PER_ENDPOINT = int(os.getenv("MAX_PER_ENDPOINT", "20"))
MIN_WORKING_SOURCES = int(os.getenv("MIN_WORKING_SOURCES", "3"))
MIN_PUBLISHABLE_NODES = int(os.getenv("MIN_PUBLISHABLE_NODES", "100"))
# Abort if publishable count falls below this fraction of the previous
# published count (guards against a degraded run wiping good outputs).
MIN_PREVIOUS_RATIO = float(os.getenv("MIN_PREVIOUS_RATIO", "0.5"))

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
    """Returns: content, HTTP status, error"""

    if urlsplit(url).scheme != "https":
        return "", 0, "Refusing non-HTTPS source URL"

    try:
        request = urllib.request.Request(
            url,
            headers={"User-Agent": USER_AGENT, "Accept": "*/*"},
        )

        with urllib.request.urlopen(
            request, timeout=SOURCE_TIMEOUT
        ) as response:

            if urlsplit(response.geturl()).scheme != "https":
                return "", response.status, "Refusing non-HTTPS redirect"

            raw = response.read(MAX_SOURCE_BYTES + 1)

            if len(raw) > MAX_SOURCE_BYTES:
                return "", response.status, (
                    f"Source exceeds {MAX_SOURCE_BYTES} byte cap"
                )

            content = raw.decode("utf-8", "ignore").strip()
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

        if not line.startswith(PROTOS):
            continue

        # TLS-verification-disabled nodes are trivially MITM-able;
        # never republish them.
        if re.search(r"[?&](?:insecure|allowInsecure)=1(?:[&#]|$)",
                     line, re.IGNORECASE):
            continue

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
            addr = ipaddress.ip_address(sockaddr[0])
        except ValueError:
            continue

        # Never probe loopback/private/link-local/metadata addresses:
        # a poisoned source must not aim the runner at internal targets.
        if not addr.is_global:
            continue

        ip = str(addr)

        if ip in seen_ips:
            continue

        seen_ips.add(ip)
        candidates.append((family, socktype, proto, sockaddr, ip))

        if len(candidates) >= MAX_ADDRESSES:
            break

    if not candidates:
        return False, None, None, "No global IP address"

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

    # Text hints match the endpoint hostname only -- never the whole
    # link, where they can occur in passwords/UUIDs/paths/names.
    labels = host.split(".")
    if any(hint in label for label in labels for hint in CDN_TEXT_HINTS):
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

def load_geo():

    try:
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

        country = (
            record.get("country")
            or record.get("registered_country")
            or {}
        )

        code = country.get("iso_code", "XX")

        # iso_code reaches file paths (country/<CC>.txt); only ever
        # accept a plain two-letter code from the GeoIP record.
        if not isinstance(code, str) or not re.fullmatch(r"[A-Z]{2}", code):
            return "XX", "Unknown"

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
            if len(nodes) >= MAX_COLLECTED_NODES:
                break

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

def limit_per_endpoint(nodes):
    """Pre-probe cap: bound how many nodes share one host:port so a
    poisoned source cannot turn probing into a port-scan amplifier,
    while keeping distinct credentials/paths on the same endpoint."""

    counts = {}
    kept = []
    dropped = 0

    for link in nodes:
        endpoint = host_port(link)
        key = (endpoint[0].lower(), endpoint[1]) if endpoint else None

        if key is not None:
            counts[key] = counts.get(key, 0) + 1
            if counts[key] > MAX_PER_ENDPOINT:
                dropped += 1
                continue

        kept.append(link)

    if dropped:
        print(f"Per-endpoint cap    : dropped {dropped} nodes "
              f"(> {MAX_PER_ENDPOINT} per host:port)")

    return kept


def publish_guard_reason(working_sources, total_sources, publishable,
                         measured, previous_count):
    """Return a reason to abort (preserving previous outputs), or None.

    `publishable` must be counted AFTER CDN removal, so an all-CDN or
    otherwise degraded run can never overwrite good outputs.
    """

    required = min(MIN_WORKING_SOURCES, total_sources)
    if working_sources < required:
        return (f"only {working_sources} working sources "
                f"(need at least {required})")

    if publishable < MIN_PUBLISHABLE_NODES:
        return (f"only {publishable} publishable nodes "
                f"(floor is {MIN_PUBLISHABLE_NODES})")

    if previous_count and publishable < previous_count * MIN_PREVIOUS_RATIO:
        return (f"publishable nodes dropped to {publishable} from "
                f"{previous_count} previously published "
                f"(< {MIN_PREVIOUS_RATIO:.0%})")

    if CHECK and measured == 0:
        return "no TCP-measured nodes; Top-100 would be empty"

    return None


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

    previous_count = 0
    if os.path.exists("nodes.txt"):
        with open("nodes.txt", encoding="utf-8", errors="ignore") as file:
            previous_count = sum(1 for line in file if line.strip())

    nodes, source_stats = collect_sources(urls)

    if not nodes:
        print("\nNo nodes collected. Previous outputs preserved.")
        geo.close()
        sys.exit(1)

    required_sources = min(MIN_WORKING_SOURCES, len(urls))
    if source_stats["working"] < required_sources:
        print(f"\nPublish guard: only {source_stats['working']} working "
              f"sources (need at least {required_sources}). "
              "Previous outputs preserved.")
        geo.close()
        sys.exit(1)

    nodes = limit_per_endpoint(nodes)

    results = test_nodes(nodes)

    by_cc = defaultdict(list)
    country_names = {}
    seen_endpoints = set()

    healthy = 0
    publishable = 0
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

        # Dedupe on the full link minus its name fragment: nodes that
        # share host:port but differ in UUID/password/path/SNI/transport
        # are distinct and must not be discarded.
        key = link.split("#", 1)[0].strip()

        if key in seen_endpoints:
            duplicates += 1
            continue

        seen_endpoints.add(key)

        healthy += 1

        # FIX: CDN-fronted nodes resolve to an anycast edge IP, so GeoIP
        # reports the edge's country and the measured latency is only the
        # hop to the nearest PoP. Bucket them together instead of letting
        # them pose as a fast node in a real country.
        if is_cdn_link(link):
            cdn_count += 1
            continue

        publishable += 1

        if latency is not None:
            measured += 1
        else:
            udp_count += 1

        cc, name = country_of(geo, ip)
        country_names[cc] = name

        by_cc[cc].append({
            "link": link,
            "proto": proto,
            "latency": latency,
        })

    geo.close()

    print(f"Healthy nodes       : {healthy}")
    print(f"Publishable (post-CDN): {publishable}")
    print(f"Failed nodes        : {failed}")
    print(f"Duplicate endpoints : {duplicates}")
    print(f"TCP latency tested  : {measured}")
    print(f"UDP nodes           : {udp_count}")
    print(f"CDN servers removed : {cdn_count}")
    print(f"Countries detected  : {len(by_cc) - (1 if CDN_CC in by_cc else 0)}")

    guard = publish_guard_reason(
        source_stats["working"], len(urls), publishable,
        measured, previous_count,
    )

    if guard:
        print(f"\nPublish guard: {guard}. Previous outputs preserved.")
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

    os.makedirs("country", exist_ok=True)

    for filename in os.listdir("country"):
        filepath = os.path.join("country", filename)

        if os.path.isfile(filepath):
            os.remove(filepath)

    write_file("nodes.txt", "\n".join(all_nodes) + "\n")
    write_subscription("sub", all_nodes)

    for cc, country_nodes in per_country.items():

        if cc == "XX" or not re.fullmatch(r"[A-Z]{2}", cc):
            continue

        write_subscription(f"country/{cc}.txt", country_nodes)

    write_subscription("top100.txt", [item["link"] for item in top_nodes])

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
