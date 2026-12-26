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
7. Detect server country using the ipinfo country database.
8. Generate country-specific subscriptions.
9. Rank the 100 lowest GitHub-measured TCP connect times.

Outputs:
    sub/base64.txt      All nodes (Base64)
    nodes.txt           All nodes (plain text)
    top100.txt          Lowest GitHub-measured TCP latency, 100 nodes (Base64)
    TOP100.md           Latency ranking report
    COUNTRIES.md        Country subscription index
    country/<CC>.txt    Country nodes (Base64)
"""

import base64
import ipaddress
import json
import os
import re
import shutil
import socket
import statistics
import sys
import threading
import time
import urllib.error
import urllib.request

from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import parse_qs, quote, unquote, urlparse, urlsplit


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
MIN_NODES = int(os.getenv("MIN_NODES", "500"))
MIN_PREVIOUS_RATIO = float(os.getenv("MIN_PREVIOUS_RATIO", "0.5"))
MIN_SOURCE_RATIO = float(os.getenv("MIN_SOURCE_RATIO", "0.5"))
MIN_TOP_NODES = int(os.getenv("MIN_TOP_NODES", "50"))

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
    """Returns: content, HTTP status, error. Retries transient failures:
    a single network hiccup must not fail a whole scheduled publish
    (2026-12-26 run died in 10s with no retry anywhere in the path)."""

    last = ("", 0, "unknown")
    for attempt in range(3):
        if attempt:
            time.sleep(2 * attempt)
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
            last = ("", error.code, f"HTTP {error.code}")
            if error.code < 500 and error.code != 429:
                return last

        except urllib.error.URLError as error:
            last = ("", 0, str(error.reason))

        except Exception as error:
            last = ("", 0, str(error))

    return last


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


INSECURE_KEYS = {"allowinsecure", "allow_insecure", "insecure", "skip-cert-verify", "skip_cert_verify"}
_TRUTHY = {"1", "true", "yes", "on"}

def _truthy(value):
    return str(value).strip().lower() in _TRUTHY

def is_insecure_link(link):
    """True if the node disables TLS certificate verification."""
    body = link.split("#", 1)[0]
    if body.startswith("vmess://"):
        try:
            data = json.loads(b64d(body[8:]))
        except Exception:
            return False
        return any(_truthy(data.get(k, "")) for k in ("allowInsecure", "insecure", "skip-cert-verify"))
    query = body.split("?", 1)[1] if "?" in body else ""
    for key, values in parse_qs(query).items():
        if key.lower() in INSECURE_KEYS and any(_truthy(v) for v in values):
            return True
    return False

def dedupe_key(link):
    """Node identity incl. credentials + transport, ignoring only the label.

    Distinct UUID/password/SNI/transport variants on one endpoint are
    distinct nodes; collapsing them kept whichever source came first.
    """
    proto = link.split("://", 1)[0].lower()
    body = link.split("#", 1)[0].strip()
    if proto == "vmess":
        try:
            d = json.loads(b64d(body[8:]))
            fields = ("add", "port", "id", "aid", "scy", "net", "type", "host", "path", "tls", "sni", "alpn", "fp")
            return (proto,) + tuple(str(d.get(f, "")).lower() if f in ("add", "host", "sni") else str(d.get(f, "")) for f in fields)
        except Exception:
            return (proto, body)
    endpoint = host_port(link)
    if not endpoint:
        return (proto, body)
    parsed = urlsplit(body)
    userinfo = unquote(parsed.username or "")
    if parsed.password:
        userinfo += ":" + unquote(parsed.password)
    if proto == "ss" and not userinfo:
        # Legacy ss://BASE64(method:password@host:port)
        try:
            userinfo = b64d(body[5:].split("?", 1)[0]).rsplit("@", 1)[0]
        except Exception:
            userinfo = body[5:].split("?", 1)[0]
    query = tuple(sorted(
        (k.lower(), v) for k, vals in parse_qs(parsed.query).items()
        if k.lower() not in ("remarks", "remark", "name")
        for v in vals
    ))
    return (proto, str(endpoint[0]).lower(), endpoint[1], userinfo, parsed.path or "", query)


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
# They are left out of country files and the latency ranking. Putting an
# edge in the country GeoIP reports would make a nearby hop look like a
# few-millisecond node in that country.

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
# Matched against hostname labels only. A Reality SNI such as
# www.cloudflare.com is camouflage, not proof the server is a CDN edge.
CDN_TEXT_HINTS = ("cloudflare", "fastly", "akamai", "cloudfront")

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

def verify_geo_checksum():
    if not os.path.exists(GEO_DB): open(GEO_DB,"wb").close()
    # Trusted source: ipinfo.zip manifest publishes SHA-256 per release.
    # Retry the manifest: the workflow already downloaded the DB with
    # curl --retry, so one manifest hiccup must not kill the publish.
    import hashlib, json, urllib.request
    manifest = None
    last_error = None
    for attempt in range(3):
        if attempt:
            time.sleep(2 * attempt)
        try:
            with urllib.request.urlopen(urllib.request.Request("https://ipinfo.zip/download/manifest.json",headers={"User-Agent":"MySub/1.0"}), timeout=20) as r:
                manifest=json.load(r)
            break
        except Exception as error:
            last_error = error
    if manifest is None:
        # Manifest unreachable after retries. The workflow fetched the
        # DB from the same trusted host and size-checked it (>1MB);
        # using it unverified beats publishing nothing, but say so.
        if os.path.getsize(GEO_DB) > 1000000:
            print(f"[WARNING] GeoIP manifest unreachable ({last_error}); "
                  "using workflow-downloaded DB without checksum",
                  file=sys.stderr)
            return
        raise last_error
    expected=manifest["files"]["country.mmdb"]["sha256"]
    h=hashlib.sha256()
    with open(GEO_DB,"rb") as f:
        for chunk in iter(lambda:f.read(1<<20),b""): h.update(chunk)
    if h.hexdigest()!=expected:
        # Self-heal: workflow may still fetch old mirror; replace with verified ipinfo file
        import urllib.request as _u
        data = None
        for attempt in range(3):
            if attempt:
                time.sleep(2 * attempt)
            try:
                req=_u.Request("https://ipinfo.zip/download/country.mmdb",headers={"User-Agent":"MySub/1.0"})
                data=_u.urlopen(req,timeout=60).read()
                break
            except Exception:
                if attempt == 2:
                    raise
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

        # ipinfo stores the display name in "country" and the ISO code in
        # "country_code" (8.8.8.8 is US / "United States"). MaxMind stores
        # a country object with iso_code. Using the display name as the
        # code skipped every country file and failed the publisher.
        code = record.get("country_code")
        name = record.get("country") if isinstance(record.get("country"), str) else None

        raw = record.get("country")
        if isinstance(raw, dict):
            code = code or raw.get("iso_code")
            name = name or (raw.get("names") or {}).get("en")
        elif not isinstance(raw, str):
            registered = record.get("registered_country")
            if isinstance(registered, dict):
                code = code or registered.get("iso_code")
                name = name or (registered.get("names") or {}).get("en")

        if not isinstance(code, str) or not re.fullmatch(r"[A-Za-z]{2}", code):
            code = "XX"
        else:
            code = code.upper()

        if not isinstance(name, str) or not name.strip():
            name = "Unknown"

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



def _is_ip(value):

    try:
        ipaddress.ip_address(str(value).strip("[]"))
        return True
    except ValueError:
        return False


def _hostname(value):

    if not isinstance(value, str):
        return ""

    value = value.strip()

    if not value or value.startswith("/") or any(mark in value for mark in "/, \n\r"):
        return ""

    return value


def _server_name(*candidates):

    for candidate in candidates:
        name = _hostname(candidate)

        if name and not _is_ip(name):
            return name

    return ""


def _query_map(query):

    return {
        key: values[0]
        for key, values in parse_qs(query, keep_blank_values=True).items()
        if values
    }


def _transport_fields(query):

    network = (query.get("type") or "tcp").lower()

    if network in ("raw", "none", ""):
        network = "tcp"

    return {
        "network": network,
        "path": unquote(query.get("path") or "/") or "/",
        "host": query.get("host") or "",
        "service_name": query.get("serviceName") or query.get("service_name") or "",
        "mode": query.get("mode") or "",
        "flow": query.get("flow") or "",
        "fp": query.get("fp") or "",
        "sni": query.get("sni") or query.get("peer") or "",
        "security": (query.get("security") or "").lower(),
        "pbk": query.get("pbk") or "",
        "sid": query.get("sid") or "",
        "alpn": [
            value.strip()
            for value in (query.get("alpn") or "").split(",")
            if value.strip()
        ],
        "pcs": (query.get("pcs") or "").strip(),
        "encryption": (query.get("encryption") or "").strip(),
        "extra": query.get("extra") or "",
        "vcn": query.get("vcn") or "",
        "ech": query.get("ech") or "",
        "fm": query.get("fm") or "",
    }


def _parse_ss(link):

    body, _, fragment = link.partition("#")
    body = body[5:]

    if "?" in body:
        body = body.split("?", 1)[0]

    name = unquote(fragment) if fragment else ""

    try:
        if "@" not in body:
            decoded = b64d(unquote(body))

            if "@" not in decoded:
                return None

            cred, endpoint = decoded.rsplit("@", 1)
            method, password = cred.split(":", 1)
        else:
            userinfo, endpoint = body.rsplit("@", 1)
            userinfo = unquote(userinfo)

            if ":" in userinfo:
                method, password = userinfo.split(":", 1)
            else:
                method, password = b64d(userinfo).split(":", 1)

        endpoint = endpoint.strip()

        if endpoint.startswith("["):
            host, port_text = endpoint[1:].split("]:", 1)
        else:
            host, port_text = endpoint.rsplit(":", 1)

        port = int(port_text)

        if not method or not password or not host or port <= 0:
            return None

        return {
            "name": name or f"ss-{host}",
            "server": host,
            "port": port,
            "type": "ss",
            "cipher": method,
            "password": password,
            "tls": False,
            "servername": "",
            "network": "tcp",
        }

    except Exception:
        return None


def parse_node(link):

    try:
        if link.startswith("ss://"):
            return _parse_ss(link)

        if link.startswith("vmess://"):
            data = json.loads(b64d(link.split("#", 1)[0][8:]))
            network = (data.get("net") or "tcp").lower()

            if network in ("raw", "none", ""):
                network = "tcp"

            server = str(data.get("add") or "")
            port = int(data.get("port") or 0)

            if not server or port <= 0:
                return None

            host = data.get("host") or ""
            sni = data.get("sni") or ""

            return {
                "name": data.get("ps") or "vmess",
                "server": server,
                "port": port,
                "type": "vmess",
                "uuid": data.get("id") or "",
                "alterId": int(data.get("aid") or 0),
                "cipher": (data.get("scy") or "auto").lower(),
                "alpn": [
                    value.strip()
                    for value in str(data.get("alpn") or "").split(",")
                    if value.strip()
                ],
                "pcs": "",
                "encryption": "",
                "extra": "",
                "vcn": "",
                "ech": str(data.get("ech") or ""),
                "fm": "",
                "tls": str(data.get("tls") or "").lower() == "tls",
                "network": network,
                "path": data.get("path") or "/",
                "host": host,
                "service_name": (data.get("path") or "") if network == "grpc" else "",
                "mode": "",
                "flow": "",
                "fp": data.get("fp") or "",
                "servername": _server_name(sni, host, server),
            }

        parsed = urlparse(link)

        if parsed.scheme not in ("vless", "trojan", "tuic", "hysteria2", "hy2"):
            return None

        if not parsed.hostname or not parsed.port:
            return None

        fields = _transport_fields(_query_map(parsed.query))
        node = {
            "name": unquote(parsed.fragment) or f"{parsed.scheme}-{parsed.hostname}",
            "server": parsed.hostname,
            "port": parsed.port,
            "network": fields["network"],
            "path": fields["path"],
            "host": fields["host"],
            "service_name": fields["service_name"],
            "mode": fields["mode"],
            "flow": fields["flow"],
            "fp": fields["fp"],
            "alpn": fields["alpn"],
            "pcs": fields["pcs"],
            "encryption": fields["encryption"],
            "extra": fields["extra"],
            "vcn": fields["vcn"],
            "ech": fields["ech"],
            "fm": fields["fm"],
            "servername": _server_name(fields["sni"], fields["host"], parsed.hostname),
        }

        if parsed.scheme == "vless":
            node["type"] = "vless"
            node["uuid"] = unquote(parsed.username or "")
            node["tls"] = fields["security"] in ("tls", "reality")

            if fields["security"] == "reality" or fields["pbk"]:
                node["reality-opts"] = {
                    "public-key": fields["pbk"],
                    "short-id": fields["sid"],
                }

            return node

        if parsed.scheme == "trojan":
            node["type"] = "trojan"
            node["password"] = unquote(parsed.username or "")
            node["tls"] = True
            return node

        if parsed.scheme == "tuic":
            node["type"] = "tuic"
            node["uuid"] = unquote(parsed.username or "")
            node["password"] = unquote(parsed.password or "")
            node["tls"] = True
            return node

        node["type"] = "hysteria2"
        node["password"] = unquote(parsed.username or "")
        node["tls"] = True
        node["sni"] = fields["sni"]
        return node

    except Exception:
        return None


def _header_host(node):

    host = node.get("host") or ""

    if host and not str(host).startswith("/") and " " not in str(host):
        return host

    return node.get("servername") or ""


# Transports vanilla sing-box implements (its V2Ray transport docs list
# HTTP, WebSocket, QUIC, gRPC, HTTPUpgrade; no XHTTP/SplitHTTP, no mKCP).
# "tcp" means no transport block. QUIC needs a build tag, so it is not
# emitted either.
SINGBOX_TRANSPORTS = {"tcp", "ws", "grpc", "httpupgrade", "http", "h2"}
CLASH_TRANSPORTS = {
    "tcp", "ws", "grpc", "xhttp", "splithttp", "httpupgrade", "http", "h2",
}
VMESS_CIPHERS = {"auto", "aes-128-gcm", "chacha20-poly1305", "none"}
# AEAD/2022 Shadowsocks ciphers both cores implement; legacy stream
# ciphers (rc4-md5, aes-*-cfb) are excluded from converted outputs.
SS_CIPHERS = {
    "none", "aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
    "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
}
# uTLS fingerprints both cores accept; anything else (e.g. "unsafe")
# is dropped rather than emitted, as an unknown value fails config load.
UTLS_FINGERPRINTS = {
    "chrome", "firefox", "safari", "ios", "android", "edge", "360",
    "qq", "random",
}


def _utls_fp(node):
    fp = (node.get("fp") or "").lower()
    return fp if fp in UTLS_FINGERPRINTS else ""


def _tcp_alpn(node):
    # h3 is QUIC-only; offering it on a TCP TLS handshake is invalid.
    return [value for value in node.get("alpn") or [] if value != "h3"]


def _encryption_active(node):
    return (node.get("encryption") or "").lower() not in ("", "none")


def singbox_ok(node):
    """True if vanilla sing-box can represent this node faithfully.

    Excluded (backfilled from the ranked pool instead): XHTTP/SplitHTTP
    and other unsupported transports, VLESS encryption (mlkem768; only
    forks implement it), pcs certificate pins (sing-box pins the SPKI
    hash, which cannot be derived from a certificate fingerprint), and
    a vcn verify-name different from the SNI.
    """
    if (node.get("network") or "tcp") not in SINGBOX_TRANSPORTS:
        return False
    if _encryption_active(node) or node.get("pcs"):
        return False
    if node.get("ech") or node.get("fm"):
        return False
    if node.get("vcn") and node["vcn"] != node.get("servername"):
        return False
    if node["type"] == "vmess" and (node.get("cipher") or "auto") not in VMESS_CIPHERS:
        return False
    if node["type"] == "ss" and node.get("cipher") not in SS_CIPHERS:
        return False
    return True


def clash_ok(node):
    """True if mihomo/Clash.Meta can represent this node faithfully.

    mihomo carries alpn, the pcs certificate fingerprint, and VLESS
    encryption, and implements XHTTP. XHTTP `extra` blobs with keys we
    cannot map (xmux, padding) are excluded rather than silently dropped.
    """
    if (node.get("network") or "tcp") not in CLASH_TRANSPORTS:
        return False
    if node.get("ech") or node.get("fm"):
        return False
    if (node.get("network") in ("xhttp", "splithttp")
            and node["type"] != "vless"):
        return False
    if node.get("pcs") and not node.get("tls"):
        return False
    if node.get("extra"):
        try:
            extra = json.loads(node["extra"])
        except Exception:
            return False
        if not isinstance(extra, dict) or set(extra) - {"mode"}:
            return False
    if node["type"] == "vmess" and (node.get("cipher") or "auto") not in VMESS_CIPHERS:
        return False
    if node["type"] == "ss" and node.get("cipher") not in SS_CIPHERS:
        return False
    return True


def clash_proxy(node):

    network = node.get("network") or "tcp"
    proxy = {
        "name": node["name"],
        "type": node["type"],
        "server": node["server"],
        "port": node["port"],
    }

    if node["type"] == "ss":
        proxy["cipher"] = node.get("cipher")
        proxy["password"] = node.get("password")
    elif node["type"] == "vmess":
        proxy["uuid"] = node.get("uuid") or ""
        proxy["alterId"] = node.get("alterId", 0)
        proxy["cipher"] = node.get("cipher") or "auto"
    elif node["type"] == "vless":
        proxy["uuid"] = node.get("uuid") or ""
    elif node["type"] in ("trojan", "hysteria2"):
        proxy["password"] = node.get("password") or ""
    elif node["type"] == "tuic":
        proxy["uuid"] = node.get("uuid") or ""
        proxy["password"] = node.get("password") or ""

    if network != "tcp":
        proxy["network"] = network

    host = _header_host(node)

    # ws-opts is only valid for WebSocket. xhttp, httpupgrade, and grpc
    # each have their own option block.
    if network == "ws":
        opts = {"path": node.get("path") or "/"}

        if host:
            opts["headers"] = {"Host": host}

        proxy["ws-opts"] = opts
    elif network == "grpc":
        proxy["grpc-opts"] = {"grpc-service-name": node.get("service_name") or ""}
    elif network == "httpupgrade":
        # mihomo has no httpupgrade network; it is ws-opts with
        # v2ray-http-upgrade.
        proxy["network"] = "ws"
        opts = {"path": node.get("path") or "/", "v2ray-http-upgrade": True}

        if host:
            opts["headers"] = {"Host": host}

        proxy["ws-opts"] = opts
    elif network in ("http", "h2"):
        proxy["network"] = "h2"
        opts = {"path": [node.get("path") or "/"]}

        if host:
            opts["host"] = [host]

        proxy["h2-opts"] = opts
    elif network in ("xhttp", "splithttp"):
        opts = {"path": node.get("path") or "/"}

        if host:
            opts["host"] = host

        if node.get("mode"):
            opts["mode"] = node["mode"]

        proxy["xhttp-opts"] = opts

    reality = node.get("reality-opts") or {}
    needs_tls = (
        node.get("tls")
        or bool(reality.get("public-key"))
        or node["type"] in ("trojan", "hysteria2", "tuic")
    )

    if needs_tls:
        proxy["tls"] = True

        if node["type"] == "hysteria2":
            if node.get("sni") or node.get("servername"):
                proxy["sni"] = node.get("sni") or node["servername"]
        elif node.get("servername"):
            proxy["servername"] = node["servername"]

        if _utls_fp(node):
            proxy["client-fingerprint"] = _utls_fp(node)
        elif reality.get("public-key"):
            proxy["client-fingerprint"] = "chrome"

        if _tcp_alpn(node):
            proxy["alpn"] = _tcp_alpn(node)

        if node.get("pcs"):
            # Xray pcs = SHA-256 certificate fingerprint = mihomo
            # `fingerprint` (not client-fingerprint, the uTLS one).
            proxy["fingerprint"] = node["pcs"]

        if node.get("vcn"):
            proxy["name-cert-verify"] = node["vcn"]

    if _encryption_active(node) and node["type"] == "vless":
        proxy["encryption"] = node["encryption"]

    if reality.get("public-key"):
        proxy["reality-opts"] = {
            "public-key": reality["public-key"],
            "short-id": reality.get("short-id") or "",
        }

    if node.get("flow") and node["type"] == "vless":
        proxy["flow"] = node["flow"]

    return proxy


def singbox_outbound(node):

    network = node.get("network") or "tcp"
    outbound = {
        "type": node["type"],
        "tag": node["name"],
        "server": node["server"],
        "server_port": node["port"],
    }

    if node["type"] in ("vless", "vmess", "tuic") and node.get("uuid"):
        outbound["uuid"] = node["uuid"]

    if node["type"] in ("trojan", "ss", "hysteria2", "tuic"):
        outbound["password"] = node.get("password") or ""

    if node["type"] == "ss":
        outbound["method"] = node.get("cipher")

    if node["type"] == "vmess":
        outbound["alter_id"] = node.get("alterId", 0)
        outbound["security"] = node.get("cipher") or "auto"

    if node.get("flow") and node["type"] == "vless":
        outbound["flow"] = (
            "xtls-rprx-vision"
            if node["flow"].startswith("xtls-rprx-vision")
            else node["flow"]
        )

    reality = node.get("reality-opts") or {}
    needs_tls = (
        node.get("tls")
        or bool(reality.get("public-key"))
        or node["type"] in ("trojan", "hysteria2", "tuic")
    )

    if needs_tls:
        tls = {"enabled": True}
        server_name = node.get("servername") or ""

        if not server_name and node.get("server") and not _is_ip(node["server"]):
            server_name = node["server"]

        if server_name:
            tls["server_name"] = server_name

        if _utls_fp(node):
            tls["utls"] = {"enabled": True, "fingerprint": _utls_fp(node)}
        elif reality.get("public-key"):
            tls["utls"] = {"enabled": True, "fingerprint": "chrome"}

        if _tcp_alpn(node):
            tls["alpn"] = _tcp_alpn(node)

        if reality.get("public-key"):
            tls["reality"] = {
                "enabled": True,
                "public_key": reality["public-key"],
                "short_id": reality.get("short-id") or "",
            }

        outbound["tls"] = tls

    host = _header_host(node)

    if network == "ws":
        transport = {"type": "ws", "path": node.get("path") or "/"}

        if host:
            transport["headers"] = {"Host": host}

        outbound["transport"] = transport
    elif network == "grpc":
        outbound["transport"] = {
            "type": "grpc",
            "service_name": node.get("service_name") or "",
        }
    elif network == "httpupgrade":
        transport = {"type": "httpupgrade", "path": node.get("path") or "/"}

        if host:
            transport["host"] = host

        outbound["transport"] = transport
    elif network in ("http", "h2"):
        transport = {"type": "http", "path": node.get("path") or "/"}

        if host:
            transport["host"] = [host]

        outbound["transport"] = transport
    # xhttp/splithttp and anything else: no transport block is emitted;
    # singbox_ok() excludes those nodes from singbox.json entirely, so
    # this builder is never asked to represent them.

    return outbound


def _safe_token(value):

    return (
        isinstance(value, str)
        and bool(value)
        and not any(mark in value for mark in ",\n\r")
    )


def surge_config(nodes):

    lines = ["[Proxy]"]
    count = 0

    for link in nodes:
        node = parse_node(link)

        if not node or node["type"] not in ("ss", "vmess", "trojan"):
            continue

        if not _safe_token(node.get("server")):
            continue

        if node["type"] == "ss":
            if not _safe_token(node.get("cipher")) or not _safe_token(node.get("password")):
                continue

            count += 1
            lines.append(
                f"ss-{count} = ss, {node['server']}, {node['port']}, "
                f"encrypt-method={node['cipher']}, password={node['password']}"
            )
        elif node["type"] == "vmess":
            if not _safe_token(node.get("uuid")):
                continue

            count += 1
            lines.append(
                f"vmess-{count} = vmess, {node['server']}, {node['port']}, "
                f"username={node['uuid']}"
            )
        else:
            if not _safe_token(node.get("password")):
                continue

            count += 1
            sni = node.get("servername") or node["server"]
            lines.append(
                f"trojan-{count} = trojan, {node['server']}, {node['port']}, "
                f"password={node['password']}, sni={sni}"
            )

        if count >= 100:
            break

    if count == 0:
        return None

    return "\n".join(lines) + "\n"


def quantumultx_config(nodes):

    lines = []

    for link in nodes:
        node = parse_node(link)

        if not node or node["type"] not in ("ss", "vmess", "trojan"):
            continue

        if not _safe_token(node.get("server")):
            continue

        tag = (node.get("name") or node["type"]).replace(",", " ").replace("\n", " ")

        if node["type"] == "ss":
            if not _safe_token(node.get("cipher")) or not _safe_token(node.get("password")):
                continue

            lines.append(
                f"shadowsocks={node['server']}:{node['port']}, "
                f"method={node['cipher']}, password={node['password']}, tag={tag}"
            )
        elif node["type"] == "vmess":
            if not _safe_token(node.get("uuid")):
                continue

            extra = ""

            if node.get("network") == "ws":
                host = _header_host(node) or node["server"]
                path = node.get("path") or "/"

                if _safe_token(host) and _safe_token(path):
                    extra = f", obfs=ws, obfs-host={host}, obfs-uri={path}"

            tls = ", over-tls=true" if node.get("tls") else ""
            lines.append(
                f"vmess={node['server']}:{node['port']}, method=chacha20-poly1305, "
                f"password={node['uuid']}{extra}{tls}, tag={tag}"
            )
        else:
            if not _safe_token(node.get("password")):
                continue

            sni = node.get("servername") or node["server"]

            if not _safe_token(sni):
                continue

            lines.append(
                f"trojan={node['server']}:{node['port']}, password={node['password']}, "
                f"over-tls=true, tls-host={sni}, tag={tag}"
            )

        if len(lines) >= 100:
            break

    if not lines:
        return None

    return "\n".join(lines) + "\n"


def write_sub_bundle(all_nodes, top_links):

    import csv
    import io

    if os.path.lexists("sub"):
        if os.path.isdir("sub") and not os.path.islink("sub"):
            shutil.rmtree("sub")
        else:
            os.remove("sub")

    os.makedirs("sub", exist_ok=True)
    protos = {
        "hysteria2": ("hysteria2://", "hy2://"),
        "tuic": ("tuic://",),
        "wireguard": ("wireguard://", "wg://"),
        "xray": ("vless://", "vmess://"),
        "ss": ("ss://",),
        "vmess": ("vmess://",),
        "vless": ("vless://",),
        "trojan": ("trojan://",),
        "ssr": ("ssr://",),
    }
    write_file("sub/sub.txt", "\n".join(all_nodes) + "\n")
    write_subscription("sub/base64.txt", all_nodes)
    write_file("sub/mixed.txt", "\n".join(all_nodes) + "\n")

    for filename in ("clash.yaml", "singbox.json"):
        if os.path.isfile(filename) and os.path.getsize(filename) > 0:
            with open(filename, encoding="utf-8") as handle:
                write_file("sub/" + filename, handle.read())

    for name, prefixes in protos.items():
        selected = [node for node in all_nodes if node.startswith(prefixes)]

        if selected:
            write_subscription(f"sub/{name}.txt", selected)

    write_file("sub/nodes.json", json.dumps(all_nodes, ensure_ascii=False))
    write_file(
        "sub/manifest.json",
        json.dumps({"count": len(all_nodes), "top": len(top_links)}),
    )
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["link"])

    for node in all_nodes:
        writer.writerow([node])

    write_file("sub/nodes.csv", buffer.getvalue())
    # A count of nodes included after the TCP check, not a per-node health flag.
    write_file("sub/health.json", json.dumps({"publishable": len(all_nodes)}) + "\n")
    write_file("sub/all.txt", "\n".join(all_nodes) + "\n")
    write_subscription("sub/shadowrocket.txt", all_nodes)
    quant = quantumultx_config(all_nodes)

    if quant:
        write_file("sub/quantumultx.txt", quant)

    surge = surge_config(all_nodes)

    if surge:
        write_file("sub/surge.conf", surge)

    os.makedirs("sub/country", exist_ok=True)

    if os.path.isdir("country"):
        for filename in sorted(os.listdir("country")):
            if not re.fullmatch(r"[A-Z]{2}\.txt", filename):
                continue

            source = os.path.join("country", filename)

            if not os.path.isfile(source) or os.path.getsize(source) == 0:
                continue

            with open(source, encoding="utf-8") as handle:
                write_file(os.path.join("sub", "country", filename), handle.read())


def _select_convertible(links, pool, predicate, limit):
    """First `limit` parseable nodes the target format can represent.

    `links` are the ranked top set; `pool` is the wider ranked list used
    to backfill slots freed by nodes the format cannot carry faithfully
    (e.g. XHTTP in sing-box), so the config still holds `limit` nodes.
    """
    selected = []
    seen_links = set()
    seen_names = set()

    for link in list(links) + list(pool or []):
        if len(selected) >= limit:
            break
        if link in seen_links:
            continue
        seen_links.add(link)
        node = parse_node(link)
        if not node or not node.get("server") or not node.get("port"):
            continue
        if not predicate(node):
            continue
        base_name = node["name"]
        suffix = len(selected)
        while node["name"] in seen_names:
            node["name"] = f"{base_name}-{suffix}"
            suffix += 1
        seen_names.add(node["name"])
        selected.append(node)

    return selected


def write_clash_singbox(links, pool=None):
    limit = max(len(links), TOP_N) if pool else (len(links) or TOP_N)
    clash_nodes = _select_convertible(links, pool, clash_ok, limit)
    singbox_nodes = _select_convertible(links, pool, singbox_ok, limit)

    proxies = [clash_proxy(node) for node in clash_nodes]
    names = [proxy["name"] for proxy in proxies]
    lines = ["proxies:"]

    for proxy in proxies:
        lines.append("  - " + json.dumps(proxy, ensure_ascii=False))

    lines.append("proxy-groups:")
    # ensure_ascii=False keeps flag emoji as UTF-8. The default escape
    # writes lone surrogates (\ud83c) that Go's YAML parser rejects.
    lines.append(
        "  - {name: AUTO, type: url-test, url: 'https://www.gstatic.com/generate_204', interval: 300, proxies: "
        + json.dumps(names, ensure_ascii=False)
        + "}"
    )
    lines.extend(["rules:", "  - MATCH,AUTO"])
    write_file("clash.yaml", "\n".join(lines) + "\n")

    outbounds = [singbox_outbound(node) for node in singbox_nodes]
    config = {
        "outbounds": [
            {
                "type": "urltest",
                "tag": "AUTO",
                "outbounds": [item["tag"] for item in outbounds],
                "url": "https://www.gstatic.com/generate_204",
                "interval": "5m",
            }
        ]
        + outbounds
        + [{"type": "direct", "tag": "direct"}],
        "route": {"final": "AUTO"},
    }
    write_file("singbox.json", json.dumps(config, ensure_ascii=False, indent=1))
    print(f"clash/singbox: {len(clash_nodes)}/{len(singbox_nodes)} nodes")


def _b64_lines(path):
    raw = open(path, encoding="utf-8").read().strip()
    decoded = base64.b64decode(raw, validate=True).decode("utf-8")
    return [line for line in decoded.splitlines() if line.strip()]

def verify_outputs(expected_nodes, expected_top):
    """Parse generated outputs; raise ValueError on any inconsistency.

    Existence/non-emptiness (the old workflow check) shipped broken
    YAML/JSON/base64. Clash proxies are JSON flow-mappings, one per
    line, so each can be parsed without a YAML dependency.
    """
    errors = []
    def check(label, fn):
        try:
            fn()
        except Exception as error:
            errors.append(f"{label}: {error}")
    def eq(label, got, want):
        if got != want:
            raise ValueError(f"{label} count {got} != {want}")
    check("nodes.txt", lambda: eq("nodes", len([l for l in open("nodes.txt", encoding="utf-8") if l.strip()]), expected_nodes))
    check("sub/base64.txt", lambda: eq("base64", len(_b64_lines("sub/base64.txt")), expected_nodes))
    check("top100.txt", lambda: eq("top100", len(_b64_lines("top100.txt")), expected_top))
    def _singbox():
        cfg = json.load(open("singbox.json", encoding="utf-8"))
        nodes = [o for o in cfg["outbounds"] if o.get("type") not in ("urltest", "direct")]
        if not nodes or len(nodes) > expected_top:
            raise ValueError(f"singbox outbounds {len(nodes)}")
        # Vanilla sing-box has no XHTTP transport: one unknown transport
        # fails the whole config load, so allowlist, don't just parse.
        allowed = {"ws", "grpc", "httpupgrade", "http"}
        bad = [o.get("transport", {}).get("type") for o in nodes
               if o.get("transport") and o["transport"].get("type") not in allowed]
        if bad:
            raise ValueError(f"singbox unsupported transports {sorted(set(bad))}")
        tags = [o.get("tag") for o in nodes]
        if len(tags) != len(set(tags)):
            raise ValueError("singbox duplicate tags")
        for o in nodes:
            tls = o.get("tls") or {}
            if tls.get("reality", {}).get("enabled") and not tls.get("utls"):
                raise ValueError(f"singbox reality without utls: {o.get('tag')}")
    check("singbox.json", _singbox)
    def _clash():
        lines = open("clash.yaml", encoding="utf-8").read().splitlines()
        if not lines or lines[0] != "proxies:":
            raise ValueError("missing proxies:")
        body = lines[1:lines.index("proxy-groups:")] if "proxy-groups:" in lines else lines[1:]
        proxies = [json.loads(l.strip()[2:]) for l in body if l.startswith("  - {")]
        if not proxies or len(proxies) > expected_top:
            raise ValueError(f"clash proxies {len(proxies)}")
        if not any(l.startswith("proxy-groups:") for l in lines):
            raise ValueError("missing proxy-groups:")
    check("clash.yaml", _clash)
    def _manifest():
        m = json.load(open("sub/manifest.json", encoding="utf-8"))
        eq("manifest.count", m["count"], expected_nodes)
        eq("manifest.top", m["top"], expected_top)
        eq("nodes.json", len(json.load(open("sub/nodes.json", encoding="utf-8"))), expected_nodes)
    check("sub/manifest.json", _manifest)
    def _countries():
        files = [f for f in os.listdir("country") if re.fullmatch(r"[A-Z]{2}\.txt", f)]
        if not files:
            raise ValueError("no country files")
        for f in files:
            if not _b64_lines(os.path.join("country", f)):
                raise ValueError(f"empty {f}")
    check("country/", _countries)
    def _insecure():
        bad = [l for l in open("nodes.txt", encoding="utf-8") if is_insecure_link(l.strip())]
        if bad:
            raise ValueError(f"{len(bad)} insecure nodes published")
    check("insecure", _insecure)
    if errors:
        raise ValueError("; ".join(errors))
    print(f"Verified outputs: {expected_nodes} nodes, {expected_top} top, clash/singbox/base64 parse OK")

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
            if is_insecure_link(link):
                continue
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
        sys.exit(1)

    with open("sources.txt", encoding="utf-8") as file:
        urls = [
            line.strip()
            for line in file
            if line.strip() and not line.lstrip().startswith("#")
        ]

    if not urls:
        print("[ERROR] No source URLs found")
        sys.exit(1)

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

        # Dedupe on (protocol, host, port). A missing host falls back to
        # the raw link so unparseable rows cannot skip dedupe.
        key = dedupe_key(link)
        proto = key[0]

        if key in seen_endpoints:
            duplicates += 1
            continue

        seen_endpoints.add(key)

        healthy += 1

        if latency is not None:
            measured += 1
        else:
            udp_count += 1

        # CDN-fronted nodes resolve to an anycast edge. GeoIP then names
        # the edge's country and the TCP time is only the hop to the
        # nearest PoP. Drop them instead of ranking that hop.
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

    print(f"TCP/DNS-passed nodes: {healthy}")
    print(f"Failed nodes        : {failed}")
    print(f"Duplicate endpoints : {duplicates}")
    print(f"TCP latency tested  : {measured}")
    print(f"UDP nodes           : {udp_count}")
    print(f"CDN servers removed : {cdn_count}")
    print(f"Countries detected  : {len(by_cc) - (1 if CDN_CC in by_cc else 0)}")

    if healthy == 0:
        print("\nNo passing nodes. Previous outputs preserved.")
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
            if not re.fullmatch(r"[A-Z]{2}", cc):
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

    previous = 0
    if os.path.isfile("nodes.txt"):
        with open("nodes.txt", encoding="utf-8") as handle:
            previous = sum(1 for line in handle if line.strip())
    floors = []
    if len(all_nodes) < MIN_NODES:
        floors.append(f"nodes {len(all_nodes)} < MIN_NODES {MIN_NODES}")
    if previous and len(all_nodes) < MIN_PREVIOUS_RATIO * previous:
        floors.append(f"nodes {len(all_nodes)} < {MIN_PREVIOUS_RATIO:.0%} of previous {previous}")
    if len(top_nodes) < min(TOP_N, MIN_TOP_NODES):
        floors.append(f"top {len(top_nodes)} < {min(TOP_N, MIN_TOP_NODES)}")
    if urls and source_stats["working"] < MIN_SOURCE_RATIO * len(urls):
        floors.append(f"working sources {source_stats['working']}/{len(urls)} below {MIN_SOURCE_RATIO:.0%}")
    if floors:
        print("Publish guard: degraded set (" + "; ".join(floors) + "), preserving previous outputs")
        sys.exit(1)

    publishable_countries = {
        cc: country_nodes
        for cc, country_nodes in per_country.items()
        if re.fullmatch(r"[A-Z]{2}", cc) and country_nodes
    }

    if not publishable_countries:
        print(
            "Publish guard: no ISO country codes "
            "(country_of returned names, not codes). "
            "Previous outputs preserved."
        )
        sys.exit(1)

    os.makedirs("country", exist_ok=True)

    for filename in os.listdir("country"):
        filepath = os.path.join("country", filename)

        if os.path.isfile(filepath):
            os.remove(filepath)

    write_file("nodes.txt", "\n".join(all_nodes) + "\n")

    for cc, country_nodes in publishable_countries.items():
        # Filename guard. country_of() already returns only XX or an ISO
        # code; this still refuses anything else so country/ cannot gain
        # a file such as Germany.txt.
        if not re.fullmatch(r"[A-Z]{2}", cc):
            continue
        write_subscription(f"country/{cc}.txt", country_nodes)

    write_subscription("top100.txt", [item["link"] for item in top_nodes])
    write_clash_singbox(
        [item["link"] for item in top_nodes],
        pool=[item["link"] for item in ranked_candidates],
    )
    write_sub_bundle(all_nodes, [item["link"] for item in top_nodes])
    try:
        verify_outputs(len(all_nodes), len(top_nodes))
    except ValueError as error:
        print(f"[ERROR] Generated outputs failed verification: {error}")
        sys.exit(1)

    # --------------------------------------------------------
    # TOP REPORT
    # --------------------------------------------------------

    report = [
        f"# Top {TOP_N} Lowest GitHub-Measured TCP Latency",
        "",
        "> TCP connection latency measured from GitHub Actions.",
        "> This is not Myanmar ISP latency or ICMP ping.",
        "> A few milliseconds in a far country is the time to a nearby address, not the speed from that country.",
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
        f"All nodes (Base64): `{base}/sub/base64.txt`",
        "",
        f"Clash (Top {TOP_N} subset): `{base}/clash.yaml`",
        "",
        f"sing-box (Top {TOP_N} subset): `{base}/singbox.json`",
        "",
        f"Top {TOP_N} lowest GitHub-measured TCP latency: `{base}/top100.txt`",
        "",
        "## Country subscriptions",
        "",
        "Country is the GeoIP country of each node's ingress IP, not a",
        "guaranteed exit location. Each country list is capped at",
        f"{MAX_PER_COUNTRY} nodes (lowest GitHub-measured TCP latency first).",
        "",
        "| Country | Nodes | Subscription link |",
        "| --- | ---: | --- |",
    ]

    for cc, country_nodes in sorted(
        per_country.items(), key=lambda item: -len(item[1])
    ):

        if not re.fullmatch(r"[A-Z]{2}", cc):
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
    print(f"Country files   : {len(publishable_countries)}")

    print("\n========== LOWEST TCP 10 (GitHub) ==========\n")

    for rank, item in enumerate(top_nodes[:10], 1):
        print(
            f"{rank:02d}. {flag(item['country'])} {item['country']} "
            f"{item['protocol']} {item['latency']:.2f} ms"
        )

    print("\n[OK] Subscription generation completed.")


def emit_local():
    """Rewrite client files from subscriptions already in the repo.

    Does not fetch sources or probe nodes. Keeps the files the site
    advertises present between scheduled updates.
    """

    if not os.path.exists("nodes.txt"):
        print("[ERROR] nodes.txt not found")
        sys.exit(1)

    with open("nodes.txt", encoding="utf-8") as handle:
        nodes = [line.strip() for line in handle if line.strip()]

    if not nodes:
        print("[ERROR] nodes.txt is empty")
        sys.exit(1)

    top = []

    if os.path.exists("top100.txt"):
        raw = open("top100.txt", encoding="utf-8").read().strip()

        if raw and "://" not in raw:
            try:
                raw = b64d(raw)
            except Exception:
                raw = ""

        top = [line.strip() for line in raw.splitlines() if line.strip()]

    if not top:
        top = nodes[:TOP_N]

    write_clash_singbox(top, pool=nodes)
    write_sub_bundle(nodes, top)
    print(f"emit-local: {len(nodes)} nodes, {len(top)} ranked")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--emit-local":
        emit_local()
    else:
        main()
