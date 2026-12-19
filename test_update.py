import json
import os
import subprocess
import sys

import update
import yaml


class Geo:
    def __init__(self, record):
        self.record = record

    def get(self, ip):
        return self.record


def test_parse_vless():
    node = update.parse_node("vless://u1@example.com:443?security=reality&pbk=PK&sid=ab#T")
    assert node["type"] == "vless" and node["reality-opts"]["public-key"] == "PK"


def test_parse_hy2():
    assert update.parse_node("hysteria2://pw@example.com:443#H")["type"] == "hysteria2"


def test_bad():
    assert update.parse_node("bad://x") is None


def test_ipinfo_country_code_not_display_name():
    geo = Geo({"country_code": "US", "country": "United States"})
    assert update.country_of(geo, "8.8.8.8") == ("US", "United States")


def test_maxmind_country_object():
    geo = Geo({"country": {"iso_code": "DE", "names": {"en": "Germany"}}})
    assert update.country_of(geo, "1.1.1.1") == ("DE", "Germany")


def test_display_name_without_code_is_not_a_filename():
    geo = Geo({"country": "Germany"})
    assert update.country_of(geo, "8.8.8.8") == ("XX", "Germany")


def _ss_password(link):
    """Return the password encoded in an ss:// link."""

    body = link.split("#", 1)[0][5:].split("?", 1)[0]

    if "@" not in body:
        decoded = update.b64d(update.unquote(body))
        cred, _endpoint = decoded.rsplit("@", 1)
        return cred.split(":", 1)[1]

    userinfo = update.unquote(body.rsplit("@", 1)[0])

    if ":" in userinfo:
        return userinfo.split(":", 1)[1]

    return update.b64d(userinfo).split(":", 1)[1]


def test_reported_ss_lines_parse():
    root = os.path.dirname(os.path.abspath(update.__file__))
    lines = open(os.path.join(root, "nodes.txt"), encoding="utf-8").read().splitlines()
    links = [line for line in lines if line.startswith("ss://")]
    assert links, "nodes.txt contains no ss:// lines"
    parsed = 0

    for link in links:
        node = update.parse_node(link)

        # parse_node rejects an empty password. Those URIs are still ss:// lines,
        # and every link that actually carries a password must parse.
        if node is None and _ss_password(link) == "":
            continue

        assert node and node["type"] == "ss", link
        assert node["cipher"] and node["password"] and node["server"] and node["port"], link
        parsed += 1

    assert parsed, "nodes.txt contains no parseable ss:// lines"


def test_rename_keeps_query():
    link = "vless://u@h.example:443?path=/a?ed=2048&security=tls#old"
    renamed = update.rename(link, "New Name")
    assert renamed.split("#", 1)[0] == link.split("#", 1)[0]
    assert renamed.endswith("#" + update.quote("New Name", safe=""))


def test_dedupe_ignores_fragment():
    first = "vless://u@h.example:443#one"
    second = "vless://u@h.example:443#two"
    assert update.dedupe_key(first) == update.dedupe_key(second)
    assert update.dedupe_key(first) != update.dedupe_key("vmess://u@h.example:443#one")


def test_missing_or_empty_sources_fail(tmp_path):
    script = os.path.join(os.path.dirname(update.__file__), "update.py")
    missing = subprocess.run(
        [sys.executable, script], cwd=tmp_path, capture_output=True, text=True
    )
    assert missing.returncode != 0
    empty = tmp_path / "sources.txt"
    empty.write_text("# comments only\n", encoding="utf-8")
    commented = subprocess.run(
        [sys.executable, script], cwd=tmp_path, capture_output=True, text=True
    )
    assert commented.returncode != 0


def test_bundle_omits_empty_protocols_and_fake_myanmar(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "country").mkdir()
    (tmp_path / "country" / "SG.txt").write_text("c2c=\n", encoding="utf-8")
    link = "vless://u@example.com:443?type=ws&path=%2Fws#N"
    (tmp_path / "clash.yaml").write_text("proxies:\n", encoding="utf-8")
    (tmp_path / "singbox.json").write_text("{}\n", encoding="utf-8")
    update.write_sub_bundle([link], [link])
    assert (tmp_path / "sub" / "base64.txt").is_file()
    assert (tmp_path / "sub" / "sub.txt").is_file()
    assert (tmp_path / "sub" / "vless.txt").is_file()
    assert not (tmp_path / "sub" / "wireguard.txt").exists()
    assert not (tmp_path / "sub" / "ssr.txt").exists()
    assert not (tmp_path / "sub" / "tuic.txt").exists()
    assert not (tmp_path / "sub" / "country" / "MM.txt").exists()
    assert (tmp_path / "sub" / "country" / "SG.txt").read_text(encoding="utf-8") == "c2c=\n"
    health = json.loads((tmp_path / "sub" / "health.json").read_text(encoding="utf-8"))
    assert health == {"publishable": 1}
    assert not (tmp_path / "sub" / "surge.conf").exists()
    assert not (tmp_path / "sub" / "quantumultx.txt").exists()


def test_surge_and_quantumultx_are_app_formats(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    link = "ss://aes-256-gcm:secret@1.2.3.4:443#Name"
    update.write_sub_bundle([link], [link])
    surge = (tmp_path / "sub" / "surge.conf").read_text(encoding="utf-8")
    assert surge.startswith("[Proxy]\n")
    assert "://" not in surge
    assert "encrypt-method=aes-256-gcm" in surge
    quant = (tmp_path / "sub" / "quantumultx.txt").read_text(encoding="utf-8")
    assert quant.startswith("shadowsocks=")
    assert "://" not in quant


def test_clash_unicode_and_transport_mapping(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    vmess = {
        "add": "1.2.3.4",
        "port": "443",
        "id": "11111111-1111-1111-1111-111111111111",
        "aid": 0,
        "net": "ws",
        "path": "/vm",
        "host": "ex.com",
        "tls": "tls",
        "sni": "ex.com",
        "ps": "vm",
    }
    links = [
        "vless://u@h.example:443?type=ws&path=%2Fws&host=h.example&security=tls&sni=h.example#🇸🇬 SG",
        "vless://u@h.example:8443?type=xhttp&path=%2Fx&security=tls&sni=h.example#xhttp",
        "vless://u@h.example:443?type=grpc&serviceName=api&security=reality&pbk=PK&sid=ab&flow=xtls-rprx-vision&sni=www.example&fp=chrome#reality",
        "vless://u@h.example:2087?type=httpupgrade&path=%2Fup&host=up.example&security=tls&sni=up.example#upgrade",
        "trojan://pw@t.example:443?type=ws&path=%2Ft&host=t.example&sni=t.example#trojan",
        "trojan://pw@bare.example:443#bare",
        "vmess://" + update.b64e(json.dumps(vmess)),
    ]
    update.write_clash_singbox(links)
    text = (tmp_path / "clash.yaml").read_text(encoding="utf-8")
    assert "\\ud83c" not in text
    assert "🇸🇬" in text
    doc = yaml.safe_load(text)
    by_name = {proxy["name"]: proxy for proxy in doc["proxies"]}
    assert by_name["🇸🇬 SG"]["network"] == "ws"
    assert "ws-opts" in by_name["🇸🇬 SG"]
    assert by_name["xhttp"]["network"] == "xhttp"
    assert "ws-opts" not in by_name["xhttp"]
    assert "xhttp-opts" in by_name["xhttp"]
    assert by_name["reality"]["network"] == "grpc"
    assert "ws-opts" not in by_name["reality"]
    assert by_name["reality"]["reality-opts"]["public-key"] == "PK"
    assert by_name["reality"]["flow"] == "xtls-rprx-vision"
    assert by_name["upgrade"]["network"] == "ws"
    assert by_name["upgrade"]["ws-opts"]["v2ray-http-upgrade"] is True
    assert "ws-opts" in by_name["trojan"]
    assert "ws-opts" in by_name["vm"]
    assert by_name["bare"]["servername"] == "bare.example"
    group = doc["proxy-groups"][0]["proxies"]
    assert "🇸🇬 SG" in group
    singbox = json.loads((tmp_path / "singbox.json").read_text(encoding="utf-8"))
    outbounds = {item["tag"]: item for item in singbox["outbounds"]}
    assert outbounds["🇸🇬 SG"]["transport"]["type"] == "ws"
    assert "xhttp" not in outbounds  # vanilla sing-box has no XHTTP
    assert outbounds["reality"]["transport"]["type"] == "grpc"
    assert outbounds["reality"]["tls"]["reality"]["public_key"] == "PK"
    assert outbounds["reality"]["flow"] == "xtls-rprx-vision"
    assert outbounds["upgrade"]["transport"]["type"] == "httpupgrade"
    assert outbounds["trojan"]["tls"]["server_name"] == "t.example"
    assert outbounds["trojan"]["transport"]["type"] == "ws"
    assert outbounds["bare"]["tls"]["server_name"] == "bare.example"
    assert outbounds["vm"]["transport"]["type"] == "ws"
    assert outbounds["vm"]["tls"]["server_name"] == "ex.com"


def test_cdn_hint_matches_hostname_not_sni():
    camouflage = (
        "vless://u@203.0.113.5:443?security=reality&sni=www.cloudflare.com&type=tcp#n"
    )
    assert update.is_cdn_link(camouflage) is False
    assert update._detect_cdn_host("edge.cloudflare.com") is True
    assert update._detect_cdn_host("fastly.example.net") is True


def test_main_publishes_without_network(tmp_path, monkeypatch):
    """Run main() on the published nodes with probes and GeoIP stubbed.

    A missing `proto` in the results loop used to raise UnboundLocalError
    before any output was written. This must complete and publish files.
    """

    repo = os.path.dirname(os.path.abspath(update.__file__))
    body = open(os.path.join(repo, "nodes.txt"), encoding="utf-8").read()
    monkeypatch.chdir(tmp_path)
    (tmp_path / "sources.txt").write_text(
        "https://example.test/nodes.txt\n", encoding="utf-8"
    )
    codes = ["US", "DE", "GB", "JP", "SG", "NL", "FR", "CA"]

    class Geo:
        def get(self, ip):
            octet = int(str(ip).rsplit(".", 1)[-1])
            code = codes[octet % len(codes)]
            return {"country_code": code, "country": code}

        def close(self):
            return None

    monkeypatch.setattr(update, "load_geo", lambda: Geo())
    monkeypatch.setattr(update, "fetch", lambda url: (body, 200, None))
    monkeypatch.setattr(update, "is_cdn_link", lambda link: False)

    def fake_test(nodes):
        return [
            (True, f"203.0.113.{index % 200}", 30.0 + (index % 40), None)
            for index, _node in enumerate(nodes)
        ]

    monkeypatch.setattr(update, "test_nodes", fake_test)
    update.main()

    for name in ("base64.txt", "sub.txt", "all.txt"):
        path = tmp_path / "sub" / name
        assert path.is_file() and path.stat().st_size > 0, name

    country_files = list((tmp_path / "country").glob("[A-Z][A-Z].txt"))
    assert country_files
    assert all(path.stat().st_size > 0 for path in country_files)


def test_advertised_subscription_files_exist():
    root = os.path.dirname(os.path.abspath(update.__file__))
    html = open(os.path.join(root, "index.html"), encoding="utf-8").read()
    readme = open(os.path.join(root, "README.md"), encoding="utf-8").read()
    countries = open(os.path.join(root, "COUNTRIES.md"), encoding="utf-8").read()
    blob = "\n".join((html, readme, countries))
    assert "points at the raw nodes.txt" not in html
    assert "sub/base64.txt" in html
    assert "/main/sub`" not in countries
    assert "/main/sub " not in readme
    import re

    paths = set(
        re.findall(
            r"https://raw\.githubusercontent\.com/ath1t/mysub/main/([A-Za-z0-9_./-]+\.[A-Za-z0-9]+)",
            blob,
        )
    )
    paths.update(re.findall(r"BASE \+ '([^']+)'", html))
    paths.update(re.findall(r"BASE\+'([^']+)'", html))
    assert "sub/base64.txt" in paths
    assert "clash.yaml" in paths
    assert "singbox.json" in paths
    for rel in sorted(paths):
        assert os.path.isfile(os.path.join(root, rel)), rel
    clash = open(os.path.join(root, "clash.yaml"), encoding="utf-8").read()
    assert "\\ud83c" not in clash
    yaml.safe_load(clash)
    singbox = json.load(open(os.path.join(root, "singbox.json"), encoding="utf-8"))
    assert singbox["outbounds"]
    # sing-box config: 100 outbounds, only transports vanilla sing-box
    # implements (XHTTP nodes are excluded and backfilled, so tags need
    # not match top100.txt one-to-one).
    nodes_only = [
        item for item in singbox["outbounds"]
        if item.get("type") not in ("urltest", "direct")
    ]
    assert len(nodes_only) == 100
    for item in nodes_only:
        transport = item.get("transport", {}).get("type")
        assert transport in (None, "ws", "grpc", "httpupgrade", "http"), item
    tags = [item["tag"] for item in nodes_only]
    assert len(tags) == len(set(tags))


def test_insecure_links_detected_and_stripped(monkeypatch):
    assert update.is_insecure_link("vless://u@h.example:443?security=tls&allowInsecure=1#x")
    assert update.is_insecure_link("trojan://pw@h.example:443?insecure=true#x")
    assert update.is_insecure_link("hysteria2://pw@h.example:443?insecure=1#x")
    assert not update.is_insecure_link("vless://u@h.example:443?security=tls&allowInsecure=0#x")
    assert not update.is_insecure_link("vless://u@h.example:443?security=reality#x")
    body = ("vless://u@h.example:443?allowInsecure=1#bad\n"
            "vless://u2@h.example:443?security=tls#good\n")
    monkeypatch.setattr(update, "fetch", lambda url: (body, 200, None))
    nodes, _stats = update.collect_sources(["https://example.test/x"])
    assert len(nodes) == 1 and "u2@" in nodes[0]


def test_dedupe_keeps_credential_and_transport_variants():
    base = "vless://u1@h.example:443?security=tls&sni=a.example#one"
    assert update.dedupe_key(base) != update.dedupe_key(
        "vless://u2@h.example:443?security=tls&sni=a.example#one")
    assert update.dedupe_key(base) != update.dedupe_key(
        "vless://u1@h.example:443?security=tls&sni=b.example#one")
    assert update.dedupe_key(base) != update.dedupe_key(
        "vless://u1@h.example:443?type=ws&path=%2Fws#one")
    # Query order and label do not create a new node.
    assert update.dedupe_key(base) == update.dedupe_key(
        "vless://u1@h.example:443?sni=a.example&security=tls#other")


def test_verify_outputs_parses_and_rejects_corruption(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "country").mkdir()
    link = "vless://u@example.com:443?security=tls#N"
    update.write_subscription("country/SG.txt", [link])
    update.write_subscription("top100.txt", [link])
    update.write_clash_singbox([link])
    update.write_sub_bundle([link], [link])
    (tmp_path / "nodes.txt").write_text(link + "\n", encoding="utf-8")
    update.verify_outputs(1, 1)
    (tmp_path / "singbox.json").write_text("{broken", encoding="utf-8")
    try:
        update.verify_outputs(1, 1)
    except ValueError as error:
        assert "singbox.json" in str(error)
    else:
        raise AssertionError("corrupt singbox.json passed verification")


def test_csp_hashes_match_index_and_workflows_parse():
    """Cloudflare _headers CSP hashes must match inline script/style.

    A stale hash silently blocks all inline JS/CSS on the live site
    (stats stuck at '--', 'Fetching nodes...'), so any index.html edit
    must update _headers in the same commit. (vercel.json was deleted
    2026-12-20: deployment is Cloudflare, its CSP copy had gone stale.)
    """
    import base64
    import hashlib
    import re

    root = os.path.dirname(os.path.abspath(update.__file__))
    html = open(os.path.join(root, "index.html"), encoding="utf-8").read()
    headers = open(os.path.join(root, "_headers"), encoding="utf-8").read()
    for tag in ("script", "style"):
        for match in re.finditer(
            rf"<{tag}([^>]*)>(.*?)</{tag}>", html, re.S | re.I
        ):
            body = match.group(2)
            if not body.strip():
                continue
            digest = base64.b64encode(
                hashlib.sha256(body.encode()).digest()
            ).decode()
            assert f"'sha256-{digest}'" in headers, f"{tag} hash stale in _headers"
    for name in ("update.yml",):
        path = os.path.join(root, ".github", "workflows", name)
        yaml.safe_load(open(path, encoding="utf-8"))


def test_conversion_fidelity_fields(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    pcs = "AB" * 32
    links = [
        # pcs + alpn + mlkem encryption: clash carries all, sing-box excludes
        f"vless://u@h.example:443?type=ws&path=%2Fws&security=tls&sni=h.example"
        f"&alpn=h2,http/1.1&pcs={pcs}&encryption=mlkem768x25519plus.native.0rtt.abc#full",
        # plain ws node backfills the sing-box slot
        "vless://u@h2.example:443?type=ws&path=%2Fws&security=tls&sni=h2.example&alpn=http/1.1#plain",
    ]
    update.write_clash_singbox(links[:1], pool=links)
    clash = yaml.safe_load((tmp_path / "clash.yaml").read_text(encoding="utf-8"))
    proxy = clash["proxies"][0]
    assert proxy["alpn"] == ["h2", "http/1.1"]
    assert proxy["fingerprint"] == pcs
    assert proxy["encryption"].startswith("mlkem768x25519plus.")
    singbox = json.loads((tmp_path / "singbox.json").read_text(encoding="utf-8"))
    tags = [item["tag"] for item in singbox["outbounds"]]
    assert "full" not in tags and "plain" in tags
    plain = next(item for item in singbox["outbounds"] if item["tag"] == "plain")
    assert plain["tls"]["alpn"] == ["http/1.1"]


def test_vmess_cipher_from_scy():
    vmess = {
        "add": "1.2.3.4", "port": "443", "id": "u", "aid": 0,
        "net": "tcp", "scy": "aes-128-gcm", "ps": "vm",
    }
    node = update.parse_node("vmess://" + update.b64e(json.dumps(vmess)))
    assert node["cipher"] == "aes-128-gcm"
    assert update.clash_proxy(node)["cipher"] == "aes-128-gcm"
    assert update.singbox_outbound(node)["security"] == "aes-128-gcm"


def test_verify_outputs_rejects_xhttp_singbox(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "country").mkdir()
    link = "vless://u@example.com:443?security=tls#N"
    update.write_subscription("country/SG.txt", [link])
    update.write_subscription("top100.txt", [link])
    update.write_clash_singbox([link])
    update.write_sub_bundle([link], [link])
    (tmp_path / "nodes.txt").write_text(link + "\n", encoding="utf-8")
    cfg = json.loads((tmp_path / "singbox.json").read_text(encoding="utf-8"))
    cfg["outbounds"][1]["transport"] = {"type": "xhttp", "path": "/x"}
    (tmp_path / "singbox.json").write_text(json.dumps(cfg), encoding="utf-8")
    try:
        update.verify_outputs(1, 1)
    except ValueError as error:
        assert "xhttp" in str(error)
    else:
        raise AssertionError("xhttp singbox transport passed verification")


def test_invalid_fp_and_legacy_ss_cipher():
    node = update.parse_node(
        "vless://u@h.example:443?security=tls&sni=h.example&fp=unsafe&alpn=h3,h2#x"
    )
    assert "utls" not in update.singbox_outbound(node).get("tls", {})
    assert update.singbox_outbound(node)["tls"]["alpn"] == ["h2"]
    assert "client-fingerprint" not in update.clash_proxy(node)
    legacy = update.parse_node("ss://rc4-md5:secret@1.2.3.4:443#old")
    assert not update.singbox_ok(legacy)
    assert not update.clash_ok(legacy)


def test_reality_defaults_utls_and_ech_excluded():
    node = update.parse_node(
        "vless://u@h.example:443?security=reality&pbk=PK&sid=ab&sni=www.example#r"
    )
    outbound = update.singbox_outbound(node)
    assert outbound["tls"]["utls"]["fingerprint"] == "chrome"
    assert update.clash_proxy(node)["client-fingerprint"] == "chrome"
    ech = update.parse_node(
        "vless://u@h.example:443?security=tls&sni=h.example&ech=abc#e"
    )
    assert not update.singbox_ok(ech)
    assert not update.clash_ok(ech)
