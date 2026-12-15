import update
def test_parse_vless():
    n=update.parse_node("vless://u1@example.com:443?security=reality&pbk=PK&sid=ab#T")
    assert n["type"]=="vless" and n["reality-opts"]["public-key"]=="PK"
def test_parse_hy2():
    assert update.parse_node("hysteria2://pw@example.com:443#H")["type"]=="hysteria2"
def test_bad():
    assert update.parse_node("bad://x") is None
