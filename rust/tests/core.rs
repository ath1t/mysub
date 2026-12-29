use mysub::*;
#[test] fn extract_plain_and_b64(){
 let s="vless://u@h.example:443?security=tls#x\nss://YWVzLTI1Ni1nY206cHc=@1.2.3.4:8388#y\n";
 assert_eq!(extract(s).len(),2);
 assert_eq!(extract(&b64e(s)).len(),2);
 assert!(extract("hello").is_empty());
}
#[test] fn host_port_variants(){
 assert_eq!(host_port("hy2://p@h.example:443,5000-6000#x"),Some(("h.example".into(),443)));
 assert_eq!(host_port("ss://YWVzLTI1Ni1nY206cHc=@1.2.3.4:8388"),Some(("1.2.3.4".into(),8388)));
 let vm=format!("vmess://{}",b64e(r#"{"add":"h.example","port":"443","id":"u"}"#));
 assert_eq!(host_port(&vm),Some(("h.example".into(),443)));
}
#[test] fn insecure_and_dedupe(){
 assert!(is_insecure_link("vless://u@h:443?allowInsecure=1"));
 assert!(!is_insecure_link("vless://u@h:443?allowInsecure=0"));
 assert_eq!(dedupe_key("vless://u@H:443?type=ws#a"),dedupe_key("vless://u@h:443?type=ws#b"));
 assert_ne!(dedupe_key("vless://u@h:443?type=ws"),dedupe_key("vless://u2@h:443?type=ws"));
}
#[test] fn clash_singbox_filters(){
 let x=parse_node("vless://u@h.example:443?type=xhttp&security=tls&sni=h.example#X").unwrap();
 assert!(clash_ok(&x));assert!(!singbox_ok(&x));
 let r=parse_node("vless://u@1.2.3.4:443?security=reality&pbk=KEY&sid=ab&sni=www.oracle.com&type=tcp#R").unwrap();
 assert!(singbox_ok(&r));
 let o=singbox_outbound(&r);assert_eq!(o["tls"]["reality"]["public_key"],"KEY");assert_eq!(o["tls"]["utls"]["fingerprint"],"chrome");
}
#[test] fn cdn_and_flag(){
 assert!(ip_in_cdn("104.16.0.1"));assert!(!ip_in_cdn("8.8.8.8"));
 assert_eq!(flag("SG"),"🇸🇬");assert_eq!(flag("XX"),"🌐");
}
#[test] fn rename_vmess(){
 let vm=format!("vmess://{}",b64e(r#"{"add":"h","port":443,"id":"u","ps":"old"}"#));
 let r=rename(&vm,"SG-001");let n=parse_node(&r).unwrap();assert_eq!(n.name,"SG-001");
}

#[test]
fn pct_decode_keeps_plus_form_decode_spaces_it() {
    // %2B in a ws path must survive query parsing + path unquote as '+'
    let q = mysub::query_map("path=%2Fpyip%3DTelegram%2B%40WangCai2&type=ws");
    assert_eq!(mysub::pct_decode(&q["path"]), "/pyip=Telegram+@WangCai2");
    // raw '+' in a query value is a space (parse_qs semantics)
    let q2 = mysub::query_map("host=a+b");
    assert_eq!(q2["host"], "a b");
    assert_eq!(mysub::pct_decode("a+b"), "a+b");
}

#[test]
fn is_global_matches_python() {
    use std::net::IpAddr;
    for bad in ["127.0.0.1","10.0.0.1","100.64.0.1","198.18.0.1","240.0.0.1","0.1.2.3","::1","fe80::1","fd00::1","::ffff:127.0.0.1","2001:db8::1"] {
        assert!(!mysub::is_global_ip(bad.parse::<IpAddr>().unwrap()), "{bad}");
    }
    for good in ["8.8.8.8","1.1.1.1","2606:4700:4700::1111"] {
        assert!(mysub::is_global_ip(good.parse::<IpAddr>().unwrap()), "{good}");
    }
}

#[test]
fn pct_decode_utf8_boundary_no_panic() {
    assert_eq!(mysub::pct_decode("%aé"), "%aé");
    assert!(!mysub::is_insecure_link("vless://u@example.com:443?path=%aé"));
}
