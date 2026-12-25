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
