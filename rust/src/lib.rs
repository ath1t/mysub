use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

pub const PROTOS: [&str; 7] = ["ss://","vmess://","vless://","trojan://","hysteria2://","hy2://","tuic://"];
pub const UDP_PROTOS: [&str; 3] = ["hysteria2://","hy2://","tuic://"];

pub fn b64d(v:&str)->Option<String>{let mut s:String=v.chars().filter(|c|!c.is_whitespace()).collect();s=s.replace('-',"+").replace('_',"/");while s.len()%4!=0{s.push('=');}STANDARD.decode(s).ok().map(|b|String::from_utf8_lossy(&b).into_owned())}
pub fn b64e(v:&str)->String{STANDARD.encode(v)}
// Python unquote: %XX only, '+' stays literal. Query strings go through
// form_decode (parse_qs semantics: raw '+' means space) exactly once, so a
// %2B in a ws path survives as '+' instead of decaying to a space.
pub fn pct_decode(s:&str)->String{let b=s.as_bytes();let mut o=Vec::new();let mut i=0;while i<b.len(){if b[i]==b'%'&&i+2<b.len(){if let Ok(n)=std::str::from_utf8(&b[i+1..i+3]).map_err(|_|()).and_then(|h|u8::from_str_radix(h,16).map_err(|_|())){o.push(n);i+=3;continue;}}o.push(b[i]);i+=1;}String::from_utf8_lossy(&o).into_owned()}
pub fn form_decode(s:&str)->String{pct_decode(&s.replace('+'," "))}
pub fn pct_encode(s:&str)->String{s.bytes().map(|b|match b{b'A'..=b'Z'|b'a'..=b'z'|b'0'..=b'9'|b'_'|b'.'|b'-'|b'~'=> (b as char).to_string(),_=>format!("%{:02X}",b)}).collect()}

pub fn extract(text:&str)->Vec<String>{
 if text.is_empty(){return vec![]}
 let mut t=text.to_string();
 if !PROTOS.iter().any(|p|t.contains(p)){
   match b64d(&t){Some(d) if PROTOS.iter().any(|p|d.contains(p))=>t=d,_=>return vec![]}
 }
 t.lines().map(|l|l.trim().to_string()).filter(|l|PROTOS.iter().any(|p|l.starts_with(p))).collect()
}

#[derive(Debug,Clone,Default)]
pub struct Parsed{pub scheme:String,pub userinfo:String,pub username:String,pub password:String,pub host:String,pub port:Option<u16>,pub path:String,pub query:String,pub fragment:String}
pub fn parse_uri(link:&str)->Option<Parsed>{
 let (body,frag)=match link.split_once('#'){Some((a,b))=>(a,b),None=>(link,"")};
 let (scheme,rest)=body.split_once("://")?;
 let cut=rest.find(|c|c=='/'||c=='?').unwrap_or(rest.len());
 let (netloc,rest2)=rest.split_at(cut);
 let (path,query)=if rest2.starts_with('?'){("",&rest2[1..])}else{match rest2.split_once('?'){Some((a,b))=>(a,b),None=>(rest2,"")}};
 let (userinfo,hostport)=match netloc.rsplit_once('@'){Some((a,b))=>(a,b),None=>("",netloc)};
 let (username,password)=match userinfo.split_once(':'){Some((a,b))=>(pct_decode(a),pct_decode(b)),None=>(pct_decode(userinfo),String::new())};
 let (host,port)=if hostport.starts_with('['){
   let end=hostport.find(']')?;let h=&hostport[1..end];let p=hostport[end+1..].trim_start_matches(':');
   (h.to_string(),p.replace('-',",").split(',').next().and_then(|x|x.parse().ok()))
 }else{match hostport.rsplit_once(':'){Some((h,p))=>(h.to_string(),p.replace('-',",").split(',').next().and_then(|x|x.parse().ok())),None=>(hostport.to_string(),None)}};
 Some(Parsed{scheme:scheme.to_lowercase(),userinfo:userinfo.to_string(),username,password,host,port,path:path.to_string(),query:query.to_string(),fragment:frag.to_string()})
}
pub fn query_map(q:&str)->HashMap<String,String>{let mut m=HashMap::new();for pair in q.split('&'){if pair.is_empty(){continue}let (k,v)=pair.split_once('=').unwrap_or((pair,""));m.entry(form_decode(k)).or_insert(form_decode(v));}m}
pub fn query_pairs(q:&str)->Vec<(String,String)>{q.split('&').filter(|p|!p.is_empty()).map(|p|{let(k,v)=p.split_once('=').unwrap_or((p,""));(form_decode(k),form_decode(v))}).collect()}

pub fn host_port(link:&str)->Option<(String,u16)>{
 if let Some(rest)=link.strip_prefix("vmess://"){let d:Value=serde_json::from_str(&b64d(rest.split('#').next()?)?).ok()?;return Some((d["add"].as_str()?.to_string(),d["port"].as_u64().or_else(||d["port"].as_str()?.parse().ok())? as u16));}
 let p=parse_uri(link)?;
 if !p.host.is_empty(){if let Some(port)=p.port{return Some((p.host,port));}}
 if link.starts_with("ss://"){
   let body=link.split('#').next()?;let enc=body[5..].split('?').next()?;
   let dec=b64d(enc)?;let ep=dec.rsplit('@').next()?;
   if ep.starts_with('['){let pp=parse_uri(&format!("x://{}",ep))?;return Some((pp.host,pp.port?));}
   let (h,port)=ep.rsplit_once(':')?;return Some((h.to_string(),port.parse().ok()?));
 }
 None
}
fn truthy(v:&str)->bool{matches!(v.trim().to_lowercase().as_str(),"1"|"true"|"yes"|"on")}
pub fn is_insecure_link(link:&str)->bool{
 let body=link.split('#').next().unwrap_or("");
 if let Some(rest)=body.strip_prefix("vmess://"){
   if let Some(d)=b64d(rest).and_then(|s|serde_json::from_str::<Value>(&s).ok()){
     return ["allowInsecure","insecure","skip-cert-verify"].iter().any(|k|truthy(&match &d[*k]{Value::String(s)=>s.clone(),Value::Bool(b)=>b.to_string(),Value::Number(n)=>n.to_string(),_=>String::new()}));
   }return false;
 }
 let q=body.split_once('?').map(|x|x.1).unwrap_or("");
 query_pairs(q).iter().any(|(k,v)|["allowinsecure","allow_insecure","insecure","skip-cert-verify","skip_cert_verify"].contains(&k.to_lowercase().as_str())&&truthy(v))
}
pub fn dedupe_key(link:&str)->String{
 let proto=link.split("://").next().unwrap_or("").to_lowercase();
 let body=link.split('#').next().unwrap_or("").trim();
 if proto=="vmess"{
   if let Some(d)=b64d(&body[8..]).and_then(|s|serde_json::from_str::<Value>(&s).ok()){
     let fields=["add","port","id","aid","scy","net","type","host","path","tls","sni","alpn","fp"];
     return format!("vmess|{}",fields.iter().map(|f|{let v=match &d[*f]{Value::String(s)=>s.clone(),Value::Null=>String::new(),x=>x.to_string()};if ["add","host","sni"].contains(f){v.to_lowercase()}else{v}}).collect::<Vec<_>>().join("|"));
   }return format!("vmess|{}",body);
 }
 let Some((host,port))=host_port(link) else{return format!("{}|{}",proto,body)};
 let p=parse_uri(body).unwrap_or_default();
 let mut userinfo=p.username.clone();if !p.password.is_empty(){userinfo.push(':');userinfo.push_str(&p.password);}
 if proto=="ss"&&userinfo.is_empty(){
   userinfo=b64d(body[5..].split('?').next().unwrap_or("")).map(|d|d.rsplit('@').nth(1).unwrap_or("").to_string()).unwrap_or_else(||body[5..].split('?').next().unwrap_or("").to_string());
 }
 let mut q:Vec<_>=query_pairs(&p.query).into_iter().filter(|(k,_)|!["remarks","remark","name"].contains(&k.to_lowercase().as_str())).map(|(k,v)|(k.to_lowercase(),v)).collect();
 q.sort();
 format!("{}|{}|{}|{}|{}|{:?}",proto,host.to_lowercase(),port,userinfo,p.path,q)
}
pub fn rename(link:&str,name:&str)->String{
 if let Some(rest)=link.strip_prefix("vmess://"){
   if let Some(mut d)=b64d(rest.split('#').next().unwrap_or("")).and_then(|s|serde_json::from_str::<Value>(&s).ok()){
     d["ps"]=json!(name);return format!("vmess://{}",b64e(&d.to_string()));
   }
 }
 format!("{}#{}",link.split('#').next().unwrap_or(link),pct_encode(name))
}
pub fn flag(cc:&str)->String{
 if cc=="CDN"{return "☁️".into()}
 if cc.len()!=2||!cc.chars().all(|c|c.is_ascii_alphabetic())||cc=="XX"{return "🌐".into()}
 cc.to_uppercase().chars().map(|c|char::from_u32(0x1F1E6+(c as u32)-65).unwrap()).collect()
}

// CDN
pub const CDN_NETS:&[&str]=&["173.245.48.0/20","103.21.244.0/22","103.22.200.0/22","103.31.4.0/22","141.101.64.0/18","108.162.192.0/18","190.93.240.0/20","188.114.96.0/20","197.234.240.0/22","198.41.128.0/17","162.158.0.0/15","104.16.0.0/13","104.24.0.0/14","172.64.0.0/13","131.0.72.0/22","2400:cb00::/32","2606:4700::/32","2803:f800::/32","2405:b500::/32","2405:8100::/32","2a06:98c0::/29","2c0f:f248::/32","151.101.0.0/16","199.232.0.0/16","23.235.32.0/20","43.249.72.0/22","103.244.50.0/24","103.245.222.0/23","103.245.224.0/24","104.156.80.0/20","140.248.64.0/18","140.248.128.0/17","146.75.0.0/16","157.52.64.0/18","167.82.0.0/17","167.82.128.0/20","167.82.160.0/20","167.82.224.0/20","172.111.64.0/18","185.31.16.0/22","203.57.145.0/24"];
pub fn ip_in_cdn(ip:&str)->bool{
 let Ok(addr)=ip.trim_matches(|c|c=='['||c==']').parse::<IpAddr>() else{return false};
 CDN_NETS.iter().any(|cidr|{let (net,bits)=cidr.split_once('/').unwrap();let Ok(net)=net.parse::<IpAddr>() else{return false};let bits:u32=bits.parse().unwrap_or(0);
  match(addr,net){(IpAddr::V4(a),IpAddr::V4(n))=>{let m=if bits==0{0}else{u32::MAX<<(32-bits)};(u32::from(a)&m)==(u32::from(n)&m)}
  (IpAddr::V6(a),IpAddr::V6(n))=>{let m=if bits==0{0}else{u128::MAX<<(128-bits)};(u128::from(a)&m)==(u128::from(n)&m)}_=>false}})
}
pub fn is_cdn_link(link:&str)->bool{
 if std::env::var("DETECT_CDN").map(|v|v!="1").unwrap_or(false){return false}
 let Some((host,_))=host_port(link) else{return false};
 if host.parse::<IpAddr>().is_ok(){return ip_in_cdn(&host)}
 let h=host.to_lowercase();
 const HINTS:&[&str]=&[".cloudflare.com",".cloudflare.net",".cf-ipfs.com",".cdn.cloudflare.net",".workers.dev",".fastly.net",".fastlylb.net",".global.fastly.net",".akamai.net",".akamaiedge.net",".akamaized.net",".edgekey.net",".edgesuite.net",".cloudfront.net"];
 if HINTS.iter().any(|x|h.ends_with(x)){return true}
 if h.split('.').any(|l|["cloudflare","fastly","akamai","cloudfront"].iter().any(|x|l.contains(x))){return true}
 {
  use std::sync::OnceLock;
  static CACHE:OnceLock<std::sync::Mutex<HashMap<String,bool>>>=OnceLock::new();
  let cache=CACHE.get_or_init(||std::sync::Mutex::new(HashMap::new()));
  if let Ok(c)=cache.lock(){if let Some(v)=c.get(&h){return *v;}}
  let result=match resolve_timeout(&host,443){Some(addrs)=>{let ips:Vec<_>=addrs.iter().map(|a|a.ip()).collect();let v4:Vec<_>=ips.iter().filter(|i|i.is_ipv4()).collect();if !v4.is_empty(){v4.iter().all(|i|ip_in_cdn(&i.to_string()))}else{!ips.is_empty()&&ips.iter().all(|i|ip_in_cdn(&i.to_string()))}}None=>false};
  if let Ok(mut c)=cache.lock(){c.insert(h,result);}
  result
 }
}

// Node parse for clash/singbox
#[derive(Debug,Clone,Default)]
pub struct Node{pub name:String,pub server:String,pub port:u16,pub typ:String,pub uuid:String,pub password:String,pub cipher:String,pub alter_id:i64,pub tls:bool,pub network:String,pub path:String,pub host:String,pub service_name:String,pub mode:String,pub flow:String,pub fp:String,pub servername:String,pub sni:String,pub alpn:Vec<String>,pub pcs:String,pub encryption:String,pub extra:String,pub vcn:String,pub ech:String,pub fm:String,pub reality_pk:String,pub reality_sid:String}
fn is_ip(v:&str)->bool{v.trim_matches(|c|c=='['||c==']').parse::<IpAddr>().is_ok()}
fn hostname_ok(v:&str)->String{let v=v.trim();if v.is_empty()||v.starts_with('/')||v.chars().any(|c|"/, \n\r".contains(c)){String::new()}else{v.to_string()}}
fn server_name(cands:&[&str])->String{for c in cands{let n=hostname_ok(c);if !n.is_empty()&&!is_ip(&n){return n}}String::new()}
fn transport(q:&HashMap<String,String>)->Node{
 let mut net=q.get("type").cloned().unwrap_or_else(||"tcp".into()).to_lowercase();
 if ["raw","none",""].contains(&net.as_str()){net="tcp".into()}
 Node{network:net,path:pct_decode(q.get("path").map(|s|s.as_str()).unwrap_or("/")),host:q.get("host").cloned().unwrap_or_default(),
 service_name:q.get("serviceName").or_else(||q.get("service_name")).cloned().unwrap_or_default(),mode:q.get("mode").cloned().unwrap_or_default(),
 flow:q.get("flow").cloned().unwrap_or_default(),fp:q.get("fp").cloned().unwrap_or_default(),sni:q.get("sni").or_else(||q.get("peer")).cloned().unwrap_or_default(),
 alpn:q.get("alpn").map(|s|s.split(',').map(|x|x.trim().to_string()).filter(|x|!x.is_empty()).collect()).unwrap_or_default(),
 pcs:q.get("pcs").cloned().unwrap_or_default().trim().to_string(),encryption:q.get("encryption").cloned().unwrap_or_default().trim().to_string(),
 extra:q.get("extra").cloned().unwrap_or_default(),vcn:q.get("vcn").cloned().unwrap_or_default(),ech:q.get("ech").cloned().unwrap_or_default(),fm:q.get("fm").cloned().unwrap_or_default(),..Default::default()}
}
pub fn parse_node(link:&str)->Option<Node>{
 if link.starts_with("ss://"){
   let (body,frag)=link.split_once('#').map(|(a,b)|(a,b)).unwrap_or((link,""));
   let mut b=&body[5..];if let Some(i)=b.find('?'){b=&b[..i];}
   let (cred,endpoint)=if !b.contains('@'){let d=b64d(&pct_decode(b))?;let (c,e)=d.rsplit_once('@')?;(c.to_string(),e.to_string())}
     else{let (u,e)=b.rsplit_once('@')?;let u=pct_decode(u);let c=if u.contains(':'){u}else{b64d(&u)?};(c,e.to_string())};
   let (method,password)=cred.split_once(':')?;
   let (host,port)=if endpoint.starts_with('['){let (h,p)=endpoint[1..].split_once("]:")?;(h.to_string(),p.parse().ok()?)}else{let (h,p)=endpoint.rsplit_once(':')?;(h.to_string(),p.parse().ok()?)};
   if method.is_empty()||password.is_empty()||host.is_empty()||port==0{return None}
   return Some(Node{name:if frag.is_empty(){format!("ss-{}",host)}else{pct_decode(frag)},server:host,port,typ:"ss".into(),cipher:method.into(),password:password.into(),network:"tcp".into(),..Default::default()});
 }
 if link.starts_with("vmess://"){
   let d:Value=serde_json::from_str(&b64d(link.split('#').next()?[8..].as_ref())?).ok()?;
   let mut net=d["net"].as_str().unwrap_or("tcp").to_lowercase();if ["raw","none",""].contains(&net.as_str()){net="tcp".into()}
   let server=d["add"].as_str().unwrap_or("").to_string();let port=d["port"].as_u64().or_else(||d["port"].as_str()?.parse().ok())? as u16;
   if server.is_empty()||port==0{return None}
   let host=d["host"].as_str().unwrap_or("").to_string();let sni=d["sni"].as_str().unwrap_or("");
   return Some(Node{name:d["ps"].as_str().unwrap_or("vmess").into(),server:server.clone(),port,typ:"vmess".into(),uuid:d["id"].as_str().unwrap_or("").into(),
     alter_id:d["aid"].as_i64().or_else(||d["aid"].as_str()?.parse().ok()).unwrap_or(0),cipher:d["scy"].as_str().unwrap_or("auto").to_lowercase(),
     alpn:d["alpn"].as_str().unwrap_or("").split(',').map(|x|x.trim().to_string()).filter(|x|!x.is_empty()).collect(),
     ech:d["ech"].as_str().unwrap_or("").into(),tls:d["tls"].as_str().unwrap_or("").to_lowercase()=="tls",network:net.clone(),
     path:d["path"].as_str().unwrap_or("/").into(),host:host.clone(),service_name:if net=="grpc"{d["path"].as_str().unwrap_or("").into()}else{String::new()},
     fp:d["fp"].as_str().unwrap_or("").into(),servername:server_name(&[sni,&host,&server]),..Default::default()});
 }
 let p=parse_uri(link)?;
 if !["vless","trojan","tuic","hysteria2","hy2"].contains(&p.scheme.as_str()){return None}
 let port=p.port?;if p.host.is_empty(){return None}
 let q=query_map(&p.query);let mut n=transport(&q);
 n.name=if p.fragment.is_empty(){format!("{}-{}",p.scheme,p.host)}else{pct_decode(&p.fragment)};
 n.server=p.host.clone();n.port=port;n.servername=server_name(&[&n.sni.clone(),&n.host.clone(),&p.host]);
 let security=q.get("security").cloned().unwrap_or_default().to_lowercase();
 match p.scheme.as_str(){
  "vless"=>{n.typ="vless".into();n.uuid=p.username;n.tls=security=="tls"||security=="reality";
    if security=="reality"||q.contains_key("pbk"){n.reality_pk=q.get("pbk").cloned().unwrap_or_default();n.reality_sid=q.get("sid").cloned().unwrap_or_default();}}
  "trojan"=>{n.typ="trojan".into();n.password=p.username;n.tls=true;}
  "tuic"=>{n.typ="tuic".into();n.uuid=p.username;n.password=p.password;n.tls=true;}
  _=>{n.typ="hysteria2".into();n.password=p.username;n.tls=true;}
 }
 Some(n)
}
fn utls_fp(n:&Node)->String{let f=n.fp.to_lowercase();if ["chrome","firefox","safari","ios","android","edge","360","qq","random"].contains(&f.as_str()){f}else{String::new()}}
fn tcp_alpn(n:&Node)->Vec<String>{n.alpn.iter().filter(|v|*v!="h3").cloned().collect()}
fn enc_active(n:&Node)->bool{!matches!(n.encryption.to_lowercase().as_str(),""|"none")}
const SS_CIPHERS:&[&str]=&["none","aes-128-gcm","aes-192-gcm","aes-256-gcm","chacha20-ietf-poly1305","xchacha20-ietf-poly1305","2022-blake3-aes-128-gcm","2022-blake3-aes-256-gcm","2022-blake3-chacha20-poly1305"];
pub fn singbox_ok(n:&Node)->bool{
 if !["tcp","ws","grpc","httpupgrade","http","h2"].contains(&n.network.as_str()){return false}
 if enc_active(n)||!n.pcs.is_empty()||!n.ech.is_empty()||!n.fm.is_empty(){return false}
 if !n.vcn.is_empty()&&n.vcn!=n.servername{return false}
 if n.typ=="vmess"&&!["auto","aes-128-gcm","chacha20-poly1305","none"].contains(&n.cipher.as_str()){return false}
 if n.typ=="ss"&&!SS_CIPHERS.contains(&n.cipher.as_str()){return false}
 true
}
pub fn clash_ok(n:&Node)->bool{
 if !["tcp","ws","grpc","xhttp","splithttp","httpupgrade","http","h2"].contains(&n.network.as_str()){return false}
 if !n.ech.is_empty()||!n.fm.is_empty(){return false}
 if ["xhttp","splithttp"].contains(&n.network.as_str())&&n.typ!="vless"{return false}
 if !n.pcs.is_empty()&&!n.tls{return false}
 if !n.extra.is_empty(){match serde_json::from_str::<Value>(&n.extra){Ok(Value::Object(m)) if m.keys().all(|k|k=="mode")=>{},_=>return false}}
 if n.typ=="vmess"&&!["auto","aes-128-gcm","chacha20-poly1305","none"].contains(&n.cipher.as_str()){return false}
 if n.typ=="ss"&&!SS_CIPHERS.contains(&n.cipher.as_str()){return false}
 true
}
fn header_host(n:&Node)->String{if !n.host.is_empty()&&!n.host.starts_with('/')&&!n.host.contains(' '){n.host.clone()}else{n.servername.clone()}}
pub fn clash_proxy(n:&Node)->Value{
 let mut m=Map::new();m.insert("name".into(),json!(n.name));m.insert("type".into(),json!(n.typ));m.insert("server".into(),json!(n.server));m.insert("port".into(),json!(n.port));
 match n.typ.as_str(){"ss"=>{m.insert("cipher".into(),json!(n.cipher));m.insert("password".into(),json!(n.password));}
 "vmess"=>{m.insert("uuid".into(),json!(n.uuid));m.insert("alterId".into(),json!(n.alter_id));m.insert("cipher".into(),json!(n.cipher));}
 "vless"=>{m.insert("uuid".into(),json!(n.uuid));}
 "trojan"|"hysteria2"=>{m.insert("password".into(),json!(n.password));}
 "tuic"=>{m.insert("uuid".into(),json!(n.uuid));m.insert("password".into(),json!(n.password));}_=>{}}
 if n.network!="tcp"{m.insert("network".into(),json!(n.network));}
 let host=header_host(n);
 match n.network.as_str(){
  "ws"=>{let mut o=Map::new();o.insert("path".into(),json!(n.path));if !host.is_empty(){o.insert("headers".into(),json!({"Host":host}));}m.insert("ws-opts".into(),Value::Object(o));}
  "grpc"=>{m.insert("grpc-opts".into(),json!({"grpc-service-name":n.service_name}));}
  "httpupgrade"=>{m.insert("network".into(),json!("ws"));let mut o=Map::new();o.insert("path".into(),json!(n.path));o.insert("v2ray-http-upgrade".into(),json!(true));if !host.is_empty(){o.insert("headers".into(),json!({"Host":host}));}m.insert("ws-opts".into(),Value::Object(o));}
  "http"|"h2"=>{m.insert("network".into(),json!("h2"));let mut o=Map::new();o.insert("path".into(),json!([n.path]));if !host.is_empty(){o.insert("host".into(),json!([host]));}m.insert("h2-opts".into(),Value::Object(o));}
  "xhttp"|"splithttp"=>{let mut o=Map::new();o.insert("path".into(),json!(n.path));if !host.is_empty(){o.insert("host".into(),json!(host));}if !n.mode.is_empty(){o.insert("mode".into(),json!(n.mode));}m.insert("xhttp-opts".into(),Value::Object(o));}
  _=>{}}
 let needs_tls=n.tls||!n.reality_pk.is_empty()||["trojan","hysteria2","tuic"].contains(&n.typ.as_str());
 if needs_tls{m.insert("tls".into(),json!(true));
  if n.typ=="hysteria2"{let s=if !n.sni.is_empty(){&n.sni}else{&n.servername};if !s.is_empty(){m.insert("sni".into(),json!(s));}}
  else if !n.servername.is_empty(){m.insert("servername".into(),json!(n.servername));}
  let fp=utls_fp(n);if !fp.is_empty(){m.insert("client-fingerprint".into(),json!(fp));}else if !n.reality_pk.is_empty(){m.insert("client-fingerprint".into(),json!("chrome"));}
  let alpn=tcp_alpn(n);if !alpn.is_empty(){m.insert("alpn".into(),json!(alpn));}
  if !n.pcs.is_empty(){m.insert("fingerprint".into(),json!(n.pcs));}
  if !n.vcn.is_empty(){m.insert("name-cert-verify".into(),json!(n.vcn));}}
 if enc_active(n)&&n.typ=="vless"{m.insert("encryption".into(),json!(n.encryption));}
 if !n.reality_pk.is_empty(){m.insert("reality-opts".into(),json!({"public-key":n.reality_pk,"short-id":n.reality_sid}));}
 if !n.flow.is_empty()&&n.typ=="vless"{m.insert("flow".into(),json!(n.flow));}
 Value::Object(m)
}
pub fn singbox_outbound(n:&Node)->Value{
 let mut m=Map::new();m.insert("type".into(),json!(n.typ));m.insert("tag".into(),json!(n.name));m.insert("server".into(),json!(n.server));m.insert("server_port".into(),json!(n.port));
 if ["vless","vmess","tuic"].contains(&n.typ.as_str())&&!n.uuid.is_empty(){m.insert("uuid".into(),json!(n.uuid));}
 if ["trojan","ss","hysteria2","tuic"].contains(&n.typ.as_str()){m.insert("password".into(),json!(n.password));}
 if n.typ=="ss"{m.insert("method".into(),json!(n.cipher));}
 if n.typ=="vmess"{m.insert("alter_id".into(),json!(n.alter_id));m.insert("security".into(),json!(n.cipher));}
 if !n.flow.is_empty()&&n.typ=="vless"{m.insert("flow".into(),json!(if n.flow.starts_with("xtls-rprx-vision"){"xtls-rprx-vision"}else{&n.flow}));}
 let needs_tls=n.tls||!n.reality_pk.is_empty()||["trojan","hysteria2","tuic"].contains(&n.typ.as_str());
 if needs_tls{let mut tls=Map::new();tls.insert("enabled".into(),json!(true));
  let mut sn=n.servername.clone();if sn.is_empty()&&!is_ip(&n.server){sn=n.server.clone();}
  if !sn.is_empty(){tls.insert("server_name".into(),json!(sn));}
  let fp=utls_fp(n);if !fp.is_empty(){tls.insert("utls".into(),json!({"enabled":true,"fingerprint":fp}));}
  else if !n.reality_pk.is_empty(){tls.insert("utls".into(),json!({"enabled":true,"fingerprint":"chrome"}));}
  let alpn=tcp_alpn(n);if !alpn.is_empty(){tls.insert("alpn".into(),json!(alpn));}
  if !n.reality_pk.is_empty(){tls.insert("reality".into(),json!({"enabled":true,"public_key":n.reality_pk,"short_id":n.reality_sid}));}
  m.insert("tls".into(),Value::Object(tls));}
 let host=header_host(n);
 match n.network.as_str(){
  "ws"=>{let mut t=Map::new();t.insert("type".into(),json!("ws"));t.insert("path".into(),json!(n.path));if !host.is_empty(){t.insert("headers".into(),json!({"Host":host}));}m.insert("transport".into(),Value::Object(t));}
  "grpc"=>{m.insert("transport".into(),json!({"type":"grpc","service_name":n.service_name}));}
  "httpupgrade"=>{let mut t=Map::new();t.insert("type".into(),json!("httpupgrade"));t.insert("path".into(),json!(n.path));if !host.is_empty(){t.insert("host".into(),json!(host));}m.insert("transport".into(),Value::Object(t));}
  "http"|"h2"=>{let mut t=Map::new();t.insert("type".into(),json!("http"));t.insert("path".into(),json!(n.path));if !host.is_empty(){t.insert("host".into(),json!([host]));}m.insert("transport".into(),Value::Object(t));}
  _=>{}}
 Value::Object(m)
}
fn safe_token(v:&str)->bool{!v.is_empty()&&!v.chars().any(|c|",\n\r".contains(c))}
pub fn surge_config(nodes:&[String])->Option<String>{
 let mut lines=vec!["[Proxy]".to_string()];let mut count=0;
 for link in nodes{let Some(n)=parse_node(link) else{continue};if !["ss","vmess","trojan"].contains(&n.typ.as_str())||!safe_token(&n.server){continue}
  match n.typ.as_str(){"ss"=>{if !safe_token(&n.cipher)||!safe_token(&n.password){continue}count+=1;lines.push(format!("ss-{} = ss, {}, {}, encrypt-method={}, password={}",count,n.server,n.port,n.cipher,n.password));}
  "vmess"=>{if !safe_token(&n.uuid){continue}count+=1;lines.push(format!("vmess-{} = vmess, {}, {}, username={}",count,n.server,n.port,n.uuid));}
  _=>{if !safe_token(&n.password){continue}count+=1;let sni=if n.servername.is_empty(){&n.server}else{&n.servername};lines.push(format!("trojan-{} = trojan, {}, {}, password={}, sni={}",count,n.server,n.port,n.password,sni));}}
  if count>=100{break}}
 if count==0{None}else{Some(lines.join("\n")+"\n")}
}
pub fn quantumultx_config(nodes:&[String])->Option<String>{
 let mut lines=vec![];
 for link in nodes{let Some(n)=parse_node(link) else{continue};if !["ss","vmess","trojan"].contains(&n.typ.as_str())||!safe_token(&n.server){continue}
  let tag=n.name.replace(','," ").replace('\n'," ");
  match n.typ.as_str(){"ss"=>{if !safe_token(&n.cipher)||!safe_token(&n.password){continue}lines.push(format!("shadowsocks={}:{}, method={}, password={}, tag={}",n.server,n.port,n.cipher,n.password,tag));}
  "vmess"=>{if !safe_token(&n.uuid){continue}let mut extra=String::new();if n.network=="ws"{let host=header_host(&n);let host=if host.is_empty(){n.server.clone()}else{host};if safe_token(&host)&&safe_token(&n.path){extra=format!(", obfs=ws, obfs-host={}, obfs-uri={}",host,n.path);}}
    lines.push(format!("vmess={}:{}, method=chacha20-poly1305, password={}{}{}, tag={}",n.server,n.port,n.uuid,extra,if n.tls{", over-tls=true"}else{""},tag));}
  _=>{if !safe_token(&n.password){continue}let sni=if n.servername.is_empty(){n.server.clone()}else{n.servername.clone()};if !safe_token(&sni){continue}
    lines.push(format!("trojan={}:{}, password={}, over-tls=true, tls-host={}, tag={}",n.server,n.port,n.password,sni,tag));}}
  if lines.len()>=100{break}}
 if lines.is_empty(){None}else{Some(lines.join("\n")+"\n")}
}
pub fn select_convertible(links:&[String],pool:&[String],clash:bool,limit:usize)->Vec<Node>{
 let mut sel=vec![];let mut seen=HashSet::new();let mut names=HashSet::new();
 for link in links.iter().chain(pool.iter()){
  if sel.len()>=limit{break}if !seen.insert(link.clone()){continue}
  let Some(mut n)=parse_node(link) else{continue};if n.server.is_empty()||n.port==0{continue}
  if clash{ if !clash_ok(&n){continue} }else if !singbox_ok(&n){continue}
  let base=n.name.clone();let mut suffix=sel.len();
  while names.contains(&n.name){n.name=format!("{}-{}",base,suffix);suffix+=1;}
  names.insert(n.name.clone());sel.push(n);
 }sel
}

// Python ipaddress.is_global semantics (incl. its multicast-is-global quirk),
// which probe() must match: nodes resolving to non-global addresses are
// rejected, never connected to or published.
pub fn is_global_ip(ip:IpAddr)->bool{
 fn in_cidr4(v:u32,net:u32,bits:u32)->bool{let m=if bits==0{0}else{u32::MAX<<(32-bits)};(v&m)==(net&m)}
 fn in_cidr6(v:u128,net:u128,bits:u32)->bool{let m=if bits==0{0}else{u128::MAX<<(128-bits)};(v&m)==(net&m)}
 match ip{
  IpAddr::V4(v)=>{
   let x=u32::from(v);
   const DENY:[(u32,u32);14]=[
    (0x00000000,8),(0x0a000000,8),(0x64400000,10),(0x7f000000,8),
    (0xa9fe0000,16),(0xac100000,12),(0xc0000000,29),(0xc0000200,24),
    (0xc0586300,24),(0xc0a80000,16),(0xc6120000,15),(0xc6336400,24),
    (0xcb007100,24),(0xf0000000,4)];
   x==0xc0000009||x==0xc000000a||!DENY.iter().any(|(n,b)|in_cidr4(x,*n,*b))
  }
  IpAddr::V6(v)=>{
   if let Some(v4)=v.to_ipv4_mapped(){return is_global_ip(IpAddr::V4(v4));}
   let x=u128::from(v);
   const DENY:[(u128,u32);7]=[
    (0,128),(1,128),(0x0100_0000_0000_0000_0000_0000_0000_0000,64),
    (0x2001_0db8_0000_0000_0000_0000_0000_0000,32),
    (0xfc00_0000_0000_0000_0000_0000_0000_0000,7),
    (0xfe80_0000_0000_0000_0000_0000_0000_0000,10),
    (0x2001_0000_0000_0000_0000_0000_0000_0000,32)];
   // 2001::/32 Teredo: Python is_global is False for the /32 except
   // 2001:1::1 and 2001:1::2 anycast; keep the simple deny.
   x==0x2001_0001_0000_0000_0000_0000_0000_0001||x==0x2001_0001_0000_0000_0000_0000_0000_0002||!DENY.iter().any(|(n,b)|in_cidr6(x,*n,*b))
  }
 }
}
pub fn resolve_timeout(host:&str,port:u16)->Option<Vec<std::net::SocketAddr>>{
 let secs=std::env::var("DNS_TIMEOUT").ok().and_then(|v|v.parse::<f64>().ok()).filter(|v|v.is_finite()&&*v>0.0).unwrap_or(5.0);
 let target=format!("{}:{}",host,port);
 let (tx,rx)=std::sync::mpsc::channel();
 std::thread::spawn(move||{let _=tx.send(target.to_socket_addrs().map(|a|a.collect::<Vec<_>>()));});
 match rx.recv_timeout(Duration::from_secs_f64(secs)){Ok(Ok(v))=>Some(v),_=>None}
}
// probe
pub fn probe(link:&str,check:bool,attempts:usize,timeout:Duration)->(bool,Option<String>,Option<f64>,Option<String>){
 let Some((host,port))=host_port(link) else{return (false,None,None,Some("Invalid node format".into()))};
 if host.is_empty()||port==0{return (false,None,None,Some("Invalid host or port".into()))}
 let addrs:Vec<_>=match resolve_timeout(&host,port){Some(a)=>a,None=>return (false,None,None,Some("DNS failed".into()))};
 let mut cands=vec![];let mut seen=HashSet::new();
 let mut sorted=addrs;sorted.sort_by_key(|a|!a.is_ipv4());
 for a in sorted{let ip=a.ip();if !seen.insert(ip){continue}
   let global=is_global_ip(ip);
   if !global{continue}cands.push(a);if cands.len()>=3{break}}
 if cands.is_empty(){return (false,None,None,Some("Invalid IP address".into()))}
 if UDP_PROTOS.iter().any(|p|link.starts_with(p))||!check{return (true,Some(cands[0].ip().to_string()),None,None)}
 for cand in &cands{
  let mut ms=vec![];
  for _ in 0..attempts.max(1){let start=Instant::now();match TcpStream::connect_timeout(cand,timeout){Ok(_)=>ms.push(start.elapsed().as_secs_f64()*1000.0),Err(_)=>{if ms.is_empty(){break}}}}
  if !ms.is_empty(){ms.sort_by(|a,b|a.partial_cmp(b).unwrap());let med=if ms.len()%2==1{ms[ms.len()/2]}else{(ms[ms.len()/2-1]+ms[ms.len()/2])/2.0};return (true,Some(cand.ip().to_string()),Some(med),None)}
 }
 (false,Some(cands[0].ip().to_string()),None,Some("TCP connection failed".into()))
}
pub type CountryMap=BTreeMap<String,Vec<String>>;
