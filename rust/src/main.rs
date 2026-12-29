use mysub::*;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use std::path::Path;
use std::time::Duration;

fn env_i(k:&str,d:i64)->i64{std::env::var(k).ok().and_then(|v|v.parse().ok()).unwrap_or(d)}
fn env_f(k:&str,d:f64)->f64{std::env::var(k).ok().and_then(|v|v.parse().ok()).unwrap_or(d)}
fn write(path:&str,content:&str){if let Some(p)=Path::new(path).parent(){if !p.as_os_str().is_empty(){std::fs::create_dir_all(p).unwrap();}}std::fs::write(path,content).unwrap();}
fn write_sub(path:&str,nodes:&[String]){write(path,&b64e(&nodes.join("\n")));}


fn py_json(v:&Value)->String{ // Python json.dumps separators (', ', ': ')
 let s=v.to_string();let mut o=String::new();let mut in_str=false;let mut esc=false;
 for c in s.chars(){if in_str{o.push(c);if esc{esc=false}else if c=='\\'{esc=true}else if c=='"'{in_str=false}continue}
  match c{'"'=>{in_str=true;o.push(c)}':'=>o.push_str(": "),','=>o.push_str(", "),_=>o.push(c)}}o}
fn py_json_indent1(v:&Value)->String{
 fn rec(v:&Value,ind:usize)->String{match v{
  Value::Object(m)=>{if m.is_empty(){return "{}".into()}let pad=" ".repeat(ind+1);let close=" ".repeat(ind);
   format!("{{\n{}\n{}}}",m.iter().map(|(k,val)|format!("{}\"{}\": {}",pad,k,rec(val,ind+1))).collect::<Vec<_>>().join(",\n"),close)}
  Value::Array(a)=>{if a.is_empty(){return "[]".into()}let pad=" ".repeat(ind+1);let close=" ".repeat(ind);
   format!("[\n{}\n{}]",a.iter().map(|x|format!("{}{}",pad,rec(x,ind+1))).collect::<Vec<_>>().join(",\n"),close)}
  _=>py_json(v)}}
 rec(v,0)}

fn write_clash_singbox(links:&[String],pool:&[String],top_n:usize){
 let limit=if !pool.is_empty(){links.len().max(top_n)}else{if links.is_empty(){top_n}else{links.len()}};
 let clash=select_convertible(links,pool,true,limit);
 let sing=select_convertible(links,pool,false,limit);
 let proxies:Vec<Value>=clash.iter().map(clash_proxy).collect();
 let names:Vec<Value>=proxies.iter().map(|p|p["name"].clone()).collect();
 let mut lines=vec!["proxies:".to_string()];
 for p in &proxies{lines.push(format!("  - {}",py_json(p)));}
 lines.push("proxy-groups:".into());
 lines.push(format!("  - {{name: AUTO, type: url-test, url: 'https://www.gstatic.com/generate_204', interval: 300, proxies: {}}}",py_json(&Value::Array(names))));
 lines.push("rules:".into());lines.push("  - MATCH,AUTO".into());
 write("clash.yaml",&(lines.join("\n")+"\n"));
 let outbounds:Vec<Value>=sing.iter().map(singbox_outbound).collect();
 let tags:Vec<Value>=outbounds.iter().map(|o|o["tag"].clone()).collect();
 let mut obs=vec![json!({"type":"urltest","tag":"AUTO","outbounds":tags,"url":"https://www.gstatic.com/generate_204","interval":"5m"})];
 obs.extend(outbounds);obs.push(json!({"type":"direct","tag":"direct"}));
 let cfg=json!({"outbounds":obs,"route":{"final":"AUTO"}});
 write("singbox.json",&py_json_indent1(&cfg));
 println!("clash/singbox: {}/{} nodes",clash.len(),sing.len());
}
fn write_sub_bundle(all:&[String],top:&[String]){
 let _=std::fs::remove_dir_all("sub");let _=std::fs::remove_file("sub");
 std::fs::create_dir_all("sub/country").unwrap();
 write("sub/sub.txt",&(all.join("\n")+"\n"));write_sub("sub/base64.txt",all);write("sub/mixed.txt",&(all.join("\n")+"\n"));
 for f in ["clash.yaml","singbox.json"]{if let Ok(c)=std::fs::read_to_string(f){if !c.is_empty(){write(&format!("sub/{}",f),&c);}}}
 let protos:[(&str,&[&str]);9]=[("hysteria2",&["hysteria2://","hy2://"]),("tuic",&["tuic://"]),("wireguard",&["wireguard://","wg://"]),("xray",&["vless://","vmess://"]),("ss",&["ss://"]),("vmess",&["vmess://"]),("vless",&["vless://"]),("trojan",&["trojan://"]),("ssr",&["ssr://"])];
 for (name,prefixes) in protos{let sel:Vec<String>=all.iter().filter(|n|prefixes.iter().any(|p|n.starts_with(p))).cloned().collect();if !sel.is_empty(){write_sub(&format!("sub/{}.txt",name),&sel);}}
 write("sub/nodes.json",&py_json(&json!(all)));
 write("sub/manifest.json",&py_json(&json!({"count":all.len(),"top":top.len()})));
 let mut csv="link\r\n".to_string();for n in all{if n.chars().any(|c|",\"\r\n".contains(c)){csv.push_str(&format!("\"{}\"\r\n",n.replace('"',"\"\"")));}else{csv.push_str(&format!("{}\r\n",n));}}
 write("sub/nodes.csv",&csv);
 write("sub/health.json",&format!("{}\n",py_json(&json!({"publishable":all.len()}))));
 write("sub/all.txt",&(all.join("\n")+"\n"));write_sub("sub/shadowrocket.txt",all);
 if let Some(q)=quantumultx_config(all){write("sub/quantumultx.txt",&q);}
 if let Some(s)=surge_config(all){write("sub/surge.conf",&s);}
 if let Ok(rd)=std::fs::read_dir("country"){let mut files:Vec<_>=rd.flatten().collect();files.sort_by_key(|e|e.file_name());
  for e in files{let name=e.file_name().to_string_lossy().to_string();
   if name.len()==6&&name.ends_with(".txt")&&name[..2].chars().all(|c|c.is_ascii_uppercase()){
     if let Ok(c)=std::fs::read_to_string(e.path()){if !c.is_empty(){write(&format!("sub/country/{}",name),&c);}}}}}
}
fn b64_lines(path:&str)->Result<Vec<String>,String>{let raw=std::fs::read_to_string(path).map_err(|e|e.to_string())?;let d=b64d(raw.trim()).ok_or("b64")?;Ok(d.lines().filter(|l|!l.trim().is_empty()).map(|s|s.to_string()).collect())}
fn verify(expected:usize,expected_top:usize)->Result<(),String>{
 let mut errs=vec![];
 let nodes=std::fs::read_to_string("nodes.txt").unwrap_or_default().lines().filter(|l|!l.trim().is_empty()).count();
 if nodes!=expected{errs.push(format!("nodes {}!={}",nodes,expected));}
 match b64_lines("sub/base64.txt"){Ok(v) if v.len()==expected=>{},Ok(v)=>errs.push(format!("base64 {}",v.len())),Err(e)=>errs.push(e)}
 match b64_lines("top100.txt"){Ok(v) if v.len()==expected_top=>{},Ok(v)=>errs.push(format!("top {}",v.len())),Err(e)=>errs.push(e)}
 match std::fs::read_to_string("singbox.json").ok().and_then(|s|serde_json::from_str::<Value>(&s).ok()){
  Some(cfg)=>{let obs=cfg["outbounds"].as_array().cloned().unwrap_or_default();let nodes:Vec<_>=obs.iter().filter(|o|!["urltest","direct"].contains(&o["type"].as_str().unwrap_or(""))).collect();
   if nodes.is_empty()||nodes.len()>expected_top{errs.push(format!("singbox {}",nodes.len()));}
   let mut tags=HashSet::new();for o in &nodes{if !tags.insert(o["tag"].as_str().unwrap_or("")){errs.push("dup tag".into());}
     if let Some(t)=o.get("transport"){if !["ws","grpc","httpupgrade","http"].contains(&t["type"].as_str().unwrap_or("")){errs.push("bad transport".into());}}
     if o["tls"]["reality"]["enabled"]==json!(true)&&o["tls"].get("utls").is_none(){errs.push("reality no utls".into());}}}
  None=>errs.push("singbox parse".into())}
 match std::fs::read_to_string("clash.yaml"){Ok(c)=>{let lines:Vec<_>=c.lines().collect();if lines.first()!=Some(&"proxies:"){errs.push("clash head".into());}
   if !lines.iter().any(|l|*l=="proxy-groups:"){errs.push("clash groups".into());}
   let body:Vec<_>=lines.iter().take_while(|l|**l!="proxy-groups:").collect();
   let proxies=body.iter().filter(|l|l.starts_with("  - {")).count();if proxies==0||proxies>expected_top{errs.push(format!("clash {}",proxies));}
   for l in body.iter().filter(|l|l.starts_with("  - {")){if serde_json::from_str::<Value>(&l.trim()[2..]).is_err(){errs.push("clash json".into());break}}}
  Err(e)=>errs.push(e.to_string())}
 if std::fs::read_to_string("nodes.txt").unwrap_or_default().lines().any(|l|is_insecure_link(l.trim())){errs.push("insecure published".into());}
 match std::fs::read_to_string("sub/manifest.json").ok().and_then(|t|serde_json::from_str::<Value>(&t).ok()){
  Some(m)=>{if m["count"].as_u64()!=Some(expected as u64)||m["top"].as_u64()!=Some(expected_top as u64){errs.push("manifest count".into());}}
  None=>errs.push("manifest parse".into())}
 match std::fs::read_to_string("sub/nodes.json").ok().and_then(|t|serde_json::from_str::<Value>(&t).ok()){
  Some(Value::Array(a))=>{if a.len()!=expected{errs.push("nodes.json count".into());}}
  _=>errs.push("nodes.json parse".into())}
 {
  let mut cc_files=0;
  if let Ok(rd)=std::fs::read_dir("country"){
   for e in rd.flatten(){
    let name=e.file_name().to_string_lossy().to_string();
    if name.len()==6&&name.ends_with(".txt")&&name[..2].chars().all(|c|c.is_ascii_uppercase()){
     cc_files+=1;
     match std::fs::read_to_string(e.path()){Ok(c)=>{
       let compact:String=c.chars().filter(|ch|!ch.is_whitespace()).collect();
       use base64::Engine as _;
       if compact.is_empty()||base64::engine::general_purpose::STANDARD.decode(&compact).is_err(){errs.push(format!("country {} b64",name));}
      }Err(_)=>errs.push(format!("country {} read",name))}
    }
   }
  }
  if cc_files==0{errs.push("no country files".into());}
 }
 if errs.is_empty(){println!("Verified outputs: {} nodes, {} top",expected,expected_top);Ok(())}else{Err(errs.join("; "))}
}
// Python urllib honors *_PROXY env vars; ureq does not by default. Mirror
// that so the binary works behind a proxy (no-op on GitHub Actions).
fn agent(timeout:u64)->ureq::Agent{
 let mut b=ureq::AgentBuilder::new().timeout(Duration::from_secs(timeout));
 for k in ["HTTPS_PROXY","https_proxy","ALL_PROXY","all_proxy","HTTP_PROXY","http_proxy"]{
  if let Ok(v)=std::env::var(k){
   if let Ok(proxy)=ureq::Proxy::new(v){b=b.proxy(proxy);break;}
  }
 }
 b.build()
}
fn fetch_once(url:&str,timeout:u64)->(String,u16,Option<String>){
 match agent(timeout).get(url).set("User-Agent","Mozilla/5.0 (compatible; PublicSubscriptionCollector/1.0)").set("Accept","*/*").call(){
  Ok(r)=>{let status=r.status();let mut buf=Vec::new();match r.into_reader().take(10*1024*1024).read_to_end(&mut buf){Ok(_)=>(String::from_utf8_lossy(&buf).trim().to_string(),status,None),Err(e)=>(String::new(),0,Some(e.to_string()))}}
  Err(ureq::Error::Status(code,_))=>(String::new(),code,Some(format!("HTTP {}",code))),
  Err(e)=>(String::new(),0,Some(e.to_string()))}
}
// Parity with update.py fetch(): 3 attempts, sleep 2s/4s, retry transient
// network errors and 5xx/429 only; other 4xx returns immediately.
fn fetch(url:&str,timeout:u64)->(String,u16,Option<String>){
 if !url.starts_with("https://"){return (String::new(),0,Some("https only".into()))}
 let mut last=(String::new(),0,Some("unknown".to_string()));
 for attempt in 0..3{
  if attempt>0{std::thread::sleep(Duration::from_secs(2*attempt));}
  let r=fetch_once(url,timeout);
  if r.2.is_none(){return r;}
  let retryable=r.1==0||r.1>=500||r.1==429;
  last=r;
  if !retryable{return last;}
 }
 last
}
fn load_geo()->Option<maxminddb::Reader<Vec<u8>>>{
 let path=std::env::var("GEO_DB").unwrap_or_else(|_|"geo.mmdb".into());
 // Parity with update.py verify_geo_checksum(): manifest retried 3x; if
 // unreachable but a >1MB workflow-downloaded DB exists, use it with a
 // warning; checksum mismatch against a reachable manifest is rejected.
 let mut manifest:Option<Value>=None;
 for attempt in 0..3{
  if attempt>0{std::thread::sleep(Duration::from_secs(2*attempt));}
  if let Ok(r)=agent(20).get("https://ipinfo.zip/download/manifest.json").set("User-Agent","MySub/1.0").call(){
   if let Ok(v)=r.into_json::<Value>(){manifest=Some(v);break;}
  }
 }
 let Some(manifest)=manifest else{
  let size=std::fs::metadata(&path).map(|m|m.len()).unwrap_or(0);
  if size>1_000_000{
   eprintln!("[WARNING] GeoIP manifest unreachable; using workflow-downloaded DB without checksum");
   return maxminddb::Reader::open_readfile(&path).ok();
  }
  return None;
 };
 let expected=manifest["files"]["country.mmdb"]["sha256"].as_str()?.to_string();
 let data=std::fs::read(&path).unwrap_or_default();
 let hash=format!("{:x}",Sha256::digest(&data));
 if hash!=expected{
  let mut buf:Option<Vec<u8>>=None;
  for attempt in 0..3{
   if attempt>0{std::thread::sleep(Duration::from_secs(2*attempt));}
   if let Ok(r)=agent(60).get("https://ipinfo.zip/download/country.mmdb").set("User-Agent","MySub/1.0").call(){
    let mut b=Vec::new();
    if r.into_reader().read_to_end(&mut b).is_ok(){buf=Some(b);break;}
   }
  }
  let buf=buf?;
  if format!("{:x}",Sha256::digest(&buf))!=expected{eprintln!("[WARNING] GeoIP checksum mismatch - rejected");return None}
  std::fs::write(&path,&buf).ok()?;
 }
 println!("GeoIP verified sha256 {}...", &expected[..12]);
 maxminddb::Reader::open_readfile(&path).ok()
}
fn country_of(geo:&maxminddb::Reader<Vec<u8>>,ip:&str)->(String,String){
 let Ok(addr)=ip.parse::<std::net::IpAddr>() else{return ("XX".into(),"Unknown".into())};
 let Ok(Some(rec))=geo.lookup::<Option<Value>>(addr) else{return ("XX".into(),"Unknown".into())};
 let mut code=rec["country_code"].as_str().map(|s|s.to_string());
 let mut name=rec["country"].as_str().map(|s|s.to_string());
 if let Some(obj)=rec["country"].as_object(){code=code.or_else(||obj["iso_code"].as_str().map(|s|s.into()));name=name.or_else(||obj["names"]["en"].as_str().map(|s|s.into()));}
 if code.is_none(){if let Some(obj)=rec["registered_country"].as_object(){code=obj["iso_code"].as_str().map(|s|s.into());name=name.or_else(||obj["names"]["en"].as_str().map(|s|s.into()));}}
 let code=match code{Some(c) if c.len()==2&&c.chars().all(|x|x.is_ascii_alphabetic())=>c.to_uppercase(),_=>"XX".into()};
 (code,name.filter(|n|!n.trim().is_empty()).unwrap_or_else(||"Unknown".into()))
}
fn emit_local(){
 let nodes:Vec<String>=std::fs::read_to_string("nodes.txt").unwrap_or_else(|_|{eprintln!("[ERROR] nodes.txt not found");std::process::exit(1)}).lines().map(|l|l.trim().to_string()).filter(|l|!l.is_empty()).collect();
 if nodes.is_empty(){eprintln!("[ERROR] nodes.txt is empty");std::process::exit(1)}
 let top_n=env_i("TOP_N",100) as usize;
 let mut top=vec![];
 if let Ok(raw)=std::fs::read_to_string("top100.txt"){let raw=raw.trim().to_string();let decoded=if !raw.contains("://"){b64d(&raw).unwrap_or_default()}else{raw};top=decoded.lines().map(|l|l.trim().to_string()).filter(|l|!l.is_empty()).collect();}
 if top.is_empty(){top=nodes.iter().take(top_n).cloned().collect();}
 write_clash_singbox(&top,&nodes,top_n);write_sub_bundle(&nodes,&top);
 println!("emit-local: {} nodes, {} ranked",nodes.len(),top.len());
}
fn main(){
 if std::env::args().nth(1).as_deref()==Some("--emit-local"){emit_local();return;}
 let check=std::env::var("CHECK").map(|v|v=="1").unwrap_or(true);
 let max_per=env_i("MAX_PER_COUNTRY",100) as usize;let max_total=env_i("MAX_TOTAL",2000) as usize;
 let top_n=env_i("TOP_N",100) as usize;let attempts=env_i("PING_ATTEMPTS",3) as usize;
 let ping_timeout=Duration::from_secs_f64(env_f("PING_TIMEOUT",4.0));
 let workers=env_i("MAX_WORKERS",100) as usize;let source_timeout=env_i("SOURCE_TIMEOUT",30) as u64;
 let urls:Vec<String>=std::fs::read_to_string("sources.txt").unwrap_or_else(|_|{eprintln!("[ERROR] sources.txt not found");std::process::exit(1)})
   .lines().map(|l|l.trim().to_string()).filter(|l|!l.is_empty()&&!l.starts_with('#')).collect();
 if urls.is_empty(){eprintln!("[ERROR] No source URLs");std::process::exit(1)}
 let Some(geo)=load_geo() else{eprintln!("GeoIP unavailable. Previous outputs preserved.");std::process::exit(1)};
 // collect
 let mut seen=HashSet::new();let mut nodes=vec![];let (mut working,mut empty,mut failed)=(0,0,0);
 println!("\n========== SOURCE HEALTH ==========");
 for url in &urls{let (content,status,err)=fetch(url,source_timeout);
  if let Some(e)=err{failed+=1;println!("[FAILED] HTTP {} | {}\n         Reason: {}",status,url,e);continue}
  let extracted=extract(&content);
  if extracted.is_empty(){empty+=1;println!("[EMPTY]  HTTP {} | {}",status,url);continue}
  working+=1;let mut new=0;
  for link in &extracted{if is_insecure_link(link){continue}let key=link.split('#').next().unwrap_or("").to_string();if seen.insert(key){nodes.push(link.clone());new+=1;}}
  println!("[OK] HTTP {} | {} links | {} new | {}",status,extracted.len(),new,url);}
 println!("Working {} Empty {} Failed {} Unique {}",working,empty,failed,nodes.len());
 if nodes.is_empty(){eprintln!("No nodes. Previous preserved.");std::process::exit(1)}
 // probe parallel chunks
 let mut results=vec![None;nodes.len()];
 let chunk=(nodes.len()+workers-1)/workers.max(1);
 std::thread::scope(|s|{let mut handles=vec![];
  for (ci,part) in nodes.chunks(chunk).enumerate(){handles.push(s.spawn(move||part.iter().map(|l|probe(l,check,attempts,ping_timeout)).collect::<Vec<_>>()));let _=ci;}
  let mut idx=0;for h in handles{for r in h.join().unwrap(){results[idx]=Some(r);idx+=1;}}});
 #[derive(Clone)]struct Item{link:String,proto:String,latency:Option<f64>}
 let mut by_cc:BTreeMap<String,Vec<Item>>=BTreeMap::new();let mut names:HashMap<String,String>=HashMap::new();
 let mut seen_ep=HashSet::new();let (mut healthy,mut measured,mut failed_n,mut udp,mut dups,mut cdn)=(0,0,0,0,0,0);
 for (link,res) in nodes.iter().zip(results.iter()){let (ok,ip,latency,_)=res.as_ref().unwrap();
  if !ok{failed_n+=1;continue}
  let key=dedupe_key(link);let proto=key.split('|').next().unwrap_or("").to_string();
  if !seen_ep.insert(key){dups+=1;continue}
  healthy+=1;if latency.is_some(){measured+=1}else{udp+=1}
  if is_cdn_link(link){cdn+=1;continue}
  let (cc,name)=country_of(&geo,ip.as_deref().unwrap_or(""));names.insert(cc.clone(),name);
  by_cc.entry(cc).or_default().push(Item{link:link.clone(),proto,latency:*latency});}
 println!("passed {} failed {} dup {} measured {} udp {} cdn {} countries {}",healthy,failed_n,dups,measured,udp,cdn,by_cc.len());
 if healthy==0{std::process::exit(1)}
 let proto_names:HashMap<&str,&str>=[("ss","Shadowsocks"),("vmess","VMess"),("vless","VLESS"),("trojan","Trojan"),("hysteria2","Hysteria2"),("hy2","Hysteria2"),("tuic","TUIC")].into_iter().collect();
 let mut per_country:BTreeMap<String,Vec<String>>=BTreeMap::new();
 let mut pool:Vec<(Option<f64>,String)>=vec![];
 #[derive(Clone)]struct Ranked{link:String,latency:f64,cc:String,proto:String}
 let mut ranked:Vec<Ranked>=vec![];
 for (cc,mut items) in by_cc{items.sort_by(|a,b|a.latency.is_none().cmp(&b.latency.is_none()).then(a.latency.unwrap_or(f64::INFINITY).partial_cmp(&b.latency.unwrap_or(f64::INFINITY)).unwrap()));
  items.truncate(max_per);let mut tagged=vec![];
  for (i,item) in items.iter().enumerate(){let proto=proto_names.get(item.proto.as_str()).copied().unwrap_or(&item.proto).to_string();
   let label=item.latency.map(|l|format!("{:.1}ms",l)).unwrap_or_else(||"UDP".into());
   let name=format!("{} {}-{:03} {} {}",flag(&cc),cc,i+1,proto,label);
   let t=rename(&item.link,&name);tagged.push(t.clone());pool.push((item.latency,t.clone()));
   if let Some(l)=item.latency{ranked.push(Ranked{link:t,latency:l,cc:cc.clone(),proto});}}
  per_country.insert(cc,tagged);}
 pool.sort_by(|a,b|a.0.is_none().cmp(&b.0.is_none()).then(a.0.unwrap_or(f64::INFINITY).partial_cmp(&b.0.unwrap_or(f64::INFINITY)).unwrap()));
 let ordered:Vec<String>=pool.iter().map(|x|x.1.clone()).collect();
 let all_nodes=if max_total>0&&ordered.len()>max_total{
   let mut reserved=vec![];let mut rset=HashSet::new();
   for (cc,list) in &per_country{if cc.len()==2&&cc.chars().all(|c|c.is_ascii_uppercase()){if let Some(f)=list.first(){if rset.insert(f.clone()){reserved.push(f.clone());}}}}
   let remaining:Vec<_>=ordered.iter().filter(|l|!rset.contains(*l)).cloned().collect();
   let budget=max_total.saturating_sub(reserved.len());let mut all=reserved;all.extend(remaining.into_iter().take(budget));all
 }else{ordered};
 ranked.sort_by(|a,b|a.latency.partial_cmp(&b.latency).unwrap());
 let top_nodes:Vec<Ranked>=ranked.iter().take(top_n).cloned().collect();
 // guards
 let previous=std::fs::read_to_string("nodes.txt").map(|c|c.lines().filter(|l|!l.trim().is_empty()).count()).unwrap_or(0);
 let mut floors:Vec<String>=vec![];
 if all_nodes.len()<(env_i("MIN_NODES",500) as usize){floors.push("min nodes".into());}
 if previous>0&&(all_nodes.len() as f64)<env_f("MIN_PREVIOUS_RATIO",0.5)*previous as f64{floors.push("previous ratio".into());}
 if top_nodes.len()<top_n.min(env_i("MIN_TOP_NODES",50) as usize){floors.push("top".into());}
 if (working as f64)<env_f("MIN_SOURCE_RATIO",0.5)*urls.len() as f64{floors.push("sources".into());}
 if !floors.is_empty(){eprintln!("Publish guard: {:?}, preserving previous",floors);std::process::exit(1)}
 let publishable:BTreeMap<_,_>=per_country.iter().filter(|(cc,v)|cc.len()==2&&cc.chars().all(|c|c.is_ascii_uppercase())&&!v.is_empty()).collect();
 if publishable.is_empty(){eprintln!("Publish guard: no ISO countries");std::process::exit(1)}
 std::fs::create_dir_all("country").unwrap();
 if let Ok(rd)=std::fs::read_dir("country"){for e in rd.flatten(){let _=std::fs::remove_file(e.path());}}
 write("nodes.txt",&(all_nodes.join("\n")+"\n"));
 for (cc,list) in &publishable{write_sub(&format!("country/{}.txt",cc),list);}
 let top_links:Vec<String>=top_nodes.iter().map(|x|x.link.clone()).collect();
 write_sub("top100.txt",&top_links);
 write_clash_singbox(&top_links,&ranked.iter().map(|x|x.link.clone()).collect::<Vec<_>>(),top_n);
 write_sub_bundle(&all_nodes,&top_links);
 if let Err(e)=verify(all_nodes.len(),top_nodes.len()){eprintln!("[ERROR] verification: {}",e);std::process::exit(1)}
 let mut report=vec![format!("# Top {} Lowest GitHub-Measured TCP Latency",top_n),"".into(),"> TCP connection latency measured from GitHub Actions.".into(),"> This is not Myanmar ISP latency or ICMP ping.".into(),"> A few milliseconds in a far country is the time to a nearby address, not the speed from that country.".into(),"".into(),format!("Total ranked nodes: {}",top_nodes.len()),"".into(),"| Rank | Country | Protocol | Latency (ms) |".into(),"| ---: | --- | --- | ---: |".into()];
 for (i,item) in top_nodes.iter().enumerate(){report.push(format!("| {} | {} {} | {} | {:.2} |",i+1,flag(&item.cc),item.cc,item.proto,item.latency));}
 write("TOP100.md",&(report.join("\n")+"\n"));
 let repo=std::env::var("GITHUB_REPOSITORY").unwrap_or_else(|_|"ath1t/mysub".into());
 let branch=std::env::var("GITHUB_REF_NAME").unwrap_or_else(|_|"main".into());
 let base=format!("https://raw.githubusercontent.com/{}/{}",repo,branch);
 let mut rows=vec!["# Subscription links".into(),"".into(),format!("All nodes (Base64): `{}/sub/base64.txt`",base),"".into(),format!("Clash (Top {} subset): `{}/clash.yaml`",top_n,base),"".into(),format!("sing-box (Top {} subset): `{}/singbox.json`",top_n,base),"".into(),format!("Top {} lowest GitHub-measured TCP latency: `{}/top100.txt`",top_n,base),"".into(),"## Country subscriptions".into(),"".into(),"Country is the GeoIP country of each node's ingress IP, not a".into(),"guaranteed exit location. Each country list is capped at".into(),format!("{} nodes (lowest GitHub-measured TCP latency first).",max_per),"".into(),"| Country | Nodes | Subscription link |".into(),"| --- | ---: | --- |".into()];
 let mut sorted:Vec<_>=per_country.iter().collect();sorted.sort_by_key(|(_,v)|std::cmp::Reverse(v.len()));
 for (cc,list) in sorted{if cc.len()!=2||!cc.chars().all(|c|c.is_ascii_uppercase()){continue}
  rows.push(format!("| {} {} ({}) | {} | `{}/country/{}.txt` |",flag(cc),names.get(cc).map(|s|s.as_str()).unwrap_or("Unknown"),cc,list.len(),base,cc));}
 rows.extend(["".into(),"## Latency ranking".into(),"".into(),"[View TOP 100 report](TOP100.md)".into(),"".into(),"## Source health".into(),"".into(),format!("- Working: {}",working),format!("- Empty: {}",empty),format!("- Failed: {}",failed),"".into()]);
 write("COUNTRIES.md",&rows.join("\n"));
 println!("[OK] {} nodes, {} top, {} countries",all_nodes.len(),top_nodes.len(),publishable.len());
}
