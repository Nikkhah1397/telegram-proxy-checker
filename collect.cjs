const fs=require('node:fs');
const {spawnSync}=require('node:child_process');
const P={setProperty:()=>{}};
const Utilities={base64DecodeWebSafe:s=>Array.from(Buffer.from(s,'base64url'))};
function fetchOne(url){
  const r=spawnSync('curl',['--silent','--show-error','--location','--max-redirs','3','--proto','=https','--proto-redir','=https','--connect-timeout','4','--max-time','12','--max-filesize','4000000','--write-out','\n%{http_code}',url],{encoding:'utf8',maxBuffer:5000000});
  if(r.status!==0)throw Error('fetch failed');
  const i=r.stdout.lastIndexOf('\n');
  return {getResponseCode:()=>Number(r.stdout.slice(i+1)),getContentText:()=>r.stdout.slice(0,i)};
}
const UrlFetchApp={fetch:fetchOne,fetchAll:batch=>batch.map(x=>{try{return fetchOne(x.url)}catch(e){return {getResponseCode:()=>0,getContentText:()=>''}}})};
const RAW = 'https://raw.githubusercontent.com/';
const SOURCES = [
  {name:'Monosans', url:RAW+'monosans/proxy-list/main/proxies/socks5.txt', weight:4},
  {name:'Proxmint', url:RAW+'proxmint/free-proxy-list/main/proxies/socks5.txt', weight:4},
  {name:'Maximilianfeix', url:RAW+'maximilianfeix/free-proxy-list/main/socks5.txt', weight:4},
  {name:'ProxyScrape', url:RAW+'ProxyScrape/free-proxy-list/main/proxies/protocols/socks5/data.txt', weight:3},
  {name:'Proxifly', url:RAW+'proxifly/free-proxy-list/main/proxies/protocols/socks5/data.txt', weight:3},
  {name:'Dahono', url:RAW+'Dahono-com/free-proxy-list/main/proxies/socks5.txt', weight:3},
  {name:'Roosterkid', url:RAW+'roosterkid/openproxylist/main/SOCKS5_RAW.txt', weight:3},
  {name:'Hookzof', url:RAW+'hookzof/socks5_list/master/proxy.txt', weight:2},
  {name:'TheSpeedX', url:RAW+'TheSpeedX/PROXY-List/master/socks5.txt', weight:1},
  {name:'MMPX12', url:RAW+'mmpx12/proxy-list/master/socks5.txt', weight:1},
  {name:'FusionProxies', url:RAW+'FusionProxies/free-proxy-list/main/proxies/socks5.txt', weight:1},
  {name:'Zaeem20', url:RAW+'Zaeem20/FREE_PROXIES_LIST/master/socks5.txt', weight:1},
  {name:'Zloi-user', url:RAW+'zloi-user/hideip.me/main/socks5.txt', format:'countrySuffix', weight:1},
  {name:'Rdavydov', url:RAW+'rdavydov/proxy-list/main/proxies/socks5.txt', weight:1},
  {name:'Vakhov', url:RAW+'vakhov/fresh-proxy-list/master/socks5.txt', weight:1},
  {name:'Jetkai', url:RAW+'jetkai/proxy-list/main/online-proxies/txt/proxies-socks5.txt', weight:1},
  {name:'SevenworksDev', url:RAW+'SevenworksDev/proxy-list/main/proxies/socks5.txt', weight:1},
  {name:'ALIILAPRO', url:RAW+'ALIILAPRO/Proxy/main/socks5.txt', weight:1},
  {name:'ErcinDedeoglu', url:RAW+'ErcinDedeoglu/proxies/main/proxies/socks5.txt', weight:1},
  {name:'TuanMinPay', url:RAW+'TuanMinPay/live-proxy/master/socks5.txt', weight:1},
  {name:'Zevtyardt', url:RAW+'zevtyardt/proxy-list/main/socks5.txt', weight:1},
  {name:'FosterG4', url:RAW+'FosterG4/proxy-list/main/socks5.txt', weight:1},
  {name:'Gproxynet', url:RAW+'gproxynet/free-proxy-list/main/socks5.txt', weight:1},
  {name:'OpenProxyList API', url:'https://api.openproxylist.xyz/socks5.txt', weight:1},
  {name:'ProxySpace', url:'https://proxyspace.pro/socks5.txt', weight:1},
  {name:'Geonode', url:'https://proxylist.geonode.com/api/proxy-list?limit=500&page=1&sort_by=lastChecked&sort_type=desc&protocols=socks5', format:'geonode', weight:1}
];

const WEB_SOURCES = [
  {name:'TeleWebProxy',url:'https://telwebproxy.com/proksi-server-telegram/'},
  {name:'Freedom Checker',url:'https://freedomchecker.ateo.digital/en/proxy/'},
  {name:'WebProxys',url:'https://t.me/s/WebProxys',channel:true},
  {name:'MTPProxy',url:'https://t.me/s/mtpproxy',channel:true},
  {name:'WBNet',url:'https://t.me/s/WBNet',channel:true},
  {name:'MTPro XYZ channel',url:'https://t.me/s/mtpro_xyz',channel:true},
  // Candidate endpoints: may need JavaScript or may not publish complete links.
  {name:'MTPro XYZ web list',url:'https://mtpro.xyz/webproxy'},
  {name:'WebProTG',url:'https://webprotg.com/'}
];

function normalizeProxy(value, countrySuffix) {
  let text = String(value).trim().replace(/^socks5h?:\/\//i,'');
  if (countrySuffix) text = text.replace(/^(\d{1,3}(?:\.\d{1,3}){3}:\d{1,5}):[^:]+$/, '$1');
  const m = text.match(/^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$/);
  if (!m) return null;
  const ip = m[1].split('.').map(Number), port = Number(m[2]);
  if (ip.some(n=>n>255) || port<1 || port>65535) return null;
  const [a,b,c] = ip;
  if (a===0 || a===10 || a===127 || a>=224 ||
      (a===100 && b>=64 && b<=127) || (a===169 && b===254) ||
      (a===172 && b>=16 && b<=31) || (a===192 && b===168) ||
      (a===192 && b===0 && (c===0 || c===2)) ||
      (a===192 && b===88 && c===99) || (a===198 && (b===18 || b===19)) ||
      (a===198 && b===51 && c===100) || (a===203 && b===0 && c===113)) return null;
  return ip.join('.')+':'+port;
}

function parseSource(source, text) {
  const result = new Set();
  if (source.format==='geonode') {
    const parsed=JSON.parse(text);
    if (!Array.isArray(parsed.data)) throw new Error('Unexpected JSON');
    parsed.data.forEach(row=>{
      if (!Array.isArray(row.protocols) || !row.protocols.some(p=>String(p).toLowerCase()==='socks5')) return;
      const p=normalizeProxy(row.ip+':'+row.port,false);
      if (p) result.add(p);
    });
  } else {
    text.split(/\r?\n/).forEach(line=>{
      const p=normalizeProxy(line,source.format==='countrySuffix');
      if (p) result.add(p);
    });
  }
  return result;
}

function getProxies() {
  const candidates = new Map(), stats=[];
  function consume(source,response) {
    try {
      const code=response.getResponseCode();
      if (code!==200) {stats.push({n:source.name,s:'HTTP '+code,c:0});return;}
      const list=parseSource(source,response.getContentText());
      stats.push({n:source.name,s:list.size?'OK':'EMPTY',c:list.size});
      let i=0;
      list.forEach(proxy=>{
        const x=candidates.get(proxy)||{proxy:proxy,count:0,weight:0,best:0};
        x.count++;
        x.weight=Math.max(x.weight,source.weight||1);
        x.best=Math.max(x.best,1/(1+i/50));
        candidates.set(proxy,x); i++;
      });
    } catch(e) {stats.push({n:source.name,s:'PARSE ERROR',c:0});}
  }
  const opts={muteHttpExceptions:true,followRedirects:true};
  for(let i=0;i<SOURCES.length;i+=8) {
    const batch=SOURCES.slice(i,i+8);
    let responses;
    try {responses=UrlFetchApp.fetchAll(batch.map(s=>({url:s.url,...opts})));}
    catch(e) {
      batch.forEach(s=>{
        try {consume(s,UrlFetchApp.fetch(s.url,opts));}
        catch(err) {stats.push({n:s.name,s:'FETCH ERROR',c:0});}
      });
      continue;
    }
    batch.forEach((s,j)=>consume(s,responses[j]));
  }
  // Source agreement and source-reported checks are heuristics, not local tests.
  const ranked=Array.from(candidates.values()).sort((a,b)=>
    (b.weight-a.weight) || (Math.min(b.count,5)-Math.min(a.count,5)) || (b.best-a.best) || a.proxy.localeCompare(b.proxy));
  const summary={at:new Date().toISOString(),total:ranked.length,stats:stats};
  P.setProperty('SOURCE_STATUS',JSON.stringify(summary));
  return ranked.map(x=>x.proxy);
}

function webLink(server,secret) {
  server=String(server).trim(); secret=String(secret).trim();
  const host=server.split('/')[0].toLowerCase(); server=host+server.slice(server.split('/')[0].length);
  if(/(?:^|\.)(?:example\.(?:com|net|org)|example|invalid|localhost|test)$/.test(host))return null;
  if(!/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(host))return null;
  if(!/^[a-z0-9.-]+(?:\/[A-Za-z0-9_-]+)*$/.test(server))return null;
  if(server.includes('/')) {
    // Path-based links must already have the official marked base64url secret.
    if(!/^[A-Za-z0-9_-]{23,512}$/.test(secret))return null;
    try {const bytes=Utilities.base64DecodeWebSafe(secret+'='.repeat((4-secret.length%4)%4));if(bytes.length<17||bytes[0]!==112)return null;}catch(e){return null;}
  } else if(!/^(?:[a-f0-9]{32}|dd[a-f0-9]{32})$/i.test(secret))return null;
  if(!server.includes('/'))secret=secret.toLowerCase();
  return 'tg://webproxy?server='+encodeURIComponent(server)+'&secret='+encodeURIComponent(secret);
}
function parseWebLinks(text, source) {
  const result=new Set();
  text=String(text).replace(/&amp;|&#38;|&#x26;/gi,'&').replace(/\\u0026/gi,'&').replace(/\\\//g,'/');
  function add(server,secret){const link=webLink(server,secret);if(link)result.add(link);}
  const matches=text.match(/(?:tg:\/\/|https:\/\/(?:t\.me|telegram\.me)\/)webproxy\?[^\s<>"'`]+/gi)||[];
  if(source.channel)matches.reverse(); // Telegram previews normally order posts oldest to newest.
  matches.forEach(link=>{
    try{
      const params={};
      link.split('?')[1].split('&').forEach(part=>{const i=part.indexOf('=');if(i>0)params[part.slice(0,i)]=decodeURIComponent(part.slice(i+1));});
      add(params.server||params.host||'',params.secret||'');
    }catch(e){}
  });
  // The provider publishes a two-column table (host row and secret row).
  // Read corresponding cells only, never combine unrelated host/secret pairs.
  if(source.name==='TeleWebProxy') {
    const rows=text.match(/<tr\b[^>]*>[\s\S]*?<\/tr>/gi)||[];
    let hosts=[], secrets=[];
    rows.forEach(row=>{
      const cells=(row.match(/<t[dh]\b[^>]*>[\s\S]*?<\/t[dh]>/gi)||[]).map(c=>c.replace(/<[^>]*>/g,'').trim());
      if(cells.length<2)return;
      if(/hostname|сервер/i.test(cells[0]))hosts=cells.slice(1);
      if(/секрет|secret/i.test(cells[0]))secrets=cells.slice(1);
    });
    if(hosts.length&&hosts.length===secrets.length)hosts.forEach((h,i)=>add(h,secrets[i]));
  }
  return Array.from(result);
}
function getWebProxies(){
  const found=new Set();const stats=[];const lists=[];
  WEB_SOURCES.forEach(source=>{
    try{
      const r=UrlFetchApp.fetch(source.url,{muteHttpExceptions:true,followRedirects:true});
      if(r.getResponseCode()!==200){stats.push(source.name+': HTTP '+r.getResponseCode());return;}
      const links=parseWebLinks(r.getContentText(),source);
      lists.push(links);stats.push(source.name+': '+links.length);
    }catch(e){stats.push(source.name+': FETCH ERROR');}
  });
  // Round-robin across sources so one channel cannot crowd out the others.
  const longest=Math.max(0,...lists.map(a=>a.length));
  for(let i=0;i<longest;i++)lists.forEach(a=>{if(a[i])found.add(a[i]);});
  P.setProperty('WEB_SOURCE_STATUS',JSON.stringify(stats));
  return Array.from(found);
}

if(require.main===module){
 const socks=getProxies().slice(0,250).map(p=>'socks5://'+p);
 const web=getWebProxies().slice(0,100);
 fs.writeFileSync('candidates.txt',[...socks,...web].join('\n')+'\n');
 console.log('Candidates: SOCKS5 '+socks.length+'; WEB '+web.length);
}
module.exports={normalizeProxy,webLink,parseWebLinks};
