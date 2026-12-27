"""V23 MTProto-only collector and verified feed builder. Python 3 standard library."""
import base64
import concurrent.futures
import datetime
import html
import ipaddress
import json
import pathlib
import re
import socket
import sys
import urllib.parse
import urllib.request

POLICY = 'mtproto-full-1-of-1'
SOURCES = (
    'https://raw.githubusercontent.com/tgmtproxy/telegram-mtproto-proxy-list/main/proxies.txt',
    'https://raw.githubusercontent.com/iwizard7/MTProxy_list/data/working.txt',
)
MAX_CANDIDATES = 600
MAX_SOURCE_BYTES = 2_000_000
DOMAIN = re.compile(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}', re.I)
LINK = re.compile(r'(?:tg://proxy|https://t\.me/proxy)\?[^\s<>"\x27)\]]+', re.I)

def public_host(host):
    host = host.lower()
    try:
        addr = ipaddress.IPv4Address(host)
        return str(addr) if addr.is_global and not addr.is_multicast and not addr.is_reserved else None
    except ValueError:
        if len(host) > 253 or not DOMAIN.fullmatch(host):
            return None
        if re.search(r'(?:^|\.)(?:localhost|local|internal|invalid|test|example|onion|example\.(?:com|net|org))$',host):
            return None
        return host

def normalize_secret(secret):
    if re.fullmatch(r'[0-9a-fA-F]+',secret) and len(secret)%2==0:
        data=bytes.fromhex(secret)
    elif re.fullmatch(r'[A-Za-z0-9_-]+={0,2}',secret):
        try:
            data=base64.b64decode(secret.rstrip('=')+'='*(-len(secret.rstrip('='))%4),altchars=b'-_',validate=True)
        except (ValueError,TypeError):
            return None
    else:
        return None
    if len(data)==16 or (len(data)==17 and data[0]==0xdd):
        return data.hex()
    if 18<=len(data)<=270 and data[0]==0xee:
        try: domain=data[17:].decode('ascii')
        except UnicodeError: return None
        if DOMAIN.fullmatch(domain): return data.hex()
    return None

def canonical(value):
    try:
        u=urllib.parse.urlsplit(value.strip())
        if not ((u.scheme=='tg' and u.netloc=='proxy' and u.path=='') or
                (u.scheme=='https' and u.netloc=='t.me' and u.path=='/proxy')) or u.fragment:
            return None
        q=urllib.parse.parse_qs(u.query,keep_blank_values=True,strict_parsing=True,max_num_fields=3)
        if set(q)!={'server','port','secret'} or any(len(v)!=1 for v in q.values()):return None
        host=public_host(q['server'][0])
        p=q['port'][0]
        if not re.fullmatch(r'[0-9]{1,5}',p) or not 1<=int(p)<=65535:return None
        secret=normalize_secret(q['secret'][0])
        if not host or not secret:return None
        return 'tg://proxy?'+urllib.parse.urlencode({'server':host,'port':int(p),'secret':secret})
    except (ValueError,TypeError,AttributeError):return None

def extract(body):
    return list(dict.fromkeys(c for m in LINK.finditer(html.unescape(body)) if (c:=canonical(m.group()))))

def fetch_source(url):
    request=urllib.request.Request(url,headers={'User-Agent':'Nikkhah-MTProto-V23','Accept':'text/plain'})
    with urllib.request.urlopen(request,timeout=20) as r:
        if urllib.parse.urlsplit(r.geturl()).hostname!='raw.githubusercontent.com':
            raise ValueError('Unexpected source redirect')
        b=r.read(MAX_SOURCE_BYTES+1)
        if len(b)>MAX_SOURCE_BYTES:raise ValueError('Oversized source')
    return extract(b.decode('utf-8',errors='replace'))

def dns_public(link):
    host=urllib.parse.parse_qs(urllib.parse.urlsplit(link).query)['server'][0]
    try:
        addresses={row[4][0] for row in socket.getaddrinfo(host,None,0,socket.SOCK_STREAM)}
        return bool(addresses) and all(ipaddress.ip_address(a).is_global and not ipaddress.ip_address(a).is_multicast and not ipaddress.ip_address(a).is_reserved for a in addresses)
    except (OSError,ValueError):return False

def collect():
    sources=[]
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(SOURCES)) as pool:
        futures=[pool.submit(fetch_source,url) for url in SOURCES]
        for i,future in enumerate(futures):
            try:
                links=future.result();sources.append(links)
                print('SOURCE',i+1,'CANDIDATES',len(links))
            except Exception as e:
                print('SOURCE',i+1,'FAILED',type(e).__name__)
    # Interleave sources so a large first source cannot monopolize the candidate cap.
    from itertools import zip_longest
    ordered=list(dict.fromkeys(x for row in zip_longest(*sources) for x in row if x)) if sources else []
    if not ordered:raise RuntimeError('No valid candidates from current sources; no feed published')
    # Limit DNS work; verify all retained hostnames resolve only to public IPs.
    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
        subset=ordered[:MAX_CANDIDATES*2]
        candidates=[x for x,ok in zip(subset,pool.map(dns_public,subset)) if ok][:MAX_CANDIDATES]
    if not candidates:raise RuntimeError('No public DNS candidates; no feed published')
    pathlib.Path('candidates.txt').write_text('\n'.join(candidates)+'\n',encoding='utf-8')
    print('MTPROTO_CANDIDATES',len(candidates))

def build_feed(candidates,live,now=None):
    allowed={c for s in candidates if (c:=canonical(s))}
    links=list(dict.fromkeys(c for s in live if (c:=canonical(s)) and c in allowed))
    return {'schema':1,'policy':POLICY,'checked_at':(now or datetime.datetime.now(datetime.timezone.utc)).isoformat(),'links':links}

def publish():
    result=build_feed(pathlib.Path('candidates.txt').read_text().splitlines(),pathlib.Path('live.txt').read_text().splitlines())
    pathlib.Path('verified.json').write_text(json.dumps(result,ensure_ascii=False)+'\n',encoding='utf-8')
    print('VERIFIED_MTPROTO',len(result['links']))

if __name__=='__main__':
    if sys.argv[1:]==['collect']:collect()
    elif not sys.argv[1:]:publish()
    else:raise SystemExit('Usage: publish.py [collect]')
