import datetime, json, pathlib, sys, urllib.parse, ipaddress
# Only exact candidates from the current run may be accepted, never old results.
def canonical(s):
    try:
        u=urllib.parse.urlsplit(s.strip()); q=urllib.parse.parse_qs(u.query)
        route=u.netloc if u.scheme=='tg' else u.path.strip('/') if u.scheme=='https' and u.netloc=='t.me' else ''
        if u.scheme=='socks5':
            if u.username or u.password:return None
            ip,port=u.hostname,u.port
        elif route=='socks':
            if any(k in q for k in ('user','pass','username','password')):return None
            ip,port=q['server'][0],int(q['port'][0])
        elif route=='webproxy':
            return 'tg://webproxy?'+urllib.parse.urlencode({'server':q['server'][0],'secret':q['secret'][0]},quote_via=urllib.parse.quote)
        else:return None
        if not ipaddress.IPv4Address(ip).is_global or not 1<=port<=65535:return None
        return f'socks5://{ip}:{port}'
    except (ValueError,TypeError,KeyError):return None

def main():
    candidates={canonical(x) for x in pathlib.Path('candidates.txt').read_text().splitlines()}-{None}
    result=[]
    for line in pathlib.Path('live.txt').read_text().splitlines():
        c=canonical(line)
        if c and c in candidates and c not in result:result.append(c)
    pathlib.Path('verified.json').write_text(json.dumps({'schema':1,'policy':'full-1-of-1','checked_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'links':result},ensure_ascii=False)+'\n')
    print('Verified:',len(result))
if __name__=='__main__':main()
