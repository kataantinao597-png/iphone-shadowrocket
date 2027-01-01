"""Build reviewed Shadowrocket rule types. Python 3.12+, standard library only.

From the repo root: python v2/build.py [--inputs DIR] or python v2/check.py.
The builder never checks out code from a data source and never publishes files.
"""
import argparse
import concurrent.futures
import functools
import io
import ipaddress
import re
import ssl
import time
import urllib.request
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
CONF = HERE / 'XiaoHao-5G-DoH-v2.conf'
DIR = HERE / 'rules'
BASE = 'https://raw.githubusercontent.com/kataantinao597-png/iphone-shadowrocket/main/v2/rules/'
URLS = {
    'dlc.zip': 'https://codeload.github.com/v2fly/domain-list-community/zip/refs/heads/master',
    'tail.zip': 'https://codeload.github.com/felixonmars/dnsmasq-china-list/zip/refs/heads/master',
    'direct.arrs': 'https://raw.githubusercontent.com/1017737237/-/main/anywhere-direct.arrs',
    'voice.json': 'https://openai.com/chatgpt-voice.json',
    'telegram.txt': 'https://core.telegram.org/resources/cidr.txt',
}
# Order is also the priority within the dynamic services.
SERVICES = {
    'OpenAI': ('ChatGPT', 'openai'),
    'X': ('X', 'twitter xai'),
    'Muse': ('Muse', 'meta'),
    'Telegram': ('Telegram', 'telegram'),
    'TikTok': ('TikTok', 'tiktok'),
    'YouTube': ('YouTube', 'youtube'),
    'GitHub': ('GitHub', 'github'),
    'AI': ('其他AI', 'category-ai-!cn'),
    'Media': ('影音', 'netflix disney hbo spotify'),
    'Games': ('海外游戏', 'category-games-!cn'),
    'Google': ('谷歌服务', 'google'),
    'Microsoft': ('微软服务', 'microsoft'),
}
DIRECT = ('China', 'LongTail', 'AnywhereDirect')
NAMES = (*SERVICES, *DIRECT)
DOMAIN = re.compile(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})')
# Never trust an external source with an entire multi-tenant zone or public suffix.
SHARED = set('''co.uk co.jp co.nz com.au co.kr com.hk com.cn org.cn net.cn edu.cn gov.cn
com.tw com.br co.in co.za co.id co.th co.il com.sg co.us com.mx com.ru us.com com.de
com.tr com.ar org.uk net.au info.pl net.uk uk.com cn.com eu.com com.co org.au ac.uk ru.com
amazonaws.com cloudfront.net azureedge.net azurefd.net blob.core.windows.net akadns.net
akamaiedge.net akamaized.net akamai.net akamaihd.net edgekey.net edgesuite.net fastly.net
fastly-edge.com cloudflare.net cloudflare.com cloudflareinsights.com workers.dev pages.dev
github.io githubusercontent.com wixsite.com vercel.app netlify.app herokuapp.com onrender.com
jsdelivr.net jsdelivr.com imgix.net sentry.io livekit.cloud intercom.io intercomcdn.com
stripe.com publicsuffix.org githubassets.com azurewebsites.net appspot.com blogspot.com
googleusercontent.com webpubsub.azure.com wordpress.com notion.site example.org example.net
example.com unpkg.com cloudfunctions.net firebaseapp.com web.app fly.dev ngrok.io'''.split())
# For the permissive exact-match supplement these zones are off limits even for children.
PRIVATE = set('''openai.com oaistatic.com oaiusercontent.com oaistatsig.com chatgpt.com
muse.ai museai.com meta.ai meta.com facebook.com fbcdn.net instagram.com whatsapp.net
whatsapp.com twitter.com x.com x.ai twimg.com t.co github.com telegram.org t.me google.com
googleapis.com microsoft.com microsoftonline.com icloud.com apple.com paypal.com
paypalobjects.com workos.com dns.google dnsleaktest.com browserleaks.com
oracle.com oracle.eu oracle.co.jp oraclecloudapps.com oraclehealthfoundation.org
netsuite.com oraclecloud.com rightnow.com imdbapi.dev api.qrserver.com nikke-global.com
json-schema.org placehold.co omtrdc.net eloqua.com greylabeldelivery.com welab.bank
emiratesnbd.com fusionbank.com octopus.com.hk'''.split()) | SHARED
# No reassignment of login, media or common Apple/CDN endpoints by the broad lists.
PROXY_ONLY = set('''amazon.com amazon.co.jp paypal.com paypalobjects.com dropbox.com
duckduckgo.com wikipedia.org wikimedia.org google.com googleapis.com gstatic.com
googlevideo.com googleusercontent.com gmail.com youtube.com ytimg.com discord.com
discord.gg proton.me protonmail.com reddit.com redd.it pinimg.com yahoo.com
x.com twitter.com github.com microsoftonline.com onedrive.com live.com office.com
hoyoverse.com epicgames.com steamcommunity.com steampowered.com playstation.com
netflix.com tiktok.com openai.com meta.ai muse.ai museai.com apple-relay.cloudflare.com
cloudflare-dns.com ai.com chatgpt.com torproject.org speedtest.net instagram.com
example.com example.org example.net'''.split()) | (PRIVATE - {'apple.com','icloud.com'})
OPTIONAL_SKIP = re.compile(r'\d{7}|\.(?:xyz|beer|shop|repl\.co)$')

def require(value, reason):
    if not value:
        raise ValueError(reason)

def parents(domain):
    chunks = domain.split('.')
    return ('.'.join(chunks[i:]) for i in range(len(chunks)))

def under(domain, suffixes):
    return any(p in suffixes for p in parents(domain))

def valid(d):
    return len(d) <= 253 and bool(DOMAIN.fullmatch(d)) and d not in SHARED

def lines(path):
    return [r.strip() for r in path.read_text(encoding='utf-8-sig').splitlines()
            if r.strip() and not r.lstrip().startswith('#')]

def cidr(value, v4=12, v6=24):
    net = ipaddress.ip_network(value, strict=True)
    require(net.is_global and not net.is_multicast and not net.is_reserved and
            net.prefixlen >= (v4 if net.version == 4 else v6) and
            str(net) == value, 'Unsafe prefix: ' + value[:75])
    return 'IP-CIDR,' + value + ',no-resolve'

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError('Source redirected. Review URL before updating.')

def download(name):
    url = URLS[name]
    maximum = 5_000_000 if name not in ('voice.json','telegram.txt') else 200_000
    client = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    for attempt in range(3):
        try:
            with client.open(urllib.request.Request(url, headers={'User-Agent': 'Shadowrocket-rule-builder/2.0'}), timeout=40) as res:
                b = res.read(maximum+1)
                require(res.status == 200 and 0 < len(b) <= maximum, 'Invalid response size: ' + name)
                return b
        except (OSError, ValueError):
            if attempt == 2:
                raise
            time.sleep(2**attempt)

def archive(blob, root, license_name):
    z = zipfile.ZipFile(io.BytesIO(blob))
    require(len(z.namelist()) < 5000 and len(set(z.namelist())) == len(z.namelist())
            and sum(x.file_size for x in z.infolist()) < 20_000_000, 'Unexpected archive')
    require(z.read(root+'LICENSE').decode().splitlines() == (HERE/('LICENSE-'+license_name+'.txt')).read_text(encoding='utf-8').splitlines(),
            'Upstream license changed')
    print(license_name, z.comment.decode('ascii')[:40] if re.fullmatch(b'[a-f0-9]{40}', z.comment) else 'snapshot')
    return z

class Source:
    """Accept only full names and suffixes. Ignore regular expressions."""
    def __init__(self, blob):
        self.root = 'domain-list-community-master/data/'
        self.z = archive(blob, 'domain-list-community-master/', 'DLC')

    @functools.lru_cache(None)
    def expand(self, name):
        require(re.fullmatch(r'[a-z0-9_!.-]+', name), 'Unexpected include')
        out = set()
        for line in self.z.read(self.root+name).decode('utf-8-sig').splitlines():
            parts = line.partition('#')[0].lower().split()
            if not parts:
                continue
            word, attrs = parts[0], frozenset(parts[1:])
            if word.startswith('include:'):
                require(len(attrs) <= 1 and attrs <= {'@-!cn','@cn','@!cn','@ads','@telemetry'}, 'Unknown include filter')
                for sub in self.expand(word[8:]):
                    if (not attrs or (attrs == {'@-!cn'} and '@!cn' not in sub[2])
                            or (attrs != {'@-!cn'} and attrs <= sub[2])):
                        out.add(sub)
            elif not word.startswith('regexp:'):
                kind, _, domain = word.rpartition(':')
                require(kind in ('', 'domain', 'full'), 'Unrecognized source format')
                if valid(domain):
                    out.add(('DOMAIN' if kind == 'full' else 'DOMAIN-SUFFIX', domain, attrs))
        require(len(out) <= 80000, 'Large category')
        return out

    def get(self, names, exclude=None):
        return {(k,d) for name in names.split() for k,d,attrs in self.expand(name) if exclude not in attrs}

def muse(path):
    rules, ips = set(), set()
    for line in lines(path):
        fields = line.split(',')
        if fields[0] == 'DOMAIN-SUFFIX' and len(fields)==2 and valid(fields[1]):
            rules.add(tuple(fields))
        elif len(fields)==3 and fields[0]=='IP-CIDR' and fields[2]=='no-resolve':
            ips.add(cidr(fields[1]))
        else:
            raise ValueError('Invalid Muse input')
    require(220 <= len(rules) <= 700 and 60 <= len(ips) <= 500 and
            {'muse.ai','meta.ai','production.museai.com','facebook.com','instagram.com','whatsapp.com'}
            <= {d for _,d in rules}, 'Incomplete Muse')
    return rules, ips

def voice(data):
    import json
    obj = json.loads(data)
    out = set()
    for item in obj['prefixes']:
        require(len(item) == 1, 'Unknown voice record')
        key, d = next(iter(item.items()))
        require(key == ('ipv6Prefix' if ':' in d else 'ipv4Prefix'), 'Wrong voice family')
        out.add(cidr(d, 28, 64))
    require(100 <= len(out) <= 4000, 'Unexpected number of voice IPs')
    return out

def tail(source, arrs):
    root = 'dnsmasq-china-list-master/'
    z = archive(source, root, 'Felix')
    direct = {l[2:].strip().lower() for l in arrs.decode('utf-8-sig').splitlines() if l.startswith('2,')}
    require(80000 < len(direct) < 180000 and {'cn','alipay.com','chaoxing.com','cmpassport.com'} <= direct,
            'Incomplete direct source')
    result = set()
    for line in z.read(root + 'accelerated-domains.china.conf').decode('utf-8-sig').splitlines():
        if not line or line.startswith('#'):
            continue
        fields = line.split('/')
        require(len(fields) == 3 and fields[0]=='server=', 'Invalid domain list')
        d = fields[1].lower()
        # Only extend a small set of TLDs for the less curated long tail.
        # The independent service and geolocation categories are unaffected.
        if (d.endswith(('.com','.net','.org','.edu','.tech','.xin')) and d in direct
                and valid(d) and not OPTIONAL_SKIP.search(d)):
            result.add(d)
    require(80000 < len(result) < 160000, 'Insufficient independent matches')
    return result, direct

def pack(items, known):
    """Remove entries already covered by a suffix or the same exact entry."""
    result = set()
    for kind, d in sorted(items, key=lambda x: (x[1].count('.'), x[0]!='DOMAIN-SUFFIX', x[1])):
        if under(d,known[0]) or d in known[1]:
            continue
        result.add(kind+','+d)
        known[kind=='DOMAIN'].add(d)
    return result

def generate(blob):
    src = Source(blob['dlc.zip'])
    local = [r.split(',') for r in lines(CONF) if r.startswith(('DOMAIN,','DOMAIN-SUFFIX,'))]
    known = ({r[1] for r in local if r[0]=='DOMAIN-SUFFIX'}, {r[1] for r in local if r[0]=='DOMAIN'})
    # cn is placed AFTER the service lists. Overseas exceptions can therefore win.
    known[0].discard('cn')
    known[0].difference_update({'amazonaws.com','cloudfront.net','fastly.net','sentry.io'})
    domestic = {r[1] for r in local if r[2]=='DIRECT' and r[1]!='cn'}
    protected = {r[1] for r in local if r[2]!='DIRECT'} | PROXY_ONLY
    cn = src.get('geolocation-cn', '@!cn')
    foreign = {d for _,d in src.get('geolocation-!cn', '@cn')}
    extra_muse, meta_ips = muse(HERE.parent/'rules/Muse.list')
    out = {}
    for name,(policy,files) in SERVICES.items():
        candidates = src.get(files, '@cn')
        if name == 'Muse':
            candidates |= extra_muse
        if name == 'AI':
            candidates -= src.get('meta-ai openai xai')
        if name == 'GitHub':
            candidates -= src.get('npmjs')
        # A local assignment wins, including a more precise child such as Steam CN.
        candidates = {(k,d) for k,d in candidates if not under(d,domestic)
                      and (not d.endswith('.cn') or name == 'Google')
                      and not (name in {'Games','Microsoft'} and (k,d) in cn)}
        out[name] = pack(candidates, known)
        protected.update(d for k,d in candidates)
    out['Muse'] |= meta_ips
    out['OpenAI'] |= voice(blob['voice.json'])
    tg = {cidr(l.strip(),18,30) for l in blob['telegram.txt'].decode().splitlines() if l.strip()}
    require(8 <= len(tg) <= 60 and 'IP-CIDR,149.154.160.0/20,no-resolve' in tg, 'Telegram IP list')
    out['Telegram'] |= tg
    # Never allow a direct-list parent or child to swallow a protected service.
    known[0].add('cn')
    guarded = {p for d in protected for p in parents(d)}
    def safe(d):
        return not under(d,protected) and d not in guarded
    out['China'] = pack({(k,d) for k,d in cn if safe(d)}, known)
    long, direct = tail(blob['tail.zip'],blob['direct.arrs'])
    approved = {d for d in long if safe(d) and not under(d, foreign)}
    out['LongTail'] = {'.'+s.split(',')[1] for s in pack({('DOMAIN-SUFFIX',d) for d in approved}, known)}
    extra = set()
    raw = lines(HERE.parent/'generated/AnywhereDirect.list')
    require(50 <= len(raw) <= 4000, 'Invalid supplement size')
    for line in raw:
        f = line.split(',')
        require(len(f)==2 and f[0]=='DOMAIN' and DOMAIN.fullmatch(f[1]), 'Invalid exact domain')
        d = f[1]
        if (d in direct and valid(d) and safe(d) and not under(d,foreign)
                and not OPTIONAL_SKIP.search(d)):
            extra.add(('DOMAIN',d))
    out['AnywhereDirect'] = pack(extra, known)
    return out

def main():
    import check
    parser = argparse.ArgumentParser()
    parser.add_argument('--inputs', type=Path, help='local source directory for reproducible tests')
    args = parser.parse_args()
    if args.inputs:
        inputs = {n:(args.inputs/n).read_bytes() for n in URLS}
    else:
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            inputs = dict(zip(URLS, pool.map(download, URLS)))
    sets = generate(inputs)
    check.verify(sets)
    for name, rows in sets.items():
        path = DIR / (name+'.list')
        if path.is_file():
            check.delta(name, set(lines(path)), rows)
    DIR.mkdir(exist_ok=True)
    for name, rows in sets.items():
        data = '\n'.join(sorted(rows))+'\n'
        (DIR/(name+'.list')).write_text(data, encoding='utf-8', newline='\n')
    print('Built',len(sets),'resources after validation.')

if __name__ == '__main__':
    main()
