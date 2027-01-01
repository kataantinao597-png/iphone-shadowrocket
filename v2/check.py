"""Static checks and first-match simulation for this configuration (no iOS runtime)."""
from collections import Counter
import fnmatch
import ipaddress
from pathlib import Path
import re
from build import (HERE, DIR, BASE, CONF, NAMES, SERVICES, DIRECT, PROXY_ONLY, cidr,
                   valid, require, lines, parents, under)

def delta(name, old, new):
    require(old and new, 'Empty snapshot')
    limit = 0.15 if name == 'LongTail' else (0.7 if name=='OpenAI' else 0.35)
    require(len(old ^ new) <= max(8, int(len(old)*limit)), 'Review large change: '+name)
    if name in ('Muse','Telegram'):
        previous = {r for r in old if r.startswith('IP-CIDR,')}
        changed = {r for r in new if r.startswith('IP-CIDR,')} ^ previous
        require(len(changed) <= max(3, len(previous)//5), 'Check prefix changes: '+name)

def config():
    blocks = {}
    for row in lines(CONF):
        if row.startswith('['):
            require(row not in blocks, 'Repeated section')
            blocks[row] = []
        else:
            blocks[next(reversed(blocks))].append(row)
    require(list(blocks) == ['[General]','[Proxy Group]','[Rule]','[Host]'], 'Unexpected section')
    def options(k):
        d = {i.split(' = ',1)[0]:i.split(' = ',1)[1] for i in blocks[k]}
        require(len(d)==len(blocks[k]), 'Duplicate option')
        return d
    general = options('[General]')
    require(blocks['[Host]']==['localhost = 127.0.0.1','*.local = server:system'], 'Review hosts')
    required = {'dns-server':'https://1.1.1.1/dns-query#proxy',
                'fallback-dns-server':'https://dns.google/dns-query#proxy',
                'dns-direct-system':'false','dns-direct-fallback-proxy':'false',
                'allow-dns-svcb':'false','allow-dns-all':'false','always-ip-address':'false',
                'block-quic':'all-proxy','udp-policy-not-supported-behaviour':'REJECT',
                'ipv6':'true','prefer-ipv6':'false','close-if-proxy-chain-missing':'true',
                'bypass-system':'true',
                'skip-proxy':'localhost,*.local,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,captive.apple.com'}
    for k in ['direct-dns-server','proxy-dns-server']:
        required[k]='https://223.5.5.5/dns-query#no-h3,https://doh.pub/dns-query#no-h3'
    require(set(general) == set(required)|{'hijack-dns'} and required.items() <= general.items(), 'Review DNS / General options')
    for hp in general['hijack-dns'].split(','):
        require(hp.endswith(':53') and ipaddress.ip_address(hp[:-3]).is_global,'Invalid DNS interception')
    groups = options('[Proxy Group]')
    require(set(groups) == {v[0] for v in SERVICES.values()}, 'Unexpected group')
    for name, value in groups.items():
        mode,root,default,regex = value.split(',')
        require((mode,root,default)==('select','PROXY','policy-select-name=PROXY')
                and regex.startswith('policy-regex-filter='), 'Unsafe group: '+name)
        pattern = re.compile(regex.split('=',1)[1])
        for test in ['JP 01','SG-02','静态家宽','US 1','新订阅 | 日本 1','香港 03','游戏专线']:
            require(pattern.fullmatch(test), 'Missed a node')
        for test in ['到期时间 2028','剩余流量 12 GB','更新提醒','官网地址','套餐信息','流量重置']:
            require(not pattern.fullmatch(test), 'Matched a notice')
    rules = blocks['[Rule]']
    require(rules[0]=='DST-PORT,53,REJECT' and rules[-2:]==['GEOIP,CN,DIRECT,no-resolve','FINAL,PROXY'],
            'Bad DNS guard / default')
    want = [('DOMAIN-SET' if n=='LongTail' else 'RULE-SET',BASE+n+'.list',
             SERVICES[n][0] if n in SERVICES else 'DIRECT') for n in NAMES]
    require([tuple(x.split(',')) for x in rules if x.startswith(('RULE-SET,','DOMAIN-SET,'))]==want,
            'Review source, order or policy')
    seen=set()
    for line in rules[1:-2]:
        f=line.split(',')
        k,d,p=f[:3]
        require(p in set(groups)|{'PROXY','DIRECT'} and (k,d) not in seen,'Duplicate or invalid policy: '+line)
        seen.add((k,d))
        if k=='IP-CIDR':
            require(f[3:]==['no-resolve'] and str(ipaddress.ip_network(d))==d, 'Bad IP rule')
        else:
            require(k in {'RULE-SET','DOMAIN-SET','DOMAIN','DOMAIN-SUFFIX','DOMAIN-WILDCARD'} and len(f)==3,
                    'Bad rule: '+line)
            if k.startswith('DOMAIN') and k!='DOMAIN-SET':
                require(re.fullmatch(r'[\w.*-]+',d) and '..' not in d, 'Malformed domain')
    return rules

def samples():
    seen={}
    for line in lines(HERE/'cases.txt'):
        policy,*ds=line.split()
        for d in ds:
            require(d not in seen or seen[d][0]==policy.lstrip('*'), 'Conflicting case: '+d)
            if d not in seen or policy[0]!='*':
                seen[d]=(policy.lstrip('*'),policy[0]!='*')
    return seen

class Index:
    """Only models the domain, explicit address and port rules in the release."""
    def __init__(self,rules,sets):
        self.exact, self.suffix, self.wild, self.ips = {}, {}, [], []
        for i,line in enumerate(rules):
            row=line.split(',')
            if row[0] in ('RULE-SET','DOMAIN-SET'):
                name=row[1].rsplit('/',1)[1].removesuffix('.list')
                for record in sets.get(name,()):
                    if name=='LongTail':
                        k,d='DOMAIN-SUFFIX',record[1:]
                    else:
                        k,d=record.split(',')[:2]
                    self.add(k,d,(i,row[2],name))
            elif row[0] not in ('GEOIP','FINAL','DST-PORT'):
                self.add(row[0],row[1],(i,row[2],'local'))
        self.default=(len(rules),'PROXY','FINAL')
    def add(self,k,d,hit):
        if k=='DOMAIN-SUFFIX':
            self.suffix.setdefault(d,hit)
        elif k=='DOMAIN':
            self.exact.setdefault(d,hit)
        elif k=='DOMAIN-WILDCARD':
            self.wild.append((d,hit))
        elif k=='IP-CIDR':
            self.ips.append((ipaddress.ip_network(d),hit))
        else:
            raise ValueError('Unsupported rule')
    def match(self,host,geo=None,port=443):
        host=host.lower().rstrip('.')
        if port==53:
            return ('REJECT','port')
        try:
            addr=ipaddress.ip_address(host)
        except ValueError:
            matches=[self.default,self.exact.get(host,self.default)]
            matches.extend(self.suffix.get(d,self.default) for d in parents(host))
            matches.extend(hit for pattern,hit in self.wild if fnmatch.fnmatchcase(host,pattern))
            return min(matches)[1:]
        for net,hit in self.ips:
            if addr in net:
                return hit[1:]
        return ('DIRECT','GEOIP') if geo=='CN' else self.default[1:]

def validate_record(name,record):
    require(record and record==record.strip() and len(record)<300 and record.isascii(), 'Invalid rule encoding')
    if name=='LongTail':
        require(record.startswith('.') and valid(record[1:]),'Bad domain-set entry')
        return record[1:]
    fields=record.split(',')
    if fields[0]=='IP-CIDR':
        require(name in ('Muse','Telegram','OpenAI') and len(fields)==3 and fields[-1]=='no-resolve',
                'Unsafe remote IP rule')
        low = {'OpenAI':(28,64),'Telegram':(18,30),'Muse':(12,24)}[name]
        cidr(fields[1],*low)
        return None
    require(len(fields)==2 and fields[0] in ('DOMAIN','DOMAIN-SUFFIX')
            and valid(fields[1]), 'Bad domain rule')
    require(name!='AnywhereDirect' or fields[0]=='DOMAIN','Supplement must use exact names')
    return fields[1]

def verify(sets):
    rules=config()
    require(set(sets)==set(NAMES),'Missing source')
    minimum=dict(zip(NAMES,(110,4,280,14,10,65,6,60,105,300,200,150,4000,80000,50),strict=True))
    protected={s.split(',')[1] for s in rules if s.startswith(('DOMAIN-SUFFIX,','DOMAIN,')) and s.split(',')[2]!='DIRECT'} | PROXY_ONLY
    count=Counter()
    seen=set()
    for name in NAMES:
        cap = {'OpenAI':4100,'AnywhereDirect':4000,'LongTail':160000}.get(name,max(200,minimum[name]*7))
        require(minimum[name]<=len(sets[name])<=cap, 'Count: '+name)
        if name=='China':
            roots={p for d in protected for p in parents(d)}
        for record in sets[name]:
            d=validate_record(name,record)
            if not d:
                count[name]+=1
                continue
            if name in DIRECT:
                require(not (under(d,protected) or d in roots),'Direct list touches protected domain '+d)
            else:
                protected.add(d)
            require(d not in seen, 'Overlapping records: '+d)
            seen.add(d)
    require(count['OpenAI']>=100 and count['Muse']>=60 and count['Telegram']>=8,'IP list incomplete')
    full=Index(rules,sets)
    offline=Index(rules,{})
    expected=samples()
    failures=[]
    for host,(wanted,essential) in expected.items():
        for label,m in [('full',full),('no-lists',offline)]:
            if not essential and label=='no-lists':
                continue
            actual=m.match(host)
            if actual[0]!=wanted:
                failures.append((host,label,wanted,actual))
    require(not failures,'Sample failures: '+str(failures[:18]))
    for r in sets['OpenAI']:
        if r.startswith('IP-CIDR,'):
            require(full.match(r.split(',')[1].split('/')[0])[0]=='ChatGPT', 'Voice route')
    for r in sets['AnywhereDirect']:
        d = r.split(',')[1]
        require(full.match(d)==('DIRECT','AnywhereDirect'), 'Supplement masked: '+d)
    require(full.match('223.5.5.5',geo='CN')[0]=='DIRECT' and full.match('www.unknown.invalid',geo='CN')[0]=='PROXY'
            and full.match('8.8.8.8',port=53)[0]=='REJECT','GeoIP or port model')
    print('PASS', len(expected),'unique cases,',sum(b for _,b in expected.values()),'without remote lists,',
          sum(map(len,sets.values())),'remote entries,',dict(count),'prefixes')

def load():
    sets={}
    for n in NAMES:
        path=DIR/(n+'.list')
        require(not path.is_symlink() and path.is_file(),'Bad file')
        content=path.read_text(encoding='utf-8').splitlines()
        require(content==sorted(set(content)),'Duplicates or unsorted '+n)
        sets[n]=set(content)
    return sets

if __name__=='__main__':
    verify(load())
