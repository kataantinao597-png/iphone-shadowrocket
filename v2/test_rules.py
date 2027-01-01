"""Regression and failure fixtures. No network or subscriptions."""
import unittest
from unittest.mock import patch
import check
import build

class Guards(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sets=check.load()
        cls.rules=check.config()

    def test_reject_rules(self):
        for name,r in [
            ('LongTail','.com'),('LongTail','.co.uk'),('LongTail','.*.example.org'),
            ('LongTail','.amazonaws.com'),('LongTail','example.com'),
            ('AnywhereDirect','DOMAIN-SUFFIX,example.org'),
            ('AnywhereDirect','DOMAIN,example.org,DIRECT'),
            ('China','IP-CIDR,1.1.1.1/32,no-resolve'),
            ('Muse','IP-CIDR,10.0.0.0/8,no-resolve'),
            ('Muse','IP-CIDR,0.0.0.0/0,no-resolve'),
            ('Muse','IP-CIDR,2001:db8::/32,no-resolve'),
            ('Muse','IP-CIDR,224.0.0.0/8,no-resolve'),
            ('OpenAI','IP-CIDR,8.8.8.0/24,no-resolve'),
            ('Telegram','IP-CIDR,149.154.160.0/20'),
            ('X','DOMAIN-KEYWORD,tw'),('Muse','FINAL,DIRECT'),
            ('AI','DOMAIN,bad.example/abc'),('Media','[Script]')]:
            with self.subTest(record=r),self.assertRaises(ValueError):
                check.validate_record(name,r)

    def test_unauthorized_direct(self):
        for d in ('test.chatgpt.com','login.x.com','fresh.muse.ai','internal.githubusercontent.com'):
            fixture=dict(self.sets)
            fixture['China']=self.sets['China']|{'DOMAIN-SUFFIX,'+d}
            with self.subTest(d=d),self.assertRaisesRegex(ValueError,'protected domain'):
                check.verify(fixture)

    def test_truncation(self):
        for name in build.NAMES:
            with self.subTest(name=name),self.assertRaises(ValueError):
                check.delta(name,self.sets[name],set())
        with self.assertRaises(ValueError):
            check.delta('LongTail',self.sets['LongTail'],{'.example.invalid'})
        with self.assertRaises(ValueError):
            build.voice(b'{"prefixes":[]}')

    def test_bad_configuration(self):
        original=build.lines(build.CONF)
        for before,after in [('dns-server = https://1.1.1.1/dns-query#proxy','dns-server = system'),
                             ('FINAL,PROXY','FINAL,DIRECT'),('GEOIP,CN,DIRECT,no-resolve','GEOIP,CN,DIRECT'),
                             ('select,PROXY','fallback,PROXY'),('DST-PORT,53,REJECT','DST-PORT,53,DIRECT')]:
            edited=[l.replace(before,after) for l in original]
            with self.subTest(change=after),patch('check.lines',return_value=edited),self.assertRaises(ValueError):
                check.config()

    def test_every_single_outage(self):
        eligible=[(d,p) for d,(p,fixed) in check.samples().items() if fixed]
        for missing in self.sets:
            idx=check.Index(self.rules,{n:v for n,v in self.sets.items() if n!=missing})
            bad=[d for d,p in eligible if idx.match(d)[0]!=p]
            self.assertEqual(bad,[],missing)

    def test_boundaries(self):
        idx=check.Index(self.rules,self.sets)
        for host,policy in [('WWW.ChatGPT.COM.', 'ChatGPT'),('chatgpt.com.not-a-service.invalid','PROXY'),
                            ('evilqq.com.invalid','PROXY'),('www.twitter.com','X'),
                            ('chatgpt.com','ChatGPT'),('157.240.9.1','Muse'),
                            ('2001:b28:f23d::1','Telegram')]:
            self.assertEqual(idx.match(host,geo='CN')[0],policy)
        for n in ('LongTail','AnywhereDirect'):
            row = sorted(self.sets[n])[len(self.sets[n])//2]
            domain = row[1:] if n=='LongTail' else row.split(',')[1]
            self.assertEqual(idx.match(domain),('DIRECT',n))
            self.assertEqual(idx.match('subdomain.'+domain)[0],'DIRECT' if n=='LongTail' else 'PROXY')

if __name__=='__main__':
    unittest.main(verbosity=2)
