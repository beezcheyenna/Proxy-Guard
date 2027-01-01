if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import csv,json,collections,re,unicodedata
W=P('wizard');i=P('src/package/i18n')
pairs=[x for x in csv.reader(open(i/'messages.tsv'),delimiter='\t')if len(x)==3 and x[0] and x[0][0]!='#']
translations={k:{x[1]:x[n]for x in pairs}for n,k in enumerate(['zh','en','ja'])}
for k in ('fa','ru'):translations[k]=json.loads((i/(k+'.json')).read_text())
def norm(s):
 s=re.sub(r'[\u2066-\u2069\u200e\u200f]','',s)
 return ' '.join(unicodedata.normalize('NFC',s).split())
simple={
'1':['Networks to protect','Select the LAN your devices use, usually br-lan on a home router. Leave the Internet-facing WAN interface unselected.'],
'2':['Protection preset','Enable Proxy Guard','Preset','Proxy client','SOCKS5 port for checks','Monitor proxy client services','Watch proxy client runtime log','Detect proxy and DNS ports automatically','Keep the existing Internet blocking schedule','The wizard may fill in ports when it first detects a client or you switch clients. Check the ports in the next step.'],
'3':['Scope and exceptions','Protected IPv4 addresses and networks','IPv6 protection scope','I have checked the IPv6 scope independently of IPv4','Local proxy ports to block','Redirected DNS ports','Verify proxy exit IPv4','If your provider changes your IPv6 prefix, review the scope again. Newly detected networks are not added automatically.','An entire IPv4 network may be prefilled. To protect one device, replace the network with that device’s actual IPv4 address.'],
'4':['Review settings','Enable Proxy Guard','Operating mode','Networks to protect','Protected IPv4 addresses and networks','IPv6 protection scope','Allowed LAN IPv4 networks','Allowed LAN IPv6 networks','Proxy client','Detect proxy and DNS ports automatically','SOCKS5 port for checks','Local proxy ports to block','Redirected DNS ports','Monitor proxy client services','Watch proxy client runtime log','Scheduled Internet blocking','Verify proxy exit IPv4']}
texts={
 'boot':'Block Internet access at startup. Wait for the required proxy services, then follow the recovery delay and verify the proxy. This replaces the fixed startup delay.',
 'monitor':'Log proxy failures without blocking Internet access. Start here when setting up for the first time.',
 'off':'Save & Apply will stop monitoring and remove Internet blocks imposed by Proxy Guard without further confirmation.',
 'guard':'Block Internet access at startup. After the startup delay, verify the proxy before allowing access. Block again on confirmed failure.'}
result=collections.Counter();miss=[];unique=collections.defaultdict(set)
with (W/'向导译文逐项.tsv').open('w',encoding='utf-8-sig')as h:
 t=csv.writer(h,delimiter='\t')
 t.writerow(['组','语言','截图','英文键','本轮译文','命中'])
 for r in json.loads((W/'summary.json').read_text()):
  path=P(r['path'])/'browser/evidence'
  if not (path/'ui.jsonl').is_file():continue
  for s in (path/'ui.jsonl').read_text().splitlines():
   e=json.loads(s)
   if not e['id'].endswith('.read'):continue
   key=e['id'][:-5]
   m=re.match(r'^(wizard|fa|ru|zh|en|ja|schedule|guard)-([1-4])(?:-(.*))?$',key)
   if not m:continue
   code,step,extra=m.groups()
   lang=code if code in translations else 'zh'
   actual=norm(e['value']['all']+' '+ ' '.join(x['label']for x in e['value']['rows']if x['tag']=='SELECT'))
   tests=['Protection setup wizard','Only traffic passing through this router can be protected. Settings take effect only after Save & Apply.','Exit without saving','Next step'if step!='4'else'Save & Apply']+simple[step]
   if step!='1':tests.append('Previous step')
   if step=='2'and extra in texts:tests.append(texts[extra])
   if step=='2'and code=='wizard'and not extra:tests.append(texts['guard'])
   if step=='2'and code=='schedule':tests.append('In protection mode, scheduled blocks apply even when the proxy is working.')
   if step=='2'and code!='schedule':tests.append('To create a schedule, set the times and repeat pattern under Scheduled Internet blocking.')
   if step=='3'and code=='wizard':tests.append('Check the proxy and DNS ports below. The wizard has filled them in from the selected client.')
   if step=='3'and not extra:tests.append('Protected IPv6 addresses and networks')
   if step=='4':tests.append('After applying, the selected devices can access the Internet only once the proxy passes verification and all blocks have cleared.'if code in ('guard','wizard')else'In monitor-only mode, Proxy Guard logs failures without blocking Internet access.')
   for phrase in tests:
    expected=translations[lang].get(phrase)
    if lang=='en':expected=phrase
    found=bool(expected and norm(expected).casefold() in actual.casefold())
    t.writerow([r['code'],lang,key+'.png',phrase,expected,'是'if found else'否'])
    unique[lang].add(phrase)
    result[(lang,found)]+=1
    if not found:miss.append([r['code'],key,phrase,expected])
print('unique keys by locale',[(k,len(v))for k,v in unique.items()])
print('checks by locale',result,'total',sum(result.values()),'missing',len(miss))
for x in miss[:12]:print(x)

