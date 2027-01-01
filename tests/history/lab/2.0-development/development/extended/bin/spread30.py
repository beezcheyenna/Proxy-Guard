if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,sys,json,hashlib,csv,itertools,collections,statistics,re
from pathlib import Path as P
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results';release=o/'gnu17-set'
assert w==P.cwd() and o==w/'artifacts/v14'
def sha(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def read(p):return json.loads(p.read_bytes())
def table(n,rs):
 with (dest/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
  doc=csv.DictWriter(f,list(rs[0]));doc.writeheader();doc.writerows(rs)
def save(n,d):(dest/(n+'.json')).write_text(json.dumps(d,indent=1)+'\n')
def log(d,n):return (d/(n+'.log')).read_text(errors='replace')


def sheet(k):
 with (dest/(k+'.csv')).open('r',encoding='utf-8-sig',newline='') as f:return list(csv.DictReader(f))

assert w.name=='dispatch17' and sha(release/'SHA256SUMS')=='a0393ae0dfe907e3c959e04d2908de85ad4f0d40edc4dd4a3fda54f55d36692c'
def csvread(p):
 with p.open('r',encoding='utf-8-sig',newline='') as f:return list(csv.DictReader(f))
def finished(m):
 assert m['kvm']['enabled'] and m['stopped']and m['powered_off'] and m['status']==0 and m['ok'],m['id']
 assert m['command'][m['command'].index('-nic')+1]=='none' and not m.get('capture_error') and not m.get('error')

raw=sheet('forwarding-rate-raw');records=[]
for fw in ['im24','ow25']:
 for kind in ['paired','multi']:
  grp=[x for x in raw if x['firmware']==fw and x['layout']==kind]
  pairs=sorted(set(int(x['pair'])for x in grp));assert len(pairs)==8
  for i in pairs:
   values={}
   for version in ('base','release'):
    rows=[x for x in grp if x['variant']==version and int(x['pair'])==i]
    assert len(rows)==6 and all(int(x['lost'])==0 for x in rows)
    values[version]=1e9*sum(int(x['packets'])for x in rows)/sum(int(x['elapsed_ns'])for x in rows)
   records.append(dict(firmware=fw,layout=kind,pair=i,base_pps=round(values['base'],2),final_pps=round(values['release'],2),change_pct=round(100*(values['release']/values['base']-1),4)))
  changes=[q['change_pct']for q in records[-8:]]
  print(fw,kind,sum(q>0 for q in changes),'/8',round(statistics.median(changes),2),min(changes),max(changes))
table('forwarding-rate-pairs',records)
print('faster pairs',sum(r['change_pct']>0 for r in records),'of',len(records))
