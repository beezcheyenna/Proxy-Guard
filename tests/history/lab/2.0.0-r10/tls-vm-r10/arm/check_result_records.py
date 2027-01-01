"""Summarize guest port, TLS, and post-upgrade configuration checks from source records."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import csv, json, sys, collections
from pathlib import Path as P
J=lambda f:json.loads(f.read_text())
flags=collections.Counter()
ports=[]
https=[]
configs=[]
for group in ['runs','upgrades','target-upgrades']:
 for m in sorted(P(group).glob('*/case.json')):
  q=J(m)
  if q['result']=='in-progress':continue
  d=m.parent/q['fw']
  if q['result']!='executed':
   assert group=='upgrades' and J(d/'recheck'/'recheck.json')['removed']
  for port in [0,1,65535,65536]:
   r=J(d/f'check-{port}.json')
   levels={x['code']:x['level']for x in r['checks']}
   if port in [1,65535]:
    assert r['ok'] is True and r['read_only'] is True and r['udp_available'] is True
    assert levels['configuration']=='ok'
   else:
    assert r['ok'] is False and levels['configuration']=='error' and 'SOCKS' in r['error']
   for k,v in levels.items():flags[k,v]+=1
   ports.append(dict(path=str(d),port=port,ok=r['ok'],configuration=levels['configuration'],listener=levels.get('socks_listener',''),topology=levels.get('topology',''),udp_runtime=levels.get('udp_runtime','')))
  if (d/'loopback.log').exists():
   lines=(d/'loopback.log').read_text().splitlines()
   assert len([x for x in lines if x.startswith('client') and 'OK' not in x])==3
   for idx,version in enumerate(['TLSv1.2','TLSv1.3','mismatch'],start=1):
    _,_,domain,rc,status,n=next(x.split() for x in lines if x.startswith('client\t'+str(idx)+'\t'))
    if idx in (1,2):
     assert (domain,rc,status,n)==('unit.test','0','200','2')
     _,cipher,sni,agent=next(x.split()for x in lines if x.startswith(version+' '))
     assert (sni,agent)==(domain,'curl/8.23.0')
    else:
     assert (domain,rc,status,n)==('mismatch.test','60','0','0') and 'mismatch rejected' in lines
     cipher=agent=''
    https.append(dict(path=str(d),test=version,domain=domain,rc=rc,http=status,bytes=n,cipher=cipher,user_agent=agent))
  if group!='runs':
   text=(d/'install.log').read_text()
   identical=(d/'r8.sha256').read_bytes()==(d/'upgraded.sha256').read_bytes()
   assert identical and (d/'r8.uci').read_bytes()==(d/'after.uci').read_bytes()
   assert 'Upgrading luci-app-proxy-guard' in text
   alt='proxy_guard-opkg' if q['fw']=='arm24' else 'proxy_guard.apk-new'
   assert '/etc/config/'+alt in '/'+text or 'etc/config/'+alt in text
   configs.append(dict(path=str(d),matched=identical,sha256=(d/'r8.sha256').read_text().split()[0],alternate_in_install_log=alt))
print('ports:',len(ports),'https:',len(https),'upgrades:',len(configs),dict(flags))
if '--save' in sys.argv:
 assert len(ports)==64 and len(https)==12 and len(configs)==8
 for key,rows in [('ports',ports),('tls',https),('configs',configs)]:
  with P('logs',key+'.tsv').open('w')as f:
   write=csv.DictWriter(f,fieldnames=list(rows[0].keys()),delimiter='\t')
   write.writeheader();write.writerows(rows)
