if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
p=P('vm/restore5/client/measure.py')
s=P('vm/link5/client/measure.py').read_text().replace(" cpu_check(pid,options[2])"," assert scene=='tun'").replace(" if options[2]!='candidate' or scene!='tun':return","")
s=s.replace(" out=sp.run(['/mnt/qa/guest/cut-link'",''' def routing(tag):
  rows=[]
  for fam in ['-4','-6']:
   routes=json.loads(run('ip','-j',fam,'route','show','table','all'))
   rules=json.loads(run('ip','-j',fam,'rule','show'))
   for r in routes:
    if r.get('dev')=='nikki' and r.get('dst')in ('default','0.0.0.0/0','::/0') and str(r.get('table','')).isdigit():
     rows.append((fam,str(r['table'])))
   f=fast()
   write('policy',action=tag,family=fam,routes=[r for r in routes if r.get('dev')=='nikki'],rules=[r for r in rules if 'fwmark' in r],holding=f.get('holding'),error=f.get('client_error'),trip=f.get('trip'),trigger=f.get('last_tunnel_down'),pid=pid,same=procstat(pid)==initial)
  return set(rows)
 prior=routing('before')
 print('POLICY before',sorted(prior),flush=True)
 out=sp.run(['/mnt/qa/guest/cut-link' ''')
s=s.replace("and s.get('last_tunnel_down'),s.get('lease_write')","and (options[2]=='prev' or s.get('last_tunnel_down')),s.get('lease_write')")
s=s.replace(" run('ip','link','set','dev','nikki','up')",""" routing('down')
 run('ip','link','set','dev','nikki','up')
 time.sleep(10)
 current=routing('up')
 missing=prior-current
 print('POLICY after up',sorted(current),'MISSING',sorted(missing),'holding',fast().get('holding'),fast().get('client_error'),flush=True)
 if missing:
  assert fast().get('holding') and 'br-lan' not in run('nft','list','set','inet','proxy_guard','service_ifaces')
  for family,table in sorted(missing):
   assert P('/etc/pgvm-fixture').exists() and P('/.proxy-guard-test-root').exists() and O.is_mount()
   assert table.isdigit() and int(table)>0 and int(table)not in (253,254,255) and family in ('-4','-6')
   run('ip',family,'route','add','default','dev','nikki','table',table)
  assert routing('repair')==prior
 repair_t=time.monotonic()""")
s=s.replace(" write('link-test',action='restored',"," routing('recheck')\n write('link-test',action='restored',elapsed=time.monotonic()-repair_t,missing=sorted(missing),")
compile(s,str(p),'exec')
p.write_text(s)
