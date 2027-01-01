if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import re,os
from pathlib import Path as P
def substitute(s,a,b):
 assert s.count(a)==1,(a,s.count(a))
 return s.replace(a,b)
s=(P(os.environ['PRE'])/'verify7.py').read_text()
s=substitute(s,"assert c['variant']=='r7'and c['profile']=='2.0.0-7'","assert c['variant']==version and c['profile']=='2.0.0-'+version[1]")
s=s[:s.index(" check=data(P('checks/r7.json'))")]+""" manifests={}
 for v in ('r3','r4','r7'):
  bundle=P('bundles')/v
  check=data(P('checks')/(v+'.json'))
  assert sha(bundle/'SHA256SUMS')==check['sha'] and len(check['items'])==12
  assert all(sha(bundle/k)==h for k,h in check['items'].items())
  manifests[v]=check
"""+s[s.index(" sched={z['code']"):]
s=substitute(s,"  assert c['code']==code and c['variant']=='r7'","  ver='r'+code[0];check=manifests[ver]\n  assert c['code']==code and c['variant']==ver")
s=substitute(s,"x=after(root,'r7')","x=after(root,ver)")
s=substitute(s,"hashlib.sha256(b'7\\n')","hashlib.sha256((ver[1]+'\\n').encode())")
s=substitute(s,r"re.search(r'2\.0\.0-r?7(\s|$)',installed)",r"re.search(r'2\.0\.0-r?'+ver[1]+r'(\s|$)',installed)")
s=substitute(s,"else:assert sha(kit/f)==h,(code,f)","else:assert sha(kit/f)==h,(code,f)")
s=substitute(s,"for f in info['base_chain']:assert f in sig","for f in info['base_chain']+info['mounts'][1:]:assert f in sig")
compile(s,'verify7.py','exec');P('verify7.py').write_text(s)
s=(P(os.environ['PRIOR'])/'analyze.py').read_text().split('def loadall():')[0]
s=s.replace("2.0.0-r4-r6","2.0.0-r7").replace("out=P('reports')","out=P('report')").replace("x['pair']","x['code']").replace("pair=name[:-3]","pair=name")
s=s.replace("sha(d/'last-guard.uci')","sha(d/'last-guard.uci') if (d/'last-guard.uci').is_file()else None")
s=s.replace("for x in f.read_text().splitlines()", "for x in f.read_text(errors='replace').splitlines()")
s=s.replace("  t['elements']=Counter", """  t['structural']=Counter(str(e['op'])for e in take('events')if e['table']=='passwall'and e['op']not in(12,14))
  t['elements']=Counter""")
s=s.replace(" return r,sorted(tl", """ for u in lines(d/'state7.jsonl'):
  add(u['t'],'live',u.get('state'),str(u.get('codes'))+' '+str(u.get('why')))
 for u in z['dns-activity']:add(u['t'],'dns',u.get('host'),u.get('address'))
 for u in z['events']:
  if u['table']=='passwall'and u['op']not in (12,14):
   add(u['t'],'structure',u['name'],u['op'])
 return r,sorted(tl""")
compile(s,'summarize.py','exec');P('summarize.py').write_text(s)

