if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
p=P('r9results.py')
s=p.read_text().replace("groups=collections.Counter()", "groups=collections.Counter();removals=[];states=[];timed=[];seenpids=set()")
s=s.replace(" live=key.startswith('life-')", """ for guest in [fw,'peer']:
  if guest not in c:continue
  info=c[guest];v=info.get('command',[])
  links=[v[i+1]for i,a in enumerate(v)if a=='-netdev']
  good='-nodefaults' in v and v[v.index('-nic')+1]=='none'and len(links)==(2 if scene=='bootpair'else 1) and all(x.startswith('stream,') and ('addr.type=unix,addr.path='+str(P.cwd()/'vm/staging')+'/')in x for x in links) and info.get('exit')==0
  iso=iso and good
  if good:seenpids.add(info['pid'])
 live=key.startswith('life-')""")
s=s.replace(" ok=iso and bound", """ ref=key=='reference-r8'
 if ref:bound='41e0fa02ca260f7799277398cbda44a3924d12d167120bf206eb025ba877ad77' in get(d/'verify.txt') and 'luci-app-proxy-guard - 2.0.2-8' in get(d/'verify.txt')
 ok=iso and bound""").replace("c['variant']=='r9'","c['variant']==('r8' if ref else 'r9')")
s=s.replace("  if scene=='life-fresh' and ok:", """  if scene=='life-remove':
   for r in rows(e/'removal.jsonl'):removals.append([fw,r['action'],r['rc'],*r['pre'],*r['post'],r['stderr_not_found'],r['stdout_not_found'],r['net'],r['policy'],r['files'],r['rpc'],r['startup']])
  if scene=='life-fresh' and ok:""")
s=s.replace("  if not checks:bad.append('empty')", """  if scene=='bootpair':checks+=rows(root/'peer/evidence/checks.jsonl')
  if scene=='extras':
   path=e/'protocol/complete.json'
   if path.exists():
    obj=json.loads(path.read_bytes())
    for k,v in obj['cases'].items():checks.append(dict(key='protocol.'+k,result='ok'if v['ok'] else 'fail',seen=v['ok'],want=True,note=str(v.get('checks'))))
    if not obj['ok']:bad.append('protocols')
  if not checks:bad.append('empty')""")
s=s.replace("   for name in ['tcp4'", """   for j,(t,u) in enumerate(ranges):
    rr=[r for r in rows(e/'live.jsonl') if t-.2<=r['t']<=u+8]
    since=[r for r in rr if r['policy']=='blocked']
    import itertools
    for reason,it in itertools.groupby(rr,key=lambda r:(r['policy'],r['why'])):
     q=list(it);states.append([key,j+1,*reason,round(q[0]['t']-t,3),round(q[-1]['t']-t,3),len(q)])
   if scene=='rate':
    for r in marks:
     if r['step'].startswith('rate-'):timed.append([key,round(r['t'],3),r['step'],r.get('k','')])
   for name in ['tcp4'""")
s=s.replace(" outcome='review' if bad else 'pass'",""" outcome='review' if bad else 'pass'
 if root.name=='ow24-none-life-fresh-case-ac1e11'and "KeyError: 'version'"in get(e/'fresh.log'):outcome='fixture-error';bad=['missing manifest version']""")
s=s.replace("print(dict(groups)","""tsv('removal','fw event rc before n1 after n2 stderrNF stdoutNF netUnchanged policy files rpc startup',removals)
tsv('live','id n policy reason first_s last_s samples',states)
tsv('interval','id time event rate',timed)
print(dict(groups)""")
p.write_text(s)
