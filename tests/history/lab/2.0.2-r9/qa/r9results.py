if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import csv,json,collections,hashlib,re,sys
sha='5e64cc6e9793265c0f6dd59aa8bb9f3674bc26ae5e3ba99ad5234e037aa06d3b'
out=P('report')
def tsv(stem,keys,lines):
 with (out/(stem+'.tsv')).open('w')as h:
  w=csv.writer(h,delimiter='\t',lineterminator='\n');w.writerow(keys.split());w.writerows(lines)
def rows(p):return [json.loads(x) for x in p.read_text().splitlines() if x.endswith('}')] if p.exists() else []
def get(p):return p.read_text(errors='replace') if p.is_file()else ''
overview=[];reviews=[];cases=[];tests=[];parts=[];failed=[];pending=[];tries=[];traces=[];groups=collections.Counter();removals=[];states=[];timed=[];seenpids=set()
for p in sorted(P('vm/runs').glob('*/case.json')):
 c=json.loads(p.read_bytes());root=p.parent;fw=c['fw'];key=c['code'];scene=c['scenario'];cl=c['client'];g=c.get(fw,{});d=root/fw;e=d/'evidence'
 if c['result']=='in-progress':pending.append(key);continue
 net=g['command'] if g.get('command') else []
 link=[net[i+1]for i,a in enumerate(net) if a=='-netdev']
 iso='-nodefaults'in net and net[net.index('-nic')+1]=='none' and 1<=len(link)<=2 and all(x.startswith('stream,') and ('addr.type=unix,addr.path='+str(P.cwd()/'vm/staging')+'/')in x for x in link)
 for guest in [fw,'peer']:
  if guest not in c:continue
  info=c[guest];v=info.get('command',[])
  links=[v[i+1]for i,a in enumerate(v)if a=='-netdev']
  good='-nodefaults' in v and v[v.index('-nic')+1]=='none'and len(links)==(2 if scene=='bootpair'else 1) and all(x.startswith('stream,') and ('addr.type=unix,addr.path='+str(P.cwd()/'vm/staging')+'/')in x for x in links) and info.get('exit')==0
  iso=iso and good
  if good:seenpids.add(info['pid'])
 live=key.startswith('life-')
 bound=sha+'  luci-app-proxy-guard_2.0.2-9_x86_64.ipk' in get(root/'media.sha256') if live else sha in get(d/'verify.txt') and 'luci-app-proxy-guard - 2.0.2-9' in get(d/'verify.txt')
 ref=key in ('reference-r8','reference-flow-r8','reference-restart-r8')
 if ref:bound='41e0fa02ca260f7799277398cbda44a3924d12d167120bf206eb025ba877ad77' in get(d/'verify.txt') and 'luci-app-proxy-guard - 2.0.2-8' in get(d/'verify.txt')
 ok=iso and bound and g.get('exit')==0 and c['result']=='executed' and c['variant']==('r8' if ref else 'r9') and not P(g['mounts'][0]).parent.exists()
 if live:ok=ok and c.get('verified') and c.get('tests') and not any(c['tests'].values())
 bad=[]
 if not ok:bad.append('execution')
 if live:
  for k,rc in c.get('tests',{}).items():tests.append([key,k,rc,len(re.findall('(?m)^PASS',get(e/(k+'.log'))))])
  if scene=='life-remove':
   for r in rows(e/'removal.jsonl'):removals.append([fw,r['action'],r['rc'],*r['pre'],*r['post'],r['stderr_not_found'],r['stdout_not_found'],r['net'],r['policy'],r['files'],r['rpc'],r['startup']])
  if scene=='life-fresh' and ok:
   tls=[json.loads(x[11:]) for x in get(e/'tls.log').splitlines() if x.startswith('TLS_RESULT ')]
   if 'PASS OpenSSL default key shares' not in get(e/'tls.log'):bad.append('TLS')
   for r in tls:parts.append([fw,r['case'],r.get('server_group',''),str(r.get('established')),r.get('server_openssl','')])
 else:
  checks=rows(e/'checks.jsonl')
  if scene=='bootpair':checks+=rows(root/'peer/evidence/checks.jsonl')
  if scene=='extras':
   path=e/'protocol/complete.json'
   if path.exists():
    obj=json.loads(path.read_bytes())
    for k,v in obj['cases'].items():checks.append(dict(key='protocol.'+k,result='ok'if v['ok'] else 'fail',seen=v['ok'],want=True,note=str(v.get('checks'))))
    if not obj['ok']:bad.append('protocols')
  if not checks:bad.append('empty')
  for r in checks:
   good=r['result']=='ok' and r['seen']==r['want']
   if not good:bad.append(r['key'])
   reviews.append([key,r['key'],int(good),r['seen'],r['want'],r['note'][:140]])
  if scene=='cycle':
   arrivals=collections.Counter(x['tag']for x in rows(e/'arrivals.jsonl'))
   samples=rows(e/'samples.jsonl')
   stages=['healthy','failure','restore','off']
   for st in stages:
    group=[r for r in samples if r['key'] in [st+'0',st+'1']]
    probes=[q for r in group for q in r['probes']];count=[arrivals[q['tag']] for q in probes]
    echoed=sum(q['echo']for q in probes)
    n=0 if st=='failure' else 1
    if len(group)!=2 or len(probes)!=8 or count!=[n]*8 or echoed!=8*n:bad.append('wire.'+st)
    cases.append([key,cl,fw,st,len(probes),echoed,sum(count),sum(i>1 for i in count),' '.join(group[0]['paths']) if group else '-'])
   if len(checks)<16:bad.append('short')
  if scene in ['rate','reload'] and c['result']=='executed':
   marks=rows(e/'milestones.jsonl')
   rec=collections.Counter(r['tag']for r in rows(e/'arrivals.jsonl'))
   ranges=[(x['t'],next(y['t'] for y in marks if y.get('step')=='reload-end' and y['n']==x['n']))for x in marks if x.get('step')=='reload-start']
   for j,(t,u) in enumerate(ranges):
    rr=[r for r in rows(e/'live.jsonl') if t-.2<=r['t']<=u+8]
    since=[r for r in rr if r['policy']=='blocked']
    import itertools
    for reason,it in itertools.groupby(rr,key=lambda r:(r['policy'],r['why'])):
     q=list(it);states.append([key,j+1,*reason,round(q[0]['t']-t,3),round(q[-1]['t']-t,3),len(q)])
   if scene=='rate':
    if key in ('repeat-rate','repeat-fixed'):
     expect=[21,2,5,21,2,5]
     if [r['k'] for r in marks if r['step']=='rate-pre']!=expect:bad.append('rates')
     if [r['k'] for r in marks if r['step']=='rate-applied']!=(expect if key=='repeat-rate'else []):bad.append('rate_change')
    for r in marks:
     if r['step'].startswith('rate-'):timed.append([key,round(r['t'],3),r['step'],r.get('k','')])
   for name in ['tcp4','tcp6','4udp','6udp']:
    seq=rows(e/((name if name.startswith('tcp') else 'beacon')+'.jsonl'))
    if name.endswith('udp'):seq=[r for r in seq if r['v']==name[0]]
    seq.sort(key=lambda r:r['t0'])
    if not seq:bad.append('trace.'+name)
    for j,(t,u)in enumerate(ranges or [(0,0)]):
     values=[r for r in seq if not t or t-1.5<=r['t0']<=u+18]
     lost=[r for r in values if not r['ok']]
     gap=0;recovered=None;first=None
     if lost:
      first=lost[0]['t0'];before=[r for r in seq if r['ok']and r['t0']<first];after=[r for r in seq if r['ok']and r['t0']>lost[-1]['t0']]
      if before and after:gap=round(after[0]['t0']-before[-1]['t0'],3);recovered=round(after[0]['t0']-u,3)if u else ''
     traces.append([key,j+1,name,round(u-t,3),len(values),len(lost),sum(not rec[r['tag']]for r in lost),gap,recovered,round(first-t,3) if first else '',len(seq),sum(not r['ok']for r in seq)])
 outcome='review' if bad else 'pass'
 if root.name=='ow24-none-life-fresh-case-ac1e11'and "KeyError: 'version'"in get(e/'fresh.log'):outcome='fixture-error';bad=['missing manifest version']
 if key in ('trace-rate','trace-fixed') and "mark() got multiple values for argument 'k'" in get(e/'run.log') and 'rate-pre' not in get(e/'milestones.jsonl'):
  outcome='fixture-error';bad=['rate test timestamp argument name']
 if bad and outcome!='fixture-error':failed.append((key,bad[:5]))
 groups[key.split('-')[0]+'-'+outcome]+=1
 overview.append([key,fw,cl,scene,' '.join(c['args']),root.name,c['result'],g.get('exit'),int(iso),int(bound),round(c['finished']-c['started'],1),outcome,','.join(bad)])
tsv('runs','id fw client scene options run result exit isolated ipk elapsed_s outcome attention',overview)
tsv('checks','id label good seen expected note',reviews)
tsv('traffic','id client fw stage probes echo arrivals duplicates paths',cases)
tsv('native','id test rc pass_lines',tests)
tsv('tls','fw test group established server',parts)
tsv('traces','id n path reload_secs probes failed no_arrival success_probe_gap_s next_send_after_end_s first_fail_from_start_s all_probes all_failed',traces)
tsv('removal','fw event rc before n1 after n2 stderrNF stdoutNF netUnchanged policy files rpc startup',removals)
tsv('live','id n policy reason first_s last_s samples',states)
tsv('interval','id time event rate',timed)
print(dict(groups),'pending',len(pending),'checks',len(reviews),'TLS',len(parts),'trace',len(traces))
print('review',failed[:12])
