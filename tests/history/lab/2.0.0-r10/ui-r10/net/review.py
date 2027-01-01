"""Independent cross-check of r10 network evidence. Run under the private QA root."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import collections as C, datetime, hashlib, itertools, json, os, re, sys
from pathlib import Path as P
Q=P.cwd(); assert Q.name=='2.0.0-r10'
out=Q/'net'
def read(f):
 return f.read_text(errors='replace') if f.is_file() else ''
def rows(d,key):return [json.loads(s)for s in read(d/(key+'.jsonl')).splitlines()if s]
def compact(c):return dict(C.Counter(c))
def epoch(t):return datetime.datetime.fromtimestamp(t,datetime.timezone.utc).isoformat(timespec='seconds')
def shaf(b):return hashlib.sha256(b).hexdigest()
def stage(s):
 out=[]; times=[x['t'] for x in s]
 for v,g in itertools.groupby(s,lambda z:(z['label'],z['verdict'],z['fast'],z['outcome'],str(z['causes']),z['stale'])):
  a=list(g);out.append(dict(states=v,interval=[round(a[0]['t'],2),round(a[-1]['t'],2)],elapsed=[round(a[0]['elapsed'],2),round(a[-1]['elapsed'],2)],count=len(a),permit=[a[0]['permit'],a[-1]['permit']],reason=a[0]['reason']))
 return out
def test(f):
 j=json.loads(f.read_text());code=j.get('code','')
 if not code.startswith('net-'):return
 wd=f.parent;rt=wd/j['fw'];d=rt/'evidence'
 out=dict(case=code,scenario=j['scenario'],platform=j['fw'],client=j['client'],options=j['args'],path=str(wd.relative_to(Q)),start=epoch(j['started']),status=j['result'])
 if j['result']=='in-progress':return out
 out['finished']=epoch(j['finished']);out['seconds']=round(j['finished']-j['started'],2)
 out['evidence_bytes']=sum(p.stat().st_size for p in wd.rglob('*') if p.is_file())
 if j['result']!='executed':out['runner_error']=read(wd/'runner-error.txt').splitlines()[-1:]
 out['images']={};out['verifications']={};V=out['verifications']
 for machine in (j['fw'],'peer'):
  if machine not in j:continue
  x=j[machine];args=x['command'];dev=[args[i+1]for i,n in enumerate(args)if n=='-netdev']
  V[machine+'_isolated']=args[args.index('-nic')+1]=='none' and len(dev)==(2 if j['scenario']=='bootpair' else 1) and all(a.startswith('stream,') and 'addr.type=unix,addr.path='+str(Q/'staging')+'/' in a for a in dev)
  V[machine+'_closed']=x.get('exit')==0 and not (Q/'staging'/wd.name.split('-')[-1]).exists()
  out['images'][machine]=x['base_chain']
 media=json.loads(read(Q/'checks/r10.json'))
 package=next(k for k in media['items']if k.endswith('x86_64.'+('apk' if j['fw'].endswith('25')else 'ipk')))
 V['fresh_install']=not any(x.startswith('luci-app-proxy-guard') for x in read(d/'packages-before').splitlines()) and bool(read(d/'packages-before')) and 'fresh' in read(rt/'base.txt')
 V['media']=shaf((Q/'candidate'/package).read_bytes())==media['items'][package]==j['kit'][package] and media['items'][package] in read(rt/'verify.txt')
 V['signature_route']=j['kit']['proxy-guard-local.pem']==media['items']['proxy-guard-local.pem'] and ('2.0.0-r10'if package.endswith('apk')else '2.0.0-10')in read(rt/'verify.txt')
 V['ui_r10']=all(shaf(p.read_bytes().replace(b'@PROXY_GUARD_VERSION@',b'2.0.0 (r10)')) in read(rt/'resources.txt') for p in (Q/'src/package/root/www/luci-static/resources').rglob('*.js'))
 st=json.loads(read(d/'factory.json')or '{}')
 V['initial_disabled']=json.loads(read(rt/'initial-status.json') or '{}')==st
 V['rpc_r10']=(st.get('version'),st.get('package_release'),st.get('enabled'))==('2.0.0',10,False)
 V['runner_hash']=j.get('runner') in [shaf(p.read_bytes()) for p in [Q/'scripts/net/runner.py']]
 V['script_hash']=all(shaf((Q/'scripts/net'/n).read_bytes())==h for n,h in j['kit'].items()if n.startswith(('guest/','ui/')))
 out['firmware']=next((r for r in read(rt/'base.txt').splitlines()if r.startswith('DISTRIB_DESCRIPTION')),None)
 out['packages']=[s.split(' x86_64')[0].split(' noarch')[0]for s in read(d/'packages-after').splitlines()if re.match('^(luci-app-(passwall|proxy-guard)|xray-core|sing-box|luci-base|luci-app-homeproxy)',s)]
 out['check_count']=0;out['review']=[];out['snapshots']=[]
 for loc in (d,wd/'peer'/'evidence'):
  checks=rows(loc,'checks');out['check_count']+=len(checks);out['review'].extend(a for a in checks if a['result']!='ok')
  if rows(loc,'observe-err'):out['observer_errors']=rows(loc,'observe-err')[:6]
  for a in rows(loc,'snapshots'):
   b=a['state'];out['snapshots'].append([a['key'],round(a['t'],2),b.get('enforcement'),b.get('stale'),b.get('block_reasons'),b.get('reason')])
  samples=rows(loc,'samples');arrivals=rows(loc,'arrivals')
  if not samples:continue
  hits=C.defaultdict(list)
  for a in arrivals:hits[a['tag']].append(a)
  V['all_four_protocols']=all([p['version']+p['proto'] for p in g['probes']]==['4tcp','4udp','6tcp','6udp'] for g in samples)
  mismatch=[];counts=C.Counter();out['samples']=[]
  for g in samples:
   for p,path in zip(g['probes'],g['paths']):
    counts[(p['version']+p['proto'],path)]+=1
    data=hits[p['tag']]
    if path in ('direct','proxy'):
     if not p['echo']or not data or not any(z['protocol']==p['proto'] for z in data):mismatch.append(p['tag'])
    elif path=='silent':
     if p['echo']or data:mismatch.append(p['tag'])
    else:mismatch.append(p['tag'])
   out['samples'].append([g['key'],round(g['t'],2),g['paths']])
  out['probe_totals']={'/'.join(k):v for k,v in counts.items()};V['echo_and_arrivals_consistent']=not mismatch
  out['mismatch']=mismatch;out['groups']=len(samples)
  seq=rows(loc,'sent')
  if seq:
   series=[]
   for g in seq:
    tags=tuple(p['version']+p['proto']for p in g['probes']if p['echo'])
    missing=tuple(p['version']+p['proto']for p in g['probes']if p['echo'] and not hits[p['tag']])
    series.append((tags,missing,g['start']))
   out['series']=[]
   for key,src in itertools.groupby(series,key=lambda x:x[:2]):
    sg=list(src);out['series'].append([round(sg[0][-1],2),round(sg[-1][-1],2),len(sg),*key])
   out['continuity']=dict(groups=len(seq),partial=sum(0<len(g[0])<4 for g in series),full=sum(len(g[0])==4 for g in series),noecho=sum(not g[0]for g in series),keep=compact(g.get('ok')==True for g in rows(loc,'keep')))
   V['echo_sources']=not any(g[1] for g in series)
  out['service_requests']=compact(z['flag']+'/'+z['host']+'/'+str(z['status'])+'/'+str(z['delay']) for z in rows(loc,'https-begin'))
 out['milestones']=[[round(z['t'],3),z['step'],z.get('flag',z.get('state'))]for z in rows(d,'milestones')]
 out['transitions']=stage(rows(d,'transitions'))
 kernel=rows(d,'kernel')
 out['kernel_samples']=len(kernel);out['max_kernel_interval']=round(max([b['t']-a['t']for a,b in zip(kernel,kernel[1:])]or[0]),2)
 if j['scenario']=='bootpair':
  V['new_boot']=read(rt/'bootid.txt')!=read(rt/'bootid-next.txt') and len(read(rt/'bootid-next.txt'))>=36
 if j['result']=='executed':
  V['coverage']=bool(out['check_count'] and out.get('groups') and out['snapshots'])
 return out
if __name__=='__main__':
 result={z['case']:z for z in (test(f)for f in sorted((Q/'runs').glob('*/case.json'))) if z}
 print(json.dumps({k:dict(path=v['path'],status=v['status'],checks=v.get('check_count'),review=len(v.get('review',[])),bad=[x for x,ok in v.get('verifications',{}).items() if not ok])for k,v in result.items()},ensure_ascii=False,indent=1))
 (out/'analysis.json').write_text(json.dumps(result,ensure_ascii=False,indent=1)+'\n')
