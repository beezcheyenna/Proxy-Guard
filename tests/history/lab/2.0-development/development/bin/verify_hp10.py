if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,hashlib,json,csv,collections,re
w=P(os.environ['W']);o=P(os.environ['out']);d=o/'results'
assert w==P.cwd() and o.parent.parent==w
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
def read(f):return json.loads(f.read_bytes())
def write(n,v):(d/(n+'.json')).write_text(json.dumps(v,indent=1,ensure_ascii=False)+'\n')
def table(n,v):
 with (d/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as h:
  c=csv.DictWriter(h,list(v[0]));c.writeheader();c.writerows(v)
def passed(name,location=o,count=None):
 l=read(location/'campaigns'/name/'progress.json')
 if count:assert len(l)==count
 for r in l:
  if r['state']!='passed':continue
  a=location/'runs'/r['ref'];m=read(a/'manifest.json')
  assert m['kvm']['enabled'] and m['powered_off'] and m['stopped'] and m['status']==0 and m['ok'] and not any(m.get(k)for k in ['error','capture_error','export_error'])
  yield r,m,a/'evidence'
prob=read(o/'campaigns/compat/progress.json')[15]
assert prob['args']==['ow25','client_pair','hpt'] and prob['state']=='review'
a=o/'runs'/prob['ref']/'evidence'
inv=read(a/'client-pair/public/integration.json')
assert not inv['ok']and '/etc/init.d/homeproxy' in inv['error'] and "stop')' returned non-zero exit status 1" in inv['error']
log=read(a/'client-pair/public/pg-runtime71.json')
assert 'Service stopped.' in log['client_log'] and '/usr/bin/sing-box'not in log['processes']
guard=(a/'system.log').read_text()
assert '代理程序已停止' in guard and '已触发快速保护' in guard
repeats=[]
for r,m,e in passed('hptRepeat',o,2):
 assert r['args']==prob['args']
 z=e/'native-client-pair-result.json';v=read(z)
 assert v['ok'] and v['reset']['status']=='verified' and v['mode_order']==['public','web']
 seen={}
 for mode,s in v['modes'].items():
  f=e/'client-pair'/mode/'integration.json';t=read(f)
  assert s['status']=='passed' and s['coverage_scope']=='full' and s['test_processes_drained']
  assert t['ok'] and t['case']=='hpt' and len(t['checks'])>30
  assert all(needle in ' '.join(t['checks'])for needle in ('native client stop blocks','native client restart completes stable'))
  seen[mode]=dict(checks=len(t['checks']),evidence_sha256=sha(f))
 repeats.append(dict(run=m['id'],modes=seen,sha256=sha(z)))
assert len(repeats)==2
r,m,e=next(passed('hpTrace',o,1))
proof=e/'stop-proof.jsonl';rows=[json.loads(line) for line in proof.read_text().splitlines()]
assert len(rows)==6 and rows[-1]['stage']=='guard'
for item in rows:
 assert item['last_is_tun'] and item['before']['tunnel'] and item['before']['process'] and item['before']['instances']
 assert not any(item['after'][k]for k in ('process','tunnel','instances'))
 assert item['init']==sha(w/'opt/hp-inspect/etc/init.d/homeproxy')
actual=read(e/'pg-integration-result.json')
assert actual['ok'] and len(actual['checks'])>30
write('homeproxy-retest',dict(original=prob['ref'],result='init stop returned 1, client log showed stopped, new forwarding not measured by interrupted run',stopped_event=True,guard_triggered=True,status_source_sha256=sha(a/'system.log'),err_sha256=sha(a/'client-pair/public/integration.json'),repeats=repeats,traced=dict(id=r['ref'],command_status=[i['rc']for i in rows],vanished=['owned processes','TUN device','procd instances'],protected_checks=len(actual['checks']),test_sha256=sha(e/'pg-integration-result.json'),trace_sha256=sha(proof)),first_return_code_cause='not reproduced'))
print('homeproxy',len(repeats),'full reruns plus',len(rows),'shutdown traces')
