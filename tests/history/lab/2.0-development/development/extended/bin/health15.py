if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,hashlib,re,json,collections,csv
w=P(os.environ['W']);o=P(os.environ['out']);d=o/'results'
assert w==P.cwd() and o.parent.parent==w
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
def read(f):return json.loads(f.read_bytes())
def write(n,v):(d/(n+'.json')).write_text(json.dumps(v,indent=1,ensure_ascii=False)+'\n')
def quantities():
 for bucket in ['role-closure','runs','setup','ui','ui-cross','ui-delay-repeat','arm','arm-active','arm-compact','arm-startup','arm-swap','arm-live','arm-first-attempts','arm-instrumented','arm-timing-b','arm-fresh','arm-fresh-b','arm-fresh-c','hpt-diagnostic','home24-natural','home24-pair','home24-flows','home24-recovery','stability','arm-reduced','x86-reduced','retention','latency','late-test','late-proof','lock-control','repairsub','cadence','activity','pulse','monitor-memory','sockets-settled','sockets-followup','connect-observations','vless-observations','arm-permit','modules-permit']:
  for m in sorted((o/bucket).glob('*/manifest.json')):
   v=read(m)
   if not v.get('stopped'):continue
   yield bucket,m.parent,v
expected=[];cases={r['run']:r for r in csv.DictReader((d/'cases.csv').open(encoding='utf-8-sig'))if r['run']}
events=[];totals=collections.Counter();audited=[]
patterns={'fault':r'\bsegfault(?: at)?\b|segmentation fault|general protection fault|kernel panic|unhandled (?:fault|exception)|BUG: |double free|use-after-free|corrupted size|malloc\(\):|illegal instruction|stack smashing detected|assertion failed',
 'memory':r'out of memory|invoked oom-killer|oom-kill:|killed process [0-9]+',
 'script':r'uncaught exception|stack traceback:|Traceback \(most recent|syntax error|attempt to (?:call|index) (?:a|field)|Exception while executing|unhandled promise rejection|ReferenceError:',
 'missing':r'proxy[-_ ]guard.*(?:command not found|cannot load|error loading|symbol not found|not executable|not a function|permission denied|No such file or directory|invalid argument)',
 'missing_module':r"Proxy Guard (?:daemon|supervisor|heartbeat_watch).*?(?:module .*not found:|cannot open /usr/lib/proxy-guard/)",
 'loop':r'procd:.*crash loop'}
for bucket,base,m in quantities():
 if m.get('ok'):
  assert m['status']==0 and (m.get('powered_off')or m.get('intentional_hard_stop')),base.name
  assert not any(m.get(k)for k in ('capture_error','export_error','error')),base.name
 totals[bucket]+=1
 for name in (('install.log',) if bucket.startswith('arm') else ())+('system.log','evidence/system.log','evidence/test.log','evidence/browser.log','evidence/guest.log','evidence/client-pair/public/guest.log','evidence/client-pair/web/guest.log'):
  f=base/name
  if not f.is_file():continue
  raw=f.read_text(errors='replace')
  audited.append([base.name,name,sha(f)])
  for kind,pattern in patterns.items():
   hits=re.findall('(?m)^.*(?:'+pattern+').*$',raw,re.I)
   if hits:
    case=cases.get(base.name)
    ok=bool(m.get('ok'))
    if case and case['passed']=='False' and ok:
     assert case['job']=='regression/017' and name=='evidence/test.log' and kind=='script' and len(hits)==1
     assert not read(base/'evidence/fault/complete.json')['ok']
     ok=False
    if ok and case and case['test']=='log_rules_unavailable' and kind=='missing':
     assert name=='evidence/system.log'
     lines=raw.splitlines();occurrences=0
     for j,line in enumerate(lines):
      if line in hits:
       prefix,body=line.rsplit(']: ',1)
       assert body=='Error: No such file or directory' and lines[j+1]==prefix+']: list table inet passwall'
       occurrences+=1
     assert occurrences==len(hits)
     text=(base/'evidence/test.log').read_text()
     assert 'PASS verified service and SOCKS socket alone cannot release a gap with missing forwarding rules'in text
     assert 'PASS real traffic reopens only once a new proxied probe succeeds'in text
     expected.append(dict(run=base.name,count=len(hits),kind='deliberately missing PassWall forwarding table'))
     continue
    events.append(dict(run=base.name,log=name,ok=ok,kind=kind,count=len(hits),samples=[i[:470]for i in hits[:3]]))
(o/'log-flags.json').write_text(json.dumps(events,ensure_ascii=False,indent=1))
print('audited',len(audited),sum(totals.values()),'flagged',collections.Counter((r['ok'],r['kind'])for r in events))
if any(r['ok'] for r in events):
 for v in [v for v in events if v['ok']][:3]:print(v['run'],v['kind'],v['samples'][0][:90])
 raise AssertionError('unreviewed event')
else:
 if os.getenv('INTERIM'): print('intentional controls', len(expected));exit(0)
 assert len(expected)==2
 write('runtime-audit',dict(expected=expected,groups=totals,machine_runs=sum(totals.values()),scanned_logs=len(audited),sorted_log_hashes=hashlib.sha256(''.join(t[2] for t in sorted(audited)).encode()).hexdigest(),checks=sorted(patterns),findings=[{k:r[k]for k in ('run','kind','count','ok')}for r in events]))
