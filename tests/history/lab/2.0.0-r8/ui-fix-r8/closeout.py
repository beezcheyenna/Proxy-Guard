if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,hashlib,shutil,json,datetime,collections,csv,sys
from pathlib import Path as P
root=P.cwd()
assert root.name=='2.0.0-r8'
def sha(p):
 with p.open('rb') as fd:return hashlib.file_digest(fd,'sha256').hexdigest()
events=[json.loads(line)for line in P('logs/vm.jsonl').open()]
b={e['pid']:e for e in events if e['event']=='boot'}
ex={e['pid']:e for e in events if e['event']=='exited'}
assert set(b)==set(ex)and all(x['rc']==0 for x in ex.values()),(len(b),len(ex))
assert not any(p.is_dir() or p.stat().st_size>0 for p in P('staging').iterdir())
res=P('package/root/www/luci-static/resources')
paths=list((P('src')/res).rglob('*.js'))
files={str(p.relative_to(P('src')/res)):hashlib.sha256(p.read_bytes().replace(b'@PROXY_GUARD_VERSION@',b'2.0.0 (r8)')).hexdigest()for p in paths}
assert len(files)==4
assert P('scripts/mini/ui/measure.cjs').read_text()=='module.exports='+P('src/tests/native_browser_layout.js').read_text()
status=collections.Counter()
closed=set()
for p in sorted(P('runs').glob('*/case.json')):
 m=json.loads(p.read_text());r=p.parent;fw=m['fw'];tag=m['code']
 for v in [d for d in m.values()if isinstance(d,dict)and 'pid'in d]:
  pid=v['pid'];cmd=v['command'];closed.add(pid)
  assert v['exit']==0 and pid in ex and cmd[cmd.index('-nic')+1]=='none' and '-nodefaults'in cmd
  assert all(cmd[i+1].startswith('stream,') and ',addr.type=unix,addr.path='+str(root/'staging') in cmd[i+1]for i,t in enumerate(cmd)if t=='-netdev')
 if not(r/fw/'ui-modes.txt').is_file():
  status['harness_first_attempts']+=1
  continue
 s=(r/fw/'ui-fixed.txt').read_text()
 assert all(h+'  '+key in s for key,h in files.items()),tag
 assert (r/fw/'ui-modes.txt').read_text().count('-rw-r--r--')==4
 assert m['result']=='executed',tag
 status['loaded_fixed_ui']+=1
 status['executed_'+tag.split('-')[1]]+=1
 for file,digest in m['kit'].items():
  if not file.startswith(('ui/','guest/')):continue
  original=P(m['script'])/file
  if tag=='v1-verify-is24-c'and file=='ui/check.cjs':original=P('checks/original-verify.cjs')
  assert sha(original)==digest,(tag,file)
 log=r/'browser/evidence/ui.jsonl'
 ev=[json.loads(s)for s in log.open()]
 assert any(e['id']=='complete' and e['value'] for e in ev)
 assert not any(e['id']=='http' and e.get('detail','').endswith('.js')for e in ev)
assert closed==set(b)
left=[]
for p in P('/proc').glob('[0-9]*/comm'):
 try:
  if p.read_text().startswith('qemu-system')and str(root).encode()in (p.parent/'cmdline').read_bytes():left.append(p.parent.name)
 except OSError:pass
assert not left
summary=dict(root=str(root),checked_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),boots=len(b),exits=len(ex),nonzero=0,peak=max(e['count']for e in events),status=status,active=left,overlays_left=0,free_gib=round(shutil.disk_usage(root).free/2**30,2),installed_ui=files)
print(summary)
P('checks/final.json').write_text(json.dumps(summary,indent=2))
with P('checks/index.tsv').open('w',encoding='utf-8-sig',newline='')as t:
 w=csv.writer(t,delimiter='\t');w.writerow(['相对路径','大小','SHA256'])
 for f in sorted(P('.').rglob('*')):
  if f.is_file() and str(f)!='checks/index.tsv':w.writerow([str(f),f.stat().st_size,sha(f)])
