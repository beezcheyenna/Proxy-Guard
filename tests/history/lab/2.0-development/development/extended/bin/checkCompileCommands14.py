if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,json,csv,re,hashlib
w=P(os.environ['W']);o=P(os.environ['out']);dest=o/'results'
assert w==P.cwd() and o==w/'artifacts/v14'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def save(n,d):(dest/(n+'.json')).write_text(json.dumps(d,indent=1)+'\n')
def table(n,rs):
 with (dest/(n+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
  doc=csv.DictWriter(f,list(rs[0]));doc.writeheader();doc.writerows(rs)
def read(n):return json.loads(n.read_bytes())
def csvs(n):return list(csv.DictReader((dest/(n+'.csv')).open(encoding='utf-8-sig')))
import shlex,collections
sources={x.name:sha(x)for x in (w/'src/package/src').glob('*.c')}
assert len(sources)==11
expected={n.replace('.c','.o')for n in sources}
builds={b['target']:b for b in csvs('gnu17-package-comparison')}
assert len(builds)==10
reports=[]
for key,b in sorted(builds.items()):
 v,arch=key.split('-',1)
 trial=read(w/'build'/('sdk17-'+key)/'trial.json')
 sdk=P(trial['sdk']).name
 assert trial['target']==arch
 release={'24':'24.10.8','25':'25.12.6'}[v]
 assert sdk.startswith('openwrt-sdk-'+release+'-') and re.fullmatch('[0-9a-f]{64}',trial['sdk_sha256'])
 f=w/'logs'/('sdk17-'+release+'-'+arch+'.log')
 for source,f in [('OpenWrt SDK',f),('release',w/'builds'/('C-'+key)/'build.log'),('rebuild',w/'build/rebuild-v14d'/('C-'+key)/'build.log')]:
  if source=='rebuild':assert sha(f)==b['compile_log_sha256']
  lines=f.read_text().splitlines()
  issues=[l for l in lines if re.search(r'\b(?:warning|error):',l,re.I)]
  assert not issues,(key,len(issues))
  commands=[shlex.split(l)for l in lines if re.match(r'^\S+gcc ',l)]
  cc=('x86_64' if arch=='x86_64'else'aarch64')+'-openwrt-linux-musl-gcc'
  assert len(commands)==14 and all(P(cmd[0]).name==cc for cmd in commands)
  objs={};linked={};abi=set()
  for cmd in commands:
   destfile=cmd[cmd.index('-o')+1]
   if '-c' in cmd:
    src=cmd[cmd.index('-c')+1]
    assert src in sources and destfile==src[:-2]+'.o' and src not in objs
    assert [s for s in cmd if s.startswith(('-std=','--std=','-ansi'))]==['-std=gnu17']
    assert {'-fPIC','-D_GNU_SOURCE','-Wall','-Wextra','-Wformat=2','-DPG_VERSION="2.0.0"'}<=set(cmd)
    if source=='OpenWrt SDK':
     assert '-Werror=format-security' in cmd and not any(s.startswith('-Wno-') or s=='-w' for s in cmd)
    else:
     assert '-Werror' in cmd and '-w' not in cmd and {s for s in cmd if s.startswith('-Wno-')}=={'-Wno-unused-parameter','-Wno-missing-field-initializers'}
    objs[src]=destfile
    abi.add(' '.join(s for s in cmd if s.startswith(('-mcpu=','-march=','-mtune='))) or 'SDK default')
   else:
    assert destfile not in linked and destfile in ('proxy-guard-core','proxy_guard_native.so','proxy_guard_observe.so')
    assert ('-pie' if destfile=='proxy-guard-core'else'-shared')in cmd
    linked[destfile]=[t for t in cmd if t.endswith('.o')]
  assert len(objs)==11 and len(linked)==3 and set(objs.values())==set(t for lst in linked.values()for t in lst)==expected
  assert len(abi)==1
  if source!='OpenWrt SDK':
   target_flags={'x86_64':'-march=x86-64 -mtune=generic','aarch64_generic':'-march=armv8-a'}.get(arch,'-mcpu='+arch.replace('aarch64_',''))
   assert abi=={target_flags}
  reports.append(dict(target=key,source=source,sdk=sdk,compiler=cc,cpu_flags=next(iter(abi)),c_standard='gnu17',compilations=len(objs),linked_outputs=len(linked),linked_objects=linked,warnings=0,errors=0,log_sha256=sha(f),package=b['package'],packaged_sha256=trial['compiled_sha256'] if source=='OpenWrt SDK'else b['gnu17_sha256']))
 assert reports[-1]['linked_objects']==reports[-2]['linked_objects']==reports[-3]['linked_objects']
assert len(reports)==30
save('compiler-inspection',dict(files=sources,translation_units=sum(r['compilations']for r in reports),links=sum(r['linked_outputs']for r in reports),builds=reports))
print(len(reports),'builds',len(sources),'C inputs; all gnu17, version, warnings, object coverage and linkage passed')
