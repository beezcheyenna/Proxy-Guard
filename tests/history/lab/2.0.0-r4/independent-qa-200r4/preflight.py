if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from runner import *
old=P(os.environ['OLD'])
files={}
expected={}
for p in (old/'runs').glob('*/case.json'):
 rec=json.loads(p.read_text())
 if rec.get('result')=='executed':
  expected[base(rec['fw'])]=rec['source_media']['deps']
for fw in FW:
 disk=base(fw);paths=chain(disk);print(fw,paths,flush=True)
 for p in paths:files[p]='base'
 deps=(LAB/'newlab' if fw in ['im24','is25'] else ROOT/'projects/proxy-guard-lab')/'feeds'/('deps-'+fw+'.raw')
 for p in [deps,LAB/'media'/('mods-'+fw+'.raw'),LAB/'media/service.raw']:files[p]='offline-feed'
for directory,path in [(BROWSER,BROWSER/'browser-media.sha256'),(LAB,LAB/'records/client-media.sha256')]:
 for ln in path.read_text().splitlines():
  h,n=ln.split();p=directory/n;expected[p]=h;files[p]='browser-client'
for v in ['24','25']:
 files[LAB/'vm/base'/('arm'+v+'.raw')]='arm'
 kernel=next((LAB/'cache').glob('openwrt-'+v+'.*-armsr-armv8-generic-kernel.bin'))
 files[kernel]='arm-kernel'
 expected[kernel]=next(json.loads(p.read_text())['kernel'] for p in (old/'arm').glob('arm'+v+'*/arm.json'))
for p in (LAB/'build/arm-liveC14').glob('*/*'):
 if p.name in ['deps','feeds','repositories','keys']:
  for f in ([p] if p.is_file()else p.rglob('*')):
   if f.is_file():files[f]='arm-dep'
records={}
for p,kind in files.items():
 assert p.is_file()and p.resolve().is_relative_to(ROOT),p
 if p.suffix=='.qcow2':call('qemu-img','check','-q',p)
 h=sha(p)
 if p in expected:assert expected[p]==h,(p,h,expected[p])
 records[str(p)]=[kind,h,p.stat().st_size,p in expected]
save(Q/'inventory/bases.json',records)
print('validated',len(records),'media and files,',len(expected),'previous digests')
