if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from runtime import *
fw,key,mode=sys.argv[1:4]
flavour=sys.argv[4] if len(sys.argv)>4 else 'toggle'
assert fw in ('ow24','is24') and key in ('pwxr','pwsr') and mode in ('redirect','tproxy')
assert flavour in ('toggle','upgrade','cold','restart','tw','en','log','baseline')
os.environ.update(GROUP7='pw27-compat-'+fw,CAP7='8')
root=Q.parent
pkg=next(CAND.glob('*.ipk'))
assert sha(pkg)==json.loads((CAND/'result.json').read_text())['sha256']==(CAND/'SHA256SUMS').read_text().split()[0]
with Case(fw,key,mode+'-'+flavour) as c:
 c.path.rename(Q.parent/'boots/runs'/c.path.name);c.path=Q.parent/'boots/runs'/c.path.name
 work=c.tmp/'kit';work.mkdir()
 test=os.environ.get('TEST_RELOAD','normal');assert test in ('reader','audit','normal');c.info['reload_test']=test
 (work/'fault').write_text(test)
 shutil.copytree(SRC/'client',work/'guest')
 (work/'version').write_text('8')
 (work/'opts').write_text('vless tcp\n')
 shutil.copy2(pkg,work/pkg.name)
 c.info['ipk']=sha(pkg)
 d=work/'pw';d.mkdir()
 assets=json.loads((root/'packages/release.json').read_text())['assets']
 for f in (root/'packages').glob('*.ipk'):
  record=next(a for a in assets if '23.05-24.10_'+f.name==a['name'])
  assert record['digest']=='sha256:'+sha(f)
  shutil.copy2(f,d/f.name)
 c.info['kit']={str(p.relative_to(work)):sha(p) for p in work.rglob('*') if p.is_file()}
 (work/'sha256sums').write_text(''.join(f'{v}  {n}\n'for n,v in c.info['kit'].items()))
 kit=c.tmp/'kit.raw';image(kit,16,work)
 media=ROOT/'projects/2.0.1-2.0.2/media'
 drives=[kit,ROOT/'projects/proxy-guard-lab/feeds'/('deps-'+fw+'.raw'),media/'clients-ipk.raw',media/'peer.raw',LAB/'media'/('mods-'+fw+'.raw')]
 c.info['disks']={str(p):sha(p) for p in drives}
 g=Machine(c,fw,base(fw),drives);g.boot()
 g.do('set -e; test -z "$(ip -4 route show default)"; test -z "$(ip -6 route show default)"; cat /etc/openwrt_release; uname -r; test ! -e /etc/config/proxy_guard','base.txt')
 g.do('set -e;mkdir -p /mnt/qa /mnt/deps /mnt/pg-clients /mnt/service /mnt/mods /mnt/out; mount -o ro /dev/vdb /mnt/qa; mount -o ro /dev/vdc /mnt/deps; mount -o ro /dev/vdd /mnt/pg-clients; mount -o ro /dev/vde /mnt/service; mount -o ro /dev/vdf /mnt/mods; mount /dev/vdg /mnt/out; cd /mnt/qa; sha256sum -c sha256sums','clean.txt')
 g.do('sh /mnt/qa/guest/init.sh '+key+' >/mnt/out/init.log 2>&1; x=$?; tail -n 5 /mnt/out/init.log; exit $x','init.txt',375)
 hashes=json.loads((CAND/'files.json').read_text())['luci-app-proxy-guard']['files']
 files=['proxy_guard_observe.so','fast-watch.uc','passwall-path-sync.uc','passwall-verdict.uc','passwall-proof.uc','worker.lua','passwall-log.uc','passwall-lock.uc','passwall-events.sh','core.lua']
 actual=g.do('sha256sum '+' '.join('/'+next(f for f in hashes if f.endswith('/'+name)) for name in files),'modules.sha')
 for name in files:
  assert next(v for f,v in hashes.items() if f.endswith('/'+name)) in actual
 log(fw,key,'2.1.0-r8 verified',flavour)
 c.info['verified']=True
 runner='cold27.py' if flavour=='cold' else 'inspect27.py'
 ids=[]
 for n in range(4):
  if n:
   g.do('sync')
   g.sock.sendall(b'reboot\r')
   g.started=False
   end=time.monotonic()+120;boot=b''
   while time.monotonic()<end:
    boot=(boot+g.read(.45))[-6000:]
    if b'GRUB' in boot or b'Booting ' in boot or b'Linux version' in boot or b'activate this console' in boot:break
   else:raise TimeoutError("No new kernel or bootloader")
   g.wait_ready()
   g.do('set -e;mkdir -p /mnt/qa /mnt/deps /mnt/pg-clients /mnt/service /mnt/mods /mnt/out; mount -o ro /dev/vdb /mnt/qa; mount -o ro /dev/vdc /mnt/deps; mount -o ro /dev/vdd /mnt/pg-clients; mount -o ro /dev/vde /mnt/service; mount -o ro /dev/vdf /mnt/mods; mount /dev/vdg /mnt/out; cd /mnt/qa; sha256sum -c sha256sums','restore-'+str(n)+'.txt')
  ident=g.do('cat /proc/sys/kernel/random/boot_id','boot-'+str(n)+'.txt').strip()
  assert ident not in ids
  ids.append(ident);c.info['distinct_boots']=len(ids);c.record()
  cmd='python3 -Bu /mnt/qa/guest/'+runner+' '+' '.join([fw,key,mode,flavour,str(n)])+' >>/mnt/out/experiment.log 2>&1; rc=$?;tail -c 520 /mnt/out/experiment.log;exit $rc'
  out=g.do(cmd,'experiment-'+str(n)+'.txt',390);log(fw,key,n,out[-240:])
 c.info['experiment']=True
