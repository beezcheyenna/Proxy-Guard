if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from runtime import *
fw,key,side=sys.argv[1:4]
mode=sys.argv[4] if len(sys.argv)>4 else 'measure'
assert fw in ('ow24','is24') and key in CLIENTS and side in ('prev','candidate')
os.environ.update(GROUP7=VER+'-client-'+fw,CAP7='8')
rev=os.environ['CMPREV'];assert rev in ('5','6') and side=='candidate'
assert rev=='6'
variant=os.environ['ARM']; assert variant in ('candidate','probe','timer','timerb')
build=Q.parent/variant
pkg=next(build.glob('*.ipk'))
assert sha(pkg)==(build/'SHA256SUMS').read_text().split()[0]
with Case(fw,key,mode+'-'+side) as c:
 c.info.update(arm=variant,tag=os.environ['TAG'])
 c.info.update(variant='2.1.0-r'+rev,cores=3,cmp_rev=rev)
 c.path.rename(Q.parent/'comparison/runs'/c.path.name);c.path=Q.parent/'comparison/runs'/c.path.name
 work=c.tmp/'kit';work.mkdir()
 shutil.copytree(SRC/'client',work/'guest')
 (work/'version').write_text(rev)
 (work/'opts').write_text('vless tcp\n')
 shutil.copy2(pkg,work/pkg.name)
 c.info['ipk']=sha(pkg)
 c.info['kit']={str(p.relative_to(work)):sha(p) for p in work.rglob('*') if p.is_file()}
 (work/'sha256sums').write_text(''.join(f'{v}  {n}\n'for n,v in c.info['kit'].items()))
 kit=c.tmp/'kit.raw';image(kit,16,work)
 media=ROOT/'projects/2.0.1-2.0.2/media'
 drives=[kit,ROOT/'projects/proxy-guard-lab/feeds'/('deps-'+fw+'.raw'),media/'clients-ipk.raw',media/'peer.raw',LAB/'media'/('mods-'+fw+'.raw')]
 extra=mode in ('hy','ss','naive')
 if extra:drives.append(media/'proto202.raw')
 c.info['disks']={str(p):sha(p) for p in drives}
 g=Machine(c,fw,base(fw),drives);g.boot()
 g.do('set -e; test -z "$(ip -4 route show default)"; test -z "$(ip -6 route show default)"; cat /etc/openwrt_release; uname -r; test ! -e /etc/config/proxy_guard','base.txt')
 g.do(('set -e;mkdir -p /mnt/qa /mnt/deps /mnt/pg-clients /mnt/service /mnt/mods /mnt/out; mount -o ro /dev/vdb /mnt/qa; mount -o ro /dev/vdc /mnt/deps; mount -o ro /dev/vdd /mnt/pg-clients; mount -o ro /dev/vde /mnt/service; mount -o ro /dev/vdf /mnt/mods; mount /dev/vdg /mnt/out; cd /mnt/qa; sha256sum -c sha256sums').replace('/dev/vdg','/dev/vdh' if extra else '/dev/vdg'),'clean.txt')
 if extra:g.do('set -e; mkdir -p /mnt/pg-protocol;mount -o ro /dev/vdg /mnt/pg-protocol;cd /mnt/pg-protocol;sha256sum -c SHA256SUMS;opkg install clients/libatomic*.ipk clients/hysteria*.ipk clients/shadowsocks-rust-sslocal*.ipk clients/naiveproxy*.ipk','protocol.txt',180)
 g.do('sh /mnt/qa/guest/init.sh '+key+' >/mnt/out/init.log 2>&1; x=$?; tail -n 5 /mnt/out/init.log; exit $x','init.txt',400)
 hashes=json.loads((build/'files.json').read_text())['luci-app-proxy-guard']['files']
 for path in ['usr/lib/ucode/proxy_guard_observe.so','usr/lib/proxy-guard/fast-watch.uc','usr/lib/proxy-guard/fast-state.uc']:
  if path not in hashes: path=next(f for f in hashes if f.endswith(path.split('/')[-1]))
  assert hashes[path] in g.do('sha256sum /'+path,path.split('/')[-1]+'.txt')
 log(fw,key,'guest installed')
 cmd='python3 -Bu /mnt/qa/guest/measure.py '+' '.join([fw,key,mode,'vless','tcp',side,*sys.argv[5:]])+' >/mnt/out/measure.log 2>&1; rc=$?;tail -c 490 /mnt/out/measure.log;exit $rc'
 out=g.do(cmd,'measure.txt',1340);log(fw,key,out[-370:])
 c.info['verified']=True
