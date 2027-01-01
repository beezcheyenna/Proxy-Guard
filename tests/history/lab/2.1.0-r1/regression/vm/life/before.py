if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from runtime import *
import tarfile
fw=sys.argv[1]
assert fw in ('ow24','is24')
upgrade='upgrade' in sys.argv[2:]
os.environ.update(GROUP7=VER+'-tls-'+fw,CAP7='8')
kitroot=Q.parent
source=kitroot/'src'
build=Q/'prev'
record=json.loads((build/'result.json').read_text())
with Case(fw,'none','r21-udp-baseline') as c:
 c.path.rename(Q.parent/'order/runs'/c.path.name);c.path=Q.parent/'order/runs'/c.path.name
 stage=c.tmp/'kit';stage.mkdir()
 shutil.copy2(source/'tests/udp_retry_order.py',stage/'udp_retry_order.py')
 pkg=build/record['filename']
 assert sha(pkg)==record['sha256']=='cf24e79bba0e5136f3d240340a9e17a37f042eb5ceafcc12ef1bfc8a56e986ec'
 c.info['baseline_ipk']=sha(pkg)
 (stage/'new').mkdir()
 shutil.copy2(pkg,stage/'new'/pkg.name)
 shutil.copy2(SRC/'guest.py',stage/'guest.py')
 with tarfile.open(pkg) as f:
  with tarfile.open(fileobj=f.extractfile('./data.tar.gz')) as t:
   files={x.name.removeprefix('./'):hashlib.sha256(t.extractfile(x).read()).hexdigest() for x in t if x.isfile()}
 (stage/'files.json').write_text(json.dumps({'new':{'files':files,'pkg':'2.0.2-23','sha256':sha(pkg)}}))
 if upgrade:
  prev=Q/'prev'
  old=next(prev.glob('*.ipk'))
  assert sha(old)=='cf24e79bba0e5136f3d240340a9e17a37f042eb5ceafcc12ef1bfc8a56e986ec'
  (stage/'old').mkdir();shutil.copy2(old,stage/'old'/old.name)
  data=json.loads((stage/'files.json').read_text())
  data['old']={'files':json.loads((prev/'files.json').read_text())['luci-app-proxy-guard']['files'],'pkg':'2.0.2-23','sha256':sha(old)}
  (stage/'files.json').write_text(json.dumps(data))
 media=''.join(sha(f)+'  '+str(f.relative_to(stage))+'\n' for f in sorted(stage.rglob('*')) if f.is_file())
 (stage/'media.sha256').write_text(media);(c.path/'media.sha256').write_text(media)
 kit=c.tmp/'kit.raw';image(kit,112,stage)
 g=Machine(c,fw,base(fw),[kit]);g.boot()
 g.do('set -e; test -z "$(ip -4 route show default)"; test -z "$(ip -6 route show default)"; mkdir -p /mnt/pg-test /mnt/pg-evidence; mount -o ro /dev/vdb /mnt/pg-test; mount /dev/vdc /mnt/pg-evidence; cd /mnt/pg-test; sha256sum -c media.sha256 >/tmp/verified; cat /etc/openwrt_release; date -u; test ! -e /usr/lib/lua/proxy_guard_native.so; test ! -e /usr/lib/proxy-guard; python3 -Bu -c "import ssl; print(ssl.OPENSSL_VERSION)"','clean.txt')
 def step(name,cmd):
  dest='/mnt/pg-evidence/'+name+'.log'
  r,s=g.command('cd /mnt/pg-test && ( '+cmd+' ) >'+dest+' 2>&1; x=$?; tail -n 5 '+dest+'; exit $x',195)
  (g.path/(name+'.txt')).write_text(s+'\n')
  c.info.setdefault('tests',{})[name]=r;c.record();log(fw,name,r,s[-480:])
  if r: raise RuntimeError(name+' failed')
 step('install','python3 -Bu guest.py')
 step('module','echo "'+record['module_sha256']+'  /usr/lib/lua/proxy_guard_native.so" | sha256sum -c -')
 step('udp-order','python3 -Bu udp_retry_order.py; test $? = 1')
 c.info['verified']=True
