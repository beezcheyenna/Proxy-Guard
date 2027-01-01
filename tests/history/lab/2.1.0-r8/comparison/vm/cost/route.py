if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from runtime import *
os.environ.update(GROUP7='pgr8-verify',CAP7='8')
jobs,iterations,seed=sys.argv[1:4]
assert seed in ('7','8')
CAND=P(os.environ['R7'])/'candidate' if seed=='7' else CAND
assert jobs in ('0','6') and iterations.isnumeric() and seed.isnumeric()
with Case('ow24','none','query'+jobs+'-'+seed) as c:
 c.path.rename(Q.parent/'qbench/runs'/c.path.name);c.path=Q.parent/'qbench/runs'/c.path.name
 c.info.update(variant='2.1.0-r'+seed,jobs=jobs,rounds=iterations,seed=seed)
 work=c.tmp/'kit';work.mkdir();shutil.copy2(Q.parent/'qbench'/'execute',work/'bench')
 for v in '78':
  bp=P(os.environ['R'+v])
  shutil.copy2(bp/'native/proxy_guard_native.so',work/('lib'+v+'.so'))
  files=json.loads((bp/'candidate/files.json').read_text())['luci-app-proxy-guard']['files']
  assert sha(work/('lib'+v+'.so'))==next(d for p,d in files.items()if p.endswith('/proxy_guard_native.so'))
  shutil.copy2(Q.parent/'qbench'/('query'+v),work/('query'+v))
 shutil.copy2(SRC/'client/init.sh',work/'init.sh')
 (work/'version').write_text(seed)
 pkg=next(CAND.glob('*.ipk')); h0=sha(pkg)
 assert h0==(CAND/'SHA256SUMS').read_text().split()[0]
 c.info['ipk']=h0;shutil.copy2(pkg,work/pkg.name)
 c.info['kit']={f.name:sha(f)for f in work.iterdir()}
 (work/'sha256sums').write_text(''.join(f'{v}  {k}\n'for k,v in c.info['kit'].items()))
 kit=c.tmp/'kit.raw';image(kit,16,work)
 h=sha(work/'bench');c.info['meter']=h
 g=Machine(c,'ow24',base('ow24'),[kit]);g.boot()
 g.do('set -e;test -z "$(ip -4 route show default)"; test -z "$(ip -6 route show default)";test ! -e /etc/config/proxy_guard;mkdir -p /mnt/qa /mnt/out;mount -o ro /dev/vdb /mnt/qa;mount /dev/vdc /mnt/out;cat /etc/openwrt_release;uname -r','base.txt')
 g.do('set -e;cd /mnt/qa;sha256sum -c sha256sums;echo "'+h+'  bench"|sha256sum -c -;echo "'+h0+'  '+pkg.name+'"|sha256sum -c -','verify.txt')
 g.do('sh /mnt/qa/init.sh none >/mnt/out/init.log 2>&1;r=$?;tail -7 /mnt/out/init.log;exit $r','init.txt',240)
 hx=json.loads((CAND/'files.json').read_text())['luci-app-proxy-guard']['files']
 hh=next(h for path,h in hx.items()if path.endswith('proxy_guard_native.so'))
 assert hh in g.do('sha256sum /usr/lib/lua/proxy_guard_native.so','native-hash.txt')
 out=g.do('ulimit -c 0;sh /mnt/qa/bench '+seed+' >/mnt/out/log.txt 2>/mnt/out/err.txt;x=$?;tail -c 310 /mnt/out/err.txt;wc -l /mnt/out/log.txt;exit $x','result.txt',400);print(out)
 assert 'all blocks ok' in out
 c.info['verified']=True
