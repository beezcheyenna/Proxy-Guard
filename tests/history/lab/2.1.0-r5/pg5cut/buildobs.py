if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,sys,hashlib,subprocess as sp,shutil,shlex
lab=P.cwd()
old=P(os.environ['OLD'])
sdk=P(os.environ['W'])/'sdk-24-x86_64'
stage=next((sdk/'build_dir').glob('target-*/luci-app-proxy-guard-2.1.0'))
tool=next((sdk/'staging_dir').glob('toolchain-*/bin'))
os.environ.update(STAGING_DIR=str(next((sdk/'staging_dir').glob('target-*'))),PATH=str(tool)+':'+os.environ['PATH'])
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
log=(old/'logs/compile.log').read_text().splitlines()
def run(d,suffix):
 line=next(l for l in log if l.startswith('x86_64-openwrt-linux-musl-gcc ') and l.endswith(suffix))
 cmd=shlex.split(line)
 assert not any(arg.startswith('-o/') for arg in cmd)
 sp.run(cmd,cwd=d,check=True)
for mode in sys.argv[1:]:
 assert mode in ['clean','profile','quick','prio','paired','adaptive','balanced','tick']
 dst=lab/('diag-'+mode);dst.mkdir()
 for f in (old/'src/package/src').iterdir():
  if f.suffix in ['.c','.h']:
   if (stage/f.name).exists():assert sha(f)==sha(stage/f.name)
   shutil.copy2(f,dst/f.name)
 if mode!='clean':
  from profile_src import instrument
  instrument(dst,mode)
 for target in ['observe','common','permit','inventory']:
  run(dst,'-c '+target+'.c -o '+target+'.o')
 run(dst,'-o proxy_guard_observe.so observe.o common.o permit.o inventory.o -lucode -pthread')
 so=dst/'diag.so'
 sp.run([next(tool.glob('*musl-strip')),'--strip-unneeded','-o',so,dst/'proxy_guard_observe.so'],check=True)
 print(mode,sha(so),sha(old/'native/proxy_guard_observe.so'))
 if mode=='clean':assert sha(so)==sha(old/'native/proxy_guard_observe.so')
