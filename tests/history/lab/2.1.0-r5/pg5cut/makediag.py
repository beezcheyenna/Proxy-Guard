if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import shutil,hashlib,sys
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
for opt in sys.argv[1:]:
 mode,suf=opt.split(':')
 assert suf in ['6','0','OC']
 root=P('vm')/(mode+suf)
 shutil.copytree(P('vm')/('stock'+suf),root)
 module=P('diag-'+mode)/'diag.so'
 newhash=sha(module);stockhash=sha(P('diag-clean/diag.so'))
 assert newhash!=stockhash
 shutil.copy2(module,root/'client/diag.so')
 p=root/'route.py';s=p.read_text()
 loc=" log(fw,key,'guest installed')"
 assert s.count(loc)==1
 s=s.replace(loc,loc+'''
 # Test build only. Check stock files first and keep both identities.
 assert sha(SRC/'client/diag.so')=='%s'
 c.info['test_module_sha256']=sha(SRC/'client/diag.so')
 c.info['test_variant']='%s'
 s=g.do('set -e;test -e /etc/pgvm-fixture;test -e /.proxy-guard-test-root;test "$(uci get proxy_guard.main.enabled)" = 0; cd /usr/lib/ucode; sha256sum proxy_guard_observe.so; cp /mnt/qa/guest/diag.so ./pg-lab.so; mv ./pg-lab.so ./proxy_guard_observe.so; sha256sum proxy_guard_observe.so','profile.txt')
 assert '%s' in s and '%s' in s
'''%(newhash,mode,stockhash,newhash))
 compile(s,str(p),'exec');p.write_text(s)
