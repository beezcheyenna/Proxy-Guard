if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import hashlib
q=P.cwd()
for d in sorted(P('scripts').iterdir()):
 for n in ('runner.py','vmguard.py'):
  p=d/n;s=p.read_text().replace('2.0.0-r8',q.name)
  if n=='runner.py' and "self.info['ui_revision']" not in s:
   a="  self.info['kit']="
   s=s.replace(a,"""  rev=os.environ['FIXREV']
  assert re.fullmatch('v[0-9]+',rev)
  ui_src=Q/rev/'package/root/www/luci-static/resources'
  self.info['ui_revision']=rev
  patches={}
  for path in ui_src.rglob('*.js'):
   rel=path.relative_to(ui_src)
   target_ui=work/'fix'/rel
   target_ui.parent.mkdir(exist_ok=True,parents=True)
   target_ui.write_bytes(path.read_bytes().replace(b'@PROXY_GUARD_VERSION@',b'2.0.0 (r8)'))
   patches[str(rel)]=sha(target_ui)
  assert set(patches)=={'proxy_guard_setup.js','view/proxy-guard/overview.js','view/proxy-guard/raw.js'}
  self.info['patched_resources']=patches
"""+a)
   a='  return machine\n def run(self):'
   s=s.replace("P(Q/'src/package/root/www/luci-static/resources')","P(Q/'baseline/package/root/www/luci-static/resources')")
   s=s.replace(a,"""  fixed=machine.do('set -e; cd /www/luci-static/resources; '+''.join('cp /mnt/qa/fix/'+k+' '+k+'; ' for k in patches)+'sha256sum view/proxy-guard/*.js proxy_guard*.js; ubus call proxy_guard status','ui-fixed.txt')
  for k,h in patches.items():assert h+'  '+k in fixed
  assert '763214c9b3ec761924b4435af6347c4487b141890de4e4226c566da9ced3ccad' in fixed
"""+a)
   assert "fixed=machine.do" in s
  p.write_text(s)
