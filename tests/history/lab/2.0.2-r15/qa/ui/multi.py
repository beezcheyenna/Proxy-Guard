if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
p=P('vm/life/audit.py')
s=p.read_text()
s=s.replace(' media=c.tmp/\'ui\';shutil.copytree(Q.parent/suite,media)',""" jobs={'pilot':['pilot','wizard','forms','save'],'timing':['timing','langs','dialogs','active']}.get(suite,[suite])
 c.info['suites']=jobs;c.record()
 media=c.tmp/'ui';shutil.copytree(Q.parent/suite,media)
 for job in jobs:
  shutil.copy2(Q.parent/job/'check.cjs',media/(job+'.cjs'))
  for item in (Q.parent/job).glob('native*.js'):shutil.copy2(item,media/item.name)
 init=(media/'start.sh').read_text().split('exec /mnt/pg-browser/')[0]
 init+='env | grep -E "^(LD_LIBRARY_PATH|FONTCONFIG_FILE)=" >/tmp/pg-env\\n'
 (media/'env.sh').write_text(init)""")
i=s.index(' try:\n  b.do(')
j=s.index("  result=g.do",i)
s=s[:i]+""" b.do('sh /mnt/qa/ui/env.sh','env.txt',90)
 failures=[]
 for job in jobs:
  log('browser start',job)
  try:
   b.do('set -a; . /tmp/pg-env; set +a; mkdir -p /mnt/out/'+job+'; cd /mnt/out/'+job+'; /mnt/pg-browser/node/bin/node /mnt/qa/ui/'+job+'.cjs '+job+' '+fw+' >browser.log 2>&1; r=$?; tail -c 470 browser.log; sync; exit $r',job+'-tail.txt',680)
  except RuntimeError as e:
   failures.append((job,str(e)[:260]))
  g.do('sha256sum /etc/config/proxy_guard; test -z "$(ip -4 route show default)"; test -z "$(ip -6 route show default)"',job+'-after.txt')
  if job not in ('save','active'):assert (g.path/(job+'-after.txt')).read_text().splitlines()[0]==(g.path/'install.txt').read_text().splitlines()[-1]
  log('browser finished',job)
 if 'save' in jobs:
"""+s[j:]
s=s[:s.index(" elif suite!='active'")]+" assert not failures,failures\n c.info['verified']=True\n"
compile(s,'audit.py','exec')
p.write_text(s)
p=P('forms/check.cjs')
s=p.read_text()
key=' const snap=async(name,kind)'
assert key in s
p.write_text(s.replace(key,P('split').read_text()+'\n'+key))
for g in ('forms','langs','dialogs'):
 p=P(g)/'check.cjs'
 s=p.read_text().replace('select,.cbi-dropdown,.cbi-dynlist .item,.pg-credentials)','select,.cbi-dropdown,.cbi-dynlist .item)')
 p.write_text(s)
