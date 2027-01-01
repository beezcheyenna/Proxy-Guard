if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
for p in [*P('arm').glob('*.py'),*P('life').glob('*.py')]:
 s=p.read_text().replace('2.0.0-r10',P.cwd().name).replace('2.0.0-10','2.0.1-2').replace('2.0.0-r10','2.0.1-r2').replace('2.0.0 (r10)','2.0.1 (r2)').replace('r10.json','r2.json').replace("'r10'","'r2'").replace(r'2\.0\.0-r?10',r'2\.0\.1-r?2').replace("=='2.0.0'","=='2.0.1'").replace("]==10","]==2").replace("')==10","')==2").replace('f717d034ac2ff3aef591e962ec6727f35b249ba35a01f453c34a469bdc9a7d82','3a914d11e39014d21b255a8e81ffc795aed5743a7e8ced2789c5ccec64990a52').replace('2632ceee1f7f7bdc4d339e969b7dd6379bbb9ca9355e6b724839ca456add7a6c','faf5a67857b5817721b4cde3321a72087030f538d2b66c00269bb16f035be090')
 if p.name=='host.py':s=s.replace(",('r9',Q/'prev'),('same',Q/'control'),('legacy',SRC/'legacy')","")
 if p.name=='guest-life.py':s=s.replace("  shutil.copy2(media/","  if not (keys/'proxy-guard-local.pem').exists():shutil.copy2(media/").replace("  print(run('apk','--keys-dir'","  good(sha(keys/'proxy-guard-local.pem')==sha(stage/'r8/proxy-guard-local.pem'),'original release key')\n  print(run('apk','--keys-dir'")
 if p.name=='target_upgrade.py':
  s=s.replace("assert chip in ('a53'","assert chip in ('g','a53'").replace("old.glob('*_aarch64_cortex-'+chip","old.glob('*_aarch64_'+('generic' if chip=='g' else 'cortex-'+chip)").replace('--keys-dir /mnt/pg/candidate-keys','--keys-dir /mnt/pg/prior-keys')
 if p.name=='reference.py':
  s=s.replace(r'\s*10$',r'\s*2$').replace('RELEASE:=10','RELEASE:=2').replace("'cortex-a76'):","'cortex-a76','x86_64'):").replace("arch='aarch64_'+chip","arch='aarch64_'+chip if chip!='x86_64' else chip").replace('==183 for k','==(183 if arch!="x86_64" else 62) for k').replace("   print('PASS'",'''   if arch=='x86_64':(Q/'life'/(fmt+'.json')).write_text(json.dumps({'luci-app-proxy-guard':dict(arch=arch,version='2.0.1-2',files={k:h(b) for k,b in data.items()})}))
   print('PASS' ''').replace(".open('x')",".open('w')")
 p.write_text(s)
