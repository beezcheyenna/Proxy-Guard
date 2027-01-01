if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path
src=Path('runner.py').read_text().replace('  self.rec[\'kit\']=', '''  from fixture_gen import gen
  loop=pack/'loopback';loop.mkdir()
  for x in ('loopback','client.lua','service.sh'):
   shutil.copy2(SRC/'fixture'/x,loop/x)
  assert (loop/'loopback').stat().st_size>1000000
  gen(loop)
  (loop/'sha').write_text(''.join(sha(f)+'  '+f.name+'\\n' for f in sorted(loop.glob('*'))))
  self.rec['kit']=''')
src=src.replace("  self.rec['result']='executed'",'''  test=self.do('sh /mnt/pg/loopback/service.sh','loopback.log',200)
  assert 'ARM-loopback-TLS-pass' in test
  self.rec['tls']=True
  self.rec['result']='executed' ''')
src=src.replace('  a.stop()','''  a.stop()
  if a.proc is None or a.proc.poll() is not None:
   for n in ('pack/loopback/synthetic.key','input.raw'):
    t=a.tmp/n
    if t.exists() and t.resolve().is_relative_to(a.tmp):t.unlink()''')
compile(src,'tlsrun.py','exec')
Path('tlsrun.py').write_text(src)
p=Path('matrix.py')
p.write_text(p.read_text().replace("'runner.py'", "'tlsrun.py' if c in ('a53','a72') else 'runner.py'"))
p=Path('audit.py')
t=p.read_text().replace("meta['runner']==hashfile('runner.py')", "meta['runner']==hashfile('tlsrun.py' if rec.get('tls') else 'runner.py')")
t=t.replace("  verify('no-system-curl-CA-present'",'''  verify(read('private-probe.log').split()==['7','0','0','3','0','0'],'missing local proxy or cleartext URL')
  if rec['chip']in ('a53','a72'):
   fixture=read('loopback.log')
   verify('ARM-loopback-TLS-pass' in fixture and 'TLSv1.2 'in fixture and 'TLSv1.3 'in fixture and 'mismatch.test' in fixture and 'mismatch rejected' in fixture,'loopback TLS')
  verify('no-system-curl-CA-present' ''')
compile(t,'audit.py','exec');p.write_text(t)
