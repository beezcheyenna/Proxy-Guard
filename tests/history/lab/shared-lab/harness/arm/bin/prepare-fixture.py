"""Derive an external isolated peer and network setup from the shipped test fixture.
Only creates an independent case media file, and never alters the source checkout."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
p=P('../source/tests/native_client_fixture.py')
s=p.read_text()
s=s[:s.index('def wait_openclash_ready(')]
a=s.index(' # Locate the actual br-lan')
b=s.index(' deadline=time.monotonic()+45',a)
s=s[:a]+s[b:]
a=s.index(" cmd('ip','route','replace','9.9.9.9")
b=s.index(" cmd('sysctl','-w','net.ipv4",a)
s=s[:a]+""" cmd('ip','link','set','pglan0','up')
 cmd('ip','link','set','pgwan0','master','br-labwan')
 cmd('ip','link','set','pgwan0','up')
 cmd('ip','link','set','br-labwan','up')
 deadline=time.monotonic()+40
 while time.monotonic()<deadline:
  if all(cmd('ping',*opt,'-c','1','-W','1',addr,check=False).returncode==0 for opt,addr in [((), '10.88.0.2'),(('-6',),'fd88::2')]):break
  time.sleep(1)
 else:raise AssertionError(('isolated bridge peer unavailable',cmd('ip','-br','addr').stdout))
 cmd('ip','route','replace','9.9.9.9/32','via','10.88.0.2','dev','br-labwan')
 cmd('ip','route','replace','9.9.9.10/32','via','10.88.0.2','dev','br-labwan')
 cmd('ip','-6','route','replace','2001:4860:99::9/128','via','fd88::2','dev','br-labwan')
"""+s[b:]
s=s.replace(" backend={'log':{'loglevel':'warning'}"," backend={'log':{'loglevel':'warning','access':str(D/'backend.access')}")
s=s.replace("   official=self.headers.get('Host')=='hb.pghb.app'",'''   h=self.headers.get('Host')
   probe=h in ('www.gstatic.com','connectivity-check.ubuntu.com','hb.pghb.app')
   delayed=probe and Path('/tmp/pg-delay').exists()
   with open('/mnt/pg-evidence/peer-web.jsonl','a') as out:
    print(json.dumps(dict(t=time.monotonic(),name=h,delayed=delayed)),file=out,flush=True)
   if delayed:time.sleep(7)
   if self.path.startswith('/client/'):
    body=json.dumps(dict(local=self.connection.getsockname()[0],src=self.client_address[0],path=self.path)).encode()
    self.send_response(200);self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body);return
   official=h=='hb.pghb.app' ''')
s=s.replace("  server=TLS((host,443),Http)\n  threading.Thread(target=server.serve_forever,daemon=True).start()", """  for port in [443,8443]:
   server=TLS((host,port),Http)
   threading.Thread(target=server.serve_forever,daemon=True).start()""")
s+="""
if __name__=='__main__':
 assert Path('/.pg-arm-lab').exists() and not Path('/sys/class/net/eth0').exists()
 if sys.argv[1]=='setup':setup()
 elif sys.argv[1]=='servers':servers()
"""
compile(s,'fixture.py','exec')
P('guest/measure/fixture.py').write_text(s)
