"""Keep interface, direction and DNS IDs only for one.test on this isolated guest."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import sys,time,socket,struct,pathlib
P=pathlib.Path
assert P('/etc/pgvm-fixture').exists() and P('/.proxy-guard-test-root').exists() and P('/mnt/pg-evidence').is_mount()
label=sys.argv[1]
assert label in ('gateway','peer')
marker=b'\x03one\x04test\0\0\x01\0\x01'
s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x800))
s.settimeout(.5)
out=P('/mnt/pg-evidence')
with (out/(label+'.tsv')).open('w',buffering=1)as f:
 (out/(label+'.ready')).touch()
 stop=time.monotonic()+264
 while time.monotonic()<stop and not (out/'probe.done').exists():
  try:b,a=s.recvfrom(2048)
  except socket.timeout:continue
  off=b.find(marker)
  if off<54 or b[23]!=17:continue
  ident=int.from_bytes(b[off-12:off-10],'big')
  direction='answer' if b[off-10]&128 else 'question'
  print(round(time.monotonic(),5),a[0],direction,ident,sep='\t',file=f)
 print('end',round(time.monotonic(),5),file=f)
