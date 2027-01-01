if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from wire import *
phase=sys.argv[1];port=int(sys.argv[2])
for v in '46':
 addr,f=target(v)
 with S.socket(f,S.SOCK_DGRAM) as s:
  s.bind(('10.77.0.2' if v=='4' else 'fd77:88::2',port));s.settimeout(1)
  tag=f'QA2-fixed-{phase}-{port}-{v}udp'
  t=clock();s.sendto(tag.encode(),(addr,23456))
  try:ok=s.recv(512)==tag.encode()
  except OSError:ok=False
  write('fixed',tag=tag,sourceport=port,phase=phase,t0=t,ok=ok)
