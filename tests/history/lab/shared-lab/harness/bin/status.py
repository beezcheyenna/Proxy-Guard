if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from lab import *
import collections
progress=collections.Counter()
for f in sorted((O/'runs').glob('*/manifest.json'),key=lambda p:p.stat().st_mtime):
 r=json.loads(f.read_text());n=r['id'];phase=r['phase']
 pid=r.get('pid')
 if r.get('stopped'):
  phase='pass' if r.get('ok') else 'fail-'+r.get('failure_phase','?')
 elif pid and not P('/proc/'+str(pid)).exists():phase='orphan'
 progress[phase]+=1
 if (r.get('stopped') and 'all' not in sys.argv and ('fail' not in sys.argv or r.get('ok')))or ('20454' in n and 'raw' not in sys.argv):continue
 t=int(r.get('end',time.time())-r['created'])
 extra=r.get('error','')
 if 'detail' in sys.argv and phase=='test':
  for file in ['/test.log','/client-pair/public/guest.log','/client-pair/web/guest.log']:
   a=sp.run(['debugfs','-R','cat '+file,r['evidence_disk']],capture_output=True)
   if a.stdout.strip():extra=a.stdout.decode(errors='replace').strip().splitlines()[-1][:140]
 print(n,phase,str(t)+'s',extra[:200])
print(dict(progress))
