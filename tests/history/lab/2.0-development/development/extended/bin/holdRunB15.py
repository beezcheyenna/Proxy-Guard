if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from stage import *
import gzip,base64,shlex
w=P(os.environ['W'])
assert w==P.cwd() and V==w/'vm/v14'
side,fw,action,seconds,trial=sys.argv[1:]
assert side in ('before','after') and fw in ('ow24','im24','is24')
assert action in ('remove','reinstall')and seconds.isdigit()and trial.isdigit()
ref=P(os.environ['SOLID']) if side=='before' else w
base=ref/'vm/v14/prepared'/(fw+'-guard.qcow2')
assert sha(base)==json.loads(base.with_suffix('.json').read_bytes())['sha256']
image=ref/'vm/base/driver-24-v14.raw'
new,=(ref/'artifacts/v14/gnu17-set').glob('*x86_64.ipk')
assert sha(image)==(ref/'artifacts/setup/driver-24-v14.sha256').read_text().split()[0]
assert sha(new)==sha(ref/'build/media-24-v14'/new.name)
probe=w/'opt/proto/package-holdB15.py'
pkg=sha(new)
g=Guest(fw,'hold-'+side+'-'+action+'-'+trial,base,[image,media(fw)[1]],cpu=2,mem=1024,bucket='role-closure')
g.rec.update(arm=False,side=side,trial=trial,action=action,delay=seconds,ipk=pkg,base_sha256=sha(base),image_sha256=sha(image),controller=sha(P(__file__)),probe=sha(probe))
try:
 g.boot();g.inventory();mounts(g)
 data=base64.b64encode(gzip.compress(probe.read_bytes())).decode()
 g.do("set -e;echo "+data+" |base64 -d|gzip -d >/tmp/held.py; echo '"+sha(probe)+"  /tmp/held.py' |sha256sum -c -",'tester.log')
 status,res=g.cmd("python3 -Bu /tmp/held.py "+pkg+" "+action+" "+seconds,290)
 (g.ev/'trial.log').write_text(res)
 g.rec.update(test_rc=status)
 print(res[-950:])
 g.do('logread|tail -n140;dmesg|tail -n10','system.log')
 assert not status and 'PASS final package state' in res
 record,=[json.loads(s[7:]) for s in res.splitlines() if s.startswith('RECORD ')]
 assert record['original_source_restored'] and record['action']==action and not record['install_rc'] and record['package']==pkg
 if side=='after':
  assert record['hold_ms']>=1000*int(seconds)-1 and not record['manifest_lost_before_release'] and record['still_installing']
  assert not record['role_rc'] and not record['role_message']
 else:
  assert record['manifest_lost_before_release'] and record['role_rc']!=0 and record['role_load_error']
 g.rec.update(record=record,ok=True)
finally:
 g.stop()
assert g.rec['powered_off']and g.rec['status']==0
run('qemu-img','check','-q',g.disk)
print(g.id,'OK')
