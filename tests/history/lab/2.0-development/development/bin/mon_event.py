if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from case import *
import traceback
fw,rev=sys.argv[1:3];assert fw in ('ow24','ow25') and rev.isalnum()
base=PREP/(fw+'-perf.qcow2')
assert sha(base)==json.load(open(base.with_suffix('.json')))['sha256']
g=Guest(fw,'memorytest'+rev,base,media(fw)+[(D/'clients'/('client-stage-'+fw+'.raw')).resolve()],cpu=2,mem=1024,bucket='monitor-memory')
img=g.w/'evidence.raw';stage=g.w/'input';stage.mkdir()
tester=P(os.environ['W'])/'opt/proto'/('monitor_'+rev+'.py')
(stage/'study.py').write_bytes(tester.read_bytes())
exe=P(os.environ['W'])/'opt'/('events-'+os.environ.get('PG_EVENT_CODE',rev))/('C-'+fw[-2:]+'-x86_64')/'stripped/proxy-guard-core'
assert exe.exists()
(stage/'pg').write_bytes(exe.read_bytes());(stage/'pg').chmod(0o755)
g.rec.update(candidate=sha(exe),cpu=2,test='memory-test',base_sha256=sha(base),driver=sha(tester))
with img.open('xb')as fp:fp.truncate(120*2**20)
run('mkfs.ext4','-Fq','-m0','-d',stage,'-L','PGEVIDENCE',img);evidence(g,img)
try:
 phase(g,'boot');g.boot();init(g)
 step(g,'study','set -e;test -f /.proxy-guard-test-root;test -f /etc/pgvm-fixture;test -z "$(ip route show default)";nft --version; ip netns add pgt; ip netns exec pgt python3 -Bu /mnt/pg-evidence/study.py;ip netns del pgt; sync',300)
 g.rec['ok']=True
except BaseException as exc:
 g.rec.update(error=str(exc),failure_phase=g.rec.get('phase'));traceback.print_exc()
finally:
 try:step(g,'end','logread|tail -15;dmesg|tail -5;sync',30)
 except BaseException as e:g.rec['end_error']=str(e)
 g.stop()
 try:export(g,img)
 except BaseException as e:g.rec['export_error']=str(e);g.rec['ok']=False
 g.rec['phase']='finished';save(g.ev/'manifest.json',g.rec)
print(g.id,g.rec.get('ok'),g.rec.get('error',''),g.rec.get('powered_off'),flush=True)
assert g.rec['ok'] and g.rec['stopped'] and g.rec['powered_off'] and g.rec['status']==0
