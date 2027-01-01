if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from case import *
from types import SimpleNamespace
fw,role,combo,mode='im24','startCadence','pwx','public'
assert O==P.cwd()/'artifacts/v14'
assert sha(O/'gnu17-set/SHA256SUMS')=='a0393ae0dfe907e3c959e04d2908de85ad4f0d40edc4dd4a3fda54f55d36692c'
base=P.cwd()/'opt/bootTrace30'
first=SimpleNamespace(id='im24-cold_prepare-pwx-public-sample-7b3079',disk=base/'verified.raw')
previous=P(os.environ['PRIOR'])/'opt/dispatch17/artifacts/v14/runs'/first.id
before=base/'preboot-image'
assert sha(before/'pg-final-runtime-manifest.json')==sha(base/'current.json') and sha(before/'preboot/complete.json')==sha(previous/'evidence/preboot/complete.json')
assert json.loads((previous/'manifest.json').read_bytes())['ok'] and json.loads((before/'preboot/complete.json').read_bytes())['ok']
assert (before/'reboot-required').is_file() and not (before/'postboot').exists()
expected='e12f6d47f5d56b3edebee4ea17198e80defa696825bd37dfed72b32d19b22125'
assert (base/'verified-sha256').read_text().split()[0]==expected and first.disk.stat().st_mode & 0o222==0
assert sha(base/'early-cadence.py')=='147add57cd02d3427e3c786ef05eb9cc058bf6586b01cf945d7141e9b062c6b7'
g=Guest(fw,role+'-'+combo+'-'+mode,first.disk,media(fw)+[(D/'clients'/('client-stage-'+fw+'.raw')).resolve()],cpu=2,mem=1280,bucket='observations')
img=evidence(g)
run('mkfs.ext4','-Fq','-m0','-L','PGEVIDENCE','-d',before,img)
g.rec.update(test=role,prior=first.id,combo=combo,mode=mode,prior_sha=expected,fixture_sha=sha(base/'early-cadence.py'))
assert '-nic' in g.args and 'none'==g.args[g.args.index('-nic')+1] and g.args[g.args.index('-netdev')+1]=='stream,id=private,server=on,addr.type=unix,addr.path=lan.sock'
isolated="""set -e;test -e /etc/pgvm-fixture;test -e /.proxy-guard-test-root;test "$(cat /sys/class/net/eth0/address)" = 02:00:5e:01:01:01
ip netns list;ip -4 route;ip -6 route;cat /proc/sys/kernel/random/boot_id
if ip -4 route show default|grep -Ev '^default via 10[.]88[.]0[.]2 dev pgwan0( |$)';then exit 2;fi
if ip -6 route show default|grep -Ev ' dev pgwan0( |$)';then exit 2;fi"""
try:
 phase(g,'boot');g.boot()
 g.do((isolated+"""
mkdir -p /mnt/pg-test /mnt/deps /mnt/pg-clients /mnt/pg-evidence
mount -o ro /dev/vdb /mnt/pg-test
mount -o ro /dev/vdc /mnt/deps
mount -o ro /dev/vdd /mnt/pg-clients
mount /dev/vde /mnt/pg-evidence
test -f /mnt/pg-evidence/reboot-required""").replace("\n","; "),'prior.txt')
 step(g,'test','python3 -Bu native_cold_acceptance.py /mnt/pg-evidence/postboot',790)
 g.do(isolated.replace('\n','; ')+'; python3 -B /mnt/pg-test/check.py','final.txt')
 g.rec['ok']=True
except BaseException as e:
 g.rec.update(error=str(e));traceback.print_exc()
finally:
 try:capture(g)
 except BaseException as e:g.rec['capture_error']=str(e)
 g.stop();export(g,img)
d=g.ev/'evidence/pg-early-boot'
if (g.ev/'evidence/postboot/complete.json').is_file():
 stat=json.loads((g.ev/'evidence/postboot/complete.json').read_bytes());print(g.id,'arrivals',(stat.get('cold') or {}).get('arrivals'),'cold_ok',stat['ok'])
checktime=json.loads((d/'cadence-final.json').read_bytes());print(checktime)
assert checktime['attempts']>3000 and checktime['hits']==0 and checktime['finished']<float((d/'cutoff-before').read_text())
cut=float((d/'cutoff-before').read_text())
sent={json.loads(l)[4] for k in ('cadence','udp4-sent','udp6-sent')for l in (d/(k+'.jsonl')).read_text().splitlines()}
records=[json.loads(l) for l in (d/'received.jsonl').read_text().splitlines()]
assert not any(x[2]==0 and (x[0]<cut or x[10] in sent)for x in records)
assert (d/'pgwan-capture.json').exists() and json.loads((d/'pgwan-capture.json').read_bytes())['ended']>float((d/'cutoff-after').read_text())
assert (d/'capture-ready').is_file() and (d/'received.jsonl').is_file()
assert (d/'pgwan-capture.json').is_file() and json.loads((d/'pgwan-capture.json').read_bytes())['stats'][1]==0
assert (d/'udp4-sent.jsonl').stat().st_size>5000
assert g.rec['ok'] and g.rec['stopped'] and g.rec['powered_off'] and g.rec['status']==0
assert json.load((g.ev/'evidence/postboot/complete.json').open())['ok']
run('qemu-img','check','-q',g.disk)
phase(g,'verified');print(g.id,g.rec['ok'])
