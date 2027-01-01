if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,re,json,csv,hashlib
w=P(os.environ["W"]);o=P(os.environ["out"]);dest=o/'results'
assert w==P.cwd() and o.parent.parent==w
def load(f):return json.loads(f.read_bytes())
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
original={r["installer_run"]:r for r in csv.DictReader((dest/'arm.csv').open(encoding='utf-8-sig'))}
passed=[];trials=[]
for d in sorted((o/'arm-compact').glob('arm*')):
 if not (d/'manifest.json').exists():continue
 m=load(d/'manifest.json')
 if not m.get("stopped"):continue
 status=m.get('ok',False)
 a=d/'active.log'
 trial=dict(run=d.name,ok=status,guest_sha256=m.get('base_sha256'),fixture_sha256=m.get('sha256'),test_log_sha256=sha(a) if a.is_file()else'')
 trials.append(trial)
 if not status:continue
 data=a.read_text(errors='replace')
 assert m['powered_off'] and m['status']==0 and m['accel']=='tcg' and m['command'][m['command'].index('-nic')+1]=='none'
 ref=original[m['ancestor']]
 oracle=load(o/'arm'/ref['reboot_run']/'manifest.json')
 assert oracle['base_sha256']==m['base_sha256'] and m['cpu']==ref['cpu']
 assert 'PASS stock system initialization and loopback' in data and 'PASS two native verified TLS requests' in data and 'PASS setup transaction completed'in data
 assert re.findall(r'PROBE\s+\d+\s+(\d+)\s+(\d+)\s+\d+',data)==[('60','0'),('60','0'),('0','204'),('0','204')]
 assert re.findall('PASS (allowing|blocked) matches nftables',data)==['allowing','blocked','allowing']
 assert 'PASS observed requests for both targets in each state' in data
 served=re.findall(r'SERVED (\S+) (204|503)',data)
 assert len(set(served))==4 and not re.search(r'segfault|kernel panic|uncaught exception|general protection fault|unhandled.*fault',(d/'system.log').read_text(errors='replace'),re.I)
 assert m['mem_MiB']==256 and m['vcpu']==1 and m['command'][m['command'].index('-smp')+1]=='1' and m['command'][m['command'].index('-m')+1]=='256'
 memory=[int(re.search(r'MemAvailable:\s+(\d+)',(d/p).read_text())[1])for p in ['low-before.log','low-after.log']]
 assert min(memory)>0 and 0<int(re.search(r'MemTotal:\s+(\d+)',(d/'low-before.log').read_text())[1])<=256*1024
 passed.append(dict(vCPU=1,mem_MiB=256,start_kib=memory[0],end_kib=memory[1],architecture=ref['architecture'],firmware=ref['firmware'],guest=ref['system'],CPU=ref['cpu'],virtualization='QEMU TCG',untrusted_rejected=2,verified_TLS=2,web_targets=2,HTTP_204='allowing',HTTP_503='blocked',recovered_204='allowing',kernel_checks=3,installer=m['ancestor'],**trial))
if passed:
 with (dest/'arm-compact.csv').open('w',encoding='utf-8-sig',newline='') as f:
  p=csv.DictWriter(f,list(passed[0]));p.writeheader();p.writerows(passed)
(dest/'arm-compact-attempts.json').write_text(json.dumps(trials,indent=1)+'\n')
print('ARM network',len(passed),'of',len(original),'earlier test fixture failures',len(trials)-len(passed))

assert len(passed)==8 and len({v['installer']for v in passed})==8
