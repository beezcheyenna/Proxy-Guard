if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

exec(open('bin/reportGate24.py').read())

def addsummary(label):
 value=summary(label)
 metrics[label.replace('-','_')]=value
 return value
t=addsummary('transaction-summary')
assert t['standard_cases']==60 and t['intentional_busy_passes']==9 and t['verified_attempts']==69 and not t['unresolved']
u=addsummary('small-memory-summary')
assert u['unique_modes']==8 and u['configured_mib']==256 and u['vcpus']==1
v=addsummary('arm-protected-summary')
assert v['guests']==8 and v['misses']==0 and v['sampling_only']and v['samples']>=8
bgroup=addsummary('heartbeat-boundary-scope')
assert bgroup['completion_checks']==6300 and bgroup['distinct_points']==151 and bgroup['installed_resets_per_guest']==0 and not bgroup['old_permit_extension_on_deferral']
checks=csvs('heartbeat-boundary')
assert len(checks)==6 and len(set(x['firmware']for x in checks))==6 and all(x['unexpected_new_resets']=='0'for x in checks)
assert sum(int(r['fresh'])+int(r['expired_during_read'])for r in checks)==906
assert sum(int(r['old_resets'])for r in checks)==750
assert metrics['client_modes']==summary('clients-verified')['distinct_firmware_client_modes']
assert nfile('concurrent-runs')==36
co_load=addsummary('concurrent-run-summary')
assert co_load['complete']and co_load['finished']==36 and co_load['qemu_max']>6
assert len({x['run'] for x in csvs('concurrent-runs')})==36
concurrent=[r for r in csvs('concurrent-by-window')if r['mode']=='quiet'and r['vcpus']=='2'and r['state']in ('disabled','web','public','lite')]
assert len(concurrent)==4
metrics['concurrent_settled_averages']=concurrent
addsummary('concurrent-comparison-scope')
for z in ('side-by-side-results','service-gap-review'):
 if (dest/(z+'.json')).exists():addsummary(z)
metrics['hardware_note']='A CPU percentage is measured against one logical processor. Summed RSS includes shared file pages. QEMU emulation does not establish physical ARM CPU or memory use.'
metrics['build_policy']='Single combined package per architecture and package manager. New verification key supplied for APKs. Only the public verification key accompanies these packages.'
metrics['firmware_scope']='The x86-64 tests use six isolated OpenWrt, ImmortalWrt and iStoreOS images. AArch64 tests use OpenWrt in software emulation.'
metrics['endurance_clock']=summary('endurance-guest-clock-scope')
metrics['component_rechecks']=summary('valgrind-confirmation-summary')
metrics['gap_confirmations']=sum(r['guest_pass']=='True'for r in csvs('service-gap-attempts'))
metrics['gap_criteria']=30
metrics['browser_planned']=414
metrics['client_modes_planned']=144
metrics['interface_repetitions']=nfile('interface-repetitions')
for n in ('additional-release-tests','arm-upgrade-context','service-gap-complete','service-gap-replay-summary','wire-traffic-summary'):
 if (dest/(n+'.json')).exists():addsummary(n)
if metrics['full_validation']=='in progress':
 metrics['pending']='Full campaign, client matrix, browser checks, uninterrupted endurance, exclusive performance and latency. The shared-host benchmark includes all completed groups and any unsuccessful guest attempts.'
 assert sum(stats['runs'].get(k,0)for k in ('running','passed'))==6 and len(stats['confirmed'])<=6

import re,os,hashlib,json
from pathlib import Path as P
import csv
def include(z):
 assert z.is_file() and not z.is_symlink()
 assert re.fullmatch('[a-z0-9-]+[.](csv|json)',z.name),z.name
 v=z.read_bytes()
 assert not re.search(br'(?i)private key|Users/|/srv/|home/|192[.]168[.]|Authorization:|passwd|password[=:]|token[=:]',v),z.name
 if z.name.endswith('.json'):json.loads(v)
 else:
  rows=list(csv.reader(v.decode('utf-8-sig').splitlines()));assert rows and all(len(row)==len(rows[0])for row in rows)
 assert 0<len(v)<10000000 and z.name not in selected,z.name
 selected[z.name]=v
selected={}
for f in sorted(dest.glob('*')):
 if f.suffix in ('.json','.csv')and f.name not in ('summary.json','checksums.json'):include(f)
selected['summary.json']=(json.dumps(metrics,indent=1,ensure_ascii=False)+'\n').encode()
selected['checksums.json']=(json.dumps({n:hashlib.sha256(v).hexdigest()for n,v in selected.items()},indent=1,sort_keys=True)+'\n').encode()
assert all(not re.search(br'(?i)private key|Users/|/srv/|home/|192[.]168[.]|Authorization:|passwd|password[=:]|token[=:]',v) for v in selected.values())
assert sum(map(len,selected.values()))<28500000
print('checked',len(selected),sum(map(len,selected.values())))
if '--seal'in sys.argv:
 target=o/('complete24'if metrics['full_validation']=='verified'else'checked1927')
 target.mkdir(mode=0o700)
 for name,data in selected.items():
  with (target/name).open('xb')as output:output.write(data)
  assert (target/name).read_bytes()==data
 print('verified',sha(target/'checksums.json'))
