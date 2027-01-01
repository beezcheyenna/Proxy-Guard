if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os as _lab_os
_lab_root = _lab_os.environ.get('PG_LAB_ROOT')
if not _lab_root or not _lab_os.path.isabs(_lab_root) or not _lab_os.path.isfile(
        _lab_os.path.join(_lab_root, '.proxy-guard-test-root')):
    raise SystemExit('Set PG_LAB_ROOT to the marked disposable lab directory')
_lab_root = _lab_os.path.realpath(_lab_root)
if _lab_root == '/':
    raise SystemExit('Use a dedicated lab root')

import json, hashlib, sys, shutil
from pathlib import Path as P
assert P.cwd()==P((_lab_root + '/projects/2.0.2-r10/guard'))
sha=sys.argv[1]
out=P('results')/sha
out.mkdir(exist_ok=True)
def obj(p):return json.loads(p.read_text())
def rows(p):return [json.loads(x)for x in p.read_text().splitlines()]
def check(mode):
 runs=[x for x in sorted(P('vm/runs').glob('*-is24-none-'+mode+'-*')) if (x/'media.sha256').exists() and sha+'  r10/' in (x/'media.sha256').read_text()]
 run=runs[-1]
 r=obj(run/'case.json'); vm=r['is24']; cmd=vm['command']
 assert r['test_rc']==vm['exit']==0 and r['verified'] and r['result']=='executed'
 assert cmd[cmd.index('-nic')+1]=='none' and cmd.count('-netdev')==1 and 'addr.type=unix,addr.path='+str(P.cwd()/'vm/staging')+'/' in cmd[cmd.index('-netdev')+1]
 assert not P(vm['mounts'][0]).parent.exists()
 assert (run/'is24/finish.txt').stat().st_size>2
 assert '5e64cc6e9793265c0f6dd59aa8bb9f3674bc26ae5e3ba99ad5234e037aa06d3b  r9/' in (run/'media.sha256').read_text()
 for f in ['preinst','postinst','prerm','postrm']:assert ((run/('r9.'+f)).read_bytes()==(run/('r10.'+f)).read_bytes())==(f != 'prerm')
 src=run/'is24/evidence'
 assert 'PASS end '+mode in (src/'test.log').read_text()
 b,a,re=[obj(src/(k+'.json')) for k in ['before','upgraded','recovered']]
 assert b['status']['package_release']==9 and a['status']['package_release']==re['status']['package_release']==10
 assert b['configs']==obj(src/'upgrade-start.json')['hashes']
 if mode!='offlive':assert b['configs']==a['configs']==re['configs']
 u=obj(src/'upgrade.json')
 assert u['rc']==0
 assert 'from 2.0.2-9 to 2.0.2-10' in (src/'upgrade.stdout').read_text()
 assert 'Not found' not in (src/'upgrade.stderr').read_text()
 monitor='monitor' in mode
 traffic=rows(src/'traffic.jsonl')
 assert all(len(row[2])==4 for row in traffic)
 assert all(traffic[0][2]) and all(traffic[-1][2]) and all(traffic[-3][2])
 assert traffic[-2][2]==[monitor]*4
 assert obj(src/'denied.json')['enforcement']==('off' if monitor else 'blocked')
 assert re['status']['enforcement']==('off' if monitor else 'allowing')
 rule=rows(src/'policy-states.jsonl')
 if mode not in ['offlive'] and not monitor:assert rule and all(x[2]==0 for x in rule)
 if monitor:assert all(all(x[2]) for x in traffic)
 details={'run':str(run),'exit':vm['exit'],'opkg_seconds':round(u['finish']-u['start'],3),'samples':len(traffic),'nft_samples':len(rule),'nft_present':sum(x[2]==0 for x in rule),'heartbeat_failure':traffic[-2][2],'recovered':traffic[-1][2]}
 if mode in ('guardblocked','stoppedguard'):
  fail=obj(src/'blocked-through.json')
  assert fail['count']>=4 and all(not any(x[2])for x in traffic[1:1+fail['count']])
  assert traffic[1][1]<u['start']<u['finish']<traffic[fail['count']][1]<=fail['uptime']
  assert obj(src/'still-blocked.json')['enforcement']=='blocked'
  details.update(blocked_samples=fail['count'])
 if mode=='guard':
  assert any(not any(x[2]) for x in traffic[1:-3])
  i=next(i for i,x in enumerate(traffic)if not all(x[2]))
  j=next(j for j,x in enumerate(traffic)if j>i and all(x[2]))
  details.update(full_success_sample_gap=round(traffic[j][1]-traffic[i-1][1],3),first_recovery_after_opkg=round(traffic[j][1]-u['finish'],3))
 dest=out/mode
 dest.mkdir(exist_ok=True)
 for p in [run/'case.json',run/'media.sha256',run/'is24/clean.txt',run/'is24/finish.txt',*(p for p in src.iterdir() if p.is_file() and p.name not in ['rc.common','procd.sh'])]:shutil.copyfile(p,dest/p.name)
 with (dest/'traffic.tsv').open('w') as f:
  print('relative_start_s\trelative_end_s\tIPv4_TCP\tIPv4_UDP\tIPv6_TCP\tIPv6_UDP',file=f)
  for t0,t1,results in traffic:print(f"{t0-u['start']:.3f}",f"{t1-u['start']:.3f}",*map(int,results),sep='\t',file=f)
 print('PASS',mode,details)
 return details
result={m:check(m) for m in sys.argv[2:]}
(out/'summary.json').write_text(json.dumps({'r10_sha256':sha,'results':result},indent=2)+'\n')
events=(P('vm/logs/vm.jsonl')).read_text().splitlines(True)
earliest=min(obj(P(d['run'])/'case.json')['started'] for d in result.values())
latest=max(obj(P(d['run'])/'case.json')['finished'] for d in result.values())
(out/'vm.jsonl').write_text(''.join(x for x in events if earliest<=json.loads(x)['time']<=latest))
with (out/'SHA256SUMS').open('w') as f:
 for p in sorted(out.rglob('*')):
  if p.is_file() and p.name!='SHA256SUMS':print(hashlib.sha256(p.read_bytes()).hexdigest()+'  '+str(p.relative_to(out)),file=f)
