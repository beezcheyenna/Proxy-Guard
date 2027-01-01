if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,sys,hashlib,subprocess as sp,json,shutil
w=P(os.environ['W']);d=w/'artifacts/v14';r=d/'runs'
assert w==P.cwd()
def read(f):return json.loads(f.read_bytes())
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
def lines(f):return [json.loads(l) for l in f.read_text().splitlines() if l]
z=read(d/'gnu17-set.json')
assert z['source_digest']==z['snapshot_digest'] and z['manifest_sha256']==sha(d/'gnu17-set/SHA256SUMS')
p=read(d/'package-check.json')
assert len(p['packages'])==10
for name,info in p['packages'].items():assert sha(d/'gnu17-set'/name)==info['sha256']
assert (w/'logs/repro.log').read_text().count('PASS ')==10
assert (w/'logs/contracts.log').read_text().strip().endswith('abi-passed')
assert all((w/f'logs/abi-{v}-v14.log').read_text().count('PASS ')==5 for v in [24,25])
report={k:z[k] for k in ['source_digest','archive_sha256','included_files','manifest_sha256']}
report.update(source_rebuild=10,gnu17_targets=10,staging=[],modules=[],mixed=[],ui=[])
for fw in ('ow24','ow25','im24','im25','is24','is25'):
 for case in ('guard','probe'):
  m=read(w/'vm/v14/prepared'/(fw+'-'+case+'.json'));assert m['ok'] and m['kvm']['enabled'] and m['powered_off'] and m['status']==0
 report['staging'].append(fw)
for path in sorted(r.glob('*mixModules*')):
 rec=read(path/'manifest.json');assert rec['ok'] and rec['modules_rc']==0 and rec['powered_off'] and rec['status']==0
 assert 'zh-cn, en, ja, ru, fa' in (path/'luci.log').read_text()
 report['modules'].append(path.name)
assert len(report['modules'])==2
for path in sorted(r.glob('*mixedZ1*')):
 m=read(path/'manifest.json');assert m['ok'] and m['kvm']['enabled'] and m['powered_off'] and m['status']==0 and m['mixed_rc']==0,path
 e=path/'evidence'
 test=(e/'mixed.log').read_text()
 assert 'MIXED-PASS' in test and 'FAIL ' not in test and 'matching mix of static elements' in test and 'PASS source list still intact' in test
 flow=lines(e/'log-gap-wire.jsonl')
 assert all(set(q['results'])=={'4-tcp','4-udp','6-tcp','6-udp'} and all(v==q['expected'] for v in q['results'].values()) for q in flow),path
 assert len(flow)==(4 if m['mode']=='upgrade' else 3)
 obs=lines(e/'status31.jsonl')
 assert any(a.get('schedule',{}).get('timezone')=='UTC+08:00' and a['schedule']['start']=='05:59:58' and a['schedule']['finish']=='06:00:50' for a in obs)
 allow=next(i for i,a in enumerate(obs) if a['enforcement']=='allowing' and a['heartbeat']['phase']=='healthy' and a['exit_check']['outcome']=='match')
 if m['mode']=='upgrade':
  assert 'PASS same UCI configuration' in test
  assert any(a.get('passwall_path_error') and 'schedule_confirmation' in a.get('block_reasons',[]) and a['heartbeat']['phase']=='healthy' for a in obs[:allow])
 if m['mode']=='fixed':assert 'PASS additional single IP' in test and 'PASS removing the IP revalidated' in test
 if m['mode']=='window':
  assert any('schedule' in a.get('block_reasons',[]) and a['schedule']['active'] for a in obs[allow:])
 else:
  assert any(a['enforcement']=='blocked' and 'passwall_path' in a['block_reasons'] and a['reason']=='等待防火墙规则核验' for a in obs[allow:])
 assert not any(a.get('passwall_path_error')=='left-hand side expression is not an array or object' or a.get('passwall_path_pending') and 'schedule_confirmation' in a.get('block_reasons',[]) for a in obs[allow:])
 assert obs[-1]['enforcement']=='allowing'
 report['mixed'].append(dict(id=path.name,firmware=m['fw'],mode=m['mode'],passwall='26.12.13-r1',client=m['combo'],snapshots=len(obs),traffic=flow))
assert len(report['mixed'])==6
print('Verified 6 mixed-list scenarios, 6 firmware targets, 2 module suites and all 10 builds')
if len(sys.argv)==1:sys.exit(0)
chrome=d/'ui'/sys.argv[1];r=read(chrome/'evidence/ui.json')
assert r['ok'] and read(chrome/'manifest.json')['ok']
for item in r['cases']:
 if not item.get('name','').startswith('auto-'):continue
 check=item['observed']['pages'][0]['zoneCheck'];assert check['count']==105 and check['plus']==['+08:00','UTC+08:00'] and not check['invalid']
 report['ui'].append(dict(locale=item['name'][5:],**check))
assert len(report['ui'])==5
report['browser']=r['browser']
dest=d/'results/verified32';dest.mkdir()
(dest/'acceptance.json').write_text(json.dumps(report,indent=2,ensure_ascii=False)+'\n')
for name in ['payload','packaging-tools','abi-24-v14','abi-25-v14','repro','contracts','recipe-v14d','i18n-ow24','i18n-ow25']:
 shutil.copy(w/'logs'/(name+'.log'),dest)
for x in ['package-check.json','gnu17-set.json']:shutil.copy(d/x,dest)
for case in report['mixed']:shutil.copy(d/'runs'/case['id']/'evidence/mixed.log',dest/(case['id']+'.log'))
for job in report['modules']:shutil.copy(d/'runs'/job/'evidence/modules.log',dest/(job+'.log'))
for f in [w/'bin/mixed31.py',w/'build/labmedia/verify31.py',w/'build/labmedia/fixture31.py',w/'build/labmedia/install31.sh',w/'bin/module32.py',w/'bin/close32.py',d/'ui/extra3/native_browser_languages.js']:shutil.copy(f,dest)
print('PASS local evidence',len(report['ui']),r['browser'])
