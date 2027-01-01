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

from pathlib import Path as P
import json,csv,re,os,hashlib,collections
assert P.cwd()==P(os.environ['W'])==P((_lab_root + '/tmp/1.0.3-dev'))
def read(p):return json.loads(p.read_text())
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
a=read(P('artifacts/progress.json'))
assert all(x['state'] in ['review','pass']for x in a['jobs'])
print('jobs',a['counts'])
first,second=[read(P(k)/'artifacts/audit.json')for k in ['','h04']]
allfiles=[]
kvm=[]
summary={}
checked=read(P('artifacts/disks.json'))
used=set()
for k,d in zip(['','h04'],(first,second)):
 a=P(k)/'artifacts'
 for pattern in ['setup/*','runs/*','full-retest-102/ui/*','full-retest-102/stability/*']:
  for p in a.glob(pattern+'/manifest.json'):
   v=read(p);assert v['powered_off']and v['stopped']and v['status']==0 and v['kvm']['enabled']and ('/ui/' not in str(p) or v.get('overlay_checked')),str(p)
   role=v['role']
   path=P(k)/'vm'/'run'/(v['id'][-23:]if k else v['id'])/'overlay.qcow2'
   if role in ['guard','wakebase']:path=P(k)/'vm'/'prepared'/(v['fw']+'-'+role+'.qcow2')
   assert checked.get(str(path))==0 and str(path) not in used,(path,p)
   used.add(str(path))
   kvm.append(str(p))
 s=d['summary'];print(k or 'main',s['compatibility'],s['lifecycle'],s['kvm_runs'],s['infra_errors'])
 assert s['lifecycle']['passed']==s['lifecycle']['first']==24 and not s['infra_errors']
 assert s['compatibility']['passed']==s['compatibility']['finished']==(20 if k else 144)
 assert all(row['ok']for row in d['other'])
 assert len([q for v in d['lifecycle'].values()for q in v if q.get('config_digest')])==12
 if k:assert s['special_completed']==s['special_finished']==16
 else:assert s['special_completed']==66 and s['special_finished']==71 and s['compatibility']['first']==136
 sel={cell for cell,v in d['grid'].items()if v}
 if k:assert sel=={cell for cell,v in first['grid'].items()if not v[0]['ok']or '.pwx.'in cell}
 summary[k or 'initial']={name:s[name] for name in ['compatibility','lifecycle','kvm_runs','infra_errors','special_finished','special_completed']}
 files={str(p.relative_to(P(k)/'src')):sha(p)for base in ['package','tests']for p in sorted((P(k)/'src'/base).rglob('*')) if p.is_file()and p.name!='.DS_Store'and '__pycache__'not in p.parts}
 allfiles.append(files)
 if k:assert hashlib.sha256(''.join(name+h for name,h in files.items()).encode()).hexdigest()=='d9012c820a4c284fb097598198302c8959fabe563b34d81576f62d72ba5e61f7'
assert len(kvm)==len(set(kvm)) and set(checked)==used
changes={n for n in set(allfiles[0])|set(allfiles[1]) if allfiles[0].get(n)!=allfiles[1].get(n)}
assert {P(n).name for n in changes}=={'uptime.uc','fast-state.uc','fast-watch.uc','passwall-path-sync.uc','fast_state_test.uc'},changes
report=P('REPORT.zh-CN.md').read_text()
refs=re.findall(r'\]\((.*?)\)',report)
assert all(P(p).is_file() and P(p).resolve().is_relative_to(P.cwd()) for p in refs)
rows=list(csv.reader(P('matrix.csv').open(encoding='utf-8-sig')))[1:]
assert all(P(x[-1]).is_file()for x in rows)
assert len(rows)==sum(len(v)for q in (first,second) for v in q['grid'].values())
assert sum(x[5]=='通过' for x in rows)>=164
print('KVM',len(kvm),'matrix rows',len(rows),'links',len(refs),'changes',sorted(changes))
summary.update(changes=sorted(changes),manifests=kvm,verified_links=len(refs),matrix_rows=len(rows),arm=read(P('h04/artifacts/arm-measurement.json')))
P('artifacts/final-check.json').write_text(json.dumps(summary,indent=1,ensure_ascii=False)+'\n')
