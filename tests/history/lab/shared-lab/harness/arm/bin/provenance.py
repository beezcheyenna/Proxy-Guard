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
import re,os,json,hashlib,subprocess as sp
lab=P.cwd();art=P(os.environ['art']);vms=P(os.environ['vms'])
assert lab==P((_lab_root + '/projects/proxy-guard-lab/arm'))
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
source=lab.parent/'source/package/root'
report={}
for n in ('arm25-a','arm25-old','arm26-a'):
 a=art/n;v=vms/n
 m=json.loads((v/'manifest.json').read_text())
 stage=vms/('case-seedcheck-'+n)
 assert (stage/'clone-check').exists() and not (stage/'router.raw').exists()
 assert (v/'router.raw').stat().st_mode & 0o222==0
 assert (a/'clean-poweroff').exists() and 'ARM_LAB INSTALL END rc=0' in (a/'console.log').read_text()
 f=stage/'config'
 checks={j.name:j.read_text().strip().splitlines() for j in sorted(f.glob('0*.log'))}
 assert len(checks)==4
 for check in ('02-before.log','03-after.log'):
  assert 'Pass 5:' in '\n'.join(checks[check])
  assert 'WARNING' not in '\n'.join(checks[check])
 versions={p:{k:m[p][k] for k in ('sha256','version')} for p in ('luci-app-proxy-guard','luci-app-passwall','xray-core')}
 h={}
 for line in (v/'media/installed.sha256').read_text().splitlines():
  digest,q=line.split(None,1)
  if q.startswith('/usr/lib/proxy-guard/') or q=='/usr/libexec/proxy-guard':
   ip=source/q[1:]
   h[q]=dict(ipk=digest,source=sha(ip) if ip.is_file() else None)
 equal=sum(a['ipk']==a['source'] for a in h.values())
 if n!='arm25-old':
  for code in ('worker.lua','passwall-path.lua','passwall-path-sync.uc','passwall-events.sh','fast-state.uc','fast-watch.uc'):
   file=h['/usr/lib/proxy-guard/'+code]
   assert file['ipk']==file['source']
 report[n]=dict(seed=(a/'seed.sha256').read_text().split()[0],versions=versions,matches_current_source=equal,programs=h,clone_fsck=checks,clone_checked=(stage/'clone-check').read_text().strip())
 print(n,len(h),equal,'validated')
(art/'summary'/'seeds.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
