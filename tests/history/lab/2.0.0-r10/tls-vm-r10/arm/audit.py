"""Verify guest-read records against candidate hashes and independent offline extraction."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import hashlib,sys,json,re,datetime,csv
assert __debug__ and P.cwd().name=='arm'
ref=json.loads(P('reference.json').read_text())
manifest=P('../candidate/SHA256SUMS')
hashfile=lambda p:hashlib.sha256(P(p).read_bytes()).hexdigest()
assert hashfile(manifest)==json.loads(P('../checks/r10.json').read_text())['sha']
checks={p:h for h,p in (l.split() for l in manifest.read_text().splitlines())}
def rows(case):
 d=case.parent
 meta=json.loads(case.read_text())
 sub=d/meta['fw']
 rec=meta[meta['fw']];fmt={'24':'ipk','25':'apk'}[rec['version']]
 arch='aarch64_'+('generic' if rec['chip']=='g' else 'cortex-'+rec['chip'])
 def read(name):return (sub/name).read_text()
 def js(name):return json.loads(read(name))
 def verify(ok,msg):
  if not ok:errors.append(msg)
 errors=[]
 out={'directory':str(d),'format':fmt,'arch':arch,'code':meta['code'],'result':meta['result']}
 try:
  if meta['result']!='executed':raise ValueError(rec.get('error',meta['result']))
  pkg=rec['package'];sha=rec['sha256']
  verify(meta['variant']=='r10' and meta['profile']=='2.0.0-10','wrong version')
  verify(pkg.endswith('_'+arch+'.'+fmt) and checks[pkg]==sha==hashfile(manifest.parent/pkg),'host package')
  verify(sha in read('verify.txt') and rec['installed_line'] in read('verify.txt') and pkg+': OK' in read('identity.log'),'guest package')
  if fmt=='apk':verify(checks['proxy-guard-local.pem'] in read('public-key.log') and pkg+': OK' in read('install.log'),'guest signature')
  verify(read('private-probe.log').split()==['7','0','0','3','0','0'],'missing local proxy or cleartext URL')
  if rec['chip']in ('a53','a72'):
   fixture=read('loopback.log')
   verify('ARM-loopback-TLS-pass' in fixture and 'TLSv1.2 'in fixture and 'TLSv1.3 'in fixture and 'mismatch.test' in fixture and 'mismatch rejected' in fixture,'loopback TLS')
  verify('no-system-curl-CA-present'  in read('native.log'),'private native check')
  verify('2.0.0 (r10)'  in read('version.txt'),'UI version')
  actual={p:h for h,p in (l.split() for l in read('resources.txt').splitlines())}
  verify(actual==ref['UI'],'JS mismatch')
  native={k:h for h,k in re.findall(r'^([\da-f]{64})\s+/(usr/\S+)',read('version.txt'),re.M)}
  verify(native==ref[fmt+'-'+arch],'ELF mismatch')
  verify({p.lstrip('/'):h for h,p in (line.split()for line in read('after-files.txt').splitlines())}==actual|native,'changed after service restart')
  verify(rec['reference']==hashfile('reference.json') and rec['manifest']==hashfile(manifest),'manifest or reference changed')
  verify(rec['engine']==hashfile('engine.py') and rec['guard']==hashfile('vmguard.py') and meta['runner']==hashfile('tlsrun.py' if rec.get('tls') else 'runner.py'),'engine changed')
  verify(rec['kernel']==hashfile(rec['kernel_file']),'kernel changed')
  verify('arm' not in rec.get('error','') and not rec.get('stop_note'),'shutdown')
  verify(meta['fw']=='arm'+rec['version'],'firmware version')
  verify(('2.0.0-10' if fmt=='ipk' else '2.0.0-r10') in rec['installed_line'],'package version')
  verify('aarch64' in read('identity.log'),'guest CPU')
  out.update(installed=rec['installed_line'],sha256=sha,firmware=re.search("DISTRIB_DESCRIPTION='(.*?)'",read('identity.log'))[1],cpu=rec['command'][rec['command'].index('-cpu')+1])
  verify(rec['base_before']==rec['base_after']==hashfile(rec['base']),'base changed')
  verify(rec['exit']==0 and not (P('../staging')/rec['slot']).exists(),'guest cleanup')
  verify(rec['command'][rec['command'].index('-nic')+1]=='none' and '-netdev' not in rec['command'],'NIC')
  verify(read('before.uci')==read('after.uci') and "option enabled '0'" in read('after.uci'),'UCI')
  verify('proxy_guard' not in read('end.log'),'remaining table')
  verify(read('isolation.log').strip().splitlines()[-1]==read('end.log').strip().splitlines()[-1],'guest boot ID')
  expect=dict(enabled=False,version='2.0.0',package_release=10,phase='disabled',enforcement='off',firewall_present=False)
  for n in ('state.json','restarted.json'):verify(expect.items()<=js(n).items(),'RPC '+n)
  old={}
  for stage in ['before','after']:
   procd=js(stage+'-services.json').get('proxy-guard',{}).get('instances',{})
   pids={k:v.get('pid')for k,v in procd.items() if v.get('running')}
   if stage=='before' and not procd:
    out[stage]='disabled fresh install (no main daemon)'
    continue
   verify(set(pids)=={'heartbeat','fast_watch','instance1','supervisor'},stage+' procd not running')
   if old:verify(not set(old.values()) & set(pids.values()),'restart PID')
   out[stage]=' '.join(f'{k}={v}' for k,v in sorted(pids.items()));old=pids
  for n in ('0','1','65535','65536'):
   r=js('check-'+n+'.json')
   good=n in ('1','65535');verify(r['ok']==good,'preflight '+n)
   verdict={v['code']:v['level'] for v in r['checks']}
   if good:verify(verdict['configuration']=='ok' and r['read_only'] is True and r['udp_available'] is True,'config '+n)
   else:verify(verdict['configuration']=='error' and 'SOCKS' in r['error'],'config '+n)
   out['port'+n]=r['ok']
  verify(all(json.loads(ln)[3]==0 for ln in read('steps.jsonl').splitlines()),'command failure')
  out['ready_to_exit_s']=round(rec['stopped']-rec['ready'],1)
  out['queue_start_utc']=datetime.datetime.fromtimestamp(rec['started'],datetime.timezone.utc).isoformat()
  out['guest_pid']=rec['pid']
 except Exception as e:errors.append(str(e))
 out['errors']=' | '.join(errors)
 return out
items=[rows(f) for f in sorted(P('runs').glob('*/case.json'))]
for item in items:print(item['directory'],item['errors'] or 'PASS')
print(sum(not r['errors'] for r in items),'passes of',len(items))
if '--save' in sys.argv:
 with P('results.tsv').open('w')as f:
  fields=list(dict.fromkeys(k for x in items for k in x))
  w=csv.DictWriter(f,fieldnames=fields,delimiter='\t');w.writeheader();w.writerows(items)
 assert len({(item['format'],item['arch'])for item in items if not item['errors']})==8
