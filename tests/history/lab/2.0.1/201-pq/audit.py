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
import json,hashlib,subprocess,re
def sha(f):
 return hashlib.sha256(f.read_bytes()).hexdigest()
a=[]
for sdk in sorted(P('.').glob('sdk-*')):
 name=sdk.name.removeprefix('sdk-')
 ver,cpu=name.split('-',1)
 arch='x86' if cpu=='x86_64' else 'armsr'
 d=P(arch,name)
 data=json.loads(P('out',name,'result.json').read_text())
 binary=P('out',name,'native','proxy_guard_native.so')
 pkg=P('out',name,data['filename'])
 assert sha(pkg)==data['sha256'] and sha(binary)==data['module_sha256']
 assert binary.read_bytes()==(d/'static'/binary.name).read_bytes()
 for unwanted in [b'.tls-build.',b'Users/',_lab_os.fsencode(_lab_root + '/'),b'home/',b'libcurl.so',b'libcrypto.so',b'libssl.so']:
  assert unwanted not in binary.read_bytes(),(name,unwanted)
 for wanted in [b'curl/8.23.0',b'3.5.10',b'X25519MLKEM768']:
  assert wanted in binary.read_bytes(),(name,wanted)
 for src in P('src/package').rglob('*'):
  if src.is_file():assert src.read_bytes()==(sdk/'package/luci-app-proxy-guard'/src.relative_to('src/package')).read_bytes()
 flags=next((sdk/'build_dir').glob('target-*/luci-app-*/net-https.d')).read_text()
 assert '.tls/curl/curl.h' in flags and 'usr/include/curl/' not in flags
 log=P('logs',name+'.log').read_text()
 result=P('logs','qa-'+name+'.log').read_text()
 assert 'QA PASS '+name in result
 for token in ['-- Protocols: http https','-- Enabled SSL backends: OpenSSL','openssl-3.5.10.tar.gz: OK','curl-8.23.0.tar.xz: OK','-fstack-protector-strong','-D_FORTIFY_SOURCE=2']:
  assert token in log,(name,token)
 for token in ['TLSv1.2','TLSv1.3','group=X25519MLKEM768','fixture ed25519 [1]','fixture p256 [0]','fixture x25519 [0]','fixture hybrid [1]','fixture both [1]','fixture thirdx25519 [1]','fixture thirdp256 [1]','nonce_mismatch','body_mismatch','duplicate_security_header','ip_mismatch','PASS static','CA PASS','HEARTBEAT PASS','User-Agent: curl/8.23.0']:
  assert token in result,(name,token)
 traces=sorted(d.glob('*/*.trace'))
 data['traces']=len(traces)
 data['version_probe']=cpu in ['x86_64','aarch64_cortex-a72']
 assert len(traces)==(19 if data['version_probe'] else 17),(name,len(traces))
 if data['version_probe']: assert result.count('libcurl/8.23.0 OpenSSL/3.5.10')==2
 for f in traces:
  lines=[s for s in f.read_text().splitlines() if re.search(r'open(?:at)?\(.*\.so(?:\.[0-9.]+)?"',s) and ' = -1' not in s]
  assert all(str(P.cwd()) in s for s in lines),(f,lines)
  assert not any(re.search(r'lib(ssl|curl|crypto)\.so',s) for s in lines)
  if f.name.startswith('static-'):assert any(str((d/'static'/binary.name).resolve()) in s for s in lines)
 data['relr']='(RELR)' in P('out',name,'elf.txt').read_text()
 data['pkg_sha256']=sha(pkg)
 print(name,data['bytes'],data['module_bytes'],data['traces'],data['relr'])
 a.append(data)
assert len(a)==10
P('validated.json').write_text(json.dumps(a,indent=2)+'\n')
print('PASS', len(a), 'packages',sum(item['traces'] for item in a),'traces')
