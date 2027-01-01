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
import os,tarfile,re,json,hashlib
def sha(b):return hashlib.sha256(b).hexdigest()
def ipk(d):
    d=P(d)
    pkg=next(d.glob('*.ipk'))
    assert sha(pkg.read_bytes())==(d/'SHA256SUMS').read_text().split()[0]
    info={}
    with tarfile.open(pkg) as f:
        for m in f:
            if not m.name.endswith('.tar.gz'):continue
            prefix=m.name.lstrip('./').split('.')[0]
            with tarfile.open(fileobj=f.extractfile(m)) as t:
                for x in t:
                    name=prefix+'/'+x.name.lstrip('./')
                    assert not x.islnk() and not x.issym() and x.uid==x.gid==0
                    assert name not in info
                    b=t.extractfile(x).read() if x.isfile() else None
                    info[name]=(x.mode,b)
                    if b and str(d)!='vm/prev':
                        assert not any(s in b for s in (b'BEGIN PRIVATE KEY',b'BEGIN RSA PRIVATE KEY',b'BEGIN ECHCONFIG',b'BEGIN EC PRIVATE KEY',b'Users/',_lab_os.fsencode(_lab_root + '/'))),name
                        assert not re.search(r'(^|/)tests/|\.key$|\.pem$',name)
    return info
a,b=ipk('vm/prev'),ipk('candidate')
prefix='data/usr/share/proxy-guard/'
notice=prefix+'LICENSES/UPSTREAM/nghttp2-COPYING.txt'
assert set(b)-set(a)=={notice} and set(a)<=set(b)
assert all(a[k][0]==b[k][0] for k in a)
assert b[notice][0]==0o644 and sha(b[notice][1])=='6b94f3abc1aabd0c72a7c7d92a77f79dda7c8a0cb3df839a97890b4116a2de2a'
changes=sorted(k for k in b if a.get(k)!=b[k])
overview='data/www/luci-static/resources/view/proxy-guard/overview.js'
core='data/usr/lib/proxy-guard/core.lua'
native='data/usr/lib/lua/proxy_guard_native.so'
assert set(changes)=={'control/control',core,overview,native,notice,*(prefix+n for n in ['LICENSING.md','LICENSES/SOURCES.json','THIRD_PARTY_COMPONENTS.json','THIRD_PARTY_NOTICES.md'])},changes
assert a[core][1].replace(b'M.PACKAGE_RELEASE = 19\n',b'M.PACKAGE_RELEASE = 20\n')==b[core][1]
assert a[overview][1].replace(b'2.0.2 (r19)',b'2.0.2 (r20)')==b[overview][1]
assert sha(b[native][1])==json.loads(P('candidate/result.json').read_text())['module_sha256']
for k in ('LICENSES/SOURCES.json','THIRD_PARTY_COMPONENTS.json'):
 field='sources' if k.startswith('LICENSES') else 'components'
 before,after=[json.loads(entry[prefix+k][1]) for entry in (a,b)]
 assert after[field].pop()['name'] in ('nghttp2-COPYING.txt','nghttp2')
 assert before==after
def ctrl(d):
    return {k:v for k,v in (line.split(': ',1) for line in d['control/control'][1].decode().splitlines() if ': ' in line)}
old,new=ctrl(a),ctrl(b)
assert old['Version']=='2.0.2-19' and new['Version']=='2.0.2-20'
assert old.keys()==new.keys()
delta={k:[old[k],new[k]] for k in old if old[k]!=new[k]}
assert set(delta)<={'Version','Installed-Size','Size'},delta
print('Control changes',delta)
print('Files checked',sum(1 for _,x in b.values() if x is not None),'including scripts')
print('Only changed values',changes)
P('logs/ipk.tsv').write_text('path\tmode\tr19\tr20\tchanged\n'+''.join('%s\t%s\t%s\t%s\t%d\n'%(k,oct(b[k][0]),sha(a[k][1]) if k in a else '-',sha(b[k][1]),a.get(k)!=b[k]) for k in sorted(b) if b[k][1] is not None))
print('PASS unchanged package dependencies, firewall helpers, UI and defaults; verified updated native library and license manifest')
if P('ipk').exists():
    assert ipk('ipk')==b
    print('PASS final package')

