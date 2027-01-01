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
assert set(a)==set(b)
assert all(a[k][0]==b[k][0] for k in a)
changes=sorted(k for k in b if a.get(k)!=b[k])
overview='data/www/luci-static/resources/view/proxy-guard/overview.js'
core='data/usr/lib/proxy-guard/core.lua'
native='data/usr/lib/lua/proxy_guard_native.so'
observer=next(k for k in b if k.endswith('/proxy_guard_observe.so'))
verdict='data/usr/lib/proxy-guard/passwall-verdict.uc'
assert a[verdict][1].replace(b"// TODO: New Year's Eve midnight note about PassWall's extra jump.", b'// Nothing says "Happy New Year" like PassWall adding an extra jump at midnight.')==b[verdict][1]
assert set(changes)=={verdict,native,*['data/usr/lib/proxy-guard/'+f for f in ('fast-watch.uc','extension-main.lua','http-api.lua','services.uc','passwall-services.uc','read-mihomo.rb')],'control/control',core,overview,observer,'data/usr/libexec/proxy-guard-core','data/usr/lib/proxy-guard/passwall-events.sh','data/usr/lib/proxy-guard/passwall-path-sync.uc'},changes
assert a[core][1].replace(b'M.PACKAGE_RELEASE = 1',b'M.PACKAGE_RELEASE = 7')==b[core][1]
assert a[overview][1].replace(b'2.1.0 (r1)',b'2.1.0 (r7)')==b[overview][1]
assert sha(b[native][1])==json.loads(P('candidate/result.json').read_text())['module_sha256']
assert b[observer][1]==P('native/proxy_guard_observe.so').read_bytes()
assert b'pid_bind' in b[observer][1] and b'service_revoke' in b[observer][1]
print('observer',sha(b[observer][1]))
def ctrl(d):
    return {k:v for k,v in (line.split(': ',1) for line in d['control/control'][1].decode().splitlines() if ': ' in line)}
old,new=ctrl(a),ctrl(b)
assert old['Version']=='2.1.0-1' and new['Version']=='2.1.0-7'
assert old.keys()==new.keys()
delta={k:[old[k],new[k]] for k in old if old[k]!=new[k]}
assert set(delta)<={'Version','Installed-Size','Size'},delta
print('Control changes',delta)
print('Files checked',sum(1 for _,x in b.values() if x is not None),'including scripts')
print('Only changed values',changes)
P('logs/ipk.tsv').write_text('path\tmode\t210r1\t210r7\tchanged\n'+''.join('%s\t%s\t%s\t%s\t%d\n'%(k,oct(b[k][0]),sha(a[k][1]) if k in a else '-',sha(b[k][1]),a.get(k)!=b[k]) for k in sorted(b) if b[k][1] is not None))
print('PASS unchanged package dependencies, defaults and UI layout, checked guard code paths')
if list(P('ipk').glob('*.ipk')):
    assert ipk('ipk')==b
    print('PASS final package')

