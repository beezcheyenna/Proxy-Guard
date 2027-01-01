if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import hashlib,json,pathlib,sys,os,subprocess,tempfile
from pathlib import Path as P
def tun_cache_lifecycle(root, source, count):
    # Keep the observer and cache intact. Simulate replacing the owner of
    # a TUN device thousands of times without restarting the observer.
    logic = source[source.index('export function processes('):source.index('function socks_inodes(')]
    fixture = r"""
let start=0, scans=0, fd=4, linked=true;
function glob(pattern) {
    assert(pattern=='/proc/42/fdinfo/*');
    scans++;
    return ['/proc/42/fdinfo/3','/proc/42/fdinfo/'+fd];
}
function readfile(path) {
    if (path=='/sys/class/net/pg0/flags') return '0x1';
    if (path=='/sys/class/net/pg0/ifindex') return '5';
    if (path=='/proc/42/fdinfo/'+fd && linked) return 'pos:\t0\niff:\tpg0\n';
    return null;
}
function distinct_sockets(ids) { die('unexpected sockets'); }
function stat(path) { die('unexpected stat'); }
function legacy(mode) { die('unexpected legacy lookup'); }
const native={
    processes: function(client) {
        assert(client=='homeproxy');
        return [{base:'/proc/42', start:''+start, real:'/usr/bin/sing-box',
            command:'/usr/bin/sing-box\x00-c\x00/var/run/homeproxy/sing-box-c.json\x00'}];
    },
    sockets: function() { return {}; }
};
"""
    test = r"""
export function exercise(epochs) {
    let profile={client:'homeproxy',available:true,required:{tcp:true,dns:false,udp:false},
        checks:{tcp:[{tun:'pg0'}]}};
    for (let i=1; i<=epochs; ++i) {
        start=i;
        let first=services(null,profile);
        assert(first.tcp && first.identities.tcp=='/proc/42:'+i+':tun:pg0:5');
        assert(services(null,profile).tcp && scans==i);
    }
    let retained=length(owner_cache);
    fd=9;
    assert(services(null,profile).tcp && scans==epochs+1);
    linked=false;
    assert(!services(null,profile).tcp && scans==epochs+2);
    let after_close=length(owner_cache);
    linked=true;
    assert(services(null,profile).tcp);
    return {epochs, retained, after_close, scans};
};
"""
    (root / 'tun-owner.uc').write_text(fixture + logic + test)
    driver = root / 'tun-cache.uc'
    driver.write_text("import { exercise } from './tun-owner.uc'; print(sprintf('%J', exercise(int(ARGV[0]))));")
    return json.loads(subprocess.check_output([*interp, str(driver), str(count)], timeout=60))



w=P(os.environ['W']);old=P(os.environ['PRIOR'])
assert w==P.cwd() and old in w.parents
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
data=[]
for release in ['24','25']:
 for arch in ['x86','armsr']:
  a='aarch64' if arch=='armsr' else 'x86_64'
  root=w/'builds'/('root-'+release+'-'+arch)
  interp=(['qemu-aarch64','-cpu','max']if arch=='armsr'else[])+[str(root/'lib'/('ld-musl-'+a+'.so.1')),'--library-path',str(root/'lib')+':'+str(root/'usr/lib'),str(root/'usr/bin/ucode')]
  for base in [old,w]:
   p=base/'src/package/root/usr/lib/proxy-guard/services.uc'
   with tempfile.TemporaryDirectory() as tmp:
    r=tun_cache_lifecycle(P(tmp),p.read_text(),2048)
   print(release,a,base==w,r,flush=True)
   assert r['epochs']==2048 and r['retained']==(1 if base==w else 2048) and r['after_close']==(0 if base==w else 2048) and r['scans']==(2051 if base==w else 2050)
   data.append(dict(release=release,arch=a,updated=base==w,source_sha256=sha(p),ucode_sha256=sha(root/'usr/bin/ucode'),**r))
with open('logs/tun-arch.json','x')as f:json.dump(data,f,indent=2)
