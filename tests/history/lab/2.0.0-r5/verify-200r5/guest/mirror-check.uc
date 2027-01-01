if (getenv('PG_HISTORY') != 'disconnected') die('Isolated historical fixture required');
import { popen, open, stat } from 'fs';
import { elements, mirror_update } from '/usr/lib/proxy-guard/passwall-verdict.uc';
if (!stat('/etc/pgvm-fixture') || !stat('/.proxy-guard-test-root')) exit(77);
function query(name) {
    let f=popen('nft -j list set inet proxy_guard_path '+name,'r');
    let d=json(f.read('all')); if (f.close()) die('nft read failed');
    for (let row in d.nftables) if (row.set && row.set.name==name) return row.set;
    die('missing set');
}
function assert_ok(test,why) { if (!test) die(why); print('PASS ',why,'\n'); }
function update(name,source,grants,size) {
    let out=[], prior=query(name);
    mirror_update(out,prior,source,elements(source,2,grants),grants);
    print(sprintf('%J\n',out));
    assert_ok(length(out)==size,'expected transaction size '+size+' on '+name);
    if (length(out)) {
        let f=open('/tmp/qa-copy.json','w');
        f.write(sprintf('%J',{nftables:out}));f.close();
        assert_ok(system(['nft','-j','-f','/tmp/qa-copy.json'])==0,'atomic application');
    }
    return query(name);
}
let a='192.0.2.41',b='192.0.2.42',c='192.0.2.44';
function source(vals) { return {type:'ipv4_addr',elem:vals}; }
function grant(ip,t) {return {elem:{val:ip,expires:t,timeout:t}};}
let e=update('path_set_1',source([a,b,c]),false,1);
assert_ok(length(e.elem)==3 && index(e.elem,b)>=0,'adjacent and disjoint additions');
update('path_set_1',source([c,b,a]),false,0);
e=update('path_set_1',source([b,c]),false,2);
assert_ok(length(e.elem)==2 && index(e.elem,a)<0,'remove stale denial');
e=update('path_set_2',source([grant(a,180)]),true,2);
assert_ok(e.elem[0].elem.expires>165 && e.elem[0].elem.expires<=178,'bounded initial grant');
let left=e.elem[0].elem.expires;
update('path_set_2',source([grant(a,left+2)]),true,0);
e=update('path_set_2',source([grant(a,12)]),true,2);
assert_ok(e.elem[0].elem.expires<=10,'shortened grant');
e=update('path_set_2',source([grant(a,1)]),true,1);
assert_ok(!length(e.elem||[]),'expired grant removed');
