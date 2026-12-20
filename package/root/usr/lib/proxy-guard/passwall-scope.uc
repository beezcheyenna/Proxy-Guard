import { popen } from 'fs';
import { fixed_scope } from './passwall-proof.uc';

function command(cmd) {
    let f=popen(cmd,'r');
    if (!f) die('cannot read private scope');
    let raw=f.read('all'),rc=f.close();
    if (rc!=0 || !raw) die('cannot read complete private scope');
    return raw;
}

function listing(selector, read_private) {
    let cmd='nft -j '+selector;
    let doc=json(read_private ? read_private(cmd) : command(cmd));
    if (!doc || type(doc.nftables)!='array') die('invalid private scope');
    return doc.nftables;
}

export function sample_scope(table_rows, read_private) {
    let rows=table_rows || listing('-t list table inet proxy_guard_path',read_private);
    return fixed_scope(rows, name=>{
        // Only the four fixed, tightly bounded configuration sets are read.
        for (let row in listing('list set inet proxy_guard_path '+name,read_private))
            if (row.set && row.set.name==name) return row.set;
        return null;
    });
};

export function verified_wan(family, address) {
    let ip=type(address)=='string' && iptoarr(address);
    if (!ip || (family!=4 && family!=6) || length(ip)!=(family==4?4:16) || arrtoip(ip)!=address) return false;
    // Same netifd lookup used by stock PassWall; separately verify the
    // actual host route in the kernel. address is normalized by iptoarr().
    let lookup=family==4 ? 'network_find_wan iface && network_get_ipaddr addr "$iface"' :
        'network_find_wan6 iface && network_get_ipaddr6 addr "$iface"';
    let assigned=trim(command('. /lib/functions/network.sh; '+lookup+' && printf %s "$addr"'));
    let binary=iptoarr(assigned);
    if (!binary || arrtoip(binary)!=address) return false;
    return !!match(trim(command('ip -'+family+' route get '+address)),/^local\s/);
};
