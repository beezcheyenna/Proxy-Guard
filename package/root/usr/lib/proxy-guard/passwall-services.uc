const native = require('proxy_guard_observe');

// A busy /proc/net scan can report the same socket again across reads.
// Collapse only identical inodes within one listener lookup. Distinct
// sockets on a shared port must still change the service identity.
export function distinct_sockets(inodes) {
    let seen = {};
    for (let inode in inodes) seen[inode] = true;
    return keys(seen);
};

function port_identity(port) {
    let ports = native.sockets(port);
    let ids = ports.tcp[port] || [];
    for (let inode in ports.udp[port] || []) push(ids,inode);
    return join(',',sort(distinct_sockets(ids)));
}
export function services(dns_mode) {
    let tcp = false, udp = false, dns = false;
    let ids = {tcp:[],udp:[],dns:[]};
    for (let row in native.processes(dns_mode=='smartdns' ? 'smartdns' : 'passwall')) {
        let argv=split(row.command,'\x00'), args=join(' ', argv), executable=argv[0];
        let identity=row.base+'/cmdline:'+row.start;
        let pw = index(executable, '/tmp/etc/passwall/bin/') == 0;
        let global = pw && index(args, 'default') >= 0 && index(args, 'global') >= 0;
        if (global) {
            tcp = true;
            push(ids.tcp, identity);
            if (index(executable, 'naive') < 0) { udp = true; push(ids.udp, identity); }
        }
        // Older PassWall layouts use separate TCP/UDP commands in default ACL.
        if (pw && index(args, '/acl/default/') >= 0) {
            if (match(args, /[\/_]TCP([\._ ]|$)/)) { tcp = true; push(ids.tcp, identity); }
            if (match(args, /[\/_]UDP([\._ ]|$)/)) { udp = true; push(ids.udp, identity); }
        }
        if (dns_mode == 'chinadns-ng' && pw && index(args, 'default') >= 0 && index(args, 'chinadns_ng') >= 0) { dns = true; push(ids.dns, identity); }
        if (dns_mode == 'smartdns' && index(executable, 'smartdns') >= 0 &&
            index(args, '/tmp/etc/passwall/acl/default/smartdns.conf') >= 0) { dns = true; push(ids.dns, identity); }
    }
    let identities = {tcp:join(',',sort(ids.tcp)),udp:join(',',sort(ids.udp)),dns:join(',',sort(ids.dns))};
    if (dns_mode != 'chinadns-ng' && dns_mode != 'smartdns') {
        identities.dns = port_identity(15353); dns = length(identities.dns) > 0;
    }
    return { tcp, udp, dns, identities };
};
