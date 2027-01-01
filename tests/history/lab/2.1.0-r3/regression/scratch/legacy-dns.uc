if (getenv('PG_HISTORY') != 'disconnected') die('Isolated historical fixture required');
let scope=true, own=true, extra=false, found=true, helper=false;
let native = {
  processes: function() {
    return [ { base: '/proc/100', start: '22', real: helper ? '/usr/sbin/dnsmasq' : '/usr/bin/xray',
        dns_only: helper, command: '/tmp/etc/passwall/bin/proxy\x00' + (scope ? '/tmp/etc/passwall/acl/default/global' : '/other') } ];
  },
  sockets: function(port,ep,scope,root) {
    assert(port==15353 && !ep && !scope && root);
    return { tcp:{ '15353': found ? (extra ? ['90','91'] : ['90','90']) : [] }, udp:{} };
  },
  socket_owner:function(id,i) {return own && id=='/proc/100:22' && i=='90';}
};

// A busy /proc/net scan can report the same socket again across reads.
// Collapse only identical inodes within one listener lookup. Distinct
// sockets on a shared port must still change the service identity.
function distinct_sockets(inodes) {
    let seen = {};
    for (let inode in inodes) seen[inode] = true;
    return keys(seen);
};

function port_identity(port, owners) {
    // The legacy port alone proves nothing. Every counted socket must
    // belong to a recognized default-ACL process, including after restart.
    let ports = native.sockets(port, false, null, true), ids = [];
    for (let protocol in ['tcp','udp']) {
        for (let inode in distinct_sockets(ports[protocol][port] || [])) {
            let owner = null;
            for (let identity in owners) {
                if (native.socket_owner(identity,inode)) { owner=identity; break; }
            }
            if (!owner) return '';
            push(ids,owner+':'+protocol+':'+inode);
        }
    }
    return join(',',sort(ids));
}
function services(dns_mode) {
    let tcp = false, udp = false, dns = false;
    let ids = {tcp:[],udp:[],dns:[]}, owners = [];
    for (let row in native.processes(dns_mode=='smartdns' ? 'smartdns' : 'passwall')) {
        let argv=split(row.command,'\x00'), args=join(' ', argv), executable=argv[0];
        let identity=row.base+'/cmdline:'+row.start;
        let pw = index(executable, '/tmp/etc/passwall/bin/') == 0;
        if (pw && index(args,'/tmp/etc/passwall/acl/default/') >= 0 &&
            match(row.real,/\/(dnsmasq|chinadns-ng|smartdns|xray|sing-box)$/))
            push(owners,row.base+':'+row.start);
        if (row.dns_only) continue;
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
        identities.dns = port_identity(15353,owners); dns = length(identities.dns) > 0;
    }
    return { tcp, udp, dns, identities };
};

let v=services('default');
assert(v.dns && v.tcp && v.udp && v.identities.dns=='/proc/100:22:tcp:90');
own=false;assert(!services('default').dns);own=true;
extra=true;assert(!services('default').dns);extra=false;
found=false;assert(!services('default').dns);found=true;
scope=false;assert(!services('default').dns);scope=true;
helper=true;v=services('default');assert(v.dns && !v.tcp && !v.udp);
print('PASS 6 legacy DNS ownership/ACL fixtures, duplicate inodes and DNS-only restriction\n');
