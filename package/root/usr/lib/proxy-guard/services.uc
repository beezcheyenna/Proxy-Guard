// Local observation only. Profiles are resolved outside this one-second loop.
import { open, stat, readfile, glob, readlink, unlink } from 'fs';
import { services as legacy } from './passwall-services.uc';

export function processes(client) {
    let result = [], dns = {};
    for (let path in glob('/proc/[0-9]*/cmdline') || []) {
        let argv = split(readfile(path) || '', '\x00'), executable = argv[0] || '';
        let candidate = client == 'passwall' ? index(executable, '/tmp/etc/passwall/bin/') == 0 :
            client == 'passwall2' ? index(executable, '/tmp/etc/passwall2/bin/') == 0 :
            client == 'nikki' ? executable == '/usr/bin/mihomo' :
            client == 'homeproxy' ? executable == '/usr/bin/sing-box' :
            client == 'openclash' ? index(executable, '/etc/openclash/') == 0 || index(executable, '/tmp/etc/openclash/') == 0 : false;
        if (!candidate) continue;
        let base = replace(path, /\/cmdline$/, ''), real = readlink(base + '/exe') || '';
        if (client == 'passwall' && !match(real, /\/(hysteria|sslocal|naive|dnsmasq|xray|sing-box|chinadns-ng)$/) ||
            client == 'passwall2' && !match(real, /\/(xray|sing-box|dnsmasq)$/) ||
            client == 'homeproxy' && !match(real, /\/sing-box$/) ||
            client == 'nikki' && !match(real, /\/mihomo(-meta|-alpha)?$/) ||
            client == 'openclash' && !match(real, /\/(clash_meta|mihomo)$/)) continue;
        let text = readfile(base + '/stat') || '';
        if (match(text, /\) [ZX] /)) continue;
        let fields = split(trim(replace(text, /^\d+ \(.*\) /, '')), /\s+/), config = null, directory = null;
        for (let i = 1; i < length(argv) - 1; i++) {
            if (argv[i] == '-C' || argv[i] == '-c' || argv[i] == '-config' || argv[i] == '--config' || argv[i] == '-f') config = argv[i+1];
            if (argv[i] == '-d') directory = argv[i+1];
        }
        if (client == 'passwall' && !config && match(real,/\/naive$/)) config=argv[1];
        if (client == 'passwall' && index(config || '', '/tmp/etc/passwall/acl/default/') != 0) continue;
        if (client == 'nikki' && !config && directory == '/etc/nikki/run') config = directory + '/config.yaml';
        if (client == 'homeproxy' && config != '/var/run/homeproxy/sing-box-c.json' && config != '/tmp/run/homeproxy/sing-box-c.json') continue;
        if (client == 'passwall2' && index(config || '', '/tmp/etc/passwall2/acl/') != 0) continue;
        if (client == 'nikki' && config != '/etc/nikki/run/config.yaml') continue;
        if (client == 'openclash' && (directory != '/etc/openclash' || index(config || '', '/etc/openclash/') != 0 ||
            !match(config, /\.(yaml|yml)$/))) continue;
        if (!fields[19]) continue;
        let process={base, config, identity:base+':'+fields[19], real};
        if (match(real,/\/dnsmasq$/)) {
            dns[base]=process;
            process.parent='/proc/'+fields[1];
        }
        push(result,process);
    }
    // A TCP DNS query forks a short-lived worker with inherited sockets.
    // Only the matching parent can prove that the listener stayed up.
    return filter(result, function(p) {
        let parent=p.parent && dns[p.parent];
        return !parent || parent.config!=p.config || parent.real!=p.real;
    });
};

let owner_cache = {};
function owned(process, inode) {
    let key = process.identity + ':' + inode, cached = owner_cache[key];
    if (cached && readlink(cached) == 'socket:[' + inode + ']') return true;
    let count = 0;
    for (let path in glob(process.base + '/fd/*') || []) {
        if (++count > 32768) break;
        if (readlink(path) == 'socket:[' + inode + ']') {
            if (length(keys(owner_cache)) > 128) owner_cache = {};
            owner_cache[key] = path; return true;
        }
    }
    return false;
};
export function tunnel_fdinfo(text,device) {
    for (let line in split(text || '', '\n')) {
        let value=match(line,/^iff:[ \t]*(.*)$/);
        if (value && trim(value[1])==device) return true;
    }
    return false;
};
function owns_tunnel(process,device) {
    let key=process.identity+':tun:'+device, cached=owner_cache[key];
    if (cached && tunnel_fdinfo(readfile(cached),device)) return true;
    let count=0;
    for (let path in glob(process.base+'/fdinfo/*') || []) {
        if (++count>32768) break;
        if (tunnel_fdinfo(readfile(path),device)) { owner_cache[key]=path; return true; }
    }
    return false;
};
function sockets() {
    let result = {tcp:{},udp:{}};
    for (let name in ['tcp','tcp6','udp','udp6']) {
        let protocol = substr(name,0,3);
        for (let line in split(readfile('/proc/net/'+name) || '', '\n')) {
            let f = split(trim(line), /\s+/);
            if (length(f) <= 9 || (protocol == 'tcp' ? f[3] != '0A' : f[3] != '07')) continue;
            let parts = split(f[1], ':'), port = int(parts[1],16);
            if (!port) continue;
            if (!result[protocol][port]) result[protocol][port] = [];
            push(result[protocol][port], f[9]);
        }
    }
    return result;
};
function same_config(actual,expected) {
    if (!expected || actual==expected) return true;
    let aliases=['/var/run/homeproxy/sing-box-c.json','/tmp/run/homeproxy/sing-box-c.json'];
    if (index(aliases,actual)<0 || index(aliases,expected)<0) return false;
    let a=stat(actual), b=stat(expected);
    return a && b && a.type=='file' && b.type=='file' && a.inode==b.inode &&
        a.dev.major==b.dev.major && a.dev.minor==b.dev.minor;
}
function endpoint(item, candidates, ports) {
    let ids = [];
    for (let protocol in item.protocols || ['tcp']) {
        let found = false;
        for (let inode in ports[protocol][item.port] || [])
            for (let p in candidates)
                if (same_config(p.config,item.config) && owned(p,inode)) {
                    found = true; push(ids,p.identity+':'+protocol+':'+inode);
                }
        if (!found) return null;
    }
    return join(',',sort(ids));
};
export function services(dns_mode, profile, verify_listeners) {
    let bound_dns=profile && profile.checks && length(profile.checks.dns || []) && dns_mode=='dnsmasq';
    if (!profile || profile.client == 'passwall' && !profile.native_core && !verify_listeners && !bound_dns) {
        let value = legacy(dns_mode);
        value.client = 'passwall'; value.required = {tcp:true,udp:true,dns:true};
        value.available = !profile || profile.available != false;
        if (!value.available) { value.tcp=false; value.udp=false; value.dns=false; }
        return value;
    }
    let result = {client:profile.client,available:profile.available == true,error:profile.error,
        required:profile.required || {tcp:true,udp:true,dns:true},tcp:false,udp:false,dns:false,identities:{}};
    if (!result.available) return result;
    let candidates = processes(profile.client), ports = sockets();
    for (let name in ['tcp','udp','dns']) {
        if (result.required[name] == false) { result[name] = null; continue; }
        let items = profile.checks[name] || [], identities = [], good = length(items) > 0;
        for (let item in items) {
            if (item.tun) {
                let flags = int(trim(readfile('/sys/class/net/'+item.tun+'/flags') || '0'),16);
                let ids = [];
                for (let p in candidates) if (same_config(p.config,item.config) && owns_tunnel(p,item.tun)) push(ids,p.identity);
                if (!(flags & 1) || !length(ids)) { good=false; continue; }
                push(identities,join(',',sort(ids))+':tun:'+item.tun+':'+trim(readfile('/sys/class/net/'+item.tun+'/ifindex') || ''));
            } else {
                let id = endpoint(item,candidates,ports);
                if (!id) good=false; else push(identities,id);
            }
        }
        result[name] = good;
        result.identities[name] = join(',',sort(identities));
    }
    return result;
};

function socks_inodes(socks_port) {
    let port=sprintf('%04X',socks_port), local4=[], mapped=[], dual=[];
    for (let net in ['tcp','tcp6']) {
        for (let line in split(readfile('/proc/net/'+net) || '', '\n')) {
            let fields=split(trim(line), /\s+/), addr=length(fields)>9 && split(fields[1],':');
            if (!addr || fields[3]!='0A' || addr[1]!=port) continue;
            if (net=='tcp' && addr[0]=='0100007F') push(local4,fields[9]);
            if (net=='tcp6' && addr[0]=='0000000000000000FFFF00000100007F') push(mapped,fields[9]);
            if (net=='tcp' && addr[0]=='00000000' ||
                net=='tcp6' && addr[0]=='00000000000000000000000000000000') push(dual,fields[9]);
        }
    }
    return length(local4) ? local4 : length(mapped) ? mapped : dual;
};

export function socks_owner(client,socks_port) {
    let inodes=socks_inodes(socks_port), seen={}, known={};
    if (!length(inodes)) return null;
    let names=client=='auto' ? ['passwall','passwall2','openclash','nikki','homeproxy'] : [client];
    for (let name in names)
        for (let p in processes(name))
            for (let inode in inodes)
                if (owned(p,inode)) {
                    seen[inode]=true;
                    known[p.identity]={client:name,core:replace(p.real,/^.*\//,''),
                        pid:int(replace(p.base,/^.*\//,'')),identity:p.identity,config:p.config};
                }
    let ids=keys(known);
    return length(ids)==1 && length(keys(seen))==length(inodes) ? known[ids[0]] : null;
};

const forward_tables={passwall:'passwall',passwall2:'passwall2',
    homeproxy:'fw4',openclash:'fw4',nikki:'nikki'};
const forward_prefixes={passwall:'psw_',passwall2:'psw2_',homeproxy:'homeproxy_',openclash:'openclash'};
const tun_chains={homeproxy:['homeproxy_mangle_tun_mark'],openclash:['openclash_mangle','openclash_mangle_v6'],nikki:['lan_tun']};

function local_json(command) {
    let token=trim(readfile('/proc/sys/kernel/random/uuid') || '');
    if (!match(token,/^[0-9a-f-]{36}$/)) return null;
    let path='/var/run/proxy-guard/client-rules-'+token+'.json';
    let file=open(path,'wex',0o600);
    if (!file) return null;
    file.close();
    let rc=system(['/bin/sh','-c','output="$1"; shift; exec "$@" >"$output" 2>/dev/null',
        'proxy-guard',path,...command],2000);
    file=open(path,'r');
    let text=file && file.read(2097153);
    if (file) file.close();
    unlink(path);
    if (rc!=0 || !text || length(text)>2097152) return null;
    try { return json(text); } catch (e) { return null; }
};

function timed_gate_remaining(interfaces,name) {
    if (!length(interfaces)) return null;
    let report=local_json(['nft','-j','list','set','inet','proxy_guard',name]);
    if (type(report && report.nftables)!='array') return null;
    for (let row in report.nftables) {
        let set=row.set;
        if (!set || set.family!='inet' || set.table!='proxy_guard' || set.name!=name ||
            set.type!='ifname' || index(set.flags || [],'timeout')<0)
            continue;
        let live={};
        // nft can list an unexpired element as zero whole seconds.
        for (let item in set.elem || []) {
            let entry=item.elem || item;
            if (type(entry)=='object' && type(entry.val)=='string' &&
                (type(entry.expires)=='int' || type(entry.expires)=='double') && entry.expires>=0)
                live[entry.val]=entry.expires;
        }
        let remaining=null;
        for (let name in interfaces) {
            if (live[name]==null) return null;
            remaining=remaining==null ? live[name] : min(remaining,live[name]);
        }
        return remaining;
    }
    return null;
};

export function heartbeat_gate_remaining(interfaces) {
    return timed_gate_remaining(interfaces,'heartbeat_ifaces');
};

export function service_gate_remaining(interfaces) {
    return timed_gate_remaining(interfaces,'service_ifaces');
};

function is_protocol(value,protocol) {
    return value==protocol || value==(protocol=='tcp' ? 6 : 17);
};
function protocol_key(key) {
    return type(key)=='object' && (key.meta && key.meta.key=='l4proto' ||
        key.payload && (key.payload.field=='protocol' || key.payload.field=='nexthdr'));
};

function matches_ingress(rule,protocol,iface,sets) {
    for (let expr in rule.expr || []) {
        let test=expr.match;
        if (!test || type(test.left)!='object') continue;
        let left=test.left, right=test.right;
        if (iface && left.meta && index(['iif','iifname'],left.meta.key)>=0) {
            if (index(['==','in','!='],test.op)<0) return false;
            let values=type(right)=='object' ? right.set :
                type(right)=='string' && substr(right,0,1)=='@' ? sets[substr(right,1)] : [right];
            if (type(values)!='array') return false;
            let found=false;
            for (let value in values) {
                if (type(value)!='string' || index(value,'*')>=0) return false;
                if (value==iface) found=true;
            }
            if (test.op=='!=' ? found : !found) return false;
        }
        if (left.meta && index(['iif','iifname'],left.meta.key)>=0 &&
            test.op=='==' && right=='lo') return false;
        if (left.ct && left.ct.key=='direction' && test.op=='==' && right=='reply') return false;
        if (left.payload && index(['tcp','udp'],left.payload.protocol)>=0 &&
            left.payload.protocol!=protocol) return false;
        if (protocol_key(left)) {
            let values=type(right)=='object' && type(right.set)=='array' ? right.set : [right];
            let found=false;
            for (let value in values) if (is_protocol(value,protocol)) found=true;
            if (test.op=='!=' ? found : !found) return false;
        }
    }
    return true;
};

function socket_chain(client,chain) {
    if (client=='nikki') return chain=='lan_redirect' || chain=='lan_tproxy';
    let prefix=forward_prefixes[client];
    return prefix && index(lc(chain),prefix)==0;
};

// Walk the selected client's prerouting dispatch independently for TCP and
// UDP. A DNS redirect, socket-diversion mark or output-only action cannot
// demonstrate that a new connection from a protected interface will proxy.
export function forwarding_dispatch(data,profile,tun_ready,interfaces) {
    let chains={}, ingress=[], sets={};
    for (let entry in data.nftables) {
        if (entry.set && entry.set.type=='ifname' && entry.set.elem!=null) sets[entry.set.name]=entry.set.elem;
        if (entry.chain && entry.chain.hook=='prerouting') push(ingress,entry.chain.name);
        if (entry.rule) {
            let chain=entry.rule.chain;
            if (!chains[chain]) chains[chain]=[];
            push(chains[chain],entry.rule);
        }
    }
    let client=profile.client;
    function has_dispatch(protocol,iface) {
        let ports={},devices=[],seen={},queue=[];
        for (let endpoint in profile.checks[protocol] || []) {
            if (endpoint.port) ports[endpoint.port]=true;
            if (endpoint.tun) push(devices,endpoint.tun);
        }
        function enqueue(chain) {
            if (chain && !seen[chain]) { seen[chain]=true;push(queue,chain); }
        };
        for (let chain in ingress) enqueue(chain);
        for (let i=0;i<length(queue);i++) {
            let chain=queue[i];
            for (let rule in chains[chain] || []) {
                if (!matches_ingress(rule,protocol,iface,sets)) continue;
                let action=null, mark,terminal=false,conditional=false;
                for (let expr in rule.expr || []) {
                    let test=expr.match;
                    if (test && !protocol_key(test.left) && !(iface && test.left.meta &&
                        index(['iif','iifname'],test.left.meta.key)>=0)) conditional=true;
                    if ('return' in expr || 'accept' in expr || 'drop' in expr || expr.goto) terminal=true;
                    let next=expr.jump || expr.goto;
                    if (next) enqueue(next.target);
                    let vmap=expr.vmap;
                    if (vmap && protocol_key(vmap.key) && type(vmap.data)=='object' && type(vmap.data.set)=='array')
                        for (let pair in vmap.data.set)
                            if (type(pair)=='array' && is_protocol(pair[0],protocol) && pair[1]) {
                                let verdict=pair[1].jump || pair[1].goto;
                                if (verdict) enqueue(verdict.target);
                            }
                    action=action || expr.redirect || expr.tproxy;
                    let mangle=expr.mangle;
                    if (mangle && mangle.key && mangle.key.meta && mangle.key.meta.key=='mark') mark=mangle.value;
                }
                if (type(action)=='object' && action.port!=null && ports[action.port] && socket_chain(client,chain)) return true;
                if (!action && mark!=null && tun_ready && index(tun_chains[client] || [],chain)>=0)
                    for (let device in devices) if (tun_ready(mark,device)) return true;
                if (terminal && !conditional) break;
            }
        }
        return false;
    };
    let targets=client=='nikki' && interfaces!=null ? interfaces : [null];
    if (!length(targets)) return false;
    for (let iface in targets) for (let protocol in ['tcp','udp'])
        if (profile.required[protocol]!=false && !has_dispatch(protocol,iface)) return false;
    return true;
};

function integer(value) {
    if (type(value)=='int') return value;
    if (type(value)!='string') return null;
    if (match(value,/^0x[0-9a-f]+$/i)) return int(substr(value,2),16);
    return match(value,/^\d+$/) ? int(value) : null;
};

export function tun_route(mark,device,rules,routes) {
    // Nikki preserves the unrelated bits, then inserts the routing mark.
    // Test the assigned bits against the corresponding policy rule's mask.
    let value=integer(type(mark)=='object' && mark['|'] ? mark['|'][1] : mark);
    if (!value) return false;
    for (let rule in rules || []) {
        let wanted=integer(rule.fwmark),mask=integer(rule.fwmask);
        if (!wanted || rule.not || !rule.table || (value & (mask==null ? 0xffffffff : mask))!=wanted) continue;
        for (let route in routes || [])
            if (sprintf('%s',route.table)==sprintf('%s',rule.table) && route.dev==device &&
                index(['default','0.0.0.0/0','::/0'],route.dst)>=0 &&
                (!route.type || route.type=='unicast')) return true;
    }
    return false;
};

export function dispatch_readiness(profile,interfaces) {
    if (!profile || profile.available!=true) return 'profile_unavailable';
    if (profile.core_only) return 'ready';
    let table=forward_tables[profile.client];
    if (!table) return 'forwarding_unsupported';
    // Keep large address sets out of the snapshot. Read named interface
    // sets separately since a terse listing omits their members.
    let data=local_json(['nft','-j','-t','list','table','inet',table]);
    if (!data || type(data.nftables)!='array') return 'rule_read_failed';
    if (profile.client=='nikki') {
        if (!length(interfaces || [])) return 'dispatch_unverified';
        for (let item in data.nftables) {
            let set=item.set;
            if (!set || set.type!='ifname') continue;
            if (!match(set.name,/^[A-Za-z_][A-Za-z0-9_]{0,127}$/)) return 'rule_read_failed';
            let details=local_json(['nft','-j','list','set','inet',table,set.name]), found=false;
            for (let row in details && details.nftables || [])
                if (row.set && row.set.table==table && row.set.name==set.name && row.set.type=='ifname') {
                    set.elem=row.set.elem || [];
                    found=true;
                }
            if (!found) return 'rule_read_failed';
        }
    }
    let policy={};
    function verify_tun(mark,device) {
        for (let family in ['-4','-6']) {
            if (!policy[family]) {
                let rules=local_json(['ip','-j',family,'rule','show']);
                let routes=local_json(['ip','-j',family,'route','show','table','all']);
                policy[family]={rules:type(rules)=='array' ? rules : [],routes:type(routes)=='array' ? routes : []};
            }
            if (tun_route(mark,device,policy[family].rules,policy[family].routes)) return true;
        }
        return false;
    };
    try { return forwarding_dispatch(data,profile,verify_tun,interfaces) ? 'ready' : 'dispatch_unverified'; }
    catch (e) { return 'rule_read_failed'; }
};

// Used only when the upstream journal lost bytes and no completion appeared.
export function recovery_readiness(profile,socks_port,interfaces) {
    if (!profile || profile.available!=true) return 'profile_unavailable';
    let checked=services(profile.dns_mode,profile,true);
    for (let name in ['tcp','udp','dns'])
        if (checked.required[name]!=false && !checked[name]) return 'services_unverified';
    if (!socks_owner(profile.client,socks_port)) return 'socks_owner_unverified';
    return dispatch_readiness(profile,interfaces);
};
