import { translate } from './passwall-verdict.uc';

// PassWall2 excludes its IPv4/IPv6 direct sets at the base hooks, before the
// per-family ACL. Only normalize the dispatch after proving its exact shape.
const names={
    PSW2_MANGLE:'PSW_MANGLE',PSW2_MANGLE_V6:'PSW_MANGLE_V6',PSW2_NAT:'PSW_NAT',
    PSW2_DNS:'PSW_DNS',PSW2_RULE:'PSW_RULE',PSW2_ICMP_REDIRECT:'PSW_ICMP_REDIRECT'
};
function field(e,space,key,value,op) {
    let m=e && e.match, part=m && m.left && m.left[space];
    return !!(part && part.key==key && m.op==(op || '==') && m.right==value);
}
function payload(e,protocol,key,value,op) {
    let m=e && e.match, p=m && m.left && m.left.payload;
    return !!(p && p.protocol==protocol && p.field==key && m.op==(op || '==') && m.right==value);
}
function positive_direct(f) {
    return {match:{op:'==',left:{payload:{protocol:f==4?'ip':'ip6',field:'daddr'}},right:f==4?'@psw2_direct':'@psw2_direct6'}};
}
// PassWall2 26.12 changed the routing mark. A partially replaced ruleset
// must never combine the old socket selector with the new TPROXY rules.
function check_mark(state, value) {
    if (type(value)!='int' || (value!=0x50535732 && value!=0x50005732) ||
        (state.value!=null && value!=state.value))
        die('unknown or inconsistent PassWall2 forwarding mark');
    state.value=value;
}
function socket_rule(terms,f,mark) {
    if (length(terms)!=5) return false;
    let action=terms[3].mangle;
    if (!(field(terms[0],'meta','nfproto',f==4?'ipv4':'ipv6') && field(terms[1],'meta','l4proto','tcp') &&
        field(terms[2],'socket','transparent',1) && action && action.key && action.key.meta &&
        action.key.meta.key=='mark' && ('accept' in terms[4]))) return false;
    check_mark(mark,action.value);
    return true;
}
function copy(object) {
    let result={};
    for (let k,v in object) result[k]=v;
    return result;
}
function acl_rule(original) {
    let r=copy(original);
    r.table='passwall'; r.chain=names[original.chain] || original.chain;
    r.expr=map(original.expr, e=>{
        if (!e.jump) return e;
        let name=names[e.jump.target];
        if (!name) die('unsupported PassWall2 ACL jump');
        return {jump:{target:name}};
    });
    return r;
}
function packet_rule(chain,expr) {
    return {rule:{family:'inet',table:'passwall',chain,expr}};
}
function branch(terms,f,transport,target) {
    if (length(terms)!=3 || !terms[2].jump || terms[2].jump.target!=target) return false;
    if (!payload(terms[0],f==4?'ip':'ip6','daddr',f==4?'@psw2_direct':'@psw2_direct6','!=')) return false;
    return f==4 ? payload(terms[1],'ip','protocol',transport) :
           field(terms[1],'meta','nfproto','ipv6');
}
function native_dns(terms,f) {
    let n=length(terms),a=f==4?'ip':'ip6', suffix=f==4?'':'6';
    return (n==2 || n==3) && terms[n-1].jump && terms[n-1].jump.target=='PSW2_DNS' &&
        payload(terms[0],a,'saddr','@psw2_direct'+suffix) &&
        (n==2 || payload(terms[1],a,'daddr','@psw2_local'+suffix));
}
function icmp_only(terms) {
    if (length(terms)!=3 || !terms[2].jump || terms[2].jump.target!='PSW2_ICMP_REDIRECT') return false;
    return (payload(terms[0],'ip','daddr','@psw2_direct','!=') && field(terms[1],'meta','l4proto','icmp')) ||
        (payload(terms[0],'ip6','daddr','@psw2_direct6','!=') && field(terms[1],'meta','l4proto','ipv6-icmp'));
}
function current_wan_return(r,terms) {
    let f=r.chain=='PSW2_MANGLE_V6'?6:4;
    return index(['PSW2_MANGLE','PSW2_MANGLE_V6','PSW2_NAT'],r.chain)>=0 && length(terms)==2 &&
        r.comment==(f==4?'WAN_IP_RETURN':'WAN6_IP_RETURN') && ('return' in terms[1]) &&
        payload(terms[0],f==4?'ip':'ip6','daddr',f==4?'@psw2_wan':'@psw2_wan6');
}

export function passwall2_policy(rows,families,method) {
    let redirect=method=='redirect', dual=index(families,6)>=0, output=[], hooks=[], nat=false, dns={}, declared={};
    let mark={};
    if (!redirect && method!='tproxy') die('unsupported PassWall2 forwarding method');
    for (let row in rows) {
        let item=row.chain || row.set || row.rule;
        if (!item || item.family!='inet' || item.table!='passwall2') continue;
        if (row.set) {
            let s=copy(item);s.table='passwall'; push(output,{set:s});
            continue;
        }
        if (row.chain) {
            if (item.hook=='prerouting' && item.name!='mangle_prerouting' && item.name!='dstnat')
                die('unsupported PassWall2 prerouting hook');
            if (item.name=='mangle_prerouting' && (item.hook!='prerouting' || item.type!='filter' || item.prio!=-151 || item.policy!='accept') ||
                item.name=='dstnat' && (item.hook!='prerouting' || item.type!='nat' || item.prio!=-101 || item.policy!='accept'))
                die('unsupported PassWall2 base chain');
            if (!(item.name in names) && item.name!='mangle_prerouting' && item.name!='dstnat') continue;
            let obj=copy(item);obj.table='passwall';obj.name=names[item.name] || item.name;
            if (declared[obj.name]) die('duplicate PassWall2 chain');
            declared[obj.name]=true;
            push(output,{chain:obj});
            continue;
        }
        let name=item.chain;
        if (!(name in names) && name!='mangle_prerouting' && name!='dstnat') continue;
        let terms=filter(item.expr || [],e=>!('counter' in e));
        if (name=='mangle_prerouting') {
            if (socket_rule(terms,4,mark)) { push(hooks,'socket4');continue; }
            if (socket_rule(terms,6,mark)) { push(hooks,'socket6');continue; }
            let label,target;
            if (branch(terms,4,'udp','PSW2_MANGLE')) { label='udp';target='PSW_MANGLE'; }
            else if (branch(terms,4,'tcp','PSW2_MANGLE')) { label='tcp';target='PSW_MANGLE'; }
            else if (branch(terms,6,null,'PSW2_MANGLE_V6')) { label='ipv6';target='PSW_MANGLE_V6'; }
            else die('unsupported PassWall2 mangle dispatch');
            push(hooks,label);push(output,packet_rule(name,[terms[1],{jump:{target}}]));
            continue;
        }
        if (name=='PSW2_RULE' || name=='PSW2_MANGLE' || name=='PSW2_MANGLE_V6') {
            for (let e in terms) {
                let m=e.match, left=m && m.left, a=e.mangle, key=a && a.key;
                if (left && left.meta && left.meta.key=='mark') check_mark(mark,m.right);
                // Restoring a mark from conntrack does not assign a literal.
                if (key && key.meta && key.meta.key=='mark' && type(a.value)!='object')
                    check_mark(mark,a.value);
            }
        }
        if (name=='dstnat') {
            if (native_dns(terms,4) || native_dns(terms,6)) {
                let f=terms[0].match.left.payload.protocol;
                if (dns[f] || nat) die('out-of-order PassWall2 DNS dispatch');
                dns[f]=true;push(output,{rule:acl_rule(item)});continue;
            }
            if (redirect && !nat && branch(terms,4,'tcp','PSW2_NAT')) {
                nat=true;push(output,packet_rule(name,[terms[1],{jump:{target:'PSW_NAT'}}]));continue;
            }
            if (icmp_only(terms)) continue; // Private scope selects only TCP and UDP.
            die('unsupported PassWall2 NAT dispatch');
        }
        if (name=='PSW2_ICMP_REDIRECT') continue;
        // The native WAN set is rebuilt by netifd. All current router-owned
        // destinations already take the private scope's FIB-local exemption.
        if (!current_wan_return(item,terms)) push(output,{rule:acl_rule(item)});
    }
    let sequence=['socket4','udp'];
    if (!redirect) push(sequence,'tcp');
    if (dual) push(sequence,'socket6','ipv6');
    if (join(':',hooks)!=join(':',sequence) || !dns.ip || !dns.ip6 || nat!=redirect)
        die('incomplete PassWall2 family dispatch');
    // These are the exact branches the native base hooks skip. DNS decisions
    // still run first, outside the per-family ACL. Keep the original set names
    // so the existing TTL-aware reader verifies and mirrors their live contents.
    let pre=[];
    for (let f in families) {
        let test=positive_direct(f), base=f==4?'PSW_MANGLE':'PSW_MANGLE_V6';
        push(pre,packet_rule(base,[test,{return:null}]));
        if (f==4 && redirect) push(pre,packet_rule('PSW_NAT',[test,{return:null}]));
    }
    return translate([...pre,...output],families,method);
};
