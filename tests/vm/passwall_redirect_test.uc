import { translate } from '../../package/root/usr/lib/proxy-guard/passwall-verdict.uc';
import { dispatch_matches, forward_row } from '../../package/root/usr/lib/proxy-guard/passwall-proof.uc';
let n=0;
function check(value,message) { if (!value) die(message);n++; }
function chain(name,hooktype,prio) {
    let value={family:'inet',table:'passwall',name};
    if (hooktype) { value.hook='prerouting';value.type=hooktype;value.prio=prio;value.policy='accept'; }
    return {chain:value};
}
function rule(name,expr) { return {rule:{family:'inet',table:'passwall',chain:name,expr}}; }
function property(left,right) { return {match:{op:'==',left,right}}; }
function protocol(t) { return property({payload:{protocol:'ip',field:'protocol'}},t); }
function dport(t,v) { return property({payload:{protocol:t,field:'dport'}},v); }
function actions(rows,name,target) { return filter(rows,r=>r.rule && r.rule.chain==name && r.rule.expr[length(r.rule.expr)-1].jump && r.rule.expr[length(r.rule.expr)-1].jump.target==target); }
function fixture() {
    return [
        chain('dstnat','nat',-101),chain('mangle_prerouting','filter',-151),
        chain('PSW_MANGLE'),chain('PSW_MANGLE_V6'),chain('PSW_NAT'),chain('PSW_DNS'),chain('PSW_RULE'),
        rule('dstnat',[{jump:{target:'PSW_DNS'}}]),
        rule('dstnat',[protocol('tcp'),{counter:null},{jump:{target:'PSW_NAT'}}]),
        rule('mangle_prerouting',[{counter:null},{jump:{target:'PSW_DIVERT'}}]),
        rule('mangle_prerouting',[protocol('udp'),{counter:null},{jump:{target:'PSW_MANGLE'}}]),
        rule('mangle_prerouting',[property({meta:{key:'nfproto'}},'ipv6'),{counter:null},{jump:{target:'PSW_MANGLE_V6'}}]),
        rule('PSW_RULE',[{mangle:{}}]),
        rule('PSW_DNS',[dport('udp',53),{redirect:{port:11400}}]),
        rule('PSW_DNS',[dport('tcp',53),{redirect:{port:11400}}]),
        rule('PSW_NAT',[dport('tcp',9443),{return:null}]),
        rule('PSW_NAT',[protocol('tcp'),{redirect:{port:1041}}]),
        rule('PSW_MANGLE',[dport('udp',9444),{return:null}]),
        rule('PSW_MANGLE',[protocol('udp'),{jump:{target:'PSW_RULE'}}]),
        rule('PSW_MANGLE',[protocol('udp'),{tproxy:{family:'ip',port:1041}}]),
        rule('PSW_MANGLE_V6',[dport('tcp',9443),{return:null}]),
        rule('PSW_MANGLE_V6',[dport('udp',9444),{return:null}]),
        rule('PSW_MANGLE_V6',[property({meta:{key:'l4proto'}},'tcp'),{tproxy:{port:1041}}]),
        rule('PSW_MANGLE_V6',[property({meta:{key:'l4proto'}},'udp'),{tproxy:{port:1041}}])
    ];
}
let original=fixture(), both=translate(original,[4,6],'redirect').rules, ipv4=translate(original,[4],'redirect').rules;
check(length(both.split4)==2 && both.split4[0].expr[0].match.right=='tcp' && both.split4[0].expr[2].jump.target=='redirect4' &&
    both.split4[1].expr[0].match.right=='udp' && both.split4[1].expr[2].jump.target=='mangle4',
    'IPv4 TCP consults the NAT policy and IPv4 UDP consults its own mangle policy');
for (let r in both.split4)
    check(r.expr[0].match.left.payload.protocol=='ip' && r.expr[0].match.left.payload.field=='protocol',
        'only the corresponding verified IPv4 transport can enter a decision chain');
check(both.redirect4[0].expr[0].match.left.payload.protocol=='tcp' && both.redirect4[0].expr[0].match.right==9443 &&
    'accept' in both.redirect4[0].expr[2] && 'drop' in both.redirect4[1].expr[2],'declared TCP exception and REDIRECT remain distinct');
check(both.mangle4[0].expr[0].match.left.payload.protocol=='udp' && both.mangle4[0].expr[0].match.right==9444 &&
    'accept' in both.mangle4[0].expr[2] && 'drop' in both.mangle4[1].expr[2],'declared UDP exception and tproxy remain distinct');
check(length(both.split6)>0 && !ipv4.split6,'the IPv6 decision is installed only for the enabled family');
check(length(both.dns_split)==1 && both.dns_split[0].expr[1].jump.target=='dns_rules' && length(both.dns_rules)==2,
    'stock DNS precedes transport-specific decisions');
check(!ipv4.split6 && ipv4.mangle4 && ipv4.redirect4,'both IPv4 transports remain verified with IPv6 disabled');

function reject(rows,label) {
    let failed=false;try {translate(rows,[4,6],'redirect');} catch(e) {failed=true;}
    check(failed,label);
}
reject(filter(fixture(),r=>!r.rule || r.rule.chain!='PSW_NAT'),'missing NAT definition cannot qualify');
let no_tcp=fixture();let jump=actions(no_tcp,'dstnat','PSW_NAT')[0];
jump.rule.expr[0]=protocol('udp');reject(no_tcp,'TCP requires its own complete NAT ingress');
let no_udp=fixture();jump=actions(no_udp,'mangle_prerouting','PSW_MANGLE')[0];
jump.rule.expr[0]=protocol('tcp');reject(no_udp,'UDP requires its own complete mangle ingress');
let no_v6=filter(fixture(),r=>!r.rule || r.rule.chain!='mangle_prerouting' || !r.rule.expr[length(r.rule.expr)-1].jump ||
    r.rule.expr[length(r.rule.expr)-1].jump.target!='PSW_MANGLE_V6');
reject(no_v6,'enabled IPv6 requires its own base hook');
let extra=fixture();push(extra,rule('dstnat',[{jump:{target:'PSW_DNS'}}]));
reject(extra,'unknown REDIRECT hook ordering cannot silently reorder DNS');

let header='chain dstnat {\n type nat hook prerouting priority -101; policy accept;\n}\nchain mangle_prerouting {\n type filter hook prerouting priority -151; policy accept;\n}\nchain PSW_RULE {\n return\n}\nchain PSW_DNS {\n}\nchain PSW_MANGLE {\n return\n}\nchain PSW_MANGLE_V6 {\n return\n}\nchain PSW_NAT {\n', baseline=header+'ip daddr 192.0.2.10 counter return comment "WAN_IP_RETURN"\n}\n';
let renewed=replace(baseline,'192.0.2.10','192.0.2.11'), verify=(f,ip)=>f==4 && ip=='192.0.2.11';
check(dispatch_matches(baseline,renewed,'redirect-dual',verify),'only a newly verified WAN address may change in the stock NAT snapshot');
check(!dispatch_matches(baseline,renewed,'redirect-ipv4',(f,ip)=>false),'unverified NAT address cannot qualify');
check(!dispatch_matches(baseline,replace(renewed,'return','drop'),'redirect-dual',verify),'the actual NAT verdict must match its snapshot');
let wan=rule('PSW_NAT',[property({payload:{protocol:'ip',field:'daddr'}},'192.0.2.11'),{counter:null},{return:null}]);
wan.rule.comment='WAN_IP_RETURN'; check(!forward_row(wan),'a literal stock local WAN exception does not become a cached direct permission');
print('PASS ',n,' REDIRECT policy checks\n');
