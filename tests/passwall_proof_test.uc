import { dispatch_matches, forward_row, fixed_scope, netfilter_subscription } from '../package/root/usr/lib/proxy-guard/passwall-proof.uc';
let count=0;
function check(v,m) { if (!v) die(m); count++; }
let old4='ip daddr 192.0.2.1 counter packets 1 bytes 76 return comment "WAN_IP_RETURN"';
let new4=replace(old4,'192.0.2.1','192.0.2.2');
let old6='ip6 daddr 2001:db8::1 counter packets 1 bytes 84 return comment "WAN6_IP_RETURN"';
let new6=replace(old6,'2001:db8::1','2001:db8::2');
function text(v4,v6) {
    let headers='chain dstnat {\n type nat hook prerouting priority -101; policy accept;\n}\nchain mangle_prerouting {\n type filter hook prerouting priority -151; policy accept;\n}\nchain PSW_RULE {\n return\n}\nchain PSW_DNS {\n}\n';
    return headers+'chain PSW_MANGLE {\n'+v4+'\n}\nchain PSW_MANGLE_V6 {\n'+v6+'\n}\n';
}
for (let empty in ['', 'chain unrelated {\n accept\n}\n', 'chain PSW_MANGLE {\n return\n}\n'])
    check(!dispatch_matches(empty,empty,'dual',()=>false),'empty or incomplete identical stock tables cannot authorize forwarding');
let orig=text(old4,old6), live=text(new4,new6), reads=0;
let preamble='table inet passwall {\n set saved_entries {\n';
for (let i=0;i<128;i++) preamble+='  192.0.2.10,\n';
preamble+=' }\n';
check(dispatch_matches(preamble+orig,orig,'dual',()=>false),'address lists before the first chain have no dispatch semantics');
check(dispatch_matches(preamble+' # chain unrelated text\n'+orig,orig,'dual',()=>false),'embedded word in an unrelated line retains the anchored chain grammar');
check(!dispatch_matches(preamble+'prefix '+orig,orig,'dual',()=>false),'a truncated line cannot turn an embedded chain word into a base hook');
check(dispatch_matches(preamble+'\t'+orig,orig,'dual',()=>false),'stock indentation before the first header is preserved');
function wan(f,ip) { reads++; return f==4 ? ip=='192.0.2.2' : ip=='2001:db8::2'; }
check(dispatch_matches(orig,orig,'dual',wan) && reads==0,'unchanged dispatch does not query WAN addresses');
check(dispatch_matches(orig,replace(orig,'packets 1 bytes 76','packets 6 bytes 456'),'dual',wan) && reads==0,'counter-only change');
check(dispatch_matches(orig,live,'dual',wan) && reads==2,'both equivalent local WAN returns');
check(dispatch_matches(orig,live,'ipv4',wan) && reads==3,'IPv4 mode only verifies IPv4');
check(!dispatch_matches(orig,live,'dual',()=>false),'unverified WAN address');
check(!dispatch_matches(orig,text(replace(new4,'192.0.2.2','192.0.2.0/24'),new6),'dual',wan),'a prefix cannot replace a single local address');
check(!dispatch_matches(orig,text(new4,replace(new6,'return','drop')),'dual',wan),'verdict remains part of identity');
check(!dispatch_matches(orig,text(new4,replace(new6,'WAN6_IP_RETURN','other')),'dual',wan),'stock comment remains part of identity');
check(!dispatch_matches(orig,text(new4+'\n'+new4,new6),'dual',wan),'number of rules remains part of identity');
check(!dispatch_matches(text(old4+'\nreturn',old6),text('return\n'+new4,new6),'dual',wan),'rule order remains part of identity');
let custom_tcp='ip daddr 104.250.122.240 tcp dport { 21115, 21116 } counter jump PSW_RUSTDESK comment "rustdesk-proxy-tcp"';
let custom_udp='ip daddr 104.250.122.240 udp dport 21116 counter jump PSW_RUSTDESK';
check(dispatch_matches(orig,text(custom_tcp+'\n'+custom_udp+'\n'+new4,new6),'dual',wan),'custom proxy-only chain jumps may be inserted in legacy mangle chains');
check(dispatch_matches(orig,text(new4,custom_tcp+'\n'+new6),'dual',wan),'custom jumps are accepted in the IPv6 mangle chain too');
check(!dispatch_matches(orig,text('ip daddr 198.51.100.1 counter return\n'+new4,new6),'dual',wan),'raw direct rules may not be inserted');
check(!dispatch_matches(orig,text('meta mark set 1\n'+new4,new6),'dual',wan),'untranslatable extra rules may not be inserted');
let base_extra=replace(orig,'chain mangle_prerouting {\n','chain mangle_prerouting {\n'+custom_tcp+'\n');
check(!dispatch_matches(orig,base_extra,'dual',wan),'custom jumps may not alter the base mangle hook');
let table='proxy_guard_path';
function kernel_rule(f) {
    let v4=f==4;
    return {rule:{family:'inet',table:'passwall',chain:v4?'PSW_MANGLE':'PSW_MANGLE_V6',comment:v4?'WAN_IP_RETURN':'WAN6_IP_RETURN',expr:[
        {match:{op:'==',left:{payload:{protocol:v4?'ip':'ip6',field:'daddr'}},right:v4?'192.0.2.1':'2001:db8::1'}},{counter:{packets:1,bytes:70}},{return:null}]}};
}
check(!forward_row(kernel_rule(4)) && !forward_row(kernel_rule(6)),'router WAN return does not create a cached forward exception');
let ordinary=kernel_rule(4);ordinary.rule.comment='local policy';check(forward_row(ordinary),'leave ordinary decisions to the translator');
ordinary=kernel_rule(4);ordinary.rule.expr[2]={drop:null};check(forward_row(ordinary),'retain drops');
ordinary=kernel_rule(4);ordinary.rule.expr[0].match.op='!=';check(forward_row(ordinary),'retain different predicates');
function fixed() {
    let rows=[{chain:{family:'inet',table,name:'forward',type:'filter',hook:'forward',prio:-9,policy:'accept',handle:9}},
        {chain:{family:'inet',table,name:'direct_hold',type:'filter',hook:'prerouting',prio:-160,policy:'accept',handle:10}}];
    for (let name in ['gate4','gate6','split4','split6','dns_split','hold_gate4','hold_gate6','hold4','hold6'])
        push(rows,{chain:{family:'inet',table,name}});
    function rule(chain,expr) { push(rows,{rule:{family:'inet',table,chain,handle:length(rows)+1,expr}}); }
    for (let g in ['gate4','gate6']) for(let i=0;i<4;i++) rule(g,[{counter:{bytes:i,packets:i}},{drop:null}]);
    rule('forward',[{jump:{target:'gate4'}}]); rule('split4',[{accept:null}]);
    for (let g in ['hold_gate4','hold_gate6']) rule(g,[{jump:{target:'hold'}}]);
    for (let g in ['hold4','hold6']) for(let i=0;i<3;i++) rule(g,[{counter:{bytes:i,packets:i}},{drop:null}]);
    rule('direct_hold',[{jump:{target:'hold_gate4'}}]);
    for (let name in ['sources4','sources6','local4','local6']) push(rows,{set:{family:'inet',table,name,type:substr(name,-1)=='4'?'ipv4_addr':'ipv6_addr',flags:['interval'],elem:substr(name,-1)=='4'?['192.0.2.1','192.0.2.2']:['2001:db8::1']}});
    push(rows,{set:{family:'inet',table,name:'direct_hold_ifaces',type:'ifname',flags:['timeout']}});
    return rows;
}
function signature(rows) {
    return sprintf('%J',fixed_scope(rows,name=>{
        for (let row in rows) if (row.set && row.set.name==name) return row.set;
    }));
}
let fs=fixed(), baseline=signature(fs);
for (let row in fs) {
    if (row.rule) row.rule.handle++;
    if (row.rule && row.rule.expr[0].counter) row.rule.expr[0].counter.bytes++;
    if (row.set && row.set.name=='sources4') row.set.elem=['192.0.2.2','192.0.2.1'];
}
check(signature(fs)==baseline,'rule handles, counters and element enumeration order are unstable');
push(fs,{rule:{family:'inet',table,chain:'split6',expr:[{drop:null}]}});
check(signature(fs)==baseline,'dynamic reconciliation leaves the permanent scope unchanged');
for (let row in fs) if (row.set && row.set.name=='sources4') row.set.elem=['192.0.2.1'];
check(signature(fs)!=baseline,'fixed source membership participates');
fs=fixed(); for (let row in fs) if (row.rule && row.rule.chain=='forward') row.rule.expr=[{jump:{target:'gate6'}}];
check(signature(fs)!=baseline,'actual forwarding instructions participate');
function rejected(rows) { try { signature(rows); return false; } catch(e){return true;} }
check(rejected(filter(fixed(),r=>!r.chain || r.chain.name!='gate6')),'missing permanent chain');
check(rejected(filter(fixed(),r=>!r.set || r.set.name!='local6')),'missing fixed address set');
fs=fixed();fs[0].chain.prio=0;check(rejected(fs),'wrong base hook priority');
fs=fixed();push(fs,{chain:{family:'inet',table,name:'extra',hook:'forward'}});check(rejected(fs),'unexpected private base chain');
fs=fixed();filter(fs,r=>r.chain&&r.chain.name=='direct_hold')[0].chain.prio=-150;check(rejected(fs),'direct-hold hook must run before PassWall');
fs=fixed();check(rejected(filter(fs,r=>!r.chain||r.chain.name!='hold6')),'missing private direct-hold chain');
fs=fixed();check(rejected(filter(fs,r=>!r.set||r.set.name!='direct_hold_ifaces')),'missing private direct-hold interface set');
fs=fixed();check(rejected(filter(fs,r=>!r.rule||r.rule.chain!='direct_hold')),'missing private direct-hold dispatch');
let columns='sk Eth Pid Groups Rmem Wmem Dump Locks Drops Inode\n';
let net='ffff001 12 947 00000040 0 0 0 2 0 781\n';
check(netfilter_subscription(columns+net,{'781':true}).inode=='781','the actual subscriber socket belongs to the child');
check(netfilter_subscription(columns+replace(net,'00000040','00000041'),{'781':true}).groups=='00000041','other subscribed groups may coexist');
check(!netfilter_subscription(columns+net,{'947':true}),'a pid or netlink port is not the child socket inode');
check(!netfilter_subscription(columns+net,{}),'starting a child before it acquired a socket never signals readiness');
check(!netfilter_subscription(columns+replace(net,'00000040','00000000'),{'781':true}),'unsubscribed netfilter socket');
check(!netfilter_subscription(columns+replace(net,'00000040','00000020'),{'781':true}),'different netfilter group');
check(!netfilter_subscription(columns+replace(net,' 12 ',' 0 '),{'781':true}),'different netlink protocol');
check(!netfilter_subscription(columns+replace(net,' 2 0 781',' 2 1 781'),{'781':true}),'socket already lost events');
check(!netfilter_subscription(null,{'781':true}) && !netfilter_subscription('Eth Groups Inode\n',{'781':true}),'proc metadata unavailable or incomplete');
print('PASS ',count,' private scope, WAN and subscription assertions\n');
