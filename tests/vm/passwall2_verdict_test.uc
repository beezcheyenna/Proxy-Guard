import { passwall2_policy } from '../../package/root/usr/lib/proxy-guard/passwall2-verdict.uc';
import { dispatch_matches } from '../../package/root/usr/lib/proxy-guard/passwall-proof.uc';

let n=0;
function check(ok,text) { if (!ok) die(text);n++; }
function ch(name,hook) {
    let chain={family:'inet',table:'passwall2',name};
    if (hook) {chain.hook='prerouting';chain.prio=hook=='nat'?-101:-151;chain.type=hook;chain.policy='accept';}
    return {chain};
}
function rule(chain,expr) {return {rule:{family:'inet',table:'passwall2',chain,expr}};}
function mt(key,right) {return {match:{op:'==',left:{meta:{key}},right}};}
function pl(protocol,field,right,op) {return {match:{op:op || '==',left:{payload:{protocol,field}},right}};}
function socket_row(f,mark) {
    return rule('mangle_prerouting',[mt('nfproto',f==4?'ipv4':'ipv6'),mt('l4proto','tcp'),
        {match:{op:'==',left:{socket:{key:'transparent'}},right:1}},
        {mangle:{key:{meta:{key:'mark'}},value:mark}},{counter:null},{accept:null}]);
}
function rows(redirect,dual,local_dns,mark) {
    if (mark==null) mark=0x50535732;
    let arr=[ch('mangle_prerouting','filter'),ch('dstnat','nat'),ch('PSW2_DNS'),ch('PSW2_RULE'),rule('PSW2_RULE',[{mangle:{}}]),ch('PSW2_MANGLE'),ch('PSW2_MANGLE_V6')];
    if (redirect) push(arr,ch('PSW2_NAT'));
    for (let f in [4,6]) {
        let p=f==4?'ip':'ip6',suffix=f==4?'':'6',direct='psw2_direct'+suffix,local='psw2_local'+suffix;
        for (let name in [direct,local])push(arr,{set:{family:'inet',table:'passwall2',name,type:f==4?'ipv4_addr':'ipv6_addr'}});
        let dns=[pl(p,'saddr','@'+direct)];if(local_dns)push(dns,pl(p,'daddr','@'+local));
        push(dns,{jump:{target:'PSW2_DNS'}});push(arr,rule('dstnat',dns));
        if (f==6 && !dual)continue;
        let mangle=f==4?'PSW2_MANGLE':'PSW2_MANGLE_V6';
        push(arr,socket_row(f,mark));
        for(let trans in f==6?['ipv6']:(redirect?['udp']:['udp','tcp'])) {
            let prot=f==4?pl('ip','protocol',trans):mt('nfproto','ipv6');
            push(arr,rule('mangle_prerouting',[pl(p,'daddr','@'+direct,'!='),prot,{jump:{target:mangle}}]));
        }
        push(arr,rule(mangle,[pl('udp','dport',9444),{return:null}]),
            rule(mangle,[mt('l4proto','udp'),{jump:{target:'PSW2_RULE'}}]),rule(mangle,[mt('l4proto','udp'),mt('mark',mark),{tproxy:{port:2001}}]));
    }
    for(let trans in ['tcp','udp'])push(arr,rule('PSW2_DNS',[pl(trans,'dport',53),{redirect:{port:2003}}]));
    if(redirect)push(arr,rule('dstnat',[pl('ip','daddr','@psw2_direct','!='),pl('ip','protocol','tcp'),{jump:{target:'PSW2_NAT'}}]),
        rule('PSW2_NAT',[pl('tcp','dport',9443),{return:null}]),rule('PSW2_NAT',[pl('ip','protocol','tcp'),{redirect:{port:2001}}]));
    return arr;
}
for(let mark in [0x50535732,0x50005732]) for(let dual in [false,true]) for(let redirect in [false,true]) for(let local in [false,true]) {
    let source=rows(redirect,dual,local,mark),original=sprintf('%J',source),method=redirect?'redirect':'tproxy';
    let plan=passwall2_policy(source,dual?[4,6]:[4],method);
    check(sprintf('%J',source)==original,'cannot modify native input objects');
    check(length(plan.rules.dns_split[0].expr)==(local?4:3),'the DNS entry retains the configured destination scope');
    check(!!plan.rules.split6==dual,'only the IPv6 transparent configuration installs a split6 decision');
    let consent=filter(values(plan.sets),s=>s.original=='psw2_direct' && s.grants);
    check(length(consent)==1,'native destination exceptions must survive in both IPv4 modes');
    check(redirect?!!plan.rules.redirect4 && !!plan.rules.mangle4:!!plan.rules.split4,'mode-specific transfer paths');
    if (dual) check(length(filter(values(plan.sets),s=>s.original=='psw2_direct6' && s.grants))==1,'IPv6 direct set');
}
let d=rows(false,true,false),no_hook=filter(d,r=>!r.rule || r.rule.chain!='mangle_prerouting');
let unknown=rows(false,true,false);
push(unknown,rule('mangle_prerouting',[{accept:null}]));
let swapped=rows(false,true,false);
for (let x in swapped) if(x.chain && x.chain.name=='mangle_prerouting')x.chain.prio=-250;
let mixed=rows(false,true,false,0x50005732);
for (let x in mixed) if (x.rule && x.rule.chain=='mangle_prerouting' && x.rule.expr[0].match.right=='ipv6')
    x.rule.expr[3].mangle.value=0x50535732;
let badmark=rows(false,true,false,0x50005732);
push(badmark,rule('PSW2_RULE',[{mangle:{key:{meta:{key:'mark'}},value:0x50535732}}]));
let stale=rows(false,true,false,0x50005732);
for (let x in stale) if (x.rule && x.rule.chain=='PSW2_MANGLE_V6')
    for (let e in x.rule.expr) if (e.match && e.match.left.meta && e.match.left.meta.key=='mark') e.match.right=0x50535732;
for (let sample in [[],no_hook,unknown,swapped,mixed,badmark,stale,rows(false,true,false,0x50005733),
                    rows(false,true,false,''+0x50005732)]) {
    let failed=false;try{passwall2_policy(sample,[4,6],'tproxy');}catch(e){failed=true;}
    check(failed,'unknown, uninstalled or changing upstream input must fail closed');
}
for (let empty in ['', 'chain unrelated {\n accept\n}\n', 'chain PSW2_MANGLE {\n return\n}\n'])
    check(!dispatch_matches(empty,empty,'dual',()=>false,true),'empty or incomplete identical native tables cannot authorize forwarding');
let old='chain dstnat {\n type nat hook prerouting priority -101; policy accept;\n}\nchain mangle_prerouting {\n type filter hook prerouting priority -151; policy accept;\n}\nchain PSW2_RULE {\n return\n}\nchain PSW2_DNS {\n}\nchain PSW2_MANGLE_V6 {\n return\n}\nchain PSW2_MANGLE {\n ip daddr @psw2_direct counter return\n}\n';
check(dispatch_matches(old,old,'dual',()=>false,true),'accept stock snapshot');
check(!dispatch_matches(old,replace(old,'return','drop'),'dual',()=>false,true),'changed native verdict invalidates the saved snapshot');
print('PASS '+n+' PassWall2 transfer and read-only policy assertions\n');
