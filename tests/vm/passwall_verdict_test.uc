import {translate,elements,valid_set_name,denial_recheck,mirror_update} from '../../package/root/usr/lib/proxy-guard/passwall-verdict.uc';
let count=0;
function check(ok,msg) { if (!ok) die(msg);count++; }
let max_set_name='_';
for (let i=0;i<200;i++) max_set_name+='7';
check(valid_set_name('a') && valid_set_name('PSW_8') && valid_set_name(max_set_name),'legal named set limits');
for (let bad in [null,7,'','8abc','s-p','s@','a b','s'+chr(0)+'x',max_set_name+'_'])
    check(!valid_set_name(bad),'invalid set name must never reach nft');
function chain(name,hook) {
    let def={family:'inet',table:'passwall',name};
    if (hook) { def.hook=hook; def.type=name=='dstnat'?'nat':'filter'; def.prio=name=='dstnat'?-101:-151; def.policy='accept'; }
    return {chain:def};
}
function row(ch,expr) { return {rule:{family:'inet',table:'passwall',chain:ch,expr}}; }
function cond(right) { return {match:{left:{payload:{protocol:'ip',field:'daddr'}},op:'==',right}}; }
let tcp={match:{op:'==',left:{meta:{key:'l4proto'}},right:'tcp'}};
function fixture() { return [
    chain('mangle_prerouting','prerouting'),chain('dstnat','prerouting'),chain('PSW_DNS'),chain('PSW_RULE'),chain('PSW_MANGLE'),
    row('mangle_prerouting',[{jump:{target:'PSW_MANGLE'}}]),row('dstnat',[{jump:{target:'PSW_DNS'}}]),
    row('PSW_RULE',[{mangle:{}}]),
    row('PSW_DNS',[{match:{op:'==',left:{payload:{protocol:'udp',field:'dport'}},right:53}},{redirect:{port:11400}}]),
    {set:{family:'inet',table:'passwall',name:'white',type:'ipv4_addr'}},
    row('PSW_MANGLE',[cond('@white'),{return:null}]),
    row('PSW_MANGLE',[tcp,cond('9.9.9.9'),{jump:{target:'PSW_RULE'}}]),
    row('PSW_MANGLE',[tcp,{jump:{target:'PSW_RULE'}}]),
    row('PSW_MANGLE',[tcp,{tproxy:{port:1051}}]),row('PSW_MANGLE',[{return:null}])
];}
let data=fixture(),plan=translate(data,[4]),rules=plan.rules.split4;
check(sprintf('%J',plan)==sprintf('%J',translate(data,[4])),'compiler mutated its source');
check(length(keys(plan.sets))==1,'whitelist alias');
check(plan.sets[substr(rules[0].expr[0].match.right,1)].grants,'direct set grants');
check('accept' in rules[0].expr[length(rules[0].expr)-1],'direct whitelist');
check('drop' in rules[1].expr[length(rules[1].expr)-1],'required proxy after whitelist');
check('accept' in rules[length(rules)-1].expr[length(rules[length(rules)-1].expr)-1],'native direct fallthrough');
// dns_redirect=0 in stock 25.12 selects router addresses at the caller.
// Newer stock rules can additionally restrict the caller's source addresses.
function address(proto,field,right) {
    return {match:{op:'==',left:{payload:{protocol:proto,field}},right}};
}
function dns_fixture(local_only,lan_source) {
    let rows=filter(fixture(),r=>!r.rule || index(['dstnat','PSW_DNS'],r.rule.chain)<0);
    for (let spec in [['ip6','ipv6_addr','6'],['ip','ipv4_addr','']]) {
        let proto=spec[0], kind=spec[1], suffix=spec[2], local='passwall_local'+suffix, lan='passwall_lan'+suffix;
        for (let name in [local,lan]) push(rows,{set:{family:'inet',table:'passwall',type:kind,name}});
        if (local_only) {
            let selector=[];
            if (lan_source) push(selector,address(proto,'saddr','@'+lan));
            push(selector,address(proto,'daddr','@'+local),{jump:{target:'PSW_DNS'}});
            push(rows,row('dstnat',selector));
        }
    }
    if (!local_only) push(rows,row('dstnat',[{jump:{target:'PSW_DNS'}}]));
    // Check that returning from an exempted DNS child resumes the parent.
    push(rows,row('PSW_DNS',[address('ip','saddr','192.0.2.41'),{return:null}]));
    for (let transport in ['udp','tcp'])
        push(rows,row('PSW_DNS',[address(transport,'dport',53),{redirect:{port:11400}}]));
    push(rows,row('dstnat',[address('tcp','dport',5353),{drop:null}]));
    return rows;
}
for (let lan_source in [false,true]) {
    let compiled=translate(dns_fixture(true,lan_source),[4]);
    let entry=compiled.rules.dns_split, child=compiled.rules.dns_rules;
    check(entry[0].expr[0].match.left.payload.protocol=='ip6' &&
        entry[1].expr[0].match.left.payload.protocol=='ip',
        'local-only DNS must retain both stock destination-family selectors');
    for (let i=0;i<2;i++) {
        let expr=entry[i].expr, dest=expr[lan_source?1:0].match, suffix=i==0?'6':'';
        if (lan_source)
            check(expr[0].match.left.payload.field=='saddr' &&
                compiled.sets[substr(expr[0].match.right,1)].original=='passwall_lan'+suffix,
                'the stock LAN-source selector is retained before the DNS jump');
        let addrset=compiled.sets[substr(dest.right,1)];
        check(dest.left.payload.field=='daddr' && addrset.original=='passwall_local'+suffix && !addrset.grants,
            'only matching router destinations enter the DNS policy, with conservative denial membership');
        check(expr[length(expr)-1].jump.target=='dns_rules','the caller jumps to the private DNS child');
    }
    check(length(child)==3 && child[0].expr[0].match.right=='192.0.2.41' && 'return' in child[0].expr[2],
        'a DNS exemption returns to the caller in its original order');
    for (let i=1;i<3;i++) {
        let expr=child[i].expr;
        check(expr[0].match.left.payload.protocol==(i==1?'udp':'tcp') && expr[0].match.right==53 && 'drop' in expr[2],
            'each native DNS redirection denies forwarded traffic on its own transport');
    }
    check(entry[2].expr[0].match.right==5353 && 'drop' in entry[2].expr[2],
        'rules following the stock DNS jump remain reachable on child return');
}
// Both stock 26.11 family chains explicitly exempt only tracked replies.
function reply_fixture(left,right,prio) {
    let rows=fixture();
    rows[0].chain.prio=prio;
    push(rows,chain('PSW_MANGLE_V6'),row('mangle_prerouting',[{jump:{target:'PSW_MANGLE_V6'}}]),
        row('PSW_MANGLE_V6',[tcp,{tproxy:{port:1051}}]));
    for (let name in ['PSW_MANGLE','PSW_MANGLE_V6'])
        splice(rows,0,0,row(name,[{match:{op:'==',left,right}},{counter:null},{return:null}]));
    return rows;
}
let direction={ct:{key:'direction'}}, tracked=translate(reply_fixture(direction,'reply',-151),[4,6]);
for (let name in ['split4','split6']) {
    let expr=tracked.rules[name][0].expr;
    check(length(expr)==3 && expr[0].match.op=='==' && expr[0].match.left.ct.key=='direction' &&
        expr[0].match.right=='reply' && 'accept' in expr[2],'the direct decision keeps its reply-only predicate');
}
for (let invalid in [reply_fixture(direction,'reply',-300),reply_fixture(direction,'original',-151),
                     reply_fixture({ct:{key:'status'}},'reply',-151)]) {
    let rejected=false; try {translate(invalid,[4,6]);} catch(e) {rejected=true;}
    check(rejected,'unsupported conntrack context or comparison stays closed');
}
let global_dns=translate(dns_fixture(false,false),[4]);
check(length(global_dns.rules.dns_split[0].expr)==2 && global_dns.rules.dns_split[0].expr[1].jump.target=='dns_rules' &&
    length(keys(global_dns.sets))==1,'global DNS dispatch has no local-address restriction');
check('drop' in plan.rules.dns_rules[0].expr[2],'a native DNS redirect still denies the forwarded packet');
let unsupported=dns_fixture(true,false);
push(unsupported,row('dstnat',[{foo:{bar:0}},{jump:{target:'PSW_DNS'}}]));
let dns_rejected=false; try {translate(unsupported,[4]);} catch(e) {dns_rejected=true;}
check(dns_rejected,'unknown DNS entry selectors cannot open the guard');

check(length(rules)==3,'only adjacent equal and broader decisions may supersede an earlier one');
let mixed=fixture();splice(mixed,8,0,row('PSW_MANGLE',[cond('@white'),{drop:null}]));
let m=translate(mixed,[4]);check(length(keys(m.sets))==2,'opposite preservation of dynamic membership');
let s={elem:[{elem:{val:'10.77.0.1',expires:4,timeout:60}},{elem:{val:'10.77.0.2',expires:1}},{elem:{val:'10.77.0.3',timeout:60}}]};
check(length(elements(s,1,true))==1 && elements(s,1,true)[0].elem.timeout==3,'allow never extends source expiry');
check(length(elements(s,10,false))==3,'uncertain denial stays closed');
let static4={elem:[{range:['192.0.2.100','192.0.2.109']}]};
for (let i=1;i<=9;i++) push(static4.elem,'192.0.2.'+(i*2));
for (let i=1;i<=5;i++) push(static4.elem,{prefix:{addr:'198.51.100.'+(i*32),len:28}});
check(denial_recheck(static4,100,null)==null,'static blacklist needs no expiry timer');
check(sprintf('%J',elements(static4,1,false))==sprintf('%J',static4.elem),'keep all 15 static entries');
check(denial_recheck({elem:[443,'2001:db8::1']},100,102)==102,'scalar elements preserve pending deadline');
let dynamic={elem:[static4.elem[1],s.elem[0],static4.elem[0],s.elem[1],s.elem[2]]};
check(denial_recheck(dynamic,100,null)==102,'earliest expiry among static and timed denials');
check(denial_recheck(dynamic,100,101)==101,'keep earlier deadline from another set');
check(denial_recheck({elem:[{elem:{val:'192.0.2.99',expires:0}}]},100,null)==101,'zero expiry is still timed');
let bad=fixture();push(bad,row('PSW_MANGLE',[{jump:{target:'unrecognized'}}]));
for (let sample in [filter(fixture(),r=>!r.chain || r.chain.name!='mangle_prerouting'),
    bad]) {
    let rejected=false;try { translate(sample,[4]); } catch(e) {rejected=true;}
    check(rejected,'incomplete dispatch must remain closed');
}
function timed(val,expires) { return {elem:{val,expires,timeout:3600}}; }
function update(live,wanted,grants,merge,kind) {
    let copy={family:'inet',table:'proxy_guard_path',name:'path_set_7',type:kind || 'ipv4_addr',elem:live};
    if (merge) copy['auto-merge']=true;
    let source={type:copy.type,elem:wanted}, cmds=[];
    mirror_update(cmds,copy,source,elements(source,2,grants),grants);
    return cmds;
}
function replacing(c) { return length(c)==2 && c[0].flush && c[1].add; }
let a4='192.0.2.1',b4='192.0.2.2',c4='192.0.2.3';
let add=update([a4],[timed(a4,10),timed(b4,20)],false);
check(length(add)==1 && add[0].add.element.name=='path_set_7' &&
    sprintf('%J',add[0].add.element.elem)==sprintf('%J',[b4]),'append only the new plain denial');
check(!length(update([a4],[timed(a4,6)],false)),'do not rewrite a denial when its TTL ages');
check(!length(update([b4,a4],[a4,b4],false)),'ignore hash iteration order of plain denials');
check(replacing(update([a4,b4],[a4],false)),'a removed denial requires a complete source read');
check(replacing(update([a4],[b4,c4],false)),'mixed delete/add is not an append');
check(replacing(update([a4],[a4,b4],false,true)),'merged intervals are not append candidates');
check(replacing(update([a4],[a4,{prefix:{addr:b4,len:31}}],false)),'prefix requires atomic replacement');
check(replacing(update([a4],[a4,b4],true)),'grants are never append candidates');
check(length(update(['2001:db8::1'],['2001:db8::1','2001:db8::2'],false,false,'ipv6_addr'))==1,
    'append IPv6 denial');
check(!length(update([timed(a4,98)],[timed(a4,100)],true)),'earlier live expiry is still bounded');
check(replacing(update([timed(a4,100)],[timed(a4,100)],true)),'same integer TTL cannot prove expiry order');
check(replacing(update([timed(a4,102)],[timed(a4,100)],true)),'shortened source grant must be copied');
check(replacing(update([timed(a4,10)],[timed(a4,200)],true)),'a fresh native grant replaces an old short one');
check(replacing(update([timed(a4,98)],[timed(b4,100)],true)),'equal durations do not establish membership');
check(replacing(update([a4],[timed(a4,100)],true)),'never retain an unlimited grant against a timed one');
for (let src in [[],[timed(a4,0)],[timed(a4,2)],[{elem:{val:a4,timeout:5}}]]) {
    let removal=update([timed(a4,100)],src,true);
    check(length(removal)==1 && removal[0].flush,'absent, expired or uncertain grant is removed');
}
let rejected_copy=false;
try { mirror_update([],{table:'passwall',family:'inet',name:'path_set_1',type:'ipv4_addr'},
    {type:'ipv4_addr'},[],false); } catch(e) { rejected_copy=true; }
check(rejected_copy,'never write a native set');
print('PASS ',count,' split policy checks\n');
