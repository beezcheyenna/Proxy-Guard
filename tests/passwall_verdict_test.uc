import {translate,elements} from '../package/root/usr/lib/proxy-guard/passwall-verdict.uc';
let count=0;
function check(ok,msg) { if (!ok) die(msg);count++; }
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
function custom_fixture(chain_rules) {
    let rows=fixture();
    push(rows,chain('PSW_RUSTDESK'));
    let selector=[cond('104.250.122.240'),
        {match:{op:'==',left:{payload:{protocol:'tcp',field:'dport'}},right:{set:[21115,21116]}}},
        {counter:null},{jump:{target:'PSW_RUSTDESK'}}];
    splice(rows,0,0,row('PSW_MANGLE',selector));
    for (let expr in chain_rules) push(rows,row('PSW_RUSTDESK',expr));
    return rows;
}
let custom=custom_fixture([[{jump:{target:'PSW_RULE'}}],
    [{match:{op:'==',left:{payload:{protocol:'tcp',field:'protocol'}},right:'tcp'}},
     {match:{op:'==',left:{meta:{key:'mark'}},right:1}},{tproxy:{port:1041}},{accept:null}]]);
let cp=translate(custom,[4]);
let custom_rules=[];
for (let r in cp.rules.split4) {
    let matched=false;
    for (let e in r.expr) if (e.match && e.match.right=='104.250.122.240') matched=true;
    if (matched) push(custom_rules,r);
}
check(length(custom_rules)==2,'a custom proxy-only jump expands every matching branch');
for (let r in custom_rules) check('drop' in r.expr[length(r.expr)-1],'custom jump verdicts may only strengthen forwarding denial');
check(length(keys(cp.sets))==1 && 'accept' in cp.rules.split4[length(cp.rules.split4)-1].expr[length(cp.rules.split4[length(cp.rules.split4)-1].expr)-1],
    'stock decisions after a custom jump remain reachable and layered');
function rejects_custom(rows) {
    let rejected=false;try {translate(rows,[4]);} catch(e) {rejected=true;}
    return rejected;
}
check(rejects_custom(custom_fixture([[{return:null}]])),'a custom chain may not return past the proxy decision');
check(rejects_custom(custom_fixture([[{accept:null}]])),'a custom chain may not add a direct verdict');
check(rejects_custom(custom_fixture([[{jump:{target:'PSW_RUSTDESK'}}]])),'a cyclic custom chain stays closed');
let missing_custom=filter(custom_fixture([[{jump:{target:'PSW_RULE'}}]]),r=>!r.chain || r.chain.name!='PSW_RUSTDESK');
check(rejects_custom(missing_custom),'a jump to a missing custom chain stays closed');
let bad=fixture();push(bad,row('PSW_MANGLE',[{jump:{target:'unrecognized'}}]));
for (let sample in [filter(fixture(),r=>!r.chain || r.chain.name!='mangle_prerouting'),
    bad]) {
    let rejected=false;try { translate(sample,[4]); } catch(e) {rejected=true;}
    check(rejected,'incomplete dispatch must remain closed');
}
print('PASS ',count,' split policy checks\n');
