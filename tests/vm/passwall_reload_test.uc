import { translate } from '../../package/root/usr/lib/proxy-guard/passwall-verdict.uc';
import { dispatch_matches } from '../../package/root/usr/lib/proxy-guard/passwall-proof.uc';

let n=0, base={family:'inet',table:'passwall'};
function check(ok, label) { if (!ok) die(label); n++; }
function chain(name) { return {chain:{...base,name}}; }
function row(chain,expr) { return {rule:{...base,chain,expr}}; }
function eq(left,right) { return {match:{op:'==',left,right}}; }
function jump(target) { return {jump:{target}}; }
let counter={counter:{packets:2,bytes:156}}, mark=eq({meta:{key:'mark'}},0x50005731);
let udp=eq({payload:{protocol:'ip',field:'protocol'}},'udp');
let tcp=eq({payload:{protocol:'ip',field:'protocol'}},'tcp');
let both=eq({meta:{key:'l4proto'}},{set:['tcp','udp']});
let entries=[
    ['PSW_DNS','REDIR_11400',[eq({payload:{protocol:'udp',field:'dport'}},53)],{redirect:{port:11400}}],
    ['PSW_MANGLE','TPROXY4_1041',[udp,mark],{tproxy:{family:'ip',port:1041}}],
    ['PSW_MANGLE_V6','TPROXY6_1041',[eq({meta:{key:'l4proto'}},'tcp'),mark],{tproxy:{family:'ip6',port:1041}}],
    ['PSW_NAT','REDIR_1041',[tcp],{redirect:{port:1041}}]
];
function sample(sinks,red) {
    let rows=[
        {chain:{...base,name:'dstnat',hook:'prerouting',type:'nat',policy:'accept',prio:-101}},
        {chain:{...base,name:'mangle_prerouting',hook:'prerouting',type:'filter',policy:'accept',prio:-151}},
        row('dstnat',[jump('PSW_DNS')]),chain('PSW_RULE'),row('PSW_RULE',[{mangle:{}}]),
        row('mangle_prerouting',[udp,jump('PSW_MANGLE')]),
        row('mangle_prerouting',[eq({meta:{key:'nfproto'}},'ipv6'),jump('PSW_MANGLE_V6')])
    ];
    if (red) push(rows,row('dstnat',[tcp,jump('PSW_NAT')]));
    for (let entry in entries) {
        let parent=entry[0], target='PSW_SINK_'+entry[1];
        if (!red && parent=='PSW_NAT') continue;
        push(rows,chain(parent),row(parent,[...entry[2],counter,sinks?jump(target):entry[3]]));
        if (sinks) push(rows,chain(target),row(target,[both,counter,entry[3]]));
    }
    return json(sprintf('%J',rows));
}
for (let method in ['tproxy','redirect']) {
    let old=translate(sample(false,method=='redirect'),[4,6],method);
    let fresh=translate(sample(true,method=='redirect'),[4,6],method);
    check(sprintf('%J',old)==sprintf('%J',fresh),'parent selectors and denial must be identical');
}
function refused(rows,label) {
    let rejected=false;
    try { translate(rows,[4,6],'redirect'); } catch (err) { rejected=true; }
    check(rejected,label);
}
for (let entry in entries) {
    let target='PSW_SINK_'+entry[1];
    for (let invalid in [[counter,{drop:null}],[both,counter,{accept:null}],
        [both,counter,{return:null}],[both,counter,jump(target)],
        [tcp,counter,entry[3]],[both,counter,{redirect:{port:999}}],
        [both,counter,{tproxy:{family:entry[0]=='PSW_MANGLE'?'ip6':'ip',port:1041}}]]) {
        let rows=sample(true,true);
        for (let x in rows) if (x.rule && x.rule.chain==target) x.rule.expr=invalid;
        refused(rows,'invalid terminal action or protocol');
    }
    let rows=sample(true,true);
    refused(filter(rows,x=>!x.chain || x.chain.name!=target),'missing target');
    refused(filter(rows,x=>!x.rule || x.rule.chain!=target),'empty target');
    refused([...rows,row(target,[{return:null}])],'extra rule');
    refused([...rows,chain(target)],'duplicate declaration');
    for (let x in rows) if (x.rule && x.rule.chain==entry[0]) x.rule.expr=[jump(target)];
    refused(rows,'missing parent selector');
}
let blocked=sample(true,true);
for (let x in blocked) if (x.rule && x.rule.chain=='PSW_RULE') x.rule.expr=[counter,{drop:null}];
refused(blocked,'partially restored PSW_RULE');
let stock='';
for (let name in ['dstnat','mangle_prerouting','PSW_RULE','PSW_MANGLE','PSW_DNS'])
    stock+='chain '+name+' {\n counter return\n}\n';
let target='chain PSW_SINK_REDIR_1041 {\n meta l4proto { tcp, udp } counter packets 1 bytes 2 redirect to :1041\n}\n';
let live=stock+target, drop=stock+'chain PSW_SINK_REDIR_1041 {\n counter drop\n}\n';
check(dispatch_matches(live,replace(live,'packets 1 bytes 2','packets 3 bytes 4'),'ipv4',()=>false),'ignore counters');
for (let bad in [stock,drop,replace(live,':1041',':9999')])
    check(!dispatch_matches(live,bad,'ipv4',()=>false),'target-only change invalidates proof');
check(!dispatch_matches(drop,drop,'ipv4',()=>false),'blackhole cannot be a ready snapshot');
printf('PASS %d PassWall reload checks\n',n);
