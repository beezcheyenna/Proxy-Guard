if (getenv('PG_HISTORY') != 'disconnected') die('Isolated historical fixture required');
import {readfile} from 'fs';
import {translate} from '../baseline/package/root/usr/lib/proxy-guard/passwall-verdict.uc';
import {forward_row} from '../baseline/package/root/usr/lib/proxy-guard/passwall-proof.uc';
let doc=json(readfile(ARGV[0]) || '');
let fam=ARGV[1]=='tproxy'?[4,6]:[4];
let out={chain_hits:{},sinks:[],source:'guest'};
for (let row in doc.nftables) {
    if(row.chain && match(row.chain.name,/^PSW_SINK_/)) push(out.sinks,row.chain.name);
    let r=row.rule;if (!r || !r.expr) continue;
    for (let e in r.expr) if (e.jump && match(e.jump.target,/^PSW_SINK_/)) {
        if (!out.chain_hits[r.chain]) out.chain_hits[r.chain]=[];
        if(index(out.chain_hits[r.chain],e.jump.target)==-1)push(out.chain_hits[r.chain],e.jump.target);
    }
}
try{
    let rules=translate(filter(doc.nftables,forward_row),fam,ARGV[1]);
    out.accepted=true;
}catch(e){
    out.accepted=false;out.result=''+e;
}
print(sprintf('%J\n',out));

