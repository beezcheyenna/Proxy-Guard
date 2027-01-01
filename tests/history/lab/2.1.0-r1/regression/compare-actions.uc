if (getenv('PG_HISTORY') != 'disconnected') die('Isolated historical fixture required');
import { readfile } from 'fs';
import { translate as previous } from '../baseline/package/root/usr/lib/proxy-guard/passwall-verdict.uc';
import { translate } from './src/package/root/usr/lib/proxy-guard/passwall-verdict.uc';
import { forward_row } from './src/package/root/usr/lib/proxy-guard/passwall-proof.uc';
let method=ARGV[0], fam=method=='tproxy'?[4,6]:[4];
function render(path, old) {
    let doc=json(readfile(path)), source=filter(doc.nftables,forward_row);
    let plan=old ? previous(source,fam,method) : translate(source,fam,method);
    let sets={};
    for (let name,entry in plan.sets) sets[name]={name:entry.original,type:entry.source.type,grants:entry.grants};
    return sprintf('%J',{rules:plan.rules,sets});
}
let normal=render(ARGV[1],true);
if (normal!=render(ARGV[1],false)) die('old policy changed');
if (normal!=render(ARGV[2],false)) die('new policy differs');
printf('PASS %s %s\n',method,ARGV[2]);
