import { identity_config, can_preserve } from '../package/root/usr/lib/proxy-guard/passwall-hold.uc';
let count=0;
function check(v,m) { if (!v) die(m); count++; }
let epoch='4e80c2f5-2390-45d2-8038-782c0b69bb82';
let identity=epoch+':dual:11:12:13:14:15:16:17:18';
let config=epoch+':dual:11:12:13:14';
check(identity_config(identity)==config,'legacy identity extracts the current configuration without the saved snapshot');
check(identity_config('short')==null && identity_config(null)==null,'incomplete identities are ignored');
let base={epoch,family:'dual',control:'control-a',scope_change:'scope-a',config};
check(can_preserve(true,base,epoch,'dual','control-a','scope-a',config,config),
    'an unclosed decision with unchanged configuration can be preserved');
check(!can_preserve(false,base,epoch,'dual','control-a','scope-a',config,config),
    'preservation requires the direct-hold option');
for (let old in [
    {epoch:'other',family:'dual',control:'control-a',scope_change:'scope-a',config},
    {epoch,family:'ipv4',control:'control-a',scope_change:'scope-a',config},
    {epoch,family:'dual',control:'control-b',scope_change:'scope-a',config},
    {epoch,family:'dual',control:'control-a',scope_change:'scope-b',config}
]) check(!can_preserve(true,old,epoch,'dual','control-a','scope-a',config,config),
    'a changed epoch, family, control or scope forces a fail-closed flush');
check(!can_preserve(true,base,epoch,'dual','control-a','scope-a',config,epoch+':dual:11:12:13:15'),
    'an edited PassWall configuration invalidates the preserved split');
check(!can_preserve(true,base,epoch,'dual','control-a','scope-a',null,config) &&
    !can_preserve(true,base,epoch,'dual','control-a','scope-a',config,null),
    'missing configuration identity fails closed');
check(can_preserve(true,{...base,closed:true,preserved:true},epoch,'dual','control-a','scope-a',config,config),
    'an already preserved decision stays preserved while inputs are unchanged');
check(!can_preserve(true,{...base,closed:true,preserved:false},epoch,'dual','control-a','scope-a',config,config),
    'a flushed decision is never upgraded into a preserved split');
check(can_preserve(true,base,epoch,'dual','control-a','scope-a',identity_config(identity),config),
    'a legacy identity yields the same configuration token');
check(can_preserve(true,{...base,scope_change:'scope-a:native-1',guard_scope:'scope-a'},
    epoch,'dual','control-a','scope-a',config,config),
    'native PassWall generation changes do not block preservation while Guard scope is unchanged');
check(!can_preserve(true,{...base,scope_change:'scope-b:native-1',guard_scope:'scope-b'},
    epoch,'dual','control-a','scope-a',config,config),
    'a changed Guard scope still forces a fail-closed flush');
print(sprintf('PASS %d PassWall direct-hold preservation assertions\n',count));
