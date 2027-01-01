import { open, popen, readfile, stat, unlink, rename } from 'fs';
import { uptime_ms, uptime_seconds } from './uptime.uc';
import { passwall_lock_active } from './passwall-lock.uc';
import { translate, elements, denial_recheck, valid_set_name, mirror_update } from './passwall-verdict.uc';
import { passwall2_policy } from './passwall2-verdict.uc';
import { dispatch_matches, forward_row } from './passwall-proof.uc';
import { sample_scope, verified_wan } from './passwall-scope.uc';

let run='/var/run/proxy-guard/', table='proxy_guard_path';
let path=run+'pw-decision.json', writepath=run+'pw-transaction.json';
let request_path=run+'pw-full-request', requested=ARGV[0]=='requested';
let ticket=requested ? readfile(request_path) : null;
let job=requested && ticket ? split(ticket,'\n') : null;
if (requested && (!job || length(job)!=8 || job[7]!='')) exit(75);
// Bind the audit to the epoch captured before fork, even if a new
// ticket replaced the original while this process was starting.
if (requested && ARGV[1]!=null && job[0]!=ARGV[1]) exit(75);
function current_control() {
    let value=readfile(run+'control-generation');
    return value==null ? 'initial' : trim(value);
}
let control=current_control();
if (!control || (requested && job[2]!=control)) exit(75);
let changed_sets=ARGV[0]=='elements' ? split(ARGV[1]||'', ' ') : null;
let old;
try { old=json(readfile(path)||''); } catch(e) { old={}; }
let family=requested ? job[1] : changed_sets ? old.family : ARGV[0];
let epoch=requested ? job[0] : changed_sets ? old.epoch : ARGV[1];
let change=requested ? job[4] : changed_sets ? (readfile(run+'pw-set-change')||'') : ARGV[2] || '';
let second=type(family)=='string' && substr(family,0,4)=='pw2-', mode=second?substr(family,4):family;
if (index(['dual','ipv4','redirect-dual','redirect-ipv4'],mode)<0 || !match(epoch || '',/^[a-f0-9-]{36}$/)) exit(2);
let native=second?'passwall2':'passwall', cfg='/etc/config/'+native;
let saved='/tmp/etc/'+native+'/'+(second?'PSW2_RULE.nft':'PSW_RULE.nft'), lockfile='/var/lock/'+native+'.lock';
let watcher=epoch+(second?'\npasswall2\n':'\n');
function current_watcher() {
    return readfile(run+'pw-watch-request')==watcher && readfile(run+'pw-watch-ready')==watcher;
}
let redirect=mode=='redirect-dual' || mode=='redirect-ipv4';
let families=(mode=='dual' || mode=='redirect-dual')?[4,6]:[4], now=uptime_seconds();
let scope_change=readfile(run+'pw-scope-change') || '';
function command(s) {
    let f=popen(s,'r'); if (!f) die('cannot read firewall');
    let data=f.read('all'), status=f.close();
    if (status!=0 || data==null) die('cannot read complete firewall');
    return data;
}
function store(file,s) {
    let f=open(file+'.new','w',0o600);
    if (!f || f.write(s)!=length(s) || !f.close() || !rename(file+'.new',file)) die('cannot publish decision');
}
function identity() {
    let out=[epoch,family];
    for (let file in [cfg,saved]) {
        let s=stat(file);
        if (!s || s.type!='file' || !s.size) return null;
        push(out,s.inode,s.size,s.mtime,s.ctime);
    }
    return join(':',out);
}
function current() {
    try { return json(readfile(path)||''); } catch(e) { return {}; }
}
function still_ours() {
    let p; try { p=json(readfile(run+'firewall.json')||''); } catch(e) {}
    return p && p.epoch==epoch && readfile(run+'stopped')==null && readfile(run+'removing')==null &&
        current_control()==control &&
        (!requested || readfile(request_path)==ticket);
}
// Only a writer which staged this file under the split lock may discard it.
let staged=false, clearing=false;
function retry() {
    if (staged) unlink(writepath);
    // A failed verification cannot use the lock-busy grace period to keep
    // the previous decision alive when its clearing transaction is blocked.
    if (clearing && still_ours()) unlink(path);
    exit(75);
}
function busy() {
    if (!clearing && requested && still_ours()) store(run+'pw-full-busy',ticket);
    retry();
}
// Same-generation set writes are serialized by the exclusive split lock.
// They touch only proxy_guard_path. Share the fw4 barrier with permit
// writers on proxy_guard, still excluding install, reload and teardown.
let fl=open('/var/run/fw4.lock','a',0o600), entered=false, membership=false;
function acquire() {
    if (!entered) {
        if (!fl) die('cannot open the firewall lock');
        let start=clock(true);
        while (!fl.lock(membership && !clearing ? 'sn' : 'xn')) {
            if (!still_ours()) retry();
            let now=clock(true);
            if ((now[0]-start[0])*1000+(now[1]-start[1])/1000000>=1800) busy();
            sleep(30);
        }
        if (!still_ours()) retry();
        let base;
        try { base=json(readfile(run+'pw-scope-base.json')||''); } catch(e) {}
        if (!base || base.epoch!=epoch || base.shape==null) {
            // Only the main worker can reconstruct the trusted baseline.
            // Leave the request pending and never publish with a missing one.
            clearing=true;
            if (current_watcher() && still_ours()) {
                try { store(run+'pw-scope-repair',epoch); }
                catch(e) { warn('Proxy Guard: cannot request private scope repair: '+e+'\n'); }
            }
            retry();
        }
        entered=true;
    }
    if (!still_ours()) retry();
}
// During a periodic audit the event reader may queue one membership
// transaction behind our split lock. Finish the audit at its *original*
// token. Only the reader can acknowledge the queued generation, after
// replacing every changed copy against this freshly audited baseline.
let refreshing=false;
function same_generation() {
    let live=readfile(run+'pw-set-change') || '';
    if (live==change) return true;
    if (!refreshing) return false;
    let next=match(live,/^elements:([0-9a-f-]{36}):[0-9a-f-]{36}$/);
    let base=split(change,':');
    return next && next[1]==base[length(base)-1];
}
function same_inputs(expected) {
    return current_watcher() && identity()==expected &&
        !passwall_lock_active(lockfile) && same_generation() &&
        (readfile(run+'pw-scope-change')||'')==scope_change;
}
// Denies must be re-read after native expiry. A timer alone cannot grant direct.
let recheck, first_read_ms, deadlines={};
function source_set(name) {
    if (first_read_ms==null) first_read_ms=uptime_ms();
    return json(command('nft -j list set inet '+native+' '+name));
}
function copy_elements(source, grants, name) {
    let t=uptime_seconds();
    if (!grants) recheck=denial_recheck(source,t,recheck);
    let age=t-now+1, values=elements(source,age,grants);
    // Record a bound per copy. A timed grant retained in the kernel must
    // not cause a retry of an unrelated denial-only transaction.
    if (grants)
        for (let item in values) if (type(item)=='object' && item.elem && item.elem.timeout>0) {
            deadlines[name]=first_read_ms+age*1000;
            break;
        }
    return values;
}
function check_job(expected) {
    if (!still_ours() || !same_inputs(expected)) exit(75);
}
// Disable retires firewall.json before dropping the private table. A slow
// reader must not hold fw4's lock or report a retired query as a live fault.
function private_query(cmd) {
    if (!still_ours()) retry();
    let f=popen(cmd+' 2>/dev/null','r');
    if (!f) die('cannot start private scope query: '+cmd);
    let raw=f.read('all'), status=f.close();
    if (!still_ours()) retry();
    if (status!=0 || !raw) die('cannot read complete private scope: '+cmd+' (status '+status+')');
    return raw;
}
function commit(commands,expected) {
    let submit_before_ms;
    if (expected) for (let op in commands) {
        let target=op.add && (op.add.set || op.add.element);
        if (!target || deadlines[target.name]==null) continue;
        let deadline=deadlines[target.name];
        if (submit_before_ms==null || deadline<submit_before_ms) submit_before_ms=deadline;
    }
    store(writepath,sprintf('%J',{nftables:commands}));
    staged=true;
    acquire();
    if (expected && !same_inputs(expected)) die('PassWall generation changed');
    // A delayed relative timeout must be recomputed from the live source.
    // Clearing a decision never depends on the lifetime of a prior grant.
    if (expected && submit_before_ms!=null && uptime_ms()>=submit_before_ms) retry();
    let rc=system(['nft','-j','-f',writepath]); unlink(writepath); staged=false;
    if (rc!=0) die('private firewall transaction failed');
}
function flush() {
    // A table from another method or package may lack the dispatch children.
    let out=[];
    for (let name in ['dns_rules','redirect4','mangle4'])
        push(out,{add:{chain:{family:'inet',table,name}}});
    for (let name in ['dns_split','dns_rules','split4','split6','redirect4','mangle4']) push(out,{flush:{chain:{family:'inet',table,name}}});
    return out;
}
function clear(error) {
    // If a membership update already acquired the shared fw4 barrier,
    // keep it and the exclusive split lock until the private chains are
    // empty. Releasing either here could race teardown or delay a denial.
    clearing=true;
    commit(flush());
    store(path,sprintf('%J',{epoch,family,control,closed:true,updated:now,error,previous:old.previous || old.identity}));
}
function repair_needed() {
    clearing=true;
    acquire();
    store(run+'pw-scope-repair',epoch);
    die('private forwarding scope needs reinstallation');
}
let private_lock=open('/var/lock/proxy-guard-split.lock','a',0o600);
if (!private_lock) die('cannot open split lock');
// The reader already owns the pending batch. Avoid the multi-second
// shell retry delay when a periodic verification is just finishing.
for (let i=0; !private_lock.lock('xn'); i++) {
    if (!changed_sets || i>=100 || !still_ours() || !current_watcher()) busy();
    sleep(30);
}
if (!still_ours()) exit(75);
let before=identity(); old=current();
refreshing=requested && job[6]!='-' && !old.closed && old.identity==before &&
    old.control==control && old.epoch==epoch && old.family==family && old.scope_change==scope_change &&
    old.change==change && old.updated==int(job[6]) && now>=old.updated && now-old.updated<120;
if (requested && ((before || '')!=job[3] || scope_change!=job[5] ||
    !same_generation() || !current_watcher())) exit(75);
try {
    if (!before || passwall_lock_active(lockfile)) {
        if (!old.closed || old.epoch!=epoch) clear();
        exit(75);
    }
    let history=old.previous || old.identity;
    if (history) {
        let a=split(history,':'), b=split(before,':');
        if (join(':',slice(a,2,6))!=join(':',slice(b,2,6)) &&
            join(':',slice(a,6))==join(':',slice(b,6))) die('PassWall has not applied the committed configuration');
    }
    if (changed_sets) {
        // There is no incremental baseline after a client, control or scope
        // change. Leave the invalid generation for the full verifier.
        if (old.closed || old.control!=control || old.identity!=before || !old.sets ||
            old.scope_change!=scope_change) exit(3);
        // A full verifier may already have committed the new generation.
        // Acknowledging it does not extend its original observation time.
        if (old.change==change && still_ours() && same_inputs(before)) exit(0);
        if (old.change!=(ARGV[2]||'')) exit(3);
        // A set definition or a lost subscription needs the complete
        // verifier. Only an immediate member change has a known parent.
        let link=match(change,/^elements:([0-9a-f-]{36}):[0-9a-f-]{36}$/);
        if (!link || link[1]!=substr(old.change,-36)) exit(3);
        membership=true;
        let cmds=[];
        for (let setname in changed_sets) {
            if (!valid_set_name(setname) || !old.sets[setname]) continue;
            check_job(before);
            let copies={};
            for (let copy in old.sets[setname]) {
                if (!match(copy.name || '',/^path_set_[0-9]+$/)) die('invalid private address set');
                let live=json(private_query('nft -j list set inet proxy_guard_path '+copy.name));
                for (let row in live.nftables) if (row.set && row.set.name==copy.name) copies[copy.name]=row.set;
            }
            let d=source_set(setname), source;
            for (let it in d.nftables) if (it.set && it.set.name==setname && it.set.table==native) source=it.set;
            if (!source) die('missing live PassWall set');
            for (let copy in old.sets[setname]) {
                mirror_update(cmds,copies[copy.name],source,copy_elements(source,copy.grants,copy.name),copy.grants);
            }
        }
        check_job(before);
        if (length(cmds)) commit(cmds,before);
        else acquire();
        check_job(before);
        if (recheck && (!old.recheck || recheck<old.recheck)) old.recheck=recheck;
        old.change=change;
        store(path,sprintf('%J',old));
        exit(0);
    }
    // Only a snapshot written by the stock running instance can authorize direct.
    // Compare the persisted and live dispatch, then read the sets used by that policy.
    let doc=json(command('nft -j -t list table inet '+native));
    if (!dispatch_matches(readfile(saved)||'',command('nft -t list table inet '+native),mode,verified_wan,second))
        die('PassWall dispatch is changing');
    check_job(before);
    let method=redirect?'redirect':'tproxy';
    let plan=second?passwall2_policy(doc.nftables,families,method):translate(filter(doc.nftables,forward_row),families,method), cmds=flush();
    // The private table may have survived a process crash before bookkeeping.
    let reference;
    try { reference=json(readfile(run+'pw-scope-base.json') || ''); } catch (e) {}
    if (!reference || reference.epoch!=epoch) repair_needed();
    // Read existing copies before their sources for conservative TTL comparison.
    let own=json(private_query('nft -j '+(refreshing?'':'-t ')+'list table inet proxy_guard_path')), actual;
    try { actual=sample_scope(own.nftables,private_query); }
    catch(e) {
        // A failed read gets a closed retry. Reinstall only when the live
        // structural data itself demonstrates missing or incorrect objects.
        if (index(''+e,'incomplete private forwarding scope')>=0 ||
            index(''+e,'unexpected private base hook')>=0 || index(''+e,'missing private address scope')>=0)
            repair_needed();
        die(e);
    }
    if (sprintf('%J',actual)!=sprintf('%J',reference.shape)) repair_needed();

    let copies={}, definitions=[], planned=[];
    for (let row in own.nftables) if (row.set && index(['sources4','sources6','local4','local6'],row.set.name)<0) {
        copies[row.set.name]=row.set;
        push(cmds,{delete:{set:{family:'inet',table,name:row.set.name}}});
    }
    let watched={},readsets={};
    for (let name, info in plan.sets) readsets[info.original]=true;
    // nft 1.1.1 can resolve only the last set in a multi-command list-set
    // batch. Fetch exactly the referenced native sets individually and check
    // the completed service generation again before committing the copy.
    for (let setname in keys(readsets)) {
        check_job(before);
        let d=source_set(setname);
        for (let row in d.nftables) if (row.set && row.set.table==native && row.set.name==setname)
            readsets[setname]=row.set;
    }
    for (let name, info in plan.sets) {
        let s=readsets[info.original];
        if (type(s)!='object' || s.type!=info.source.type) die('incomplete address policy');
        if (!watched[info.original]) watched[info.original]=[];
        push(watched[info.original],{name,grants:info.grants});
        let set={family:'inet',table,name,type:s.type};
        if (s.flags) set.flags=s.flags;
        if (s['auto-merge']) set['auto-merge']=true;
        // Source set identifiers live in a different nft table.
        if (index(['sources4','sources6','local4','local6'],name)>=0) die('set name conflict');
        push(definitions,sprintf('%J',set));
        let values=copy_elements(s,info.grants,name);
        push(planned,{name,values});
        if (length(values)) set.elem=values;
        push(cmds,{add:{set}});
    }
    for (let chain, rules in plan.rules) for (let rule in rules) push(cmds,{add:{rule}});
    if (!same_inputs(before) || !still_ours()) die('PassWall generation changed');
    // Cache only the translation and set definitions. Audit live contents
    // on every refresh, even after a prior writer was interrupted.
    let expected=sprintf('%J',[plan.rules,definitions,watched]),
        shape=private_query('nft -s -t list table inet proxy_guard_path');
    if (!refreshing || expected!=readfile(run+'pw-image.json') ||
        shape!=readfile(run+'pw-shape.nft')) {
        commit(cmds,before);
        store(run+'pw-shape.nft',command('nft -s -t list table inet proxy_guard_path'));
        store(run+'pw-image.json',expected);
    } else {
        let delta=[];
        for (let entry in planned) {
            let info=plan.sets[entry.name];
            mirror_update(delta,copies[entry.name],readsets[info.original],entry.values,info.grants);
        }
        membership=true;
        if (length(delta)) commit(delta,before);
    }
    acquire();
    if (!same_inputs(before)) die('PassWall generation changed');
    let completed=uptime_seconds();
    store(path,sprintf('%J',{epoch,family,control,identity:before,sets:watched,
        updated:completed,audit_seconds:completed-now,change,scope_change,recheck}));
    if (requested && readfile(request_path)==ticket) unlink(request_path);
} catch(e) {
    if (!still_ours()) retry();
    warn('Proxy Guard: '+e+'\n');
    try { clear(substr(''+e,0,480)); } catch(err) { warn('Proxy Guard: cannot close split policy: '+err+'\n');if (still_ours()) unlink(path); }
    exit(1);
}
