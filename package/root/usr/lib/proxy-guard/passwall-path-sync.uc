import { open, popen, readfile, stat, unlink, rename } from 'fs';
import { passwall_lock_active } from './passwall-lock.uc';
import { translate, elements } from './passwall-verdict.uc';
import { passwall2_policy } from './passwall2-verdict.uc';
import { dispatch_matches, forward_row } from './passwall-proof.uc';
import { sample_scope, verified_wan } from './passwall-scope.uc';
import { identity_config, can_preserve as hold_preserve } from './passwall-hold.uc';

let run='/var/run/proxy-guard/', table='proxy_guard_path';
let path=run+'pw-decision.json', writepath=run+'pw-transaction.json';
let request_path=run+'pw-full-request', requested=ARGV[0]=='requested';
let ticket=requested ? readfile(request_path) : null;
let job=requested && ticket ? split(ticket,'\n') : null;
if (requested && (!job || length(job)!=8 || job[7]!='')) exit(75);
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
let families=(mode=='dual' || mode=='redirect-dual')?[4,6]:[4], now=clock(true)[0];
function scope_token() {
    let guard=readfile(run+'pw-scope-change') || '';
    let native=readfile(run+'pw-native-change') || '';
    return native!='' ? guard+':'+native : guard;
}
let guard_scope=readfile(run+'pw-scope-change') || '';
let scope_change=scope_token();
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
function config_identity() {
    let s=stat(cfg);
    if (!s || s.type!='file' || !s.size) return null;
    return join(':',[epoch,family,s.inode,s.size,s.mtime,s.ctime]);
}
function direct_hold_enabled() {
    try {
        let s=json(readfile(run+'status.json')||'');
        return !!(s && s.fast_config && s.fast_config.direct_hold===true);
    } catch (e) { return false; }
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
function busy() {
    if (requested && still_ours()) store(run+'pw-full-busy',ticket);
    exit(75);
}
let fl=open('/var/run/fw4.lock','a',0o600), entered=false;
function acquire() {
    if (!entered) {
        if (!fl) die('cannot open the firewall lock');
        let start=clock(true);
        while (!fl.lock('xn')) {
            let now=clock(true);
            if ((now[0]-start[0])*1000+(now[1]-start[1])/1000000>=1800) busy();
            sleep(30);
        }
        entered=true;
        let base;
        try { base=json(readfile(run+'pw-scope-base.json')||''); } catch(e) {}
        if (!base || base.epoch!=epoch) exit(75);
    }
    if (!still_ours()) exit(75);
}
function same_inputs(expected) {
    return current_watcher() && identity()==expected &&
        !passwall_lock_active(lockfile) && (readfile(run+'pw-set-change')||'')==change &&
        scope_token()==scope_change;
}
function commit(commands,expected) {
    store(writepath,sprintf('%J',{nftables:commands}));
    acquire();
    if (expected && !same_inputs(expected)) die('PassWall generation changed');
    let rc=system(['nft','-j','-f',writepath]); unlink(writepath);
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
// A locked or temporarily unavailable PassWall keeps the last verified split
// for the direct-only outage hold only while its configuration is unchanged.
// Every other failure still clears the split to fail closed.
function can_preserve() {
    let known=old && (old.config || identity_config(old.identity));
    return hold_preserve(direct_hold_enabled(),old,epoch,family,control,guard_scope,
        known,config_identity());
}
function clear(error,preserve) {
    let token=config_identity();
    if (!preserve) {
        commit(flush());
        store(path,sprintf('%J',{epoch,family,control,closed:true,updated:now,error,
            previous:old.previous || old.identity,config:token,guard_scope,preserved:false}));
    } else {
        store(path,sprintf('%J',{epoch,family,control,closed:true,updated:now,error,
            previous:old.previous || old.identity,config:token,guard_scope,preserved:true}));
    }
}
function repair_needed() {
    acquire();
    store(run+'pw-scope-repair',epoch);
    die('private forwarding scope needs reinstallation');
}
let private_lock=open('/var/lock/proxy-guard-split.lock','a',0o600);
if (!private_lock) die('cannot open split lock');
if (!private_lock.lock('xn')) busy();
if (!still_ours()) exit(75);
let before=identity(); old=current();
if (requested && ((before || '')!=job[3] || scope_change!=job[5] ||
    (readfile(run+'pw-set-change')||'')!=change || !current_watcher())) exit(75);
try {
    if (!before || passwall_lock_active(lockfile)) {
        if (can_preserve()) {
            if (!old.closed || old.epoch!=epoch || !old.preserved) clear(null,true);
        } else if (!old.closed || old.epoch!=epoch || old.preserved) clear(null,false);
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
        let cmds=[];
        for (let setname in changed_sets) {
            if (!match(setname,/^[A-Za-z_][A-Za-z0-9_]{0,200}$/) || !old.sets[setname]) continue;
            let d=json(command('nft -j list set inet '+native+' '+setname)), source;
            for (let it in d.nftables) if (it.set && it.set.name==setname && it.set.table==native) source=it.set;
            if (!source) die('missing live PassWall set');
            for (let copy in old.sets[setname]) {
                let base={family:'inet',table,name:copy.name};
                push(cmds,{flush:{set:base}});
                let elem=elements(source,clock(true)[0]-now+1,copy.grants);
                if (length(elem)) push(cmds,{add:{element:{family:'inet',table,name:copy.name,elem}}});
            }
        }
        if (!same_inputs(before) || !still_ours()) die('PassWall generation changed');
        if (length(cmds)) commit(cmds,before);
        old.change=change;store(path,sprintf('%J',old));exit(0);
    }
    // Only a snapshot written by the stock running instance can authorize direct.
    // Compare the persisted and live dispatch, then read the sets used by that policy.
    let doc=json(command('nft -j -t list table inet '+native));
    if (!dispatch_matches(readfile(saved)||'',command('nft -t list table inet '+native),mode,verified_wan,second))
        die('PassWall dispatch is changing');
    let method=redirect?'redirect':'tproxy';
    let plan=second?passwall2_policy(doc.nftables,families,method):translate(filter(doc.nftables,forward_row),families,method), cmds=flush();
    // The private table may have survived a process crash before bookkeeping.
    let own=json(command('nft -j -t list table inet proxy_guard_path'));
    let reference;
    try { reference=json(readfile(run+'pw-scope-base.json') || ''); } catch (e) {}
    if (!reference || reference.epoch!=epoch) repair_needed();
    let actual;
    try { actual=sample_scope(own.nftables); }
    catch(e) {
        // A failed read gets a closed retry. Reinstall only when the live
        // structural data itself demonstrates missing or incorrect objects.
        if (index(''+e,'incomplete private forwarding scope')>=0 ||
            index(''+e,'incomplete private direct-hold scope')>=0 ||
            index(''+e,'unexpected private base hook')>=0 || index(''+e,'missing private address scope')>=0)
            repair_needed();
        die(e);
    }
    if (sprintf('%J',actual)!=sprintf('%J',reference.shape)) repair_needed();

    for (let row in own.nftables) if (row.set && index(['sources4','sources6','local4','local6','direct_hold_ifaces'],row.set.name)<0)
        push(cmds,{delete:{set:{family:'inet',table,name:row.set.name}}});
    let watched={},readsets={};
    for (let name, info in plan.sets) readsets[info.original]=true;
    // nft 1.1.1 can resolve only the last set in a multi-command list-set
    // batch. Fetch exactly the referenced native sets individually and check
    // the completed service generation again before committing the copy.
    for (let setname in keys(readsets)) {
        let d=json(command('nft -j list set inet '+native+' '+setname));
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
        if (index(['sources4','sources6','local4','local6','direct_hold_ifaces'],name)>=0) die('set name conflict');
        let values=elements(s,clock(true)[0]-now+1,info.grants);
        if (length(values)) set.elem=values;
        push(cmds,{add:{set}});
    }
    for (let chain, rules in plan.rules) for (let rule in rules) push(cmds,{add:{rule}});
    if (!same_inputs(before) || !still_ours()) die('PassWall generation changed');
    // Keep existing kernel rules and counters on an unchanged reconciliation.
    let expected=sprintf('%J',[plan.rules, map(filter(cmds, op=>op.add && op.add.set), op=>op.add.set)]),
        shape=command('nft -s -t list table inet proxy_guard_path');
    if (old.closed || old.identity!=before || expected!=readfile(run+'pw-image.json') ||
        shape!=readfile(run+'pw-shape.nft')) {
        commit(cmds,before);
        store(run+'pw-shape.nft',command('nft -s -t list table inet proxy_guard_path'));
        store(run+'pw-image.json',expected);
    }
    acquire();
    if (!same_inputs(before)) die('PassWall generation changed');
    let completed=clock(true)[0];
    store(path,sprintf('%J',{epoch,family,control,identity:before,sets:watched,
        updated:completed,audit_seconds:completed-now,change,scope_change,guard_scope,
        config:config_identity(),preserved:false}));
    if (requested && readfile(request_path)==ticket) unlink(request_path);
} catch(e) {
    warn('Proxy Guard: '+e+'\n');
    try { clear(substr(''+e,0,480),can_preserve()); } catch(err) { warn('Proxy Guard: cannot close split policy: '+err+'\n');if (still_ours()) unlink(path); }
    exit(1);
}
