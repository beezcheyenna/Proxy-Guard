// Share fw4's lock so an old include cannot recreate a disabled policy.
import { open, readfile, stat, mkdir, chmod, rename, unlink } from 'fs';
let mode = ARGV[0];
if (mode != 'install' && mode != 'persist' && mode != 'disable') exit(2);
let run = '/var/run/proxy-guard';
let transaction = run + '/transaction.nft';
let next = readfile(run + '/fw4-next.nft');
let marker=run + '/update-guard.active';
let guard=run + '/update-guard.nft';
if (mode != 'disable' && (next == null || length(next) > 131072)) exit(1);
let lock = open('/var/run/fw4.lock', 'a', 0o600);
if (!lock) exit(1);
let deadline = clock(true)[0] + 10;
while (!lock.lock('xn')) {
    if (clock(true)[0] >= deadline) { warn('系统防火墙正忙，稍后重试\n'); exit(75); }
    sleep(50);
}
function nft(action, path) {
    let rc = system(['sh', '-c', 'TZ=UTC0 exec nft ' + action + ' -f "$1"', 'proxy-guard', path]);
    if (rc != 0) warn(sprintf('Native firewall command failed: %J\n', rc));
    return rc == 0;
}
function guarded() {
    return system(['sh','-c','nft list table inet proxy_guard_update >/dev/null 2>&1']) == 0;
}
function release_guard() {
    if (guarded() && system(['nft','delete','table','inet','proxy_guard_update']) != 0) return false;
    if (system(['sh','-c','nft list tables >/dev/null 2>&1']) != 0) return false;
    if (readfile(marker) != null && !unlink(marker)) return false;
    return true;
}
if (mode == 'install' && !nft('-c', transaction)) exit(1);
// The main worker will capture the new signature after a successful change.
// Invalidate it under fw4's lock first, so the fast writer cannot apply an
// old snapshot in the interval between rule replacement and publication.
if (mode != 'persist' && readfile(run + '/firewall.json') != null &&
    !unlink(run + '/firewall.json')) exit(1);
if (mode == 'install') {
    let text=readfile(guard);
    if (text == null || length(text)>131072 || !nft('-c',guard)) exit(1);
    let f=open(marker,'w',0o600);
    if (!f || f.write('active\n') != 7 || !f.close()) exit(1);
    // A separate committed transaction makes this guard effective before any
    // main-table rule replacement. Keep an existing crash-surviving guard.
    if (!guarded() && !nft('',guard)) exit(1);
}

if (mode == 'disable') {
    // Drop the persistent include before removing live hooks. Under fw4's
    // lock this leaves no path for a later reload to recreate a disabled policy.
    for (let path in ['/etc/proxy-guard/fw4-guard.nft','/etc/proxy-guard/fw4-guard.nft.new']) {
        if (stat(path) && !unlink(path) || stat(path)) exit(1);
    }
    let verify=run+'/fw4-tables.json';
    function tables() {
        let rc=system(['sh','-c','nft -j list tables > "$1"','proxy-guard',verify]);
        let raw=readfile(verify);unlink(verify);
        if (rc!=0 || raw==null) return null;
        try { let data=json(raw); return type(data.nftables)=='array' ? data.nftables : null; }
        catch (e) { return null; }
    }
    function has(rows,name) {
        for (let row in rows) if (row.table && row.table.family=='inet' && row.table.name==name) return true;
        return false;
    }
    let before=tables();
    if (before==null) exit(1);
    if (has(before,'proxy_guard') && system(['nft','delete','table','inet','proxy_guard'])!=0) exit(1);
    if (has(before,'proxy_guard_update') && system(['nft','delete','table','inet','proxy_guard_update'])!=0) exit(1);
    let after=tables();
    if (after==null || has(after,'proxy_guard') || has(after,'proxy_guard_update')) exit(1);
    if (stat(marker) && !unlink(marker)) exit(1);
}
else {
    if (mode == 'install' && !nft('', transaction)) exit(1);
    // nft 1.1.1 crashes when a replacement and repeated declarations are
    // combined in one check. Validate the idempotent include separately.
    if (!nft('-c', run + '/fw4-next.nft')) exit(1);
    mkdir('/etc/proxy-guard', 0o700);
    if (!chmod('/etc/proxy-guard', 0o700)) exit(1);
    let path = '/etc/proxy-guard/fw4-guard.nft';
    let f = open(path + '.new', 'w', 0o600);
    if (!f || f.write(next) != length(next) || !f.close() || !rename(path + '.new', path)) exit(1);
}
if (mode == 'install' && !release_guard()) exit(1);
lock.close();
exit(0);
