// Use only a private temporary inode. Kernel flock ownership is observed through /proc/locks.
import { open, readfile, unlink } from 'fs';
import { observe_passwall_lock } from '../../package/root/usr/lib/proxy-guard/passwall-lock.uc';
let checks=0;
function check(value,message) {
    if (!value) die(message);
    checks++;
}
let id=trim(readfile('/proc/sys/kernel/random/uuid') || '');
if (!match(id,/^[a-f0-9-]{36}$/)) die('No unique test directory ID');
let path='/tmp/proxy-guard-lock-test.'+id;
let fd=open(path,'w',0o600);
if (!fd) die('Cannot create private test file');
let failure;
try {
    let seen=observe_passwall_lock(null,path);
    check(seen.active,'a newly observed lockfile waits through the open/flock interval');
    sleep(2100);
    seen=observe_passwall_lock(seen,path);
    check(!seen.active,'unlocked leftover file does not mean maintenance');
    check(fd.lock('xn'),'cannot obtain exclusive test flock');
    seen=observe_passwall_lock(seen,path);
    check(seen.active,'a live kernel flock on an unchanged inode is detected');
    check(fd.lock('u'),'cannot release test flock');
    seen=observe_passwall_lock(seen,path);
    check(!seen.active,'unlock without unlinking ends maintenance');
    seen.offset+=3600;
    seen=observe_passwall_lock(seen,path);
    check(seen.active,'a wall-clock step conservatively reobserves the inode');
    sleep(2100);
    seen=observe_passwall_lock(seen,path);
    check(!seen.active,'a wall-clock step only costs one monotonic observation window');
} catch(e) { failure=e; }
fd.close(); unlink(path);
if (failure) die(failure);
check(observe_passwall_lock(null,path)==null,'an absent lockfile does not block');
print(sprintf('PASS %d real PassWall lock observations\n',checks));
