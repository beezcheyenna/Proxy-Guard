import { stat, readfile, error } from 'fs';

const lock='/var/lock/passwall.lock';
const state='/var/run/proxy-guard/fast.json';

function inspect(s, previous) {
    if (!s) return error()=='No such file or directory' ? null : {active:true};
    if (s.type!='file') return {active:true};
    let clock_up=clock(true), up=clock_up[0]*1000+int(clock_up[1]/1000000);
    let wall=time(), offset=wall-clock_up[0], major=s.dev.major, minor=s.dev.minor;
    // Linux lock records use hex major/minor. nixio.fs.stat() in Lua
    // returns the encoded device number from Linux new_encode_dev().
    let key=sprintf('%02x:%02x:%d',major,minor,s.inode);
    let device=(minor%256)+major*256+(minor-(minor%256))*4096;
    let known=previous && previous.key==key && previous.ctime==s.ctime &&
        type(previous.since)=='int' && previous.since>=0 && previous.since<=up && type(previous.offset)=='int' &&
        offset>=previous.offset-1 && offset<=previous.offset+1;
    let sample={key,device,inode:s.inode,ctime:s.ctime,offset,checked_at:wall,since:known?previous.since:up,active:true};
    // Original PassWall opens/truncates the file before its nonblocking
    // flock. Let only monotonic time age that short, not-yet-locked window.
    if (up-sample.since<2000) return sample;
    let locks=readfile('/proc/locks');
    if (locks==null) return sample;
    for (let row in split(locks,'\n')) {
        let m=match(row,/\bFLOCK\s+ADVISORY\s+WRITE\s+\S+\s+(\S+)/);
        if (m && m[1]==key) return sample;
    }
    sample.active=false;
    return sample;
}

// Only the long-running fast watcher advances the first-seen timestamp.
// Neither it nor a reconciliation ever acquires the client's lock.
export function observe_passwall_lock(previous,path) {
    return inspect(stat(path || lock),previous);
};

export function passwall_lock_active(path) {
    let s=stat(path || lock);
    if (!s) return error()!='No such file or directory';
    let previous;
    try { previous=json(readfile(state)||'').passwall_lock; } catch(e) {}
    return inspect(s,previous).active;
};
