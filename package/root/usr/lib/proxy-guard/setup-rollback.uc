// Called only by setup.lua with the setup lock held and the rollback
// journal durable. A CLI commit can take place outside that lock.
import { open, readfile, rename, unlink } from 'fs';

const config = '/etc/config/proxy_guard';
const pending = '/etc/proxy-guard/setup/pending.json';
let trial = json(readfile(pending, 524289));
if (trial.phase !== 'rollback_pending' ||
    type(trial.candidate) != 'string' || length(trial.candidate) > 65536 ||
    type(trial.previous) != 'string' || !length(trial.previous) || length(trial.previous) > 65536)
    exit(1);

// Do not wait on another writer while holding the setup lock. The next
// watcher tick will recheck both the journal and the committed file.
let lock = open(config, 'r');
if (!lock) exit(1);
if (!lock.lock('xn')) exit(75);
let current = readfile(config, 65537);
if (current === trial.previous) exit(0);
if (current !== trial.candidate) exit(3);

let tmp = config + '.new';
let f = open(tmp, 'w', 0o600);
if (!f) exit(1);
let n = f.write(trial.previous), closed = f.close();
if (n != length(trial.previous) || !closed) {
    unlink(tmp);
    exit(1);
}
// The pathname may have been replaced even while the old inode was locked.
if (readfile(config, 65537) !== trial.candidate) {
    unlink(tmp);
    exit(3);
}
if (!rename(tmp, config)) {
    unlink(tmp);
    exit(1);
}
