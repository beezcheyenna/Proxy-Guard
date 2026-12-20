// Keep the recovery watcher independent of the main service and every
// plugin shared library. The idle loop needs no shell, cmp or mv children.
import { open, readfile, rename, stat, unlink } from 'fs';

const dir = '/etc/proxy-guard/setup/';
const request = '/var/run/proxy-guard/setup-apply-request';
const running = request + '.running';
const action = 'exec ucode /usr/lib/proxy-guard/setup-lock.uc "$1" >/dev/null 2>&1';

function check(mode) {
    system(['sh', '-c', action, 'proxy-guard-setup', mode]);
}

// The child owns the handoff. A watcher restart leaves either a queued
// request or a recoverable receipt. apply_config rechecks the stop generation
// under the service lock before each attempt, including a replay after a crash.
if (ARGV[0] == 'dispatch') {
    let lock = open(request + '.lock', 'a', 0o600);
    if (!lock || !lock.lock('xn')) exit(75);
    if (!stat(running) && !rename(request, running)) exit(0);
    let generation = trim(readfile(running, 128) || '');
    if (match(generation, /^[a-zA-Z0-9-]{1,64}$/)) {
        for (let i = 0; i < 3; i++) {
            let rc = system(['/etc/init.d/proxy-guard', 'apply_config', generation]);
            if (rc != 75 || stat(request) || i == 2) break;
            sleep(250);
        }
    }
    unlink(running);
    exit(0);
}

while (true) {
    if (stat(request) || stat(running))
        system(['sh', '-c', 'ucode /usr/lib/proxy-guard/setup-watch.uc dispatch >/dev/null 2>&1 </dev/null &']);
    if (stat(dir + 'pending.json')) {
        check('tick');
        sleep(1000);
    } else {
        let confirmed = stat(dir + 'confirmed');
        if (confirmed && confirmed.type == 'file') {
            let old = readfile(dir + 'confirmed', 65537);
            let current = readfile('/etc/config/proxy_guard', 65537);
            if (old == null || current == null || length(old) > 65536 || current !== old)
                check('observe');
        }
        sleep(3000);
    }
}
