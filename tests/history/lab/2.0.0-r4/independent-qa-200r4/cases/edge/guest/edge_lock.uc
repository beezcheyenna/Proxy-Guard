if (getenv('PG_HISTORY') != 'disconnected') die('Isolated historical fixture required');
// Guest-only short-lived writer-contention fixture. Run once per hold.
import { open, stat, readfile } from 'fs';
if (!stat('/etc/pgvm-fixture') || !stat('/.proxy-guard-test-root')) exit(71);
if (ARGV[0]!='split' && ARGV[0]!='shared') exit(72);
let path = ARGV[0]=='split' ? '/var/lock/proxy-guard-split.lock' : '/var/run/fw4.lock';
let root='/tmp/qa-net/';
if (!stat(path) || !stat(root+'edge-ready')) exit(73);
let f=open(path,'a',0o600);
if (!f) exit(74);
for (let i=0; !f.lock('xn'); i++) {
  if (i>400) exit(75);
  sleep(25);
}
let out=open(root+'edge-held','w',0o600);
if (!out || !out.write('ok') || !out.close()) exit(76);
for (let i=0; !stat(root+'edge-release');i++) {
  if (i>3200) exit(77);
  sleep(25);
}
f.close();
exit(0);

