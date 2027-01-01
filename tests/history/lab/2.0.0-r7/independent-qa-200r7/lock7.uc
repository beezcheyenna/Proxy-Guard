if (getenv('PG_HISTORY') != 'disconnected') die('Isolated historical fixture required');
import { open,stat } from 'fs';
if(!stat('/etc/pgvm-fixture')||!stat('/.proxy-guard-test-root'))exit(71);
let lk=open('/var/lock/procd_proxy-guard.lock','a',0o600);
if(!lk||!lk.lock('xn'))exit(74);
let out=open('/tmp/qa-net/ready','w',0o600);
if(!out||!out.write('ok')||!out.close())exit(75);
for(let i=0;i<240&&!stat('/tmp/qa-net/release');i++)sleep(25);
lk.close();
