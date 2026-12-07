import { lsdir, readlink, readfile, stat } from 'fs';
import { netfilter_subscription } from './passwall-proof.uc';

let pid=ARGV[0], epoch=ARGV[1], run='/var/run/proxy-guard/';
if (!match(pid||'',/^[1-9][0-9]*$/) || !match(epoch||'',/^[a-f0-9-]{36}$/)) exit(2);
let expected=epoch+'\n'+(ARGV[2]=='passwall2'?'passwall2\n':'');
let proc='/proc/'+pid, deadline=clock(true)[0]+12;
while (clock(true)[0]<deadline && stat(proc) && readfile(run+'pw-watch-request')==expected &&
       readfile(run+'stopped')==null && readfile(run+'removing')==null) {
    let owned={};
    for (let fd in lsdir(proc+'/fd') || []) {
        let value=readlink(proc+'/fd/'+fd), m=value && match(value,/^socket:\[([0-9]+)\]$/);
        if (m) owned[m[1]]=true;
    }
    let socket=netfilter_subscription(readfile(proc+'/net/netlink'), owned);
    if (socket) { socket.pid=int(pid,10);socket.epoch=epoch;print(sprintf('%J\n',socket));exit(0); }
    sleep(200);
}
exit(75);
