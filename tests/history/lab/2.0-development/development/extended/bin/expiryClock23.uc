if (getenv('PG_HISTORY') != 'disconnected') die('Isolated historical fixture required');
import { step } from './fast-state.uc';
const c={stamp:'expiry',mode:'guard',services_watch:true,log_watch:false,wait_enabled:true,
    wait_seconds:15,stable_enabled:true,stable_seconds:60,interval:4,probe_freshness:37};
function sample(t) {
    return {generation:'watcher',up:t,tcp:true,udp:true,dns:true,identities:{tcp:'t',udp:'u',dns:'d'},
     probe:t,probe_started:t-1,probe_ok:true,network_blocked:false,network_healthy:true};
}
for(let gap=1;gap<=15;gap++) for (let permit in [false,true]) for (let failure in [false,true]) {
    let t=127+gap;
    let prior=step(c,null,sample(127));
    prior.phase='sensitive';prior.trip=1;prior.stable_since=103;prior.probe_seen=102;prior.heartbeat_seen=102;
    let o=sample(t);
    o.probe=102;o.probe_started=101;o.heartbeat_expiry=128;o.heartbeat_probe=127.63;
    o.heartbeat_ok=false;o.heartbeat_allowed=false;o.heartbeat_inconclusive=!failure;
    o.service_gate_until=permit?t+0.1:null;
    let held=step(c,prior,o);
    if (!held.holding) die('accepted expired permit');
    let barrier=held.probe_after;
    let record={gap_s:gap,verified_permit:permit,confirmed_failure:failure,phase:held.phase,
        wait:held.wait_remaining,trip:held.trip,probe_floor:barrier,holding:held.holding};
    if (failure) {
        if(held.trip!=2 || held.phase!='delay' || held.delay_until!=t+15) die('missing failure delay');
    } else {
        let discontinuous=gap>4 && !permit;
        if(held.trip!=(discontinuous?2:1) || held.phase!='sensitive' || held.delay_until!=null ||
           held.wait_remaining!=0 || barrier!=(discontinuous?t+1:128)) die('expiry condition failed');
        let old=sample(t+1);old.probe_started=barrier-1;
        let deny=step(c,held,old);
        if(!deny.holding) die('accepted old connection');
        let next=sample(t+2);next.probe_started=t+1;
        let ok=step(c,deny,next);
        if(ok.holding || ok.stable_since!=t+2)die('fresh probe rejected');
        record.rejected_stale=true;record.fresh_success=true;
    }
    printf('%J\n',record);
}
