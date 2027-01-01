import { heartbeat_gap_until, heartbeat_renewal, confirm_listeners, listener_sample, step } from './fast-state.uc';
let n = 0;
function check(condition, message) {
    if (!condition) die(message);
    n++;
}
function config() {
    return { stamp: 'test', wait_enabled: true, wait_seconds: 15,
        stable_enabled: true, stable_seconds: 60, interval: 10, probe_freshness: 37 };
}
function observation(t) {
    return {up:t,tcp:true,udp:true,dns:true,probe:t,probe_started:t-1,
        probe_ok:true,network_blocked:false,network_healthy:true};
}
let cfg=config();cfg.log_watch=true;
let initial=observation(200);initial.log={pending:true,trip:1};initial.log_recovery_ready=true;
let prior=step(cfg,null,initial), trip_before=prior.trip;
let changed_log=observation(201);changed_log.log={trip:1,pending:true,interruption:1};
prior=step(cfg,prior,changed_log);
check(prior.holding && prior.trip>trip_before && prior.probe_after>201,'gap restart invalidates the previous probe');
let late_log=observation(202);late_log.log={trip:1,pending:false,interruption:1};
prior=step(cfg,prior,late_log);
check(prior.holding,'a result started before completion cannot release');
let c=config(), s=null;
let o=observation(100); o.tcp=o.udp=o.dns=false;
s=step(c,s,o);
check(s.holding && s.phase=='delay' && s.delay_until==115, 'all-down must block immediately and start 15s delay');
for(let t=101;t<115;t++) {
    s=step(c,s,observation(t));
    check(s.holding && s.phase=='delay','services returning must not shorten delay');
}
s=step(c,s,observation(115));
check(s.holding && s.stable_since==null,'pre-delay probe cannot establish recovery');
for(let t=116;t<176;t++) {
    s=step(c,s,observation(t));
    check(!s.holding && s.phase=='sensitive' && s.interval==1,'healthy traffic is allowed during one-second sensitive observation');
}
s=step(c,s,observation(176));
check(!s.holding && s.phase=='normal' && s.interval==10,'fresh success after 60 seconds ends sensitive observation');
for(let t=177;t<=206;t++) s=step(c,s,observation(t));
check(s.phase=='normal' && s.interval==10,'gradually return to normal interval');

c=config(); s=null; o=observation(1); o.udp=o.dns=false;
s=step(c,s,o);
check(!s.holding && s.phase=='normal','normal fast trigger requires all three down');
o=observation(2); o.probe_ok=false;
s=step(c,s,o);
check(!s.holding,'normal network checks retain failure threshold');
o=observation(3); o.network_blocked=true;
s=step(c,s,o);
check(s.holding,'confirmed network failure also enters sensitive recovery');
for(let t=4;t<=25;t++) s=step(c,s,observation(t));
o=observation(26); o.dns=false;
s=step(c,s,o);
check(s.holding && s.stable_since==null && s.delay_until==41,'one local interruption resets wait and stability');
for(let t=27;t<=45;t++) s=step(c,s,observation(t));
o=observation(46); o.probe_ok=false;
s=step(c,s,o);
check(s.phase=='delay' && s.delay_until==61,'one sensitive network failure blocks and resets countdown');
o=observation(47); o.probe=46; o.probe_ok=false;
s=step(c,s,o);
check(s.delay_until==61,'same failed result must not perpetually restart delay');

c=config();
o=observation(100); o.tcp=o.udp=o.dns=false;
s=step(c,null,o);
for (let t=101;t<=115;t++) {
    o=observation(t);o.probe=100;o.network_healthy=false;
    s=step(c,s,o);
}
let recovery_trip=s.trip;
o=observation(116);o.probe=100;o.network_healthy=false;
o.heartbeat_probe=116;o.heartbeat_ok=false;o.heartbeat_allowed=false;o.heartbeat_inconclusive=true;
s=step(c,s,o);
check(s.holding && s.phase=='sensitive' && s.trip==recovery_trip,
    'unanswered official probe during initial requalification stays blocked and keeps probing');
o=observation(117);o.probe_ok=false;o.network_healthy=false;
o.probe_inconclusive=true;o.heartbeat_probe=116;o.heartbeat_ok=false;o.heartbeat_allowed=false;
s=step(c,s,o);
check(s.holding && s.phase=='sensitive' && s.trip==recovery_trip,
    'the corresponding main-worker round does not restart the same hold');
o=observation(118);o.heartbeat_probe=118;o.heartbeat_ok=true;o.heartbeat_allowed=true;
s=step(c,s,o);
check(!s.holding && s.stable_since==118,'a post-timeout success can immediately enter observation');
o=observation(119);o.probe=118;o.network_healthy=false;
o.heartbeat_probe=119;o.heartbeat_ok=false;o.heartbeat_allowed=true;o.heartbeat_inconclusive=true;
s=step(c,s,o);
check(!s.holding && s.phase=='sensitive' && s.stable_since==118,
    'one unanswered official probe during observation keeps the prior permit and timer');
o=observation(120);o.probe_ok=false;o.network_healthy=false;o.probe_inconclusive=true;
o.heartbeat_probe=119;o.heartbeat_ok=false;o.heartbeat_allowed=true;o.heartbeat_inconclusive=true;
s=step(c,s,o);
check(!s.holding && s.phase=='sensitive' && s.stable_since==118,
    'the corresponding main-worker round preserves open observation');
let previous_hb={checked_uptime:114.5,expires_uptime:121.5,revoked_at:101};
let context={stamp:'test',raw_stamp:'cfg',boot:'boot',control:'control',
    epoch:'epoch',instance:'table',trip:recovery_trip,generation:'fast'};
let next_hb={stamp:'test',raw_stamp:'cfg',boot:'boot',generation:'control',
    policy_epoch:'epoch',policy_instance:'table',fast_trip:recovery_trip,fast_generation:'fast',
    checked_uptime:120,last_success_uptime:120,revoked_at:101,last_ok:true,allowed:true,
    success_deadline:136,gate_expires_uptime:135,
    lease_write:{result:'applied',checked_uptime:121.25,expires_uptime:136,gate_expires_uptime:135}};
let gap_context={...context,session:'live'};
let gap_receipt={...next_hb,committed_uptime:121.25,result:'applied'};
let gap_sample={...next_hb,native_session:'live',phase:'healthy',failures:0,
    lease_write:{...next_hb.lease_write,revocation:false},committed_lease:gap_receipt};
check(heartbeat_gap_until(gap_sample,gap_context,122,126)==126,
    'a delayed mirror is bounded by the shortest verified gate');
check(heartbeat_gap_until(gap_sample,gap_context,122,137)==135,
    'kernel coverage cannot extend the committed deadline');
for (let change in [
    {phase:'blocked'},{native_session:'restarted'},{last_ok:false},{allowed:false},
    {pending:'grant'},{pending:'revoke'},{reset_health:true},{failures:1},{revoked_at:120},
    {last_success_uptime:119},{checked_uptime:125},{success_deadline:137},{gate_expires_uptime:136},
    {boot:'other'},{stamp:'other'},{generation:'other'},{policy_epoch:'other'},
    {policy_instance:'other'},{raw_stamp:'other'},{fast_generation:'new'},{fast_trip:recovery_trip+1},
    {committed_lease:null},{lease_write:{...gap_sample.lease_write,revocation:true}},
    {lease_write:{...gap_sample.lease_write,result:'busy'}}
]) check(heartbeat_gap_until({...gap_sample,...change},gap_context,122,127)==null,
    'a delayed heartbeat cannot bypass an incompatible sample: '+sprintf('%J',change));
for (let change in [{result:'failed'},{policy_epoch:'old'},{policy_instance:'old'},
    {fast_trip:recovery_trip+1},{revoked_at:111},{checked_uptime:117},{committed_uptime:126},
    {gate_expires_uptime:140},{success_deadline:140}])
    check(heartbeat_gap_until({...gap_sample,committed_lease:{...gap_receipt,...change}},gap_context,122,127)==null,
        'inconsistent receipt keeps the gate closed: '+sprintf('%J',change));
for (let deadline in [null,0,121,122,'126'])
    check(heartbeat_gap_until(gap_sample,gap_context,122,deadline)==null,
        'absent or expired live gate does not qualify');
check(heartbeat_gap_until(gap_sample,gap_context,135,139)==null,
    'expired proof cannot be revived by a longer kernel timeout');
let renewed=heartbeat_renewal(previous_hb,next_hb,context,122);
check(renewed && renewed.expires_uptime==135,
    'same-incident successful write before the old deadline can supersede the stale mirror');
for (let change in [
    {raw_stamp:'next-config'}, {boot:'new-boot'}, {generation:'new-control'},
    {policy_epoch:'reloaded'}, {policy_instance:'new-table'}, {fast_trip:recovery_trip+1},
    {fast_generation:'restarted'}, {pending:'revoke'}, {revoked_at:120},
    {checked_uptime:114.5}, {last_ok:false}, {allowed:false}, {reset_health:true},
    {success_deadline:134}, {gate_expires_uptime:122},
    {lease_write:{result:'busy'}},
    {lease_write:{...next_hb.lease_write,checked_uptime:121.75}}
]) {
    check(!heartbeat_renewal(previous_hb,{...next_hb,...change},context,122),
        'newer view cannot use incompatible or uncommitted evidence: '+sprintf('%J',change));
}
check(!heartbeat_renewal(previous_hb,next_hb,context,135),
    'the renewal cannot outlive its separately bounded gate');
// A second probe was pending at the ARM watchdog boundary. Its preceding
// successful write finished before both the old evidence and kernel deadline.
let old_gate={checked_uptime:1091.55,expires_uptime:1107.55,observed_until:1107.27,revoked_at:101};
let saved={...next_hb,checked_uptime:1100.05,success_deadline:1116.05,gate_expires_uptime:1115.33,
    committed_uptime:1107.11,result:'applied'};
let pending={...next_hb,checked_uptime:1110.26,last_success_uptime:1110.26,pending:'grant',
    success_deadline:1126.26,gate_expires_uptime:1115.33,committed_lease:saved,
    lease_write:{result:'applied',checked_uptime:1107.11,expires_uptime:1116.05,gate_expires_uptime:1115.33}};
let bridge=heartbeat_renewal(old_gate,pending,context,1112.03,1116.94);
check(bridge && bridge.checked_uptime==1100.05 && bridge.expires_uptime==1115.33,
    'pending successful probe retains its previous committed receipt at the ARM timing boundary');
let short=heartbeat_renewal(old_gate,{...pending,lease_write:{result:'busy'}},context,1112.03,1112.2);
check(short && short.expires_uptime==1112.2,'busy attempt cannot extend the measured kernel permit');
for (let change in [{committed_uptime:1107.32},{revoked_at:1106},{policy_instance:'replaced'},
        {fast_trip:recovery_trip+1},{raw_stamp:'reconfigured'},{committed_uptime:null}])
    check(!heartbeat_renewal(old_gate,{...pending,committed_lease:{...saved,...change}},context,1112.03,1116.94),
        'invalid preceding receipt cannot restore a pending grant');
check(!heartbeat_renewal(old_gate,{...pending,lease_write:{result:'busy'},committed_lease:null},context,1112.03,1116.94),
    'lock contention without an independent receipt remains closed');
check(!heartbeat_renewal(old_gate,pending,context,1112.03,1111.94),'absent current kernel coverage remains closed');

let watched=json(sprintf('%J',s));
let timely=observation(122);
timely.heartbeat_probe=renewed.checked_uptime;timely.heartbeat_ok=renewed.last_ok;
timely.heartbeat_allowed=renewed.allowed;timely.heartbeat_expiry=renewed.expires_uptime;
watched=step(c,watched,timely);
check(!watched.holding && watched.stable_since==118,
    'a valid independently renewed heartbeat preserves an ongoing stable interval');
timely.tcp=false;
watched=step(c,watched,timely);
check(watched.holding && watched.phase=='delay',
    'a real local interruption still overrides an independently renewed heartbeat');

let open_observation=json(sprintf('%J',s));
o=observation(121);o.probe=120;o.network_healthy=false;
o.heartbeat_probe=121;o.heartbeat_ok=false;o.heartbeat_allowed=false;o.heartbeat_inconclusive=true;
s=step(c,s,o);
check(s.holding && s.phase=='delay' && s.delay_until==136,
    'a threshold revocation before the old permit expires starts the configured hold');

s=open_observation;
let old_trip=s.trip;
o.heartbeat_expiry=120;
s=step(c,s,o);
check(s.holding && s.phase=='sensitive' && s.delay_until==null &&
    s.stable_since==null && s.notice=='permit_expired' && s.trip==old_trip,
    'an unanswered official probe at expiry closes access and immediately keeps verifying');
o=observation(122);o.probe_ok=false;o.probe_inconclusive=true;o.network_healthy=false;
o.heartbeat_probe=121;o.heartbeat_ok=false;o.heartbeat_allowed=false;o.heartbeat_inconclusive=true;
s=step(c,s,o);
check(s.holding && s.phase=='sensitive' && s.trip==old_trip,
    'the corresponding late worker observation does not add a delay');
o=observation(123);o.heartbeat_probe=123;o.heartbeat_ok=true;o.heartbeat_allowed=true;
s=step(c,s,o);
check(!s.holding && s.phase=='sensitive' && s.stable_since==123 && s.trip==old_trip,
    'a fresh result after expiry restores access and starts a new stability period');
o=observation(124);o.probe=123;o.heartbeat_probe=123;o.heartbeat_ok=true;
o.heartbeat_allowed=false;o.heartbeat_expiry=124;o.network_healthy=false;
s=step(c,s,o);
check(s.holding && s.phase=='sensitive' && s.trip==old_trip && s.delay_until==null,
    'expiry without a more recent sample also enters immediate requalification');
o=observation(125);o.probe=123;o.heartbeat_probe=125;o.heartbeat_ok=false;o.heartbeat_allowed=false;
o.network_healthy=false;
s=step(c,s,o);
check(s.holding && s.phase=='delay' && s.delay_until==140,
    'a confirmed failure during requalification retains the configured delay');

c=config(); c.wait_enabled=false; c.stable_enabled=false;
o=observation(100); o.tcp=o.udp=o.dns=false;
s=step(c,null,o);
check(s.phase=='sensitive' && s.holding,'disabled wait starts sensitive checks immediately');
o=observation(101); o.network_healthy=false;
s=step(c,s,o);
check(s.holding,'disabled stability still requires ordinary recovery confirmation');
s=step(c,s,observation(102));
check(!s.holding && s.phase=='normal','both switches off permit recovery after verified checks');
s=step(c,s,observation(110));
check(s.holding && s.cause=='watchdog','watcher interruption cannot silently reuse old health');

c=config(); c.wait_seconds=2; c.stable_seconds=3;
o=observation(1); o.tcp=o.udp=o.dns=false;
s=step(c,null,o);
for(let t=2;t<=6;t++) s=step(c,s,observation(t));
check(!s.holding && s.phase=='sensitive','custom observation allows traffic before its timer finishes');
s=step(c,s,observation(7));
check(!s.holding,'custom delay and stability values must be honored');
c=config(); c.trigger_any=true;
o=observation(1); o.identities={tcp:'1',udp:'1',dns:'2'};
s=step(c,null,o);
o=observation(2); o.identities={tcp:'1',udp:'1',dns:'3'};
s=step(c,s,o);
check(s.holding && s.phase=='delay','DNS restart between polls must trigger any-service mode');
o=observation(3); o.identities={tcp:'1',udp:'1',dns:'3'};
c.stamp='new'; c.wait_seconds=5;
s=step(c,s,o);
check(s.holding && s.delay_until==8,'changing settings during a fault cannot silently cancel protection');
c=config(); c.trigger_any=true;
o=observation(10); o.dns=false;
s=step(c,null,o);
check(s.holding,'any-service mode also blocks on a single missing service');
c=config(); c.trigger_any=true; c.wait_enabled=false; c.stable_enabled=false;
o=observation(10); o.identities={tcp:'1',udp:'1',dns:'2'};
s=step(c,null,o);
o=observation(11); o.identities={tcp:'1',udp:'1',dns:'3'}; o.probe_started=11;
s=step(c,s,o);
check(s.holding,'a successful result already present at the trigger cannot release the gate');
o=observation(12); o.identities={tcp:'1',udp:'1',dns:'3'};
s=step(c,s,o);
check(!s.holding,'a new successful post-trigger round can confirm recovery');
o=observation(13); o.stale=true; o.identities={tcp:'1',udp:'1',dns:'3'};
s=step(c,s,o);
check(s.holding && s.tcp && s.udp && s.dns && s.cause=='worker','stale network status must block without falsifying local service states');
c=config(); c.trigger_any=true;
o=observation(100); o.dns=false; s=step(c,null,o);
s=step(c,s,observation(101));
o=observation(102); o.dns=false; s=step(c,s,o);
check(s.delay_until==117 && s.trip==2,'a second local interruption during the delay restarts the full wait');
// A boot with already-running services must still qualify from scratch.
c=config(); c.boot_guard=true; c.trigger_any=false;
o=observation(10); o.generation='boot-A'; s=step(c,null,o);
check(s.boot_pending && s.holding && s.phase=='delay' && s.delay_until==25,'already-running services cannot bypass boot qualification');
check(s.generation=='boot-A','a new watcher state identifies its health generation');
for(let t=11;t<25;t++) {
    s=step(c,s,observation(t));
    check(s.holding && s.phase=='delay','boot delay remains closed');
}
s=step(c,s,observation(25));
check(s.stable_since==null,'pre-delay success cannot start boot stability');
for(let t=26;t<86;t++) {
    s=step(c,s,observation(t));
    check(!s.holding && !s.boot_pending && s.phase=='sensitive','boot recovery releases traffic before the 60-second observation finishes');
}
s=step(c,s,observation(86));
check(!s.holding && !s.boot_pending && s.phase=='normal','boot observation ends after 60 seconds of fresh successes');

// Delay starts when the last missing service appears, not at power-on.
for (let missing in ['tcp','udp','dns']) {
    c=config(); c.boot_guard=true; s=null;
    for(let t=1;t<=170;t++) {
        o=observation(t); o[missing]=false; s=step(c,s,o);
    }
    check(s.holding && s.phase=='boot_wait' && s.stable_since==null && s.delay_until==null,'one absent service keeps boot blocked beyond old startup wait');
    s=step(c,s,observation(171));
    check(s.phase=='delay' && s.delay_until==186,'full wait begins only after all three are ready');
    o=observation(172); o[missing]=false; s=step(c,s,o);
    check(s.phase=='boot_wait' && s.delay_until==null,'a drop during boot delay returns to waiting for readiness');
    s=step(c,s,observation(173));
    check(s.delay_until==188,'service recovery restarts the full delay');
}

c=config(); c.boot_guard=true; c.wait_seconds=2; c.stable_seconds=3;
s=step(c,null,observation(1));
for(let t=2;t<=5;t++) s=step(c,s,observation(t));
o=observation(6); o.probe_ok=false; s=step(c,s,o);
check(s.holding && s.stable_since==null && s.delay_until==8,'failed HTTPS during observation immediately blocks and restarts delay');
for(let t=7;t<=11;t++) s=step(c,s,observation(t));
check(!s.holding && s.phase=='sensitive' && s.stable_since==9,'recovery releases traffic with a new observation timer');
s=step(c,s,observation(12));
check(!s.holding,'continuous recovery after the reset can restore access');

c=config(); c.boot_guard=true;
o=observation(1); o.identities={tcp:'1',udp:'1',dns:'2'}; s=step(c,null,o);
o=observation(2); o.identities={tcp:'1',udp:'1',dns:'3'}; s=step(c,s,o);
check(s.holding && s.delay_until==17,'a restart between boot polls restarts the wait even when all appear running');
o=observation(3); o.identities={tcp:'1',udp:'1',dns:'3'}; c.stamp='new-boot'; s=step(c,s,o);
check(s.boot_pending && s.holding && s.delay_until==18,'policy reconfiguration cannot bypass boot confirmation');

c=config(); c.boot_guard=true; c.wait_enabled=false; c.stable_enabled=false;
o=observation(1); o.dns=false; s=step(c,null,o);
check(s.phase=='boot_wait' && s.holding,'disabled timers still wait for all services');
o=observation(2); o.network_healthy=false; s=step(c,s,o);
check(s.holding && s.phase=='sensitive','existing success before readiness is not sufficient');
o=observation(3); o.network_healthy=false; s=step(c,s,o);
check(s.holding,'ordinary consecutive recovery threshold still applies with timers disabled');
s=step(c,s,observation(4));
check(!s.holding && !s.boot_pending,'fresh ordinary confirmation releases disabled timers');
o=observation(10); o.generation='boot-B'; s=step(c,null,o);
check(s.holding && s.boot_pending && s.generation=='boot-B','missing state/new boot never reuses an old healthy result');

// Planned releases never inherit the failure delay or reuse old probe results.
c=config(); c.boot_guard=true;
o=observation(1); s=step(c,null,o);
o=observation(2); o.schedule_release=1; o.probe_ok=false; o.network_healthy=false;
s=step(c,s,o);
check(!s.holding && s.phase=='sensitive' && s.delay_until==null && s.interval==1,'schedule release skips delay even while an earlier boot delay was pending');
check(s.stable_since==2 && s.probe_floor==2,'schedule observation starts a fresh 60-second interval');
o=observation(3); o.schedule_release=1; o.probe=2; o.probe_ok=false;
s=step(c,s,o);
check(!s.holding,'a pre-window result cannot cause a new failure wait');
o=observation(4); o.schedule_release=1; o.probe_ok=false;
s=step(c,s,o);
check(s.holding && s.delay_until==19,'first new failure after a planned release starts the normal 15-second block');
o=observation(5); o.schedule_release=1; o.probe=4; o.probe_ok=false;
s=step(c,s,o);
check(s.delay_until==19,'repeated schedule marker and failed result cannot restart the delay');
c=config(); s=step(c,null,observation(1));
o=observation(2); o.schedule_release=1; s=step(c,s,o);
for(let t=3;t<62;t++) { o=observation(t); o.schedule_release=1; s=step(c,s,o); }
check(!s.holding && s.phase=='sensitive','scheduled observation remains open for its full duration');
o=observation(62); o.schedule_release=1; s=step(c,s,o);
check(s.phase=='normal' && !s.holding,'scheduled observation returns directly to normal frequency');
c=config(); s=step(c,null,observation(1));
o=observation(2); o.schedule_release=1; o.dns=false; s=step(c,s,o);
check(s.holding && s.phase=='delay','a real local failure at scheduled release still blocks');

// Log and service monitoring share a gate and one recovery sequence.
function logged(t, trip, pending) {
    let value=observation(t); value.log={trip,pending}; return value;
}
c=config(); c.trigger_any=true; c.log_watch=true;
s=step(c,null,logged(100,0,false));
s=step(c,s,logged(101,1,true));
check(s.holding && s.phase=='log_wait' && s.delay_until==null,'first log restart blocks without scheduling an extra 15 seconds');
o=logged(102,1,true); o.udp=false; s=step(c,s,o);
check(s.holding && s.phase=='log_wait','a related UDP stop merges into the same log recovery');
o=logged(103,1,false); o.udp=false; s=step(c,s,o);
check(s.holding && s.phase=='log_wait','completion alone cannot override an absent UDP service');
s=step(c,s,logged(104,1,false));
check(s.holding && s.phase=='sensitive' && s.probe_after==104,'all readiness conditions start fresh checks without 15-second delay');
let waiting_after_log=json(sprintf('%J',s));
let original_log_trip=waiting_after_log.trip;
o=logged(105,1,false);o.probe=103;o.network_healthy=false;
o.heartbeat_probe=105;o.heartbeat_ok=false;o.heartbeat_allowed=false;o.heartbeat_inconclusive=true;
waiting_after_log=step(c,waiting_after_log,o);
check(waiting_after_log.holding && waiting_after_log.log_recovery && waiting_after_log.phase=='sensitive' &&
    waiting_after_log.delay_until==null && waiting_after_log.trip==original_log_trip,
    'an unanswered official probe after log readiness keeps the gate closed and keeps checking without delay');
o=logged(106,1,false);o.probe_ok=false;o.probe_inconclusive=true;o.network_healthy=false;
o.heartbeat_probe=105;o.heartbeat_ok=false;o.heartbeat_allowed=false;
waiting_after_log=step(c,waiting_after_log,o);
check(waiting_after_log.holding && waiting_after_log.delay_until==null && waiting_after_log.trip==original_log_trip,
    'the main-worker view of that timeout keeps the same log recovery');
o=logged(107,1,false);o.heartbeat_allowed=true;
waiting_after_log=step(c,waiting_after_log,o);
check(!waiting_after_log.holding && !waiting_after_log.log_recovery && waiting_after_log.stable_since==107,
    'the first fresh verified result after the timeout starts open observation');
s=step(c,s,logged(105,1,false));
check(!s.holding && s.stable_since==105,'a fresh post-ready success allows traffic for the observation period');
s=step(c,s,logged(106,2,true));
check(s.holding && s.phase=='delay' && s.delay_until==121 && s.must_wait,'a LOG failure inside observation must keep the original full 15-second block');
s=step(c,s,logged(107,2,false));
check(s.holding && s.delay_until==121,'a new completion cannot bypass the sensitive-failure delay');
o=logged(108,2,false); o.schedule_release=1; s=step(c,s,o);
check(s.holding && s.delay_until==121,'a scheduled release cannot bypass a sensitive-failure delay either');
for(let t=109;t<121;t++) {
    o=logged(t,2,false); o.schedule_release=1; s=step(c,s,o);
    check(s.holding && s.phase=='delay' && s.delay_until==121,'the merged delay is not shortened or queued twice');
}
o=logged(121,2,false); o.schedule_release=1; s=step(c,s,o);
check(s.holding && s.phase=='sensitive','a pre-deadline success cannot release after the 15-second delay');
o=logged(122,2,false); o.schedule_release=1; s=step(c,s,o);
check(!s.holding && s.stable_since==122,'fresh recovery restarts the full 60-second period');
o=logged(123,3,false); o.schedule_release=1; s=step(c,s,o);
check(s.holding && s.delay_until==138,'a whole stop/start cycle between polls still triggers the observation failure delay');
c.stamp='edited-during-sensitive-fault';
o=logged(124,4,false); o.schedule_release=1; s=step(c,s,o);
check(s.holding && s.phase=='delay' && s.must_wait,'configuration changes cannot turn a sensitive fault into a first log recovery');

c=config(); c.trigger_any=true; c.log_watch=true;
s=step(c,null,logged(1,0,false));s=step(c,s,logged(2,1,true));
s=step(c,s,logged(3,1,false));
o=logged(4,1,false);o.schedule_release=1;o.network_healthy=false;s=step(c,s,o);
check(s.holding && s.stable_since==null,'schedule end cannot start observation before first log recovery has been verified');
o=logged(5,1,false);o.schedule_release=1;s=step(c,s,o);
check(!s.holding && s.stable_since==5,'overlapping initial recovery starts the full observation clock only when access is restored');
c=config(); c.trigger_any=true; c.log_watch=true;
s=step(c,null,logged(1,0,false));s=step(c,s,logged(2,1,true));
s=step(c,s,logged(3,1,false));
o=logged(4,1,false);o.probe_ok=false;o.network_healthy=false;s=step(c,s,o);
check(s.holding && s.phase=='delay' && s.delay_until==19,'failed first log recovery verification backs off through the original 15-second wait');
s=step(c,s,logged(5,1,false));
check(s.holding && s.delay_until==19,'another completion cannot bypass initial failed-verification backoff');
c=config(); c.trigger_any=true; c.log_watch=true;
s=step(c,null,logged(10,0,false));
o=logged(11,0,false); o.dns=false; s=step(c,s,o);
check(s.phase=='delay' && s.delay_until==26,'service-only failure keeps the ordinary delay');
s=step(c,s,logged(12,1,true));
check(s.phase=='log_wait' && s.delay_until==null,'a first lifecycle event merges with an already noticed local restart');
s=step(c,s,logged(13,1,false)); s=step(c,s,logged(14,1,false));
check(!s.holding && s.phase=='sensitive','merged first recovery does not queue a second service delay');
c=config(); c.log_watch=false;
s=step(c,null,logged(10,99,true));
check(!s.holding && s.phase=='normal','disabled log monitoring cannot affect protection');
c=config(); c.trigger_any=true; c.log_watch=true; c.boot_guard=true;
s=step(c,null,logged(10,1,true));
check(s.holding && s.phase=='boot_wait','log recovery does not weaken explicitly enabled boot qualification');
s=step(c,s,logged(11,1,false));
check(s.holding && s.delay_until==26,'boot still retains its configured wait after all startup conditions');
c=config(); o=observation(10); o.generation='watcher-A'; s=step(c,null,o);
o=observation(11); o.generation='watcher-B'; s=step(c,s,o);
check(s.holding && s.cause=='watchdog' && s.generation=='watcher-B','even a quick watcher respawn invalidates an old permit generation');
// Remote and local faults share one incident and one waiting deadline.
c=config();c.trigger_any=false;s=step(c,null,observation(1));
o=observation(2);o.remote_ok=false;s=step(c,s,o);
check(s.holding && s.delay_until==17 && s.cause=='remote','remote failure starts the ordinary wait');
let remote_episode=s.episode.id;
for(let t=3;t<17;t++) {
    o=observation(t);o.remote_ok=false;if(t==5)o.tcp=false;s=step(c,s,o);
    check(s.delay_until==17 && s.episode.id==remote_episode,'overlapping remote and local reports do not restart the same wait');
}
s=step(c,s,observation(17));s=step(c,s,observation(18));
check(!s.holding && s.phase=='sensitive','remote recovery joins the open sensitive observation after fresh verification');
o=observation(19);o.remote_ok=false;s=step(c,s,o);
check(s.holding && s.delay_until==34 && s.must_wait,'remote failure during observation retains the 15-second block');
c=config();s=step(c,null,observation(10));o=observation(11);o.remote_ok=false;o.manual_block=true;s=step(c,s,o);
check(s.holding && s.cause=='maintenance','planned remote maintenance shares the protection state machine');
// Ports and bridge state can change twice during one stock PassWall restart.
function running_sample(t, trip, pending) {
    let sample=logged(t,trip,pending);
    sample.generation='same-watcher'; sample.same_binding=true;
    return sample;
}
c=config(); c.log_watch=true; c.boot_guard=true; c.wait_seconds=3; c.stable_seconds=1;
s=step(c,null,running_sample(1,0,false));
check(s.boot_pending && s.holding && s.delay_until==4,'a real initial activation still gets its full wait');
for (let t=2;t<=6;t++) s=step(c,s,running_sample(t,0,false));
check(s.phase=='normal' && !s.boot_pending && !s.holding,'initial activation qualifies normally');
let qualified=json(sprintf('%J',s));
s=step(c,s,running_sample(7,1,true));
let first_trip=s.trip, incident=s.episode.id;
c.stamp='without-listeners'; o=running_sample(8,1,true);o.dns=false;
s=step(c,s,o);
check(s.holding && !s.boot_pending && s.phase=='log_wait' && s.trip>first_trip && s.episode.id==incident,
    'losing dynamic listeners joins the same closed recovery and invalidates its proofs');
c.stamp='test';o=running_sample(9,1,false);o.schedule_release=1;
s=step(c,s,o);
check(s.holding && !s.boot_pending && s.phase=='sensitive' && s.delay_until==null && s.probe_after>=10,
    'restored bindings and a coincident schedule boundary require fresh proof without a second boot wait');
o=running_sample(10,1,false); o.schedule_release=1; o.probe_started=9;
s=step(c,s,o);
check(s.holding,'a probe spanning the new binding cannot reopen the gate');
o=running_sample(11,1,false);o.schedule_release=1;o.network_healthy=false;o.probe_ok=false;o.probe_inconclusive=true;
s=step(c,s,o);
check(s.holding && !s.boot_pending,'an offline node with no affirmative result stays closed');
o=running_sample(12,1,false);o.schedule_release=1;s=step(c,s,o);
check(!s.holding && s.phase=='sensitive' && s.stable_since==12,'fresh success starts the open observation');

// Preserve an outstanding real fault deadline across a pure runtime rebind.
o=running_sample(13,2,true);o.schedule_release=1;s=step(c,s,o);
check(s.holding && s.must_wait && s.delay_until==16,'a new failure during open observation starts the configured hold');
c.stamp='dns-returning';o=running_sample(14,2,false);o.schedule_release=1;s=step(c,s,o);
check(s.holding && s.delay_until==16 && !s.boot_pending,'the runtime change neither shortens nor restarts an owed wait');
o=running_sample(15,2,false);o.schedule_release=1;s=step(c,s,o);
c.stamp='dns-ready';o=running_sample(16,2,false);o.schedule_release=2;s=step(c,s,o);
check(s.holding && s.phase=='sensitive' && s.probe_after>=17,'a binding change at the deadline still invalidates old successes');
o=running_sample(17,2,false);o.schedule_release=2;s=step(c,s,o);
check(s.holding,'a request begun in the policy-change second is ineligible');
o=running_sample(18,2,false);o.schedule_release=2;s=step(c,s,o);
check(!s.holding && !s.boot_pending,'a subsequent verified request ends the original incident');

c.stamp='quiet-runtime-rebind';o=running_sample(7,0,false);
s=step(c,json(sprintf('%J',qualified)),o);
check(s.holding && !s.boot_pending && s.probe_floor==7 && s.trip>qualified.trip,
    'even a previously open healthy gate closes when its runtime binding changes');
o=running_sample(8,0,false);o.probe=7;s=step(c,s,o);
check(s.holding,'a repeated result on a newly bound policy gives no permission');
for (let variant in ['changed-settings','new-watcher']) {
    c.stamp=variant;o=running_sample(7,0,false);
    if (variant=='changed-settings') o.same_binding=false; else o.generation='another-watcher';
    s=step(c,json(sprintf('%J',qualified)),o);
    check(s.holding && s.boot_pending && s.delay_until==10,'a changed activation or watcher retains boot qualification');
}
// Reinitialising the worker snapshot (for example, after a rule repair) drops
// the schedule counter to zero. Only the worker can announce a real release.
c=config(); c.log_watch=true; c.boot_guard=true; c.trigger_any=true; c.wait_seconds=3; c.stable_seconds=1;
s=null;
for (let t=1;t<=7;t++) {
    o=running_sample(t,0,false); o.schedule_release=4; s=step(c,s,o);
}
check(!s.holding && s.phase=='normal','a previous schedule marker is only a baseline on activation');
let after_schedule=json(sprintf('%J',s));
o=running_sample(8,0,false); o.schedule_release=4; o.dns=false; s=step(c,s,o);
check(s.holding && s.delay_until==11,'ordinary service failure owes a hold after a previous window');
o=running_sample(9,0,false); s=step(c,s,o);
check(s.holding && s.phase=='delay' && s.delay_until==11 && s.schedule_release==0,
    'a cleared schedule marker cannot cancel an outstanding local fault delay');
o=running_sample(10,0,false); o.schedule_release=1; s=step(c,s,o);
check(!s.holding && s.notice=='schedule_sensitive','a genuine advance after a reset still starts planned observation');
o=running_sample(8,0,false); o.schedule_release=2; s=step(c,after_schedule,o);
check(s.phase=='normal' && s.schedule_release==2,'a lower positive counter is resynchronised without a new release');

// Contention can make the watcher poll again within the same uptime second.
c.stamp=qualified.stamp; s=json(sprintf('%J',qualified));
s=step(c,s,running_sample(7,1,true)); c.stamp='new-listeners';
s=step(c,s,running_sample(8,1,true));
check(s.holding && s.probe_after==9,'the binding change sets a strict lower bound on new probe starts');
s=step(c,s,running_sample(8,1,false));
check(s.holding && s.phase=='sensitive' && s.probe_after==9,
    'same-second log completion cannot move the binding proof boundary backwards');
let before_fault_trip=s.trip;
o=running_sample(8,1,false); o.remote_ok=false; s=step(c,s,o);
check(s.holding && s.trip>before_fault_trip && s.probe_after>=9,
    'an additional real fault in the change second is recorded and preserves the binding boundary');
s=step(c,s,running_sample(8,1,false));
o=running_sample(9,1,false); o.probe_started=8; s=step(c,s,o);
check(s.holding,'a result from the change second remains ineligible across intervening service events');
o=running_sample(10,1,false); o.probe_started=9; s=step(c,s,o);
check(!s.holding,'a fresh post-binding success can recover after the additional service event');
c.stamp=qualified.stamp; s=json(sprintf('%J',qualified)); c.stamp='runtime-with-service-loss';
o=running_sample(7,0,false); o.remote_ok=false; s=step(c,s,o);
check(s.holding && s.delay_until==10 && s.binding_probe_after==8,
    'a real service loss during rebind keeps the configured wait');
o=running_sample(7,0,false); o.schedule_release=1; s=step(c,s,o);
check(s.holding && s.delay_until==10 && s.schedule_release==1,
    'a schedule notice in the same change second cannot reopen the service gate');
// A delayed tick in the same watcher has an independently sealed service lease.
function service_gap_sample(up, watcher, verified) {
    let o=observation(up);
    o.generation=watcher; o.identities={tcp:'t',udp:'u',dns:'d'};
    o.service_gate_until=verified ? up+1 : null;
    return o;
}
function active_service_config() {
    let c=config(); c.mode='guard'; c.services_watch=true; c.log_watch=false;
    return c;
}
c=active_service_config();
s=step(c,null,service_gap_sample(10,'same',false));
o=service_gap_sample(15,'same',true);
s=step(c,s,o);
check(!s.holding && !s.trip,'same watcher delayed five seconds keeps a verified live service permit');
s=step(c,s,service_gap_sample(20,'same',false));
check(s.holding && s.phase=='sensitive' && s.probe_after>20 && !s.delay_until && s.trip==1,
    'missing or expired service lease closes traffic and requires a new request without synthetic fault delay');
let previous_floor=s.probe_after;
o=service_gap_sample(26,'same',false); o.probe_started=19; o.probe=25;
s=step(c,s,o);
check(s.holding && s.trip==1 && s.probe_after==previous_floor,
    'a late tick during an existing hold keeps its barrier and cannot admit an older request');
o=service_gap_sample(31,'same',false); o.probe_started=27;
s=step(c,s,o);
check(!s.holding && s.trip==1,'new evidence after the closed gate qualifies the same watcher');
o=service_gap_sample(36,'new',true); s=step(c,s,o);
check(s.holding && s.cause=='watchdog' && s.delay_until==51,'a replacement watcher always restarts the full fault wait');
c=active_service_config(); c.trigger_any=true;
s=step(c,null,service_gap_sample(10,'same',false));
o=service_gap_sample(15,'same',true);o.identities.tcp='replacement';s=step(c,s,o);
check(s.holding && s.delay_until==30,'a genuine service replacement retains the configured wait during a delayed sample');
c=active_service_config(); c.log_watch=true;
o=service_gap_sample(10,'same',false); o.log={available:true,trip:2,pending:false}; s=step(c,null,o);
o=service_gap_sample(15,'same',true); o.log={available:true,trip:3,pending:true};s=step(c,s,o);
check(s.holding && s.cause=='log','a real log transition outranks prior kernel lease evidence');
c=active_service_config();
s=step(c,null,service_gap_sample(10,'same',false));
o=service_gap_sample(17,'same',true);o.service_gate_until=17;s=step(c,s,o);
check(s.holding && s.probe_after>17,'a verified deadline expiring exactly now does not cover a late tick');

// A fractional worker timeout can arrive four integer ticks after a poll.
c=active_service_config();
s=step(c,null,service_gap_sample(10,'same',false));
o=service_gap_sample(14,'same',true);o.delayed_heartbeat=true;
s=step(c,s,o);
check(!s.holding && !s.trip,'the same verified heartbeat can preserve an unbroken service grant');
o=service_gap_sample(18,'same',false);o.delayed_heartbeat=true;
s=step(c,s,o);
check(s.holding && s.phase=='sensitive' && s.probe_after>18 && s.trip==1,
    'an independent heartbeat cannot reopen an expired service permit');
c=active_service_config();
s=step(c,null,service_gap_sample(10,'same',false));
o=service_gap_sample(14,'same',true);o.network_blocked=true;
s=step(c,s,o);
check(s.holding && s.delay_until==29,'an actual network block keeps the configured recovery delay');

// The watcher survives sleep. Its generation and the kernel lease can both
// be unchanged, even though the worker clock has advanced by two minutes.
c=active_service_config();
s=step(c,null,service_gap_sample(10,'same',false));
o=service_gap_sample(136,'same',true); o.resumed=true;
o.probe=10; o.probe_started=9;
s=step(c,s,o);
check(s.holding && s.delay_until==151 && s.updated_uptime==136 && s.trip==1,
    'resume invalidates pre-sleep evidence even when a service lease remains');
o=service_gap_sample(151,'same',false); o.probe_started=9;
s=step(c,s,o);
check(s.holding && s.stable_since==null,'a request spanning suspend cannot establish recovery');
o=service_gap_sample(152,'same',false);
s=step(c,s,o);
check(!s.holding && s.phase=='sensitive' && s.stable_since==152,
    'a fresh post-resume request restores traffic and starts a new observation');
o=service_gap_sample(155,'same',true); o.resumed=true;
s=step(c,s,o);
check(s.holding && s.stable_since==null && s.delay_until==170,
    'another suspend within one service lease restarts qualification');
let verified_ids={tcp:'/proc/10:20:tcp:1',udp:'/proc/10:20:udp:2',
    dns:'/proc/11:33:tcp:3,/proc/11:33:udp:4,/proc/11:33:udp:5'};
function peer_sample() {
    return {all_up:true,available:true,stamp:'policy',client:'passwall2',tcp:true,udp:true,dns:true,
        required:{tcp:true,udp:true,dns:true},identities:{...verified_ids}};
}
let known_peer=peer_sample();
let single_missing=peer_sample();single_missing.identities.dns='/proc/11:33:tcp:3,/proc/11:33:udp:5';
let partial_peer=peer_sample();partial_peer.dns=false;partial_peer.identities.dns='';
check(listener_sample(known_peer,peer_sample(),'policy')=='same','fresh owner list matches');
check(listener_sample(known_peer,single_missing,'policy')=='partial','one missing UDP row can trigger a fresh read');
check(listener_sample(known_peer,partial_peer,'policy')=='partial','a missing required group needs fresh proof');
check(listener_sample(known_peer,partial_peer,'different')=='changed','another policy cannot confirm old sockets');
check(listener_sample(null,partial_peer,'policy')=='changed','missing prior state cannot confirm a rescan');
let different_peer=peer_sample();different_peer.identities.dns='/proc/11:34:udp:4';
check(listener_sample(known_peer,different_peer,'policy')=='changed','a recycled PID cannot qualify as a missing row');
different_peer.identities.dns='/proc/11:33:udp:40';
check(listener_sample(known_peer,different_peer,'policy')=='changed','inode comparison uses whole identifiers');
different_peer.identities.dns=verified_ids.dns+',/proc/11:33:udp:9';
check(listener_sample(known_peer,different_peer,'policy')=='changed','new sockets remain changes');
different_peer=peer_sample(); different_peer.udp=false; different_peer.identities.udp='';
different_peer.identities.tcp='/proc/10:20:tcp:7';
check(listener_sample(known_peer,different_peer,'policy')=='changed','a concurrent restart prevents resampling');
different_peer=peer_sample();different_peer.required.dns=false;
check(listener_sample(known_peer,different_peer,'policy')=='changed','different requirements cannot confirm a sample');
different_peer=peer_sample();different_peer.available=false;
check(listener_sample(known_peer,different_peer,'policy')=='changed','unavailable services cannot validate a rescan');
different_peer=peer_sample();different_peer.dns=false;
check(listener_sample(known_peer,different_peer,'policy')=='changed','matching identities require fresh positive readiness');
different_peer=peer_sample();different_peer.all_up=false;
check(listener_sample(different_peer,single_missing,'policy')=='changed','an interruption disables resampling');
function confirm_sequence(previous, first, samples, owned, times) {
    let reads = 0, verified = [];
    let config = {stamp:'policy', dns_mode:'dnsmasq', client_profile:{client:'passwall2'}};
    let result = confirm_listeners(previous, first, config, function(mode, profile) {
        check(mode == config.dns_mode && profile == config.client_profile, 'rescan uses current profile');
        check(reads < length(samples), 'unexpected listener read');
        return samples[reads++];
    }, function(owner, inode) {
        push(verified, owner + ':' + inode);
        return owned;
    }, function() { return times && length(times) ? shift(times) : 0; });
    check(reads == length(samples), 'bounded number of fresh observations');
    return {result, verified};
}
let fresh_peer = peer_sample();
let retry = confirm_sequence(known_peer, single_missing, [single_missing, partial_peer, fresh_peer], true);
check(retry.result == fresh_peer && retry.result != known_peer, 'recover only from a new complete observation');
check(join(',', retry.verified) == '/proc/11:33:4,/proc/11:33:3,/proc/11:33:4,/proc/11:33:5',
      'every omitted descriptor is checked against the original PID and start time');
let gone = confirm_sequence(known_peer, partial_peer, [partial_peer], false);
check(gone.result == partial_peer && length(gone.verified) == 1, 'stop at first closed descriptor');
let moved = peer_sample(); moved.identities.udp = '/proc/10:21:udp:2';
check(confirm_sequence(known_peer, moved, [], true).result == moved, 'new identity is never resampled');
check(confirm_sequence(known_peer, single_missing, [single_missing, moved], true).result == single_missing,
      'a restart during confirmation stops further reads');
check(confirm_sequence(known_peer, single_missing, [single_missing], true, [100,250]).result == single_missing,
      'time budget stops additional reads');
check(confirm_sequence(known_peer, single_missing, [single_missing], true, [100,240,251]).result == single_missing,
      'ownership checks consume the same budget');
let unresolved = [];
for (let i = 0; i < 7; i++) push(unresolved, single_missing);
check(confirm_sequence(known_peer, partial_peer, unresolved, true).result == partial_peer,
      'partial observations cannot be merged or accepted on exhaustion');
check(confirm_sequence(known_peer, fresh_peer, [], true).result == fresh_peer, 'stable path needs one read');
check(confirm_sequence(null, single_missing, [], true).result == single_missing, 'no rescan without prior state');
// A supervisor can exit without changing any proxy socket. A successful
// request from the same uptime second cannot authorize the replacement.
let pc=config();pc.trigger_any=false;pc.wait_enabled=false;pc.stable_enabled=false;
let po=observation(501), ps=step(pc,null,po);
po=observation(502);po.process_exit=true;po.probe_started=502;
let previous_trip=ps.trip || 0;
ps=step(pc,ps,po);
check(ps.holding && ps.trip==previous_trip+1 && ps.cause=='services','independent supervisor exit revokes');
let po2=observation(503);
ps=step(pc,ps,po2);
check(ps.holding,'success started in the exit second cannot release');
ps=step(pc,ps,observation(504));
check(!ps.holding,'new probe after exit can release');
pc.trigger_any=true;
let died=observation(505);died.process_exit=true;died.tcp=false;
ps=step(pc,ps,died);
check(ps.holding && ps.cause=='services','process exit survives ordinary recovery');
ps=step(pc,ps,observation(506));
check(ps.holding,'rapid restart still needs verified new probe');
ps=step(pc,ps,observation(507));
check(!ps.holding,'healthy replacement verified');
print(sprintf('PASS %d fast state assertions\n',n));
