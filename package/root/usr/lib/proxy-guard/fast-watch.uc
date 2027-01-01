// Independent of the slow probe lock: process exits must be noticed while
// curl is still waiting. This worker can only renew its own short-lived gate.
import { open, readfile, lstat, rename, unlink } from 'fs';
import { uptime_ms, uptime_seconds } from './uptime.uc';
import { observe_passwall_lock } from './passwall-lock.uc';
import { heartbeat_gap_until, heartbeat_renewal, hold_service_gap, confirm_listeners, step } from './fast-state.uc';
import { poll as poll_log } from './passwall-log.uc';
import { health_gate_remaining, heartbeat_gate_remaining, service_gate_remaining, services, recovery_readiness, dispatch_readiness } from './services.uc';

const native = require('proxy_guard_observe');
let run = '/var/run/proxy-guard';
function read_json(path) {
    try { return json(readfile(path) || ''); } catch (e) { return null; }
}
function publish_file(path,value) {
    let target=path+'.new',info=lstat(target);
    if (info && info.type!='file') return false;
    let f=open(target,'w',0o600);
    if (!f) return false;
    let written=f.write(value),closed=f.close();
    if (written==length(value) && closed && rename(target,path)) return true;
    unlink(target);
    return false;
}
function write(path,value) {
    if (!publish_file(path,value)) die('Cannot publish fast protection state');
}
function event(s, c) {
    if (!s.notice) return;
    let monitor = c.mode == 'monitor';
    let messages = {
        boot_wait: '开机保护等待代理客户端已配置的服务运行',
        boot_ready: '代理客户端已配置的服务均已运行，开始开机保护等待',
        blocked: s.cause == 'services' ? '代理客户端所需的服务中断或重启，等待恢复' :
            s.cause == 'log' ? (monitor ? '代理客户端的服务或规则正在变更，等待恢复' :
                '代理客户端日志显示服务或规则正在变更，已阻断并等待恢复') :
            s.cause == 'watchdog' ? '快速检查进程曾中断，重新确认稳定状态' :
            s.cause == 'worker' ? '网络检测状态已过期，重新等待并确认稳定状态' : '检测到服务或代理中断，重新等待并确认稳定状态',
        sensitive: '等待结束，开始验证代理是否恢复',
        log_ready: s.log_watch && s.log_watch.verifying ? '代理日志存在缺口，已核验本机服务、监听和转发规则，开始联网复核' :
            '代理客户端本轮运行完成且已配置服务正常，直接验证恢复，不叠加故障等待',
        restored: c.stable_enabled ? '代理验证通过，开始加强监测' : '代理检测正常',
        schedule_sensitive: c.stable_enabled ? '定时断网结束，开始加强监测' : '定时断网结束',
        permit_expired: monitor ? '正在重新验证代理连接' : '放行已到期，验证代理期间阻断外网',
        normal: c.stable_enabled ? '加强监测结束，恢复常规检测' : '恢复常规检测'
    };
    let message = messages[s.notice];
    let source = s.notice == 'blocked' && s.cause == 'log' && s.log_watch;
    let labels = {restart:'收到服务重启请求',rules_removed:'代理规则已删除',
        sets_cleared:'规则集合已清空',stopped:'代理程序已停止',rules_loading:'正在加载代理规则',
        start_failed:'代理启动失败',gap:'日志记录存在读取缺口'};
    if (source && labels[source.trigger_event]) {
        message += '：' + labels[source.trigger_event];
        if (source.trigger_time != null) {
            let d = localtime(source.trigger_time);
            message += sprintf(' [%04d-%02d-%02d %02d:%02d:%02d]',d.year,d.mon,d.mday,d.hour,d.min,d.sec);
        }
    }
    if (monitor) message += '（仅监测，未阻断）';
    let warning=run+'/log-warning-fast-events.json';
    let level=(s.notice=='blocked' || s.notice=='permit_expired') && c.mode=='guard' ? 'error' : 'info';
    let uptime=uptime_ms()/1000;
    let line=sprintf('%J\n', {time:time(),recorded_uptime:uptime ? +uptime : null,level,event:'fast_'+s.notice,message,
        incident:s.episode,stage:s.notice,
        passwall_event:source && source.trigger_event,passwall_time:source && source.trigger_time});
    if (native.append('fast-events',line,c.log_kib*1024)) unlink(warning);
    else {
        publish_file(warning,sprintf('%J\n',{source:'fast-events',operation:'append',time:time()}));
        system(['logger','-t','proxy-guard','-p','daemon.warning','Proxy Guard fast protection log I/O failed']);
    }
    system(['logger', '-t', 'proxy-guard', '-p', level == 'error' ? 'daemon.err' : 'daemon.notice', '--', message]);
}

let lock = open('/var/lock/proxy-guard-fast.lock', 'a', 0o600);
if (!lock) die('Cannot open fast protection lock');
let firewall_lock = open('/var/run/fw4.lock', 'a', 0o600);
if (!firewall_lock) die('Cannot open system firewall lock');
let state = read_json(run + '/fast.json');
let log_cursor = state && state.log_cursor;
let boot_id = trim(readfile('/proc/sys/kernel/random/boot_id') || '');
let generation = trim(readfile('/proc/sys/kernel/random/uuid') || '');
if (!length(generation)) die('Cannot identify fast protection generation');
function monotonic_ms() {
    let t = clock(true);
    return t[0] * 1000 + int(t[1] / 1000000);
}

// Bound the sleep offset on both sides of the uptime read. A busy scheduler
// can widen the bounds, but cannot by itself cause a resume notification.
let sleep_upper;
function resumed_at(boot_ms) {
    return sleep_upper!=null && boot_ms-monotonic_ms()>sleep_upper+1000;
}

function verify_heartbeat_renewal(c, snapshot, previous, control) {
    // The independent heartbeat can have committed again while the main
    // worker still publishes the previous sample. Only resolve this at expiry.
    if (!state || state.holding || state.stamp!=c.stamp || state.generation!=generation ||
        (snapshot.phase!='healthy' && !(snapshot.phase=='recovering' &&
            (snapshot.passwall_path_pending || snapshot.passwall_probe_after!=null))) ||
        snapshot.control_generation!=control ||
        c.heartbeat_raw_stamp==null || c.policy_epoch==null || c.policy_instance==null ||
        readfile(run+'/recovery-hold.json')!=null)
        return null;

    let expected={stamp:c.stamp,raw_stamp:c.heartbeat_raw_stamp,boot:boot_id,
        control,epoch:c.policy_epoch,instance:c.policy_instance,trip:state.trip,generation};
    let sample=read_json(run+'/heartbeat.json');
    let renewed=heartbeat_renewal(previous,sample,expected,uptime_ms()/1000.0);
    if (!renewed || !firewall_lock.lock('sn')) return null;

    let verified=null;
    try {
        let policy=read_json(run+'/firewall.json');
        if (policy && policy.stamp==c.stamp && policy.epoch==c.policy_epoch &&
            policy.instance==c.policy_instance && readfile(run+'/update-guard.active')==null &&
            control==trim(readfile(run+'/control-generation') || 'initial') &&
            readfile(run+'/stopped')==null && readfile(run+'/removing')==null &&
            readfile(run+'/recovery-hold.json')==null) {
            let sampled=uptime_ms()/1000.0;
            let remaining=heartbeat_gate_remaining(c.interfaces);
            let current=read_json(run+'/heartbeat.json');
            if (remaining!=null && current && current.checked_uptime==sample.checked_uptime)
                verified=heartbeat_renewal(previous,current,expected,uptime_ms()/1000.0,sampled+remaining);
        }
    } catch (e) {}
    firewall_lock.lock('u');
    return verified;
};

let cleared_stamp,gate_until=0,gate_epoch,clock_offset,clock_revoke;
// Resolve only a delayed, previously open tick. The last successful write by
// this process and the kernel must both still cover every protected interface.
function verify_service_gap(c,snapshot,control,epoch,observed) {
    let hb=snapshot.heartbeat;
    let late_mirror=state && state.phase=='normal' && c.native_hb && c.native_session &&
        snapshot.phase=='healthy' && !snapshot.blocked && observed.probe_ok &&
        (snapshot.probe_waiting=='fast_missing' || snapshot.probe_waiting=='heartbeat' ||
         snapshot.probe_waiting=='interval') && observed.up-snapshot.updated_uptime<=4 &&
        hb && hb.enabled && hb.stale===true && hb.phase=='waiting' && hb.allowed===false;
    if (!state || state.holding || state.generation!=generation || state.stamp!=c.stamp ||
        state.updated_uptime==null || (!late_mirror && observed.up-state.updated_uptime<=4) ||
        c.mode!='guard' || c.services_watch==false || observed.stale || clock_revoke ||
        (!observed.network_healthy && !late_mirror) || observed.remote_ok==false ||
        snapshot.passwall_path_pending || snapshot.passwall_probe_after!=null ||
        (c.passwall_path && !observed.same_binding) || snapshot.control_generation!=control ||
        c.policy_epoch==null || c.policy_instance==null || gate_epoch!=epoch ||
        state.gate_ok!=true || !state.lease_write || state.lease_write.result!='applied' ||
        observed.resumed || (!late_mirror && gate_until<=uptime_ms()) || !firewall_lock.lock('sn')) return null;
    let until=null;
    try {
        let policy=read_json(run+'/firewall.json');
        if (policy && policy.stamp==c.stamp && policy.epoch==c.policy_epoch &&
            policy.instance==c.policy_instance && readfile(run+'/update-guard.active')==null &&
            readfile(run+'/stopped')==null && readfile(run+'/removing')==null &&
            readfile(run+'/recovery-hold.json')==null &&
            trim(readfile(run+'/control-generation') || 'initial')==control) {
            let at=uptime_ms(), remaining=service_gate_remaining(c.interfaces);
            let end=remaining!=null ? min(gate_until,at+remaining*1000) : 0;
            if (late_mirror) {
                // Resolve the stale worker mirror independently of the service
                // lease. An expired service lease still requires a new probe.
                let healthy=health_gate_remaining(c.interfaces);
                let official=heartbeat_gate_remaining(c.interfaces);
                let latest=read_json(run+'/heartbeat.json');
                let expected={stamp:c.stamp,raw_stamp:c.heartbeat_raw_stamp,boot:boot_id,
                    control,epoch:c.policy_epoch,instance:c.policy_instance,trip:state.trip,
                    generation,session:c.native_session};
                let expires=healthy>0 && official>0 && c.heartbeat_raw_stamp!=null &&
                    snapshot.native_session===c.native_session && native.session(true)===c.native_session
                    ? heartbeat_gap_until(latest,expected,uptime_ms()/1000.0,
                        at/1000.0+min(healthy,official)) : null;
                if (expires!=null) {
                    if (end>uptime_ms()) until=min(expires,end/1000.0);
                    observed.delayed_heartbeat=true;
                    observed.network_blocked=false;
                    observed.network_healthy=true;
                    observed.heartbeat_probe=latest.checked_uptime;
                    observed.heartbeat_allowed=true;
                    observed.heartbeat_ok=true;
                    observed.heartbeat_expiry=expires;
                }
            } else if (end>uptime_ms()) until=end/1000.0;
        }
    } catch (e) {}
    firewall_lock.lock('u');
    return until;
};

let clock_path=run+'/clock-epoch';
// A sleep manager can bracket its own request, or the init command can
// perform the whole transition under the watcher lock. Raw sysfs writes
// outside either path still rely on the realtime expiry below.
if (length(ARGV)) {
    let action=ARGV[0], managed=action=='suspend', power='/sys/power/state';
    let target=length(ARGV)==2 ? ARGV[1] : 'mem';
    if (managed) {
        if (length(ARGV)>2 || index(['mem','standby','freeze'],target)<0) exit(2);
        if (index(split(trim(readfile(power) || ''),/\s+/),target)<0) exit(1);
    }
    else if (length(ARGV)!=1 || (action!='prepare-sleep' && action!='post-resume')) exit(2);
    // An inactive plugin must not veto system sleep on a busy firewall lock.
    if (action=='prepare-sleep' && !lstat(run+'/firewall.json')) {
        let current=read_json(run+'/status.json');
        if (!current || !current.enabled || current.mode=='monitor') exit(0);
    }
    let deadline=monotonic_ms()+2000;
    for (let handle in (action=='post-resume' ? [lock] : [lock,firewall_lock])) {
        while (!handle.lock('xn')) {
            if (monotonic_ms()>=deadline) exit(75);
            sleep(20);
        }
    }
    let record=readfile(clock_path) || '';
    if (action=='post-resume') {
        // Also release a cancelled sleep through the same fresh-proof path.
        if (match(record,/^pending:sleep:/))
            write(clock_path,'pending:wake:'+generation);
        exit(0);
    }
    let snap=read_json(run+'/status.json'), policy=read_json(run+'/firewall.json');
    if (match(record,/^pending:sleep:/)) exit(75);
    if (lstat(run+'/stopped') || lstat(run+'/removing') ||
        !snap || !snap.enabled || !snap.fast_config || !snap.fast_config.resume_guard ||
        snap.control_generation!=trim(readfile(run+'/control-generation') || 'initial') ||
        !policy || policy.stamp!=snap.config_stamp || policy.epoch!=snap.fast_config.policy_epoch ||
        policy.instance!=snap.fast_config.policy_instance) exit(1);
    // Drain previous updates, close the kernel gate, then keep the watcher
    // from refreshing it even if the caller takes several seconds to sleep.
    if (system(['nft','flush','set','inet','proxy_guard','resume_times'])!=0) exit(1);
    if (managed) {
        // Arm revalidation before the blocking write. Only this watcher can
        // reopen resume_times, and it cannot consume the marker until we exit.
        // A refused or interrupted sleep thus takes the same path as a wake.
        write(clock_path,'pending:wake:'+generation);
        firewall_lock.lock('u');
        let device=open(power,'w');
        if (!device) exit(1);
        let request=target+'\n';
        // Older ucode fs modules invert the return value of flush(). An
        // empty flush on this stream gives the success value for either ABI.
        let success=device.flush();
        let sent=device.write(request)==length(request) && device.flush()===success;
        let closed=device.close();
        exit(sent && closed ? 0 : 1);
    }
    let before=monotonic_ms();
    write(clock_path,'pending:sleep:'+(uptime_ms()-before)+':'+generation);
    exit(0);
}
let ready_since=0,checked_rules=0,log_context,log_readiness;
let nikki_checked,nikki_stamp,nikki_ready;
let pw_config, pw_lock, last_binding;
function passwall_changing(client) {
    let s=lstat('/etc/config/'+client);
    let gen=s && join(':',[client,s.inode,s.size,s.mtime,s.ctime]);
    let changed=!gen || pw_config!=null && pw_config!=gen;
    pw_config=gen;
    pw_lock=observe_passwall_lock(pw_lock,'/var/lock/'+client+'.lock');
    return changed || (pw_lock && pw_lock.active);
}
// S3 can stop nft timeout clocks while packet processing resumes ahead of us.
// Bound the old permission in realtime. A new watcher or a missed window must
// drain older health writers and invalidate their proofs before reopening it.
let resume_window=3;
let resume_until=0;
function watch_clock(c,snapshot,up,control,resumed,wall) {
    if (!c || c.mode!='guard' || !snapshot.enabled) {
        clock_offset=null;clock_revoke=null;resume_until=0;return;
    }
    // A restart must finish a published revocation before a new proof can commit.
    if (clock_revoke==null) {
        let record=readfile(clock_path);
        clock_revoke=record && substr(record,0,8)=='pending:' ? record : false;
    }
    if (c.clock_watch) {
        let offset=wall-up;
        let delta=clock_offset==null ? 0 : offset-clock_offset;
        if (!clock_revoke && (resumed || delta>2 || delta< -2 ||
            (c.resume_guard && wall>=resume_until))) {
            let epoch=generation+':'+monotonic_ms();
            if (c.resume_guard) epoch='resume:'+uptime_ms()+':'+epoch;
            clock_revoke='pending:'+epoch;
            write(clock_path,clock_revoke);
        }
        clock_offset=offset;
    } else clock_offset=null;

    if (!c.resume_guard) resume_until=0;
    if (!clock_revoke && (!c.resume_guard || wall+resume_window<=resume_until)) return;
    if (!firewall_lock.lock(clock_revoke ? 'xn' : 'sn')) return;
    let policy=c.resume_guard && read_json(run+'/firewall.json');
    if (clock_revoke && readfile(clock_path)!=clock_revoke) clock_revoke=null;
    else if (control==trim(readfile(run+'/control-generation') || 'initial') &&
             (!c.resume_guard || (policy && policy.stamp==snapshot.config_stamp &&
                 policy.epoch==c.policy_epoch && policy.instance==c.policy_instance)) &&
             readfile(run+'/stopped')==null && readfile(run+'/removing')==null) {
        let path=run+'/clock-transaction.nft';
        let script=clock_revoke ? 'flush set inet proxy_guard healthy_ifaces\n' : '';
        if (c.resume_guard)
            script+='flush set inet proxy_guard resume_times\n'+
                sprintf('add element inet proxy_guard resume_times { %d-%d }\n',wall,wall+resume_window);
        write(path,script);
        if (system(['nft','-f',path])==0) {
            if (c.resume_guard) resume_until=wall+resume_window;
            if (clock_revoke) {
                // Publish readiness while still exclusive, after all older writes drained.
                write(clock_path,substr(clock_revoke,8));
                clock_revoke=false;
            }
        }
        unlink(path);
    }
    firewall_lock.lock('u');
}
// Runs even when service monitoring is off. A crashed (or stopped) core
// cannot retain its last grant while procd is starting a new one. A blocked
// fw4 lock is retried on the next pass and kernel TTLs remain a backstop.
let revoked_session;
function watch_native(c,snapshot,control) {
    if (!c || !snapshot.enabled || c.mode!='guard' || !c.native_session) {
        revoked_session=null; return;
    }
    if (c.native_session==revoked_session || native.session(c.native_hb)==c.native_session) return;
    if (!firewall_lock.lock('xn')) return;
    let current=read_json(run+'/status.json'), policy=read_json(run+'/firewall.json');
    if (current && current.native_session==c.native_session && policy &&
        policy.stamp==snapshot.config_stamp && current.config_stamp==policy.stamp &&
        policy.epoch==c.policy_epoch && policy.instance==c.policy_instance &&
        control==snapshot.control_generation && control==trim(readfile(run+'/control-generation') || 'initial') &&
        readfile(run+'/stopped')==null && readfile(run+'/removing')==null) {
        let id=trim(readfile('/proc/sys/kernel/random/uuid') || '');
        if (length(id)==36) write(run+'/native-loss',id);
        let path=run+'/native-revoke.nft';
        write(path,'flush set inet proxy_guard healthy_ifaces\n'+
            (c.native_hb ? 'flush set inet proxy_guard heartbeat_ifaces\n' : ''));
        if (system(['nft','-f',path])==0) revoked_session=c.native_session;
        unlink(path);
    }
    firewall_lock.lock('u');
}
// Process and TUN notifications can withdraw access only.
// Consume a wake before slower listener, log or forwarding-rule checks.
let pending_exit=0, watch_key, watch_error=0;
function exit_trip(bits,c) {
    // A separate client supervisor is independent of the service threshold.
    // In "all" mode a core exit wakes the existing all-services check.
    return !!((bits & 2) || ((bits & 5) && (c.trigger_any || (state && state.phase!='normal'))));
}
function revoke_exit(c,snapshot,control,epoch) {
    if (c.mode!='guard' || snapshot.control_generation!=control || !firewall_lock.lock('sn')) return false;
    let done=false;
    try {
        let policy=read_json(run+'/firewall.json');
        if (policy && policy.stamp==c.stamp && policy.epoch==c.policy_epoch &&
            policy.instance==c.policy_instance && control==trim(readfile(run+'/control-generation') || 'initial') &&
            readfile(run+'/stopped')==null && readfile(run+'/removing')==null &&
            readfile(run+'/update-guard.active')==null)
            done=native.service_revoke();
    } catch (e) {}
    firewall_lock.lock('u');
    if (done) { gate_until=0;cleared_stamp=epoch; }
    return done;
}
if (!native.activate()) die('Cannot signal observer readiness');
while (readfile(run+'/removing') == null && readfile(run+'/stopped') == null) {
    if (!lock.lock('xn')) { sleep(100); continue; }
    let started = monotonic_ms();
    let control = trim(readfile(run + '/control-generation') || 'initial');
    let snapshot = read_json(run + '/status.json');
    let c = snapshot && snapshot.fast_config;
    // A sleep inside this tick must never give pre-sleep evidence a new deadline.
    let wall=time(), before=monotonic_ms(), boot_ms=uptime_ms(), up=int(boot_ms/1000);
    let resumed=resumed_at(boot_ms);
    sleep_upper=boot_ms-before;
    if (c && c.resume_guard) {
        let record=readfile(clock_path) || '';
        let prepared=match(record,/^pending:sleep:(-?[0-9]+):/);
        if (prepared && boot_ms-monotonic_ms()<=int(prepared[1])+50) {
            lock.lock('u');sleep(100);continue;
        }
        if (prepared || match(record,/^pending:wake:/)) {
            // Consume the notification only by publishing a fresh epoch.
            resumed=true;clock_revoke=false;
        }
    }
    let retry = false;
    watch_native(c,snapshot,control);
    watch_clock(c,snapshot,up,control,resumed,wall);
    if (!c || !c.enabled || !snapshot.enabled) {
        if (watch_key) native.pid_bind(null,null,null);
        pending_exit=0;watch_key=null;watch_error=0;
        state=null;cleared_stamp=null;gate_until=0;gate_epoch=null;pw_config=null;pw_lock=null;last_binding=null;
        log_cursor=null;ready_since=0;log_context=null;log_readiness=null;
        unlink(run + '/fast.json'); unlink(run + '/fast-poll');
    }
    else {
        c.stamp = snapshot.config_stamp;
        let config_client=c.client_profile && c.client_profile.client || 'passwall';
        let epoch=join(':',[c.stamp,c.policy_epoch || '',c.policy_instance,control]);
        let key=c.services_watch!=false ? join(':',[control,c.mode,config_client]) : null;
        let exits=pending_exit | native.pid_wait(0);
        pending_exit=0;
        if (!key || watch_key!=key) { native.pid_bind(null,null,null);exits=0; }
        watch_key=key;
        let early=exit_trip(exits,c) && revoke_exit(c,snapshot,control,epoch);
        let observed = c.services_watch == false ? {tcp:true,udp:true,dns:true,identities:{}} : services(c.dns_mode,c.client_profile);
        observed=confirm_listeners(state,observed,c,services,native.socket_owner,monotonic_ms);
        let ids=observed.identities || {};
        let watch=native.pid_bind(key ? config_client : null,ids.tcp,ids.udp);
        exits |= watch.exits;
        if (!early && exit_trip(exits,c)) early=revoke_exit(c,snapshot,control,epoch);
        if (c.log_watch) {
            let client=c.client_profile && c.client_profile.client || 'passwall';
            let path=c.client_profile && c.client_profile.log_path || '/tmp/log/passwall.log';
            if (!log_cursor || log_cursor.client!=client || log_cursor.path!=path || up-log_cursor.checked_uptime>=c.log_interval) {
                // Sample both clocks at the journal read. A slow firewall or service
                // check between samples can look like a rollback on the next poll.
                log_cursor=poll_log(log_cursor,time(),uptime_seconds(),boot_id,path,client);
            }
            observed.log=log_cursor;
            let ready=observed.available!=false, identities=observed.identities || {};
            for (let name in ['tcp','udp','dns'])
                if ((!observed.required || observed.required[name]!=false) && !observed[name]) ready=false;
            if (log_cursor.pending && log_cursor.gap_since!=null) {
                let context=join(':',[c.stamp,client,path,log_cursor.trip,log_cursor.interruption || 0,log_cursor.gap_since,c.socks_port,
                    identities.tcp || '',identities.udp || '',identities.dns || '']);
                if (log_context!=context) {
                    ready_since=0;checked_rules=0;log_readiness=null;log_context=context;
                }
                if (ready && up-log_cursor.gap_since>=max(15,2*c.log_interval)) {
                    if (!ready_since) { ready_since=up;log_readiness='stabilizing'; }
                    if (up-ready_since>=2 && up-checked_rules>=2) {
                        checked_rules=up;log_readiness=recovery_readiness(c.client_profile,c.socks_port,c.interfaces);
                    }
                    observed.log_recovery_ready=log_readiness=='ready';
                } else {
                    ready_since=0;
                    log_readiness=ready ? 'waiting_for_completion' : 'services_unverified';
                }
            } else {
                ready_since=0;log_context=null;log_readiness=null;
                // A standalone Nikki core never announces transparent takeover.
                if (log_cursor.pending && client=='nikki' && c.client_profile.core_only && c.mode=='guard')
                    log_readiness='forwarding_unsupported';
            }
        }
        else { log_cursor=null;ready_since=0;log_context=null;log_readiness=null; }
        if (c.mode=='guard' && c.client_profile && c.client_profile.client=='nikki' && !c.client_profile.core_only) {
            if (resumed || nikki_stamp!=c.stamp || nikki_checked==null || up-nikki_checked>=3) {
                nikki_ready=dispatch_readiness(c.client_profile,c.interfaces);
                nikki_stamp=c.stamp;nikki_checked=up;
            }
            if (nikki_ready!='ready') { observed.remote_ok=false;observed.error=nikki_ready; }
        } else nikki_stamp=null;
        if (c.passwall_path && passwall_changing(substr(c.passwall_path,0,4)=='pw2-'?'passwall2':'passwall')) {
            observed.remote_ok=false; observed.manual_block=true;
        } else if (!c.passwall_path) { pw_config=null;pw_lock=null; }
        observed.wall = time();
        observed.generation = generation;
        observed.up = up;
        observed.resumed = resumed;
        observed.probe = snapshot.last_probe || 0;
        observed.probe_started = snapshot.probe_started || 0;
        observed.probe_ok = snapshot.last_probe_ok == true;
        observed.probe_inconclusive = snapshot.last_probe_inconclusive == true;
        let heartbeat = snapshot.heartbeat && snapshot.heartbeat.enabled ? snapshot.heartbeat : null;
        if (c.mode=='guard' && heartbeat && heartbeat.allowed==true && heartbeat.expires_uptime!=null &&
            up>=heartbeat.expires_uptime && !clock_revoke)
            heartbeat=verify_heartbeat_renewal(c,snapshot,heartbeat,control) || heartbeat;
        observed.heartbeat_probe = heartbeat && heartbeat.checked_uptime || 0;
        observed.heartbeat_ok = heartbeat && heartbeat.last_ok == true;
        observed.heartbeat_inconclusive=heartbeat && heartbeat.inconclusive==true;
        observed.heartbeat_allowed = !heartbeat || heartbeat.allowed == true;
        if (c.mode=='guard' && heartbeat && heartbeat.expires_uptime!=null &&
            (heartbeat.revoked_at==null || heartbeat.revoked_at<heartbeat.last_success_uptime ||
             heartbeat.revoked_at>=heartbeat.expires_uptime)) {
            observed.heartbeat_expiry=heartbeat.expires_uptime;
            if (up>=observed.heartbeat_expiry) observed.heartbeat_allowed=false;
        }
        observed.network_blocked = snapshot.phase == 'blocked' || !observed.heartbeat_allowed;
        observed.network_healthy = snapshot.phase == 'healthy' && observed.heartbeat_allowed;
        observed.schedule_release = snapshot.schedule_release || 0;
        let stale = readfile(run + '/recovery-hold.json') != null || snapshot.updated_uptime == null || up - snapshot.updated_uptime > c.probe_freshness;
        observed.stale = stale;
        // Effective firewall policy also tracks transient ports and bridge state.
        // Correlate successive observations only within this watcher and activation.
        let binding=c.passwall_path && c.client_raw_stamp!=null && snapshot.control_generation==control
            ? {settings:c.client_raw_stamp, control:control, path:c.passwall_path} : null;
        observed.same_binding=binding && last_binding && binding.settings==last_binding.settings &&
            binding.control==last_binding.control && binding.path==last_binding.path;
        last_binding=binding;
        exits |= native.pid_wait(0);
        observed.process_exit=exit_trip(exits,c);
        observed.service_gate_until=observed.process_exit ? null : verify_service_gap(c,snapshot,control,epoch,observed);
        state=step(c,state,observed);
        state.pid_watch=watch;
        if (exits & 4) state.last_tunnel_down={uptime_ms:uptime_ms()};
        if (exits & 3) state.last_process_exit={uptime_ms:uptime_ms(),core:!!(exits & 1),manager:!!(exits & 2)};
        if (early) {
            state.gate_ok=true;state.gate_busy=false;
            state.lease_write={checked_at:time(),result:'revoked',revocation:true,source:(exits & 4) ? 'tunnel' : (exits & 8) ? 'exiting' : 'pidfd'};
        }
        state.passwall_lock=pw_lock;
        state.stable_since_uptime=state.phase=='sensitive' && !state.holding ? state.stable_since : null;
        if (state.episode && state.episode.completed_uptime==null && state.episode.started_boottime==null)
            state.episode.started_boottime=state.episode.started_uptime;
        if (state.notice=='restored' && observed.log_recovery_ready && log_cursor) {
            log_cursor.pending=false;log_cursor.gap_since=null;
            log_cursor.kind='verified_after_gap';
        }
        state.log_cursor=log_cursor;
        state.log_watch = {enabled:c.log_watch == true, available:log_cursor && log_cursor.available == true,
            pending:state.log_pending, event:log_cursor && log_cursor.kind,
            verifying:observed.log_recovery_ready==true, readiness:log_readiness,
            event_time:log_cursor && log_cursor.event_time, observed_at:log_cursor && log_cursor.observed_at,
            trigger_event:log_cursor && log_cursor.trigger_kind,trigger_time:log_cursor && log_cursor.trigger_time,
            checked_at:log_cursor && log_cursor.checked_at, clock_error:log_cursor && log_cursor.clock_error == true,
            interval:c.log_interval};
        if (stale) state.holding = true;
        // A path audit independently closes this gate until a new network
        // result qualifies the verified rules, without inventing a service fault.
        let allow = !state.holding && !snapshot.passwall_path_pending && snapshot.passwall_probe_after==null;
        if (epoch!=gate_epoch) {
            gate_epoch=epoch;gate_until=0;
            if (!early) { state.gate_ok=null;state.lease_write=null; }
        }
        state.gate_pending=null;
        let lease_seconds=c.service_lease_seconds || 4;
        let lease_ms=lease_seconds*1000;
        // A tick just before half-life would otherwise cost another full
        // poll. Reserve one lock retry budget without extending any permit.
        let reserve=c.passwall_path ? 320 : 0;
        let refresh=allow && (observed.service_gate_until!=null || gate_until-uptime_ms()<=lease_ms/2+reserve);
        let revoke=!allow && cleared_stamp!=epoch;
        if (c.mode=='guard' && c.services_watch!=false && (refresh || revoke)) {
            // Publish the pending intent before any grant. The outcome of
            // the previous attempt remains available until this one ends.
            state.gate_pending=allow ? 'renew' : 'revoke';
            state.gate_busy=false;
            write(run+'/fast.json',sprintf('%J\n',state));
            let attempt=monotonic_ms();
            // Only the service gate is ours. A shared lock excludes fw4 and
            // policy replacements while allowing the independent heartbeat.
            // Retry short exclusive operations without extending the lease.
            let deadline = attempt + 320;
            let acquired = firewall_lock.lock('sn');
            while (!acquired && monotonic_ms() < deadline) {
                sleep(20);
                acquired = firewall_lock.lock('sn');
            }
            let lock_wait=monotonic_ms()-attempt;
            let result=acquired ? 'policy_changed' : 'busy';
            state.gate_ok = false;
            state.gate_busy = !acquired;
            retry = !acquired;
            if (acquired) {
                let policy = read_json(run + '/firewall.json');
                if (policy && policy.stamp==c.stamp && policy.epoch==c.policy_epoch &&
                    (observed.service_gate_until==null || policy.instance==c.policy_instance) && snapshot.control_generation==control &&
                    control == trim(readfile(run + '/control-generation') || 'initial') &&
                    readfile(run + '/stopped') == null && readfile(run + '/removing') == null &&
                    readfile(run + '/update-guard.active') == null) {
                    let checked=uptime_ms();
                    if (allow && (readfile(run + '/recovery-hold.json') != null || resumed_at(checked) ||
                        int(checked/1000) - snapshot.updated_uptime > c.probe_freshness)) {
                        if (observed.service_gate_until!=null) hold_service_gap(state,int(checked/1000),observed.probe);
                        allow = false;
                        state.holding = true;
                    }
                    // A process can exit while fw4 holds the lock. Never
                    // renew from the observation that preceded that exit.
                    if (allow) pending_exit |= native.pid_wait(0);
                    if (allow && exit_trip(pending_exit,c)) {
                        hold_service_gap(state,uptime_seconds(),observed.probe);
                        allow=false;
                    }
                    let continuous=allow && observed.service_gate_until!=null;
                    if (continuous && checked>=observed.service_gate_until*1000) {
                        hold_service_gap(state,int(checked/1000),observed.probe);
                        allow=false;continuous=false;
                    }
                    // The native batch requires every old key when renewing a
                    // continuous grant. A missing key aborts the whole update.
                    let at=uptime_ms();
                    if (allow) {
                        state.gate_ok=native.service_permit(c.interfaces,lease_seconds,!!continuous,!!c.trigger_any,policy.instance);
                    } else if (native.service_revoke()) {
                        state.gate_ok=true;
                    } else {
                        write(run+'/fast-transaction.nft','flush set inet proxy_guard service_ifaces\n');
                        state.gate_ok=system(['nft','-f',run+'/fast-transaction.nft'])==0;
                    }
                    if (continuous && !state.gate_ok) {
                        hold_service_gap(state,uptime_seconds(),observed.probe);
                        allow=false;
                        write(run+'/fast-transaction.nft','flush set inet proxy_guard service_ifaces\n');
                        state.gate_ok=system(['nft','-f',run+'/fast-transaction.nft'])==0;
                        gate_until=0;
                    }
                    result=state.gate_ok ? (allow ? 'applied' : 'revoked') : 'failed';
                    if (state.gate_ok) gate_until=allow ? at+lease_ms : 0;
                    unlink(run+'/fast-transaction.nft');
                }
                firewall_lock.lock('u');
            }
            // A busy or replaced table must not turn the next ordinary tick
            // into an unconditional grant using pre-gap network evidence.
            if (observed.service_gate_until!=null && !state.gate_ok && !state.holding) {
                hold_service_gap(state,uptime_seconds(),observed.probe);
                allow=false; gate_until=0;
            }
            state.gate_pending=null;
            state.lease_write={checked_at:time(),result,lock_wait_ms:lock_wait,
                attempt_ms:monotonic_ms()-attempt,revocation:!allow};
            cleared_stamp=!allow && state.gate_ok ? epoch : null;
        }
        else if (c.mode != 'guard' || c.services_watch == false) cleared_stamp = null;
        if (watch.error && watch.error!=watch_error)
            system(['logger','-t','proxy-guard','-p','daemon.warning','pidfd unavailable (errno '+watch.error+'), keeping periodic service checks']);
        watch_error=watch.error;
        try { event(state,c); }
        catch (e) {
            try {
                publish_file(run+'/log-warning-fast-events.json',
                    sprintf('%J\n',{source:'fast-events',operation:'append',time:time()}));
                system(['logger','-t','proxy-guard','-p','daemon.warning','Proxy Guard fast protection log I/O failed']);
            } catch (warning_error) {}
        }
        write(run + '/fast.json', sprintf('%J\n', state));
        if (state.phase != 'normal' || (snapshot.schedule && snapshot.schedule.active)) { if (readfile(run + '/fast-poll') == null) write(run + '/fast-poll', '1\n'); }
        else unlink(run + '/fast-poll');
    }
    lock.lock('u');
    let delay=retry ? 180 : max(100, started + 1000 - monotonic_ms());
    if (pending_exit) continue;
    if (watch_key) pending_exit=native.pid_wait(delay);
    else sleep(delay);
}
