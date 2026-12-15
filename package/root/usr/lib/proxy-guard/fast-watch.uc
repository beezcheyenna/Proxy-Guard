// Independent of the slow probe lock: process exits must be noticed while
// curl is still waiting. Its ordinary service permit is short-lived; the
// opt-in bounded hold can also open the dedicated probe-gate bypass.
import { open, readfile, lstat, rename, unlink } from 'fs';
import { observe_passwall_lock } from './passwall-lock.uc';
import { gate_script, heartbeat_renewal, hold_service_gap, step } from './fast-state.uc';
import { poll as poll_log } from './passwall-log.uc';
import { heartbeat_gate_remaining, service_gate_remaining, services, recovery_readiness } from './services.uc';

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
    let messages = {
        boot_wait: '开机保护等待代理客户端已配置的服务运行',
        boot_ready: '代理客户端已配置的服务均已运行，开始开机保护等待',
        blocked: s.cause == 'services' ? '代理客户端的必需服务中断或重启，已触发快速保护' :
            s.cause == 'log' ? '代理客户端日志显示服务或规则正在变更，已阻断并等待恢复' :
            s.cause == 'watchdog' ? '快速检查进程曾中断，重新确认稳定状态' :
            s.cause == 'worker' ? '网络检测状态已过期，重新等待并确认稳定状态' : '检测到服务或代理中断，重新等待并确认稳定状态',
        sensitive: '快速保护等待结束，开始敏感检测',
        log_ready: s.log_watch && s.log_watch.verifying ? '代理日志存在缺口，已核验本机服务、监听和转发规则，开始联网复核' :
            '代理客户端本轮运行完成且已配置服务正常，直接验证恢复，不叠加故障等待',
        restored: '代理验证通过，进入敏感观察',
        schedule_sensitive: '定时保护结束，直接进入敏感观察',
        permit_expired: '健康许可已过期，外网已阻断，重新确认代理状态',
        normal: '快速保护观察结束，已恢复日常检测频率'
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
    if (c.mode == 'monitor') message += '（仅监测，未阻断）';
    let path=run+'/fast-events.jsonl', warning=run+'/log-warning-fast-events.json';
    let level=(s.notice=='blocked' || s.notice=='permit_expired') && c.mode=='guard' ? 'error' : 'info';
    let line=sprintf('%J\n', {time:time(),level,event:'fast_'+s.notice,message,
        incident:s.episode,stage:s.notice,
        passwall_event:source && source.trigger_event,passwall_time:source && source.trigger_time});
    let info=lstat(path);
    let rotated=!info || info.type=='file' &&
        (info.size+length(line)<=c.log_kib*1024 || rename(path,path+'.1'));
    let f=rotated && open(path,'a',0o600);
    let written=f && f.write(line), closed=f && f.close();
    if (written==length(line) && closed) unlink(warning);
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

// Translate a confirmed watchdog start to the /proc/uptime timebase used by
// Lua status reads. The projection is captured once for each timer.
function display_start(since) {
    let sample=match(readfile('/proc/uptime') || '', /^([0-9]+)[.]([0-9][0-9])/);
    if (!sample || (type(since)!='int' && type(since)!='double')) return null;
    let up=int(sample[1], 10)+int(sample[2], 10)/100.0;
    let started=up-(monotonic_ms()/1000.0-since);
    return started>=0 ? started : null;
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
    let renewed=heartbeat_renewal(previous,sample,expected,monotonic_ms()/1000);
    if (!renewed || !firewall_lock.lock('sn')) return null;

    let verified=null;
    try {
        let policy=read_json(run+'/firewall.json');
        if (policy && policy.stamp==c.stamp && policy.epoch==c.policy_epoch &&
            policy.instance==c.policy_instance && readfile(run+'/update-guard.active')==null &&
            control==trim(readfile(run+'/control-generation') || 'initial') &&
            readfile(run+'/stopped')==null && readfile(run+'/removing')==null &&
            readfile(run+'/recovery-hold.json')==null) {
            let sampled=monotonic_ms()/1000;
            let remaining=heartbeat_gate_remaining(c.interfaces);
            let current=read_json(run+'/heartbeat.json');
            if (remaining!=null && current && current.checked_uptime==sample.checked_uptime)
                verified=heartbeat_renewal(previous,current,expected,monotonic_ms()/1000,sampled+remaining);
        }
    } catch (e) {}
    firewall_lock.lock('u');
    return verified;
};

let cleared_stamp,gate_until=0,direct_hold_until=0,gate_epoch,clock_offset,clock_revoke,safety_written=null;
// Resolve only a delayed, previously open tick. The last successful write by
// this process and the kernel must both still cover every protected interface.
function verify_service_gap(c,snapshot,control,epoch,observed) {
    if (!state || state.holding || state.generation!=generation || state.stamp!=c.stamp ||
        state.updated_uptime==null || observed.up-state.updated_uptime<=4 ||
        c.mode!='guard' || c.services_watch==false || observed.stale || clock_revoke ||
        !observed.network_healthy || observed.remote_ok==false ||
        snapshot.passwall_path_pending || snapshot.passwall_probe_after!=null ||
        (c.passwall_path && !observed.same_binding) || snapshot.control_generation!=control ||
        c.policy_epoch==null || c.policy_instance==null || gate_epoch!=epoch ||
        state.gate_ok!=true || !state.lease_write || state.lease_write.result!='applied' ||
        gate_until<=monotonic_ms() || !firewall_lock.lock('sn')) return null;
    let until=null;
    try {
        let policy=read_json(run+'/firewall.json');
        if (policy && policy.stamp==c.stamp && policy.epoch==c.policy_epoch &&
            policy.instance==c.policy_instance && readfile(run+'/update-guard.active')==null &&
            readfile(run+'/stopped')==null && readfile(run+'/removing')==null &&
            readfile(run+'/recovery-hold.json')==null &&
            trim(readfile(run+'/control-generation') || 'initial')==control) {
            let at=monotonic_ms(), remaining=service_gate_remaining(c.interfaces);
            let end=remaining!=null ? min(gate_until,at+remaining*1000) : 0;
            if (end>monotonic_ms()) until=end/1000.0;
        }
    } catch (e) {}
    firewall_lock.lock('u');
    return until;
};

let clock_path=run+'/clock-epoch';
let ready_since=0,checked_rules=0,log_context,log_readiness;
let pw_config, pw_lock, last_binding;
function passwall_changing(client) {
    let s=lstat('/etc/config/'+client);
    let gen=s && join(':',[client,s.inode,s.size,s.mtime,s.ctime]);
    let changed=!gen || pw_config!=null && pw_config!=gen;
    pw_config=gen;
    pw_lock=observe_passwall_lock(pw_lock,'/var/lock/'+client+'.lock');
    return changed || (pw_lock && pw_lock.active);
}
function watch_clock(c,snapshot,up,control) {
    if (!c || c.mode!='guard' || !snapshot.enabled) {
        clock_offset=null;clock_revoke=null;return;
    }
    // A restart must finish a published revocation before a new proof can commit.
    if (clock_revoke==null) {
        let record=readfile(clock_path);
        clock_revoke=record && substr(record,0,8)=='pending:' ? record : false;
    }
    if (c.clock_watch) {
        let offset=time()-up;
        let delta=clock_offset==null ? 0 : offset-clock_offset;
        if (delta>2 || delta< -2) {
            clock_revoke='pending:'+generation+':'+monotonic_ms();
            write(clock_path,clock_revoke);
        }
        clock_offset=offset;
    } else clock_offset=null;

    if (!clock_revoke || !firewall_lock.lock('xn')) return;
    if (readfile(clock_path)!=clock_revoke) clock_revoke=null;
    else if (control==trim(readfile(run+'/control-generation') || 'initial') &&
             readfile(run+'/stopped')==null && readfile(run+'/removing')==null) {
        let path=run+'/clock-transaction.nft';
        write(path,'flush set inet proxy_guard healthy_ifaces\n');
        if (system(['nft','-f',path])==0) {
            // Publish readiness while still exclusive, after all older writes drained.
            write(clock_path,substr(clock_revoke,8));
            clock_revoke=false;
        }
        unlink(path);
    }
    firewall_lock.lock('u');
}
while (readfile(run+'/removing') == null && readfile(run+'/stopped') == null) {
    if (!lock.lock('xn')) { sleep(100); continue; }
    let started = monotonic_ms();
    let control = trim(readfile(run + '/control-generation') || 'initial');
    let snapshot = read_json(run + '/status.json');
    let c = snapshot && snapshot.fast_config;
    let up = clock(true)[0];
    let retry = false;
    watch_clock(c,snapshot,up,control);
    if (!c || !c.enabled || !snapshot.enabled) {
        state=null;cleared_stamp=null;gate_until=0;direct_hold_until=0;gate_epoch=null;pw_config=null;pw_lock=null;last_binding=null;
        log_cursor=null;ready_since=0;log_context=null;log_readiness=null;
        unlink(run + '/fast.json'); unlink(run + '/fast-poll');
    }
    else {
        c.stamp = snapshot.config_stamp;
        let observed = c.services_watch == false ? {tcp:true,udp:true,dns:true,identities:{}} : services(c.dns_mode,c.client_profile);
        if (c.log_watch) {
            let client=c.client_profile && c.client_profile.client || 'passwall';
            let path=c.client_profile && c.client_profile.log_path || '/tmp/log/passwall.log';
            if (!log_cursor || log_cursor.client!=client || log_cursor.path!=path || up-log_cursor.checked_uptime>=c.log_interval)
                log_cursor=poll_log(log_cursor,time(),up,boot_id,path,client);
            observed.log=log_cursor;
            let ready=observed.available!=false, identities=observed.identities || {};
            for (let name in ['tcp','udp','dns'])
                if ((!observed.required || observed.required[name]!=false) && !observed[name]) ready=false;
            if (log_cursor.pending && log_cursor.gap_since!=null) {
                let context=join(':',[c.stamp,client,path,log_cursor.trip,log_cursor.gap_since,c.socks_port,
                    identities.tcp || '',identities.udp || '',identities.dns || '']);
                if (log_context!=context) {
                    ready_since=0;checked_rules=0;log_readiness=null;log_context=context;
                }
                if (ready && up-log_cursor.gap_since>=max(15,2*c.log_interval)) {
                    if (!ready_since) { ready_since=up;log_readiness='stabilizing'; }
                    if (up-ready_since>=2 && up-checked_rules>=2) {
                        checked_rules=up;log_readiness=recovery_readiness(c.client_profile,c.socks_port);
                    }
                    observed.log_recovery_ready=log_readiness=='ready';
                } else {
                    ready_since=0;
                    log_readiness=ready ? 'waiting_for_completion' : 'services_unverified';
                }
            } else { ready_since=0;log_context=null;log_readiness=null; }
        }
        else { log_cursor=null;ready_since=0;log_context=null;log_readiness=null; }
        if (c.passwall_path && passwall_changing(substr(c.passwall_path,0,4)=='pw2-'?'passwall2':'passwall')) {
            observed.remote_ok=false; observed.manual_block=true;
        } else if (!c.passwall_path) { pw_config=null;pw_lock=null; }
        observed.wall = time();
        observed.generation = generation;
        observed.up = up;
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
        let epoch=join(':',[c.stamp,c.policy_epoch || '',c.policy_instance,control]);
        observed.service_gate_until=verify_service_gap(c,snapshot,control,epoch,observed);
        let previous_stable=state && state.stamp==c.stamp && state.stable_since;
        state=step(c,state,observed);
        state.passwall_lock=pw_lock;
        if (state.phase!='sensitive' || state.holding || state.stable_since==null)
            state.stable_since_uptime=null;
        else if (state.stable_since_uptime==null || state.stable_since!=previous_stable ||
            state.notice=='restored' || state.notice=='schedule_sensitive')
            state.stable_since_uptime=display_start(state.stable_since);
        if (state.episode && state.episode.completed_uptime==null && state.episode.started_boottime==null)
            state.episode.started_boottime=display_start(state.episode.started_uptime);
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
        if (stale && !state.hold_suspended) state.holding = true;
        // A path audit independently closes this gate until a new network
        // result qualifies the verified rules, without inventing a service fault.
        let allow = !state.holding && !snapshot.passwall_path_pending && snapshot.passwall_probe_after==null;
        let safety = c.hold_enabled==true && state.hold_suspended==true;
        let gate_open=allow || safety;
        let safety_change=safety_written==null || safety!=safety_written;
        if (epoch!=gate_epoch) {
            gate_epoch=epoch;gate_until=0;direct_hold_until=0;state.gate_ok=null;state.lease_write=null;safety_written=null;
        }
        state.gate_pending=null;
        let lease_seconds=c.service_lease_seconds || 4;
        let lease_ms=lease_seconds*1000;
        // Keep roughly three watch cycles for a renewal. A detected outage
        // still revokes on the next poll, independently of this fallback TTL.
        let refresh=gate_open && (observed.service_gate_until!=null || gate_until-monotonic_ms()<=lease_ms/2);
        let revoke=!gate_open && cleared_stamp!=epoch;
        // The direct-only outage hold uses the same short lease as the
        // ordinary service permit. Renew it while holding (when the normal
        // gate is closed) and clear it as soon as the hold or option ends.
        let hint=read_json(run+'/firewall.json');
        let direct_supported=hint && type(hint.definition)=='string' &&
            index(hint.definition,'direct_hold_ifaces')>=0;
        let direct_active=c.direct_hold==true && c.mode=='guard' &&
            !state.hold_suspended && (state.holding ||
                snapshot.passwall_path_pending || snapshot.passwall_probe_after!=null);
        let direct_refresh=direct_supported && direct_active &&
            direct_hold_until-monotonic_ms()<=lease_ms/2;
        let direct_release=direct_supported && !direct_active && direct_hold_until>0;
        if (c.mode=='guard' && c.services_watch!=false &&
            (refresh || revoke || safety_change || direct_refresh || direct_release)) {
            // Publish the pending intent before any grant. The outcome of
            // the previous attempt remains available until this one ends.
            state.gate_pending=gate_open ? 'renew' : 'revoke';
            state.gate_busy=false;
            write(run+'/fast.json',sprintf('%J\n',state));
            let attempt=monotonic_ms();
            // The service gate and bounded-hold bypass are ours. A shared
            // lock excludes fw4 and policy replacements while allowing the
            // independent heartbeat.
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
                let hold_gate=policy && type(policy.definition)=='string' &&
                    index(policy.definition,'hold_open_ifaces')>=0;
                let direct_hold_gate=policy && type(policy.definition)=='string' &&
                    index(policy.definition,'direct_hold_ifaces')>=0;
                if (policy && policy.stamp==c.stamp && policy.epoch==c.policy_epoch &&
                    (observed.service_gate_until==null || policy.instance==c.policy_instance) && snapshot.control_generation==control &&
                    control == trim(readfile(run + '/control-generation') || 'initial') &&
                    readfile(run + '/stopped') == null && readfile(run + '/removing') == null &&
                    readfile(run + '/update-guard.active') == null) {
                    if (allow && !state.hold_suspended && (readfile(run + '/recovery-hold.json') != null ||
                        clock(true)[0] - snapshot.updated_uptime > c.probe_freshness)) {
                        if (observed.service_gate_until!=null) hold_service_gap(state,clock(true)[0],observed.probe);
                        allow = false;
                        state.holding = true;
                    }
                    let continuous=allow && observed.service_gate_until!=null;
                    if (continuous && monotonic_ms()>=observed.service_gate_until*1000) {
                        hold_service_gap(state,clock(true)[0],observed.probe);
                        allow=false;continuous=false;
                    }
                    gate_open=allow || safety;
                    let direct_armed=c.direct_hold==true && c.mode=='guard' && !gate_open;
                    write(run + '/fast-transaction.nft', gate_script(c,state,allow,lease_seconds,continuous,hold_gate,direct_hold_gate));
                    let at=monotonic_ms();
                    state.gate_ok=system(['nft','-f',run+'/fast-transaction.nft'])==0;
                    if (continuous && !state.gate_ok) {
                        hold_service_gap(state,clock(true)[0],observed.probe);
                        allow=false;
                        write(run+'/fast-transaction.nft','flush set inet proxy_guard service_ifaces\n');
                        state.gate_ok=system(['nft','-f',run+'/fast-transaction.nft'])==0;
                        gate_until=0;
                    }
                    result=state.gate_ok ? (gate_open ? 'applied' : 'revoked') : 'failed';
                    if (state.gate_ok) {
                        gate_until=gate_open ? at+lease_ms : 0;
                        direct_hold_until=direct_hold_gate && direct_armed ? at+lease_ms : 0;
                        safety_written=safety;
                    } else if (direct_armed) direct_hold_until=0;
                    unlink(run+'/fast-transaction.nft');
                }
                firewall_lock.lock('u');
            }
            // A busy or replaced table must not turn the next ordinary tick
            // into an unconditional grant using pre-gap network evidence.
            if (observed.service_gate_until!=null && !state.gate_ok && !state.holding) {
                hold_service_gap(state,clock(true)[0],observed.probe);
                allow=false; gate_until=0;
            }
            state.gate_pending=null;
            state.lease_write={checked_at:time(),result,lock_wait_ms:lock_wait,
                attempt_ms:monotonic_ms()-attempt,revocation:!gate_open};
            cleared_stamp=!gate_open && state.gate_ok ? epoch : null;
        }
        else if (c.mode != 'guard' || c.services_watch == false) cleared_stamp = null;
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
    sleep(retry ? 180 : max(100, started + 1000 - monotonic_ms()));
}
