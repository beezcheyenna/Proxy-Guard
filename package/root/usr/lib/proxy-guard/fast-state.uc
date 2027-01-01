// Monotonic-time state machine. No network, filesystem or firewall side effects.
function number(value) {
    return type(value)=='int' || type(value)=='double';
}

// /proc/net/udp can omit rows while unrelated sockets open and close.
// Only a strict subset of the previous listeners merits an immediate rescan.
// New identities, changed requirements or a different binding are events.
export function listener_sample(previous, sample, stamp) {
    if (!previous || !previous.all_up || previous.stamp != stamp ||
        !previous.identities || !sample || sample.available != true ||
        previous.client != sample.client || !sample.identities) return 'changed';
    let missing = false, compared = false;
    for (let name in ['tcp', 'udp', 'dns']) {
        let needed = !sample.required || sample.required[name] != false;
        if (needed != (!previous.required || previous.required[name] != false)) return 'changed';
        if (!needed) continue;
        let prior = previous.identities[name], current = sample.identities[name];
        if (!previous[name] || type(prior) != 'string' || !length(prior) ||
            type(current) != 'string') return 'changed';
        compared = true;
        if (prior == current) {
            if (!sample[name]) return 'changed';
            continue;
        }
        if (length(current) >= length(prior) || index(prior, ':udp:') < 0) return 'changed';
        if (length(current)) {
            let known = split(prior, ',');
            for (let id in split(current, ',')) if (index(known, id) < 0) return 'changed';
        }
        missing = true;
    }
    return !compared ? 'changed' : missing ? 'partial' : 'same';
};

// More than one procfs read can omit UDP rows. An open descriptor is
// only a reason to try again. It never proves that a port is listening.
function retained_sockets(previous, sample, owns) {
    for (let name in ['tcp', 'udp', 'dns']) {
        if (sample.required && sample.required[name] == false) continue;
        let prior = previous.identities[name], current = sample.identities[name];
        if (prior == current) continue;
        let present = split(current, ',');
        for (let id in split(prior, ',')) {
            if (index(present, id) >= 0) continue;
            let parts = match(id, /^(\/proc\/[0-9]+:[0-9]+):(tcp|udp):([0-9]+)$/);
            if (!parts || !owns(parts[1], parts[3])) return false;
        }
    }
    return true;
}

// Preserve the immediate confirmation on a partial sample. Bound further
// reads within this tick. Never combine rows or reuse an earlier permit.
export function confirm_listeners(previous, sample, config, observe, owns, now_ms) {
    if (listener_sample(previous, sample, config.stamp) != 'partial') return sample;
    let deadline = now_ms() + 150;
    for (let attempt = 1; attempt <= 7; attempt++) {
        let fresh = observe(config.dns_mode, config.client_profile);
        let result = listener_sample(previous, fresh, config.stamp);
        if (result == 'same') return fresh;
        if (result != 'partial' || attempt == 7 || now_ms() >= deadline ||
            !retained_sockets(previous, fresh, owns) || now_ms() >= deadline) break;
    }
    return sample;
};

function same_heartbeat_binding(sample, expected) {
    return sample && sample.stamp==expected.stamp && sample.raw_stamp==expected.raw_stamp &&
        sample.boot==expected.boot && sample.generation==expected.control &&
        sample.policy_epoch==expected.epoch && sample.policy_instance==expected.instance &&
        sample.fast_trip==expected.trip && sample.fast_generation==expected.generation;
}

// The worker publishes a waiting heartbeat when its fast sample is late.
// Only a current, completed grant may explain that mirror. This never mints
// a heartbeat or extends any of its three independent deadlines.
export function heartbeat_gap_until(sample, expected, up, kernel_until) {
    if (!number(kernel_until) || kernel_until<=up || !expected.session ||
        !same_heartbeat_binding(sample,expected) || sample.native_session!==expected.session ||
        sample.phase!='healthy' || sample.allowed!==true || sample.last_ok!==true ||
        sample.pending!=null || sample.reset_health || sample.failures!==0 ||
        !number(sample.checked_uptime) || sample.checked_uptime>up ||
        sample.checked_uptime!==sample.last_success_uptime ||
        (sample.revoked_at!=null && (!number(sample.revoked_at) || sample.revoked_at>=sample.checked_uptime)))
        return null;
    let proof=sample.committed_lease, write=sample.lease_write;
    if (!write || write.revocation!==false || !same_heartbeat_binding(proof,expected) ||
        (proof.result!='applied' && proof.result!='covered') || proof.result!==write.result ||
        proof.revoked_at!==sample.revoked_at || proof.checked_uptime!==sample.checked_uptime ||
        !number(proof.committed_uptime) || proof.committed_uptime<sample.checked_uptime ||
        proof.committed_uptime>up || proof.committed_uptime!==write.checked_uptime ||
        !number(proof.success_deadline) || proof.success_deadline!==sample.success_deadline ||
        proof.success_deadline!==write.expires_uptime || !number(proof.gate_expires_uptime) ||
        proof.gate_expires_uptime!==sample.gate_expires_uptime ||
        proof.gate_expires_uptime!==write.gate_expires_uptime)
        return null;
    let end=min(kernel_until,min(proof.success_deadline,proof.gate_expires_uptime));
    return end>up ? end : null;
};

export function heartbeat_renewal(previous, latest, expected, up, kernel_until) {
    if (!previous || !same_heartbeat_binding(latest,expected) ||
        latest.last_ok!=true || latest.allowed!=true || latest.revoked_at!=previous.revoked_at ||
        latest.pending=='revoke' || latest.reset_health==true ||
        !number(previous.checked_uptime) || !number(previous.expires_uptime) ||
        !number(latest.checked_uptime) || latest.checked_uptime<=previous.checked_uptime ||
        latest.checked_uptime>up)
        return null;

    let write=latest.lease_write;
    if (!write || write.revocation) return null;
    let success=write.result=='applied' || write.result=='covered';
    let sample=latest, completed=write.checked_uptime, original_until=previous.expires_uptime;
    let current=success && number(completed) && completed>=latest.checked_uptime &&
        latest.success_deadline==write.expires_uptime && latest.gate_expires_uptime==write.gate_expires_uptime;
    if (!current) {
        // A fresh probe can publish its grant before the writer completes.
        // The earlier receipt keeps only its own verified time and deadlines.
        let proof=latest.committed_lease;
        if (latest.pending!='grant' || (!success && write.result!='busy') ||
            !same_heartbeat_binding(proof,expected) || proof.revoked_at!=previous.revoked_at ||
            (proof.result!='applied' && proof.result!='covered') ||
            !number(previous.observed_until) || !number(proof.checked_uptime) ||
            proof.checked_uptime<=previous.checked_uptime || proof.checked_uptime>latest.checked_uptime)
            return null;
        sample=proof;
        completed=proof.committed_uptime;
        original_until=min(original_until,previous.observed_until);
    }
    if (!number(completed) || completed<sample.checked_uptime || completed>original_until || completed>up ||
        !number(sample.success_deadline) || !number(sample.gate_expires_uptime))
        return null;
    let expires=min(sample.success_deadline,sample.gate_expires_uptime);
    if (kernel_until!=null) expires=min(expires,kernel_until);
    if (expires<=up) return null;
    return {enabled:true, allowed:true, last_ok:true, checked_uptime:sample.checked_uptime,
        last_success_uptime:sample.checked_uptime, expires_uptime:expires, revoked_at:latest.revoked_at};
};

// The previously open service permit can no longer be proved. Require a
// probe started after this observation, without inventing a second outage.
export function hold_service_gap(s, up, probe) {
    if (s.holding) return;
    s.trip=(s.trip || 0)+1;
    s.holding=true; s.phase='sensitive'; s.stable_since=null; s.stable_since_uptime=null;
    s.delay_until=null; s.probe_after=up+1; s.probe_floor=probe;
    s.wait_remaining=0; s.stable_elapsed=0; s.notice='permit_expired';
    if (s.episode && s.episode.completed_uptime==null) {
        s.episode.resets++; s.episode.holding=true; s.episode.phase=s.phase;
    }
};

export function step(c, old, o) {
    let release_marker = number(o.schedule_release) && o.schedule_release > 0 ? o.schedule_release : 0;
    let stamp_changed = old && old.stamp != c.stamp;
    let rebound = stamp_changed && o.same_binding && old.boot_pending == false &&
        old.generation && old.generation == o.generation;
    let reconfigured = stamp_changed && !rebound && old.holding;
    let boot_start = c.boot_guard && (!old || (stamp_changed && !rebound));
    let s = old && (!stamp_changed || rebound) ? old : {
        stamp: c.stamp, phase: 'normal', holding: false,
        probe_seen: 0, stable_since: null, probe_after: 0,
        boot_pending: c.boot_guard == true, generation: o.generation,
        must_wait: reconfigured && old.must_wait == true,
        log_seen: old ? (old.log_seen || 0) : 0,
        schedule_release: release_marker
    };
    let new_watcher = s.generation && o.generation && s.generation != o.generation;
    if (new_watcher) s.binding_probe_after = null;
    // The main worker checks fractional uptime. A stale mirror can arrive
    // before the difference of the two integer timestamps reaches five.
    let late = s.updated_uptime != null && (o.up - s.updated_uptime > 4 || o.delayed_heartbeat===true);
    let same_watch = s.generation && s.generation==o.generation;
    let service_gap = late && same_watch && c.mode=='guard' && c.services_watch!=false;
    // A surviving kernel lease cannot prove the local path stayed usable
    // across suspend. Require another successful probe after waking.
    let restarted = o.resumed==true || (s.updated_uptime!=null && (new_watcher || (late && !service_gap)));
    let remote_up = o.remote_ok == null || o.remote_ok == true;
    let remote_fell = s.remote_up != false && !remote_up;
    let was_holding = s.holding;
    let required=o.required || {tcp:true,udp:true,dns:true};
    let all_down=true, all_up=remote_up && o.available!=false, count=0;
    for (let name in ['tcp','udp','dns']) if (required[name]!=false) {
        count++; if (o[name]) all_down=false; else all_up=false;
    }
    all_up=all_up && count>0;
    s.required=required; s.client=o.client; s.client_error=o.error; s.client_available=o.available;

    let fresh_probe = !rebound && o.probe > s.probe_seen;
    let local_fell = s.all_up && !all_up;
    let changed = {};
    for (let name in ['tcp','udp','dns'])
        changed[name] = required[name]!=false && s.identities && o.identities && s[name] && o[name] &&
            s.identities[name] != o.identities[name];
    let any_restart = changed.tcp || changed.udp || changed.dns;
    let same_services = all_up && s.all_up && !any_restart;
    if (service_gap && !s.holding) for (let name in ['tcp','udp','dns'])
        if (required[name]!=false && (!s.identities || !s.identities[name] ||
            !o.identities || s.identities[name]!=o.identities[name])) same_services=false;
    let local_trigger = c.trigger_any ? (!all_up || any_restart) :
        (all_down || ((required.tcp==false || changed.tcp) && (required.udp==false || changed.udp) && (required.dns==false || changed.dns)));
    local_trigger = local_trigger || !remote_up;
    let log = c.log_watch && o.log;
    let log_pending = log && log.pending == true && o.log_recovery_ready!=true;
    let interrupted = log && (log.interruption || 0)!=(s.log_interruption || 0);
    let log_trigger = log && (interrupted || (log.trip || 0) != (s.log_seen || 0) || (log_pending && !s.log_pending));
    let gap_hold=service_gap && !s.holding && (stamp_changed || !same_services || o.stale ||
        log_trigger || log_pending || (c.log_watch && (!log || log.available!=true)) ||
        !number(o.service_gate_until) || o.service_gate_until<=o.up);
    let was_observing = s.phase == 'sensitive' && !s.holding;
    s.notice = null;
    // The worker resets this counter when it reconstructs the policy. A
    // reset only supplies a new baseline; an increase marks a real release.
    let schedule_release = number(s.schedule_release) && release_marker > s.schedule_release;
    s.schedule_release = release_marker;
    let schedule_started = schedule_release && !rebound && all_up && !any_restart && !restarted && !gap_hold && !o.stale &&
        (!s.binding_probe_after || o.up >= s.binding_probe_after) && !log_pending && !log_trigger && !s.must_wait && !(s.holding && s.log_recovery);
    function episode(cause) {
        if (!s.episode || s.episode.completed_uptime != null)
            s.episode = {id:(o.generation || 'local')+':'+o.up,started_at:o.wall,
                started_uptime:o.up,resets:0,causes:{}};
        else if (!was_holding) s.episode.resets++;
        s.episode.causes[cause]=true;
    }
    if (s.holding && s.episode && remote_fell) s.episode.causes[o.manual_block ? 'maintenance' : 'remote'] = true;
    if (schedule_started) {
        episode('schedule');
        // A planned window ending is not a proxy failure. Release immediately
        // into strict observation; only a newly observed failure starts delay.
        s.phase = 'sensitive'; s.holding = false; s.boot_pending = false;
        s.stable_since = o.up; s.probe_after = o.up; s.probe_floor = o.probe;
        s.delay_until = null; s.notice = 'schedule_sensitive'; s.log_recovery = false;
    }
    // A heartbeat awaiting its recovery count is not a new failure. Consume
    // each completed heartbeat once, independently of website probe cadence.
    let heartbeat_probe = o.heartbeat_probe || 0;
    let heartbeat_failed = !rebound && heartbeat_probe > (s.heartbeat_seen || 0) && o.heartbeat_ok == false;
    // Ordinary expiry closes the permit and continues verification. Only
    // confirmed trouble or an earlier revocation starts the recovery delay.
    let proof_expired=was_observing && o.heartbeat_expiry!=null && o.up>=o.heartbeat_expiry &&
        (o.heartbeat_ok || o.heartbeat_inconclusive);
    // A ready log recovery still waits for fresh connectivity with its gate closed.
    let awaiting_proof=s.phase=='sensitive' && s.holding;
    let tolerate_timeout=awaiting_proof || (was_observing && o.heartbeat_allowed==true) || proof_expired;
    let heartbeat_fault=heartbeat_failed && !(tolerate_timeout && o.heartbeat_inconclusive);
    let main_fault=fresh_probe && !o.probe_ok && !(tolerate_timeout && o.probe_inconclusive);
    let bad_probe = (main_fault || heartbeat_fault) && !schedule_started;

    // Normal operation retains the original network failure threshold. After
    // a local outage, any local or network failure restarts sensitive recovery.
    let log_trip = log_trigger && !(s.phase == 'delay' && s.holding && s.must_wait);
    let trigger = o.process_exit || log_trip || (!schedule_started && (boot_start || reconfigured)) || restarted || (o.stale && !s.stale) ||
        (schedule_release && !schedule_started && !s.holding) || (s.phase == 'normal' && (local_trigger || o.network_blocked)) ||
        (s.phase != 'normal' && (local_fell || any_restart || (s.phase != 'delay' && s.phase != 'boot_wait' && bad_probe)));
    if (trigger) {
        // A failure during the 60-second open observation always retains the
        // ordinary 15-second hold, even if a completion/schedule follows it.
        if (was_observing || (s.phase == 'sensitive' && bad_probe) || restarted || o.stale ||
            (s.phase == 'normal' && o.network_blocked)) s.must_wait = true;
        if (log_trigger && !s.must_wait) s.log_recovery = true;
        s.trip = (s.trip || 0) + 1;
        s.phase = s.boot_pending ? 'boot_wait' : s.log_recovery && !s.must_wait ? 'log_wait' : 'delay';
        s.holding = true; s.stable_since = null;
        s.delay_until = s.phase == 'delay' ? o.up + (c.wait_enabled ? c.wait_seconds : 0) : null;
        s.probe_after = s.delay_until == null ? o.up : s.delay_until;
        s.probe_floor = o.probe;
        s.cause = boot_start ? 'boot' : o.resumed ? 'interruption' : restarted ? 'watchdog' : o.stale ? 'worker' : log_trigger ? 'log' : !remote_up ? (o.manual_block ? 'maintenance' : 'remote') : (o.process_exit || all_down) ? 'services' : 'interruption';
        episode(s.cause);
        s.notice = boot_start ? 'boot_wait' : 'blocked';
    } else if (rebound) {
        // The firewall changed under an already qualified watcher. Keep any
        // outstanding fault delay, close the gate, and discard earlier proofs.
        s.trip = (s.trip || 0) + 1;
        if (!s.holding) { s.cause = 'interruption'; episode(s.cause); s.notice = 'blocked'; }
        s.holding = true; s.stable_since = null;
        if (s.phase != 'delay') {
            s.phase = 'log_wait'; s.delay_until = null; s.log_recovery = true;
        }
    } else if (gap_hold) {
        hold_service_gap(s,o.up,o.probe);
    } else if (proof_expired && !schedule_started) {
        s.holding = true;
        s.stable_since = null; s.delay_until = null;
        s.probe_after = o.heartbeat_expiry; s.probe_floor = o.probe;
        s.notice = 'permit_expired';
        if (s.episode) s.episode.resets++;
    }
    // Boot qualification always waits for all three services, even when the
    // ordinary trigger is "all" or the first sample already sees them running.
    if (s.phase == 'boot_wait' && all_up && !log_pending) {
        s.phase = 'delay';
        s.delay_until = o.up + (c.wait_enabled ? c.wait_seconds : 0);
        s.probe_after = s.delay_until; s.probe_floor = o.probe;
        s.notice = 'boot_ready';
    }
    if (log_pending) {
        // A slow request spanning rule deletion/rebuild cannot qualify later.
        s.probe_after = max(s.probe_after || 0, o.up); s.probe_floor = o.probe;
    }
    if (s.phase == 'log_wait' && all_up && !log_pending) {
        s.phase = 'sensitive'; s.probe_after = o.up; s.probe_floor = o.probe;
        s.notice = 'log_ready';
    }
    if (s.phase == 'delay' && o.up >= s.delay_until && !log_pending) {
        s.phase = 'sensitive'; s.notice = s.notice || 'sensitive';
    }
    // The core can have been replaced before this tick. Discard every
    // probe started before (or in the same coarse second as) its exit.
    if (interrupted || o.process_exit) {
        s.probe_floor=o.probe;
        s.binding_probe_after=max(s.binding_probe_after || 0,o.up+1);
    }
    if (rebound) {
        s.stamp = c.stamp;
        // Uptime is in whole seconds. A request that started in the change
        // second may still belong to the previous binding.
        s.binding_probe_after = o.up + 1;
        s.probe_floor = o.probe; s.probe_seen = o.probe;
        s.heartbeat_seen = heartbeat_probe;
    }
    // Local, log and schedule transitions may replace their own deadlines.
    // The current binding still requires a request started after it changed.
    if (s.binding_probe_after)
        s.probe_after = max(s.probe_after || 0, s.binding_probe_after);
    if (s.phase == 'sensitive') {
        if (!all_up) {
            s.stable_since = null;
            // Results from a round begun before the local failure cannot be
            // used to establish recovery, even if they finish afterwards.
            s.probe_after = max(s.probe_after || 0, o.up);
        }
        let eligible = o.heartbeat_allowed != false && !o.stale && !log_pending && all_up && o.probe_ok && o.probe > (s.probe_floor || 0) && o.probe_started >= s.probe_after &&
            o.probe >= s.probe_after && o.up - o.probe <= c.probe_freshness;
        if (eligible && o.network_healthy && s.holding) {
            s.holding = false; s.boot_pending = false;
            s.stable_since = o.up; s.notice = 'restored'; s.must_wait = false; s.log_recovery = false;
        }
        let duration = c.stable_enabled ? c.stable_seconds : 0;
        // Traffic is already allowed during observation. Require a fresh
        // success before returning to the ordinary detection interval.
        if (!s.holding && eligible && o.network_healthy && s.stable_since != null &&
            o.probe >= s.stable_since + duration) {
            s.phase = 'normal'; s.notice = s.notice || 'normal';
        }
    }
    if (s.phase == 'ramp' && o.up >= s.ramp_until) {
        s.phase = 'normal'; s.notice = 'normal';
    }
    s.all_up = all_up;s.remote_up=remote_up;
    s.tcp = o.tcp; s.udp = o.udp; s.dns = o.dns;
    s.identities = o.identities;
    s.log_pending = log_pending == true;
    s.log_seen = log ? (log.trip || 0) : 0;
    s.log_interruption = log ? (log.interruption || 0) : 0;
    if (o.generation) s.generation = o.generation;
    s.stale = o.stale == true;
    s.probe_seen = o.probe > s.probe_seen ? o.probe : s.probe_seen;
    s.wait_remaining = s.phase == 'delay' ? s.delay_until - o.up : 0;
    s.stable_elapsed = s.stable_since == null ? 0 : o.up - s.stable_since;
    s.stable_required = c.stable_enabled ? c.stable_seconds : 0;
    s.interval = s.phase == 'sensitive' ? (c.sensitive_interval || 1) : s.phase == 'ramp' ? 5 : c.interval;
    if (s.interval > c.interval) s.interval = c.interval;
    if (s.episode) {
        s.episode.phase=s.phase;s.episode.holding=s.holding;
        if (s.phase=='normal' && s.episode.completed_uptime==null) s.episode.completed_uptime=o.up;
        s.episode.elapsed=max(0,(s.episode.completed_uptime==null ? o.up : s.episode.completed_uptime)-s.episode.started_uptime);
        s.episode.wait_remaining=max(0,s.wait_remaining);
        s.episode.stable_elapsed=s.episode.completed_uptime==null ? s.stable_elapsed : min(s.stable_elapsed,s.stable_required);s.episode.stable_required=s.stable_required;
    }
    s.heartbeat_seen = max(s.heartbeat_seen || 0, heartbeat_probe);
    s.updated_uptime = o.up;
    return s;
};
