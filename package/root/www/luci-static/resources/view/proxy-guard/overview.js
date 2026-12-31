'use strict';
'require view';
'require form';
'require rpc';
'require poll';
'require ui';
'require uci';
'require proxy_guard_i18n as pgI18n';
'require proxy_guard_setup as pgSetup';

/* Keep these overrides within the plugin. LuCI mounts dialogs outside the view. */
const overviewStyles = `
.pg-guard {
    --pg-field-width:21.25rem; --pg-field-height:2.625rem; --pg-action-width:2.5rem;
    --pg-stroke:rgba(123,145,175,.44);
}
.pg-guard [data-tab-title]:not([data-tab-active="true"]) { visibility:hidden }
/* Leave tab sizing, spacing and narrow-screen navigation to the LuCI theme. */
.pg-guard .cbi-tabmenu > li { box-sizing:border-box; height:auto; min-height:25px; max-width:100% }
.pg-guard .cbi-tabmenu > li > a {
    box-sizing:border-box; line-height:1.3; white-space:normal; overflow-wrap:anywhere;
}
.pg-guard .cbi-map .cbi-tabmenu > li[data-errors] { position:relative }
.pg-guard .cbi-map .cbi-tabmenu > li[data-errors] > a { padding-inline-end:1.75rem }
.pg-guard .cbi-map .cbi-tabmenu > li.cbi-tab-disabled[data-errors]::after {
    content:attr(data-errors); position:absolute; top:50%; transform:translateY(-50%);
    inset-inline-end:.25rem; padding:.1rem .2rem; margin:0; box-sizing:border-box;
    height:auto; min-width:1.15rem; border-radius:1rem; pointer-events:none;
    background:#a5203c; color:#fff; font-size:.75rem; text-align:center; line-height:1.25;
}

/* Don't let Argon's table layout or floating labels size fields to their help text. */
.pg-guard .cbi-map .cbi-value:not(.hidden) {
    display:grid; grid-template-columns:minmax(10rem,22%) minmax(0,1fr); gap:.375rem 1rem;
    align-items:start; width:100%; max-width:100%; box-sizing:border-box; padding-block:.8rem;
}
.pg-guard .cbi-map .cbi-value > .cbi-value-title {
    display:block; float:none; box-sizing:border-box; width:auto; max-width:100%;
    height:auto; min-height:0; margin:0; padding:.625rem 0 0; line-height:1.5;
    text-align:end; white-space:normal; overflow-wrap:anywhere; text-wrap:balance;
}
.pg-guard .cbi-map .cbi-value > .cbi-value-field {
    display:flow-root; float:none; min-width:0; width:auto; max-width:100%; padding:0; margin:0;
    box-sizing:border-box; grid-column:2;
}
.pg-guard .cbi-map .cbi-value > .cbi-value-field > br { display:none }
.pg-guard .cbi-map .cbi-value-description {
    display:block; line-height:1.55; margin-block:.4rem 0; overflow-wrap:anywhere;
    color:inherit; opacity:.91;
}
.pg-guard[dir=rtl] .cbi-value-description { margin-left:0; margin-right:1.25em }
.pg-guard[dir=rtl] .cbi-value-description:not(:empty)::before { left:auto; right:-1.25em; margin:0 }
.pg-guard[dir=rtl] .cbi-map :is(input[type=text],input[type=number],input[type=url],textarea,.cbi-dynlist .item span) {
    direction:ltr; text-align:left;
}
@media (min-width:761px) {
    .pg-guard .cbi-map .cbi-value:not(.pg-flag) > .cbi-value-title {
        display:flex; align-items:center; justify-content:flex-end;
        min-height:var(--pg-field-height); padding-top:0;
    }
}
/* Keep a wrapped title and its checkbox in one row. Help belongs in the row below. */
.pg-guard .cbi-map .pg-flag > .cbi-value-title { align-self:center; padding-top:0 }
.pg-guard .cbi-map .pg-flag > .cbi-value-field { display:contents !important }
.pg-guard .cbi-map .pg-flag .cbi-checkbox { grid-column:2; grid-row:1; align-self:center; justify-self:start }
.pg-guard .cbi-map .pg-flag .cbi-value-description { grid-column:2; margin-block:0 }
.pg-guard .pg-flag .cbi-checkbox { display:flex; align-items:center; height:auto; min-height:1.5em; margin:0 }
.pg-guard .pg-flag .cbi-checkbox input[type=checkbox] { margin:0; inset:auto }
.pg-guard .cbi-map .cbi-value[data-widget="CBI.DummyValue"]:not([data-name="_api_uuid"]):not(.hidden) {
    /* LuCI renders untitled headings, notices and details directly, without a field wrapper. */
    display:block;
}
.pg-guard .cbi-map [data-name="_api_advanced"] { padding:0 }
.pg-guard #pg-api-advanced { padding:0; margin:0 }
.pg-guard #pg-api-advanced summary { padding:.75rem 0; font-weight:600 }
.pg-guard .pg-credentials {
    display:flex; align-items:center; gap:.5rem; flex-wrap:wrap;
    width:100%; max-width:var(--pg-field-width);
}
.pg-guard .pg-credentials > .cbi-button {
    min-width:0; max-width:100%; flex:1 1 auto; margin:0; height:auto;
    white-space:normal; overflow-wrap:anywhere; text-transform:none; min-height:2.4rem;
}
.pg-guard #pg-api-uuid-status { flex-basis:100%; margin:0; line-height:1.5 }
.pg-guard #pg-api-uuid-status:empty, .pg-guard #pg-api-uuid-status::before { display:none }
#cbi-proxy_guard-main-diagnostics_enabled .cbi-value-description { white-space:pre-line; overflow-wrap:anywhere }
.pg-guard .pg-detection-heading {
    background:rgba(127,127,127,.12); border-radius:.35em; padding:.55em .8em;
    margin:0; font-size:1em;
}
.pg-guard .pg-https-notice { line-height:1.55; overflow-wrap:anywhere; color:#8b0000 }

/* Use one set of dimensions for scalar fields, dynamic lists and wizard inputs. */
.pg-guard .cbi-map .cbi-value-field :is(input.cbi-input-text,select.cbi-input-select,.cbi-dropdown),
.pg-guard .cbi-map .cbi-dynlist > .item > span,
.pg-guard .pg-setup-wizard .pg-setup-field :is(input,select) {
    box-sizing:border-box; width:100%; min-width:0; max-width:var(--pg-field-width); margin:0;
    height:var(--pg-field-height); padding:0 .75rem; border-radius:6px;
    font:inherit; line-height:1.4; box-shadow:none;
}
.pg-guard .cbi-map .cbi-value-field :is(input.cbi-input-text,select.cbi-input-select,.cbi-dropdown):not(.cbi-input-invalid),
.pg-guard .cbi-map .cbi-dynlist > .item > span,
.pg-guard .pg-setup-wizard .pg-setup-field :is(input,select) {
    color:inherit; border:1px solid var(--pg-stroke);
}
.pg-guard .cbi-map .cbi-value-field :is(input,select,.cbi-dropdown).cbi-input-invalid {
    border:1px solid #cf2648;
}
.pg-guard .cbi-map .cbi-value-field select.cbi-input-select,
.pg-guard .pg-setup-wizard .pg-setup-field > select { padding-inline-end:2rem }
.pg-guard .cbi-map .cbi-value-field .cbi-dropdown[multiple] {
    height:auto; min-height:var(--pg-field-height); padding:0; line-height:normal; align-items:center;
}
.pg-guard .cbi-map .cbi-dropdown > ul:not(.dropdown) { box-sizing:border-box; padding-block:.3rem; min-width:0; flex-wrap:wrap }
.pg-guard .cbi-map .cbi-dropdown:not([empty]) > ul:not(.dropdown) > li[display] {
    flex-shrink:0; padding-inline:.05em;
}
.pg-guard .cbi-map .cbi-dropdown[multiple] > ul:not(.dropdown) > li[display] > label {
    margin:0; padding:0; justify-content:center;
}
.pg-guard .cbi-map .cbi-dropdown[empty] > ul:not(.dropdown) { max-width:1px; flex-wrap:nowrap }
.pg-guard .cbi-map .cbi-dropdown[open] > ul.dropdown {
    box-sizing:border-box; min-width:100%; max-width:100%; left:0 !important; right:auto !important;
}
.pg-guard .pg-week-error { display:none; color:#b1203e; font-size:.94em; font-weight:500 }
.pg-guard [data-name="schedule_weekdays"]:has(.cbi-input-invalid) .pg-week-error { display:block }
body:has(.pg-guard .cbi-map) > .cbi-tooltip.error {
    max-width:calc(100vw - .5rem); box-sizing:border-box; white-space:pre-wrap; overflow-wrap:anywhere;
}
/* LuCI's floating duplicate covers the first weekday. The inline error stays visible. */
body:has(.pg-guard [data-name="schedule_weekdays"] .cbi-dropdown.cbi-input-invalid[open]:is(:hover,:focus-within)) > .cbi-tooltip.error {
    visibility:hidden;
}
.pg-guard .cbi-map .cbi-dynlist, .pg-guard .pg-setup-wizard .pg-scope-list {
    display:flex; flex-direction:column; gap:.375rem; max-width:var(--pg-field-width);
    width:100%; min-width:0; box-sizing:border-box;
}
/* LuCI tests the physical right edge for deletion even in right-to-left locales. */
.pg-guard .cbi-map .cbi-dynlist > :is(.item,.add-item) {
    display:flex; box-sizing:border-box; width:100%; min-width:0; max-width:100%; gap:0;
    margin:0; padding:0; border:0; background:none; color:inherit; box-shadow:none;
    min-height:var(--pg-field-height); direction:ltr;
}
.pg-guard .cbi-map .cbi-dynlist > .item > span,
.pg-guard .pg-setup-wizard .pg-scope-row > input:has(+ .pg-scope-remove) {
    background-color:rgba(128,145,170,.08);
}
.pg-guard .cbi-map .cbi-dynlist > .item > span {
    display:flex; align-items:center; min-height:var(--pg-field-height); height:auto;
    padding-block:.4rem; padding-right:calc(var(--pg-action-width) + .75rem);
    text-align:left; white-space:normal; word-break:normal; overflow-wrap:anywhere;
}
.pg-guard .cbi-map [data-name="targets"] .item > span { font-size:.95em }
.pg-guard .pg-target-value { min-width:0; text-wrap:balance }
.pg-guard .pg-target-status { display:inline-block; white-space:nowrap }
.pg-guard .cbi-map .cbi-value-field .cbi-dynlist > .add-item > input.cbi-input-text {
    flex:1 1 0; border-radius:6px 0 0 6px; border-right:0; margin:0;
}
.pg-guard .pg-setup-wizard .pg-scope-row > input:not(:read-only) {
    border-radius:6px 0 0 6px; border-right:0;
}
.pg-guard .cbi-map .cbi-dynlist > .item::after,
.pg-guard .cbi-map .cbi-dynlist > .add-item > .cbi-button-add,
.pg-guard .pg-setup-wizard .pg-scope-row > button {
    display:flex; align-items:center; justify-content:center; box-sizing:border-box;
    width:var(--pg-action-width); min-width:var(--pg-action-width); max-width:var(--pg-action-width);
    flex:0 0 var(--pg-action-width); height:var(--pg-field-height);
    margin:0; padding:0; border:0; border-radius:0 6px 6px 0; box-shadow:none;
    cursor:pointer; color:white; font:500 1.25rem/1 sans-serif; text-shadow:none;
    background:#5063d8;
}
.pg-guard .cbi-map .cbi-dynlist > .item::after,
.pg-guard .pg-setup-wizard .pg-scope-row > .pg-scope-remove { background:#d43854 }
.pg-guard .cbi-map .cbi-dynlist > .item::after { top:0; right:0; height:100% }
.pg-guard .cbi-map .cbi-dynlist > .add-item > .cbi-button-add:hover,
.pg-guard .pg-setup-wizard .pg-scope-row > button:hover { filter:brightness(.9) }
.pg-guard .cbi-map :is(input,select,.cbi-dropdown,.cbi-dynlist .item,.cbi-button):focus-visible,
.pg-guard .pg-setup-wizard .pg-setup-field :is(input,select,button):focus-visible {
    outline:2px solid #5269e1; outline-offset:-2px;
}

.pg-guard #proxy-guard-status {
    border:1px solid transparent; font-weight:400; line-height:1.5;
    overflow-wrap:anywhere; padding:.5rem 1rem;
}
.pg-guard #proxy-guard-status :is(strong,span,small) { color:inherit; line-height:inherit }
/* Argon adds an extra margin between direct children of alerts. */
.pg-guard #proxy-guard-status > * { margin-block:0 !important }
.pg-guard #pg-access-state { display:block; font-size:1.1em; padding-bottom:.25rem; font-weight:700 }
.pg-guard .pg-status-row {
    display:grid; grid-template-columns:minmax(13rem,26%) minmax(0,1fr); gap:0 .9rem;
    border-top:1px solid var(--pg-rule); padding:.2rem 0;
    border-top-color:color-mix(in srgb, currentColor 26%, transparent);
}
.pg-guard .pg-status-row strong { font-weight:600 }
.pg-guard .pg-status-row span { unicode-bidi:plaintext; font-weight:400 }
.pg-guard[dir=rtl] .pg-status-row span { text-align:right }
.pg-guard .pg-tools-row {
    display:flex; flex-wrap:wrap; align-items:stretch; gap:.45em;
    box-sizing:border-box; max-width:100%; padding:.2em .1em .4em;
}
.pg-guard .pg-tools-row .cbi-button {
    flex:1 0 8em; min-width:min-content; max-width:100%; box-sizing:border-box; display:inline-flex;
    align-items:center; justify-content:center; margin:0; padding:.3em .55em;
    white-space:normal; word-break:normal; overflow-wrap:break-word; text-align:center; line-height:1.3;
    text-wrap:balance;
    color:#1f1f1f; background:#f0f0f0; border:1px solid transparent;
    border-radius:6px; box-shadow:none; text-shadow:none;
}
.pg-guard .pg-tools-row .cbi-button:not([disabled]):hover {
    color:#1f1f1f; background:#e4e4e4; text-decoration:none;
}
.pg-guard .pg-tools-row .cbi-button:focus-visible { outline:2px solid #125ab1; outline-offset:-3px }
.pg-guard summary { cursor:pointer; line-height:1.55; overflow-wrap:anywhere }
.pg-guard > pre, .pg-guard > details > pre {
    box-sizing:border-box; padding:.75rem; margin:.6rem 0; line-height:1.55;
    border:1px solid var(--pg-stroke); border-radius:6px; overflow-wrap:anywhere;
    background-color:rgba(128,145,170,.075); color:inherit;
}
.pg-guard > details { padding:.55rem .75rem; border-bottom:1px solid var(--pg-stroke) }
.pg-guard .pg-log-actions { padding:1rem .75rem; line-height:1.55 }
.pg-guard .pg-log-actions p { margin:.45rem 0 0 }
.pg-guard .pg-log-actions button {
    display:block; box-sizing:border-box; max-width:100%; min-width:0; height:auto;
    min-height:2.5rem; white-space:normal; overflow-wrap:anywhere; line-height:1.4;
}
.pg-guard:lang(ru) .pg-log-actions button {
    word-break:normal; overflow-wrap:break-word; text-wrap:balance; hyphens:none;
}
@media(max-width:760px) {
    .pg-guard .pg-status-row { grid-template-columns:minmax(0,1fr) }
    .pg-guard .cbi-map .cbi-value:not(.hidden) { grid-template-columns:minmax(0,1fr) }
    .pg-guard .cbi-map .cbi-value > .cbi-value-title { text-align:start; padding-top:0 }
    .pg-guard .cbi-map .cbi-value > .cbi-value-field { grid-column:1/-1 }
    .pg-guard .cbi-map .pg-flag.cbi-value:not(.hidden) {
        grid-template-columns:minmax(0,1fr) auto; align-items:center;
    }
    .pg-guard .cbi-map .pg-flag .cbi-value-description { grid-column:1/-1 }
}
@media(max-width:600px) {
    .pg-guard { --pg-field-width:100% }
}
`;


// Keep status separate from logs in LuCI's HTTP batcher as well as the UI.
const statusCall = rpc.declare({ object: 'proxy_guard', method: 'status', params: ['overview'], expect: { '': {} }, reject: true, nobatch: true });
const apiCredentialsCall = rpc.declare({ object: 'proxy_guard', method: 'api_credentials', expect: { '': {} }, reject: true, nobatch: true });
const apiRotateUuidCall = rpc.declare({ object: 'proxy_guard', method: 'api_rotate_uuid', params: ['uuid'], expect: { '': {} }, reject: true, nobatch: true });
const logsCall = rpc.declare({ object: 'proxy_guard', method: 'logs', expect: { '': {} }, reject: true, nobatch: true });
const applyCall = rpc.declare({ object: 'proxy_guard', method: 'apply', params:['confirm_flow'], expect: { '': {} }, reject: true });
const clearCall = rpc.declare({ object: 'proxy_guard', method: 'clear_logs', expect: { '': {} }, reject: true });
const preflightCall = rpc.declare({ object: 'proxy_guard', method: 'preflight', params: ['draft'], expect: { '': {} }, reject: true });
const testProxyCall = rpc.declare({ object: 'proxy_guard', method: 'test_proxy', params: ['draft'], expect: { '': {} }, reject: true, nobatch: true });
const runDiagnosticsCall = rpc.declare({ object: 'proxy_guard', method: 'run_diagnostics', expect: { '': {} }, reject: true, nobatch: true });
const statusWarningAfterMs = 5000;
const blockLabels = {
    passwall_path: _("Waiting for verified firewall rules"),
    schedule: _("Scheduled Internet block in effect"), schedule_confirmation: _("Waiting for a check after the scheduled window"),
    api: _("Timed API block"), services: _("Waiting for proxy client services"),
    exit_mismatch: _("Exit IPv4 differs from the expected address"), exit_unavailable: _("Exit IPv4 could not be verified"),
    connectivity: _("Connectivity check failed"), udp: _("UDP proxy path check failed"), permit: _("Waiting for a new access permit")
};
const phases = {
    waiting_interface: _("Waiting for LAN interface"), disabled: _("Disabled"), starting: _("Waiting for proxy startup"), healthy: _("Proxy healthy"),
    suspect: _("Possible failure"), blocked: _("Internet blocked"), down: _("Proxy failure (monitor only)"),
    recovering: _("Confirming recovery"), scheduled: _("Scheduled Internet block in effect"), error: _("Attention required"), unavailable: _("Service not started")
};
const enforcement = {
    off: _("Blocking is off"), allowing: _("Proxy Guard allows protected devices to access the Internet"), blocked: _("Proxy Guard blocks Internet access for protected devices"),
    missing: _("Protection rules are missing; protection cannot be confirmed"), unknown: _("Cannot verify firewall state"),
    unverified: _("Configuration or environment error; protection is unverified")
};
const apiUuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const weekdays = [_("Monday"), _("Tuesday"), _("Wednesday"), _("Thursday"), _("Friday"), _("Saturday"), _("Sunday")];

function scheduleText(schedule, mode) {
    if (!schedule || !schedule.enabled) return _("Scheduled Internet blocking is off");
    if (!schedule.start || !schedule.finish) return _("Awaiting verification");
    const repeat = schedule.repeat_mode === 'weekdays' ?
        (schedule.weekdays || []).map(day => weekdays[day - 1]).filter(Boolean).join(_(", ")) : _("Every day");
    const interval = schedule.start + '–' + schedule.finish + ' (' + (schedule.timezone || 'UTC+00:00') + ')';
    const overnight = schedule.finish < schedule.start ? ' · ' + _("Ends the next day") : '';
    const status = mode === 'monitor' ? _(" · Monitor only; no blocking") :
        schedule.active ? _(" · Within the scheduled window") : '';
    return repeat + ' ' + isolateLtr(interval) + overnight + status;
}

function isolateLtr(value) {
    return '\u2066' + value + '\u2069';
}

function setText(node, value) {
    if (node.textContent !== value) node.textContent = value;
}

function formatTime(epoch) {
    return epoch ? new Date(epoch * 1000).toLocaleString() : _("Not available");
}

function fastText(f) {
    if (!f || !f.enabled) return '';
    if (f.stale) return _("Service monitor status is unavailable; awaiting verification");
    const running = name => f.required && f.required[name] === false ? _("Not configured") : f[name] ? _("Running") : _("Not running");
    let text = (f.client || '') + ' TCP: ' + running('tcp') + ' · UDP: ' + running('udp') + ' · DNS: ' + running('dns');
    return text;
}

function clientText(c) {
    if (!c) return _("Service monitoring is disabled");
    const errors = {
        multiple_clients_select_one:_("Multiple clients found; select one"),
        no_supported_client_installed:_("No supported proxy client found"),
        selected_client_not_installed:_("Selected proxy client is not installed"),
        unsupported_proxy_client:_("Unsupported proxy client"),
        client_socks_auth_unavailable:_("Client SOCKS authentication could not be prepared"),
        client_runtime_profile_unavailable:_("Client runtime configuration is unavailable"),
        client_listener_configuration_unavailable:_("Client listener configuration could not be verified"),
        client_dns_listener_unavailable:_("Client DNS listener could not be verified"),
        client_adapter_unavailable:_("Client adapter is unavailable"),
        multiple_client_profiles:_("Multiple active profiles require verification"),
        too_many_client_profiles:_("Client profile limit exceeded")
    };
    return (c.name === 'auto' ? _("Automatic detection") : c.name || _("Unknown")) +
        (c.error ? ' · ' + (errors[c.error] || _("Unavailable")) : '');
}

function passwallLogText(f) {
    if (f && f.enabled && f.stale) return _("Service monitor status is unavailable; awaiting verification");
    const log = f && f.log_watch;
    if (!log || !log.enabled) return _("Client log monitoring is off");
    if (log.verifying) return _("Verifying proxy services and reachability after a log gap");
    const readiness={
        waiting_for_completion: _("Client log has a gap; waiting for a new completion entry"),
        services_unverified: _("Waiting for proxy client services"),
        stabilizing: _("Awaiting verification"),
        profile_unavailable: _("Client runtime configuration is unavailable"),
        socks_owner_unverified: _("Listener owner could not be verified"),
        forwarding_unsupported: _("Proxy forwarding rules could not be verified"),
        rule_read_failed: _("Proxy forwarding rules could not be verified"),
        dispatch_unverified: _("Proxy forwarding rules could not be verified")
    };
    if (log.pending && readiness[log.readiness])
        return readiness[log.readiness] + _("; last read: ") + formatTime(log.checked_at);
    if (!log.available) return _("Cannot read client log; service and proxy checks continue");
    if (log.clock_error) return _("Log time is invalid or outdated; it cannot confirm recovery");
    const events = {restart:_("Service restart requested"), rules_removed:_("Proxy rules removed"),
        sets_cleared:_("Rule sets cleared"), stopped:_("Proxy programs stopped"),
        rules_loading:_("Proxy rules are being loaded"), start_failed:_("Proxy startup failed"),
        complete:_("Startup completed"), cancelled:_("Restart cancelled"), gap:_("Log records were missed"),
        verified_after_gap:_("Verified after the log gap")};
    return (log.pending ? _("Waiting for this restart to finish") : _("Monitoring new log entries")) +
        (log.event ? _("; last event: ") + (events[log.event] || _("Unknown state")) + ' · ' + formatTime(log.event_time || log.observed_at) : '') +
        _("; last read: ") + formatTime(log.checked_at);
}

function blockLabel(s, code) {
    if (code === 'exit_mismatch' && s.exit_check?.mismatch_pending && s.exit_check.outcome !== 'mismatch')
        return _("Waiting for a matching exit IPv4");
    return Object.prototype.hasOwnProperty.call(blockLabels, code) ? blockLabels[code] : null;
}

function activityText(s) {
    if (s.phase === "waiting_interface") return _("Waiting for LAN interface");
    if (['missing', 'unknown', 'unverified'].includes(s.enforcement)) return enforcement[s.enforcement];
    const f = s.fast_watch;
    const monitor = s.mode === 'monitor';
    if (f && f.stale) return _("Service monitor status is unavailable; awaiting verification");
    if (!monitor && s.enforcement === 'blocked' && s.schedule?.active) return phases.scheduled;
    if (!monitor && s.enforcement === 'blocked' && s.block_reasons?.includes('api'))
        return _("API timed block is active");
    if (s.passwall_path_pending && s.probe_waiting === 'path' && !s.probe_running)
        return pgI18n.runtime('等待防火墙规则核验');
    if (f) {
        if (f.phase === 'log_wait' || (f.log_watch && f.log_watch.pending)) return _("Waiting for client startup and configured services to recover");
        if (f.phase === 'boot_wait') return _("Waiting for configured proxy services to start");
        if (s.probe_waiting === 'startup' && (f.phase === 'delay' || f.phase === 'sensitive'))
            return phases.starting;
        if (f.phase === 'delay') {
            const delay = monitor ? _("Monitoring only. Proxy checks resume in %s seconds.") :
                _("Recovery checks start in %s seconds.");
            return Number.isFinite(f.wait_remaining) ? delay.replace('%s', Math.max(0, Math.ceil(f.wait_remaining))) : _("Awaiting verification");
        }
        if (f.phase === 'sensitive') {
            if (f.holding || (!monitor && s.enforcement !== 'allowing'))
                return monitor ? _("Monitoring only; confirming proxy recovery") : _("Validating the proxy before restoring access");
            if (!(f.stable_required > 0)) return _("Proxy check passed");
            const progress = Math.min(f.stable_elapsed || 0, f.stable_required) + '/' + f.stable_required;
            return (monitor ? _("Monitoring only. Enhanced monitoring: %s seconds.") :
                _("Access allowed. Enhanced monitoring: %s seconds.")).replace('%s', isolateLtr(progress));
        }
    }
    if (!monitor && s.enforcement === 'blocked') {
        // The worker may still report its startup wait after another detector
        // has established the cause of the current block.
        const fault = s.block_reasons?.find(code =>
            ['exit_mismatch', 'exit_unavailable', 'udp', 'connectivity'].includes(code));
        if (fault) return blockLabel(s, fault);
    }
    if (s.probe_waiting === 'startup') return phases.starting;
    // Kernel permits can expire before the next worker/watch snapshot is published.
    // Completed check results stay historical; current access text follows enforcement.
    if (!monitor && s.enforcement === 'blocked' && ['healthy','suspect'].includes(s.phase))
        return _("Waiting for the required successful proxy checks");
    return eventText(s.reason) || phases[s.phase] || _("Unknown state");
}

function exitResultText(exit, observed) {
    if (!exit || !exit.enabled)
        return observed ? observed + ' · ' + _("Exit IP verification is disabled") : _("Exit IP verification is disabled");
    const labels = {
        match: _("Passed"), mismatch: _("Exit IPv4 differs from the expected address"),
        timeout: _("Exit IPv4 lookup timed out"), unavailable: _("Exit IPv4 could not be verified"),
        skipped: _("Exit IPv4 check skipped this round")
    };
    const unavailable = {missing_ip: _("No exit IP address in the response"), invalid_ip: _("Invalid exit IP address in the response"),
        ipv6_only: _("Only IPv6 was returned")};
    const value = (exit.outcome === 'unavailable' && unavailable[exit.reason]) || labels[exit.outcome] || _("Waiting for the exit IPv4 check");
    const addresses = exit.observed ? _("; observed ") + isolateLtr(exit.observed) +
        (exit.expected ? _("; expected ") + isolateLtr(exit.expected) : '') : '';
    const pending = exit.mismatch_pending && exit.outcome !== 'mismatch' ? ' · ' + _("Waiting for a matching exit IPv4") : '';
    return value + addresses + pending + (exit.via ? ' · ' + isolateLtr(exit.via) : '');
}

const recoveryReasons = {heartbeat_monitor:_("Official HTTPS monitor heartbeat expired"),main_heartbeat:_("Connectivity monitor heartbeat expired"),fast_heartbeat:_("Service monitor heartbeat expired"),
    execution_errors:_("Repeated plugin execution errors"),recovery_timeout:_("Previous restart did not complete"),configuration:_("Configuration requires attention")};
function validPort(value) {
    return /^\d+$/.test(String(value)) && Number(value) >= 1 && Number(value) <= 65535;
}

function checkResultText(s) {
    if (s.phase === 'disabled') return _("Disabled");
    if (s.check_mode === 'public') {
        const h=s.heartbeat || {};
        if (h.checked_at) return checkText(h.checked_at, h.connectivity_ok ?? h.last_ok, h.stale || s.stale, h.curl_code === 28);
        if (!s.last_https_at && h.probing && !s.stale) return _("Proxy check in progress");
        return checkText(s.last_https_at, s.last_https_ok ?? s.last_connectivity_ok, s.stale || h.stale);
    }
    if (!s.last_probe_at && s.probe_running && !s.stale) return _("Proxy check in progress");
    return checkText(s.last_probe_at, s.last_connectivity_ok ?? s.last_probe_ok, s.stale);
}

function checkText(time, passed, stale, timedOut) {
    if (!time) return _("No completed checks yet");
    const outcome=passed === true ? _("Passed") : timedOut ? _("Check timed out") : passed === false ? _("Failed") : _("Awaiting verification");
    return outcome + ' · ' + formatTime(time) + (stale ? _(" · No recent update from the monitor") : '');
}
function udpCheckText(probe) {
    if (!probe || !probe.enabled) return _("UDP proxy path check is disabled");
    if (probe.skipped) return _("UDP check skipped this round because the required checks did not pass");
    if (typeof probe.ok !== 'boolean') return _("No completed checks yet");
    return (probe.ok ? _("Passed") : probe.timed_out ? _("Check timed out") : _("Failed")) +
        (Number.isFinite(probe.milliseconds) ? ' · ' + isolateLtr(probe.milliseconds + ' ms') : '') +
        (probe.checked_at ? ' · ' + formatTime(probe.checked_at) : '');
}

function recoveryText(s) {
    const condition = recoveryCondition(s);
    return s.enforcement === 'blocked' && s.block_reasons?.length > 1 ?
        condition + ' · ' + _("All listed reasons for blocking must clear before access can resume.") : condition;
}

function recoveryCondition(s) {
    if (s.phase === 'disabled') return _("Protection is disabled; no recovery is pending");
    if (s.interface_waiting || s.phase === 'waiting_interface') return _("Waiting for LAN interface");
    if (s.mode === 'monitor' || s.enforcement === 'off') return _("No recovery is pending");
    if (['missing','unknown','unverified'].includes(s.enforcement)) return _("Resolve the reported error before protection can be confirmed");
    if (s.schedule && s.schedule.active) {
        if (!s.schedule.finish) return _("Waiting for the scheduled window to end");
        const finish = s.schedule.finish + ' ' + (s.schedule.timezone || 'UTC+00:00');
        return _("Waiting for the scheduled window to end") + ' · ' + isolateLtr(finish);
    }
    if (s.enforcement === 'blocked' && s.block_reasons?.includes('passwall_path'))
        return blockLabels.passwall_path;
    const f=s.fast_watch || {};
    if (f.phase === 'delay') return _("Internet remains blocked during the waiting period; external checks have not started");
    if (f.phase === 'boot_wait' || f.phase === 'log_wait' || f.log_watch && f.log_watch.pending) return _("Waiting for client startup and configured services to recover");
    if (s.enforcement === 'blocked' && s.block_reasons?.includes('exit_mismatch'))
        return _("Check the expected exit IPv4. The proxy must report a matching address.");
    if (s.enforcement === 'blocked' && s.block_reasons?.includes('api'))
        return _("Waiting for timed API blocks to expire or be canceled");
    if (f.phase === 'sensitive' && (f.holding || s.enforcement !== 'allowing')) return _("Waiting for proxy verification before restoring access");
    if (f.phase === 'sensitive' && f.stable_required > 0) return _("Proxy Guard allows access during enhanced monitoring. A confirmed failure blocks access again.");
    return s.enforcement === 'blocked' ? _("Waiting for the required successful proxy checks") : _("No recovery is pending");
}

function supervisionText(s) {
    if (!s) return _("Self-check is waiting for its first update");
    if (s.stale) return _("Plugin status updates are overdue. Check the plugin services.");
    const labels = {disabled:_("Protection is turned off"),stopped:_("Stopped by user"),watching:_("Automatic plugin restart is off"),
        starting:_("Allowing time for checks to start"),healthy:_("Plugin monitors are responding"),suspect:_("Rechecking a delayed heartbeat"),
        queued:_("Restarting this plugin"),cooldown:_("Waiting until the next plugin restart is allowed"),limited:_("Automatic restart limit reached"),
        config_error:_("Check the settings. Automatic plugin restart is paused."),control_error:_("Service control state needs verification")};
    return (labels[s.state] || _("Unknown state")) + (s.restart_count != null ? _("; restarts in this window: ") + s.restart_count : '') +
        (s.restart_limit != null ? '/' + s.restart_limit : '') +
        (s.reason ? ' · ' + (recoveryReasons[s.reason] || _("Check plugin services")) : '') +
        (s.last_reason ? _("; last restart: ") + (recoveryReasons[s.last_reason] || _("Check plugin services")) + ' · ' + formatTime(s.last_restart_at) : '') +
        (s.last_restart_result === 'recovered' ? _("; monitors recovered after restart") : '') +
        (s.retry_in ? _("; seconds until retry: ") + Math.ceil(s.retry_in) : '');
}
const causeLabels = {boot:_("Startup"),watchdog:_("Service monitor interrupted"),worker:_("Connectivity monitor delayed"),
    log:_("Client lifecycle log changed"),services:_("Configured proxy service interrupted"),interruption:_("Service or proxy interruption"),schedule:_("Scheduled Internet block ended"),
    maintenance:_("Remote maintenance"),remote:_("Remote service unavailable")};
// Keep records written before the terminology update readable.
const earlierEventText = {
    '代理验证通过，已放行并进入敏感观察': '代理验证通过，开始加强监测',
    '定时保护结束，已放行并进入敏感观察，不执行故障等待': '定时断网结束，开始加强监测',
    '等待定时保护结束后的检测': '定时断网已结束，等待代理检测通过',
    '代理验证通过，进入敏感观察': '代理验证通过，开始加强监测',
    '定时保护结束，直接进入敏感观察': '定时断网结束，开始加强监测',
    '定时保护结束，使用已验证的代理状态并进入敏感观察': '定时断网结束，代理已通过验证',
    '快速保护等待结束，开始敏感检测': '等待结束，开始验证代理是否恢复',
    '正在敏感检测，等待代理验证通过': '正在重新验证代理连接',
    '快速保护观察结束，已恢复日常检测频率': '加强监测结束，恢复常规检测',
    '健康许可已过期，外网已阻断，重新确认代理状态': '放行已到期，验证代理期间阻断外网'
};
// Use the mode recorded with the event, even when the user has since switched modes.
function eventText(message) {
    if (typeof message !== 'string') return '';
    const suffix = message.endsWith('（仅监测，未阻断）') ? '（仅监测，未阻断）' : '';
    if (suffix) {
        message = message.replace('代理客户端日志显示服务或规则正在变更，已阻断并等待恢复', '代理客户端的服务或规则正在变更，等待恢复')
            .replace('健康许可已过期，外网已阻断，重新确认代理状态', '正在重新验证代理连接')
            .replace('健康许可不可用，外网已阻断，重新确认代理状态', '正在重新验证代理连接')
            .replace('代理探测已通过，等待快速保护确认放行', '代理检测正常');
    }
    const value = message.slice(0, message.length - suffix.length);
    if (Object.prototype.hasOwnProperty.call(earlierEventText, value))
        return pgI18n.runtime(earlierEventText[value] + suffix);
    const text = pgI18n.runtime(message);
    // Keep the start, end and time zone together, as in the schedule status row.
    return pgI18n.direction() === 'rtl'
        ? text.replace(/\d{2}:\d{2}:\d{2}–\d{2}:\d{2}:\d{2} \(UTC[+-]\d{2}:\d{2}\)/g, isolateLtr)
        : text;
}

function incidentText(e) {
    if (!e) return _("No recovery event recorded");
    return formatTime(e.started_at) + ' · ' + Object.keys(causeLabels).filter(k => e.causes && e.causes[k]).map(k => causeLabels[k]).join(' / ') +
        _("; wait resets: ") + (e.resets || 0) + _("; elapsed seconds: ") + Math.floor(e.elapsed || 0) +
        (e.superseded ? _("; superseded by a later recovery record") : e.completed_uptime != null ? _("; recovery checks completed") : e.holding ? _("; waiting for proxy verification") : _("; proxy verified, monitoring"));
}
function readStatus(overview = false) {
    return statusCall(overview).then(s => {
        if (s.ok === false)
            throw new Error(pgI18n.runtime(s.error) || _("Cannot read plugin status or logs"));
        if (!Object.prototype.hasOwnProperty.call(phases, s.phase) ||
            !Object.prototype.hasOwnProperty.call(enforcement, s.enforcement))
            throw new Error(_("Invalid status or log response"));
        return s;
    });
}

function readLogs() {
    return logsCall().then(logs => {
        if (logs.ok === false)
            throw new Error(pgI18n.runtime(logs.error) || _("Cannot read plugin status or logs"));
        if (!Array.isArray(logs.entries)) throw new Error(_("Invalid status or log response"));
        if (logs.details != null && !Array.isArray(logs.details)) throw new Error(_("Invalid status or log response"));
        return logs;
    });
}

return view.extend({
    load: function() {
        // A temporary status/log failure must not prevent rendering the page
        // and registering its automatic retries.
        return uci.load('proxy_guard');
    },

    updateStatus: function(s) {
        this.lastStatus = s;
        const log = s.fast_watch && s.fast_watch.log_watch;
        const waiting = s.interface_waiting === true;
        const fault = (['missing', 'unknown', 'unverified'].includes(s.enforcement) && !waiting) || s.stale ||
            (s.fast_watch && s.fast_watch.enabled && s.fast_watch.stale) ||
            (s.phase !== 'disabled' && s.supervision && s.supervision.enabled && s.supervision.stale) ||
            (log && log.enabled && (!log.available || log.clock_error));
        const titles = {off: s.phase === 'disabled' ? _("Protection is turned off") : _("Monitoring only; no access restrictions"),
            allowing: _("Internet access allowed"), blocked: _("Internet access blocked")};
        const row = (key, label, value) => {
            const existing = this.statusRows.get(key);
            if (existing) {
                setText(existing.value, value);
                return existing.node;
            }
            const valueNode = E('span', {}, [value]);
            const node = E('div', {class:'pg-status-row'},
                [E('strong', {}, [label]), valueNode]);
            this.statusRows.set(key, {node, value:valueNode});
            return node;
        };
        const statusClass = 'alert-message ' + (fault ? 'danger' : waiting || s.enforcement === 'blocked' ? 'warning' : 'notice');
        if (this.statusBox.className !== statusClass) this.statusBox.className = statusClass;
        const failures=s.failure_progress;
        const writes=[s.permit && s.permit.commit,s.heartbeat && s.heartbeat.lease_write,s.fast_watch && s.fast_watch.lease_write];
        const staleNote = _(" · No recent update from the monitor");
        const exit = exitResultText(s.exit_check, s.observed_exit4) +
            (s.exit_check?.outcome && (s.stale || (s.check_mode === 'public' && s.heartbeat?.stale)) ? staleNote : '');
        const udp = udpCheckText(s.udp_probe) + (s.stale && s.udp_probe?.enabled &&
            (s.udp_probe.skipped || typeof s.udp_probe.ok === 'boolean') ? staleNote : '');
        const reasons=(s.block_reasons || []).map(code => blockLabel(s, code)).filter(Boolean);
        setText(this.statusHeading, fault ? _("Protection status needs verification") :
            waiting ? _("Waiting for LAN interface") : titles[s.enforcement] || _("Awaiting verification"));
        const rows = [
            this.statusHeading,
            row('access', _("Internet access status"), waiting ? _("Interface not ready; protection coverage is unverified") : enforcement[s.enforcement] || _("Awaiting verification")),
            row('latest-check', _("Latest HTTPS connectivity check"), checkResultText(s)),
            ...(s.permit && s.enabled && s.mode === 'guard' && writes.some(write => write && write.result === 'busy') ?
                [row('firewall-update', _("Firewall update"), _("Firewall busy; retrying the permit update"))] : []),
            ...(s.ipv6_scope && s.ipv6_scope.state === 'changed' ?
                [row('ipv6-scope', _("IPv6 protection scope"), _("New IPv6 prefixes are outside the current scope. Review the protected IPv6 addresses."))] :
                s.ipv6_scope && s.ipv6_scope.state === 'unavailable' ?
                [row('ipv6-scope', _("IPv6 protection scope"), _("Awaiting verification"))] : []),
            ...(failures && failures.count > 0 && failures.threshold > 0 && !s.stale ? [
                row('failed-checks', _("Consecutive failed checks"), failures.count + ' / ' + failures.threshold)
            ] : []),
            ...(reasons.length && s.enforcement === 'blocked' ? [row('block-reasons', _("Reasons for blocking Internet access"), reasons.join(_("; ")))] : []),
            row('protection-reason', _("Current status"), pgI18n.runtime(s.firewall_error) || activityText(s)),
            row('recovery', _("What is needed to restore access"), recoveryText(s)),
            row('client', _("Proxy client"), clientText(s.client)),
            row('client-services', _("Proxy client services"), fastText(s.fast_watch) || _("Service monitoring is disabled")),
            row('client-log', _("Proxy client runtime log"), passwallLogText(s.fast_watch)),
            row('schedule', _("Schedule"), s.phase === 'disabled' ? _("Proxy Guard is off. Scheduled Internet blocks will not run.") : scheduleText(s.schedule, s.mode)),
            row('exit', _("Observed proxy exit"), exit),
            ...(s.check_mode === 'public' ? [] : [row('https-checks', _("HTTPS connectivity checks"), (s.probes || []).map(p => (p.host || _("Unknown")) + (p.via ? ' → ' + p.via : '') +
                _(": ") + (p.ok ? _("Success") : p.curl_code === 28 ? _("Check timed out") : _("Failed")) +
                (Number.isFinite(p.milliseconds) ? _(", ") + isolateLtr(p.milliseconds + ' ms') : '')).join(_("; ")) || _("No completed checks yet"))]),
            row('udp-check', _("UDP proxy path check"), udp),
            row('self-check', _("Plugin self-check"), supervisionText(s.supervision)),
            row('resources', _("Plugin resource usage"), s.supervision && s.supervision.resources ?
                _("Memory (RSS)") + ': ' + s.supervision.resources.rss_kib + ' KiB · ' + _("CPU (total)") + ': ' + (s.supervision.resources.cpu_percent == null || s.supervision.resources.cpu_basis !== 'all_online_cpus' ? _("Sampling") : s.supervision.resources.cpu_percent + '%') +
                ' · ' + _("Logical processors") + ': ' + (s.supervision.resources.cpu_cores || _("Unknown")) +
                ' · ' + _("Process count") + ': ' + s.supervision.resources.process_count + ' · ' + _("Logs in RAM") + ': ' + s.supervision.resources.log_bytes + ' B' : _("Resource statistics are disabled or awaiting the first sample")),
            row('recovery-event', _("Current recovery progress"), incidentText(s.fast_watch && s.fast_watch.episode)),
            ...(!s.enabled && s.stale ? [this.statusMonitorNote] : [])
        ];
        const current = this.statusBox.childNodes;
        if (current.length === rows.length && rows.every((node, index) => node === current[index])) return;

        // Leave surrounding rows in place when a conditional row appears or disappears.
        for (const node of Array.from(current)) {
            if (!rows.includes(node)) this.statusBox.removeChild(node);
        }
        for (const [index, node] of rows.entries()) {
            if (node !== current[index]) this.statusBox.insertBefore(node, current[index] || null);
        }
    },

    updateLogs: function(logs) {
        this.lastLogs = logs;
        const stages={permit_expired:_("Access permit expired"),boot_wait:_("Waiting for startup"),boot_ready:_("Startup wait begins"),blocked:_("Interruption detected"),
            sensitive:_("Recovery checks begin"),log_ready:_("Startup log and services indicate recovery"),restored:_("Proxy check passed"),
            schedule_sensitive:_("Scheduled Internet block ended"),normal:_("Routine checks resumed")};
        if (this.incidentBox) setText(this.incidentBox, (logs.incidents || []).slice(-10).map(item =>
            incidentText(item.summary) + '\n  ' + (item.steps || []).filter(step => Object.prototype.hasOwnProperty.call(stages,step.stage))
                .map(step => '+' + Math.floor(step.elapsed || 0) + 's ' + stages[step.stage]).join(' → ')).join('\n\n') || _("No recovery event recorded"));
        const format = entries => entries.map(e => formatTime(e.time) + ' [' + e.level + '] ' + eventText(e.message) +
            (apiUuidPattern.test(e.api_uuid || '') ? ' · UUID ' + e.api_uuid : '')).join('\n') || _("No log entries");
        setText(this.logBox, format(logs.entries));
        setText(this.checkLogBox, format(logs.details || []));
        let warning = logs.skipped ? _("Some damaged log entries were skipped: ") + logs.skipped : '';
        if (Array.isArray(logs.warnings) && logs.warnings.length)
            warning += (warning ? ' · ' : '') + _("Some plugin logs could not be written or cleared.") + ' (' +
                logs.warnings.map(row => row.source).join(', ') + ')';
        setText(this.logWarning, warning);
    },

    updateApiCredentials: function(uuid, message) {
        const field = this.apiUuidField;
        if (field.value !== uuid) field.value = uuid;
        this.apiUuidCopy.disabled = !uuid;
        this.apiUuidReplace.disabled = !uuid;
        setText(this.apiUuidHint, message);
    },

    refreshApiCredentials: function() {
        if (!this.apiUuidField || this.apiCredentialsRequest) return this.apiCredentialsRequest;
        const request = apiCredentialsCall().then(result => {
            if (this.apiCredentialsRequest !== request) return;
            if (!result.ok) throw new Error();
            const uuid = apiUuidPattern.test(result.uuid || '') ? result.uuid : '';
            const pending = _("Waiting for the API UUID after settings are confirmed");
            const hint = result.enabled ? pending : _("The API is disabled") + ' · ' + pending;
            this.updateApiCredentials(uuid, uuid ? '' : hint);
        }).catch(() => {
            if (this.apiCredentialsRequest === request)
                this.updateApiCredentials('', _("Cannot read the current API UUID"));
        }).finally(() => {
            if (this.apiCredentialsRequest === request) this.apiCredentialsRequest = null;
        });
        this.apiCredentialsRequest = request;
        return request;
    },

    confirmAction: function(label, message, action) {
        let closed = false;
        const finish = confirmed => {
            if (closed) return;
            closed = true;
            ui.hideModal();
            if (confirmed) return action();
        };
        pgI18n.modal(ui, label, [
            E('p', {}, [message]),
            E('div', {class:'pg-dialog-actions'}, [
                E('button', {type:'button', class:'cbi-button cbi-button-neutral', click:() => finish(false)}, [_("Cancel")]),
                E('button', {type:'button', class:'cbi-button cbi-button-negative', click:() => finish(true)}, [label])
            ])
        ]);
    },

    confirmApiUuidReplacement: function() {
        const previous = this.apiUuidField.value;
        if (!apiUuidPattern.test(previous)) return;
        this.confirmAction(_("Replace UUID"),
            _("The old UUID will stop working immediately. Update all apps that use it. Existing timed blocks will keep their original expiry times."),
            () => this.replaceApiUuid(previous));
    },

    replaceApiUuid: function(previous) {
        if (!apiUuidPattern.test(previous) || previous !== this.apiUuidField.value) {
            this.showActionError(new Error(_("The UUID changed. Check the current UUID and try again.")));
            return;
        }
        this.updateApiCredentials('', _("Replacing API UUID…"));
        // A read that started before rotation may return the old UUID.
        const request = apiRotateUuidCall(previous).then(result => {
            if (!result.ok || !apiUuidPattern.test(result.uuid || '') || result.uuid === previous)
                throw new Error();
            this.updateApiCredentials(result.uuid, _("API UUID replaced"));
        }).catch(() => {
            this.showActionError(new Error(_("Cannot replace the API UUID")));
            this.apiCredentialsRequest = null;
            return this.refreshApiCredentials();
        }).finally(() => {
            if (this.apiCredentialsRequest === request) this.apiCredentialsRequest = null;
        });
        this.apiCredentialsRequest = request;
        return request;
    },

    refreshStatus: function(fresh = false) {
        if (document.hidden) return this.statusRequest;
        if (fresh && this.statusRequest) {
            // The router may already have sampled the previous state. Drain that
            // response and request one new sample before showing a result.
            this.statusSuperseded = true;
            if (performance.now() <= this.statusWarningAt) {
                this.statusBox.className = 'alert-message notice';
                setText(this.statusBox, _("Awaiting verification"));
            }
        }
        // The poll callback remains runnable during slow RPCs. Only one
        // status request is in flight; stale success must not remain green.
        if (performance.now() > this.statusWarningAt) {
            const message = _("Status updates are delayed; retrying automatically. Protection cannot be confirmed.");
            if (this.statusBox.textContent !== message) {
                this.statusBox.className = 'alert-message danger';
                this.statusBox.textContent = message;
            }
        }
        if (this.statusRequest) return this.statusRequest;
        this.statusSuperseded = false;
        const requestedAt = performance.now();
        this.statusRequest = readStatus(true).then(s => {
            if (this.statusSuperseded || document.hidden) return;
            if (performance.now() - requestedAt >= statusWarningAfterMs) {
                this.statusWarningAt = 0;
                this.statusSuperseded = true;
                return;
            }
            this.updateStatus(s);
            this.statusWarningAt = requestedAt + statusWarningAfterMs;
        }).catch(err => {
            if (this.statusSuperseded || document.hidden) return;
            this.statusBox.className = 'alert-message danger';
            setText(this.statusBox, _("Cannot read status; protection cannot be confirmed: ") + pgI18n.runtime(err.message));
        }).finally(() => {
            this.statusRequest = null;
            if (this.statusSuperseded && !document.hidden) return this.refreshStatus();
        });
        return this.statusRequest;
    },

    readLogSnapshot: function() {
        if (this.logsRequest) return this.logsRequest;
        const request = readLogs().then(logs => {
            if (this.logsRequest === request) this.updateLogs(logs);
        }).catch(err => {
            if (this.logsRequest !== request) return;
            this.lastLogs = null;
            setText(this.logBox, _("Cannot read plugin logs."));
            setText(this.checkLogBox, '');
            setText(this.incidentBox, '');
            setText(this.logWarning, '');
        }).finally(() => {
            if (this.logsRequest === request) this.logsRequest = null;
        });
        this.logsRequest = request;
        return request;
    },

    refreshLogs: function() {
        return this.clearLogsRequest || this.readLogSnapshot();
    },

    confirmClearLogs: function() {
        if (this.clearLogsRequest) return this.clearLogsRequest;
        this.confirmAction(_("Clear logs and recovery history"),
            _("This permanently clears plugin events, check details and recovery history from this page. Protection and copies in the system log are unaffected."),
            () => this.clearLogs());
    },

    clearLogs: function() {
        if (this.clearLogsRequest) return this.clearLogsRequest;
        this.clearLogsRequest = clearCall().then(result => {
            if (!result.ok) throw new Error(pgI18n.runtime(result.error) || _("Failed to clear logs"));
            // A read started before the clear can still return the old log.
            this.logsRequest = null;
            this.updateLogs({entries: []});
            return this.readLogSnapshot();
        }).catch(err => this.showActionError(err)).finally(() => { this.clearLogsRequest = null; });
        return this.clearLogsRequest;
    },

    refresh: function(freshStatus = false) {
        return Promise.all([this.refreshStatus(freshStatus), this.refreshLogs()]);
    },

    currentDraft: function() {
        const draft = Object.assign({}, uci.get ? uci.get('proxy_guard', 'main') : {}, this.extraDraft || {});
        for (const key of this.removedDraft || []) delete draft[key];
        this.formSection.children.forEach(option => {
            if (!option.option || /^[._]/.test(option.option)) return;
            const value = option.formvalue('main');
            if (value != null) draft[option.option] = value;
        });
        return draft;
    },

    diagnosticResult: function(id, message) {
        return E('pre', {id, role:'status', dir:'auto',
            style:'max-height:50vh;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere;unicode-bidi:plaintext;'}, message ? [message] : []);
    },

    showDiagnosticModal: function(title, children, actions = []) {
        pgI18n.modal(ui, title, [E('style', {}, [
            '.pg-guard .pg-diagnostic-raw[hidden]{display:none}'
        ]), ...children, E('div', {class:'pg-dialog-actions'}, [
            ...actions, E('button', {type:'button', class:'cbi-button cbi-button-neutral', click:ui.hideModal}, [_("Close")])
        ])]);
    },

    probeListenerLines: function(socks) {
        if (!socks || !Number.isInteger(socks.port)) return [];
        const endpoint = isolateLtr('127.0.0.1:' + socks.port);
        const lines = [_("SOCKS port") + ' · ' + endpoint];
        if (!socks.owner) {
            lines.push(_("Listener owner could not be verified"));
        } else {
            const owner = socks.owner;
            lines.push(_("Proxy process") + ' · ' + isolateLtr([owner.client, owner.core, 'PID ' + owner.pid].join(' · ')));
            if (owner.config) lines.push(isolateLtr(owner.config));
        }
        return lines;
    },

    testProxy: function() {
        if (this.testProxyRequest) return this.testProxyRequest;
        const draft = JSON.stringify(this.currentDraft());
        const box = this.diagnosticResult('pg-test-proxy', _("Testing HTTPS with the form settings…"));
        const detail = this.diagnosticResult('pg-run-diagnostics');

        detail.hidden = true;
        detail.classList.add('pg-diagnostic-raw');
        const run = E('button', {type:'button', class:'cbi-button cbi-button-action important',
            'aria-controls':'pg-run-diagnostics',
            click:ui.createHandlerFn(this, () => this.runDiagnostics(detail))}, [_("Run official HTTPS diagnostics")]);
        this.showDiagnosticModal(_("Test proxy settings in this form"), [
            E('p', {}, [_("This test uses the form settings to check HTTPS through SOCKS and verify the exit IPv4 if enabled. It skips UDP and leaves protection unchanged. Check the overview for current access.")]),
            box,
            E('p', {class:'cbi-value-description'}, [_("Official diagnostics use the applied proxy settings to contact hb.pghb.app/f, even when routine checks use third-party sites.")]),
            detail
        ], [run]);
        const errors={busy:_("A proxy test is already running"), invalid_draft:_("Check the connection settings and try again")};
        this.testProxyRequest=testProxyCall(draft).then(result => {
            if (!result.ok) {
                box.textContent=(errors[result.error] || _("The proxy test could not run")) + (result.detail ? ' · ' + pgSetup.errorMessage(result.detail) : '');
                return;
            }
            const summary = !result.complete ? _("The test time limit was reached before all checks finished") :
                result.connectivity_ok ? _("HTTPS connectivity passed") : _("HTTPS connectivity failed");
            const lines = [summary + (Number.isFinite(result.milliseconds) ? ' · ' + isolateLtr(result.milliseconds + ' ms') : ''), ...this.probeListenerLines(result.socks)];
            for (const check of result.checks || []) {
                const host = (check.host || _("Unknown")) + (check.via ? ' → ' + check.via : '');
                const info = check.ok ? '' : this.httpsError(check);
                lines.push(isolateLtr(host) + ' · ' + (check.ok ? _("Passed") : _("Failed")) +
                    (info ? ' · ' + info : '') + (check.http_code ? ' · HTTP ' + check.http_code : '') +
                    (Number.isFinite(check.curl_code) ? ' · curl ' + check.curl_code : '') +
                    (Number.isFinite(check.milliseconds) ? ' · ' + isolateLtr(check.milliseconds + ' ms') : ''));
            }
            if (result.exit_check && result.exit_check.enabled || result.observed_exit4) {
                lines.push(_("Observed proxy exit") + ' · ' + exitResultText(result.exit_check,result.observed_exit4));
            }
            box.textContent=lines.join('\n');
        }).catch(() => { box.textContent=_("The proxy test could not run"); })
            .finally(() => { this.testProxyRequest=null; });
        return this.testProxyRequest;
    },

    httpsError: function(check) {
        switch (check.curl_code) {
        case 7:
            return _("Connection failed. Check the proxy and network.");
        case 28:
            return check.received_http_status >= 200 ?
                _("The HTTPS response began before the request timed out.") : _("The HTTPS request timed out. Try again later.");
        case 35:
            return _("TLS handshake failed. Check the proxy connection and TLS compatibility.");
        case 60:
            return _("Server certificate verification failed. Check the router clock and trusted certificates.");
        case 77:
            return _("Cannot read the trusted certificates. Check the router certificate store.");
        }
        return '';
    },

    runDiagnostics: function(box) {
        box.hidden = false;
        box.textContent = _("Running detailed diagnostics...");
        if (!this.diagnosticRequest) {
            this.diagnosticRequest = runDiagnosticsCall().finally(() => {
                this.diagnosticRequest = null;
            });
        }
        return this.diagnosticRequest.then(result => {
            if (!result.ok || !result.diagnostics) {
                box.textContent = result.error === 'busy' ?
                    _("A diagnostic request is already running") : _("The detailed diagnostic could not run");
                return;
            }
            const diagnostic = result.diagnostics;
            const lines = [diagnostic.ok ? _("Passed") : _("Failed")];
            const reason = {
                http_status: _("Unexpected HTTP status"),
                transport_error: _("Could not reach the heartbeat endpoint through the proxy"),
                invalid_headers: _("Invalid heartbeat response headers"),
                invalid_status: _("Unexpected HTTP status"),
                duplicate_security_header: _("Duplicate heartbeat validation header"),
                body_mismatch: _("Unexpected heartbeat response body"),
                nonce_mismatch: _("Heartbeat verification token does not match"),
                diagnostic_headers_too_large: _("The response headers are too large to display.")
            };
            const explanation = this.httpsError(diagnostic) || reason[diagnostic.reason];
            if (!diagnostic.ok && explanation) lines.push(explanation);
            if (diagnostic.curl_code) lines.push('curl ' + diagnostic.curl_code);
            if (diagnostic.http_code) lines.push('HTTP ' + diagnostic.http_code);
            if (Number.isFinite(diagnostic.milliseconds)) lines.push(isolateLtr(diagnostic.milliseconds + ' ms'));
            const headers = Array.isArray(diagnostic.headers) ? diagnostic.headers.map(header =>
                header.name + ': ' + header.value + (header.encoding === 'base64' ? ' [Base64]' : '')) : [];
            const listener = this.probeListenerLines(diagnostic.socks);
            box.textContent = [lines.join(' · '), ...listener].join('\n') +
                (headers.length ? '\n\n' + headers.join('\n') : '');
        }).catch(() => {
            box.textContent = _("The detailed diagnostic could not run");
        });
    },

    preflight: function() {
        const draft = JSON.stringify(this.currentDraft());
        const box = this.diagnosticResult('pg-preflight',
            _("Checking unsaved settings without saving or probing the Internet..."));
        this.showDiagnosticModal(_("Check current settings"), [
            E('p', {}, [_("Checks the form and the local environment. Select protection mode in the form to include firewall checks. You can do this without applying any changes.")]),
            box
        ]);
        return preflightCall(draft).then(result => {
            const labels = {configured_offload:_("Configured flow offloading"),running_offload:_("Active kernel flowtables"),bridge_filtering:_("Bridge filtering"),kernel_features:_("Required nftables kernel features"),client_mode:_("Proxy client forwarding mode"),homeproxy_tun_ipv6_udp:_("HomeProxy TUN IPv6 UDP compatibility"),configuration:_("Configuration format"),interfaces:_("Ingress devices"),compatibility:_("Firewall compatibility"),
                socks_listener:_("Local SOCKS listener"),udp_runtime:_("UDP check support library"),passwall_services:_("Proxy client services"),
                ipv6_scope:_("IPv6 covers all sources on the selected devices"),ipv6_off:_("IPv6 traffic is outside this protection scope"),schedule_clock:_("System clock"),
                topology:_("Traffic bypassing this router cannot be protected; validate the actual topology")};
            const levels = {ok:_("Passed"),warning:_("Please verify"),error:_("Attention required"),off:_("Disabled")};
            box.textContent = (result.checks || []).map(row => {
                const label=labels[row.code] || _("Unknown state");
                const summary=row.code==='topology' && row.level==='warning' ? label :
                    label + ': ' + (levels[row.level] || _("Unknown state"));
                return summary + (row.detail ? ' · ' + pgSetup.errorMessage(row.detail) : '');
            }).join('\n') +
                (result.error ? '\n' + pgSetup.errorMessage(result.error) : '') + '\n' + _("Read-only check: settings have not been saved or applied, and proxy Internet connectivity has not been tested.");
        }).catch(err => { box.textContent = pgSetup.errorMessage(err.message) || _("Cannot complete self-check"); });
    },

    diagnosticData: function() {
        // Export a whitelist only. Never copy status, configuration, raw logs,
        // URLs, addresses, identifiers or arbitrary strings into the report.
        const s=this.lastStatus || {}, watch=s.fast_watch || {}, heal=s.supervision || {}, resources=heal.resources || {};
        const number = value => typeof value === 'number' && Number.isFinite(value) && value >= 0 && value < 1e12 ? Math.round(value * 10) / 10 : null;
        const pick = (object,keys) => Object.fromEntries(keys.map(key => [key,number(object[key])]));
        const permit=s.permit || {}, lastWrite=permit.commit || {}, hb=s.heartbeat || {}, fastWrite=watch.lease_write || {};
        const udp=s.udp_probe || {};
        const chains=['decision','reply_decision','schedule_gate'];
        const allow=['services','official_https','api','permit','schedule','schedule_confirmation','passwall_path'];
        const counters=Object.fromEntries(chains.map(chain => [chain,
            ((permit.counters || {})[chain] || []).filter(row => allow.includes(row.reason))
                .map(row => ({reason:row.reason,packets:number(row.packets),bytes:number(row.bytes)}))]));
        return {format:'proxy-guard-diagnostic-v1',version:typeof s.version === 'string' && /^\d+\.\d+\.\d+$/.test(s.version) ? s.version : null,
            package_release:Number.isSafeInteger(s.package_release) && s.package_release>0 ? s.package_release : null,
            phase:Object.prototype.hasOwnProperty.call(phases,s.phase) ? s.phase : null,
            enforcement:Object.prototype.hasOwnProperty.call(enforcement,s.enforcement) ? s.enforcement : null,
            stale:s.stale === true,services:{enabled:watch.enabled === true,available:watch.enabled === true && !watch.stale,tcp:watch.tcp === true,udp:watch.udp === true,dns:watch.dns === true},
            checks:pick(s,['successes','failures','lease_seconds','probe_budget','probe_cpu_ms']),
            official:{...pick(hb,['curl_code','http_code','milliseconds','received_http_status']),
                timings:pick(hb.timings || {},['proxy_tcp_ms','tls_ready_ms','first_http_byte_ms'])},
            permit:{verified:permit.verified===true,remaining_seconds:number(permit.remaining_seconds),
                commit:['busy','applied','failed','revoked','expired','cancelled','policy_changed','clock_changed','heartbeat_pending','api_pending','clock_pending','covered'].includes(lastWrite.result) ? lastWrite.result : null,
                lock_wait_ms:number(lastWrite.lock_wait_ms),attempt_ms:number(lastWrite.attempt_ms),counters,
                fast:{remaining_seconds:number(watch.permit_remaining),
                    commit:['busy','applied','failed','revoked','policy_changed'].includes(fastWrite.result) ? fastWrite.result : null,
                    ...pick(fastWrite,['lock_wait_ms','attempt_ms'])}},
            resources:pick(resources,['rss_kib','cpu_percent','cpu_core_percent','cpu_cores','process_count','log_bytes']),
            recovery:Object.assign(pick(heal,['restart_count','restart_limit','retry_in','failures','main_threshold']), {state:['disabled','stopped','watching','starting','healthy','suspect','queued','cooldown','limited','config_error','control_error'].includes(heal.state) ? heal.state : null,reason:Object.prototype.hasOwnProperty.call(recoveryReasons,heal.last_reason) ? heal.last_reason : null,result:['queued','recovered','cancelled'].includes(heal.last_restart_result) ? heal.last_restart_result : null}),
            udp:{enabled:udp.enabled===true,skipped:udp.enabled===true && udp.skipped===true,
                ok:udp.enabled===true && !udp.skipped && typeof udp.ok==='boolean' ? udp.ok : null},
            incidents:(this.lastLogs && this.lastLogs.incidents || []).slice(-10).map(item => {
                const e=item.summary || {};
                return Object.assign(pick(e,['elapsed','resets','stable_elapsed','stable_required']),
                    {holding:e.holding === true,completed:e.completed_uptime != null,superseded:e.superseded === true,
                    causes:Object.keys(causeLabels).filter(k => e.causes && e.causes[k] === true)});
            })};
    },

    showDiagnostics: async function() {
        try {
            const state=await readStatus();
            this.lastStatus=state;
        } catch (e) {
            this.showActionError(e);
            return;
        }
        const text = JSON.stringify(this.diagnosticData(),null,2);
        const download = () => {
            const url=URL.createObjectURL(new Blob([text+'\n'],{type:'application/json'}));
            const anchor=E('a',{href:url,download:'proxy-guard-diagnostic.json'});anchor.click();
            setTimeout(() => URL.revokeObjectURL(url),1000);
        };
        this.showDiagnosticModal(_("Local diagnostic report"), [
            E('p',{},[_("This local report shows status and measurements. It excludes IP addresses, URLs, settings and raw logs. No Internet test runs and nothing is uploaded. Review it before sharing.")]),
            E('pre',{dir:'ltr',style:'max-height:50vh;overflow:auto;white-space:pre-wrap;text-align:left;'},[text])
        ], [
            E('button',{type:'button',class:'cbi-button cbi-button-action',click:download},[_("Download report")])
        ]);
    },

    formSnapshot: function() {
        return JSON.stringify([this.extraDraft||{},this.removedDraft||[],this.formSection.children.map(option =>
            [option.option, option.formvalue('main')])]);
    },

    updateDraftIndicator: function() {
        this.updateExitHint?.();
        // Browser-only edits must not be written to UCI just to show a badge.
        if (this.formSnapshot() !== this.savedFormSnapshot)
            ui.showIndicator('proxy-guard-draft', _("Unsaved changes"));
        else
            ui.hideIndicator('proxy-guard-draft');
    },

    render: function() {
        const m = new form.Map('proxy_guard');
        const s = m.section(form.NamedSection, 'main', 'proxy_guard');
        s.addremove = false;
        const rangeHint = (value, min, max) => _("Default %s (range %s).")
            .replace('%s', value).replace('%s', isolateLtr(min + '–' + max));
        s.tab('general', _("General settings"));
        s.tab('scope', _("Protection scope"));
        s.tab('connection', _("Connection checks"));
        s.tab('schedule', _("Scheduled Internet blocking"));
        s.tab('fast', _("Failure protection and recovery"));
        s.tab('health', _("Plugin health, logs and recovery"));
        s.tab('api', _("Local control API"));
        // LuCI forwards title clicks to the widget. Keep its handler and name the native
        // checkbox separately on every render, including after Save and Reset.
        const flag = (tab, name, title, description) => {
            const option = s.taboption(tab, form.Flag, name, title, description);
            const renderFrame = option.renderFrame;
            option.renderFrame = function(...args) {
                const frame = renderFrame.apply(this, args);
                const label = frame.querySelector('label.cbi-value-title');
                const input = frame.querySelector('input[type="checkbox"]');
                frame.classList.add('pg-flag');
                if (label && input) {
                    if (!label.id) label.id = 'pg-label-' + name;
                    input.setAttribute('aria-labelledby', label.id);
                }
                return frame;
            };
            return option;
        };
        let o = flag('general', 'enabled', _("Enable Proxy Guard"),
            _("Proxy Guard runs in the selected mode. To remove its blocks, clear this checkbox and click Save & Apply. Stopping the service alone may leave blocking rules in place."));
        o.rmempty = false;
        o = s.taboption('general', form.ListValue, 'mode', _("Operating mode"),
            _("Monitor only logs failures without blocking access. Protection mode waits for the proxy to pass startup checks and blocks Internet traffic in both directions on confirmed failure."));
        o.value('monitor', _("Monitor only"));
        o.value('guard', _("Protect Internet access"));
        o.default = 'monitor'; o.rmempty = false;
        o = s.taboption('general', form.Value, 'socks_port', _("SOCKS5 port for checks"), _("Enter the SOCKS5 port on 127.0.0.1 (default 1070). Automatic detection takes precedence when it finds a port. Checks never fall back to a direct connection."));
        o.datatype = 'and(port,range(1,65535))'; o.default = '1070'; o.rmempty = false;
        o = s.taboption('fast', form.ListValue, 'proxy_client', _("Proxy client"),
            _("Detect one installed client automatically. When several are installed, select the client to monitor. This does not modify the client configuration."));
        o.value('auto', _("Automatic detection"));
        for (const name of ['passwall', 'passwall2', 'openclash', 'nikki', 'homeproxy'])
            o.value(name, {passwall:'PassWall',passwall2:'PassWall2',openclash:'OpenClash',nikki:'Nikki',homeproxy:'HomeProxy'}[name]);
        o.default = 'auto'; o.rmempty = false;
        o = flag('fast', 'client_auto_ports', _("Detect proxy and DNS ports automatically"),
            _("Use the detected SOCKS5 port when available. Proxy and DNS ports are added to your manual lists. Turn this off to use only manual ports. Client, DNS, routing and NAT settings stay unchanged."));
        o.default = '0'; o.rmempty = false; o.retain = true; o.depends('passwall_watch', '1');
        o = flag('fast', 'passwall_watch', _("Monitor proxy client services"),
            _("Check the configured TCP, UDP and DNS services every second. In protection mode, a stop or restart that meets the trigger below blocks Internet access. Proxy connectivity is checked separately."));
        o.default = '0'; o.rmempty = false;
        o = flag('fast', 'boot_guard', _("Enable boot protection"),
            _("At startup or activation, wait for all required client services, then apply the recovery delay if enabled and verify the proxy. This replaces the fixed startup delay. In protection mode, access stays blocked until verification succeeds."));
        o.depends('passwall_watch', '1'); o.default = '0'; o.rmempty = false; o.retain = true;
        o = s.taboption('fast', form.ListValue, 'passwall_trigger', _("Trigger on service stops or restarts"),
            _("This setting only controls the response to local service failures. Failed connection checks and restart events in the client log can still trigger protection independently."));
        o.value('any', _("Any service"));
        o.value('all', _("All configured services"));
        o.depends('passwall_watch', '1'); o.default = 'any'; o.rmempty = false; o.retain = true;
        o = flag('fast', 'passwall_log_watch', _("Watch proxy client runtime log"),
            _("Detect restarts and rule changes in the client log. Once startup completes and services are ready, the first recovery check skips the extra delay. A new failure during enhanced monitoring still uses the configured delay."));
        o.depends('passwall_watch', '1'); o.default = '0'; o.rmempty = false; o.retain = true;
        o = s.taboption('fast', form.Value, 'passwall_log_interval', _("Read client log every (seconds)"),
            _("Read only added log data, every 1–10 seconds. Local service checks continue every second. Apply changes with Save & Apply."));
        o.depends({passwall_watch:'1', passwall_log_watch:'1'});
        o.datatype = 'range(1,10)'; o.default = '1'; o.rmempty = false; o.retain = true;
        o = flag('fast', 'fast_wait_enabled', _("Wait before checking for recovery"),
            _("Give the client time to start. Local service checks continue while Internet checks pause. Protection mode keeps Internet access blocked during the wait. Turn this off to skip the extra delay."));
        o.depends('passwall_watch', '1'); o.default = '1'; o.rmempty = false; o.retain = true;
        o = s.taboption('fast', form.Value, 'fast_wait_seconds', _("Delay before recovery checks (seconds)"));
        o.depends({ passwall_watch: '1', fast_wait_enabled: '1' });
        o.datatype = 'range(1,3600)'; o.default = '15'; o.rmempty = false; o.retain = true;
        o.description = rangeHint(o.default, 1, 3600);
        o = flag('fast', 'fast_stable_enabled', _("Enable enhanced monitoring after recovery"),
            _("In protection mode, access resumes after verification. Checks then use the enhanced monitoring interval. A confirmed failure blocks access again and restarts the wait. An inconclusive official HTTPS timeout does not extend access. Turning this off still requires verification before access resumes."));
        o.depends('passwall_watch', '1'); o.default = '1'; o.rmempty = false; o.retain = true;
        o = s.taboption('fast', form.Value, 'fast_stable_seconds', _("Enhanced monitoring duration (seconds)"));
        o.depends({ passwall_watch: '1', fast_stable_enabled: '1' });
        o.datatype = 'range(1,3600)'; o.default = '60'; o.rmempty = false; o.retain = true;
        o.description = rangeHint(o.default, 1, 3600);

        o = flag('schedule', 'schedule_enabled', _("Enable scheduled Internet blocking"),
            _("In protection mode, Internet access is blocked during this period even if the proxy works. LAN, router administration and permitted DNS access remain available. In Monitor only mode, scheduled blocks stay off. Proxy Guard checks before the end of the period. Access resumes once the check passes and all other blocks clear."));
        o.default = '0'; o.rmempty = false;
        o = s.taboption('schedule', form.ListValue, 'schedule_utc_offset', _("Time zone"),
            _("Time and weekdays use the selected fixed UTC offset. Router time zone is unchanged; daylight saving time is not automatic. The default is UTC+00:00."));
        for (let minutes = -720; minutes <= 840; minutes += 15) {
            const absolute = Math.abs(minutes);
            const offset = (minutes < 0 ? '-' : '+') + String(Math.floor(absolute / 60)).padStart(2, '0') + ':' + String(absolute % 60).padStart(2, '0');
            o.value(offset, 'UTC' + offset);
        }
        o.default = '+00:00'; o.rmempty = false;
        o = s.taboption('schedule', form.ListValue, 'schedule_repeat', _("Repeat"));
        o.value('', '—');
        o.value('daily', _("Every day"));
        o.value('weekdays', _("Weekly (choose days)"));
        const schedule = uci.get?.('proxy_guard','main') || {};
        o.default = schedule.schedule_start && schedule.schedule_end && schedule.schedule_repeat == null ? 'daily' : '';
        o.rmempty = false; o.retain = true;
        o.depends('schedule_enabled', '1');
        o.validate = function(section, value) {
            return value === 'daily' || value === 'weekdays' ||
                _("Repeat") + ': ' + _("Every day") + ' / ' + _("Weekly (choose days)");
        };
        o = s.taboption('schedule', form.MultiValue, 'schedule_weekdays', _("Days of the week"),
            _("Choose any combination of days. An overnight window belongs to its start day: Monday 23:00–01:00 continues into Tuesday morning.")
                .replace("23:00–01:00", isolateLtr("23:00–01:00")));
        // The native menu opens over LuCI's floating validation hint. Keep the
        // localized error in the label so it never covers a selectable day.
        const renderDays = o.renderFrame;
        o.renderFrame = function(...args) {
            const frame = renderDays.apply(this, args);
            const label = frame.querySelector('label.cbi-value-title');
            if (label) label.appendChild(E('span', {class:'pg-week-error', role:'alert'},
                [_("Select at least one day")]));
            return frame;
        };
        o.display_size = 7; o.dropdown_size = 7; o.rmempty = false;
        o.retain = true;
        weekdays.forEach((label, index) => o.value(String(index + 1), label));
        o.default = [];
        o.depends({ schedule_enabled: '1', schedule_repeat: 'weekdays' });
        o.validate = function(section, value) {
            return (Array.isArray(value) ? value.length > 0 : !!value) || _("Select at least one day");
        };
        [['schedule_start', _("Block Internet access at")],
         ['schedule_end', _("Scheduled end of block")]].forEach(item => {
            const option = s.taboption('schedule', form.Value, item[0], item[1],
                _("Use HH:MM:SS in the selected time zone. Overnight windows are supported. Keep the router clock accurate; start and end must differ."));
            option.default = ''; option.placeholder = 'HH:MM:SS'; option.rmempty = false; option.retain = true;
            option.depends('schedule_enabled', '1');
            option.validate = function(section, value) {
                if (!/^(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d$/.test(value))
                    return _("Enter a valid HH:MM:SS time");
                const other = item[0] === 'schedule_end' ? 'schedule_start' : 'schedule_end';
                return value !== s.getOption(other).formvalue(section) || _("Schedule start and end times must differ");
            };
        });

        o=flag('scope', 'ipv6_protect',_('Protect IPv6 traffic'),_('IPv6 matching is independent of IPv4. Turning this off leaves IPv6 traffic outside plugin protection.'));o.default='1';o.rmempty=false;
        const lists = [
            ['interfaces', _("Networks to protect"), _("Enter the interface your devices use, usually br-lan. For a bridge, use the bridge name instead of an individual port. Add WireGuard and Docker interfaces manually if needed."), null],
            ['sources4', _("Protected IPv4 addresses and networks"), _("Replace the examples with your own addresses. For one device, remove any prefilled subnet and enter its address, such as 192.0.2.100/32. An entry like 192.0.2.0/24 covers the entire subnet."), 'ip4addr'],
            ['sources6', _("Protected IPv6 addresses and networks"), _("For a single-device trial, specify its IPv6 addresses or prefixes separately. ::/0 matches all IPv6 sources routed through selected ingress devices. Use the IPv6 switch to exclude this family explicitly.").replace("::/0", isolateLtr("::/0")), 'ip6addr'],
            ['local4', _("Allowed LAN IPv4 networks"), _("These networks remain reachable during failures. Do not enter 0.0.0.0/0."), 'ip4addr'],
            ['local6', _("Allowed LAN IPv6 networks"), _("Link-local, multicast and the router's own management addresses remain accessible."), 'ip6addr'],
            ['proxy_ports', _("Local proxy ports to block"), _("List the ports LAN devices use to connect directly to the proxy on this router. These ports are also blocked during an Internet block so devices cannot keep using the proxy."), 'and(port,range(1,65535))'],
            ['dns_ports', _("Redirected DNS ports"), _("Default 53. Change this only if DNS is already redirected to a different port. The exemption covers requests and replies redirected to DNS on this router or an allowed LAN network. Use ports separate from the proxy ports. DNS settings stay unchanged."), 'and(port,range(1,65535))']
        ];
        lists.forEach(item => {
            const option = s.taboption('scope', form.DynamicList, item[0], item[1], item[2]);
            if (item[3]) option.datatype = item[3];
            if (item[0] === 'proxy_ports' || item[0] === 'dns_ports') {
                // Enter can reach the widget before the last digit's keyup
                // validator. Check the current text before it becomes a row.
                const render = option.renderWidget;
                option.renderWidget = function(...args) {
                    const node = render.apply(this, args);
                    node.addEventListener('keydown', event => {
                        if (event.key !== 'Enter' || event.target.tagName !== 'INPUT' ||
                            !event.target.value || validPort(event.target.value)) return;
                        event.preventDefault();
                        event.stopPropagation();
                    }, true);
                    return node;
                };
            }
            if(item[0]==='sources6'){option.depends('ipv6_protect','1');option.retain=true;option.rmempty=false;}
            if (item[0] === 'dns_ports') { option.default = ['53']; option.rmempty = false; }
        });
        o = s.taboption('connection', form.ListValue, 'check_mode', _("Connection check method"),
            _("Both methods use the local SOCKS5 proxy. Changes take effect after Save & Apply."));
        o.value('public', _("Official HTTPS"));
        o.value('web', _("Third-party HTTPS"));
        o.default='public'; o.rmempty=false;

        o = s.taboption('connection', form.DummyValue, '_third_party_notice');
        o.depends('check_mode', 'web');
        o.parse = () => Promise.resolve();
        o.renderWidget = () => E('div', {class:'pg-https-notice', role:'note'}, [
            E('strong', {}, [_("Risk warning and disclaimer")]),
            E('div', {}, [_("With third-party HTTPS checks, Proxy Guard regularly sends requests to third-party websites through the proxy. Frequent requests may trigger anti-abuse measures on these sites. They may rate-limit the proxy's exit IP address or block it temporarily or permanently. Choose the check interval carefully. You assume the associated risks.")])
        ]);

        const heading = (name, title, method) => {
            const option = s.taboption('connection', form.DummyValue, name);
            option.renderWidget = () => E('h4', {class:'pg-detection-heading'}, [title]);
            option.parse = () => Promise.resolve();
            if (method) option.depends('check_mode',method);
        };
        const numbers = (tab, fields, dependencies) => {
            for (const [key, label, value, min, max, help] of fields) {
                const option = s.taboption(tab, form.Value, key, label, help);
                option.default=value; option.datatype='and(uinteger,range('+min+','+max+'))';
                option.rmempty=false; option.retain=true;
                if (tab !== 'api' && key !== 'min_success')
                    option.description = [help, rangeHint(value, min, max)].filter(Boolean).join(' ');
                if (dependencies) option.depends(dependencies);
            }
        };

        heading('_official_https', _("Official HTTPS settings"), 'public');
        numbers('connection', [
            ['public_hb_interval', _("Interval after each HTTPS check (seconds)"), '3', 1, 300],
            ['public_hb_timeout', _("Timeout per HTTPS request (seconds)"), '2', 1, 15],
            ['public_hb_fail', _("Consecutive failures to confirm an outage during routine checks"), '2', 1, 10,
                _("During enhanced monitoring, a confirmed failure can block access immediately in protection mode, even below the usual threshold.")],
            ['public_hb_recover', _("Consecutive successes to confirm recovery"), '2', 1, 10],
            ['public_hb_sensitive_interval', _("Check interval during enhanced monitoring (seconds)"), '1', 1, 5]
        ], {check_mode:'public'});

        heading('_third_party_https', _("Third-party HTTPS settings"), 'web');
        o = s.taboption('connection', form.DynamicList, 'targets', _("HTTPS check targets"),
            _("Enter 2–4 websites as https://domain/path|expected_status. Proxy Guard visits them through the proxy and checks for the expected HTTP status code (200–299)."));
        o.default=['https://www.gstatic.com/generate_204|204','https://connectivity-check.ubuntu.com/|204'];
        o.rmempty=false; o.retain=true; o.depends('check_mode','web');
        // Keep the status suffix together without editing LuCI's hidden value or copied text.
        const renderTargets = o.renderFrame;
        o.renderFrame = function(...args) {
            const frame = renderTargets.apply(this, args);
            const formatTargets = () => {
                for (const label of frame.querySelectorAll('.cbi-dynlist > .item > span')) {
                    if (label.childElementCount) continue;
                    const value = label.textContent;
                    const suffix = value.match(/[|][0-9]{3}$/);
                    if (!suffix) continue;
                    label.replaceChildren(E('span', {class:'pg-target-value'}, [
                        value.slice(0, suffix.index), E('span', {class:'pg-target-status'}, [suffix[0]])
                    ]));
                }
            };
            formatTargets();
            frame.addEventListener('cbi-dynlist-change', formatTargets);
            return frame;
        };
        numbers('connection', [
            ['interval', _("Interval after each check round (seconds)"), '10', 5, 300],
            ['timeout', _("Timeout per target (seconds)"), '4', 1, 15],
            ['min_success', _("Minimum successful targets per routine round"), '1', 1, 4,
                _("All targets must pass during enhanced monitoring and recovery checks around the end of a scheduled block. In protection mode, a confirmed failure at these times can block access immediately.")],
            ['fail_threshold', _("Consecutive failed routine rounds to confirm an outage"), '3', 1, 10],
            ['recover_threshold', _("Consecutive successful rounds to confirm recovery"), '2', 1, 10],
            ['web_sensitive_interval', _("Check interval during enhanced monitoring (seconds)"), '1', 1, 5]
        ], {check_mode:'web'});

        heading('_exit_ipv4', _("Exit IPv4 verification"));
        o = flag('connection', 'exit_check', _("Verify proxy exit IPv4"),
            _("In protection mode, an exit address mismatch immediately blocks Internet access until the address matches again and all other blocks clear. Use with care if you switch servers often or have a changing exit IP. Connectivity checks continue when this is off."));
        o.default='0'; o.rmempty=false;
        o = s.taboption('connection', form.Value, 'expected_exit4', _("Expected proxy exit IPv4"),
            _("Enter the public IPv4 address websites see when you use the proxy. It may differ from the address you use to connect to the proxy server."));
        o.datatype='ip4addr("nomask")'; o.rmempty=false; o.retain=true; o.depends('exit_check','1');
        o = s.taboption('connection', form.ListValue, 'exit_provider', _("Exit IPv4 lookup method"),
            _("This choice is independent of the connection check method. Selecting Official HTTPS contacts the official service for the exit IPv4 even when connectivity checks use third-party sites."));
        o.value('public', _("Official HTTPS")); o.value('text', _("Third-party HTTPS"));
        o.default='public'; o.rmempty=false; o.retain=true; o.depends('exit_check','1');
        o = s.taboption('connection', form.Value, 'exit_url', _("Exit verification HTTPS URL"));
        o.default='https://api.ipify.org/'; o.rmempty=false; o.retain=true;
        o.depends({exit_check:'1',exit_provider:'text'});
        o = s.taboption('connection', form.Value, 'exit_fallback_url', _("Backup HTTPS URL for exit verification"),
            _("Queried through the same SOCKS proxy only if the primary URL times out. Leave blank to use https://4.ident.me/ when the primary host is api.ipify.org. With a different primary host, leaving this blank disables the backup."));
        o.rmempty=true; o.retain=true;
        o.depends({exit_check:'1',exit_provider:'text'});
        const primary = s.getOption('exit_url');
        const backup = o;
        // Match the host check in core.lua. A custom host has no implicit backup.
        this.updateExitHint = () => {
            const url = primary.formvalue('main') || '';
            const hint = /^https:\/\/api\.ipify\.org(?:[/?#]|$)/i.test(url) ? 'https://4.ident.me/' : '';
            backup.getUIElement?.('main')?.setPlaceholder?.(hint);
        };

        o = s.taboption('fast', form.Value, 'startup_grace', _("Start checks this many seconds after boot"),
            _("Count from router startup (default 150 seconds). If you enable Proxy Guard 120 seconds after boot, about 30 seconds remain. Boot protection overrides this setting."));
        o.default='150'; o.datatype='range(0,600)'; o.rmempty=false;
        o = flag('fast', 'udp_check', _("Verify UDP through the proxy"),
            _("Optional check: send a DNS-format UDP request through local SOCKS5 UDP ASSOCIATE. Requires luci-lib-nixio and a proxy with UDP support; never falls back to a direct connection. Failure counts as a failed check round. The result covers only this target, not every UDP service."));
        o.default='0';o.rmempty=false;
        [['udp_server',_("DNS server IPv4 for UDP checks"),'','ip4addr("nomask")'],
         ['udp_port',_("UDP check target port"),'53','and(port,range(1,65535))'],['udp_query',_("UDP query domain"),'example.com','hostname'],
         ['udp_timeout',_("UDP check timeout (seconds)"),'3','range(1,10)']].forEach(item => {
            const option=s.taboption('fast',form.Value,item[0],item[1]);option.depends('udp_check','1');option.retain=true;
            if (item[0] === 'udp_server') option.description = _("Enter the IPv4 address of a DNS server that answers queries through the proxy. The default port is 53.");
            if (item[0] === 'udp_timeout') option.description = rangeHint(item[2], 1, 10);
            option.default=item[2];option.datatype=item[3];option.rmempty=false;
        });
        o=flag('api', 'api_enabled',_("Enable local control API"),
            _("Off by default. Authorized apps can read status and request diagnostics. In protection mode they can also block Internet access for a limited time. Select Save & Apply and confirm if prompted.") + ' ' +
            _("Turning off the API and applying the change invalidates the UUID immediately. Restoring the settings will not bring back the old UUID."));
        o.default='0';o.rmempty=false;
        o=s.taboption('api',form.DummyValue,'_api_uuid',_("API UUID"),
            _("This UUID grants API access. Send it as a Bearer token in the Authorization header. Hide it before sharing logs, API responses or screenshots.") + ' ' +
            _("After replacing the UUID, re-enabling the API or restarting the router, update your apps with the new UUID."));
        o.depends('api_enabled','1');
        o.renderWidget = () => {
            const field = E('input', {id:'pg-api-uuid', type:'text', class:'cbi-input-text',
                readonly:'readonly', dir:'ltr', autocomplete:'off',
                'aria-label':_("API UUID")});
            const hint = E('span', {id:'pg-api-uuid-status', role:'status', class:'cbi-value-description'});
            this.apiUuidField = field;
            this.apiUuidHint = hint;
            this.apiUuidCopy = E('button', {type:'button', class:'cbi-button cbi-button-neutral',
                disabled:'disabled', click:ui.createHandlerFn(this, async () => {
                    if (!apiUuidPattern.test(field.value)) return;
                    if (navigator.clipboard) await navigator.clipboard.writeText(field.value);
                    else { field.focus(); field.select(); document.execCommand('copy'); }
                })}, [_("Copy UUID")]);
            this.apiUuidReplace = E('button', {id:'pg-api-uuid-replace', type:'button',
                class:'cbi-button cbi-button-neutral', disabled:'disabled',
                'aria-haspopup':'dialog', click:() => this.confirmApiUuidReplacement()}, [_("Replace UUID")]);
            return E('div', {class:'pg-credentials'}, [field, this.apiUuidCopy, this.apiUuidReplace, hint]);
        };
        o.parse = () => Promise.resolve();
        numbers('api', [
            ['api_default_seconds', _("Default API block duration (seconds)"), '300', 1, 86400],
            ['api_max_seconds', _("Maximum API block duration (seconds)"), '3600', 1, 86400]
        ], {api_enabled:'1'});
        const defaultDuration = s.getOption('api_default_seconds');
        const maximumDuration = s.getOption('api_max_seconds');
        defaultDuration.validate = (section, value) => {
            const maximum = Number(maximumDuration.formvalue(section));
            return !Number.isInteger(maximum) || maximum < 1 || maximum > 86400 ||
                Number(value) <= maximum || _("Default API block duration must not exceed the maximum.");
        };
        const endpoints = [
            ['0', _("Standard heartbeat"), 'https://hb.pghb.app/'],
            ['1', _("Detailed diagnostics"), 'https://hb.pghb.app/f']
        ];
        // The native select clips long options. Keep the full URLs in the wrapping help text.
        const endpointHelp = endpoints.map(([, label, url]) => label + ' · ' + isolateLtr(url));
        endpointHelp.push(_("When an app requests diagnostics, the API returns the response from this endpoint. This choice does not affect routine checks or manual diagnostics in LuCI."));
        o = s.taboption('api', form.ListValue, 'diagnostics_enabled', _("Official endpoint for API diagnostics"), endpointHelp.join('\n'));
        for (const [value, label] of endpoints) o.value(value, label);
        o.default='0'; o.rmempty=false; o.retain=true; o.depends('api_enabled','1');
        o = s.taboption('api', form.DummyValue, '_api_advanced');
        o.renderWidget = () => E('details', {id:'pg-api-advanced'}, [
            E('summary', {}, [_("Advanced API diagnostics")])
        ]);
        o.parse = () => Promise.resolve();
        o.depends('api_enabled','1');
        numbers('api', [
            ['diagnostics_interval', _("Minimum interval between API diagnostic requests (seconds)"), '60', 10, 3600],
            ['diagnostics_ttl', _("Mark API diagnostic results as outdated after (seconds)"), '300', 30, 3600]
        ], {api_enabled:'1'});
        const renderOptions = s.renderOptions;
        s.renderOptions = function(tab, section) {
            const options = renderOptions.call(this, tab, section);
            if (tab !== 'api') return options;
            return options.then(rows => {
                const details = rows.querySelector('#pg-api-advanced');
                const fields = rows.querySelectorAll('[data-name="diagnostics_interval"], [data-name="diagnostics_ttl"]');
                for (const field of fields) details.appendChild(field);
                return rows;
            });
        };
        o=flag('health', 'self_heal',_("Automatically restart unresponsive plugin monitors"),
            _("Check Proxy Guard processes every 5 seconds. Restart the plugin if they repeatedly fail or stop responding. Proxy outages and configuration errors do not cause repeated restarts. A manual stop or disabling the plugin prevents automatic restarts."));
        o.default='1';o.rmempty=false;
        [['self_heal_stale',_("Minimum time before a monitor is considered unresponsive (seconds)"),'30',15,600],
         ['self_heal_cooldown',_("Minimum time between restarts (seconds)"),'60',30,3600],
         ['self_heal_limit',_("Maximum restarts within the window"),'3',1,10],
         ['self_heal_window',_("Restart counting window (seconds)"),'600',60,3600]].forEach(item => {
            const option=s.taboption('health',form.Value,item[0],item[1]);option.default=item[2];option.datatype='range('+item[3]+','+item[4]+')';
            option.depends('self_heal','1');option.retain=true;option.rmempty=false;
            if (item[0]==='self_heal_stale') option.description=_("The effective timeout also allows for a complete check round and the access permit lifetime, so it may exceed this minimum.");
            option.description = [option.description, rangeHint(item[2], item[3], item[4])].filter(Boolean).join(' ');
        });
        o=flag('health', 'resource_monitor',_("Show plugin resource use"),
            _("Sample plugin resources every five seconds. CPU usage is a percentage of the combined capacity of all online logical processors; 100% means all of them are fully used. Memory is the sum of process RSS and may include shared pages more than once. Sampling stores no history on flash. Heartbeat monitoring continues when resource sampling is off."));
        o.default='0';o.rmempty=false;
        numbers('health', [['log_kib', _("Maximum size per log file (KiB)"), '64', 16, 512]]);
        o = flag('health', 'debug', _("Detailed check logs"), _("Changing only logging options does not restart checks or reset permits. Logs are stored in memory, cleared on reboot, and also sent to the system log."));
        o.rmempty = false;

        this.map = m;
        this.formSection = s;
        this.statusBox = E('div', { id: 'proxy-guard-status', class: 'alert-message notice', role: 'status', 'aria-live': 'polite' }, [_("Awaiting verification")]);
        this.statusHeading = E('strong', {id:'pg-access-state'});
        this.statusMonitorNote = E('small', {}, [_(" · No recent update from the monitor")]);
        this.statusRows = new Map();
        this.logBox = E('pre', { style: 'max-height:22em;overflow:auto;white-space:pre-wrap;' });
        this.checkLogBox = E('pre', { style: 'max-height:16em;overflow:auto;white-space:pre-wrap;' });
        this.logWarning = E('p', {role:'status'});
        this.incidentBox=E('pre',{id:'pg-incidents',style:'max-height:12em;overflow:auto;white-space:pre-wrap;'});
        this.statusWarningAt = performance.now() + statusWarningAfterMs;
        // Keep the heading/status outside the rerendered form so Save does
        // not remove the status node. Editing fields has no service action.
        return m.render().then(node => {
            const pollStatus = () => {
                if (!document.hidden) this.refreshStatus();
            };
            const pollDetails = () => {
                if (document.hidden) return;
                this.refreshLogs();
                this.refreshApiCredentials();
            };
            pollStatus();
            pollDetails();
            poll.add(pollStatus, 1);
            poll.add(pollDetails, 5);
            document.addEventListener('visibilitychange', () => {
                if (document.hidden) return;
                const now = performance.now();
                if (now > this.statusWarningAt) {
                    // An intentional pause does not count as a stalled request.
                    this.statusBox.className = 'alert-message notice';
                    this.statusBox.textContent = _("Awaiting verification");
                    this.statusWarningAt = now + statusWarningAfterMs;
                }
                this.refreshStatus(true);
            });
            // LuCI anchors errors to the left edge of the tab even at the viewport boundary.
            document.addEventListener('tooltip-open', event => {
                const tip = event.target;
                if (!node.contains(event.detail?.target) || !tip.matches('.cbi-tooltip.error')) return;
                const box = tip.getBoundingClientRect();
                const overflow = box.right - document.documentElement.clientWidth + 4;
                if (overflow > 0) tip.style.left = Math.max(0, box.left - overflow) + window.scrollX + 'px';
            });
            this.savedFormSnapshot = this.formSnapshot();
            this.updateDraftIndicator();
            setTimeout(()=>pgSetup.attach(this),0);
            ['input', 'change', 'widget-change'].forEach(event =>
                node.addEventListener(event, () => this.updateDraftIndicator()));
            return pgI18n.decorate(E('div', {}, [
                E('style', {}, [
                    pgSetup.pageStyles,
                    overviewStyles
                ]),
                E('h2', {}, [_("Proxy Guard")]), this.statusBox,
                E('div', { class: 'cbi-map-descr' }, [
                    _("Proxy Guard is off on first install. Start with Monitor only, then try protection mode on one device. Only Internet traffic passing through this router or its proxy can be blocked. Return traffic that bypasses the router cannot be blocked.")
                ]),
                node,
                E('section', {id:'pg-tools', class:'cbi-section'}, [
                    E('h3', {}, [_("Configuration and diagnostics")]),
                    E('div', {class:'pg-tools-row', role:'group', 'aria-label':_("Configuration and diagnostics"), tabindex:'0'}, [
                        E('button', {type:'button', class:'cbi-button cbi-button-neutral', click:()=>pgSetup.open(false)}, [_("Run setup wizard")]),
                        E('a', {class:'cbi-button cbi-button-neutral', href:'proxy-guard-raw'}, [_("Raw UCI configuration")]),
                        E('button', {type:'button', class:'cbi-button cbi-button-neutral', click:()=>pgSetup.restorePrevious()}, [_("Reload last confirmed settings")]),
                        E('button', {type:'button', class:'cbi-button cbi-button-neutral', click:()=>pgI18n.modal(ui,_("Restore defaults and set up again"),[
                            E('p', {}, [_("This prepares default plugin settings for review. Existing protection continues until you Save & Apply.")]),
                            E('div', {class:'pg-dialog-actions'}, [
                                E('button', {type:'button', class:'cbi-button', click:ui.hideModal}, [_("Cancel")]),
                                E('button', {type:'button', class:'cbi-button cbi-button-action', click:()=>pgSetup.open(true)}, [_("Continue")])
                            ])
                        ])}, [_("Restore defaults and set up again")]),
                        E('button', {type:'button', class:'cbi-button cbi-button-neutral', 'aria-haspopup':'dialog',
                            click:ui.createHandlerFn(this,this.preflight)}, [_("Check current settings")]),
                        E('button', {type:'button', class:'cbi-button cbi-button-neutral', 'aria-haspopup':'dialog',
                            click:ui.createHandlerFn(this,this.testProxy)}, [_("Test proxy settings in this form")]),
                        E('button', {type:'button', class:'cbi-button cbi-button-neutral', 'aria-haspopup':'dialog',
                            click:ui.createHandlerFn(this,this.showDiagnostics)}, [_("View sanitized diagnostic report")])
                    ])
                ]),
                E('h3', {}, [_("Event log")]),
                this.logWarning, this.logBox,
                E('details', {id:'pg-check-details'}, [E('summary', {}, [_("Recent connectivity check details")]), this.checkLogBox]),
                E('details', {id:'pg-recovery-history'}, [E('summary', {}, [_("Recovery history")]), this.incidentBox]),
                E('div', {class:'pg-log-actions'}, [
                    E('button', {type:'button', class:'cbi-button cbi-button-neutral', 'aria-haspopup':'dialog', click:ui.createHandlerFn(this,this.confirmClearLogs)}, [_("Clear logs and recovery history")]),
                    E('p', {}, [_("Clears plugin events, connection check details and recovery history.")]),
                    E('p', {dir:'ltr'}, ['@PROXY_GUARD_VERSION@'])
                ])
            ]));
        });
    },

    saveForm: function() {
        // A DynamicList validates its editor separately from committed rows.
        // Check all rows before staging any UCI changes, even when disabled.
        for (const [key, label] of [['proxy_ports', _("Local proxy ports to block")],
                                   ['dns_ports', _("Redirected DNS ports")]]) {
            const value = this.formSection.getOption(key).formvalue('main');
            const ports = Array.isArray(value) ? value : value == null || value === '' ? [] : [value];
            if (!ports.every(validPort))
                return Promise.reject(new Error(label + _(" is outside the allowed range") + ' (1–65535)'));
        }
        // Save stages this session's UCI changes; it does not start the service.
        for(const key of this.removedDraft||[])uci.unset('proxy_guard','main',key);
        for(const [key,value]of Object.entries(this.extraDraft||{}))uci.set('proxy_guard','main',key,value);
        return this.map.save().then(() => {
            this.removedDraft=[];
            this.savedFormSnapshot = this.formSnapshot();
            this.updateDraftIndicator();
        });
    },

    showActionError: function(err) {
        // LuCI's button handler restores the button but does not display rejected
        // promises. Render the diagnostic as text, never as notification HTML.
        const message = pgSetup.errorMessage(err.message) || _("Apply failed");
        const content = [message];
        const code = String(err.message || '').match(/\bsetup_[a-z_]+\b/);
        if (code)
            content.push(E('details', {}, [E('summary', {}, [_("Technical details")]),
                E('code', {dir:'ltr'}, [code[0]])]));
        ui.addNotification(null, E('div', {dir:pgI18n.direction(),style:'text-align:start'}, content), 'error');
    },

    handleSave: function() {
        return this.saveForm().catch(err => this.showActionError(err));
    },

    handleReset: function() {
        this.extraDraft={};this.removedDraft=[];
        return this.map.reset().then(() => {
            this.savedFormSnapshot = this.formSnapshot();
            this.updateDraftIndicator();
        }).catch(err => this.showActionError(err));
    },

    handleSaveApply: function() {
        return this.saveForm().then(() => applyCall(true)).then(result => {
            if (!result.ok) {
                if(result.active_enabled===false){
                    const option=this.formSection.children.find(o=>o.option==='enabled');
                    option.getUIElement('main').setValue('0');uci.set('proxy_guard','main','enabled','0');this.updateDraftIndicator();
                }
                throw new Error(result.error || _("Apply failed"));
            }
            pgSetup.begin(result);
            // Reload the indicator from rpcd: other pages may still have
            // pending changes, so never clear the global counter blindly.
            return Promise.all([this.refresh(true), this.refreshApiCredentials(), ui.changes.init()]);
        }).catch(err => this.showActionError(err));
    }
});
