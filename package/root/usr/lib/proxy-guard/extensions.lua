-- SPDX-License-Identifier: MIT
-- Independent heartbeat permit and additive, owned API block requests.
local M={}
local core=require 'proxy-guard.core'
local json=require 'luci.jsonc'
local api_auth=require 'proxy-guard.api-auth'
local run='/var/run/proxy-guard'
local function W() return require 'proxy-guard.worker' end
local function read(path,limit)
 local f=io.open(path,'r');if not f then return nil end
 local value=f:read((limit or 262144)+1) or '';f:close()
 if #value>(limit or 262144) then return nil end
 return value
end
local function decode(path)
 local ok,v=pcall(json.parse,read(path) or '')
 return ok and type(v)=='table' and v or nil
end
local function write(path,value)
 local f=assert(io.open(path..'.new','w'),'state_write_failed')
 assert(require('nixio.fs').chmod(path..'.new','600'),'state_write_failed')
 assert(f:write(value));assert(f:close());assert(os.rename(path..'.new',path))
end
local function save(path,value) write(path,json.stringify(value)) end
local loaded,native=pcall(require,'proxy_guard_native')
local function now() return loaded and native.uptime() or tonumber((read('/proc/uptime',128) or ''):match('^[%d%.]+')) or 0 end
local function boot() return (read('/proc/sys/kernel/random/boot_id',128) or ''):gsub('%s','') end
local function generation() return (read(run..'/control-generation',128) or 'initial'):gsub('%s','') end
local function stopped()return read(run..'/stopped')~=nil or read(run..'/removing')~=nil end
local function uuid() return assert(read('/proc/sys/kernel/random/uuid',128),'random_unavailable'):gsub('%s','') end
local function nft(script,name)
 local path=run..'/'..name..'-gate.nft';write(path,script)
 local rc=W().command('TZ=UTC0 nft -f '..core.quote(path))
 os.remove(path);return rc==0
end
local function context(raw,snapshot)
 local c=W().config(raw,nil,snapshot and {running=true,previous=snapshot})
 local d=c.enabled and c.mode=='guard' and W().devices(c,true) or {}
 return c,W().policy_stamp(c,d)
end
local function event(c,kind,message,level,api_uuid,details)
 local source=kind=='heartbeat' and 'heartbeat-events' or kind=='diagnostic' and 'diagnostic-events' or 'api-events'
 return require('proxy-guard.journal').append(source,c.log_kib,
   {time=os.time(),level=level or 'info',event=kind,message=message,api_uuid=api_uuid,details=details})
end
function M.note_completion(ok,result)
 local path=run..'/heartbeat-health.json'
 local old=decode(path) or {}
 save(path,{updated_uptime=now(),errors=ok and 0 or math.min(100,(tonumber(old.errors) or 0)+1),
    wake_uptime=ok and type(result)=='table' and result.wake_uptime or nil,
    waiting=type(result)=='table' and result.waiting or nil})
end

local function current_fast(c,stamp,snapshot)
 if not c.passwall_watch then return nil end
 local f=snapshot
 if f==nil then f=decode(run..'/fast.json') end
 local up=now()
 if not f or f.stamp~=stamp or type(f.updated_uptime)~='number' or
    f.updated_uptime>up+1 or up-f.updated_uptime>4 then return nil end
 return f
end
local function fast_ready(f)
 return f and not f.stale and not f.log_pending and f.phase~='boot_wait' and f.phase~='delay' and f.phase~='log_wait'
end
local function same_incident(c,stamp,s,snapshot)
 if not c.passwall_watch then return true end
 local f=current_fast(c,stamp,snapshot)
 return f~=nil and s.fast_trip==f.trip and s.fast_generation==f.generation
end
local function same_sample_context(c,stamp,s,snapshot)
 local up=now()
 return s and s.stamp==stamp and s.boot==boot() and s.generation==generation() and
    s.native_session and s.native_session==W().session(c) and
    type(s.checked_uptime)=='number' and s.checked_uptime<=up and same_incident(c,stamp,s,snapshot)
end

local function valid_sample(c,stamp,s)
 return s and s.raw_stamp==c._raw_stamp and same_sample_context(c,stamp,s)
end

local function current_sample(c,stamp,s,snapshot,gate)
 if not same_sample_context(c,stamp,s,snapshot) then return nil end
 if s.raw_stamp==c._raw_stamp then return s end
 local proof=s.committed_lease
 if c.mode~='guard' or
    s.allowed~=true or s.pending=='revoke' or type(proof)~='table' or proof.revoked_at~=s.revoked_at or
    type(proof.checked_uptime)~='number' or type(proof.success_deadline)~='number' or type(proof.gate_expires_uptime)~='number' or
    not proof.policy_instance or stopped() or read(run..'/recovery-hold.json') or read(run..'/update-guard.active') then
  return nil
 end
 if gate then
  -- A new main probe may use this committed official observation only while
  -- both original kernel permits remain live after a display/log-only edit.
  if gate.prearm or s.last_ok~=true or s.checked_uptime~=proof.checked_uptime or
     not W().only_observation_changed(gate.raw,s.raw_stamp,s.observer_values) then return nil end
 elseif not c._heartbeat_settings_stamp or s.settings_stamp~=c._heartbeat_settings_stamp then
  return nil
 end
 -- An observation edit can keep the already verified gate until its original
 -- deadline. A queued grant still requires the exact raw configuration.
 local deadline=math.min(proof.success_deadline,proof.gate_expires_uptime)
 if deadline<=now() then return nil end
 local fw=gate and gate.firewall or W().table_state(stamp)
 if not fw.complete or fw.epoch~=proof.policy_epoch or fw.instance~=proof.policy_instance or deadline<=now() then
  return nil
 end
 for _,iface in ipairs(c.interfaces) do
  if not fw.heartbeat_alive[iface] then return nil end
  if gate then
   if not fw.alive[iface] or fw.sampled_uptime+(fw.remaining[iface] or 0)<=now() then return nil end
   deadline=math.min(deadline,fw.sampled_uptime+(fw.heartbeat_remaining[iface] or 0))
  end
 end
 if deadline<=now() then return nil end
 if s.checked_uptime~=proof.checked_uptime then
  s.checked_uptime=proof.checked_uptime;s.checked_at=proof.checked_at
  s.started_uptime=proof.started_uptime;s.started_at=proof.started_at
  s.last_ok=true;s.http_code=proof.http_code;s.curl_code=proof.curl_code
  s.received_http_status=proof.received_http_status;s.milliseconds=proof.milliseconds
  s.public=nil;s.exit_check=nil;s.timings=nil;s.retry=nil
 end
 s.last_success_uptime=proof.checked_uptime;s.last_success_at=proof.checked_at
 s.success_deadline=deadline;s.gate_expires_uptime=proof.gate_expires_uptime
 s.pending=nil;s.retry_uptime=nil;s.lock_busy_since=nil
 return s
end

local function inconclusive_heartbeat(curl_code,exit)
 return (curl_code==28 or exit.outcome=='timeout') and exit.outcome~='mismatch' and not exit.mismatch_pending
end

function M.heartbeat_state(c,stamp,snapshot,gate)
 if not c.heartbeat_enabled then return {enabled=false,allowed=true} end
 local s=current_sample(c,stamp,decode(run..'/heartbeat.json'),snapshot,gate)
 local progress=decode(run..'/heartbeat-progress.json') or {}
 local health=decode(run..'/heartbeat-health.json') or {}
 if not s then
    return {enabled=true,allowed=false,stale=true,phase='waiting',waiting=health.waiting,
        started_at=progress.stamp==stamp and progress.started_at or nil,
        probing=progress.stamp==stamp and progress.running or nil}
 end
 local allowed=s.allowed==true and (s.success_deadline or 0)>now()
 local inconclusive=inconclusive_heartbeat(s.curl_code,s.exit_check or {})
 local proof=s.committed_lease
 local observed_until
 if s.last_ok and proof and proof.checked_uptime==s.checked_uptime and proof.revoked_at==s.revoked_at and
     type(proof.success_deadline)=='number' and type(proof.gate_expires_uptime)=='number' then
  observed_until=math.min(proof.success_deadline,proof.gate_expires_uptime)
 end
 return {enabled=true,allowed=allowed,phase=s.phase,last_ok=s.last_ok,inconclusive=inconclusive,checked_at=s.checked_at,
    checked_uptime=s.checked_uptime,next_probe=s.next_probe,failures=s.failures,successes=s.successes,
    http_code=s.http_code,curl_code=s.curl_code,milliseconds=s.milliseconds,provider=c.check_mode,
    public=s.public,exit_check=s.exit_check,stale=false,started_uptime=s.started_uptime,
    started_at=progress.stamp==stamp and progress.started_at or s.started_at,
    last_success_at=s.last_success_at,last_success_uptime=s.last_success_uptime,
    expires_uptime=s.success_deadline,timings=s.timings,retry=s.retry,lease_write=s.lease_write,
    committed_until=s.raw_stamp~=c._raw_stamp and s.success_deadline or nil,
    observed_until=observed_until,
    received_http_status=s.received_http_status,
    revoked_at=s.revoked_at,
    waiting=health.waiting,probing=progress.stamp==stamp and progress.running or nil},s.policy_epoch,s.policy_instance
end

local function current_revocation(s)
 local saved=decode(run..'/heartbeat.json')
 return saved and saved.pending=='revoke' and saved.checked_uptime==s.checked_uptime and
    saved.boot==s.boot and saved.generation==s.generation and saved.raw_stamp==s.raw_stamp and
    saved.policy_epoch==s.policy_epoch and saved.policy_instance==s.policy_instance and
    saved.fast_trip==s.fast_trip and saved.fast_generation==s.fast_generation
end

function M.heartbeat_gate()
 local settings=require 'proxy-guard.settings'
 local raw=settings.proxy()
 local s=decode(run..'/heartbeat.json')
 if not s or not s.pending or stopped() then return {ok=true,result='cancelled'} end
 local block=s.pending=='revoke'
 local function matches_config(values)
  return values and (W().raw_stamp(values)==s.raw_stamp or
      block and W().only_observation_changed(values,s.raw_stamp,s.observer_values))
 end
 if not matches_config(raw) then return {ok=true,result='cancelled'} end
 local c=core.load_config(raw);c._raw_stamp=s.raw_stamp
 if not c.enabled or not c.heartbeat_enabled or c.mode~='guard' then return {ok=true,result='cancelled'} end
 local observed_at=now()
 local fw=W().table_state(s.stamp)
 if fw.error then return {ok=false,error='firewall_failed'} end
 if not fw.complete or fw.epoch~=s.policy_epoch or
    s.policy_instance and fw.instance~=s.policy_instance or read(run..'/update-guard.active') then
  return {ok=true,result='policy_changed'}
 end
 local script='flush set inet proxy_guard heartbeat_ifaces\n'
 -- A confirmed or expired official incident invalidates the other health
 -- proof. The first new official permit cannot reuse that previous proof.
 local reset_health=block or s.reset_health==true
 if reset_health then script=script..'flush set inet proxy_guard healthy_ifaces\n' end
 if block then
  -- The nft read can take time. Recheck ownership of the confirmed incident
  -- immediately before touching either permit, including after a lock retry.
  if not s.policy_epoch or not s.policy_instance or stopped() or not matches_config(settings.proxy()) or
     not current_revocation(s) then return {ok=true,result='cancelled'} end
  local fast=current_fast(c,s.stamp)
  if c.passwall_watch and not fast then return {ok=true,result='generation_wait'} end
  if not same_sample_context(c,s.stamp,s,fast) then return {ok=true,result='cancelled'} end
  if (next(fw.heartbeat_alive) or next(fw.alive)) and not nft(script,'heartbeat') then
   return {ok=false,error='firewall_failed'}
  end
  return {ok=true,result='revoked'}
 end
 local f=current_fast(c,s.stamp)
 if not valid_sample(c,s.stamp,s) or read(run..'/recovery-hold.json') or
    c.passwall_watch and (not fast_ready(f) or s.started_uptime<(f.probe_after or 0)) then
  return {ok=true,result='cancelled'}
 end
 local write_at=now()
 local remaining=math.floor((s.success_deadline or 0)-write_at)
 if remaining<=0 then return {ok=true,result='expired'} end
 local current
 for _,iface in ipairs(c.interfaces) do
  local seconds=fw.heartbeat_alive[iface] and (fw.heartbeat_remaining[iface] or 0) or 0
  current=math.min(current or seconds,seconds)
 end
 if not reset_health and current and current>0 then
  -- A covered sample can have a later expiry than the existing nft element.
  -- Leave time to renew before starting another full probe and its retry.
  local gate_expires=observed_at+current
  local covered={ok=true,result='covered',gate_expires_uptime=gate_expires}
  if gate_expires+1>=s.success_deadline then return covered end
  local retry_at=gate_expires-c.heartbeat_probe_budget-c.heartbeat_commit_reserve
  -- A retry due before the very next observation would pay for an
  -- additional lock, policy scan and wakeup without obtaining new proof.
  -- Commit now under this lock, still bounded by the same sample deadline.
  if retry_at>write_at and s.next_probe and retry_at>s.next_probe then
   covered.retry_uptime=retry_at
   return covered
  end
 end
 local values={}
 for _,v in ipairs(c.interfaces) do values[#values+1]='"'..v..'" timeout '..remaining..'s' end
 script=script..'add element inet proxy_guard heartbeat_ifaces { '..table.concat(values,', ')..' }\n'
 if s.native_session~=W().session(c) then return {ok=true,result='cancelled'} end
 local ok
 if reset_health then ok=nft(script,'heartbeat')
 else ok=native.permit(true,c.interfaces,remaining) end
 return {ok=ok,result='applied',gate_expires_uptime=write_at+remaining}
end

local function submit_heartbeat(s)
 if not s.pending then return true end
 local revoking=s.pending=='revoke'
 if revoking and not current_revocation(s) then return true end
 local at=now()
 if s.pending=='grant' and (s.retry_uptime or 0)>at then return true end
 local rc,out=W().gate('heartbeat_gate',M.heartbeat_gate)
 local completed=now()
 if revoking and not current_revocation(s) then return true end
 local ok,value=pcall(json.parse,out)
 local label=rc==75 and 'busy' or rc==0 and ok and value and value.result or 'failed'
 s.lease_write={result=label,checked_uptime=completed,checked_at=os.time(),
     lock_wait_ms=W().permit_timing(s,label,at,completed),attempt_ms=math.floor(math.max(0,completed-at)*1000),
     expires_uptime=s.success_deadline,revocation=s.pending=='revoke'}
 s.retry_uptime=label=='covered' and value.retry_uptime or nil
 if label=='applied' or label=='covered' then
  s.gate_expires_uptime=value.gate_expires_uptime
  s.lease_write.gate_expires_uptime=s.gate_expires_uptime
  -- The next write can be busy or cancelled while this permit remains live.
  s.committed_lease={result=label,committed_uptime=completed,
      stamp=s.stamp,raw_stamp=s.raw_stamp,boot=s.boot,generation=s.generation,
      fast_trip=s.fast_trip,fast_generation=s.fast_generation,
      success_deadline=s.success_deadline,gate_expires_uptime=s.gate_expires_uptime,
      policy_epoch=s.policy_epoch,policy_instance=s.policy_instance,revoked_at=s.revoked_at,
      checked_at=s.checked_at,checked_uptime=s.checked_uptime,started_at=s.started_at,started_uptime=s.started_uptime,
      http_code=s.http_code,curl_code=s.curl_code,received_http_status=s.received_http_status,milliseconds=s.milliseconds}
 elseif label~='busy' and label~='failed' then
  s.gate_expires_uptime=nil
  if label=='revoked' then s.committed_lease=nil end
 end
 if label=='applied' then s.reset_health=nil end
 if rc~=75 and label~='failed' and label~='generation_wait' and not s.retry_uptime then s.pending=nil end
 save(run..'/heartbeat.json',s)
 return rc==0 or rc==75
end

-- Keep the nonce, headers and response in memory for this request only.
function M.public_probe(c,options)
 local started=now()
 options=options or {}
 local parser=require 'proxy-guard.public-heartbeat'
 local net=require 'proxy-guard.native-net'
 local nonce=options.full and uuid():gsub('%-','') or nil
 local url=options.full and c.public_diag_url or c.public_hb_url
 local timeout=options.timeout or c.public_hb_timeout
 local deadline=options.deadline
 if deadline then timeout=math.min(timeout,math.floor((deadline-now())*1000+0.01)/1000) end
 local response=timeout>=0.2 and net.https(c,{url},timeout,true,nonce)[1] or
     {rc=28,code=0,milliseconds=0,timings={proxy_tcp_ms=0,tls_ready_ms=0}}
 local rc,code,ms,timings=response.rc,response.code,response.milliseconds,response.timings
 local body,headers=response.body,response.headers
 local good,why,fields,ip_reason,raw_headers,received_status=parser.verify(rc,code,body,headers,nonce,nil,options.full or options.headers)
 -- Leave room for the status envelope in the local ubus response.
 if raw_headers and #json.stringify(raw_headers)>32768 then
  good,why,raw_headers=false,'diagnostic_headers_too_large',nil
 end
 local completed=now()
 -- The configured timeout belongs to curl's transfer. A same-SOCKS
 -- recheck also has to finish within the original permit and retry window.
 if rc==0 and deadline and (completed<started or completed>deadline) then
  received_status=received_status or (code>0 and code or nil)
  rc,code,good,why,raw_headers=28,0,false,'transport_error',nil
 end
 local verified_response=rc==0 or rc==63 and code>=400
 local nonce_verified
 if nonce then nonce_verified=verified_response and fields~=nil and fields.nonce==nonce end
 -- The optional server header is informational. The native client enforces TLS.
 local version=verified_response and code>0 and fields and fields.tls=='TLSv1.3' and '1.3' or nil
 return {ok=good,reason=why,rc=rc,code=code,public=true,
   milliseconds=math.floor(math.max(0,completed-started)*1000+0.5),
   timings=timings,request_ms=ms,ech=response.ech,received_http_status=received_status or (code>0 and code or nil),
   metadata=not options.full and parser.metadata(fields) or nil,
   headers=raw_headers and #raw_headers>0 and raw_headers or nil,
   observed=fields and fields.ip,ip_reason=ip_reason,nonce_verified=nonce_verified,
   source=url,checked_at=os.time(),checked_uptime=completed,tls_version=version}
end
function M.record_public(c,stamp,response,gen)
 -- This is the ordinary website worker's observation for official exit verification.
 local path=run..'/public-observation.json'
 local boot_id=boot()
 local current=gen or generation()
 local previous=decode(path)
 local last=previous and previous.stamp==stamp and previous.boot==boot_id and
    previous.generation==current and previous.last_tls_version or nil
 save(path,{stamp=stamp,boot=boot_id,generation=current,
   ok=response.ok,reason=response.reason,source=response.source,checked_at=response.checked_at,
   checked_uptime=response.checked_uptime,metadata=response.metadata,last_tls_version=response.tls_version or last})
end
-- Keep a known mismatch across fast incidents and service restarts in this boot.
local mismatch_path=run..'/exit-mismatch.json'
function M.exit_mismatch_pending(c)
 if not c.exit_check then return false end
 local prior=decode(mismatch_path)
 return prior~=nil and prior.expected==c.expected_exit4 and prior.boot==boot()
end
local exit_unavailable_messages={missing_ip='响应中未提供出口 IP 地址',
 invalid_ip='返回的出口 IP 地址格式无效',ipv6_only='服务只返回了 IPv6，无法校验出口 IPv4'}
function M.exit_unavailable_message(reason) return exit_unavailable_messages[reason] end

function M.exit_result(c,response)
 local outcome,observed,reason=core.exit_outcome(c,response)
 if outcome=='off' then return {enabled=false},true end
 local pending=M.exit_mismatch_pending(c)
 if outcome=='mismatch' and not pending then
  save(mismatch_path,{expected=c.expected_exit4,boot=boot()})
  pending=true
 elseif outcome=='match' and pending then
  os.remove(mismatch_path)
  pending=false
 end
 local status={enabled=true,attempted=response~=nil,outcome=outcome,expected=c.expected_exit4,
   observed=observed,reason=reason,mismatch_pending=pending==true}
 if response then
  status.curl_code=response.rc;status.http_code=response.code
  if response.fallback then status.via=c.exit_fallback_host end
 end
 if outcome=='match' then status.ok=true
 elseif outcome=='mismatch' or outcome=='unavailable' then status.ok=false end
 return status,outcome=='match' or (outcome=='timeout' and not pending)
end
local function current_record(path,stamp)
 local v=decode(path)
 return v and v.stamp==stamp and v.boot==boot() and v.generation==generation() and v or nil
end
local function diagnostic_stamp(c,policy_stamp,probe)
 -- The disabled policy intentionally omits the active diagnostic transport.
 -- Bind the cooldown and the response to the same effective listener.
 return table.concat({'headers',policy_stamp,tostring(c.diagnostics_enabled),c.diagnostics_interval,c.diagnostics_ttl,
    probe.proxy_client,probe._diagnostic_client or '',probe.socks_port,probe.public_hb_timeout,
    tostring(probe.passwall_watch),tostring(probe.client_auto_ports),tostring(probe._socks_auth_file~=nil)},'|')
end

local function diagnostic_source(c)
 return c.diagnostics_enabled and c.public_diag_url or c.public_hb_url
end

local function diagnostic_result(response)
 return {ok=response.ok,reason=response.reason,source=response.source,checked_at=response.checked_at,
    headers=response.headers,nonce_verified=response.nonce_verified,
    http_code=response.code,curl_code=response.rc,milliseconds=response.milliseconds,
    timings=response.timings,received_http_status=response.received_http_status}
end

local function next_heartbeat_probe(c,s,fast)
 local strict=fast and (fast.phase=='sensitive' or fast.phase=='ramp')
 local interval=strict and c.sensitive_interval or c.public_hb_interval
 local due=s.checked_uptime and s.checked_uptime+interval or 0
 if s.allowed and s.success_deadline then
  local gate_expires=s.gate_expires_uptime or s.success_deadline
  due=math.min(due,math.min(gate_expires,s.success_deadline)-c.heartbeat_probe_budget-c.heartbeat_commit_reserve)
 end
 return due,interval,strict
end

-- This path only skips a heartbeat with no due work. Any invalidation
-- or due permit operation runs through the original full discovery path.
local function heartbeat_idle(raw,snapshot,prior)
 if type(raw)~='table' or not snapshot or snapshot.phase~='healthy' or
    not prior or prior.allowed~=true or prior.last_ok~=true or
    type(prior.success_deadline)~='number' or not read(run..'/heartbeat-poll') then return false end
 local up=now()
 if prior.pending and (prior.pending~='grant' or prior.reset_health or
    type(prior.retry_uptime)~='number' or prior.retry_uptime<=up) then return false end
 if type(snapshot.updated_uptime)~='number' or snapshot.updated_uptime>up+1 or up-snapshot.updated_uptime>4 or
    read(run..'/recovery-hold.json') or read(run..'/update-guard.active') then return false end
 local config=snapshot.fast_config
 local stamp=snapshot.config_stamp
 if type(config)~='table' or type(stamp)~='string' or snapshot.control_generation~=prior.generation or
    config.policy_epoch~=prior.policy_epoch or config.policy_instance~=prior.policy_instance or
    config.heartbeat_raw_stamp~=prior.raw_stamp or prior.raw_stamp~=W().raw_stamp(raw) then return false end
 local c=core.load_config(raw)
 if not c.enabled or not c.heartbeat_enabled or up<core.startup_deadline(c) then return false end
 local fast=current_fast(c,stamp)
 if c.passwall_watch and (not fast_ready(fast) or fast.holding or fast.gate_pending or fast.all_up~=true or
    not require('proxy-guard.clients').profile_matches(config.client_profile,c.proxy_client)) then return false end
 if not same_sample_context(c,stamp,prior,fast or false) then return false end
 local due=next_heartbeat_probe(c,prior,fast)
 if prior.pending then due=math.min(due,prior.retry_uptime) end
 return up<due and due
end

function M.heartbeat()
 local function waiting(reason,wake) return {ok=true,skipped=true,waiting=reason,wake_uptime=wake} end
 if stopped() then return waiting('stopped') end
 local raw=require('proxy-guard.settings').proxy()
 -- A committed web/disabled mode has no official watchdog work. The
 -- independent main monitor still validates the complete configuration.
 if raw and (raw.enabled=='0' or raw.enabled=='1' and raw.check_mode=='web') then
  os.remove(run..'/heartbeat.json');os.remove(run..'/heartbeat-poll');os.remove(run..'/heartbeat-progress.json')
  return waiting('disabled')
 end
 local snapshot=decode(run..'/status.json')
 local prior=decode(run..'/heartbeat.json')
 local idle_until=heartbeat_idle(raw,snapshot,prior)
 if idle_until then return waiting('interval',idle_until) end
 local c,stamp=context(raw,snapshot)
 if not read(run..'/heartbeat-poll') then write(run..'/heartbeat-poll','1') end
 snapshot=decode(run..'/status.json')
 prior=decode(run..'/heartbeat.json')
 local session=W().session(c)
 if not session or not snapshot or snapshot.native_session~=session then return waiting('policy') end
 -- A confirmed revocation can be retried even while log or service recovery
 -- is still pending. Grants remain conditional on the same observed incident.
 if prior and prior.pending=='revoke' and prior.stamp==stamp then
  if not submit_heartbeat(prior) then return {ok=false,error='firewall_failed'} end
  if prior.pending=='revoke' then return waiting('revocation_pending') end
 end
 if not snapshot or snapshot.config_stamp~=stamp then return waiting('policy') end
 if read(run..'/recovery-hold.json') then return waiting('recovery') end
 local fast=current_fast(c,stamp)
 if c.passwall_watch and not fast_ready(fast) then
  return waiting(not fast and 'fast_missing' or fast.log_pending and 'log_wait' or fast.phase)
 end
 if now()<core.startup_deadline(c) then return waiting('startup') end
 local gen=generation()
 -- A monitor snapshot can age out while validating the previous heartbeat.
 -- Defer this tick instead of treating a stale read as a new incident. The
 -- post-probe and gate checks still require the latest monitor state.
 local s=current_sample(c,stamp,prior,fast)
 if c.passwall_watch and not current_fast(c,stamp,fast) then return waiting('fast_missing') end
 if not s then
  s={stamp=stamp,boot=boot(),generation=gen,native_session=session,allowed=false,failures=0,successes=0,phase='waiting'}
 elseif s.pending=='grant' and not submit_heartbeat(s) then
  return {ok=false,error='firewall_failed'}
 end
 local next_probe,interval,strict=next_heartbeat_probe(c,s,fast)
 local up=now()
 -- Only advance the next request after a verified path change. A request
 -- already started after this point consumes the hint, even if it failed.
 -- Repeated reloads cannot trigger starts faster than the 1s minimum.
 local after=snapshot.passwall_probe_after
 local path_recheck=c.mode=='guard' and c.passwall_path and c.heartbeat_enabled and
    snapshot.phase=='recovering' and snapshot.blocked and not snapshot.passwall_path_pending and
    snapshot.control_generation==gen and type(after)=='number' and after>0 and after<=up and
    s.allowed and s.last_ok and type(s.started_uptime)=='number' and s.started_uptime<after
 if path_recheck then next_probe=math.min(next_probe,s.started_uptime+1) end
 local edited=c.mode=='guard' and s.raw_stamp~=c._raw_stamp and
    W().only_observation_changed(raw,s.raw_stamp,s.observer_values)
 if up<next_probe and not edited then
  -- A covered grant has its own renewal time. An early notification
  -- must not replace either pending timer with the default polling delay.
  if path_recheck and not strict and s.pending=='grant' and s.retry_uptime then
   return waiting('interval',math.min(next_probe,s.retry_uptime))
  end
  return waiting('interval',not strict and s.allowed and s.last_ok and not s.pending and next_probe or nil)
 end
 -- Give a grant already carrying fresh evidence a short independent lock
 -- retry before a new curl can occupy this worker for several seconds.
 if s.pending=='grant' and s.lock_busy_since and up-s.lock_busy_since<2 and
      (s.success_deadline or 0)>up then return waiting('policy') end
 local started,started_at=now(),os.time()
 local policy=decode(run..'/firewall.json')
 local epoch=policy and policy.epoch
 local instance=policy and policy.instance
 save(run..'/heartbeat-progress.json',{stamp=stamp,running=true,started_uptime=started,started_at=started_at})
 local public=M.public_probe(c)
 local retry
 if public.rc==28 and s.allowed and (s.success_deadline or 0)>now() and c.mode=='guard' and
     not M.exit_mismatch_pending(c) then
  local fw=W().table_state(stamp)
  local live=fw.complete and fw.time_alive~=false
  for _,iface in ipairs(c.interfaces) do
   live=live and fw.alive[iface] and fw.heartbeat_alive[iface] and
      (not c.passwall_watch or fw.service_alive[iface]) and not fw.api_blocked[iface]
  end
  if live then
   local up=now()
   local deadline=math.min(up+c.heartbeat_recheck_budget,s.success_deadline,s.gate_expires_uptime or s.success_deadline)
   local timeout=deadline-up
   if timeout>=0.2 then
    local again=M.public_probe(c,{timeout=timeout,deadline=deadline})
    retry={initial_curl=public.rc,initial_ms=public.milliseconds,initial_timings=public.timings,
        initial_received_http_status=public.received_http_status,
        curl_code=again.rc,http_code=again.code,ok=again.ok,milliseconds=again.milliseconds,
        timings=again.timings,received_http_status=again.received_http_status}
    -- A complete reply on retry can establish either a good or a bad exit.
    if again.rc~=28 then public=again end
   end
  end
 end
 local exit
 if c.exit_check then
  if c.exit_provider=='public' then exit=public
  elseif public.ok then exit=W().text_exit_probe(c) end
 end
 local completed,completed_wall=now(),os.time()
 save(run..'/heartbeat-progress.json',{stamp=stamp,running=false,started_uptime=started,started_at=started_at,completed_uptime=completed})
 local raw=require('proxy-guard.settings').proxy()
 local current_policy=decode(run..'/firewall.json')
 local latest_fast=current_fast(c,stamp)
 local valid,observation_edit=W().settle_probe_config(c,raw)
 if not valid or stopped() or gen~=generation() or W().session(c)~=session or
    c.mode=='guard' and (not current_policy or epoch~=current_policy.epoch or
       instance~=current_policy.instance) or read(run..'/recovery-hold.json') or
    (c.passwall_watch and (not fast_ready(latest_fast) or latest_fast.trip~=fast.trip or
       latest_fast.generation~=fast.generation or started<(latest_fast.probe_after or 0))) then
  return waiting('superseded')
 end
 local exit_check,exit_ok=M.exit_result(c,exit)
 local good=public.ok and exit_ok and exit_check.outcome~='timeout'
 local exit_timeout=public.ok and exit_ok and c.exit_provider=='text' and exit_check.outcome=='timeout'
 local result_deadline=observation_edit and math.min(completed,public.checked_uptime or completed)+c.heartbeat_lease or nil
 if good and result_deadline and result_deadline<=now() then return waiting('superseded') end
 local old,old_tls=s.phase,s.last_tls_version
 local old_exit=s.exit_check and s.exit_check.outcome
 local old_exit_reason=s.exit_check and s.exit_check.reason
 if (s.success_deadline or 0)<=now() then
  if s.allowed then s.revoked_at=now();s.reset_health=true end
  s.allowed=false;s.committed_lease=nil
  -- Consecutive recovery observations still count while their own TTL is live.
  if s.last_success_uptime and now()-s.last_success_uptime>=c.heartbeat_lease then s.successes=0 end
 end
 s.last_tls_version=public.tls_version or old_tls
 s.started_uptime=started;s.started_at=started_at
 s.checked_uptime=observation_edit and completed or now()
 s.checked_at=observation_edit and completed_wall or os.time()
 s.next_probe=s.checked_uptime+interval
 s.last_ok=good;s.curl_code=public.rc;s.http_code=public.code;s.milliseconds=math.floor((s.checked_uptime-started)*1000)
 s.provider=c.check_mode;s.exit_check=exit_check;s.retry=retry
 -- A successful retry also supplies the final result. Publish independent
 -- copies so luci.jsonc does not drop one reference as a cycle.
 local timings=public.timings
 s.timings={proxy_tcp_ms=timings.proxy_tcp_ms,tls_ready_ms=timings.tls_ready_ms,
            first_http_byte_ms=timings.first_http_byte_ms}
 s.received_http_status=public.received_http_status
 s.public={ok=public.ok,reason=public.reason,source=public.source,checked_at=public.checked_at,
     checked_uptime=public.checked_uptime,metadata=public.metadata}
 s.raw_stamp=c._raw_stamp;s.settings_stamp=c._heartbeat_settings_stamp;s.observer_values=c._observer_values
 s.policy_epoch=epoch;s.policy_instance=instance
 s.fast_trip=fast and fast.trip;s.fast_generation=fast and fast.generation
 s.pending=nil;s.retry_uptime=nil;s.lock_busy_since=nil
 if good then
  s.failures=0;s.successes=math.min(s.successes+1,c.public_hb_recover)
  s.last_success_at=s.checked_at;s.last_success_uptime=s.checked_uptime
  s.success_deadline=result_deadline or s.checked_uptime+c.heartbeat_lease
  if s.allowed or s.successes>=c.public_hb_recover then
   s.allowed=true;s.phase='healthy'
   if c.mode=='guard' then s.pending='grant' end
  else s.phase='recovering' end
 elseif exit_timeout then
  -- Unknown third-party address: neither renew nor revoke a live lease.
  -- Only the original expiry can close it. A previous mismatch is not neutral.
  s.successes=0
  s.phase=s.allowed and 'suspect' or 'blocked'
 else
  s.successes=0;s.failures=math.min(s.failures+1,c.public_hb_fail)
  if (strict and not inconclusive_heartbeat(public.rc,exit_check)) or
      not s.allowed or s.failures>=c.public_hb_fail or
      exit_check.outcome=='mismatch' or exit_check.mismatch_pending then
   s.allowed=false;s.phase='blocked';s.revoked_at=s.checked_uptime;s.reset_health=true;s.committed_lease=nil
   if c.mode=='guard' then s.pending='revoke' end
  else s.phase='suspect' end
 end
 save(run..'/heartbeat.json',s)
 local committed=submit_heartbeat(s)
 local exit_messages={match='出口 IPv4 校验通过',mismatch='出口 IPv4 与预期不符',
  timeout='出口 IPv4 查询超时，暂未取得地址',unavailable='无法校验出口 IPv4'}
 local exit_notice=exit_check.attempted and (M.exit_unavailable_message(exit_check.reason) or exit_messages[exit_check.outcome])
 local notice
 if old~=s.phase then
  local messages={healthy='官方 HTTPS 检测通过',blocked='官方 HTTPS 检测失败',
   suspect='官方 HTTPS 检测失败，尚未达到阻断阈值',recovering='官方 HTTPS 检测恢复，等待连续成功确认'}
  notice=messages[s.phase]
  if not good then
   if public.rc==28 then notice='官方 HTTPS 请求超时，尚未取得结果'
   elseif public.ok and exit_notice then notice=exit_notice end
  end
  event(c,'heartbeat',notice,s.phase=='blocked' and 'warning' or 'info',nil,
    {probe_uptime=s.checked_uptime,ok=good,connectivity_ok=public.ok,exit_outcome=exit_check.outcome,
     curl_code=s.curl_code,http_code=s.http_code,timings=s.timings,received_http_status=s.received_http_status,
     last_success_at=s.last_success_at,
     permit_seconds=c.mode=='guard' and math.max(0,math.min(s.success_deadline or 0,s.gate_expires_uptime or 0)-now()) or nil,
     lease_write=s.lease_write})
 end
 if exit_notice and exit_notice~=notice and (old_exit~=exit_check.outcome or old_exit_reason~=exit_check.reason) then
  event(c,'heartbeat',exit_notice)
 end
 local wake
 if not strict and good and s.allowed and committed and (not s.pending or s.pending=='grant' and s.retry_uptime) then
  wake=next_heartbeat_probe(c,s,fast)
  if s.pending then wake=math.min(wake,s.retry_uptime) end
 end
 return {ok=committed,deferred=s.lease_write and s.lease_write.result=='busy',wake_uptime=wake}
end

local function input(limit)
 limit=limit or 4096
 local text=io.read(limit+1) or '{}';assert(#text<=limit,'invalid_request')
 local ok,p=pcall(json.parse,text);assert(ok and type(p)=='table','invalid_request')
 return p
end
function M.luci_owner(p,method)
 local object='proxy_guard'
 local sid=p.ubus_rpc_session
 assert(type(sid)=='string' and #sid==32 and sid:match('^[%x]+$') and sid~=string.rep('0',32),'authentication_required')
 local rc,out=W().command('ubus -t 2 -S call session get '..core.quote(json.stringify({ubus_rpc_session=sid})))
 local value=rc==0 and json.parse(out)
 local name=value and value.values and value.values.username
 assert(type(name)=='string' and #name>0 and #name<=128,'authentication_required')
 local granted_rc,granted_out=W().command('ubus -t 2 -S call session access '..core.quote(json.stringify({
   ubus_rpc_session=sid,scope='ubus',object=object,['function']=method})))
 local granted=granted_rc==0 and json.parse(granted_out)
 assert(type(granted)=='table' and granted.access==true,'access_denied')
 return name
end
local function bind_probe_client(c)
 local clients=require 'proxy-guard.clients'
 local profile=clients.resolve(c.proxy_client)
 if c.passwall_watch then clients.bind(c,profile) else clients.bind_auth(c,profile) end
 return profile.client
end

local function listener_owner(c)
 local rc,text=W().command('ucode /usr/lib/proxy-guard/inspect-services.uc socks_owner '..
     core.quote(c.proxy_client)..' '..tostring(c.socks_port))
 local ok,value=pcall(json.parse,text)
 if rc==0 and ok and type(value)=='table' and type(value.identity)=='string' then return value end
end

local function probe_listener(c,before)
 local after=before and listener_owner(c)
 local owner=after and before.identity==after.identity and before.config==after.config and
     before.client==after.client and before.core==after.core and after or nil
 return {port=c.socks_port,owner=owner and
     {client=owner.client,core=owner.core,pid=owner.pid,config=owner.config} or nil}
end

local function diagnostic_config(raw)
 local c=core.config({
    socks_port=raw.socks_port,proxy_client=raw.proxy_client,passwall_watch=raw.passwall_watch,
    client_auto_ports=raw.client_auto_ports,public_hb_timeout=raw.public_hb_timeout
 })
 c._diagnostic_client=bind_probe_client(c)
 return c
end

function M.run_diagnostics()
 M.luci_owner(input(),'run_diagnostics')
 assert(not read(run..'/removing'),'operation_failed')
 local c=diagnostic_config(require('proxy-guard.settings').proxy() or {})
 local owner=listener_owner(c)
 local response=M.public_probe(c,{full=true})
 local result=diagnostic_result(response)
 result.socks=probe_listener(c,owner)
 return {ok=true,diagnostics=result}
end

-- A manual check uses a bounded preview. It never calls the monitor state
-- machine or renews the kernel permits. Only this LuCI RPC accepts a draft.
function M.test_proxy()
 local request=input(18000)
 M.luci_owner(request,'test_proxy')
 assert(type(request.draft)=='string' and #request.draft<=16000,'invalid_draft')
 local raw=json.parse(request.draft)
 assert(type(raw)=='table','invalid_draft')
 local config={}
 for _,field in ipairs({'check_mode','socks_port','proxy_client','passwall_watch','client_auto_ports',
    'targets','timeout','min_success','public_hb_timeout','exit_check','expected_exit4','exit_provider',
    'exit_url','exit_fallback_url'}) do config[field]=raw[field] end
 local valid,c=pcall(core.config,config)
 if not valid then return {ok=false,error='invalid_draft',detail=tostring(c):sub(1,300)} end
 if read(run..'/removing') then return {ok=false,error='operation_failed'} end
 bind_probe_client(c)
 local owner=listener_owner(c)
 local budget=12
 local started=now()
 local function run_probe(timeout,request_probe)
  local remaining=math.floor((budget-(now()-started))*10)/10
  if remaining<0.2 then return nil end
  local p={};for k,v in pairs(c) do p[k]=v end
  p.timeout=math.min(timeout,remaining)
  p.public_hb_timeout=p.timeout
  return request_probe(p)
 end
 local result={ok=true,check_mode=c.check_mode,checks={},complete=true,socks_port=c.socks_port}
 local function add(response,host,passed)
  if not response then result.complete=false;return end
  result.checks[#result.checks+1]={host=host,ok=passed,curl_code=response.rc,http_code=response.code,
     milliseconds=response.milliseconds,reason=response.reason}
 end
 local official,successes
 local function basic()
  local response=run_probe(c.public_hb_timeout,M.public_probe)
  add(response,c.public_hb_url:match('^https://([^/]+)'),response and response.ok)
  return response
 end
 local function text_ip(url)
  return run_probe(c.timeout,function(p) return W().https_probe(p,{url=url}) end)
 end
 local ip_response,shared_exit
 if c.heartbeat_enabled then
  official=basic()
  result.connectivity_ok=official and official.ok or false
 else
  local net=require 'proxy-guard.native-net'
  local function batch(urls)
   return run_probe(c.timeout,function(p) return net.https(p,urls) end)
  end
  local function record(target,response,passed)
   add(response,target.host,passed)
   if response and response.fallback then result.checks[#result.checks].via=c.exit_fallback_host end
  end
  successes,ip_response,shared_exit=net.targets(c,false,batch,
     function(primary) return W().text_exit_probe(c,primary,text_ip) end,record)
  result.connectivity_ok=successes>=c.min_success
 end
 if c.exit_check and c.exit_provider=='public' then
  if c.heartbeat_enabled then ip_response=official else ip_response=basic() end
 elseif c.exit_check and (not c.heartbeat_enabled or result.connectivity_ok) then
  if not shared_exit then ip_response=W().text_exit_probe(c,nil,text_ip) end
  if not ip_response then result.complete=false end
 end
 local outcome,observed,reason=core.exit_outcome(c,ip_response)
 result.exit_check={enabled=c.exit_check,outcome=outcome,observed=observed,reason=reason,expected=c.expected_exit4}
 result.observed_exit4=observed or (official and official.ok and core.cidr(official.observed,4) and official.observed or nil)
 result.milliseconds=math.floor((now()-started)*1000)
 result.socks=probe_listener(c,owner)
 return result
end

function M.api_rotate_uuid()
 local request=input()
 M.luci_owner(request,'api_rotate_uuid')
 assert(api_auth.enabled(),'api_disabled')
 assert(api_auth.ready(),'configuration_pending')
 return {ok=true,enabled=true,uuid=api_auth.rotate(request.uuid)}
end

function M.api_config()
 local raw=api_auth.config()
 assert(type(raw)=='table' and raw.api_enabled=='1','api_disabled')
 local c,stamp=context(raw)
 if not c.enabled then
  c.api_enabled=true
  c.diagnostics_enabled=raw.diagnostics_enabled=='1'
  c.diagnostics_interval=tonumber(raw.diagnostics_interval) or c.diagnostics_interval
  c.diagnostics_ttl=tonumber(raw.diagnostics_ttl) or c.diagnostics_ttl
  c.api_default_seconds=tonumber(raw.api_default_seconds) or 300
  c.api_max_seconds=tonumber(raw.api_max_seconds) or 3600
 end
 return c,stamp,raw
end
local requests_path=run..'/api-requests.json'

local function api_scope(c)
 local scope={ipv6_protect=c.ipv6_protect}
 for _,field in ipairs({'interfaces','sources4','sources6','local4','local6','proxy_ports','dns_ports'}) do
  local ordered={}
  for i,value in ipairs(c[field]) do ordered[i]=value end
  table.sort(ordered)
  scope[field]=ordered
 end
 return W().raw_stamp(scope)
end

local function requests(owner)
 local id=boot()
 local stored=read(requests_path)
 if not stored then return {boot=id,items={}} end
 local ok,state=pcall(json.parse,stored)
 if not ok or type(state)~='table' or type(state.boot)~='string' or type(state.items)~='table' or
     state.applied_scope~=nil and type(state.applied_scope)~='string' then return nil end
 local items={}
 if state.boot~=id then return {boot=id,items=items} end
 local current,up=owner or api_auth.owner(),now()
 for _,v in ipairs(state.items) do
  if type(v)~='table' or type(v.until_uptime)~='number' or type(v.owner)~='string' or
      v.scope~=nil and type(v.scope)~='string' then return nil end
  if current and v.owner==current and v.until_uptime>up then items[#items+1]=v end
 end
 -- A request applies to whichever scope the operator has enabled. The
 -- owner, boot and exact expiration survive rule rebuilds and scope changes.
 return {boot=id,items=items,applied_scope=state.applied_scope}
end

function M.api_needs_sync(c,fw)
 local state=requests()
 if not state then return true end
 if not next(state.items) then return false end
 for _,iface in ipairs(c.interfaces) do
  if not (fw.api_blocked or {})[iface] then return true end
 end
 return false
end

local function api_apply(c,state)
 local remaining=0
 for _,v in ipairs(state.items) do remaining=math.max(remaining,v.until_uptime-now()) end
 local script='flush set inet proxy_guard api_blocks\n'
 if remaining>0 then
  local values={};for _,v in ipairs(c.interfaces)do values[#values+1]='"'..v..'" timeout '..math.max(1,math.ceil(remaining))..'s' end
  script=script..'add element inet proxy_guard api_blocks { '..table.concat(values,', ')..' }\n'
 end
 return nft(script,'api')
end
function M.api_sync()
 local c,stamp=context()
 if not c.api_enabled then os.remove(requests_path);return {ok=true} end
 if not c.enabled or c.mode~='guard' then return {ok=true} end
 if stopped() then return {ok=false,error='policy_not_ready'} end
 local fw=W().table_state(stamp)
 if not fw.complete then return {ok=false,error='policy_not_ready'} end
 local state=requests()
 if not state then return {ok=false,error='request_state_unavailable'} end
 local previous=decode(requests_path)
 if not previous then return {ok=true,orphaned=next(fw.api_blocked)~=nil} end
 if not next(state.items) then
  if next(fw.api_blocked) and not api_apply(c,state) then return {ok=false,error='firewall_failed'} end
  os.remove(requests_path)
  return {ok=true}
 end
 local until_uptime=0
 for _,v in ipairs(state.items) do until_uptime=math.max(until_uptime,v.until_uptime) end
 local left=until_uptime-now()
 local restore=false
 for _,iface in ipairs(c.interfaces) do
  local remaining=fw.api_remaining and fw.api_remaining[iface] or 0
  if not fw.api_blocked[iface] or math.abs(remaining-left)>1.25 then restore=true end
 end
 if restore and not api_apply(c,state) then return {ok=false,error='firewall_failed'} end
 local scope=api_scope(c)
 local changed=state.applied_scope~=nil and state.applied_scope~=scope
 if restore or #(previous.items or {})~=#state.items or state.applied_scope~=scope then
  state.applied_scope=scope
  save(requests_path,state)
 end
 if changed then
  event(c,'api','生效中的 API 限时阻断适用于更新后的保护范围，并保留原到期时间。','warning')
 end
 return {ok=true}
end
function M.api_summary(c,stamp)
 local count,remaining,changed=0,0,false
 local state=c.api_enabled and requests()
 if state and next(state.items) then
  local scope=c.enabled and c.mode=='guard' and api_scope(c)
  for _,v in ipairs(state.items)do
   count=count+1
   remaining=math.max(remaining,v.until_uptime-now())
   if scope and v.scope and v.scope~=scope then changed=true end
  end
 end
 return {enabled=c.api_enabled,count=count,remaining=math.max(0,math.ceil(remaining)),scope_changed=changed}
end
function M.api_log(c,action,who)
 local messages={
  status='API 查询状态', diagnostics='API 请求诊断',
  block='API 请求限时断网', cancel='API 撤回断网请求'
 }
 local ok=pcall(function()
  local lock=assert(require('nixio').open('/var/lock/proxy-guard-api-log.lock','a','600'))
  local held=lock:lock('tlock')
  if held then event(c,'api_request',messages[action],nil,who) end
  lock:close()
  assert(held)
 end)
 if not ok then pcall(require('proxy-guard.journal').warning,'api-events','lock') end
end

function M.api_diagnostics(c,stamp,raw,who)
 local initial_generation=generation()
 local probe=diagnostic_config(raw)
 local key=diagnostic_stamp(c,stamp,probe)
 local previous=current_record(run..'/diagnostics.json',key)
 local up=now()
 if previous and type(previous.checked_uptime)=='number' and previous.checked_uptime<=up then
  local remaining=math.ceil(previous.checked_uptime+c.diagnostics_interval-up)
  if remaining>0 then return {ok=false,error='diagnostic_cooldown',retry_after=remaining} end
 end

 -- Run the same SOCKS probe as the LuCI diagnostic without touching permits.
 local response=M.public_probe(probe,{full=c.diagnostics_enabled,headers=true})
 assert(api_auth.matches(who),'authentication_required')
 local latest,new_stamp,new_raw=M.api_config()
 assert(api_auth.ready() and initial_generation==generation() and
    diagnostic_stamp(latest,new_stamp,diagnostic_config(new_raw))==key,'configuration_changed')
 local result=diagnostic_result(response)
 result.stamp=key;result.boot=boot();result.generation=generation()
 result.checked_uptime=response.checked_uptime
 result.last_tls_version=response.tls_version or previous and previous.last_tls_version
 save(run..'/diagnostics.json',result)
 return {ok=response.ok,diagnostics=diagnostic_result(response)}
end

function M.api_status(c,stamp,raw)
 local s=W().status(false,raw)
 local ledger=requests()
 if not ledger then return {ok=false,error='request_state_unavailable'} end
 local own={};for _,v in ipairs(ledger.items)do
  own[#own+1]={request_id=v.id,remaining=math.ceil(v.until_uptime-now())}
 end
 local result={ok=true,api_version=2,enabled=c.enabled,mode=c.mode,check_mode=c.check_mode,phase=s.phase,enforcement=s.enforcement,
    blocked=s.blocked,reason=s.reason,block_reasons=s.block_reasons,failure_progress=s.failure_progress,stale=s.stale,
    last_check=s.heartbeat and s.heartbeat.checked_at or s.last_probe_at,
    heartbeat=s.heartbeat,api=M.api_summary(c,stamp),requests=own,default_seconds=c.api_default_seconds,max_seconds=c.api_max_seconds}
 -- Preserve diagnostics only in the explicit diagnostics response.
 if result.heartbeat then result.heartbeat.exit_check=nil end
 result.exit_check=s.exit_check
 local basic=c.check_mode=='public' and current_record(run..'/heartbeat.json',stamp)
 basic=basic and basic.public or current_record(run..'/public-observation.json',stamp)
 if basic then
  local up=now();local when=basic.checked_uptime
  result.public_observation={ok=basic.ok,reason=basic.reason,source=basic.source,checked_at=basic.checked_at,
    metadata=basic.metadata,age_seconds=type(when)=='number' and math.max(0,math.floor(up-when)) or nil,
    stale=type(when)~='number' or up<when or up-when>c.diagnostics_ttl}
 end
 return result
end

function M.api_mutate(c,stamp,who,p,cancel)
 assert(c.enabled and c.api_enabled and c.mode=='guard' and not stopped(),'protection_not_active')
 local fw=W().table_state(stamp)
 assert(fw.complete and (decode(run..'/status.json') or {}).config_stamp==stamp,'policy_not_ready')
 assert(decode(requests_path) or not next(fw.api_blocked or {}),'request_state_unavailable')
 local owner=assert(api_auth.owner(),'authentication_required')
 local state=assert(requests(owner),'request_state_unavailable')
 local id=p.request_id
 if not cancel and (id==nil or id=='') then id=uuid() end
 assert(type(id)=='string' and #id>=8 and #id<=64 and id:match('^[%w_-]+$'),'invalid_request_id')
 local match
 for i,v in ipairs(state.items)do if v.id==id and v.owner==owner then match=i;break end end
 local seconds
 if cancel then
  if match then table.remove(state.items,match) end
 else
  seconds=(p.seconds==nil or p.seconds==0) and c.api_default_seconds or p.seconds
  assert(type(seconds)=='number' and seconds==math.floor(seconds) and seconds>=1 and seconds<=c.api_max_seconds,'invalid_duration')
  if match then
   assert(state.items[match].seconds==seconds,'request_conflict')
  else
   local own=0;for _,v in ipairs(state.items)do if v.owner==owner then own=own+1 end end
   assert(#state.items<64 and own<8,'too_many_requests')
   state.items[#state.items+1]={id=id,owner=owner,seconds=seconds,until_uptime=now()+seconds,scope=api_scope(c)}
  end
 end
 assert(api_auth.matches(who),'authentication_required')
 -- Journal before applying; cancellation never changes healthy permits.
 -- A crash leaves at most the original bounded kernel block until resync.
 state.applied_scope=state.applied_scope or api_scope(c)
 save(requests_path,state)
 assert(api_apply(c,state),'firewall_failed')
 local after=W().table_state(stamp)
 assert(after.complete,'policy_not_ready')
 local effective=false
 for _,name in ipairs(c.interfaces)do if (after.api_blocked or {})[name] then effective=true end end
 return {ok=true,request_id=id,cancelled=cancel or nil,effective=effective,
    remaining=M.api_summary(c,stamp).remaining,seconds=seconds}
end
return M
