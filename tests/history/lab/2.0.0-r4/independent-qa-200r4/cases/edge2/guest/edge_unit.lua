assert(os.getenv('PG_HISTORY') == 'disconnected', 'isolated historical fixture required')
package.path='/usr/lib/?.lua;'..package.path
-- Isolated deterministic boundary checks against the installed release.
-- No network operations, no real config or firewall writes. All test doubles are
-- confined to this short-lived Lua process, on a fresh, disabled guest.
assert(io.open('/etc/pgvm-fixture','r') and io.open('/.proxy-guard-test-root','r'))
local json=require 'luci.jsonc'
local core=require 'proxy-guard.core'
local path=require 'proxy-guard.passwall-path'
local total,bad=0,0
local function check(name,expected,observed,facts)
    total=total+1
    if expected~=observed then bad=bad+1 end
    io.write(json.stringify({case=name,expected=expected,observed=observed,ok=expected==observed,data=facts})..'\n')
    io.flush()
end
local root='/var/run/proxy-guard/'
local cfg_path='/etc/config/passwall'
local rules_path='/tmp/etc/passwall/PSW_RULE.nft'
local request='epoch-A\n'
local tokens={}
for i=1,24 do tokens[i]=string.format('12340000-abcd-4abc-aaaa-%012x',i) end
local function update(parent,nexttoken) return 'elements:'..tokens[parent]..':'..tokens[nexttoken] end
local v,meta,snapshot,write_count
local fs={}
function fs.readfile(filename)
    local val=v[filename]
    if type(val)=='function' then return val() end
    return val
end
function fs.stat(filename)
    local a=meta[filename]
    if a then return a end
    return nil,2
end
function fs.lstat(filename)return fs.stat(filename)end
package.loaded['nixio.fs']=fs
local function put(k,x) v[root..k]=x end
local function write_request(filename,content)
    assert(filename==root..'pw-watch-request' or filename==root..'pw-full-request',filename)
    v[filename]=content;write_count=write_count+1
end
local family,policy,raw,c
local function base(pw2)
    family=pw2 and 'pw2-dual' or 'redirect-ipv4'
    local marker=request..(pw2 and 'passwall2\n' or '')
    policy={epoch='epoch-A',instance=88}
    raw={enabled='1',mode='guard',startup_grace='0',check_mode='public',passwall_watch='1',interfaces={'br-lan'},sources4={'10.77.0.0/24'},sources6={'fd77:88::/64'},local4={'10.77.0.0/24'},local6={'fd77:88::/64'},proxy_ports={'1070'}}
    c=core.config(raw)
    c.passwall_path=family;c.passwall_watch=true;c.interfaces={'br-lan'}
    c.api_enabled=false;c.schedule_enabled=false;c.resume_guard=false
    c.heartbeat_enabled=true;c.check_mode='public'
    v={};meta={};write_count=0
    meta[pw2 and '/etc/config/passwall2' or cfg_path]={type='reg',ino=20,size=90,mtime=88,ctime=81}
    meta[pw2 and '/tmp/etc/passwall2/PSW2_RULE.nft' or rules_path]={type='reg',ino=30,size=77,mtime=21,ctime=22}
    put('pw-watch-request',marker);put('pw-watch-ready',marker)
    put('pw-scope-change','scope-a');put('control-generation','controller-a\n')
    put('pw-set-change',update(2,3))
    snapshot={family=family,control='controller-a',epoch=policy.epoch,identity='epoch-A:'..family..':20:90:88:81:30:77:21:22',
            scope_change='scope-a',change=update(1,2),updated=199,audit_seconds=2}
    put('pw-decision.json',function()return json.stringify(snapshot)end)
end
local function forbidden()error('unexpected shell request')end
local function syncat(name,t,since,expect)
    local ok,why,pending=path.sync(c,policy,t,forbidden,write_request,since)
    local label=ok and 'verified' or pending and 'wait' or 'hold'
    local requested=v[root..'pw-full-request']~=nil
    if pending and (pending~=since or requested) then label='invalid wait' end
    check('sync/'..name,expect,label,{time=t,since=since,pending=pending,request=requested,count=write_count,error=why})
end
for _,v2 in ipairs({false,true})do
    base(v2)
    local kind=v2 and 'pw2/' or 'pw/'
    for i,delta in ipairs({0,0.01,1,2,3,3.999,4,4.001,8}) do
        put('pw-set-change',update(2,2+i))
        syncat(kind..tostring(delta),210+delta,210,delta<4 and 'wait' or 'hold')
    end
    base(v2);syncat(kind..'first',210,210,'wait')
    snapshot.change=update(2,3)
    syncat(kind..'committed',211,210,'verified')
    put('pw-set-change',update(3,4));syncat(kind..'new-parent',215,215,'wait')
end
local function variant(name,fn,expected,t,since)
    base();fn()
    syncat(name,t or 210,since or 210,expected or 'hold')
end
base();syncat('no-eligible-session',210,nil,'hold')
variant('different-parent',function()put('pw-set-change',update(5,3))end)
variant('definition-change',function()put('pw-set-change',tokens[4])end)
variant('scope-change',function()put('pw-scope-change','scope-b')end)
variant('policy-change',function()snapshot.epoch='epoch-B'end)
variant('control-change',function()put('control-generation','controller-b')end)
variant('client-change',function()meta[cfg_path].mtime=89 end)
variant('rules-change',function()meta[rules_path].ino=31 end)
variant('rules-pending',function()meta[rules_path]=nil end)
variant('service-lock',function()meta['/var/lock/passwall.lock']={type='reg',dev=1,ino=4,ctime=12}end)
variant('subscription-replaced',function()put('pw-watch-ready','new\n')end)
variant('negative-decision',function()snapshot.closed=true end)
variant('new-listener-parent',function()snapshot.change=tokens[2]end,'wait')
variant('audit-119',function()snapshot.updated=91 end,'wait')
variant('audit-120',function()snapshot.updated=90 end)
variant('rewind',function()end,'hold',209,210)
variant('torn-then-stable',function()
    local i=0
    put('pw-set-change',function()i=i+1;return update(2,math.min(5,i+2))end)
end,'wait')
variant('never-stable',function()
    local i=0
    put('pw-set-change',function()i=i+1;return update(2,i+2)end)
end)
base();syncat('overrun-once',214,210,'hold');syncat('unchanged-request',215,210,'hold')
check('sync/one-ticket',1,write_count)
-- Real worker.tick and passwall-path.sync in the same call. Virtualize the
-- clock, filesystem, health inputs, network endpoints and permit writers.
local up,state,kernel,session,control,revoked,granted,queued,reset_session
package.loaded['proxy-guard.settings']={proxy=function()return raw end}
package.loaded['proxy-guard.clients']={}
package.loaded['proxy-guard.journal']={}
package.loaded['proxy-guard.extensions']={heartbeat_state=function()
    return {allowed=true,enabled=true,last_ok=true,checked_uptime=200,started_uptime=199,phase='healthy'}
end}
local w=require 'proxy-guard.worker'
local function bind(fn,name,replacement)
    for i=1,150 do
        local key=debug.getupvalue(fn,i)
        if not key then break end
        if key==name then debug.setupvalue(fn,i,replacement);return end
    end
    error('fixture cannot locate input '..name)
end
local function tick_arg(name,value)bind(w.tick,name,value)end
local function readfile(k)return fs.readfile(k)end
local function decode(k)
    if k==root..'firewall.json' then return policy end
    if k==root..'health-intent.json' then return queued end
end
local function tick_now()return math.floor(up)end
local function ctl()return control end
local function saved()return state end
w.session=function()return session end
w.devices=function()return {} end
tick_arg('now',tick_now)
tick_arg('uptime',function()return up end)
tick_arg('saved',saved);tick_arg('read',readfile)
tick_arg('write',write_request);tick_arg('decoded',decode)
tick_arg('config',function()return c end)
tick_arg('control_generation',ctl)
tick_arg('policy_stamp',function()return 'test-policy' end)
tick_arg('table_state',function()return kernel end)
tick_arg('persist_policy',function()end)
tick_arg('compatibility',function()return true end)
tick_arg('update_guard_present',function()return false end)
tick_arg('revoke_health',function(_,reset)
   revoked=revoked+1;reset_session=reset_session or reset;return 'revoked'
end)
tick_arg('publish',function(_,data)state=data end)
tick_arg('event',function()end)
tick_arg('schedule_state',function()end)
tick_arg('sync_fast',function()return {phase='normal',holding=false,trip=1,generation='fast-A',probe_after=10}end)
tick_arg('consider_grant',function(_,s)if s.evidence then granted=granted+1 end end)
for name,f in pairs({saved=saved,decoded=decode,read=readfile,control_generation=ctl,now=tick_now,
        clock_epoch=function()return 'clock-a',false end})do bind(w.health_gate,name,f)end
local function reset()
    base()
    control='controller-a';session='session-A'
    up=210.35;granted=0;revoked=0;queued=nil;reset_session=false
    state={phase='healthy',blocked=false,native_session=session,config_stamp='test-policy',control_generation=control,
        last_probe_id=75,last_probe_ok=true,successes=1,failures=0,last_success=200,last_probe=200,next_probe=224,
        heartbeat_probe_seen=200,applied_expires=227}
    kernel={complete=true,exists=true,epoch=policy.epoch,instance=88,path_tracked=true,alive={['br-lan']=true}}
    c._raw_stamp=w.raw_stamp(raw)
end
local function tick(name,expected,force)
    w.tick(force or false)
    local result='other'
    if state.passwall_path_pending and state.blocked and revoked>0 then result='withdraw' end
    if not state.blocked and state.passwall_elements_since==210 and state.probe_waiting=='policy' and revoked==0 then result='defer' end
    if not state.blocked and state.phase=='healthy' and not state.passwall_elements_since and not state.passwall_path_pending and revoked==0 then result='healthy' end
    if state.blocked and not state.passwall_elements_since and not state.passwall_path_pending and next(kernel.alive)==nil then result='expired' end
    if granted>0 then result='grant' end
    check('tick/'..name,expected,result,{time=up,first=state.passwall_elements_since,wait=state.probe_waiting,
        phase=state.phase,blocked=state.blocked,kernel_lease=next(kernel.alive)~=nil,revocations=revoked,
        grant_requests=granted,expires=state.applied_expires,full_requests=write_count,reset_session=reset_session})
end
reset()
for i,t in ipairs({210.35,210.9,211.1,212.7,213.999,214})do
    put('pw-set-change',update(2,i+2));up=t
    tick('same-parent-'..i,i<6 and 'defer' or 'withdraw')
end
check('tick/budget-withdrawals',1,revoked)
reset();tick('short','defer');snapshot.change=update(2,3);up=211;tick('short-committed','healthy')
reset();tick('pending-before-session-change','defer');session='session-B';up=211;tick('new-session','withdraw')
check('tick/discard-other-session',true,reset_session)
reset();state.control_generation='controller-b';tick('control-replaced','withdraw')
reset();state.phase='recovering';state.blocked=true;tick('already-blocked','withdraw')
reset();tick('forced-policy','withdraw',true)
reset();put('schedule-poll','1');tick('schedule-transition','withdraw')
reset();put('api-requests.json','{}');tick('lan-control','withdraw')
reset();c._client_profile={json_core=true,available=false};tick('client-unavailable','withdraw')
reset();tick('before-config-rotation','defer');meta[cfg_path].ctime=82;up=211;tick('config-rotation','withdraw')
reset();tick('before-scope-change','defer');put('pw-scope-change','scope-b');up=211;tick('scope-change','withdraw')
reset();tick('before-replacement','defer');put('pw-set-change',tokens[22]);up=211;tick('replacement','withdraw')
reset();state.applied_expires=211;tick('prior-lease','defer');kernel.alive={};up=211.3
-- Record the worker's cached phase separately from authoritative kernel state.
-- A pending tick can leave the old phase unchanged but must never renew a lease.
w.tick(false)
check('tick/no-renewal-after-expiry',true,granted==0 and state.applied_expires==211 and not next(kernel.alive),
    {cached_phase=state.phase,kernel_lease=false,first=state.passwall_elements_since,grant_requests=granted})
snapshot.change=update(2,3);up=212.1;tick('expiry-after-commit','expired')
local function old_gate(name,mutate,want)
   reset()
   queued={allow=true,native_session=session,control=control,raw_stamp=c._raw_stamp,clock='clock-a',
       stamp=state.config_stamp,probe=state.last_probe_id,expires=210}
   mutate()
   check('gate/'..name,want,w.health_gate().result)
end
old_gate('expiry-at-tick',function()end,'expired')
old_gate('expiry-in-past',function()queued.expires=209 end,'expired')
old_gate('new-session',function()session='session-B'end,'cancelled')
old_gate('transition-to-rule-hold',function()state.passwall_path_pending=true end,'cancelled')
old_gate('post-hold-requires-fresh-probe',function()state.passwall_probe_after=210 end,'cancelled')
io.write(json.stringify({total=total,failed=bad})..'\n')

