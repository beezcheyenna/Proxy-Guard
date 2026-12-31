-- Scope of the independent forwarded path. PassWall's own hooks and sets are read-only.
local M={}
local name='inet proxy_guard_path'
-- Never execute the client cache. Its two versions quote this differently.
function M.backend(record)
    local backend
    for line in (record or ''):gmatch('[^\r\n]+') do
        if line:match('^%s*USE_TABLES%s*=') then
            local v=line:match('^%s*USE_TABLES%s*=%s*(.-)%s*$')
            v=v:match("^'(%a+)'$") or v:match('^"(%a+)"$') or v
            if backend or (v~='iptables' and v~='nftables') then return nil end
            backend=v
        end
    end
    return backend
end

function M.mode(f,client,runtime)
    if client=='passwall2' then
        local method=f.tcp_proxy_way or 'redirect'
        local family=f.ipv6_tproxy=='1' and 'dual' or 'ipv4'
        if method=='tproxy' then return 'pw2-'..family end
        if method=='' or method=='redirect' then return 'pw2-redirect-'..family end
        return 'pw2-unverified-'..family
    end
    if runtime then
        -- An unavailable or ambiguous backend during restart must not
        -- remove the classifier. Require proof before granting forwarding.
        if M.backend(runtime.record)=='iptables' and not runtime.snapshot then return end
    elseif (f.prefer_nft or f.use_nft)~='1' then return end
    local family=f.ipv6_tproxy=='1' and 'dual' or 'ipv4'
    if f.tcp_proxy_way=='tproxy' then return family end
    -- Stock defaults its IPv4 TCP method to REDIRECT. IPv4 UDP and enabled
    -- IPv6 still use the mangle hook and must be verified independently.
    if not f.tcp_proxy_way or f.tcp_proxy_way=='' or f.tcp_proxy_way=='redirect' then
        return 'redirect-'..family
    end
    if runtime then return 'unverified-'..family end
end
function M.scope(c,devices,reset)
    if not c.passwall_path then return '' end
    local core=require 'proxy-guard.core'
    local t={'add table '..name}
    local function cmd(verb,kind,obj,body)
        t[#t+1]=verb..' '..kind..' '..name..' '..obj..(body and ' '..body or '')
    end
    -- Disconnect the only references before replacing address sets, as
    -- in core.bootstrap. Keep the hook and the live classifier chains.
    cmd('add','chain','forward','{ type filter hook forward priority -9; policy accept; }')
    cmd('flush','chain','forward')
    for _,family in ipairs({4,6}) do
        local kind=family==4 and 'ipv4_addr' or 'ipv6_addr'
        for _,group in ipairs({'sources','local'}) do
            local set=group..family
            local values=group=='sources' and c[set] or core.local_destinations(c,family)
            local definition='{ type '..kind..'; flags interval; auto-merge; }'
            cmd('add','set',set,definition)
            cmd('delete','set',set)
            cmd('add','set',set,definition)
            if #values>0 then cmd('add','element',set,'{ '..table.concat(values,', ')..' }') end
        end
    end
    cmd('add','chain','dns_split')
    if reset then cmd('flush','chain','dns_split') end
    for _,f in ipairs({4,6}) do
        cmd('add','chain','split'..f)
        if reset then cmd('flush','chain','split'..f) end
        cmd('add','chain','gate'..f);cmd('flush','chain','gate'..f)
        cmd('add','rule','gate'..f,'ct direction original ct status dnat counter drop comment "proxy-guard:external_dnat"')
        cmd('add','rule','gate'..f,'jump dns_split')
        cmd('add','rule','gate'..f,'jump split'..f)
        cmd('add','rule','gate'..f,'counter drop comment "proxy-guard:unclassified"')
    end
    local dual=c.passwall_path:match('dual$')~=nil
    for _,iface in ipairs(c.interfaces) do
        local d=assert(devices[iface])
        local ingress='iifname "'..iface..'"'
        if d.bridge_filter_mac then ingress=ingress..' ether daddr '..d.bridge_filter_mac
        elseif d.mac or d.pending or d.kind==1 then ingress=ingress..' meta pkttype host' end
        for _,f in ipairs(dual and {4,6} or {4}) do
            local family=f==4 and 'ip' or 'ip6'
            cmd('add','rule','forward',ingress..' '..family..' saddr @sources'..f..' '..family..
                ' daddr != @local'..f..' fib daddr type != local meta l4proto { tcp, udp } jump gate'..f)
        end
    end
    return table.concat(t,'\n')..'\n'
end
local run='/var/run/proxy-guard/'

-- A leftover lockfile alone is not an active service restart. The watcher
-- publishes when it first saw this inode/version; always read the live flock.
local function lock_idle(fs,json,client)
    local lock,code=fs.stat('/var/lock/'..client..'.lock')
    if not lock then return code==2 end
    if lock.type~='reg' then return false end
    local ok,fast=pcall(json.parse,fs.readfile(run..'fast.json') or '')
    local s=ok and type(fast)=='table' and fast.passwall_lock
    if type(s)~='table' or s.device~=lock.dev or s.inode~=lock.ino or s.ctime~=lock.ctime or
        s.active~=false or type(s.checked_at)~='number' or
        type(s.key)~='string' or not s.key:match('^%x+:%x+:%d+$') then return false end
    -- Lua uptime includes suspend. The watcher alone ages the initial lock
    -- on CLOCK_MONOTONIC; use the timestamp only to reject stale samples.
    local age=os.time()-s.checked_at
    if age<0 or age>4 then return false end
    local locks=fs.readfile('/proc/locks')
    return locks~=nil and not locks:find('FLOCK%s+ADVISORY%s+WRITE%s+%S+%s+'..s.key..'%s')
end

local function watch_request(epoch,family)
    return epoch..(family:sub(1,4)=='pw2-' and '\npasswall2\n' or '\n')
end

-- Status only. A reload can change the scope marker before the main worker
-- has withdrawn its lease. Never queue an audit or grant a permit here.
function M.scope_current(family,epoch,control)
    if not epoch or not control then return false end
    local fs=require 'nixio.fs'
    local json=require 'luci.jsonc'
    local ready=watch_request(epoch,family)
    local ok,d=pcall(json.parse,fs.readfile(run..'pw-decision.json') or '')
    return ok and type(d)=='table' and not d.closed and d.epoch==epoch and
        d.family==family and d.control==control and
        fs.readfile(run..'pw-watch-ready')==ready and
        d.scope_change==(fs.readfile(run..'pw-scope-change') or '')
end

function M.sync(c,p,up,command,write,since,read_clock)
    local fs=require 'nixio.fs'
    local json=require 'luci.jsonc'
    if not p or not p.epoch then return false end
    -- Subscribe before the first snapshot, including after supervisor recovery.
    -- A new listener invalidates the previous event sequence before signaling readiness.
    local second=c.passwall_path:sub(1,4)=='pw2-'
    local client=second and 'passwall2' or 'passwall'
    local request=watch_request(p.epoch,c.passwall_path)
    if fs.readfile(run..'pw-watch-request')~=request then write(run..'pw-watch-request',request) end
    if fs.readfile(run..'pw-watch-ready')~=request then
        if fs.readfile(run..'pw-watch-unverified')==request then
            return false,second and '无法核验 PassWall2 防火墙事件订阅' or '无法核验 PassWall 防火墙事件订阅'
        end
        return false
    end
    local function decision()
        local text=fs.readfile(run..'pw-decision.json')
        if not text then return end
        local ok,v=pcall(json.parse,text)
        if ok and type(v)=='table' then return v end
    end
    local parts={p.epoch,c.passwall_path}
    local snapshot=second and 'PSW2_RULE.nft' or 'PSW_RULE.nft'
    for _,file in ipairs({'/etc/config/'..client,'/tmp/etc/'..client..'/'..snapshot}) do
        local s=fs.stat(file)
        if not s or s.type~='reg' or type(s.size)~='number' or s.size<=0 then break end
        for _,k in ipairs({'ino','size','mtime','ctime'}) do parts[#parts+1]=s[k] end
    end
    local scope_change=fs.readfile(run..'pw-scope-change') or ''
    local identity=#parts==10 and table.concat(parts,':') or ''
    local control=(fs.readfile(run..'control-generation') or 'initial'):match('^%s*(%S+)')
    if not control then return false end
    -- The lock check can take longer than a DNS transaction. Sample the
    -- marker and the decision together after it, retrying a torn read.
    local idle=identity~='' and lock_idle(fs,json,client)
    local old,stable
    local change=fs.readfile(run..'pw-set-change') or ''
    for _=1,3 do
        old=decision()
        local latest=fs.readfile(run..'pw-set-change') or ''
        if latest==change then stable=true;break end
        change=latest
    end
    -- A verifier may have published on the next second while we were
    -- reading. Compare against the time after the read, retaining the
    -- original start of any pending wait and all expiry bounds.
    if read_clock then up=read_clock() end
    local current=idle and stable and old and not old.closed and old.epoch==p.epoch and old.family==c.passwall_path and
        old.control==control and old.identity==identity and old.scope_change==scope_change and
        type(old.updated)=='number' and up>=old.updated and fs.readfile(run..'pw-watch-ready')==request and
        (fs.readfile(run..'pw-scope-change') or '')==scope_change and
        (fs.readfile(run..'control-generation') or 'initial'):match('^%s*(%S+)')==control
    -- A membership notification identifies its exact parent. Only an
    -- existing healthy session may defer the decision, never a new grant.
    -- Do not queue a competing full scan or reset the budget on retries.
    if current and since and up>=since and up-since<4 and up-old.updated<120 and old.change~=change then
        local base,token=change:match('^elements:([%x%-]+):([%x%-]+)$')
        if base and #base==36 and #token==36 and type(old.change)=='string' and
            old.change:match('([^:]+)$')==base then return false,nil,since end
    end
    local proven=current and old.change==change
    local file=run..'pw-full-request'
    if proven then
        -- Slow routers need time for the complete audit and its scheduling.
        -- The prior decision still expires at the same deadline below.
        local duration=type(old.audit_seconds)=='number' and old.audit_seconds or 0
        local refresh_after=math.max(45, math.min(90, 120-(2*duration+10)))
        if type(old.recheck)=='number' and up>=old.recheck then refresh_after=0 end
        if up-old.updated<refresh_after then
            if fs.stat(file) then os.remove(file) end
            return true
        end
    end
    -- One atomic request per input generation. The supervisor owns the slow
    -- scan. A request or a running job alone is never proof of a healthy path.
    local ticket=table.concat({p.epoch,c.passwall_path,control,identity,change,scope_change,
        tostring(proven and old.updated or '-')},'\n')..'\n'
    if fs.readfile(file)~=ticket then write(file,ticket) end
    if proven and (up-old.updated<120 or (up-old.updated<150 and
        fs.readfile(run..'pw-full-busy')==ticket)) then return true end
    if second and identity=='' then return false,'等待 PassWall2 当前 nftables 转发规则就绪' end
    return false, old and old.epoch==p.epoch and old.control==control and old.closed and old.error or nil
end
return M
