-- Scope of the independent forwarded path. PassWall's own hooks and sets are read-only.
local M={}
local name='inet proxy_guard_path'
-- The stock client defaults to iptables when use_nft is absent. Its
-- automatic fw4 fallback commits use_nft=1 when it actually selects nft.
function M.mode(f,client)
    if client=='passwall2' then
        local method=f.tcp_proxy_way or 'redirect'
        local family=f.ipv6_tproxy=='1' and 'dual' or 'ipv4'
        if method=='tproxy' then return 'pw2-'..family end
        if method=='' or method=='redirect' then return 'pw2-redirect-'..family end
        return 'pw2-unverified-'..family
    end
    if f.use_nft~='1' then return end
    local family=f.ipv6_tproxy=='1' and 'dual' or 'ipv4'
    if f.tcp_proxy_way=='tproxy' then return family end
    -- Stock defaults its IPv4 TCP method to REDIRECT. IPv4 UDP and enabled
    -- IPv6 still use the mangle hook and must be verified independently.
    if not f.tcp_proxy_way or f.tcp_proxy_way=='' or f.tcp_proxy_way=='redirect' then
        return 'redirect-'..family
    end
end
function M.scope(c,devices,reset)
    if not c.passwall_path then return '' end
    local core=require 'proxy-guard.core'
    local t={'add table '..name}
    local function cmd(verb,kind,obj,body)
        t[#t+1]=verb..' '..kind..' '..name..' '..obj..(body and ' '..body or '')
    end
    for _,family in ipairs({4,6}) do
        local kind=family==4 and 'ipv4_addr' or 'ipv6_addr'
        for _,group in ipairs({'sources','local'}) do
            local set=group..family
            local values=group=='sources' and c[set] or core.local_destinations(c,family)
            cmd('add','set',set,'{ type '..kind..'; flags interval; auto-merge; }')
            cmd('flush','set',set)
            if #values>0 then cmd('add','element',set,'{ '..table.concat(values,', ')..' }') end
        end
    end
    cmd('add','set','direct_hold_ifaces','{ type ifname; flags timeout; timeout '..core.FAST_LEASE_SECONDS..'s; }')
    if reset then cmd('flush','set','direct_hold_ifaces') end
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
        -- Direct-only outage hold: only an interface leased by the fast
        -- watcher enters the verified split at prerouting, before PassWall.
        cmd('add','chain','hold'..f);cmd('flush','chain','hold'..f)
        cmd('add','rule','hold'..f,'ct direction original ct status dnat counter drop comment "proxy-guard:external_dnat"')
        cmd('add','rule','hold'..f,'jump split'..f)
        cmd('add','rule','hold'..f,'counter drop comment "proxy-guard:direct_hold_unclassified"')
        cmd('add','chain','hold_gate'..f);cmd('flush','chain','hold_gate'..f)
        cmd('add','rule','hold_gate'..f,'iifname @direct_hold_ifaces jump hold'..f)
    end
    cmd('add','chain','forward','{ type filter hook forward priority -9; policy accept; }')
    cmd('flush','chain','forward')
    cmd('add','chain','direct_hold','{ type filter hook prerouting priority -160; policy accept; }')
    cmd('flush','chain','direct_hold')
    local dual=c.passwall_path:match('dual$')~=nil
    for _,iface in ipairs(c.interfaces) do
        local d=assert(devices[iface])
        local ingress='iifname "'..iface..'"'
        if d.bridge_filter_mac then ingress=ingress..' ether daddr '..d.bridge_filter_mac
        elseif d.mac or d.pending or d.kind==1 then ingress=ingress..' meta pkttype host' end
        for _,f in ipairs(dual and {4,6} or {4}) do
            local family=f==4 and 'ip' or 'ip6'
            local filter=ingress..' '..family..' saddr @sources'..f..' '..family..
                ' daddr != @local'..f..' fib daddr type != local meta l4proto { tcp, udp }'
            cmd('add','rule','forward',filter..' jump gate'..f)
            cmd('add','rule','direct_hold',filter..' th dport 53 return')
            cmd('add','rule','direct_hold',filter..' jump hold_gate'..f)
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

function M.sync(c,p,up,command,write)
    local fs=require 'nixio.fs'
    local json=require 'luci.jsonc'
    if not p or not p.epoch then return false end
    -- Subscribe before the first snapshot, including after supervisor recovery.
    -- A new listener invalidates the previous event sequence before signaling readiness.
    local second=c.passwall_path:sub(1,4)=='pw2-'
    local client=second and 'passwall2' or 'passwall'
    local request=p.epoch..(second and '\npasswall2\n' or '\n')
    if fs.readfile(run..'pw-watch-request')~=request then write(run..'pw-watch-request',request) end
    if fs.readfile(run..'pw-watch-ready')~=request then
        if fs.readfile(run..'pw-watch-unverified')==request then
            return false,second and '无法核验 PassWall2 防火墙事件订阅' or '无法核验 PassWall 防火墙事件订阅'
        end
        return false
    end
    local old=fs.readfile(run..'pw-decision.json')
    if old then local ok,v=pcall(json.parse,old);old=ok and type(v)=='table' and v or nil end
    local parts={p.epoch,c.passwall_path}
    local snapshot=second and 'PSW2_RULE.nft' or 'PSW_RULE.nft'
    for _,file in ipairs({'/etc/config/'..client,'/tmp/etc/'..client..'/'..snapshot}) do
        local s=fs.stat(file)
        if not s or s.type~='reg' or type(s.size)~='number' or s.size<=0 then break end
        for _,k in ipairs({'ino','size','mtime','ctime'}) do parts[#parts+1]=s[k] end
    end
    local change=fs.readfile(run..'pw-set-change') or ''
    local scope_change=fs.readfile(run..'pw-scope-change') or ''
    local native_change=fs.readfile(run..'pw-native-change') or ''
    if native_change~='' then scope_change=scope_change..':'..native_change end
    local identity=#parts==10 and table.concat(parts,':') or ''
    local control=(fs.readfile(run..'control-generation') or 'initial'):match('^%s*(%S+)')
    if not control then return false end
    local proven=identity~='' and old and not old.closed and old.control==control and old.identity==identity and
        old.change==change and old.scope_change==scope_change and lock_idle(fs,json,client) and type(old.updated)=='number' and up>=old.updated
    local file=run..'pw-full-request'
    if proven then
        -- Slow routers need time for the complete audit and its scheduling.
        -- The prior decision still expires at the same deadline below.
        local duration=type(old.audit_seconds)=='number' and old.audit_seconds or 0
        local refresh_after=math.max(45, math.min(90, 120-(2*duration+10)))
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
