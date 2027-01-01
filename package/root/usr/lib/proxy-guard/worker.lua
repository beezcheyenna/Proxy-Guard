local core=require 'proxy-guard.core'
local json=require 'luci.jsonc'
local settings=require 'proxy-guard.settings'
local clients=require 'proxy-guard.clients'
local passwall_path=require 'proxy-guard.passwall-path'
local journal=require 'proxy-guard.journal'
local M={}
-- Keep status and emergency removal available even when the installed
-- module is damaged. Only a live, matching core can grant permission.
local loaded,native=pcall(require,'proxy_guard_native')
if not loaded or type(native)~='table' or native.version~=core.VERSION then native=nil end
function M.session(c)
    if native then return native.session(c.heartbeat_enabled==true) end
end
function M.gate(action,fn)
    if not native then
        if action=='health_gate' then
            return M.command('ucode /usr/lib/proxy-guard/extension-lock.uc health_gate')
        end
        return 1,'native unavailable'
    end
    local ok,result=pcall(native.with_firewall,fn)
    if not ok then return 1,tostring(result) end
    if not result then return 75,'{"ok":false,"error":"busy"}' end
    return result.ok and 0 or 1,json.stringify(result)
end
local run='/var/run/proxy-guard'
local status_path=run..'/status.json'
local log_path=run..'/events.jsonl'
local policy_path=run..'/firewall.json'
local removing_path=run..'/removing'
local bootstrap_path='/etc/proxy-guard/fw4-guard.nft'
local function control_generation()
    return (function() local f=io.open(run..'/control-generation','r');if not f then return 'initial' end;local v=f:read('*l');f:close();return v or 'initial' end)()
end

local function read(path)
    local f=io.open(path,'r'); if not f then return nil end
    local s=f:read('*a'); f:close(); return s
end

local function write(path,content)
    local f=assert(io.open(path..'.new','w')); assert(f:write(content)); assert(f:close())
    assert(os.rename(path..'.new',path))
end

local function command(cmd)
    local f=assert(io.popen('{ '..cmd..'; } 2>&1; printf "\\n__PG_EXIT:%s\\n" "$?"','r'))
    local out=f:read('*a') or ''; f:close()
    local rc=tonumber(out:match('\n__PG_EXIT:(%d+)\n$')) or 255
    return rc,(out:gsub('\n__PG_EXIT:%d+\n$',''))
end
M.command=command

local function uptime()
    if native then return native.uptime() end
    return tonumber((read('/proc/uptime') or ''):match('^[%d%.]+')) or 0
end

local function now()
    return math.floor(uptime())
end

local function append_fingerprint(value,out,ignored)
    local kind=type(value)
    if kind~='table' then
        out[#out+1]=kind..':'..tostring(value)
        return
    end
    local keys,names={},{}
    for k in pairs(value) do
        if not ignored or not ignored[k] then
            keys[#keys+1]=k
            names[k]=tostring(k)
        end
    end
    if #keys>1 then table.sort(keys,function(a,b) return names[a]<names[b] end) end
    out[#out+1]='{'
    for i,k in ipairs(keys) do
        if i>1 then out[#out+1]=';' end
        out[#out+1]=type(k)..':'..names[k]..'='
        append_fingerprint(value[k],out)
    end
    out[#out+1]='}'
end

local function fingerprint(value,ignored)
    if native and native.signature then
        local encoded=native.signature(value,ignored)
        if encoded then return encoded end
    end
    local out={}
    append_fingerprint(value,out,ignored)
    return table.concat(out)
end

local heartbeat_observation={
    debug=true,log_kib=true,resource_monitor=true,
    diagnostics_enabled=true,diagnostics_interval=true,diagnostics_ttl=true,
    interval=true,web_sensitive_interval=true,public_hb_interval=true,public_hb_sensitive_interval=true,
}

local function observation_values(raw)
    return {debug=raw.debug,log_kib=raw.log_kib,resource_monitor=raw.resource_monitor}
end

-- Reconstruct only the previous display/log values, then compare the complete
-- typed configuration. All other input, including detection cadence, must match.
function M.only_observation_changed(raw,stamp,previous)
    if type(raw)~='table' or type(previous)~='table' or type(stamp)~='string' then return false end
    local before={}
    for k,v in pairs(raw) do before[k]=v end
    before.debug,before.log_kib,before.resource_monitor=previous.debug,previous.log_kib,previous.resource_monitor
    return fingerprint(before)==stamp
end

-- Only settle a newly returned round this way. Previously saved grants keep
-- their exact configuration check and their original kernel deadline.
function M.settle_probe_config(c,raw)
    if not raw then return false end
    local stamp=fingerprint(raw)
    if stamp==c._raw_stamp then return true,false end
    if c.mode~='guard' or not M.only_observation_changed(raw,c._raw_stamp,c._observer_values) then return false end
    local ok,updated=pcall(core.load_config,raw)
    if not ok then return false end
    c.debug,c.log_kib,c.resource_monitor=updated.debug,updated.log_kib,updated.resource_monitor
    c._raw_stamp,c._observer_values=stamp,observation_values(raw)
    return true,true
end

local function decoded(path)
    local ok,s=pcall(json.parse,read(path) or '')
    return ok and type(s)=='table' and s or nil
end

local function saved() return decoded(status_path) end

local function fast_state(stamp,snapshot,up)
    local f=snapshot
    if f==nil then f=decoded(run..'/fast.json') end
    -- Use the heartbeat reader's fractional uptime at the four-second boundary.
    up=up or uptime()
    if f and f.stamp==stamp and type(f.updated_uptime)=='number' and f.updated_uptime<=up+1 and up-f.updated_uptime<=4 then
        return f
    end
end

local function observed_client(c,previous,fast)
    local observation=previous and previous.fast_config
    if type(observation)~='table' or observation.client_raw_stamp~=c._raw_stamp or
        previous.control_generation~=control_generation() or
        not fast or fast.stale or fast.holding or fast.log_pending or fast.gate_pending or
        fast.all_up~=true or read(run..'/update-guard.active') or read(run..'/recovery-hold.json') then return nil end
    local profile=observation.client_profile
    if clients.profile_matches(profile,c.proxy_client) then return profile end
end

local function config(raw,defer_auth,options)
    raw=raw or settings.proxy()
    local c=core.load_config(raw)
    c._raw_stamp=fingerprint(raw)
    if c.enabled and c.mode=='guard' then
        c._observer_values=observation_values(raw)
        if core.can_suspend(read('/sys/power/state')) then c.resume_guard=true end
    end
    if c.enabled and c.mode=='guard' and c.heartbeat_enabled then
        c._heartbeat_settings_stamp=fingerprint(raw,heartbeat_observation)
    end
    if not c.enabled then c.api_enabled=raw.api_enabled=='1' end
    if c.passwall_watch then
        local previous=options and options.previous
        local profile
        if options and (options.overview or options.running) and previous and type(previous.config_stamp)=='string' then
            options.fast=decoded(run..'/fast.json') or false
            profile=observed_client(c,previous,fast_state(previous.config_stamp,options.fast,options.up))
            -- Only immutable input metadata is reusable. Always resolve
            -- credentials, process-selected adapters and a new core session.
            if profile and options.running then
                local age=uptime()-(tonumber(profile.observed_uptime) or -60)
                if previous.phase~='healthy' or not c.enabled or c.mode~='guard' or
                   not previous.native_session or previous.native_session~=M.session(c) or
                   profile.socks_auth_file or profile.native_core or age<0 or age>=60 then
                    profile=nil
                end
            end
        end
        if not profile then
            profile=clients.resolve(c.proxy_client,options and options.capture_profile)
            if profile.revision then profile.observed_uptime=uptime() end
        end
        c._client_profile=profile
        if previous==nil then previous=saved() end
        local previous_settings=previous and previous.fast_config
        local same_settings=previous_settings and previous_settings.client_raw_stamp==c._raw_stamp and
            previous.control_generation==control_generation()
        clients.bind(c,c._client_profile,previous and previous.client,same_settings)
        local client=c._client_profile.client
        if c.enabled and c.mode=='guard' and (client=='passwall' or client=='passwall2') then
            local u=assert(settings.cursor(client),'无法核验代理客户端转发方式')
            local forwarding={}
            u:foreach(client,'global_forwarding',function(f)
                forwarding=f
                return false -- Both clients use the first global_forwarding section.
            end)
            local runtime
            if client=='passwall' then
                runtime={record=read('/tmp/etc/passwall/var'),
                    snapshot=require('nixio.fs').stat('/tmp/etc/passwall/PSW_RULE.nft')}
            end
            c.passwall_path=passwall_path.mode(forwarding,client,runtime)
        end
        assert(c.mode~='guard' or not c._client_profile.listener_conflict,
            'DNS 与代理入口在合并自动端口后重叠：'..tostring(c._client_profile.listener_conflict))
    elseif c.enabled and not defer_auth then
        -- Authentication belongs to the selected SOCKS listener, independently
        -- of whether lifecycle/service monitoring is enabled.
        clients.bind_auth(c,clients.resolve(c.proxy_client))
    end
    return c
end

function M.devices(c,allow_pending)
    local result={}
    -- br_netfilter rewrites PACKET_OTHERHOST to PACKET_HOST before inet hooks.
    -- In that unsupported mode retain MAC-scoped blocking, never classify
    -- other-gateway L2 transit using its rewritten packet type.
    local bridge_filter=false
    for _,family in ipairs({'iptables','ip6tables'}) do
        if tonumber(read('/proc/sys/net/bridge/bridge-nf-call-'..family) or '')==1 then bridge_filter=true end
    end
    for _,iface in ipairs(c.interfaces) do
        local path='/sys/class/net/'..iface..'/'
        local kind=tonumber(read(path..'type') or '')
        local flags=tonumber(read(path..'flags') or '')
        if allow_pending and not (kind and flags) then
            result[iface]={pending=true}
        else
            assert(kind and flags,'入口设备不存在：'..iface)
            assert(allow_pending or flags%2==1,'入口设备尚未启用：'..iface)
            assert(not read(path..'brport/port_no'),'请选择网桥设备，不能选择交换端口：'..iface)
            assert(kind==1 or kind==65534,'不支持的入口设备类型：'..iface)
            local d={kind=kind,index=tonumber(read(path..'ifindex') or '')}
            if allow_pending and flags%2==0 then
                -- A newly created bridge can change its MAC when netifd adds
                -- the first port. Keep the name-based policy until it is up.
                d.pending=true
            elseif kind==1 then
                d.mac=(read(path..'address') or ''):match('^([%x:]+)')
                assert(d.mac and d.mac:match('^%x%x:%x%x:%x%x:%x%x:%x%x:%x%x$') and d.mac~='00:00:00:00:00:00','入口设备 MAC 无效：'..iface)
                if bridge_filter then d.bridge_filter_mac=d.mac end
            end
            result[iface]=d
        end
    end
    return result
end

local function policy_stamp(c,devices)
    local ingress={}
    for name,d in pairs(devices) do ingress[name]={kind=d.kind,index=d.index,pending=d.pending,bridge_filter_mac=d.bridge_filter_mac} end
    local policy={version=core.VERSION,schema=2,devices=ingress}
    if c.passwall_path then policy.passwall_path_schema=1 end
    -- Settings that only govern observation must not reset packet permits.
    local observation_only={debug=true,log_kib=true,resource_monitor=true,
        diagnostics_enabled=true,diagnostics_interval=true,diagnostics_ttl=true,ipv6_scope_mode=true}
    for _,key in ipairs({'interval','web_sensitive_interval','public_hb_interval','public_hb_sensitive_interval',
        'sensitive_interval','heartbeat_lease','lease_seconds','probe_budget','api_default_seconds','api_max_seconds'}) do
        observation_only[key]=true
    end
    for k,v in pairs(c) do
        if not observation_only[k] and not tostring(k):match('^_') and not tostring(k):match('^self_heal') then
            policy[k]=v
        end
    end
    return fingerprint(policy)
end

local function event(c,level,kind,message,details)
    local source=level=='debug' and 'checks' or 'events'
    journal.append(source,c and c.log_kib or 64,
        {time=os.time(),level=level,event=kind,message=message,details=details},true)
end

-- Normalize the private nft JSON objects once. Capture live fields before
-- calling this so the installed-policy signature keeps its existing format.
local function stable(value)
    if type(value)~='table' then return value end
    value.handle=nil
    for k,v in pairs(value) do
        if k=='counter' then value[k]={}
        elseif type(v)=='table' then stable(v) end
    end
    return value
end

local function nft_document(text)
    local ok,data=pcall(json.parse,text)
    local rows=ok and type(data)=='table' and data.nftables
    if type(rows)=='table' and (rows[1]~=nil or next(rows)==nil) then return data end
end

local queries={['nft -j list tables']='tables',['nft -j list flowtables']='flows',
    ['TZ=UTC0 nft -j list table inet proxy_guard']='policy'}
local function nft_read(command_line)
    if native and queries[command_line] then
        local text=native.nft_query(queries[command_line])
        if text then return 0,text end
    end
    return command(command_line)
end
local function read_nft(command_line)
    local rc,text=nft_read(command_line)
    if rc==0 then return nft_document(text) end
end

local function flowtables_present(flows)
    if not flows then return end
    local active=false
    for _,entry in ipairs(flows.nftables) do
        if type(entry)~='table' then return end
        if type(entry.flowtable)=='table' and type(entry.flowtable.name)=='string' then active=true
        elseif type(entry.metainfo)~='table' then return end
    end
    return active
end

local function table_inventory(tables,flows)
    if not tables then return end
    local global={update=false,offload=flowtables_present(flows)}
    local main,main_instance=false,nil
    for _,entry in ipairs(tables.nftables) do
        local tbl=type(entry)=='table' and entry.table
        if type(tbl)=='table' and type(tbl.family)=='string' and type(tbl.name)=='string' then
            if tbl.family=='inet' then
                if tbl.name=='proxy_guard' then main,main_instance=true,tbl.handle
                elseif tbl.name=='proxy_guard_update' then global.update=true
                elseif tbl.name=='proxy_guard_path' then global.passwall_path=true;global.path_instance=tbl.handle end
            end
        elseif type(entry)~='table' or type(entry.metainfo)~='table' then return end
    end
    return global,main,main_instance
end

local function inventory(include_global)
    if native then
        local global,main,instance=native.inventory(include_global)
        if global then return global,main,instance end
    end
    local tables=read_nft('nft -j list tables')
    local flows=include_global and tables and read_nft('nft -j list flowtables') or nil
    return table_inventory(tables,flows)
end

-- The off and monitor modes need to prove absence of all three owned
-- tables. A path hook can still filter forwarded packets on its own.
local function inactive_inventory()
    local global,exists=inventory(false)
    if global then return {global=global,exists=exists,alive={}} end
end

local function listed_live(element)
    -- The kernel omits expired keys. JSON rounds a live key's remaining
    -- milliseconds down to whole seconds, so a listed zero can still match.
    return element.val~=nil and
        (element.expires==nil or type(element.expires)=='number' and element.expires>=0)
end

local function scope_repair_pending(policy)
    if not policy or not policy.epoch then return false end
    local request=read(run..'/pw-scope-repair')
    return request==policy.epoch or request==policy.epoch..'\n'
end

local function table_state(stamp,include_global,layout)
    local sampled_uptime=uptime()
    local need_inventory=include_global
    if stamp and not need_inventory then
        local policy=decoded(policy_path)
        need_inventory=policy and policy.path_instance~=nil
    end
    -- Combining a filtered table with a global listing can make libnftables
    -- load unrelated proxy sets. Keep each query scoped and cross-check the
    -- private table handle seen in the rules against the independent inventory.
    local rc,text=nft_read('TZ=UTC0 nft -j list table inet proxy_guard')
    local data,global,main,main_instance
    if rc==0 then
        data=nft_document(text)
        if not data then return {exists=true,alive={},error='防火墙返回格式无效'} end
    end
    if need_inventory or rc~=0 then
        global,main,main_instance=inventory(include_global)
    end
    -- A failed list is unknown. Only a successful table inventory proves absence.
    if (need_inventory or rc~=0) and not global then
        return {exists=rc==0,alive={},error='无法读取防火墙规则'}
    end
    if include_global and global.offload==nil then
        return {exists=main,alive={},error='无法核验运行中的流量卸载状态',global=global}
    end
    if rc~=0 then
        return {exists=main,alive={},error=main and '无法读取防火墙规则' or nil,global=global}
    end
    local alive,service_alive,heartbeat_alive,api_blocked,objects={},{},{},{},{sets={},chains={},rules={}}
    local remaining,service_remaining,heartbeat_remaining,api_remaining,counters={},{},{},{},{}
    local time_alive,slot,instance,resume_alive=true,nil,nil,nil
    local utc=os.date('!%Y-%m-%d %H:%M:%S')
    for _,entry in ipairs(data.nftables) do
        if entry.table and entry.table.family=='inet' then
            if entry.table.name=='proxy_guard' and not objects.table then
                instance=entry.table.handle
                objects.table=stable(entry.table)
            end
        end
        if entry.chain then objects.chains[entry.chain.name]=stable(entry.chain) end
        if entry.rule then
            local name=entry.rule.chain
            objects.rules[name]=objects.rules[name] or {}
            local reason=(entry.rule.comment or ''):match('^proxy%-guard:([%w_]+)$')
            if reason then
                for _,expr in ipairs(entry.rule.expr or {}) do
                    if type(expr.counter)=='table' and type(expr.counter.packets)=='number' then
                        local rows=counters[name] or {}
                        rows[#rows+1]={handle=entry.rule.handle,reason=reason,
                            packets=expr.counter.packets,bytes=expr.counter.bytes}
                        counters[name]=rows
                    end
                end
            end
            table.insert(objects.rules[name],stable(entry.rule))
        end
        local s=entry.set
        if s and s.name=='healthy_ifaces' then
            for _,item in ipairs(s.elem or {}) do
                local element=type(item)=='table' and (item.elem or item) or {val=item}
                if listed_live(element) then
                    alive[element.val]=true
                    remaining[element.val]=element.expires
                end
            end
        end
        if s and s.name=='service_ifaces' then
            for _,item in ipairs(s.elem or {}) do
                local element=type(item)=='table' and (item.elem or item) or {val=item}
                if listed_live(element) then
                    service_alive[element.val]=true
                    service_remaining[element.val]=element.expires
                end
            end
        end
        if s and (s.name=='heartbeat_ifaces' or s.name=='api_blocks') then
            local target=s.name=='heartbeat_ifaces' and heartbeat_alive or api_blocked
            for _,item in ipairs(s.elem or {}) do
                local e=type(item)=='table' and (item.elem or item) or {val=item}
                if listed_live(e) then
                    target[e.val]=true
                    if e.expires then
                        local durations=s.name=='heartbeat_ifaces' and heartbeat_remaining or api_remaining
                        durations[e.val]=e.expires
                    end
                end
            end
        end
        if s and (s.name=='healthy_times' or s.name=='resume_times') then
            local valid=false
            for _,element in ipairs(s.elem or {}) do
                local range=type(element)=='table' and element.range
                if type(range)=='table' and #range==2 then
                    if s.name=='healthy_times' then slot=range end
                    if type(range[1])=='number' and type(range[2])=='number' then
                        valid=os.time()>=range[1] and os.time()<range[2]
                    elseif type(range[1])=='string' and type(range[2])=='string' and
                        range[1]:match('^%d%d%d%d%-%d%d%-%d%d %d%d:%d%d:%d%d$') and
                        range[2]:match('^%d%d%d%d%-%d%d%-%d%d %d%d:%d%d:%d%d$') then
                        valid=utc>=range[1] and utc<range[2]
                    end
                end
                if valid then break end
            end
            if s.name=='healthy_times' then time_alive=valid else resume_alive=valid end
        end
        if s then
            if s.name=='healthy_ifaces' or s.name=='healthy_times' or s.name=='service_ifaces' or
                s.name=='resume_times' or s.name=='heartbeat_ifaces' or s.name=='api_blocks' then s.elem=nil end
            stable(s)
            if s.elem then
                local order={}
                for _,item in ipairs(s.elem) do order[item]=fingerprint(item) end
                table.sort(s.elem,function(a,b) return order[a]<order[b] end)
            end
            objects.sets[s.name]=s
        end
    end
    -- Compare every installed set, ordered rule expression and hook, excluding
    -- only kernel-assigned handles, counters and the deliberately dynamic lease.
    -- The baseline is captured immediately after our atomic installation and
    -- tied to the validated config, actual devices and plugin version.
    if not objects.table or global and (not main or main_instance and instance~=main_instance) then
        return {exists=true,alive={},error='无法读取防火墙规则',global=global}
    end
    if layout then layout.sets,layout.chains=objects.sets,objects.chains end
    local signature=fingerprint(objects)
    -- Read policy after the kernel snapshot: an install unlinks it under fw4's lock.
    local expected=decoded(policy_path)
    local path_tracked=expected and expected.path_instance~=nil
    local complete=expected and expected.signature==signature and
        (not expected.instance or expected.instance==instance) and (not stamp or expected.stamp==stamp)
    if complete and path_tracked then
        if scope_repair_pending(expected) then complete=false end
        if stamp or global then
            complete=complete and global and global.passwall_path and expected.path_instance==(global.path_instance or false)
        end
    end
    return {exists=true,complete=not not complete,path_tracked=path_tracked,alive=alive,service_alive=service_alive,
        heartbeat_alive=heartbeat_alive,api_blocked=api_blocked,time_alive=time_alive,time_slot=slot,resume_alive=resume_alive,
        sampled_uptime=sampled_uptime,remaining=remaining,service_remaining=service_remaining,heartbeat_remaining=heartbeat_remaining,api_remaining=api_remaining,
        counters=counters,instance=instance,epoch=expected and expected.epoch,signature=signature,global=global}
end

local function apply_nft(script)
    write(run..'/transaction.nft',script)
    -- Runtime changes are constructed from the validated local rule schema.
    -- Do not stage/abort a copy of the same interval edit on affected kernels.
    local rc,out=command('TZ=UTC0 nft -f '..core.quote(run..'/transaction.nft'))
    os.remove(run..'/transaction.nft')
    return rc==0,out
end

local function policy_transaction(mode,script,bootstrap,path_epoch)
    write(run..'/transaction.nft',script or '')
    if bootstrap then write(run..'/fw4-next.nft',bootstrap) end
    local args=core.quote(mode)..(path_epoch and ' '..core.quote(path_epoch) or '')
    local rc,out=command('ucode /usr/lib/proxy-guard/firewall-sync.uc '..args)
    os.remove(run..'/transaction.nft'); os.remove(run..'/fw4-next.nft')
    assert(rc==0,out~='' and out or '无法同步系统防火墙保护规则')
end

local function bootstrap(c,devices)
    return core.bootstrap(c,devices)..passwall_path.scope(c,devices,false)
end

local function persist_policy(c,devices)
    local script=bootstrap(c,devices)
    if read(bootstrap_path)~=script then policy_transaction('persist','',script) end
end

local function update_guard_present(fw)
    if read(run..'/update-guard.active')~=nil then return true end
    if fw and fw.global then return fw.global.update end
    return command('nft list table inet proxy_guard_update >/dev/null 2>&1')==0
end

local function remove_policy(exists,global)
    if global and not exists and not global.update and not global.passwall_path and
        not read(bootstrap_path) and not read(run..'/update-guard.active') then return end
    -- The transaction lists and checks all private tables again under the
    -- firewall lock, including when the initial inventory was unavailable.
    policy_transaction('disable',exists and 'delete table inet proxy_guard\n' or '')
end

local function install_policy(c,devices,stamp)
    os.remove(run..'/pw-full-request');os.remove(run..'/pw-full-busy')
    local definition=core.rules(c,devices)
    local scope=passwall_path.scope(c,devices,true)
    if scope=='' then
        os.remove(run..'/pw-watch-request')
        os.remove(run..'/pw-watch-ready')
        scope='add table inet proxy_guard_path\ndelete table inet proxy_guard_path\n'
    end
    -- Commit this independent, empty-permit guard before rewriting live hooks.
    local guard=definition:gsub('inet proxy_guard([ %{%s])','inet proxy_guard_update%1')
    write(run..'/update-guard.nft',guard)
    local previous=decoded(policy_path)
    local layout={}
    local current=table_state(nil,c.passwall_path~=nil,layout)
    assert(not current.error,current.error)
    if c.passwall_path and current.global.passwall_path and (not previous or
        previous.path_instance~=(current.global.path_instance or false) or scope_repair_pending(previous)) then
        -- The update guard is installed before this atomic transaction. Recreate
        -- the private layout so stale hook or set attributes cannot survive it.
        scope='delete table inet proxy_guard_path\n'..scope
    end
    local epoch=assert(read('/proc/sys/kernel/random/uuid'),'无法标记防火墙规则代次'):match('^%S+')
    local path_epoch=c.passwall_path and epoch or nil
    local known_schema=previous and type(previous.stamp)=='string' and
        (previous.stamp:match('string:version=string:0%.1%.1[678]}$') or previous.stamp:match('string:version=string:0%.2%.0}$') or
         previous.stamp:match('string:version=string:2%.0%.0}$'))
    if known_schema and current.complete then
        -- These known schemas use the same owned base hooks and set types.
        -- Keep hooks registered while atomically replacing their rules/sets.
        -- Deleting and recreating base hooks exposed routed packets during a
        -- real pending-to-ready cold-boot transition, despite one nft batch.
        local persistent=bootstrap(c,devices)
        local revoke='flush set inet proxy_guard healthy_ifaces\n'
        -- After bootstrap has replaced both decision chains, remove obsolete
        -- objects in the same batch. Keep the base hooks registered. Ordinary
        -- fw4 reloads use the persistent include alone and preserve deadlines.
        if not c.schedule_enabled and layout.chains.schedule_gate then
            revoke=revoke..'flush chain inet proxy_guard schedule_gate\n'..
                'delete chain inet proxy_guard schedule_gate\n'
        end
        local function gate(name,enabled)
            if enabled then
                -- Active API blocks survive changes to unrelated probes.
                if name=='api_blocks' then return end
                revoke=revoke..'flush set inet proxy_guard '..name..'\n'
            elseif layout.sets[name] then
                revoke=revoke..'delete set inet proxy_guard '..name..'\n'
            end
        end
        gate('service_ifaces',c.passwall_watch)
        gate('heartbeat_ifaces',c.heartbeat_enabled)
        gate('resume_times',c.resume_guard)
        gate('healthy_times',c.schedule_enabled)
        gate('api_blocks',c.api_enabled)
        policy_transaction('install',core.bootstrap(c,devices)..scope..revoke,persistent,path_epoch)
    else
        -- Unknown or damaged tables cannot be accepted as a trusted baseline.
        policy_transaction('install',definition..scope,bootstrap(c,devices),path_epoch)
    end
    local actual=table_state(nil,c.passwall_path~=nil)
    assert(actual.exists and actual.signature,actual.error or '无法核验刚安装的规则')
    local path_instance
    if c.passwall_path then
        local base=decoded(run..'/pw-scope-base.json')
        assert(actual.global and actual.global.passwall_path and base and base.epoch==epoch and base.shape~=nil,
            '无法核验刚安装的规则')
        -- Older nft versions can list the table without returning its handle.
        path_instance=actual.global.path_instance or false
    end
    os.remove(run..'/pw-decision.json')
    write(policy_path,json.stringify({stamp=stamp,signature=actual.signature,definition=definition,
        epoch=epoch,instance=actual.instance,path_instance=path_instance}))
end

local function compatibility(detailed,fw)
    local rows={};local failure
    local function add(code,ok,why)
        rows[#rows+1]={code=code,level=ok and 'ok' or 'error',detail=not ok and why or nil}
        if not ok and not failure then failure=why end
    end
    local cursor=settings.cursor('firewall');local offload=false
    local enabled={['1']=true,on=true,['true']=true,yes=true}
    if cursor then
        cursor:foreach('firewall','defaults',function(s)
            if enabled[s.flow_offloading] or enabled[s.flow_offloading_hw] then offload=true end
        end)
    end
    add('configured_offload',cursor~=nil and not offload,not cursor and '无法读取已提交的防火墙配置' or
        '当前启用了流量卸载，无法保证阻断已有连接；插件不会擅自修改系统设置')
    if failure and not detailed then return false,failure end
    local verified,active
    if fw and fw.global and fw.global.offload~=nil then
        verified=true;active=fw.global.offload
    else
        active=flowtables_present(read_nft('nft -j list flowtables'))
        verified=active~=nil
    end
    add('running_offload',verified and not active,not verified and '无法核验运行中的流量卸载状态' or '运行中的防火墙仍存在 nft flowtable，无法保证阻断已有连接；请先核对并停用流量卸载')
    if failure and not detailed then return false,failure end
    local bridged=false
    for _,family in ipairs({'iptables','ip6tables'}) do
        if tonumber(read('/proc/sys/net/bridge/bridge-nf-call-'..family) or '0')==1 then bridged=true end
    end
    add('bridge_filtering',not bridged,'桥接流量进入 IP 防火墙，可能影响交换功能；暂不启用阻断')
    return failure==nil,failure,rows
end

local function publish(c,s)
    s.version=core.VERSION; s.package_release=core.PACKAGE_RELEASE; s.enabled=c.enabled; s.mode=c.mode
    s.native_session=c._native_session
    s.updated_at=os.time(); s.updated_uptime=now()
    s.lease_seconds=c.lease_seconds
    s.control_generation=control_generation()
    s.check_mode=c.check_mode
    s.probe_budget=c.probe_budget
    if c.enabled and c.mode=='guard' and c.ipv6_protect and c.ipv6_scope_mode=='detected' then
        if not s.ipv6_scope or now()-(s.ipv6_scope.checked_uptime or 0)>=30 then
            local sample=require('proxy-guard.scope').sample(c,now())
            if sample and sample.state=='changed' and (not s.ipv6_scope or s.ipv6_scope.state~='changed') then
                event(c,'warning','ipv6_scope_changed','检测到新的 IPv6 前缀，请核对保护范围')
            end
            s.ipv6_scope=sample
        end
    else s.ipv6_scope=nil end
    local ext=require('proxy-guard.extensions')
    s.heartbeat=ext.heartbeat_state(c,s.config_stamp)
    s.api=ext.api_summary(c,s.config_stamp)
    s.cf_event=nil
    s.heartbeat.public=nil
    s.heartbeat.exit_check=nil
    s.interfaces=c.interfaces; s.sources4=c.sources4; s.sources6=c.sources6
    s.schedule=core.schedule(c,os.time())
    local profile=c._client_profile
    if c.passwall_watch and not profile then profile=clients.resolve(c.proxy_client) end
    local dns_mode=profile and profile.dns_mode or 'dnsmasq'
    local ports={};for i,v in ipairs(c.proxy_ports or {}) do ports[i]=v end
    local installed={};for i,v in ipairs(profile and profile.installed or {}) do installed[i]=v end
    local dns_ports={};for i,port in ipairs(c.dns_ports) do dns_ports[i]=port end
    s.client=profile and {name=profile.client,requested=profile.requested,available=profile.available,
        error=profile.error,socks_port=c.socks_port,detected_socks_port=profile.socks_port,proxy_ports=ports,dns_ports=dns_ports,
        binding_key=c._binding_key,installed=installed} or nil
    -- luci.jsonc treats a second reference to the same Lua table as a cycle
    -- and serializes it as null. Keep the two published interface lists separate.
    local fast_interfaces={}
    for i,iface in ipairs(c.interfaces) do fast_interfaces[i]=iface end
    local policy=c.mode=='guard' and decoded(policy_path) or nil
    s.fast_config={native_session=c._native_session,native_hb=c.heartbeat_enabled==true,
        enabled=c.passwall_watch,services_watch=c.passwall_watch,mode=c.mode,interfaces=fast_interfaces,
        clock_watch=c.enabled and c.mode=='guard' and (c.schedule_enabled or c.resume_guard==true),
        resume_guard=c.resume_guard,socks_port=c.socks_port,passwall_path=c.passwall_path,
        policy_epoch=policy and policy.epoch,policy_instance=policy and policy.instance,
        heartbeat_raw_stamp=c.heartbeat_enabled and c._raw_stamp or nil,
        -- The user configuration stays identifiable while PassWall rebuilds its
        -- listeners. Reusing a client profile still requires profile_matches().
        client_raw_stamp=profile and c._raw_stamp or nil,
        service_lease_seconds=core.FAST_LEASE_SECONDS,
        trigger_any=c.passwall_trigger=='any',
        boot_guard=c.boot_guard and c.passwall_watch,
        log_watch=c.passwall_log_watch,log_interval=c.passwall_log_interval,
        dns_mode=dns_mode,client_profile=profile,
        wait_enabled=c.fast_wait_enabled,wait_seconds=c.fast_wait_seconds,
        stable_enabled=c.fast_stable_enabled,stable_seconds=c.fast_stable_seconds,
        interval=c.interval,sensitive_interval=c.sensitive_interval,probe_freshness=c.lease_seconds,log_kib=c.log_kib}
    write(status_path,json.stringify(s))
end

local health_intent=run..'/health-intent.json'
local health_poll=run..'/health-poll'
local health_result=run..'/health-result.json'

local function clock_epoch()
    local record=read(run..'/clock-epoch') or 'initial'
    if record:sub(1,8)=='pending:' then return record:sub(9),true end
    return record,false
end

local function same_slot(range,slot)
    if not range or not slot then return false end
    if type(range[1])=='number' then return range[1]==slot.first and range[2]==slot.last end
    return range[1]==os.date('!%Y-%m-%d %H:%M:%S',slot.first) and
        range[2]==os.date('!%Y-%m-%d %H:%M:%S',slot.last)
end

local function fast_accepts(c,f,p)
    if not c.passwall_watch then return true end
    if not f or f.trip~=p.trip or f.generation~=p.fast_generation then return false end
    if f.phase=='delay' or f.phase=='boot_wait' or f.phase=='log_wait' or f.log_pending then return false end
    if p.started<(f.probe_after or 0) then return false end
    return not f.stale
end

local function heartbeat_proof_deadline(c,hb,proof)
    if not hb.allowed or hb.revoked_at~=proof.heartbeat_fault or
        not hb.checked_uptime or not proof.heartbeat or hb.checked_uptime<proof.heartbeat then
        return nil
    end
    if hb.last_ok then return math.min(proof.expires,hb.committed_until or math.huge) end
    if hb.inconclusive and hb.last_success_uptime and hb.last_success_uptime>=proof.heartbeat then
        -- The timeout cannot qualify a new grant. A completed intent can
        -- still commit within its original heartbeat's remaining lifetime.
        return math.min(proof.expires,proof.heartbeat+c.heartbeat_lease,hb.expires_uptime or 0)
    end
end

-- This entry point runs under the shared fw4 lock. The main worker never
-- holds that lock during DNS/TLS/UDP I/O. All deadline checks use the probe's
-- original expiry, including a retry after a busy lock.
function M.health_gate()
    local p=decoded(health_intent)
    if not p then return {ok=true,result='idle'} end
    local up,wall=now(),os.time()
    if not p.allow then
        local fw=table_state()
        assert(not fw.error,fw.error)
        local script=''
        if fw.exists and next(fw.alive) then script='flush set inet proxy_guard healthy_ifaces\n' end
        if fw.exists and p.reset_session and next(fw.heartbeat_alive or {}) then
            script=script..'flush set inet proxy_guard heartbeat_ifaces\n'
        end
        if script~='' then assert(apply_nft(script)) end
        return {ok=true,result='revoked'}
    end
    local function cancelled(why) return {ok=true,result=why} end
    local clock,pending_clock=clock_epoch()
    local raw=settings.proxy()
    local state=saved()
    if not raw or fingerprint(raw)~=p.raw_stamp or p.control~=control_generation() or
        clock~=p.clock or read(run..'/stopped') or read(removing_path) or
        read(run..'/recovery-hold.json') or read(run..'/update-guard.active') or not state or
        state.passwall_path_pending or state.passwall_probe_after or state.passwall_elements_since or state.config_stamp~=p.stamp or
        state.last_probe_id~=p.probe or not state.last_probe_ok then
        return cancelled('cancelled')
    end
    local c=core.load_config(raw);c._raw_stamp=p.raw_stamp
    if not p.native_session or state.native_session~=p.native_session or M.session(c)~=p.native_session then
        return cancelled('cancelled')
    end
    if not c.enabled or c.mode~='guard' or p.expires<=up then return cancelled('expired') end
    if pending_clock then return cancelled('clock_pending') end
    if not fast_accepts(c,fast_state(p.stamp),p) then return cancelled('cancelled') end
    local fw=table_state(p.stamp)
    assert(not fw.error,fw.error)
    if not fw.complete or fw.epoch~=p.epoch or fw.instance~=p.instance then return cancelled('policy_changed') end
    if c.schedule_enabled then
        local schedule=core.schedule(c,wall)
        if not schedule.clock_valid or schedule.active and not p.prearm or schedule.next_start~=p.next_start or
            math.abs((wall-p.wall)-(up-p.completed))>2 then return cancelled('clock_changed') end
    end
    local deadline=p.expires
    local retained_after_timeout,retained_main_expires
    if c.heartbeat_enabled then
        local hb=require('proxy-guard.extensions').heartbeat_state(c,p.stamp,nil,
            {raw=raw,firewall=fw,prearm=p.prearm})
        deadline=heartbeat_proof_deadline(c,hb,p)
        if not deadline then return cancelled('cancelled') end
        if deadline<=up then return cancelled('expired') end
        retained_after_timeout=not hb.last_ok or nil
        for _,iface in ipairs(c.interfaces) do
            if not fw.heartbeat_alive[iface] then return cancelled('heartbeat_pending') end
            if hb.committed_until or p.committed_heartbeat_until then
                if not fw.alive[iface] then return cancelled('expired') end
                deadline=math.min(deadline,p.committed_heartbeat_until or math.huge,
                    fw.sampled_uptime+(fw.heartbeat_remaining[iface] or 0))
                local expires=fw.sampled_uptime+(fw.remaining[iface] or 0)
                retained_main_expires=math.min(retained_main_expires or expires,expires)
            end
        end
        if retained_main_expires and math.min(retained_main_expires,deadline)-uptime()<1 then
            return cancelled('expired')
        end
        if retained_main_expires and retained_main_expires+1>=deadline then
            return {ok=true,result='covered',expires_uptime=deadline,gate_expires_uptime=retained_main_expires}
        end
    end
    if c.api_enabled and require('proxy-guard.extensions').api_needs_sync(c,fw) then
        return cancelled('api_pending')
    end
    -- Do not reuse a cached slot after a ruleset replacement or tampering.
    local current=same_slot(fw.time_slot,state.time_slot) and state.time_slot or nil
    local remaining=math.floor(deadline-uptime())
    local script,allowed,slot=core.lease(c,true,wall,{seconds=remaining,slot=current,prearm=p.prearm})
    if not allowed then return cancelled('expired') end
    clock,pending_clock=clock_epoch()
    if clock~=p.clock then return cancelled('clock_changed') end
    if pending_clock then return cancelled('clock_pending') end
    if retained_main_expires then
        if retained_main_expires-uptime()<1 then return cancelled('expired') end
        -- Require the original main elements in the same nft transaction as
        -- their renewal. Expiry or revocation between the read and commit must
        -- not recreate a gate solely from a previous official observation.
        local keys={}
        for _,iface in ipairs(c.interfaces) do keys[#keys+1]='"'..iface..'"' end
        script='delete element inet proxy_guard healthy_ifaces { '..table.concat(keys,', ')..' }\n'..script
    end
    if M.session(c)~=p.native_session then return cancelled('cancelled') end
    local ok,why
    if not c.schedule_enabled and not retained_main_expires then
        ok=native.permit(false,c.interfaces,remaining)
        if not ok then why='无法原子更新联网许可' end
    else
        ok,why=apply_nft(script)
    end
    if not ok and retained_main_expires then
        local latest=table_state(p.stamp)
        if latest.complete and latest.instance==p.instance and latest.epoch==p.epoch then
            for _,iface in ipairs(c.interfaces) do
                if not latest.alive[iface] then return cancelled('expired') end
            end
        end
    end
    assert(ok,why)
    return {ok=true,result='applied',slot=slot,expires_uptime=deadline,
        retained_after_timeout=retained_after_timeout}
end

-- Gate locks are attempted without blocking the detector. Track delay
-- across busy retries separately from starting the gate and applying nft.
function M.permit_timing(intent,label,started,finished)
    if label=='busy' then
        intent.lock_busy_since=intent.lock_busy_since or started
        return math.floor(math.max(0,finished-intent.lock_busy_since)*1000)
    end
    local waited=intent.lock_busy_since and math.floor(math.max(0,started-intent.lock_busy_since)*1000) or 0
    intent.lock_busy_since=nil
    return waited
end

local function submit_health(s)
    local p=decoded(health_intent)
    if not p then return end
    local start=uptime()
    local rc,out=M.gate('health_gate',M.health_gate)
    local finished=uptime()
    local parsed,result=pcall(json.parse,out)
    local label=rc==75 and 'busy' or rc==0 and parsed and result and result.result or 'failed'
    local lock_wait=M.permit_timing(p,label,start,finished)
    local retained_after_timeout=label=='applied' and result.retained_after_timeout or nil
    local detail={result=label,checked_uptime=now(),checked_at=os.time(),probe=p.probe,
        lock_wait_ms=lock_wait,attempt_ms=math.floor(math.max(0,finished-start)*1000),
        expires_uptime=(label=='applied' or label=='covered') and result.expires_uptime or p.expires,
        gate_expires_uptime=label=='covered' and result.gate_expires_uptime or nil,
        retained_after_timeout=retained_after_timeout,revocation=not p.allow}
    if s then s.lease_write=detail end
    write(health_result,json.stringify(detail))
    if rc==75 or label=='heartbeat_pending' or label=='api_pending' or label=='clock_pending' then
        write(health_intent,json.stringify(p))
        write(health_poll,'1\n')
        return label,p.lock_busy_since
    end
    assert(rc==0 and label~='failed',out)
    os.remove(health_intent);os.remove(health_poll)
    if s and label=='applied' then
        s.time_slot=result.slot or nil
        s.applied_expires=result.expires_uptime
        s.schedule_prearmed=p.prearm and p.next_start or nil
        if retained_after_timeout and s.evidence and s.evidence.probe==p.probe then
            -- Keep the metadata used by the schedule, but consume the intent
            -- even if this tick read an earlier heartbeat before submitting.
            s.evidence.expires=result.expires_uptime
            s.evidence.submitted_after_timeout=true
        end
    elseif s and p.allow and label~='idle' and label~='covered' then
        s.next_probe=now()
    end
    return label
end

-- The first hold and every outstanding writer still go through the locked
-- revocation. Repeated ticks under that same hold have a fresh kernel read:
-- avoid starting another writer solely to flush an already empty private set.
local function remains_revoked(s,fw,control)
    local old=s.lease_write
    local policy=s.fast_config
    if not s.passwall_path_pending or s.control_generation~=control or not old or
        not old.revocation or old.result~='revoked' or not fw.complete or
        not fw.epoch or not fw.instance or not policy or policy.policy_epoch~=fw.epoch or
        policy.policy_instance~=fw.instance or type(fw.alive)~='table' or next(fw.alive) then
        return false
    end
    local info,err=require('nixio.fs').lstat(health_intent)
    return not info and err==require('nixio').const.ENOENT
end

local function revoke_health(s,reset_session)
    local pending=decoded(health_intent)
    if not pending or pending.allow~=false or reset_session and not pending.reset_session then
        write(health_intent,json.stringify({allow=false,reset_session=reset_session}))
    end
    return submit_health(s)
end

local function drop_pending_grant()
    local p=decoded(health_intent)
    if p and p.allow then os.remove(health_intent);os.remove(health_poll) end
end

local function lease_remaining(c,fw,include_heartbeat)
    if c.resume_guard and not fw.resume_alive then return 0 end
    local remaining
    for _,name in ipairs(c.interfaces) do
        if not fw.alive[name] then return 0 end
        local value=fw.remaining and fw.remaining[name] or 0
        if include_heartbeat and c.heartbeat_enabled then
            value=math.min(value,fw.heartbeat_remaining and fw.heartbeat_remaining[name] or 0)
        end
        remaining=math.min(remaining or value,value)
    end
    return remaining or 0
end

local function event_lease_remaining(c,fw,stamp,revoke_result)
    if c.mode~='guard' then return nil end
    if revoke_result=='revoked' then return 0 end
    if revoke_result then
        -- A queued revoke may still leave a live element. Sample the current
        -- policy when publishing this transition; an unreadable TTL is unknown.
        fw=M.table_state(stamp)
        if not fw.complete then return nil end
    end
    return lease_remaining(c,fw,true)
end

local function sync_fast(c,s,stamp)
    local snapshot=decoded(run..'/fast.json')
    local f=fast_state(stamp,snapshot or false)
    if f and f.holding and (f.trip~=s.fast_trip or f.generation~=s.fast_generation) then
        s.fast_trip=f.trip; s.fast_generation=f.generation; s.successes=0; s.failures=0; s.next_probe=now()
        s.evidence=nil;s.schedule_prearmed=nil
        s.blocked=c.mode=='guard'; s.phase=s.blocked and 'blocked' or 'down'
        s.reason='本地代理服务保护等待中'
        if c.mode=='guard' then revoke_health(s) end
    end
    return f,snapshot
end

-- The observer can age out while the worker is finishing a public probe.
-- Discard that round. Only the watcher can validate the independent live
-- permits. An incident, edit or failed observation keeps its own reason.
local function aged_probe(c,stamp,f,probe,hb,edited)
    return c.passwall_watch and not edited and hb and hb.last_ok and hb.allowed and
        f and f.stamp==stamp and f.phase=='normal' and not f.holding and
        type(f.updated_uptime)=='number' and uptime()-f.updated_uptime>4 and
        fast_accepts(c,f,probe)
end

local function reset_fault(s,why,blocked)
    s.phase='error'; s.reason=tostring(why); s.blocked=blocked
    s.successes=0; s.failures=0; s.next_probe=now()
    s.updated_at=os.time(); s.updated_uptime=now()
end

local function check_lease(c,s,fw,heartbeat)
    if s.blocked or s.evidence and decoded(health_intent) then return end
    -- The kernel intentionally withdraws the permit at a scheduled boundary.
    -- sync_schedule records that planned block; it is not a health failure.
    if c.schedule_enabled and c.mode=='guard' and core.schedule(c,os.time()).active then return end
    for _,iface in ipairs(c.interfaces) do
        if not fw.alive[iface] or c.resume_guard and not fw.resume_alive or c.schedule_enabled and fw.time_alive==false then
            s.phase='blocked'; s.blocked=true; s.successes=0; s.next_probe=now()
            local kind,message='lease_missing','健康许可不可用，外网已阻断，重新确认代理状态'
            local revoked=heartbeat and not heartbeat.allowed and heartbeat.revoked_at and
                heartbeat.revoked_at>=(s.probe_started or 0) and heartbeat.phase=='blocked'
            if not fw.alive[iface] and revoked then
                kind,message='lease_revoked','代理验证未通过，已撤销联网许可'
            elseif not fw.alive[iface] and s.applied_expires and uptime()+1>=s.applied_expires then
                -- nft timeouts are rounded down to whole seconds at commit.
                kind,message='lease_expired','健康许可已过期，外网已阻断，重新确认代理状态'
            end
            event(c,'error',kind,message,
                {probe=s.last_probe_id,last_success_at=s.last_success_at,lease_remaining=0,
                 lease_write=s.lease_write,heartbeat_lease_write=heartbeat and heartbeat.lease_write,counters=fw.counters})
            return
        end
    end
end

-- The kernel can already be using the preflight slot while the worker
-- still reports "scheduled". Only an installed, unexpired slot from this
-- window and policy can bridge that transition. This never creates a grant.
local function current_prearm(c,s,fw,schedule,epoch)
    local proof,slot=s.evidence,s.time_slot
    if not schedule.clock_valid or not s.last_probe_ok or not proof or not proof.prearm or
        proof.clock~=epoch or proof.native_session~=c._native_session or proof.raw_stamp~=c._raw_stamp or
        proof.control~=control_generation() or proof.epoch~=fw.epoch or proof.instance~=fw.instance or
        proof.next_start~=schedule.next_start or s.schedule_prearmed~=schedule.next_start or
        not slot or slot.first~=schedule.last_start+c.schedule_duration or slot.last~=schedule.next_start or
        not same_slot(fw.time_slot,slot) then return false end
    local fast=fast_state(s.config_stamp)
    if not fast_accepts(c,fast,proof) or c.passwall_watch and fast.holding then return false end
    local ext=require 'proxy-guard.extensions'
    local hb=c.heartbeat_enabled and ext.heartbeat_state(c,s.config_stamp) or nil
    if hb and (not hb.allowed or not hb.last_ok or hb.revoked_at~=proof.heartbeat_fault) or
        ext.exit_mismatch_pending(c) then return false end
    local at=uptime()
    return proof.expires>at and lease_remaining(c,fw,true)>math.max(0,at-fw.sampled_uptime)
end

local function schedule_state(c,s,fw)
    if not c.schedule_enabled or c.mode~='guard' then
        os.remove(run..'/schedule-poll')
        return nil
    end
    local wall,up=os.time(),now()
    local schedule=core.schedule(c,wall)
    local epoch,pending_clock=clock_epoch()
    local changed=s.schedule_cycle and s.schedule_cycle~=schedule.last_start
    local jumped=s.schedule_wall and math.abs((wall-s.schedule_wall)-(up-s.schedule_uptime))>2 or
        s.clock_epoch and s.clock_epoch~=epoch
    local hold=schedule.active or not schedule.clock_valid
    local leaving=s.schedule_waiting and not hold
    local entering=hold and (not s.schedule_waiting or changed)
    s.schedule_cycle=schedule.last_start
    s.schedule_wall,s.schedule_uptime,s.clock_epoch=wall,up,epoch
    s.schedule_waiting=hold

    if jumped or entering or changed and not leaving then
        s.blocked=true;s.successes=0;s.failures=0;s.next_probe=up
        s.schedule_prearmed=nil;s.evidence=nil
        revoke_health(s)
        s.schedule_recheck=not hold
        if jumped and schedule.clock_valid then
            event(c,'warning','schedule_clock_changed','系统时间发生跳变，重新确认代理状态')
        end
    end

    local old=s.phase
    if not schedule.clock_valid then
        s.phase='scheduled';s.reason='系统时间尚未有效，无法确认定时窗口；保持外网阻断'
    elseif schedule.active then
        s.phase='scheduled';s.reason='定时保护窗口 '..c.schedule_start..'–'..c.schedule_end..'（'..schedule.timezone..'），局域网和 DNS 保留'
        s.blocked=true
    elseif leaving then
        -- The nft snapshot may have been taken in the last second of the
        -- window. Evaluate the exact range at the same wall time as leaving,
        -- including for check_lease() later in this tick.
        local prepared=not jumped and not changed and not pending_clock and current_prearm(c,s,fw,schedule,epoch)
        s.next_probe=up
        s.schedule_prearmed=nil
        if prepared then
            fw.time_alive=true
            s.blocked=false;s.phase='healthy';s.schedule_recheck=false
            s.schedule_release=(s.schedule_release or 0)+1
            s.reason='定时保护结束，使用已验证的代理状态并进入敏感观察'
        else
            s.blocked=true;s.phase='recovering';s.schedule_recheck=true
            s.successes=0;s.failures=0;s.evidence=nil
            revoke_health(s)
            s.reason='定时窗口已结束，等待新探测通过'
        end
    elseif jumped or changed then
        s.phase='recovering';s.reason='系统时间发生跳变，重新确认代理状态'
    end
    local lead=math.min(c.lease_seconds-4,math.max(12,c.probe_budget+8,
        c.heartbeat_enabled and (c.public_hb_interval+c.public_hb_timeout+5) or 0))
    schedule.preflight=schedule.clock_valid and schedule.active and schedule.next_end-wall<=lead
    if schedule.preflight or schedule.clock_valid and schedule.active and schedule.next_end-wall<=lead+5 then
        if not read(run..'/schedule-poll') then write(run..'/schedule-poll','1\n') end
    else os.remove(run..'/schedule-poll') end
    if s.phase~=old and (hold or leaving) then event(c,'info','schedule',s.reason) end
    if schedule.preflight and not s.schedule_preflight then s.next_probe=up end
    s.schedule_preflight=schedule.preflight
    return schedule
end

local function consider_grant(c,s,fw)
    local proof=s.evidence
    if c.mode~='guard' or not proof or proof.submitted_after_timeout or not s.last_probe_ok or proof.expires<=now() or
        not proof.native_session or proof.native_session~=c._native_session or
        proof.raw_stamp~=c._raw_stamp or proof.control~=control_generation() or
        proof.clock~=clock_epoch() or proof.epoch~=fw.epoch or proof.instance~=fw.instance then return end
    local pending=decoded(health_intent)
    if pending then
        if not pending.allow then return end
        if pending.probe==proof.probe then return end
        drop_pending_grant()
    end
    local remaining=lease_remaining(c,fw)
    local at=uptime()
    local current=math.max(0,remaining-math.max(0,at-(fw.sampled_uptime or at)))
    local reserve=core.health_commit_reserve(c)
    local want_slot=c.schedule_enabled and (not same_slot(fw.time_slot,s.time_slot) or
        s.time_slot.last~=proof.next_start or proof.prearm and s.schedule_prearmed~=proof.next_start)
    if not want_slot and current>0 and (current>reserve or at+current+1>=proof.expires) then return end
    write(health_intent,json.stringify(proof))
    local result,busy_since=submit_health(s)
    write(status_path,json.stringify(s))
    return result,busy_since
end

function M.https_probe(c,target)
    return require('proxy-guard.native-net').https(c,{target.url})[1]
end

function M.text_exit_probe(c,primary,request_ip)
    request_ip=request_ip or function(url)
        return M.https_probe(c,{url=url})
    end
    primary=primary or request_ip(c.exit_url)
    if not primary or primary.rc~=28 or not c.exit_fallback_url then return primary end
    local backup=request_ip(c.exit_fallback_url)
    if not backup then return nil end
    backup.fallback=true
    backup.milliseconds=primary.milliseconds+backup.milliseconds
    return backup
end

function M.tick(force)
    -- Uninstall marks this before stopping procd. Queued reloads/ticks must not
    -- recreate the table after cleanup, even when the UCI file is unreadable.
    if read(removing_path)~=nil or not force and read(run..'/stopped') then return false end
    local previous=saved()
    local ok,c=pcall(config,nil,true,{capture_profile=true,running=not force,previous=previous})
    local generation=control_generation()
    if not ok then
        revoke_health(nil)
        local old_reason=previous and previous.reason
        local s=previous or {}; reset_fault(s,c,true)
        if old_reason~=s.reason then event(nil,'error','config_error',s.reason) end
        write(status_path,json.stringify(s)); return false
    end
    c._native_session=c.enabled and M.session(c) or nil
    local devices={}
    if c.enabled and c.mode=='guard' then
        local valid,result=pcall(M.devices,c)
        if not valid then
            -- At S18 netifd has not created br-lan yet. Name-based nft
            -- matches can be installed now; waiting for the next daemon tick
            -- would allow the first routed packets through without a policy.
            local pending_ok,pending=pcall(M.devices,c,true)
            local compatible=compatibility()
            if pending_ok and compatible then
                local pending_stamp=policy_stamp(c,pending)
                local fw=table_state(pending_stamp)
                assert(not fw.error,fw.error)
                if not fw.complete or update_guard_present() then install_policy(c,pending,pending_stamp)
                else persist_policy(c,pending); revoke_health(nil) end
            elseif table_state().exists then
                revoke_health(nil)
            end
            local s=previous or core.initial(c,now())
            if pending_ok and compatible then
                local reason='等待局域网接口就绪'
                if s.phase~='waiting_interface' then event(c,'info','interface_wait',reason) end
                reset_fault(s,reason,true); s.phase='waiting_interface'
                s.config_stamp=policy_stamp(c,pending)
            else
                if s.reason~=tostring(result) then event(c,'error','interface_error',tostring(result)) end
                reset_fault(s,result,true)
            end
            publish(c,s); return false
        end
        devices=result
    end
    local stamp=policy_stamp(c,devices)
    -- If a queued restart is cancelled by an explicit configuration change,
    -- rebuild with an empty permit and new epoch before lifting the hold.
    local cancelled=c.enabled and not c.self_heal and read(run..'/recovery-hold.json') or nil
    local changed=not previous or previous.config_stamp~=stamp or cancelled~=nil
    local restarted=c.enabled and not changed and previous.native_session~=c._native_session
    local s=(changed or restarted) and core.initial(c,now()) or previous
    s.config_stamp=stamp
    local fw
    if not c.enabled or c.mode=='monitor' then fw=inactive_inventory() end
    fw=fw or table_state(stamp,c.enabled and c.mode=='guard')
    assert(not fw.error,fw.error)
    local ext=require 'proxy-guard.extensions'
    local function clear_cancelled_hold()
        if cancelled and generation==control_generation() and read(run..'/recovery-hold.json')==cancelled then
            os.remove(run..'/heartbeat.json')
            os.remove(run..'/recovery-hold.json')
        end
    end
    local path_rechecked
    local function wait(reason)
        if s.probe_waiting~=reason then s.probe_waiting_since=now() end
        s.probe_waiting=reason;s.probe_running=false
        publish(c,s)
        -- Publish the new start time first. The notification is only a hint:
        -- a missed event leaves the independent heartbeat timer in place.
        if path_rechecked and s.phase=='recovering' and s.passwall_probe_after then
            pcall(write,run..'/pw-heartbeat-wake','')
        end
        return true
    end
    if not c.enabled or c.mode=='monitor' then
        remove_policy(fw.exists,fw.global)
        os.remove(run..'/pw-watch-request');os.remove(run..'/pw-watch-ready')
        os.remove(run..'/pw-decision.json');os.remove(run..'/pw-set-change')
        os.remove(run..'/pw-full-request');os.remove(run..'/pw-full-busy')
        os.remove(policy_path);os.remove(health_intent);os.remove(health_poll);os.remove(run..'/schedule-poll')
        if changed then event(c,'info','mode',c.enabled and '仅监测已开启，不添加阻断规则' or '保护已关闭，已撤销插件自己的阻断规则') end
        s.blocked=false
        if not c.enabled then os.remove(run..'/recovery-hold.json');return wait('disabled') end
        clear_cancelled_hold()
    else
        local compatible,why=compatibility(false,fw)
        if not compatible then
            if fw.exists then
                if changed or not fw.complete then install_policy(c,devices,stamp)
                else revoke_health(s) end
            end
            if s.reason~=why then event(c,'error','incompatible',why) end
            reset_fault(s,why,fw.exists);publish(c,s);return false
        end
        if changed or not fw.complete or update_guard_present(fw) or
            c.passwall_path and not fw.path_tracked or not c.passwall_path and fw.global.passwall_path then
            install_policy(c,devices,stamp)
            s=core.initial(c,now());s.config_stamp=stamp
            os.remove(health_intent);os.remove(health_poll)
            fw=table_state(stamp)
            assert(fw.complete,fw.error or '无法核验刚安装的防火墙规则')
            event(c,'info','armed','保护已开启，等待代理就绪；局域网访问继续保留')
        else
            persist_policy(c,devices)
            if restarted or not c._native_session and (next(fw.alive) or next(fw.heartbeat_alive or {})) then
                -- Same rules after a crash do not imply fresh observations.
                -- Keep base hooks in place and withdraw the old permission.
                revoke_health(s,true)
                -- The observer cannot publish its own failure while stopped.
                -- Invalidate receipts even when a continued PID is unchanged.
                if restarted and not c._native_session and native then
                    assert(native.invalidate_session(),'无法重置原生检测状态')
                end
                fw=table_state(stamp)
                assert(not fw.error,fw.error)
            end
        end
        clear_cancelled_hold()
        local profile=c._client_profile
        local waiting_runtime=profile and profile.json_core and not profile.available
        if c.passwall_path or waiting_runtime or s.passwall_path_pending then
            local ok,result=true,nil
            if c.passwall_path then
                local pending
                local armed=c.schedule_enabled and s.schedule_waiting and s.phase=='scheduled' and s.schedule_prearmed
                local defer=not force and not waiting_runtime and not s.passwall_path_pending and
                    not s.passwall_probe_after and s.control_generation==generation and
                    not read(run..'/api-requests.json') and
                    (armed or not s.blocked and s.phase=='healthy' and not read(run..'/schedule-poll'))
                local policy=decoded(policy_path)
                local checked=now()
                ok,result,pending=passwall_path.sync(c,policy,checked,command,write,
                    defer and (s.passwall_elements_since or checked) or nil,now)
                if pending and armed then
                    -- Only the direct child element update qualified in sync().
                    -- Keep the original wait origin and permit deadlines. A
                    -- pending revocation, clock change or lost proof wins.
                    local wall,up=os.time(),now()
                    local epoch,changing=clock_epoch()
                    local intent=decoded(health_intent)
                    if changing or epoch~=s.clock_epoch or intent and not intent.allow or
                        math.abs((wall-s.schedule_wall)-(up-s.schedule_uptime))>2 or
                        not current_prearm(c,s,fw,core.schedule(c,wall),epoch) then pending=nil end
                end
                if pending then
                    -- Do not renew or revoke a valid permit on an intermediate
                    -- notification. The writer's publication wakes a fresh tick.
                    s.passwall_elements_since=pending
                    return wait('policy')
                end
            end
            s.passwall_elements_since=nil
            if not ok or waiting_runtime then
                if not remains_revoked(s,fw,generation) then revoke_health(s) end
                s.evidence=nil;s.schedule_prearmed=nil;s.blocked=true
                -- A rule check withdraws our permission without reporting a failed
                -- network probe. Keep an already confirmed outage in its own phase.
                if s.phase~='blocked' then
                    s.phase='recovering'
                    s.reason=waiting_runtime and '等待客户端本轮启动及已配置服务恢复' or '等待防火墙规则核验'
                end
                s.passwall_path_pending=true;s.successes=0;s.next_probe=now()
                if result and s.passwall_path_error~=result then event(c,'warning','passwall_path',result) end
                s.passwall_path_error=result
                return wait(waiting_runtime and 'log_wait' or 'path')
            end
            if s.passwall_path_pending then
                s.passwall_path_pending=nil
                if s.phase=='recovering' and s.reason=='等待防火墙规则核验' then s.reason='等待新的联网许可' end
                s.passwall_probe_after=uptime()
                path_rechecked=c.passwall_path and c.heartbeat_enabled
                s.next_probe=now()
            end
            s.passwall_path_error=nil
        end
    end
    if c.api_enabled and c.mode=='guard' then
        if read(run..'/api-requests.json') or next(fw.api_blocked or {}) then
            local rc=command('ucode /usr/lib/proxy-guard/extension-lock.uc api_sync')
            if rc~=0 and rc~=75 then
                revoke_health(s);reset_fault(s,'无法核对 API 断网状态',true)
                publish(c,s);return false
            end
        end
    elseif not c.api_enabled and read(run..'/api-requests.json') then os.remove(run..'/api-requests.json') end
    if read(run..'/recovery-hold.json') then
        if c.mode=='guard' then revoke_health(s) end
        reset_fault(s,'插件自动恢复中，等待新的代理验证',c.mode=='guard')
        return wait('recovery')
    end

    if not c._native_session then
        drop_pending_grant()
        if c.mode=='guard' then
            s.blocked=true;s.evidence=nil
            if decoded(health_intent) then submit_health(s) end
        end
        return wait('apply')
    end
    local schedule=schedule_state(c,s,fw)
    local fast=sync_fast(c,s,stamp)
    local heartbeat=c.heartbeat_enabled and ext.heartbeat_state(c,stamp) or nil
    local pending=c.mode=='guard' and decoded(health_intent)
    if heartbeat and s.evidence and
        (not heartbeat.last_ok or not heartbeat_proof_deadline(c,heartbeat,s.evidence)) then
        local deadline=pending and pending.allow and pending.probe==s.evidence.probe and
            heartbeat_proof_deadline(c,heartbeat,pending)
        if not deadline or deadline<=now() then
            drop_pending_grant();s.evidence=nil
            if pending and pending.allow then pending=nil end
        end
    end
    if c.mode=='guard' then
        local busy_since
        if pending then
            local result,started_wait=submit_health(s)
            if result=='applied' or result=='revoked' then fw=table_state(stamp) end
            if pending.allow and result=='busy' then busy_since=started_wait end
        end
        if not schedule or not schedule.active then check_lease(c,s,fw,heartbeat) end
        -- Resolve a short contention before starting a potentially long web
        -- round. A stuck lock must still let failure detection make progress.
        if not force and busy_since and uptime()-busy_since<3 then return wait('policy') end
    end
    if force then s.ipv6_scope=nil;return wait('apply') end
    if now()<core.startup_deadline(c) then return wait('startup') end
    if c.passwall_watch and not fast then return wait('fast_missing') end
    if fast and (fast.phase=='boot_wait' or fast.phase=='delay' or fast.phase=='log_wait' or fast.log_pending) then
        return wait(fast.log_pending and 'log_wait' or fast.phase)
    end
    if c.passwall_watch and s.schedule_release and fast.schedule_release~=s.schedule_release then
        return wait('schedule_transition')
    end
    if schedule and (not schedule.clock_valid or schedule.active and not schedule.preflight) then
        return wait(schedule.clock_valid and 'schedule' or 'clock')
    end
    local prearm=schedule and schedule.active or false
    if prearm and fast and fast.holding then return wait('schedule_services') end

    local probe_config=c
    local strict=fast and (fast.phase=='sensitive' or fast.phase=='ramp') or s.schedule_recheck or prearm
    local cadence=strict and math.min(c.interval,c.sensitive_interval) or c.interval
    if heartbeat then
        if not heartbeat.checked_uptime or heartbeat.checked_uptime<=(s.heartbeat_probe_seen or 0) or
            heartbeat.last_ok and (not heartbeat.allowed or s.passwall_probe_after and
                (heartbeat.started_uptime or 0)<s.passwall_probe_after) then
            if c.mode=='guard' and heartbeat.last_ok then consider_grant(c,s,fw) end
            return wait(heartbeat.waiting or 'heartbeat')
        end
        if heartbeat.allowed and not heartbeat.last_ok then
            s.heartbeat_probe_seen=heartbeat.checked_uptime
            return wait('heartbeat_threshold')
        end
        cadence=1
    elseif s.cadence~=cadence then
        -- Keep the engine and installed kernel policy. Recompute from the
        -- actual last round and the existing deadline when the interval grows.
        s.next_probe=(s.passwall_probe_after or (s.last_probe or 0)==0) and now() or math.max(now(),s.last_probe+cadence)
        s.cadence=cadence
    end
    if not heartbeat then
        if c.mode=='guard' then
            local result,busy_since=consider_grant(c,s,fw)
            if result=='busy' and busy_since and uptime()-busy_since<3 then return wait('policy') end
        end
        local start_by=core.probe_wake(c,s,now())
        if start_by and now()<start_by then return wait('interval'),start_by end
    end
    if cadence~=c.interval or heartbeat then
        probe_config={}
        for k,v in pairs(c) do probe_config[k]=v end
        probe_config.interval=cadence
        if heartbeat then probe_config.fail_threshold=1;probe_config.recover_threshold=1 end
    end

    if not c.passwall_watch and (not heartbeat or c.udp_check) then
        -- Unmonitored clients only need native listener discovery when this
        -- tick will use the socket. Policy checks do not use credentials.
        clients.bind_auth(c,clients.resolve(c.proxy_client))
    end
    local started=now()
    local started_wall=os.time()
    local clock,pending_clock=clock_epoch()
    if c.resume_guard then
        -- The independent HTTPS worker may have completed a pre-sleep
        -- request after wake. Only a request started in this epoch counts.
        if pending_clock then return wait('policy') end
        local boundary=tonumber(clock:match('^resume:(%d+):'))
        if heartbeat and heartbeat.last_ok and boundary and (heartbeat.started_uptime or 0)*1000<boundary then
            return wait('heartbeat')
        end
    end
    local probe_clock=os.clock()
    local probe={started=started,trip=fast and fast.trip,fast_generation=fast and fast.generation}
    s.probe_running=true;s.probe_waiting=nil;s.probe_waiting_since=nil
    s.last_attempt_uptime=started;s.last_attempt_at=started_wall
    publish(c,s)
    local successes,results=0,{}
    local exit_response,official
    if not heartbeat then
        local net=require 'proxy-guard.native-net'
        local function record(target,response,good)
            local result={host=target.host,ok=good,curl_code=response.rc,http_code=response.code,
                milliseconds=response.milliseconds,timings=response.timings}
            if response.fallback then result.via=c.exit_fallback_host end
            results[#results+1]=result
        end
        successes,exit_response=net.targets(c,strict,
            function(urls) return net.https(c,urls) end,
            function(primary) return M.text_exit_probe(c,primary) end,record)
        if c.exit_check and not exit_response and (not strict or successes==#c.targets) then
            if c.exit_provider=='public' then
                official=ext.public_probe(c);exit_response=official
            else exit_response=M.text_exit_probe(c) end
        end
    end
    local connectivity=heartbeat and heartbeat.allowed and heartbeat.last_ok==true
    if not heartbeat then connectivity=successes>=(strict and #c.targets or c.min_success) end
    local https_up=heartbeat and heartbeat.checked_uptime or now()
    local https_wall=heartbeat and heartbeat.checked_at or os.time()
    local udp={enabled=c.udp_check}
    if c.udp_check then
        if not connectivity then
            udp={enabled=true,code='http_failed',skipped=true}
        else
            udp=require('proxy-guard.udp').probe(c)
            udp.checked_uptime=now();udp.checked_at=os.time()
            udp.https_uptime=https_up
            if udp.ok then udp.expires_uptime=udp.checked_uptime+c.lease_seconds end
        end
    end

    local network_done,network_wall=now(),os.time()
    local raw=settings.proxy()
    local valid,observation_edit=M.settle_probe_config(c,raw)
    if not valid or generation~=control_generation() or M.session(c)~=c._native_session or
        read(run..'/recovery-hold.json') or read(run..'/stopped') then
        drop_pending_grant()
        s.next_probe=now()
        return wait('superseded')
    end
    if c.mode=='guard' then
        local current=table_state(stamp)
        assert(not current.error,current.error)
        if not current.complete or current.epoch~=fw.epoch or current.instance~=fw.instance then
            drop_pending_grant()
            s.next_probe=now()
            return wait('policy_changed')
        end
        fw=current
        if c.resume_guard and clock_epoch()~=clock then
            drop_pending_grant()
            s.next_probe=now()
            return wait('policy_changed')
        end
        if schedule then
            local after=core.schedule(c,os.time())
            local drift=math.abs((os.time()-started_wall)-(now()-started))
            if clock_epoch()~=clock or drift>2 or after.active~=schedule.active or after.last_start~=schedule.last_start then
                schedule_state(c,s,fw)
                drop_pending_grant()
                s.next_probe=now()
                return wait('schedule_transition')
            end
        end
        if not schedule or not schedule.active then check_lease(c,s,fw,heartbeat) end
    end
    local latest_fast,snapshot=sync_fast(c,s,stamp)
    if not fast_accepts(c,latest_fast,probe) then
        drop_pending_grant();s.next_probe=now()
        if aged_probe(c,stamp,snapshot,probe,heartbeat,observation_edit) then return wait('fast_missing') end
        return wait('fast_changed')
    end
    if heartbeat then
        local latest=ext.heartbeat_state(c,stamp)
        if latest.stale and not latest.checked_uptime and aged_probe(c,stamp,latest_fast,probe,heartbeat,observation_edit) then
            drop_pending_grant();s.next_probe=now()
            return wait('fast_missing')
        end
        if latest.checked_uptime~=heartbeat.checked_uptime and
            (not latest.checked_uptime or latest.checked_uptime<heartbeat.checked_uptime or
             not heartbeat.last_ok or not latest.allowed or not latest.last_ok) then
            return wait('heartbeat_changed')
        end
        if observation_edit then
            -- A newer official sample may already be present after a display
            -- save. The round that began before the save still belongs to its
            -- own original official observation and cannot inherit that TTL.
            local original_until=heartbeat.committed_until or heartbeat.observed_until
            if not original_until or original_until<=uptime() then return wait('heartbeat_changed') end
            heartbeat.committed_until=original_until
        end
        if latest.checked_uptime==heartbeat.checked_uptime and latest.committed_until then
            heartbeat.committed_until=math.min(heartbeat.committed_until or math.huge,latest.committed_until)
        end
        s.heartbeat_probe_seen=heartbeat.checked_uptime
    end

    local old_phase=s.phase
    local exit_check,exit_ok
    if heartbeat then exit_check,exit_ok=heartbeat.exit_check or {enabled=c.exit_check},true
    else
        exit_check,exit_ok=ext.exit_result(c,exit_response)
        if official then ext.record_public(c,stamp,official,generation) end
    end
    local fallback_changed=(s.exit_check and s.exit_check.via)~=exit_check.via
    local exit_changed=s.exit_check and (s.exit_check.outcome~=exit_check.outcome or s.exit_check.reason~=exit_check.reason)
    s.exit_check=exit_check;s.probes=results;s.udp_probe=udp
    s.last_connectivity_ok=connectivity
    s.probe_cpu_ms=math.floor((os.clock()-probe_clock)*1000)
    s.probe_started=started;s.last_probe_at=observation_edit and network_wall or os.time();s.probe_running=false;s.probe_waiting=nil
    s.last_probe_id=(s.last_probe_id or 0)+1
    s.last_https_uptime=https_up;s.last_https_at=https_wall
    -- Retain the HTTP outcome with its own timestamp for the overview. A
    -- recovery trip retires the live heartbeat before the next probe runs.
    -- The exit check and the permission decision are separate outcomes.
    s.last_https_ok=nil
    if heartbeat and heartbeat.public then s.last_https_ok=heartbeat.public.ok end
    if udp.checked_uptime then udp.round=s.last_probe_id end
    local good=connectivity and exit_ok and (not c.udp_check or udp.ok==true)
    -- A timeout with no new exit evidence may use an already installed
    -- permit until it expires. It must not renew the lease or prove recovery.
    local tolerated=(good and exit_check.outcome=='timeout') or
        (heartbeat and heartbeat.allowed and heartbeat.inconclusive)
    s.last_probe_ok=good and not tolerated
    -- Both producers report incomplete observations to the fast watcher. Keep
    -- the completed web outcome even when there is no official heartbeat.
    s.last_probe_inconclusive=tolerated or (not s.last_probe_ok and heartbeat and heartbeat.inconclusive==true) or nil
    local up=observation_edit and network_done or now()
    if prearm then
        s.last_probe=up;s.next_probe=up+cadence
        if s.last_probe_ok then s.last_success=up end
    elseif tolerated and not s.blocked then
        s.last_probe=up;s.next_probe=up+cadence
        s.phase='suspect'
        s.reason=exit_check.outcome=='timeout' and '出口 IPv4 暂未取得，保留原许可到期时间' or
            '官方 HTTPS 请求超时，尚未取得结果'
    else
        if not s.last_probe_ok and (strict or exit_check.outcome=='mismatch' or exit_check.mismatch_pending) then
            s.failures=probe_config.fail_threshold-1
        end
        s=core.step(probe_config,s,s.last_probe_ok,up)
        if s.blocked and schedule and s.schedule_recheck then
            if not heartbeat or heartbeat.allowed then s.phase='recovering' end
        elseif s.last_probe_ok and s.schedule_recheck and not s.blocked then
            s.schedule_recheck=false;s.schedule_release=(s.schedule_release or 0)+1
        end
    end
    if s.last_probe_ok then
        if not s.blocked or prearm then s.passwall_probe_after=nil end
        s.last_success_at=s.last_probe_at
    else
        drop_pending_grant()
        s.evidence=nil
        if not prearm then
            if exit_check.outcome=='mismatch' then s.reason='出口 IPv4 与预期不符'
            elseif exit_check.mismatch_pending then s.reason='出口 IPv4 曾不符，等待匹配的地址'
            elseif exit_check.outcome=='unavailable' then s.reason='无法校验出口 IPv4' end
        end
    end
    local revoke_result
    if c.mode=='guard' then
        if not s.last_probe_ok and (s.blocked or prearm) then
            revoke_result=revoke_health(s)
            if prearm then s.schedule_prearmed=nil end
        elseif s.last_probe_ok and (not s.blocked or prearm) then
            s.evidence={allow=true,native_session=c._native_session,stamp=stamp,raw_stamp=c._raw_stamp,control=generation,clock=clock,
                epoch=fw.epoch,instance=fw.instance,started=started,completed=up,wall=observation_edit and network_wall or os.time(),
                probe=s.last_probe_id,trip=probe.trip,fast_generation=probe.fast_generation,
                prearm=prearm,next_start=schedule and schedule.next_start or nil,
                heartbeat=heartbeat and heartbeat.checked_uptime or nil,
                heartbeat_fault=heartbeat and heartbeat.revoked_at or nil,
                committed_heartbeat_until=heartbeat and heartbeat.committed_until or nil,
                expires=math.min(up+c.lease_seconds,udp.expires_uptime or math.huge,
                    heartbeat and heartbeat.committed_until or math.huge)}
        end
    end
    if old_phase~=s.phase then
        local reason=s.reason
        if s.phase=='healthy' and latest_fast and latest_fast.holding then
            reason='代理探测已通过，等待快速保护确认放行'
        end
        event(c,s.phase=='blocked' and 'error' or 'info',s.phase,reason..(c.mode=='monitor' and '（仅监测，未阻断）' or ''),
            {probe=s.last_probe_id,probe_ok=s.last_probe_ok,last_success_at=s.last_success_at,
             lease_remaining=event_lease_remaining(c,fw,stamp,revoke_result),
             lease_write=s.lease_write,counters=fw.counters})
    end
    local failure
    if not s.last_probe_ok then
        failure=not connectivity and 'https' or not exit_ok and 'exit' or
            udp.enabled and not udp.ok and (udp.timed_out and 'timeout:'..udp.code or udp.code) or exit_check.outcome or 'inconclusive'
    end
    local report_failure=failure and (failure~=s.logged_failure or up-(s.logged_failure_at or 0)>=30)
    if not failure then s.logged_failure=nil;s.logged_failure_at=nil end
    if c.debug or old_phase~=s.phase or fallback_changed or exit_changed or report_failure then
        if failure then s.logged_failure=failure;s.logged_failure_at=up end
        local detail={}
        if heartbeat then
            local host=c.public_hb_url:match('^https://([^/]+)')
            detail[#detail+1]=host..': curl='..tostring(heartbeat.curl_code or '?')..
                ', HTTP='..tostring(heartbeat.http_code or '?')..', '..tostring(heartbeat.milliseconds or '?')..'ms'
        end
        for _,r in ipairs(results) do
            local host=r.host..(r.via and ' → '..r.via or '')
            detail[#detail+1]=host..': curl='..r.curl_code..', HTTP='..r.http_code..', '..r.milliseconds..'ms'
        end
        if exit_check.enabled then
            local messages={match='通过',mismatch='出口 IPv4 与预期不符',timeout='出口 IPv4 查询超时，暂未取得地址',
                unavailable='无法校验出口 IPv4',skipped='连通性检查失败，本轮未执行'}
            local exit_message=ext.exit_unavailable_message(exit_check.reason) or messages[exit_check.outcome]
            local via=exit_check.via and c.exit_host..' curl=28 → '..exit_check.via..', ' or ''
            detail[#detail+1]='出口验证: '..(exit_message or '等待验证')..(exit_check.attempted and
                (', '..via..'curl='..exit_check.curl_code..', HTTP='..exit_check.http_code..', IP='..(exit_check.observed or '')) or '')
        end
        if udp.enabled then
            detail[#detail+1]='UDP: '..(udp.skipped and 'skipped, ' or udp.timed_out and 'timeout, ' or '')..tostring(udp.code or '?')..
                (udp.milliseconds and ', '..udp.milliseconds..'ms' or '')
        end
        if #detail>0 then
            event(c,c.debug and 'debug' or 'info','probe',table.concat(detail,'; '),
                {probe=s.last_probe_id,probe_ok=s.last_probe_ok,heartbeat_uptime=heartbeat and heartbeat.checked_uptime,
                 udp_code=udp.code,udp_ms=udp.milliseconds,udp_attempts=udp.attempts,udp_skipped=udp.skipped,udp_timeout=udp.timed_out})
        end
    end
    publish(c,s)
    if c.mode=='guard' and s.evidence then consider_grant(c,s,fw) end
    return true,core.probe_wake(c,s,now())
end

M.compatibility=compatibility

local function actual_elapsed(started,up,reported)
    if type(started)=='number' and started>=0 and started<=up then return math.floor(up-started) end
    return reported
end

local function status_gates(c,fw)
    local gates={}
    for _,iface in ipairs(c.interfaces) do
        if not fw.alive[iface] or c.resume_guard and not fw.resume_alive then gates.health=true end
        if c.passwall_watch and not (fw.service_alive or {})[iface] then gates.services=true end
        if c.heartbeat_enabled and not (fw.heartbeat_alive or {})[iface] then gates.heartbeat=true end
        if c.api_enabled and (fw.api_blocked or {})[iface] then gates.api=true end
    end
    gates.schedule=c.schedule_enabled and fw.time_alive==false or nil
    return gates
end

function M.status(with_apply_match,raw,overview)
    local previous=saved()
    local s=previous or {phase='unavailable',reason='运行状态缺失，等待检测服务重新核验'}
    local options={previous=previous or false,overview=overview==true,up=uptime()}
    local config_ok,c=pcall(config,raw,true,options)
    local device_ok,devices=true,{}
    if config_ok and c.enabled and c.mode=='guard' then device_ok,devices=pcall(M.devices,c) end
    local pending=false
    if config_ok and c.enabled and c.mode=='guard' and not device_ok then
        local good,value=pcall(M.devices,c,true)
        if good then pending=true; devices=value end
    end
    local stamp=config_ok and (device_ok or pending) and policy_stamp(c,devices) or nil
    local applied=previous and previous.config_stamp==stamp
    s.version=core.VERSION; s.package_release=core.PACKAGE_RELEASE
    -- A saved result belongs only to the policy and check mode that produced it.
    if not config_ok or not c.enabled or c.mode~='guard' or not c.ipv6_protect or c.ipv6_scope_mode~='detected' then
        s.ipv6_scope=nil
    elseif not applied or not s.ipv6_scope then
        s.ipv6_scope={state='unavailable'}
    end
    local udp_enabled=config_ok and c.enabled and c.udp_check==true
    if not udp_enabled or not applied or s.check_mode~=c.check_mode or
        type(s.udp_probe)~='table' or s.udp_probe.enabled~=true then
        s.udp_probe={enabled=udp_enabled}
    end
    local gates={}
    s.block_reasons={}
    s.interfaces_ready=not pending
    s.config_stamp=nil
    s.evidence=nil
    s.fast_config=nil
    s.native_session=nil
    s.control_generation=nil
    s.cf_event=nil
    local inactive=config_ok and (not c.enabled or c.mode=='monitor')
    local fw=inactive and inactive_inventory() or table_state(stamp,config_ok and c.enabled and c.mode=='guard')
    local path_present=fw.global and fw.global.passwall_path
    -- A fresh, deliberately disabled install has no daemon or saved status.
    if config_ok and not c.enabled and not fw.error and not fw.exists and not path_present and
        not update_guard_present(fw) and not read(bootstrap_path) then
        return {version=core.VERSION,package_release=core.PACKAGE_RELEASE,udp_probe={enabled=false},phase='disabled',reason='插件未启用',enforcement='off',firewall_present=false,stale=false,enabled=false,mode=c.mode,check_mode=c.check_mode,heartbeat={enabled=false,allowed=true},api={enabled=c.api_enabled,count=0,remaining=0},exit_check={enabled=c.exit_check},supervision=decoded(run..'/supervision.json')}
    end
    local ext,snapshot,uncertain_permit,unresolved
    if config_ok then
        ext=require('proxy-guard.extensions')
        snapshot=options.fast
        if c.passwall_watch and snapshot==nil then snapshot=decoded(run..'/fast.json') or false end
        local epoch,instance
        s.heartbeat,epoch,instance=ext.heartbeat_state(c,stamp,snapshot)
        if device_ok and fw.complete and applied then
            gates=status_gates(c,fw)
            local hb=s.heartbeat
            local write=hb.lease_write
            -- A withdrawal can commit after nft starts listing the live sets. Only
            -- that collision needs another kernel read. All gates must use its data.
            if c.enabled and c.mode=='guard' and c.heartbeat_enabled and not gates.health and not gates.heartbeat and
                hb.allowed==false and hb.stale==false and type(write)=='table' and write.revocation==true and
                write.result=='revoked' and type(write.checked_uptime)=='number' and
                type(fw.sampled_uptime)=='number' and write.checked_uptime>=fw.sampled_uptime and epoch and epoch==fw.epoch and
                instance and instance==fw.instance then
                fw=table_state(stamp,true)
                gates=fw.complete and status_gates(c,fw) or {}
                if c.passwall_watch then snapshot=decoded(run..'/fast.json') or false end
                local next_epoch,next_instance
                s.heartbeat,next_epoch,next_instance=ext.heartbeat_state(c,stamp,snapshot)
                local latest=s.heartbeat.lease_write or {}
                local granted=s.heartbeat.allowed==true and s.heartbeat.stale==false and type(latest)=='table' and
                    (latest.result=='applied' or latest.result=='covered') and latest.revocation~=true and
                    type(latest.checked_uptime)=='number' and latest.checked_uptime>=write.checked_uptime and
                    next_epoch==epoch and next_instance==instance
                local same_rules=fw.complete and fw.epoch==epoch and fw.instance==instance
                uncertain_permit=not same_rules or
                    (not gates.health and not gates.heartbeat and not granted) or
                    (gates.heartbeat and granted and latest.checked_uptime>=fw.sampled_uptime)
                if uncertain_permit then
                    -- The second table can still prove an independent block even
                    -- when the two network permits changed again during this read.
                    unresolved=not same_rules or not (gates.api or gates.schedule or gates.services)
                    gates.health=nil; gates.heartbeat=nil
                end
            end
        end
    end
    path_present=fw.global and fw.global.passwall_path
    s.firewall_present=not not (fw.exists or path_present or fw.global and fw.global.update)
    local permit_write=decoded(health_result)
    s.permit={verified=not fw.error and fw.complete==true and applied==true,
        remaining_seconds=config_ok and c.enabled and c.mode=='guard' and lease_remaining(c,fw,true) or nil,
        commit=permit_write,counters=fw.counters}
    s.stale=type(s.updated_uptime)~='number' or s.updated_uptime>now()+2 or now()-s.updated_uptime>math.max(15,(tonumber(s.probe_budget) or 0)+10)
    if fw.error then s.enforcement='unknown'; s.firewall_error=fw.error
    elseif not config_ok or not device_ok then s.enforcement='unverified'; s.firewall_error=pending and (fw.complete and applied and '等待局域网接口就绪' or '规则、配置或运行状态尚未核验一致') or tostring(config_ok and devices or c)
    elseif fw.exists and (not fw.complete or not applied) then s.enforcement='unverified'; s.firewall_error='规则、配置或运行状态尚未核验一致'
    elseif not fw.exists then
        if c.enabled and c.mode=='guard' then s.enforcement='missing'
        elseif read(bootstrap_path) then
            s.enforcement='unverified';s.firewall_error='持久防火墙规则尚未清理'
        else s.enforcement='off' end
    else
        s.enforcement=next(gates) and 'blocked' or 'allowing'
    end
    if config_ok then
        -- Configuration can change before the next worker publication.
        -- Keep completed HTTPS history bound to its original check mode.
        if not applied or s.check_mode~=c.check_mode then
            s.last_https_at=nil; s.last_https_uptime=nil; s.last_https_ok=nil
            -- The web overview reads the general probe fields. An official
            -- round also populates them, so discard both views together.
            s.last_probe_at=nil; s.last_connectivity_ok=nil; s.last_probe_ok=nil
            s.probes=nil
        end
        s.check_mode=c.check_mode
        if not applied or not c.exit_check then s.exit_check={enabled=c.exit_check} end
        if c.enabled and c.heartbeat_enabled then
            s.exit_check=s.heartbeat.exit_check or {enabled=c.exit_check}
            local public=s.heartbeat.public
            if public then s.heartbeat.connectivity_ok=public.ok end
            local observed=public and public.ok and public.metadata and public.metadata.ip
            if observed and core.cidr(observed,4) then s.observed_exit4=observed end
        end
        s.heartbeat.public=nil
        s.heartbeat.exit_check=nil
        if c.enabled then
            s.failure_progress={
                count=c.heartbeat_enabled and (s.heartbeat.failures or 0) or (s.failures or 0),
                threshold=c.heartbeat_enabled and c.public_hb_fail or c.fail_threshold
            }
        end
        s.api=ext.api_summary(c,stamp)
        if c.enabled and c.passwall_watch then
            local up=uptime()
            local fast=fast_state(stamp,snapshot,up)
            if fast then
                local elapsed=fast.stable_elapsed
                local episode=fast.episode
                if not fast.stale then
                    if fast.phase=='sensitive' and not fast.holding then
                        elapsed=actual_elapsed(fast.stable_since_uptime,up,elapsed)
                    end
                    if type(episode)=='table' and episode.completed_uptime==nil then
                        episode.elapsed=actual_elapsed(episode.started_boottime,up,episode.elapsed)
                    end
                end
                s.fast_watch={enabled=true,phase=fast.phase,tcp=fast.tcp,udp=fast.udp,dns=fast.dns,client=fast.client,required=fast.required,
                    boot_pending=fast.boot_pending,log_watch=fast.log_watch,
                    wait_remaining=math.max(0,(fast.delay_until or 0)-math.floor(up)),
                    stable_elapsed=elapsed,stable_required=fast.stable_required,
                    holding=fast.holding,stale=fast.stale,gate_ok=fast.gate_ok,gate_busy=fast.gate_busy,
                    gate_pending=fast.gate_pending,lease_write=fast.lease_write,episode=fast.episode}
                if s.failure_progress and (fast.phase=='sensitive' or fast.phase=='ramp') and
                    (not c.heartbeat_enabled or not s.heartbeat.inconclusive) then
                    s.failure_progress.threshold=1
                end
                if c.mode=='guard' and fw.complete and applied and device_ok then
                    local seconds
                    for _,iface in ipairs(c.interfaces) do
                        local lease=fw.service_remaining[iface] or 0
                        seconds=math.min(seconds or lease,lease)
                    end
                    s.fast_watch.permit_remaining=seconds
                    if fast.gate_pending=='revoke' and s.enforcement=='allowing' then
                        s.enforcement='unverified';s.firewall_error='等待防火墙规则核验'
                    elseif not fast.gate_pending and fast.gate_ok==false and
                        (not fast.gate_busy or fast.holding or gates.services) and
                        (s.enforcement=='blocked' or s.enforcement=='allowing') then
                        if s.enforcement=='allowing' then s.enforcement='unverified' end
                        s.firewall_error='快速检查无法更新防火墙许可'
                    end
                end
                if device_ok and c.mode=='guard' and fw.complete and applied and s.enforcement=='blocked' then
                    if s.passwall_path_pending and s.probe_waiting=='path' then s.reason='等待防火墙规则核验'
                    elseif fast.phase=='log_wait' or fast.log_pending then s.phase='blocked'; s.reason='等待客户端本轮启动及已配置服务恢复'
                    elseif fast.phase=='boot_wait' then s.phase='blocked'; s.reason='开机保护等待 TCP、UDP、DNS 全部运行'
                    elseif fast.phase=='delay' then s.phase='blocked'; s.reason='本地代理服务保护等待中'
                    elseif fast.holding then s.phase='recovering'; s.reason='正在敏感检测，等待代理验证通过' end
                end
            else
                s.fast_watch={enabled=true,stale=true}
                if c.mode=='guard' and s.enforcement=='blocked' then
                    s.phase='blocked'; s.reason='快速检查尚未就绪，保持外网阻断'
                elseif c.mode=='guard' and s.enforcement=='allowing' then
                    s.enforcement='unverified';s.firewall_error='快速状态尚未就绪，等待核验'
                end
            end
        end
        s.schedule=core.schedule(c,os.time())
        if c.enabled and c.mode=='guard' and c.schedule_enabled and fw.complete and applied and device_ok then
            if not s.schedule.clock_valid then
                s.enforcement='unverified'; s.firewall_error='系统时间尚未有效，保持外网阻断'
            elseif s.schedule.active then
                s.enforcement='blocked'; s.phase='scheduled'; s.successes=0
                s.reason='定时保护窗口 '..c.schedule_start..'–'..c.schedule_end..'（'..s.schedule.timezone..'），局域网和 DNS 保留'
            elseif c.schedule_enabled and fw.time_alive==false and (s.phase=='healthy' or s.phase=='suspect' or s.phase=='scheduled') then
                s.phase='recovering'; s.successes=0; s.reason='放行许可已到期，等待重新确认代理状态'
            end
        end
    end
    if config_ok and c.enabled and c.mode=='guard' then
        local compatible,why=compatibility(false,fw)
        if not compatible then s.enforcement='unverified'; s.firewall_error=why end
    end
    if update_guard_present(fw) or path_present and
        (not fw.exists or inactive or not config_ok or not c.passwall_path or not fw.path_tracked) then
        s.enforcement='unverified';s.firewall_error='规则、配置或运行状态尚未核验一致'
    end
    if config_ok and c.enabled and c.mode=='guard' and s.enforcement=='blocked' then
        if not uncertain_permit and c.heartbeat_enabled and not s.heartbeat.allowed and
            not (s.fast_watch and s.fast_watch.holding) and s.phase~='scheduled' then
            s.phase='blocked'
            if s.exit_check and s.exit_check.outcome=='mismatch' then s.reason='出口 IPv4 与预期不符'
            elseif s.exit_check and s.exit_check.mismatch_pending then s.reason='出口 IPv4 曾不符，等待匹配的地址'
            else s.reason='官方 HTTPS 检测尚未确认恢复' end
        end
        if gates.api and s.phase~='scheduled' then s.phase='blocked';s.reason='API 限时断网生效中' end
    end
    if uncertain_permit then
        s.permit.verified=false; s.permit.remaining_seconds=nil
        if unresolved then
            s.enforcement='unverified'; s.firewall_error='等待防火墙规则核验'
            s.permit.counters=nil
        end
    end
    if config_ok and c.enabled and read(run..'/recovery-hold.json') then
        s.phase='error';s.reason='插件自动恢复中，等待新的代理验证'
        s.firewall_error=s.reason
    end
    if s.phase=='error' then s.enforcement='unverified' end
    -- A live kernel snapshot may still contain the old lease when a
    -- scope notification has just arrived. Wait for the new path proof
    -- and the post-audit probe before reporting a usable connection.
    if s.enforcement=='allowing' and config_ok and c.enabled and c.mode=='guard' and
        c.passwall_path and (s.passwall_path_pending or s.passwall_probe_after or
        not passwall_path.scope_current(c.passwall_path,fw.epoch,control_generation())) then
        s.enforcement='unverified'; s.phase='recovering'
        s.reason=s.passwall_probe_after and '等待新的联网许可' or '等待防火墙规则核验'
        s.firewall_error=s.reason
        s.permit.verified=false; s.permit.remaining_seconds=nil
    end
    -- RPC consumers must see the combined kernel gates, not just the slower
    -- network worker's internal blocked flag while fast protection is holding.
    if s.enforcement=='blocked' then
        s.blocked=true
        local reasons=s.block_reasons
        -- Withdrawing a permit also empties healthy_times outside a scheduled
        -- window. A missing time range alone does not imply a window just ended.
        if s.schedule and s.schedule.active then reasons[#reasons+1]='schedule'
        elseif s.passwall_path_pending and s.probe_waiting=='path' and not s.probe_running then
            reasons[#reasons+1]='passwall_path'
            if not gates.api then s.phase='recovering'; s.reason='等待防火墙规则核验' end
        elseif gates.schedule and (s.schedule_waiting or s.schedule_recheck) then
            reasons[#reasons+1]='schedule_confirmation'
        end
        if gates.api then reasons[#reasons+1]='api' end
        local fast=s.fast_watch
        if gates.services then
            -- A probe failure also closes this gate while all listeners are up.
            local waiting=not fast or fast.stale or fast.phase=='log_wait' or
                (fast.log_watch and fast.log_watch.pending)
            if not waiting then
                local required=fast.required or {}
                for _,name in ipairs({'tcp','udp','dns'}) do
                    if required[name]~=false and fast[name]~=true then waiting=true;break end
                end
            end
            if waiting then reasons[#reasons+1]='services' end
        end
        if gates.heartbeat or gates.health then
            local exit=s.exit_check or {}
            local heartbeat=s.heartbeat or {}
            local https_failed=c.heartbeat_enabled and heartbeat.connectivity_ok==false or
                not c.heartbeat_enabled and not s.stale and s.last_connectivity_ok==false
            if exit.outcome=='mismatch' or exit.mismatch_pending then reasons[#reasons+1]='exit_mismatch'
            elseif exit.enabled and exit.ok==false and not (https_failed and c.exit_provider=='public' and c.heartbeat_enabled) then
                reasons[#reasons+1]='exit_unavailable'
            end
            local udp=s.udp_probe
            if c.udp_check and not s.stale and udp and udp.enabled and udp.ok==false and
                udp.round and udp.round==s.last_probe_id then reasons[#reasons+1]='udp' end
            if https_failed then reasons[#reasons+1]='connectivity' end
        end
        if #reasons==0 or (#reasons==1 and reasons[1]=='api' and (gates.health or gates.heartbeat or gates.services)) then
            reasons[#reasons+1]='permit'
        end
        -- The last successful worker snapshot can outlive the kernel permit.
        -- Do not report its healthy phase as the current protection reason.
        if uncertain_permit and reasons[1]=='services' then
            s.phase='blocked'; s.reason='等待代理客户端服务'
        elseif uncertain_permit and reasons[1]=='schedule_confirmation' and not gates.api then
            s.phase='recovering'; s.reason='等待定时保护结束后的检测'
        elseif reasons[1]=='permit' and (s.phase=='healthy' or s.phase=='suspect' or s.reason=='代理检测正常') then
            s.phase='recovering'; s.reason='等待新的联网许可'
        elseif s.phase=='healthy' or s.phase=='suspect' then
            s.phase='recovering'; s.reason='放行许可已到期，等待重新确认代理状态'
        end
    elseif s.enforcement=='allowing' or s.enforcement=='off' then s.blocked=false
    else s.blocked=nil end
    s.interface_waiting=pending and fw.complete and not not applied and s.firewall_error=='等待局域网接口就绪' or false
    s.supervision=decoded(run..'/supervision.json')
    if config_ok and c.enabled and c.self_heal then
        if not s.supervision then s.supervision={state='unavailable',enabled=true,stale=true}
        else s.supervision.stale=type(s.supervision.checked_uptime)~='number' or s.supervision.checked_uptime>now()+2 or now()-s.supervision.checked_uptime>20 end
    end
    if with_apply_match then return s,applied==true end
    return s
end

-- Legacy entries sort before monotonic entries. Break ties in append order.
local function earlier(a,b)
    local x,y=a._uptime,b._uptime
    if x~=y then return x==nil or y~=nil and x<y end
    if x==nil and a.time~=b.time then return a.time<b.time end
    return a._order<b._order
end

-- Sort small journals once. For larger ones, keep only the visible tail
-- between batches. Later rows may displace earlier ones, even across a
-- wall-clock correction, but cannot bring a discarded row back into view.
local function newest(rows,limit)
    table.sort(rows,earlier)
    if #rows<=limit then return rows end
    local tail={}
    for i=#rows-limit+1,#rows do tail[#tail+1]=rows[i] end
    return tail
end

function M.logs(include_api_uuid)
    local events,details,history={},{},{}
    local skipped,order=0,0
    local event_floor,detail_floor
    for _,path in ipairs({log_path..'.1',log_path,run..'/fast-events.jsonl.1',run..'/fast-events.jsonl',run..'/checks.jsonl.1',run..'/checks.jsonl',run..'/supervision-events.jsonl.1',run..'/supervision-events.jsonl',run..'/heartbeat-events.jsonl.1',run..'/heartbeat-events.jsonl',run..'/api-events.jsonl.1',run..'/api-events.jsonl',run..'/diagnostic-events.jsonl.1',run..'/diagnostic-events.jsonl'}) do
        for line in (journal.read(path) or ''):gmatch('[^\n]+') do
            local good,item=pcall(json.parse,line)
            if good and type(item)=='table' and type(item.time)=='number' and item.time>=0 and item.time<math.huge
                and type(item.message)=='string' and type(item.level)=='string' and type(item.event)=='string' then
                if not include_api_uuid then item.api_uuid=nil end
                order=order+1; item._order=order
                -- Incident grouping needs the original append order, including
                -- steps older than the visible log. Discard unrelated fields.
                if type(item.incident)=='table' then
                    history[#history+1]={time=item.time,stage=item.stage,incident=item.incident}
                end
                local up=item.recorded_uptime
                item._uptime=type(up)=='number' and up>=0 and up<math.huge and up or nil
                if item.level=='debug' or item.event=='probe' then
                    if not detail_floor or earlier(detail_floor,item) then details[#details+1]=item end
                elseif not event_floor or earlier(event_floor,item) then events[#events+1]=item end
                if #events+#details>=1536 then
                    events,details=newest(events,200),newest(details,100)
                    event_floor=#events==200 and events[1]
                    detail_floor=#details==100 and details[1]
                end
            else skipped=skipped+1 end
        end
    end
    events,details=newest(events,200),newest(details,100)
    for _,rows in ipairs({events,details}) do
        for _,item in ipairs(rows) do item._order=nil;item._uptime=nil end
    end
    return {entries=events,details=details,skipped=skipped,warnings=journal.warnings(),
        incidents=require('proxy-guard.incidents').group(history)}
end

function M.clear_logs()
    if not journal.clear() then return {ok=false,error='日志清空失败'} end
    event(nil,'info','log_clear','用户清空插件日志')
    return {ok=true}
end

function M.cleanup()
    assert(read(removing_path)~=nil,'仅允许在卸载流程中清理规则')
    local fw=inactive_inventory()
    remove_policy(fw and fw.exists,fw and fw.global)
    os.remove('/etc/proxy-guard')
    fw=inactive_inventory()
    assert(fw and not fw.exists and not fw.global.passwall_path and not update_guard_present(fw) and
        not read(bootstrap_path),'插件规则未清理完成')
    os.remove(policy_path)
    os.remove(status_path)
    os.remove(run..'/cf-event.json'); os.remove(run..'/cf-event.json.new')
    os.remove(run..'/update-guard.nft');os.remove(run..'/update-guard.nft.new')
    os.remove(run..'/cf-event-response'); os.remove(run..'/cf-event-response.new')
    os.remove(run..'/fast.json')
    os.remove(run..'/fast-poll')
    os.remove(run..'/fast-transaction.nft')
    assert(journal.clear(),'日志清空失败')
    for _,name in ipairs({'supervision.json','worker-health.json','recovery-hold.json','service-start-uptime','daemon.pid','fast_watch.pid','supervisor.pid','maintenance.json','pw-watch-request','pw-watch-ready','pw-full-request','pw-full-busy','pw-decision.json','pw-transaction.json','pw-set-change','pw-scope-repair','pw-scope-base.json','pw-scope-change','pw-watch-unverified','pw-watch-socket.json','pw-image.json','pw-shape.nft','heartbeat_watch.pid','heartbeat-health.json','heartbeat.json','heartbeat-poll','api-requests.json','api-uuid','diagnostic_watch.pid','diagnostic-request-id',
        'diagnostic-request.json','diagnostics.json','event-diagnostics.json','exit-mismatch.json','public-observation.json',
        'display-status.json','clock-epoch','health-result.json','health-intent.json','health-poll','schedule-poll',
        'heartbeat-progress.json','probe-wake','pw-heartbeat-wake'}) do os.remove(run..'/'..name);os.remove(run..'/'..name..'.new') end
    for _,pattern in ipairs({'exit-response-*','public-basic-*','public-full-*'}) do
        for path in require('nixio.fs').glob(run..'/'..pattern) do os.remove(path) end
    end
    return {ok=true}
end

function M.stop()
    local ok,c=pcall(config)
    if ok and (not c.enabled or c.mode=='monitor') then
        local fw=inactive_inventory()
        remove_policy(fw and fw.exists,fw and fw.global)
    elseif table_state().exists then
        revoke_health(nil,true)
    end
    local s=saved()
    if s then
        s.successes=0; s.failures=0; s.next_probe=now(); s.blocked=ok and c.enabled and c.mode=='guard'
        s.phase=s.blocked and 'blocked' or s.phase
        s.reason='检测服务已停止'; write(status_path,json.stringify(s))
    end
    event(ok and c or nil,'info','service_stop','检测服务停止；保护模式保留阻断，关闭保护请使用总开关')
end

function M.fail(message)
    -- Never remove the guard on an internal error. A running permission expires in kernel.
    revoke_health(nil)
    local s=saved() or {}
    local old_reason=s.reason
    reset_fault(s,tostring(message):sub(1,500),true)
    write(status_path,json.stringify(s))
    if old_reason~=s.reason then event(nil,'error','internal_error',s.reason) end
end

M.config=config;M.policy_stamp=policy_stamp;M.table_state=table_state;M.raw_stamp=fingerprint
return M
