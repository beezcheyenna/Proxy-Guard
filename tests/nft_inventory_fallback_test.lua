-- Exercise the installed worker's table sampling. Only nft stdout and its
-- private runtime files are simulated; no host firewall command is executed.
package.path=(os.getenv('PG_SOURCE') or '/src')..'/package/root/usr/lib/?.lua;'..package.path
local ok,json=pcall(require,'luci.jsonc')
if not ok then
    local cjson=require 'cjson'
    json={parse=cjson.decode,stringify=cjson.encode}
    package.loaded['luci.jsonc']=json
end
for _,module in ipairs({'settings','clients','journal'}) do package.loaded['proxy-guard.'..module]={} end
local worker=require 'proxy-guard.worker'

local cases=0
local function check(condition,message)
    assert(condition,message);cases=cases+1
end
local files,outputs,calls={},{},{}
local function stream(value)
    return {read=function() return value end,close=function() return true end}
end
io.open=function(path)
    local value=files[path]
    if value then return stream(value) end
end
io.popen=function(cmd)
    local key=cmd:find('list table inet proxy_guard; list tables',1,true) and 'group' or
        cmd:find('nft -j list table inet proxy_guard',1,true) and 'owned' or
        cmd:find('nft -j list tables',1,true) and 'tables' or
        cmd:find('nft -j list flowtables',1,true) and 'flows'
    assert(key,'unexpected system command: '..cmd)
    calls[key]=(calls[key] or 0)+1
    local value=outputs[key]
    return stream((value or '')..'\n__PG_EXIT:'..(value~=nil and '0' or '1')..'\n')
end
local function document(rows) return json.stringify({nftables=rows}) end
local function tbl(name,handle,family) return {table={family=family or 'inet',name=name,handle=handle}} end
local meta={metainfo={version='test'}}
local main=tbl('proxy_guard',17)
local path=tbl('proxy_guard_path',29)
local inventory=document({meta,main,path})
local owned=document({meta,main,{chain={family='inet',table='proxy_guard',name='forward'}}})
local flows=document({meta})
local function reset(tables,flow,source)
    outputs={tables=tables,flows=flow,owned=source};calls={}
end
local function sample() return worker.table_state('config',true) end
local policy_file='/var/run/proxy-guard/firewall.json'
local repair_file='/var/run/proxy-guard/pw-scope-repair'
files['/proc/uptime']='120.00 5.00'
reset(inventory,flows,owned)
local base=sample()
check(not base.error and base.exists and base.global.passwall_path,'live reads expose the private path table')
check(not calls.group and calls.owned==1 and calls.tables==1 and calls.flows==1,
    'a full check must not force libnftables to load unrelated tables in a combined transaction')
local policy={stamp='config',signature=base.signature,instance=17,epoch='fixture-epoch',path_instance=29}
local function persist() files[policy_file]=json.stringify(policy) end
persist()

reset(inventory,flows,owned)
local complete=sample()
check(complete.complete and complete.path_tracked and complete.global.path_instance==29,
    'independent rule and handle evidence must agree')
check(complete.global.offload==false and not complete.global.update,'empty flowtable inventory and reload state')
reset(document({main,path,tbl('proxy_guard_update',41)}),document({meta,{flowtable={family='inet',table='fw4',name='ft'}}}),owned)
local state=sample()
check(state.global.update and state.global.offload,'individual responses preserve reload protection and live offload')

reset(nil,flows,owned)
check(sample().error,'unreadable table inventory is not proof a table is missing')
reset(document({{rule={table='unrelated'}}}),flows,owned)
check(sample().error,'malformed table inventory is not proof of absence')
reset(inventory,nil,owned)
check(sample().error,'unreadable flowtable inventory cannot establish compatibility')
reset(inventory,document({tbl('fw4',2)}),owned)
check(sample().error,'an unrelated document cannot establish empty flowtables')
reset(document({meta,path}),flows,nil)
state=sample()
check(not state.error and not state.exists and state.global.passwall_path,'known missing main permits guarded bootstrap')
reset(inventory,flows,nil)
check(sample().error,'main present but unreadable remains a verification failure')
reset(document({meta,tbl('proxy_guard',31),path}),flows,owned)
check(sample().error,'different main handles between the two reads cannot be combined')
reset(document({meta,main,tbl('proxy_guard_path',29,'bridge')}),flows,owned)
state=sample()
check(not state.error and not state.complete,'foreign-family table cannot satisfy the path')
reset(document({main,tbl('proxy_guard_path',30)}),flows,owned)
state=sample()
check(not state.error and not state.complete,'same-name replacement invalidates policy')
reset(inventory,nil,owned)
check(worker.table_state('config').complete and not calls.group and calls.tables==1 and calls.owned==1 and not calls.flows,'a stamped permit checks the path table without an extra individual flow query')
files[repair_file]='fixture-epoch\n'
check(not worker.table_state('config').complete,'active structure-repair request invalidates a stamped grant')
files[repair_file]='previous-epoch\n'
check(worker.table_state('config').complete,'stale repair request cannot invalidate a newer epoch')
files[repair_file]=nil
reset(inventory,flows,'{')
check(worker.table_state('config').error,'unparseable private rule signature must close the grant')
reset(inventory,flows,owned)
policy.path_instance=nil;persist()
check(worker.table_state('config').complete and not calls.tables and not calls.flows,
    'a legacy permit without a native path reads only the private rules')

reset(inventory,flows,owned)
state=sample()
check(state.complete and not state.path_tracked,'legacy policy is recognized for one guarded migration')
policy.path_instance=false;persist()
reset(document({main,tbl('proxy_guard_path')}),flows,owned)
state=sample()
check(state.complete and state.path_tracked,'handle-less nft still requires a verified private table')
reset(document({main}),flows,owned)
check(not sample().complete,'handle-less storage cannot authorize a missing table')

-- The fast watcher owns short-lived permits and the bounded-hold safety valve.
-- Their elements must not look like policy damage and trigger a reinstall that
-- also changes the native path-audit epoch.
local dynamic_sets={'healthy_ifaces','service_ifaces','hold_open_ifaces','direct_hold_ifaces','heartbeat_ifaces','api_blocks'}
local all_sets={'interfaces'}
for _,name in ipairs(dynamic_sets) do all_sets[#all_sets+1]=name end
local function set_document(active)
    local rows={meta,main}
    for _,name in ipairs(all_sets) do
        local set={family='inet',table='proxy_guard',name=name,type='ifname'}
        if name==active then set.elem={{val='br-lan'}} end
        rows[#rows+1]={set=set}
    end
    return document(rows)
end
reset(inventory,flows,set_document(nil))
local dynamic_base=sample()
check(not dynamic_base.error,'dynamic-set fixture is readable')
policy={stamp='config',signature=dynamic_base.signature,instance=17,epoch='fixture-epoch',path_instance=29}
persist()
for _,name in ipairs(dynamic_sets) do
    reset(inventory,flows,set_document(name))
    state=sample()
    check(state.complete,name..' runtime elements do not invalidate the installed policy')
end
reset(inventory,flows,set_document('interfaces'))
check(not sample().complete,'a static interface-set element still invalidates the installed policy')
print('PASS '..cases..' scoped live firewall inventory assertions')
