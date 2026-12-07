package.path=(os.getenv('PG_SOURCE') or '/src')..'/package/root/usr/lib/?.lua;'..package.path
package.loaded['luci.jsonc']={}
package.loaded['proxy-guard.journal']={}
local clients=require 'proxy-guard.clients'
local worker=require 'proxy-guard.worker'
local settings=require 'proxy-guard.settings'
local n=0
local function check(v,s) assert(v,s);n=n+1 end
local reported
clients.resolve=function() return reported end
settings.cursor=function() return {foreach=function(_,_,_,visit) visit({use_nft='1',tcp_proxy_way='redirect',ipv6_tproxy='1'}) end} end
local control='generation-A'
local open=io.open
io.open=function(path,...)
    if path=='/var/run/proxy-guard/control-generation' then return {read=function() return control end,close=function() end} end
    return open(path,...)
end
local raw={enabled='1',mode='guard',passwall_watch='1',client_auto_ports='1',check_mode='public',proxy_client='passwall',interfaces={'br-lan'},
    sources4={'10.0.0.0/24'},sources6={'fd00::/64'},proxy_ports={'1070'}}
local function observe(available,key,proxy,dns,socks)
    reported={available=available,error=not available and 'client_runtime_profile_unavailable' or nil,
        client='passwall',requested='passwall',json_core='xray',binding_key=key,
        proxy_ports=proxy or {},dns_ports=dns or {},socks_port=socks}
end
local function saved(c)
    return {control_generation=control,fast_config={client_raw_stamp=c._raw_stamp},
        client={name='passwall',requested='passwall',binding_key=c._binding_key,
            proxy_ports=c.proxy_ports,dns_ports=c.dns_ports,socks_port=c.socks_port}}
end
local function has(ports,port) for _,v in ipairs(ports) do if v==port then return true end end end
observe(true,'xray-layout',{1041,1070},{11400},1070)
local shape=worker.config(raw,true)
local previous=saved(shape)
check(shape.passwall_path=='redirect-dual' and has(shape.proxy_ports,1041) and has(shape.dns_ports,11400),'real dual-stack REDIRECT bindings')
observe(false,'xray-layout')
reported.socks_auth_file='old-credentials';reported.socks_curl_file='old-curl'
local waiting=worker.config(raw,true,{previous=previous})
check(has(waiting.proxy_ports,1041) and has(waiting.dns_ports,11400),'temporary missing files retain only the installed bindings')
check(waiting._binding_key==previous.client.binding_key and not reported.available and not waiting._socks_auth_file,'no service readiness or credentials from an old node')
check(worker.policy_stamp(waiting,{})==worker.policy_stamp(shape,{}),'a node-only change needs no reinstall while waiting')
local second=worker.config(raw,true,{previous=saved(waiting)})
check(has(second.proxy_ports,1041) and not reported.available,'a second pending observation cannot become healthy')
control='generation-B'
check(not has(worker.config(raw,true,{previous=previous}).dns_ports,11400),'control generation change discards old DNS exemption')
control='generation-A';raw.socks_port='1074'
check(not has(worker.config(raw,true,{previous=previous}).proxy_ports,1041),'a changed Proxy Guard setting invalidates the old layout')
raw.socks_port=nil;observe(false,'sing-box-layout')
check(not has(worker.config(raw,true,{previous=previous}).dns_ports,11400),'component switch invalidates old binding')
observe(false,'xray-updated-listen-policy')
check(not has(worker.config(raw,true,{previous=previous}).dns_ports,11400),'changed PassWall local settings invalidate old binding')
observe(true,'xray-layout',{1044,1080},{11401},1080)
local fresh=worker.config(raw,true,{previous=previous})
check(fresh.socks_port==1080 and has(fresh.proxy_ports,1044) and not has(fresh.proxy_ports,1041),'discovered replacement listeners take immediate effect')
check(has(fresh.dns_ports,11401) and not has(fresh.dns_ports,11400),'genuine DNS port move drops earlier exemption')
check(worker.policy_stamp(fresh,{})~=worker.policy_stamp(shape,{}),'real local port changes still install new policy')
io.open=open
print('PASS '..n..' PassWall binding continuity and invalidation assertions')
