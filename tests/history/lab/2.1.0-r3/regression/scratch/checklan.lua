assert(os.getenv('PG_HISTORY') == 'disconnected', 'isolated historical fixture required')
local original=io.write
local tests=0
for _,p in ipairs{'/status','/diagnostics','/block','/cancel'}do
 for _,mode in ipairs{'off','denied','on'} do
 for _,scope in ipairs{'nonlan','indirect','missing','local','local6','lan'} do
    local calls,out=0,''
    local ok=(scope=='local' or scope=='local6' or scope=='lan')
    local env={HTTPS='on',REQUEST_METHOD=(p=='/status' or p=='/diagnostics') and 'GET' or 'POST',PATH_INFO=p,
               REMOTE_ADDR=scope=='local' and '127.0.0.1' or scope=='local6' and '::1' or '192.0.2.5'}
    local modules=package.loaded
    modules['luci.jsonc']={stringify=function(o)return o.error or 'none'end,parse=function()return {interface={}}end}
    modules['proxy-guard.api-auth']={enabled=function()calls=calls+1 return mode~='off'end,
       bearer=function()calls=calls+1 end,matches=function()calls=calls+1 return mode=='on'end}
    modules['proxy-guard.core']={cidr=function()return true end,quote=function(x)return x end}
    modules['proxy-guard.worker']={command=function(cmd)
       if cmd:match('ubus')then return 0,'{}'end
       if scope=='missing'then return 1,''end
       return 0,scope=='indirect'and '192.0.2.5 via gateway dev lan0' or '192.0.2.5 dev '..(scope=='lan'and 'lan0' or 'wan0')
    end}
    modules['proxy-guard.settings']={cursor=function()return {foreach=function(a,b,c,cb)cb({name='lan',device='lan0'})end}end}
    modules['proxy-guard.extensions']={api_config=function()return {}end,api_log=function()end,api_status=function()return{ok=true}end}
    os.getenv=function(k)return env[k]end
    io.write=function(...)for i=1,select('#',...)do out=out..tostring((select(i,...)))end end
    dofile('src/package/root/usr/lib/proxy-guard/http-api.lua')
    if not ok then assert(calls==0 and out:find('403 Forbidden') and out:find('lan_required') and not out:find('WWW-Authenticate',1,true),out)
    elseif mode=='off' then assert(calls==1 and out:find('api_disabled'),out)
    elseif mode=='denied' then assert(calls==3 and out:find('401 Unauthorized') and out:find('WWW-Authenticate',1,true),out)
    else assert(calls==4,out)end
    tests=tests+1
 end end
end
original('PASS Lua API LAN/auth order, 4 endpoints, 3 modes, 6 route fixtures = ',tests,'\n')
