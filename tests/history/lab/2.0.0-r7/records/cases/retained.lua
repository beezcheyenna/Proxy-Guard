assert(os.getenv('PG_HISTORY') == 'disconnected', 'isolated historical fixture required')
package.path=os.getenv('PG_SOURCE')..'/package/root/usr/lib/?.lua;'..package.path
local core=require 'proxy-guard.core'
for _,v in ipairs({{self_heal='0', self_heal_limit='0'}, {api_enabled='0',api_default_seconds='10',api_max_seconds='5'}, {api_enabled='0', diagnostics_interval='3'}, {socks_port='1e3'}, {udp_port='+53',udp_server='192.0.2.1',udp_check='1'}}) do
 local c={enabled='1',mode='guard',interfaces={'br-lan'},sources4={'192.0.2.0/24'}}
 for k,x in pairs(v) do c[k]=x end
 local ok,why=pcall(core.load_config,c); print(next(v),ok,ok and '' or why)
end
