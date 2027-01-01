assert(os.getenv('PG_HISTORY') == 'disconnected', 'isolated historical fixture required')
local udp=dofile('/usr/lib/proxy-guard/udp.lua')
assert(udp.available())
local c={udp_server='9.9.9.9',udp_query='one.test',udp_port=53,udp_timeout=2,socks_port=1070}
local function uptime()
 local f=assert(io.open('/proc/uptime','r'))
 local t=tonumber(f:read('*n'))
 f:close()
 return t
end
local t=uptime()
for i=1,1400 do
 local a=uptime()
 local r=udp.probe(c)
 print(i,a,uptime(),r.code,r.milliseconds)
 io.stdout:flush()
 if a-t>220 then break end
 os.execute('sleep 0.08')
end
