-- All inputs are fixtures. No network probes or system configuration.
package.path=(os.getenv('PG_SOURCE') or '/src')..'/package/root/usr/lib/?.lua;'..package.path
local interfaces={}
package.loaded['luci.jsonc']={parse=function()return {interface=interfaces}end}
local config={enabled='1',mode='monitor',interfaces={'lan'},sources4={'192.0.2.0/24'}}
local preflight=require 'proxy-guard.preflight'
local orig_open,orig_popen=io.open,io.popen
local function file(text) return {read=function()return text end,close=function()end} end
local function listener(a,b)
    io.open=function(name)
        if name=='/proc/net/tcp' then return file(a) end
        if name=='/proc/net/tcp6' then return file(b) end
        error(name)
    end
    local report=preflight.check(config)
    io.open=orig_open
    for _,row in ipairs(report.checks) do if row.code=='socks_listener' then return row.level end end
    error('missing listener verdict')
end
local function tcp(address) return ' 0: '..address..':042E 00000000:0000 0A\n' end
assert(listener(tcp('0100007F'),'')=='ok' and listener(tcp('00000000'),'')=='ok')
assert(listener('',tcp('0000000000000000FFFF00000100007F'))=='ok')
assert(listener('',tcp(string.rep('0',32)))=='warning')
assert(listener('',tcp('00000000000000000000000001000000'))=='warning')
assert(listener(tcp('0100007F'):gsub('042E','042F'),'')=='warning')
local scope=require 'proxy-guard.scope'
io.popen=function()return file('{}')end
local c={enabled=true,mode='guard',interfaces={'lan','guest'},ipv6_protect=true,
    ipv6_scope_mode='detected',sources6={'2001:db8:1::/64'}}
interfaces[1]={device='lan',['ipv6-address']={{address='2001:db8:1::1',mask=64}}}
assert(scope.sample(c,1).state=='unavailable')
interfaces[2]={l3_device='guest'}
assert(scope.sample(c,2).state=='matching')
for _,malformed in ipairs({false,'bad',{device='guest',['ipv6-address']='bad'},
            {device='guest',['ipv6-prefix-assignment']={false}}}) do
    interfaces[2]=malformed
    assert(scope.sample(c,2).state=='unavailable')
end
interfaces[2]=nil
interfaces[1]['ipv6-address'][1].address='2001:db8:2::1'
assert(scope.sample(c,3).state=='changed')
assert(c.sources6[1]=='2001:db8:1::/64' and #c.sources6==1)
c.ipv6_scope_mode='manual';assert(not scope.sample(c,4))
io.popen=orig_popen
print('PASS loopback listener evidence and complete, partial and changed IPv6 snapshots')
