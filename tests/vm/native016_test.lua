package.path=(os.getenv('PG_SOURCE') or '/src')..'/package/root/usr/lib/?.lua;'..package.path
local core=require 'proxy-guard.core'
local n=0
local function check(ok,name) assert(ok,name);n=n+1 end
local trace='https://www.cloudflare.com/cdn-cgi/trace'
check(core.config({check_mode="web"}).targets[1].url=='https://www.gstatic.com/generate_204','Google default')
check(core.config({check_mode="web"}).targets[2].url=='https://connectivity-check.ubuntu.com/' and core.config({check_mode="web"}).targets[2].code==204,'default recurring targets do not perform extra IP lookup')
check(core.config().exit_url=='https://api.ipify.org/','reuse ipify for exit')
for _,url in ipairs({trace,trace..'?x=1','https://fixture.test/cdn-cgi/trace'}) do check(core.is_trace_url(url),url) end
for _,url in ipairs({trace..'evil',trace..'/other',trace..'#frag','http://www.cloudflare.com/cdn-cgi/trace','https://foo.test/?/cdn-cgi/trace'}) do check(not core.is_trace_url(url),'reject false trace '..url) end
local a=core.trace('ip=203.0.113.7\ncolo=NRT\nhttp=http/2\ntls=TLSv1.3\n')
check(a and a.ip=='203.0.113.7' and a.colo=='NRT','valid trace')
check(core.trace('ip=203.0.113.7\r\ncolo=SJC\r\n').colo=='SJC','CRLF and colo changes')
check(core.trace('ip=2001:db8::7\ncolo=NRT\n').ip=='2001:db8::7','IPv6 is reported and compared honestly')
for _,body in ipairs({'','<html>ok</html>','203.0.113.7','ip=203.0.113.7\n','colo=NRT\n','ip=256.1.2.3\ncolo=NRT',
 'ip=203.0.113.7/32\ncolo=NRT','ip=203.0.113.7\nip=203.0.113.7\ncolo=NRT',
 'ip=203.0.113.7\ncolo=NRT\ncolo=SJC','ip=203.0.113.7\ncolo=nrt','ip=203.0.113.7\ncolo=NRT\rjunk',
 'ip=203.0.113.7\ncolo=NRT\0','ip=203.0.113.7\ncolo=NRT\nuag='..string.rep('x',4096)}) do
 check(core.trace(body)==nil,'invalid/truncated trace')
end
check(core.exit_response('https://custom.test/',' 203.0.113.7\n').ip=='203.0.113.7','legacy plain IP')
check(core.exit_response(trace,'ip=203.0.113.7\ncolo=NRT').ip=='203.0.113.7','exit trace parser')
check(not core.exit_response('https://custom.test/','ip=203.0.113.7\ncolo=NRT'),'plain endpoint does not guess format')
local c=core.config({enabled='1',mode='guard',expected_exit4='203.0.113.7',passwall_watch='1'})
local d={['br-lan']={pending=true}}
local b=core.bootstrap(c,d)
check(b:find('add table inet proxy_guard',1,true)~=nil,'native table')
check(not b:find('delete table',1,true),'no destructive replacement on reload')
for _,name in ipairs({'healthy_ifaces','service_ifaces','healthy_times'}) do
 check(not b:find('flush set inet proxy_guard '..name,1,true),'preserve '..name)
 check(not b:find('add element inet proxy_guard '..name,1,true),'never extend '..name)
end
local before=assert(b:match('add rule inet proxy_guard prerouting (.-)add rule inet proxy_guard dns_requests '))
local dns=assert(b:match('add rule inet proxy_guard dns_requests (.-)add rule inet proxy_guard dns_prerouting '))
local after=assert(b:match('add rule inet proxy_guard dns_prerouting (.-)add rule inet proxy_guard forward '))
check(before:find('meta l4proto { tcp, udp } th dport 53 return',1,true)==1,'DNS goes to post-DNAT validation')
check(after:find('meta l4proto { tcp, udp } th dport 53 goto dns_requests',1,true)==1,'DNS without an original tuple is checked')
for _,proto in ipairs({'tcp','udp'}) do
 check(after:find('meta l4proto '..proto..' ct direction original ct original proto-dst 53 goto dns_requests',1,true)~=nil,'retain original '..proto..' DNS port')
end
check(not after:find('@sources',1,true),'only DNS packets enter the second source lookup')
for _,family in ipairs({'4','6'}) do
 local ingress=assert(before:match('([^\n]* saddr @sources'..family..') jump guard'..family))
 ingress=ingress:match('(iifname .*)')
 check(dns:find(ingress..' jump dns'..family,1,true)~=nil,'DNS and guard share ingress scope IPv'..family)
end
check(b:find('flush chain inet proxy_guard dns_requests',1,true)<b:find('delete set inet proxy_guard sources4',1,true),'release DNS references before replacing scope')
local path=require 'proxy-guard.passwall-path'
c.passwall_path='dual'
local scope=path.scope(c,d,false)
c.passwall_path=nil
for table_name,script in pairs({proxy_guard=b,proxy_guard_path=scope}) do
 local unbind=assert(script:find('flush chain inet '..table_name..' forward',1,true))
 local bind=assert(script:find('add rule inet '..table_name..' forward',1,true))
 for _,name in ipairs({'sources4','local4','sources6','local6'}) do
  local obj='set inet '..table_name..' '..name
  local first=assert(script:find('add '..obj,1,true))
  local swap=assert(script:find('delete '..obj,1,true))
  local second=assert(script:find('add '..obj,swap,true))
  check(unbind<first and first<swap and swap<second and second<bind,'replace '..obj..' before binding')
  check(not script:find('flush '..obj,1,true),'do not mutate a live address interval')
 end
end
check(not scope:find('flush chain inet proxy_guard_path split',1,true),'ordinary reload preserves live path decisions')
check(b:find('meta pkttype host',1,true)~=nil,'early name based host scope')
check(b:find('priority %-310')~=nil,'early hook')
check(not b:find('"21:59:55"',1,true),'numeric UTC time')
local fallback=core.rules(c,{['br-lan']={kind=1,mac='02:00:00:00:00:01',bridge_filter_mac='02:00:00:00:00:01'}})
check(fallback:find('ether daddr 02:00:00:00:00:01',1,true)~=nil,'incompatible bridge filtering uses safe MAC scope')
check(fallback:find('ether daddr != 02:00:00:00:00:01 return',1,true)~=nil,'bridge transit remains preserved')
check(not fallback:find('meta pkttype host',1,true),'rewritten packet type never scopes bridge filtering')
local routed=b:match('(add rule inet proxy_guard forward .-)add rule inet proxy_guard output ')
local transit=routed:find('meta pkttype != host return',1,true)
local v4=routed:find('iifname "br-lan" ip saddr 192.0.2.0/24 ip daddr != { ',1,true)
local v6=routed:find('iifname "br-lan" ip6 daddr != { ',1,true)
local replies=routed:find('oifname @interfaces',1,true)
check(transit<v4 and v4<v6 and v6<replies,'routed backstop runs between bridge transit and return traffic checks')
for line in routed:gmatch('[^\n]+') do
 if line:find(' daddr != ',1,true) then
  check(not line:find('@',1,true) and line:match(' jump decision$'),'routed check has independent scope and shared permission')
 end
end
check(routed:find('169.254.0.0/16',1,true) and routed:find('ff00::/8',1,true),'preserve implicit local destinations')
local ranges=core.config({enabled='1',mode='guard',expected_exit4='203.0.113.7',interfaces={'br-lan','guest'},
 sources4={'10.1.2.3','10.1.0.0/16','10.1.1.1/16','10.2.1.2'},ipv6_protect='0',local4={'169.254.1.2','10.0.0.0/8'}})
local multi=core.bootstrap(ranges,{['br-lan']={pending=true},guest={pending=true}})
local line=multi:match('add rule inet proxy_guard forward (iifname [^\n]+ daddr != [^\n]+)')
check(line:find('iifname { "br-lan", "guest" } ip saddr { 10.1.0.0/16, 10.2.1.2 }',1,true),'keep scopes without overlaps or duplicates')
check(not line:find('169.254.1.2',1,true) and line:find('10.0.0.0/8',1,true),'merge implicit destination overlaps')
check(not multi:match('add rule inet proxy_guard forward [^\n]*ip6 daddr != '),'no IPv6 backstop when disabled')
print('PASS '..n..' trace and native policy assertions')
