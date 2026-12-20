-- Plugin-scoped confirmed configuration transactions. The browser owns no timer.
local json=require 'luci.jsonc'
local core=require 'proxy-guard.core'
local uci=require 'uci'
local api_auth=require 'proxy-guard.api-auth'
local M={}
local dir='/etc/proxy-guard/setup'
local config_path='/etc/config/proxy_guard'
local pending_path=dir..'/pending.json'
local result_path='/var/run/proxy-guard/setup-result.json'
local function read(path,limit)
 local f=io.open(path,'r');if not f then return nil end
 local s,err=f:read((limit or 65536)+1);f:close()
 assert(not err,'setup_read_failed')
 assert(not s or #s<=(limit or 65536),'setup_file_too_large');return s or ''
end
local function decoded(path) local s=read(path,524288);if not s then return nil end;local good,v=pcall(json.parse,s);assert(good and type(v)=='table','setup_state_invalid');return v end
local function pending()
 local p=decoded(pending_path);if not p then return nil end
 local recovery=p.phase=='rollback_pending'
 assert(p.package_install==nil or type(p.package_install)=='boolean','setup_state_invalid')
 if p.package_install then assert(type(p.installer_pid)=='string' and p.installer_pid:match('^%d+$') and type(p.installer_started)=='string' and p.installer_started:match('^%d+$'),'setup_state_invalid') end
 assert(p.phase=='checking' or p.phase=='confirming' or p.phase=='committing' or recovery,'setup_state_invalid')
 assert(type(p.previous)=='string' and #p.previous>0 and #p.previous<=65536,'setup_state_invalid')
 assert(p.candidate==nil and p.phase=='checking' or type(p.candidate)=='string' and #p.candidate<=65536,'setup_state_invalid')
 assert(type(p.id)=='string' and (#p.id==36 or recovery and p.id=='recovery'),'setup_state_invalid')
 assert(type(p.owner)=='string' and (p.owner=='local' or p.owner=='unclaimed' or #p.owner==32 and p.owner:match('^%x+$')),'setup_state_invalid')
 assert(type(p.boot)=='string' and #p.boot==36,'setup_state_invalid')
 assert(type(p.generation)=='string' and #p.generation<=64 and p.generation:match('^[%w%-]+$'),'setup_state_invalid')
 if not recovery then
  assert(type(p.token)=='string' and #p.token==36,'setup_state_invalid')
  assert(type(p.deadline)=='number' and p.deadline>0 and p.deadline<1e12,'setup_state_invalid')
 end
 return p
end
local function write(path,text)
 local f=assert(io.open(path..'.new','w'),'setup_write_failed');assert(f:write(text));assert(f:close());assert(os.rename(path..'.new',path),'setup_replace_failed')
end
local function save(path,value)write(path,json.stringify(value)..'\n')end
local function up()return assert(tonumber((read('/proc/uptime',512) or ''):match('^[%d%.]+')),'setup_clock_unavailable')end
local function boot()return (read('/proc/sys/kernel/random/boot_id',128) or ''):gsub('%s','')end
local function uuid()local s=(read('/proc/sys/kernel/random/uuid',128) or ''):gsub('%s','');assert(#s==36 and s:match('^[%x%-]+$'),'setup_random_unavailable');return s end
local function run(command,limit)
 local f=io.popen(command,'r');local out=f and f:read((limit or 32768)+1) or '';local ok=f and f:close();assert(#out<=(limit or 32768),'setup_response_too_large');return out,ok
end
local function cursor_raw(path)
 local raw=require('proxy-guard.settings').proxy(path)
 assert(type(raw)=='table','setup_configuration_unreadable')
 return raw
end
local function init()
 assert(os.execute('umask 077; mkdir -p '..dir..' /var/run/proxy-guard /var/lock; chmod 700 '..dir..' /var/run/proxy-guard')==0,'setup_directory_unavailable')
end
local function monitor_running()
 local loaded,native=pcall(require,'proxy_guard_native')
 return loaded and native.version==core.VERSION and native.session(false)~=nil
end
local function current_generation()return (read('/var/run/proxy-guard/control-generation',128) or 'initial'):gsub('%s','')end
-- Only the live checking phase of this exact saved trial can defer a
-- restart. The normal setup deadline, explicit stop and rollback still win.
function M.checking_active(generation,now)
 local p=pending()
 return p and p.phase=='checking' and p.candidate~=nil and p.generation==generation and
  p.boot==boot() and p.deadline>now and p.deadline<=now+120 and
  read(config_path)==p.candidate and monitor_running() or false
end
local function request_apply(generation)
 assert(type(generation)=='string' and #generation<=64 and generation:match('^[%w%-]+$'),'setup_control_invalid')
 -- The independent watcher dispatches after this lock is released. Detached
 -- children must never inherit the transaction lock and stall confirmations.
 write('/var/run/proxy-guard/setup-apply-request',generation..'\n')
end
local function sync()
 assert(os.execute('/bin/sync')==0,'setup_sync_failed')
end
local function remove(path)
 local ok,why,code=os.remove(path)
 assert(ok or code==2,why)
end
local function complete(p,phase,reason)
 save(result_path,{ok=phase=='confirmed',phase=phase,reason=reason,at=os.time(),id=p.id})
 sync()
 remove(dir..'/trial-expected')
 remove(dir..'/trial-previous')
 remove(pending_path)
 sync()
end
local function conflict(p)
 if p then complete(p,'conflict','configuration_changed') end
 return {ok=false,phase='conflict',error='configuration_changed'}
end
local function restore(p,reason)
 local current=read(config_path)
 if current~=p.candidate and not (p.phase=='rollback_pending' and current==p.previous) then
  return conflict(p)
 end
 -- Persist the decision before replacing UCI. A reboot between the two
 -- writes can safely resume from either the trial or the restored contents.
 if p.phase~='rollback_pending' or not p.rollback_reason then
  p.phase='rollback_pending'
  p.rollback_reason=reason
  save(pending_path,p)
  sync()
 end
 local command=require('proxy-guard.worker').command
 if current~=p.previous then
  local rc=command('ucode /usr/lib/proxy-guard/setup-rollback.uc')
  if rc==3 then return conflict(p) end
  if rc==75 then return {ok=false,phase='rollback_pending',reason=reason,apply_busy=true} end
  assert(rc==0,'setup_replace_failed')
  sync()
 end
 if read(config_path)~=p.previous then return conflict(p) end
 api_auth.sync(api_auth.enabled())
 local rc=command('/usr/libexec/proxy-guard try_apply')
 if rc~=0 then
  -- A busy lock, missing ingress or failed nft transaction are all retryable
  -- here. The independent supervisor owns decisions about hung processes.
  return {ok=false,phase='rollback_pending',reason=reason,apply_busy=rc==75}
 end
 if reason~='service_stopped' then request_apply(current_generation()) end
 complete(p,'rolled_back',reason)
 return {ok=true,phase='rolled_back',reason=reason}
end
local function finish_confirmation(p)
 if read(config_path)~=p.candidate then return conflict(p) end
 api_auth.sync(api_auth.enabled())
 write(dir..'/previous',p.previous)
 write(dir..'/confirmed',p.candidate)
 complete(p,'confirmed','user_confirmed')
 return {ok=true,phase='confirmed'}
end
local function same_trial(a,b)
 if type(a)~='table' or type(b)~='table' then return false end
 for k,v in pairs(a) do
  if k:sub(1,1)~='.' then
   local w=b[k]
   if type(v)=='table' and type(w)=='table' then
    if #v~=#w then return false end
    for i,item in ipairs(v) do if item~=w[i] then return false end end
   elseif v~=w then return false end
  end
 end
 for k in pairs(b) do if k:sub(1,1)~='.' and a[k]==nil then return false end end
 return true
end
local function installer_active(p)
 if not p or not p.package_install or p.boot~=boot() then return false end
 local text=read('/proc/'..p.installer_pid..'/stat',8192)
 if not text then return false end
 local fields={};for value in (text:match('^.*%) (.*)$')or''):gmatch('%S+')do fields[#fields+1]=value end
 if fields[20]~=p.installer_started then return false end
 local command=(read('/proc/'..p.installer_pid..'/cmdline',8192)or''):match('^[^%z]+')or''
 local name=command:match('[^/]+$')
 return name=='opkg' or name=='opkg-cl' or name=='apk'
end
local function package_busy()
 if read('/var/run/proxy-guard/removing',128)~=nil then return true end
 local good,p=pcall(pending)
 return good and installer_active(p)
end
local function verification(p,c)
 if read('/var/run/proxy-guard/recovery-hold.json')~=nil or
    p.boot~=boot() or current_generation()~=p.generation or read(config_path)~=p.candidate or not monitor_running() then
  return 'unverified'
 end
 local ok,s,applied=pcall(function()return require('proxy-guard.worker').status(true)end)
 if not ok or not applied or not s or s.enabled~=true or s.mode~=c.mode or s.stale or s.phase=='error' then
  return 'unverified'
 end
 if c.mode=='monitor' and s.enforcement=='off' and s.firewall_present==false then return 'monitor' end
 if c.mode=='guard' and (s.enforcement=='allowing' or s.enforcement=='blocked') then
  return s.enforcement,s.api and s.api.scope_changed==true
 end
 return 'unverified'
end
function M.info(owner)
 local p=pending()
 local raw=cursor_raw()
 local active_enabled
 if raw.enabled=='0' then active_enabled=false elseif raw.enabled=='1' then active_enabled=true end
 local result={ok=true,active_enabled=active_enabled,wizard_complete=raw.setup_complete=='1',has_confirmed=read(dir..'/confirmed')~=nil}
 if p then
  local t={id=p.id,phase=p.phase,owned=owner~=nil and p.owner==owner,claimable=p.owner=='unclaimed' and p.phase~='rollback_pending'}
  if t.owned then
   t.token=p.token
   if p.phase=='confirming' and up()<p.deadline then
    local ok,value,changed=pcall(function()return verification(p,core.load_config(raw))end)
    t.verification=ok and value or 'unverified'
    t.api_scope_changed=ok and changed==true
   end
  end
  t.remaining_ms=math.max(0,math.floor(((p.deadline or 0)-up())*1000))
  t.remaining=math.ceil(t.remaining_ms/1000)
  result.transaction=t
 end
 result.last_result=decoded(result_path)
 -- Completion publishes its result before removing the pending record.
 -- The live verification above can also span that completion.
 if p and result.last_result and result.last_result.id==p.id then result.transaction=nil end
 return result
end
local function apply(request,observed)
 if package_busy() then return {ok=false,retry_after_install=true,error='A package operation is in progress. Try again when it finishes.'} end
 init()
 if request.raw_token and request.raw_token~='' then require('proxy-guard.raw').check('proxy_guard',request.raw_token,request.ubus_rpc_session) end
 local sid=request.ubus_rpc_session
 assert(sid==nil or type(sid)=='string' and #sid==32 and sid:match('^%x+$') and sid~=string.rep('0',32),'setup_session_invalid')
 -- Bind validation and recovery to the very same commit, including when
 -- preflight takes longer than a second user's UCI update.
 local current=observed or assert(read(config_path),'setup_configuration_unreadable')
 local raw
 if sid then
  local query=json.stringify({ubus_rpc_session=sid,config='proxy_guard',section='main'})
  local text=run('ubus -t 5 call uci get '..core.quote(query)..' 2>/dev/null')
  local data=json.parse(text);assert(type(data)=='table' and type(data.values)=='table','setup_session_configuration_unavailable');raw=data.values
 else raw=cursor_raw() end
 local c=core.load_config(raw)
 local active=pending()
 -- An explicit emergency off wins over a pending trial; old jobs cannot undo it.
 assert(not active or not c.enabled,'setup_transaction_busy')
 if c.enabled and sid then
  if request.confirm_flow~=true then return {ok=false,error='Reload this page before enabling protection.'} end
  for _,method in ipairs({'setup_confirm','setup_cancel'}) do
   local query=json.stringify({ubus_rpc_session=sid,scope='ubus',object='proxy_guard',['function']=method})
   local text=run('ubus -t 2 call session access '..core.quote(query)..' 2>/dev/null')
   local value=json.parse(text)
   if type(value)~='table' or value.access~=true then return {ok=false,error='Sign out of LuCI and sign in again to use updated permissions.'} end
  end
 end
 if c.enabled then
  local checked=require('proxy-guard.preflight').check(raw)
  assert(checked.ok,'setup_preflight_failed: '..tostring(checked.error or json.stringify(checked.checks)))
 end
 local before=read(dir..'/confirmed') or current
 if package_busy() then return {ok=false,retry_after_install=true,error='A package operation is in progress. Try again when it finishes.'} end
 local generation=current_generation()
 local p={id=uuid(),token=uuid(),owner=sid or 'local',previous=before,boot=boot(),phase='checking',deadline=up()+120,generation=generation}
 if read(config_path)~=current then return conflict(observed and p) end
 if c.enabled then
  p.requested=raw
  if not sid then p.candidate=current end
  write(dir..'/trial-previous',before)
  if p.candidate then write(dir..'/trial-expected',p.candidate) end
  save(pending_path,p)
  sync()
 end
 if sid then
  if read(config_path)~=current then return conflict(c.enabled and p) end
  local payload=json.stringify({ubus_rpc_session=sid,config='proxy_guard'})
  if os.execute('ubus -t 5 call uci commit '..core.quote(payload)..' >/dev/null 2>&1')~=0 then
   -- Leave the durable trial for recovery if a commit completed but its
   -- response or the caller was interrupted.
   error('setup_commit_failed')
  end
 end
 p.candidate=sid and assert(read(config_path),'setup_configuration_unreadable') or current
 if not api_auth.enabled() then api_auth.sync(false) end
 -- Disabling also publishes a confirmed backup. Never adopt a different
 -- commit as that backup, or discard an older trial on an uncommitted off.
 if not same_trial(raw,cursor_raw()) or read(config_path)~=p.candidate then
  return conflict((c.enabled or observed) and p)
 end
 if c.enabled then
  write(dir..'/trial-expected',p.candidate)
  p.requested=nil
  save(pending_path,p)
  sync()
 else
  api_auth.sync(api_auth.enabled())
  write(dir..'/previous',before);write(dir..'/confirmed',p.candidate)
  complete(p,'confirmed','explicit_off')
 end
 request_apply(generation)
 return {ok=true,queued=true,confirmation_required=c.enabled,transaction=c.enabled and {id=p.id,token=p.token,phase=p.phase} or nil}
end
function M.apply(request)return apply(request)end
local function restore_interrupted(p)
 local current=read(config_path)
 if p.requested and not same_trial(p.requested,cursor_raw()) then
  if current==p.previous then
   complete(p,'rolled_back','interrupted_commit')
   return {ok=true,phase='rolled_back',reason='interrupted_commit'}
  end
  return conflict(p)
 end
 -- Old journals and interrupted package upgrades do not have a draft
 -- identity. Keep their existing rollback contract.
 p.candidate=assert(current,'setup_configuration_unreadable')
 return restore(p,p.package_install and 'package_install_interrupted' or current_generation()~=p.generation and 'service_stopped' or 'interrupted_commit')
end
function M.tick(on_boot)
 init()
 local valid,p=pcall(pending)
 if not valid then
  local previous=read(dir..'/trial-previous') or read(dir..'/confirmed')
  local expected=read(dir..'/trial-expected')
  assert(previous and expected,'setup_recovery_unavailable')
  return restore({id='recovery',phase='rollback_pending',candidate=expected,previous=previous,
    owner='local',boot=boot(),generation=current_generation()},'transaction_state_invalid')
 end
 if installer_active(p) and os.getenv('PG_SETUP_PREINSTALL')~='1' then return {ok=true,phase='package_updating'} end
 if not p then
  if on_boot then
   if not read(dir..'/confirmed') then core.load_config(cursor_raw());write(dir..'/confirmed',assert(read(config_path)));assert(os.execute('/bin/sync')==0,'setup_sync_failed') end
   api_auth.sync(api_auth.enabled())
  end
  return {ok=true,phase='idle'}
 end
 if p.phase=='committing' then return finish_confirmation(p) end
 if p.candidate==nil then return restore_interrupted(p) end
 if p.phase=='rollback_pending' then return restore(p,p.rollback_reason or 'runtime_self_check_failed') end
 if on_boot or p.boot~=boot() then return restore(p,'restart_before_confirmation') end
 if read(config_path)~=p.candidate then complete(p,'conflict','configuration_changed');return {ok=false,phase='conflict'} end
 if current_generation()~=p.generation then return restore(p,'service_stopped') end
 if up()>=(p.deadline or 0) then return restore(p,p.phase=='confirming' and 'confirmation_timeout' or 'self_check_timeout') end
 if p.phase=='checking' then
  local c=core.load_config(cursor_raw())
  if verification(p,c)~='unverified' and up()<p.deadline then
   p.phase='confirming';p.deadline=up()+30;save(pending_path,p)
  end
 end
 return {ok=true,phase=p.phase}
end
function M.confirm(request,cancel)
 init();local p=assert(pending(),'setup_no_pending_transaction')
 assert(request.token==p.token and request.id==p.id,'setup_transaction_mismatch')
 local owner=request.ubus_rpc_session or 'local';assert(owner==p.owner,'setup_transaction_owner_mismatch')
 if p.phase=='committing' then return finish_confirmation(p) end
 if cancel and p.phase=='rollback_pending' then
  return {ok=true,queued=true,phase=p.phase,reason=p.rollback_reason}
 end
 local expired=p.boot~=boot() or up()>=(p.deadline or 0)
 if cancel then
  if p.candidate==nil then
   local result=restore_interrupted(p)
   if result.phase=='rollback_pending' then result.ok=true;result.queued=true end
   return result
  end
  local reason=expired and (p.phase=='confirming' and 'confirmation_timeout' or 'self_check_timeout') or 'user_cancelled'
  local result=restore(p,reason)
  if result.phase=='rollback_pending' then
   -- The cancellation is durable even if applying the restored config must wait.
   result.ok=true;result.queued=true
  end
  return result
 end
 if expired then restore(p,'confirmation_timeout');error('setup_confirmation_expired') end
 assert(p.phase=='confirming','setup_self_check_pending')
 assert(read(config_path)==p.candidate,'setup_configuration_changed')
 local c=core.load_config(cursor_raw())
 if verification(p,c)=='unverified' then
  return {ok=false,error='Protection could not be verified. Try again before the countdown ends.'}
 end
 if up()>=p.deadline then restore(p,'confirmation_timeout');error('setup_confirmation_expired') end
 assert(read(config_path)==p.candidate,'setup_configuration_changed')
 assert(current_generation()==p.generation,'setup_control_invalid')
 p.phase='committing'
 save(pending_path,p)
 sync()
 return finish_confirmation(p)
end
function M.previous()
 init();local text=assert(read(dir..'/confirmed'),'setup_no_previous_configuration')
 write(dir..'/proxy_guard',text)
 local raw=cursor_raw(dir..'/proxy_guard');os.remove(dir..'/proxy_guard')
 return {ok=true,draft=raw}
end
function M.discover(request)
 local choice=request and request.proxy_client or 'auto'
 if choice=='' then choice='auto' end
 assert(type(choice)=='string' and ({auto=true,passwall=true,passwall2=true,openclash=true,nikki=true,homeproxy=true})[choice],'setup_client_invalid')
 local text=run('ubus -t 5 call network.interface dump 2>/dev/null',65536)
 local data=json.parse(text);assert(type(data)=='table' and type(data.interface)=='table','setup_network_unavailable')
 local settings=require 'proxy-guard.settings'
 local configured=settings.cursor('network')
 local lan_networks,wan_networks={},{}
 local firewall=settings.cursor('firewall')
 if firewall then
  firewall:foreach('firewall','zone',function(zone)
   local nets=type(zone.network)=='table' and zone.network or {zone.network}
   for _,name in ipairs(nets) do
    if zone.name=='lan' then lan_networks[name]=true end
    if zone.name=='wan' or (zone.masq=='1' or zone.masq6=='1') and zone.name~='lan' and name~='lan' then
     wan_networks[name]=true
    end
   end
  end)
 end
 local function default_route(item)
  for _,route in ipairs(item.route or {}) do
   if (route.target=='0.0.0.0' or route.target=='::') and tonumber(route.mask)==0 and
      (route.type==nil or route.type=='unicast') then return true end
  end
  return false
 end
 local function network4(address,mask)
  if not core.cidr(address..'/'..mask,4) then return nil end
  local number=0;for part in address:gmatch('%d+') do number=number*256+tonumber(part) end
  number=math.floor(number/2^(32-mask))*2^(32-mask)
  local parts={};for i=4,1,-1 do parts[i]=tostring(number%256);number=math.floor(number/256) end
  return table.concat(parts,'.')..'/'..mask
 end
 local by_device={}
 local function add_network(row,cidr,family)
  if not core.cidr(cidr,family) then return end
  local list=row['sources'..family]
  for _,saved in ipairs(list) do
   if core.covers_network(saved,cidr,family) and core.covers_network(cidr,saved,family) then return end
  end
  list[#list+1]=cidr;row['local'..family][#list]=cidr
 end
 for _,item in ipairs(data.interface) do
  local name=item.interface;local device=item.l3_device or item.device
  local proto=type(name)=='string' and configured and configured:get('network',name,'proto') or item.proto
  local trusted=name=='lan' or lan_networks[name]==true
  if type(name)=='string' and not wan_networks[name] and
      (trusted or proto~='dhcp' and proto~='dhcpv6' and proto~='pppoe' and not default_route(item)) and
      type(device)=='string' and #device<=15 and device:match('^[%w_%.%-]+$') and device~='lo' and
      proto~='wireguard' and proto~='none' and not read('/sys/class/net/'..device..'/brport/port_no',64) then
   local row=by_device[device] or {name=name,device=device,up=false,recommended=false,sources4={},sources6={},local4={},local6={}}
   if name=='lan' or row.name~='lan' and trusted and not row.recommended then row.name=name end
   row.up=row.up or item.up==true;row.recommended=row.recommended or trusted
   for _,a in ipairs(item['ipv4-address'] or {}) do
    local m=tonumber(a.mask);if type(a.address)=='string' and m and m>=1 and m<=32 and a.address~='127.0.0.1' then
     add_network(row,network4(a.address,m),4)
    end
   end
   for _,a in ipairs(item['ipv6-address'] or {}) do
    local m=tonumber(a.mask);if type(a.address)=='string' and m and m>=1 and m<=128 and not core.covers_network('fe80::/10',a.address,6) then
     add_network(row,a.address..'/'..m,6)
    end
   end
   for _,a in ipairs(item['ipv6-prefix-assignment'] or {}) do
    local m=tonumber(a.mask);if type(a.address)=='string' and m and m>=1 and m<=128 then
     add_network(row,a.address..'/'..m,6)
    end
   end
   by_device[device]=row
  end
 end
 local candidates={}
 for _,row in pairs(by_device) do
  if #row.sources4+#row.sources6>0 then candidates[#candidates+1]=row end
 end
 table.sort(candidates,function(a,b)return a.device<b.device end)
 local profile=require('proxy-guard.clients').resolve(choice)
 return {ok=true,defaults=cursor_raw('/usr/share/proxy-guard/defaults/proxy_guard'),interfaces=candidates,client={available=profile.available,client=profile.client,error=profile.error,socks_port=profile.socks_port,proxy_ports=profile.proxy_ports,dns_ports=profile.dns_ports},read_only=true}
end
-- Covers LuCI's global UCI Apply and explicit CLI commits as well as our page.
function M.observe()
 if package_busy() then return {ok=true,phase='package_updating'} end
 init()
 if read(pending_path,524288) then return {ok=true,phase='pending'} end
 local baseline=read(dir..'/confirmed')
 local observed=assert(read(config_path),'setup_configuration_unreadable')
 if not baseline or observed==baseline then return {ok=true,phase='idle'} end
 if not api_auth.enabled() then api_auth.sync(false) end
 local good,result=pcall(apply,{},observed)
 if not good then
  return restore({id=uuid(),candidate=observed,previous=baseline,owner='unclaimed',boot=boot(),generation=current_generation()},'external_self_check_failed')
 end
 if result.confirmation_required then
  local p=assert(pending());p.owner='unclaimed';save(pending_path,p)
 end
 return result
end
function M.claim(request)
 init()
 local p=assert(pending(),'setup_no_pending_transaction')
 local sid=request.ubus_rpc_session
 assert(sid==nil or type(sid)=='string' and #sid==32 and sid:match('^%x+$') and sid~=string.rep('0',32),'setup_session_invalid')
 assert(p.owner=='unclaimed','setup_transaction_owner_mismatch')
 assert(p.boot==boot() and up()<p.deadline,'setup_confirmation_expired')
 p.owner=sid or 'local';p.token=uuid();save(pending_path,p)
 return M.info(p.owner)
end
function M.installed()
 init()
 local p=pending()
 assert(not p or p.package_install==true,'setup_transaction_busy')
 core.load_config(cursor_raw())
 api_auth.sync(api_auth.enabled())
 write(dir..'/confirmed',assert(read(config_path),'setup_configuration_unreadable'))
 complete(p or {id=uuid()},'confirmed','package_installed')
 return {ok=true,phase='installed'}
end
return M

