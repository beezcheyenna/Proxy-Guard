assert(os.getenv('PG_HISTORY') == 'disconnected', 'isolated historical fixture required')
package.path=(os.getenv('PG_SOURCE') or '/src')..'/package/root/usr/lib/?.lua;'..package.path
local core=require 'proxy-guard.core'
local n=0
local function check(ok,name) assert(ok,name); n=n+1 end
local function invalid(raw) return not pcall(core.config,raw) end
check(not core.config().enabled,'disabled by default')
check(core.config().resource_monitor==false,'resource sampling is disabled by default')
check(core.config({resource_monitor='1'}).resource_monitor and core.config({resource_monitor=true}).resource_monitor,
    'an explicit opt-in enables resource sampling')
check(core.config({exit_check='1',expected_exit4='203.0.113.7',exit_provider='text',exit_url='https://api.ipify.org'}).exit_host=='api.ipify.org','bare HTTPS origin is a valid exit URL')
check(core.config({exit_check='1',expected_exit4='203.0.113.7',exit_provider='text',exit_fallback_url='https://4.ident.me'}).exit_fallback_host=='4.ident.me','bare HTTPS origin is a valid fallback URL')
check(core.config({check_mode='web',targets={'https://one.test?health=1|204','https://two.test#health|204'}}).targets[1].host=='one.test','HTTPS origin query and fragment do not become part of the authority')
for _,url in ipairs({'https://user:secret@example.com','https://example.com:443','https://203.0.113.7','https://example.com%2f.evil.test','https://example.com..','https://example.com\n'}) do
 check(invalid({exit_check='1',expected_exit4='203.0.113.7',exit_provider='text',exit_url=url}),'bare-origin validation still rejects unsafe or invalid authority')
end

check(core.config().expected_exit4=='','no personal exit fallback')
check(not core.config({enabled='1',mode='guard',expected_exit4=''}).exit_check,'protection can run with optional exit verification off')
check(invalid({enabled='1',mode='guard',exit_check='1',expected_exit4=''}),'enabled exit verification requires an actual exit address')
check(not core.config({expected_exit4='203.0.113.7'}).exit_check,'expected IPv4 alone cannot enable verification')
check(not core.config({exit_check='0',expected_exit4='203.0.113.7'}).exit_check,'explicit off wins over retained expected address')
check(core.config().mode=='monitor','monitor default')
local quick=core.config({public_hb_interval='4',public_hb_timeout='1'})
check(quick.heartbeat_commit_reserve>=6 and quick.heartbeat_lease>=quick.public_hb_interval+
    quick.public_hb_timeout+quick.heartbeat_recheck_budget+quick.heartbeat_commit_reserve+1,
    'official lease budgets detection and retry without consuming time reserved for commit')
check(quick.heartbeat_recheck_budget==1 and
    core.config({public_hb_timeout='3'}).heartbeat_recheck_budget==3 and
    core.config({public_hb_timeout='15'}).heartbeat_recheck_budget==3,
    'one quick SOCKS recheck honors a lower configured request timeout and stays bounded')
check(not core.config().schedule_enabled,'fresh installation leaves scheduled blocking off')
check(core.config().schedule_utc_offset=='+00:00' and core.config().schedule_offset_seconds==0,'fresh schedules default to UTC zero')
check(core.config({schedule_utc_offset='+08:00'}).schedule_offset_seconds==28800,'explicit saved UTC plus eight remains unchanged')
check(core.config().schedule_start=='' and core.config().schedule_end=='' and core.config().schedule_repeat=='','fresh schedules have no time or repeat preset')
check(not core.schedule(core.config(),1792108800).active,'blank disabled schedule can be displayed')
check(invalid({enabled='1',mode='guard',schedule_enabled='1'}),'enabling an empty schedule is rejected')
check(invalid({schedule_enabled='1',schedule_start='06:00:00'}),'enabling a partial schedule is rejected')
check(invalid({schedule_enabled='1',schedule_start='06:00:00',schedule_end='06:01:00',schedule_repeat=''}),'enabled schedule requires a repeat pattern')
local retained=core.config({schedule_enabled='1',schedule_start='04:20:00',schedule_end='04:25:00'})
check(retained.schedule_start=='04:20:00' and retained.schedule_end=='04:25:00' and retained.schedule_repeat=='daily','legacy explicit schedules retain daily behavior without injecting new times')
check(not core.config({schedule_start='',schedule_end='',schedule_repeat=''}).schedule_enabled,'cleared disabled schedule remains valid')
check(core.cidr('192.0.2.2/32',4),'v4 CIDR')
check(not core.cidr('192.0.02.2',4),'no ambiguous octal')
check(not core.cidr('256.1.1.1',4),'invalid v4')
for _,s in ipairs({'::','::1','fe80::1/64','2001:db8:1:2:3:4:5:6/128'}) do check(core.cidr(s,6),s) end
for _,s in ipairs({'1::2::3',':1:2:3:4:5:6:7','1:2:3:4:5:6:7:',':1::2','1::2:','::/129'}) do check(not core.cidr(s,6),s) end
check(invalid({local4={'0.0.0.0/0'}}),'no internet exemption v4')
check(invalid({local6={'::/0'}}),'no internet exemption v6')
check(invalid({local4={'0.0.0.0/00'}}),'no leading-zero exemption v4')
check(invalid({local6={'::/00'}}),'no leading-zero exemption v6')
check(invalid({interfaces={'br-lan;id'}}),'interface injection')
check(invalid({socks_port='1070; id'}),'port injection')
check(invalid({dns_ports={'1070'}}),'DNS cannot exempt a proxy port')
check(invalid({dns_ports={}}),'DNS ports cannot be empty')
check(invalid({dns_ports={'53;id'}}),'DNS port injection')
check(core.config({dns_ports={'53','1053'}}).dns_ports[2]==1053,'alternate DNS port')
check(invalid({timeout=0}),'bounded timeout')
check(core.config().proxy_client=='auto','new installations can discover one supported client')
check(core.config({passwall_watch='1'}).proxy_client=='passwall','legacy enabled monitoring preserves PassWall selection')
check(core.config({passwall_watch='1',proxy_client='auto'}).proxy_client=='auto','explicit automatic selection is preserved')
check(invalid({proxy_client='openclash;id'}),'client command injection is rejected')
check(not core.config().passwall_watch,'upgrades do not silently enable PassWall monitoring')
check(not core.config().passwall_log_watch,'upgrades do not silently enable log monitoring')
check(core.config().passwall_log_interval==1,'default log interval is one second')
check(core.config({passwall_log_interval='10'}).passwall_log_interval==10,'custom bounded log interval')
check(invalid({passwall_log_interval=0}),'zero log interval is invalid')
check(invalid({passwall_log_interval=11}),'log polling cannot exceed ten seconds')
check(invalid({passwall_log_interval='1;id'}),'log interval injection rejected')
check(invalid({passwall_log_watch='yes;id'}),'log flag injection rejected')
check(not core.config().boot_guard,'upgrades do not silently enable boot protection')
check(invalid({boot_guard='1;id'}),'reject malformed boot protection switch')
check(core.config().fast_wait_enabled and core.config().fast_wait_seconds==15,'default delay switch and duration')
check(core.config().fast_stable_enabled and core.config().fast_stable_seconds==60,'default stability switch and duration')
check(not core.config({fast_wait_enabled='0',fast_stable_enabled='0'}).fast_wait_enabled,'delay can be disabled')
check(not core.config({fast_wait_enabled='0',fast_stable_enabled='0'}).fast_stable_enabled,'stability can be disabled')
check(invalid({fast_wait_seconds=0}),'reject zero wait duration; use explicit switch')
check(invalid({fast_stable_seconds=3601}),'bounded stable duration')
check(invalid({fast_wait_seconds='15;id'}),'reject wait command injection')
check(invalid({passwall_watch='broken'}),'reject malformed watch switch')
check(invalid({fast_stable_enabled='broken'}),'reject malformed stability switch')
check(invalid({exit_check='1',expected_exit4='203.0.113.7/32'}),'exit is IP not CIDR')
check(invalid({check_mode='web',targets={'http://x.test/|204','https://y.test/|204'}}),'HTTPS mandatory')
check(invalid({check_mode='web',targets={'https://u:p@x.test/|204','https://y.test/|204'}}),'no credentials')
check(invalid({check_mode='web',targets={'https://x.test/|302','https://y.test/|204'}}),'no redirect success')
check(invalid({check_mode='web',targets={'https://x.test/|204'}}),'two independent targets required')
check(#core.config({sources6={}}).sources6==0,'empty IPv6 stays empty')
check(core.quote("a'b") == "'a'\\''b'",'shell quote')
local loaded={expected_exit4='203.0.113.7',enabled='1',mode='guard',interfaces={'br-lan'},sources4={'192.0.2.0/24'},
    sources6={},local4={},local6={},proxy_ports={},targets={'https://one.test/|204','https://two.test/|204'}}
check(core.load_config(loaded).enabled,'persisted enabled configuration is accepted')
do
    local draft={}
    for k,v in pairs(loaded) do draft[k]=v end
    draft.schedule_enabled='0'; draft.schedule_start='10:10:10'; draft.schedule_end='10:10:10'
    draft.udp_check='0'; draft.udp_server='192.0.2.1'; draft.udp_port='0'
    local inactive=core.load_config(draft)
    check(inactive.enabled and not inactive.schedule_enabled and not inactive.udp_check,'ignore hidden invalid drafts')
    check(draft.udp_port=='0' and draft.schedule_end=='10:10:10','preserve saved draft values')
    draft.udp_check='1'
    check(not pcall(core.load_config,draft),'reject zero when UDP is enabled again')
    for _,port in ipairs({'1','65535'}) do
        draft.udp_port=port; draft.socks_port=port
        check(core.load_config(draft).udp_port==tonumber(port),'accept port boundary '..port)
    end
    draft.schedule_enabled='1'
    check(not pcall(core.load_config,draft),'reject the equal times again when re-enabled')
    draft.schedule_end='10:11:10'
    check(core.load_config(draft).schedule_duration==60,'corrected settings are used')
    draft.socks_port='0'
    check(not pcall(core.load_config,draft),'zero SOCKS port remains invalid')
end
do
    local draft={}
    for k,v in pairs(loaded) do draft[k]=v end
    draft.udp_check='1'; draft.udp_server='192.0.2.1'
    for _,field in ipairs({'udp_port','socks_port','proxy_ports','dns_ports'}) do
        for _,bad in ipairs({'1e3','+80',' 80','80.0','0x50','65536','-1'}) do
            draft[field]=field:match('ports$') and {bad} or bad
            check(not pcall(core.load_config,draft),field..' rejects '..bad)
        end
        draft[field]=loaded[field]
    end
    draft.self_heal='0'; draft.self_heal_limit='0'; draft.self_heal_window='1200'
    draft.api_enabled='0'; draft.api_default_seconds='20'; draft.api_max_seconds='10'; draft.diagnostics_interval='1'
    check(core.load_config(draft).self_heal_window==1200 and draft.api_max_seconds=='10','ignore inactive drafts without losing history or edits')
    draft.self_heal='1'
    check(not pcall(core.load_config,draft),'active self-healing limits checked')
    draft.self_heal_limit='1'; draft.api_enabled='1'
    check(not pcall(core.load_config,draft),'active diagnostics interval checked')
    draft.diagnostics_interval='60'
    check(not pcall(core.load_config,draft),'active API duration checked')
    local host=string.rep(string.rep('a',63)..'.',3)..string.rep('b',61)
    draft.check_mode='web'; draft.targets={'https://'..host..'/|204','https://two.test/|204'}
    draft.api_max_seconds='40'
    check(core.load_config(draft).enabled,'253-byte host accepted')
    draft.targets[1]='https://'..host..'x/|204'
    check(not pcall(core.load_config,draft),'254-byte host rejected before native probe')
end
for _,value in ipairs({'corrupt','true','','2',false,{}}) do
    loaded.enabled=value
    check(not pcall(core.load_config,loaded),'invalid activation is not interpreted as off')
end
loaded.enabled=nil
check(not pcall(core.load_config,loaded),'missing activation is not interpreted as off')
loaded.enabled='1'; loaded.mode=nil
check(not pcall(core.load_config,loaded),'missing mode is not interpreted as monitor')
loaded.mode='guard'; loaded['.type']='other'
check(not pcall(core.load_config,loaded),'incorrect section type is rejected')
check(not core.load_config({enabled='0',mode='corrupt',schedule_start='invalid'}).enabled,
    'explicit emergency off remains possible with other invalid fields')
check(not pcall(core.load_config,nil),'missing configuration is a fault')
local c=core.config({check_mode='web',expected_exit4='203.0.113.7',enabled='1',mode='guard',startup_grace=150,schedule_enabled='1',schedule_start='05:59:55',schedule_end='06:01:00',schedule_repeat='daily',schedule_utc_offset='+08:00'})
local s=core.initial(c,10)
check(s.blocked and s.next_probe==150,'boot starts blocked')
check(core.initial(c,200).next_probe==200,'no repeated boot delay')
local boot=core.config({expected_exit4='203.0.113.7',enabled='1',mode='guard',startup_grace=150,passwall_watch='1',boot_guard='1'})
check(core.initial(boot,10).blocked and core.initial(boot,10).next_probe==10,'boot qualification replaces fixed 150 second wait without opening the gate')
check(core.startup_deadline(boot)==0,'boot readiness determines probe start')
boot.passwall_watch=false
check(core.startup_deadline(boot)==150,'disabled fast protection keeps original startup wait')
s=core.step(c,s,true,150); check(s.blocked and s.phase=='recovering','first success held')
s=core.step(c,s,true,160); check(not s.blocked and s.phase=='healthy','second success permits')
s=core.step(c,s,false,170); check(not s.blocked and s.phase=='suspect','first failure tolerated')
s=core.step(c,s,false,180); check(not s.blocked,'second failure tolerated')
s=core.step(c,s,false,190); check(s.blocked,'third failure blocks')
s=core.step(c,s,true,200); check(s.blocked,'first recovery held')
s=core.step(c,s,false,210); check(s.blocked and s.successes==0,'failed recovery resets')
s=core.step(c,s,true,220); s=core.step(c,s,true,230)
check(not s.blocked,'confirmed recovery')
c.mode='monitor'; s=core.initial(c,200)
for i=1,5 do s=core.step(c,s,false,200+i) end
check(not s.blocked and s.phase=='down','monitor never blocks')
check(not pcall(core.rules,c),'monitor cannot create rules')
c.mode='guard'
local rules=core.rules(c,{['br-lan']={mac='02:00:00:00:00:02'}})
check(rules:find('priority %-310')~=nil,'before conntrack/TPROXY')
check(not rules:find('masquerade') and not rules:find('snat'),'no NAT changes')
check(not rules:find('flush ruleset'),'never flush global firewall')
check(core.lease(c,false)=='flush set inet proxy_guard healthy_ifaces\nflush set inet proxy_guard healthy_times\n','block only own permit sets')
-- Observe policy selection here. net_loopback.py and native_tls_policy.py
-- additionally check the real SOCKS wire, deadlines and certificate failures.
local net=require 'proxy-guard.native-net'
local previous=package.loaded.proxy_guard_native
local probe
package.loaded.proxy_guard_native={https_batch=function(urls,options)
    probe={urls=urls,options=options}
end}
net.https(c,{c.targets[1].url})
check(probe.options.socks_port==1070 and probe.urls[1]==c.targets[1].url,'domain sent to the local SOCKS transport')
check(not probe.options.noproxy and not probe.options.insecure,'no proxy or TLS bypass')
check(not probe.options.official,'ordinary probes select TLS 1.2 or newer')
net.https(c,{c.public_hb_url},c.public_hb_timeout,true)
check(probe.options.official==true and #probe.urls==1 and probe.urls[1]==c.public_hb_url and not probe.options.nonce,
    'official heartbeat selects the strict hybrid TLS policy')
net.https(c,{c.public_diag_url},c.public_hb_timeout,true,'test-nonce')
check(probe.options.official==true and #probe.urls==1 and probe.urls[1]==c.public_diag_url and probe.options.nonce=='test-nonce',
    'official diagnostics select the same strict hybrid TLS policy with a nonce')
net.https({timeout=1,socks_port=1070},{c.targets[1].url})
check(not probe.options.official and not probe.options.nonce,'subsequent third-party requests keep the compatible TLS policy')
check(probe.options.timeout_ms==1000,'one-second budget passes unchanged to the native transfer')
package.loaded.proxy_guard_native=previous

check(c.lease_seconds>=c.interval+c.timeout*#c.targets+15,'lease covers full probe budget')
local delayed={applied_expires=150,next_probe=150-c.probe_budget-7,last_probe_ok=true}
check(core.probe_wake(c,delayed,100)==delayed.next_probe-1,'a late web round wakes with a full budget and commit reserve')
delayed.next_probe=101
check(core.probe_wake(c,delayed,100)==101,'normal cadence remains earlier than the deadline')
delayed.last_probe_ok=false;delayed.next_probe=145
check(core.probe_wake(c,delayed,100)==145,'failed result keeps the normal cadence')
check(c.schedule_enabled and c.schedule_start=='05:59:55' and c.schedule_end=='06:01:00','explicitly enabled maintenance timing')
check(c.schedule_duration==65,'imported window lasts 65 seconds')
for _,value in ipairs({'24:00:00','05:60:00','05:59:60','5:59:55','05:59','05:59:55;id'}) do
    check(invalid({schedule_start=value}),'reject invalid schedule '..value)
end
check(invalid({schedule_start='06:00:00',schedule_end='06:00:00'}),'no ambiguous all-day window')
check(invalid({schedule_enabled='yes;id'}),'schedule flag injection')
local midnight=1792108800-28800 -- 2026-10-16 00:00 Beijing, independent of TZ.
local first=midnight+21595
local finish=midnight+21660
check(not core.schedule(c,first-1).active,'before start is outside')
check(core.schedule(c,first).active,'start is inclusive')
check(core.schedule(c,finish-1).active,'last second is inside')
check(not core.schedule(c,finish).active,'end is exclusive')
check(core.schedule(c,finish).next_start==first+86400,'next window is next day')
check(not core.schedule(c,100).clock_valid,'invalid system clock flagged')
local permit,allowed=core.lease(c,true,first-3)
check(allowed and permit:find(string.format('%.0f-%.0f',first-3,first),1,true),'permit cannot span next window')
local slot={first=first-3,last=first}
local renewal,renewed=core.lease(c,true,first-2,{slot=slot,seconds=12})
check(renewed and not renewal:find('healthy_times',1,true),'steady renewal leaves the active realtime interval intact')
check(renewal:find('timeout 12s',1,true)~=nil,'kernel receives the remaining original proof lifetime')
local early,early_allowed,early_slot=core.lease(c,true,finish-2,{prearm=true,seconds=15})
check(early_allowed and early_slot.first==finish and early_slot.last==first+86400,
    'verified preflight cannot open before the calendar window ends')
check(core.covers_network('2001:db8:1::/64','2001:db8:0001:0::7/64',6),'scope matching normalizes IPv6 subnet host bits')
check(not core.covers_network('2001:db8:1::/64','2001:db8:2::/64',6),'a renumbered IPv6 prefix is reported')
local closed,allowed_in_window=core.lease(c,true,first)
check(not allowed_in_window and not closed:find('add element',1,true),'no permit during window')
local invalid_clock,allowed_without_clock=core.lease(c,true,100)
check(not allowed_without_clock and not invalid_clock:find('add element',1,true),'no permit with invalid clock')
check(rules:find('meta hour >= "21:59:55" meta hour < "22:01:00"',1,true),'Beijing schedule encoded as UTC')
check(rules:find('meta time @healthy_times return',1,true),'absolute realtime permission gate')
local overnight=core.config({expected_exit4='203.0.113.7',enabled=true,mode='guard',schedule_enabled='1',schedule_start='23:59:55',schedule_end='00:01:00',schedule_utc_offset='+08:00'})
check(core.schedule(overnight,midnight+86400-1).active,'overnight starts before midnight')
check(core.schedule(overnight,midnight+86400+59).active,'overnight continues after midnight')
check(not core.schedule(overnight,midnight+86400+60).active,'overnight ends exclusively')
local utc_wrap=core.config({expected_exit4='203.0.113.7',enabled=true,mode='guard',schedule_enabled='1',schedule_start='07:59:55',schedule_end='08:01:00',schedule_utc_offset='+08:00'})
local wrap_rules=core.rules(utc_wrap,{['br-lan']={mac='02:00:00:00:00:02'}})
check(wrap_rules:find('meta hour >= "23:59:55"',1,true) and wrap_rules:find('meta hour < "00:01:00"',1,true),'UTC midnight split is supported')
local unscheduled=core.config({expected_exit4='203.0.113.7',enabled=true,mode='guard',schedule_enabled='0'})
check(not core.schedule(unscheduled,first).active,'schedule switch is respected')
check(not core.rules(unscheduled,{['br-lan']={mac='02:00:00:00:00:02'}}):find('meta time',1,true),'disabled schedule uses original policy')
check(not core.can_suspend(nil) and not core.can_suspend('') and not core.can_suspend('memory'),
    'no realtime gate on a kernel without suspend')
check(core.can_suspend('freeze mem disk\n') and core.can_suspend('standby') and core.can_suspend('freeze'),
    'suspend capability uses complete sysfs tokens')
do
    local devices={['br-lan']={mac='02:00:00:00:00:02'}}
    unscheduled.resume_guard=true
    local rules=core.rules(unscheduled,devices)
    local _,directions=rules:gsub('meta time != @resume_times','')
    check(directions==2 and rules:find('set resume_times { typeof meta time; flags interval; }',1,true),
        'realtime gate starts empty and covers requests and replies independently of scheduling')
    local bootstrap=core.bootstrap(unscheduled,devices)
    check(not bootstrap:find('flush set inet proxy_guard resume_times',1,true) and
        not bootstrap:find('add element inet proxy_guard resume_times',1,true),'fw4 cannot extend the resume window')
    unscheduled.resume_guard=nil
end
check(core.lease(unscheduled,false)=='flush set inet proxy_guard healthy_ifaces\n','disabled schedule retains original lease format')
check(c.schedule_utc_offset=='+08:00' and c.schedule_repeat=='daily','explicit saved offset retains Beijing daily schedule')
for _,value in ipairs({'08:00','UTC+08:00','+14:15','-12:15','+08:60','+08:01','+8:00','+08:00;id',''}) do
    check(invalid({schedule_utc_offset=value}),'reject invalid UTC offset '..value)
end
check(core.config({schedule_utc_offset='+05:45'}).schedule_offset_seconds==20700,'quarter-hour UTC offset')
check(core.config({schedule_utc_offset='-03:30'}).schedule_offset_seconds==-12600,'negative half-hour UTC offset')
check(invalid({schedule_repeat='weekly;id'}),'reject invalid repeat mode')
for _,days in ipairs({{}, {'0'}, {'8'}, {'1','1'}, {'Mon'}, {'1;id'}, {'1 2'}}) do
    check(invalid({schedule_repeat='weekdays',schedule_weekdays=days}),'reject invalid weekday selection')
end
check(invalid({schedule_repeat='weekdays'}),'weekly selection cannot be omitted')
local monday=1792368000 -- 2026-10-19 00:00 UTC, Monday.
local weekly=core.config({expected_exit4='203.0.113.7',enabled=true,mode='guard',schedule_enabled='1',schedule_repeat='weekdays',schedule_weekdays={'6','1','2'},schedule_start='06:00:00',schedule_end='06:01:00',schedule_utc_offset='+08:00'})
local monday_start=monday-7200
check(core.schedule(weekly,monday_start).active,'Monday selected in UTC+8 while UTC is Sunday')
check(core.schedule(weekly,monday_start+86400).active,'Tuesday selected')
check(not core.schedule(weekly,monday_start+2*86400).active,'Wednesday not selected')
check(core.schedule(weekly,monday_start+5*86400).active,'Saturday selected')
check(core.schedule(weekly,monday_start+86400+60).next_start==monday_start+5*86400,'next start skips Wednesday through Friday')
check(core.schedule(weekly,monday_start+2*86400).last_start==monday_start+86400,'unselected day does not create a recovery cycle')
check(core.schedule(weekly,monday_start+5*86400+60).next_start==monday_start+7*86400,'week boundary returns to Monday')
local split=core.config({expected_exit4='203.0.113.7',enabled=true,mode='guard',schedule_enabled='1',schedule_repeat='weekdays',schedule_weekdays={'1'},schedule_start='07:59:55',schedule_end='08:01:00',schedule_utc_offset='+08:00'})
local split_rules=core.rules(split,{['br-lan']={mac='02:00:00:00:00:02'}})
check(split_rules:find('meta day 0 meta hour >= "23:59:55"',1,true) and split_rules:find('meta day 1 meta hour < "00:01:00"',1,true),'Monday local window split across Sunday/Monday UTC')
local sunday=core.config({expected_exit4='203.0.113.7',enabled=true,mode='guard',schedule_enabled='1',schedule_repeat='weekdays',schedule_weekdays={'7'},schedule_start='23:00:00',schedule_end='01:00:00',schedule_utc_offset='+08:00'})
check(core.schedule(sunday,monday-28800+1800).active,'Sunday overnight remains active on Monday local 00:30')
check(not core.schedule(sunday,monday-28800+3600).active,'Sunday overnight ends exclusively on Monday')
check(not core.schedule(sunday,monday-28800+23*3600).active,'Monday night is not selected')
local positive=core.config({expected_exit4='203.0.113.7',enabled=true,mode='guard',schedule_enabled='1',schedule_utc_offset='+14:00',schedule_repeat='weekdays',schedule_weekdays={'1'},schedule_start='00:15:00',schedule_end='00:45:00'})
check(core.schedule(positive,monday-14*3600+900).active,'UTC+14 Monday maps to Sunday UTC')
check(core.rules(positive,{['br-lan']={mac='02:00:00:00:00:02'}}):find('meta day 0 meta hour >= "10:15:00" meta hour < "10:45:00"',1,true),'UTC+14 kernel weekday mapping')
local negative=core.config({expected_exit4='203.0.113.7',enabled=true,mode='guard',schedule_enabled='1',schedule_utc_offset='-12:00',schedule_repeat='weekdays',schedule_weekdays={'7'},schedule_start='23:45:00',schedule_end='00:15:00'})
check(core.schedule(negative,monday+12*3600).active,'UTC-12 Sunday overnight maps to Monday UTC')
check(core.rules(negative,{['br-lan']={mac='02:00:00:00:00:02'}}):find('meta day 1 meta hour >= "11:45:00" meta hour < "12:15:00"',1,true),'UTC-12 kernel weekday mapping')
local weekly_permit,weekly_allowed=core.lease(weekly,true,monday_start-2)
check(weekly_allowed and weekly_permit:find(string.format('%.0f-%.0f',monday_start-2,monday_start),1,true),'weekly permit expires at selected window start')
local utc_default=core.config({enabled='1',mode='guard',schedule_enabled='1',schedule_start='06:00:00',schedule_end='06:01:00',schedule_repeat='daily'})
local utc_start=1792108800+6*3600
check(not core.schedule(utc_default,utc_start-1).active,'UTC default starts at configured UTC time')
check(core.schedule(utc_default,utc_start).active,'UTC default start is inclusive')
check(not core.schedule(utc_default,utc_start+60).active,'UTC default end is exclusive')
check(core.rules(utc_default,{['br-lan']={mac='02:00:00:00:00:02'}}):find('meta hour >= "06:00:00" meta hour < "06:01:00"',1,true),'UTC default nft hours match schedule without eight-hour shift')
local utc_weekly=core.config({enabled='1',mode='guard',schedule_enabled='1',schedule_start='00:00:00',schedule_end='00:01:00',schedule_repeat='weekdays',schedule_weekdays={'1'}})
check(core.schedule(utc_weekly,monday).active and not core.schedule(utc_weekly,monday-1).active,'UTC default weekday boundary uses UTC midnight')
local native=require 'proxy-guard.passwall-path'
check(native.mode({tcp_proxy_way='tproxy',use_nft='1',ipv6_tproxy='1'})=='dual','stock nft TPROXY covers both enabled families')
check(native.mode({tcp_proxy_way='tproxy',use_nft='1'})=='ipv4','stock ipv4 policy does not claim ipv6')
check(native.mode({tcp_proxy_way='tproxy',use_nft='0'})==nil,'legacy iptables keeps existing behavior')
check(native.mode({tcp_proxy_way='tproxy'})==nil,'a missing backend option defaults to iptables')
-- Stock PassWall 25.12.19-r1 on the isolated REDIRECT switch used all three options.
-- The mode also identifies the running binding while automatic listeners disappear.
local stock_redirect={use_nft='1',tcp_proxy_way='redirect',ipv6_tproxy='1'}
check(native.mode({prefer_nft='1'})=='redirect-ipv4','new nft preference')
check(native.mode({use_nft='0'},'passwall',{record="X=1\nUSE_TABLES='nftables'\n"})=='redirect-ipv4','actual nft wins')
check(native.mode({prefer_nft='1'},'passwall',{record='USE_TABLES="iptables"'})==nil,'actual legacy backend')
check(native.mode({},'passwall',{})=='redirect-ipv4','missing runtime keeps independent scope')
check(native.mode({},'passwall',{record='USE_TABLES=iptables',snapshot=true})=='redirect-ipv4','conflicting snapshot')
check(not native.backend("USE_TABLES='iptables'\nUSE_TABLES='nftables'"),'ambiguous cache')
check(not native.backend("USE_TABLES='iptables'; echo no"),'cache is data')
check(native.mode(stock_redirect)=='redirect-dual','stock nft REDIRECT preserves a dual-stack runtime binding')
check(native.mode({use_nft='1',tcp_proxy_way='redirect'})=='redirect-ipv4','IPv4 REDIRECT has its own binding')
check(native.mode({use_nft='1',ipv6_tproxy='1'})==native.mode(stock_redirect),'omitted TCP proxy method defaults to REDIRECT')
check(native.mode({use_nft='1'})=='redirect-ipv4','omitted TCP method and IPv6 flag select IPv4 REDIRECT')
check(native.mode({use_nft='1',tcp_proxy_way='tproxy',ipv6_tproxy='1'})~=native.mode(stock_redirect),
    'changing the TCP forwarding method changes the dual-stack binding')
check(native.mode({use_nft='1',tcp_proxy_way='redirect',ipv6_tproxy='0'})~=native.mode(stock_redirect),
    'changing the forwarding address families changes the REDIRECT binding')
check(native.mode({tcp_proxy_way='redirect',ipv6_tproxy='1'})==nil,'missing nft setting cannot infer a REDIRECT binding')
check(native.mode({use_nft='0',tcp_proxy_way='redirect',ipv6_tproxy='1'})==nil,'iptables REDIRECT stays outside the nft classifier')
check(native.mode({use_nft='1',tcp_proxy_way='unknown',ipv6_tproxy='1'})==nil,'unknown TCP forwarding method cannot inherit a binding')
print('PASS '..n..' core assertions')
