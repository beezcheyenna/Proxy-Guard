-- The main tick can publish while a full PassWall table comparison is pending.
local root=os.getenv('PG_SOURCE') or '/src'
package.path=root..'/package/root/usr/lib/?.lua;'..package.path
local run='/var/run/proxy-guard/'
local files,stats={},{}
local fs={readfile=function(p)return files[p]end,stat=function(p)if stats[p] then return stats[p] end;return nil,2 end}
local last
package.loaded['nixio.fs']=fs
package.loaded['luci.jsonc']={parse=function(text)assert(text=='decision');return last end}
package.loaded['proxy-guard.core']={quote=function(x)return x end}
local original_remove=os.remove
os.remove=function(p)assert(p:sub(1,#run)==run);files[p]=nil;stats[p]=nil;return true end
local path=require 'proxy-guard.passwall-path'
local count=0
local function check(v,msg)assert(v,msg);count=count+1 end
local calls,writes=0,0
local function command() calls=calls+1;return 75,'' end
local function write(p,v)
    if p==run..'pw-full-request' then writes=writes+1 end
    files[p]=v;stats[p]={type='reg',size=#v}
end
local c={passwall_path='dual'}
local policy={epoch='00000000-0000-4000-8000-000000000042'}
local function sync(t)return path.sync(c,policy,t,command,write)end
local source='/etc/config/passwall'
local saved='/tmp/etc/passwall/PSW_RULE.nft'
stats[source]={type='reg',ino=1,size=2,mtime=3,ctime=4}
stats[saved]={type='reg',ino=5,size=6,mtime=7,ctime=8}
files[run..'pw-watch-ready']=policy.epoch..'\n'
files[run..'pw-set-change']='set-a'
files[run..'pw-scope-change']='scope-a'
files[run..'control-generation']='control-a\n'
local request=run..'pw-full-request'
check(not sync(99),'initial pending work must hold the main gate')
check(calls==0,'the main probe loop synchronously executed the full table scan')
check(writes==1 and files[request],'the first tick must enqueue the complete policy once')
local first=files[request]
for t=100,144 do check(not sync(t),'a slow pending job cannot authorize forwarding') end
check(writes==1 and files[request]==first,'a pending 45-second job must not be queued repeatedly')
last={epoch=policy.epoch,control='control-a',family='dual',identity=policy.epoch..':dual:1:2:3:4:5:6:7:8',
    updated=145,change='set-a',scope_change='scope-a'}
files[run..'pw-decision.json']='decision'
check(sync(146) and not files[request],'current independently verified inputs may resume')
check(path.scope_current(c.passwall_path,policy.epoch,'control-a'),'published path matches')
files[run..'pw-scope-change']='changed'
check(not path.scope_current(c.passwall_path,policy.epoch,'control-a'),'live reload invalidates a previously published path')
files[run..'pw-scope-change']='scope-a'
check(not path.scope_current(c.passwall_path,policy.epoch,'other'),'stale control generation cannot report ready')
check(not path.scope_current('pw2-dual',policy.epoch,'control-a'),'wrong family cannot report ready')
check(writes==1 and not files[request],'status projection never queues a scan')
local function membership()
    check(path.sync(c,policy,144,command,write,nil,function()return 145 end),
        'a concurrent publication at the next clock tick is current after reading')
    check(not path.sync(c,policy,144,command,write,nil,function()return 144 end),
        'a future proof is never valid')
    check(sync(146) and not files[request],'clear the obsolete request')
    local a,b,d=string.rep('a',36),string.rep('b',36),string.rep('d',36)
    local function check_pending(t,start)
        local ok,err,pending=path.sync(c,policy,t,command,write,start)
        check(not ok and not err and pending==start and not files[request],'pending must neither grant nor launch an audit')
    end
    local function denied(t,start)
        local ok,_,pending=path.sync(c,policy,t,command,write,start)
        check(not ok and not pending,'unverified or stale generations must fail closed')
    end
    last.change=a
    -- Reproduce a DNS update between the two reads of an otherwise
    -- verified tick, then a second update just as the writer commits.
    local marker=run..'pw-set-change'
    local readfile=fs.readfile
    local function during_read(fn)
        fs.readfile=function(p)
            if p==run..'pw-decision.json' then fs.readfile=readfile;fn() end
            return readfile(p)
        end
    end
    files[marker]=a
    during_read(function()files[marker]='elements:'..a..':'..b end)
    check_pending(146,146)
    during_read(function()last.change=files[marker];files[marker]='elements:'..b..':'..d end)
    check_pending(147,146)
    last.change=a
    files[run..'pw-set-change']='elements:'..a..':'..d
    check_pending(149,146)
    last.change=files[run..'pw-set-change']
    check(sync(149) and last.updated==145,'delayed commit resumes without extending the full proof')
    files[run..'pw-set-change']='elements:'..d..':'..a
    check_pending(150,150)
    denied(150,nil)
    denied(154,150)
    local late,_,pending=path.sync(c,policy,153,command,write,150,function()return 154 end)
    check(not late and not pending,'slow reads count against the original four second budget')
    denied(265,264)
    last.closed=true;denied(151,150);last.closed=nil
    last.scope_change='other';denied(151,150);last.scope_change='scope-a'
    last.family='ipv4';denied(151,150);last.family='dual'
    last.epoch='other';denied(151,150);last.epoch=policy.epoch
    last.control='other';denied(151,150);last.control='control-a'
    during_read(function()files[run..'pw-watch-ready']=nil end)
    denied(151,150);files[run..'pw-watch-ready']=policy.epoch..'\n'
    during_read(function()files[run..'pw-scope-change']='replaced' end)
    denied(151,150);files[run..'pw-scope-change']='scope-a'
    during_read(function()files[run..'control-generation']='replaced' end)
    denied(151,150);files[run..'control-generation']='control-a\n'
    stats[source].ino=22;denied(151,150);stats[source].ino=1
    for _,mark in ipairs({a,'elements:'..b..':'..a,'elements:'..d..':?', ''}) do
        files[run..'pw-set-change']=mark;denied(151,150)
    end
    files[run..'pw-set-change']='set-a';last.change='set-a'
    check(sync(151) and not files[request],'complete unchanged proof cleans up aborted work')
end
local original_writes=writes
membership()
writes=original_writes
last.recheck=151
check(sync(150) and not files[request],'keep denies before expiry')
check(sync(151) and files[request],'re-read after a silent native expiry')
last.recheck=nil
check(sync(235) and files[request],'an aging verified policy is queued before its deadline')
check(sync(264) and writes==2,'an in-date proof stays valid while refreshing')
check(not sync(265),'a queued refresh alone must never extend a proof')
files[run..'pw-full-busy']=files[request]
check(sync(294),'actual contention on the identical request keeps only the old bounded grace')
check(not sync(295),'the grace bound must expire even while the worker remains busy')
-- A slow successful audit needs a head start; a pending refresh never grants new time.
files[run..'pw-full-busy']=nil
last.audit_seconds=36
check(sync(185) and not files[request],'a slow router does not continuously launch audits')
check(sync(202) and files[request],'a 36-second completed audit schedules the next check with enough margin')
check(not sync(265),'earlier work cannot extend the old 120-second deadline')
last.audit_seconds=4
check(sync(230) and not files[request],'a fast router retains the ordinary 90-second refresh interval')
check(sync(235) and files[request],'a fast router still schedules at 90 seconds')
last.audit_seconds=300
check(sync(189) and not files[request],'very slow audits cannot cause immediate repeated work')
check(sync(190) and files[request],'refetch is bounded at the shortest 45-second interval')
check(not sync(265),'a very slow audit cannot authorize past the fixed deadline')
last.audit_seconds=nil
files[run..'control-generation']='control-b\n'
check(not sync(146) and files[request]~=first,'a preserved old decision cannot cross a stop or configuration activation')
local changed=files[request]
last.control='control-b';files[run..'pw-set-change']='set-b'
check(not sync(146) and files[request]~=changed,'an old set generation cannot be used after a new notification')
last.change='set-b';files[run..'pw-scope-change']='scope-b'
check(not sync(146),'a changed permanent forwarding scope needs a new proof')
last.scope_change='scope-b';stats[source].ino=9
check(not sync(146),'an old policy cannot qualify a replacement configuration')
stats[source].ino=1;stats[saved].size=0
check(not sync(146) and files[request]:find('control%-b\n\nset%-b'), 'an empty saved policy queues the same missing identity the consumer will close')
stats[source]=nil;check(not sync(146),'a missing configuration keeps the gate held')
files[run..'control-generation']='\n'
check(not sync(146),'a malformed control generation cannot refresh or qualify a decision')
files[run..'control-generation']='control-b\n'
files[run..'pw-watch-ready']=nil
check(not sync(146),'a missing live subscription holds the gate')
check(calls==0,'health sampling may not join the deferred worker')
-- PassWall2 reads different committed input and a different native lock. A
-- legacy backend cannot authorize the private nftables guard from stale state.
check(path.mode({},'passwall2')=='pw2-redirect-ipv4','stock PassWall2 defaults to IPv4 REDIRECT')
check(path.mode({tcp_proxy_way='tproxy',ipv6_tproxy='1',prefer_nft='0'},'passwall2')=='pw2-dual',
    'backend preference is not evidence that stock chose iptables or nftables')
c.passwall_path='pw2-dual';files[run..'pw-watch-ready']=policy.epoch..'\n'
files[run..'pw-decision.json']='decision';files[run..'pw-full-request']=nil
local pw2cfg='/etc/config/passwall2'
local pw2rules='/tmp/etc/passwall2/PSW2_RULE.nft'
stats[pw2cfg]={type='reg',ino=11,size=12,mtime=13,ctime=14}
check(not sync(147),'a previous PassWall watcher cannot establish the current PassWall2 subscription even at the identical epoch')
files[run..'pw-watch-ready']=policy.epoch..'\npasswall2\n'
local allowed,why=sync(147)
check(not allowed and type(why)=='string','a missing native nftables snapshot denies a grant with a reason')
check(files[run..'pw-watch-request']==policy.epoch..'\npasswall2\n','monitor watches the chosen native table')
stats[pw2rules]={type='reg',ino=15,size=16,mtime=17,ctime=18}
check(not sync(147),'an original PassWall decision cannot authorize PassWall2')
last.identity=policy.epoch..':pw2-dual:11:12:13:14:15:16:17:18';last.family='pw2-dual'
check(sync(147),'a current audited PassWall2 decision authorizes its own family')
c.passwall_path='dual'
check(not sync(147),'a PassWall2 ready marker cannot authorize a later original PassWall selection')
files[run..'pw-watch-ready']=policy.epoch..'\n'
check(not sync(147),'a PassWall2 result cannot authorize a later original PassWall selection')
files[run..'pw-watch-ready']=nil
files[run..'pw-watch-unverified']=policy.epoch..'\n'
local admitted,detail=sync(148)
check(not admitted and detail=='无法核验 PassWall 防火墙事件订阅','original client has its own subscription diagnostic')
c.passwall_path='pw2-dual'
files[run..'pw-watch-unverified']=policy.epoch..'\npasswall2\n'
admitted,detail=sync(148)
check(not admitted and detail=='无法核验 PassWall2 防火墙事件订阅','PassWall2 has its own subscription diagnostic')
os.remove=original_remove

-- Feed the real reader a bulk import split inside names and values.
local function batches(native,chunk)
    local input='add table inet '..native..'\n'..
        ('add element inet '..native..' routes { 192.0.2.1 }\n'):rep(4200)..
        ('delete element inet '..native..' routes6 { 2001:db8::1 }\n'):rep(1511)..
        'add element inet other ignored { 192.0.2.1 }\nflush ruleset\n'..
        'delete set inet proxy_guard_path sources4\nadd element inet '..native..' tail { 192.0.2.1 }\n'
    local pos,out=1,{}
    local reader=assert(loadfile(root..'/package/root/usr/lib/proxy-guard/passwall-batch.lua'))
    local source={read=function(_,size)
        size=math.min(size,chunk)
        local data=input:sub(pos,pos+size-1);pos=pos+#data
        return data
    end}
    setfenv(reader,setmetatable({
        arg={native},require=function(name)assert(name=='nixio');return {stdin=source}end,
        io={stdout={setvbuf=function()end},write=function(...)out[#out+1]=table.concat({...});return true end}
    },{__index=_G}))
    reader()
    local result=table.concat(out)
    check(result:find('batch\nadd table inet '..native..'\n',1,true)==1,'table change starts a delimited batch')
    check(result:find('\nbatch\n',1,true),'a later block can independently invalidate the path')
    check(result:find(' routes\n',1,true) and result:find(' routes6\n',1,true),'both families reach the writer')
    check(not result:find('ignored',1,true) and result:find('flush ruleset\n',1,true),'only relevant changes pass')
    check(result:find('proxy_guard_path sources4\n',1,true) and result:match(' tail\n$'),'scope and final change retained')
    if chunk==8192 then check(#result<#input/30,'bulk changes are coalesced') end
end
batches('passwall',8192)
batches('passwall2',17)
print(string.format('PASS %d deferred PassWall reconciliation assertions',count))
