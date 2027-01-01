-- SPDX-License-Identifier: MIT
-- No sockets needed. Keep the real reduction, fallback and trace validators.
package.path=(os.getenv('PG_SOURCE') or '/src')..'/package/root/usr/lib/?.lua;'..package.path
for _,module in ipairs({'luci.jsonc','proxy-guard.journal','proxy-guard.api-auth'}) do
    package.loaded[module]={}
end
local core=require 'proxy-guard.core'
local worker=require 'proxy-guard.worker'
local net=require 'proxy-guard.native-net'
local checks=0
local function check(value,label)
    assert(value,label)
    checks=checks+1
end

local a,b,exit,trace='https://one.test/','https://two.test/','https://three.test/','https://four.test/cdn-cgi/trace'
local function response(rc,code,body)
    return {rc=rc,code=code,milliseconds=17,body=body or ''}
end
local function web(urls,strict,primary,backup,stop,unshared)
    local targets={}
    for i,url in ipairs(urls) do targets[i]=url..'|200' end
    local c=core.config({targets=targets,check_mode='web',exit_check=unshared and '0' or '1',
        exit_provider='text',exit_url=exit,expected_exit4='203.0.113.5',exit_fallback_url=trace})
    local batches,out,backups={},{},0
    local function request(items)
        batches[#batches+1]=table.concat(items,',')
        check(#items<=(strict and 1 or 2),'parallel probe bound')
        if stop and #batches>=stop then return end
        local result={}
        for i,url in ipairs(items) do
            result[i]=url==exit and primary or url==b and response(0,403) or response(0,200)
        end
        return result
    end
    local function fallback(url)
        check(url==trace,'only the configured fallback is allowed')
        backups=backups+1
        return backup
    end
    local function record(target,r,good)
        check(target.url==urls[#out+1],'original target order')
        out[#out+1]={result=r,good=good}
    end
    local successes,shared,attempted=net.targets(c,strict,request,
        function(r)return worker.text_exit_probe(c,r,fallback) end,record)
    return {successes=successes,shared=shared,attempted=attempted,backups=backups,out=out,batches=batches}
end

local function timeout() return response(28,0) end
local function valid() return response(0,200,'ip=203.0.113.5\ncolo=SEA\n') end
local r=web({a,exit,b,exit},false,timeout(),valid())
check(r.successes==3 and #r.out==4 and #r.batches==2 and r.batches[1]==a..','..exit and r.batches[2]==b,
    'normal mode evaluates all targets in pairs and reuses a shared primary')
check(r.backups==1 and r.attempted and r.shared==r.out[2].result and r.shared==r.out[4].result,
    'shared fallback contributes both web and exit results exactly once')
check(r.shared.fallback and r.shared.milliseconds==34,'fallback includes primary timeout duration')
r=web({exit,exit,a,a},false,response(0,200,'203.0.113.5'))
check(r.successes==4 and #r.batches==2 and r.batches[1]==exit..','..a and r.batches[2]==a,
    'only the exit URL is shared, even inside one pair')
r=web({a,b,exit},true,timeout(),valid())
check(r.successes==1 and #r.out==2 and #r.batches==2 and not r.attempted and r.backups==0,
    'strict mode stops before issuing a later shared request')
r=web({exit,exit,a,b},true,timeout(),valid())
check(r.successes==3 and r.backups==1 and #r.batches==3 and #r.out==4,
    'strict mode reuses a successful fallback')
r=web({exit,a},true,timeout(),response(0,200,'<html>'))
check(r.successes==0 and #r.out==1 and not r.out[1].good,'invalid trace never qualifies by status')
for _,primary in ipairs({response(60,0),response(0,503),response(0,200,'bad ip')}) do
    r=web({exit,a},false,primary,valid())
    check(r.backups==0 and r.shared==primary,'no fallback for non-timeout results')
end
r=web({exit,exit},false,timeout(),nil)
check(r.attempted and not r.shared and r.backups==1 and r.successes==0,
    'an exhausted preview budget cannot repeat the primary lookup')
r=web({exit,exit},false,timeout(),nil,1)
check(r.attempted and not r.shared and r.backups==0 and r.successes==0,
    'a skipped preview batch consumes no fallback')
r=web({exit,exit,a,b},false,timeout(),valid(),nil,true)
check(not r.attempted and r.backups==0 and #r.batches==2 and r.batches[1]==exit..','..exit,
    'web-only checks never inherit IP lookup sharing')
print('PASS '..checks..' native web ordering, strict mode, shared exit and fallback assertions')
