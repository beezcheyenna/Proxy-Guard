-- SPDX-License-Identifier: MIT
-- The native module owns all sockets, credentials and response buffers.
local core=require 'proxy-guard.core'
local M={}

function M.https(c,urls,timeout,official,nonce)
    local options={
        socks_port=c.socks_port,_socks_auth_file=c._socks_auth_file,
        _socks_curl_file=c._socks_curl_file,
        timeout_ms=math.floor((timeout or c.timeout)*1000+0.01),
        official=official,nonce=nonce
    }
    return require('proxy_guard_native').https_batch(urls,options)
end

-- Reduce in configuration order, regardless of the order of network replies.
-- Manual previews supply a budgeted request function which can return nil.
function M.targets(c,strict,request,finish_exit,record)
    local shared_url=c.exit_check and c.exit_provider=='text' and c.exit_url
    local shared,requested
    local index,successes,limit=1,0,strict and 1 or 2
    while index<=#c.targets do
        local first,urls,slots=index,{},{}
        while index<=#c.targets and #urls<limit do
            local url=c.targets[index].url
            if url~=shared_url or not requested then
                urls[#urls+1]=url
                slots[index]=#urls
                if url==shared_url then requested=true end
            end
            index=index+1
        end
        local responses=(#urls>0 and request(urls)) or {}
        for k=first,index-1 do
            local target=c.targets[k]
            local response=responses[slots[k]]
            if target.url==shared_url then
                if response then shared=finish_exit(response) end
                response=shared
            end
            local url=response and response.fallback and c.exit_fallback_url or target.url
            local good=response and response.rc==0 and response.code==target.code and
                (not core.is_trace_url(url) or core.trace(response.body)~=nil)
            record(target,response,good)
            if good then successes=successes+1
            elseif strict then return successes,shared,requested end
        end
    end
    return successes,shared,requested
end

return M
