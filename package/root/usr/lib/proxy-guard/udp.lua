-- SPDX-License-Identifier: MIT
-- SOCKS5 UDP ASSOCIATE only. Missing native support is a failed check.
local M={}

function M.available()
    local ok,native=pcall(require,'proxy_guard_native')
    return ok and type(native)=='table' and type(native.udp_probe)=='function'
end

function M.valid_dns(data,id,name)
    return require('proxy_guard_native').valid_dns(data,id,name)
end

function M.probe(c)
    if not M.available() then return {enabled=true,ok=false,code='module_unavailable'} end
    local result=require('proxy_guard_native').udp_probe(c)
    return result
end

return M
