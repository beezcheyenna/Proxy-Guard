-- Use the committed UCI file. Default cursors also load CLI deltas.
local M={}
function M.cursor(name,path)
    local c=require('uci').cursor()
    if not c:load(path or '/etc/config/'..name) then return nil end
    return c
end

function M.proxy(path)
    local c=M.cursor('proxy_guard',path)
    return c and c:get_all('proxy_guard','main') or nil
end
return M
