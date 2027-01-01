-- Drain the native change stream in blocks instead of making ash read a byte per syscall.
-- Coalesce only within a block so a final change cannot be lost to a timer.
local input=require('nixio').stdin
local native=assert(arg[1])
local tail=''
io.stdout:setvbuf('no')
while true do
    local data=assert(input:read(8192))
    if #data==0 then break end
    local seen,out={},{}
    local start=1
    while true do
        local stop=data:find('\n',start,true)
        if not stop then
            tail=(tail..data:sub(start)):sub(1,512)
            break
        end
        local line=tail..data:sub(start,stop-1)
        tail='';start=stop+1
        local kind,table_name,object=line:match('^%S+ (%S+) inet (%S+) (%S+)')
        if (kind=='element' or kind=='set') and (table_name==native or table_name=='proxy_guard_path') then
            local key='add '..kind..' inet '..table_name..' '..object
            if not seen[key] then seen[key]=true;out[#out+1]=key end
        elseif line=='flush ruleset' or line:find(' inet '..native,1,true) or
            line:find(' inet proxy_guard_path',1,true) then
            out[#out+1]=line
        end
    end
    -- All complete lines in this block predate its first invalidation.
    -- A later read must be able to invalidate it, even in the same second.
    if #out>0 then assert(io.write('batch\n',table.concat(out,'\n'),'\n')) end
end
