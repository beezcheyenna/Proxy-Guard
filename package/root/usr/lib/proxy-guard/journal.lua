-- A journal outage cannot change the firewall decision or stop recovery.
local core=require 'proxy-guard.core'
local json=require 'luci.jsonc'
local nixio=require 'nixio'
local fs=require 'nixio.fs'
local read_flags=nixio.open_flags('rdonly','nonblock')
local append_flags=nixio.open_flags('wronly','creat','append','nonblock')
local replace_flags=nixio.open_flags('wronly','creat','trunc','nonblock')
local private_mode='600'
local run='/var/run/proxy-guard/'
local sources={'events','checks','fast-events','supervision-events','heartbeat-events','api-events','diagnostic-events','clear-logs'}
local M={}

local function syslog(level,message)
    pcall(os.execute,'logger -t proxy-guard -p daemon.'..level..' -- '..core.quote(message))
end

local function log_stat(path)
    local info,errno=fs.lstat(path)
    return info,info and info.type=='reg' or not info and errno==nixio.const.ENOENT
end

local function open_regular(path,flags)
    local _,regular=log_stat(path)
    if not regular then return nil end
    local file=nixio.open(path,flags,private_mode)
    if not file then return nil end
    if file:stat('type')=='reg' then return file end
    file:close()
end

function M.read(path,limit)
    local file=open_regular(path,read_flags)
    if not file then return nil end
    local parts={}
    local remaining=limit or (512*1024+65536)
    while remaining>0 do
        local data=file:read(math.min(remaining,4096))
        if not data or #data==0 then break end
        parts[#parts+1]=data
        remaining=remaining-#data
    end
    file:close()
    return table.concat(parts)
end

local function warning_path(source)
    return run..'log-warning-'..source..'.json'
end

function M.warning(source,operation)
    local path=warning_path(source)
    local text=M.read(path,1024)
    if text then
        local ok,record=pcall(json.parse,text)
        if ok and type(record)=='table' and type(record.time)=='number' and
            math.abs(os.time()-record.time)<60 then return end
    end
    pcall(function()
        local file=assert(open_regular(path..'.new',replace_flags))
        local data=json.stringify({source=source,operation=operation,time=os.time()})
        local written=file:write(data)
        local closed=file:close()
        if written==#data and closed then os.rename(path..'.new',path) end
    end)
    syslog('warning','Proxy Guard log I/O failed ('..source..', '..operation..')')
end

function M.append(source,limit,record,mirror)
    local ok=pcall(function()
        local path=run..source..'.jsonl'
        -- Keep wall time for display, but order this boot's records by uptime.
        record.recorded_uptime=tonumber((fs.readfile('/proc/uptime') or ''):match('^[%d%.]+'))
        local line=json.stringify(record)..'\n'
        local info,regular=log_stat(path)
        assert(regular)
        if info and info.size+#line>limit*1024 then
            assert(os.rename(path,path..'.1'))
        end
        local file=assert(open_regular(path,append_flags))
        local written=file:write(line)
        local closed=file:close()
        assert(written==#line and closed)
    end)
    if not ok then pcall(M.warning,source,'append')
    else os.remove(warning_path(source)) end
    if mirror then
        local levels={debug='debug',error='err',warning='warning'}
        syslog(levels[record.level] or 'notice',record.message)
    end
    return ok
end

function M.warnings()
    local rows={}
    for _,source in ipairs(sources) do
        local text=M.read(warning_path(source),1024)
        if text then
            local ok,row=pcall(json.parse,text)
            if ok and type(row)=='table' then rows[#rows+1]=row end
        end
    end
    return rows
end

function M.clear()
    for _,source in ipairs(sources) do
        if source~='clear-logs' then
            for _,suffix in ipairs({'.jsonl','.jsonl.1'}) do
                local ok,_,code=os.remove(run..source..suffix)
                if not ok and code~=2 then
                    pcall(M.warning,'clear-logs','remove')
                    return false
                end
            end
            os.remove(warning_path(source))
        end
    end
    os.remove(warning_path('clear-logs'))
    return true
end
return M
