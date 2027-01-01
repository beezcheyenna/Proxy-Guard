-- Compare the bounded journal projection with a full sort on mixed records.
package.path=(os.getenv('PG_SOURCE') or '/src')..'/package/root/usr/lib/?.lua;'..package.path
local streams,by_key={},{}
local cursor=0
package.loaded['proxy-guard.settings']={}
package.loaded['proxy-guard.clients']={}
package.loaded['proxy-guard.journal']={
    read=function()cursor=cursor%14+1;return streams[cursor]end,
    warnings=function()return {'warning'}end}
package.loaded['luci.jsonc']={parse=function(line)
    local item={}
    for k,v in pairs(assert(by_key[line])) do item[k]=v end
    return item
end}
local worker=require 'proxy-guard.worker'
for _,count in ipairs({0,1,21,109,110,133,1800}) do
    local events,details={},{}
    for file=1,14 do
        local lines={'damaged'}
        for j=1,count do
            local id=(file-1)*count+j
            local row={time=(id*29)%51,level=id%7==0 and 'debug' or 'info',
                event=id%3==0 and 'probe' or 'test',api_uuid='sample',message=tostring(id)}
            if id%4~=0 then row.recorded_uptime=(id*37)%83 end
            if count==110 then row.level='debug' end
            if count==133 and id<=1600 then row.level='info';row.event='test' end
            if id==1 or id==2 then
                row.stage='permit_expired'
                row.incident={id='example',started_uptime=10,elapsed=id,causes={maintenance=true,remote=true,other=true}}
            end
            local list=(row.level=='debug' or row.event=='probe') and details or events
            list[#list+1]=row;lines[#lines+1]=row.message;by_key[row.message]=row
        end
        streams[file]=table.concat(lines,'\n')
    end
    local function compare(actual,rows,limit,include)
        table.sort(rows,function(a,b)
            if (a.recorded_uptime==nil)~=(b.recorded_uptime==nil) then return a.recorded_uptime==nil end
            local x,y=a.recorded_uptime or a.time,b.recorded_uptime or b.time
            if x~=y then return x<y end
            return tonumber(a.message)<tonumber(b.message)
        end)
        assert(#actual==math.min(limit,#rows))
        for i,v in ipairs(actual) do
            assert(v.message==rows[#rows-#actual+i].message and v._order==nil and v._uptime==nil)
            assert(v.api_uuid==(include and 'sample' or nil))
        end
    end
    for _,include in ipairs({false,true}) do
        local logs=worker.logs(include)
        compare(logs.entries,events,200,include);compare(logs.details,details,100,include)
        assert(logs.skipped==14 and logs.warnings[1]=='warning')
        if count>0 then
            local e=logs.incidents[1]
            assert(#e.steps==2 and e.steps[1].elapsed==1 and e.steps[2].elapsed==2)
            assert(e.summary.causes.remote and e.summary.causes.maintenance and not e.summary.causes.other)
        end
    end
end
print('PASS journal tail ordering, ties, rotations, history, damaged rows, UUID filtering')
