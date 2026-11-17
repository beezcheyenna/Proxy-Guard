package.path='/usr/lib/?.lua;'..package.path
local raw=require('proxy-guard.settings').proxy()
if not raw then os.exit(1) end
if arg[1]=='enabled' then
    if raw.enabled~='0' and raw.enabled~='1' then os.exit(1) end
    print(raw.enabled)
elseif arg[1]=='ingress' then
    if raw.enabled~='1' or raw.mode~='guard' then os.exit(1) end
    local interfaces=type(raw.interfaces)=='table' and raw.interfaces or {raw.interfaces}
    for _,name in ipairs(interfaces) do if name==arg[2] then os.exit(0) end end
    os.exit(1)
else
    os.exit(2)
end
