assert(os.getenv('PG_HISTORY') == 'disconnected', 'isolated historical fixture required')
local pg=assert(package.loadlib(arg[1],"luaopen_proxy_guard_native"))()
local result=pg.https_batch({"https://unit.test/default"},{socks_port=tonumber(arg[2]),timeout_ms=5000})[1]
print(arg[3],result.rc,result.code,#result.body)
if arg[3]=="default" then assert(result.rc==0 and result.code==200 and result.body=="ok")
elseif arg[3]=="ca-missing" then assert(result.rc==77 and result.code==0)
else assert(result.rc==60 and result.code==0) end
