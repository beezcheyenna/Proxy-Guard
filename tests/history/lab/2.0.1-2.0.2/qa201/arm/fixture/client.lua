assert(os.getenv('PG_HISTORY') == 'disconnected', 'isolated historical fixture required')
local m = arg[1] and assert(package.loadlib(arg[1],"luaopen_proxy_guard_native"))() or require "proxy_guard_native"
for i,host in ipairs({"unit.test", "unit.test", "mismatch.test"}) do
 local res=m.https_batch({"https://"..host.."/arm-test"}, {socks_port=28042,timeout_ms=15000})[1]
 print("client",i,host,res.rc,res.code,#res.body)
 if i<3 then assert(res.rc==0 and res.code==200 and res.body=="ok")
 else assert(res.rc==60 and res.code==0 and #res.body==0) end
end
