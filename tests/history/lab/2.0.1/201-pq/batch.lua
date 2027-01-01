assert(os.getenv('PG_HISTORY') == 'disconnected', 'isolated historical fixture required')
local pg=assert(package.loadlib(arg[1],"luaopen_proxy_guard_native"))()
local port=tonumber(arg[2])
local function one(tag,path,rc,code,opts,url)
 local o=opts or {}
 o.socks_port=port
 o.timeout_ms=o.timeout_ms or 5000
 local r=pg.https_batch({url or "https://unit.test/"..path},o)[1]
 print(tag,r.rc,r.code,r.milliseconds,#r.body)
 assert(r.rc==rc and r.code==code,tag)
 if rc==63 then assert(r.body=="") end
 if rc==0 and code==200 then assert(r.body=="ok" and r.timings.tls_ready_ms>=0) end
 return r
end
if arg[3]=="badca" then one("untrusted","",60,0); return end
local auth="/var/run/proxy-guard/socks-local-"..port..".json"
if arg[3]=="auth" then one("socks-auth","auth",0,200,{_socks_auth_file=auth}); return end
local r=one("official","official",0,200,{official=true,nonce="abc_LOCAL-123"})
assert(string.find(r.headers,"X-Local: yes",1,true))
local batch=pg.https_batch({"https://unit.test/one","https://tls12.test/two"},{socks_port=port,timeout_ms=5000})
for i,v in ipairs(batch) do print("batch",i,v.rc,v.code,v.body);assert(v.rc==0 and v.code==200 and v.body=="ok") end
assert(#batch==2)
one("mismatch","",60,0,nil,"https://wrong.test/")
one("redirect","redir",0,302)
one("too-large","large",63,200)
one("timeout","slow",28,0,{timeout_ms=350})
one("http-url","",3,0,nil,"http://unit.test/")
one("missing-auth","",67,0,{_socks_auth_file=auth..".absent"})
