assert(os.getenv('PG_HISTORY') == 'disconnected', 'isolated historical fixture required')
package.path=arg[4]..'/?.lua'
package.cpath=arg[1]:match('(.*/)' )..'?.so'
local core=require('proxy-guard.core')
assert(core.VERSION=='2.0.1' and core.PACKAGE_RELEASE==2)
local native=require('proxy-guard.native-net')
local kind=arg[3]
local official=not kind:match('^third')
local path=official and '/official' or '/ordinary'
local result=native.https({socks_port=tonumber(arg[2]),timeout=6},{'https://unit.test'..path},6,official,official and 'test_01' or nil)[1]
print('r2',kind,result.rc,result.code,#result.body)
if kind=='p256' or kind=='x25519' then
 assert(result.rc==35 and result.code==0 and #result.body==0)
else
 assert(result.rc==0 and result.code==200 and result.body=='ok')
 if official then assert(result.headers:find('X-Local: yes',1,true)) else assert(not result.headers) end
end
