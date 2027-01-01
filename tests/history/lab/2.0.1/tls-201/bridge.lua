assert(os.getenv('PG_HISTORY') == 'disconnected', 'isolated historical fixture required')
package.path=arg[4]..'/?.lua'
package.cpath=arg[1]:match('(.*/)' )..'?.so'
local core=require('proxy-guard.core')
assert(core.VERSION=='2.0.0' and core.PACKAGE_RELEASE==10)
local native=require('proxy-guard.native-net')
local result=native.https({socks_port=tonumber(arg[2]),timeout=6},{'https://unit.test/official'},6,true,'test_01')[1]
print('r10',arg[3],result.rc,result.code,#result.body)
if result.rc==0 then assert(result.code==200 and result.body=='ok' and result.headers:find('X-Local: yes',1,true)) else assert(result.code==0 and #result.body==0) end
