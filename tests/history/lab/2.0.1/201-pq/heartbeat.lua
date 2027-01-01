assert(os.getenv('PG_HISTORY') == 'disconnected', 'isolated historical fixture required')
package.path=arg[4]..'/?.lua'
package.cpath=arg[1]:match('(.*/)' )..'?.so'
local core=require('proxy-guard.core')
assert(core.VERSION=='2.0.1' and core.PACKAGE_RELEASE==2)
local net=require('proxy-guard.native-net')
local parser=require('proxy-guard.public-heartbeat')
local c={socks_port=tonumber(arg[2]),timeout=5}
local function beat(test,host,expected)
 local r=net.https(c,{'https://'..host..'/'..test},5,true,'test_01')[1]
 local ok,why,fields=parser.verify(r.rc,r.code,r.body,r.headers,'test_01','192.0.2.1',true)
 print(test,host,r.rc,r.code,ok,why,fields and fields.tls)
 if expected then assert(not ok and why==expected) else assert(ok and fields.ip=='192.0.2.1' and fields.tls=='TLSv1.3') end
end
if arg[3]=='no-intermediate' then beat('missing','unit.test','transport_error');return end
beat('valid','unit.test')
beat('valid','tls12.test','transport_error')
beat('nonce','unit.test','nonce_mismatch')
beat('body','unit.test','body_mismatch')
beat('ip','unit.test','ip_mismatch')
beat('duplicate','unit.test','duplicate_security_header')
