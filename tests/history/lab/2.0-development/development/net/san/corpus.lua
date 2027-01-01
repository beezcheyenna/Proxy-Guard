assert(os.getenv('PG_HISTORY') == 'disconnected', 'isolated historical fixture required')
local n=require 'proxy_guard_native'
local id='\0\0'
local prefix=id..'\129\128\0\1\0\0\0\0\0\0'
local q='\7example\3com\0\0\1\0\1'
assert(n.valid_dns(prefix..q,id,'EXAMPLE.com'))
assert(n.valid_dns(prefix..'\192\18\0\1\0\1'..q,id,'example.com'))
assert(not n.valid_dns(prefix..'\11example.com\0\0\1\0\1',id,'example.com'))
local z=string.rep('x.',126)..'x'
assert(n.valid_dns(prefix..string.rep('\1x',127)..'\0\0\1\0\1',id,z))
math.randomseed(182652)
for i=1,50000 do
 local datum=prefix..q
 if i%3==0 then datum=prefix..'\192\18\0\1\0\1'..q end
 local pos=math.random(1,#datum)
 local value=math.random(0,255)
 local raw=datum:sub(1,pos-1)..string.char(value)..datum:sub(pos+1)
 if i%9==0 then raw=raw:sub(1,math.random(1,#raw)) end
 assert(type(n.valid_dns(raw,id,'example.com'))=='boolean')
end
for i=1,1000 do
 local opts={timeout_ms=10,socks_port=1234,_socks_auth_file='not-auth'}
 assert(n.https_batch({'https://one.test/','https://two.test/'},opts)[1].rc==67)
 assert(not n.udp_probe(opts).ok)
end
print('PASS 50000 malformed DNS inputs, pointer and max-name checks, 1000 invalid options')
