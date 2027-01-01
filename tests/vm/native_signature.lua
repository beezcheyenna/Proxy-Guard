-- Compare the native serializer byte for byte with the established Lua format.
local native = require 'proxy_guard_native'
assert(type(native.signature)=='function')
local function encode(value,ignored)
    if type(value)~='table' then return type(value)..':'..tostring(value) end
    local keys,parts={},{}
    for k in pairs(value) do
        if not ignored or not ignored[k] then keys[#keys+1]=k end
    end
    table.sort(keys,function(a,b) return tostring(a)<tostring(b) end)
    for _,k in ipairs(keys) do
        parts[#parts+1]=type(k)..':'..tostring(k)..'='..encode(value[k])
    end
    return '{'..table.concat(parts,';')..'}'
end
local count=0
local function check(v,omit)
    local expected=encode(v,omit)
    local a=native.signature(v,omit)
    assert(a==expected,'signature mismatch at case '..(count+1))
    assert(encode(v,omit)==expected,'mutated input')
    count=count+1
end
check(nil)
for _,v in ipairs({true,false,'','段落;{}=', 'a\0b', 0,-1,1.125,1e25,1e-14,{},{{}}}) do check(v) end
local a={debug=true,items={debug=true,[0]='zero'},ten=10}
check(a,{debug=true,ten=false})
for i=1,340 do
    a[i]={id=i,bytes=string.rep('w',i%65),term=i%2==1,other={up=i/1000,flag=i%5}}
    if i<=25 or i%13==0 then check(a) end
end
check(a,{[10]=true,items=true})
local deep={};local t=deep
for i=1,45 do t.next={nonce=i};t=t.next end
check(deep)
local x={};x.self=x
for _,v in ipairs({x,{[false]=1},{[1]=true,['1']=false},{['a\0b']=1},setmetatable({},{})}) do
    assert(native.signature(v)==nil,'unsupported shape requires Lua fallback')
end
-- Cover both sides of the stack buffer, multiple expansions and resource bounds.
for _,n in ipairs({504,505,506,1017,1018,2035,16384,65537}) do
    check(string.rep('x',n))
end
local wide={}
for i=1,3000 do wide[i]=tostring(i) end
check(wide)
wide[3001]=true
assert(native.signature(wide)==nil)
assert(native.signature(string.rep('x',2097152))==nil)
assert(native.signature({},setmetatable({},{__index=function()error('unexpected lookup')end}))==nil)
check({healthy=true,port=1070})
math.randomseed(631)
for i=1,300 do
    local r={}
    for j=1,math.random(1,50) do
        local n=math.random(1000)
        r['if_'..n]={{name='lan'..j,expires=math.random()*900},i%2==0,n%3,{'192.0.2.0/24','fd00::/64'}}
    end
    check(r)
end
for _,path in ipairs(arg or {}) do
    local f=assert(io.open(path,'rb'))
    local raw=f:read('*a');f:close()
    check(assert(require('luci.jsonc').parse(raw)))
end
print('PASS '..count..' native signature comparisons')
