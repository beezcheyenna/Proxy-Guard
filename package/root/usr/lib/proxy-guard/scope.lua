-- Read netifd metadata only. A discovered range stays a saved snapshot.
local core=require 'proxy-guard.core'
local json=require 'luci.jsonc'
local M={}

function M.sample(c,uptime)
    if not c.enabled or c.mode~='guard' or not c.ipv6_protect or c.ipv6_scope_mode~='detected' then return nil end
    local pipe=io.popen('ubus -t 2 -S call network.interface dump 2>/dev/null','r')
    local text=pipe and pipe:read(131073) or ''
    if pipe then pipe:close() end
    local ok,data=pcall(json.parse,text)
    local summary={checked_uptime=uptime,checked_at=os.time(),state='unavailable'}
    if not ok or type(data)~='table' or type(data.interface)~='table' or #text>131072 then return summary end

    local wanted,seen={},{}
    for _,name in ipairs(c.interfaces) do wanted[name]=true end
    local covered,observed,found=0,0,{}
    for _,row in ipairs(data.interface) do
        -- A partial netifd response must not interrupt worker publication.
        if type(row)~='table' then return summary end
        local device=row.l3_device or row.device
        if wanted[device] then
            found[device]=true
            for _,kind in ipairs({'ipv6-address','ipv6-prefix-assignment'}) do
                local addresses=row[kind]
                if addresses~=nil and type(addresses)~='table' then return summary end
                for _,address in ipairs(addresses or {}) do
                    if type(address)~='table' then return summary end
                    local addr,mask=address.address,tonumber(address.mask)
                    if type(addr)=='string' and mask and mask>0 and mask<=128 and
                        not core.covers_network('fe80::/10',addr,6) then
                        local prefix=addr..'/'..mask
                        if core.cidr(prefix,6) and not seen[prefix] then
                            seen[prefix]=true
                            observed=observed+1
                            for _,saved in ipairs(c.sources6) do
                                if core.covers_network(saved,prefix,6) then covered=covered+1;break end
                            end
                        end
                    end
                end
            end
        end
    end
    if covered<observed then
        summary.state='changed'
    elseif observed>0 then
        for name in pairs(wanted) do if not found[name] then return summary end end
        summary.state='matching'
    end
    summary.observed,summary.covered=observed,covered
    return summary
end
return M
