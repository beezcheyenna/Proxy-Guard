local json=require 'luci.jsonc'
local core=require 'proxy-guard.core'
local M={}
local supported={'passwall','passwall2','openclash','nikki','homeproxy'}
local file_profiles={passwall=true,passwall2=true,homeproxy=true}

-- The JSON adapters resolve their ports from these fixed locations. Adapters
-- whose selection depends on process inspection or YAML use full discovery.
local function profile_revision(choice)
    if choice~='auto' and not file_profiles[choice] then return nil end
    local fs=require 'nixio.fs'
    local missing=require('nixio').const.ENOENT
    local wall=os.time()
    local parts,installed={},{}
    local function add_file(path,required)
        local info,err=fs.stat(path)
        if not info then
            if required or err~=missing then return false end
            parts[#parts+1]=#path..':'..path..':missing'
            return true
        end
        -- nixio timestamps have whole-second resolution. Resolve again during
        -- a write's second, including in-place rewrites with the same size.
        if info.ctime>=wall or info.mtime>=wall then return false end
        parts[#parts+1]=#path..':'..path..':'..
            table.concat({info.type,info.dev,info.ino,info.size,info.ctime,info.mtime},':')
        return true
    end
    for _,name in ipairs(supported) do
        local init,ie=fs.stat('/etc/init.d/'..name)
        local config,ce=fs.stat('/etc/config/'..name)
        if (not init and ie~=missing) or (not config and ce~=missing) then return nil end
        if init and config then installed[#installed+1]=name end
    end
    local client=choice=='auto' and #installed==1 and installed[1] or choice
    if not file_profiles[client] or not add_file('/etc/config/'..client,true) or
        not add_file('/tmp/.uci/'..client,false) then return nil end
    parts[#parts+1]=choice..':'..table.concat(installed,',')
    if client=='homeproxy' then
        if not add_file('/var/run/homeproxy/sing-box-c.json',true) then return nil end
    else
        local dir=client=='passwall' and '/tmp/etc/passwall/acl/default' or '/tmp/etc/passwall2/acl'
        if not add_file(dir,true) then return nil end
        local entries=fs.glob(dir..'/*.json')
        if not entries then return nil end
        local files={}
        for path in entries do
            files[#files+1]=path
            if #files>32 then return nil end
        end
        table.sort(files)
        if client=='passwall' and not add_file(dir..'/dnsmasq.conf',false) then return nil end
        for _,path in ipairs(files) do
            if not add_file(path,true) then return nil end
            if client=='passwall2' and not add_file((path:gsub('%.json$','_dnsmasq.conf')),false) then return nil end
        end
    end
    return table.concat(parts,'|'),client
end

local function revision(choice)
    local ok,value,client=pcall(profile_revision,choice or 'auto')
    if ok then return value,client end
end

function M.profile_matches(profile,choice)
    return type(profile)=='table' and profile.available==true and profile.requested==choice and
        type(profile.revision)=='string' and profile.revision==revision(choice)
end

function M.resolve(choice,capture_revision)
    local before=capture_revision and revision(choice)
    local pipe=io.popen('ucode /usr/lib/proxy-guard/inspect-client.uc '..core.quote(choice or 'auto')..' 2>/dev/null','r')
    local text=pipe and pipe:read(32769) or ''
    if pipe then pipe:close() end
    local ok,value=pcall(json.parse,text)
    if #text>32768 or not ok or type(value)~='table' then
        return {client=choice or 'auto',available=false,error='client_adapter_unavailable',required={tcp=true,udp=true,dns=true}}
    end
    value.revision=nil
    if before and value.available then
        local after,client=revision(choice)
        if after==before and value.client==client then value.revision=after end
    end
    return value
end
function M.bind_auth(c,profile)
    if profile.available and profile.socks_port==c.socks_port then
        c._socks_auth_file=profile.socks_auth_file;c._socks_curl_file=profile.socks_curl_file
    end
    return c
end
function M.bind(c,profile,previous,same_settings)
    if not c.client_auto_ports then
        return M.bind_auth(c,profile)
    end
    local binding
    if profile.available then
        binding=profile
    elseif previous and previous.name==profile.client and previous.requested==profile.requested then
        -- A missing runtime file can retain the already protected port layout.
        -- It cannot retain credentials, service readiness or a network result.
        if not profile.binding_key and not previous.binding_key or same_settings and
            profile.error=='client_runtime_profile_unavailable' and profile.binding_key and
            previous.binding_key==profile.binding_key then binding=previous end
    end
    binding=binding or {}
    c._binding_key=binding.binding_key
    local function merged(manual,detected)
        local ports,seen={},{}
        for _,group in ipairs({manual or {},detected or {}}) do
            for _,value in ipairs(group) do
                local port=tonumber(value)
                if port and port>=1 and port<=65535 and port==math.floor(port) and not seen[port] then
                    ports[#ports+1]=port
                    seen[port]=true
                end
            end
        end
        return ports,seen
    end
    local proxy,proxy_set=merged(c.proxy_ports,binding.proxy_ports)
    local dns=merged(c.dns_ports,binding.dns_ports)
    for _,port in ipairs(dns) do
        if proxy_set[port] then
            profile.available=false
            profile.error='client_listener_configuration_unavailable'
            profile.listener_conflict=port
            return c
        end
    end
    local socks=tonumber(binding.socks_port)
    if socks and socks>=1 and socks<=65535 and socks==math.floor(socks) then c.socks_port=socks end
    c.proxy_ports,c.dns_ports=proxy,dns
    return M.bind_auth(c,profile)
end
return M
