-- SPDX-License-Identifier: MIT
local fs = require 'nixio.fs'
local M = {}
local directory = '/var/run/proxy-guard'
local path = directory .. '/api-uuid'

local function valid(uuid)
    return type(uuid) == 'string' and #uuid == 36 and
        uuid:match('^%x%x%x%x%x%x%x%x%-%x%x%x%x%-4%x%x%x%-[89ab]%x%x%x%-%x+$') ~= nil
end

local function credentials()
    local file = io.open(path, 'r')
    if not file then return nil end
    local value = file:read(74) or ''
    file:close()
    if valid(value) then return value, value end
    local uuid, owner = value:match('^([%x%-]+)\n([%x%-]+)$')
    if valid(uuid) and valid(owner) then return uuid, owner end
end

function M.current()
    local uuid = credentials()
    return uuid
end

function M.owner()
    local _, owner = credentials()
    return owner
end

function M.config()
    return require('proxy-guard.settings').proxy()
end

function M.enabled()
    if fs.access(directory .. '/removing') then return false end
    local raw = M.config()
    return raw and raw.api_enabled == '1' or false
end

function M.ready()
    return not fs.access('/etc/proxy-guard/setup/pending.json')
end

function M.bearer()
    return (os.getenv('HTTP_AUTHORIZATION') or ''):match('^[Bb][Ee][Aa][Rr][Ee][Rr] ([%x%-]+)$')
end

function M.matches(candidate)
    if not valid(candidate) or not M.enabled() then return false end
    local current = M.current()
    if not current then return false end
    local difference = 0
    for i = 1, #current do
        difference = difference + math.abs(current:byte(i) - candidate:byte(i))
    end
    return difference == 0
end

local function publish(owner, previous)
    local uuid = (fs.readfile('/proc/sys/kernel/random/uuid') or ''):match('^(%S+)')
    assert(valid(uuid) and uuid ~= previous, 'api_random_unavailable')
    local file = assert(io.open(path .. '.new', 'w'), 'api_uuid_write_failed')
    assert(fs.chmod(path .. '.new', '600'), 'api_uuid_mode_failed')
    -- Commit the replacement and its request owner together. Legacy UUID files
    -- also serve as their own owner, so existing requests retain their expiry.
    assert(file:write(owner and uuid .. '\n' .. owner or uuid))
    assert(file:close())
    assert(os.rename(path .. '.new', path), 'api_uuid_write_failed')
    return uuid
end

-- Calls that publish or revoke credentials hold the exclusive setup lock.
function M.rotate(expected)
    local current, owner = credentials()
    assert(current and current == expected, 'api_uuid_changed')
    return publish(owner, current)
end

function M.sync(enabled)
    if not enabled then
        if fs.access(path) then assert(os.remove(path), 'api_uuid_revoke_failed') end
        os.remove(path .. '.new')
        return
    end
    if not M.current() then publish() end
end

return M
