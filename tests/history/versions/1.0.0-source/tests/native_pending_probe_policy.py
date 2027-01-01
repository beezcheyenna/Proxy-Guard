#!/usr/bin/env python3
"""Check deadline arithmetic in the installed worker without altering runtime state."""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import hashlib
import json
from pathlib import Path
import subprocess

assert Path('/etc/pgvm-fixture').is_file()
worker = '/usr/lib/proxy-guard/worker.lua'
expected = json.loads(Path('/mnt/pg-test/runtime-manifest.json').read_text())['files'][worker]
assert hashlib.sha256(Path(worker).read_bytes()).hexdigest() == expected

checks = r'''
package.path='/usr/lib/?.lua;'..package.path
local worker=require 'proxy-guard.worker'
local function upvalue(fn, target)
    for i=1,math.huge do
        local name,value=debug.getupvalue(fn,i)
        if not name then break end
        if name==target then return value end
    end
    error('installed function does not reference '..target)
end
local deadline=upvalue(worker.health_gate,'heartbeat_proof_deadline')
local config={heartbeat_lease=16}
local original={heartbeat=80,heartbeat_fault=60,expires=120}
local timely={allowed=true,checked_uptime=83,revoked_at=60,last_ok=true}
local uncertain={allowed=true,checked_uptime=90,revoked_at=60,last_ok=false,
    inconclusive=true,last_success_uptime=80,expires_uptime=96}
local function override(row,changes)
    local result={}
    for k,v in pairs(row) do result[k]=v end
    for k,v in pairs(changes) do result[k]=v end
    return result
end
local function check(desc,observation,proof,expected)
    local actual=deadline(config,observation,proof)
    assert(actual==expected,desc..': '..tostring(actual)..' instead of '..tostring(expected))
    print('PASS '..desc)
end
check('timely successful heartbeat preserves the completed proof deadline',timely,original,120)
check('an inconclusive result caps the pending proof to the original heartbeat deadline',uncertain,original,96)
check('a later successful sample does not extend that cap during a new timeout',
    override(uncertain,{last_success_uptime=87,expires_uptime=103}),original,96)
check('a shorter live heartbeat deadline stays authoritative',override(uncertain,{expires_uptime=94}),original,94)
check('the original main deadline stays authoritative when earlier',uncertain,override(original,{expires=93}),93)
check('a confirmed failure vetoes the pending proof',override(uncertain,{inconclusive=false}),original,nil)
check('a revoked heartbeat vetoes the pending proof',override(uncertain,{revoked_at=89}),original,nil)
check('an expired heartbeat vetoes the pending proof',override(uncertain,{allowed=false}),original,nil)
check('a sample predating the original proof cannot authorize it',override(uncertain,{checked_uptime=79}),original,nil)
check('an older successful observation cannot authorize the proof',override(uncertain,{last_success_uptime=79}),original,nil)
check('a proof without an original heartbeat cannot be authorized',uncertain,{expires=120,heartbeat_fault=60},nil)
local consider=upvalue(worker.tick, 'consider_grant')
local applied=setmetatable({submitted_after_timeout=true},{
    __index=function(_, key)
        error('an applied proof was reconsidered at '..key)
    end
})
consider({mode='guard'},{evidence=applied,last_probe_ok=true},{})
print('PASS a proof already submitted after timeout is skipped before accessing lease or firewall state')
'''
subprocess.run(['lua', '-e', checks], check=True, timeout=35)
print('PASS installed worker bytes match the package manifest')
