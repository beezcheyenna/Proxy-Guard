#!/usr/bin/env python3
"""Check deadline arithmetic in the installed worker without altering runtime state."""
# A reboot can discard the environment. Require both image markers even then.
from pathlib import Path as _FixturePath
if not __debug__ or not all(_FixturePath(p).is_file() for p in
                            ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a disposable, disconnected Proxy Guard VM with assertions enabled.')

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
check('an accepted committed heartbeat cannot extend past its existing kernel deadline',
    override(timely,{committed_until=101}),original,101)
check('the main proof may expire first on an observation-only edit',
    override(timely,{committed_until=132}),original,120)
check('a revoked committed heartbeat cannot qualify an observation-only edit',
    override(timely,{committed_until=101,revoked_at=82}),original,nil)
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
local raw=assert(require('proxy-guard.settings').proxy())
raw.enabled='1';raw.mode='guard';raw.check_mode='public';raw.passwall_watch='0';raw.api_enabled='0'
raw.socks_port='1070';raw.exit_check='0'
local base=worker.config(raw,true)
for key,value in pairs({debug='1',log_kib='32',resource_monitor='1'}) do
    local observed=worker.config(override(raw,{[key]=value}),true)
    assert(observed._raw_stamp~=base._raw_stamp or raw[key]==value)
    assert(observed._heartbeat_settings_stamp==base._heartbeat_settings_stamp,key)
end
assert(worker.config(override(raw,{socks_port='1081'}),true)._heartbeat_settings_stamp~=base._heartbeat_settings_stamp)
assert(worker.config(override(raw,{exit_check='1',expected_exit4='192.0.2.1'}),true)._heartbeat_settings_stamp~=base._heartbeat_settings_stamp)
print('PASS logging and resource-only edits keep the committed heartbeat identity; SOCKS and expected exit edits invalidate it')
local cosmetic={debug='1',log_kib='32',resource_monitor='1'}
for key,value in pairs(cosmetic) do
    raw[key]=nil
    local original=worker.config(raw,true)
    local edited=override(raw,{[key]=value})
    local ok,changed=worker.settle_probe_config(original,edited)
    assert(ok and changed and original._raw_stamp==worker.raw_stamp(edited),key)
    assert(original[key]==worker.config(edited,true)[key],key)
    assert(worker.settle_probe_config(original,edited)==true)
end
for key,value in pairs({socks_port='1081',sources4='198.51.100.128/25',expected_exit4='192.0.2.1',
                        public_hb_interval='12',diagnostics_ttl='33'}) do
    local original=worker.config(raw,true)
    local stamp=original._raw_stamp
    assert(not worker.settle_probe_config(original,override(raw,{debug='1',[key]=value})),key)
    assert(original._raw_stamp==stamp)
end
local monitor=worker.config(override(raw,{mode='monitor'}),true)
assert(not worker.settle_probe_config(monitor,override(raw,{mode='monitor',debug='1'})))
print('PASS only fresh guard results across three observation-only edits can use the current configuration')
local check_lease=upvalue(worker.tick,'check_lease')
local journal=require 'proxy-guard.journal'
local append=journal.append
local recorded
journal.append=function(_,_,row) recorded=row.event end
local function uptime()
    local file=assert(io.open('/proc/uptime'))
    local up=assert(file:read('*n'))
    file:close()
    return up
end
local function describe(remaining, present, heartbeat, expected)
    recorded=nil
    local up=uptime()
    local state={probe_started=up-3,applied_expires=up+remaining}
    local fw={alive={lan=present},time_alive=true}
    check_lease({mode='guard',interfaces={'lan'}},state,fw,heartbeat)
    assert(recorded==expected,tostring(recorded)..' vs '..tostring(expected))
    assert((state.blocked==true)==(not present))
end
local up=uptime()
describe(20,false,{allowed=false,revoked_at=up,phase='blocked'},'lease_revoked')
describe(-1,false,nil,'lease_expired')
describe(20,false,nil,'lease_missing')
describe(20,true,nil,nil)
journal.append=append
print('PASS revoked, expired, missing, and still-live permits retain distinct event and block semantics')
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
