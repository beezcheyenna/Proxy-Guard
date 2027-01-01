if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
p=P('vm/life/test.py');s=p.read_text().replace(" stage=c.ram/", " c.path.rename(Q.parent/'h2time/runs'/c.path.name);c.path=Q.parent/'h2time/runs'/c.path.name\n stage=c.ram/")
s=s.replace(" shutil.copytree(kitroot/'fixtures'",''' f=tests/'native_h2.py'
 txt=f.read_text()
 txt=txt[:txt.index("    yes=['0'")]+"""    for repeat in range(16):
        slow=run('slow-peer',urls=(weburl,ipurl),limit=1050)
        assert slow[0]==['0','204','fallback','-'] and slow[1][:3]==['28','0','attempted']
"""
 txt=txt.replace("  for _,r in ipairs(net.https(c,urls)) do",r"""  local function now()
    local fd=io.open('/proc/uptime','r')
    local ret=fd:read('*n')
    fd:close()
    return ret
  end
  local t=now()
  local batch=net.https(c,urls)
  io.stderr:write('batch ', tostring(now()-t),' ms ',tostring(batch[1].milliseconds),' ',tostring(batch[2].milliseconds), '\\n')
  for _,r in ipairs(batch) do""")
 txt=txt.replace("if case in ('slow-peer','dns-stall'): assert elapsed<limit/1000+.32,(case,elapsed)","print('TIMED', case, round(elapsed,5), result.stderr.strip(), 'OK' if elapsed<limit/1000+.32 else 'LATE',flush=True)")
 f.write_text(txt)
 shutil.copytree(kitroot/'fixtures' ''')
s=s[:s.index(" step('protocol'")]+s[s.index(" step('h2'"):s.index(" step('tls'")]+s[s.index(" step('finish'"):]
compile(s,'timing','exec')
P('vm/life/h2time.py').write_text(s)
