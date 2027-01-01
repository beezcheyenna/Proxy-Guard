if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os
for lab in ('repeat5','load5'):
 d=P('vm')/lab
 p=d/'route.py'
 s=p.read_text().replace("Q.parent/'load/runs'","Q.parent/'focus/runs'").replace("Q.parent/'client/runs'","Q.parent/'focus/runs'").replace("'measure.txt',640","'measure.txt',1000")
 p.write_text(s)
 if lab=='repeat5':
  p=d/'client/measure.py'
  s=(P(os.environ['X4'])/'vm/life/client/measure.py').read_text()
  s=s[:s.index('def observe_bench(')]+'''def observe_bench(args,label,**kw):
 out=sp.run(args,**kw)
 assert out.returncode==0,(out.stdout[:300],out.stderr[-240:])
 data=json.loads(out.stdout)
 assert int(args[1])==data["pid"] and data["kill_ns"]<data["exit_ns"] and data["flush_ns"]>0
 assert all(v["sent"]-v["last"]>12 and v["end_tx"]>data["flush_ns"]+130000000 for v in data["paths"].values())
 (O/(label+'-measure.json')).write_text(out.stdout)
 print("CUTOFF",label,round((max(x["first_missing_tx"]for x in data["paths"].values())-data["kill_ns"])/1e6,4),flush=True)
 return out
'''+s[s.index('def fast():'):]
  compile(s,'measure.py','exec')
  p.write_text(s)
 else:
  p=d/'client/measure.py';s=p.read_text().replace('jobs=[0,3,6,0,6,3][rep]',"jobs=([6,3]*7)[rep] if combo=='p2s' else 6")
  p.write_text(s)
s=P('focus/bench-r4.c').read_text()
assert 'if((stop && t>=stop)' in s
s=s.replace('if((stop && t>=stop)','if((stop && ended && t>=stop)')
P('focus/bench.c').write_text(s)
