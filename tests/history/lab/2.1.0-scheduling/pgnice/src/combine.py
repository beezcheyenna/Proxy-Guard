if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os
r=P(os.environ['R'])
t=P(os.environ['T'])
p=P('vm/cross/client/measure.py');s=P('vm/defaults/client/measure.py').read_text()
s=s.replace("  assert setwatch(trial)==watcher","  assert setwatch(trial)==watcher\n  os.environ['QA_COLLISION']=str((rep+int(options[7]))%4)")
s=s.replace(" bench_net()\n assert options", """ bench_net()
 run("nft","add table inet lab_measure; add set inet lab_measure healthy_ifaces { type ifname; timeout 15s; }")
 assert 'healthy_ifaces' in run('nft','list','table','inet','lab_measure')
 assert 'chain' not in run('nft','list','table','inet','lab_measure')
 assert options""")
assert 'QA_COLLISION' in s and 'lab_measure' in s
p.write_text(s)
s=(r/'src/package/src/permit.c').read_text()
assert s.count('"proxy_guard"')==2
P('src/peer-permit.c').write_text(s.replace('"proxy_guard"','"lab_measure"'))
s=(t/'comparison/meter2.c').read_text()
s=s.replace('int main(int argc,char **argv){',P('src/other.cpart').read_text()+'\nint main(int argc,char **argv){')
s=s.replace(' int nf=nl();',' begin_scenario();\n int nf=nl();').replace('   requested=time_ns();','   hand(pgo);hold(pdone);\n   requested=time_ns();')
s=s.replace(' emit(pid);',' collect_scenario(pid);\n emit(pid);')
assert ' begin_scenario();'in s and ' hand(pgo)'in s and ' collect_scenario(pid);'in s
P('src/cross.c').write_text(s)
