if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import ast,shutil
d=P('scripts/udpb')
shutil.copy2('udp7.py',d/'guest/udp7.py');ast.parse(P('udp7.py').read_text())
p=d/'ui_run.py';s=p.read_text()
key="\n b=Machine(case,'browser',"
cmd="python3 -Bu /mnt/qa/guest/udp7.py '+case.fw+' '+case.client+' "
def exc(when,t):
 return "g.do('"+cmd+when+" '+case.args[0]+' >/mnt/out/"+when+".log 2>&1; r=$?; tail -c 430 /mnt/out/"+when+".log; exit $r','"+when+".txt',"+str(t)+")"
s=s.replace(key,"\n "+exc('before',460)+key,1)
s=s.replace('  if watch:watch.join()','  if watch:watch.join()\n  '+exc('after',180),1)
ast.parse(s);p.write_text(s)

