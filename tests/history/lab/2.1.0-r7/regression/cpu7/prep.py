if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import shutil
d=P('vm/extra_cpu')
shutil.copytree('vm/matched',d)
f=d/'route.py';s=f.read_text().replace("Q.parent/'comparison/runs'","Q.parent/'cpu7/runs'")
compile(s,str(f),'exec');f.write_text(s)
f=d/'client/measure.py';s=f.read_text()
s=s.replace(" cpu=clock_ns(w)\n samples=[]", """ mainstat=wd/'task'/str(w)/'schedstat'
 def primary():return int(mainstat.read_text().split()[0])
 main0=primary()
 cpu=clock_ns(w)
 samples=[]""")
s=s.replace(' total=clock_ns(w)-cpu\n span=',""" total=clock_ns(w)-cpu
 main=primary()-main0
 span=""")
s=s.replace('a=dict(label=label,watcher=w,core=pid,span_ns=span,cpu_ns=total,ticks=', 'a=dict(label=label,watcher=w,core=pid,begin_ns=start,main_ns=main,span_ns=span,cpu_ns=total,ticks=')
i=s.index(" start=time.monotonic()+1.5",s.index("def compare_cpu():"))
j=s.index("\ndef main():",i)
part=s[i:j].replace("cpu_check(pid,'loaded')","cpu_check(pid,'loaded'+str(phase))").replace("write('cpuload',jobs=", "write('cpuload',phase=phase,jobs=")
s=s[:i]+' for phase in range(1,5):\n'+'\n'.join(' '+l for l in part.splitlines())+'\n'+s[j:]
i=s.index(" assert options[4] in ('0','6')",s.index('def main():'));j=s.index('try:main()',i)
s=s[:i]+""" assert options[4]=='6' and options[5]=='power'
 compare_cpu()
 notify('CPU verification complete')
"""+s[j:]
assert 'main0=primary()' in s and 'main_ns=main' in s and 'phase=phase' in s
compile(s,str(f),'exec');f.write_text(s)

