if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import os,sys,time
d=P(sys.argv[1]);base=time.monotonic();ticks=os.sysconf('SC_CLK_TCK')
print('wall,elapsed,clk,load,free_kib,user,nice,system,idle,iowait,irq,softirq,steal,qpid,quser,qsystem,qrss',flush=True)
while d.exists() and time.monotonic()-base<=1850:
 try:
  pid=(d/'pid').read_text().strip()
  stat=(P('/proc')/pid/'stat').read_text().split(') ')[-1].split()
  print(round(time.time(),4),round(time.monotonic()-base,4),ticks,round(os.getloadavg()[0],2),int(P('/proc/meminfo').read_text().split('MemAvailable:')[1].split()[0]),*P('/proc/stat').open().readline().split()[1:9],pid,stat[11],stat[12],stat[21],sep=',',flush=True)
 except (OSError,ValueError,IndexError):pass
 time.sleep(1)
