if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
def change(k,payload):
 dst=P('vm',k,'client/measure.py')
 s=dst.read_text()
 pos=s.index(' with (O/(label+')
 src=""" d=P('/proc')/str(target)
 fdlinks=[]
 for f in (d/'fd').iterdir():
  try:
   name=os.readlink(f)
   if 'tun' in name:
    fdlinks.append((name,[(v[4:].strip()) for v in (d/'fdinfo'/f.name).read_text().splitlines()if v.startswith('iff:')]))
  except OSError:pass
 ifaces=[n.name for n in P('/sys/class/net').iterdir() if (n/'tun_flags').exists() or n.name=='nikki']
 write('interfaces',label=label,target=target,links=fdlinks,names=ifaces,enabled=run('uci','get','nikki.mixin.tun_enabled').strip())
 """+payload+"\n"
 s=s[:pos]+src+s[pos:]
 compile(s,str(dst),'exec')
 dst.write_text(s)
if __name__=='__main__':
 change('notun',"assert not fdlinks and not ifaces, (fdlinks,ifaces)")
 path=P('vm/notun/client/netlab.py')
 s=path.read_text().replace("'mixin.dns_mode':'redir-host'","'mixin.tun_enabled':0,'mixin.dns_mode':'redir-host'")
 assert s!=path.read_text();compile(s,str(path),'exec');path.write_text(s)
