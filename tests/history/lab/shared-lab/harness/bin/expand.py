if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os,sys,json,tempfile,struct,subprocess,shutil,hashlib
from pathlib import Path as P
V=P(os.environ['v'])/'base'
def cmd(*a,**kw):return subprocess.run(a,check=True,**kw)
for name in sys.argv[1:]:
 assert name in ['ow24','ow25','im24','im25','is24','is25']
 src=V/(name+'.raw')
 dest=V/(name+'-room.raw')
 assert src.resolve()==src and not src.stat().st_mode&0o222 and not dest.exists()
 with src.open('rb') as f:b=bytearray(f.read(512))
 assert b[510:]==b'\x55\xaa'
 assert b[466]==0x83 and b[478:510]==b'\0'*32
 start,count=struct.unpack_from('<II',b,470)
 with tempfile.TemporaryDirectory() as td:
  root=P(td)/'root'
  sized=P(td)/'sized.img'
  if name[:2]!='is':
   cmd('dd','if='+str(src),'of='+str(root),'bs=512',f'skip={start}',f'count={count}','status=none')
   rc=subprocess.run(['e2fsck','-pf',root]).returncode;assert rc in [0,1]
   sectors=1536*2048
   with root.open('r+b') as f:f.truncate(sectors*512)
   cmd('resize2fs',root);rc=subprocess.run(['e2fsck','-fy',root]).returncode;assert rc in (0,1);cmd('e2fsck','-fn',root)
   cmd('dd','if='+str(src),'of='+str(sized),'bs=512',f'count={start}','status=none')
   cmd('dd','if='+str(root),'of='+str(sized),'bs=1M',f'seek={start*512}','oflag=seek_bytes','conv=notrunc,sparse','status=none')
  else:
   sectors=max(2048*2048,count)
   cmd('cp','--sparse=always',src,sized)
  struct.pack_into('<I',b,474,sectors)
  with sized.open('r+b') as f:
   f.write(b);f.truncate((start+sectors)*512)
  parts=json.loads(cmd('sfdisk','-J',sized,stdout=-1).stdout)['partitiontable']['partitions']
  assert parts[1]['start']==start and parts[1]['size']==sectors
  sized.chmod(0o400);sized.rename(dest)
  print(name, 'expanded root MiB',sectors//2048,'from',count//2048)
