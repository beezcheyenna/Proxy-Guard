if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

import os as _lab_os
_lab_root = _lab_os.environ.get('PG_LAB_ROOT')
if not _lab_root or not _lab_os.path.isabs(_lab_root) or not _lab_os.path.isfile(
        _lab_os.path.join(_lab_root, '.proxy-guard-test-root')):
    raise SystemExit('Set PG_LAB_ROOT to the marked disposable lab directory')
_lab_root = _lab_os.path.realpath(_lab_root)
if _lab_root == '/':
    raise SystemExit('Use a dedicated lab root')

import subprocess,json,hashlib,os
from pathlib import Path as P
fld=P('tmp/cbi');fld.mkdir(exist_ok=True)
for device in ('is24','is25','ow24','ow25','im24','im25'):
 base=P((_lab_root + '/tmp/lab-base/extended/vm/v14/base') if device in ('im24','is25') else (_lab_root + '/vm/proxy-guard/base'))
 img=base/(device+('.raw' if device.startswith('is') else '-room.raw'))
 meta=json.loads(subprocess.check_output(['sfdisk','-J',img]))['partitiontable']
 offset=meta['partitions'][1]['start']*meta['sectorsize']
 def read(path):
  if device.startswith('is'):
   cmd=['unsquashfs','-processors','1','-offset',str(offset),'-cat',str(img),path]
  else:cmd=['debugfs','-R','cat /'+path,str(img)+'?offset='+str(offset)]
  data=subprocess.check_output(cmd)
  return data
 cbi=read('www/luci-static/resources/cbi.js')
 assert b'function cbi_d_add' in cbi
 (fld/(device+'.js')).write_bytes(cbi)
 print(device,img,len(cbi),hashlib.sha256(cbi).hexdigest(),read('etc/openwrt_release').decode().strip().replace('\n',' '),flush=True)
