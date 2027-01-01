# Archived x86_64 lab sources for a direct upgrade from 2.0.1-r2 to 2.1.0-r8.
# This sanitized copy has not been run. Use only a disposable, disconnected KVM lab.
# Offline reader for a fresh private lab run. Use only local synthetic inputs.
# Provide each release's SHA256SUMS as media/{old,new}/RELEASE.sha256.
# This script writes local tables and can include run identifiers and error text.
# Packet counts use the installation command interval. The healthy gap is
# the largest adjacent receive interval within any one stream over the
# covered observation period, including time before and after installation.
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')
if __name__ != '__main__':
    raise SystemExit('This historical entry point must not be imported.')
from pathlib import Path as _Path
import os as _os
_lab_root = _Path(_os.environ.get('PG_LAB_ROOT', ''))
_work = _Path(__file__).resolve().parent
if (not _lab_root.is_absolute() or str(_lab_root) == '/' or _lab_root.resolve() != _lab_root
        or not __import__('re').fullmatch(r'/[a-zA-Z0-9_./-]+', str(_lab_root))
        or not (_lab_root / '.proxy-guard-test-root').is_file()
        or _work != _lab_root / 'projects' / 'direct-upgrade'):
    raise SystemExit('Use a marked, disconnected lab with a separate direct-upgrade work directory.')
from pathlib import Path as P
from collections import Counter
from hashlib import sha256
import json,csv,sys,os,re
base=P(__file__).resolve().parent
os.chdir(base)
assert (base/'runs').is_dir() and not any((base/n).exists() for n in ('result.tsv','packets.tsv','incomplete.tsv'))
read=lambda path:json.loads(path.read_text())
scenes=['disabled','monitor','healthy','apiblock','outage','window']
firmwares=['ow24','ow25','is24','is25','im24','im25']
known={}
for part,digest in [('old','faf5a67857b5817721b4cde3321a72087030f538d2b66c00269bb16f035be090'),('new','2b37735e5cceda79835a6156618ba6e41f6e1c3be6c091daa399be5b1768f677')]:
 p=P('media')/part/'RELEASE.sha256'
 assert sha256(p.read_bytes()).hexdigest()==digest
 known[part]={s.split()[1]:s.split()[0] for s in p.read_text().splitlines()}
checks=[]; incomplete=[]; packetrows=[]; ok=set()
expected={(fw,mode) for fw in firmwares for mode in scenes if mode!='window' or fw in ['ow24','ow25']}
def examine(p):
 d=read(p); fw=d['fw']; sc=d['scenario']; trial=p.parent.name
 if sc not in scenes:return
 path=p.parent/fw;ev=path/'evidence';apk=fw.endswith('25')
 if d['result']!='executed':
  incomplete.append([trial,fw,sc,d['result'],(ev/'new-installer.txt').exists(),d.get('error','')[:72]])
  return
 assert d['verified'] and d['rebooted'] and d['steps']=={'transition':0,'recovery':0}
 assert d[fw]['exit']==0 and d[fw]['boot'] and 'stop_error' not in d
 args=d[fw]['command']
 assert args[args.index('-nic')+1]=='none' and 'accel=kvm' in args[args.index('-machine')+1]
 assert args.count('-netdev')==1 and 'addr.type=unix,' in args[args.index('-netdev')+1]
 assert (path/'pre-boot.txt').read_text().strip()!=(path/'post-boot.txt').read_text().strip()
 firmware=re.search("DISTRIB_DESCRIPTION='([^']+)'",(path/'mount-start.txt').read_text())[1]
 assert firmware in (path/'mount-reboot.txt').read_text()
 for part in ('old','new'):
  t=read(ev/(part+'-time.json'))
  assert t['rc']==0 and d[part]['sha256']==known[part][t['file']]==t['sha']
 log=(ev/'new-installer.txt').read_text()
 assert ('(2.0.1-r2 -> 2.1.0-r8)' if apk else 'from 2.0.1-2 to 2.1.0-8') in log
 assert not any(s in log for s in ['Not found','not found:','failed to','ERROR:','bad signature'])
 origin=read(ev/'original.json')
 for phase in ['transition','recovery']:
  assert read(ev/(phase+'-hashes.json'))==origin
  info=read(ev/(phase+'-status.json'))
  assert (info['version'],info['package_release'])==('2.1.0',8)
  assert info['enabled']==(sc!='disabled') and info['firewall_present']==(sc not in ('disabled','monitor'))
  lines=(ev/(phase+'.log')).read_text()
  assert 'installed payload matched 106' in lines and 'FINISHED '+sc+' '+phase in lines
  if phase=='transition' and apk:assert lines.count('apk verified with 2.0.1 key')==2
  if sc not in ('monitor','disabled'):
   assert 'PASS 4-way echoes [True, True, True, True]' in lines
   if phase=='recovery':assert 'PASS 4-way echoes [False, False, False, False]' in lines and lines.count('PASS 4-way echoes [True, True, True, True]')>=2
  if sc=='window':
   a=read(ev/'window.json');b=read(ev/'released.json')
   assert a['blocked_after_upgrade']<a['planned_end']==b['planned_end']<=b['recovered_at']
  if sc=='apiblock' and phase=='transition':assert 'retained block identity and original deadline' in lines
  side=ev/(phase+'-sidecars.json')
  if side.is_file():
   for k,v in read(side).items():
    if k in ('proxy_guard-opkg','proxy_guard.apk-new'):assert v=='5df773f86e36394c5fb99e8e320bf674718b830119ecbca856de2db2cb0ae459'
 sent=received=maxgap=interruption=''
 if sc not in ['monitor','disabled']:
  stamps=read(ev/'transaction-samples.json')
  assert stamps['start']==t['start'] and stamps['end']==t['end']
  order=['4tcp','4udp','6tcp','6udp']
  entries={x:{k:[] for k in order} for x in ['in','out']}
  for side in entries:
   for l in (ev/('wire-'+side+'.tsv')).read_text().splitlines():
    at,k,port=l.split();entries[side][k].append(float(at))
  for name in ['covered','transaction','warm']:
   raw=read(ev/(name+'-samples.json'))
   for side in entries:
    for k in order:assert sum(raw['start']<=x<=raw['end'] for x in entries[side][k])==raw[side][k]
   if name=='warm':assert min(raw['out'].values())>=1
   if name!='warm' and sc!='healthy':assert sum(raw['out'].values())==0
  assert min(stamps['in'].values())>2
  sent=sum(stamps['in'].values());received=sum(stamps['out'].values());maxgap=stamps['max_gap_ms']
  gaps=[]
  if sc=='healthy':
   window=read(ev/'covered-samples.json')
   for k in order:
    a=[x for x in entries['out'][k] if window['start']<=x<=window['end']]
    if len(a)>1:gaps.extend(b-a for a,b in zip(a,a[1:]))
   interruption=round(1000*max(gaps,default=0),2)
  packetrows.append([trial,fw,sc,*[stamps[x][k] for x in ['in','out'] for k in order],sent,received,maxgap,interruption])
 row=[trial,fw,firmware,'APK' if apk else 'IPK',sc,round(t['end']-t['start'],3),origin['config'],1,1,1,1,sent,received,maxgap,'-opkg' if 'proxy_guard-opkg' in log else '.apk-new' if 'proxy_guard.apk-new' in log else '']
 checks.append(row);ok.add((fw,sc))
for p in sorted(P('runs').glob('*/case.json')):
 try:examine(p)
 except Exception as e:
  print('audit failed',p,repr(e));raise
def put(path,header,data):
 with open(path,'w') as f:
  w=csv.writer(f,delimiter='\t',lineterminator='\n')
  w.writerow(header.split());w.writerows(data)
put('result.tsv','id system firmware format mode install_seconds config_sha256 config_equal modules_ok bootid_changed reboot_ok sent received max_send_gap_ms defaults_copy',checks)
put('incomplete.tsv','id system mode status upgrade_started detail',incomplete)
put('packets.tsv','id system mode LAN_TCP4 LAN_UDP4 LAN_TCP6 LAN_UDP6 WAN_TCP4 WAN_UDP4 WAN_TCP6 WAN_UDP6 sent received max_send_gap_ms longest_healthy_rx_gap_ms',packetrows)
print('verified',len(checks),'unique',len(ok),'of',len(expected),'remaining',sorted(expected-ok))
for mode in ('apiblock','outage','healthy','window'):
 rows=[r for r in packetrows if r[2]==mode]
 print(mode,len(rows),'tx',sum(r[-4] for r in rows),'rx',sum(r[-3] for r in rows),'max gap',max((r[-2] for r in rows),default=0))
if '--final' in sys.argv:assert ok==expected and all(x[3]=='incomplete' for x in incomplete)
