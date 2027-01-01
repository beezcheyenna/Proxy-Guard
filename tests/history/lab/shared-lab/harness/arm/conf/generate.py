if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import re,json,subprocess as sp,hashlib,os,shutil,sys,tarfile,io
lab=P(os.environ['lab']);vms=P(os.environ['vms']);art=P(os.environ['art']);cache=P(os.environ['cache'])
assert P.cwd()==lab
name,seed,scale,mode,cpu,period,delay=sys.argv[1:]
assert re.fullmatch('[a-z0-9-]+',name)
assert seed in ('arm26-a','arm25-a','arm25-old','arm25-pure','arm25-base')
assert mode in ('healthy','delay','debug','restart','restartdelay','flap','node','reload','udp','public','publicip','webip','service')
assert int(cpu) in (2,4) and int(period) in (0,250,500,1000) and int(delay) in range(151)
def sha(b):return hashlib.sha256(b).hexdigest()
def sha_file(p):return sp.check_output(['sha256sum',str(p)]).decode().split()[0]
def log(m):print(m,flush=True)
def debugfs(p,cmd):
 return sp.check_output(['debugfs','-R',cmd,str(p)],stderr=sp.DEVNULL)
def cat(p,file):return debugfs(p,'cat '+file)
src=vms/seed/'router.raw'
assert (art/seed/'clean-poweroff').exists()
assert src.exists() and not (src.stat().st_mode&0o222)
assert not (vms/name).exists() and not (art/name).exists()
seedsha=(art/seed/'seed.sha256').read_text().split()[0]
assert sha_file(src)==seedsha
d=vms/name;d.mkdir()
m=d/'media';c=d/'config';c.mkdir()
shutil.copytree('guest/measure',m)
shutil.copy2(vms/seed/'media/installed.sha256',m/'installed.sha256')
img=d/'router.raw'
sp.run(['cp','--reflink=auto','--sparse=always',src,img],check=True)
img.chmod(0o600)
# OpenWrt stock poweroff can leave a valid journal pending on its ext4 root.
# Replay that journal on a disposable copy only, before using offline debugfs.
def fscheck(pass_name,flags,allowed):
 assert img.parent.name==name and name.startswith('case-') and img.resolve()==img
 check=sp.run(['e2fsck',flags,str(img)],stdout=sp.PIPE,stderr=sp.STDOUT)
 (c/pass_name).write_bytes(check.stdout)
 assert check.returncode in allowed,(check.returncode,check.stdout)
fscheck('01-replay.log','-p',(0,1))
fscheck('01-resize.log','-fp',(0,1))
fscheck('02-before.log','-fn',(0,))
assert b'needs_recovery' not in sp.check_output(['dumpe2fs','-h',str(img)],stderr=sp.DEVNULL)
assert cat(img,'/.pg-arm-lab')==P('inputs/marker').read_bytes()
assert not cat(img,'/usr/libexec/proxy-guard-passwall')
assert 'S18proxy-guard' in debugfs(img,'ls -l /etc/rc.d').decode()
man=json.loads((vms/seed/'manifest.json').read_text())
pw=man['luci-app-passwall']
modern=pw['version'].startswith('26.')
archive=man['luci-app-proxy-guard']
for filename,content in [('case',name),('mode',mode),('period',period),('node_field','node' if modern else 'tcp_node')]:
 (m/filename).write_text(content+'\n')
patch=[];files=[]
def setfile(file,data,perm='0100600',remove=True):
 key=file.rsplit('/',1)[-1]
 f=c/key;f.write_bytes(data)
 if remove:patch.append('rm '+file)
 patch.extend(['write '+str(f)+' '+file,'set_inode_field '+file+' mode '+perm,'set_inode_field '+file+' uid 0','set_inode_field '+file+' gid 0'])
 files.append((file,data))
def build_conf(file,opts):
 content=cat(img,file).decode().splitlines()
 result=[];current=None;seen=set()
 for line in content:
  words=line.strip().split()
  if words and words[0]=='config':
   current=words[1]
   result.append(line)
   if current in opts and current not in seen:
    seen.add(current)
    for k,v in opts[current].items():
     if isinstance(v,list):result.extend("\tlist %s '%s'"%(k,w) for w in v)
     else:result.append("\toption %s '%s'"%(k,v))
   continue
  if current in opts and len(words)>2 and words[0] in ('option','list') and words[1] in opts[current]:continue
  result.append(line)
 assert seen==set(opts),seen
 return '\n'.join(result)+'\n'
setfile('/etc/rc.local',P('guest/rc-case').read_bytes(),'0100755')
setfile('/etc/rc.d/S17zzobserve',P('guest/S17zzobserve').read_bytes(),'0100755',False)
setfile('/.proxy-guard-test-root',b'isolated ARM lab\n',remove=False)
setfile('/etc/pgvm-fixture',b'isolated ARM lab\n',remove=False)
setfile('/etc/config/network',P('conf/network').read_bytes())
firewall=build_conf('/etc/config/firewall',dict(defaults=dict(flow_offloading=0,flow_offloading_hw=0))).replace("option masq '1'","option masq '0'")
setfile('/etc/config/firewall',firewall.encode())
setfile('/etc/config/dhcp',build_conf('/etc/config/dhcp',dict(dnsmasq=dict(noresolv=1,server=['9.9.9.9']))).encode())
opts=dict(enabled=1,filter_proxy_ipv6=0,dns_mode='tcp',remote_dns='9.9.9.9',use_direct_list=0,use_proxy_list=0,use_block_list=0,use_gfw_list=0,chn_list='proxy')
if modern:opts.update(node='labA',node_socks_port=1080)
else:opts.update(tcp_node='labA',udp_node='tcp',tcp_node_socks_port=1080)
fw=dict(ipv6_tproxy=1,tcp_proxy_way='tproxy',use_nft=1,tcp_redir_ports='1:65535',udp_redir_ports='1:65535')
conf=build_conf('/etc/config/passwall',{'global':opts,'global_forwarding':fw,'global_delay':{'start_delay':delay}})
for n,port in [('A',18080),('B',18081)]:
 conf+="""
config nodes 'lab%s'
 option remarks 'Isolated %s'
 option type 'Xray'
 option protocol 'socks'
 option address '10.88.0.2'
 option port '%d'
 option version '5'
"""%(n,n,port)
setfile('/etc/config/passwall',conf.encode())
rc=debugfs(img,'ls -l /etc/rc.d').decode().splitlines()
for link in ('S99passwall','K15passwall'):
 if not any(r.strip().endswith(' '+link) for r in rc):patch.append('symlink /etc/rc.d/'+link+' ../init.d/passwall')
pg=dict(check_mode='public' if mode.startswith('public') else 'web',enabled=1,setup_complete=1,mode='guard',proxy_client='passwall',passwall_watch=1,passwall_log_watch=1,boot_guard=1,passwall_trigger='any',interval=5,timeout=4,fail_threshold=2,recover_threshold=2,min_success=1,web_sensitive_interval=1,fast_wait_enabled=1,fast_wait_seconds=15,fast_stable_enabled=1,fast_stable_seconds=60,startup_grace=150,sources4=['10.77.0.0/24'],sources6=['::/0'],local4=['10.77.0.0/24'],local6=['fd77:88::/64'],proxy_ports=[1080,8080,8081],dns_ports=[53,5353,5354],socks_port=1080,debug=1 if mode=='debug' else 0)
if mode in ('webip','publicip'):pg.update(exit_check=1,expected_exit4='9.9.9.9')
if mode=='udp':pg.update(udp_check=1,udp_server='9.9.9.9',udp_port=53,udp_query='example.com',udp_timeout=3)
cfg=build_conf('/etc/config/proxy_guard',{'proxy_guard':pg})
setfile('/etc/config/proxy_guard',cfg.encode())
assert cat(img,'/etc/proxy-guard/setup/confirmed')
patch.append('rm /etc/proxy-guard/setup/confirmed')
sizes=[];digests=[]
for r in ('chnroute','chnroute6'):
 path='/usr/share/passwall/rules/'+r
 orig=cat(img,path);lines=orig.splitlines(keepends=True);n=len(lines)
 assert n>500
 count={'full':n,'half':n//2,'quarter':n//4,'tiny':1,'v4':n if r=='chnroute' else 1,'v6':n if r=='chnroute6' else 1}[scale]
 data=b''.join(lines[:count]);sizes.append(count);digests.append(sha(data))
 if count!=n:setfile(path,data,'0100644')
 else:files.append((path,data))
patch_path=c/'adjust';patch_path.write_text('\n'.join(patch)+'\n')
with (c/'adjust.log').open('w') as out:sp.run(['debugfs','-w','-f',patch_path,img],stdout=out,stderr=sp.STDOUT,check=True)
fscheck('03-after.log','-fn',(0,))
for path,content in files: assert cat(img,path)==content,path
assert not cat(img,'/etc/proxy-guard/setup/confirmed')
meta=dict(id=name,base=seed,seed_sha256=seedsha,scale=scale,sizes=sizes,hashes=digests,mode=mode,cpus=int(cpu),native_delay=int(delay),period=int(period),pw=pw,guard=archive,guard_config=sha(cfg.encode()),pw_config=sha(conf.encode()),driver=sha_file(m/'test.sh'),sampler=sha_file(m/'observer'),kernel='6.6.119',platform='OpenWrt 24.10.5 ARM64 QEMU TCG 2 GiB')
(d/'meta.json').write_text(json.dumps(meta,indent=2,sort_keys=True)+'\n')
log('%s %s %s %s %r'%(name,pw['version'],archive['version'],mode,sizes))
