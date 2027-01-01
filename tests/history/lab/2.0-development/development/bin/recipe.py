if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path as P
import subprocess as sp,os,hashlib,sys
w=P(os.environ['W']);label=sys.argv[1]
assert P.cwd()==w
source=w/'build'/('rebuild-'+label)/'src/package'
assert source.is_dir()
root=w/'build'/('check-recipe-'+label);root.mkdir()
(root/'include').mkdir()
(root/'include/package.mk').write_text("INSTALL_DIR:=install -d\nINSTALL_BIN:=install -m0755\nINSTALL_DATA:=install -m0644\n")
(root/'rules.mk').write_text("CP:=cp -fpR\nINCLUDE_DIR:=$(TOPDIR)/include\n")
make=root/'replay.mk'
make.write_text('TOPDIR:='+str(root)+"""
include Makefile
.PHONY: prepare compile
prepare:
	$(call Build/Prepare)
compile: prepare
	$(call Build/Compile)
""")
targets={'x86_64':('x86-64','-march=x86-64 -mtune=generic'),'aarch64_generic':('rockchip-armv8','-march=armv8-a'),'aarch64_cortex-a53':('mediatek-filogic','-mcpu=cortex-a53'),'aarch64_cortex-a72':('bcm27xx-bcm2711','-mcpu=cortex-a72'),'aarch64_cortex-a76':('bcm27xx-bcm2712','-mcpu=cortex-a76')}
for ver in ('24','25'):
 for arch,(target,flags) in targets.items():
  k=ver+'-'+arch
  sd=w/'builds'/(ver+'-'+target)
  if (sd/'staging_dir').exists():sd=sd/'staging_dir'
  cc,=sd.glob('toolchain-*/bin/*-openwrt-linux-musl-gcc')
  strip=str(cc)[:-3]+'strip'
  key='x86'if arch=='x86_64'else'armsr'
  d=root/k
  cmd=['make','--no-print-directory','-j3','-f',str(make),'PKG_BUILD_DIR='+str(d),
       'TARGET_CFLAGS='+flags+' -Werror -Wno-unused-parameter -Wno-missing-field-initializers -Os -fstack-protector-strong -D_FORTIFY_SOURCE=2 -ffile-prefix-map='+str(w)+'=/build',
       'TARGET_CPPFLAGS=-I'+str(w/'builds'/('uc'+ver)/'include')+' -I'+str(w/'builds/include'),
       'TARGET_LDFLAGS=-L'+str(w/'builds'/('link-'+ver+'-'+key)),
       'ARCH_PACKAGES='+arch,'TARGET_CONFIGURE_OPTS=CC='+str(cc),'compile']
  with (root/(k+'.log')).open('wb')as f:
   sp.run(cmd,env=dict(os.environ,STAGING_DIR=str(sd)),cwd=source,stdout=f,stderr=sp.STDOUT,check=True)
  for item in ('proxy-guard-core','proxy_guard_native.so','proxy_guard_observe.so'):
   out=d/(item+'.stripped')
   sp.run([strip,'--strip-unneeded','-o',out,d/item],check=True)
   assert out.read_bytes()==(w/'builds'/('C-'+k)/'stripped'/item).read_bytes(),(k,item)
  print('PASS',k,'Makefile preparation and compile match all 3 shipping binaries')
for arch in ('i386_pentium4','arm_cortex-a7_neon-vfpv4','mipsel_24kc','aarch64_unlisted'):
 cp=sp.run(['make','-f',str(make),'PKG_BUILD_DIR='+str(root/arch),'ARCH_PACKAGES='+arch,'compile'],cwd=source,stdout=sp.PIPE,stderr=sp.STDOUT,text=True)
 assert cp.returncode and ('Unsupported CPU target '+arch)in cp.stdout
 print('PASS unsupported target rejected',arch)
