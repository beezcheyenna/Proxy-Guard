#!/usr/bin/env python3
"""Build the reproducible Proxy Guard IPK from the SDK hook bodies."""
from pathlib import Path
import argparse,gzip,hashlib,io,json,re,struct,sys,tarfile
sys.dont_write_bytecode=True
from build_translations import verify as verify_translations
ROOT=Path(__file__).resolve().parents[1]
MAKEFILE=(ROOT/'package/Makefile').read_text()
PACKAGE_VERSION=re.search(r'^PKG_VERSION:=(\S+)$',MAKEFILE,re.M).group(1)
PACKAGE_RELEASE=re.search(r'^PKG_RELEASE:=(\S+)$',MAKEFILE,re.M).group(1)
PACKAGE_LICENSE=re.search(r'^PKG_LICENSE:=(.+)$',MAKEFILE,re.M).group(1).strip()
CORE=(ROOT/'package/root/usr/lib/proxy-guard/core.lua').read_text()
if not re.search(r"^M\.VERSION = '"+re.escape(PACKAGE_VERSION)+r"'$",CORE,re.M) or not re.search(
        r'^M\.PACKAGE_RELEASE = '+re.escape(PACKAGE_RELEASE)+r'$',CORE,re.M):
    raise ValueError('Runtime version and package Makefile disagree')
VERSION=PACKAGE_VERSION+'-'+PACKAGE_RELEASE
MAKE_VALUES={'PKG_VERSION':PACKAGE_VERSION,'PKG_RELEASE':PACKAGE_RELEASE,
             'ProxyGuard/StopHelpers':re.search(r'^define ProxyGuard/StopHelpers\n(.*?)\nendef$',MAKEFILE,re.M|re.S).group(1)}
EPOCH=1792108800
ARCHES=('x86_64','aarch64_generic','aarch64_cortex-a53','aarch64_cortex-a72','aarch64_cortex-a76')
BINARIES=('usr/libexec/proxy-guard-core','usr/lib/lua/proxy_guard_native.so','usr/lib/ucode/proxy_guard_observe.so')
ABI={'liblua':'liblua5.1.5','libjson-c':'libjson-c5','libucode':'libucode20230711','libgcc':'libgcc1'}
BASE_DEPENDS=', '.join(['libc']+[ABI.get(dep,dep) for dep in re.findall(r'\+([\w.-]+)',re.search(r'^  DEPENDS:=(.+)$',MAKEFILE,re.M).group(1))])
TLS_NOTICES=('usr/share/proxy-guard/LICENSES/UPSTREAM/OpenSSL-LICENSE.txt',
             'usr/share/proxy-guard/LICENSES/UPSTREAM/curl-COPYING.txt',
             'usr/share/proxy-guard/LICENSES/UPSTREAM/nghttp2-COPYING.txt')

def check_private_tls(data):
    """Read DT_NEEDED directly, including on stripped OpenWrt ELF64 builds."""
    # Use program headers so neither section headers nor host binutils are required.
    try:
        phoff, = struct.unpack_from('<Q', data, 32)
        size, count = struct.unpack_from('<HH', data, 54)
        if size != 56 or phoff + size * count > len(data):
            raise ValueError('Invalid ELF program headers')
        loads = []
        dyn_start = dyn_end = 0
        for offset in range(phoff, phoff + size * count, size):
            kind, start, address, length = struct.unpack_from('<I4xQQ8xQ', data, offset)
            if kind == 1:  # PT_LOAD
                loads.append((address, start, length))
            elif kind == 2:  # PT_DYNAMIC
                dyn_start, dyn_end = start, start + length
        if dyn_end > len(data) or (dyn_end - dyn_start) % 16:
            raise ValueError('Missing or truncated ELF dynamic table')
        needed, tags = [], {}
        for offset in range(dyn_start, dyn_end, 16):
            tag, value = struct.unpack_from('<QQ', data, offset)
            if tag == 0:
                break
            if tag == 1:
                needed.append(value)
            tags[tag] = value
        else:
            raise ValueError('Unterminated ELF dynamic table')
        table, length = tags[5], tags[10]  # DT_STRTAB, DT_STRSZ
        base = next(start + table - address for address, start, size in loads
                    if address <= table and table + length <= address + size)
        if base + length > len(data):
            raise ValueError('Truncated ELF strings')
        names = {data[base+i:data.index(b'\0', base+i, base+length)] for i in needed}
    except (struct.error, KeyError, StopIteration, OverflowError, ValueError) as error:
        raise ValueError('Invalid native ELF dependency table') from error
    if b'libc.so' not in names:
        raise ValueError('Native module must use OpenWrt libc')
    for name in names:
        if re.search(rb'(^|/)lib(curl|ssl|crypto|nghttp2)\.so(\.|$)', name):
            raise ValueError(f'Rebuild proxy_guard_native.so with private TLS (needs {name!r})')

def binary_files(directory,arch):
    for key in BINARIES:
        path=directory/Path(key).name
        data=path.read_bytes()
        if (data[:6]!=b'\x7fELF\x02\x01' or int.from_bytes(data[16:18],'little')!=3 or
            int.from_bytes(data[18:20],'little')!=(62 if arch=='x86_64' else 183) or
            b'libc.so\0' not in data or b'libc.so.6\0' in data):
            raise ValueError(f'Incompatible OpenWrt ELF for {arch}: {key}')
        if key == 'usr/lib/lua/proxy_guard_native.so':
            check_private_tls(data)
        yield './'+key,data,0o755 if key.startswith('usr/libexec/') else 0o644
SPECS=[
 ('luci-app-proxy-guard',VERSION,'package/root',BASE_DEPENDS,['/etc/config/proxy_guard'],'Local proxy fault protection'),
]
def tar_gz(files):
    stream=io.BytesIO()
    with tarfile.open(fileobj=stream,mode='w',format=tarfile.GNU_FORMAT) as archive:
        directories={'.'}
        for name,_,_ in files:
            parent=name.rsplit('/',1)[0] if '/'in name else '.'
            while parent and parent!='.':
                directories.add(parent);parent=parent.rsplit('/',1)[0] if '/'in parent else '.'
        for name in sorted(directories,key=lambda n:(n.count('/'),n)):
            info=tarfile.TarInfo(name+'/');info.type=tarfile.DIRTYPE;info.mode=0o755;info.mtime=EPOCH
            info.uid=info.gid=0;info.uname=info.gname='root';archive.addfile(info)
        for name,content,mode in sorted(files):
            info=tarfile.TarInfo(name);info.size=len(content);info.mode=mode;info.mtime=EPOCH
            info.uid=info.gid=0;info.uname=info.gname='root';archive.addfile(info,io.BytesIO(content))
    return gzip.compress(stream.getvalue(),mtime=EPOCH)

def package_files(relative,args):
    root=ROOT/relative;files=list(binary_files(args.native,args.arch))
    for notice in TLS_NOTICES:
        if not (root/notice).is_file() or not (root/notice).stat().st_size:
            raise ValueError(f'Missing TLS license: {notice}')
    for path in root.rglob('*'):
        if not path.is_file():continue
        key=path.relative_to(root).as_posix()
        mode=0o755 if key.startswith(('etc/init.d/','etc/hotplug.d/','usr/lib/pm-utils/sleep.d/','usr/libexec/','www/cgi-bin/')) else 0o644
        if key in ('etc/config/proxy_guard_access','etc/config/proxy_guard'):mode=0o600
        content=path.read_bytes()
        if key=='www/luci-static/resources/view/proxy-guard/overview.js':
            content=content.replace(b'@PROXY_GUARD_VERSION@',f'{PACKAGE_VERSION} (r{PACKAGE_RELEASE})'.encode('ascii'))
        files.append(('./'+key,content,mode))
    return files

def package_hooks(name):
    controls=[]
    for hook in ('preinst','postinst','prerm','postrm'):
        match=re.search(r'define Package/'+re.escape(name)+'/'+hook+r'\n(.*?)\nendef',MAKEFILE,re.S)
        if match:
            body=match[1]
            for variable,value in MAKE_VALUES.items():body=body.replace('$('+variable+')',value)
            controls.append(('./'+hook,(body.replace('$$','$').strip()+'\n').encode(),0o755))
    return controls

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",type=Path)
    parser.add_argument("--arch",required=True,choices=ARCHES)
    parser.add_argument("--native",required=True,type=Path)
    parser.add_argument("--only",choices=("standard",),help=argparse.SUPPRESS)
    args=parser.parse_args()
    dest=args.output or ROOT/'dist';dest.mkdir(parents=True,exist_ok=True)
    sums=[];manifest={}
    verify_translations()
    selected=SPECS
    for name,version,relative,dependencies,conffiles,description in selected:
        files=package_files(relative,args)
        control=(f'Package: {name}\nVersion: {version}\nArchitecture: {args.arch}\nMaintainer: Proxy Guard contributors\n'
                 f'Section: luci\nPriority: optional\nLicense: {PACKAGE_LICENSE}\nDepends: {dependencies}\n'
                 f'Installed-Size: {sum(len(x[1]) for x in files)}\nDescription: {description}\n').encode()
        controls=[('./control',control,0o644),('./conffiles',('\n'.join(conffiles)+'\n' if conffiles else '').encode(),0o644)]
        controls.extend(package_hooks(name))
        blob=tar_gz([('./debian-binary',b'2.0\n',0o644),('./control.tar.gz',tar_gz(controls),0o644),('./data.tar.gz',tar_gz(files),0o644)])
        target=dest/f'{name}_{version}_{args.arch}.ipk';target.write_bytes(blob)
        sums.append(f'{hashlib.sha256(blob).hexdigest()}  {target.name}')
        manifest[name]={'arch':args.arch,'files':{key[2:]:hashlib.sha256(data).hexdigest() for key,data,_ in files},
                        'conffiles':conffiles,'depends':dependencies,'version':version}
        print(target)
    (dest/'SHA256SUMS').write_text('\n'.join(sums)+'\n')
    (dest/'files.json').write_text(json.dumps(manifest,indent=2)+'\n')
if __name__=='__main__':main()
