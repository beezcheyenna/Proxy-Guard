#!/usr/bin/env python3
"""Verify signed APK contents and hooks offline against IPKs and native builds.
Extract only to a temporary directory. Do not install or run package hooks.
"""
from pathlib import Path
import os,argparse,hashlib,io,json,re,subprocess,sys,tarfile,tempfile
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
from build_ipk import ARCHES,BASE_DEPENDS,PACKAGE_LICENSE,VERSION,binary_files
if not (sys.platform=="linux" and (os.geteuid()!=0 or Path("/etc/pgvm-fixture").is_file())):
    raise RuntimeError('Use a non-root Linux account or an isolated test guest')
p=argparse.ArgumentParser()
p.add_argument("--apk-tool",type=Path,required=True)
p.add_argument("--apks",type=Path,required=True)
p.add_argument("--arch",choices=ARCHES,required=True)
p.add_argument("--native",type=Path,required=True)
p.add_argument("--keys-dir",type=Path,required=True)
p.add_argument("--ipks",type=Path,required=True)
p.add_argument("--standard-only",action="store_true")
a=p.parse_args()
S=Path(__file__).resolve().parents[2]
make=(S/"package/Makefile").read_text()
values=dict(re.findall(r"^(PKG_VERSION|PKG_RELEASE):=(\S+)$",make,re.M))
counts={}
specs=[("luci-app-proxy-guard","PKG")]
for name,prefix in (specs[:1] if a.standard_only else specs):
    version=values[prefix+"_VERSION"]+"-r"+values[prefix+"_RELEASE"]
    apk=a.apks/(name+"-"+version+"_"+a.arch+".apk")
    ipk=a.ipks/(name+"_"+VERSION+"_"+a.arch+".ipk")
    sdk=[str(a.apk_tool),"--no-network","--keys-dir",str(a.keys_dir.resolve(strict=True))]
    subprocess.run([*sdk,"verify",str(apk)],check=True)
    meta=json.loads(subprocess.check_output([str(a.apk_tool),"adbdump","--format","json",str(apk)],text=True))
    if not (meta["info"]["name"]==name and meta["info"]["version"]==version):
        raise RuntimeError(f'Expected {name} {version} in {apk.name}')
    if meta["info"]["arch"] != a.arch:
        raise RuntimeError(f'Unexpected architecture in {apk.name}')
    if meta["info"]["license"] != PACKAGE_LICENSE:
        raise RuntimeError(f'Unexpected license in {apk.name}')
    with tarfile.open(ipk)as t:
        parts={Path(m.name).name:t.extractfile(m).read()for m in t if m.isfile()}
    with tarfile.open(fileobj=io.BytesIO(parts["control.tar.gz"]),mode="r:gz")as t:
        control={Path(m.name).name:t.extractfile(m).read()for m in t if m.isfile()}
    with tarfile.open(fileobj=io.BytesIO(parts["data.tar.gz"]),mode="r:gz")as t:
        expected={m.name.removeprefix("./"):(hashlib.sha256(t.extractfile(m).read()).hexdigest(),m.mode)for m in t if m.isfile()}
    if "Architecture: "+a.arch not in control["control"].decode().splitlines():
        raise RuntimeError(f'Expected architecture {a.arch} in {ipk.name}')
    for relative, content, _ in binary_files(a.native,a.arch):
        # The two OpenWrt releases use different SDKs. Compare each APK ELF
        # with its own stripped build, while enforcing the IPK mode/paths.
        key=relative.removeprefix("./")
        expected[key]=(hashlib.sha256(content).hexdigest(),expected[key][1])
    actual={}
    for directory in meta["paths"]:
        for item in directory.get("files",[]):
            key="/".join(x for x in [directory.get("name",""),item["name"]]if x)
            if key.startswith("lib/apk/packages/"):continue
            if key in actual:
                raise RuntimeError(f'Duplicate APK path {key}')
            actual[key]=(item["hash"],item["acl"]["mode"])
            if not (item["acl"]["user"]=="root" and item["acl"]["group"]=="root"):
                raise RuntimeError(f'Expected root ownership for {key}')
    if actual != expected:
        raise RuntimeError((name,"APK/IPK content or permission mismatch",sorted(key for key in actual.keys()|expected.keys() if actual.get(key)!=expected.get(key))))
    deps=next(x.removeprefix("Depends: ")for x in control["control"].decode().splitlines()if x.startswith("Depends: "))
    expected_deps=set(deps.split(", "))|{"libc"}
    if set(meta["info"]["depends"]) != expected_deps or expected_deps != set(BASE_DEPENDS.split(", ")):
        raise RuntimeError((name,meta["info"]["depends"],expected_deps))
    mapping={"preinst":"pre-install","postinst":"post-install","prerm":"pre-deinstall","postrm":"post-deinstall"}
    for hook,native in mapping.items():
        body=control[hook].decode().strip().removeprefix("#!/bin/sh\n")
        if not (meta["scripts"][native].rstrip().endswith(body)):
            raise RuntimeError((name,hook,"SDK hook changed"))
        if "export PKG_UPGRADE=1" in meta["scripts"][native]:
            raise RuntimeError(f'Unexpected upgrade flag in {native}')
    for hook,native in [("preinst","pre-upgrade"),("postinst","post-upgrade")]:
        body=control[hook].decode().strip().removeprefix("#!/bin/sh\n")
        if not (meta["scripts"][native].rstrip().endswith(body)):
            raise RuntimeError(f'Unexpected hook body in {native}')
        if not (meta["scripts"][native].startswith("#!/bin/sh\nexport PKG_UPGRADE=1\n")):
            raise RuntimeError(f'Missing upgrade flag in {native}')
    with tempfile.TemporaryDirectory(prefix="pg-apk-extract-")as raw:
        subprocess.run([*sdk,"extract","--no-chown","--destination",raw,str(apk)],check=True,capture_output=True)
        base=Path(raw)/"lib/apk/packages"
        if (base/(name+".conffiles")).read_bytes() != control["conffiles"]:
            raise RuntimeError(f'Changed configuration file list for {name}')
        for line in (base/(name+".conffiles_static")).read_text().splitlines():
            config,digest=line.split()
            if expected[config.removeprefix("/")][0] != digest:
                raise RuntimeError(f'Changed configuration file digest for {config}')
    counts[name]=len(actual)
print("PASS actual SDK APK payload, ownership, dependencies, conffiles and six hooks match IPK contracts",json.dumps(counts))
