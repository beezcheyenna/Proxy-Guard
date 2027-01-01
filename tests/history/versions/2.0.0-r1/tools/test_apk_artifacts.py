#!/usr/bin/env python3
"""Verify signed APK contents and hooks offline against IPKs and native builds.
Extract only to a temporary directory. Do not install or run package hooks.
"""
if not __debug__ or __import__('os').environ.get('PG_HISTORY') != 'disconnected':
    raise SystemExit('Historical source only. Read tests/history/README.rst first.')

from pathlib import Path
import os,argparse,hashlib,io,json,re,subprocess,sys,tarfile,tempfile
from build_ipk import ARCHES,BINARIES,VERSION
assert sys.platform=="linux" and (os.geteuid()!=0 or Path("/etc/pgvm-fixture").is_file())
p=argparse.ArgumentParser()
p.add_argument("--apk-tool",type=Path,required=True)
p.add_argument("--apks",type=Path,required=True)
p.add_argument("--arch",choices=ARCHES,required=True)
p.add_argument("--native",type=Path,required=True)
p.add_argument("--keys-dir",type=Path,required=True)
p.add_argument("--ipks",type=Path,required=True)
p.add_argument("--standard-only",action="store_true")
a=p.parse_args()
S=Path(__file__).resolve().parents[1]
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
    assert meta["info"]["name"]==name and meta["info"]["version"]==version
    assert meta["info"]["arch"]==a.arch
    with tarfile.open(ipk)as t:
        parts={Path(m.name).name:t.extractfile(m).read()for m in t if m.isfile()}
    with tarfile.open(fileobj=io.BytesIO(parts["control.tar.gz"]),mode="r:gz")as t:
        control={Path(m.name).name:t.extractfile(m).read()for m in t if m.isfile()}
    with tarfile.open(fileobj=io.BytesIO(parts["data.tar.gz"]),mode="r:gz")as t:
        expected={m.name.removeprefix("./"):(hashlib.sha256(t.extractfile(m).read()).hexdigest(),m.mode)for m in t if m.isfile()}
    assert "Architecture: "+a.arch in control["control"].decode().splitlines()
    for key in BINARIES:
        # The two OpenWrt releases use different SDKs. Compare each APK ELF
        # with its own stripped build, while enforcing the IPK mode/paths.
        expected[key]=(hashlib.sha256((a.native/Path(key).name).read_bytes()).hexdigest(),expected[key][1])
    actual={}
    for directory in meta["paths"]:
        for item in directory.get("files",[]):
            key="/".join(x for x in [directory.get("name",""),item["name"]]if x)
            if key.startswith("lib/apk/packages/"):continue
            assert key not in actual
            actual[key]=(item["hash"],item["acl"]["mode"])
            assert item["acl"]["user"]=="root" and item["acl"]["group"]=="root"
    assert actual==expected,(name,"APK/IPK content or permission mismatch",sorted(set(actual)^set(expected)))
    deps=next(x.removeprefix("Depends: ")for x in control["control"].decode().splitlines()if x.startswith("Depends: "))
    expected_deps=set(deps.split(", "))|{"libc"}
    assert set(meta["info"]["depends"])==expected_deps,(name,meta["info"]["depends"],expected_deps)
    mapping={"preinst":"pre-install","postinst":"post-install","prerm":"pre-deinstall","postrm":"post-deinstall"}
    for hook,native in mapping.items():
        body=control[hook].decode().strip().removeprefix("#!/bin/sh\n")
        assert meta["scripts"][native].rstrip().endswith(body),(name,hook,"SDK hook changed")
        assert "export PKG_UPGRADE=1" not in meta["scripts"][native]
    for hook,native in [("preinst","pre-upgrade"),("postinst","post-upgrade")]:
        body=control[hook].decode().strip().removeprefix("#!/bin/sh\n")
        assert meta["scripts"][native].rstrip().endswith(body)
        assert meta["scripts"][native].startswith("#!/bin/sh\nexport PKG_UPGRADE=1\n")
    with tempfile.TemporaryDirectory(prefix="pg-apk-extract-")as raw:
        subprocess.run([*sdk,"extract","--no-chown","--destination",raw,str(apk)],check=True,capture_output=True)
        base=Path(raw)/"lib/apk/packages"
        assert (base/(name+".conffiles")).read_bytes()==control["conffiles"]
        for line in (base/(name+".conffiles_static")).read_text().splitlines():
            config,digest=line.split()
            assert expected[config.removeprefix("/")][0]==digest
    counts[name]=len(actual)
print("PASS actual SDK APK payload, ownership, dependencies, conffiles and six hooks match IPK contracts",json.dumps(counts))
