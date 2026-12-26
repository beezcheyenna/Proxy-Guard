#!/usr/bin/env python3
"""Build a target-specific OpenWrt APK with the SDK apk utility."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

from build_ipk import (ARCHES, EPOCH, PACKAGE_VERSION, PACKAGE_RELEASE, PACKAGE_LICENSE, SPECS,
                       package_files, package_hooks, verify_translations)


def scripts(name):
    hooks = {key[2:]: data.decode().removeprefix('#!/bin/sh\n')
             for key, data, _ in package_hooks(name)}
    # Match the APK wrappers in OpenWrt include/package-pack.mk.
    header = '#!/bin/sh\n'
    upgrade = header + 'export PKG_UPGRADE=1\n'
    common = ('[ -s "${IPKG_INSTROOT}/lib/functions.sh" ] || exit 0\n'
              '. "${IPKG_INSTROOT}/lib/functions.sh"\n'
              'export root="${IPKG_INSTROOT}"\n'
              f'export pkgname="{name}"\n')
    after = ('[ "${IPKG_NO_SCRIPT}" = "1" ] && exit 0\n' + common +
             'add_group_and_user\ndefault_postinst\n' + hooks['postinst'])
    return {
        'pre-install': header + hooks['preinst'],
        'pre-upgrade': upgrade + hooks['preinst'],
        'post-install': header + after,
        'post-upgrade': upgrade + after,
        'pre-deinstall': header + common + 'default_prerm\n' + hooks['prerm'],
        'post-deinstall': header + hooks['postrm'],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--native', required=True, type=Path)
    parser.add_argument('--arch', required=True, choices=ARCHES)
    parser.add_argument('--apk-tool', required=True, type=Path)
    parser.add_argument('--sign-key', required=True, type=Path)
    parser.add_argument('--keys-dir', required=True, type=Path)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    verify_translations()
    name, _, relative, depends, conffiles, description = SPECS[0]
    version = PACKAGE_VERSION + '-r' + PACKAGE_RELEASE
    filename = f'{name}-{version}_{args.arch}.apk'
    files = package_files(relative, args)
    manifest = {key[2:]: hashlib.sha256(data).hexdigest() for key, data, _ in files}
    metadata = dict(name=name, version=version, arch=args.arch, description=description,
                    license=PACKAGE_LICENSE, origin=name, maintainer='Proxy Guard contributors',
                    depends=depends.replace(',', ''))
    with tempfile.TemporaryDirectory(prefix='pg-apk-', dir=args.output) as temp:
        dest = Path(temp)
        root = dest / 'payload'
        for key, data, mode in files:
            target = root / key
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            target.chmod(mode)
        base = root / 'lib/apk/packages'
        base.mkdir(parents=True, exist_ok=True)
        (base / (name + '.list')).write_text(''.join('/' + key + '\n' for key in sorted(manifest)))
        (base / (name + '.conffiles')).write_text(''.join(f'{key}\n' for key in conffiles))
        (base / (name + '.conffiles_static')).write_text(
            ''.join(f'{key} {manifest[key[1:]]}\n' for key in conffiles))
        for path in [root, *root.rglob('*')]:
            if path.is_dir():
                path.chmod(0o755)
            elif path.parent == base:
                path.chmod(0o644)
            os.utime(path, (EPOCH, EPOCH))
        cmd = [args.apk_tool, 'mkpkg', '--sign-key', args.sign_key]
        for field, value in metadata.items():
            cmd.extend(['--info', f'{field}:{value}'])
        for action, body in scripts(name).items():
            path = dest / action
            path.write_text(body)
            cmd.extend(['--script', f'{action}:{path}'])
        package = dest / filename
        cmd.extend(['--files', root, '--output', package])
        helper = args.apk_tool.resolve().with_name('fakeroot')
        env = os.environ.copy()
        if helper.is_file():
            env['STAGING_DIR_HOST'] = str(helper.parent.parent)
        else:
            helper = 'fakeroot'
        subprocess.run([helper, '--', *cmd], check=True, env=env)
        meta = json.loads(subprocess.check_output(
            [args.apk_tool, 'adbdump', '--format', 'json', package]))
        for directory in meta['paths']:
            for item in [directory, *directory.get('files', [])]:
                if any(item['acl'][k] != 'root' for k in ('user', 'group')):
                    raise ValueError('SDK fakeroot did not assign root ownership')
        subprocess.run([args.apk_tool, '--keys-dir', args.keys_dir.resolve(strict=True), '--no-network',
                        'verify', package], check=True)
        package.replace(args.output / filename)
    info = {name: dict(files=manifest, arch=args.arch, version=version,
                       depends=depends, conffiles=conffiles)}
    (args.output / 'files.json').write_text(json.dumps(info, indent=2) + '\n')
    print(args.output / filename)


if __name__ == '__main__':
    main()
