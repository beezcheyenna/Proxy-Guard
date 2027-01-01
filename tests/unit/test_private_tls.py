"""Offline checks shared by the standalone IPK and APK paths."""
from pathlib import Path
import json
import os
import re
import shutil
import struct
import subprocess
import tempfile
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
import build_ipk as package


def module(dependency):
    # Minimal sectionless ELF64 fixture. The virtual address of .dynstr
    # differs from its file offset, as it can on the target.
    strings = b'\0libc.so\0' + dependency + b'\0libcurl.so.4\0'
    data = bytearray(256)
    struct.pack_into('<Q', data, 32, 64)
    struct.pack_into('<HH', data, 54, 56, 2)
    struct.pack_into('<I4xQQ8xQ', data, 64, 1, 256, 4096, len(strings))
    struct.pack_into('<I4xQQ8xQ', data, 120, 2, 176, 176, 80)
    struct.pack_into('<10Q', data, 176, 1, 1, 1, 9, 5, 4096, 10, len(strings), 0, 0)
    return bytes(data) + strings


class PrivateTLS(unittest.TestCase):
    def test_dependency_contract(self):
        deps = package.BASE_DEPENDS.split(', ')
        self.assertIn('ca-bundle', deps)
        self.assertFalse(any(dep.startswith(('libcurl', 'libssl', 'libcrypto', 'libnghttp2')) for dep in deps))
        self.assertEqual(set(package.PACKAGE_LICENSE.split()), {'MIT', 'Apache-2.0', 'curl'})
        for notice in package.TLS_NOTICES:
            self.assertTrue((package.ROOT / 'package/root' / notice).read_bytes().strip())

    def test_downloads_match_notices(self):
        pins = dict(re.findall(r'^PG_(\w+) := (\S+)$',
                               (package.ROOT / 'package/src/tls.mk').read_text(), re.M))
        bundled = package.ROOT / 'package/root/usr/share/proxy-guard'
        for base in (bundled, package.ROOT / 'docs'):
            data = json.loads((base / 'THIRD_PARTY_COMPONENTS.json').read_text())
            components = {entry['name']: entry for entry in data['components']}
            for name, prefix in [('OpenSSL', 'OPENSSL'), ('libcurl', 'CURL'), ('nghttp2', 'NGHTTP2')]:
                component = components[name]
                self.assertEqual(component['version'], pins[prefix + '_VERSION'])
                source, = component['upstream_archive_provenance']
                self.assertEqual(source['archive_sha256'], pins[prefix + '_SHA256'])
                license_file = component['license_file']
                self.assertEqual((bundled / license_file).read_bytes(),
                                 (package.ROOT / license_file).read_bytes())

    @unittest.skipUnless(sys.platform == 'linux' and os.getenv('PG_OFFLINE_SDK') == '1',
                         'requires the Linux SDK tools in a disconnected sandbox')
    def test_reject_corrupt_cached_sources_before_extraction(self):
        with tempfile.TemporaryDirectory() as temporary:
            build = Path(temporary)
            for name in ('Makefile', 'tls.mk'):
                shutil.copy(package.ROOT / 'package/src' / name, build)
            (build / 'build-tls.sh').write_text('touch extracted\n')
            for filename in ('openssl-4.1.1.tar.gz', 'curl-8.23.0.tar.xz', 'nghttp2-1.72.0.tar.xz'):
                (build / filename).write_bytes(b'invalid')
            result = subprocess.run(['make', 'PG_DL_DIR=.', '.tls/.built'], cwd=build,
                                    capture_output=True, text=True, timeout=15,
                                    env={**os.environ, 'LC_ALL': 'C'})
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('openssl-4.1.1.tar.gz: FAILED', result.stdout)
            self.assertIn('curl-8.23.0.tar.xz: FAILED', result.stdout)
            self.assertIn('nghttp2-1.72.0.tar.xz: FAILED', result.stdout)
            self.assertFalse((build / 'extracted').exists())

    def test_check_only_needed_entries(self):
        package.check_private_tls(module(b'liblua.so.5.1.5'))

    def test_reject_dynamic_tls(self):
        for name in (b'libcurl.so.4', b'libssl.so', b'libnghttp2.so.14', b'/usr/lib/libcrypto.so.3'):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'private TLS'):
                package.check_private_tls(module(name))

    def test_reject_truncated_elf(self):
        for size in (0, 64, 160, 240, 268):
            with self.subTest(size=size), self.assertRaises(ValueError):
                package.check_private_tls(module(b'liblua.so.5.1.5')[:size])


if __name__ == '__main__':
    unittest.main()
