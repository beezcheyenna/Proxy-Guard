#!/usr/bin/env python3
"""Verify PassWall's actual rules and the guard decision after a confirmed apply."""
# A reboot can discard the environment. Require both image markers even then.
from pathlib import Path as _FixturePath
if not __debug__ or not all(_FixturePath(p).is_file() for p in
                            ('/etc/pgvm-fixture', '/.proxy-guard-test-root')):
    raise SystemExit('Requires a disposable, disconnected Proxy Guard VM with assertions enabled.')

import collections
import json
import os
import re
import subprocess
import sys
from pathlib import Path


def read(*args):
    return subprocess.check_output(args, text=True, timeout=22).strip()


def members(table, name):
    doc = json.loads(read('nft', '-j', 'list', 'set', 'inet', table, name))
    rows = [r['set'] for r in doc['nftables'] if r.get('set', {}).get('name') == name]
    assert len(rows) == 1 and rows[0]['table'] == table
    return rows[0].get('elem', [])


def member_types(values):
    kinds = collections.Counter()
    for item in values:
        if isinstance(item, str):
            kinds['address'] += 1
        elif isinstance(item, dict) and 'prefix' in item:
            kinds['prefix'] += 1
        elif isinstance(item, dict) and 'range' in item:
            kinds['range'] += 1
        else:
            raise AssertionError(('unexpected static member', item))
    return dict(kinds)


def canonical(rows):
    return sorted(json.dumps(row, sort_keys=True) for row in rows)


def verify(bits, china, method, ipv6, require_mixed=False):
    assert os.geteuid() == 0 and Path('/etc/pgvm-fixture').is_file()
    assert Path('/.proxy-guard-test-root').is_file()
    assert re.fullmatch('[01]{4}', bits) and china in ('0', 'direct', 'proxy')
    assert method in ('redirect', 'tproxy') and ipv6 in ('0', '1')
    options = ('direct', 'proxy', 'block', 'gfw')
    expected = {'global': {'use_' + k + '_list': v for k, v in zip(options, bits)},
                'global_forwarding': {'tcp_proxy_way': method, 'ipv6_tproxy': ipv6}}
    expected['global']['chn_list'] = china
    for section, values in expected.items():
        for key, value in values.items():
            saved = read('uci', 'get', f'passwall.@{section}[0].{key}')
            assert saved == value, (key, saved, value)

    def rules(name):
        return read('nft', '-n', 'list', 'chain', 'inet', 'passwall', name)

    hooks = rules('mangle_prerouting')
    assert ('jump PSW_MANGLE_V6' in hooks) == (ipv6 == '1'), hooks
    assert ('jump PSW_NAT' in rules('dstnat')) == (method == 'redirect')
    branch = rules('PSW_NAT' if method == 'redirect' else 'PSW_MANGLE')
    refs = set(re.findall(r'@psw_([a-z0-9_]+)', branch))
    for flag, key in zip(bits, ('white', 'black', 'block', 'gfw')):
        assert (key in refs) == (flag == '1'), ('inactive or unexpected list', key, refs)
    assert ('chn' in refs) == (china != '0'), (china, refs)
    if china != '0':
        policy = [r for r in branch.splitlines() if re.search(r'@psw_chn\b', r)]
        assert any(('return' in r) == (china == 'direct') for r in policy), policy

    runtime = Path('/var/run/proxy-guard')
    plan = json.loads((runtime / 'pw-decision.json').read_text())
    family = ('redirect-' if method == 'redirect' else '') + ('dual' if ipv6 == '1' else 'ipv4')
    assert not plan.get('closed') and plan['family'] == family, (family, plan.get('error'))
    status = json.loads(read('ubus', '-S', 'call', 'proxy_guard', 'status'))
    assert not status.get('passwall_path_pending') and not status.get('passwall_path_error')
    assert status['enforcement'] == 'allowing' and not status.get('block_reasons')
    assert 'left-hand side expression is not an array or object' not in read('logread')
    kinds = {}
    mirrors = []
    if bits[1] == '1':
        original = members('passwall', 'psw_black_static')
        kinds = member_types(original)
        for copy in plan['sets'].get('psw_black_static', []):
            assert not copy['grants']
            items = members('proxy_guard_path', copy['name'])
            assert canonical(items) == canonical(original), copy
            mirrors.append(copy['name'])
    if require_mixed:
        assert mirrors and all(kinds.get(k) for k in ('address', 'range', 'prefix')), (mirrors, kinds)
    return dict(bits=bits, china=china, family=family, refs=sorted(refs),
                members=kinds, mirrors=mirrors)


if __name__ == '__main__':
    print(json.dumps(verify(*sys.argv[1:5], require_mixed='--mixed' in sys.argv[5:])))
