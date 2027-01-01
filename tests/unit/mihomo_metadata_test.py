"""Local, bounded listener metadata tests, independent of a live proxy."""
import json
import subprocess
import tempfile
from pathlib import Path

reader = Path(__file__).resolve().parents[2] / 'package/root/usr/lib/proxy-guard/read-mihomo.rb'
with tempfile.TemporaryDirectory() as directory:
    profile = Path(directory) / 'sample.yml'
    def parse(text, valid=True):
        profile.write_text(text, encoding='utf-8')
        proc = subprocess.run(['ruby', str(reader), str(profile)], capture_output=True, timeout=5)
        assert len(proc.stdout) <= 16384
        if not valid:
            assert proc.returncode and not proc.stdout
            return
        assert not proc.returncode
        return json.loads(proc.stdout)

    value = parse("mixed-port: 7890\ndns: {enable: true, listen: '127.0.0.1:1053'}\n"
                  "test: &local {name: 测试, type: socks, port: 1080}\nlisteners: [*local]\n")
    assert value['listeners'][0]['name'] == '测试' and value['dns']['enable']
    assert value['mixed-port'] == 7890
    assert parse("listeners: []\nauthentication: []")['authentication'] == []
    parse("port: [1, 2]", False)
    parse("authentication: [{name: demo}]", False)
    parse("listeners: [{name: {type: test}}]", False)
    parse("listeners: [{type: socks, users: [{username: [a]}]}]", False)
    parse("listeners:\n" + ''.join("  - name: " + "a"*350 + "\n" for _ in range(50)), False)
    print('PASS bounded listener metadata, ordinary aliases, scalar types and output limit')
