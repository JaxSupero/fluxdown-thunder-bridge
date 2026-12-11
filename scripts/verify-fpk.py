#!/usr/bin/env python3
"""Verify a built FPK using only temporary files and loopback ports."""
import base64
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request


def unpack(archive, destination, lifecycle_scripts=False):
    destination = destination.resolve()
    for member in archive.getmembers():
        resolved = (destination / member.name).resolve()
        if not resolved.is_relative_to(destination) or member.issym() or member.islnk():
            raise ValueError(f"Unexpected archive entry: {member.name}")
        if not (member.isfile() or member.isdir()):
            raise ValueError(f"Unexpected archive type: {member.name}")
        command = lifecycle_scripts and PurePosixPath(member.name).parent == PurePosixPath('cmd')
        expected_mode = 0o755 if member.isdir() or command else 0o644
        assert member.mode & 0o7777 == expected_mode, (
            f'Nonportable package permissions for {member.name}: '
            f'{member.mode:#o}; expected {expected_mode:#o}'
        )
    archive.extractall(destination)


def unused_ports():
    sockets = [socket.socket(), socket.socket()]
    try:
        for sock in sockets:
            sock.bind(('127.0.0.1', 0))
        return [sock.getsockname()[1] for sock in sockets]
    finally:
        for sock in sockets:
            sock.close()


package_file = Path(sys.argv[1]).resolve()
project = Path(__file__).resolve().parent.parent
node = shutil.which('node')
if not node:
    raise RuntimeError('Node.js is required')
with tempfile.TemporaryDirectory(prefix='.verify-', dir=project) as folder:
    root = Path(folder)
    metadata = root / 'package'
    target = root / 'target'
    with tarfile.open(package_file) as package:
        unpack(package, metadata, lifecycle_scripts=True)
        with tarfile.open(fileobj=io.BytesIO(package.extractfile('app.tgz').read())) as payload:
            unpack(payload, target)
    assert (target / 'server.mjs').is_file(), 'Server must be at the installed target root'
    assert (target / 'server.mjs').read_bytes() == (project / 'app/server.mjs').read_bytes(), 'Package contains stale server code'
    for source in (project / 'app').glob('*.mjs'):
        assert (target / source.name).read_bytes() == source.read_bytes(), f'Stale packaged module: {source.name}'
    for pattern in ['bridge-config.json*', 'admin-token.txt*', 'migration-state.json*']:
        assert not list(metadata.rglob(pattern)) and not list(target.rglob(pattern)), f'Private runtime file packaged: {pattern}'
    ui = json.loads((target / 'ui' / 'config').read_text())
    for key in ui['.url']:
        assert len(key) <= 32 and key.startswith('fluxdown-thunder-bridge')
    for relative in ['config/privilege', 'config/resource', 'wizard/install', 'wizard/uninstall']:
        json.loads((metadata / relative).read_text())
    commands = list((metadata / 'cmd').iterdir())
    for command in commands:
        assert command.stat().st_mode & 0o111, f'{command.name} is not executable'
        assert command.read_bytes() == (project / 'cmd' / command.name).read_bytes(), f'Stale lifecycle script: {command.name}'
        subprocess.run(['bash', '-n', str(command)], check=True)

    home, var = root / 'home', root / 'var'
    home.mkdir(mode=0o700)
    var.mkdir(mode=0o700)
    api_port, admin_port = unused_ports()
    env = {**os.environ, 'TRIM_APPDEST': str(target), 'TRIM_PKGHOME': str(home),
           'TRIM_PKGVAR': str(var), 'NODE_ROOT': str(Path(node).parent.parent),
           'wizard_admin_token': 'verification-admin-token-12345'}
    subprocess.run(['bash', str(metadata / 'cmd/install_init')], env=env, check=True, capture_output=True)
    subprocess.run(['bash', str(metadata / 'cmd/install_callback')], env=env, check=True, capture_output=True)
    cfg = json.loads((home / 'bridge-config.json').read_text())
    assert cfg['adminToken'] == env['wizard_admin_token'], 'Installation did not persist the chosen token'
    assert cfg['migration'] == {'enabled': False, 'targetDir': ''}, 'Migration must default to disabled'
    cfg.update({
        'apiListen': '127.0.0.1', 'apiPort': api_port, 'adminListen': '127.0.0.1', 'adminPort': admin_port,
        'apiToken': '0123456789abcdef' * 4,  # A legacy v0.1.0-1 API key.
        'fluxdownBaseUrl': 'http://fluxdown.invalid', 'fluxdownToken': 'verification-upstream-token',
        'saveDir': '/downloads/upgrade-check', 'segments': 12, 'trustedCidrs': ['127.0.0.0/8'],
    })
    (home / 'bridge-config.json').write_text(json.dumps(cfg))
    # A disabled upgrade must preserve private migration records without trying
    # to connect to the configured (intentionally unreachable) upstream.
    migration_file = home / 'migration-state.json'
    migration_sentinel = b'{"upgradeRetentionCheck":true}\n'
    migration_file.write_bytes(migration_sentinel)
    migration_file.chmod(0o600)
    expected_config = dict(cfg)
    for hook in ['upgrade_init', 'upgrade_callback']:
        subprocess.run(['bash', str(metadata / 'cmd' / hook)], env=env, check=True, capture_output=True)
    control = ['bash', str(metadata / 'cmd/main')]

    def run(action, expected=0):
        result = subprocess.run(control + [action], env=env, text=True, capture_output=True, timeout=20)
        assert result.returncode == expected, (action, result.returncode, result.stdout, result.stderr)
        return result

    try:
        run('status', 3)
        run('start')
        run('status')
        run('start')  # Idempotent startup must not create a second process.
        for port in [api_port, admin_port]:
            with urllib.request.urlopen(f'http://127.0.0.1:{port}/healthz', timeout=4) as response:
                assert json.load(response)['ok']
        cfg = json.loads((home / 'bridge-config.json').read_text())
        assert all(cfg.get(key) == value for key, value in expected_config.items()), 'Upgrade or startup changed saved settings'
        assert migration_file.read_bytes() == migration_sentinel, 'Disabled upgrade/startup modified migration records'
        assert not (home / 'migration-state.json.lock').exists(), 'Disabled migration must not acquire a lock'
        with urllib.request.urlopen(f'http://127.0.0.1:{api_port}/', timeout=4) as response:
            page = response.read().decode('utf8')
        match = re.search(r'function\s+uiauth\([^)]*\)\s*\{\s*return\s*"([^"]+)"', page)
        assert match, 'Homepage is missing uiauth()'
        pan_auth = match.group(1)
        assert re.fullmatch(r'[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+', pan_auth), 'Homepage PanAuth is not a JWT'
        payload = pan_auth.split('.')[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + '=' * (-len(payload) % 4)))
        assert claims['key'] == 'UIAuth'
        request = urllib.request.Request(f'http://127.0.0.1:{api_port}/device/v1/get_config', headers={'pan-auth': pan_auth})
        with urllib.request.urlopen(request, timeout=4) as response:
            assert json.load(response)['device']['name'] == 'FluxDown'
        # Resource discovery exercises the packaged parser without an upstream
        # request or download, including an ed2k filename containing a space.
        ed2k_url = 'ed2k://|file|Verification sample.bin|123|0123456789abcdef0123456789abcdef|/'
        request = urllib.request.Request(
            f'http://127.0.0.1:{api_port}/drive/v1/resource/list',
            data=json.dumps({'urls': ed2k_url}).encode(),
            headers={'pan-auth': pan_auth, 'content-type': 'application/json'},
        )
        with urllib.request.urlopen(request, timeout=4) as response:
            resource = json.load(response)['list']['resources'][0]
            assert resource['name'] == 'Verification sample.bin' and resource['meta']['url'] == ed2k_url
        admin_token = (home / 'admin-token.txt').read_text().strip()
        assert admin_token == cfg['adminToken'] == env['wizard_admin_token'] and len(admin_token) >= 16
        for name in ['bridge-config.json', 'admin-token.txt']:
            assert (home / name).stat().st_mode & 0o077 == 0, f'{name} permissions are too broad'
        request = urllib.request.Request(f'http://127.0.0.1:{admin_port}/admin/api/config', headers={'x-bridge-admin': admin_token})
        with urllib.request.urlopen(request, timeout=4) as response:
            public_cfg = json.load(response)
            assert public_cfg['fluxdownTokenConfigured']
            assert public_cfg['saveDir'] == expected_config['saveDir']
            assert public_cfg['migration']['enabled'] is False
            assert 'adminToken' not in public_cfg and 'apiToken' not in public_cfg
        run('stop')
        run('status', 3)
        # A stale PID belonging to another process must never be signalled.
        sentinel = subprocess.Popen([node, '-e', 'setInterval(() => {}, 1000)'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            (var / 'bridge.pid').write_text(str(sentinel.pid) + '\n')
            run('status', 3)
            run('stop')
            assert sentinel.poll() is None, 'Unrelated process was stopped'
        finally:
            sentinel.terminate()
            sentinel.wait(timeout=5)
    finally:
        run('stop')
    print('FPK verified: metadata, payload modules, portable archive permissions, install wizard token, upgrade configuration/migration-record retention, migration disabled by default, homepage JWT authentication, ed2k resource pre-parsing, start/status/stop, private config, stale PID protection.')
