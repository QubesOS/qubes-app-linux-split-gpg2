#!/usr/bin/python3
#
# Tests for OpenPGP key usage enforcement in split-gpg2.
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 2 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU Lesser General Public License along
# with this program; if not, see <http://www.gnu.org/licenses/>.

import asyncio
import configparser
import contextlib
import os
import subprocess
import tempfile
import typing
import unittest
from typing import Any, Dict, List, Tuple
from unittest import mock

from . import GpgServer, Filtered, GPGErrorCode, KeyInfo, SubKeyInfo


class RecordingWriter:
    """Stand-in for a StreamWriter that records written data."""
    def __init__(self) -> None:
        self.data: List[bytes] = []

    def write(self, data: bytes) -> None:
        self.data.append(data)

    def close(self) -> None:
        pass

    def is_closing(self) -> bool:
        return False

    async def drain(self) -> None:
        pass

    async def wait_closed(self) -> None:
        pass


class TC_KeyUsage(unittest.TestCase):
    def setUp(self) -> None:
        super().setUp()
        self.loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self.loop)
        mock.patch.object(GpgServer, 'notify').start()
        self.addCleanup(mock.patch.stopall)
        self.addCleanup(self.loop.close)
        self.client_writer = RecordingWriter()
        self.agent_writer = RecordingWriter()
        self.server = GpgServer(mock.Mock(),
                                typing.cast(Any, self.client_writer),
                                'testvm')
        self.server.config_loaded = True
        self.server.agent_writer = typing.cast(asyncio.StreamWriter,
                                               self.agent_writer)
        primary = KeyInfo(b'cESCA', is_stub=True)
        primary.fingerprint = primary.keygrip = b'0' * 40
        primary.first_uid = b'User <u@example.org>'
        self.server.keygrip_map = {primary.keygrip: primary}
        for digit, caps in ((b'1', b's'), (b'2', b'a'), (b'3', b'e')):
            sub = SubKeyInfo(caps, primary)
            sub.fingerprint = sub.keygrip = digit * 40
            self.server.keygrip_map[sub.keygrip] = sub
        self.timer_mock = mock.patch.object(GpgServer, 'request_timer').start()

    def select(self, command: bytes, grip: bytes) -> bytes:
        """Run SIGKEY/SETKEY with an agent that accepts it, return reply"""
        agent_reader = asyncio.StreamReader()
        agent_reader.feed_data(b'OK\nOK\n')
        self.server.agent_reader = agent_reader
        self.client_writer.data.clear()
        self.loop.run_until_complete(
            self.server.commands[command](untrusted_args=grip))
        return self.client_writer.data[-1]

    def assert_rejected(self, coro: typing.Awaitable[None]) -> None:
        self.client_writer.data.clear()
        self.loop.run_until_complete(coro)
        self.assertIn(b'ERR %d ' % GPGErrorCode.UnusableSecKey,
                      self.client_writer.data[-1])

    def test_000_setkey_enforces_encrypt_usage(self) -> None:
        self.assertEqual(self.select(b'SETKEY', b'3' * 40), b'OK\n')
        self.assertTrue(self.server.decrypt_key_ok)
        for grip, code in ((b'1' * 40, GPGErrorCode.WrongKeyUsage),
                           (b'2' * 40, GPGErrorCode.WrongKeyUsage),
                           (b'0' * 40, GPGErrorCode.NoSecKey)):
            agent_before = len(self.agent_writer.data)
            self.assertIn(b'ERR %d ' % code, self.select(b'SETKEY', grip))
            self.assertEqual(len(self.agent_writer.data), agent_before)
            self.assertFalse(self.server.decrypt_key_ok)
            self.assert_rejected(self.server.command_PKDECRYPT(None))
        self.timer_mock.assert_not_called()

    def test_001_sigkey_enforces_sign_usage(self) -> None:
        for grip in (b'1' * 40, b'2' * 40):
            self.assertEqual(self.select(b'SIGKEY', grip), b'OK\n')
            self.assertTrue(self.server.sign_key_ok)
        for grip, code in ((b'3' * 40, GPGErrorCode.WrongKeyUsage),
                           (b'0' * 40, GPGErrorCode.NoSecKey)):
            agent_before = len(self.agent_writer.data)
            self.assertIn(b'ERR %d ' % code, self.select(b'SIGKEY', grip))
            self.assertEqual(len(self.agent_writer.data), agent_before)
            self.assertFalse(self.server.sign_key_ok)
            self.assert_rejected(self.server.command_PKSIGN(None))
        self.timer_mock.assert_not_called()

    def test_002_key_selection_replaces_previous_key(self) -> None:
        # gpg-agent has one selected key for both SIGKEY and SETKEY
        self.select(b'SETKEY', b'3' * 40)
        self.select(b'SIGKEY', b'1' * 40)
        self.assertFalse(self.server.decrypt_key_ok)
        self.assert_rejected(self.server.command_PKDECRYPT(None))
        self.select(b'SIGKEY', b'1' * 40)
        self.select(b'SETKEY', b'3' * 40)
        self.assertFalse(self.server.sign_key_ok)
        self.assert_rejected(self.server.command_PKSIGN(None))
        self.timer_mock.assert_not_called()

    def test_003_agent_error_does_not_select(self) -> None:
        agent_reader = asyncio.StreamReader()
        agent_reader.feed_data(b'ERR 1 test\n')
        self.server.agent_reader = agent_reader
        self.loop.run_until_complete(
            self.server.command_SETKEY(b'3' * 40))
        self.assertFalse(self.server.decrypt_key_ok)
        self.assertEqual(self.client_writer.data[-1], b'ERR 1 test\n')

    def test_004_reset_clears_selection(self) -> None:
        self.select(b'SETKEY', b'3' * 40)
        agent_reader = asyncio.StreamReader()
        agent_reader.feed_data(b'OK\n')
        self.server.agent_reader = agent_reader
        self.loop.run_until_complete(self.server.command_RESET(None))
        self.assertFalse(self.server.decrypt_key_ok)
        self.assert_rejected(self.server.command_PKDECRYPT(None))

    def test_005_listing_parses_stub_and_flags(self) -> None:
        listing = b'\n'.join([
            b'sec:u:2048:1:AAAAAAAAAAAAAAAA:1:::u:::cESCA:::#:::23::0:',
            b'fpr:::::::::' + b'A' * 40 + b':',
            b'grp:::::::::' + b'0' * 40 + b':',
            b'uid:u::::1::X::User <u@example.org>::::::::::0:',
            b'ssb:e:2048:1:BBBBBBBBBBBBBBBB:1:2:::::e:::+:::23:',
            b'fpr:::::::::' + b'B' * 40 + b':',
            b'grp:::::::::' + b'3' * 40 + b':',
            b'ssb:u:2048:1:CCCCCCCCCCCCCCCC:1::::::s:::+:::23:',
            b'fpr:::::::::' + b'C' * 40 + b':',
            b'grp:::::::::' + b'1' * 40 + b':',
            b'',
        ])
        with mock.patch('subprocess.check_output', return_value=listing):
            self.server.update_keygrip_map()
        keys = self.server.keygrip_map
        self.assertFalse(keys[b'0' * 40].can_sign())
        self.assertFalse(keys[b'0' * 40].can_encrypt())
        # expired (validity 'e') encryption subkey still decrypts old mail
        self.assertTrue(keys[b'3' * 40].can_encrypt())
        self.assertFalse(keys[b'3' * 40].can_sign())
        self.assertTrue(keys[b'1' * 40].can_sign())
        self.assertFalse(keys[b'1' * 40].can_encrypt())

    def test_010_real_agent(self) -> None:
        # pylint: disable=too-many-locals,too-many-statements
        with tempfile.TemporaryDirectory() as tmp:
            srv_home = os.path.join(tmp, 'server')
            cli_home = os.path.join(tmp, 'client')
            os.mkdir(srv_home, 0o700)
            os.mkdir(cli_home, 0o700)
            s_env = dict(os.environ, GNUPGHOME=srv_home, LC_ALL='C')
            c_env = dict(os.environ, GNUPGHOME=cli_home, LC_ALL='C')
            nopw = ['gpg', '--batch', '--pinentry-mode', 'loopback',
                    '--passphrase', '']
            subprocess.run(nopw + ['--quick-gen-key', 'Usage <u@example.org>',
                                   'rsa2048', 'cert', 'never'],
                           env=s_env, check=True, capture_output=True)
            out = subprocess.check_output(
                ['gpg', '--with-colons', '-K'], env=s_env).decode()
            fpr = [line.split(':')[9] for line in out.splitlines()
                   if line.startswith('fpr:')][0]
            for usage in ('sign', 'encr'):
                subprocess.run(nopw + ['--quick-add-key', fpr, 'rsa2048',
                                       usage, 'never'],
                               env=s_env, check=True, capture_output=True)
            out = subprocess.check_output(
                ['gpg', '--with-colons', '--with-keygrip', '-K'],
                env=s_env).decode()
            grips: Dict[str, str] = {}
            cur_cap = ''
            for line in out.splitlines():
                parts = line.split(':')
                if parts[0] in ('sec', 'ssb'):
                    cur_cap = parts[11]
                elif parts[0] == 'grp':
                    grips[cur_cap] = parts[9]
            pub = subprocess.check_output(
                ['gpg', '--batch', '--export', fpr], env=s_env)
            subprocess.run(['gpg', '--batch', '--no-autostart', '--import'],
                           input=pub, env=c_env, check=True,
                           capture_output=True)
            ct = subprocess.check_output(
                ['gpg', '--batch', '--no-autostart', '--trust-model',
                 'always', '--throw-keyids', '--encrypt', '-r', fpr],
                input=b'anonymous recipient test\n', env=c_env)
            subprocess.run(['gpgconf', '--homedir', cli_home, '--kill', 'all'],
                           check=False)
            sock_path = subprocess.check_output(
                ['gpgconf', '--list-dirs', 'agent-socket'],
                env=c_env).decode().strip()
            os.makedirs(os.path.dirname(sock_path), mode=0o700, exist_ok=True)

            prompts: List[str] = []
            conn_tasks: List[asyncio.Task[None]] = []
            cfg = configparser.ConfigParser()
            cfg.read_string(
                f'[DEFAULT]\ngnupghome = {srv_home}\n'
                'pksign_autoaccept = no\npkdecrypt_autoaccept = yes\n')

            class RecordingServer(GpgServer):
                def request_timer(self, name: str) -> None:
                    prompts.append(name)
                    if name == 'PKSIGN':
                        raise Filtered

            def on_conn(reader: asyncio.StreamReader,
                        writer: asyncio.StreamWriter) -> None:
                srv = RecordingServer(reader, writer, 'testvm')
                srv.load_config(cfg['DEFAULT'])
                conn_tasks.append(asyncio.ensure_future(srv.run()))

            if os.path.exists(sock_path):
                os.unlink(sock_path)
            unix_srv = self.loop.run_until_complete(
                asyncio.start_unix_server(on_conn, sock_path))
            try:
                async def check_raw_assuan() -> None:
                    reader, writer = await asyncio.open_unix_connection(
                        sock_path)
                    try:
                        async def cmd(line: str) -> bytes:
                            writer.write(line.encode() + b'\n')
                            await writer.drain()
                            return await asyncio.wait_for(
                                reader.readline(), 30)

                        self.assertTrue(
                            (await reader.readline()).startswith(b'OK'))
                        self.assertIn(b'Wrong key usage',
                                      await cmd(f'SETKEY {grips["s"]}'))
                        self.assertIn(b'Unusable secret key',
                                      await cmd('PKDECRYPT'))
                        self.assertIn(b'Wrong key usage',
                                      await cmd(f'SIGKEY {grips["e"]}'))
                        self.assertEqual(await cmd(f'SETKEY {grips["e"]}'),
                                         b'OK\n')
                        self.assertEqual(await cmd(f'SIGKEY {grips["s"]}'),
                                         b'OK\n')
                        self.assertIn(b'Unusable secret key',
                                      await cmd('PKDECRYPT'))
                        await cmd('BYE')
                    finally:
                        writer.close()

                self.loop.run_until_complete(check_raw_assuan())
                self.assertEqual(prompts, [])

                async def decrypt() -> Tuple[int, bytes, bytes]:
                    proc = await asyncio.create_subprocess_exec(
                        'gpg', '--batch', '--no-tty', '--no-autostart',
                        '--try-secret-key', fpr, '--decrypt',
                        env=c_env, stdin=asyncio.subprocess.PIPE,
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.PIPE)
                    out_b, err_b = await proc.communicate(ct)
                    assert proc.returncode is not None
                    return proc.returncode, out_b, err_b

                rc, dec_out, dec_err = self.loop.run_until_complete(decrypt())
                self.assertEqual(rc, 0, dec_err.decode('utf-8', 'replace'))
                self.assertEqual(dec_out, b'anonymous recipient test\n')
                self.assertEqual(prompts, ['PKDECRYPT'])
            finally:
                unix_srv.close()
                with contextlib.suppress(asyncio.TimeoutError):
                    self.loop.run_until_complete(
                        asyncio.wait_for(unix_srv.wait_closed(), 10))
                if conn_tasks:
                    with contextlib.suppress(asyncio.TimeoutError):
                        self.loop.run_until_complete(
                            asyncio.wait_for(
                                asyncio.gather(*conn_tasks,
                                               return_exceptions=True),
                                5))
                for home in (cli_home, srv_home,
                             srv_home + '/qubes-auto-keyring'):
                    subprocess.run(['gpgconf', '--homedir', home,
                                    '--kill', 'all'], check=False)
