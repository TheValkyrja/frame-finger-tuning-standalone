"""Offline regression tests. No certificate, socket or service operations."""
import contextlib
import io
import json
import runpy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch


class PairAttempt(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home = Path(tmp.name).resolve()
        selection = home / '.local/share/frame-finger-release/selection.json'
        selection.parent.mkdir(parents=True)
        selection.touch()
        base = home / 'test-auto'
        self.pairs = base / 'pairs'
        self.pairs.mkdir(parents=True)
        (base / 'port').write_text('1')
        for filename in ['leaf.key', 'leaf.pem']:
            (base / filename).touch()
        with patch('os.umask'):
            self.install = runpy.run_path(str(Path(__file__).with_name('pair-head.py')))['install']
        self.service = Mock()
        self.install.__globals__.update(
            home=home, base=base, unit=home / 'test.service',
            service=self.service, pairing_command=Mock(return_value=Mock(returncode=0)))
        self.enterContext(patch('os.getuid', create=True, return_value=1))
        self.enterContext(patch('socket.gethostname', return_value='fixture'))
        self.enterContext(patch('ssl.PEM_cert_to_DER_cert', return_value=b''))
        self.ident = 'a' * 32

    def attempt(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.install(self.ident, '', '', report=True)
        return json.loads(out.getvalue())['created']

    def test_retry_preserves_existing_pair(self):
        self.assertTrue(self.attempt())
        path = self.pairs / self.ident
        previous = path.read_bytes()
        self.assertFalse(self.attempt())
        self.service.side_effect = OSError
        with self.assertRaises(OSError):
            self.attempt()
        self.assertTrue(path.read_bytes() == previous)

    def test_failure_removes_only_new_entry(self):
        previous = self.pairs / ('b' * 32)
        previous.touch()
        self.service.side_effect = OSError
        with self.assertRaises(OSError):
            self.attempt()
        self.assertEqual(list(self.pairs.iterdir()), [previous])


if __name__ == '__main__':
    unittest.main()
