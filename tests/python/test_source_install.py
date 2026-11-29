"""A renamed package must disappear from the next installed source snapshot."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.append(str(Path(__file__).resolve().parents[2] / 'scripts'))
from lib.source_install import INSTALL_CODE, source_install_command
from lib.workspace import source_archive


class SourceInstallTests(unittest.TestCase):
    def test_install_replaces_tree_and_retains_previous_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, destination = root / 'source', root / 'target' / 'src'
            (source / 'internal' / 'app').mkdir(parents=True)
            (source / 'go.mod').write_text('module example\n')
            (source / 'internal' / 'app' / 'app.go').write_text('package app\n')
            (destination / 'internal' / 'access').mkdir(parents=True)
            old = destination / 'internal' / 'access' / 'old.go'
            old.write_text('package access\n')
            config = destination.parent / 'config.json'
            config.write_text('preserve runtime config')
            archive = source_archive(source)
            result = subprocess.run([sys.executable, '-c', INSTALL_CODE, str(destination)], input=archive, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(old.exists())
            self.assertTrue((destination / 'internal' / 'app' / 'app.go').is_file())
            self.assertTrue((destination.parent / 'src.previous' / 'internal' / 'access' / 'old.go').is_file())
            self.assertEqual(config.read_text(), 'preserve runtime config')
            failure = subprocess.run([sys.executable, '-c', INSTALL_CODE, str(destination)], input=b'invalid archive', capture_output=True)
            self.assertNotEqual(failure.returncode, 0)
            self.assertTrue((destination / 'go.mod').is_file())
            self.assertFalse(list(destination.parent.glob('.source-*')))

    def test_command_restricts_managed_destination(self):
        self.assertTrue(source_install_command('/opt/stun-turn/src').startswith('sudo python3'))
        with self.assertRaises(ValueError):
            source_install_command('/etc')
