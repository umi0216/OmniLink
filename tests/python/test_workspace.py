"""Release packaging must match its version and exclude private/generated files."""
import io
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
sys.path.append(str(Path(__file__).resolve().parents[2] / 'scripts'))
from lib.workspace import source_archive, source_files, source_version


class SourceManifestTests(unittest.TestCase):
    def test_archive_and_version_round_trip_include_tests(self):
        with tempfile.TemporaryDirectory() as source, tempfile.TemporaryDirectory() as extracted:
            root = Path(source)
            for name, content in {
                'go.mod': 'module example\n',
                'internal/app/app.go': 'package app\n',
                'tests/python/test_example.py': '# regression\n',
                'docs/architecture/engineering.md': 'Architecture\n',
                '.editorconfig': 'root = true\n',
                'Makefile': 'build:\n\techo build\n',
                '.local/credentials.json': 'PRIVATE',
                'scripts/__pycache__/module.pyc': 'CACHE',
                'internal/.env': 'PRIVATE',
                'scripts/.local/private.json': 'PRIVATE',
            }.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content)
            archive = source_archive(root)
            self.assertEqual(archive, source_archive(root))
            with tarfile.open(fileobj=io.BytesIO(archive), mode='r:gz') as tar:
                names = tar.getnames()
                self.assertIn('tests/python/test_example.py', names)
                self.assertFalse(any('.local' in name or '__pycache__' in name or '.env' in name for name in names))
                tar.extractall(extracted, filter='data')
            self.assertEqual(source_version(root), source_version(extracted))
            original = source_version(root)
            (root / 'tests/python/test_example.py').write_text('# changed test\n')
            self.assertNotEqual(original, source_version(root))

    def test_source_symlinks_cannot_escape_into_private_profile(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'internal').mkdir()
            secret = root / 'secret'
            secret.write_text('PRIVATE')
            (root / 'internal' / 'linked.go').symlink_to(secret)
            with self.assertRaisesRegex(ValueError, 'symlink'):
                source_archive(root)

    def test_old_python_imports_point_to_current_implementations(self):
        import deploy
        import deployment_policy
        from deployment import deploy as implementation
        from deployment import policy
        self.assertIs(deploy, implementation)
        self.assertIs(deployment_policy, policy)
        self.assertIs(deploy.source_archive, source_archive)
