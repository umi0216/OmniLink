"""Guard module direction and local documentation links after directory changes."""
from pathlib import Path
import re
import unittest
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[2]


class ArchitectureTests(unittest.TestCase):
    def test_components_do_not_depend_on_application_or_other_components(self):
        # Explicit dependency sets keep independent components independently usable.
        base = {'httpx', 'model', 'security', 'storage', 'transport', 'observability'}
        components = {'certificates', 'cluster', 'control', 'authorization', 'discovery', 'node', 'connectivity', 'access', 'egress', 'ingress', 'operations', 'platform', 'ipam', 'mesh', 'routing'}
        for path in (ROOT / 'internal').rglob('*.go'):
            if path.name.endswith('_test.go'):
                continue
            owner = path.relative_to(ROOT / 'internal').parts[0]
            if owner in {'app', 'cli'}:
                continue
            allowed = base | {owner} if owner in components else base if owner in base else {owner}
            for dependency in re.findall(r'"stunturn/internal/([^"/]+)(?:/[^" ]+)?"', path.read_text()):
                with self.subTest(source=str(path.relative_to(ROOT)), dependency=dependency):
                    self.assertIn(dependency, allowed)

    def test_local_markdown_links_resolve(self):
        paths = [ROOT / 'README.md']
        for folder in ('docs', 'scripts', 'deploy', 'tests'):
            paths.extend((ROOT / folder).rglob('*.md'))
        for path in paths:
            for target in re.findall(r'\]\(([^)]+)\)', path.read_text()):
                target = target.split()[0].strip('<>')
                parsed = urlsplit(target)
                if parsed.scheme or not parsed.path:
                    continue
                with self.subTest(source=str(path.relative_to(ROOT)), target=target):
                    self.assertTrue((path.parent / unquote(parsed.path)).exists())
