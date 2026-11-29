"""One source manifest for release versions and deployment archives."""
import gzip
import hashlib
import io
from pathlib import Path
import tarfile

ROOT = Path(__file__).resolve().parents[2]
SOURCE_DIRS = ('cmd', 'internal', 'deploy', 'scripts', 'docs', 'tests', 'experiments')
ROOT_FILES = ('go.mod', 'go.sum', 'README.md', 'AGENTS.md', '.gitignore', '.editorconfig', 'Makefile')
EXCLUDED_DIRS = {'.local', '.git', '.venv', 'node_modules', '__pycache__', 'bin'}


def source_files(root=ROOT):
    root = Path(root)
    selected = []
    for name in ROOT_FILES:
        path = root / name
        if path.is_symlink():
            raise ValueError(f'source symlink is not allowed: {name}')
        if path.is_file():
            selected.append(path)
    for name in SOURCE_DIRS:
        directory = root / name
        if directory.is_symlink():
            raise ValueError(f'source symlink is not allowed: {name}')
        for path in directory.rglob('*'):
            relative = path.relative_to(root)
            if any(part in EXCLUDED_DIRS for part in relative.parts):
                continue
            if path.name == '.env' or path.name.startswith('.env.') or path.suffix in {'.pyc', '.pyo', '.test'}:
                continue
            if path.is_symlink():
                raise ValueError(f'source symlink is not allowed: {relative}')
            if path.is_file():
                selected.append(path)
    return sorted(selected, key=lambda p: p.relative_to(root).as_posix())


def source_version(root=ROOT):
    root = Path(root)
    digest = hashlib.sha256()
    for path in source_files(root):
        digest.update(path.relative_to(root).as_posix().encode() + b'\0' + path.read_bytes())
    return digest.hexdigest()[:16]


def source_archive(root=ROOT):
    root = Path(root)
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out, mode='wb', filename='', mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode='w') as archive:
            for path in source_files(root):
                data = path.read_bytes()
                item = tarfile.TarInfo(path.relative_to(root).as_posix())
                item.size = len(data)
                item.mode = 0o755 if path.stat().st_mode & 0o111 else 0o644
                archive.addfile(item, io.BytesIO(data))
    return out.getvalue()
