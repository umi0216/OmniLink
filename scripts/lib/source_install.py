"""Install a source snapshot without leaving modules removed by a refactor."""
import shlex

# Runs on the target under Python, with a gzip source archive on stdin. The old
# snapshot is kept as src.previous; runtime configuration lives outside src.
INSTALL_CODE = r'''
import os, pathlib, shutil, sys, tarfile, tempfile
destination = pathlib.Path(sys.argv[1])
previous = destination.with_name(destination.name + '.previous')
if destination.is_symlink() or previous.is_symlink():
    raise RuntimeError('source snapshot directories must not be symlinks')
destination.parent.mkdir(parents=True, exist_ok=True)
stage = pathlib.Path(tempfile.mkdtemp(prefix='.source-', dir=destination.parent))
try:
    with tarfile.open(fileobj=sys.stdin.buffer, mode='r|gz') as archive:
        archive.extractall(stage, filter='data')
    if not (stage / 'go.mod').is_file():
        raise RuntimeError('source archive is missing go.mod')
    stage.chmod(0o755)
    if previous.exists():
        shutil.rmtree(previous)
    had_previous = destination.exists()
    if had_previous:
        os.rename(destination, previous)
    try:
        os.rename(stage, destination)
    except BaseException:
        if had_previous:
            os.rename(previous, destination)
        raise
finally:
    if stage.exists():
        shutil.rmtree(stage)
'''


def source_install_command(destination):
    if destination not in {'/opt/stun-turn/src', '/opt/stun-turn-client/src'}:
        raise ValueError('unknown managed source directory')
    return 'sudo python3 -c ' + shlex.quote(INSTALL_CODE) + ' ' + shlex.quote(destination)
