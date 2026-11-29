#!/usr/bin/env python3
"""Create the same source archive used by the deployment scripts."""
import sys
from pathlib import Path
sys.path.append( str(Path(__file__).resolve().parents[1]))
from lib.workspace import ROOT, source_archive, source_version

if __name__ == '__main__':
    destination = ROOT / 'bin' / ('omnilink-source-' + source_version() + '.tar.gz')
    destination.parent.mkdir(exist_ok=True)
    destination.write_bytes(source_archive())
    print(destination.relative_to(ROOT))
