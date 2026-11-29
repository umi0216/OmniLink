#!/usr/bin/env python3
"""Print the content version of all distributable source files."""
import sys
from pathlib import Path
sys.path.append( str(Path(__file__).resolve().parents[1]))
from lib.workspace import ROOT, source_files, source_version

if __name__ == '__main__':
    print(source_version())
