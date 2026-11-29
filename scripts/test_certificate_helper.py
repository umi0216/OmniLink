# Compatibility discovery; canonical tests are in tests/python/.
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from tests.python.test_certificate_helper import *
if __name__=='__main__':
    import unittest
    unittest.main()
