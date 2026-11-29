"""Old route entry points must not create unauthorised fixed-source interfaces."""
import contextlib
import importlib.util
import io
from pathlib import Path
import unittest
from unittest.mock import patch


class RetiredExitTests(unittest.TestCase):
    def test_old_plan_and_run_stop_before_system_operations(self):
        path = Path(__file__).resolve().parents[2] / 'scripts/runtime/whole_exit.py'
        spec = importlib.util.spec_from_file_location('retired_exit', path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        for action in ('plan', 'run'):
            with self.subTest(action=action), patch.object(module, 'command') as command, patch('sys.argv', [str(path), action]), contextlib.redirect_stderr(io.StringIO()) as output:
                with self.assertRaises(SystemExit) as raised:
                    module.main()
                self.assertEqual(raised.exception.code, 2)
                self.assertIn('fixed-source routing is retired', output.getvalue())
                command.assert_not_called()
