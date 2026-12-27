import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ssh_config_audit import audit, main


class SSHConfigAuditTests(unittest.TestCase):
    def test_valid_host_stanzas_and_comments(self):
        self.assertEqual(audit('Host work *.corp\n  HostName "git.example.com" # note\n  User dev\n  Port 2222\n  IdentitiesOnly yes'), [])

    def test_duplicate_pattern_case_insensitive(self):
        errors = audit("Host Prod\nHost prod\n")
        self.assertTrue(any("duplicate Host" in error for error in errors))

    def test_invalid_port_and_boolean(self):
        errors = audit("Host box\nPort 70000\nForwardAgent maybe\n")
        self.assertEqual(len(errors), 2)

    def test_directive_specific_choice_values(self):
        valid = audit("Host box\nIdentitiesOnly yes\nForwardAgent no\nForwardX11 yes\nCompression no\nRequestTTY force\nRequestTTY auto\n")
        self.assertEqual(valid, [])
        invalid = audit("IdentitiesOnly ask\nForwardAgent auto\nForwardX11 ask\nCompression force\nRequestTTY ask\n")
        self.assertEqual(len(invalid), 5)
        self.assertTrue(all("requires one valid value" in finding for finding in invalid))

    def test_missing_values_and_unknown_directive(self):
        errors = audit("Host\nInclude\nSurprise yes\n")
        self.assertEqual(len(errors), 3)

    def test_bad_quotes(self):
        self.assertTrue(any("invalid quoting" in error for error in audit('Host "unterminated')))

    def test_cli_json_and_missing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config"
            path.write_text("Host box\nPort nope\n", encoding="utf-8")
            with patch("sys.stdout") as output:
                self.assertEqual(main([str(path), "--json"]), 1)
                report = json.loads("".join(call.args[0] for call in output.write.call_args_list))
            self.assertFalse(report["valid"])
            self.assertEqual(main([str(Path(tmp) / "missing")]), 2)


if __name__ == "__main__":
    unittest.main()
