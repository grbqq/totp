"""cli.py testleri."""

import io
import unittest
from contextlib import redirect_stderr, redirect_stdout

from totp import cli
from totp.otp import decode_secret

SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"


class CliTests(unittest.TestCase):
    def run_cli(self, argv):
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = cli.main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_code_at_fixed_time(self):
        code, out, _ = self.run_cli(["code", SECRET, "--at", "59", "--digits", "8"])
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), "94287082")

    def test_hotp_counter(self):
        code, out, _ = self.run_cli(["code", SECRET, "--counter", "0"])
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), "755224")

    def test_verify_valid(self):
        code, out, _ = self.run_cli(["verify", SECRET, "94287082", "--at", "59", "--digits", "8"])
        self.assertEqual(code, 0)
        self.assertIn("geçerli", out)

    def test_verify_invalid(self):
        code, out, _ = self.run_cli(["verify", SECRET, "000000", "--at", "59", "--digits", "8"])
        self.assertEqual(code, 1)
        self.assertIn("geçersiz", out)

    def test_secret_command(self):
        code, out, _ = self.run_cli(["secret", "--bytes", "20"])
        self.assertEqual(code, 0)
        secret = out.strip()
        self.assertEqual(len(secret), 32)
        self.assertEqual(len(decode_secret(secret)), 20)

    def test_invalid_secret_exit_code(self):
        code, _, err = self.run_cli(["code", "!!!", "--at", "59"])
        self.assertEqual(code, 2)
        self.assertIn("geçersiz", err)

    def test_iso_time_accepted(self):
        code, out, _ = self.run_cli(["code", SECRET, "--at", "1970-01-01T00:00:59+00:00", "--digits", "8"])
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), "94287082")


if __name__ == "__main__":
    unittest.main()
