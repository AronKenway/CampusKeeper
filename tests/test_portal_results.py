import pathlib
import sys
import unittest


sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import campus_keeper as ck


class PortalResultTests(unittest.TestCase):
    def test_classifies_invalid_account(self):
        category, message = ck.classify_login_failure("认证失败：账号或密码错误")

        self.assertEqual(category, "invalid_account")
        self.assertIn("账号", message)

    def test_classifies_capacity_limit(self):
        category, _ = ck.classify_login_failure("当前账号在线终端数已达到上限")

        self.assertEqual(category, "capacity")

    def test_decodes_gb18030_portal_title(self):
        source = "<title>注销页</title>".encode("gb18030")

        self.assertIn("注销页", ck.decode_http_body(source))


if __name__ == "__main__":
    unittest.main()
