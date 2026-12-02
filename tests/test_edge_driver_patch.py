import os
import pathlib
import sys
import unittest
from unittest import mock


sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import edge_driver_patch as patch


class EdgeDriverPatchNetworkTests(unittest.TestCase):
    def test_compatibility_requires_first_three_version_components(self):
        self.assertTrue(
            patch.compatible_driver(
                "Microsoft Edge 156.0.4314.50",
                "Microsoft Edge WebDriver 156.0.4314.50",
            )
        )
        self.assertTrue(
            patch.compatible_driver(
                "156.0.4314.50",
                "156.0.4314.12",
            )
        )
        self.assertFalse(
            patch.compatible_driver(
                "156.0.4314.50",
                "156.0.4315.1",
            )
        )

    def test_missing_or_malformed_driver_is_not_compatible(self):
        self.assertFalse(patch.compatible_driver("156.0.4314.50", ""))
        self.assertFalse(patch.compatible_driver("156.0.4314.50", "unknown"))

    @mock.patch.dict(
        os.environ,
        {
            "HTTP_PROXY": "http://127.0.0.1:7890",
            "HTTPS_PROXY": "http://127.0.0.1:7890",
        },
        clear=True,
    )
    def test_detects_local_proxy_configuration(self):
        self.assertTrue(patch.has_local_proxy_configuration())

    @mock.patch.dict(
        os.environ,
        {
            "HTTP_PROXY": "http://127.0.0.1:7890",
            "HTTPS_PROXY": "http://127.0.0.1:7890",
            "ALL_PROXY": "http://127.0.0.1:7890",
        },
        clear=True,
    )
    def test_direct_environment_removes_proxy_variables(self):
        environment = patch.direct_network_environment()

        self.assertNotIn("HTTP_PROXY", environment)
        self.assertNotIn("HTTPS_PROXY", environment)
        self.assertNotIn("ALL_PROXY", environment)
        self.assertEqual(environment["NO_PROXY"], "*")
        self.assertEqual(environment["no_proxy"], "*")

    @mock.patch.dict(
        os.environ,
        {"HTTPS_PROXY": "http://proxy.example.com:8080"},
        clear=True,
    )
    def test_remote_proxy_is_not_classified_as_local(self):
        self.assertFalse(patch.has_local_proxy_configuration())


if __name__ == "__main__":
    unittest.main()
