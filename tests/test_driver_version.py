import io
import pathlib
import sys
import tempfile
import unittest
import zipfile
from unittest import mock


sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import campus_keeper as ck


class EdgeDriverVersionTests(unittest.TestCase):
    def test_rejects_different_major_versions(self):
        driver_output = "Microsoft Edge WebDriver 148.0.3967.54 (abc123)"

        self.assertFalse(
            ck.edge_driver_version_compatible("150.0.4078.48", driver_output)
        )

    def test_accepts_same_first_three_version_components(self):
        driver_output = "Microsoft Edge WebDriver 150.0.4078.48 (abc123)"

        self.assertTrue(
            ck.edge_driver_version_compatible("150.0.4078.99", driver_output)
        )

    def test_rejects_same_major_but_different_build(self):
        driver_output = "Microsoft Edge WebDriver 150.0.4079.48 (abc123)"

        self.assertFalse(
            ck.edge_driver_version_compatible("150.0.4078.99", driver_output)
        )

    def test_edge_driver_path_is_based_on_runtime_dir(self):
        runtime_dir = r"C:\CampusKeeperPortable"

        self.assertEqual(
            ck.make_edge_driver_path(runtime_dir),
            r"C:\CampusKeeperPortable\drivers\msedgedriver.exe",
        )

    def test_decodes_utf16_latest_release_response(self):
        data = "154.0.4258.37\r\n".encode("utf-16")

        self.assertEqual(ck.decode_edge_release_version(data), "154.0.4258.37")

    @mock.patch.object(ck, "get_latest_edge_driver_version")
    def test_download_versions_fall_back_to_latest_compatible_build(self, latest):
        latest.return_value = "154.0.4258.37"

        versions = list(ck.edge_driver_download_versions("154.0.4258.12"))

        self.assertEqual(versions, ["154.0.4258.12", "154.0.4258.37"])

    @mock.patch.object(ck, "get_latest_edge_driver_version")
    def test_download_versions_reject_different_major(self, latest):
        latest.return_value = "155.0.4300.1"

        versions = list(ck.edge_driver_download_versions("154.0.4258.12"))

        self.assertEqual(versions, ["154.0.4258.12"])

    @mock.patch.object(ck, "get_latest_edge_driver_version")
    def test_exact_download_is_attempted_before_the_release_lookup(self, latest):
        versions = ck.edge_driver_download_versions("154.0.4258.12")
        self.assertEqual(next(versions), "154.0.4258.12")
        latest.assert_not_called()

    def test_update_keeps_old_driver_until_downloaded_binary_matches(self):
        for matches in (False, True):
            with self.subTest(matches=matches), tempfile.TemporaryDirectory() as folder:
                driver = pathlib.Path(folder) / "msedgedriver.exe"
                driver.write_bytes(b"old")
                response = io.BytesIO()
                with zipfile.ZipFile(response, "w") as archive:
                    archive.writestr("msedgedriver.exe", b"new")
                response.seek(0)

                def output(path=None):
                    is_old = pathlib.Path(path or driver).read_bytes() == b"old"
                    return "156.0.4314.50" if is_old or not matches else "157.0.4341.42"

                with mock.patch.object(ck, "EDGE_DRIVER_PATH", str(driver)), \
                     mock.patch.object(ck, "get_installed_edge_version", return_value="157.0.4341.42"), \
                     mock.patch.object(ck, "edge_urlopen", return_value=response) as download, \
                     mock.patch.object(ck, "get_edge_driver_version_output", side_effect=output):
                    self.assertEqual(ck.ensure_compatible_edge_driver(), matches)
                download.assert_called_once()
                self.assertTrue(download.call_args.args[0].endswith("/157.0.4341.42/edgedriver_win64.zip"))
                self.assertEqual(driver.read_bytes(), b"new" if matches else b"old")
                backups = list(driver.parent.glob("*_backup.exe"))
                self.assertEqual([path.read_bytes() for path in backups], [b"old"] if matches else [])


if __name__ == "__main__":
    unittest.main()
