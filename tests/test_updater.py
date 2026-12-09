"""Unit tests for GitHub Releases updater and SHA-256 verification."""

import hashlib
import io
import os
import pathlib
import shutil
import sys
import tempfile
import unittest
from unittest import mock
import zipfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import updater


class UpdaterTests(unittest.TestCase):
    def test_version_comparison(self):
        self.assertTrue(updater.is_newer_version("v2.5.0", "2.4.1"))
        self.assertTrue(updater.is_newer_version("2.10.0", "2.9.9"))
        self.assertFalse(updater.is_newer_version("2.5.0", "2.5.0"))
        self.assertFalse(updater.is_newer_version("2.4.9", "2.5.0"))
        self.assertFalse(updater.is_newer_version("", "2.5.0"))

    def test_parses_release_payload_and_sha256sums(self):
        payload = {
            "tag_name": "v2.6.0",
            "name": "CampusKeeper 2.6.0",
            "body": "新特性：支持自动更新",
            "html_url": "https://github.com/AronKenway/CampusKeeper/releases/tag/v2.6.0",
            "assets": [
                {
                    "name": "CampusKeeper-Setup-2.6.0.exe",
                    "browser_download_url": "https://github.com/AronKenway/CampusKeeper/releases/download/v2.6.0/CampusKeeper-Setup-2.6.0.exe",
                    "size": 50000000,
                },
                {
                    "name": "CampusKeeper_Upgrade_2.6.0.zip",
                    "browser_download_url": "https://github.com/AronKenway/CampusKeeper/releases/download/v2.6.0/CampusKeeper_Upgrade_2.6.0.zip",
                    "size": 45000000,
                },
                {
                    "name": "SHA256SUMS.txt",
                    "browser_download_url": "https://github.com/AronKenway/CampusKeeper/releases/download/v2.6.0/SHA256SUMS.txt",
                    "size": 200,
                },
            ],
        }
        info = updater.parse_release_payload(payload)
        self.assertEqual(info.version, "2.6.0")
        self.assertEqual(info.upgrade_asset_name, "CampusKeeper_Upgrade_2.6.0.zip")
        self.assertIn("CampusKeeper-Setup-2.6.0.exe", info.installer_asset_url)
        self.assertIn("SHA256SUMS.txt", info.checksums_url)

        sums = updater.parse_sha256sums(
            f"{'a' * 64}  CampusKeeper_Upgrade_2.6.0.zip\n{'b' * 64} *CampusKeeper-Setup-2.6.0.exe\n"
        )
        self.assertEqual(sums["campuskeeper_upgrade_2.6.0.zip"], "a" * 64)
        self.assertEqual(sums["campuskeeper-setup-2.6.0.exe"], "b" * 64)

    def test_download_verifies_sha256_and_stages_valid_zip(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("CampusKeeper_Upgrade_2.6.0/Upgrade-CampusKeeper.ps1", "# ok")
            zf.writestr("CampusKeeper_Upgrade_2.6.0/payload/CampusKeeper.exe", b"EXE")
            zf.writestr("CampusKeeper_Upgrade_2.6.0/payload/_internal/python311.dll", b"DLL")
        zip_bytes = buf.getvalue()
        good_sha = hashlib.sha256(zip_bytes).hexdigest()

        release = updater.ReleaseInfo(
            version="2.6.0",
            tag="v2.6.0",
            name="2.6.0",
            notes="",
            published_at="",
            html_url="https://github.com/AronKenway/CampusKeeper/releases/tag/v2.6.0",
            upgrade_asset_name="CampusKeeper_Upgrade_2.6.0.zip",
            upgrade_asset_url="https://github.com/AronKenway/CampusKeeper/releases/download/v2.6.0/CampusKeeper_Upgrade_2.6.0.zip",
            upgrade_asset_size=len(zip_bytes),
            installer_asset_name="",
            installer_asset_url="",
            checksums_url="https://github.com/AronKenway/CampusKeeper/releases/download/v2.6.0/SHA256SUMS.txt",
        )

        def fake_open(url, timeout=15, accept="*/*"):
            if url.endswith("SHA256SUMS.txt"):
                return io.BytesIO(f"{good_sha}  CampusKeeper_Upgrade_2.6.0.zip\n".encode())
            return io.BytesIO(zip_bytes)

        with mock.patch.object(updater, "_open_url", side_effect=fake_open):
            ps1, stage_dir = updater.download_and_stage_upgrade(release)
        try:
            self.assertTrue(os.path.isfile(ps1))
        finally:
            shutil.rmtree(stage_dir, ignore_errors=True)

        # Bad checksum must be rejected!
        def fake_open_bad(url, timeout=15, accept="*/*"):
            if url.endswith("SHA256SUMS.txt"):
                return io.BytesIO(f"{'0' * 64}  CampusKeeper_Upgrade_2.6.0.zip\n".encode())
            return io.BytesIO(zip_bytes)

        with mock.patch.object(updater, "_open_url", side_effect=fake_open_bad):
            with self.assertRaises(updater.UpdateError):
                updater.download_and_stage_upgrade(release)

    def test_rejects_non_https_download_url(self):
        with self.assertRaises(updater.UpdateError):
            updater._validate_https_url("http://example.com/update.zip")

    def test_close_event_accepts_when_really_quit_is_set(self):
        from types import SimpleNamespace
        import campus_keeper_app as app_mod

        fake_win = SimpleNamespace(_really_quit=True, settings={"close_to_tray": True})
        fake_event = mock.Mock()

        app_mod.MainWindow.closeEvent(fake_win, fake_event)
        fake_event.accept.assert_called_once()
        fake_event.ignore.assert_not_called()

    @unittest.skipUnless(os.name == "nt", "Windows PowerShell upgrader test")
    def test_launch_in_place_upgrade_actually_replaces_files(self):
        root = tempfile.mkdtemp(prefix="ck_e2e_upg_")
        try:
            target = os.path.join(root, "Client Dir")
            os.makedirs(os.path.join(target, "_internal"), exist_ok=True)
            with open(os.path.join(target, "CampusKeeper.exe"), "wb") as f:
                f.write(b"OLD_EXE_v262")
            with open(os.path.join(target, "_internal", "python311.dll"), "wb") as f:
                f.write(b"OLD_DLL")

            pkg = os.path.join(root, "pkg")
            os.makedirs(os.path.join(pkg, "payload", "_internal"), exist_ok=True)
            ps1_src = pathlib.Path(__file__).resolve().parents[1] / "upgrade_assets" / "Upgrade-CampusKeeper.ps1"
            ps1_dst = os.path.join(pkg, "Upgrade-CampusKeeper.ps1")
            # Write with single UTF-8 BOM just like build_upgrade.ps1
            with open(ps1_dst, "w", encoding="utf-8-sig") as dst:
                dst.write(ps1_src.read_text(encoding="utf-8-sig").lstrip("\ufeff"))
            with open(os.path.join(pkg, "payload", "CampusKeeper.exe"), "wb") as f:
                f.write(b"NEW_EXE_v271")
            with open(os.path.join(pkg, "payload", "_internal", "python311.dll"), "wb") as f:
                f.write(b"NEW_DLL")

            proc = updater.launch_in_place_upgrade(ps1_dst, target, 999999, no_launch=True)
            try:
                rc = proc.wait(timeout=30)
            except Exception:
                proc.kill()
                raise
            self.assertEqual(rc, 0)
            with open(os.path.join(target, "CampusKeeper.exe"), "rb") as f:
                self.assertEqual(f.read(), b"NEW_EXE_v271")
            backups = [n for n in os.listdir(target) if n.startswith("CampusKeeper-backup-")]
            self.assertEqual(len(backups), 1)
        finally:
            shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
