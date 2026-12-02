import os
import pathlib
import sys
import tempfile
import unittest


sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from account_store import Account, AccountStore
from app_state import mask_username, next_enabled_account


@unittest.skipUnless(os.name == "nt", "DPAPI storage is Windows-only")
class AccountStoreTests(unittest.TestCase):
    def test_encrypted_store_round_trip_and_delete(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "pool.dat")
            store = AccountStore(path)
            account = Account.create("账号 A", "demo-user", "demo-password")

            store.add(account)
            loaded = store.load()

            self.assertEqual(len(loaded), 1)
            self.assertEqual(loaded[0].username, "demo-user")
            self.assertEqual(loaded[0].password, "demo-password")
            with open(path, "rb") as file:
                encrypted = file.read()
            self.assertNotIn(b"demo-user", encrypted)
            self.assertNotIn(b"demo-password", encrypted)

            store.delete(account.id)
            self.assertEqual(store.load(), [])

    def test_move_changes_rotation_order(self):
        with tempfile.TemporaryDirectory() as directory:
            store = AccountStore(os.path.join(directory, "pool.dat"))
            first = Account.create("A", "a", "a-pass")
            second = Account.create("B", "b", "b-pass")
            store.save([first, second])

            store.move(second.id, -1)

            self.assertEqual([item.id for item in store.load()], [second.id, first.id])


class RotationHelpersTests(unittest.TestCase):
    def test_next_account_wraps_and_skips_disabled(self):
        first = Account.create("A", "a", "pass")
        second = Account.create("B", "b", "pass", enabled=False)
        third = Account.create("C", "c", "pass")

        selected = next_enabled_account([first, second, third], first.id)

        self.assertEqual(selected.id, third.id)
        self.assertEqual(next_enabled_account([first, second, third], third.id).id, first.id)

    def test_username_is_masked(self):
        self.assertEqual(mask_username("1234567890"), "1234****90")


if __name__ == "__main__":
    unittest.main()

