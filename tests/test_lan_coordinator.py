"""Tests for LAN peer discovery, leader-standby failover, HMAC auth, and privacy-only mode."""

from copy import deepcopy
from datetime import datetime
import json
import pathlib
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import campus_keeper as core
import campus_keeper_app as app
import lan_coordinator as lan
from account_store import Account
from app_state import DEFAULT_RUNTIME_STATE, DEFAULT_SETTINGS


def make_peer(
    node_id: str,
    name: str,
    *,
    ip: str = "192.168.1.101",
    role_pref: str = "auto",
    can_maintain: bool = True,
    is_leader: bool = False,
    online: bool = True,
    started_at: float = 1000.0,
    last_seen: float = 500.0,
    portal_host: str = "10.4.66.2",
):
    return lan.PeerSnapshot(
        node_id=node_id,
        node_name=name,
        ip=ip,
        subnet=lan.ipv4_subnet_prefix(ip),
        portal_host=portal_host,
        role_pref=role_pref,
        can_maintain=can_maintain,
        is_leader=is_leader,
        online=online,
        portal_auth=online,
        started_at=started_at,
        last_seen=last_seen,
    )


class LanElectionTests(unittest.TestCase):
    def test_deterministic_election_agrees_across_peers_with_no_split_brain(self):
        node_a = make_peer("aaa111", "Laptop-A", ip="192.168.1.100", started_at=1000.0, is_leader=True)
        node_b = make_peer("bbb222", "Laptop-B", ip="192.168.1.102", started_at=1050.0, is_leader=False)

        res_a = lan.elect_leader(node_a, [node_b], now_mono=505.0)
        res_b = lan.elect_leader(node_b, [node_a], now_mono=505.0)

        self.assertEqual(res_a.effective_role, "leader")
        self.assertTrue(res_a.should_maintain)
        self.assertEqual(res_b.effective_role, "standby")
        self.assertFalse(res_b.should_maintain)
        self.assertEqual(res_a.leader_id, res_b.leader_id)
        self.assertEqual(res_b.leader_name, "Laptop-A")

    def test_prefer_leader_beats_auto_and_standby_only_yields(self):
        auto_node = make_peer("aaa", "AutoPC", role_pref="auto", is_leader=True, started_at=900.0)
        pref_node = make_peer("bbb", "MainPC", role_pref="prefer_leader", is_leader=False, started_at=1200.0)
        standby_node = make_peer("ccc", "BackupPC", role_pref="standby_only", is_leader=False, started_at=800.0)

        res_auto = lan.elect_leader(auto_node, [pref_node, standby_node], now_mono=505.0)
        res_pref = lan.elect_leader(pref_node, [auto_node, standby_node], now_mono=505.0)
        res_stby = lan.elect_leader(standby_node, [auto_node, pref_node], now_mono=505.0)

        self.assertEqual(res_pref.effective_role, "leader")
        self.assertEqual(res_auto.effective_role, "standby")
        self.assertEqual(res_stby.effective_role, "standby")

    def test_standby_takes_over_when_leader_times_out_or_fails_to_recover_internet(self):
        leader = make_peer("aaa", "LeaderPC", is_leader=True, last_seen=500.0)
        backup = make_peer("bbb", "BackupPC", is_leader=False, online=False, last_seen=500.0)

        # Leader silent > 25s -> backup immediately becomes leader
        res_timeout = lan.elect_leader(backup, [leader], now_mono=530.0)
        self.assertEqual(res_timeout.effective_role, "leader")
        self.assertTrue(res_timeout.should_maintain)

        # Leader still broadcasting heartbeats, but internet has been offline >= 45s -> failover takeover!
        res_failover = lan.elect_leader(backup, [leader], now_mono=505.0, offline_seconds=50.0)
        self.assertEqual(res_failover.effective_role, "leader_failover")
        self.assertTrue(res_failover.should_maintain)

    def test_privacy_only_never_maintains_and_reports_remote_leader(self):
        roommate = make_peer("rrr", "RoommatePC", role_pref="privacy_only", can_maintain=False)
        leader = make_peer("aaa", "LeaderPC", is_leader=True)

        res = lan.elect_leader(roommate, [leader], now_mono=505.0)
        self.assertEqual(res.effective_role, "privacy_only")
        self.assertFalse(res.should_maintain)
        self.assertIn("LeaderPC", res.summary)

    def test_hmac_secret_verification_blocks_rogue_peers(self):
        coord = lan.LanCoordinator()
        coord.update_local_state(
            enabled=True,
            source_ip="192.168.1.100",
            interface_index=11,
            portal_host="10.4.66.2",
            node_name="HostA",
            role_pref="auto",
            secret="dorm-305",
            can_maintain=True,
            online=True,
            portal_auth=True,
        )

        # Unsigned packet must be rejected when secret is configured
        unsigned = {
            "proto": lan.PROTO_VERSION,
            "node_id": "rogue1",
            "node_name": "Rogue",
            "role_pref": "prefer_leader",
            "can_maintain": True,
            "is_leader": True,
            "online": True,
            "portal_auth": True,
            "portal_host": "10.4.66.2",
            "subnet": "192.168.1",
            "started_at": 100.0,
            "auth_required": False,
        }
        self.assertFalse(coord.ingest_packet(json.dumps(unsigned).encode(), "192.168.1.200"))

        # Wrong secret rejected
        bad = {**unsigned, "node_id": "rogue2", "auth_required": True}
        bad["sig"] = lan.sign_packet(bad, "wrong-secret")
        self.assertFalse(coord.ingest_packet(json.dumps(bad).encode(), "192.168.1.201"))

        # Matching secret accepted
        good = {**unsigned, "node_id": "friend1", "node_name": "FriendPC", "auth_required": True}
        good["sig"] = lan.sign_packet(good, "dorm-305")
        self.assertTrue(coord.ingest_packet(json.dumps(good).encode(), "192.168.1.105"))
        self.assertEqual(len(coord.active_peers()), 1)


class WorkerLanIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.settings = {
            **DEFAULT_SETTINGS,
            "network_mode": "wifi",
            "network_interface_alias": "",
            "client_role": "auto",
            "lan_coop_enabled": True,
        }
        self.state = {**deepcopy(DEFAULT_RUNTIME_STATE), "last_rotation_date": "2000-01-01"}
        self.s_store = mock.Mock()
        self.s_store.load.side_effect = lambda: self.settings.copy()
        self.st_store = mock.Mock()
        self.st_store.load.side_effect = lambda: deepcopy(self.state)
        self.st_store.save.side_effect = lambda v: self.state.update(deepcopy(v))
        self.a_store = mock.Mock()
        self.a_store.load.return_value = [
            Account.create("Acc1", "u1", "p1"),
            Account.create("Acc2", "u2", "p2"),
        ]
        self.worker = app.MaintenanceWorker(self.a_store, self.s_store, self.st_store)
        self.worker._status = mock.Mock()
        self.iface = {"alias": "WLAN 2", "kind": "wifi", "ipv4": "192.168.1.100", "interface_index": 11}

    def test_standby_worker_yields_scheduled_rotation_to_active_lan_leader(self):
        # Inject an active healthy leader peer on the same WiFi subnet
        peer_pkt = {
            "proto": lan.PROTO_VERSION,
            "node_id": "leader99",
            "node_name": "DormMainPC",
            "role_pref": "prefer_leader",
            "can_maintain": True,
            "is_leader": True,
            "online": True,
            "portal_auth": True,
            "portal_host": "10.4.66.2",
            "subnet": "192.168.1",
            "started_at": 100.0,
            "auth_required": False,
        }
        self.worker.lan_coop.update_local_state(
            enabled=True, source_ip="192.168.1.100", interface_index=11,
            portal_host="10.4.66.2", node_name="MyPC", role_pref="auto",
            secret="", can_maintain=True, online=True, portal_auth=True,
        )
        self.assertTrue(self.worker.lan_coop.ingest_packet(json.dumps(peer_pkt).encode(), "192.168.1.105"))

        with mock.patch.object(core, "get_network_interface_info", return_value=self.iface), \
             mock.patch.object(core, "get_portal_session_state", return_value=core.PortalSessionState(True, "注销页", "online")), \
             mock.patch.object(core, "strict_external_net_ok", return_value=True), \
             mock.patch.object(self.worker, "_authenticate") as auth:
            self.worker._perform("cycle")

        # Even though last_rotation_date is overdue (2000-01-01), standby yields so peers never clash!
        auth.assert_not_called()
        self.assertEqual(self.worker._status.call_args.kwargs["maintenance"], "热备待命")
        self.assertIn("DormMainPC", self.worker._status.call_args.kwargs["lan_role"])

    def test_privacy_only_worker_never_loads_accounts_or_contacts_portal(self):
        self.settings["client_role"] = "privacy_only"
        with mock.patch.object(core, "get_network_interface_info", return_value=self.iface), \
             mock.patch.object(core, "get_portal_session_state") as portal, \
             mock.patch.object(core, "strict_external_net_ok", return_value=True), \
             mock.patch.object(self.worker, "_authenticate") as auth:
            self.worker._perform("cycle")

        portal.assert_not_called()
        auth.assert_not_called()
        self.a_store.load.assert_not_called()
        self.assertEqual(self.worker._status.call_args.kwargs["maintenance"], "仅隐私守护")


if __name__ == "__main__":
    unittest.main()
