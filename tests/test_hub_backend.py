from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "hub" / "app"))

from gateway_manager import GatewayManager  # noqa: E402
from ha_manager import HAManager  # noqa: E402
from pqc_manager import CERT_ALGOS, KEM_PROFILES  # noqa: E402
from sso_manager import SSOTokenManager, derive_spoke_sso_key, verify_password  # noqa: E402
from storage import StateError, StateStore, classify_cidr  # noqa: E402
from wg_manager import WireGuardManager, compute_link_metric, generate_keypair, generate_psk  # noqa: E402


class TestWireGuardPQCHub(unittest.TestCase):
    def _make_store(self, tmp_dir: Path) -> StateStore:
        return StateStore(tmp_dir / "state.json", keypair_fn=generate_keypair, psk_fn=generate_psk)

    def test_cidr_classification_ipv4_ula_gua(self) -> None:
        self.assertEqual(classify_cidr("192.168.10.0/24"), "ipv4")
        self.assertEqual(classify_cidr("fd00:10::/64"), "ipv6-ula")
        self.assertEqual(classify_cidr("fc12:3456::/48"), "ipv6-ula")
        self.assertEqual(classify_cidr("2001:db8:10::/64"), "ipv6-gua")
        self.assertEqual(classify_cidr("2a01:4f8:1234::/48"), "ipv6-gua")

    def test_dual_stack_spoke_creation_and_overlap_detection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = self._make_store(Path(td))
            s1 = store.create_spoke(
                {
                    "name": "berlin",
                    "lan_subnets": ["172.30.10.0/24", "fd00:10::/64", "2001:db8:10::/64"],
                }
            )
            self.assertEqual(s1["tunnel_ip_v4"], "10.100.0.2")
            self.assertEqual(s1["tunnel_ip_v6"], "fd10:100::2")

            with self.assertRaises(StateError):
                store.create_spoke({"name": "dup-v4", "lan_subnets": ["172.30.10.128/25"]})
            with self.assertRaises(StateError):
                store.create_spoke({"name": "dup-ula", "lan_subnets": ["fd00:10::/64"]})
            with self.assertRaises(StateError):
                store.create_spoke({"name": "dup-gua", "lan_subnets": ["2001:db8:10::/64"]})
            with self.assertRaises(StateError):
                store.create_spoke({"name": "dup-hub-v6", "lan_subnets": ["fd10:100::/64"]})

            s2 = store.create_spoke(
                {
                    "name": "munich",
                    "lan_subnets": ["172.30.20.0/24", "fd00:20::/64", "2001:db8:20::/64"],
                }
            )
            self.assertEqual(s2["tunnel_ip_v4"], "10.100.0.3")
            self.assertEqual(s2["tunnel_ip_v6"], "fd10:100::3")

    def test_hub_and_spoke_dual_stack_config_rendering(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            store = self._make_store(tmp)
            store.update_hub(
                {
                    "public_endpoint": "hub1.example.com",
                    "failover_endpoints": ["hub2.example.com", "hub3.example.com"],
                }
            )
            s1 = store.create_spoke(
                {
                    "name": "berlin",
                    "lan_subnets": ["172.30.10.0/24", "fd00:10::/64", "2001:db8:10::/64"],
                }
            )
            s2 = store.create_spoke(
                {
                    "name": "munich",
                    "lan_subnets": ["172.30.20.0/24", "fd00:20::/64", "2001:db8:20::/64"],
                }
            )

            mgr = WireGuardManager(config_dir=tmp / "wg")
            snap = store.snapshot()

            hub_conf = mgr.render_hub_config(snap)
            self.assertIn("10.100.0.1/24, fd10:100::1/64", hub_conf)
            self.assertIn("fd00:10::/64", hub_conf)
            self.assertIn("2001:db8:20::/64", hub_conf)
            self.assertIn("PresharedKey =", hub_conf)

            berlin_conf = mgr.render_spoke_config(snap, s1["id"])
            self.assertIn("Address = 10.100.0.2/24, fd10:100::2/64", berlin_conf)
            self.assertIn("172.30.20.0/24", berlin_conf)
            self.assertIn("fd00:20::/64", berlin_conf)
            self.assertIn("2001:db8:20::/64", berlin_conf)
            self.assertIn("ip6tables -A FORWARD", berlin_conf)
            self.assertIn("Failover Hub #1 Endpoint: hub2.example.com:51820", berlin_conf)
            self.assertIn("Failover Hub #2 Endpoint: hub3.example.com:51820", berlin_conf)

            bundle = mgr.render_spoke_bundle(snap, s2["id"])
            self.assertEqual(
                bundle["hub_endpoints"],
                ["hub1.example.com:51820", "hub2.example.com:51820", "hub3.example.com:51820"],
            )

    def test_selective_routing_matrix(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            store = self._make_store(tmp)
            s1 = store.create_spoke({"name": "s1", "lan_subnets": ["192.168.1.0/24", "fd00:1::/64"]})
            store.create_spoke({"name": "s2", "lan_subnets": ["192.168.2.0/24", "fd00:2::/64"]})
            s3 = store.create_spoke(
                {
                    "name": "s3",
                    "lan_subnets": ["192.168.3.0/24", "fd00:3::/64"],
                    "route_to_all": False,
                    "allowed_spokes": [s1["id"]],
                }
            )
            mgr = WireGuardManager(config_dir=tmp / "wg")
            conf_s3 = mgr.render_spoke_config(store.snapshot(), s3["id"])
            self.assertIn("192.168.1.0/24", conf_s3)
            self.assertIn("fd00:1::/64", conf_s3)
            self.assertNotIn("192.168.2.0/24", conf_s3)
            self.assertNotIn("fd00:2::/64", conf_s3)

    def test_ha_state_sync_replication(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            primary = StateStore(tmp / "primary.json", generate_keypair, generate_psk)
            standby = StateStore(tmp / "standby.json", generate_keypair, generate_psk)
            primary.create_spoke(
                {"name": "berlin", "lan_subnets": ["172.30.10.0/24", "2001:db8:10::/64"]}
            )
            self.assertTrue(standby.replace_from_sync(primary.snapshot()))
            self.assertEqual(standby.get_hub()["public_key"], primary.get_hub()["public_key"])
            self.assertEqual(len(standby.list_spokes()), 1)
            self.assertFalse(standby.replace_from_sync(primary.snapshot()))

    def test_pqc_profiles_cover_required_algorithms(self) -> None:
        self.assertIn("MLKEM1024", KEM_PROFILES["mlkem1024-strict"])
        self.assertIn("SecP384r1MLKEM1024", KEM_PROFILES["mlkem1024-strict"])
        self.assertIn("MLKEM1024", KEM_PROFILES["pqc-full"])
        self.assertIn("MLKEM768", KEM_PROFILES["pqc-full"])
        self.assertIn("X25519MLKEM768", KEM_PROFILES["pqc-full"])
        self.assertIn("ecdsa-p384", CERT_ALGOS)
        self.assertIn("ml-dsa-87", CERT_ALGOS)

    def test_three_node_ha_full_mesh_and_cascading_election(self) -> None:
        peers_for_hub2 = [
            {"node_id": "hub-1", "priority": 100, "wg_ip_v4": "10.250.0.1", "wg_ip_v6": "fd10:250::1", "endpoint": "h1:51821", "public_key": "PUB1"},
            {"node_id": "hub-3", "priority": 80, "wg_ip_v4": "10.250.0.3", "wg_ip_v6": "fd10:250::3", "endpoint": "h3:51821", "public_key": "PUB3"},
        ]
        peers_for_hub3 = [
            {"node_id": "hub-1", "priority": 100, "wg_ip_v4": "10.250.0.1", "wg_ip_v6": "fd10:250::1", "endpoint": "h1:51821", "public_key": "PUB1"},
            {"node_id": "hub-2", "priority": 90, "wg_ip_v4": "10.250.0.2", "wg_ip_v6": "fd10:250::2", "endpoint": "h2:51821", "public_key": "PUB2"},
        ]

        hub2 = HAManager(
            get_state_fn=lambda: {},
            apply_sync_fn=lambda _: None,
            on_role_change_fn=lambda _: None,
            peers_override=peers_for_hub2,
            role_override="standby",
            priority_override=90,
            node_id_override="hub-2",
        )
        hub3 = HAManager(
            get_state_fn=lambda: {},
            apply_sync_fn=lambda _: None,
            on_role_change_fn=lambda _: None,
            peers_override=peers_for_hub3,
            role_override="standby",
            priority_override=80,
            node_id_override="hub-3",
        )

        # Full-mesh wg-ha config includes both peers
        cfg2 = hub2.render_wg_ha_config()
        self.assertIn("PublicKey = PUB1", cfg2)
        self.assertIn("PublicKey = PUB3", cfg2)
        self.assertEqual(hub2.status()["cluster_size"], 3)

        # Both receive heartbeat from Hub-1 at t=1000
        hub2.receive_sync({"node_id": "hub-1", "priority": 100, "is_active": True})
        hub3.receive_sync({"node_id": "hub-1", "priority": 100, "is_active": True})
        t_now = hub2.last_leader_heartbeat or 1000.0

        # After Hub-1 fails (t + 9s), Hub-2 & Hub-3 still see each other (2/3 majority quorum):
        # Hub-2 (prio 90, timeout 8s) becomes leader; Hub-3 (prio 80) stays follower
        hub2.peer_status["hub-3"]["last_seen"] = t_now + 8.0
        hub3.peer_status["hub-2"]["last_seen"] = t_now + 8.0
        self.assertTrue(hub2.evaluate_election(now=t_now + 9.0))
        self.assertTrue(hub2.is_config_leader)
        self.assertFalse(hub3.evaluate_election(now=t_now + 9.0))
        self.assertFalse(hub3.is_config_leader)

        # Hub-2 syncs to Hub-3 -> Hub-3 stays follower
        hub3.receive_sync({"node_id": "hub-2", "priority": 90, "is_active": True, "is_config_leader": True})
        t_h2 = hub3.last_leader_heartbeat or t_now
        self.assertFalse(hub3.evaluate_election(now=t_h2 + 5.0))

        # If Hub-2 ALSO fails (1/3 minority): Hub-3 is fenced while quorum_enforced=True,
        # and promotes when quorum_enforced=False (emergency single-node survival)
        self.assertFalse(hub3.evaluate_election(now=t_h2 + 12.0))
        hub3.quorum_enforced = False
        self.assertTrue(hub3.evaluate_election(now=t_h2 + 12.0))
        self.assertTrue(hub3.is_config_leader)

        # Hub-1 recovers and syncs -> Hub-3 gracefully steps down config leadership (auto-failback)
        hub3.receive_sync({"node_id": "hub-1", "priority": 100, "is_active": True, "is_config_leader": True})
        self.assertFalse(hub3.is_config_leader)

    def test_active_active_cross_hub_transit_map(self) -> None:
        peers = [
            {"node_id": "hub-2", "priority": 90, "wg_ip_v4": "10.250.0.2", "wg_ip_v6": "fd10:250::2", "endpoint": "h2:51821", "public_key": "PUB2"},
            {"node_id": "hub-3", "priority": 80, "wg_ip_v4": "10.250.0.3", "wg_ip_v6": "fd10:250::3", "endpoint": "h3:51821", "public_key": "PUB3"},
        ]
        hub1 = HAManager(
            get_state_fn=lambda: {},
            apply_sync_fn=lambda _: None,
            on_role_change_fn=lambda _: None,
            peers_override=peers,
            role_override="primary",
            priority_override=100,
            node_id_override="hub-1",
        )
        hub1.ha_mode = "active-active"
        hub1.local_online_spokes = ["spoke-berlin"]
        hub1.receive_sync(
            {"node_id": "hub-2", "priority": 90, "is_active": True, "is_config_leader": False, "online_spokes": ["spoke-munich"]}
        )
        hub1.receive_sync(
            {"node_id": "hub-3", "priority": 80, "is_active": True, "is_config_leader": False, "online_spokes": ["spoke-frankfurt"]}
        )

        transit = hub1.get_remote_spoke_transit_map()
        self.assertNotIn("spoke-berlin", transit)
        self.assertEqual(transit["spoke-munich"]["via_v4"], "10.250.0.2")
        self.assertEqual(transit["spoke-munich"]["via_v6"], "fd10:250::2")
        self.assertEqual(transit["spoke-frankfurt"]["via_v4"], "10.250.0.3")

    def test_speed_and_rtt_link_metric_calculation(self) -> None:
        fast = compute_link_metric("online", rx_mbps=150.0, tx_mbps=90.0, rtt_ms=4.0)
        slow = compute_link_metric("online", rx_mbps=2.0, tx_mbps=1.0, rtt_ms=45.0)
        stale = compute_link_metric("stale", rx_mbps=1.0, tx_mbps=1.0, rtt_ms=70.0)
        down = compute_link_metric("offline", rx_mbps=0.0, tx_mbps=0.0)

        self.assertLess(fast["metric"], slow["metric"])
        self.assertLess(slow["metric"], stale["metric"])
        self.assertEqual(down["metric"], 999)
        self.assertEqual(fast["tier"], "OPTIMAL")
        self.assertEqual(down["tier"], "DOWN")
        self.assertEqual(
            WireGuardManager.parse_ping_rtt_ms("64 bytes from 10.100.0.2: icmp_seq=1 ttl=64 time=3.47 ms"),
            3.47,
        )
        self.assertIsNone(WireGuardManager.parse_ping_rtt_ms("100% packet loss"))

    def test_openvpn_and_softether_cross_protocol_routing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            store = self._make_store(tmp)
            s1 = store.create_spoke(
                {
                    "name": "berlin",
                    "lan_subnets": ["172.30.10.0/24", "fd00:10::/64", "2001:db8:10::/64"],
                }
            )
            store.update_openvpn({"enabled": True, "port": 1194})
            store.update_softether({"enabled": True, "port": 5555, "virtual_hub": "CORP_HUB"})
            store.add_openvpn_client("laptop-alice")
            store.add_softether_user("bob", "StrongPass2026!")

            snap = store.snapshot()
            wg_mgr = WireGuardManager(config_dir=tmp / "wg")
            gw_mgr = GatewayManager(base_dir=tmp / "gw")

            # Spoke wg0.conf must automatically include OpenVPN + SoftEther IPv4 & IPv6 client pools
            spoke_conf = wg_mgr.render_spoke_config(snap, s1["id"])
            self.assertIn("10.110.0.0/24", spoke_conf)
            self.assertIn("fd10:110::/64", spoke_conf)
            self.assertIn("10.120.0.0/24", spoke_conf)
            self.assertIn("fd10:120::/64", spoke_conf)

            # OpenVPN server config must push Berlin IPv4, IPv6 ULA/GUA, and SoftEther subnets
            ovpn_srv = gw_mgr.render_ovpn_server_config(snap)
            self.assertIn('push "route 172.30.10.0 255.255.255.0"', ovpn_srv)
            self.assertIn('push "route-ipv6 fd00:10::/64"', ovpn_srv)
            self.assertIn('push "route-ipv6 2001:db8:10::/64"', ovpn_srv)
            self.assertIn('push "route 10.120.0.0 255.255.255.0"', ovpn_srv)

            # OpenVPN client .ovpn profile contains embedded certs & tls-crypt
            ovpn_client = gw_mgr.render_ovpn_client_profile(snap, "laptop-alice")
            self.assertIn("<ca>", ovpn_client)
            self.assertIn("<tls-crypt>", ovpn_client)

            # SoftEther profile guide contains Virtual Hub & user info
            se_guide = gw_mgr.render_softether_client_guide(snap, "bob", "StrongPass2026!")
            self.assertIn("CORP_HUB", se_guide)
            self.assertIn("bob", se_guide)

    def test_full_config_and_gateway_import_export(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            src_store = StateStore(tmp / "src.json", generate_keypair, generate_psk)
            src_store.update_hub({"public_endpoint": "retkerno1.example.com", "failover_endpoints": ["retkerno2.example.com"]})
            src_store.create_spoke({"name": "berlin", "lan_subnets": ["172.30.10.0/24", "fd00:10::/64"]})
            src_store.update_openvpn({"enabled": True, "port": 1195, "subnet_v4": "10.111.0.0/24"})
            src_store.add_openvpn_client("alice")
            src_store.update_softether({"enabled": True, "port": 5556, "virtual_hub": "RET_HUB"})
            src_store.add_softether_user("carol", "Secret2026!")

            exported = src_store.snapshot()

            # Import full bundle into a brand-new Hub store
            dst_store = StateStore(tmp / "dst.json", generate_keypair, generate_psk)
            res = dst_store.import_bundle(exported)
            self.assertEqual(set(res["imported_sections"]), {"hub", "spokes", "direct_links", "openvpn", "softether", "sso"})
            self.assertEqual(dst_store.get_hub()["public_endpoint"], "retkerno1.example.com")
            self.assertEqual(len(dst_store.list_spokes()), 1)
            self.assertEqual(dst_store.get_gateways()["openvpn"]["port"], 1195)
            self.assertEqual(dst_store.get_gateways()["softether"]["virtual_hub"], "RET_HUB")

            # Raw OpenVPN .conf parser & SoftEther text parser
            gw_mgr = GatewayManager(base_dir=tmp / "gw")
            ovpn_parsed = gw_mgr.parse_openvpn_import("port 1196\nproto tcp\nserver 10.115.0.0 255.255.255.0\nserver-ipv6 fd10:115::/64\n")
            self.assertEqual(ovpn_parsed["port"], 1196)
            self.assertEqual(ovpn_parsed["protocol"], "tcp")
            self.assertEqual(ovpn_parsed["subnet_v4"], "10.115.0.0/24")
            self.assertEqual(ovpn_parsed["subnet_v6"], "fd10:115::/64")

            se_parsed = gw_mgr.parse_softether_import("Virtual Hub : IMPORTED_HUB\nPort : 5557\n")
            self.assertEqual(se_parsed["virtual_hub"], "IMPORTED_HUB")
            self.assertEqual(se_parsed["port"], 5557)

    def test_hub_to_hub_sso_sync_and_spoke_sso_with_replay_protection(self) -> None:
        import importlib.util

        def _load_mod(name: str, path: Path):
            spec = importlib.util.spec_from_file_location(name, str(path))
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)  # type: ignore[union-attr]
            return mod

        spoke_sso_mod = _load_mod("spoke_sso_manager", ROOT / "spoke" / "app" / "sso_manager.py")
        spoke_gw_mod = _load_mod("spoke_gateway_manager", ROOT / "spoke" / "app" / "gateway_manager.py")
        SpokeSSOVerifier = spoke_sso_mod.SpokeSSOVerifier
        SpokeGatewayManager = spoke_gw_mod.SpokeGatewayManager

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            hub1_store = StateStore(tmp / "h1.json", generate_keypair, generate_psk)
            hub2_store = StateStore(tmp / "h2.json", generate_keypair, generate_psk)

            # Add operator user on Hub-1 and create a Spoke
            hub1_store.add_sso_user("ops-anna", "UltraSecret2026!", role="operator")
            spoke = hub1_store.create_spoke({"name": "berlin", "lan_subnets": ["172.30.10.0/24", "fd00:10::/64"]})

            # Sync Hub-1 -> Hub-2 (as wg-ha does)
            self.assertTrue(hub2_store.replace_from_sync(hub1_store.snapshot()))
            self.assertEqual(hub1_store.get_sso()["signing_key"], hub2_store.get_sso()["signing_key"])

            # Verify synced PBKDF2 user login works on Hub-2
            anna = next(u for u in hub2_store.get_sso()["users"] if u["username"] == "ops-anna")
            self.assertTrue(verify_password("UltraSecret2026!", anna["password_hash"]))

            # 1. Hub-1 issues one-time Hub-SSO ticket for Hub-2 -> Hub-2 verifies & blocks replay
            hub1_sso = SSOTokenManager()
            hub2_sso = SSOTokenManager()
            hub_tok = hub1_sso.issue_token(
                signing_key=hub1_store.get_sso()["signing_key"],
                username="ops-anna",
                role="operator",
                issuer="hub-1",
                audience="hub-2",
                ttl_sec=60,
            )
            claims = hub2_sso.verify_token(hub_tok, hub2_store.get_sso()["signing_key"], expected_audience="hub-2")
            self.assertEqual(claims["sub"], "ops-anna")
            with self.assertRaises(ValueError):
                hub2_sso.verify_token(hub_tok, hub2_store.get_sso()["signing_key"], expected_audience="hub-2")

            # 2. Spoke SSO: Hub derives per-Spoke key in bundle -> Spoke verifies & blocks wrong audience / replay
            wg_mgr = WireGuardManager(config_dir=tmp / "wg")
            bundle = wg_mgr.render_spoke_bundle(hub1_store.snapshot(), spoke["id"])
            spoke_key = bundle["sso"]["shared_key"]
            self.assertEqual(spoke_key, derive_spoke_sso_key(hub1_store.get_sso()["signing_key"], spoke["id"]))

            spoke_tok = hub1_sso.issue_token(
                signing_key=spoke_key,
                username="ops-anna",
                role="operator",
                issuer="hub-1",
                audience=spoke["id"],
            )
            sp_verifier = SpokeSSOVerifier()
            sp_claims = sp_verifier.verify_token(spoke_tok, spoke_key, expected_audiences=(spoke["id"], "berlin"))
            self.assertEqual(sp_claims["sub"], "ops-anna")
            with self.assertRaises(ValueError):
                sp_verifier.verify_token(spoke_tok, spoke_key, expected_audiences=(spoke["id"], "berlin"))

            # 3. Spoke OpenVPN & SoftEther gateways
            sp_gw = SpokeGatewayManager(base_dir=tmp / "sp_gw")
            gws = {
                "openvpn": {"enabled": True, "port": 1194, "protocol": "udp", "subnet_v4": "10.200.0.0/24", "subnet_v6": "fd20:100::/64", "clients": []},
                "softether": {"enabled": True, "port": 5555, "virtual_hub": "SPOKE_BERLIN", "subnet_v4": "10.210.0.0/24", "subnet_v6": "fd20:200::/64", "enable_openvpn_clone": True, "enable_sstp": True, "enable_l2tp": False, "users": []},
            }
            ovpn_srv = sp_gw.render_ovpn_server_config(gws, ["10.100.0.0/24", "fd00:20::/64"])
            self.assertIn('push "route 10.100.0.0 255.255.255.0"', ovpn_srv)
            self.assertIn('push "route-ipv6 fd00:20::/64"', ovpn_srv)
            ovpn_cli = sp_gw.render_ovpn_client_profile(gws, "berlin.example.com", "field-tech")
            self.assertIn("remote berlin.example.com 1194", ovpn_cli)
            self.assertIn("<tls-crypt>", ovpn_cli)
            se_txt = sp_gw.render_softether_guide(gws, "berlin.example.com", "tech1", "Pass2026!")
            self.assertIn("SPOKE_BERLIN", se_txt)

    def test_optional_direct_spoke_to_spoke_links_and_bundle_export(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            store = self._make_store(tmp)
            s1 = store.create_spoke({"name": "dc-rack-a", "lan_subnets": ["172.30.10.0/24", "fd00:10::/64"]})
            s2 = store.create_spoke({"name": "dc-rack-b", "lan_subnets": ["172.30.20.0/24", "fd00:20::/64"]})

            # Optional by default: empty
            self.assertEqual(store.list_direct_links(), [])

            dl = store.create_direct_link(
                {
                    "spoke_a_id": s1["id"],
                    "spoke_b_id": s2["id"],
                    "endpoint_a": "192.168.10.11:51822",
                    "endpoint_b": "192.168.10.12:51822",
                    "site_label": "DC-Frankfurt-Rack4",
                    "metric_direct": 50,
                    "metric_hub_failover": 200,
                    "failover_via_hub": True,
                }
            )
            self.assertEqual(dl["direct_ip_a_v4"], "10.220.0.1")
            self.assertEqual(dl["direct_ip_b_v4"], "10.220.0.2")
            self.assertTrue(dl["failover_via_hub"])

            # Duplicate pair must be rejected
            with self.assertRaises(StateError):
                store.create_direct_link(
                    {
                        "spoke_a_id": s2["id"],
                        "spoke_b_id": s1["id"],
                        "endpoint_a": "192.168.10.12:51822",
                        "endpoint_b": "192.168.10.11:51822",
                    }
                )

            # Spoke bundle for s1 includes partner s2 details & LAN subnets
            wg_mgr = WireGuardManager(config_dir=tmp / "wg")
            b1 = wg_mgr.render_spoke_bundle(store.snapshot(), s1["id"])
            self.assertEqual(len(b1["direct_links"]), 1)
            self.assertEqual(b1["direct_links"][0]["partner_spoke_id"], s2["id"])
            self.assertEqual(b1["direct_links"][0]["partner_endpoint"], "192.168.10.12:51822")
            self.assertIn("172.30.20.0/24", b1["direct_links"][0]["partner_lan_subnets"])

            # Toggle off & delete
            updated = store.update_direct_link(dl["id"], {"enabled": False})
            self.assertFalse(updated["enabled"])
            self.assertTrue(store.delete_direct_link(dl["id"]))
            self.assertEqual(store.list_direct_links(), [])

    def test_ha_majority_quorum_fencing_and_tcp_obfs_and_custom_cert_validation(self) -> None:
        from pqc_manager import install_custom_cert
        from tcp_relay import decode_obfs_frame, encode_obfs_frame

        # 1. Majority quorum (> N/2) in a 3-node cluster
        peers = [
            {"node_id": "hub-1", "priority": 100, "wg_ip_v4": "10.250.0.1", "wg_ip_v6": "fd10:250::1"},
            {"node_id": "hub-3", "priority": 80, "wg_ip_v4": "10.250.0.3", "wg_ip_v6": "fd10:250::3"},
        ]
        now = 2000.0
        ha = HAManager(
            get_state_fn=lambda: {},
            apply_sync_fn=lambda _s: None,
            on_role_change_fn=lambda _a: None,
            peers_override=peers,
            role_override="standby",
            priority_override=90,
            node_id_override="hub-2",
        )
        ha._startup_time = now - 60.0
        ha.peer_status["hub-1"]["last_seen"] = now - 30.0  # partitioned
        ha.peer_status["hub-3"]["last_seen"] = now - 30.0  # partitioned
        # Isolated minority (1/3 < 2): MUST be read-only fenced and NOT promote
        self.assertFalse(ha.can_write(now=now))
        self.assertTrue(ha.quorum_info(now=now)["read_only_fenced"])
        self.assertFalse(ha.evaluate_election(now=now))

        # Now hub-3 is reachable (2/3 >= 2): quorum restored & hub-2 can promote
        ha.peer_status["hub-3"]["last_seen"] = now - 1.0
        self.assertTrue(ha.can_write(now=now))
        self.assertTrue(ha.evaluate_election(now=now))

        # 2. WireGuard UDP-over-TCP obfuscation masks WireGuard handshake magic bytes
        secret = b"0123456789abcdef0123456789abcdef"
        wg_pkt = b"\x01\x00\x00\x00" + b"A" * 144
        frame = encode_obfs_frame(secret, wg_pkt)
        self.assertNotIn(b"\x01\x00\x00\x00", frame[2:])
        recovered = decode_obfs_frame(secret, frame[2:])
        self.assertEqual(recovered, wg_pkt)

        # 3. Custom PEM cert upload rejects malformed PEM
        with self.assertRaises(ValueError):
            install_custom_cert("not-a-cert", "not-a-key")

    def test_subdomains_npm_auto_urls_and_certbot_validation(self) -> None:
        from pqc_manager import issue_certbot_cert

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            store = self._make_store(tmp)
            s1 = store.create_spoke({"name": "spoke-berlin", "lan_subnets": ["172.30.10.0/24"]})
            store.update_hub(
                {
                    "base_domain": "vpn.meinedomain.hamburg",
                    "acme_email": "admin@meinedomain.hamburg",
                    "npm_enabled": True,
                }
            )
            snap = store.snapshot()
            self.assertEqual(snap["hub"]["base_domain"], "vpn.meinedomain.hamburg")
            self.assertTrue(snap["hub"]["npm_enabled"])
            self.assertEqual(snap["sso"]["hub_webui_urls"]["hub-1"], "https://hub-1.vpn.meinedomain.hamburg")
            sp = next(s for s in snap["spokes"] if s["id"] == s1["id"])
            self.assertEqual(sp["webui_url"], "https://spoke-berlin.vpn.meinedomain.hamburg")

        with self.assertRaises(ValueError):
            issue_certbot_cert("bad domain!!", "admin@meinedomain.hamburg")
        with self.assertRaises(ValueError):
            issue_certbot_cert("hub-1.vpn.meinedomain.hamburg", "not-an-email")

    def test_one_time_install_key_burn_and_live_runtime_env_persistence(self) -> None:
        import os
        from install_env import HUB_EDITABLE_ENV_KEYS, InstallAndEnvManager

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            old_skip = os.environ.pop("SKIP_INSTALL_WIZARD", None)
            try:
                mgr = InstallAndEnvManager(tmp, HUB_EDITABLE_ENV_KEYS, component="hub")
                self.assertTrue(mgr.is_setup_required())
                key = mgr.plaintext_install_key
                self.assertIsNotNone(key)
                self.assertTrue(key.startswith("VARD-"))

                # Wrong key rejected
                self.assertFalse(mgr.verify_and_burn_install_key("VARD-0000-0000-0000-0000"))
                self.assertTrue(mgr.is_setup_required())

                # Valid key accepted once and permanently burned
                self.assertTrue(mgr.verify_and_burn_install_key(key))
                self.assertFalse(mgr.is_setup_required())
                self.assertFalse(mgr.verify_and_burn_install_key(key))

                # Live env updates persist across manager reloads and mask secrets
                applied = mgr.save_env_updates(
                    {"VARDNET_BASE_DOMAIN": "vpn.meinedomain.hamburg", "HA_SYNC_TOKEN": "SuperSecretSync!"}
                )
                self.assertIn("VARDNET_BASE_DOMAIN", applied)
                mgr2 = InstallAndEnvManager(tmp, HUB_EDITABLE_ENV_KEYS, component="hub")
                self.assertFalse(mgr2.is_setup_required())
                view = {it["key"]: it for it in mgr2.list_env_view()}
                self.assertEqual(view["VARDNET_BASE_DOMAIN"]["value"], "vpn.meinedomain.hamburg")
                self.assertEqual(view["HA_SYNC_TOKEN"]["value"], "********")
            finally:
                if old_skip is not None:
                    os.environ["SKIP_INSTALL_WIZARD"] = old_skip

    def test_spoke_failover_ab_shared_lan_election_and_switch(self) -> None:
        from wg_manager import elect_spoke_failover_winners

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            store = self._make_store(tmp)
            shared_lans = ["172.30.10.0/24", "fd00:10::/64", "2001:db8:10::/64"]

            sp_a = store.create_spoke(
                {
                    "name": "berlin-a",
                    "lan_subnets": shared_lans,
                    "failover_group": "berlin-hq",
                    "failover_role": "A",
                    "failover_priority": 100,
                }
            )
            # Identical LAN subnets MUST be allowed for Spoke B in the SAME failover_group
            sp_b = store.create_spoke(
                {
                    "name": "berlin-b",
                    "lan_subnets": shared_lans,
                    "failover_group": "berlin-hq",
                    "failover_role": "B",
                    "failover_priority": 90,
                }
            )
            # Overlapping LAN subnets in a DIFFERENT group MUST still be rejected
            with self.assertRaises(StateError):
                store.create_spoke({"name": "rogue-site", "lan_subnets": ["172.30.10.0/24"]})

            snap = store.snapshot()
            wg_mgr = WireGuardManager(config_dir=tmp / "wg")

            # Both online -> Spoke A wins (prio 100 > 90) and owns LAN AllowedIPs
            w_both = elect_spoke_failover_winners(snap, {sp_a["id"], sp_b["id"]})
            self.assertEqual(w_both["berlin-hq"], sp_a["id"])
            hub_cfg_a = wg_mgr.render_hub_config(snap, active_failover_winners=w_both)
            self.assertIn("[berlin-hq:A ACTIVE]", hub_cfg_a)
            self.assertIn("[berlin-hq:B STANDBY]", hub_cfg_a)

            # Spoke A goes offline -> Spoke B automatically takes over!
            w_fail = elect_spoke_failover_winners(snap, {sp_b["id"]})
            self.assertEqual(w_fail["berlin-hq"], sp_b["id"])
            hub_cfg_b = wg_mgr.render_hub_config(snap, active_failover_winners=w_fail)
            self.assertIn("[berlin-hq:B ACTIVE]", hub_cfg_b)

            # Manual A <-> B pin overrides priority while B is online
            store.set_spoke_failover_pin("berlin-hq", sp_b["id"])
            w_pin = elect_spoke_failover_winners(store.snapshot(), {sp_a["id"], sp_b["id"]})
            self.assertEqual(w_pin["berlin-hq"], sp_b["id"])
            store.set_spoke_failover_pin("berlin-hq", None)
            w_auto = elect_spoke_failover_winners(store.snapshot(), {sp_a["id"], sp_b["id"]})
            self.assertEqual(w_auto["berlin-hq"], sp_a["id"])

    def test_softether_enforces_secure_aead_ciphers_only(self) -> None:
        from gateway_manager import SOFTETHER_SECURE_CIPHERS, validate_softether_cipher

        for strong in SOFTETHER_SECURE_CIPHERS:
            self.assertEqual(validate_softether_cipher(strong), strong)
        for weak in ("RC4-MD5", "DES-CBC3-SHA", "AES128-SHA", "DHE-RSA-AES128-SHA", "NULL-SHA"):
            with self.assertRaises(ValueError):
                validate_softether_cipher(weak)

    def test_roaming_clients_multi_hub_qr_key_burn_expiry_and_gua_sync(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            store = self._make_store(tmp)
            store.update_hub(
                {
                    "public_endpoint": "hub-1.vpn.meinedomain.hamburg",
                    "failover_endpoints": ["hub-2.vpn.meinedomain.hamburg", "hub-3.vpn.meinedomain.hamburg"],
                }
            )
            sp = store.create_spoke(
                {"name": "berlin", "lan_subnets": ["172.30.10.0/24", "fd00:10::/64", "2001:db8:10::/64"]}
            )

            # 1. Create Roaming Client with L3/L4 rules, Split Tunnel, custom DNS & future expiry
            cli = store.create_roaming_client(
                {
                    "name": "iphone-thomas",
                    "tunnel_mode": "split",
                    "dns": "172.30.10.53",
                    "search_domains": "berlin.internal",
                    "resource_rules": [{"cidr": "172.30.10.5/32", "proto": "tcp", "ports": "443,8080"}],
                    "expires_at": "2099-01-01T00:00:00+00:00",
                }
            )
            self.assertFalse(StateStore.is_client_expired(cli))
            wg_mgr = WireGuardManager(config_dir=tmp / "wg")
            cfgs = wg_mgr.render_roaming_client_configs(store.snapshot(), cli)
            # Primary + 2 Backup Hub configs (3 total)
            self.assertEqual(len(cfgs["profiles"]), 3)
            self.assertIn("DNS = 172.30.10.53, berlin.internal", cfgs["profiles"][0]["wg_conf"])
            self.assertIn("172.30.10.5/32", cfgs["profiles"][0]["wg_conf"])

            # 2. One-Time Share Link consumes & permanently burns private key
            tok = store.create_client_share_token(cli["id"])
            consumed = store.consume_client_share_token(tok["token"])
            self.assertIsNotNone(consumed)
            self.assertIsNone(store.consume_client_share_token(tok["token"]))  # cannot reuse
            after = store.get_roaming_client(cli["id"])
            self.assertIsNone(after["private_key"])
            self.assertTrue(after["key_reset_done"])

            # 3. Expired client is excluded from Hub wg0.conf
            store.update_roaming_client(cli["id"], {"expires_at": "2020-01-01T00:00:00+00:00"})
            self.assertTrue(StateStore.is_client_expired(store.get_roaming_client(cli["id"])))
            hub_cfg = wg_mgr.render_hub_config(store.snapshot())
            self.assertNotIn(cli["public_key"], hub_cfg)

            # 4. Dynamic IPv6 GUA prefix auto-sync replaces old GUA while preserving IPv4 + ULA
            updated_sp = store.update_spoke_gua_prefix(sp["id"], "2003:e5:9a44:200::/64")
            self.assertIn("172.30.10.0/24", updated_sp["lan_subnets"])
            self.assertIn("fd00:10::/64", updated_sp["lan_subnets"])
            self.assertIn("2003:e5:9a44:200::/64", updated_sp["lan_subnets"])
            self.assertNotIn("2001:db8:10::/64", updated_sp["lan_subnets"])

    def test_totp_mfa_recovery_codes_and_cli_reset(self) -> None:
        from cli import main as cli_main
        from security_ops import (
            build_otpauth_uri,
            consume_recovery_code,
            generate_recovery_codes,
            generate_totp_secret,
            totp_code,
            verify_totp,
        )

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            store = self._make_store(tmp)
            secret = generate_totp_secret()
            self.assertGreaterEqual(len(secret), 26)
            uri = build_otpauth_uri("admin", secret, issuer="VardNet")
            self.assertIn("otpauth://totp/", uri)

            now = 1798500000
            code = totp_code(secret, for_time=now)
            self.assertEqual(len(code), 6)
            self.assertTrue(verify_totp(secret, code, for_time=now))
            self.assertTrue(verify_totp(secret, code, for_time=now + 30))  # +/- 1 step window
            self.assertFalse(verify_totp(secret, "000000", for_time=now) and code != "000000")

            plain_codes, hashed_codes = generate_recovery_codes(8)
            self.assertEqual(len(plain_codes), 8)
            self.assertEqual(len(hashed_codes), 8)

            store.confirm_user_mfa_enrollment("admin", secret, hashed_codes)
            usr = store.get_user_by_username("admin")
            self.assertTrue(usr["mfa_enabled"])

            # Recovery code works once and is burned
            ok1, rem1 = consume_recovery_code(plain_codes[0], usr["mfa_recovery_hashes"])
            self.assertTrue(ok1)
            self.assertEqual(len(rem1), 7)
            ok2, _ = consume_recovery_code(plain_codes[0], rem1)
            self.assertFalse(ok2)

            # Emergency Docker CLI reset clears MFA & logs critical audit entry
            rc = cli_main(["--state-file", str(tmp / "state.json"), "reset-mfa", "--user", "admin"])
            self.assertEqual(rc, 0)
            reloaded = self._make_store(tmp)
            self.assertFalse(reloaded.get_user_by_username("admin")["mfa_enabled"])

    def test_tamper_evident_hash_chained_audit_log(self) -> None:
        from security_ops import AuditLogManager

        with tempfile.TemporaryDirectory() as td:
            log_file = Path(td) / "audit.jsonl"
            audit = AuditLogManager(log_file, node_id="hub-1")
            e1 = audit.append("admin", "AUTH_LOGIN_OK", "hub-webui")
            e2 = audit.append("admin", "WG_SPOKE_KEYS_ROTATED", "spoke-berlin", severity="warn")
            self.assertEqual(e2["prev_hash"], e1["entry_hash"])

            res_ok = audit.verify_chain()
            self.assertTrue(res_ok["valid"])
            self.assertEqual(res_ok["total_entries"], 2)

            # Tamper entry #1 actor -> chain verification must fail at seq 1
            raw = log_file.read_text(encoding="utf-8").replace("AUTH_LOGIN_OK", "AUTH_LOGIN_TAMPERED")
            log_file.write_text(raw, encoding="utf-8")
            res_bad = audit.verify_chain()
            self.assertFalse(res_bad["valid"])
            self.assertEqual(res_bad["first_broken_seq"], 1)

    def test_encrypted_backup_aes256_gcm_roundtrip_and_tamper_rejection(self) -> None:
        import base64
        from security_ops import decrypt_backup_bundle, encrypt_backup_bundle

        sample = {"hub": {"public_endpoint": "hub1.vpn.example.com", "private_key": "SUPER_SECRET"}, "spokes": []}
        with self.assertRaises(ValueError):
            encrypt_backup_bundle(sample, "too-short")

        env = encrypt_backup_bundle(sample, "StrongPassphrase2026!PQC")
        self.assertEqual(env["format"], "vardnet-encrypted-backup-v1")
        self.assertEqual(env["cipher"], "AES-256-GCM")
        self.assertNotIn("SUPER_SECRET", str(env))

        decrypted = decrypt_backup_bundle(env, "StrongPassphrase2026!PQC")
        self.assertEqual(decrypted["hub"]["private_key"], "SUPER_SECRET")

        # Wrong passphrase rejected
        with self.assertRaises(ValueError):
            decrypt_backup_bundle(env, "WrongPassphrase2026!PQC")

        # Tampered ciphertext rejected by GCM tag
        tampered = dict(env)
        ct_bytes = bytearray(base64.b64decode(env["ciphertext_b64"]))
        ct_bytes[0] ^= 0xFF
        tampered["ciphertext_b64"] = base64.b64encode(bytes(ct_bytes)).decode("ascii")
        with self.assertRaises(ValueError):
            decrypt_backup_bundle(tampered, "StrongPassphrase2026!PQC")

    def test_prometheus_metrics_auth_allowlist_and_webhooks(self) -> None:
        from security_ops import format_webhook_payload, render_prometheus_metrics, verify_metrics_access

        with tempfile.TemporaryDirectory() as td:
            store = self._make_store(Path(td))
            sp = store.create_spoke({"name": "berlin", "lan_subnets": ["172.30.10.0/24"]})
            mon = store.get_monitoring()
            tok = mon["metrics_token"]

            self.assertTrue(verify_metrics_access(f"Bearer {tok}", "10.100.0.5", tok, ["10.100.0.0/24"])[0])
            self.assertFalse(verify_metrics_access("Bearer wrong", "10.100.0.5", tok, ["10.100.0.0/24"])[0])
            self.assertFalse(verify_metrics_access(f"Bearer {tok}", "198.51.100.9", tok, ["10.100.0.0/24"])[0])

            prom = render_prometheus_metrics(
                snap=store.snapshot(),
                ha_status={"node_id": "hub-1", "is_active": True, "has_quorum": True, "cluster_size": 3, "reachable_nodes": 3},
                telemetry={sp["public_key"]: {"status": "online", "rx_bytes": 1024, "tx_bytes": 2048}},
                audit_health={"valid": True, "total_entries": 5},
                version="2026.9.0.0",
            )
            self.assertIn('vardnet_ha_has_quorum{node="hub-1"} 1', prom)
            self.assertIn('vardnet_spoke_online{node="hub-1",spoke="berlin"', prom)
            self.assertIn('vardnet_audit_chain_valid{node="hub-1"} 1', prom)

            for prov in ("discord", "slack", "telegram", "gotify", "generic"):
                u, hdrs, pl = format_webhook_payload(
                    {"provider": prov, "url": "https://hooks.example.com/test", "bot_token": "tok", "chat_id": "123", "app_token": "gtok"},
                    "failover",
                    "Hub Failover",
                    "hub-2 promoted",
                    "warn",
                    "hub-1",
                )
                self.assertTrue(u.startswith("https://"))
                self.assertIsInstance(pl, dict)

    def test_spoke_key_psk_rotation_and_reminder_age(self) -> None:
        from security_ops import compute_key_age_days

        with tempfile.TemporaryDirectory() as td:
            store = self._make_store(Path(td))
            sp = store.create_spoke({"name": "munich", "lan_subnets": ["172.30.20.0/24"]})
            old_psk = sp["preshared_key"]
            old_pub = sp["public_key"]

            rot1 = store.rotate_spoke_keys(sp["id"], rotate_psk=True, rotate_keypair=False)
            self.assertNotEqual(rot1["preshared_key"], old_psk)
            self.assertEqual(rot1["public_key"], old_pub)

            rot2 = store.rotate_spoke_keys(sp["id"], rotate_psk=True, rotate_keypair=True)
            self.assertNotEqual(rot2["public_key"], old_pub)
            self.assertLess(compute_key_age_days(rot2["keys_rotated_at"]), 1.0)
            self.assertGreater(compute_key_age_days("2020-01-01T00:00:00+00:00"), 90.0)

    def test_multi_protocol_configs_spoke_allowed_ips_and_softether_ha_sstp(self) -> None:
        from protocols_manager import MultiProtocolManager

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            store = self._make_store(tmp)
            store.update_hub(
                {
                    "public_endpoint": "hub1.vpn.example.com",
                    "failover_endpoints": ["hub2.vpn.example.com", "hub3.vpn.example.com"],
                }
            )
            sp = store.create_spoke({"name": "berlin", "lan_subnets": ["172.30.10.0/24", "fd00:10::/64"]})

            # Enable all 6 new protocols + SoftEther Multi-Hub HA & SSTP
            for proto in ("strongswan", "ocserv", "headscale", "nebula", "zerotier", "tinc"):
                store.update_protocol(proto, {"enabled": True})
            store.update_softether(
                {
                    "enabled": True,
                    "enable_sstp": True,
                    "ha_failover_mode": "active-active",
                    "sstp_hostname": "sstp.vpn.example.com",
                }
            )
            se_user = store.add_softether_user("alice", "SecretPass2026!")
            ss_user = store.add_protocol_user("strongswan", "bob", "IkePass2026!")
            oc_user = store.add_protocol_user("ocserv", "carol", "OcPass2026!")
            nb_node = store.add_protocol_node("nebula", "laptop-1", "clients")
            tc_node = store.add_protocol_node("tinc", "edge_1")

            self.assertEqual(nb_node["overlay_ip"], "10.140.0.2")
            self.assertEqual(tc_node["overlay_ip_v4"], "10.145.0.2")

            # Inter-protocol matrix update
            ip_cfg = store.update_inter_protocol(
                {"enabled": True, "allow_all": False, "allowed_pairs": [["wireguard", "strongswan"], ["ocserv", "nebula"]]}
            )
            self.assertFalse(ip_cfg["allow_all"])
            self.assertEqual(len(ip_cfg["allowed_pairs"]), 2)

            # Site Spoke wg0.conf automatically includes all enabled Hub protocol subnets
            wg_mgr = WireGuardManager(config_dir=tmp / "wg")
            snap = store.snapshot()
            spoke_conf = wg_mgr.render_spoke_config(snap, sp["id"])
            for expected_cidr in ("10.130.0.0/24", "fd10:130::/64", "10.135.0.0/24", "100.64.0.0/10", "10.140.0.0/24", "10.145.0.0/24"):
                self.assertIn(expected_cidr, spoke_conf)

            # Real config renderers (strongSwan, ocserv, Headscale, Nebula, ZeroTier, SoftEther/SSTP)
            pm = MultiProtocolManager(base_dir=tmp / "protocols", log_dir=tmp / "logs")
            self.assertIn("vardnet-ikev2", pm.render_swanctl_conf(snap))
            self.assertIn("ipv4-network = 10.135.0.0/24", pm.render_ocserv_conf(snap))
            self.assertIn("vardnet.internal", pm.render_headscale_conf(snap))
            self.assertIn("am_lighthouse: true", pm.render_nebula_hub_conf(snap))
            _, oc_prof = pm.render_ocserv_client_profile(snap, oc_user["username"])
            self.assertIn("user=carol", oc_prof)
            _, hs_sh = pm.render_headscale_client_script(snap, auth_key="tskey-test")
            self.assertIn("tailscale up", hs_sh)
            _, zt_sh = pm.render_zerotier_client_script(snap)
            self.assertIn("zerotier-cli join", zt_sh)

            gw = GatewayManager(base_dir=tmp / "gw")
            fname_win, ps1 = gw.render_sstp_client_script(snap, se_user["username"], fmt="windows")
            self.assertTrue(fname_win.endswith(".ps1"))
            self.assertIn("VardNet-SSTP-Primary", ps1)
            self.assertIn("VardNet-SSTP-Failover-1", ps1)
            self.assertIn("hub2.vpn.example.com", ps1)
            se_guide = gw.render_softether_client_guide(snap, se_user["username"], se_user["password"])
            self.assertIn("ACTIVE-ACTIVE", se_guide)
            self.assertIn("hub2.vpn.example.com", se_guide)

    def test_periodic_speedtest_auth_storage_and_prometheus_metrics(self) -> None:
        import time
        from security_ops import render_prometheus_metrics
        from speedtest_manager import sign_speedtest_request, verify_speedtest_signature

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            store = self._make_store(tmp)
            st_cfg = store.update_speedtest({"enabled": True, "interval_minutes": 15, "payload_mb": 8})
            self.assertEqual(st_cfg["interval_minutes"], 15)
            self.assertEqual(st_cfg["payload_mb"], 8)
            with self.assertRaises(StateError):
                store.update_speedtest({"interval_minutes": 1})
            with self.assertRaises(StateError):
                store.update_speedtest({"payload_mb": 64})

            ts = str(int(time.time()))
            sig = sign_speedtest_request("cluster-secret-key", ts, "download:4")
            self.assertTrue(verify_speedtest_signature("cluster-secret-key", ts, sig, "download:4")[0])
            self.assertFalse(verify_speedtest_signature("cluster-secret-key", ts, sig, "download:8")[0])
            self.assertFalse(verify_speedtest_signature("cluster-secret-key", "1000000", sig, "download:4")[0])

            prom = render_prometheus_metrics(
                snap=store.snapshot(),
                ha_status={"node_id": "hub-1", "is_active": True, "has_quorum": True, "cluster_size": 3, "reachable_nodes": 3},
                telemetry={},
                audit_health={"valid": True, "total_entries": 1},
                speedtests=[
                    {
                        "target_type": "hub",
                        "target_id": "hub-2",
                        "target_name": "hub-2",
                        "download_mbps": 842.5,
                        "upload_mbps": 790.2,
                        "rtt_ms": 1.8,
                        "jitter_ms": 0.25,
                        "ok": True,
                    }
                ],
                version="2026.11.0.0",
            )
            self.assertIn('vardnet_speedtest_download_mbps{node="hub-1",target_type="hub",target="hub-2"} 842.5', prom)
            self.assertIn('vardnet_speedtest_upload_mbps{node="hub-1",target_type="hub",target="hub-2"} 790.2', prom)


if __name__ == "__main__":
    unittest.main(verbosity=2)
