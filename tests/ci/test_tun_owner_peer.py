"""The independent TUN peer oracle must reject incomplete or false-green evidence."""
import copy
import importlib.util
import unittest
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[2] / "drivers/windows/wintun/owner-peer.py"
SPEC = importlib.util.spec_from_file_location("owner_peer", SOURCE)
PEER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PEER)


def fixture():
    run = "a" * 32
    guest = [{"kind": "start", "run": run, "sha256": "b" * 64}]
    peer = [{"kind": "ready", "port": 49003}]
    index = 0
    for phase, physical, expected in (
        ("baseline", True, True),
        ("connected", False, True),
        ("physical-blocked", True, False),
        ("disconnected", True, True),
        ("reconnected", False, True),
        ("killed", True, False),
        ("recovered", True, True),
    ):
        for family in (4, 6):
            for protocol in ("tcp", "udp"):
                index += 1
                nonce = f"{index:032x}"
                guest.append(dict(kind="probe", run=run, phase=phase, family=family,
                                  protocol=protocol, physical=physical, expected=expected, nonce=nonce))
                guest.append(dict(kind="result", run=run, nonce=nonce, received=expected))
                if expected:
                    peer.append(dict(kind="receipt", family=family, protocol=protocol, nonce=nonce))
    guest.append(dict(kind="complete", run=run))
    peer.append(dict(kind="complete"))
    return guest, peer


class OwnerPeerTests(unittest.TestCase):
    def test_exact_matrix_passes(self):
        self.assertEqual(PEER.verify(*fixture()), 28)

    def test_blocked_payload_is_failure_even_if_guest_reported_timeout(self):
        guest, peer = fixture()
        blocked = next(x for x in guest if x.get("expected") is False)
        peer.insert(-1, dict(kind="receipt", family=blocked["family"],
                             protocol=blocked["protocol"], nonce=blocked["nonce"]))
        with self.assertRaises(ValueError):
            PEER.verify(guest, peer)

    def test_missing_peer_and_guest_evidence_fails(self):
        guest, peer = fixture()
        for bad_guest, bad_peer in (
            (guest[:-1], peer),
            (guest, peer[:-1]),
            (guest[:1] + guest[3:], peer),
            (guest, peer[:1] + peer[2:]),
            (guest, peer[:2] + [peer[1]] + peer[2:]),
        ):
            with self.subTest(lengths=(len(bad_guest), len(bad_peer))):
                with self.assertRaises(ValueError):
                    PEER.verify(bad_guest, bad_peer)

    def test_wrong_protocol_and_false_success_fail(self):
        guest, peer = fixture()
        wrong = copy.deepcopy(peer)
        wrong[1]["protocol"] = "udp"
        with self.assertRaises(ValueError):
            PEER.verify(guest, wrong)
        guest[2]["received"] = False
        with self.assertRaises(ValueError):
            PEER.verify(guest, peer)

    def test_mixed_run_and_duplicate_probe_fail(self):
        guest, peer = fixture()
        bad = copy.deepcopy(guest)
        bad[1]["run"] = "c" * 32
        with self.assertRaises(ValueError):
            PEER.verify(bad, peer)
        guest.insert(2, copy.deepcopy(guest[1]))
        with self.assertRaises(ValueError):
            PEER.verify(guest, peer)


if __name__ == "__main__":
    unittest.main()
