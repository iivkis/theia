from pathlib import Path
import sys
import unittest

BENCH = Path(__file__).resolve().parents[1] / "benchmark"
sys.path.insert(0, str(BENCH))
try:
    import run_axiom_isolated as isolated
    import run_axiom_slots as slots
finally:
    sys.path.remove(str(BENCH))


class AxiomEvidenceTests(unittest.TestCase):
    def fixture(self):
        lines = []
        for h3 in ("true", "false"):
            for split in ("true", "false"):
                for enabled in ("true", "false"):
                    for sample, gap in enumerate(slots.GAPS_MS):
                        hit = str(enabled == "true" and sample == 2).lower()
                        lines.append(f"AXIOM_SLOT_SAMPLE,{h3},{split},{enabled},{sample},{hit},{hit},{gap},{gap*1000},10000")
                    lines.append(f"AXIOM_SLOT_LOAD,{h3},{split},{enabled},false,0,5000000")
        return lines

    def test_complete_native_slots_matrix_and_real_misses(self):
        lines = self.fixture()
        rows, loads = slots.parse_samples("\n".join(lines), 5, False)
        self.assertEqual(len(rows), 40)
        self.assertEqual(len(loads), 8)
        self.assertEqual(sum(r["hit"] for r in rows), 4)
        self.assertTrue(any(r["slots"] and not r["hit"] for r in rows))
        for bad in (lines[1:], lines + [lines[0]], lines[:-1], lines + [lines[-1]],
                    [line.replace(",false,2,false,false,500,", ",false,2,true,false,500,")
                     for line in lines],
                    [line.replace(",2500,2500000,", ",2500,2499999,") for line in lines]):
            with self.assertRaises(ValueError):
                slots.parse_samples("\n".join(bad), 5, False)

    def test_bulk_requires_verified_completed_exchange(self):
        lines = [line.replace(",false,0,5000000", ",true,65536,5000000")
                 if line.startswith("AXIOM_SLOT_LOAD") else line for line in self.fixture()]
        _, loads = slots.parse_samples("\n".join(lines), 5, True)
        self.assertTrue(all(x["verified_duplex_bytes"] == 65536 for x in loads.values()))
        with self.assertRaises(ValueError):
            slots.parse_samples("\n".join(line.replace(",true,65536,", ",true,0,")
                                         for line in lines), 5, True)

    def test_refuse_host_or_nonempty_namespace(self):
        loop = [{"ifname": "lo"}]
        isolated.verify_isolation("net:[1]", "net:[2]", loop)
        for host, current, interfaces in (("net:[1]", "net:[1]", loop),
                                          ("bad", "net:[2]", loop),
                                          ("net:[1]", "net:[2]", loop+[{"ifname": "eth0"}])):
            with self.assertRaises(ValueError):
                isolated.verify_isolation(host, current, interfaces)

    def test_fixed_patch_exact_anchors(self):
        source = "\n".join(old for old, _ in isolated.PATCHES)
        self.assertEqual(isolated.frozen_threshold_source(source),
                         "\n".join(new for _, new in isolated.PATCHES))
        for bad in ("", source + "\n" + source):
            with self.assertRaises(ValueError):
                isolated.frozen_threshold_source(bad)

    def test_recovery_counter_snapshot_is_unique_and_consistent(self):
        row = "AXIOM_RECOVERY_COUNTERS,10,3,12"
        self.assertEqual(isolated.recovery_counters(row), dict(
            loss_declared=10, late_original_acks=3, repeated_frame_id_transmissions=12))
        for bad in ("", row+"\n"+row, "AXIOM_RECOVERY_COUNTERS,1,2,3"):
            with self.assertRaises(ValueError):
                isolated.recovery_counters(bad)

    def test_instrumentation_matches_checked_out_scheduler_and_harness(self):
        root = BENCH.parents[1]
        source = (root / isolated.SCHEDULER_SOURCE).read_text(encoding="utf-8")
        patched = isolated.instrument_scheduler(source)
        self.assertIn("AXIOM_REPEAT.fetch_add", patched)
        self.assertIn("AXIOM_LOST.fetch_add", patched)
        self.assertIn("AXIOM_LATE.fetch_add", patched)
        with self.assertRaises(ValueError):
            isolated.instrument_scheduler(patched)
        harness = (root / isolated.HARNESS_SOURCE).read_text(encoding="utf-8")
        self.assertIn("AXIOM_RECOVERY_COUNTERS", isolated.instrument_harness(harness))

    def test_qdisc_evidence_requires_observed_traffic(self):
        def stats(packets, size, drops):
            return [{"kind": "netem", "handle": "30:", "packets": packets,
                     "bytes": size, "drops": drops}]
        self.assertEqual(isolated.netem_delta(stats(10, 100, 0), stats(30, 200, 1)),
                         dict(packets=20, bytes=100, drops=1))
        for bad in ([], stats(9, 100, 0), stats(10, 100, 0), stats(11, 100, 0),
                    stats(True, 200, 0)):
            with self.assertRaises(ValueError):
                isolated.netem_delta(stats(10, 100, 0), bad)

    def test_bulk_cohort_requires_complete_overlapping_lanes(self):
        def lane(index, start, end):
            return dict(lane=index, client_status=0, server_status=0,
                        client_log=f"BENCH_SAMPLE,native-v1,0,1024,10000,100,20000,{start},{end}\n"
                                   "AXIOM_RECOVERY_COUNTERS,10,3,12",
                        server_log="BENCH_COMPLETE,1\nAXIOM_RECOVERY_COUNTERS,4,0,4")
        a, b = lane(0, 100, 400), lane(1, 200, 500)
        result = isolated.recovery_cohort({"lanes": [a, b]}, 1, 1024, 2)
        self.assertEqual(result["verified_duplex_bytes"], 4096)
        self.assertEqual(result["concurrent_span_ns"], 200)
        for bad in ({"lanes": [a]}, {"lanes": [a, a]}, {"lanes": [a, lane(1, 500, 600)]},
                    {"lanes": [a, {**b, "client_status": 1}]}, {"lanes": [a, b], "failure": "timeout"}):
            with self.assertRaises(ValueError):
                isolated.recovery_cohort(bad, 1, 1024, 2)

    def test_relay_overlap_rejects_idle_span_false_positive(self):
        def sample(n, start, end):
            return dict(sample=n, wall_start_ns=start, wall_end_ns=end)
        left = [sample(0, 0, 10), sample(1, 40, 50)]
        right = [sample(0, 20, 30), sample(1, 60, 70)]
        self.assertEqual(isolated.overlapping_relays([left, right]), (0, 0))
        self.assertEqual(isolated.overlapping_relays([left, [sample(0, 5, 45)]]), (10, 10))
        with self.assertRaises(ValueError):
            isolated.overlapping_relays([[sample(0, 0, 10), sample(1, 5, 20)]])

    def test_independent_probe_and_recovery_evidence(self):
        probe = isolated.ping_evidence("100 packets transmitted, 95 received, 5% packet loss\n"
                                       "rtt min/avg/max/mdev = 98.0/100.0/104.0/1.0 ms")
        self.assertEqual(probe["roundtrip_loss_pct"], 5)
        self.assertEqual(probe["rtt_mean_ms"], 100)
        with self.assertRaises(ValueError):
            isolated.ping_evidence("100 packets transmitted, 0 received")
        row = "BENCH_SAMPLE,native-v1,0,1024,10000,100,20000,1,2"
        self.assertEqual(isolated.recovery_samples(row, 1, 1024)[0]["duplex_mbps"], 0.8192)
        for bad in ("", row+"\n"+row, row.replace("native-v1", "quinn"), row.replace(",1024,", ",1,")):
            with self.assertRaises(ValueError):
                isolated.recovery_samples(bad, 1, 1024)


if __name__ == "__main__":
    unittest.main()
