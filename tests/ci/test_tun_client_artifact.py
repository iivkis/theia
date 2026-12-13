"""Exact attempt, archive integrity and native build completion contracts."""
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import unittest
import zipfile

spec = importlib.util.spec_from_file_location(
    "client_artifact", Path(__file__).resolve().parents[2] / "scripts/ci-tun-client-artifact.py")
handoff = importlib.util.module_from_spec(spec)
spec.loader.exec_module(handoff)
CONTEXT = ("a" * 40, 123, 2)
IMAGE = b"MZfixture"


def archive(record=None, extra=False):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zipped:
        zipped.writestr("theia-client.exe", IMAGE)
        zipped.writestr("manifest.json", json.dumps(
            handoff.manifest(IMAGE, CONTEXT) if record is None else record))
        if extra:
            zipped.writestr("../unexpected", b"x")
    data = buffer.getvalue()
    return data, (5, len(data), "sha256:" + hashlib.sha256(data).hexdigest())


class NativeClientHandoff(unittest.TestCase):
    def test_exact_verified_archive(self):
        data, artifact = archive()
        self.assertEqual(handoff.unpack(data, artifact, CONTEXT), IMAGE)

    def test_stale_attempt_and_tampering(self):
        data, artifact = archive()
        with self.assertRaisesRegex(ValueError, "provenance"):
            handoff.unpack(data, artifact, (CONTEXT[0], CONTEXT[1], 3))
        with self.assertRaisesRegex(ValueError, "digest"):
            handoff.unpack(data + b"x", artifact, CONTEXT)
        record = handoff.manifest(IMAGE, CONTEXT)
        record["sha256"] = "0" * 64
        data, artifact = archive(record)
        with self.assertRaisesRegex(ValueError, "provenance"):
            handoff.unpack(data, artifact, CONTEXT)

    def test_unexpected_archive_entry(self):
        data, artifact = archive(extra=True)
        with self.assertRaisesRegex(ValueError, "inventory"):
            handoff.unpack(data, artifact, CONTEXT)

    def test_exact_artifact_and_producer(self):
        _, (identifier, size, digest) = archive()
        row = dict(name="tun-native-client-a2", id=identifier, expired=False,
                   size_in_bytes=size, digest=digest,
                   workflow_run={"id": CONTEXT[1], "head_sha": CONTEXT[0]})
        self.assertEqual(handoff.select_artifact([row], CONTEXT), (identifier, size, digest))
        self.assertIsNone(handoff.select_artifact([dict(row, name="tun-native-client-a1")], CONTEXT))
        with self.assertRaises(ValueError):
            handoff.select_artifact([row, row], CONTEXT)
        with self.assertRaises(ValueError):
            handoff.select_artifact([dict(row, workflow_run={"id": 124, "head_sha": CONTEXT[0]})], CONTEXT)
        job = dict(name=handoff.PRODUCER, status="completed", conclusion="success")
        self.assertTrue(handoff.producer_ready([job]))
        self.assertFalse(handoff.producer_ready([dict(job, status="in_progress")]))
        with self.assertRaisesRegex(ValueError, "producer failed"):
            handoff.producer_ready([dict(job, conclusion="failure")])


if __name__ == "__main__":
    unittest.main()
