import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("ci_actor_artifact", ROOT / "scripts/ci-actor-artifact.py")
actor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(actor)


class ActorArtifactTests(unittest.TestCase):
    def setUp(self):
        self.env = {"CI_TESTED_SHA": "a" * 40, "CI_RUST_COMMIT": "b" * 40,
                    "GITHUB_RUN_ID": "42", "GITHUB_RUN_ATTEMPT": "2",
                    "GITHUB_ACTIONS": "true", "RUNNER_OS": "Windows",
                    "GITHUB_REF": "refs/heads/main"}
        self.ctx = actor.context(self.env, "a" * 40)
        self.data = b"MZ" + b"fixture"

    def test_context_rejects_stale_sha_and_foreign_platform(self):
        for env, checkout in ((self.env, "c" * 40),
                              ({**self.env, "RUNNER_OS": "Linux"}, "a" * 40),
                              ({**self.env, "GITHUB_RUN_ATTEMPT": "0"}, "a" * 40)):
            with self.assertRaises(ValueError):
                actor.context(env, checkout)

    def test_selection_rejects_missing_duplicate_or_foreign_harness(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            target = root / "target"
            target.mkdir()
            image = target / ("theia-" + "c" * 16 + ".exe")
            image.write_bytes(self.data)
            record = {"binary-name": "theia", "kind": "lib",
                      "build-platform": "target", "binary-path": str(image)}
            meta = {"rust-build-meta": {"target-directory": str(target)},
                    "rust-binaries": {"theia": record}}
            self.assertEqual(actor.select_binary(meta, root), image.resolve())
            for records in ({}, {"a": record, "b": record},
                            {"a": {**record, "build-platform": "host"}}):
                with self.assertRaises(ValueError):
                    actor.select_binary({**meta, "rust-binaries": records}, root)

    def archive(self, data, record, extra=False):
        result = io.BytesIO()
        with zipfile.ZipFile(result, "w") as archive:
            archive.writestr(actor.NAME, data)
            archive.writestr("manifest.json", json.dumps(record))
            if extra:
                archive.writestr("unexpected.exe", b"MZ")
        data = result.getvalue()
        return data, (1, len(data), "sha256:" + hashlib.sha256(data).hexdigest())

    def test_archive_rejects_stale_digest_and_extra_inventory(self):
        record = actor.manifest(self.data, self.ctx)
        data, identity = self.archive(self.data, record)
        self.assertEqual(actor.unpack(data, identity, self.ctx), self.data)
        with self.assertRaises(ValueError):
            actor.unpack(data, (1, len(data), "sha256:" + "0" * 64), self.ctx)
        for payload, manifest, extra in ((b"MZtampered", record, False),
                                         (self.data, {**record, "attempt": 1}, False),
                                         (self.data, record, True)):
            archive, artifact = self.archive(payload, manifest, extra)
            with self.assertRaises(ValueError):
                actor.unpack(archive, artifact, self.ctx)


if __name__ == "__main__":
    unittest.main()
