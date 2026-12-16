import importlib.util
import json
from tempfile import TemporaryDirectory
from copy import deepcopy
from pathlib import Path
import unittest

SOURCE = Path(__file__).resolve().parents[2] / "scripts" / "ci-native-targets.py"
spec = importlib.util.spec_from_file_location("ci_native_targets", SOURCE)
native = importlib.util.module_from_spec(spec)
spec.loader.exec_module(native)

ROLE_SOURCE = SOURCE.with_name("ci-role-sources.py")
role_spec = importlib.util.spec_from_file_location("ci_role_sources", ROLE_SOURCE)
role_sources = importlib.util.module_from_spec(role_spec)
role_spec.loader.exec_module(role_sources)


def metadata():
    return {"workspace_members": ["app"], "packages": [{
        "id": "app",
        "targets": [{"name": "app", "kind": ["lib"]},
                    {"name": "app", "kind": ["bin"]},
                    {"name": "net", "kind": ["test"]},
                    {"name": "cli", "kind": ["test"]},
                    {"name": "build-script", "kind": ["custom-build"]}],
    }]}


class NativeTargetsTests(unittest.TestCase):
    def test_exact_disjoint_target_groups(self):
        value = metadata()
        grouped = native.groups(value)
        self.assertEqual(set(grouped["unit"]), {("app", "lib", "app"), ("app", "bin", "app")})
        self.assertEqual(set(grouped["integration"]), {("app", "test", "net"), ("app", "test", "cli")})
        value["packages"][0]["targets"].append({"name": "new", "kind": ["test"]})
        self.assertIn(("app", "test", "new"), native.groups(value)["integration"])

    def test_extracted_crates_are_real_unit_targets_and_dependency_leaves(self):
        value = metadata()
        app = value["packages"][0]
        app["name"] = "theia"
        app["dependencies"] = [{"name": name, "path": name} for name in native.LEAVES]
        for name, dependencies in native.LEAVES.items():
            value["workspace_members"].append(name)
            value["packages"].append({
                "id": name, "name": name,
                "targets": [{"name": name.replace("-", "_"), "kind": ["lib"]}],
                "dependencies": [{"name": dep, "path": None} for dep in dependencies],
            })
        native.workspace_boundaries(value)
        groups = native.groups(value)
        self.assertEqual(len(groups["unit"]), 2 + len(native.LEAVES))
        for name in native.LEAVES:
            self.assertIn((name, "lib", name.replace("-", "_")), groups["unit"])
        foreign = deepcopy(value)
        foreign["packages"][1]["dependencies"].append({"name": "theia", "path": "app"})
        with self.assertRaises(ValueError):
            native.workspace_boundaries(foreign)
        missing = deepcopy(value)
        missing["packages"][0]["dependencies"].pop()
        with self.assertRaises(ValueError):
            native.workspace_boundaries(missing)

    def test_role_graph_excludes_foreign_crate_and_client_image_dependencies(self):
        native.role_graph("client", {"theia", "theia-client", "png", "quircs"})
        native.role_graph("server", {"theia", "theia-server"})
        for role, names in (
            ("client", {"theia", "theia-client", "theia-server"}),
            ("server", {"theia", "theia-server", "theia-client"}),
            ("server", {"theia", "theia-server", "png"}),
            ("server", {"theia"}),
        ):
            with self.subTest(role=role, names=names), self.assertRaises(ValueError):
                native.role_graph(role, names)

    def test_unknown_targets_and_incomplete_workspace_fail_closed(self):
        for kind in ("bench", "example", "proc-macro"):
            value = metadata()
            value["packages"][0]["targets"].append({"name": "unassigned", "kind": [kind]})
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                native.groups(value)
        for mutation in ("duplicate", "missing-member", "empty-group", "wrong-shape"):
            value = deepcopy(metadata())
            if mutation == "duplicate":
                value["packages"][0]["targets"].append(value["packages"][0]["targets"][0])
            elif mutation == "missing-member":
                value["workspace_members"].append("missing")
            elif mutation == "empty-group":
                value["packages"][0]["targets"] = value["packages"][0]["targets"][:2]
            else:
                value["packages"][0]["targets"][0]["kind"] = ["lib", "bin"]
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                native.groups(value)


class RoleSourcesTests(unittest.TestCase):
    def dep_text(self, role, separator="/"):
        return "target/deps/theia-123.d: " + " ".join(
            ("crates/theia/src/" + source).replace("/", separator)
            for source in sorted(role_sources.REQUIRED[role])
        )

    def test_exact_required_sources_and_foreign_submodule(self):
        for role, foreign in (("server", "udp_relay/client_relay.rs"),
                              ("client", "reality_provision.rs")):
            for separator in ("/", "\\"):
                with self.subTest(role=role, separator=separator):
                    text = self.dep_text(role, separator)
                    self.assertEqual(role_sources.verify_sources(text, role),
                                     role_sources.REQUIRED[role])
                    with self.assertRaises(ValueError):
                        role_sources.verify_sources(text + " crates/theia/src/" + foreign, role)
            with self.assertRaises(ValueError):
                role_sources.verify_sources("src/lib.rs", role)

    def test_xhttp_shared_module_and_role_specific_sessions(self):
        for role, foreign in (("server", ("xhttp/session.rs", "xhttp/slots.rs")),
                              ("client", ("xhttp/server_session.rs",))):
            source = self.dep_text(role)
            self.assertIn("xhttp/mod.rs", role_sources.verify_sources(source, role))
            self.assertIn("xhttp/frame_reader.rs", role_sources.verify_sources(source, role))
            with self.assertRaises(ValueError):
                role_sources.verify_sources(source.replace("crates/theia/src/xhttp/frame_reader.rs", ""), role)
            for path in foreign:
                with self.subTest(role=role, path=path), self.assertRaises(ValueError):
                    role_sources.verify_sources(source + " src/" + path, role)
            required_session = "xhttp/server_session.rs" if role == "server" else "xhttp/session.rs"
            with self.assertRaises(ValueError):
                role_sources.verify_sources(source.replace("crates/theia/src/" + required_session, ""), role)

    def test_platform_and_role_specific_sources(self):
        for role in ("server", "client"):
            windows = role_sources.WINDOWS_COMMON | (role_sources.WINDOWS_CLIENT if role == "client" else set())
            text = self.dep_text(role) + " " + " ".join("src/" + p for p in sorted(windows))
            self.assertEqual(role_sources.verify_sources(text, role, "windows"),
                             role_sources.REQUIRED[role] | windows)
            with self.assertRaises(ValueError):
                role_sources.verify_sources(text, role, "linux")
            with self.assertRaises(ValueError):
                role_sources.verify_sources(self.dep_text(role), role, "windows")
            foreign = "client" if role == "server" else "server"
            for path in (f"reality_bootstrap/{foreign}.rs", f"reality_config/{foreign}.rs",
                         f"tui_editor/{foreign}.rs"):
                with self.subTest(role=role, path=path), self.assertRaises(ValueError):
                    role_sources.verify_sources(text + " src/" + path, role, "windows")
        with self.assertRaises(ValueError):
            role_sources.verify_sources(self.dep_text("server"), "server", "unknown")

    def test_exact_library_artifact_rejects_wrong_role_and_missing_dep_info(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            meta = root / "libtheia-123.rmeta"
            dep = root / "theia-123.d"
            meta.touch()
            dep.write_text(self.dep_text("server"), encoding="utf-8")
            events = root / "events.jsonl"
            event = {"reason": "compiler-artifact",
                     "target": {"name": "theia", "kind": ["lib"],
                                "src_path": "/repo/crates/theia/src/lib.rs"},
                     "features": ["server-runtime"], "filenames": [str(meta)]}
            events.write_text(json.dumps(event), encoding="utf-8")
            self.assertEqual(role_sources.library_dep_info(events, "server"), dep)
            with self.assertRaises(ValueError):
                role_sources.library_dep_info(events, "client")
            events.write_text(json.dumps(event) + "\n" + json.dumps(event), encoding="utf-8")
            with self.assertRaises(ValueError):
                role_sources.library_dep_info(events, "server")
            events.write_text(json.dumps(event), encoding="utf-8")
            dep.unlink()
            with self.assertRaises(ValueError):
                role_sources.library_dep_info(events, "server")


if __name__ == "__main__":
    unittest.main()
