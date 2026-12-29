"""Offline Alpha record CLI checks with inert binaries in disposable SHA-256 repos."""

import io
from pathlib import Path
import subprocess
import sys
import tarfile
import unittest

from package_alpha import INDEX, digest, document
from test_recheck_build import ARGS, LOCAL, MANIFEST, inert
import test_report_build as baseline


SCRIPT = Path(__file__).resolve().with_name("check_alpha.py")
SOURCES = ("Cargo.toml", "Cargo.lock", "proxy/Cargo.toml", "proxy/Cargo.lock",
           "LICENSE", "rust-toolchain.toml")
GUIDES = {"README.md": "proxy/ALPHA.md", "PROXY.md": "proxy/README.md",
          "DEPENDENCIES.md": "proxy/DEPENDENCIES.md", "LICENSE": "LICENSE"}
RUST = ("src/main.rs", "src/lib.rs", "proxy/src/main.rs", "proxy/src/http/request.rs")


class AlphaRecord(unittest.TestCase):
    git = baseline.ReportTests.git

    def setUp(self):
        baseline.ReportTests.setUp(self)
        (self.root / "proxy").mkdir()
        (self.root / "Cargo.toml").write_text(MANIFEST)
        self.lock.write_text("version = 4\n" + LOCAL)
        (self.root / "proxy/Cargo.toml").write_text(MANIFEST.replace("wayvex", "wayvex-proxy"))
        lock = LOCAL + LOCAL.replace("wayvex", "wayvex-proxy")
        self.registry = {}
        self.cache = self.root / "PRIVATE-output/cache/registry/cache" / INDEX
        self.cache.mkdir(parents=True)
        for version, built in (("1.0.0", True), ("2.0.0", False)):
            key = f"fixture-lib-{version}"
            crate = self.cache / (key + ".crate")
            notices = []
            license_id = "MIT" if built else "Apache-2.0"
            manifest = (f'[package]\nname = "fixture-lib"\nversion = "{version}"\n'
                        f'license = "{license_id}"\n')
            with tarfile.open(crate, "w:gz") as archive:
                for name in ("nested/LICENSE-MIT", "NOTICE", "src/lib.rs", "Cargo.toml"):
                    entry = tarfile.TarInfo(f"{key}/{name}")
                    data = manifest.encode() if name == "Cargo.toml" else name.encode()
                    entry.size = len(data)
                    archive.addfile(entry, io.BytesIO(data))
                    if built and name in ("nested/LICENSE-MIT", "NOTICE"):
                        notices.append(f"notices/{entry.name}")
            checksum = digest(crate.read_bytes())
            lock += (f'[[package]]\nname = "fixture-lib"\nversion = "{version}"\n'
                     'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                     f'checksum = "{checksum}"\n')
            self.registry[key] = dict(sha256=checksum, license=license_id, built=built,
                                      notices=sorted(notices))
        (self.root / "proxy/Cargo.lock").write_text(lock)
        for source in (*GUIDES.values(), *RUST):
            (self.root / source).parent.mkdir(parents=True, exist_ok=True)
            (self.root / source).write_text(f"fixture {source}\n")
        self.git("add", *SOURCES, *GUIDES.values(), *RUST)
        self.git("commit", "-m", "synthetic Alpha inputs")
        self.commit = self.git("rev-parse", "HEAD")
        self.package = self.root / "PRIVATE"
        (self.package / "source/proxy").mkdir(parents=True)
        for name in SOURCES:
            (self.package / "source" / name).write_bytes((self.root / name).read_bytes())
        for name, source in GUIDES.items():
            (self.package / name).write_bytes((self.root / source).read_bytes())
        (self.package / "offline").mkdir()
        self.binaries = {}
        for name, kind in (("wayvex", 2), ("offline/wayvex", 3)):
            path = self.package / name
            path.write_bytes(inert(kind=kind))
            path.chmod(0o700)
            self.binaries[name] = digest(path.read_bytes())
        self.record = dict(tree=self.git("rev-parse", "HEAD^{tree}"), target=ARGS[1],
                           version=ARGS[2], binaries=self.binaries, rustc=["fixture"])
        self.build = self.package / "BUILD.json"
        self.build.write_bytes(document(self.record))
        self.inventory = self.package / "REGISTRY.json"
        self.inventory.write_bytes(document(self.registry))

    def check(self, *args, status=1, error=b"Alpha build record mismatch\n"):
        result = subprocess.run(
            [sys.executable, "-B", SCRIPT, *(args or (self.package, self.commit))],
            cwd=self.root, env=self.env, capture_output=True, timeout=10,
        )
        self.assertEqual(result.returncode, status, result.stderr)
        self.assertEqual(result.stdout, b"Alpha build record matches\n" if not status else b"")
        if status == 2:
            self.assertNotIn(b"PRIVATE", result.stderr)
        else:
            self.assertEqual(result.stderr, error if status else b"")

    def test_package_parent_component_is_distinct_from_embedded_dots(self):
        parent = self.package / "offline/.."
        self.check(parent, self.commit, error=b"use a package path without '..' components\n")
        self.check(parent, status=2)
        self.check(self.package.name, self.commit, status=0)
        renamed = self.package.rename(self.root / "PRIVATE..archive")
        self.check(renamed.name, self.commit, status=0)

    def test_committed_inputs_and_cli_contract(self):
        self.lock.write_bytes(b"uncommitted")
        for source in GUIDES.values():
            (self.root / source).write_bytes(b"uncommitted")
        self.check(status=0)
        self.check(self.package, status=2)
        self.check(self.package, self.commit, "PRIVATE", status=2)
        self.check(self.package, "--PRIVATE", status=2)
        for ref in ("HEAD", self.commit.upper(), self.record["tree"]):
            self.check(self.package, ref)

    def test_record_format_and_claims(self):
        raw = self.build.read_bytes()
        for data in (b"PRIVATE", b"[]\n", raw[:-1], raw.replace(b"{", b'{ "tree": null,', 1),
                     document(dict(self.record, extra=float("nan"))),
                     document(dict(self.record, extra="x" * 4096))):
            self.build.write_bytes(data)
            self.check()
        for change in (dict(tree="0" * 64), dict(target="aarch64-unknown-linux-gnu"),
                       dict(version=ARGS[2] + ".other"), dict(binaries=None),
                       dict(binaries={"wayvex": self.binaries["wayvex"]}),
                       dict(binaries=dict(self.binaries, extra="0" * 64))):
            with self.subTest(change=change):
                self.build.write_bytes(document(dict(self.record, **change)))
                self.check()

    def test_swapped_identical_and_wrong_machine_binaries(self):
        proxy = self.package / "wayvex"
        offline = self.package / "offline/wayvex"
        proxy.write_bytes(inert(kind=3))
        offline.write_bytes(inert(kind=2))
        self.check()
        for data in (inert(kind=3), inert(machine=183)):
            offline.write_bytes(data)
            self.binaries.update({name: digest((self.package / name).read_bytes())
                                  for name in self.binaries})
            self.build.write_bytes(document(self.record))
            self.check()

    def test_record_with_a_second_hard_link_is_rejected(self):
        (self.root / "alias").hardlink_to(self.build)
        self.check()

    def test_registry_matches_only_the_committed_proxy_lock_in_both_modes(self):
        args = self.second_build()
        (self.root / "proxy/Cargo.lock").write_bytes(b"uncommitted")
        first, second = self.registry
        for options in ((), args):
            self.inventory.write_bytes(document(self.registry))
            self.check(*options, status=0)
            for record in ({first: self.registry[first]},
                           dict(self.registry, extra=self.registry[first]),
                           {first: self.registry[second], second: self.registry[first]}):
                self.inventory.write_bytes(document(record))
                self.check(*options)

    def test_registry_must_be_present_canonical_and_bounded(self):
        raw = self.inventory.read_bytes()
        limit = raw.replace(b"MIT", b"MIT" + b" " * (65536 - len(raw)), 1)
        self.inventory.write_bytes(limit)
        self.check(status=0)
        self.inventory.unlink()
        self.check()
        for data in (b"PRIVATE", b"[]\n", raw[:-1], b'{"fixture-lib-1.0.0":null,' + raw[1:],
                     limit.replace(b"MIT", b"MIT ", 1)):
            self.inventory.write_bytes(data)
            self.check()

    def test_non_executable_and_linked_inputs(self):
        (self.package / "wayvex").chmod(0o600)
        self.check()
        (self.package / "wayvex").chmod(0o700)
        for name in ("BUILD.json", "REGISTRY.json", "wayvex", "offline", "source/Cargo.lock", "PROXY.md"):
            with self.subTest(name=name):
                path = self.package / name
                saved = path.rename(self.root / "saved")
                path.symlink_to(saved)
                self.check()
                path.unlink()
                saved.rename(path)

    def test_missing_quick_start_is_rejected(self):
        (self.package / "README.md").unlink()
        self.check()

    def test_each_fixed_source_and_guide_must_match(self):
        for name in [*GUIDES, *(f"source/{source}" for source in SOURCES)]:
            with self.subTest(name=name):
                path = self.package / name
                original = path.read_bytes()
                path.write_bytes(original + b"PRIVATE")
                self.check()
                path.write_bytes(original)

    def second_build(self):
        output = self.root / "PRIVATE-output"
        for item in self.registry.values():
            for name in item["notices"]:
                path = self.package / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(name.split("/", 2)[2].encode())
        self.rust = self.package / "notices/rust"
        self.docs = self.root / "PRIVATE-docs"
        for folder in (self.rust, self.docs):
            (folder / "licenses").mkdir(parents=True)
            for name in ("COPYRIGHT-library.html", "licenses/A.txt", "licenses/B.txt"):
                (folder / name).write_text(name)
        (self.docs / "index.html").write_text("not packaged")
        for source in RUST:
            path = self.package / "source" / source
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes((self.root / source).read_bytes())
        for directory, role, inputs in (
            ("target", "wayvex", ("proxy/src/main.rs", "proxy/src/http/request.rs",
                                  "proxy/src/../../src/main.rs")),
            ("offline", "offline/wayvex", ("src/main.rs", "src/lib.rs")),
        ):
            binary = output / directory / "release/wayvex"
            binary.parent.mkdir(parents=True)
            binary.write_bytes((self.package / role).read_bytes())
            binary.chmod(0o700)
            paths = " ".join(str(self.root / name) for name in inputs)
            binary.with_suffix(".d").write_text(f"{binary}: {paths}\n")
        self.native = output / "target/release/build/provider/out/libaws_lc_0_48_0_crypto.a"
        self.native.parent.mkdir(parents=True)
        self.native.write_bytes(b"inert native archive")
        self.record["native"] = {self.native.name: digest(self.native.read_bytes())}
        self.build.write_bytes(document(self.record))
        return self.package, self.commit, "--build", self.root, output

    def test_rust_docs_are_optional_with_or_without_build(self):
        build = self.second_build()
        for args in (build[:2], build):
            self.check(*args, "--rust-docs", self.docs, status=0)
        (self.rust / "COPYRIGHT-library.html").write_text("PRIVATE")
        for args in (build[:2], build):
            self.check(*args, status=0)
            self.check(*args, "--rust-docs", self.docs)

    def test_rust_docs_require_exact_nonempty_license_inventory(self):
        args = (*self.second_build()[:2], "--rust-docs", self.docs)
        for extra in (self.rust / "licenses/extra.txt", self.rust / "index.html"):
            extra.write_text("PRIVATE")
            self.check(*args)
            extra.unlink()
        for name in ("A.txt", "B.txt"):
            (self.rust / "licenses" / name).unlink()
            self.check(*args)
            (self.docs / "licenses" / name).unlink()
        self.check(*args)

    def test_rust_docs_cannot_be_indirect_or_self_verified(self):
        args = (*self.second_build()[:2], "--rust-docs")
        self.check(*args, status=2)
        alias = self.root / "alias"
        alias.symlink_to(self.docs)
        for path in (alias, self.rust, self.docs / "licenses/.."):
            self.check(*args, path)
        notice = self.rust / "licenses/A.txt"
        notice.unlink()
        notice.symlink_to(self.docs / "licenses/A.txt")
        self.check(*args, self.docs)
        notice.unlink()
        notice.hardlink_to(self.docs / "licenses/A.txt")
        self.check(*args, self.docs)

    def test_second_build_rechecks_nested_notice_bytes_and_inventory(self):
        args = self.second_build()
        built, unused = self.registry
        nested = self.package / "notices" / built / "nested/LICENSE-MIT"
        saved = nested.rename(self.root / "saved")
        self.check(status=0)
        self.check(*args)
        nested.symlink_to(saved)
        self.check(*args)
        nested.unlink()
        nested.write_bytes(b"PRIVATE")
        self.check(*args)
        saved.replace(nested)
        saved.hardlink_to(nested)
        self.check(*args)
        saved.unlink()
        extra = self.package / "notices" / unused / "NOTICE"
        extra.parent.mkdir()
        extra.write_bytes(b"NOTICE")
        self.check(*args)

    def test_second_build_binds_notice_lists_to_verified_crates(self):
        args = self.second_build()
        built, unused = self.registry
        names = self.registry[built]["notices"]
        for key, wrong in ((built, names[::-1]), (built, names[:1]), (unused, names)):
            record = {**self.registry, key: dict(self.registry[key], notices=wrong)}
            self.inventory.write_bytes(document(record))
            self.check(*args)
        self.inventory.write_bytes(document(self.registry))
        crate = self.cache / (built + ".crate")
        # Trailing bytes change the digest without changing the tar members.
        crate.write_bytes(crate.read_bytes() + b"PRIVATE")
        self.check(*args)

    def test_second_build_checks_licenses_even_for_inactive_crates(self):
        args = self.second_build()
        for key, item in self.registry.items():
            with self.subTest(crate=key):
                wrong = {**self.registry, key: dict(item, license="BSD-2-Clause")}
                self.inventory.write_bytes(document(wrong))
                self.check(status=0)
                self.check(*args)
        self.inventory.write_bytes(document(self.registry))
        unused = self.cache / "fixture-lib-2.0.0.crate"
        unused.write_bytes(unused.read_bytes() + b"PRIVATE")
        self.check(*args)

    def test_native_record_is_required_only_for_second_build(self):
        args = self.second_build()
        native = self.record.pop("native")
        self.build.write_bytes(document(self.record))
        self.check(status=0)
        self.check(*args)
        for claim in ({self.native.name: "0" * 64}, dict(native, extra="PRIVATE")):
            self.build.write_bytes(document(dict(self.record, native=claim)))
            self.check(*args)

    def test_native_provider_must_be_unique_unlinked_and_pinned(self):
        args = self.second_build()
        other = self.native.with_name("libaws_lc_0_49_0_crypto.a")
        other.write_bytes(self.native.read_bytes())
        self.check(*args)
        self.native.unlink()
        self.record["native"] = {other.name: digest(other.read_bytes())}
        self.build.write_bytes(document(self.record))
        self.check(*args)
        saved = other.rename(self.root / "saved")
        self.record["native"] = {self.native.name: digest(saved.read_bytes())}
        self.build.write_bytes(document(self.record))
        self.check(*args)
        self.native.symlink_to(saved)
        self.check(*args)

    def test_second_build_requires_exact_committed_source_union(self):
        args = self.second_build()
        source = self.package / "source"
        nested = source / "proxy/src/http/request.rs"
        (self.root / "proxy/src/http/request.rs").write_bytes(b"PRIVATE")
        self.check(*args, status=0)
        extra = source / "src/PRIVATE.rs"
        extra.write_bytes(b"extra")
        self.check(*args)
        extra.unlink()
        saved = nested.rename(self.root / "saved")
        self.check(*args)
        nested.symlink_to(saved)
        self.check(*args)
        nested.unlink()
        nested.write_bytes(b"PRIVATE")
        self.check(*args)

    def test_second_build_binds_each_binary_and_dep_info_to_its_role(self):
        args = self.second_build()
        self.check(*args[:-1], status=2)
        # The proxy also names this file, so the union alone cannot detect its omission.
        dep = args[-1] / "offline/release/wayvex.d"
        data = dep.read_text()
        dep.write_text(data.replace(f"{self.root}/src/main.rs ", ""))
        self.check(*args)
        dep.write_text(data)
        for directory in ("offline", "target"):
            with self.subTest(directory=directory):
                binary = args[-1] / directory / "release/wayvex"
                original = binary.read_bytes()
                binary.write_bytes(original[:-1] + b"!")
                self.check(*args)
                binary.write_bytes(original)
                dep = binary.with_suffix(".d")
                data = dep.read_text()
                dep.write_text(data.replace(f"{binary}:", "PRIVATE:"))
                self.check(*args)
                dep.unlink()
                self.check(*args)
                dep.write_text(data)


if __name__ == "__main__":
    unittest.main()
