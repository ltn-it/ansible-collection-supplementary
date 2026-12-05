"""Offline Acceptance guest supply coverage without mutating the test host."""

from __future__ import annotations

import importlib.util
import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

ROOT = Path(__file__).resolve().parents[2]
SCENARIO = ROOT / "molecule" / "keycloak-application-acceptance"
SUPPLY = ROOT / "molecule" / "shared" / "keycloak" / "acceptance" / "offline_supply.py"
SPEC = importlib.util.spec_from_file_location("keycloak_offline_supply", SUPPLY)
assert SPEC is not None and SPEC.loader is not None
supply = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(supply)


class OfflineAcceptanceSupplyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(self.directory)
        self.wheel = self.root / "wheels" / "fixture-1.0-py3-none-any.whl"
        self.package = self.root / "debs" / "google-chrome-stable_150.0.7871.125-1_amd64.deb"
        for path in (self.wheel, self.package):
            path.parent.mkdir(mode=0o700)
            path.write_bytes(b"synthetic authenticated package")
        self.browser = self.root / "chrome"
        self.browser.write_bytes(b"synthetic chrome executable")
        self.source = "a" * 40
        self.manifest = {
            "schema": 1,
            "source_sha": self.source,
            "wheels": {self.wheel.name: supply.digest(self.wheel)},
            "debs": {self.package.name: supply.digest(self.package)},
            "chrome": {
                "version": "150.0.7871.125",
                "package_version": "150.0.7871.125-1",
                "executable_sha256": supply.digest(self.browser),
            },
        }

    def write_manifest(self) -> str:
        path = self.root / "manifest.json"
        path.write_text(json.dumps(self.manifest), encoding="utf-8")
        return supply.digest(path)

    def test_supply_binds_exact_source_manifest_and_guest_package_bytes(self) -> None:
        checksum = self.write_manifest()
        self.assertEqual(supply.verified_manifest(self.root, checksum, self.source), self.manifest)
        with self.assertRaisesRegex(ValueError, "does not identify this source"):
            supply.verified_manifest(self.root, checksum, "b" * 40)
        with self.assertRaisesRegex(ValueError, "manifest digest mismatch"):
            supply.verified_manifest(self.root, "b" * 64, self.source)
        self.wheel.write_bytes(b"tampered wheel")
        with self.assertRaisesRegex(ValueError, "package name or digest mismatch"):
            supply.verified_manifest(self.root, checksum, self.source)

    def test_supply_schema_rejects_json_boolean_float_and_string(self) -> None:
        for value in (True, 1.0, "1"):
            with self.subTest(value=value):
                self.manifest["schema"] = value
                checksum = self.write_manifest()
                with self.assertRaisesRegex(ValueError, "does not identify this source"):
                    supply.verified_manifest(self.root, checksum, self.source)

    def test_extra_package_and_symlink_are_denied(self) -> None:
        checksum = self.write_manifest()
        extra = self.package.parent / "extra.deb"
        extra.write_bytes(b"unadmitted package")
        with self.assertRaisesRegex(ValueError, "inventory changed"):
            supply.verified_manifest(self.root, checksum, self.source)
        extra.unlink()
        self.wheel.unlink()
        self.wheel.symlink_to(self.package)
        with self.assertRaisesRegex(ValueError, "root-owned regular path"):
            supply.verified_manifest(self.root, checksum, self.source)

    def test_browser_requires_exact_installed_package_binary_version_and_libraries(self) -> None:
        complete = ["amd64", "installed:150.0.7871.125-1:amd64", "Google Chrome 150.0.7871.125", "libc => /lib/libc.so"]
        for index, observed, reason in (
            (None, None, None),
            (0, "arm64", "AMD64 guest"),
            (1, "installed:150.0.7871.126-1:amd64", "package differs"),
            (2, "Google Chrome 150.0.7871.126", "version differs"),
            (3, "libc => not found", "libraries are incomplete"),
        ):
            results = complete.copy()
            if index is not None:
                results[index] = observed
            with self.subTest(reason=reason), patch.object(supply, "CHROME", self.browser):
                with patch.object(supply, "command", side_effect=results):
                    if reason is None:
                        supply.validate_installed_browser(self.manifest["chrome"])
                    else:
                        with self.assertRaisesRegex(ValueError, reason):
                            supply.validate_installed_browser(self.manifest["chrome"])
        self.browser.write_bytes(b"tampered browser executable")
        with (
            patch.object(supply, "CHROME", self.browser),
            patch.object(supply, "command", side_effect=complete),
            self.assertRaisesRegex(ValueError, "binary digest differs"),
        ):
            supply.validate_installed_browser(self.manifest["chrome"])

    def test_apt_uses_exact_cache_filenames_and_cleans_up_without_mutating_the_sealed_supply(self) -> None:
        epoch_package = self.package.parent / "bsdutils_1%3a2.39.3-9ubuntu6.7_amd64.deb"
        epoch_package.write_bytes(b"synthetic Ubuntu package")
        self.manifest["debs"][epoch_package.name] = supply.digest(epoch_package)
        checksum = self.write_manifest()
        manifest = supply.verified_manifest(self.root, checksum, self.source)
        observed = []

        def check(argv, **kwargs):
            self.assertIn("--no-download", argv)
            self.assertIn("Dir::Etc::sourceparts=/dev/null", argv)
            cache = Path(next(arg.split("=", 1)[1] for arg in argv if arg.startswith("Dir::Cache::archives=")))
            self.assertEqual({path.name for path in cache.iterdir()}, set(manifest["debs"]))
            self.assertEqual((cache / epoch_package.name).read_bytes(), epoch_package.read_bytes())
            self.assertTrue(kwargs["check"])
            observed.append(cache)

        with (
            patch.object(supply, "command", side_effect=["google-chrome-stable", "amd64", "150.0.7871.125-1"]),
            patch.object(supply.subprocess, "run", side_effect=check),
        ):
            supply.install_guest_packages(self.root, manifest)
        self.assertEqual(len(observed), 1)
        self.assertFalse(observed[0].exists())
        self.assertEqual(supply.verified_manifest(self.root, checksum, self.source), manifest)

    def test_default_and_lab_paths_join_before_the_real_browser_and_cac_checks(self) -> None:
        before = yaml.safe_load((SCENARIO / "converge.yml").read_text())[1]
        after = yaml.safe_load((SCENARIO / "verify.yml").read_text())[0]
        self.assertEqual(before["vars"]["keycloak_acceptance_supply"], after["vars"]["keycloak_acceptance_supply"])
        install = {task["name"]: task for task in before["tasks"]}
        verify = {task["name"]: task for task in after["tasks"]}
        lab_apt = install["Install the authenticated offline Acceptance guest packages"]
        lab_gate = install["Require offline Acceptance supply to be bound to the private AMD64 Ubuntu lab"]
        self.assertEqual(lab_gate["when"], lab_apt["when"])
        conditions = lab_gate["ansible.builtin.assert"]["that"]
        self.assertTrue(any("local/ansible-collection-supplementary" in item for item in conditions))
        apt = lab_apt["block"][1]["ansible.builtin.command"]["argv"]
        self.assertIn("install", apt)
        self.assertIn("{{ lookup('ansible.builtin.env', 'QUALITY_SOURCE_SHA') }}", apt)
        pip = install["Install pinned acceptance Python environment"]["ansible.builtin.pip"]
        self.assertIn("--no-index --find-links=", pip["extra_args"])
        self.assertIn("else omit", pip["extra_args"])
        self.assertEqual(
            verify["Install the patched stable Chrome channel managed by Playwright"]["when"],
            "keycloak_acceptance_supply | length == 0",
        )
        self.assertEqual(
            verify["Reverify the supplied Chrome package, binary and linked libraries before browser tests"]["when"],
            lab_apt["when"],
        )
        self.assertNotIn("when", verify["Inventory the exact Playwright Chromium and target operating-system packages"])

    def test_offline_apt_idempotence_requires_a_zero_upgrade_summary_line(self) -> None:
        converge = yaml.safe_load((SCENARIO / "converge.yml").read_text())[1]
        install = {task["name"]: task for task in converge["tasks"]}
        lab_apt = install["Install the authenticated offline Acceptance guest packages"]
        changed_when = lab_apt["block"][1]["changed_when"]
        self.assertEqual(
            " ".join(changed_when.split()),
            "keycloak_acceptance_offline_install.stdout is not search( "
            "'(?m)^0 upgraded, 0 newly installed, 0 to remove and [0-9]+ not upgraded[.]$' )",
        )

        summary = re.compile(r"(?m)^0 upgraded, 0 newly installed, 0 to remove and [0-9]+ not upgraded[.]$")
        for output, changed in (
            ("0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.", False),
            ("Reading package lists...\n0 upgraded, 0 newly installed, 0 to remove and 12 not upgraded.", False),
            ("10 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.", True),
            ("20 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.", True),
            ("0 upgraded, 0 newly installed", True),
            ("Reading package lists...", True),
        ):
            with self.subTest(output=output):
                self.assertEqual(summary.search(output) is None, changed)


if __name__ == "__main__":
    unittest.main()
