"""Related regression cases grouped without dropping assertions."""
from __future__ import annotations

from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from go127_pipeline import profile  # noqa: E402
from go127_pipeline.core_flow import metadata  # noqa: E402
from go127_pipeline.indexing import type_index  # noqa: E402
from go127_pipeline.core_flow.metadata import BUILD_MAGIC, Go127CodeProbe, RejectedMetadata  # noqa: E402
from go127_pipeline.core_flow.metadata import check_profile  # noqa: E402


# test_central_profile
class CoreIdentity:
    bits, endian, machine = 64, "<", 62


class ProfileTests(unittest.TestCase):
    def test_metadata_and_abi_sizes_share_profile(self):
        self.assertIs(metadata.PROFILE, profile.PROFILE)
        self.assertIs(type_index.BASE_SIZE, profile.TYPE_BASE_SIZE)

    def test_unseen_build_and_architecture_fail_closed(self):
        known = {"runtime_private_profile_id": profile.PROFILE["runtime_private_profile_id"],
                 "runtime_private_layout_status": "eligible_tested_baseline"}
        self.assertTrue(profile.private_layout_eligible(known, CoreIdentity()))
        self.assertFalse(profile.private_layout_eligible(
            {**known, "runtime_private_layout_status": "unverified_build"},
            CoreIdentity()))
        alien = CoreIdentity()
        alien.machine = 183
        self.assertFalse(profile.private_layout_eligible(known, alien))


# test_profile_identity
def build(version: str, suffix: str | None = None) -> dict:
    raw = version + (f" X:{suffix}" if suffix else "")
    return {"address": 0x1000, "version": raw, "version_base": version,
            "experiment_suffix": suffix, "evidence": {"kind": "test"}}


BASE_SETTINGS = {"GOOS": "linux", "GOARCH": "amd64", "GOAMD64": "v1",
                 "CGO_ENABLED": "0"}


class ProfileIdentityTests(unittest.TestCase):
    def test_inline_buildinfo_keeps_experiment_suffix(self):
        version = b"go1.27.3 X:fieldtrack"
        image = bytearray(33 + len(version))
        image[:len(BUILD_MAGIC)] = BUILD_MAGIC
        image[14], image[15] = 8, 2
        image[32], image[33:] = len(version), version
        probe = Go127CodeProbe.__new__(Go127CodeProbe)
        probe.raw = lambda address, length: bytes(image[address:address + length])
        probe.varint = lambda address: (image[address], 1)
        probe.evidence = lambda *_args: {"kind": "test"}
        result = probe.buildinfo(0)
        self.assertEqual(result["version_base"], "go1.27.3")
        self.assertEqual(result["experiment_suffix"], "fieldtrack")

    def profile(self, version: str, settings: dict, suffix: str | None = None):
        with patch("go127_pipeline.core_flow.metadata.read_build_settings",
                   return_value={"values": settings}):
            return check_profile(None, {"build_info": [build(version, suffix)]})

    def test_tested_1273_build_allows_private_layout(self):
        result = self.profile("go1.27.3", BASE_SETTINGS)
        self.assertEqual(result["key"]["version"], "go1.27.3")
        self.assertEqual(result["runtime_private_layout_status"],
                         "eligible_tested_baseline")
        self.assertTrue(result["tested_build_settings_match"])

    def test_1270_is_candidate_only_even_with_matching_settings(self):
        result = self.profile("go1.27.0", BASE_SETTINGS)
        self.assertEqual(result["layout_group"]["status"],
                         "candidate_build_core_structure_validated")
        self.assertEqual(result["runtime_private_layout_status"],
                         "unverified_build")
        self.assertIsNone(result["runtime_private_profile_id"])

    def test_build_variant_keeps_exact_settings_but_blocks_private_layout(self):
        result = self.profile("go1.27.3", {**BASE_SETTINGS,
                                          "GOAMD64": "v3", "CGO_ENABLED": "1"})
        self.assertEqual(result["key"]["GOAMD64"], "v3")
        self.assertEqual(result["key"]["CGO_ENABLED"], "1")
        self.assertFalse(result["tested_build_settings_match"])

    def test_experiment_suffix_is_not_silently_treated_as_default(self):
        result = self.profile("go1.27.3", BASE_SETTINGS, "fieldtrack")
        self.assertEqual(result["key"]["build_version_raw"],
                         "go1.27.3 X:fieldtrack")
        self.assertEqual(result["key"]["GOEXPERIMENT"], "fieldtrack")
        self.assertFalse(result["tested_build_settings_match"])

    def test_conflicting_patch_markers_fail_closed(self):
        with patch("go127_pipeline.core_flow.metadata.read_build_settings"):
            with self.assertRaises(RejectedMetadata):
                check_profile(None, {"build_info": [
                    build("go1.27.0"), build("go1.27.3")]})

    def test_same_patch_with_conflicting_build_settings_is_not_tested_layout(self):
        first = {**build("go1.27.3"), "settings": {"values": BASE_SETTINGS}}
        second = {**build("go1.27.3"), "address": 0x2000,
                  "settings": {"values": {**BASE_SETTINGS, "GOAMD64": "v3"}}}
        result = check_profile(None, {"build_info": [first, second]})
        self.assertFalse(result["multiple_build_settings_consistent"])
        self.assertEqual(result["runtime_private_layout_status"], "unverified_build")

    def test_same_patch_with_conflicting_experiment_suffix_is_not_tested_layout(self):
        first = {**build("go1.27.3"), "settings": {"values": BASE_SETTINGS}}
        second = {**build("go1.27.3", "fieldtrack"), "address": 0x2000,
                  "settings": {"values": BASE_SETTINGS}}
        result = check_profile(None, {"build_info": [first, second]})
        self.assertFalse(result["multiple_build_settings_consistent"])
        self.assertFalse(result["tested_build_settings_match"])

    def test_unknown_patch_is_not_accepted_into_group(self):
        with patch("go127_pipeline.core_flow.metadata.read_build_settings"):
            with self.assertRaises(RejectedMetadata):
                check_profile(None, {"build_info": [build("go1.27.4")]})


if __name__ == "__main__":
    unittest.main()
