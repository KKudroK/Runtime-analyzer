"""One candidate layout source and a strict runtime-private decoder gate."""
from __future__ import annotations

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from go127_pipeline import profile  # noqa: E402
from go127_pipeline.core_flow import metadata  # noqa: E402
from go127_pipeline.indexing import type_index  # noqa: E402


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


if __name__ == "__main__":
    unittest.main()
