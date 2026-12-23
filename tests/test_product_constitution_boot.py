"""Day-1 3-Tier Product Constitution & 4-Surface Governance Contract Verification."""

import json
import pathlib
import tomllib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


class ProductConstitutionBootTests(unittest.TestCase):
    def test_multi_vendor_agent_entrypoint_parity(self) -> None:
        agents = (ROOT / "AGENTS.md").read_bytes()
        claude = (ROOT / "CLAUDE.md").read_bytes()
        gemini = (ROOT / "GEMINI.md").read_bytes()
        assert agents == claude
        assert agents == gemini
        nonblank = [ln for ln in agents.decode("utf-8").splitlines() if ln.strip()]
        assert len(nonblank) <= 90

    def test_product_constitution_and_state_model(self) -> None:
        cfg = tomllib.loads((ROOT / "governance/PRODUCT_CONSTITUTION.toml").read_text("utf-8"))
        assert cfg["product"]["code"] == "ASL"
        assert cfg["product"]["ip_scope"] == "COMMERCIAL_PRODUCT_IP"
        assert cfg["product"]["drive_arch_id"] == "1LbJ7rC8eNftgVQ60vylzxLIbzIqOG3u6"
        fsm = json.loads((ROOT / "governance/STATE_MODELS/core_lifecycle.json").read_text("utf-8"))
        assert len(fsm.get("able_to_fail_mutations", [])) >= 1

    def test_project_control_and_feature_map_markers(self) -> None:
        ctrl = (ROOT / "PROJECT_CONTROL.md").read_text("utf-8")
        assert "<!-- ACTIVE_CLAIMS:BEGIN -->" in ctrl
        assert "<!-- ACTIVE_CLAIMS:END -->" in ctrl
        fmap = (ROOT / "FEATURE_MAP.md").read_text("utf-8")
        assert "## Invariants" in fmap


if __name__ == "__main__":
    unittest.main()
