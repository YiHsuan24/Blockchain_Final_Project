"""pytest 入口（選用）：pytest -q tests/  。與 scripts/run_experiments.py 執行相同的測試矩陣。"""
import pytest

from tests.scenarios import SCENARIOS, run_scenario


@pytest.mark.parametrize("sc", SCENARIOS, ids=[s.id for s in SCENARIOS])
def test_scenario(sc):
    result = run_scenario(sc)
    assert result["pass"], f"{sc.id} 預期：{sc.expected}；實際：{result['observed']}"
