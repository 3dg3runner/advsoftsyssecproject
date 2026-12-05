import importlib.util
from pathlib import Path

MODULE = Path(__file__).parents[1] / "tools" / "evaluation" / "evaluate_sboms.py"
spec = importlib.util.spec_from_file_location("evaluate_sboms", MODULE)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def test_purl_normalization():
    assert module.parse_pypi_purl("pkg:pypi/Requests@2.31.0") == ("requests", "2.31.0")


def test_metrics_and_version_mismatch():
    result = module.score(
        {"requests": "2.31.0", "flask": "3.0.0"},
        {"requests": "2.32.0", "numpy": "1.26.0"},
    )
    assert (result["tp"], result["fp"], result["fn"]) == (1, 1, 1)
    assert result["precision"] == 0.5
    assert result["recall"] == 0.5
    assert result["f1"] == 0.5
    assert result["version_mismatches"] == ["requests"]


def test_non_pypi_purl_is_ignored():
    assert module.parse_pypi_purl("pkg:npm/lodash@4.17.21") == (None, None)
