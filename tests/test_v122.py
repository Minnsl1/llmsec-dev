"""
v1.2.2 (brief #8): an OSV range with an unusable version is never dropped, and the
package metadata and docs that the PyPI page is built from.
"""
from __future__ import annotations

import tomllib
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from ollama_scan.modules import advisories

ROOT = Path(__file__).parent.parent


def _osv(*vulns):
    response = MagicMock(status_code=200)
    response.json.return_value = {"vulns": list(vulns)}
    return patch.object(advisories.requests, "post", return_value=response)


def _vuln(*events, vid="A"):
    return {"id": vid, "affected": [{"package": {"name": advisories.PACKAGE},
                                     "ranges": [{"type": "SEMVER", "events": list(events)}]}]}


# ---------------------------------------------------------------------------
# OSV versions that cannot be compared
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad", ["abc", "", " 9.0.0", "9.0.0 ", "1.x.0", "latest"])
@pytest.mark.parametrize("key", ["fixed", "last_affected"])
def test_unparseable_end_of_range_is_unverified_not_dropped(key, bad):
    with _osv(_vuln({"introduced": "0"}, {key: bad})):
        found = advisories.lookup("0.30.5")
    assert [(a["id"], a["status"]) for a in found] == [("A", "UNVERIFIED")]
    assert "unparseable version" in found[0]["note"]


@pytest.mark.parametrize("bad", ["abc", "", " 0.1.0"])
def test_unparseable_introduced_is_unverified_not_dropped(bad):
    with _osv(_vuln({"introduced": bad}, {"fixed": "9.0.0"})):
        found = advisories.lookup("0.30.5")
    assert [a["status"] for a in found] == ["UNVERIFIED"]


def test_a_sound_range_still_decides_over_an_unparseable_one():
    vuln = _vuln({"introduced": "0"}, {"fixed": "9.0.0"})
    vuln["affected"][0]["ranges"].append({"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "abc"}]})
    with _osv(vuln):
        assert [a["status"] for a in advisories.lookup("0.30.5")] == ["AFFECTED"]


@pytest.mark.parametrize("fixed", ["0.31.0", "v0.31.0", "0.31", "0.31.0-rc1"])
def test_ordinary_versions_are_still_compared(fixed):
    with _osv(_vuln({"introduced": "0"}, {"fixed": fixed})):
        assert [a["status"] for a in advisories.lookup("0.30.5")] == ["AFFECTED"]
    with _osv(_vuln({"introduced": "0"}, {"fixed": "0.30.0"})):
        assert advisories.lookup("0.30.5") == []


# ---------------------------------------------------------------------------
# Package metadata, docs
# ---------------------------------------------------------------------------


def _project():
    return tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]


def test_pypi_page_metadata_is_present():
    project = _project()
    assert project["readme"] == "README.md"
    assert project["license"] == "MIT" and project["license-files"] == ["LICENSE"]
    assert set(project["urls"]) >= {"Source", "Issues", "Changelog"}
    assert all(url.startswith("https://github.com/") for url in project["urls"].values())
    assert any(c.startswith("Topic :: Security") for c in project["classifiers"])
    assert not any(c.startswith("License ::") for c in project["classifiers"])  # SPDX expression instead
    assert "Ollama" in project["description"] and "LLM infrastructure" not in project["description"]


def test_readme_has_no_relative_links_and_no_personal_name():
    import re

    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for target in re.findall(r"\]\(([^)\s]+)\)", readme):
        assert target.startswith(("https://", "#")), target
    assert "Lateef" not in readme and "SHA256 baseline for each model's weight file" not in readme
    assert "model-baselines.json" in readme


def test_devlog_has_no_host_or_personal_name():
    devlog = (ROOT / "DEVLOG.md").read_text(encoding="utf-8")
    assert "MinnsWorkstation" not in devlog and "Lateef" not in devlog


def test_security_policy_points_at_private_reporting():
    policy = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    assert "https://github.com/Minnsl1/llmsec-dev/security/advisories/new" in policy
