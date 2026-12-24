"""Checks for reposbot's output filtering, device guard and nightly diff. Run: python3 -m pytest tests"""

import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent


def load(name: str, path: Path):
    """Import a script file as a module."""
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


skills_src = load("skills_src", REPO / "bots" / "reposbot" / "skills_src.py")
collect = load("reposbot_collect", REPO / "bots" / "reposbot" / "collect.py")
report = load("reposbot_report", REPO / "bots" / "reposbot" / "report.py")


def test_extract_keeps_set_lines_and_ignores_prose():
    text = "Here you go:\n```junos\nset security zones security-zone dmz\n  set interfaces ge-0/0/2 unit 0 family inet address 198.51.100.129/26\n```\n# note\n"
    accepted, rejected = collect.extract_set_lines(text)
    assert accepted == ["set security zones security-zone dmz", "set interfaces ge-0/0/2 unit 0 family inet address 198.51.100.129/26"]
    assert rejected == []


@pytest.mark.parametrize("line", ["set system login user x class super-user", "set  system   root-authentication plain-text-password",
                                  "set system services ssh", "delete security policies", "deactivate security nat",
                                  "set security zones security-zone a; delete interfaces", "set system host-name $(reboot)",
                                  "set security policies global policy p then log | no-more"])
def test_extract_rejects_refused_and_dangerous_lines(line):
    accepted, rejected = collect.extract_set_lines(f"set security zones security-zone ok\n{line}")
    assert accepted == ["set security zones security-zone ok"] and len(rejected) == 1


def test_device_assertion():
    collect.assert_device(collect.DEVICE)
    for other in ("other-device", "lab-vsrx-2", "", None):
        with pytest.raises(ValueError):
            collect.assert_device(other)


def test_commit_check_outcomes(monkeypatch):
    calls = []

    def fake(server, tool_calls):
        calls.append(tool_calls)
        return [reply]

    monkeypatch.setattr(collect, "mcp_call_tools", fake)
    reply = {"success": True}
    assert collect.commit_check(["set a b"]) == ("pass", "")
    assert calls[0][0][0] == "commit_check_config" and calls[0][0][1]["device"] == collect.DEVICE
    reply = {"success": False, "outcome": "check_failed", "error": "netconf error: RPC error: server error: [LockDenied]"}
    assert collect.commit_check(["set a b"])[0] == "error"  # inconclusive: neither a rejection nor a pass
    reply = {"success": False, "outcome": "invalid", "error": "netconf error: RPC error: server error: [OperationFailed] \nMissing mandatory statement: 'then'\n"}
    assert collect.commit_check(["set a b"]) == ("fail", "Missing mandatory statement: 'then'")

    def refused(server, tool_calls):
        raise RuntimeError("commit_check_config: netconf error: RPC error: server error: [OperationFailed] invalid value in ip address")

    monkeypatch.setattr(collect, "mcp_call_tools", refused)
    assert collect.commit_check(["set a b"])[0] == "fail"

    def down(server, tool_calls):
        raise RuntimeError("commit_check_config: ssh connect timed out")

    monkeypatch.setattr(collect, "mcp_call_tools", down)
    assert collect.commit_check(["set a b"])[0] == "error"  # not the config's fault


def result(status: str, skill_hash: str = "h1", model: str = "m") -> dict:
    """One recorded task result."""
    return {"status": status, "skill_hash": skill_hash, "model": model, "lines": 4, "error": "syntax error"}


def test_changes_since_yesterday():
    previous = {"a": result("pass"), "b": result("fail"), "c": result("pass"), "d": result("fail")}
    current = {"a": result("fail"), "b": result("pass"), "c": result("pass"), "d": result("fail"), "e": result("fail")}
    assert report.changes(current, previous) == (["a"], ["b"])


def test_report_diff_notes_and_not_covered():
    now = 1_800_000_000.0
    state = {"run": {"at": now, "complete": True, "planned": ["srx-nat", "srx-ips"], "results": {"srx-nat": result("fail", "h2", "new"), "srx-ips": result("pass")}},
             "previous": {"results": {"srx-nat": result("pass"), "srx-ips": result("pass")}}}
    text = report.build_report(state, now + 3600, ["srx-ips", "srx-mnha", "srx-nat"])
    assert "🔴 newly failing: srx-nat (skill edited) (model changed)" in text
    assert "🟢 srx-ips (4 lines)" in text and "No task: srx-mnha" in text
    assert "first night" in report.build_report({"run": state["run"]}, now, [])
    assert "no collect run" in report.build_report({}, now, [])


def test_find_syntax_error_line_stops_at_first_and_caps():
    checked = []

    def fake(line):
        checked.append(line)
        return "bad" in line

    lines = ["set a 1", "set b bad", "set c bad"]
    assert collect.find_syntax_error_line(lines, fake) == "set b bad" and checked == ["set a 1", "set b bad"]
    assert collect.find_syntax_error_line(["set x"] * 5 + ["set bad"], fake, limit=5) is None
    assert collect.find_syntax_error_line(["set ok"], fake) is None


def test_partial_run_is_flagged_and_unexecuted_tasks_are_not_no_task():
    now = 1_800_000_000.0
    run = {"at": now, "complete": False, "planned": ["srx-nat", "srx-ips"], "results": {"srx-nat": result("pass")}}
    text = report.build_report({"run": run}, now, ["srx-ips", "srx-mnha", "srx-nat"])
    assert "⚠️ collect did not finish (1 of 2 tasks)" in text and "No task: srx-mnha" in text
    assert "srx-ips" not in text
    assert "did not finish" not in report.build_report({"run": {**run, "complete": True}}, now, [])


def git(directory: Path, *args: str) -> None:
    """Run git in a test repository."""
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.net", "-C", str(directory), *args],
                   check=True, capture_output=True)


@pytest.fixture
def origin(tmp_path):
    """A local 'remote' with one skill, as a file:// URL."""
    path = tmp_path / "origin"
    (path / "skills" / "srx-nat").mkdir(parents=True)
    (path / "skills" / "srx-nat" / "SKILL.md").write_text("v1")
    subprocess.run(["git", "init", "-q", "-b", "main", str(path)], check=True)
    git(path, "add", "-A")
    git(path, "commit", "-qm", "one")
    return path


def test_sync_clones_then_follows_origin_and_cleans_only_inside(origin, tmp_path):
    clone = tmp_path / "cache" / "clone"
    outside = tmp_path / "cache" / "keep.txt"
    outside.parent.mkdir()
    outside.write_text("mine")
    commit, stale = skills_src.sync_clone(origin.as_uri(), clone)
    assert not stale and (clone / "skills/srx-nat/SKILL.md").read_text() == "v1"
    (origin / "skills/srx-nat/SKILL.md").write_text("v2")
    git(origin, "commit", "-qam", "two")
    (clone / "skills/srx-nat/SKILL.md").write_text("tampered")
    (clone / "junk.txt").write_text("x")
    new_commit, stale = skills_src.sync_clone(origin.as_uri(), clone)
    assert new_commit != commit and not stale
    assert (clone / "skills/srx-nat/SKILL.md").read_text() == "v2" and not (clone / "junk.txt").exists()
    assert outside.read_text() == "mine"


def test_sync_uses_existing_clone_when_fetch_fails_and_marks_stale(origin, tmp_path):
    clone = tmp_path / "clone"
    commit, _ = skills_src.sync_clone(origin.as_uri(), clone)
    (clone / "junk.txt").write_text("x")
    subprocess.run(["mv", str(origin), str(tmp_path / "gone")], check=True)
    assert skills_src.sync_clone(origin.as_uri(), clone) == (commit, True)
    assert not (clone / "junk.txt").exists()
    with pytest.raises(skills_src.SkillsRepoError):  # no clone and no origin: nothing to use
        skills_src.sync_clone(origin.as_uri(), tmp_path / "other")


def test_sync_refuses_wrong_url_non_clone_and_option_like_url(origin, tmp_path):
    clone = tmp_path / "clone"
    skills_src.sync_clone(origin.as_uri(), clone)
    with pytest.raises(skills_src.SkillsRepoError, match="not a clone of"):
        skills_src.sync_clone(origin.as_uri() + "2", clone)
    plain = tmp_path / "plain"
    plain.mkdir()
    (plain / "mine.txt").write_text("keep")
    with pytest.raises(skills_src.SkillsRepoError, match="not a git clone"):
        skills_src.sync_clone(origin.as_uri(), plain)
    assert (plain / "mine.txt").read_text() == "keep"
    subdir = clone / "skills"  # inside a repo but not its top level
    with pytest.raises(skills_src.SkillsRepoError, match="not a git clone"):
        skills_src.sync_clone(origin.as_uri(), subdir)
    for bad in ("--upload-pack=x", "-x", ""):
        with pytest.raises(skills_src.SkillsRepoError, match="usable git URL"):
            skills_src.sync_clone(bad, tmp_path / "never")
    assert not (tmp_path / "never").exists()


def test_skills_root_follows_configuration(monkeypatch, tmp_path):
    monkeypatch.setattr(skills_src, "REPO_URL", "")
    monkeypatch.setattr(skills_src, "SKILLS_DIR", tmp_path / "dir")
    assert skills_src.skills_root() == tmp_path / "dir"
    monkeypatch.setattr(skills_src, "REPO_URL", "https://example.net/skills.git")
    assert skills_src.skills_root() == skills_src.CLONE_DIR / "skills"


def test_prepare_skills_modes(monkeypatch, tmp_path):
    monkeypatch.setattr(skills_src, "REPO_URL", "")
    monkeypatch.setattr(skills_src, "SKILLS_DIR", tmp_path)
    assert collect.prepare_skills() == (tmp_path, None, False, None)
    monkeypatch.setattr(skills_src, "REPO_URL", "https://example.net/s.git")
    monkeypatch.setattr(skills_src, "sync_clone", lambda url: ("abc123456789", True))
    assert collect.prepare_skills() == (skills_src.skills_root(), "abc123456789", True, None)

    def broken(url):
        raise skills_src.SkillsRepoError("git fetch failed (exit 128)")

    monkeypatch.setattr(skills_src, "sync_clone", broken)
    root, commit, stale, problem = collect.prepare_skills()
    assert root is None and "git fetch failed" in problem
    task_result = collect.run_task("srx-nat", "t", root, problem)
    assert task_result["status"] == "error" and "skills repo unavailable" in task_result["error"]


def test_unusable_cache_directory_is_a_problem_not_a_crash(monkeypatch, tmp_path):
    (tmp_path / "file").write_text("not a directory")
    monkeypatch.setattr(collect.skills_src, "REPO_URL", "https://example.net/skills.git")
    real_sync = skills_src.sync_clone
    monkeypatch.setattr(collect.skills_src, "sync_clone", lambda url: real_sync(url, tmp_path / "file" / "clone"))
    root, _, _, problem = collect.prepare_skills()
    assert root is None and problem.startswith("skills repo unavailable")


def test_run_task_missing_skill_file_is_an_error_not_a_crash(tmp_path):
    assert collect.run_task("srx-nat", "t", tmp_path)["status"] == "error"


def test_report_shows_skills_commit_and_stale():
    now = 1_800_000_000.0
    run = {"at": now, "complete": True, "planned": ["srx-nat"], "results": {"srx-nat": result("pass")}, "skills_commit": "abc123456789"}
    assert "skills abc123456789," in report.build_report({"run": run}, now, [])
    assert "(stale: fetch failed)" in report.build_report({"run": {**run, "skills_stale": True}}, now, [])
    assert "skills " not in report.build_report({"run": {**run, "skills_commit": None}}, now, [])


CATALOG = "validation error: configuration paths not in the junos-es 26.2 API catalog: `{line}` (nearest: routing-instances <name> instance-type)"


def test_catalog_refusal_is_a_verdict_not_an_error(monkeypatch):
    line = "set routing-instances CUST-A route-distinguisher 65000:100"
    monkeypatch.setattr(collect, "mcp_call_tools", lambda server, calls: [{"success": False, "outcome": "check_failed", "error": CATALOG.format(line=line)}])
    assert collect.commit_check(["set a b"])[0] == "fail"

    def refused(server, calls):
        raise RuntimeError("commit_check_config: " + CATALOG.format(line=line))

    monkeypatch.setattr(collect, "mcp_call_tools", refused)
    status, error = collect.commit_check(["set a b"])
    assert status == "fail" and f"`{line}`" in error


@pytest.mark.parametrize("line", ["set routing-instances CUST-A route-distinguisher 65000:100", "set routing-options autonomous-system 65000",
                                  "set security nat destination rule-set rs rule r1 match destination-address 192.0.2.10/32",
                                  "set security nat source rule-set rs rule r1 then source-nat pool p1"])
def test_known_valid_catalog_refusal_is_validator(line):
    assert collect.classify_failure("fail", CATALOG.format(line=line), "", None) == "validator"


def test_catalog_refusal_of_unknown_line_is_not_validator():
    error = CATALOG.format(line="set security nat source rule-set rs rule r1 then source-nat pool p1`, `set foo bar")
    assert collect.classify_failure("fail", error, "", None) == "model"  # one refused line is not known-valid
    error = CATALOG.format(line="set routing-instances X route-distinguisher 65000:100 extra")  # anchored: no prefix match
    assert collect.classify_failure("fail", error, "", None) == "model"


def test_long_refusal_is_classified_whole_and_shortened_only_in_the_report():
    known = "set routing-instances CUST-A route-distinguisher 65000:100"
    refusal = collect.first_error(CATALOG.format(line="`, `".join([known] * 10 + ["set made up path"])))
    assert len(refusal) > 300 and collect.classify_failure("fail", refusal, "", "fail") == "model"  # the last line decides
    text = report.build_report({"run": {"at": 0, "day": "d", "complete": True, "results": {"srx-nat": {**result("fail"), "error": refusal}}}}, 1, [])
    assert max(len(line) for line in text.splitlines()) < 400


def test_classification_order_and_classes():
    skill = "Use:\n  set security nat source pool <name> address <prefix>\n```\nset interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24\n```\n"
    classify = collect.classify_failure
    assert classify("error", "ssh timed out", skill, None) == "infrastructure"
    assert classify("fail", "[OperationFailed] Please install the Signature Database first", skill, None) == "task"
    assert classify("fail", "syntax error at: set security nat source pool p1 address 192.0.2.5/32", skill, None) == "skill"
    assert classify("fail", "syntax error at: set security nat source pool p1 addres 192.0.2.5/32", skill, None) == "model"  # keyword differs
    assert classify("fail", "syntax error at: set security nat source pool p1 address", skill, None) == "skill"
    assert classify("fail", "syntax error at: set security zones security-zone z", skill, None) == "model"
    assert classify("fail", "Missing mandatory statement: 'then'", skill, "pass") == "skill"  # baseline did better without it
    assert classify("fail", "Missing mandatory statement: 'then'", skill, "fail") == "model"
    assert classify("fail", "rejected output: bad characters: set a $(x)", skill, None) == "model"
    assert classify("fail", "model returned no set commands", skill, None) == "model"
    # a keyword-looking value in the model's line cannot match a skill placeholder by accident
    assert classify("fail", "syntax error at: set security nat source pool p1 address 192.0.2.5/32", "set security nat source pool address", None) == "model"


def test_classify_task_prefers_the_actionable_class():
    tries = [{"status": "fail", "error": "Missing mandatory statement"}, {"status": "error", "error": "down"},
             {"status": "fail", "error": "syntax error at: set a 1"}]
    assert collect.classify_task(tries, "set a <n>", None) == ("skill", tries[2])
    assert collect.classify_task(tries[:1], "set a <n>", None) == ("model", tries[0])


def fake_task_run(monkeypatch, tmp_path, outcomes, skill="set security nat source pool <name> address <prefix>\n"):
    """run_task with scripted attempts: outcomes is a list of commit_check results, consumed in call order (skill attempts, then baseline)."""
    (tmp_path / "srx-nat").mkdir()
    (tmp_path / "srx-nat" / "SKILL.md").write_text(skill)
    asked = []
    monkeypatch.setattr(collect, "ask_model", lambda skill_text, task: asked.append(skill_text) or "set a b")
    queue = iter(outcomes)
    monkeypatch.setattr(collect, "commit_check", lambda lines: next(queue))
    return asked


def test_majority_passes_and_baseline_is_asked_without_the_skill(monkeypatch, tmp_path):
    asked = fake_task_run(monkeypatch, tmp_path, [("pass", ""), ("fail", "x"), ("pass", ""), ("fail", "y")])
    task_result = collect.run_task("srx-nat", "t", tmp_path, attempts=3)
    assert task_result["status"] == "pass" and (task_result["passes"], task_result["verdicts"]) == (2, 3)
    assert task_result["baseline"]["status"] == "fail" and "failure_class" not in task_result
    assert len(asked) == 4 and asked[:3] == [asked[0]] * 3 and asked[3] is None


def test_minority_fails_with_class_and_baseline_pass_blames_skill(monkeypatch, tmp_path):
    fake_task_run(monkeypatch, tmp_path, [("fail", "Missing mandatory statement"), ("pass", ""), ("fail", "Missing mandatory statement"), ("pass", "")])
    task_result = collect.run_task("srx-nat", "t", tmp_path, attempts=3)
    assert task_result["status"] == "fail" and task_result["failure_class"] == "skill"
    assert task_result["error"] == "Missing mandatory statement" and task_result["passes"] == 1


def test_errors_are_not_failed_attempts(monkeypatch, tmp_path):
    fake_task_run(monkeypatch, tmp_path, [("pass", ""), ("error", "down"), ("error", "down"), ("error", "down")])
    task_result = collect.run_task("srx-nat", "t", tmp_path, attempts=3)
    assert task_result["status"] == "pass" and (task_result["passes"], task_result["verdicts"]) == (1, 1)
    (tmp_path / "srx-nat" / "SKILL.md").write_text("x")
    queue = iter([("error", "down")] * 4)
    monkeypatch.setattr(collect, "commit_check", lambda lines: next(queue))
    task_result = collect.run_task("srx-nat", "t", tmp_path, attempts=3)
    assert task_result["status"] == "error" and task_result["failure_class"] == "infrastructure"


def test_attempts_env_default_and_minimum():
    assert collect.parse_attempts(None) == 3 and collect.parse_attempts("5") == 5
    assert collect.parse_attempts("0") == 1 and collect.parse_attempts("-2") == 1 and collect.parse_attempts("many") == 3


def test_ask_model_uses_temperature_and_baseline_has_no_skill_block(monkeypatch):
    seen = []
    monkeypatch.setattr(collect, "chat", lambda messages, **kwargs: seen.append((messages, kwargs)) or "set a b")
    collect.ask_model("SKILLBODY", "task")
    collect.ask_model(None, "task")
    assert seen[0][1]["temperature"] == 0.2 and "SKILLBODY" in seen[0][0][0]["content"]
    assert "<skill>" not in seen[1][0][0]["content"] and "ONLY Junos `set` commands" in seen[1][0][0]["content"]


def attempted(status, passes, verdicts, klass=None, error="boom", baseline="fail", **more) -> dict:
    """A result recorded with the multi-attempt fields."""
    return {**result(status), "passes": passes, "verdicts": verdicts, "error": error, "baseline": {"status": baseline, "error": ""},
            **({"failure_class": klass} if klass else {}), **more}


def test_report_leads_with_skill_failures_and_groups_the_rest():
    now = 1_800_000_000.0
    results = {"srx-nat": attempted("fail", 1, 3, "skill", "syntax error at: set a @everyone", "pass"),
               "srx-ips": attempted("fail", 0, 3, "model"), "srx-policy": attempted("fail", 0, 3, "validator"),
               "srx-advpn": attempted("pass", 3, 3), "srx-mpls-in-flow": attempted("error", 0, 0, "infrastructure", "skills repo unavailable")}
    run = {"at": now, "complete": True, "planned": list(results), "results": results, "skills_commit": "abc123456789"}
    text = report.build_report({"run": run, "previous": {"results": {}}}, now, [])
    lines = text.splitlines()
    assert lines[1].startswith("🛠 1 skill failure") and text.index("skill (1)") < text.index("model (1)")
    assert "validator (1)" in text and "infrastructure (1)" in text
    assert "srx-nat 1/3" in text and "baseline pass" in text and "srx-advpn 3/3" in text
    assert "@\u200beveryone" in text and "@everyone" not in text


def test_old_state_without_new_fields_still_reports():
    now = 1_800_000_000.0
    old = {"run": {"at": now - 86400, "complete": True, "planned": ["srx-nat", "srx-ips"],
                   "results": {"srx-nat": result("pass"), "srx-ips": result("fail")}}}
    state = {"run": {"at": now, "complete": True, "planned": ["srx-nat", "srx-ips"], "results": {"srx-nat": result("fail"), "srx-ips": result("fail")}},
             "previous": old["run"]}
    text = report.build_report(state, now, ["srx-nat", "srx-ips"])
    assert "🔴 newly failing: srx-nat" in text and "srx-ips" in text and "skill failure" not in text
    # tonight's run is new-format, last night's is old
    new = {"at": now, "complete": True, "planned": ["srx-nat", "srx-ips"],
           "results": {"srx-nat": attempted("pass", 3, 3), "srx-ips": attempted("pass", 2, 3)}, "skills_commit": "abc123456789"}
    text = report.build_report({"run": new, "previous": old["run"]}, now, [])
    assert "🟢 newly passing: srx-ips" in text and "newly passing: srx-nat" not in text
