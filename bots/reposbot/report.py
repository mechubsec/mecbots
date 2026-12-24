"""reposbot report (morning): what the nightly collect found. Per SRX skill, whether a local model's config for a concrete task
passed `commit check` on the lab vSRX, the first error for failures, what changed since the previous night, and skills with no task."""

import json
import sys
import time
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import skills_src  # noqa: E402

STATE = Path.home() / ".local/state/labbots/reposbot.json"
STALE_SECONDS = 20 * 3600
ICONS = {"pass": "🟢", "fail": "🔴", "error": "❓"}
FAILURE_CLASSES = ("skill", "validator", "task", "model", "infrastructure", "unclassified")  # unclassified: a run from before classes existed


def escape(text: str) -> str:
    """Defuse @mentions: set lines and device messages may hold @."""
    return str(text).replace("@", "@" + chr(0x200b))


def score(result: dict) -> str:
    """' 3/3' (passes of attempts that gave a verdict), '' for a result recorded before attempts existed."""
    if "passes" not in result:
        return ""
    errors = sum(1 for attempt in result.get("attempts", []) if attempt["status"] == "error")
    return f" {result['passes']}/{result['verdicts']}" + (f" (+{errors} no verdict)" if errors else "")


def baseline_note(result: dict) -> str:
    """', baseline pass|fail|error': the same task without the skill."""
    return f", baseline {result['baseline']['status']}" if result.get("baseline") else ""


def changes(current: dict, previous: dict) -> tuple[list[str], list[str]]:
    """(newly failing, newly passing) skill names versus the previous night. Skills missing last night are not changes."""
    failing = [skill for skill, result in current.items()
               if result["status"] == "fail" and previous.get(skill, {}).get("status") == "pass"]
    passing = [skill for skill, result in current.items()
               if result["status"] == "pass" and previous.get(skill, {}).get("status") == "fail"]
    return failing, passing


def build_report(state: dict, now: float, all_skills: list[str]) -> str:
    """The finished Discord report; all_skills are the srx-* skills that exist, for the no-task list."""
    run = state.get("run")
    if not run or now - run["at"] > STALE_SECONDS:
        return "**reposbot**\n❓ no collect run in the last 20h: check `labbot@reposbot.collect.service`"
    results = run["results"]
    previous = state.get("previous", {}).get("results", {})
    counts = {status: sum(1 for result in results.values() if result["status"] == status) for status in ICONS}
    models = sorted({result["model"] for result in results.values()})
    source = f", skills {escape(run['skills_commit'])}{' (stale: fetch failed)' if run.get('skills_stale') else ''}" if run.get("skills_commit") else ""
    lines = [f"**reposbot** ({datetime.fromtimestamp(run['at']):%d %b %H:%M}, {', '.join(models)}{source}, commit check)",
             f"🟢 {counts['pass']} pass · 🔴 {counts['fail']} fail · ❓ {counts['error']} could not run"]
    planned = run.get("planned", list(results))
    if not run.get("complete"):
        lines.insert(1, f"⚠️ collect did not finish ({len(results)} of {len(planned)} tasks)")
    classified = any("failure_class" in result for result in results.values())
    skill_failures = sum(1 for result in results.values() if result.get("failure_class") == "skill")
    if classified:
        lines.insert(1, f"🛠 {skill_failures} skill failure{'s' * (skill_failures != 1)}: the only ones the skills repo must fix")
    for skill, result in sorted(results.items()):
        if result["status"] == "pass":
            lines.append(f"🟢 {skill}{score(result)} ({result['lines']} lines){baseline_note(result)}")
    for failure_class in FAILURE_CLASSES:
        failed = [(skill, result) for skill, result in sorted(results.items())
                  if result["status"] != "pass" and result.get("failure_class", "unclassified") == failure_class]
        if failed:
            lines.append(f"**{failure_class} ({len(failed)})**")
        for skill, result in failed:
            lines.append(f"{ICONS[result['status']]} {skill}{score(result)}: {escape(result['error'][:300])}{baseline_note(result)}")
    failing, passing = changes(results, previous)
    if not previous:
        lines.append("📚 first night: no earlier results to compare")
    for skill in failing:
        note = " (skill edited)" if results[skill]["skill_hash"] != previous[skill]["skill_hash"] else ""
        note += " (model changed)" if results[skill]["model"] != previous[skill]["model"] else ""
        lines.append(f"🔴 newly failing: {skill}{note}")
    lines += [f"🟢 newly passing: {skill}" for skill in passing]
    if previous and not (failing or passing):
        lines.append("No change since last night.")
    uncovered = [name for name in all_skills if name not in planned]
    if uncovered:
        lines.append("No task: " + ", ".join(uncovered))
    return "\n".join(lines)


def main() -> int:
    """Print the report between the markers run_bot.py expects."""
    state = json.loads(STATE.read_text()) if STATE.exists() else {}
    all_skills = sorted(path.parent.name for path in skills_src.skills_root().glob("srx-*/SKILL.md"))
    print("REPORT START")
    print(build_report(state, time.time(), all_skills))
    print("REPORT END")
    return 0


if __name__ == "__main__":
    sys.exit(main())
