"""reposbot collect (nightly): for each task in tasks.py, give the local model the skill's SKILL.md plus the task and ask
for Junos set commands only, then run them through `commit check` on a lab vSRX. Nothing is committed.
Posts nothing; the morning report reads what this saves. A regression rig: does skill + task still yield config
that a real vSRX accepts?

Safety: the only device ever addressed is DEVICE and the only tools called are ALLOWED_TOOLS. Model output is
untrusted, so only strictly matching `set` lines reach the device."""

import fcntl
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from llm import chat, default_model  # noqa: E402
from mcp import mcp_call_tools  # noqa: E402
import skills_src  # noqa: E402
from tasks import FACTS, TASKS  # noqa: E402

DEVICE = os.environ.get("REPOSBOT_DEVICE", "lab-vsrx")  # the one device name in the Junos MCP inventory reposbot may address
MCP_SERVER = os.environ.get("REPOSBOT_MCP", "junos")  # Junos MCP server name in the Hermes config
ALLOWED_TOOLS = {"commit_check_config"}  # a check discards its own candidate
STATE = Path.home() / ".local/state/labbots/reposbot.json"
MODEL = os.environ.get("REPOSBOT_MODEL") or default_model()
TEMPERATURE = 0.2  # three attempts at 0 would be near-identical


def parse_attempts(value: str | None) -> int:
    """Attempts per task from REPOSBOT_ATTEMPTS: default 3, never below 1; junk means the default."""
    try:
        return max(1, int(value)) if value is not None else 3
    except ValueError:
        return 3


ATTEMPTS = parse_attempts(os.environ.get("REPOSBOT_ATTEMPTS"))  # a task passes on a strict majority of its attempts that gave a verdict
MAX_LINE_CHECKS = 60  # extra single-line checks when a whole config fails with a bare syntax error
SET_LINE = re.compile(r'^set [\w ./:\-"*,\[\]@]+$')
# a commit check does not apply these, but the blast radius stays zero anyway
REFUSED_PREFIXES = ("set system login", "set system root-authentication", "set system services", "delete", "deactivate")
# The MCP server's API-catalog pre-check refuses a line before the device sees it; that is a verdict on the line, not a failed check
CATALOG_REFUSAL = re.compile(r"configuration paths not in the .+ API catalog: ")
BACKTICKED_LINE = re.compile(r"`(set [^`]+)`")
SYNTAX_LINE = re.compile(r"syntax error at: (set .+)")
# Lines that are valid Junos CLI although some rust-junosmcp versions refuse them (they compare against YANG node names).
# Anchored whole-line shapes; a line with anything extra is not on the list.
KNOWN_VALID_SHAPES = [
    re.compile(r"set routing-instances \S+ route-distinguisher \S+"),
    re.compile(r"set routing-options autonomous-system \d+(\.\d+)?"),
    re.compile(r"set security nat destination rule-set \S+ rule \S+ match destination-address \S+"),
    re.compile(r"set security nat source rule-set \S+ rule \S+ then source-nat pool \S+"),
]
# Device messages that blame the lab or the task text, not the skill or the model
TASK_PATTERNS = [re.compile(r"Please install the Signature Database", re.I)]
CLASS_PRIORITY = ("validator", "task", "skill", "model")  # one class per task: the first that any failed attempt earns
SYSTEM_PROMPT = ("You write Juniper Junos configuration.{follow} Reply with ONLY Junos `set` commands, one per line: "
                 "no prose, no comments, no code fences, no delete or deactivate.")
SKILL_BLOCK = "\n\n<skill>\n{skill}\n</skill>"


def assert_device(device: str | None) -> None:
    """Raise unless the device is the one lab device reposbot may touch."""
    if device != DEVICE:
        raise ValueError(f"reposbot may only address {DEVICE}, not {device!r}")


def extract_set_lines(text: str) -> tuple[list[str], list[str]]:
    """Split model output into (set lines safe to send, rejection reasons). Blank lines, code fences, comments
    and prose are ignored; a set line that is malformed or refused, or any delete/deactivate, is a rejection."""
    accepted, rejected = [], []
    for raw in text.splitlines():
        line = " ".join(raw.split())
        if not line or line.startswith(("```", "#")):
            continue
        refused = [prefix for prefix in REFUSED_PREFIXES if line.startswith(prefix)]
        if refused:
            rejected.append(f"refused '{refused[0]}': {line[:60]}")
        elif line.startswith("set "):
            if SET_LINE.match(line):
                accepted.append(line)
            else:
                rejected.append(f"bad characters: {line[:60]}")
    return accepted, rejected


def first_error(message: str) -> str:
    """The first meaningful line of a commit-check error, without the netconf wrapper."""
    message = re.sub(r"^.*?\[OperationFailed\]", "", message, flags=re.S) if "[OperationFailed]" in message else message
    lines = [line.strip() for line in message.splitlines() if line.strip()]
    return lines[0] if lines else "unknown error"


def line_shape(line: str) -> list[tuple[str, bool]]:
    """(token, is_keyword) per token. A keyword is a plain lowercase word; anything with a digit, capital, address
    punctuation or placeholder brackets is a value and matches any value."""
    return [(token, re.fullmatch(r"[a-z][a-z-]*", token) is not None) for token in line.split()]


def shape_in_skill(refused: str, skill_text: str) -> bool:
    """True when some `set` line of the skill starts with the refused line's keywords, values wildcarded.
    Conservative: a name that looks like a keyword (`web-pool`) must match the skill literally, so such lines
    classify as model rather than skill. The skill line must be at least as long as the refused one."""
    wanted = line_shape(refused)
    for raw in skill_text.splitlines():
        candidate = line_shape(raw.strip().strip("`"))
        if candidate[:1] != [("set", True)] or len(candidate) < len(wanted):
            continue
        if all(want == have or not want[1] or not have[1] for want, have in zip(wanted, candidate)):
            return True
    return False


def refused_lines(error: str) -> list[str]:
    """The set lines an error blames: backticked by the catalog pre-check, or named by a narrowed syntax error."""
    return [" ".join(line.split()) for line in BACKTICKED_LINE.findall(error)] + SYNTAX_LINE.findall(error)


def classify_failure(status: str, error: str, skill_text: str, baseline_status: str | None) -> str:
    """The one class of a failed attempt: infrastructure (no verdict), validator (the MCP pre-check refused known-valid
    CLI), task (lab or task text), skill (the refused line's shape is in SKILL.md, or the baseline passed without the
    skill) or model (everything else, including output that is not set lines)."""
    if status == "error":
        return "infrastructure"
    refused = refused_lines(error)
    if CATALOG_REFUSAL.search(error) and refused and all(any(shape.fullmatch(line) for shape in KNOWN_VALID_SHAPES) for line in refused):
        return "validator"
    if any(pattern.search(error) for pattern in TASK_PATTERNS):
        return "task"
    if baseline_status == "pass" or any(shape_in_skill(line, skill_text) for line in refused):
        return "skill"
    return "model"


def classify_task(tries: list[dict], skill_text: str, baseline_status: str | None) -> tuple[str, dict]:
    """(class, the attempt that earned it) for a task whose attempts did not pass: the most actionable class among the failed ones."""
    failed = [(classify_failure(attempt["status"], attempt["error"], skill_text, baseline_status), attempt)
              for attempt in tries if attempt["status"] == "fail"]
    return min(failed, key=lambda pair: CLASS_PRIORITY.index(pair[0]))


def ask_model(skill_text: str | None, task: str) -> str:
    """The local model's reply to one task, with the skill's text, or without it (skill_text None: the baseline)."""
    system = SYSTEM_PROMPT.format(follow="" if skill_text is None else " Follow the skill below.")
    if skill_text is not None:
        system += SKILL_BLOCK.format(skill=skill_text)
    messages = [{"role": "system", "content": system}, {"role": "user", "content": f"{FACTS}\n\nTask: {task}"}]
    return chat(messages, model=MODEL, timeout=1500, temperature=TEMPERATURE)


def commit_check(lines: list[str]) -> tuple[str, str]:
    """(status, first error) of a commit check on DEVICE: pass, fail (the config is wrong) or error
    (the check itself could not run, which says nothing about the config)."""
    arguments = {"device": DEVICE, "config_text": "\n".join(lines), "config_format": "set"}
    assert_device(arguments["device"])
    try:
        reply = mcp_call_tools(MCP_SERVER, [("commit_check_config", arguments)])[0]
    except RuntimeError as exc:
        # the server relays Junos' refusal as a tool error: "netconf error: RPC error: server error: [OperationFailed] ..."
        refused = "[OperationFailed]" in str(exc) or CATALOG_REFUSAL.search(str(exc))
        return ("fail" if refused else "error"), first_error(str(exc).removeprefix("commit_check_config: "))
    except Exception as exc:
        return "error", f"{type(exc).__name__}: {str(exc)[:150]}"
    if reply.get("success"):
        return "pass", ""
    # outcome "check_failed" = the server reached no verdict: neither a rejection nor a pass
    error = str(reply.get("error", ""))
    return ("error" if reply.get("outcome") == "check_failed" and not CATALOG_REFUSAL.search(error) else "fail"), first_error(error)


def find_syntax_error_line(lines: list[str], is_syntax_failure, limit: int = MAX_LINE_CHECKS) -> str | None:
    """The first of the first `limit` lines for which is_syntax_failure(line) is true, else None."""
    return next((line for line in lines[:limit] if is_syntax_failure(line)), None)


def lone_line_is_syntax_error(line: str) -> bool:
    """True when `commit check` on this line alone fails with a syntax error; a line that parses but fails
    a semantic check (missing statement, undefined name) is not the culprit. One session per line: the
    client raises on the first hard error, which ends its session."""
    status, error = commit_check([line])
    return status == "fail" and error.startswith("syntax error")


def prepare_skills() -> tuple[Path | None, str | None, bool, str | None]:
    """(skills root, commit, stale, problem). With REPOSBOT_SKILLS_REPO the root is a fresh clone of it; if it cannot
    be had, root is None and problem says why (every task is then an infrastructure error)."""
    if not skills_src.REPO_URL:
        return skills_src.skills_root(), None, False, None
    try:
        commit, stale = skills_src.sync_clone(skills_src.REPO_URL)
    except (skills_src.SkillsRepoError, OSError) as exc:  # OSError: the cache directory cannot be created or read
        return None, None, False, f"skills repo unavailable: {exc}"
    return skills_src.skills_root(), commit, stale, None


def run_attempt(skill_text: str | None, task: str) -> dict:
    """One attempt: {status, error, lines[, config]}. status is pass, fail or error (no verdict)."""
    attempt = {"status": "error", "error": "", "lines": 0}
    try:
        lines, rejected = extract_set_lines(ask_model(skill_text, task))
        attempt["lines"] = len(lines)
        if rejected:
            attempt.update(status="fail", error=f"rejected output: {rejected[0]}")
        elif not lines:
            attempt.update(status="fail", error="model returned no set commands")
        else:
            attempt["status"], attempt["error"] = commit_check(lines)
            if attempt["status"] == "fail":
                if attempt["error"].startswith("syntax error"):  # Junos names no line, so find it
                    culprit = find_syntax_error_line(lines, lone_line_is_syntax_error)
                    attempt["error"] = f"syntax error at: {culprit[:120]}" if culprit else attempt["error"]
                attempt["config"] = "\n".join(lines)[:4000]
    except Exception as exc:
        attempt.update(status="error", error=f"{type(exc).__name__}: {str(exc)[:150]}")
    return attempt


def run_task(skill: str, task: str, root: Path | None, problem: str | None = None, attempts: int = ATTEMPTS) -> dict:
    """One task's recorded result: `attempts` tries with the skill plus one baseline without it. The task passes on a strict
    majority of the tries that gave a verdict; with none it is an infrastructure error; otherwise it gets a failure_class."""
    started = time.time()
    result = {"skill_hash": "", "model": MODEL, "lines": 0}
    try:
        if root is None:
            raise RuntimeError(problem)
        skill_text = (root / skill / "SKILL.md").read_text()
        result["skill_hash"] = hashlib.sha256(skill_text.encode()).hexdigest()[:12]
    except Exception as exc:
        result.update(status="error", failure_class="infrastructure", error=f"{type(exc).__name__}: {str(exc)[:150]}", seconds=0)
        return result
    tries = [run_attempt(skill_text, task) for _ in range(attempts)]
    verdicts = [attempt for attempt in tries if attempt["status"] != "error"]
    # no verdict with the skill means the model or the check is down: do not wait for the same failure again
    baseline = run_attempt(None, task) if verdicts else {"status": "error", "error": "not run"}
    passed = [attempt for attempt in verdicts if attempt["status"] == "pass"]
    result.update(passes=len(passed), verdicts=len(verdicts), baseline={"status": baseline["status"], "error": baseline["error"]},
                  attempts=[{"status": attempt["status"], "error": attempt["error"], "lines": attempt["lines"]} for attempt in tries])
    if not verdicts:
        result.update(status="error", failure_class="infrastructure", error=tries[0]["error"])
    elif len(passed) * 2 > len(verdicts):
        result.update(status="pass", lines=passed[0]["lines"], error="")
    else:
        failure_class, worst = classify_task(tries, skill_text, baseline["status"])
        result.update(status="fail", failure_class=failure_class, error=worst["error"], lines=worst["lines"], config=worst.get("config", ""))
    result["seconds"] = round(time.time() - started)
    return result


def main() -> int:
    """Run every task, keep yesterday's results beside today's; an empty report means no post."""
    STATE.parent.mkdir(parents=True, exist_ok=True)
    with open(STATE.with_suffix(".lock"), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        state = json.loads(STATE.read_text()) if STATE.exists() else {}
        today = time.strftime("%Y-%m-%d")
        # a second run on the same day replaces today's, so yesterday stays yesterday's
        if state.get("run") and state["run"]["day"] != today:
            state["previous"] = state["run"]
        root, commit, stale, problem = prepare_skills()
        run = {"at": time.time(), "day": today, "results": {}, "planned": list(TASKS), "complete": False,
               "skills_commit": commit, "skills_stale": stale}
        for skill, task in TASKS.items():
            run["results"][skill] = run_task(skill, task, root, problem)
            state["run"] = run
            STATE.write_text(json.dumps(state, indent=1))
        run["complete"] = True  # only a finished loop; a killed collect leaves a run the report calls partial
        STATE.write_text(json.dumps(state, indent=1))
    print("REPORT START\nREPORT END")
    return 0


if __name__ == "__main__":
    sys.exit(main())
