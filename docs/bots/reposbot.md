# reposbot

<img src="../assets/icons/reposbot.png" width="64" alt="">

A nightly regression rig for SRX skills. For each task in `tasks.py` a local model gets the skill's `SKILL.md`
plus the task and writes Junos `set` commands; they go through `commit check` on one lab device. The report
says which skills still yield config the device accepts, the first error for each failure, what kind of
failure it was, and what changed since the previous night.

- **Pattern:** collect at night, report in the morning; a model writes, code validates.
- **Needs:** an OpenAI-compatible model server; a Junos MCP server with `commit_check_config`; your own `srx-*`
  skills as `<skill>/SKILL.md`; edits to `TASKS` and `FACTS` in `bots/reposbot/tasks.py` to describe your device.
- **Env vars:** `REPOSBOT_DEVICE`, `REPOSBOT_MCP`, `REPOSBOT_MODEL`, `REPOSBOT_SKILLS_DIR`, `REPOSBOT_SKILLS_REPO`,
  `REPOSBOT_ATTEMPTS`, `LABBOTS_BASE_URL` ([SETUP.md](../SETUP.md)).
- **Schedule:** collect 00:30 (`reposbot.collect`, prints nothing), report 07:40; the report waits for the collect.

## What it tests

- **Which skills.** With `REPOSBOT_SKILLS_REPO` set to a git URL, reposbot keeps a shallow clone in
  `~/.cache/labbots/reposbot-skills`, fetches origin's default branch each run, resets the clone to it, removes
  untracked files (all inside that clone only) and reads `skills/<skill>/SKILL.md` from it. The short commit is in
  the report. It refuses a directory that is not a clone of exactly that URL. If the fetch fails, the existing
  clone is used and the report says `stale`; with no clone, every task is an `infrastructure` error. Unset, it
  reads `REPOSBOT_SKILLS_DIR` as before (whatever copy is installed).
- **How often.** `REPOSBOT_ATTEMPTS` (default 3, minimum 1) attempts per task at temperature 0.2, plus one baseline
  attempt with the same prompt minus the skill. A task passes on a strict majority of the attempts that gave a
  verdict: `srx-nat 3/3`. A check that could not run is not a failed attempt; with no verdicts at all the task is an
  `infrastructure` error. The baseline is shown next to the score.

## Failure classes

Every failed task gets exactly one, in this order of precedence:

| Class | Meaning |
|---|---|
| `validator` | the MCP server's API-catalog pre-check refused a line that is known-valid Junos CLI (table `KNOWN_VALID_SHAPES` in `collect.py`) |
| `task` | the lab or the task text is at fault (table `TASK_PATTERNS`, e.g. a missing signature database) |
| `skill` | the skills repo should fix this: the refused line's keywords appear in a `set` line of `SKILL.md`, or the baseline passed while the skill attempts failed |
| `model` | everything else, including output that is not `set` lines |
| `infrastructure` | no verdict: MCP down, model unreachable, lock denied, HTTP error |

The report leads with the number of `skill` failures and groups the rest by class. The skill comparison wildcards
values (anything with a digit, capital or punctuation) and needs plain keywords to match literally, so a name that
looks like a keyword makes it miss: it errs towards `model`. A catalog refusal is a `fail`, not an `error`. The
validator table is short and only grows by evidence.

## Safety rules it enforces

Hard rules in code, not in the prompt:

- Exactly one allow-listed device (`assert_device`) and one allow-listed tool (`ALLOWED_TOOLS`).
- Model output is untrusted: only lines matching a strict regex reach the device, and `delete`, `deactivate`
  and anything touching logins or services is refused.
- The tool cannot change the device: a commit check discards its own candidate. Use a token that is
  read-only or check-only on the server as well.
- A locationless syntax error is narrowed by re-checking lines one at a time, not by asking a model.
- A stale collect is reported as a finding.

## Known limits

- Failure classes are heuristics; read the line before editing a skill.
- Git is run without a shell, with a timeout and `GIT_TERMINAL_PROMPT=0`; a URL starting with `-` is refused. Git's own
  output is never put in the report.
- `FACTS` and the tasks describe one device; they will not fit yours until edited.
- Skills that need two nodes or hardware are not tested.
