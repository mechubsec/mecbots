"""Where reposbot reads skills from: REPOSBOT_SKILLS_DIR, or (REPOSBOT_SKILLS_REPO set) a shallow clone of that git URL
kept up to date with origin's default branch. collect and report share this, so both see the same skills."""

import os
import re
import subprocess
from pathlib import Path

SKILLS_DIR = Path(os.environ.get("REPOSBOT_SKILLS_DIR", Path.home() / ".hermes/skills/devops"))  # <skill>/SKILL.md
REPO_URL = os.environ.get("REPOSBOT_SKILLS_REPO", "")
CLONE_DIR = Path.home() / ".cache/labbots/reposbot-skills"  # the clone has skills/<skill>/SKILL.md
GIT_TIMEOUT = 180


class SkillsRepoError(RuntimeError):
    """The skills clone cannot be used. The message is safe to post: it never holds git's own output (a URL may carry credentials)."""


def skills_root() -> Path:
    """The directory holding <skill>/SKILL.md for this configuration."""
    return CLONE_DIR / "skills" if REPO_URL else SKILLS_DIR


def run_git(directory: Path, *args: str) -> str:
    """stdout of `git -C directory args`; no shell, no prompts, bounded time. SkillsRepoError on any failure."""
    command = ["git", "-c", "protocol.ext.allow=never", "-C", str(directory), *args]
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=GIT_TIMEOUT, check=False,
                              env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})
    except (subprocess.TimeoutExpired, OSError) as exc:
        raise SkillsRepoError(f"git {args[0]} failed: {type(exc).__name__}") from None
    if done.returncode:
        raise SkillsRepoError(f"git {args[0]} failed (exit {done.returncode})")
    return done.stdout.strip()


def sync_clone(url: str, clone_dir: Path = CLONE_DIR) -> tuple[str, bool]:
    """Make clone_dir match origin's default branch and return (short commit, stale). stale means the fetch failed and the
    existing clone was used as it is. Refuses a directory that is not a clone of exactly `url`; every write stays inside it."""
    if not url or url.startswith("-"):
        raise SkillsRepoError("REPOSBOT_SKILLS_REPO is not a usable git URL")
    stale = False
    if not clone_dir.exists() or not any(clone_dir.iterdir()):
        clone_dir.parent.mkdir(parents=True, exist_ok=True)
        run_git(clone_dir.parent, "clone", "--depth", "1", "--", url, str(clone_dir))
    else:
        # .git must be this directory's own: git would otherwise walk up and work on a parent repository
        if not (clone_dir / ".git").exists() or Path(run_git(clone_dir, "rev-parse", "--show-toplevel")).resolve() != clone_dir.resolve():
            raise SkillsRepoError(f"{clone_dir} is not a git clone: refusing to use it")
        try:
            remote = run_git(clone_dir, "config", "--get", "remote.origin.url")
        except SkillsRepoError:
            remote = ""
        if remote != url:
            raise SkillsRepoError(f"{clone_dir} is not a clone of REPOSBOT_SKILLS_REPO: refusing to use it")
        try:
            run_git(clone_dir, "fetch", "--depth", "1", "origin", "HEAD")
            target = "FETCH_HEAD"
        except SkillsRepoError:
            stale, target = True, "HEAD"
        run_git(clone_dir, "reset", "--hard", target)
        run_git(clone_dir, "clean", "-ffdx")
    commit = run_git(clone_dir, "rev-parse", "--short=12", "HEAD")
    return (commit if re.fullmatch(r"[0-9a-f]{7,40}", commit) else "unknown"), stale
