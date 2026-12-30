# Agent-guided install

[Back to the README](../README.md)

These are instructions for an AI agent installing https://github.com/mechubsec/mecbots
on a user's behalf. Follow them in order and stop for the user's answer where a step says so.
Show every command before you run it.

1. **Detect the environment.** Check and report:
   - Linux with systemd user units: `systemctl --user status` works.
   - `python3 --version` is 3.11 or newer, and PyYAML imports (or `uvx` is available for the tests).
   - `hermes --version` is 1.0.3 or newer.
   - A reachable OpenAI-compatible server: ask for its base URL (Ollama's is
     `http://127.0.0.1:11434/v1`), then `curl -s <BASE_URL>/models`.

   If you cannot run shell commands, say so and give the user the exact commands instead.

2. **Get the latest release.** Find the newest `vX.Y.Z` tag with
   `git ls-remote --tags https://github.com/mechubsec/mecbots.git`, then
   `git clone --branch <tag> --depth 1 https://github.com/mechubsec/mecbots.git ~/mecbots`.
   The systemd unit runs `%h/mecbots/bin/run_bot.py`, so the path matters. Never use `main`,
   and never pipe anything from curl into a shell.

3. **Review before installing, and report what you find.**
   - Read `systemd/labbot@.service`, the timers and `bin/run_bot.py` in full. Say what runs, as which
     user, what it writes and where it connects.
   - List every executable and script: `find . -type f ( -perm -u+x -o -name '*.sh' -o -name '*.py' )`.
   - `grep -rnE 'https?://' bin lib bots` and list every outbound URL. Expected: the model server, GitHub
     (skillbot) and Discord via `hermes`.
   - Confirm the scrubber: `scrub()` in `bin/run_bot.py` redacts addresses and MACs, the private redact list
     (`~/.config/labbots/redact.txt`) is applied, and only scrubbed text goes to Discord.

   If anything looks wrong, stop and tell the user.

4. **Ask the user** (one question at a time is fine):
   - which bots to run (`hellobot` is the smallest; see [the list](../docs/REFERENCE.md#example-bots));
   - which model server and model (default `qwen4:35b-a3b`; see [SETUP](../docs/SETUP.md) for sizes);
   - which Discord target (`LABBOTS_TARGET`, e.g. `discord:#general`).

5. **Discord and secrets.** The user creates each bot's Discord application, enables the Message Content
   intent, and puts any token in `~/.hermes/.env` and its Hermes profile themselves, following
   [SETUP](../docs/SETUP.md). Never ask for a token in chat, and never read or print `~/.hermes/.env`.

6. **Configure through a drop-in.** Write the chosen `LABBOTS_BASE_URL`, `LABBOTS_MODEL` and
   `LABBOTS_TARGET` (and `LABBOTS_API_KEY` only via an `EnvironmentFile` the user creates) to
   `~/.config/systemd/user/labbot@.service.d/site.conf` after showing it. Do not edit the repo's units.

7. **Dry run each chosen bot.** `python3 -I bin/run_bot.py <bot> --dry-run` prints the report and the
   advice, and posts nothing. Show the output to the user.

8. **Run the tests.** `uvx --with pyyaml pytest -q tests`. Do not continue if they fail.

9. **Enable the timers, only now.** Copy the template unit and the chosen bots' timers to
   `~/.config/systemd/user/`, `systemctl --user daemon-reload`, then
   `systemctl --user enable --now labbot-<bot>.timer` for each. Confirm with
   `systemctl --user list-timers 'labbot-*'`.

## Troubleshooting

- **Model unreachable** ("unavailable" in a report): `curl -s <BASE_URL>/models` must list the model, and
  `LABBOTS_MODEL` must match an id in that list. A server that needs a key needs `LABBOTS_API_KEY`.
- **Discord bot offline or silent:** enable the Message Content intent on its application and check that the
  bot was invited to the target channel.
- **Timer never fires:** `loginctl enable-linger $USER` so user timers run while logged out.

Never use real device configs, credentials or customer data to test the install.
