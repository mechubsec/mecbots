<p align="center"><img src="docs/assets/mechub-mark.svg" width="64" alt="mechub mark"></p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/core-axiom.svg">
    <img src="docs/assets/core-axiom-light.svg" width="604" alt="Core axiom: Deterministic decides. The model explains. A human approves.">
  </picture>
</p>

<h1 align="center">mecbots</h1>

<p align="center">
  <a href="https://github.com/mechubsec/mecbots/releases"><img alt="mecbots version" src="https://img.shields.io/github/v/release/mechubsec/mecbots?label=mecbots&color=BA3909"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-393834.svg"></a>
</p>

Small, deterministic bots that report to Discord: a script prints a finished report, a systemd timer runs it, and an optional local model adds a few lines of advice with no tools. It is a how-to with a runner and five example bots to copy from, not a product, and it is alpha quality.

## How to install

### Manual

You need Linux with systemd, Python 3.11+, PyYAML, an OpenAI-compatible model server (such as Ollama or llama.cpp), [Hermes Agent](https://github.com/NousResearch/hermes-agent) v1.0.3 or newer and a Discord server you administer.

Clone to `~/mecbots`, where the systemd unit expects it, and try the smallest bot. This prints its report and posts nothing:

```sh
git clone https://github.com/mechubsec/mecbots ~/mecbots
cd ~/mecbots
python3 -I bin/run_bot.py hellobot --dry-run
```

Give hellobot its [Discord identity](docs/SETUP.md#discord-per-bot), then schedule it:

```sh
mkdir -p ~/.config/systemd/user
cp systemd/labbot@.service systemd/labbot-hellobot.timer ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now labbot-hellobot.timer
```

### With an AI agent

Paste this into your AI coding agent:

```text
Install mecbots from https://github.com/mechubsec/mecbots by following
guides/agent-install.md in its latest release tag. It needs Linux with systemd,
Python 3.11+, PyYAML, an OpenAI-compatible model server, Hermes Agent v1.0.3 or
newer and a Discord server I administer; ask before installing anything.
Clone that tag to ~/mecbots and review the files. Ask me which bots to run, which
model server and model to use, and which Discord channel to post to.
Never ask me to paste a password, token or key into chat; I will create the
Discord apps and store the tokens myself.
Show me every command, and stop for my approval before you copy systemd units,
enable a timer or post anything.
It worked if "python3 -I bin/run_bot.py hellobot --dry-run" prints a report and
"systemctl --user list-timers 'labbot-*'" lists the timers I chose.
```

## How to use

```sh
python3 -I bin/run_bot.py hellobot --dry-run          # print the scrubbed post, send nothing
python3 -I bin/run_bot.py hellobot --dry-run --full   # print the full local report instead
systemctl --user start labbot@hellobot.service        # run it and post now
```

Set these in a [systemd drop-in](docs/SETUP.md#configuration):

| Variable | What it does |
|---|---|
| `LABBOTS_BASE_URL` | The model server. Default `http://127.0.0.1:11434/v1` |
| `LABBOTS_MODEL` | The model for every bot. Default `qwen4:35b-a3b` |
| `LABBOTS_TARGET` | Where to post. Default `discord:#general` |

To write your own bot, copy `bots/hellobot` and follow [your first bot](docs/FIRST-BOT.md). The example bots, how reports stay private and the other guides are in [docs/REFERENCE.md](docs/REFERENCE.md).

## Security

Report vulnerabilities [privately](https://github.com/mechubsec/mecbots/security/advisories/new), not in a public issue; see the [security policy](https://github.com/mechubsec/.github/blob/main/SECURITY.md).

## Version history

Versions and the features added in each one are in [CHANGELOG.md](CHANGELOG.md).

---

> **Unofficial / community project.** This is an independent project. It is not affiliated with, endorsed by, sponsored by or supported by Discord, Nous Research, Hewlett Packard Enterprise, Juniper Networks, Palo Alto Networks or Ubiquiti. Product names and trademarks belong to their owners and are used only to say what this software works with. For product support and licensing, contact the vendor.

<p align="center"><sub>a mechub project · <a href="https://github.com/mechubsec">github.com/mechubsec</a></sub></p>
