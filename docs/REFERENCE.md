# Reference

[Back to the README](../README.md)

<img src="assets/icons/mecbots.png" width="96" alt="mecbots mascot">

## What a bot is

A script that prints a finished report, an optional prompt for a local model, and a systemd timer. The model only adds
a few lines of advice and has no tools. Copy what you need.

**Discord is not sovereign.** It is a cloud service, used here only as the exit point for scrubbed reports; the full
report never leaves your machine. A self-hosted push option ([ntfy](https://ntfy.sh)) is planned.

## Example bots

| | Bot | What it does |
|---|---|---|
| <img src="assets/icons/hellobot.png" width="48" alt=""> | [`hellobot`](bots/hellobot.md) | free disk space and load; the smallest bot |
| <img src="assets/icons/socbot.png" width="48" alt=""> | [`socbot`](bots/socbot.md) | daily security report from SSDF, with a queue for an agent |
| <img src="assets/icons/skillbot.png" width="48" alt=""> | [`skillbot`](bots/skillbot.md) | installed agent skills against upstream releases |
| <img src="assets/icons/reposbot.png" width="48" alt=""> | [`reposbot`](bots/reposbot.md) | nightly check that skills still produce config a device accepts |
| <img src="assets/icons/canarybot.png" width="48" alt=""> | [`canarybot`](bots/canarybot.md) | boots each new release image; silent unless one appeared |

## Guides

- [Setup](SETUP.md): prerequisites, model sizes, Discord, scheduling, every setting, and what is scrubbed from a post
- [Your first bot](FIRST-BOT.md), [the rules](RULES.md) and [ideas](IDEAS.md)
- [Known issues](CAVEATS.md) and [versioning](VERSIONING.md)
- [Agent-guided install](../guides/agent-install.md)
- [mecagents](https://github.com/mechubsec/mecagents): a riskier tier, where a local model gets read-only tools
