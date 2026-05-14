# Claude Skills

Custom skills for [Claude Code](https://claude.ai/claude-code).

## Skills

### [reverse-engineered-api](reverse-engineered-api/SKILL.md)

Guide for building API clients against undocumented, reverse-engineered, or community-documented vendor APIs. Covers auth flows, defensive response parsing, bot protection, error handling, and logging strategies — distilled from real-world integrations with ChargePoint, MyQ, SmartHQ, Sonos, Total Connect, and Ecobee.

## Installation

Install a skill directly from this repo:

```bash
claude skill add --from jasongelman/claude-skills/reverse-engineered-api
```

Or copy the `SKILL.md` file into `~/.claude/skills/<skill-name>/`.
