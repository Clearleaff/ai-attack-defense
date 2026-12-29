# Installing the `defensive-security-review` Skill

Supports **Codex**, **Antigravity**, **OpenCode**, **Claude Code**, and **Cursor** without overwriting existing global skills.

## Install Per Agent (User-Space Copy)

```bash
# Antigravity / Shared Agents directory
mkdir -p ~/.agents/skills && cp -r skills/defensive-security-review ~/.agents/skills/

# Codex
mkdir -p ~/.codex/skills && cp -r skills/defensive-security-review ~/.codex/skills/

# OpenCode
mkdir -p ~/.config/opencode/skills && cp -r skills/defensive-security-review ~/.config/opencode/skills/

# Claude Code (project or personal skill directory)
mkdir -p ~/.claude/skills && cp -r skills/defensive-security-review ~/.claude/skills/

# Cursor (workspace rule integration)
mkdir -p .cursor/rules && cp skills/defensive-security-review/SKILL.md .cursor/rules/defensive-security-review.mdc
```

## Update & Uninstall

- **Update:** Pull the latest toolkit release and re-run the `cp -r` command for your chosen agent directory.
- **Uninstall:** Remove the copied folder cleanly, for example:
  `rm -rf ~/.agents/skills/defensive-security-review`
