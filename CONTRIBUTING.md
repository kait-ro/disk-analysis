# Contributing to Disk X-Ray

Thank you for helping improve Disk X-Ray!

## Core Principles

1. **Strictly Read-Only**: Never add features that delete, move, truncate, or modify files inside scanned targets. Only the isolated snapshot store and explicit local user profile may write metadata files.
2. **Universal Linux First**: Keep source code free of personal paths, machine-specific tool names, or distro lock-in. User-specific signals belong in `~/.config/disk-xray/config.json`.
3. **Zero External Python Runtime Dependencies**: Everything inside `python/disk_xray/` must run using the Python 3 standard library only so `sudo` execution remains safe and portable.
4. **Objective Representation**: Present factual metadata (size, sparse ratio, inode count, age, ownership, package source) rather than subjective "junk" labels.
5. **No Secrets or AI Calls**: Never commit `.env` files, credentials, or external network/LLM calls.

## Development Workflow

```bash
npm install
npm test
npm run lint
npm run build
python3 -m unittest discover -s tests/python -v
```

When modifying API endpoints, update both `server/routes.ts` and `python/disk_xray/server.py`, plus `src/shared/types.ts` and `docs/API.md`.
