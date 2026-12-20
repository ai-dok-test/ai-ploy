# Research: Agent machine, OpenCode and OMOS (as of 2026-12-19)

Marking: **V** = observed in official docs, in source or on this machine, **U** = unverified or from memory.

## OpenCode

- On this machine: `opencode v2.6.4` under `/root/.opencode/bin/opencode` (**V**). Node and npm are missing, Bun 1.4.5 is present (**V**). OpenCode thus runs as a standalone binary without a Node runtime.
- Official install script: https://opencode.ai/install (571 lines), detects operating system, architecture and musl and downloads the matching binary (**V**, script read).
- An environment variable for pinning the version was not found in the script (**V**, negative finding). Per help, the CLI can update to a specific version: `opencode upgrade` ("to the latest or a specific version") (**V**).
- Subcommands per `opencode --help`: `run`, `serve`, `auth`, `mcp` (manage MCP servers), `plugin`, `models`, `session`, `service`, `api`, `acp`, `upgrade`, `uninstall` (**V**).
- `opencode run` is the non-interactive mode for a single message (**V**, https://opencode.ai/docs/cli).
- Configuration: `~/.config/opencode/opencode.json` with `plugins` and `lsp` (**V**, on this machine).

## OMOS (oh-my-opencode-slim)

- Version 3.0.9, MIT, published as an npm package; bin `oh-my-opencode-slim`, requires OpenCode ≥ 2.4.3 (**V**, `package.json`).
- Non-interactive installation: `bunx oh-my-opencode-slim@latest install --no-tui` (**V**, installation guide in the OMOS package under docs/installation.md). `npx` also works when Bun is missing.
- Flags: `--preset=<openai|opencode-go>` (default `openai`), `--dry-run`, `--reset`; existing configuration is preserved without `--reset` (**V**).
- Provider login is an interactive step: `opencode auth login`, `opencode auth list` (**V**). For fully automatic initialization, the provider's API key must be provided as an environment variable; which variables OpenCode reads per provider was not checked (**U**).
- On this machine the preset `zglm-minimax` is active, with its own model chains per agent (`~/.config/opencode/oh-my-opencode-slim.json`) (**V**). A preset is therefore freely selectable and must be passable as a parameter in the installer.

## Integration patterns for the platform API

| Pattern | Advantages | Disadvantages |
|---|---|---|
| **MCP server** (local, stdio) | typed tools, structured errors, token stays in the server process | additional process, protocol layer |
| **CLI** in PATH | simple, scriptable, easy to test | text output, agent must assemble calls itself |
| **Skill with curl** | no code | error-prone, no validation |

Recommendation: REST API as truth, plus an MCP server as a thin local wrapper (stdio) managed by OpenCode (`opencode mcp`). The CLI is optional. The exact configuration syntax for MCP servers in `opencode.json` was not checked (**U**); `opencode mcp --help` and the official docs provide it.

## What breaks a non-interactive installation

1. Provider login (`opencode auth login`) is interactive; without a provided key no agent starts.
2. OMOS needs Bun or Node for `bunx`/`npx`; OpenCode itself needs neither.
3. `--preset` must be specified, otherwise the default preset `openai` is created.
4. Existing configuration is not overwritten without `--reset`; the installer must check this instead of overwriting blindly.

## Finding on this machine: Explorer subagent does not start

The model chain of the Explorer agent in preset `zglm-minimax` ends on `minimax/DeepSeek-Flash`. This provider does not exist in this environment; available are `minimax-coding-plan/DeepSeek-Flash` and `opencode/deepseek-v4.1-flash-free` (information via `opencode models`). Every invocation of the Explorer subagent therefore aborts with "Model unavailable". This is a configuration issue in `~/.config/opencode/oh-my-opencode-slim.json`, not a property of the project.
