# falco-mcp

[![PyPI](https://img.shields.io/pypi/v/falco-mcp.svg)](https://pypi.org/project/falco-mcp/) [![CI](https://github.com/YashkumarNavadiya/falco-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/YashkumarNavadiya/falco-mcp/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE) [![MCP Registry](https://img.shields.io/badge/MCP_Registry-Published-38bdf8.svg)](https://registry.modelcontextprotocol.io/)

Zero-dependency MCP server for Falco eBPF runtime security rules and validation.

## Highlights

- **Zero runtime dependencies** — pure Python standard library (`urllib`, `json`, `subprocess`, `ssl`), minimal supply-chain footprint.
- **Token-efficient output** — compact structured JSON responses designed to conserve LLM context.
- **Dual transport** — `stdio` (default for desktop clients) and `--http` (Streamable HTTP on `127.0.0.1:8000/mcp`).

## Quickstart & Client Configuration

### Claude Desktop / Cursor / VS Code (`uvx`)

```json
{
  "mcpServers": {
    "falco": {
      "command": "uvx",
      "args": [
        "falco-mcp"
      ],
      "env": {
        "FALCO_MCP_ALLOWED_ROOTS": "your-falco-mcp-allowed-roots",
        "FALCO_MCP_BIN": "your-falco-mcp-bin"
      }
    }
  }
}
```

### CLI Usage (`pip` / `pipx`)

```bash
pip install falco-mcp
falco-mcp           # stdio (default)
falco-mcp --http    # Streamable HTTP on 127.0.0.1:8000/mcp
```

## Tools (5)

| Tool | Description | Parameters |
|---|---|---|
| `falco_status` | Check falco binary availability | — |
| `falco_validate` | Validate a Falco rules YAML file (supports dry_run) | `rules_file`*, `dry_run` |
| `falco_list_rules` | List loaded Falco security rules (supports dry_run) | `dry_run` |
| `falco_replay_pcap` | Replay a scap/trace file against Falco rules (supports dry_run) | `trace_file`*, `dry_run` |
| `falco_version` | Inspect Falco engine and driver versions (supports dry_run) | `dry_run` |

*Parameters marked with `*` are required.*

## Environment Variables

| Variable | Required | Secret | Description |
|---|---|---|---|
| `FALCO_MCP_ALLOWED_ROOTS` | No | No | Optional path-separated allowed root directories |
| `FALCO_MCP_BIN` | No | No | Optional path override for falco |

## Security & License

- Scanned with `bandit` and tested with `pytest` on every commit via GitHub Actions CI.
- Dependabot vulnerability alerts and automated security updates enabled.
- **License:** MIT — see [LICENSE](LICENSE).

<!-- mcp-name: io.github.YashkumarNavadiya/falco-mcp -->
