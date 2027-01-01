# falco-mcp

[![falco-mcp MCP server](https://mcprush.com/badge/falco-mcp/card.svg)](https://mcprush.com/to/falco-mcp?ref=badge)

Zero-dependency MCP server for Falco eBPF runtime security rules and validation.

## Quickstart

```bash
pip install falco-mcp
falco-mcp           # stdio (default)
falco-mcp --http    # Streamable HTTP on 127.0.0.1:8000/mcp
```

## Tools (5)

- `falco_status` — Check falco binary availability
- `falco_validate` — Validate a Falco rules YAML file (supports dry_run)
- `falco_list_rules` — List loaded Falco security rules (supports dry_run)
- `falco_replay_pcap` — Replay a scap/trace file against Falco rules (supports dry_run)
- `falco_version` — Inspect Falco engine and driver versions (supports dry_run)

## Environment Variables

- `FALCO_MCP_ALLOWED_ROOTS`: Optional path-separated allowed root directories
- `FALCO_MCP_BIN`: Optional path override for falco

<!-- mcp-name: io.github.YashkumarNavadiya/falco-mcp -->
