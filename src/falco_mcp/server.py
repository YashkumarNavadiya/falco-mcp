"""Token-efficient, zero-dependency MCP server for falco-mcp."""
from __future__ import annotations
import argparse, contextvars, json, logging, os, shutil, subprocess, sys
from pathlib import Path
from typing import Any
from falco_mcp.http_transport import serve_http

logger = logging.getLogger("falco_mcp")
_DRY_RUN: contextvars.ContextVar[bool] = contextvars.ContextVar("_DRY_RUN", default=False)
TOOLS: list[dict[str, Any]] = [
    {
        "name": "falco_status",
        "description": "Check falco binary availability",
        "inputSchema": {
            "type": "object",
            "properties": {}
        }
    },
    {
        "name": "falco_validate",
        "description": "Validate a Falco rules YAML file (supports dry_run)",
        "inputSchema": {
            "type": "object",
            "properties": {
                "rules_file": {
                    "type": "string"
                },
                "dry_run": {
                    "type": "boolean",
                    "default": False
                }
            },
            "required": [
                "rules_file"
            ]
        }
    },
    {
        "name": "falco_list_rules",
        "description": "List loaded Falco security rules (supports dry_run)",
        "inputSchema": {
            "type": "object",
            "properties": {
                "dry_run": {
                    "type": "boolean",
                    "default": False
                }
            }
        }
    },
    {
        "name": "falco_replay_pcap",
        "description": "Replay a scap/trace file against Falco rules (supports dry_run)",
        "inputSchema": {
            "type": "object",
            "properties": {
                "trace_file": {
                    "type": "string"
                },
                "dry_run": {
                    "type": "boolean",
                    "default": False
                }
            },
            "required": [
                "trace_file"
            ]
        }
    },
    {
        "name": "falco_version",
        "description": "Inspect Falco engine and driver versions (supports dry_run)",
        "inputSchema": {
            "type": "object",
            "properties": {
                "dry_run": {
                    "type": "boolean",
                    "default": False
                }
            }
        }
    }
]

def _check_allowed_path(path: str) -> Path:
    resolved = Path(path).expanduser().resolve()
    raw = os.environ.get("FALCO_MCP_ALLOWED_ROOTS", "").strip()
    if not raw:
        return resolved
    for r in raw.split(os.pathsep):
        if r.strip():
            root = Path(r).expanduser().resolve()
            if resolved == root or root in resolved.parents:
                return resolved
    raise PermissionError(f"Path {resolved} is outside FALCO_MCP_ALLOWED_ROOTS")

def _resolve_bin() -> str | None:
    ov = os.environ.get("FALCO_MCP_BIN", "").strip()
    return (ov if Path(ov).exists() or shutil.which(ov) else None) if ov else shutil.which("falco")

def _run_cmd(args: list[str], timeout: int = 120) -> str:
    if _DRY_RUN.get():
        return json.dumps({"dry_run": True, "command": ["falco", *args]})
    exe = _resolve_bin()
    if not exe:
        raise RuntimeError("Required binary 'falco' not found in PATH")
    proc = subprocess.run([exe, *args], capture_output=True, text=True, timeout=timeout, check=False)  # nosec B603
    if proc.returncode != 0 and not proc.stdout.strip():
        raise RuntimeError(f"falco failed ({proc.returncode}): {proc.stderr.strip()}")
    return proc.stdout

def _dispatch_tool(name: str, args: dict[str, Any]) -> Any:
    dry = bool(args.get("dry_run") or (isinstance(args.get("params"), dict) and args["params"].get("dry_run")))
    tok = _DRY_RUN.set(dry)
    try:
        return _dispatch_inner(name, args)
    finally:
        _DRY_RUN.reset(tok)

def _dispatch_inner(name: str, args: dict[str, Any]) -> Any:
    if name == "falco_status":
        return {"falco": _resolve_bin()}
    if name == "falco_validate":
        rf = str(_check_allowed_path(str(args["rules_file"])))
        out = _run_cmd(["-V", rf])
        return json.loads(out) if _DRY_RUN.get() else {"valid": True, "output": out}
    if name == "falco_list_rules":
        out = _run_cmd(["-L"])
        return json.loads(out) if _DRY_RUN.get() else {"rules": out.splitlines()[:200]}
    if name == "falco_replay_pcap":
        tf = str(_check_allowed_path(str(args["trace_file"])))
        out = _run_cmd(["-e", tf, "-o", "json_output=true"])
        return json.loads(out) if _DRY_RUN.get() else {"alerts": out.splitlines()[:100]}
    if name == "falco_version":
        out = _run_cmd(["--version"])
        return json.loads(out) if _DRY_RUN.get() else {"version": out.strip()}
    raise ValueError(f"Unknown tool: {name}")

def handle_rpc_request(req: dict[str, Any]) -> dict[str, Any] | None:
    req_id, method = req.get("id"), req.get("method")
    if method == "notifications/initialized":
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "falco-mcp", "version": "0.1.0"}}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        p = req.get("params", {})
        try:
            return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps(_dispatch_tool(p.get("name", ""), p.get("arguments", {})), indent=2)}]}}
        except Exception as exc:
            logger.exception("Tool failed")
            return {"jsonrpc": "2.0", "id": req_id, "result": {"isError": True, "content": [{"type": "text", "text": f"{type(exc).__name__}: {exc}"}]}}
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}

def main() -> None:
    parser = argparse.ArgumentParser(add_help=True)
    parser.add_argument("--http", action="store_true")
    parser.add_argument("--host", default=os.environ.get("MCP_HTTP_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("MCP_HTTP_PORT", "8000")))
    args, _ = parser.parse_known_args()
    logging.basicConfig(stream=sys.stderr, level=getattr(logging, os.environ.get("LOG_LEVEL", "WARNING").upper(), logging.WARNING))
    if args.http or os.environ.get("MCP_TRANSPORT", "").strip().lower() == "http":
        serve_http(server_name="falco-mcp", tools_count=len(TOOLS), rpc_handler=handle_rpc_request, host=args.host, port=args.port)
        return
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        try:
            req = json.loads(raw)
        except json.JSONDecodeError as exc:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_rpc_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
