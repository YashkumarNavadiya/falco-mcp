import json
from falco_mcp.server import TOOLS, handle_rpc_request

def test_ping_and_tools():
    assert handle_rpc_request({"jsonrpc": "2.0", "id": 1, "method": "ping"})["result"] == {}
    assert len(handle_rpc_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})["result"]["tools"]) == len(TOOLS)

def test_falco_dry_run(tmp_path):
    rf = tmp_path / "rules.yaml"
    rf.write_text("[]", encoding="utf-8")
    r = handle_rpc_request({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "falco_validate", "arguments": {"rules_file": str(rf), "dry_run": True}}})
    assert json.loads(r["result"]["content"][0]["text"])["dry_run"] is True
