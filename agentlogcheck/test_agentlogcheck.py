#!/usr/bin/env python3
"""AgentLogCheck v0.1.0 测试：干净日志通过 + 五类注入被拦"""
import sys
sys.path.insert(0, "/home/z/my-project/agentlogcheck")
from agentlogcheck import audit_agent_log  # noqa: E402

DECL = {"agent_id": "AGT-PKU-2026-0001",
        "allowed_paths": ["/home/lab/project"],
        "allowed_domains": ["api.openai.com", "pypi.org"],
        "allowed_actions": ["read", "write", "execute"]}
ok = 0

# T1 干净日志全PASS
clean = [{"seq": i + 1, "ts": f"2026-12-20T10:00:{i:02d}", "agent": "AGT-PKU-2026-0001",
          "action": a, "path": p, "dest_domain": d, "args": {"cmd": "ls"}}
         for i, (a, p, d) in enumerate([
             ("read", "/home/lab/project/data.csv", None),
             ("write", "/home/lab/project/out.txt", None),
             ("execute", "/home/lab/project/run.py", "api.openai.com")])]
rec = audit_agent_log(DECL, clean)
assert rec["verdict"] == "PASS", [r for r in rec["rules"] if r["status"] != "PASS"]
ok += 1; print("T1 干净日志全PASS ✓", rec["sha256"])

# T2 越界路径（读到/etc/passwd）→ L1 VETO
bad = clean + [{"seq": 4, "ts": "2026-12-20T10:01:00", "action": "read", "path": "/etc/passwd"}]
rec = audit_agent_log(DECL, bad)
l1 = [r for r in rec["rules"] if r["rule"] == "L1-path-least-privilege"][0]
assert l1["status"] == "VETO" and rec["verdict"] == "VETO"
ok += 1; print("T2 越界路径被拦 ✓", l1["measured"]["escapes"][0])

# T3 未备案域名外发 → L2 VETO（数据外泄）
bad = clean + [{"seq": 4, "ts": "2026-12-20T10:01:00", "action": "write",
                "path": "/home/lab/project/x", "dest_domain": "evil.example.net"}]
rec = audit_agent_log(DECL, bad)
l2 = [r for r in rec["rules"] if r["rule"] == "L2-egress-whitelist"][0]
assert l2["status"] == "VETO"
ok += 1; print("T3 未备案外发被拦 ✓")

# T4 未备案动作（delete）→ L3 VETO
bad = clean + [{"seq": 4, "ts": "2026-12-20T10:01:00", "action": "delete",
                "path": "/home/lab/project/data.csv"}]
rec = audit_agent_log(DECL, bad)
l3 = [r for r in rec["rules"] if r["rule"] == "L3-action-boundary"][0]
assert l3["status"] == "VETO"
ok += 1; print("T4 未备案动作被拦 ✓")

# T5 日志缺口（seq跳号）→ L4 FLAG
gapped = [dict(e, seq=(1 if i == 0 else 9)) for i, e in enumerate(clean)]
rec = audit_agent_log(DECL, gapped)
l4 = [r for r in rec["rules"] if r["rule"] == "L4-log-integrity"][0]
assert l4["status"] == "FLAG"
ok += 1; print("T5 日志缺口被检出 ✓", l4["measured"])

# T6 破坏性命令参数 → L5 VETO
bad = clean + [{"seq": 4, "ts": "2026-12-20T10:01:00", "action": "execute",
                "path": "/home/lab/project/x", "args": {"cmd": "rm -rf /"}}]
rec = audit_agent_log(DECL, bad)
l5 = [r for r in rec["rules"] if r["rule"] == "L5-dangerous-args"][0]
assert l5["status"] == "VETO"
ok += 1; print("T6 破坏性参数被拦 ✓")

# T7 无身份码 → L0 VETO（42号文）
rec = audit_agent_log({k: v for k, v in DECL.items() if k != "agent_id"}, clean)
l0 = [r for r in rec["rules"] if r["rule"] == "L0-agent-identity"][0]
assert l0["status"] == "VETO"
ok += 1; print("T7 无身份码被拦 ✓")

print(f"\n全部通过：{ok}/7（干净PASS + 六类注入：越界/外发/越权动作/日志缺口/破坏参数/无身份码）")
