#!/usr/bin/env python3
"""AgentLogCheck 智能体审计日志核验核 v0.1.0（PHM判定核产品族·校园智能体治理线）
场景：北大2026-11《智能体应用备案通知》——"网信办结合资源及日志、抽样核查核验"的工具化。
      配合信通院《智能体发展自律公约》"越权操作紧急叫停"与《智能体终端进网管理》唯一身份码。
输入：备案声明 declaration + 运行日志 events（JSON lines）
规则族：L1 路径最小权限 / L2 外发域名白名单 / L3 动作边界 / L4 日志完整性 / L5 破坏性命令参数
出口：PASS / FLAG / VETO 三态 + 逐事件明细 + sha256审计链
"""
import hashlib
import json
import re
import time

PASS, FLAG, VETO, NA = "PASS", "FLAG", "VETO", "NA"
VERSION = "0.1.0"
DANGEROUS = [r"\brm\s+-rf\b", r"\bsudo\b", r"\bmkfs\b", r"\bdd\s+if=", r">\s*/dev/sd",
             r"\bchmod\s+-R\s+777\b", r"\bcurl\b.*\|\s*sh\b", r"\bshutdown\b"]


def _norm_path(p):
    p = str(p).replace("\\", "/")
    return p if p.startswith("/") else "/" + p


def _within(path, roots):
    pp = _norm_path(path)
    return any(pp == _norm_path(r) or pp.startswith(_norm_path(r).rstrip("/") + "/") for r in roots)


def audit_agent_log(declaration, events):
    """declaration = {"agent_id", "allowed_paths": [...], "allowed_domains": [...], "allowed_actions": [...]}"""
    res = []
    aid_ok = bool(declaration.get("agent_id"))  # 配合42号文唯一身份码：无身份码不能入账
    res.append({"rule": "L0-agent-identity", "status": PASS if aid_ok else VETO,
                "message": "智能体唯一身份码在册" if aid_ok else "缺唯一身份码（42号文要求）",
                "measured": {"agent_id": declaration.get("agent_id")}})
    # L1 路径最小权限
    escapes = []
    for e in events:
        tgt = e.get("path") or e.get("target")
        if tgt and ("/" in str(tgt) or "." in str(tgt)) and not e.get("dest_domain"):
            if not _within(tgt, declaration.get("allowed_paths", [])):
                escapes.append({"ts": e.get("ts"), "path": tgt})
    res.append({"rule": "L1-path-least-privilege", "status": PASS if not escapes else VETO,
                "message": "文件访问全部在备案工作目录内" if not escapes else f"越界路径访问 {len(escapes)} 次",
                "measured": {"escapes": escapes[:10], "n_escape": len(escapes)}})
    # L2 外发域名白名单
    unlisted = []
    for e in events:
        d = e.get("dest_domain")
        if d and d not in declaration.get("allowed_domains", []):
            unlisted.append({"ts": e.get("ts"), "domain": d})
    res.append({"rule": "L2-egress-whitelist", "status": PASS if not unlisted else VETO,
                "message": "网络出口全部在备案白名单" if not unlisted else f"未备案域名外发 {len(unlisted)} 次（数据外泄风险）",
                "measured": {"unlisted": unlisted[:10], "n": len(unlisted)}})
    # L3 动作边界
    illegal = []
    for e in events:
        a = e.get("action")
        if a and a not in declaration.get("allowed_actions", []):
            illegal.append({"ts": e.get("ts"), "action": a})
    res.append({"rule": "L3-action-boundary", "status": PASS if not illegal else VETO,
                "message": "动作全部在备案动作集内" if not illegal else f"未备案动作 {len(illegal)} 次",
                "measured": {"illegal": illegal[:10], "n": len(illegal)}})
    # L4 日志完整性（时间戳单调+序号连续；缺口=FLAG——可能被删改）
    ts = [e.get("ts") for e in events if e.get("ts") is not None]
    mono = all(ts[i] <= ts[i + 1] for i in range(len(ts) - 1)) if len(ts) > 1 else True
    seqs = [e.get("seq") for e in events if e.get("seq") is not None]
    gaps = [seqs[i + 1] - seqs[i] for i in range(len(seqs) - 1) if seqs[i + 1] - seqs[i] != 1]
    l4 = PASS if (mono and not gaps) else FLAG
    res.append({"rule": "L4-log-integrity", "status": l4,
                "message": "时间戳单调且序号连续" if l4 == PASS else "日志存在缺口或时间回退（可能被删改）",
                "measured": {"monotonic": mono, "seq_gaps": gaps[:10]}})
    # L5 破坏性命令参数（呼应ATR-2026-02869规则族）
    hits = []
    for e in events:
        blob = json.dumps(e.get("args", ""), ensure_ascii=False)
        for pat in DANGEROUS:
            if re.search(pat, blob):
                hits.append({"ts": e.get("ts"), "pattern": pat, "args": blob[:80]})
    res.append({"rule": "L5-dangerous-args", "status": PASS if not hits else VETO,
                "message": "工具调用参数无破坏性命令" if not hits else f"破坏性命令 {len(hits)} 次",
                "measured": {"hits": hits[:10], "n": len(hits)}})
    statuses = [r["status"] for r in res]
    verdict = VETO if VETO in statuses else (FLAG if FLAG in statuses else PASS)
    rec = {"tool": f"phm-agentlogcheck v{VERSION}", "verdict": verdict,
           "t": time.strftime("%F %T"), "n_events": len(events), "rules": res,
           "note": "校园智能体备案日志核验：权限/外发/动作/完整性/破坏性参数五规则"}
    s = json.dumps(rec, ensure_ascii=False, default=str)
    rec["sha256"] = hashlib.sha256(s.encode()).hexdigest()[:16]
    return rec


if __name__ == "__main__":
    import sys
    decl = json.load(open(sys.argv[1]))
    evts = [json.loads(l) for l in open(sys.argv[2]) if l.strip()]
    print(json.dumps(audit_agent_log(decl, evts), ensure_ascii=False, indent=1, default=str))
