#!/usr/bin/env python3
"""PaperCheck v0.1.0 测试：干净输入通过 + 注入故障被拦（活体Crossref真值）"""
import sys, json, urllib.request
sys.path.insert(0, "/home/z/my-project/papercheck")
from papercheck import audit_paper  # noqa: E402

# 干净样本：全部元数据取自Crossref注册记录（活体真值，自带可验证性）
cr = json.loads(urllib.request.urlopen(
    "https://api.crossref.org/works/10.1038/nature12373", timeout=15).read())["message"]
a0 = cr["author"][0]
REAL = {"authors": f"{a0['given']} {a0['family']}, et al.",
        "title": cr["title"][0],
        "year": (cr.get("issued", {}).get("date-parts") or [[None]])[0][0],
        "doi": "10.1038/nature12373", "journal": "Nature"}
ok = 0

# T1 干净论文全PASS
clean = {"citations": [REAL], "in_text_refs": [1],
         "numbers": {"table_total": 30.0, "table_parts": [10.0, 20.0], "percent_parts": [55.0, 45.0]}}
rec = audit_paper(clean)
assert rec["verdict"] == "PASS", [r for r in rec["rules"] if r["status"] != "PASS"]
ok += 1; print("T1 干净论文全PASS ✓", rec["sha256"])

# T2 编造引用（储朝晖案例形态：标题真、作者/年份假）→ P3 VETO
fake = dict(REAL, authors="Zhang San, Li Si", year=1999)
rec = audit_paper({"citations": [fake], "in_text_refs": [1]})
p3 = [r for r in rec["rules"] if r["rule"].startswith("P3")][0]
assert p3["status"] == "VETO" and rec["verdict"] == "VETO"
ok += 1; print("T2 编造引用被拦 ✓", p3["measured"]["checks"])

# T3 幽灵引用（正文引[9]但表中只有1条）→ P4 VETO
rec = audit_paper({"citations": [REAL], "in_text_refs": [1, 9]})
p4 = [r for r in rec["rules"] if r["rule"] == "P4-citation-anchor"][0]
assert p4["status"] == "VETO" and p4["measured"]["ghost"] == [9]
ok += 1; print("T3 幽灵引用被拦 ✓")

# T4 表格合计错 → P5 VETO
rec = audit_paper({"citations": [REAL], "in_text_refs": [1],
                   "numbers": {"table_total": 100.0, "table_parts": [40.0, 30.0]}})
p5 = [r for r in rec["rules"] if r["rule"] == "P5-table-sum"][0]
assert p5["status"] == "VETO"
ok += 1; print("T4 数据不自洽被拦 ✓", {"sum_parts": p5["measured"]["sum_parts"], "stated": p5["measured"]["stated_total"]})

# T5 不可解析DOI → P2 VETO
rec = audit_paper({"citations": [dict(REAL, doi="10.9999/fake.doi.xxxx")], "in_text_refs": [1]})
p2 = [r for r in rec["rules"] if r["rule"].startswith("P2")][0]
assert p2["status"] == "VETO"
ok += 1; print("T5 假DOI被拦 ✓")

print(f"\n全部通过：{ok}/5（干净PASS + 四类注入VETO：编造引用/幽灵锚点/数据失配/假DOI）")
