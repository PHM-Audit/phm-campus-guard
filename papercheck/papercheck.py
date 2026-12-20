#!/usr/bin/env python3
"""PaperCheck 论文确定性核验核 v0.1.0（PHM判定核产品族·学术诚信线）
定位：不做"AI率"概率检测——做确定性核验："论文里的东西是不是真的"。
规则族：P1引用格式完整性 / P2 DOI可解析 / P3 Crossref元数据匹配（标题+年份+作者）/ P4 正文引用-文献表双向覆盖 / P5 数据自洽
出口：PASS / FLAG / VETO 三态 + 逐引用明细 + sha256审计链
测试铁律：干净输入通过 + 注入故障被拦（test_papercheck.py）
数据来源：Crossref API（api.crossref.org，免费无密钥），失败时规则降级为NA并注明。
"""
import hashlib
import json
import re
import sys
import time
import urllib.request

PASS, FLAG, VETO, NA = "PASS", "FLAG", "VETO", "NA"
VERSION = "0.1.0"


class RuleResult:
    def __init__(self, rule, status, message, measured=None, thresholds=None):
        self.rule, self.status, self.message = rule, status, message
        self.measured = measured or {}
        self.thresholds = thresholds or {}


def _norm(s):
    return re.sub(r"[^a-z0-9 ]", "", re.sub(r"\s+", " ", str(s).lower())).strip()


def _similar(a, b):
    """词袋Jaccard相似度"""
    wa, wb = set(_norm(a).split()), set(_norm(b).split())
    return len(wa & wb) / max(1, len(wa | wb))


def fetch_crossref(doi, timeout=12):
    """取Crossref注册元数据；网络失败返回None（调用方降级NA）"""
    try:
        url = f"https://api.crossref.org/works/{urllib.parse.quote(doi)}"
        req = urllib.request.Request(url, headers={"User-Agent": "PHM-PaperCheck/0.1"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            m = json.loads(r.read())["message"]
        retr = [u for u in (m.get("update-to") or []) if u.get("type") == "retraction"]
        return {"title": (m.get("title") or [""])[0],
                "year": (m.get("issued", {}).get("date-parts") or [[None]])[0][0],
                "first_author_family": ((m.get("author") or [{}])[0].get("family") or ""),
                "container": (m.get("container-title") or [""])[0],
                "retracted": bool(retr),
                "retraction_date": ((retr[0].get("updated", {}).get("date-parts") or [[None]])[0] if retr else None)}
    except Exception:  # noqa: BLE001
        return None


import urllib.parse  # noqa: E402


def check_citation(c, use_network=True):
    """单条引用核验：返回规则结果列表"""
    res = []
    authors, title, year, doi = c.get("authors", ""), c.get("title", ""), c.get("year"), c.get("doi", "")
    # P1 格式完整性
    missing = [k for k, v in {"authors": authors, "title": title, "year": year}.items() if not v]
    st = PASS if not missing else (FLAG if len(missing) == 1 else VETO)
    res.append(RuleResult("P1-citation-format", st,
                          "引用必填字段完整" if not missing else f"缺字段：{missing}",
                          {"missing": missing}))
    # P2/P3 网络核验（DOI存在才做）
    cr = None
    if doi and use_network:
        cr = fetch_crossref(doi)
        res.append(RuleResult("P2-doi-resolvable", PASS if cr else VETO,
                              "DOI在Crossref可解析" if cr else f"DOI不可解析：{doi}",
                              {"doi": doi}))
    if cr:
        # P3 元数据匹配：标题相似度 + 年份 + 第一作者姓氏
        sim = _similar(title, cr["title"])
        year_ok = (year == cr["year"]) if (year and cr["year"]) else None
        first_family = _norm(str(authors).split(",")[0].split(" ")[0]) if authors else ""
        cr_family = _norm(cr["first_author_family"])
        author_ok = (cr_family in _norm(authors)) if (first_family and cr_family) else None
        checks = {"title_sim": round(sim, 3), "year_ok": year_ok, "author_ok": author_ok}
        bad = (sim < 0.5) + (year_ok is False) + (author_ok is False)
        st = PASS if bad == 0 else (FLAG if bad == 1 else VETO)
        res.append(RuleResult("P3-crossref-match", st,
                              "与Crossref注册元数据一致" if st == PASS else f"元数据不符（{bad}项）：疑似编造或错录",
                              {"checks": checks, "crossref": {k: cr[k] for k in ("title", "year", "first_author_family")}},
                              {"pass": "全部一致", "flag": "1项不符", "veto": "≥2项不符"}))
        # P6 撤稿核验：引用已撤稿文献须声明（Crossref update-to标记）
        if cr.get("retracted"):
            res.append(RuleResult("P6-retraction-status", FLAG,
                                  f"引用已撤稿文献（撤稿于{cr['retraction_date']}），按期刊要求须声明",
                                  {"retraction_date": cr["retraction_date"]},
                                  {"note": "引用撤稿文献≠编造，属需声明的学术规范问题"}))
        else:
            res.append(RuleResult("P6-retraction-status", PASS, "引用文献未撤稿", {"retracted": False}))
    return res


def audit_paper(paper, use_network=True):
    """paper = {"citations": [...], "in_text_refs": [...], "numbers": {...}}"""
    res = []
    cites = paper.get("citations", [])
    # P1-P3 逐引用
    all_cite_res = []
    for i, c in enumerate(cites):
        for r in check_citation(c, use_network):
            r.rule = f"{r.rule}[#{i+1}]"
            res.append(r)
            all_cite_res.append(r)
    # P4 正文引用-文献表双向覆盖
    in_text = set(paper.get("in_text_refs", []))
    listed = set(range(1, len(cites) + 1))
    ghost = in_text - listed          # 正文引用了表中没有的 → 疑似编造引用锚点
    orphan = listed - in_text         # 表中有正文没引 → FLAG
    st = PASS if not ghost and not orphan else (FLAG if not ghost else VETO)
    res.append(RuleResult("P4-citation-anchor", st,
                          "正文引用与文献表双向一致" if st == PASS else
                          (f"幽灵引用（正文引但表中无）：{sorted(ghost)}" if ghost else f"未引用条目：{sorted(orphan)}"),
                          {"ghost": sorted(ghost), "orphan": sorted(orphan)}))
    # P5 数据自洽（表格合计/百分比）
    nums = paper.get("numbers", {})
    if "table_total" in nums:
        parts_sum = sum(nums.get("table_parts", []))
        dev = abs(parts_sum - nums["table_total"])
        rel = dev / max(1e-12, abs(nums["table_total"]))
        res.append(RuleResult("P5-table-sum", PASS if rel < 1e-9 else (FLAG if rel < 0.05 else VETO),
                              "表格合计=分项之和" if rel < 1e-9 else f"合计与分项之差 {dev:g}（相对 {rel:.3g}）",
                              {"sum_parts": parts_sum, "stated_total": nums["table_total"], "rel": rel},
                              {"pass": 1e-9, "flag": 0.05}))
    if "percent_parts" in nums:
        psum = sum(nums["percent_parts"])
        dev = abs(psum - 100.0)
        res.append(RuleResult("P5-percent-sum", PASS if dev < 1.0 else (FLAG if dev < 5.0 else VETO),
                              "百分比合计≈100%" if dev < 1.0 else f"百分比合计 {psum:g}%（偏差{dev:.2g}）",
                              {"sum": psum, "dev": dev}, {"pass": 1.0, "flag": 5.0}))
    statuses = [r.status for r in res if r.status != NA]
    verdict = VETO if VETO in statuses else (FLAG if FLAG in statuses else PASS)
    rec = {"tool": f"phm-papercheck v{VERSION}", "verdict": verdict,
           "t": time.strftime("%F %T"),
           "rules": [{"rule": r.rule, "status": r.status, "message": r.message,
                      "measured": r.measured, "thresholds": r.thresholds} for r in res],
           "note": "确定性核验：引用真实性/锚点覆盖/数据自洽；不做AI生成概率判定"}
    s = json.dumps(rec, ensure_ascii=False, default=str)
    rec["sha256"] = hashlib.sha256(s.encode()).hexdigest()[:16]
    return rec


if __name__ == "__main__":
    paper = json.load(open(sys.argv[1]))
    print(json.dumps(audit_paper(paper), ensure_ascii=False, indent=1, default=str))
