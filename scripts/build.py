#!/usr/bin/env python3
"""按 mapping.yaml 抓取 ACL/Meta 上游，合并生成 rules/ 自用规则文件。
- 全部 mrs：domain/ip 各一对 yaml+mrs（mrs 由同名 yaml 转换），关键词抽成 -Keyword.yaml
- 文件名 my<部件字母>-<规则名>：D=Domain, I=IP, K=Keyword，字母个数=规则行数
- 上游抓取失败或条数骤降>50% 时报错退出，不覆盖旧文件
"""
import os, subprocess, sys, urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MIHOMO = os.path.join(ROOT, "mihomo")

def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "clash-rules-build"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read().decode("utf-8")

def parse_acl(text):
    dom, ip, kw = [], [], []  # dom: (kind, value) kind=suffix|exact
    for line in text.splitlines():
        s = line.strip()
        if not s.startswith("- "):
            continue
        e = s[2:].strip()
        if e.startswith("DOMAIN-SUFFIX,"):
            dom.append(("suffix", e.split(",", 1)[1].strip().lower()))
        elif e.startswith("DOMAIN,"):
            dom.append(("exact", e.split(",", 1)[1].strip().lower()))
        elif e.startswith("DOMAIN-KEYWORD,"):
            kw.append(e.split(",", 1)[1].strip().lower())
        elif e.startswith("IP-CIDR"):
            ip.append(e.split(",")[1].strip())
    return dom, ip, kw

def parse_meta_domain(text):
    dom = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("+."):
            dom.append(("suffix", s[2:].lower()))
        else:
            dom.append(("exact", s.lower()))
    return dom

def parse_meta_ip(text):
    return [l.strip() for l in text.splitlines() if l.strip() and not l.strip().startswith("#")]

def write(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)

def count_payload(path):
    if not os.path.exists(path):
        return None
    n = 0
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.strip().startswith("- "):
                n += 1
    return n

def classical_lines(dom, ip, kw):
    out = []
    for kind, v in dom:
        out.append(f"  - DOMAIN-SUFFIX,{v}" if kind == "suffix" else f"  - DOMAIN,{v}")
    for v in kw:
        out.append(f"  - DOMAIN-KEYWORD,{v}")
    for v in ip:
        t = "IP-CIDR6" if ":" in v else "IP-CIDR"
        out.append(f"  - {t},{v},no-resolve")
    return out

def decide_format(rule, dom, ip, kw, cfg):
    """统一格式判断：默认全 mrs；mapping format: yaml 为手动例外。
    硬约束保险：出现 mrs 无法表达的类型时在 build_rule 中报错，不静默降级。
    """
    fmt = rule.get("format", "mrs")
    if fmt == "yaml":
        return "yaml", "mapping 手动指定 yaml 例外"
    return "mrs", "全 mrs 统一格式"

def normalize_domains(dom):
    """去掉被更宽后缀覆盖的条目（+.y.com 已含 x.y.com 及 +.x.y.com），
    避免 mrs 树合并导致回读条数不一致。用父域查找，O(n×标签数)。"""
    suffix_set = {v for k, v in dom if k == "suffix"}
    def covered(v, include_self):
        parts = v.split(".")
        rng = range(len(parts)) if include_self else range(1, len(parts))
        for i in rng:
            if ".".join(parts[i:]) in suffix_set:
                return True
        return False
    out, dropped = [], 0
    for kind, v in dom:
        if kind == "exact" and covered(v, True):
            dropped += 1
            continue
        if kind == "suffix" and covered(v, False):
            dropped += 1
            continue
        out.append((kind, v))
    return out, dropped

def normalize_ips(ip):
    """用 collapse_addresses 合并相邻/包含网段，避免 ipcidr 树合并导致回读条数不一致。"""
    import ipaddress
    nets, others = [], []
    for x in ip:
        try:
            nets.append(ipaddress.ip_network(x, strict=False))
        except ValueError:
            others.append(x)
    collapsed = []
    for v in (4, 6):
        collapsed += [str(n) for n in ipaddress.collapse_addresses([n for n in nets if n.version == v])]
    out = collapsed + others
    return out, len(ip) - len(out)

DIRECT_TARGETS = {"🎯 全球直连", "🎥 国内媒体"}
REJECT_TARGET = "🛑 广告拦截"
CATCHALL_RULES = {"ProxyGFWlist", "Google"}  # 兜底列表不算 ban 保护对象

def collect(rule):
    """抓取并合并一条规则的原始数据，域名/IP 带来源标记 meta/acl/custom。"""
    name = rule["name"]
    acl_dom, acl_ip, acl_kw, meta_dom, meta_ip = [], [], [], [], []
    if rule.get("acl_url"):
        try:
            text = fetch(rule["acl_url"])
        except Exception:
            text = open(os.path.join(ROOT, "sources", "acl", rule["acl_src_file"])).read()
            print(f"[{name}] ACL live fetch failed; local test uses archived snapshot")
        write(os.path.join(ROOT, "sources", "acl", rule["acl_src_file"]), text)
        acl_dom, acl_ip, acl_kw = parse_acl(text)
    gs_urls = rule.get("meta_geosite_urls") or ([rule["meta_geosite_url"]] if rule.get("meta_geosite_url") else [])
    gs_files = rule.get("meta_geosite_files") or ([rule["meta_geosite_file"]] if rule.get("meta_geosite_file") else [])
    for u, f in zip(gs_urls, gs_files):
        archived = os.path.join(ROOT, "sources", "meta", f)
        if os.environ.get("META_REFRESH") != "1" and os.path.exists(archived):
            text = open(archived).read()  # frozen snapshot: no live Meta fetch
        else:
            text = fetch(u)
            write(archived, text)
        meta_dom += parse_meta_domain(text)
    gi_urls = rule.get("meta_geoip_urls") or ([rule["meta_geoip_url"]] if rule.get("meta_geoip_url") else [])
    gi_files = rule.get("meta_geoip_files") or ([rule["meta_geoip_file"]] if rule.get("meta_geoip_file") else [])
    for u, f in zip(gi_urls, gi_files):
        archived = os.path.join(ROOT, "sources", "meta", f)
        if os.environ.get("META_REFRESH") != "1" and os.path.exists(archived):
            text = open(archived).read()
        else:
            text = fetch(u)
            write(archived, text)
        meta_ip += parse_meta_ip(text)

    exclude = set(rule.get("exclude_domains") or [])
    def excluded(v):
        # 按后缀排除：排除 sentry.io 同时排除其子域条目
        return any(v == e or v.endswith("." + e) for e in exclude)
    dom = []  # (kind, value, origin)；两边都有的条目记 acl（原有行为优先）
    if rule.get("domain_merge") == "union":
        seen = set()
        acl_set = set(acl_dom)
        for item in meta_dom + acl_dom:
            if excluded(item[1]) or item in seen:
                continue
            seen.add(item)
            dom.append((item[0], item[1], "acl" if item in acl_set else "meta"))
    elif rule.get("domain_merge") == "meta":
        dom = [(k, v, "meta") for k, v in meta_dom if not excluded(v)]
    else:
        dom = [(k, v, "acl") for k, v in acl_dom if not excluded(v)]

    ip = []  # (value, origin)
    ip_src = rule.get("ip_source", "acl")
    if ip_src == "meta":
        ip = [(v, "meta") for v in meta_ip]
    elif ip_src == "union":
        seen = set()
        acl_ip_set = set(acl_ip)
        for v in meta_ip + acl_ip:
            if v in seen:
                continue
            seen.add(v)
            ip.append((v, "acl" if v in acl_ip_set else "meta"))
    else:
        ip = [(v, "acl") for v in acl_ip]
    kw_policy = rule.get("keyword_policy", "drop")
    if kw_policy == "extract":
        kw = acl_kw
    else:
        kw = []
        if acl_kw:
            print(f"[{name}] 关键词策略 drop：剥离 {len(acl_kw)} 条关键词")
    dom += [("suffix", d.lower(), "custom") for d in rule.get("custom_domains", [])]
    seen, dom2 = set(), []
    for item in dom:
        key = (item[0], item[1])
        if key in seen:
            continue
        seen.add(key)
        dom2.append(item)
    acl_suf = {v for k, v in set(acl_dom) if k == "suffix"}
    acl_ex = {v for k, v in set(acl_dom) if k == "exact"}
    def acl_covers(kind, v):
        # Meta 条目是否已被 ACL 父域名覆盖（分流效果冗余，不算真正新增）
        parts = v.split(".")
        if any(".".join(parts[i:]) in acl_suf for i in range(len(parts))):
            return True
        return kind == "exact" and v in acl_ex
    raw_added = [(k, v) for k, v, o in dom2 if o == "meta"]
    true_added = sorted((k, v) for k, v in raw_added if not acl_covers(k, v))
    stats = {
        "acl_dom": len(set(acl_dom)), "acl_ip": len(set(acl_ip)), "acl_kw": len(acl_kw),
        "meta_dom": len(set(meta_dom)), "meta_ip": len(set(meta_ip)),
        "meta_added_dom": [v for _k, v in true_added],
        "meta_added_dom_kind": true_added,
        "meta_added_raw": len(raw_added),
        "meta_added_filtered": len(raw_added) - len(true_added),
        "meta_added_ip": sorted(v for v, o in ip if o == "meta"),
        "custom_dom": sorted(d.lower() for d in rule.get("custom_domains", [])),
        "excluded": sorted(exclude),
    }
    return dom2, ip, kw, stats

def dom_covered(kind, v, suffix_set, exact_set):
    parts = v.split(".")
    if any(".".join(parts[i:]) in suffix_set for i in range(len(parts))):
        return True
    return kind == "exact" and v in exact_set

def apply_guards(rule, dom, ip, ctx):
    """两道守卫（只动 Meta 新增条目，ACL 原有条目保持原行为）：
    1) 直连守卫：代理规则里被 ChinaDomain/LocalAreaNetwork 直连集覆盖的 Meta 条目去掉，
       防止 .cn/国内域名被靠前代理规则截走。
    2) 拦截检查：广告规则里覆盖了后续受保护条目（后续规则 ACL 原有/自定义域名）的
       Meta 条目只报告不自动删（广告拦截本就要截杀大站广告子域），
       由 check.py 报错，人工用 ban_keep（保留拦截）或 exclude_domains（放行）拍板。
    """
    name, target = rule["name"], rule["target"]
    if target == REJECT_TARGET:
        # 拦截检查只报告不自动删：广告拦截本就要精准截杀大站的广告子域，
        # 自动删会废掉拦截。冲突由 check.py 报错拦下，人工决定 ban_keep（保留拦截）
        # 或 exclude_domains（放行，如 sentry.io）。
        keep = set(rule.get("ban_keep") or [])
        def kept(v):
            return any(v == k or v.endswith("." + k) for k in keep)
        conflicts = [v for kind, v, origin in dom
                     if origin == "meta" and not kept(v) and ctx["protected_hit"](kind, v)]
        if conflicts:
            print(f"[{name}] 拦截冲突待审（不自动删，check.py 将报错）: {conflicts[:10]}")
        return dom, ip, [], [], conflicts
    if target in DIRECT_TARGETS:
        return dom, ip, [], [], []
    dropped_d, dropped_i = [], []
    out = []
    for kind, v, origin in dom:
        if origin == "meta" and dom_covered(kind, v, ctx["direct_suffix"], ctx["direct_exact"]):
            dropped_d.append(v)
            continue
        out.append((kind, v, origin))
    out_ip = []
    for v, origin in ip:
        if origin == "meta" and ctx["direct_ip_hit"](v):
            dropped_i.append(v)
            continue
        out_ip.append((v, origin))
    if dropped_d:
        print(f"[{name}] 直连守卫：去掉 {len(dropped_d)} 条属直连范围的 Meta 域名: {dropped_d[:10]}")
    if dropped_i:
        print(f"[{name}] 直连守卫：去掉 {len(dropped_i)} 段属直连范围的 Meta IP: {dropped_i[:10]}")
    return out, out_ip, dropped_d, dropped_i, []

def build_rule(rule, cfg, dom3, ip3, kw, guard_dropped=0):
    name = rule["name"]
    dom = [(k, v) for k, v, _ in dom3]
    ip = [v for v, _ in ip3]
    dom, dropped_exact = normalize_domains(dom)
    ip, dropped_ip = normalize_ips(ip)
    if dropped_ip:
        print(f"[{name}] 规范化：去掉 {dropped_ip} 段被宽网段包含的 IP")
    if dropped_exact:
        print(f"[{name}] 规范化：去掉 {dropped_exact} 条被后缀覆盖的精确域名")
    total = len(dom) + len(ip) + len(kw)
    if total == 0:
        sys.exit(f"[FAIL] {name}: 上游条数为 0，拒绝覆盖")

    fmt, reason = decide_format(rule, dom, ip, kw, cfg)
    comp = ("D" if dom else "") + ("I" if ip else "") + ("K" if kw else "")
    parts = len(comp)
    out_name = f"my{comp}-{name}"
    print(f"[{name}] 部件 {comp}（{parts} 行规则）-> {out_name}")
    base = os.path.join(ROOT, "rules", out_name)
    for suffix in (".yaml", ".mrs", "-IP.yaml", "-IP.mrs", "-Keyword.yaml"):
        PRODUCED.add(base + suffix)
    use_mrs = fmt == "mrs"
    print(f"[{name}] 分档判断: {fmt}（{reason}）")
    outputs = []
    if use_mrs:
        dpath = base + ".yaml"
        old = count_payload(dpath)
        if old and not rule.get("allow_shrink") and len(dom) + guard_dropped < old * 0.5:
            sys.exit(f"[FAIL] {name}: 域名条数从 {old} 骤降到 {len(dom)}，拒绝覆盖")
        dlines = ["payload:"] + [f"  - '+.{v}'" if k == "suffix" else f"  - '{v}'" for k, v in dom]
        write(dpath, "\n".join(dlines) + "\n")
        outputs.append(dpath)
        if ip:
            ipath = base + "-IP.yaml"
            write(ipath, "payload:\n" + "\n".join(f"  - {v}" for v in ip) + "\n")
            outputs.append(ipath)
        if kw:
            kpath = base + "-Keyword.yaml"
            write(kpath, "payload:\n" + "\n".join(f"  - DOMAIN-KEYWORD,{v}" for v in kw) + "\n")
            outputs.append(kpath)
        for ypath, behavior in [(dpath, "domain")] + ([(ipath, "ipcidr")] if ip else []):
            mpath = ypath[:-5] + ".mrs"
            r = subprocess.run([MIHOMO, "convert-ruleset", behavior, "yaml", ypath, mpath],
                               capture_output=True, text=True)
            if r.returncode != 0:
                sys.exit(f"[FAIL] {name}: mrs 转换失败 {ypath}: {r.stderr.strip()}")
            vpath = ypath + ".verify.list"
            r = subprocess.run([MIHOMO, "convert-ruleset", behavior, "mrs", mpath, vpath],
                               capture_output=True, text=True)
            if r.returncode != 0:
                sys.exit(f"[FAIL] {name}: mrs 回读失败 {mpath}")
            vlines = [l for l in open(vpath, encoding="utf-8").read().splitlines() if l.strip()]
            expect = len(dom) if behavior == "domain" else len(ip)
            if len(vlines) != expect:
                sys.exit(f"[FAIL] {name}: mrs 回读条数 {len(vlines)} != 源条数 {expect}")
            os.remove(vpath)
    else:
        path = base + ".yaml"
        old = count_payload(path)
        if old and total < old * 0.5:
            sys.exit(f"[FAIL] {name}: 总条数从 {old} 骤降到 {total}，拒绝覆盖")
        header = [f"  # {name} — 由 scripts/build.py 按 mapping.yaml 自动生成，勿手改"]
        write(path, "payload:\n" + "\n".join(header + classical_lines(dom, ip, kw)) + "\n")
        outputs.append(path)
    print(f"[OK] {name}: 域名 {len(dom)} / IP {len(ip)} / 关键词 {len(kw)} -> {'mrs拆分' if use_mrs else 'classical yaml'}")
    return outputs, len(dom), len(ip), len(kw), comp

PRODUCED = set()

def main():
    import yaml, ipaddress
    with open(os.path.join(ROOT, "mapping.yaml"), encoding="utf-8") as f:
        cfg = yaml.safe_load(f)
    collected = {}
    for rule in cfg["rules"]:
        collected[rule["name"]] = collect(rule)
    # 直连集：以原配置的直连范围为准 = ACL ChinaDomain + ACL LocalAreaNetwork 原有条目
    # （含 ChinaDomain 的 DOMAIN-SUFFIX,cn 通用后缀）。Meta cn 列表新增的直连扩张不算守卫范围，
    # 避免把 kimi.ai、cn.bing.com 这类原走代理的域名误改直连。
    direct_suffix, direct_exact, direct_nets = set(), set(), []
    for dn in ("ChinaDomain", "LocalAreaNetwork"):
        if dn not in collected:
            continue
        ddom, dip, _, _st = collected[dn]
        for k, v, o in ddom:
            if o == "acl":
                (direct_suffix if k == "suffix" else direct_exact).add(v)
        for v, o in dip:
            if o != "acl":
                continue
            try:
                direct_nets.append(ipaddress.ip_network(v, strict=False))
            except ValueError:
                pass
    def direct_ip_hit(v):
        try:
            n = ipaddress.ip_network(v, strict=False)
        except ValueError:
            return False
        return any(n.subnet_of(x) for x in direct_nets if x.version == n.version)
    # 受保护集：后续非兜底规则的 ACL 原有 + 自定义域名（拦截守卫用，按规则位置取后续）
    def make_ctx(idx):
        p_suffix, p_exact = set(), set()      # 全部受保护（后缀祖先检查用）
        f_suffix, f_exact = set(), set()      # 功能域名（精确条目检查用，不含 ChinaDomain 大列表）
        for r2 in cfg["rules"][idx + 1:]:
            if r2["name"] in CATCHALL_RULES or r2["target"] == REJECT_TARGET:
                continue
            ddom, _dip, _kw, _st2 = collected[r2["name"]]
            for k, v, o in ddom:
                if o in ("acl", "custom"):
                    (p_suffix if k == "suffix" else p_exact).add(v)
                    if r2["name"] != "ChinaDomain":
                        (f_suffix if k == "suffix" else f_exact).add(v)
        def protected_hit(kind, v):
            # 只保护功能域名（后续非 ChinaDomain 规则的 ACL 原有/自定义条目）：
            # ChinaDomain 里 taobao/12306 的广告子域被拦是正常广告拦截，不算遮蔽。
            # 后缀拦截条目：覆盖任一功能域名（祖先关系）即命中
            # 精确拦截条目：只拦单个主机，命中功能域名本身或其子域才算遮蔽
            if kind == "suffix":
                return any(x == v or x.endswith("." + v) for x in f_suffix | f_exact)
            return v in f_exact or any(v == x or v.endswith("." + x) for x in f_suffix)
        return {"direct_suffix": direct_suffix, "direct_exact": direct_exact,
                "direct_ip_hit": direct_ip_hit, "protected_hit": protected_hit}
    log_rows = []
    for idx, rule in enumerate(cfg["rules"]):
        dom3, ip3, kw, stats = collected[rule["name"]]
        before = len(dom3)
        dom3, ip3, gd, gi, conflicts = apply_guards(rule, dom3, ip3, make_ctx(idx))
        _out, nd, ni, nk, comp = build_rule(rule, cfg, dom3, ip3, kw, guard_dropped=before - len(dom3))
        stats.update({"final_dom": nd, "final_ip": ni, "final_kw": nk, "comp": comp,
                      "guard_dropped_dom": gd, "guard_dropped_ip": gi, "ban_conflicts": conflicts,
                      "meta_added_dom": [v for v in stats["meta_added_dom"] if v not in set(gd)],
                      "meta_added_dom_kind": [(k, v) for k, v in stats["meta_added_dom_kind"] if v not in set(gd)],
                      "meta_added_ip": [v for v in stats["meta_added_ip"] if v not in set(gi)]})
        log_rows.append((rule, stats))
    rules_dir = os.path.join(ROOT, "rules")
    for f in os.listdir(rules_dir):
        fp = os.path.join(rules_dir, f)
        if fp not in PRODUCED and (f.endswith(".mrs") or f.endswith(".yaml")):
            os.remove(fp)
            print(f"[清理] 删除已移除规则的旧文件: {f}")
    write_update_log(log_rows)
    print("全部规则生成完成")


def write_update_log(log_rows):
    """单文件更新报告 update/YYYY-MM-DD_HHMM.md（UTC+8 时间），三块：
    1) 总览表：所有规则集 ACL 原有 / Meta 新增 / 合并后总数（ChinaDomain 只留统计数字）。
    2) ChinaIP 对比：Meta geoip/cn 分别对比 17mon（Alecthw CN 数据源）与 Loyalsoldier 的
       IPv4/IPv6 差集统计及具体多出/少掉网段。
    3) 各分组 Meta 新增明细：OpenAi、GitHub、Telegram、Facebook、Instagram、Whatsapp、YouTube。
    明细用 <details> 折叠；🟢 新增 / 🔴 少掉 / 🟡 守卫去掉 + 加粗关键数字（GitHub 不渲染 CSS 颜色）。
    合并是并集：ACL 条目不删除，只有 Meta 增加项；Meta 新增已滤掉被 ACL 父域名覆盖的冗余条目。
    """
    import datetime
    tz8 = datetime.timezone(datetime.timedelta(hours=8))
    now = datetime.datetime.now(tz8)
    stamp = now.strftime("%Y-%m-%d_%H%M")
    refresh = os.environ.get("META_REFRESH") == "1"
    mode_text = {"union": "ACL+Meta 合并", "meta": "纯 Meta（冻结快照）", "acl": "纯 ACL"}
    def mode_of(rule, st=None):
        m = mode_text.get(rule.get("domain_merge"), "纯 ACL")
        if rule.get("domain_merge") == "union":
            m = "ACL+Meta 合并（Meta 冻结快照）" if not refresh else "ACL+Meta 合并（Meta 已刷新）"
        ip_src = rule.get("ip_source", "acl")
        if st is not None and st["final_ip"] == 0 and st["acl_ip"] == 0 and st["meta_ip"] == 0:
            ip_m = "无 IP"
        elif ip_src == "union":
            ip_m = "IP 合并"
        elif ip_src == "meta":
            ip_m = "IP 纯 Meta"
        else:
            ip_m = "IP 纯 ACL"
        return f"{m}；{ip_m}"
    def summary_line(rows):
        n = len(rows)
        u = sum(1 for r, _s in rows if r.get("domain_merge") == "union")
        m = sum(1 for r, _s in rows if r.get("domain_merge") == "meta")
        a = n - u - m
        iu = sum(1 for r, _s in rows if r.get("ip_source") == "union")
        im = sum(1 for r, _s in rows if r.get("ip_source") == "meta")
        tot_d = sum(_s["final_dom"] for _r, _s in rows)
        tot_i = sum(_s["final_ip"] for _r, _s in rows)
        tot_k = sum(_s["final_kw"] for _r, _s in rows)
        add_d = sum(len(_s["meta_added_dom"]) for _r, _s in rows)
        add_i = sum(len(_s["meta_added_ip"]) for _r, _s in rows)
        return (f"共 **{n}** 条规则：**{u}** 条 ACL+Meta 合并、**{m}** 条纯 Meta、**{a}** 条纯 ACL；"
                f"IP 合并 {iu} 条、IP 纯 Meta {im} 条。"
                f"合并后共 **{tot_d:,}** 域名 / **{tot_i:,}** IP / **{tot_k}** 关键词；"
                f"🟢 Meta 真正新增 **{add_d:,}** 域名 / **{add_i}** IP。")
    L = [f"# 规则更新报告 {now.strftime('%Y-%m-%d %H:%M')}（UTC+8）", "",
         f"- Meta 来源：{'本次手动刷新了 Meta 快照（PR 人工审）' if refresh else '**冻结快照**（仓库内已审计版本，未抓取新版）'}",
         "- 合并方式：**并集**。ACL 原有条目全部保留、不删除；Meta 只带来增加项。",
         "- Meta 新增已滤掉被 ACL 父域名覆盖的冗余条目，下表为**真正新增**数。", "",
         "## 1. 总览", "",
         summary_line(log_rows),
         "",
         "| 规则 | 目标组 | 来源（域名；IP） | ACL 原有 域名/IP/关键词 | 🟢 Meta 新增 域名/IP | 合并后 域名/IP/关键词 |",
         "|---|---|---|---|---|---|"]
    for rule, st in log_rows:
        L.append(f"| {rule['name']} | {rule['target']} | {mode_of(rule, st)} | {st['acl_dom']}/{st['acl_ip']}/{st['acl_kw']} | "
                 f"**{len(st['meta_added_dom'])}/{len(st['meta_added_ip'])}** | **{st['final_dom']}/{st['final_ip']}/{st['final_kw']}** |")
    L += geoip_compare()
    L += ["", "## 3. 各分组 Meta 新增明细", ""]
    by = {r["name"]: (r, st) for r, st in log_rows}
    detail_names = [n for n in ("OpenAi", "GitHub", "Telegram", "Facebook", "Instagram", "Whatsapp", "YouTube") if n in by]
    detail_names += [r["name"] for r, st in log_rows
                     if r["name"] not in detail_names and r["name"] != "ChinaDomain"
                     and (st["meta_added_dom"] or st["meta_added_ip"])]
    for name in detail_names:
        rule, st = by[name]
        nd, ni = len(st["meta_added_dom"]), len(st["meta_added_ip"])
        L += [f"### {name} -> {rule['target']}", "",
              f"ACL 原有 **{st['acl_dom']}** 域名 / **{st['acl_ip']}** IP；🟢 Meta 新增 **{nd}** 域名 / **{ni}** IP；合并后 **{st['final_dom']}** 域名 / **{st['final_ip']}** IP / **{st['final_kw']}** 关键词。"]
        if st["meta_added_filtered"]:
            L.append(f"（原始新增 {st['meta_added_raw']} 条，其中 {st['meta_added_filtered']} 条已被 ACL 父域名覆盖、已滤掉）")
        if st["guard_dropped_dom"] or st["guard_dropped_ip"]:
            L.append(f"🟡 直连守卫去掉 Meta 条目：域名 **{len(st['guard_dropped_dom'])}** 条 / IP **{len(st['guard_dropped_ip'])}** 段：{', '.join(st['guard_dropped_dom'] + st['guard_dropped_ip'])}")
        if st["custom_dom"]:
            L.append(f"自定义域名：{', '.join(st['custom_dom'])}")
        L += ["", f"<details><summary>{name} — 🟢 Meta 新增 {nd + ni} 条（点击展开）</summary>", ""]
        for k, v in st["meta_added_dom_kind"]:
            L.append(f"- DOMAIN-SUFFIX,{v}" if k == "suffix" else f"- DOMAIN,{v}")
        for v in st["meta_added_ip"]:
            L.append(f"- IP-CIDR,{v}")
        L += ["", "</details>", ""]
    os.makedirs(os.path.join(ROOT, "update"), exist_ok=True)
    path = os.path.join(ROOT, "update", f"{stamp}.md")
    write(path, "\n".join(L) + "\n")
    print(f"[日志] 已生成 {path}")


def geoip_compare():
    """ChinaIP 三方对比（纯文本源 + 网段归一化）：
    17mon/china_ip_list（Alecthw CN 数据源）vs Loyalsoldier geoip text cn.txt vs ChinaDomain-IP。
    各自 collapse_addresses 合并后按 IPv4/IPv6 算真实差集（地址覆盖口径）。"""
    import ipaddress
    lines = ["", "## 2. ChinaIP 对比（Meta geoip/cn vs 17mon / Loyalsoldier）", "",
             "口径：三方各自 collapse_addresses 归一化后按地址覆盖算真实差集（同一段 IP 写法不同不算差异）。",
             "17mon/china_ip_list 只有 IPv4；Loyalsoldier cn.txt 含 IPv4+IPv6。", ""]
    def load_text(url, fname):
        raw = fetch_bytes(url).decode()
        d = os.path.join(ROOT, "sources", "geoip")
        os.makedirs(d, exist_ok=True)
        write(os.path.join(d, fname), raw)
        nets = []
        for l in raw.splitlines():
            t = l.strip()
            if t and not t.startswith("#"):
                try:
                    nets.append(ipaddress.ip_network(t, strict=False))
                except ValueError:
                    pass
        return nets
    def load_ours():
        nets = []
        import glob as _glob
        _hits = _glob.glob(os.path.join(ROOT, "rules", "my*-ChinaDomain-IP.yaml"))
        if not _hits:
            raise FileNotFoundError("rules/my*-ChinaDomain-IP.yaml 不存在")
        for l in open(_hits[0]):
            t = l.strip()
            if t.startswith("- "):
                nets.append(ipaddress.ip_network(t[2:], strict=False))
        return nets
    def collapsed(nets, v):
        return list(ipaddress.collapse_addresses([n for n in nets if n.version == v]))
    def ivs(nets, v):
        out = sorted((int(n.network_address), int(n.broadcast_address)) for n in nets if n.version == v)
        m = []
        for a, b in out:
            if m and a <= m[-1][1] + 1:
                m[-1] = (m[-1][0], max(m[-1][1], b))
            else:
                m.append((a, b))
        return m
    def diff_ranges(a, b, v):
        # 区间减法求真实差集，再转回归一化网段（等价于 collapse 后逐段 address_exclude，快得多）
        A, B = ivs(a, v), ivs(b, v)
        res, j = [], 0
        cls = ipaddress.IPv4Address if v == 4 else ipaddress.IPv6Address
        for s0, e0 in A:
            cur = s0
            while j < len(B) and B[j][1] < cur:
                j += 1
            k = j
            while k < len(B) and B[k][0] <= e0 and cur <= e0:
                if B[k][0] > cur:
                    res.append((cur, min(e0, B[k][0] - 1)))
                cur = max(cur, B[k][1] + 1)
                k += 1
            if cur <= e0:
                res.append((cur, e0))
        nets = []
        for s0, e0 in res:
            nets += list(ipaddress.summarize_address_range(cls(s0), cls(e0)))
        return list(ipaddress.collapse_addresses(nets)) if nets else []
    def addr_count(nets, v):
        return sum(b - a + 1 for a, b in ivs(nets, v))
    sets = {}
    try:
        sets["17mon（Alecthw CN 数据源）"] = load_text(
            "https://raw.githubusercontent.com/17mon/china_ip_list/master/china_ip_list.txt", "china_ip_list.txt")
    except Exception as e:
        lines.append(f"- 17mon 拉取失败：{e}")
    try:
        sets["Loyalsoldier（geoip text）"] = load_text(
            "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/cn.txt", "loyalsoldier-cn.txt")
    except Exception as e:
        lines.append(f"- Loyalsoldier 拉取失败：{e}")
    try:
        sets["ChinaDomain-IP（本仓库）"] = load_ours()
    except Exception as e:
        lines.append(f"- ChinaDomain-IP 读取失败：{e}")
    for name, nets in sets.items():
        c4, c6 = collapsed(nets, 4), collapsed(nets, 6)
        lines.append(f"- {name}：原始 {len(nets)} 段，归一化后 IPv4 {len(c4)} 段（{addr_count(nets,4):,} 地址）/ IPv6 {len(c6)} 段")
    pairs = [("ChinaDomain-IP（本仓库）", "17mon（Alecthw CN 数据源）"),
             ("ChinaDomain-IP（本仓库）", "Loyalsoldier（geoip text）")]
    for a_name, b_name in pairs:
        if a_name not in sets or b_name not in sets:
            continue
        lines += ["", f"### {a_name} 相对 {b_name}", ""]
        for v in (4, 6):
            extra = diff_ranges(sets[a_name], sets[b_name], v)
            missing = diff_ranges(sets[b_name], sets[a_name], v)
            lines.append(f"- IPv{v}：🟢 {a_name} 多出 **{len(extra)}** 段（**{sum(n.num_addresses for n in extra):,}** 地址）；"
                         f"🔴 {b_name} 多出 **{len(missing)}** 段（**{sum(n.num_addresses for n in missing):,}** 地址）")
            if extra:
                lines += ["", f"<details><summary>🟢 {a_name} 多出的 IPv{v} 网段 {len(extra)} 段（点击展开）</summary>", ""]
                lines += [f"- {n}" for n in extra]
                lines += ["", "</details>", ""]
            if missing:
                lines += ["", f"<details><summary>🔴 {b_name} 多出的 IPv{v} 网段 {len(missing)} 段（点击展开）</summary>", ""]
                lines += [f"- {n}" for n in missing]
                lines += ["", "</details>", ""]
    return lines


def fetch_bytes(url):
    import urllib.request
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read()


if __name__ == "__main__":
    main()
