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

def build_rule(rule, cfg):
    name = rule["name"]
    acl_dom, acl_ip, acl_kw, meta_dom, meta_ip = [], [], [], [], []
    if rule.get("acl_url"):
        text = fetch(rule["acl_url"])
        write(os.path.join(ROOT, "sources", "acl", rule["acl_src_file"]), text)
        acl_dom, acl_ip, acl_kw = parse_acl(text)
    gs_urls = rule.get("meta_geosite_urls") or ([rule["meta_geosite_url"]] if rule.get("meta_geosite_url") else [])
    gs_files = rule.get("meta_geosite_files") or ([rule["meta_geosite_file"]] if rule.get("meta_geosite_file") else [])
    for u, f in zip(gs_urls, gs_files):
        text = fetch(u)
        write(os.path.join(ROOT, "sources", "meta", f), text)
        meta_dom += parse_meta_domain(text)
    gi_urls = rule.get("meta_geoip_urls") or ([rule["meta_geoip_url"]] if rule.get("meta_geoip_url") else [])
    gi_files = rule.get("meta_geoip_files") or ([rule["meta_geoip_file"]] if rule.get("meta_geoip_file") else [])
    for u, f in zip(gi_urls, gi_files):
        text = fetch(u)
        write(os.path.join(ROOT, "sources", "meta", f), text)
        meta_ip += parse_meta_ip(text)

    exclude = set(rule.get("exclude_domains") or [])
    if rule.get("domain_merge") == "union":
        seen, dom = set(), []
        for item in meta_dom + acl_dom:  # Meta 顺序在前，ACL 独有追加
            if item[1] in exclude or item in seen:
                continue
            seen.add(item)
            dom.append(item)
    elif rule.get("domain_merge") == "meta":
        dom = [d for d in meta_dom if d[1] not in exclude]
    else:
        dom = [d for d in acl_dom if d[1] not in exclude]

    ip_src = rule.get("ip_source", "acl")
    if ip_src == "meta":
        ip = meta_ip
    elif ip_src == "union":
        ip = list(dict.fromkeys(meta_ip + acl_ip))
    else:
        ip = acl_ip
    kw_policy = rule.get("keyword_policy", "drop")
    if kw_policy == "extract":
        kw = acl_kw
    else:
        kw = []
        if acl_kw:
            print(f"[{name}] 关键词策略 drop：剥离 {len(acl_kw)} 条关键词")

    dom += [("suffix", d.lower()) for d in rule.get("custom_domains", [])]
    dom = list(dict.fromkeys(dom))
    ip = list(dict.fromkeys(ip))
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
    # 部件字母编码：D=Domain, I=IP, K=Keyword，按 D-I-K 顺序拼在 my 后
    # 字母个数 = 规则行数，字母本身 = 哪几个部件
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
        if old and len(dom) < old * 0.5:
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
        # 转 mrs 并回读校验条数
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
        write(path, "payload:\n" + "\n".join(header + classical_lines(dom, ip, acl_kw)) + "\n")
        outputs.append(path)
    print(f"[OK] {name}: 域名 {len(dom)} / IP {len(ip)} / 关键词 {len(kw)} -> {'mrs拆分' if use_mrs else 'classical yaml'}")
    return outputs

PRODUCED = set()

def main():
    import yaml
    with open(os.path.join(ROOT, "mapping.yaml"), encoding="utf-8") as f:
        cfg = yaml.safe_load(f)
    for rule in cfg["rules"]:
        build_rule(rule, cfg)
    rules_dir = os.path.join(ROOT, "rules")
    for f in os.listdir(rules_dir):
        fp = os.path.join(rules_dir, f)
        if fp not in PRODUCED and (f.endswith(".mrs") or f.endswith(".yaml")):
            os.remove(fp)
            print(f"[清理] 删除已移除规则的旧文件: {f}")
    print("全部规则生成完成")

if __name__ == "__main__":
    main()
