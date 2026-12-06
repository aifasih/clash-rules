#!/usr/bin/env python3
"""生成后审计：查到错误退出码非零（workflow 不提交），等人工拍板。
1) 拦截冲突：广告规则条目覆盖后续功能域名 —— 只报告不自动删（广告拦截本就要
   截杀大站广告子域）；未审定的冲突报错，人工用 ban_keep（保留拦截）或
   exclude_domains（放行，如 sentry.io）拍板后才放行。
2) 直连守卫：代理规则里混入属原直连范围的 Meta 新增独立域名/IP（build.py 已自动删，
   本脚本复核）；父级后缀截胡（代理规则的 +.bing.com 覆盖直连子域）删不掉，
   截胡 ACL 原直连条目的报错、截胡生成 ChinaDomain 条目的警告，
   人工决定接受走代理（写入 direct_accept）还是加直连规则。
"""
import glob, ipaddress, os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DIRECT_TARGETS = {"🎯 全球直连", "🎥 国内媒体"}
REJECT_TARGET = "🛑 广告拦截"
CATCHALL_RULES = {"ProxyGFWlist", "Google"}

def load_domains(name):
    suffix, exact = set(), set()
    for f in glob.glob(os.path.join(ROOT, "rules", f"my*-{name}.yaml")):
        if f.endswith("-IP.yaml") or f.endswith("-Keyword.yaml"):
            continue
        for l in open(f, encoding="utf-8"):
            s = l.strip()
            if s.startswith("- '") and s.endswith("'"):
                v = s[3:-1]
                (suffix if v.startswith("+.") else exact).add(v[2:] if v.startswith("+.") else v)
    return suffix, exact

def load_ips(name):
    nets = []
    for f in glob.glob(os.path.join(ROOT, "rules", f"my*-{name}-IP.yaml")):
        for l in open(f, encoding="utf-8"):
            s = l.strip()
            if s.startswith("- "):
                try:
                    nets.append(ipaddress.ip_network(s[2:].strip(), strict=False))
                except ValueError:
                    pass
    return nets

def load_keywords(name):
    kws = []
    for f in glob.glob(os.path.join(ROOT, "rules", f"my*-{name}-Keyword.yaml")):
        for l in open(f, encoding="utf-8"):
            s = l.strip()
            if s.startswith("- DOMAIN-KEYWORD,"):
                kws.append(s.split(",", 1)[1].strip())
    return kws

def acl_domains(rule):
    suffix, exact = set(), set()
    if not rule.get("acl_src_file"):
        return suffix, exact
    p = os.path.join(ROOT, "sources", "acl", rule["acl_src_file"])
    if not os.path.exists(p):
        return suffix, exact
    for l in open(p, encoding="utf-8"):
        s = l.strip()
        if s.startswith("- DOMAIN-SUFFIX,"):
            suffix.add(s.split(",", 1)[1].strip().lower())
        elif s.startswith("- DOMAIN,"):
            exact.add(s.split(",", 1)[1].strip().lower())
    return suffix, exact

def covered(v, suffix_set, exact_set):
    parts = v.split(".")
    return any(".".join(parts[i:]) in suffix_set for i in range(len(parts))) or v in exact_set

def main():
    import yaml
    with open(os.path.join(ROOT, "mapping.yaml"), encoding="utf-8") as f:
        cfg = yaml.safe_load(f)
    rules = cfg["rules"]
    errors, warnings = [], []
    # 直连集：原配置直连范围 = ACL ChinaDomain + ACL LocalAreaNetwork 原有条目
    d_suffix, d_exact, d_nets = set(), set(), []
    by_name = {r["name"]: r for r in rules}
    for dn in ("ChinaDomain", "LocalAreaNetwork"):
        s, e = acl_domains(by_name[dn])
        d_suffix |= s; d_exact |= e
    for dn in ("ChinaDomain", "LocalAreaNetwork"):
        # IP 直连范围用生成文件近似（ACL 原有 IP 已被合并覆盖）
        d_nets += load_ips(dn)
    for idx, rule in enumerate(rules):
        name, target = rule["name"], rule["target"]
        suffix, exact = load_domains(name)
        a_suffix, a_exact = acl_domains(rule)
        if target == REJECT_TARGET:
            keep = set(rule.get("ban_keep") or [])
            # 后续受保护集：功能域名（不含 ChinaDomain 大列表，拦其广告子域是正常拦截）
            p_suffix, p_exact = set(), set()
            c_suffix, c_exact = set(), set()
            for r2 in rules[idx + 1:]:
                if r2["name"] in CATCHALL_RULES or r2["target"] == REJECT_TARGET:
                    continue
                s2, e2 = acl_domains(r2)
                if r2["name"] == "ChinaDomain":
                    c_suffix |= s2; c_exact |= e2
                    continue
                p_suffix |= s2; p_exact |= e2
                for d in r2.get("custom_domains", []):
                    p_suffix.add(d.lower())
            def kept(v):
                return any(v == k or v.endswith("." + k) for k in keep)
            for v in sorted(suffix):
                if kept(v):
                    continue
                hits = [x for x in p_suffix | p_exact if x == v or x.endswith("." + v)]
                meta_added = v not in a_suffix
                if hits and meta_added:
                    errors.append(f"[拦截遮蔽] {name} 的 +.{v} 覆盖后续功能域名: {sorted(hits)[:5]}")
                elif hits:
                    warnings.append(f"[拦截遮蔽-原有] {name} 的 +.{v} 覆盖后续功能域名(ACL原有): {sorted(hits)[:5]}")
            for v in sorted(exact):
                if kept(v):
                    continue
                if covered(v, p_suffix, p_exact) and v not in a_exact:
                    errors.append(f"[拦截遮蔽] {name} 的 {v} 是后续规则的功能域名")
                elif covered(v, c_suffix, c_exact) and v not in a_exact:
                    warnings.append(f"[拦截ChinaDomain子域] {name} 的 {v} 属 ChinaDomain 范围(广告/日志子域,正常拦截)")
            for k in load_keywords(name):
                hits = [x for x in p_suffix | p_exact if k in x]
                if hits:
                    warnings.append(f"[拦截关键词] {name} 关键词 {k} 命中后续域名: {sorted(hits)[:5]}")
            continue
        if target in DIRECT_TARGETS:
            continue
        # 直连守卫
        for v in sorted(suffix | exact):
            if covered(v, d_suffix, d_exact):
                if v in a_suffix or v in a_exact:
                    warnings.append(f"[直连范围-原有] {name} 的 {v} 属直连范围(ACL原有,保持原行为)")
                else:
                    errors.append(f"[直连守卫] {name} 的 {v} 属 ChinaDomain 直连范围,应去掉")
        acl_nets = set()
        if rule.get("acl_src_file"):
            pp = os.path.join(ROOT, "sources", "acl", rule["acl_src_file"])
            if os.path.exists(pp):
                for l in open(pp, encoding="utf-8"):
                    ss = l.strip()
                    if ss.startswith("- IP-CIDR"):
                        try:
                            acl_nets.add(ipaddress.ip_network(ss.split(",")[1].strip(), strict=False))
                        except ValueError:
                            pass
        for n in load_ips(name):
            if any(n.subnet_of(x) for x in d_nets if x.version == n.version):
                if any(n.subnet_of(x) for x in acl_nets if x.version == n.version):
                    continue  # ACL 原有 IP，保持原行为，不报
                errors.append(f"[直连IP守卫] {name} 的 {n} 属直连 IP 范围且非 ACL 原有,应去掉")
    # 父级后缀截胡：代理规则后缀条目覆盖直连条目（独立条目守卫删不掉的那类）
    gen_s, gen_e = load_domains("ChinaDomain")
    for rule in rules:
        if rule["target"] in DIRECT_TARGETS or rule["target"] == REJECT_TARGET:
            continue
        accept = set(rule.get("direct_accept") or [])
        suffix, _e = load_domains(rule["name"])
        for v in sorted(suffix):
            if v in accept:
                continue
            hits_acl = [x for x in d_suffix | d_exact if x.endswith("." + v)]
            hits_gen = [x for x in gen_s | gen_e if x.endswith("." + v)]
            if hits_acl:
                errors.append(f"[父级截胡] {rule['name']} 的 +.{v} 覆盖原直连条目: {sorted(hits_acl)[:5]}（接受走代理请写入 direct_accept）")
            elif hits_gen:
                warnings.append(f"[父级截胡-待定] {rule['name']} 的 +.{v} 覆盖 ChinaDomain 条目: {sorted(hits_gen)[:5]}（接受走代理或加直连规则）")
        # IP 父级范围部分重叠
        for n in load_ips(rule["name"]):
            for x in d_nets:
                if n.version == x.version and n.overlaps(x) and not n.subnet_of(x):
                    warnings.append(f"[IP范围重叠] {rule['name']} 的 {n} 与直连范围 {x} 部分重叠")
                    break
    for w in warnings:
        print("WARN", w)
    for e in errors:
        print("ERROR", e)
    if errors:
        print(f"检查未通过: {len(errors)} 个错误, {len(warnings)} 个警告")
        sys.exit(1)
    print(f"检查通过: 0 个错误, {len(warnings)} 个警告")

if __name__ == "__main__":
    main()
