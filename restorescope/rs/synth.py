from __future__ import annotations

import json
import os
import random
from typing import Any

from .model import normalize_path  # noqa: F401  (确保路径规则集中可复用)


def generate_triplet(
    out_dir: str,
    *,
    scale: str = "medium",
    seed: int = 20261127,
    hardlinks: bool = True,
    group_cycles: bool = True,
    flaws: bool = True,
    inherit_breaks: bool = True,
) -> dict[str, str]:
    """在 out_dir 生成 before.json / after.json / policy.json，返回路径映射。"""

    rng = random.Random(seed)
    scale_params = {
        "small": dict(users=8, groups=4, dirs=12, files=30, hard=4),
        "medium": dict(users=40, groups=12, dirs=80, files=400, hard=24),
        # large：约 20 万对象 / 20 万+ 目录项，贴合“对象数十万”的审计规模
        "large": dict(users=500, groups=60, dirs=20000, files=200000, hard=2000),
    }
    p = scale_params[scale]
    n_users, n_groups = p["users"], p["groups"]
    n_dirs, n_files, n_hard = p["dirs"], p["files"], p["hard"]

    users = [f"u{i:04d}" for i in range(n_users)]
    groups = [f"g{i:03d}" for i in range(n_groups)]

    # ---- 组嵌套：DAG，可选注入环 ----------------------------------------
    group_parents: dict[str, list[str]] = {g: [] for g in groups}
    for i, g in enumerate(groups):
        if i > 0:
            # 每个组挂到 1~2 个更早创建的组下，天然无环
            k = rng.randint(1, min(2, i))
            group_parents[g] = rng.sample(groups[:i], k)
    cycle_notes: list[str] = []
    if group_cycles and n_groups >= 4:
        # 故意让 g000 反向引用 g003，形成 g000 -> g003 -> ... -> g000 的环
        group_parents[groups[0]].append(groups[3])
        cycle_notes.append(f"{groups[0]} <-> {groups[3]}")

    # 专用“恢复曝光组”：独立的叶子组，仅少数用户加入，
    # 让敏感对象的新增曝光规模可控、语义清晰，而不是对全员开放
    restore_group = "g_restore"
    group_parents[restore_group] = []
    groups_all = groups + [restore_group]

    user_groups: dict[str, list[str]] = {}
    # 至少保证少量用户进入恢复曝光组，避免小样本下该组为空导致零曝光
    n_restore = max(2, int(round(len(users) * 0.05)))
    restore_members = set(rng.sample(users[1:], min(n_restore, len(users) - 1)))
    for i, u in enumerate(users):
        membership = rng.sample(groups, rng.randint(1, min(3, n_groups)))
        if u in restore_members:
            membership.append(restore_group)
        user_groups[u] = membership
    operator = users[0]

    # ---- 目录树 ----------------------------------------------------------
    dir_paths = ["root"]
    for d in range(1, n_dirs):
        parent = rng.choice(dir_paths)
        dir_paths.append(f"{parent}/d{d:05d}")
    # 对象与目录项一一对应
    objects: list[dict[str, str]] = [
        {"id": f"obj_dir_{d:05d}", "type": "directory"} for d in range(n_dirs)
    ]
    entries: list[dict[str, Any]] = [
        {"id": f"e_dir_{d:05d}", "path": dir_paths[d],
         "object_id": f"obj_dir_{d:05d}"}
        for d in range(n_dirs)
    ]
    # 文件对象 + 主目录项
    main_entry_by_oid: dict[str, dict[str, Any]] = {}
    for f in range(n_files):
        oid = f"obj_file_{f:06d}"
        parent = rng.choice(dir_paths)
        path = f"{parent}/f{f:06d}.dat"
        entry = {"id": f"e_file_{f:06d}", "path": path, "object_id": oid}
        objects.append({"id": oid, "type": "file"})
        entries.append(entry)
        main_entry_by_oid[oid] = entry

    # ---- 硬链接（同一对象多条目录项 = 路径别名） ---------------------------
    hardlink_notes: list[str] = []
    if hardlinks and n_hard > 0:
        file_objs = [o["id"] for o in objects if o["type"] == "file"]
        for h in range(min(n_hard, len(file_objs))):
            oid = file_objs[rng.randrange(len(file_objs))]
            parent = rng.choice(dir_paths)
            alias = f"{parent}/alias_{h:05d}"
            entries.append({"id": f"e_alias_{h:05d}", "path": alias, "object_id": oid})
            hardlink_notes.append(f"{oid} -> {alias}")

    # ---- 继承边界 --------------------------------------------------------
    break_notes: list[str] = []
    entry_by_path = {e["path"]: e for e in entries}
    if inherit_breaks and n_dirs >= 5:
        for bp in rng.sample(dir_paths[1:], min(3, n_dirs - 1)):
            target = entry_by_path.get(bp)
            if target is not None:
                target["inherit_break"] = True
                break_notes.append(bp)

    # ---- 敏感对象与业务对象 ----------------------------------------------
    file_objs = [o["id"] for o in objects if o["type"] == "file"]
    rng.shuffle(file_objs)
    n_sens = max(4, n_files // 50)
    n_biz = max(4, n_files // 40)
    sensitive = file_objs[:n_sens]
    business = file_objs[n_sens:n_sens + n_biz]

    # ---- 规则生成 --------------------------------------------------------
    # 基础遍历权：根对基础组、恢复曝光组和恢复操作员都放行
    # （曝光组不嵌套基础组，需显式授权；操作员必须能遍历到业务对象以满足基线保留）
    base_path_rules: list[dict[str, str]] = [
        {"id": "pr_root_all_allow", "path": "root", "principal": groups[0],
         "effect": "allow", "kind": "traverse"},
        {"id": "pr_root_restore_allow", "path": "root", "principal": restore_group,
         "effect": "allow", "kind": "traverse"},
        {"id": "pr_root_operator_allow", "path": "root", "principal": operator,
         "effect": "allow", "kind": "traverse"},
    ]
    for dp in rng.sample(dir_paths, min(n_dirs // 3, len(dir_paths))):
        base_path_rules.append({
            "id": f"pr_{dp.replace('/', '_')}_allow",
            "path": dp,
            "principal": rng.choice(groups),
            "effect": "allow",
            "kind": "traverse",
        })
    # 恢复操作员对每个目录都有遍历权：保证任意业务对象至少存在一条基线可读路径，
    # 把“业务保留”约束变成真实可检验的不变量而非必然冲突
    for dp in dir_paths:
        base_path_rules.append({
            "id": f"pr_op_{dp.replace('/', '_')}_allow",
            "path": dp,
            "principal": operator,
            "effect": "allow",
            "kind": "traverse",
        })
    # 对象层：业务对象给操作员 allow；敏感对象对曝光组常驻 allow，
    # BEFORE 的阻断统一加在路径层或用对象层 deny 覆盖，AFTER 撤销阻断即形成曝光
    object_rules: list[dict[str, str]] = []
    for oid in business:
        object_rules.append({
            "id": f"or_biz_{oid}_op_allow", "object_id": oid,
            "principal": operator, "effect": "allow",
        })
    for oid in sensitive:
        object_rules.append({
            "id": f"or_sens_{oid}_restore_allow", "object_id": oid,
            "principal": restore_group, "effect": "allow",
        })

    # ---- BEFORE：在敏感对象的路径上布置 deny（部分用路径层，部分用对象层） --
    before_path_rules = [dict(r) for r in base_path_rules]
    before_object_rules = [dict(r) for r in object_rules]
    exposure_plan: list[dict[str, str]] = []
    for idx, oid in enumerate(sensitive):
        # O(1) 取该对象的主目录项
        main_entry = main_entry_by_oid[oid]
        path = main_entry["path"]
        victim_dir = path.rsplit("/", 1)[0]
        if idx % 2 == 0:
            rid = f"pr_pre_deny_{idx:03d}"
            before_path_rules.append({
                "id": rid, "path": victim_dir,
                "principal": restore_group, "effect": "deny", "kind": "traverse",
            })
            exposure_plan.append({"oid": oid, "entry_id": main_entry["id"],
                                  "path": path, "layer": "path",
                                  "pre_rule": rid, "dir": victim_dir})
        else:
            rid = f"or_pre_deny_{idx:03d}"
            before_object_rules.append({
                "id": rid, "object_id": oid,
                "principal": restore_group, "effect": "deny",
            })
            exposure_plan.append({"oid": oid, "entry_id": main_entry["id"],
                                  "path": path, "layer": "object",
                                  "pre_rule": rid, "dir": path.rsplit("/", 1)[0]})

    # ---- AFTER：恢复带回 allow 规则，撤销前置 deny，形成新增曝光 -----------
    after_path_rules = [dict(r) for r in base_path_rules]
    after_object_rules = [dict(r) for r in object_rules]
    candidates: list[dict[str, Any]] = []
    for idx, plan in enumerate(exposure_plan):
        allow_rid = f"r_restore_allow_{idx:03d}"
        if plan["layer"] == "path":
            after_path_rules.append({
                "id": allow_rid, "path": plan["dir"],
                "principal": restore_group, "effect": "allow", "kind": "traverse",
            })
            candidates.append({
                "id": f"c_deny_path_{idx:03d}", "action": "add_path_rule",
                "cost": rng.randint(1, 9), "path": plan["dir"],
                "principal": restore_group, "effect": "deny",
                "rule_id": f"rc_deny_path_{idx:03d}",
            })
        else:
            after_object_rules.append({
                "id": allow_rid, "object_id": plan["oid"],
                "principal": restore_group, "effect": "allow",
            })
            candidates.append({
                "id": f"c_deny_obj_{idx:03d}", "action": "add_object_rule",
                "cost": rng.randint(1, 9), "object_id": plan["oid"],
                "principal": restore_group, "effect": "deny",
                "rule_id": f"rc_deny_obj_{idx:03d}",
            })
        # 同曝光的第二种堵法：移除恢复带回的 allow
        candidates.append({
            "id": f"c_remove_allow_{idx:03d}",
            "action": "remove_path_rule" if plan["layer"] == "path"
                      else "remove_object_rule",
            "cost": rng.randint(1, 9), "rule_id": allow_rid,
        })
    # 候选上限 16：超出时只保留前 16 个（覆盖前 8 个曝光）
    candidates = candidates[:16]

    # ---- 注入清单缺陷（仅 AFTER，便于测试诊断） ----------------------------
    flaw_notes: list[str] = []
    after_entries = [dict(e) for e in entries]
    if flaws:
        # 缺父级目录项
        after_entries.append({
            "id": "e_orphan_1", "path": "root/missing_parent/orphan.dat",
            "object_id": file_objs[0],
        })
        flaw_notes.append("entry_missing_parent: e_orphan_1")
        # 对象类型冲突：把文件对象挂为另一个目录项的父目录
        if len(file_objs) > 1:
            after_entries.append({
                "id": "e_conflict_dir", "path": file_objs[1].replace("obj_file_", "cfldir_"),
                "object_id": file_objs[1],
            })
            after_entries.append({
                "id": "e_conflict_child",
                "path": file_objs[1].replace("obj_file_", "cfldir_") + "/child.dat",
                "object_id": file_objs[2],
            })
            flaw_notes.append("object_type_conflict: e_conflict_dir")

    common_users = [{"id": u, "groups": user_groups[u]} for u in users]
    common_groups = [{"id": g, "parents": group_parents[g]} for g in groups_all]

    before = {
        "manifest_id": f"synth-{scale}-before",
        "users": common_users,
        "groups": common_groups,
        "objects": objects,
        "entries": [dict(e) for e in entries],
        "path_rules": before_path_rules,
        "object_rules": before_object_rules,
        "sensitive_objects": sensitive,
        "business_objects": business,
    }
    after = {
        "manifest_id": f"synth-{scale}-after",
        "users": common_users,
        "groups": common_groups,
        "objects": objects,
        "entries": after_entries,
        "path_rules": after_path_rules,
        "object_rules": after_object_rules,
        "sensitive_objects": sensitive,
        "business_objects": business,
    }
    policy = {
        "policy_id": f"synth-{scale}-policy",
        "operator": operator,
        "sensitive_objects": sensitive,
        "business_objects": business,
        "candidates": candidates,
    }

    os.makedirs(out_dir, exist_ok=True)
    paths: dict[str, str] = {}
    for name, payload in (("before.json", before), ("after.json", after),
                          ("policy.json", policy)):
        fp = os.path.join(out_dir, name)
        with open(fp, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
        paths[name] = fp

    meta = {
        "scale": scale,
        "seed": seed,
        "counts": {
            "users": n_users,
            "groups": len(groups_all),
            "base_groups": n_groups,
            "restore_group": restore_group,
            "objects": len(objects),
            "entries_before": len(entries), "entries_after": len(after_entries),
            "sensitive": len(sensitive), "business": len(business),
            "candidates": len(candidates),
        },
        "group_cycles": cycle_notes,
        "hardlinks": hardlink_notes[:20],
        "inherit_breaks": break_notes,
        "flaws": flaw_notes,
        "exposure_plan": exposure_plan[:20],
    }
    with open(os.path.join(out_dir, "synth_meta.json"), "w", encoding="utf-8") as fh:
        json.dump(meta, fh, ensure_ascii=False, indent=2)
    paths["meta"] = os.path.join(out_dir, "synth_meta.json")
    return paths

