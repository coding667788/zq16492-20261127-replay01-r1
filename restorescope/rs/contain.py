from __future__ import annotations

from .compare import _shortest, compare_manifests
from .evaluator import Evaluation
from .policy import Candidate, Policy


# ---------------------------------------------------------------------------
# 候选变更的增量影响建模（只允许收紧：加 deny / 删 allow）
#
# 不做整清单深拷贝与全量重求：每条候选只改变一个目录子树或一个对象的位掩码，
# 直接在基线 Evaluation 的累积掩码上计算增量，单候选成本与受影响条目数成正比。
# ---------------------------------------------------------------------------

class PatchEffect:
    """一条候选对 AFTER 基线的收紧效果。"""

    def __init__(self, cand: Candidate, after: Evaluation):
        self.cand = cand
        px = after.px
        self.subject_mask = px.bit_of.get(cand.principal, 0) if cand.principal else 0
        self.affected_nodes: set[str] = set()
        self.affected_objects: set[str] = set()
        self.rule_mask = 0
        self.rule_path = ""

        if cand.action == "add_path_rule":
            # 在 cand.path 有效子树（继承边界会隔断远端规则）的路径层叠加 deny 位
            self.affected_nodes = _effective_affected(after, cand.path)
            self.kind = "path_deny"
        elif cand.action == "remove_path_rule":
            target = next((r for r in after.man.path_rules
                           if r.rule_id == cand.rule_id), None)
            self.kind = "path_allow_removed"
            self.rule_mask = px.bit_of.get(target.principal, 0) if target else 0
            self.rule_path = target.path if target else ""
            self.affected_nodes = _effective_affected(after, self.rule_path)
        elif cand.action == "add_object_rule":
            self.kind = "object_deny"
            self.affected_objects = {cand.object_id}
        else:  # remove_object_rule
            target = next((r for r in after.man.object_rules
                           if r.rule_id == cand.rule_id), None)
            self.kind = "object_allow_removed"
            self.rule_mask = px.bit_of.get(target.principal, 0) if target else 0
            # remove 类候选不带 object_id 字段，以被删规则实际指向的对象为准
            self.affected_objects = {target.object_id} if target else set()


def _subtree_paths(after: Evaluation, root_path: str) -> set[str]:
    """目录 root_path 自身及其全部后代目录的路径集合（忽略继承边界的物理子树）。"""

    children = after.children_by_path
    out: set[str] = set()
    if root_path not in after.node_by_path:
        return out
    stack = [root_path]
    while stack:
        p = stack.pop()
        if p in out:
            continue
        out.add(p)
        stack.extend(children.get(p, ()))
    return out


def _effective_affected(after: Evaluation, root_path: str) -> set[str]:
    """物理子树中真正继承 root_path 处规则的节点，单次 BFS 完成。

    某节点显式关闭继承时，其累积掩码从自身规则重新开始：root_path 的规则
    对该节点自身及其整棵子树都不再适用，故该节点不入集且停止向下扩展。
    root_path 自身的 inherit_break 不影响它自己挂载的规则，故始终纳入。
    """

    root_node = after.node_by_path.get(root_path)
    if root_node is None:
        return set()
    children = after.children_by_path
    out: set[str] = {root_path}
    stack = list(children.get(root_path, ()))
    while stack:
        p = stack.pop()
        if p in out:
            continue
        node = after.node_by_path.get(p)
        if node is None or node.inherit_break:
            continue  # 边界节点：祖先规则对其自身与子孙均失效
        out.add(p)
        stack.extend(children.get(p, ()))
    return out


def _principal_readable_baseline(ev: Evaluation, principal: str, eid: str) -> bool:
    entry_eval = ev.entry_evals.get(eid)
    if entry_eval is None:
        return False
    mask = ev.px.mask_for(principal) if principal in ev.px.bit_of else 0
    path_ok = (mask & entry_eval.path_deny) == 0 and (mask & entry_eval.path_allow) != 0
    oa = ev.obj_allow.get(entry_eval.object_id, 0)
    od = ev.obj_deny.get(entry_eval.object_id, 0)
    obj_ok = (mask & od) == 0 and (mask & oa) != 0
    return path_ok and obj_ok


def patched_readable(effect: PatchEffect, after: Evaluation,
                     principal: str, eid: str) -> bool:
    """应用单条候选后，principal 是否仍能经目录项 eid 读到对象。"""

    if not _principal_readable_baseline(after, principal, eid):
        return False
    entry_eval = after.entry_evals[eid]
    mask = after.px.mask_for(principal) if principal in after.px.bit_of else 0
    c = effect.cand

    if c.action in ("add_path_rule", "remove_path_rule"):
        node_path = entry_eval.node.path
        if node_path not in effect.affected_nodes:
            return True  # 路径不在受影响子树内，基线可读则仍可读
        if c.action == "add_path_rule":
            # 叠加 deny：命中主体即被堵
            return (mask & effect.subject_mask) == 0
        # 移除 allow：从该节点累积允许中扣除规则位后仍需有允许
        node = entry_eval.node
        new_allow = node.cum_allow & ~effect.rule_mask
        return (mask & node.cum_deny) == 0 and (mask & new_allow) != 0

    # 对象层
    if entry_eval.object_id not in effect.affected_objects:
        return True
    if c.action == "add_object_rule":
        return (mask & effect.subject_mask) == 0
    new_allow = after.obj_allow.get(entry_eval.object_id, 0) & ~effect.rule_mask
    return (mask & after.obj_deny.get(entry_eval.object_id, 0)) == 0 and (mask & new_allow) != 0


def blocked_principals_by_entry(effect: PatchEffect,
                                after: Evaluation) -> dict[str, int]:
    """单候选一次扫描，返回 eid -> 被堵用户的位掩码（用户位，非组位）。

    严格按评估器的同构判定：对每个不同的用户有效主体掩码 um，
    候选后该层放行当且仅当 (um & 新 deny)==0 且 (um & 新 allow)!=0。
    用户按有效掩码分组，分组数远小于用户总数，避免逐用户重复。
    """

    c = effect.cand
    # 用户位掩码：只取用户主体对应的位，便于结果按用户索引
    user_bit = {uid: after.px.bit_of[uid] for uid in after.user_masks}
    out: dict[str, int] = {}

    def blocked_users(deny: int, new_allow: int) -> int:
        m = 0
        for uid, um in after.user_masks.items():
            if not ((um & deny) == 0 and (um & new_allow) != 0):
                m |= user_bit[uid]
        return m

    if c.action in ("add_path_rule", "remove_path_rule"):
        for eid, ev in after.entry_evals.items():
            node = ev.node
            if node.path not in effect.affected_nodes:
                continue
            if c.action == "add_path_rule":
                deny = node.cum_deny | effect.subject_mask
                new_allow = node.cum_allow
            else:
                deny = node.cum_deny
                new_allow = node.cum_allow & ~effect.rule_mask
            out[eid] = blocked_users(deny, new_allow)
        return out

    for eid, ev in after.entry_evals.items():
        if ev.object_id not in effect.affected_objects:
            continue
        oa = after.obj_allow.get(ev.object_id, 0)
        od = after.obj_deny.get(ev.object_id, 0)
        if c.action == "add_object_rule":
            deny = od | effect.subject_mask
            new_allow = oa
        else:
            deny = od
            new_allow = oa & ~effect.rule_mask
        out[eid] = blocked_users(deny, new_allow)
    return out


def _retention_feasible(retention: dict[str, list[int]], s: int) -> bool:
    """掩码 s 下，每个业务对象是否至少有一条路径不被触及。"""

    for sigs in retention.values():
        if sigs and not any((sig & s) == 0 for sig in sigs):
            return False
    return True


# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------

def contain_exposure(before: Evaluation, after: Evaluation, policy: Policy) -> dict:
    base = {
        "tool": "restorescope contain",
        "before_manifest": before.man.manifest_id,
        "after_manifest": after.man.manifest_id,
        "policy_id": policy.policy_id,
        "diagnostics": [d.to_dict() for d in
                        (before.diagnostics + after.diagnostics + policy.diagnostics)],
    }
    cands = policy.candidates
    n = len(cands)

    # ---- 阶段 0：基线冲突 -------------------------------------------------
    if policy.operator not in after.px.bit_of:
        return {**base, "status": "no_solution", "reason": "baseline_conflict",
                "detail": ["恢复操作员 operator 在 AFTER 清单中不是已知主体: "
                           f"{policy.operator or '<空>'}"]}
    op = policy.operator
    baseline_unreadable = sorted(
        oid for oid in policy.business
        if oid in after.man.objects and not any(
            _principal_readable_baseline(after, op, ev.entry.entry_id)
            for ev in after.entries_by_object.get(oid, [])
        )
    )
    if baseline_unreadable:
        return {**base, "status": "no_solution", "reason": "baseline_conflict",
                "detail": ["以下业务对象在恢复后基线下操作员已无任何可读路径: "
                           + ", ".join(baseline_unreadable)]}

    # ---- 阶段 1：曝光对（复用 compare 的判定，保证口径一致） ---------------
    cmp_report = compare_manifests(before, after, policy)
    pairs = [(d["user_id"], d["object_id"]) for d in cmp_report["new_exposures"]]

    # 每条候选的增量收紧效果（复用基线掩码，不做整清单重求）
    effects = [PatchEffect(c, after) for c in cands]
    # 每候选一次扫描：eid -> 被堵主体位掩码（与用户数解耦）
    block_maps = [blocked_principals_by_entry(eff, after) for eff in effects]
    op_mask = after.px.mask_for(op) if op in after.px.bit_of else 0

    # 业务保留事实：操作员在基线下可读的每条业务对象路径，
    # 以及每条路径会被哪些候选堵掉（eid -> 候选位掩码）
    business_entries: dict[str, list[str]] = {}
    eid_kill: dict[str, int] = {}
    for oid in sorted(policy.business):
        if oid not in after.man.objects:
            continue
        eids = [
            ev.entry.entry_id for ev in after.entries_by_object.get(oid, [])
            if _principal_readable_baseline(after, op, ev.entry.entry_id)
        ]
        business_entries[oid] = eids
        for eid in eids:
            sig = 0
            for k in range(n):
                if op_mask & block_maps[k].get(eid, 0):
                    sig |= 1 << k
            eid_kill[eid] = sig

    # 业务保留签名：0 = 恒通路径，无需参与约束；其余按签名去重
    retention: dict[str, list[int]] = {}
    for oid, eids in business_entries.items():
        retention[oid] = sorted({eid_kill[eid] for eid in eids if eid_kill[eid] != 0})

    if not pairs:
        return {**base, "status": "optimal", "solution": [],
                "total_cost": 0, "change_count": 0,
                "retained_paths": _retained_paths(after, op, policy, 0, eid_kill)}

    # 每个曝光对在 AFTER 基线下可读的目录项及该用户的主体掩码
    pair_entries: list[list[str]] = []
    pair_masks: list[int] = []
    for uid, oid in pairs:
        pair_entries.append([ev.entry.entry_id for ev in after.all_readable_paths(uid, oid)])
        pair_masks.append(after.px.mask_for(uid) if uid in after.px.bit_of else 0)

    # 用户掩码种类远少于曝光对数；先按掩码求每个候选堵死的 eid 集合，
    # pair_kill 退化为集合包含判定，避免 候选×对数×路径 的掩码运算
    distinct_masks = set(pair_masks)
    blocked_sets: dict[int, list[set[str]]] = {}
    for pm in distinct_masks:
        per_cand: list[set[str]] = []
        for k in range(n):
            bmap = block_maps[k]
            per_cand.append({eid for eid, bpm in bmap.items() if pm & bpm})
        blocked_sets[pm] = per_cand

    # pair_kill[k]：第 k 个候选能堵死的曝光对位（全部可读路径都被堵）；
    # 同时反推每对的可堵签名 pair_sigs[p]，单趟完成避免二次 O(候选×对数)
    pair_kill = [0] * n
    pair_sigs = [0] * len(pairs)
    for p in range(len(pairs)):
        eids = pair_entries[p]
        if not eids:
            continue
        eset = set(eids)
        for k, blocked in enumerate(blocked_sets[pair_masks[p]]):
            if eset <= blocked:
                pair_kill[k] |= 1 << p
                pair_sigs[p] |= 1 << k

    full_mask = (1 << n) - 1

    # 无解分类 1：即使应用全部候选，仍有曝光对无法堵死 => 候选不足
    uncoverable = [
        {"user_id": pairs[p][0], "object_id": pairs[p][1]}
        for p, sig in enumerate(pair_sigs) if sig == 0
    ]
    if uncoverable:
        sample = "; ".join(f"{d['user_id']}@{d['object_id']}"
                           for d in uncoverable[:20])
        more = len(uncoverable) - 20
        detail = (f"候选变更无法堵死新增曝光，共 {len(uncoverable)} 个用户-对象对"
                  f"（敏感对象 {len({d['object_id'] for d in uncoverable})} 个）。示例: {sample}")
        if more > 0:
            detail += f"；另有 {more} 对省略"
        return {**base, "status": "no_solution", "reason": "insufficient_candidates",
                "uncoverable_count": len(uncoverable),
                "uncoverable_sample": uncoverable[:20],
                "detail": [detail]}

    memo: dict[tuple, bool] = {}

    def coverage_ok(s: int) -> bool:
        return all((sig & s) != 0 for sig in pair_sigs)

    def retention_ok(s: int) -> bool:
        for oid, sigs in retention.items():
            key = (oid, tuple(sigs), s)
            cached = memo.get(key)
            if cached is None:
                # 至少一条路径不被 S 触及（恒通路径已被剔除，sigs 为空即全部恒通）
                cached = (not sigs) or any((sig & s) == 0 for sig in sigs)
                memo[key] = cached
            if not cached:
                return False
        return True

    # ---- 阶段 3：分支限界枚举（候选 <= 16） --------------------------------
    best: tuple[int, int, tuple[str, ...], int] | None = None  # 成本, 数, id 序, 掩码

    def dfs(i: int, s: int, cost: int, count: int, ids: list[str]) -> None:
        nonlocal best
        if best is not None and (cost > best[0] or (cost == best[0] and count > best[1])):
            return
        if i == n:
            if not coverage_ok(s) or not retention_ok(s):
                return
            key = (cost, count, tuple(ids), s)
            if best is None or key[:3] < best[:3]:
                best = key
            return
        # 先不选（同价时自然倾向更小 id 集合），再选
        dfs(i + 1, s, cost, count, ids)
        cand = cands[i]
        dfs(i + 1, s | (1 << i), cost + cand.cost, count + 1, ids + [cand.cid])

    dfs(0, 0, 0, 0, [])

    if best is None:
        # 全集下覆盖可行（前面已排除候选不足）却无解 => 业务保留冲突
        blocked_objs = [
            oid for oid, sigs in retention.items()
            if sigs and all((sig & full_mask) != 0 for sig in sigs)
        ]
        return {**base, "status": "no_solution", "reason": "business_retention_conflict",
                "detail": ["任何能堵死全部新增曝光的候选组合都会切断以下业务对象的最后一条"
                           "操作员可读路径: " + ", ".join(sorted(blocked_objs))]}

    _, _, chosen_ids, chosen_mask = best
    chosen = [c for c in cands if c.cid in chosen_ids]
    return {
        **base,
        "status": "optimal",
        "solution": [_candidate_brief(c) for c in chosen],
        "total_cost": best[0],
        "change_count": best[1],
        "tie_break": ["total_cost 升序", "change_count 升序", "候选 id 字典序"],
        "retained_paths": _retained_paths(after, op, policy, chosen_mask, eid_kill),
    }


def _candidate_brief(c: Candidate) -> dict:
    out = {"id": c.cid, "action": c.action, "cost": c.cost, "rule_id": c.rule_id}
    if c.path:
        out["path"] = c.path
    if c.object_id:
        out["object_id"] = c.object_id
    if c.principal:
        out["principal"] = c.principal
    if c.effect:
        out["effect"] = c.effect
    return out


def _retained_paths(
    after: Evaluation,
    op: str,
    policy: Policy,
    chosen_mask: int,
    eid_kill: dict[str, int],
) -> list[dict]:
    out: list[dict] = []
    for oid in sorted(policy.business):
        if oid not in after.man.objects:
            continue
        evs = [ev for ev in after.entries_by_object.get(oid, [])
               if _principal_readable_baseline(after, op, ev.entry.entry_id)]
        if not evs:
            continue
        # 选定候选不触及（eid_kill 与 chosen_mask 无交集）的路径才真正保留
        open_evs = [ev for ev in evs if (eid_kill.get(ev.entry.entry_id, 0) & chosen_mask) == 0] or evs
        pick = _shortest(open_evs)
        out.append({
            "business_object_id": oid,
            "operator": op,
            "retained_entry": {"entry_id": pick.entry.entry_id, "path": pick.entry.path},
        })
    return out

