from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from .evaluator import EntryEval, Evaluation
from .model import ObjectRule, PathRule
from .policy import Policy
from .principals import PrincipalIndex


def _path_rank(path: str) -> tuple[int, str]:
    return (path.count("/") + 1 if path else 1, path)


def _shortest(evs: list[EntryEval]) -> Optional[EntryEval]:
    if not evs:
        return None
    return min(evs, key=lambda ev: (_path_rank(ev.entry.path), ev.entry.path, ev.entry.entry_id))


def _rule_brief(layer: str, rule: Optional[PathRule | ObjectRule], extra: dict | None = None) -> dict:
    out: dict = {"layer": layer}
    if rule is not None:
        out["rule_id"] = rule.rule_id
        out["principal"] = rule.principal
        out["effect"] = rule.effect
        if isinstance(rule, PathRule):
            out["path"] = rule.path
        else:
            out["object_id"] = rule.object_id
    if extra:
        out.update(extra)
    return out


@dataclass
class _Decisive:
    effect: str  # allow / deny / default_deny
    rule: Optional[PathRule | ObjectRule]


def _dec(ev_eval: Evaluation, layer: str, mask: int, node_or_oid) -> _Decisive:
    if layer == "path":
        eff, rule = ev_eval.decision_at_node(mask, node_or_oid)
    else:
        eff, rule = ev_eval.decisive_object_rule(mask, node_or_oid)
    return _Decisive(eff, rule)


def _same_node_rule_ids(ev_eval: Evaluation, layer: str, key) -> set[str]:
    if layer == "path":
        node = ev_eval.node_by_path.get(key)
        return {r.rule_id for r in (node.own_rules if node else [])}
    return {r.rule_id for r in ev_eval.obj_rules.get(key, [])}


def _compare_decisive(
    pre: Evaluation,
    post: Evaluation,
    layer: str,
    key,
    dpre: _Decisive,
    dpost: _Decisive,
    membership_changed: bool,
) -> Optional[dict]:
    """同一检查点（某目录节点或某对象层）前后决策不同，归因到首个变化的规则。"""

    if dpre.effect == dpost.effect and (
        (dpre.rule is None and dpost.rule is None)
        or (dpre.rule is not None and dpost.rule is not None and dpre.rule.rule_id == dpost.rule.rule_id)
    ):
        return None

    pre_ids = _same_node_rule_ids(pre, layer, key)
    post_ids = _same_node_rule_ids(post, layer, key)

    # 1) 前置决定性规则在 AFTER 消失或改了 effect
    if dpre.rule is not None:
        if dpre.rule.rule_id not in post_ids:
            return _rule_brief(layer, dpre.rule, {"kind": "rule_removed"})
        if dpost.rule is None or dpost.rule.rule_id != dpre.rule.rule_id:
            same = next(
                (r for r in (post.node_by_path[key].own_rules if layer == "path"
                             else post.obj_rules.get(key, []))
                 if r.rule_id == dpre.rule.rule_id),
                None,
            )
            if same is not None and same.effect != dpre.rule.effect:
                return _rule_brief(layer, dpre.rule, {
                    "kind": "rule_effect_changed", "new_effect": same.effect})
    # 2) AFTER 的决定性规则是新增的
    if dpost.rule is not None and dpost.rule.rule_id not in pre_ids:
        return _rule_brief(layer, dpost.rule, {"kind": "rule_added"})
    # 3) 规则都在、效果也没改，但命中关系变了：组成员/嵌套变化
    if membership_changed:
        return _rule_brief(layer, dpost.rule, {"kind": "group_membership"})
    # 4) 兜底：归因到 AFTER 决定性规则（或前置规则被移除的情形）
    if dpost.rule is not None:
        return _rule_brief(layer, dpost.rule, {"kind": "rule_changed"})
    return _rule_brief(layer, dpre.rule, {"kind": "rule_changed"})


def _first_change(pre: Evaluation, post: Evaluation, uid: str, ev: EntryEval) -> dict:
    mask_pre = pre.px.mask_for(uid) if uid in pre.px.bit_of else 0
    mask_post = post.px.mask_for(uid) if uid in post.px.bit_of else 0
    membership_changed = mask_pre != mask_post

    # 目录链：按 AFTER 的有效继承链（继承边界会截断远端祖先），自根向节点
    chain: list = post.effective_chain(ev.node)

    for node in chain:
        pre_node = pre.node_by_path.get(node.path)
        if pre_node is None:
            return {"layer": "path", "kind": "entry_added", "path": node.path,
                    "entry_id": node.entry_id}
        dpre = _dec(pre, "path", mask_pre, pre_node)
        dpost = _dec(post, "path", mask_post, node)
        diff = _compare_decisive(pre, post, "path", node.path, dpre, dpost, membership_changed)
        if diff is not None:
            return diff

    oid = ev.object_id
    dpre = _dec(pre, "object", mask_pre, oid)
    dpost = _dec(post, "object", mask_post, oid)
    if oid not in pre.man.objects:
        # 对象本身是恢复后新增的
        if dpost.rule is not None:
            return _rule_brief("object", dpost.rule, {"kind": "rule_added"})
        return {"layer": "object", "kind": "object_added", "object_id": oid}
    diff = _compare_decisive(pre, post, "object", oid, dpre, dpost, membership_changed)
    if diff is not None:
        return diff
    return {"layer": "none", "kind": "indeterminate", "object_id": oid}


def _block_reason(ev_eval: Evaluation, uid: str, ev: EntryEval) -> dict:
    """分析某条目录项为何对该用户不可读，返回首个失败检查点。"""

    mask = ev_eval.px.mask_for(uid) if uid in ev_eval.px.bit_of else 0
    eff, rule, fail_node = ev_eval.first_path_failure(mask, ev.node)
    if eff != "allow":
        out = _rule_brief("path", rule, {
            "kind": "explicit_deny" if eff == "deny" else "default_deny"})
        out["path"] = fail_node.path
        return out
    eff2, rule2 = ev_eval.decisive_object_rule(mask, ev.object_id)
    return _rule_brief("object", rule2, {
        "kind": "explicit_deny" if eff2 == "deny" else "default_deny"})


def _residuals(ev_eval: Evaluation) -> list[dict]:
    out: list[dict] = []
    for oid, evs in ev_eval.entries_by_object.items():
        if len(evs) < 2:
            continue
        # 每条别名的可读用户集合（评估期已按掩码缓存，这里只是字典取用）
        readable_per_entry = {
            ev.entry.entry_id: ev_eval.readable_users.get(ev.entry.entry_id, set())
            for ev in evs
        }
        union_readable: set[str] = set().union(*readable_per_entry.values())
        if not union_readable:
            continue
        # 仅枚举“在某条别名上被堵、却在另一条别名上仍可读”的用户，
        # 避免对全部用户 × 全部条目做无谓判定
        for uid in sorted(union_readable):
            blocked = [ev for ev in evs
                       if uid not in readable_per_entry[ev.entry.entry_id]]
            readable = [ev for ev in evs
                        if uid in readable_per_entry[ev.entry.entry_id]]
            if not blocked or not readable:
                continue
            alt = _shortest(readable)
            for ev in sorted(blocked, key=lambda x: (_path_rank(x.entry.path), x.entry.path)):
                out.append({
                    "user_id": uid,
                    "object_id": oid,
                    "blocked_entry": {"entry_id": ev.entry.entry_id, "path": ev.entry.path},
                    "block_reason": _block_reason(ev_eval, uid, ev),
                    "still_readable_via": {"entry_id": alt.entry.entry_id,
                                           "path": alt.entry.path},
                })
    out.sort(key=lambda d: (d["user_id"], d["object_id"], d["blocked_entry"]["path"]))
    return out


def compare_manifests(pre: Evaluation, post: Evaluation, policy: Policy) -> dict:
    exposures: list[dict] = []
    # 归因与可读路径按 (用户, 目录项/对象) 缓存：不同敏感对象常共享祖先链，
    # 同一用户对同一路径的首个变化规则只需求值一次
    change_cache: dict[tuple[str, str], dict] = {}
    paths_cache: dict[tuple[str, str], list[EntryEval]] = {}

    def first_change(uid: str, ev: EntryEval) -> dict:
        # 归因只取决于用户有效掩码与所在目录节点的继承链，
        # 故按 (用户, 节点路径) 缓存：同目录下的大量文件共享同一归因
        key = (uid, ev.node.path, ev.object_id)
        hit = change_cache.get(key)
        if hit is None:
            hit = _first_change(pre, post, uid, ev)
            change_cache[key] = hit
        return hit

    def readable_paths(uid: str, oid: str) -> list[EntryEval]:
        key = (uid, oid)
        hit = paths_cache.get(key)
        if hit is None:
            hit = post.all_readable_paths(uid, oid)
            paths_cache[key] = hit
        return hit

    # 以敏感对象为外层：只对恢复后真正能读到该对象的用户做前后对比，
    # 避免“全部用户 × 全部敏感对象”的无效笛卡尔迭代
    for oid in sorted(policy.sensitive):
        if oid not in post.man.objects:
            continue
        post_users = post.users_readable_object(oid)
        if not post_users:
            continue
        pre_users = pre.users_readable_object(oid) if oid in pre.man.objects else set()
        newly = post_users - pre_users  # 恢复前不可读、恢复后可读
        for uid in sorted(newly):
            post_paths = readable_paths(uid, oid)
            shortest = _shortest(post_paths)
            exposures.append({
                "user_id": uid,
                "object_id": oid,
                "object_type": post.man.objects[oid].type,
                "sensitive": True,
                "authorizing_path": {"entry_id": shortest.entry.entry_id,
                                     "path": shortest.entry.path},
                "first_change": first_change(uid, shortest),
                "all_readable_paths_after": [
                    {"entry_id": ev.entry.entry_id, "path": ev.entry.path}
                    for ev in sorted(post_paths,
                                     key=lambda x: (_path_rank(x.entry.path), x.entry.path))
                ],
            })
    exposures.sort(key=lambda d: (d["user_id"], d["object_id"]))

    return {
        "tool": "restorescope compare",
        "before_manifest": pre.man.manifest_id,
        "after_manifest": post.man.manifest_id,
        "policy_id": policy.policy_id,
        "new_exposures": exposures,
        "exposure_count": len(exposures),
        "hardlink_residuals": {
            "before": _residuals(pre),
            "after": _residuals(post),
        },
        "diagnostics": [d.to_dict() for d in (pre.diagnostics + post.diagnostics + policy.diagnostics)],
    }
