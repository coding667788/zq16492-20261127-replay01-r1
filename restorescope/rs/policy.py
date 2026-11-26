from __future__ import annotations

from dataclasses import dataclass, field

from .diagnostics import Diagnostic
from .model import Manifest, normalize_path


@dataclass(frozen=True)
class Candidate:
    """一条候选权限变更。contain 只允许收紧（新增 deny / 移除 allow）。"""

    cid: str
    cost: int
    action: str  # "add_path_rule" | "remove_path_rule" | "add_object_rule" | "remove_object_rule"
    rule_id: str
    path: str = ""
    object_id: str = ""
    principal: str = ""
    effect: str = ""


@dataclass
class Policy:
    policy_id: str
    operator: str  # 恢复操作员主体（用户或组）
    sensitive: set[str] = field(default_factory=set)
    business: set[str] = field(default_factory=set)
    candidates: list[Candidate] = field(default_factory=list)
    diagnostics: list[Diagnostic] = field(default_factory=list)


def _id_list(data: dict, key: str) -> set[str]:
    out: set[str] = set()
    for v in data.get(key, []):
        if isinstance(v, str) and v:
            out.add(v)
    return out


def load_policy(data: dict, source: str, before: Manifest, after: Manifest) -> Policy:
    diags: list[Diagnostic] = []
    pol = Policy(
        policy_id=str(data.get("policy_id", source)),
        operator=str(data.get("operator", "")),
        diagnostics=diags,
    )

    # 敏感/业务对象：POLICY 显式给出则覆盖清单标签，否则沿用 AFTER 清单标签
    if "sensitive_objects" in data:
        pol.sensitive = _id_list(data, "sensitive_objects")
    else:
        pol.sensitive = set(after.sensitive)
    if "business_objects" in data:
        pol.business = _id_list(data, "business_objects")
    else:
        pol.business = set(after.business)

    if not pol.operator:
        diags.append(Diagnostic(source, "missing_operator", "POLICY 未指定恢复操作员 operator", ""))

    known_principals = set(after.users) | set(after.groups)
    if pol.operator and pol.operator not in known_principals:
        diags.append(
            Diagnostic(source, "unknown_operator", "operator 在 AFTER 清单中不是已知用户/组", pol.operator)
        )

    entry_paths = {e.path for e in after.entries}
    for i, c in enumerate(data.get("candidates", [])):
        cid = c.get("id")
        if not isinstance(cid, str) or not cid:
            cid = f"@auto_cand_{i + 1}"
        action = c.get("action")
        cost = c.get("cost", 1)
        if not isinstance(cost, int) or cost < 0:
            diags.append(Diagnostic(source, "bad_candidate", "cost 必须是非负整数，候选已忽略", cid))
            continue
        rule_id = c.get("rule_id", f"@cand_rule_{cid}")
        if not isinstance(rule_id, str) or not rule_id:
            rule_id = f"@cand_rule_{cid}"

        def _str(field_name: str) -> str:
            v = c.get(field_name, "")
            return v if isinstance(v, str) else ""

        cand: Candidate | None = None
        if action == "add_path_rule":
            path = normalize_path(c.get("path"), source, diags)
            principal = _str("principal")
            effect = _str("effect")
            if path is None or (path != "" and path not in entry_paths):
                diags.append(Diagnostic(source, "bad_candidate", "候选路径不在 AFTER 目录项中，已忽略", cid))
                continue
            if effect != "deny":
                diags.append(
                    Diagnostic(source, "candidate_not_restrictive",
                               "contain 只允许收紧权限（新增规则必须是 deny），候选已忽略", cid)
                )
                continue
            if principal not in known_principals:
                diags.append(Diagnostic(source, "bad_candidate", "候选引用未知主体，已忽略", cid))
                continue
            cand = Candidate(cid, cost, action, rule_id, path=path,
                             principal=principal, effect=effect)
        elif action == "add_object_rule":
            oid = _str("object_id")
            principal = _str("principal")
            effect = _str("effect")
            if oid not in after.objects:
                diags.append(Diagnostic(source, "bad_candidate", "候选对象不存在，已忽略", cid))
                continue
            if effect != "deny":
                diags.append(
                    Diagnostic(source, "candidate_not_restrictive",
                               "contain 只允许收紧权限（新增规则必须是 deny），候选已忽略", cid)
                )
                continue
            if principal not in known_principals:
                diags.append(Diagnostic(source, "bad_candidate", "候选引用未知主体，已忽略", cid))
                continue
            cand = Candidate(cid, cost, action, rule_id, object_id=oid,
                             principal=principal, effect=effect)
        elif action == "remove_path_rule":
            rid = _str("rule_id")
            if not any(r.rule_id == rid for r in after.path_rules):
                diags.append(
                    Diagnostic(source, "bad_candidate", "要移除的路径规则在 AFTER 中不存在，候选已忽略", cid)
                )
                continue
            target = next(r for r in after.path_rules if r.rule_id == rid)
            if target.effect != "allow":
                diags.append(
                    Diagnostic(source, "candidate_not_restrictive",
                               "移除 deny 会放宽权限，contain 不允许，候选已忽略", cid)
                )
                continue
            cand = Candidate(cid, cost, action, rid)
        elif action == "remove_object_rule":
            rid = _str("rule_id")
            if not any(r.rule_id == rid for r in after.object_rules):
                diags.append(
                    Diagnostic(source, "bad_candidate", "要移除的对象规则在 AFTER 中不存在，候选已忽略", cid)
                )
                continue
            target = next(r for r in after.object_rules if r.rule_id == rid)
            if target.effect != "allow":
                diags.append(
                    Diagnostic(source, "candidate_not_restrictive",
                               "移除 deny 会放宽权限，contain 不允许，候选已忽略", cid)
                )
                continue
            cand = Candidate(cid, cost, action, rid)
        else:
            diags.append(Diagnostic(source, "bad_candidate", "未知 action，候选已忽略", cid))
            continue
        if cand is not None:
            if any(x.cid == cand.cid for x in pol.candidates):
                diags.append(Diagnostic(source, "dup_candidate", "候选 id 重复，后者忽略", cid))
                continue
            pol.candidates.append(cand)

    if len(pol.candidates) > 16:
        diags.append(
            Diagnostic(source, "too_many_candidates",
                       f"候选变更 {len(pol.candidates)} 个，超过上限 16，仅保留前 16 个", "")
        )
        pol.candidates = pol.candidates[:16]
    return pol


def load_policy_file(path: str, before: Manifest, after: Manifest) -> Policy:
    import json

    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"策略根节点必须是对象: {path}")
    return load_policy(data, path, before, after)
