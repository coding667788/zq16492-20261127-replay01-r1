from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from .diagnostics import Diagnostic


# ---------------------------------------------------------------------------
# 数据模型
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class User:
    uid: str
    groups: tuple[str, ...] = ()


@dataclass(frozen=True)
class Group:
    gid: str
    parents: tuple[str, ...] = ()


@dataclass(frozen=True)
class Obj:
    oid: str
    type: str  # "file" | "directory"


@dataclass
class Entry:
    """清单中的一条目录项：路径 -> 对象（多个目录项可引用同一对象，即硬链接/别名）。"""

    entry_id: str
    path: str
    object_id: str
    # 该目录项处显式关闭继承：远端祖先的路径规则不再适用于本项及其子孙。
    inherit_break: bool = False
    valid: bool = True  # 加载期标记（缺父级/类型冲突时为 False）


@dataclass(frozen=True)
class PathRule:
    rule_id: str
    path: str
    principal: str  # 用户或组 ID
    effect: str  # "allow" | "deny"
    kind: str = "traverse"  # 目前只支持目录遍历权


@dataclass(frozen=True)
class ObjectRule:
    rule_id: str
    object_id: str
    principal: str
    effect: str  # "allow" | "deny"


@dataclass
class Manifest:
    manifest_id: str
    users: dict[str, User] = field(default_factory=dict)
    groups: dict[str, Group] = field(default_factory=dict)
    objects: dict[str, Obj] = field(default_factory=dict)
    entries: list[Entry] = field(default_factory=list)
    path_rules: list[PathRule] = field(default_factory=list)
    object_rules: list[ObjectRule] = field(default_factory=list)
    # oid -> 该对象被标记为敏感/业务（清单内标签，可被 POLICY 覆盖）
    sensitive: set[str] = field(default_factory=set)
    business: set[str] = field(default_factory=set)
    diagnostics: list[Diagnostic] = field(default_factory=list)


# ---------------------------------------------------------------------------
# 路径规范化（清单使用正斜杠相对路径，根为 ""）
# ---------------------------------------------------------------------------

def normalize_path(raw: object, source: str, diags: list[Diagnostic]) -> Optional[str]:
    """返回规范化的相对路径（无前导/尾随斜杠，无 "." / ".."，根为空串）。"""

    if not isinstance(raw, str) or not raw:
        diags.append(Diagnostic(source, "bad_path", "路径缺失或不是非空字符串", str(raw)))
        return None
    p = raw.replace("\\", "/").strip()
    parts = [seg for seg in p.split("/") if seg not in ("", ".")]
    out: list[str] = []
    for seg in parts:
        if seg == "..":
            diags.append(Diagnostic(source, "bad_path", "路径不允许包含 ..", raw))
            return None
        for ch in ('\x00',):
            if ch in seg:
                diags.append(Diagnostic(source, "bad_path", "路径含非法字符", raw))
                return None
        out.append(seg)
    return "/".join(out)


def parent_of(path: str) -> str:
    if "/" not in path:
        return ""
    return path.rsplit("/", 1)[0]


# ---------------------------------------------------------------------------
# 清单加载
# ---------------------------------------------------------------------------

def load_manifest(data: dict, source: str) -> Manifest:
    diags: list[Diagnostic] = []
    man = Manifest(manifest_id=str(data.get("manifest_id", source)))
    man.diagnostics = diags

    for u in data.get("users", []):
        uid = u.get("id")
        if not isinstance(uid, str) or not uid:
            diags.append(Diagnostic(source, "bad_user", "用户缺少有效 id", str(u)[:80]))
            continue
        if uid in man.users:
            diags.append(Diagnostic(source, "dup_user", "用户 id 重复，后者覆盖前者", uid))
        groups = tuple(str(g) for g in u.get("groups", []) if isinstance(g, str))
        man.users[uid] = User(uid=uid, groups=groups)

    for g in data.get("groups", []):
        gid = g.get("id")
        if not isinstance(gid, str) or not gid:
            diags.append(Diagnostic(source, "bad_group", "组缺少有效 id", str(g)[:80]))
            continue
        if gid in man.groups:
            diags.append(Diagnostic(source, "dup_group", "组 id 重复，后者覆盖前者", gid))
        parents = tuple(str(p) for p in g.get("parents", []) if isinstance(p, str))
        man.groups[gid] = Group(gid=gid, parents=parents)

    for o in data.get("objects", []):
        oid = o.get("id")
        otype = o.get("type")
        if not isinstance(oid, str) or not oid or otype not in ("file", "directory"):
            diags.append(Diagnostic(source, "bad_object", "对象缺少有效 id/type", str(o)[:80]))
            continue
        if oid in man.objects:
            diags.append(Diagnostic(source, "dup_object", "对象 id 重复，后者覆盖前者", oid))
        man.objects[oid] = Obj(oid=oid, type=otype)

    seen_paths: set[str] = set()
    auto_entry = 0
    for e in data.get("entries", []):
        eid = e.get("id")
        if not isinstance(eid, str) or not eid:
            auto_entry += 1
            eid = f"@auto_entry_{auto_entry}"
        path = normalize_path(e.get("path"), source, diags)
        oid = e.get("object_id")
        if path is None:
            continue
        if not isinstance(oid, str) or not oid:
            diags.append(Diagnostic(source, "bad_entry", "目录项缺少 object_id", eid))
            continue
        if path in seen_paths:
            diags.append(Diagnostic(source, "dup_entry", "同一路径存在多条目录项，后者忽略", path))
            continue
        seen_paths.add(path)
        inherit_break = bool(e.get("inherit_break", False))
        # 内联继承边界（与 inheritance_breaks 等价的简写）
        if e.get("inherit") == "break":
            inherit_break = True
        man.entries.append(
            Entry(entry_id=eid, path=path, object_id=oid, inherit_break=inherit_break)
        )

    # 集中式继承边界声明
    for raw in data.get("inheritance_breaks", []):
        bp = normalize_path(raw, source, diags)
        if bp is None:
            continue
        hit = [en for en in man.entries if en.path == bp]
        if not hit:
            diags.append(Diagnostic(source, "orphan_inherit_break", "继承边界指向不存在的目录项", bp))
            continue
        hit[0].inherit_break = True

    auto_rule = 0

    def _rule_id(raw_id: object, prefix: str) -> str:
        nonlocal auto_rule
        if isinstance(raw_id, str) and raw_id:
            return raw_id
        auto_rule += 1
        return f"@auto_{prefix}_{auto_rule}"

    for r in data.get("path_rules", []):
        rid = _rule_id(r.get("id"), "pr")
        path = normalize_path(r.get("path"), source, diags)
        principal = r.get("principal")
        effect = r.get("effect")
        if path is None or not isinstance(principal, str) or effect not in ("allow", "deny"):
            diags.append(Diagnostic(source, "bad_path_rule", "路径规则字段非法，已忽略", rid))
            continue
        kind = r.get("kind", "traverse")
        if kind != "traverse":
            diags.append(Diagnostic(source, "bad_path_rule", "仅支持 traverse 类路径规则，已忽略", rid))
            continue
        man.path_rules.append(PathRule(rid, path, principal, effect, kind))

    for r in data.get("object_rules", []):
        rid = _rule_id(r.get("id"), "or")
        oid = r.get("object_id")
        principal = r.get("principal")
        effect = r.get("effect")
        if (
            not isinstance(oid, str)
            or not isinstance(principal, str)
            or effect not in ("allow", "deny")
        ):
            diags.append(Diagnostic(source, "bad_object_rule", "对象规则字段非法，已忽略", rid))
            continue
        man.object_rules.append(ObjectRule(rid, oid, principal, effect))

    for oid in data.get("sensitive_objects", []):
        if isinstance(oid, str):
            man.sensitive.add(oid)
    for oid in data.get("business_objects", []):
        if isinstance(oid, str):
            man.business.add(oid)

    _validate_entries(man, source, diags)
    _validate_rules(man, source, diags)
    return man


def _validate_entries(man: Manifest, source: str, diags: list[Diagnostic]) -> None:
    entry_by_path = {e.path: e for e in man.entries}
    # 一次性统计被当作父目录使用的路径，避免 O(n^2) 的 startswith 扫描
    used_as_parent: set[str] = set()
    for e in man.entries:
        p = parent_of(e.path)
        if p:
            used_as_parent.add(p)

    for e in man.entries:
        obj = man.objects.get(e.object_id)
        if obj is None:
            diags.append(
                Diagnostic(source, "entry_unknown_object", "目录项引用了不存在的对象，已丢弃", e.entry_id)
            )
            e.valid = False
            continue
        parent = parent_of(e.path)
        if parent:
            pentry = entry_by_path.get(parent)
            if pentry is None:
                diags.append(
                    Diagnostic(
                        source,
                        "entry_missing_parent",
                        "目录项的父目录不存在，该路径不可达",
                        e.entry_id,
                    )
                )
                e.valid = False
                continue
            pobj = man.objects.get(pentry.object_id)
            if pobj is not None and pobj.type != "directory":
                diags.append(
                    Diagnostic(
                        source,
                        "entry_parent_not_dir",
                        "目录项的父级不是目录，该路径不可达",
                        e.entry_id,
                    )
                )
                e.valid = False
                continue
        # 类型冲突：该对象所在目录项被别的条目当作父目录，但对象本身不是目录
        if e.path in used_as_parent and obj.type != "directory":
            diags.append(
                Diagnostic(
                    source,
                    "object_type_conflict",
                    "文件类型对象被目录项当作目录使用，冲突目录项不可达",
                    e.entry_id,
                )
            )
            e.valid = False
            continue
        # 目录对象被挂在叶子位置本身合法（空目录），不报错。

    # 不可达目录项的子孙同样不可达：按路径深度自浅向深单趟传播，O(n log n)
    entry_by_path = {e.path: e for e in man.entries}
    for e in sorted(man.entries, key=lambda x: x.path.count("/")):
        if not e.valid:
            continue
        parent = parent_of(e.path)
        if parent:
            pentry = entry_by_path.get(parent)
            if pentry is None or not pentry.valid:
                e.valid = False


def _validate_rules(man: Manifest, source: str, diags: list[Diagnostic]) -> None:
    known_principals = set(man.users) | set(man.groups)
    entry_paths = {e.path for e in man.entries}
    for r in man.path_rules:
        if r.principal not in known_principals:
            diags.append(
                Diagnostic(source, "rule_unknown_principal", "路径规则引用未知主体，永不命中", r.rule_id)
            )
        if r.path != "" and r.path not in entry_paths:
            diags.append(
                Diagnostic(source, "rule_unknown_path", "路径规则挂在不存在的目录项上，永不命中", r.rule_id)
            )
    for r in man.object_rules:
        if r.principal not in known_principals:
            diags.append(
                Diagnostic(source, "rule_unknown_principal", "对象规则引用未知主体，永不命中", r.rule_id)
            )
        if r.object_id not in man.objects:
            diags.append(
                Diagnostic(source, "rule_unknown_object", "对象规则引用不存在的对象，永不命中", r.rule_id)
            )


def load_manifest_file(path: str) -> Manifest:
    import json

    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"清单根节点必须是对象: {path}")
    return load_manifest(data, path)
