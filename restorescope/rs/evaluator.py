from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from .model import Entry, Manifest, ObjectRule, PathRule, parent_of
from .principals import PrincipalIndex


@dataclass
class NodeState:
    """一个目录项在继承链上的求值状态（根目录 path == ""）。"""

    path: str
    entry_id: str
    object_id: str
    inherit_break: bool
    own_rules: list[PathRule]
    parent: Optional["NodeState"]
    own_allow: int
    own_deny: int
    cum_allow: int
    cum_deny: int


@dataclass
class EntryEval:
    entry: Entry
    object_id: str
    is_directory: bool
    # 沿完整祖先链（含根）累积后的遍历权掩码；目录项也在其中并入自身规则
    path_allow: int
    path_deny: int
    node: Optional[NodeState]  # 文件项挂在父节点上，这里指向父节点


class Evaluation:
    def __init__(self, man: Manifest, source: str = ""):
        self.man = man
        self.source = source or man.manifest_id
        self.px = PrincipalIndex(man, self.source)
        self.diagnostics = list(man.diagnostics) + list(self.px.diagnostics)

        self.node_by_path: dict[str, NodeState] = {}
        self.children_by_path: dict[str, list[str]] = {}
        self.entry_evals: dict[str, EntryEval] = {}
        self.entries_by_object: dict[str, list[EntryEval]] = {}
        self._build_nodes()
        self._build_object_masks()
        self._build_entries()
        self._build_readability()

    # ------------------------------------------------------------------
    def _rule_masks(self, rules: list[PathRule]) -> tuple[int, int]:
        allow = deny = 0
        for r in rules:
            m = self.px.bit_of.get(r.principal, 0)
            if r.effect == "allow":
                allow |= m
            else:
                deny |= m
        return allow, deny

    def _build_nodes(self) -> None:
        rules_at: dict[str, list[PathRule]] = {}
        for r in self.man.path_rules:
            rules_at.setdefault(r.path, []).append(r)
        for lst in rules_at.values():
            lst.sort(key=lambda x: x.rule_id)

        valid = [e for e in self.man.entries if e.valid]
        # 根节点：路径 ""，无对应目录项；规则可挂在 ""（清单里写作 "/"）
        root_rules = rules_at.get("", [])
        ra, rd = self._rule_masks(root_rules)
        root = NodeState(
            path="", entry_id="@root", object_id="", inherit_break=False,
            own_rules=root_rules, parent=None,
            own_allow=ra, own_deny=rd, cum_allow=ra, cum_deny=rd,
        )
        self.node_by_path[""] = root

        # 深度优先顺序：父必在子前
        valid.sort(key=lambda e: (e.path.count("/"), e.path))
        for e in valid:
            obj = self.man.objects.get(e.object_id)
            if obj is None or obj.type != "directory":
                continue
            parent_path = parent_of(e.path)
            parent = self.node_by_path.get(parent_path)
            if parent is None:
                # 加载器已保证有效目录项的父链完整，兜底保护
                continue
            own = rules_at.get(e.path, [])
            oa, od = self._rule_masks(own)
            if e.inherit_break:
                ca, cd = oa, od
            else:
                ca = oa | parent.cum_allow
                cd = od | parent.cum_deny
            node = NodeState(
                path=e.path, entry_id=e.entry_id, object_id=e.object_id,
                inherit_break=e.inherit_break, own_rules=own, parent=parent,
                own_allow=oa, own_deny=od, cum_allow=ca, cum_deny=cd,
            )
            self.node_by_path[e.path] = node
            self.children_by_path.setdefault(parent_path, []).append(e.path)

    def _build_object_masks(self) -> None:
        self.obj_allow: dict[str, int] = {}
        self.obj_deny: dict[str, int] = {}
        self.obj_rules: dict[str, list[ObjectRule]] = {}
        for r in self.man.object_rules:
            self.obj_rules.setdefault(r.object_id, []).append(r)
            m = self.px.bit_of.get(r.principal, 0)
            if r.effect == "allow":
                self.obj_allow[r.object_id] = self.obj_allow.get(r.object_id, 0) | m
            else:
                self.obj_deny[r.object_id] = self.obj_deny.get(r.object_id, 0) | m
        for lst in self.obj_rules.values():
            lst.sort(key=lambda x: x.rule_id)

    def _build_entries(self) -> None:
        for e in self.man.entries:
            if not e.valid:
                continue
            obj = self.man.objects.get(e.object_id)
            if obj is None:
                continue
            if obj.type == "directory":
                node = self.node_by_path.get(e.path)
                if node is None:
                    continue
                ev = EntryEval(e, e.object_id, True, node.cum_allow, node.cum_deny, node)
            else:
                parent = self.node_by_path.get(parent_of(e.path))
                if parent is None:
                    continue
                ev = EntryEval(e, e.object_id, False, parent.cum_allow, parent.cum_deny, parent)
            self.entry_evals[e.entry_id] = ev
            self.entries_by_object.setdefault(e.object_id, []).append(ev)

    def _build_readability(self) -> None:
        self.user_masks = self.px.user_masks()
        # 用户按有效主体掩码分组：同掩码用户的所有权限判定完全一致，
        # 把“每条目 × 每用户”降为“每条目 × 不同掩码组合数”。
        self.users_by_mask: dict[int, list[str]] = {}
        for uid, um in self.user_masks.items():
            self.users_by_mask.setdefault(um, []).append(uid)

        path_cache: dict[tuple[int, int], set[str]] = {}
        obj_cache: dict[tuple[int, int], set[str]] = {}

        def users_for_masks(allow: int, deny: int,
                            cache: dict[tuple[int, int], set[str]]) -> set[str]:
            key = (allow, deny)
            hit = cache.get(key)
            if hit is not None:
                return hit
            ok: set[str] = set()
            for um, uids in self.users_by_mask.items():
                if (um & deny) == 0 and (um & allow) != 0:
                    ok.update(uids)
            cache[key] = ok
            return ok

        # 每条目录项：可遍历到的用户 / 对象层可读用户 / 最终可读用户
        self.path_users: dict[str, set[str]] = {}
        self.readable_users: dict[str, set[str]] = {}
        for eid, ev in self.entry_evals.items():
            self.path_users[eid] = users_for_masks(
                ev.path_allow, ev.path_deny, path_cache)

        self.object_users: dict[str, set[str]] = {}
        for oid in self.entries_by_object:
            self.object_users[oid] = users_for_masks(
                self.obj_allow.get(oid, 0), self.obj_deny.get(oid, 0), obj_cache)

        for eid, ev in self.entry_evals.items():
            self.readable_users[eid] = (
                self.path_users[eid] & self.object_users[ev.object_id])

    # ------------------------------------------------------------------
    # 决策细节（供 compare 的“首个变化规则”使用）
    # ------------------------------------------------------------------
    def effective_chain(self, node: NodeState) -> list[NodeState]:
        """从根到 node 的有效继承链；遇到 inherit_break 即截断，远端祖先不再适用。"""

        chain: list[NodeState] = []
        cur: Optional[NodeState] = node
        while cur is not None:
            chain.append(cur)
            if cur.inherit_break:
                break
            cur = cur.parent
        chain.reverse()
        return chain

    def decision_at_node(self, user_mask: int, node: NodeState) -> tuple[str, Optional[PathRule]]:
        """该节点处在有效继承链上的决定性路径规则：先近向远找 deny，再找 allow，均无则默认拒绝。"""

        chain = self.effective_chain(node)
        for nd in reversed(chain):
            for r in nd.own_rules:
                if (user_mask & self.px.bit_of.get(r.principal, 0)) and r.effect == "deny":
                    return "deny", r
        for nd in reversed(chain):
            for r in nd.own_rules:
                if (user_mask & self.px.bit_of.get(r.principal, 0)) and r.effect == "allow":
                    return "allow", r
        return "default_deny", None

    def first_path_failure(self, user_mask: int, node: NodeState) -> tuple[str, Optional[PathRule], NodeState]:
        """沿有效继承链自根向节点找首个未通过的检查点（用于硬链接堵塞归因）。"""

        for nd in self.effective_chain(node):
            deny_hit = next(
                (r for r in nd.own_rules
                 if (user_mask & self.px.bit_of.get(r.principal, 0)) and r.effect == "deny"),
                None,
            )
            if deny_hit is not None:
                return "deny", deny_hit, nd
            allow_hit = any(
                (user_mask & self.px.bit_of.get(r.principal, 0)) and r.effect == "allow"
                for r in nd.own_rules
            )
            if not allow_hit:
                return "default_deny", None, nd
        return "allow", None, node

    def decisive_object_rule(self, user_mask: int, oid: str) -> tuple[str, Optional[ObjectRule]]:
        for r in self.obj_rules.get(oid, []):
            if user_mask & self.px.bit_of.get(r.principal, 0) and r.effect == "deny":
                return "deny", r
        for r in self.obj_rules.get(oid, []):
            if user_mask & self.px.bit_of.get(r.principal, 0) and r.effect == "allow":
                return "allow", r
        return "default_deny", None

    def readable_via(self, uid: str, ev: EntryEval) -> bool:
        return uid in self.readable_users.get(ev.entry.entry_id, ())

    def all_readable_paths(self, uid: str, oid: str) -> list[EntryEval]:
        return [ev for ev in self.entries_by_object.get(oid, []) if self.readable_via(uid, ev)]

    def users_readable_object(self, oid: str) -> set[str]:
        """能经任意目录项读到该对象的全部用户（多别名取并集）。"""
        out: set[str] = set()
        for ev in self.entries_by_object.get(oid, []):
            out |= self.readable_users.get(ev.entry.entry_id, set())
        return out
