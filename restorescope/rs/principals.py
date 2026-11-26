from __future__ import annotations

from .diagnostics import Diagnostic
from .model import Manifest


class PrincipalIndex:
    """把用户/组压成稳定位序；组嵌套用环安全 DFS 展开为有效主体集合。"""

    def __init__(self, man: Manifest, source: str = ""):
        self.man = man
        # 稳定位序：先用户后组，各自按 id 排序，保证输出与同价排序确定
        self.order: list[str] = sorted(man.users) + sorted(man.groups)
        self.bit_of: dict[str, int] = {pid: 1 << i for i, pid in enumerate(self.order)}
        self._effective: dict[str, frozenset[str]] = {}
        self._masks: dict[str, int] = {}
        self.diagnostics: list[Diagnostic] = []
        self._detect_cycles(source)
        for uid in man.users:
            self._masks[uid] = self.mask_for(uid)

    # ------------------------------------------------------------------
    def _neighbors(self, pid: str) -> tuple[str, ...]:
        if pid in self.man.users:
            return self.man.users[pid].groups
        if pid in self.man.groups:
            return self.man.groups[pid].parents
        return ()

    def _detect_cycles(self, source: str) -> None:
        color: dict[str, int] = {}  # 0=未访问 1=在栈中 2=完成
        reported: set[frozenset[str]] = set()

        def dfs(node: str, stack: list[str]) -> None:
            color[node] = 1
            stack.append(node)
            for nxt in self._neighbors(node):
                if nxt not in self.bit_of:
                    continue
                if color.get(nxt, 0) == 1:
                    # 找到环：从栈中 nxt 位置到栈顶
                    idx = stack.index(nxt)
                    cyc = frozenset(stack[idx:])
                    if cyc not in reported:
                        reported.add(cyc)
                        self.diagnostics.append(
                            Diagnostic(
                                source or self.man.manifest_id,
                                "group_cycle",
                                "组嵌套存在环，已按环安全方式展开（环上主体彼此等价）",
                                " -> ".join(stack[idx:] + [nxt]),
                            )
                        )
                elif color.get(nxt, 0) == 0:
                    dfs(nxt, stack)
            stack.pop()
            color[node] = 2

        for pid in self.order:
            if color.get(pid, 0) == 0:
                dfs(pid, [])

    # ------------------------------------------------------------------
    def effective_principals(self, pid: str) -> frozenset[str]:
        """主体 pid（用户或组）传递可达的全部主体，含自身；组环自动收敛。"""

        if pid in self._effective:
            return self._effective[pid]
        seen: set[str] = set()
        stack = [pid]
        while stack:
            cur = stack.pop()
            if cur in seen or cur not in self.bit_of:
                continue
            seen.add(cur)
            stack.extend(self._neighbors(cur))
        result = frozenset(seen)
        self._effective[pid] = result
        return result

    def mask_for(self, pid: str) -> int:
        if pid in self._masks:
            return self._masks[pid]
        mask = 0
        for p in self.effective_principals(pid):
            mask |= self.bit_of.get(p, 0)
        self._masks[pid] = mask
        return mask

    def user_masks(self) -> dict[str, int]:
        return {uid: self.mask_for(uid) for uid in self.man.users}

    @property
    def size(self) -> int:
        return len(self.order)
