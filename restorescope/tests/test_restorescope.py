from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from rs.compare import compare_manifests  # noqa: E402
from rs.contain import (  # noqa: E402
    PatchEffect,
    blocked_principals_by_entry,
    contain_exposure,
)
from rs.evaluator import Evaluation  # noqa: E402
from rs.model import ObjectRule, PathRule, load_manifest  # noqa: E402
from rs.policy import Candidate, load_policy  # noqa: E402
from rs.synth import generate_triplet  # noqa: E402

HW_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                      "examples", "handworked")


def eval_manifest(d: dict) -> Evaluation:
    return Evaluation(load_manifest(d, "test"))


def load_hw():
    with open(os.path.join(HW_DIR, "before.json"), encoding="utf-8") as fh:
        before_d = json.load(fh)
    with open(os.path.join(HW_DIR, "after.json"), encoding="utf-8") as fh:
        after_d = json.load(fh)
    with open(os.path.join(HW_DIR, "policy.json"), encoding="utf-8") as fh:
        policy_d = json.load(fh)
    before = Evaluation(load_manifest(before_d, "before"))
    after = Evaluation(load_manifest(after_d, "after"))
    policy = load_policy(policy_d, "policy", before.man, after.man)
    return before, after, policy


class BasicEvaluationTests(unittest.TestCase):
    def _base(self):
        return {
            "manifest_id": "m",
            "users": [
                {"id": "u1", "groups": ["g1"]},
                {"id": "u2", "groups": ["g2"]},
            ],
            "groups": [
                {"id": "g1", "parents": []},
                {"id": "g2", "parents": ["g1"]},
            ],
            "objects": [
                {"id": "d1", "type": "directory"},
                {"id": "f1", "type": "file"},
            ],
            "entries": [
                {"id": "e1", "path": "d1", "object_id": "d1"},
                {"id": "e2", "path": "d1/f1", "object_id": "f1"},
            ],
            "path_rules": [],
            "object_rules": [],
        }

    def test_default_deny_when_rules_missing(self):
        ev = eval_manifest(self._base())
        self.assertEqual(ev.readable_users["e2"], set())

    def test_path_allow_plus_object_allow_required(self):
        d = self._base()
        d["path_rules"] = [
            {"id": "p1", "path": "d1", "principal": "g1", "effect": "allow"}]
        d["object_rules"] = [
            {"id": "o1", "object_id": "f1", "principal": "g1", "effect": "allow"}]
        ev = eval_manifest(d)
        # g2 嵌套 g1，u1/u2 都应经 g1 命中
        self.assertEqual(ev.readable_users["e2"], {"u1", "u2"})

    def test_object_deny_overrides_object_allow(self):
        d = self._base()
        d["path_rules"] = [
            {"id": "p1", "path": "d1", "principal": "g1", "effect": "allow"}]
        d["object_rules"] = [
            {"id": "o1", "object_id": "f1", "principal": "g1", "effect": "allow"},
            {"id": "o2", "object_id": "f1", "principal": "g2", "effect": "deny"}]
        ev = eval_manifest(d)
        # u2 同时命中组允许与组拒绝 => 拒绝；u1 只有允许 => 可读
        self.assertEqual(ev.readable_users["e2"], {"u1"})

    def test_path_deny_overrides_inherited_allow(self):
        d = self._base()
        d["path_rules"] = [
            {"id": "p0", "path": "/", "principal": "g1", "effect": "allow"},
            {"id": "p1", "path": "d1", "principal": "g2", "effect": "deny"}]
        d["object_rules"] = [
            {"id": "o1", "object_id": "f1", "principal": "g1", "effect": "allow"}]
        ev = eval_manifest(d)
        self.assertEqual(ev.readable_users["e2"], {"u1"})

    def test_explicit_group_deny_vs_user_allow(self):
        d = self._base()
        d["path_rules"] = [
            {"id": "p1", "path": "d1", "principal": "u1", "effect": "allow"},
            {"id": "p2", "path": "d1", "principal": "g1", "effect": "deny"}]
        d["object_rules"] = [
            {"id": "o1", "object_id": "f1", "principal": "u1", "effect": "allow"}]
        ev = eval_manifest(d)
        # 用户显式允许 + 组显式拒绝 => 拒绝
        self.assertEqual(ev.readable_users["e2"], set())

    def test_ancestor_traverse_checked_independently(self):
        d = self._base()
        d["users"] = [
            {"id": "u1", "groups": ["g1"]},
            {"id": "u2", "groups": ["g2"]}]
        d["groups"] = [
            {"id": "g1", "parents": []},
            {"id": "g2", "parents": []}]
        d["objects"].append({"id": "d2", "type": "directory"})
        d["entries"].append({"id": "e3", "path": "d1/d2", "object_id": "d2"})
        d["entries"].append({"id": "e4", "path": "d1/d2/f2", "object_id": "f1"})
        # d1/d2 授权允许，但祖先 d1 显式拒绝 => 整条路径在 d1 处被堵
        d["path_rules"] = [
            {"id": "p0", "path": "d1", "principal": "g1", "effect": "deny"},
            {"id": "p1", "path": "d1/d2", "principal": "g1", "effect": "allow"}]
        d["object_rules"] = [
            {"id": "o1", "object_id": "f1", "principal": "g1", "effect": "allow"}]
        ev = eval_manifest(d)
        self.assertEqual(ev.readable_users["e4"], set())
        # 去掉祖先 deny 后即可读
        d["path_rules"] = [
            {"id": "p1", "path": "d1/d2", "principal": "g1", "effect": "allow"}]
        ev2 = eval_manifest(d)
        self.assertEqual(ev2.readable_users["e4"], {"u1"})

    def test_inheritance_break_cuts_remote_ancestor(self):
        d = self._base()
        d["entries"][0]["inherit_break"] = True
        # 根上的允许不应再适用于 d1 及其下文件
        d["path_rules"] = [
            {"id": "p0", "path": "/", "principal": "g1", "effect": "allow"}]
        d["object_rules"] = [
            {"id": "o1", "object_id": "f1", "principal": "g1", "effect": "allow"}]
        ev = eval_manifest(d)
        self.assertEqual(ev.readable_users["e2"], set())
        # 边界处重新授权后恢复
        d["path_rules"].append(
            {"id": "p1", "path": "d1", "principal": "g1", "effect": "allow"})
        ev2 = eval_manifest(d)
        self.assertEqual(ev2.readable_users["e2"], {"u1", "u2"})


class GroupCycleTests(unittest.TestCase):
    def test_group_cycle_is_handled(self):
        d = {
            "manifest_id": "cyc",
            "users": [{"id": "u1", "groups": ["ga"]}],
            "groups": [
                {"id": "ga", "parents": ["gb"]},
                {"id": "gb", "parents": ["ga"]},
            ],
            "objects": [
                {"id": "d1", "type": "directory"},
                {"id": "f1", "type": "file"}],
            "entries": [
                {"id": "e1", "path": "d1", "object_id": "d1"},
                {"id": "e2", "path": "d1/f1", "object_id": "f1"}],
            "path_rules": [
                {"id": "p1", "path": "d1", "principal": "gb", "effect": "allow"}],
            "object_rules": [
                {"id": "o1", "object_id": "f1", "principal": "ga", "effect": "allow"}],
        }
        ev = eval_manifest(d)
        self.assertEqual(ev.readable_users["e2"], {"u1"})
        self.assertTrue(any(x.code == "group_cycle" for x in ev.diagnostics))


class FlawedManifestTests(unittest.TestCase):
    def _d(self):
        return {
            "manifest_id": "flaw",
            "users": [{"id": "u1", "groups": []}],
            "groups": [],
            "objects": [
                {"id": "d1", "type": "directory"},
                {"id": "f1", "type": "file"},
                {"id": "f2", "type": "file"}],
            "entries": [
                {"id": "e1", "path": "d1", "object_id": "d1"},
                {"id": "e2", "path": "d1/f1", "object_id": "f1"},
                {"id": "e_orphan", "path": "ghost/x.dat", "object_id": "f2"}],
            "path_rules": [],
            "object_rules": [],
        }

    def test_missing_parent_entry_is_unreachable(self):
        ev = eval_manifest(self._d())
        self.assertNotIn("e_orphan", ev.entry_evals)
        self.assertTrue(any(x.code == "entry_missing_parent" for x in ev.diagnostics))

    def test_object_type_conflict(self):
        d = self._d()
        # 文件对象 f1 被当作目录使用
        d["entries"].append(
            {"id": "e_bad_dir", "path": "d1/f1_sub", "object_id": "f1"})
        d["entries"].append(
            {"id": "e_bad_child", "path": "d1/f1_sub/c", "object_id": "f2"})
        ev = eval_manifest(d)
        self.assertNotIn("e_bad_dir", ev.entry_evals)
        self.assertNotIn("e_bad_child", ev.entry_evals)
        self.assertTrue(
            any(x.code == "object_type_conflict" for x in ev.diagnostics))
        # 正常目录项仍可用
        self.assertIn("e2", ev.entry_evals)


class AliasTests(unittest.TestCase):
    """路径别名（硬链接）：同一对象多条目录项，每条路径独立检查祖先遍历。"""

    def _d(self):
        return {
            "manifest_id": "alias",
            "users": [
                {"id": "u1", "groups": ["g1"]},
                {"id": "u2", "groups": ["g2"]}],
            "groups": [
                {"id": "g1", "parents": []},
                {"id": "g2", "parents": []}],
            "objects": [
                {"id": "da", "type": "directory"},
                {"id": "db", "type": "directory"},
                {"id": "f1", "type": "file"}],
            "entries": [
                {"id": "ea", "path": "a", "object_id": "da"},
                {"id": "eb", "path": "b", "object_id": "db"},
                {"id": "e1", "path": "a/f1", "object_id": "f1"},
                {"id": "e2", "path": "b/f1", "object_id": "f1"}],
            "path_rules": [
                {"id": "pa", "path": "a", "principal": "g1", "effect": "allow"},
                {"id": "pb", "path": "b", "principal": "g2", "effect": "allow"}],
            "object_rules": [
                {"id": "o1", "object_id": "f1", "principal": "g1", "effect": "allow"},
                {"id": "o2", "object_id": "f1", "principal": "g2", "effect": "allow"}],
        }

    def test_each_alias_path_checked_separately(self):
        ev = eval_manifest(self._d())
        self.assertEqual(ev.readable_users["e1"], {"u1"})
        self.assertEqual(ev.readable_users["e2"], {"u2"})

    def test_hardlink_residual_report(self):
        from rs.compare import _residuals
        ev = eval_manifest(self._d())
        res = _residuals(ev)
        users = {r["user_id"] for r in res}
        self.assertEqual(users, {"u1", "u2"})
        for r in res:
            self.assertEqual(r["object_id"], "f1")
            self.assertNotEqual(
                r["blocked_entry"]["path"], r["still_readable_via"]["path"])


class CompareHandworkedTests(unittest.TestCase):
    def setUp(self):
        self.before, self.after, self.policy = load_hw()

    def test_new_exposures_and_first_change(self):
        rep = compare_manifests(self.before, self.after, self.policy)
        pairs = {(d["user_id"], d["object_id"]) for d in rep["new_exposures"]}
        self.assertEqual(pairs, {
            ("alice", "obj_salary"), ("alice", "obj_plan"),
            ("bob", "obj_salary"), ("bob", "obj_plan")})
        for d in rep["new_exposures"]:
            self.assertEqual(d["first_change"]["rule_id"], "pr_b_allow_emp")
            self.assertEqual(d["first_change"]["kind"], "rule_added")
            # 最短授权路径就是主路径（深度 3）
            self.assertEqual(
                d["authorizing_path"]["path"].count("/"), 2)

    def test_hardlink_residual_after(self):
        rep = compare_manifests(self.before, self.after, self.policy)
        after_res = rep["hardlink_residuals"]["after"]
        self.assertEqual(len(after_res), 2)
        for r in after_res:
            self.assertEqual(r["blocked_entry"]["path"], "alias/salary.dat")
            self.assertEqual(r["still_readable_via"]["path"], "a/b/salary.dat")
            self.assertEqual(r["block_reason"]["rule_id"], "pr_alias_deny_emp")

    def test_carol_not_newly_exposed(self):
        rep = compare_manifests(self.before, self.after, self.policy)
        self.assertFalse(
            any(d["user_id"] == "carol" for d in rep["new_exposures"]))


class ContainTests(unittest.TestCase):
    def setUp(self):
        self.before, self.after, self.policy = load_hw()

    def test_optimal_choice_and_retention(self):
        rep = contain_exposure(self.before, self.after, self.policy)
        self.assertEqual(rep["status"], "optimal")
        self.assertEqual([c["id"] for c in rep["solution"]], ["c1"])
        self.assertEqual(rep["total_cost"], 5)
        retained = {r["business_object_id"]: r["retained_entry"]["path"]
                    for r in rep["retained_paths"]}
        self.assertEqual(retained, {
            "obj_ledger": "a/b/ledger.xls",
            "obj_public": "a/public.txt"})

    def test_tie_break_change_count_then_id(self):
        # 两个等价覆盖的候选，同成本时选变更数少的；再同价按 id
        pol = self.policy
        pol.candidates = list(pol.candidates)
        from rs.policy import Candidate
        # c_b: 同成本 5 的另一条对象 deny，单独无法堵死路径层曝光，
        # 因此构造两个都能独立覆盖的路径 deny：替换 c1/c2
        pol.candidates = [
            Candidate("c_z", 5, "add_path_rule", "rz", path="a/b",
                      principal="g_emp", effect="deny"),
            Candidate("c_a", 5, "add_path_rule", "ra", path="a/b",
                      principal="g_emp", effect="deny"),
        ]
        rep = contain_exposure(self.before, self.after, pol)
        self.assertEqual(rep["status"], "optimal")
        self.assertEqual([c["id"] for c in rep["solution"]], ["c_a"])

    def test_insufficient_candidates(self):
        from rs.policy import Candidate
        pol = self.policy
        # 只给无关对象的 deny，堵不住任何曝光
        pol.candidates = [
            Candidate("cx", 1, "add_object_rule", "rx",
                      object_id="obj_public", principal="g_emp", effect="deny")]
        rep = contain_exposure(self.before, self.after, pol)
        self.assertEqual(rep["status"], "no_solution")
        self.assertEqual(rep["reason"], "insufficient_candidates")

    def test_baseline_conflict_unknown_operator(self):
        pol = self.policy
        pol.operator = "ghost"
        rep = contain_exposure(self.before, self.after, pol)
        self.assertEqual(rep["reason"], "baseline_conflict")

    def test_baseline_conflict_unreadable_business(self):
        # 在 AFTER 上先把操作员对 obj_public 的对象允许删掉，制造基线不可读
        self.after.man.object_rules = [
            r for r in self.after.man.object_rules
            if not (r.object_id == "obj_public" and r.principal == "g_ops")]
        # g_all 的允许仍在 => 还需让 op 不命中 g_all：op 只在 g_ops，已满足
        self.after._build_object_masks()
        self.after._build_readability()
        rep = contain_exposure(self.before, self.after, self.policy)
        self.assertEqual(rep["status"], "no_solution")
        self.assertEqual(rep["reason"], "baseline_conflict")
        self.assertIn("obj_public", rep["detail"][0])

    def test_business_retention_conflict(self):
        # 确定性夹具：敏感对象与业务对象是同一个，只有一条路径；
        # 操作员在 BEFORE 被对象层 deny 挡住，恢复后 allow 回归形成新增曝光，
        # 唯一候选能堵死曝光，却同时切断该业务对象的最后一条路径。
        common = {
            "users": [{"id": "op", "groups": ["g_ops"]}],
            "groups": [{"id": "g_ops", "parents": []}],
            "objects": [
                {"id": "da", "type": "directory"},
                {"id": "obj_x", "type": "file"}],
            "entries": [
                {"id": "ea", "path": "a", "object_id": "da"},
                {"id": "ex", "path": "a/x", "object_id": "obj_x"}],
        }
        before_d = dict(common)
        before_d.update({
            "manifest_id": "rc-before",
            "path_rules": [
                {"id": "pa_ops", "path": "a", "principal": "g_ops", "effect": "allow"}],
            "object_rules": [
                {"id": "ox_deny", "object_id": "obj_x", "principal": "g_ops",
                 "effect": "deny"}],
            "sensitive_objects": ["obj_x"],
            "business_objects": ["obj_x"],
        })
        after_d = json.loads(json.dumps(before_d))
        after_d["manifest_id"] = "rc-after"
        # 恢复带回对象 allow（与既有 deny 同主体，deny 优先仍不可读），
        # 因此同时移除前置 deny，使操作员恢复后可读 => 新增曝光
        after_d["object_rules"] = [
            {"id": "ox_allow", "object_id": "obj_x", "principal": "g_ops",
             "effect": "allow"}]
        before = eval_manifest(before_d)
        after = eval_manifest(after_d)
        policy = load_policy({
            "policy_id": "rc-p", "operator": "op",
            "sensitive_objects": ["obj_x"],
            "business_objects": ["obj_x"],
            "candidates": [
                {"id": "c1", "action": "add_path_rule", "cost": 1,
                 "path": "a", "principal": "g_ops", "effect": "deny",
                 "rule_id": "r1"}]
        }, "rc-p", before.man, after.man)
        rep = contain_exposure(before, after, policy)
        self.assertEqual(rep["status"], "no_solution")
        self.assertEqual(rep["reason"], "business_retention_conflict")
        self.assertIn("obj_x", rep["detail"][0])


class BusinessChainRecoveryTests(unittest.TestCase):
    """补测：业务链恢复——多硬链接业务对象必须为操作员保住至少一条路径。"""

    def _manifests(self):
        common = {
            "users": [{"id": "op", "groups": ["g_ops"]},
                      {"id": "u1", "groups": ["g_emp"]}],
            "groups": [{"id": "g_ops", "parents": []},
                       {"id": "g_emp", "parents": []}],
            "objects": [
                {"id": "da", "type": "directory"},
                {"id": "db", "type": "directory"},
                {"id": "biz", "type": "file"},
                {"id": "sec", "type": "file"}],
            "entries": [
                {"id": "ea", "path": "a", "object_id": "da"},
                {"id": "eb", "path": "b", "object_id": "db"},
                {"id": "ebiz1", "path": "a/biz", "object_id": "biz"},
                {"id": "ebiz2", "path": "b/biz", "object_id": "biz"},
                {"id": "esec", "path": "a/sec", "object_id": "sec"}],
        }
        before = dict(common)
        before.update({
            "manifest_id": "chain-before",
            "path_rules": [
                {"id": "pa", "path": "a", "principal": "g_ops", "effect": "allow"},
                {"id": "pb", "path": "b", "principal": "g_ops", "effect": "allow"},
                {"id": "pae", "path": "a", "principal": "g_emp", "effect": "deny"}],
            "object_rules": [
                {"id": "ob1", "object_id": "biz", "principal": "g_ops", "effect": "allow"},
                {"id": "os1", "object_id": "sec", "principal": "g_emp", "effect": "deny"}],
            "sensitive_objects": ["sec"],
            "business_objects": ["biz"],
        })
        after = json.loads(json.dumps(before))
        after["manifest_id"] = "chain-after"
        after["path_rules"] = [
            {"id": "pa", "path": "a", "principal": "g_ops", "effect": "allow"},
            {"id": "pb", "path": "b", "principal": "g_ops", "effect": "allow"},
            {"id": "pae2", "path": "a", "principal": "g_emp", "effect": "allow"}]
        after["object_rules"] = [
            {"id": "ob1", "object_id": "biz", "principal": "g_ops", "effect": "allow"},
            {"id": "os2", "object_id": "sec", "principal": "g_emp", "effect": "allow"}]
        return before, after

    def test_chain_retained_while_exposure_contained(self):
        before_d, after_d = self._manifests()
        before = eval_manifest(before_d)
        after = eval_manifest(after_d)
        from rs.policy import Candidate
        policy = load_policy({
            "policy_id": "p", "operator": "op",
            "sensitive_objects": ["sec"],
            "business_objects": ["biz"],
            "candidates": [
                {"id": "c_deny_a_emp", "action": "add_path_rule", "cost": 3,
                 "path": "a", "principal": "g_emp", "effect": "deny",
                 "rule_id": "r1"}]
        }, "p", before.man, after.man)
        rep = contain_exposure(before, after, policy)
        self.assertEqual(rep["status"], "optimal")
        # 操作员的两条业务路径中至少一条保留
        retained = rep["retained_paths"][0]["retained_entry"]["path"]
        self.assertIn(retained, ("a/biz", "b/biz"))

    def test_all_chain_paths_cut_is_conflict(self):
        before_d, after_d = self._manifests()
        before = eval_manifest(before_d)
        after = eval_manifest(after_d)
        policy = load_policy({
            "policy_id": "p", "operator": "op",
            "sensitive_objects": ["sec"],
            "business_objects": ["biz"],
            # 对 g_ops 在 a 和 b 同时 deny 的两个候选，任一组合若全选会切断 biz，
            # 但单独只堵 a 不会（b/biz 仍通），因此这里断言求解器不会选出全切断组合
            "candidates": [
                {"id": "c_a", "action": "add_path_rule", "cost": 1,
                 "path": "a", "principal": "g_ops", "effect": "deny", "rule_id": "ra"},
                {"id": "c_b", "action": "add_path_rule", "cost": 1,
                 "path": "b", "principal": "g_ops", "effect": "deny", "rule_id": "rb"}]
        }, "p", before.man, after.man)
        rep = contain_exposure(before, after, policy)
        if rep["status"] == "optimal":
            # 无论选什么，biz 必须仍有保留路径
            self.assertTrue(rep["retained_paths"])


class IncrementalPatchEquivalenceTests(unittest.TestCase):
    """增量补丁判定必须与“深拷贝 + 全量重求”的参考实现逐条等价。"""

    def _manifest(self, *, with_break: bool):
        d = {
            "manifest_id": "patch",
            "users": [
                {"id": "u1", "groups": ["g1"]},
                {"id": "u2", "groups": ["g2"]}],
            "groups": [
                {"id": "g1", "parents": []},
                {"id": "g2", "parents": ["g1"]}],
            "objects": [
                {"id": "da", "type": "directory"},
                {"id": "db", "type": "directory"},
                {"id": "f1", "type": "file"},
                {"id": "f2", "type": "file"}],
            "entries": [
                {"id": "ea", "path": "a", "object_id": "da"},
                {"id": "eb", "path": "a/b", "object_id": "db",
                 **({"inherit_break": True} if with_break else {})},
                {"id": "e1", "path": "a/f1", "object_id": "f1"},
                {"id": "e2", "path": "a/b/f2", "object_id": "f2"}],
            "path_rules": [
                {"id": "pa1", "path": "a", "principal": "g1", "effect": "allow"},
                {"id": "pb1", "path": "a/b", "principal": "g2", "effect": "allow"}],
            "object_rules": [
                {"id": "o1", "object_id": "f1", "principal": "g1", "effect": "allow"},
                {"id": "o2", "object_id": "f2", "principal": "g2", "effect": "allow"}],
        }
        return d

    def _full_eval_readable(self, after: Evaluation, cand: Candidate) -> dict[str, set[str]]:
        """参考实现：真实打补丁并全量重求，返回 eid -> 候选后可读用户集合。"""
        import copy
        man = copy.deepcopy(after.man)
        if cand.action == "add_path_rule":
            man.path_rules.append(PathRule(
                cand.rule_id, cand.path, cand.principal, "deny", "traverse"))
        elif cand.action == "add_object_rule":
            man.object_rules.append(ObjectRule(
                cand.rule_id, cand.object_id, cand.principal, "deny"))
        elif cand.action == "remove_path_rule":
            man.path_rules = [r for r in man.path_rules if r.rule_id != cand.rule_id]
        else:
            man.object_rules = [r for r in man.object_rules if r.rule_id != cand.rule_id]
        return Evaluation(man).readable_users

    def _candidates(self) -> list[Candidate]:
        return [
            Candidate("c_add_path", 1, "add_path_rule", "rp1",
                      path="a", principal="g2", effect="deny"),
            Candidate("c_add_obj", 1, "add_object_rule", "ro1",
                      object_id="f1", principal="g1", effect="deny"),
            Candidate("c_rm_path", 1, "remove_path_rule", "pa1"),
            Candidate("c_rm_obj", 1, "remove_object_rule", "o1"),
        ]

    def test_equivalent_with_and_without_inherit_break(self):
        for with_break in (False, True):
            with self.subTest(inherit_break=with_break):
                after = eval_manifest(self._manifest(with_break=with_break))
                file_eids = [eid for eid, ev in after.entry_evals.items()
                             if not ev.is_directory]
                for cand in self._candidates():
                    eff = PatchEffect(cand, after)
                    blocked = blocked_principals_by_entry(eff, after)
                    full_readable = self._full_eval_readable(after, cand)
                    for eid in file_eids:
                        for uid, um in after.user_masks.items():
                            # 增量判定：基线可读且未命中候选后的拒绝主体位
                            baseline = uid in after.readable_users.get(eid, set())
                            inc_readable = baseline and not (um & blocked.get(eid, 0))
                            ref_readable = uid in full_readable.get(eid, set())
                            self.assertEqual(
                                inc_readable, ref_readable,
                                msg=f"{cand.cid}/{eid}/{uid} 最终可读性不一致")


class SynthSmokeTests(unittest.TestCase):
    def test_small_synth_end_to_end(self):
        with tempfile.TemporaryDirectory() as td:
            paths = generate_triplet(td, scale="small")
            before = Evaluation(load_manifest(
                json.load(open(paths["before.json"], encoding="utf-8")), "before"))
            after = Evaluation(load_manifest(
                json.load(open(paths["after.json"], encoding="utf-8")), "after"))
            policy = load_policy(
                json.load(open(paths["policy.json"], encoding="utf-8")),
                "policy", before.man, after.man)
            self.assertTrue(
                any(x.code == "group_cycle" for x in after.diagnostics))
            self.assertTrue(
                any(x.code in ("entry_missing_parent", "object_type_conflict")
                    for x in after.diagnostics))
            cmp_rep = compare_manifests(before, after, policy)
            self.assertGreaterEqual(cmp_rep["exposure_count"], 1)
            con_rep = contain_exposure(before, after, policy)
            self.assertIn(con_rep["status"], ("optimal", "no_solution"))
            if con_rep["status"] == "optimal":
                self.assertLessEqual(len(con_rep["solution"]), 16)
                # 所有业务对象都有保留路径
                self.assertEqual(
                    {r["business_object_id"] for r in con_rep["retained_paths"]},
                    set(policy.business) & set(after.man.objects))


if __name__ == "__main__":
    unittest.main(verbosity=2)
