# restorescope — 备份恢复前权限离线审计

`restorescope` 是一个**纯离线、只读**的权限审计工具，用于在备份恢复前评估两份
合成快照清单（恢复前 BEFORE / 恢复后 AFTER）之间的权限变化，并在约束下寻找
最小成本的收紧方案。仅依赖 Windows Python 3.12 标准库，不访问任何真实系统资源。

## 1. 能力概览

| 子命令 | 作用 |
| --- | --- |
| `compare BEFORE AFTER POLICY` | 列出恢复前不可读、恢复后可读的敏感对象新增曝光；逐用户给出最短授权路径与首个变化规则；枚举硬链接（多目录项引用同一对象）被堵但别名仍可读的残留 |
| `contain BEFORE AFTER POLICY` | 在不超过 16 个候选收紧变更内，求消除全部新增曝光的最小成本组合，并强制恢复操作员对每个业务对象保留至少一条可读路径 |
| `synth OUT_DIR` | 确定性生成 BEFORE/AFTER/POLICY 三份合成清单及元数据，含组环、硬链接、继承边界与清单缺陷 |

输出均为 UTF-8 JSON（`-o` 落盘，否则写标准输出），所有数据问题收录在
`diagnostics` 字段，不通过异常中断审计。

## 2. 清单格式

三份输入均为 JSON 对象。BEFORE 与 AFTER 是同构的快照清单，POLICY 提供审计参数。

### 2.1 快照清单（BEFORE/AFTER）

```jsonc
{
  "manifest_id": "string",
  "users":   [ { "id": "u1", "groups": ["g1"] } ],
  "groups":  [ { "id": "g1", "parents": ["g0"] } ],   // 组嵌套，允许成环
  "objects": [ { "id": "obj1", "type": "file" } ],     // type: file | directory
  "entries": [                                         // 目录项：相对路径 -> 对象
    { "id": "e1", "path": "a/b/f.dat", "object_id": "obj1",
      "inherit_break": false }
  ],
  "path_rules": [   // 目录遍历权（traverse）
    { "id": "pr1", "path": "a/b", "principal": "g1",
      "effect": "allow", "kind": "traverse" }
  ],
  "object_rules": [ // 对象读权限
    { "id": "or1", "object_id": "obj1", "principal": "u1",
      "effect": "deny" }
  ],
  "sensitive_objects": ["obj1"],
  "business_objects":  ["obj2"],
  "inheritance_breaks": ["a/b"]   // 可选，等价于在对应目录项上写 inherit_break
}
```

约定与规则：

- **路径**：正斜杠相对路径，根目录规则写作 `"/"`（内部规范化为空串）。
  不允许 `..`；前导/尾随斜杠与 `.` 段会被规范化。
- **多目录项引用同一对象**即硬链接/路径别名：每个目录项的访问都**独立**检查
  其自身整条祖先链的遍历权，彼此不共享结论。
- **主体（principal）**可以是用户或组；组成员关系沿 `parents` 传递展开，
  组环安全收敛（环上主体彼此等价），并在 `diagnostics` 报 `group_cycle`。
- **路径层规则沿继承链匹配**：某目录显式 `inherit_break` 后，其累积掩码从
  自身规则重新开始，远端祖先规则对该节点及其子孙不再适用。
- **对象层拒绝覆盖对象允许**；显式组拒绝与用户允许同时命中时判定拒绝。
- **权限规则缺失默认拒绝**：必须同时满足路径层（整条祖先链可遍历）与
  对象层（对象读允许）两个条件，目录项才对某用户可读。

### 2.2 策略文件（POLICY）

```jsonc
{
  "policy_id": "p1",
  "operator": "op",                 // 恢复操作员（用户或组），业务保留约束的主体
  "sensitive_objects": ["obj1"],    // 给出则覆盖清单标签，缺省沿用 AFTER 标签
  "business_objects":  ["obj2"],
  "candidates": [                    // 收紧型候选变更，最多 16 个
    { "id": "c1", "action": "add_path_rule", "cost": 5,
      "path": "a/b", "principal": "g1", "effect": "deny", "rule_id": "rc1" },
    { "id": "c2", "action": "remove_path_rule", "cost": 9, "rule_id": "pr9" },
    { "id": "c3", "action": "add_object_rule", "cost": 2,
      "object_id": "obj1", "principal": "g1", "effect": "deny", "rule_id": "rc3" },
    { "id": "c4", "action": "remove_object_rule", "cost": 3, "rule_id": "or9" }
  ]
}
```

候选只允许**收紧**：新增规则必须是 `deny`；被移除的规则必须是 `allow`。
任何放宽型候选在加载期被拒绝并记入 `diagnostics`。

## 3. 评估语义（决策口径）

对用户 `U`、目录项 `E`（位于目录节点 `N`，指向对象 `O`）：

1. 展开 `U` 的有效主体集合（用户 + 传递可达的全部组，环安全）。
2. **路径层**：沿 `N` 的有效继承链（遇 `inherit_break` 截断）累积 allow/deny
   位掩码。可遍历 ⇔ 有效掩码与累积 deny 无交集，且与累积 allow 有交集。
3. **对象层**：对 `O` 的对象规则求位掩码。可读 ⇔ 无 deny 交集且有 allow 交集。
4. 两者同时成立才最终可读；任一缺失即默认拒绝。

位掩码按主体稳定编号，用户按有效掩码分组缓存，使“每条目 × 每用户”的开销
退化为“每条目 × 不同掩码组合数”，支撑数十万对象规模。

## 4. compare 输出要点

- `new_exposures[]`：每个“恢复前不可读、恢复后可读”的 `(用户, 敏感对象)` 对。
  - `authorizing_path`：该用户恢复后可读路径中**最短**的一条（深度优先、
    路径字典序、目录项 id 兜底）。
  - `first_change`：沿有效继承链自根向节点、再到对象层，找到的**首个**
    决策差异，归因类型包括 `rule_added` / `rule_removed` /
    `rule_effect_changed` / `group_membership` / `entry_added` /
    `object_added`。
  - `all_readable_paths_after`：恢复后该对象对该用户的全部可读路径。
- `hardlink_residuals.before|after`：同一对象的某条目录项被堵、但另一条
  硬链接仍可读的残留情况，含被堵路径的首个失败检查点 `block_reason` 与
  仍可读的替代路径 `still_readable_via`。

## 5. contain 求解与无解分类

求解器对每个候选做**增量补丁判定**（复用基线位掩码，不深拷贝整清单、不
全量重求），把曝光对与业务路径分别压成候选位签名，再用分支限界枚举
（候选 ≤ 16，最多 65536 组合，带成本/变更数剪枝与记忆化）。

最优解排序：**总成本升序 → 变更数升序 → 候选 id 字典序**。
`retained_paths` 给出每个业务对象在选定方案下仍对操作员畅通的最短路径。

无解时严格区分三类原因：

| reason | 触发条件 |
| --- | --- |
| `baseline_conflict` | 操作员在 AFTER 基线下对某业务对象已无任何可读路径，或 operator 不是已知主体 |
| `insufficient_candidates` | 即使应用全部候选，仍有新增曝光无法堵死 |
| `business_retention_conflict` | 全集能覆盖曝光，但任何覆盖组合都会切断某业务对象的最后一条操作员可读路径 |

## 6. 复跑命令

所有命令均在 `restorescope/` 目录下，使用隔离模式 `-I`（忽略环境变量与
当前目录，防止被植入的同名模块劫持）：

```powershell
# 手算例
python -I rs_cli.py compare examples/handworked/before.json examples/handworked/after.json examples/handworked/policy.json
python -I rs_cli.py contain examples/handworked/before.json examples/handworked/after.json examples/handworked/policy.json

# 单元测试（25 个，含路径别名、组环、继承边界、业务链恢复、增量等价性）
python -I run_tests.py

# 生成合成数据（small / medium / large）
python -I rs_cli.py synth examples/synth_medium --scale medium
python -I rs_cli.py compare examples/synth_medium/before.json examples/synth_medium/after.json examples/synth_medium/policy.json -o cmp.json
python -I rs_cli.py contain examples/synth_medium/before.json examples/synth_medium/after.json examples/synth_medium/policy.json -o con.json
```

## 7. 手算例（examples/handworked）

目录 `a/b` 设继承边界；对象 `obj_salary` 同时挂在 `a/b/salary.dat` 与
`alias/salary.dat` 两条目录项上（硬链接）。

- BEFORE：员工组 `g_emp` 在 `a/b` 无遍历允许，且 `obj_salary` 对 `g_emp`
  显式 deny；`alias` 路径对 `g_emp` 显式 deny。
- AFTER：恢复带回 `a/b` 对 `g_emp` 的 allow，并把对象 deny 换成 allow，
  于是 alice、bob 对 `obj_salary`、`obj_plan` 形成 4 个新增曝光，首个变化
  规则归因为新增的 `pr_b_allow_emp`。
- 硬链接残留：`alias/salary.dat` 仍被 `pr_alias_deny_emp` 堵住，但
  `a/b/salary.dat` 可读。
- contain：候选 `c1`（在 `a/b` 重新对 `g_emp` deny，成本 5）即可消除全部
  曝光，同时操作员 `op` 对业务对象 `obj_ledger`、`obj_public` 的可读路径
  不受影响。

## 8. 合成数据的范围

`rs/synth.py` 以固定种子（默认 20261127）确定性生成，可复现。三档规模：

| scale | 用户 | 组 | 目录 | 文件对象 | 硬链接别名 | 候选 |
| --- | --- | --- | --- | --- | --- | --- |
| small  | 8 | 5 | 12 | 30 | 4 | ≤16 |
| medium | 40 | 13 | 80 | 400 | 24 | ≤16 |
| large  | 500 | 61 | 20,000 | 200,000 | 2,000 | 16 |

large 档约 **22 万个对象 / 22 万+ 目录项**，贴合“对象数十万”的审计规模。

每份合成数据刻意覆盖：

- **组环**：让基础组 `g000` 反向引用 `g003` 形成嵌套环，验证环安全展开。
- **路径别名（硬链接）**：随机给文件对象追加 `alias_*` 目录项。
- **继承边界**：随机在 3 个目录上设置 `inherit_break`。
- **清单缺陷（仅 AFTER）**：一条缺父级目录项（`entry_missing_parent`）与
  一处对象类型冲突（文件对象被当作目录使用，`object_type_conflict`）。
- **受控曝光**：独立的 `g_restore` 叶子组仅含约 5%（且至少 2 个）用户，
  敏感对象的新增曝光集中在该组，避免全员曝光导致输出爆炸。
- **业务保留**：恢复操作员对每个目录都有遍历权、对每个业务对象有对象
  allow，保证基线存在可读路径，使 contain 的保留约束成为可检验不变量。

`synth_meta.json` 记录规模计数、组环、硬链接、继承边界、注入缺陷与曝光
计划，便于人工核对。large 档因 JSON 体积约 60 MB/份，不随仓库预置，按
第 6 节命令现场生成；实测在普通开发机上 compare/contain 端到端各约 30 秒
（含 JSON 解析与缩进写盘），其中纯计算 compare≈3s、contain≈5s。

## 9. 目录结构

```
restorescope/
  rs_cli.py                 命令行入口（支持 python -I）
  run_tests.py              测试启动器（隔离模式跑全部 unittest）
  rs/
    model.py                数据模型、路径规范化、清单加载与缺陷校验
    principals.py           主体位序、组环安全展开、有效主体掩码
    evaluator.py            继承链位掩码传播与可读性判定
    policy.py               POLICY 加载与候选校验
    compare.py              compare：新增曝光、首个变化规则、硬链接残留
    contain.py              contain：增量补丁、分支限界枚举、无解分类
    synth.py                确定性合成数据生成器
    diagnostics.py          诊断条目
  examples/handworked/      手算例三份清单
  tests/test_restorescope.py  25 个单元测试
```

## 10. 诊断代码一览

加载期诊断（全部收录在输出 JSON 的 `diagnostics`，不抛异常中断审计）：

- 主体/对象：`bad_user`、`bad_group`、`bad_object`、`dup_user`、`dup_group`、
  `dup_object`、`group_cycle`、`missing_operator`、`unknown_operator`。
- 目录项：`bad_path`、`bad_entry`、`dup_entry`、`entry_unknown_object`、
  `entry_missing_parent`、`entry_parent_not_dir`、`object_type_conflict`、
  `orphan_inherit_break`。
- 规则：`bad_path_rule`、`bad_object_rule`、`rule_unknown_principal`、
  `rule_unknown_path`、`rule_unknown_object`。
- 候选：`bad_candidate`、`candidate_not_restrictive`、`dup_candidate`、
  `too_many_candidates`。

缺陷目录项会被标记为不可达并从评估中排除，其子孙的不可达沿父链按路径深度
单趟传播；其余正常数据不受影响。
