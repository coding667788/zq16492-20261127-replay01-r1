"""restorescope 命令行入口。

用法:
    python rs_cli.py compare BEFORE AFTER POLICY [-o OUT.json]
    python rs_cli.py contain BEFORE AFTER POLICY [-o OUT.json]
    python rs_cli.py synth OUT_DIR [--scale small|medium|large] [--seed N]
                                   [--no-cycles] [--no-hardlinks] [--no-flaws]
                                   [--no-breaks]

始终以 UTF-8 读写 JSON；诊断信息内嵌在输出 JSON 的 diagnostics 字段中。
"""

from __future__ import annotations

import argparse
import json
import os
import sys

# 允许在 python -I 隔离模式下从脚本所在目录导入 rs 包
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from rs.compare import compare_manifests  # noqa: E402
from rs.contain import contain_exposure  # noqa: E402
from rs.evaluator import Evaluation  # noqa: E402
from rs.model import load_manifest_file  # noqa: E402
from rs.policy import load_policy_file  # noqa: E402
from rs.synth import generate_triplet  # noqa: E402


def _dump(payload: dict, out: str | None) -> None:
    text = json.dumps(payload, ensure_ascii=False, indent=2)
    if out:
        with open(out, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        print(f"已写入 {out}")
    else:
        sys.stdout.buffer.write(text.encode("utf-8") + b"\n")


def _load_all(before_path: str, after_path: str, policy_path: str):
    before_m = load_manifest_file(before_path)
    after_m = load_manifest_file(after_path)
    policy = load_policy_file(policy_path, before_m, after_m)
    before = Evaluation(before_m, before_path)
    after = Evaluation(after_m, after_path)
    return before, after, policy


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="rs_cli", description="备份恢复前权限离线审计")
    sub = parser.add_subparsers(dest="cmd", required=True)

    for name in ("compare", "contain"):
        sp = sub.add_parser(name)
        sp.add_argument("before")
        sp.add_argument("after")
        sp.add_argument("policy")
        sp.add_argument("-o", "--out", default=None)

    sp = sub.add_parser("synth")
    sp.add_argument("out_dir")
    sp.add_argument("--scale", choices=("small", "medium", "large"), default="medium")
    sp.add_argument("--seed", type=int, default=20261127)
    sp.add_argument("--no-cycles", action="store_true")
    sp.add_argument("--no-hardlinks", action="store_true")
    sp.add_argument("--no-flaws", action="store_true")
    sp.add_argument("--no-breaks", action="store_true")

    args = parser.parse_args(argv)

    if args.cmd == "synth":
        paths = generate_triplet(
            args.out_dir, scale=args.scale, seed=args.seed,
            hardlinks=not args.no_hardlinks, group_cycles=not args.no_cycles,
            flaws=not args.no_flaws, inherit_breaks=not args.no_breaks,
        )
        print(json.dumps(paths, ensure_ascii=False, indent=2))
        return 0

    before, after, policy = _load_all(args.before, args.after, args.policy)
    if args.cmd == "compare":
        payload = compare_manifests(before, after, policy)
    else:
        payload = contain_exposure(before, after, policy)
    _dump(payload, args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
