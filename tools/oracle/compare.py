"""Differential check of FlightMind envelopes against ast-tool-py decode output.

Usage:
    python compare.py ast <ast_decode.txt> <envelopes.ndjson> [--cat 21]

<ast_decode.txt> is the stdout of `ast-tool-py --empty-selection --cat 021 2.4 decode`.
<envelopes.ndjson> is the file written by `flightmind decode --ndjson` or `flightmind clean --envelopes`.

Records are matched by order. For each record the script compares:
  * the set of present top-level items (I010, I040, ... and RE/SP when present);
  * every element's raw integer, keyed by its item path (for example 040.ATP, or
    110.TID.(0).ALT for the first repetition). Spare bits and the `_ext` and `_spare`
    markers are not compared.

Prints `mismatches: N` and the first 10 mismatches. Exit code 0 means no mismatch.
"""

import argparse
import json
import re
import sys
from typing import Iterator, List, Optional, Set, Tuple

Leaf = Tuple[str, int]
Record = Tuple[Set[str], List[Leaf]]

AST_HEADER = re.compile(r"^\s*\[(.*?)\]:")
AST_SUBITEM = re.compile(r"^\s*subitem \((\d+)\)")
AST_ELEMENT = re.compile(r"Element: value: (-?\d+)")
AST_RECORD = re.compile(r"^\s+record: ")
AST_DATABLOCK = re.compile(r"^\s+datablock: cat=(\d+)")
AST_BOUNDARY = re.compile(r"^(timestamp:|\s+datagram:|\s+datablock:)")
AST_TOP_ITEM = re.compile(r"^(\d{3}|RE|SP)$")


class UnsupportedLine(Exception):
    pass


def parse_ast(path: str, cat: int) -> Iterator[Optional[Record]]:
    """Yield one entry per ast-tool-py record: a Record for category `cat`, else None."""
    current: Optional[Record] = None
    last_path: List[str] = []
    subitem: Optional[str] = None
    in_record = False
    current_cat: Optional[int] = None
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line_no, line in enumerate(f, 1):
            line = line.rstrip("\n")
            db = AST_DATABLOCK.match(line)
            if db:
                if in_record:
                    yield current
                in_record = False
                current = None
                current_cat = int(db.group(1))
                continue
            if AST_BOUNDARY.match(line):
                if in_record:
                    yield current
                in_record = False
                current = None
                continue
            if AST_RECORD.match(line):
                if in_record:
                    yield current
                in_record = True
                last_path = []
                subitem = None
                current = (set(), []) if current_cat == cat else None
                continue
            if not in_record or current is None:
                continue
            sub = AST_SUBITEM.match(line)
            if sub:
                # Repetition marker. A repeated element with no header of its own is
                # listed under this marker, so its path gets the index appended.
                subitem = sub.group(1)
                continue
            header = AST_HEADER.match(line)
            if header:
                last_path = re.findall(r"'([^']*)'", header.group(1))
                subitem = None
                if len(last_path) == 1 and AST_TOP_ITEM.match(last_path[0]):
                    current[0].add(last_path[0])
                continue
            element = AST_ELEMENT.search(line)
            if element:
                if not last_path:
                    raise UnsupportedLine(f"{path}:{line_no}: element with no item header")
                path_tokens = list(last_path)
                if subitem is not None:
                    path_tokens.append(f"({subitem})")
                current[1].append((".".join(path_tokens), int(element.group(1))))
                continue
            if "Element:" in line:
                raise UnsupportedLine(f"{path}:{line_no}: element form not handled: {line.strip()[:80]}")
    if in_record:
        yield current


def fm_leaves(node, prefix: List[str], out: List[Leaf]) -> None:
    """Collect (path, raw integer) for every leaf below `node`."""
    if isinstance(node, dict):
        if "raw" in node and not isinstance(node["raw"], (dict, list)):
            raw = node["raw"]
            value = int(raw, 16) if isinstance(raw, str) else int(raw)
            out.append((".".join(prefix), value))
            return
        for key, child in node.items():
            if key in ("_ext", "_spare"):
                continue
            fm_leaves(child, prefix + [key], out)
    elif isinstance(node, list):
        for i, child in enumerate(node):
            fm_leaves(child, prefix + [f"({i})"], out)


def parse_fm(path: str) -> Iterator[Tuple[int, Record]]:
    """Yield (category, record) for each envelope line, in file order."""
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            env = json.loads(line)
            asterix = env["asterix"]
            items = asterix["items"]
            present: Set[str] = set()
            leaves: List[Leaf] = []
            for key, child in items.items():
                name = key[1:] if key.startswith("I") else key
                present.add(name)
                fm_leaves(child, [name], leaves)
            yield asterix["category"], (present, leaves)


def describe_diff(ast_rec: Record, fm_rec: Record) -> str:
    ast_items, ast_leaves = ast_rec
    fm_items, fm_leaves_ = fm_rec
    parts = []
    if ast_items != fm_items:
        parts.append(
            f"items only in ast: {sorted(ast_items - fm_items)}, "
            f"only in fm: {sorted(fm_items - ast_items)}"
        )
    a = sorted(ast_leaves)
    b = sorted(fm_leaves_)
    if a != b:
        only_a = [x for x in a if x not in b]
        only_b = [x for x in b if x not in a]
        parts.append(f"ast-only leaves {only_a[:3]}, fm-only leaves {only_b[:3]}")
    return "; ".join(parts) if parts else "no difference"


def compare(ast_path: str, fm_path: str, cat: int) -> int:
    ast_records = [r for r in parse_ast(ast_path, cat) if r is not None]
    fm_records = []
    for category, rec in parse_fm(fm_path):
        if category != cat:
            print(f"note: envelope {len(fm_records)} has category {category}, expected {cat}")
        fm_records.append(rec)

    print(f"ast-tool-py records (cat {cat}): {len(ast_records)}")
    print(f"FlightMind envelopes: {len(fm_records)}")
    mismatches = []
    for index in range(max(len(ast_records), len(fm_records))):
        if index >= len(ast_records):
            mismatches.append((index, "no ast-tool-py record for this envelope"))
            continue
        if index >= len(fm_records):
            mismatches.append((index, "no FlightMind envelope for this ast-tool-py record"))
            continue
        a = ast_records[index]
        b = fm_records[index]
        if a[0] != b[0] or sorted(a[1]) != sorted(b[1]):
            mismatches.append((index, describe_diff(a, b)))

    print(f"mismatches: {len(mismatches)}")
    for index, text in mismatches[:10]:
        print(f"  record {index}: {text}")
    return 0 if not mismatches else 1


def main(argv: List[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="mode", required=True)
    p_ast = sub.add_parser("ast", help="compare with ast-tool-py decode output")
    p_ast.add_argument("ast_decode")
    p_ast.add_argument("envelopes")
    p_ast.add_argument("--cat", type=int, default=21)
    args = parser.parse_args(argv)
    try:
        return compare(args.ast_decode, args.envelopes, args.cat)
    except UnsupportedLine as exc:
        print(f"BLOCKED: {exc}")
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
