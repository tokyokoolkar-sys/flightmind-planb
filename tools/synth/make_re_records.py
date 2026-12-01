#!/usr/bin/env python3
"""Build synthetic CAT021 records whose Reserved Expansion (RE) carries REF 1.4 content.

Writes three files to --out-dir:
  re_records.hex    one record per line: "<id> <hex>"
  re_expected.json  the expected REF 1.4 values of every record, computed here from the
                    vendored spec (bit widths, LSB, scale, constraints), not from the decoder
  re_records.pcap   classic little-endian pcap (microsecond magic, Ethernet linktype 1). Each
                    frame is Ethernet / IPv4 / UDP to port 21 holding one CAT021 block.

Spec files read: crates/flightmind-core/specs/asterix-specs/ref021-1.4.json and cat021-2.4.json.
Standard library only. Running it twice writes identical bytes.
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from fractions import Fraction
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
REF_SPEC_PATH = REPO_ROOT / "crates" / "flightmind-core" / "specs" / "asterix-specs" / "ref021-1.4.json"
CAT_SPEC_PATH = REPO_ROOT / "crates" / "flightmind-core" / "specs" / "asterix-specs" / "cat021-2.4.json"

CAT021 = 21
I010_FRN = 1
RE_FRN = 48
# Fixed values for I010 (SAC, SIC). The request does not name them.
SAC = 0x21
SIC = 0x42
RECORDS_PER_BLOCK = 10
BASE_TIMESTAMP_S = 1_796_058_000
FRAME_STEP_US = 1_000

# REF 1.4 items in FSPEC order. The REF FSPEC is one fixed octet: bit 0x80 is the first item.
REF_ITEM_ORDER = ["BPS", "SH", "NAV", "GAO", "SGV", "STA", "TNH", "MES"]

# Layout of each REF 1.4 item, as the vendored JSON nests it. A part is a spec element path
# (for example "SH/SH") or ("spare", bits). Spare bits are written as zero.
#   group:    parts in order, one octet-aligned bit string.
#   extended: each group is followed by one FX bit (1 when another group follows, else 0).
#   compound: sub-items, each with its own parts, selected by a 7-bits-per-octet FSPEC with FX.
REF_LAYOUT: dict[str, tuple[str, Any]] = {
    "BPS": ("group", [("spare", 4), "BPS/BPS"]),
    "SH": ("group", [("spare", 4), "SH/HDR", "SH/STAT", "SH/SH"]),
    "NAV": ("group", ["NAV/AP", "NAV/VN", "NAV/AH", "NAV/AM", ("spare", 4)]),
    "GAO": ("group", ["GAO"]),
    "SGV": ("extended", [["SGV/STP", "SGV/HTS", "SGV/HTT", "SGV/HRD", "SGV/GSS"], ["SGV/HGT"]]),
    "STA": ("extended", [["STA/ES", "STA/UAT", ("spare", 5)]]),
    "TNH": ("group", ["TNH"]),
    "MES": (
        "compound",
        [
            ("SUM", ["MES/SUM/M5", "MES/SUM/ID", "MES/SUM/DA", "MES/SUM/M1",
                     "MES/SUM/M2", "MES/SUM/M3", "MES/SUM/MC", "MES/SUM/PO"]),
            ("PNO", [("spare", 2), "MES/PNO/PIN", ("spare", 5), "MES/PNO/NO"]),
            ("EM1", ["MES/EM1/V", ("spare", 1), "MES/EM1/L", ("spare", 1), "MES/EM1/EM1"]),
            ("XP", [("spare", 2), "MES/XP/XP", "MES/XP/X5", "MES/XP/XC",
                    "MES/XP/X3", "MES/XP/X2", "MES/XP/X1"]),
            ("FOM", [("spare", 3), "MES/FOM/FOM"]),
            ("M2", ["MES/M2/V", ("spare", 1), "MES/M2/L", ("spare", 1), "MES/M2/MODE2"]),
        ],
    ),
}
MES_SUBS = [name for name, _ in REF_LAYOUT["MES"][1]]


# ---------------------------------------------------------------- spec reading

def _number(node: dict) -> Fraction:
    """A spec number: NumInt, NumDiv (numerator over denominator) or NumPow (base to exponent)."""
    tag, body = node["tag"], node["contents"]
    if tag == "NumInt":
        return Fraction(body)
    if tag == "NumDiv":
        return _number(body["numerator"]) / _number(body["denominator"])
    if tag == "NumPow":
        return Fraction(body["base"]) ** body["exponent"]
    raise ValueError(f"unsupported spec number {tag}")


def _element(node: dict, path: str) -> dict[str, Any]:
    bits = node["bitSize"]
    content = node["rule"]["contents"]
    tag, body = content["tag"], content["contents"]
    info: dict[str, Any] = {"path": path, "bits": bits, "kind": tag}
    if tag == "ContentQuantity":
        if body["signedness"]["tag"] != "Unsigned":
            raise ValueError(f"{path}: signed quantities are not handled here")
        info["lsb"] = _number(body["lsb"])
        info["constraints"] = [(c["tag"], _number(c["contents"])) for c in body["constraints"]]
    elif tag == "ContentTable":
        info["table"] = {int(code): label for code, label in body}
    elif tag == "ContentString":
        if body["tag"] != "StringOctal":
            raise ValueError(f"{path}: only octal strings are handled here")
        if bits % 3:
            raise ValueError(f"{path}: octal string width {bits} is not a multiple of 3")
    elif tag != "ContentRaw":
        raise ValueError(f"{path}: content {tag} is not handled here")
    return info


def load_elements(ref_path: Path) -> dict[str, dict[str, Any]]:
    """Every REF 1.4 element, keyed by its path of item names (for example "MES/M2/MODE2")."""
    spec = json.loads(ref_path.read_text(encoding="utf-8"))
    elements: dict[str, dict[str, Any]] = {}

    def visit(node: Any, trail: list[str]) -> None:
        if isinstance(node, list):
            for child in node:
                visit(child, trail)
            return
        if not isinstance(node, dict):
            return
        if "name" in node and "documentation" in node:
            trail = trail + [node["name"]]
        if "bitSize" in node and isinstance(node.get("rule"), dict):
            path = "/".join(trail)
            if path in elements:
                raise ValueError(f"duplicate element path {path}")
            elements[path] = _element(node, path)
            return
        for key, child in node.items():
            if key not in ("documentation", "remark"):
                visit(child, trail)

    for item in spec["contents"]["items"]:
        visit(item, [])
    return elements


def check_layout(elements: dict[str, dict[str, Any]]) -> None:
    """Every path in REF_LAYOUT must exist in the spec, and every item must be octet aligned."""
    used: set[str] = set()
    for name in REF_ITEM_ORDER:
        kind, body = REF_LAYOUT[name]
        if kind == "group":
            total = sum(p[1] if isinstance(p, tuple) else elements[p]["bits"] for p in body)
            used.update(p for p in body if isinstance(p, str))
        elif kind == "extended":
            total = 0
            for group in body:
                total += sum(p[1] if isinstance(p, tuple) else elements[p]["bits"] for p in group) + 1
                used.update(p for p in group if isinstance(p, str))
        else:
            total = 0
            for sub, parts in body:
                sub_total = sum(p[1] if isinstance(p, tuple) else elements[p]["bits"] for p in parts)
                if sub_total % 8:
                    raise ValueError(f"MES/{sub} is {sub_total} bits, not octet aligned")
                used.update(p for p in parts if isinstance(p, str))
                total += sub_total
        if kind != "compound" and total % 8:
            raise ValueError(f"REF item {name} is {total} bits, not octet aligned")
    missing = used - set(elements)
    if missing:
        raise ValueError(f"layout names paths the spec does not have: {sorted(missing)}")
    unused = set(elements) - used
    if unused:
        raise ValueError(f"spec elements not in the layout: {sorted(unused)}")


# ---------------------------------------------------------------- bit packing

class BitWriter:
    """Packs unsigned fields most significant bit first."""

    def __init__(self) -> None:
        self.bits: list[int] = []

    def put(self, value: int, width: int) -> None:
        if value < 0 or value >= 1 << width:
            raise ValueError(f"value {value} does not fit in {width} bits")
        for shift in range(width - 1, -1, -1):
            self.bits.append((value >> shift) & 1)

    def to_bytes(self) -> bytes:
        if len(self.bits) % 8:
            raise ValueError(f"{len(self.bits)} bits is not a whole number of octets")
        out = bytearray()
        for start in range(0, len(self.bits), 8):
            byte = 0
            for bit in self.bits[start:start + 8]:
                byte = (byte << 1) | bit
            out.append(byte)
        return bytes(out)


def fx_fspec(flags: list[bool]) -> bytes:
    """An FX-extended FSPEC: 7 presence bits per octet (bit 0x80 first), FX in bit 0x01."""
    octets = max(1, -(-len(flags) // 7))
    out = bytearray()
    for octet in range(octets):
        byte = 0
        for pos in range(7):
            index = octet * 7 + pos
            if index < len(flags) and flags[index]:
                byte |= 0x80 >> pos
        if octet < octets - 1:
            byte |= 0x01
        out.append(byte)
    return bytes(out)


# ---------------------------------------------------------------- REF 1.4 encoding

class Case:
    """One record's Reserved Expansion: which REF items and MES sub-items are present, and the
    raw value of each element path. Elements not given a raw value are written as 0."""

    def __init__(self, label: str, items: list[str] | None, raw: dict[str, int] | None = None,
                 subs: list[str] | None = None) -> None:
        self.label = label
        self.items = items
        self.raw = dict(raw or {})
        self.subs = list(MES_SUBS) if subs is None else list(subs)


def _write_parts(parts: list, raw: dict[str, int], elements: dict, bits: BitWriter,
                 paths: list[str]) -> None:
    for part in parts:
        if isinstance(part, tuple):
            bits.put(0, part[1])
        else:
            bits.put(raw.get(part, 0), elements[part]["bits"])
            paths.append(part)


def encode_item(name: str, case: Case, elements: dict) -> tuple[bytes, list[str]]:
    """The bytes of one present REF item, and the element paths it wrote, in order."""
    kind, body = REF_LAYOUT[name]
    paths: list[str] = []
    if kind == "group":
        bits = BitWriter()
        _write_parts(body, case.raw, elements, bits, paths)
        return bits.to_bytes(), paths
    if kind == "extended":
        bits = BitWriter()
        for index, group in enumerate(body):
            _write_parts(group, case.raw, elements, bits, paths)
            bits.put(1 if index < len(body) - 1 else 0, 1)
        return bits.to_bytes(), paths
    # compound
    present = [sub for sub, _ in body if sub in case.subs]
    if not present:
        raise ValueError(f"{case.label}: MES is present with no sub-item")
    unknown_subs = set(case.subs) - set(MES_SUBS)
    if unknown_subs:
        raise ValueError(f"{case.label}: unknown MES sub-items {sorted(unknown_subs)}")
    out = bytearray(fx_fspec([sub in case.subs for sub, _ in body]))
    for sub, parts in body:
        if sub not in case.subs:
            continue
        bits = BitWriter()
        _write_parts(parts, case.raw, elements, bits, paths)
        out += bits.to_bytes()
    return bytes(out), paths


def encode_re(case: Case, elements: dict) -> tuple[bytes, dict[str, list[str]]]:
    """The RE content: the REF FSPEC octet, then each present item. Returns the bytes and the
    element paths written per item."""
    flags = [name in (case.items or []) for name in REF_ITEM_ORDER]
    content = bytearray([sum(0x80 >> i for i, flag in enumerate(flags) if flag)])
    written: dict[str, list[str]] = {}
    for name, flag in zip(REF_ITEM_ORDER, flags):
        if flag:
            body, paths = encode_item(name, case, elements)
            content += body
            written[name] = paths
    all_paths = {p for paths in written.values() for p in paths}
    stray = sorted(set(case.raw) - all_paths)
    if stray:
        raise ValueError(f"{case.label}: raw values for absent elements {stray}")
    return bytes(content), written


# ---------------------------------------------------------------- expected values

_OPS = {
    "GreaterThanOrEqualTo": lambda value, bound: value >= bound,
    "LessThanOrEqualTo": lambda value, bound: value <= bound,
}


def expected_entry(el: dict, raw: int) -> dict[str, Any]:
    entry: dict[str, Any] = {"kind": el["kind"], "raw": raw}
    kind = el["kind"]
    if kind == "ContentTable":
        entry["value"] = raw
        entry["label"] = el["table"].get(raw)
    elif kind == "ContentQuantity":
        physical = Fraction(raw) * el["lsb"]
        entry["value"] = float(physical)
        entry["lsb"] = f"{el['lsb'].numerator}/{el['lsb'].denominator}"
        entry["constraints_ok"] = all(_OPS[tag](physical, bound) for tag, bound in el["constraints"])
    elif kind == "ContentString":
        entry["value"] = format(raw, f"0{el['bits'] // 3}o")
    else:
        entry["value"] = None
    return entry


# ---------------------------------------------------------------- CAT021 record and block

def build_record(case: Case, elements: dict) -> tuple[bytes, dict[str, Any]]:
    """One CAT021 record: FSPEC, I010, and RE when the case has items."""
    re_bytes = b""
    re_info: dict[str, Any] | None = None
    if case.items is not None:
        content, written = encode_re(case, elements)
        length = len(content) + 1
        if length > 255:
            raise ValueError(f"{case.label}: RE length {length} does not fit the length octet")
        re_bytes = bytes([length]) + content
        re_info = {
            "L": length,
            "ref_fspec": f"{content[0]:02x}",
            "items": {
                path: expected_entry(elements[path], case.raw.get(path, 0))
                for name in REF_ITEM_ORDER if name in written
                for path in written[name]
            },
            "content_hex": content.hex(),
        }
    flags = [False] * (RE_FRN if case.items is not None else I010_FRN)
    flags[I010_FRN - 1] = True
    if case.items is not None:
        flags[RE_FRN - 1] = True
    record = fx_fspec(flags) + bytes([SAC, SIC]) + re_bytes
    return record, {"present": case.items is not None, "expected": re_info}


def block_of(records: list[bytes]) -> bytes:
    body = b"".join(records)
    length = len(body) + 3
    if length > 0xFFFF:
        raise ValueError("block longer than 65535 bytes")
    return bytes([CAT021]) + struct.pack(">H", length) + body


# ---------------------------------------------------------------- pcap

ETH_SRC = bytes([1, 2, 3, 4, 5, 6])
ETH_DST = bytes([7, 8, 9, 10, 11, 12])
IP_SRC = bytes([192, 168, 1, 1])
IP_DST = bytes([192, 168, 1, 2])
# As in crates/flightmind-core/tests/support/fixtures.rs: `.udp(21, 1234)` sets source 21, destination 1234.
UDP_SRC_PORT = 21
UDP_DST_PORT = 1234
IP_TTL = 20
IP_FLAG_DONT_FRAGMENT = 0x4000
PROTO_UDP = 17


def _ones_sum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for index in range(0, len(data), 2):
        total += (data[index] << 8) | data[index + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total


def udp_frame(payload: bytes) -> bytes:
    """Ethernet / IPv4 / UDP frame. The IPv4 and UDP checksums are both computed."""
    udp_len = 8 + len(payload)
    pseudo = IP_SRC + IP_DST + bytes([0, PROTO_UDP]) + struct.pack(">H", udp_len)
    udp_zero = struct.pack(">HHHH", UDP_SRC_PORT, UDP_DST_PORT, udp_len, 0)
    udp_sum = (~_ones_sum(pseudo + udp_zero + payload)) & 0xFFFF
    udp = struct.pack(">HHHH", UDP_SRC_PORT, UDP_DST_PORT, udp_len, udp_sum or 0xFFFF)
    ip_zero = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + udp_len, 0, IP_FLAG_DONT_FRAGMENT,
                          IP_TTL, PROTO_UDP, 0, IP_SRC, IP_DST)
    ip_sum = (~_ones_sum(ip_zero)) & 0xFFFF
    ip = ip_zero[:10] + struct.pack(">H", ip_sum) + ip_zero[12:]
    return ETH_DST + ETH_SRC + b"\x08\x00" + ip + udp + payload


def pcap_file(frames: list[bytes]) -> bytes:
    out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for index, frame in enumerate(frames):
        total_us = index * FRAME_STEP_US
        seconds, micros = BASE_TIMESTAMP_S + total_us // 1_000_000, total_us % 1_000_000
        out += struct.pack("<IIII", seconds, micros, len(frame), len(frame))
        out += frame
    return bytes(out)


# ---------------------------------------------------------------- cases

def _sample_values() -> dict[str, int]:
    """Mid-range values with one emergency code in each octal string."""
    return {
        "BPS/BPS": 2132,
        "SH/HDR": 1, "SH/STAT": 1, "SH/SH": 512,
        "NAV/AP": 1, "NAV/AM": 1,
        "GAO": 0xA5,
        "SGV/STP": 1, "SGV/GSS": 1000, "SGV/HGT": 64,
        "STA/ES": 1,
        "TNH": 0x8000,
        "MES/SUM/M5": 1,
        "MES/PNO/PIN": 0x1234, "MES/PNO/NO": 0x2AB,
        "MES/EM1/EM1": 0o7500,
        "MES/XP/XP": 1,
        "MES/FOM/FOM": 0x0F,
        "MES/M2/MODE2": 0o7700,
    }


def _subset(values: dict[str, int], items: list[str], subs: list[str]) -> dict[str, int]:
    keep = {}
    for path, raw in values.items():
        item = path.split("/")[0]
        if item not in items:
            continue
        if item == "MES" and path.split("/")[1] not in subs:
            continue
        keep[path] = raw
    return keep


def make_cases(elements: dict[str, dict[str, Any]]) -> list[Case]:
    cases: list[Case] = [Case("RE absent", None)]
    cases.append(Case("only BPS, raw 0 (lower constraint bound 0 hPa)", ["BPS"], {"BPS/BPS": 0}))
    cases.append(Case("only BPS, raw 4095 (upper constraint bound 409.5 hPa)", ["BPS"],
                      {"BPS/BPS": 4095}))
    cases.append(Case("only BPS, raw 2132", ["BPS"], {"BPS/BPS": 2132}))
    samples = _sample_values()
    for name in REF_ITEM_ORDER[1:]:
        subs = list(MES_SUBS) if name == "MES" else None
        cases.append(Case(f"only {name}, sample values", [name],
                          _subset(samples, [name], subs or []), subs))
    several = ["BPS", "SH", "NAV", "SGV", "STA", "TNH", "MES"]
    cases.append(Case("several items (no GAO)", several, _subset(samples, several, MES_SUBS)))
    cases.append(Case("all eight items, sample values", REF_ITEM_ORDER,
                      _subset(samples, REF_ITEM_ORDER, MES_SUBS)))
    cases.append(Case("all eight items, every element 0", REF_ITEM_ORDER,
                      {}))
    everything = {path: (1 << el["bits"]) - 1 for path, el in elements.items()}
    cases.append(Case("all eight items, every element at its maximum", REF_ITEM_ORDER, everything))
    for path in elements:
        item = path.split("/")[0]
        subs = [path.split("/")[1]] if item == "MES" else None
        for label, raw in (("minimum 0", 0), ("maximum", (1 << elements[path]["bits"]) - 1)):
            cases.append(Case(f"{path} alone at {label}", [item],
                              {path: raw}, subs))
    return cases


def generate(out_dir: Path) -> dict[str, Any]:
    ref_elements = load_elements(REF_SPEC_PATH)
    check_layout(ref_elements)
    cases = make_cases(ref_elements)

    records: list[dict[str, Any]] = []
    record_bytes: list[bytes] = []
    for index, case in enumerate(cases, start=1):
        data, info = build_record(case, ref_elements)
        record_bytes.append(data)
        frame = (index - 1) // RECORDS_PER_BLOCK
        records.append({
            "id": f"R{index:03d}",
            "description": case.label,
            "frame": frame,
            "record_index_in_block": (index - 1) % RECORDS_PER_BLOCK,
            "hex": data.hex(),
            "re_present": info["present"],
            "re": info["expected"],
        })

    frames: list[bytes] = []
    for start in range(0, len(record_bytes), RECORDS_PER_BLOCK):
        frames.append(udp_frame(block_of(record_bytes[start:start + RECORDS_PER_BLOCK])))

    out_dir.mkdir(parents=True, exist_ok=True)
    hex_lines = [f"{rec['id']} {rec['hex']}" for rec in records]
    (out_dir / "re_records.hex").write_text("\n".join(hex_lines) + "\n", encoding="ascii")
    expected = {
        "source": {
            "ref_spec": REF_SPEC_PATH.name,
            "cat_spec": CAT_SPEC_PATH.name,
            "re_frn": RE_FRN,
            "i010": {"sac": SAC, "sic": SIC},
        },
        "value_rules": {
            "ContentQuantity": "value = raw * spec LSB (float), constraints checked on the physical value",
            "ContentTable": "value = raw code (the spec label is in label)",
            "ContentString": "value = octal digits, most significant first, width/3 digits",
            "ContentRaw": "value = null; raw is the integer",
        },
        "records": records,
    }
    (out_dir / "re_expected.json").write_text(json.dumps(expected, indent=1) + "\n", encoding="utf-8")
    (out_dir / "re_records.pcap").write_bytes(pcap_file(frames))

    return {
        "records": len(records),
        "re_present": sum(1 for rec in records if rec["re_present"]),
        "re_absent": sum(1 for rec in records if not rec["re_present"]),
        "elements_per_record_max": max(len(rec["re"]["items"]) for rec in records if rec["re"]),
        "frames": len(frames),
        "out_dir": str(out_dir),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out-dir", type=Path, required=True)
    args = parser.parse_args(argv)
    summary = generate(args.out_dir)
    print(json.dumps(summary))
    return 0


if __name__ == "__main__":
    sys.exit(main())
