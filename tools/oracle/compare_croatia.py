"""Differential check of FlightMind envelopes against the Croatia asterix decoder (-jh output).

Usage:
    python compare_croatia.py <croatia.json> <envelopes.ndjson> [--cat 21] [--xml <definition.xml>]

<croatia.json> is the stdout of `asterix.exe -d <ini> -P -jh -f <pcap>`. It holds one JSON object per
record, separated by commas and newlines (not a JSON array).
<envelopes.ndjson> is the file written by `flightmind decode --ndjson`.
<definition.xml> is the Croatia category definition that the decoder loaded. It gives the bit width,
encoding and scale of each field.

Records are matched by order. For each Croatia field (FX and spare are skipped) the script:
  * maps the name to its FlightMind name (NAME_MAP; other names map to themselves);
  * converts the printed Croatia value back to the raw integer with the XML definition, and compares
    it with the FlightMind raw value;
  * for a scaled field, compares the printed decimal with the FlightMind value (tolerance 1e-7);
  * for a 6bitschar field whose FlightMind value is not null, compares that string with the Croatia string.
    A null FlightMind value is counted and is not a mismatch.

Also compared for every record: the set of present items.
Unmapped: a Croatia field whose mapped FlightMind name never appears in any envelope of the run.
When any exist, the script reports INCOMPLETE and exits 2. A mapped name that does appear in the run
but is missing from one envelope is a mismatch.

Exit codes: 0 no mismatch and nothing unmapped; 1 mismatch; 2 unmapped fields exist;
3 config error (XML cannot be read or is inconsistent, or a Croatia field has no XML definition).
"""
import argparse
import json
import re
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from decimal import Decimal
from typing import Dict, Iterator, List, NamedTuple, Optional, Set, Tuple

Key = Tuple[str, Optional[str]]  # (item, field); field is None for a single-value item
SKIP_CRO_FIELDS = {"FX", "spare"}
DEFAULT_XML = r"E:\ataspace\playground\asterix-decoder\install\config\asterix_cat021_2_4.xml"
VALUE_TOLERANCE = Decimal("1e-7")
WHOLE_LSB_TOLERANCE = Decimal("0.01")
ENCODINGS = {"unsigned", "signed", "hex", "octal", "6bitschar"}

# Croatia "item.field" -> FlightMind name. None: the FlightMind item is a single value with no field name.
NAME_MAP: Dict[str, Optional[str]] = {
    "008.CDTI_A": "CDTIA",
    "008.not_TCAS": "NOTTCAS",
    "020.ECAT": None,
    "070.Mode3A": "MODE3A",
    "073.time_reception_position": None,
    "075.time_reception_velocity": None,
    "080.TAddr": None,
    "090.NACp": "NACP",
    "090.NICbaro": "NICBARO",
    "090.NUCp_or_NIC": "NUCPNIC",
    "090.NUCr_or_NACv": "NUCRNACV",
    "130.Lat": "LAT",
    "130.Lon": "LON",
    "132.MAM": None,
    "140.geometric_height": None,
    "145.FL": None,
    "146.Alt": "ALT",
    "146.Source": "S",
    "151.TAS": "TAS",
    "152.MHdg": None,
    "155.BVR": "BVR",
    "157.GVR": "GVR",
    "160.GS": "GS",
    "160.TA": "TA",
    "170.TId": None,
}

# Copy of SIXBITCODE from E:\ataspace\playground\asterix-decoder\src\asterix\DataItemBits.cpp, lines 31-34.
SIXBITCODE = (
    " ", "A", "B", "C", "D", "E", "F", "G", "H", "I", "J", "K", "L", "M", "N", "O",
    "P", "Q", "R", "S", "T", "U", "V", "W", "X", "Y", "Z", " ", " ", " ", " ", " ",
    " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", " ",
    "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", " ", " ", " ", " ", " ", " ",
)


class FieldSpec(NamedTuple):
    bits: int
    encoding: str  # one of ENCODINGS
    scale: Optional[Decimal]


class ConfigError(Exception):
    """The XML definition or the Croatia output cannot be used with this script (exit code 3)."""


def path_of(key: Key) -> str:
    item, field = key
    return item if field is None else f"{item}.{field}"


def load_bits(xml_path: str) -> Tuple[Dict[Tuple[str, str], FieldSpec], Set[Tuple[str, str]]]:
    """Return ({(item, Croatia field name): FieldSpec}, {(item, name) defined more than once}).

    When a name is defined twice in one item, the first definition is kept. The duplicate is only
    an error if a printed Croatia field uses that name (see compare).
    """
    try:
        root = ET.parse(xml_path).getroot()
    except (OSError, ET.ParseError) as error:
        raise ConfigError(f"cannot read XML definition {xml_path}: {error}") from error
    specs: Dict[Tuple[str, str], FieldSpec] = {}
    duplicates: Set[Tuple[str, str]] = set()
    for item in root.iter("DataItem"):
        item_id = item.get("id")
        names: Set[str] = set()
        for bits in item.iter("Bits"):
            name = bits.findtext("BitsShortName")
            if name is None:
                raise ConfigError(f"item {item_id} has a Bits element without BitsShortName")
            if name in SKIP_CRO_FIELDS:
                continue
            if name in names:
                duplicates.add((item_id, name))
                continue
            names.add(name)
            if "bit" in bits.attrib:
                width = 1
            elif "from" in bits.attrib and "to" in bits.attrib:
                width = abs(int(bits.get("to")) - int(bits.get("from"))) + 1
            else:
                raise ConfigError(f"item {item_id} field {name} has neither bit nor from/to")
            encoding = bits.get("encode", "unsigned")
            if encoding not in ENCODINGS:
                raise ConfigError(f"item {item_id} field {name} has unknown encode {encoding!r}")
            digit_bits = {"hex": 4, "octal": 3, "6bitschar": 6}.get(encoding)
            if digit_bits is not None and width % digit_bits != 0:
                raise ConfigError(f"item {item_id} field {name}: {width} bits does not divide into {encoding} digits")
            unit = bits.find("BitsUnit")
            scale_text = unit.get("scale") if unit is not None else None
            scale = Decimal(scale_text) if scale_text is not None else None
            specs[(item_id, name)] = FieldSpec(width, encoding, scale)
    return specs, duplicates


def parse_croatia(path: str) -> Iterator[dict]:
    """Yield one object per record. Objects are separated by commas and whitespace.

    parse_float=Decimal keeps the printed precision, so a scaled value can be checked exactly.
    """
    decoder = json.JSONDecoder(parse_float=Decimal)
    with open(path, "r", encoding="utf-8") as f:
        text = f.read()
    pos = 0
    while True:
        while pos < len(text) and (text[pos].isspace() or text[pos] == ","):
            pos += 1
        if pos >= len(text):
            return
        obj, pos = decoder.raw_decode(text, pos)
        yield obj


def cro_index(obj: dict, cat: int) -> Tuple[Set[str], Dict[Key, object]]:
    """Return (item names, {(item, field): value}) for one Croatia record."""
    body = obj.get(f"CAT{cat:03d}", {})
    items: Set[str] = set()
    fields: Dict[Key, object] = {}
    for item_key, item_body in body.items():
        name = item_key[1:] if item_key.startswith("I") else item_key
        items.add(name)
        if isinstance(item_body, dict):
            for field, value in item_body.items():
                fields[(name, field)] = value
    return items, fields


def raw_int(raw: object) -> int:
    return int(raw, 16) if isinstance(raw, str) else int(raw)


def fm_index(env: dict) -> Tuple[Set[str], Dict[Key, Tuple[int, object]]]:
    """Return (item names, {(item, field): (raw, value)}) for one FlightMind envelope.

    A single-value item keeps its raw and value directly under the item, and is stored as (item, None).
    """
    items: Set[str] = set()
    fields: Dict[Key, Tuple[int, object]] = {}
    for item_key, item_body in env["asterix"]["items"].items():
        name = item_key[1:] if item_key.startswith("I") else item_key
        items.add(name)
        if not isinstance(item_body, dict):
            continue
        if "raw" in item_body:
            fields[(name, None)] = (raw_int(item_body["raw"]), item_body.get("value"))
            continue
        for field, leaf in item_body.items():
            if field.startswith("_") or not isinstance(leaf, dict) or "raw" not in leaf:
                continue
            fields[(name, field)] = (raw_int(leaf["raw"]), leaf.get("value"))
    return items, fields


def flightmind_key(cro_key: Key) -> Key:
    item, field = cro_key
    path = f"{item}.{field}"
    if path in NAME_MAP:
        return (item, NAME_MAP[path])
    return cro_key


def sixbit_text(raw: int, chars: int) -> str:
    """Read a raw value as `chars` six-bit characters, first character in the highest bits."""
    return "".join(SIXBITCODE[(raw >> (6 * (chars - 1 - i))) & 0x3F] for i in range(chars))


def croatia_raw(spec: FieldSpec, value: object) -> Tuple[Optional[int], Optional[str]]:
    """Return (raw integer, None) or (None, problem) for a numeric Croatia value."""
    if spec.scale is None:
        if isinstance(value, bool) or not isinstance(value, int):
            return None, f"type: croatia value {value!r} is not an integer, the XML field has no scale"
        number = value
    else:
        if not isinstance(value, Decimal):
            return None, f"type: croatia value {value!r} is not a decimal, the XML field has scale {spec.scale}"
        quotient = value / spec.scale
        number = round(quotient)
        if abs(quotient - number) > WHOLE_LSB_TOLERANCE:
            return None, f"raw: croatia value {value} is not a whole LSB of scale {spec.scale}"
    if spec.encoding == "signed":
        low, high = -(2 ** (spec.bits - 1)), 2 ** (spec.bits - 1) - 1
    else:
        low, high = 0, 2 ** spec.bits - 1
    if not low <= number <= high:
        return None, f"raw: croatia value {value} is outside the {spec.encoding} {spec.bits}-bit range {low}..{high}"
    if spec.encoding == "signed":
        return number % 2 ** spec.bits, None
    return number, None


def check_field(spec: FieldSpec, cro_value: object, fm_raw: int, fm_value: object) -> List[str]:
    """Return the problems for one field. An empty list means the field matches."""
    problems: List[str] = []
    if spec.encoding == "6bitschar":
        if not isinstance(cro_value, str):
            return [f"type: croatia value {cro_value!r} is not a string"]
        text = sixbit_text(fm_raw, spec.bits // 6)
        if text != cro_value:
            problems.append(f"raw: croatia {cro_value!r}, flightmind raw {fm_raw} reads as {text!r}")
        if fm_value is not None and fm_value != cro_value:
            problems.append(f"value: croatia {cro_value!r}, flightmind {fm_value!r}")
    elif spec.encoding in ("hex", "octal"):
        if not isinstance(cro_value, str):
            return [f"type: croatia value {cro_value!r} is not a string"]
        base = 16 if spec.encoding == "hex" else 8
        digits = spec.bits // 4 if base == 16 else spec.bits // 3
        digit_class = "[0-9A-Fa-f]" if base == 16 else "[0-7]"
        if not re.fullmatch(f"{digit_class}{{{digits}}}", cro_value):
            return [f"raw: croatia {cro_value!r} is not {digits} {spec.encoding} digits"]
        cro_raw = int(cro_value, base)
        if cro_raw != fm_raw:
            problems.append(f"raw: croatia {cro_value} encodes {cro_raw}, flightmind raw {fm_raw}")
    else:
        cro_raw, problem = croatia_raw(spec, cro_value)
        if problem is not None:
            problems.append(problem)
        elif cro_raw != fm_raw:
            problems.append(f"raw: croatia {cro_value} encodes {cro_raw}, flightmind raw {fm_raw}")
    is_number = isinstance(fm_value, (int, float)) and not isinstance(fm_value, bool)
    if spec.scale is not None and isinstance(cro_value, Decimal) and is_number:
        if abs(Decimal(fm_value) - cro_value) > VALUE_TOLERANCE:
            problems.append(f"value: croatia {cro_value}, flightmind {fm_value}")
    return problems


def compare(cro_path: str, fm_path: str, cat: int, xml_path: str) -> int:
    specs, duplicates = load_bits(xml_path)
    cro_records = []
    other_cat = 0
    for obj in parse_croatia(cro_path):
        if obj.get("cat") == cat:
            cro_records.append(obj)
        else:
            other_cat += 1
    fm_records = []
    with open(fm_path, "r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                fm_records.append(json.loads(line))
    fm_indexed = [fm_index(env) for env in fm_records]
    seen_fm_keys: Set[Key] = set()
    for _, fm_fields in fm_indexed:
        seen_fm_keys.update(fm_fields)

    print(f"croatia records (cat {cat}): {len(cro_records)}, other categories skipped: {other_cat}")
    print(f"FlightMind envelopes: {len(fm_records)}")
    print(f"XML definition: {xml_path} ({len(specs)} fields)")

    compared: Counter = Counter()
    skipped: Counter = Counter()
    unmapped: Counter = Counter()
    null_6bit: Counter = Counter()
    mismatches: List[Tuple[int, str]] = []

    for index in range(max(len(cro_records), len(fm_records))):
        if index >= len(cro_records):
            mismatches.append((index, "no Croatia record for this envelope"))
            continue
        if index >= len(fm_records):
            mismatches.append((index, "no FlightMind envelope for this Croatia record"))
            continue
        cro_items, cro_fields = cro_index(cro_records[index], cat)
        fm_items, fm_fields = fm_indexed[index]
        if cro_items != fm_items:
            mismatches.append((
                index,
                f"items only in croatia: {sorted(cro_items - fm_items)}, "
                f"only in flightmind: {sorted(fm_items - cro_items)}",
            ))
        mapped_keys: Set[Key] = set()
        for key, cro_value in cro_fields.items():
            if key[1] in SKIP_CRO_FIELDS:
                skipped["croatia marker (FX, spare)"] += 1
                continue
            if (key[0], key[1]) in duplicates:
                raise ConfigError(f"{path_of(key)} is printed by croatia but defined twice in its item in {xml_path}")
            spec = specs.get((key[0], key[1]))
            if spec is None:
                raise ConfigError(f"{path_of(key)} is printed by croatia but has no field in {xml_path}")
            fm_key = flightmind_key(key)
            mapped_keys.add(fm_key)
            path = path_of(key)
            if fm_key not in fm_fields:
                if fm_key in seen_fm_keys:
                    mismatches.append((index, f"{path}: mapped flightmind leaf missing ({path_of(fm_key)})"))
                else:
                    unmapped[path] += 1
                continue
            fm_raw, fm_value = fm_fields[fm_key]
            compared[path] += 1
            if spec.encoding == "6bitschar" and fm_value is None:
                null_6bit[path] += 1
            for problem in check_field(spec, cro_value, fm_raw, fm_value):
                mismatches.append((index, f"{path}: {problem}"))
        for key in fm_fields:
            if key not in mapped_keys:
                skipped["flightmind field not printed by croatia"] += 1

    print(f"compared fields ({len(compared)} paths, {sum(compared.values())} values):")
    for path in sorted(compared):
        print(f"  {path}: {compared[path]}")
    print("skipped (reason: count):")
    for reason in sorted(skipped):
        print(f"  {reason}: {skipped[reason]}")
    print(f"unmapped croatia fields (flightmind never prints the mapped name in this run): {len(unmapped)}")
    for path in sorted(unmapped):
        print(f"  {path}: {unmapped[path]}")
    print(f"6bitschar fields with null flightmind value (not compared): {sum(null_6bit.values())}")
    for path in sorted(null_6bit):
        print(f"  {path}: {null_6bit[path]}")
    print(f"mismatches: {len(mismatches)}")
    for index, text in mismatches[:10]:
        print(f"  record {index}: {text}")
    if mismatches:
        print("verdict: FAIL")
        return 1
    if unmapped:
        print("verdict: INCOMPLETE, unmapped fields are listed above and no match is claimed for them")
        return 2
    print("verdict: PASS")
    return 0


def main(argv: List[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("croatia_json")
    parser.add_argument("envelopes")
    parser.add_argument("--cat", type=int, default=21)
    parser.add_argument("--xml", default=DEFAULT_XML, help="Croatia XML definition the decoder loaded")
    args = parser.parse_args(argv)
    try:
        return compare(args.croatia_json, args.envelopes, args.cat, args.xml)
    except ConfigError as error:
        print(f"config error: {error}")
        return 3


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
