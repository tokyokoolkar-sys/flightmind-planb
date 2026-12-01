"""Tests for make_re_records.py: the output is deterministic and has the expected shape.

Run: python tools/synth/test_re_records.py
"""

from __future__ import annotations

import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import make_re_records as gen  # noqa: E402

OUTPUTS = ("re_records.hex", "re_expected.json", "re_records.pcap")
PCAP_GLOBAL_HEADER = 24
PCAP_RECORD_HEADER = 16
UDP_PAYLOAD_OFFSET = 14 + 20 + 8


def _pcap_payloads(data: bytes) -> list[bytes]:
    payloads = []
    pos = PCAP_GLOBAL_HEADER
    while pos < len(data):
        _, _, incl_len, _ = struct.unpack("<IIII", data[pos:pos + PCAP_RECORD_HEADER])
        pos += PCAP_RECORD_HEADER
        frame = data[pos:pos + incl_len]
        pos += incl_len
        payloads.append(frame[UDP_PAYLOAD_OFFSET:])
    return payloads


class MakeReRecordsTest(unittest.TestCase):
    def test_same_output_twice(self) -> None:
        with tempfile.TemporaryDirectory() as first, tempfile.TemporaryDirectory() as second:
            gen.generate(Path(first))
            gen.generate(Path(second))
            for name in OUTPUTS:
                self.assertEqual(
                    (Path(first) / name).read_bytes(),
                    (Path(second) / name).read_bytes(),
                    f"{name} differs between two runs",
                )

    def test_counts_and_pcap_header(self) -> None:
        with tempfile.TemporaryDirectory() as out:
            summary = gen.generate(Path(out))
            self.assertEqual(summary["records"], 97)
            self.assertEqual(summary["re_absent"], 1)
            self.assertEqual(summary["re_present"], 96)
            self.assertEqual(summary["frames"], 10)
            data = (Path(out) / "re_records.pcap").read_bytes()
            magic, _, _, _, _, _, linktype = struct.unpack("<IHHiIII", data[:PCAP_GLOBAL_HEADER])
            self.assertEqual(magic, 0xA1B2C3D4)
            self.assertEqual(linktype, 1)

    def test_each_frame_holds_one_cat021_block_with_correct_length(self) -> None:
        with tempfile.TemporaryDirectory() as out:
            gen.generate(Path(out))
            data = (Path(out) / "re_records.pcap").read_bytes()
            payloads = _pcap_payloads(data)
            self.assertEqual(len(payloads), 10)
            for payload in payloads:
                self.assertEqual(payload[0], 21)
                self.assertEqual(int.from_bytes(payload[1:3], "big"), len(payload))

    def test_re_lengths_and_expected_values_are_consistent(self) -> None:
        with tempfile.TemporaryDirectory() as out:
            gen.generate(Path(out))
            expected = json.loads((Path(out) / "re_expected.json").read_text(encoding="utf-8"))
            for rec in expected["records"]:
                record = bytes.fromhex(rec["hex"])
                self.assertTrue(record, rec["id"])
                if not rec["re_present"]:
                    self.assertIsNone(rec["re"], rec["id"])
                    continue
                re_info = rec["re"]
                self.assertEqual(len(bytes.fromhex(re_info["content_hex"])), re_info["L"] - 1, rec["id"])
                self.assertTrue(record.endswith(bytes([re_info["L"]]) + bytes.fromhex(re_info["content_hex"])), rec["id"])
                for path, entry in re_info["items"].items():
                    if entry["kind"] == "ContentQuantity":
                        self.assertTrue(entry["constraints_ok"], f"{rec['id']} {path}")

    def test_bps_bounds_come_from_the_spec(self) -> None:
        with tempfile.TemporaryDirectory() as out:
            gen.generate(Path(out))
            expected = json.loads((Path(out) / "re_expected.json").read_text(encoding="utf-8"))
            by_id = {rec["id"]: rec for rec in expected["records"]}
            low = by_id["R002"]["re"]["items"]["BPS/BPS"]
            high = by_id["R003"]["re"]["items"]["BPS/BPS"]
            self.assertEqual((low["raw"], low["value"], low["lsb"]), (0, 0.0, "1/10"))
            self.assertEqual((high["raw"], high["value"]), (4095, 409.5))
            self.assertTrue(high["constraints_ok"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
