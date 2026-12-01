# Oracle checks (plan step 17)

These scripts compare FlightMind's CAT021 decoder with independent decoders. The oracle
tools run out of process and are not part of the Rust build.

## Files

- `compare_croatia.py`: compares FlightMind envelopes with the Croatia decoder (`asterix.exe -P -jh`). See Oracle 2.
- `compare.py`: matches records by order and compares two things per record:
  - Item presence: the top-level items present in the record (`010`, `040`, ... and `RE` or
    `SP` when present). Sub-items are not compared on their own.
  - Each element's raw integer, keyed by its item path (for example `040.ATP`, or
    `110.TID.(0).ALT` for the first repetition). On the ast-tool-py side this is the integer
    after `Element: value:`. On the FlightMind side it is the `raw` field of each leaf in the
    envelope JSON. A `raw` written as a hex string is read as hexadecimal.

  Not compared:
  - Spare bits. On the FlightMind side they appear only as `_spare` arrays, which are skipped.
  - The `_ext` marker (FlightMind extended groups) and the `_spare` marker.
  - Explicit `len` and `raw_hex`. Both are ignored. Leaves with a `raw` field inside an Explicit
    object are still compared.
  - Decoded values, units and labels (`value`, `unit`, `label`, and the quantity text on the
    ast-tool-py side). Only the raw integer is compared.

  Usage:

  ```powershell
  python tools\oracle\compare.py ast <ast_decode.txt> <envelopes.ndjson> [--cat 21]
  ```

  `ast_decode.txt` is the output of `ast-tool-py ... decode`. `envelopes.ndjson` is written by
  `flightmind decode --ndjson` or `flightmind clean --envelopes`. The script prints
  `mismatches: N` and the first 10 mismatches. Exit code 0 means no mismatch.

## Oracle 1: ast-tool-py (step 17b)

### Install

```powershell
python -m venv e:\ataspace\playground\fm-run\venv-oracle
e:\ataspace\playground\fm-run\venv-oracle\Scripts\python.exe -m pip install "git+https://github.com/zoranbosnjak/asterix-tool.git#subdirectory=ast-tool-py"
```

Installed versions: `ast-tool-py 0.27.26` and `libasterix 0.37.0` (from pip metadata). The
package metadata says `License-Expression: MIT`. The plan text says BSD-3; the license
file was not opened.

### `ast-tool-py --help`

```
WARNING: No libpcap provider available ! pcap won't be used
usage: ast-tool-py [-h] [--fast-startup] [--version-tool] [--version-lib]
                   [--version]
                   [--multi-uap-max-parsing-depth MULTI_UAP_MAX_PARSING_DEPTH]
                   [--custom-generated FILE] [--empty-selection]
                   [--cat CAT EDITION] [--ref CAT EDITION]
                   [--expand CAT ITEM-NAME] [--ttl TTL] [--local-ip LOCAL_IP]
                   [--simple-input] [--simple-output] [-s] [--no-flush]
                   {manifest,random,decode,inspect,from-udp,to-udp,record,replay,custom}
                   ...
Asterix data processor.
positional arguments:
  {manifest,random,decode,inspect,from-udp,to-udp,record,replay,custom}
                        sub-commands
    manifest            show available categories
    random              asterix sample generator
    decode              asterix decoder
    inspect             report asterix parsing status per category/edition
    from-udp            UDP datagram receiver
    to-udp              UDP datagram transmitter
    record              data recorder
    replay              data replay from recording
    custom              run custom python script
options:
  -h, --help            show this help message and exit
  --fast-startup        Reduce features for faster startup time, this argument
                        must be set first
  --version-tool        show tool version number and exit
  --version-lib         show lib version number and exit
  --version             show program version number and exit
  --multi-uap-max-parsing-depth MULTI_UAP_MAX_PARSING_DEPTH
                        Limit max parsing depth when parsing multi UAP
                        category
  --custom-generated FILE
                        Use custom asterix specification generated file in
                        place of default generated.py from the libasterix
                        library
  --empty-selection     Use empty initial cat/ref selection instead of latest
                        editions
  --cat CAT EDITION     Explicit category selection
  --ref CAT EDITION     Explicit expansion selection
  --expand CAT ITEM-NAME
                        Expand CAT/ITEM-NAME with REF expansion
  --ttl TTL             Time to live for outgoing multicast traffic, default:
                        32
  --local-ip LOCAL_IP   Optional IP address of local interface to use for
                        multicast.
  --simple-input        Data input flow is in simple form, without meta
                        information
  --simple-output       Data output flow is in simple form, without meta
                        information
  -s, --simple          Data input/output flow is in simple form, without meta
                        information
  --no-flush            Do not flush output on each event
```

### `ast-tool-py decode --help`

```
WARNING: No libpcap provider available ! pcap won't be used
usage: ast-tool-py decode [-h] [--truncate N] [--check-spare-bits]
                          [--stop-on-error] [-l N]
options:
  -h, --help            show this help message and exit
  --truncate N          truncate long data lines to N characters or 0 for
                        none, default: 0
  --check-spare-bits    Check spare bits for zero value
  --stop-on-error       exit on first parsing error
  -l N, --parsing-level N
                        limit parsing depth, 0 for none, default: 0
```

### `ast-tool-py random --help`

```
usage: ast-tool-py random [-h] [--sleep SLEEP] [--seed SEED]
                          [--populate-all-items] [--include-multi-uap]
                          [--channel STR] [--max-datablocks MAX_DATABLOCKS]
                          [--max-records MAX_RECORDS] [--error-bit-flip N]
options:
  -h, --help            show this help message and exit
  --sleep SLEEP         Sleep 't' seconds between random samples
  --seed SEED           Randomm generator seed value
  --populate-all-items  Populate all defined items instead of random selection
  --include-multi-uap   Include multiple UAP categories. Generated record
                        might not be correct according to the record selector
                        item value.
  --channel STR         Channel name (can be specified multiple times)
  --max-datablocks MAX_DATABLOCKS
                        Max number of datablocks per datagram, default: 5
  --max-records MAX_RECORDS
                        Max number of records per datablock, default: 5
  --error-bit-flip N    Random bit flip in every N-th byte
```

### Findings about the tool

- `decode` reads only the tool's own line format from stdin. It does not read pcap. Pcap is
  read by `replay --format pcap`, which writes the same line format to stdout.
- Without `--empty-selection --cat 021 2.4`, `random` and `decode` use the latest editions of
  all categories. The random output then contained CAT 247 and CAT 25 datablocks.
- `random` never stops by itself. `--max-datablocks 1 --max-records 1` puts one record in each
  output line, so 10,000 lines are 10,000 records.
- `decode` prints one `record:` block per record. Each element is printed as
  `Element: value: <raw integer>`, and this is the value `compare.py` reads.

### Commands used

```powershell
$bin = 'e:\ataspace\playground\fm-run\venv-oracle\Scripts\ast-tool-py.exe'

# 10,000 CAT021 records, one per line (run through take_lines.py to stop after 10,000 lines)
& $bin --empty-selection --cat 021 2.4 random --seed 1 --populate-all-items --max-datablocks 1 --max-records 1
& $bin --empty-selection --cat 021 2.4 decode < random10k.jsonl > random10k.ast.txt

# 500-packet sample: pcap -> line format -> decode
& $bin replay --format pcap --full-speed sample500.pcap > sample500.replay.jsonl
& $bin --empty-selection --cat 021 2.4 decode < sample500.replay.jsonl > sample500.ast.txt
```

The 10,000 random datagrams were also written to `random10k.pcap` with scapy 2.8.0 (one
Ethernet/IPv4/UDP frame per datagram, 10.0.0.1:8600 to 10.0.0.2:8600). FlightMind reads that
pcap, so both decoders see the same bytes.

## Oracle 2: Croatia decoder (step 17c)

Status: PASS at edition 2.4. `compare_croatia.py` on `croatia500_v24.json` and `sample500-decode.ndjson` (500 records each side) gives 60 compared paths, 21,620 values, 0 unmapped, 0 mismatches, exit 0. Negative controls N1 to N9 each give the expected mismatch and exit 1.

Scope: the 500-record sample only. Item 295 and the top-level item RE do not occur in the sample, so their duplicate definitions are not exercised. Subfields named RE inside items 151, 155, 157 and 160 are compared (see the counts below). SP is absent from the 17c sample, as top-level RE is, so SP is not checked by this oracle. In the run of the 17c compare (with the 6bitschar value check), the skip reason `flightmind field not printed by croatia` was 0. The script prints a skip reason only when its count is above 0, so that line did not appear.

### Decoder
- Croatia decoder: `asterix.exe`, banner `Asterix 2.8.11 Nov 15 2026` (from `asterix.exe -h`),
  at `E:\ataspace\playground\asterix-decoder\install\asterix.exe`. It is a Cygwin build and
  needs `C:\cygwin64\bin` on `PATH`.
- FlightMind: `flightmind 0.1.0` (`flightmind --version`), `target\release\flightmind.exe`.
  The compare in the reported run was made at repo HEAD `054397b`. The release binary commit is unknown:
  `E:\ataspace\playground\fm-run\rerun-3-build.log` shows a `cargo build --release` compile but names no commit.
  This compare run did not rebuild the binary.

### Edition 2.4 pin
The decoder reads its definition list from `config\asterix.ini` by default. That file lists
`asterix_cat021_2_6.xml`, so the default edition is 2.6. The pin replaces the list with `-d`.

Pin file `E:\ataspace\playground\fm-run\croatia_cat021_2_4.ini`, two lines, BDS first:

```
config/asterix_bds.xml
config/asterix_cat021_2_4.xml
```

Why the BDS line comes first: the 2.4 XML has `<BDS/>` at line 1212, and the decoder checks the BDS
category while it loads that file. With only the 2.4 line in the pin, the run exits 0 but writes an
empty JSON. The error file then holds `Missing BDS definition file` and 500 `Record not parsed
properly` lines (87,259 bytes). The default `config\asterix.ini` also lists `asterix_bds.xml` first.

Decode command, run from the decoder folder (done before this step, with the two-line pin; not re-run here):

```powershell
$env:PATH = 'C:\cygwin64\bin;' + $env:PATH
Set-Location E:\ataspace\playground\asterix-decoder\install
.\asterix.exe -d ../../fm-run/croatia_cat021_2_4.ini -P -jh -f E:\ataspace\playground\fm-run\sample500.pcap > E:\ataspace\playground\fm-run\croatia500_v24.json 2> E:\ataspace\playground\fm-run\croatia500_v24.err
```

Result: exit 0, `croatia500_v24.err` is 0 bytes, and `croatia500_v24.json` holds 500 CAT021 records.

### Name table (`NAME_MAP` in compare_croatia.py)
Croatia `item.field` to FlightMind field. `(single value)` means the FlightMind item has one raw value
and no field name. Names not in the table map to themselves. The table was not changed in 17c.

| Croatia | FlightMind |
| --- | --- |
| 008.CDTI_A | CDTIA |
| 008.not_TCAS | NOTTCAS |
| 020.ECAT | (single value) |
| 070.Mode3A | MODE3A |
| 073.time_reception_position | (single value) |
| 075.time_reception_velocity | (single value) |
| 080.TAddr | (single value) |
| 090.NACp | NACP |
| 090.NICbaro | NICBARO |
| 090.NUCp_or_NIC | NUCPNIC |
| 090.NUCr_or_NACv | NUCRNACV |
| 130.Lat | LAT |
| 130.Lon | LON |
| 132.MAM | (single value) |
| 140.geometric_height | (single value) |
| 145.FL | (single value) |
| 146.Alt | ALT |
| 146.Source | S |
| 151.TAS | TAS |
| 152.MHdg | (single value) |
| 155.BVR | BVR |
| 157.GVR | GVR |
| 160.GS | GS |
| 160.TA | TA |
| 170.TId | (single value) |

### Conversion rules
- Field width: `abs(to - from) + 1` bits, or 1 bit for a `bit` attribute. `encode` missing means
  unsigned. Other values: `signed`, `hex` (width/4 digits), `octal` (width/3 digits, 0-7),
  `6bitschar` (width/6 characters).
- Scale: `BitsUnit@scale`, read as a Decimal. Croatia prints scaled values as decimals, so
  `q = value / scale`. `q` must be within 0.01 of an integer, else the field is reported as
  `not a whole LSB`. Unscaled values must be integers, not booleans. Scaled values must be decimals.
- Raw check: the Croatia value is converted to a raw integer and must equal the FlightMind raw. Signed
  fields use `r mod 2^bits` and must lie in -2^(bits-1) .. 2^(bits-1)-1. Unsigned fields must lie in
  0 .. 2^bits-1. For `hex` and `octal` the printed digits are read as an integer. For `6bitschar` the
  FlightMind raw is written as characters with a copy of `SIXBITCODE` (DataItemBits.cpp lines 31-34), and
  the two strings must match exactly. The mapping is many-to-one for codes 0, 27 to 47 and 58 to 63, which all print as a space in `SIXBITCODE`, so text equality is weaker than raw equality for those codes: two raw values whose codes both print as a space pass the text check, even when the raw values differ.
- Value check (counts toward PASS): for a scaled field whose FlightMind value is a number, the two values
  must differ by at most 1e-7.
- 6bitschar value check: when the FlightMind `value` string is not null, it must equal the Croatia string. A null FlightMind value is counted and printed as `6bitschar fields with null flightmind value (not compared)`; it is not a mismatch.
- Skipped: `FX` and `spare`. Items are compared by presence.
- Exit codes: 0 pass, 1 mismatch, 2 unmapped fields (a Croatia field whose FlightMind name never
  appears in the run), 3 config error.

### Duplicate names in the 2.4 XML
The 2.4 XML defines some names twice inside one item: 33 `(item, name)` pairs in total. Item `295`
has 23 such names (for example `AOS`, `TAS`, `TID`). Item `RE` has 10 (`M2` is defined three times).
Loading does not fail on them. The first definition of a name in an item is kept. The script raises
config error (exit 3) only when a printed Croatia field uses a name that is defined twice in its item,
with the message `<item>.<name> is printed by croatia but defined twice in its item in <xml>`.
Neither item 295 nor item RE is printed in the sample, so the run exits 0.

### Per-path counts (`croatia500_v24.json` vs `sample500-decode.ndjson`, cat 21)
Values compared per path, as printed by the script (a count of records that carry the field).

```
008.ARV 10, 008.CDTI_A 10, 008.RA 10, 008.SA 10, 008.TC 10, 008.TS 10, 008.not_TCAS 10,
010.SAC 500, 010.SIC 500, 020.ECAT 358, 040.ARC 500, 040.ATP 500, 040.CL 282, 040.DCR 282,
040.GBS 282, 040.RAB 500, 040.RC 500, 040.SAA 282, 040.SIM 282, 040.TST 282, 070.Mode3A 347,
073.time_reception_position 500, 075.time_reception_velocity 500, 080.TAddr 500, 090.GVA 499,
090.NACp 499, 090.NICbaro 499, 090.NUCp_or_NIC 500, 090.NUCr_or_NACv 500, 090.PIC 499, 090.SDA 499,
090.SIL 499, 090.SILS 499, 130.Lat 500, 130.Lon 500, 132.MAM 500, 140.geometric_height 464,
145.FL 459, 146.Alt 348, 146.SAS 348, 146.Source 348, 151.RE 2, 151.TAS 2, 152.MHdg 2, 155.BVR 286,
155.RE 286, 157.GVR 171, 157.RE 171, 160.GS 465, 160.RE 465, 160.TA 465, 170.TId 473, 200.ICF 481,
200.LNAV 481, 200.ME 481, 200.PS 481, 200.SS 481, 210.LTT 500, 210.VN 500, 210.VNS 500
```

Total: 60 paths, 21,620 values. Skipped `FX` and `spare` markers: 2,346. Unmapped: 0.
Mismatches: 0. Verdict PASS, exit 0.

Full output (HEAD run): `E:\ataspace\playground\fm-run\head-compare.out.txt`.

### Negative controls N1-N9
Each control edits a copy in `E:\ataspace\playground\fm-run\neg\`. The originals were not changed.
Full output of each is in `neg\N<n>.out.txt`. Every control exits 1. N1 and N5 print two mismatch lines each, the others print one. N1 and N5 each print a raw line and a value line because the edited field fails both checks: N1 is a scaled `130.Lat` (the value check compares the decoded number) and N5 is a 6-bit string `170.TId` (the value check compares the text). N2 changes only the decoded value, so only the value line fails.

| Control | Edit | Mismatch lines printed | Exit |
| --- | --- | --- | --- |
| N1 | record 1 `130.Lat` -7.9007363 to -7.9007578 | `record 1: 130.Lat: raw: croatia -7.9007578 encodes 16409014, flightmind raw 16409015` and `record 1: 130.Lat: value: croatia -7.9007578, flightmind -7.900736331939697` | 1 |
| N2 | record 0 `130.Lat` 3.7360382 to 3.7360384 | `record 0: 130.Lat: value: croatia 3.7360384, flightmind 3.7360382080078125` (raw passes) | 1 |
| N3 | record 0 `080.TAddr` 76CC67 to 76CC68 | `record 0: 080.TAddr: raw: croatia 76CC68 encodes 7785576, flightmind raw 7785575` | 1 |
| N4 | record 0 `070.Mode3A` 0123 to 0124 | `record 0: 070.Mode3A: raw: croatia 0124 encodes 84, flightmind raw 83` | 1 |
| N5 | record 0 `170.TId` 'SIA528  ' to 'SIA529  ' | `record 0: 170.TId: raw: croatia 'SIA529  ', flightmind raw 84183335274528 reads as 'SIA528  '` and `record 0: 170.TId: value: croatia 'SIA529  ', flightmind 'SIA528  '` (mismatches: 2) | 1 |
| N6 | record 0 `020.ECAT` 5 to 4 | `record 0: 020.ECAT: raw: croatia 4 encodes 4, flightmind raw 5` | 1 |
| N7 | record 0 `090.NACp` 8 to 9 | `record 0: 090.NACp: raw: croatia 9 encodes 9, flightmind raw 8` | 1 |
| N8 | FlightMind record 0 `145.FL` raw 1519 to 1520 | `record 0: 145.FL: raw: croatia 379.7500000 encodes 1519, flightmind raw 1520` | 1 |
| N9 | FlightMind record 0 `146.Source` S entry deleted | `record 0: 146.Source: mapped flightmind leaf missing (146.S)` | 1 |

Every control reported `unmapped croatia fields ...: 0` and `verdict: FAIL`.

## Results

Oracle 1 (`ast-tool-py 0.27.26`, FlightMind `0.1.0` at commit `90a2f5a`, spec rev
`5cf64b635424891b9f7e5d8fc51f6531e5790f89`):

| Input | ast-tool-py records | FlightMind envelopes | mismatches |
|---|---|---|---|
| `sample500.pcap` (500 packets) | 500 | 500 | 0 |
| 10,000 random CAT021 records (`random10k.pcap`) | 10,000 | 10,000 | 0 |

Negative control: changing one `I010/SAC` raw value in a copy of the sample500 envelopes makes
`compare.py` report `mismatches: 1` and show both raw values (50 from ast-tool-py, 51 from
FlightMind).

Coverage gap: the two corpora (`sample500`, `random10k`) contain no RE or SP content. A search
of `E:\ataspace\playground\fm-run\oracle\*.ast.txt` for `\['RE'\]|\['SP'\]` (PowerShell
`Select-String`) matched 0 lines in 10,500 records (500 + 10,000). The same search with the
sub-item form `\['(RE|SP)'` also matched 0. The pattern is valid: it matches all 500 `['010']`
headers in `sample500.ast.txt`. So `mismatches: 0` says nothing about REF 1.4 or SP decoding.

Oracle 2 (Croatia decoder, `asterix.exe` 2.8.11, edition 2.4 pin): PASS. 60 compared paths, 21,620 values,
`mismatches: 0`, 0 unmapped, 500 records each side, exit 0. Negative controls N1-N9 each exit 1 with the expected mismatch. See Oracle 2 above.
