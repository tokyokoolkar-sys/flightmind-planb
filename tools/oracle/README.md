# Oracle checks (plan step 17)

These scripts compare FlightMind's CAT021 decoder with independent decoders. The oracle
tools run out of process and are not part of the Rust build.

## Files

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

Not run. `e:\ataspace\playground\asterix-decoder\install\asterix.exe` exits with
`0xC0000135` (DLL not found) before it prints anything. The exe is a Cygwin build. It imports
`cygwin1.dll`, `cygstdc++-6.dll`, `cyggcc_s-seh-1.dll` and `cygexpat-1.dll`, and none of
these are on this machine. Adding the Git for Windows MinGW `bin` folder to `PATH` did not
help. No output format was checked, so `compare.py` has no Croatia parser.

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

Oracle 2 (Croatia decoder): not run, see above.
