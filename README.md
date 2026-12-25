# diagmunge

> Part of the **[cellular `diag*` toolkit](https://github.com/lukejenkins/cellular#the-diag-toolkit)**: start there for how the capture/decode pieces fit together.

Shared **Qualcomm DIAG transport core + offline format-munge tools**: arm
the DIAG log mask, pump raw HDLC frames over serial, raw-fd, TCP, or UDP,
and munge DIAG capture formats (HDLC ↔ DLF ↔ JSONL) offline. It is the
transport foundation shared by the capture/daemon siblings in this
constellation, and stands on its own as a DIAG transport core you can
build on.

## Public API

```python
import diagmunge

client = diagmunge.DiagClient.from_serial("/dev/ttyUSB0")   # or .from_tcp_client(host, port)
client.subscribe_logs([0xB0C0, 0xB0E2])                      # arm the mask (skip if a daemon owns it)
try:
    while True:
        opcode, payload = client.recv(timeout=30.0)            # one de-framed HDLC frame
        if opcode == diagmunge.DIAG_LOG_F:
            ...                                                # decode with diaggrok, or store
finally:
    client.close()
```

`recv()` returns one `(opcode, payload)` frame at a time, already
unescaped and CRC-checked, and raises `TimeoutError` when nothing arrives
in time. To split and filter the stream yourself, `read_raw()` returns the
raw, still-escaped HDLC bytes instead.

Re-exported at the top level: `DiagClient`, `Dge1SeqTracker`,
`parse_dge1_header`, and the `DIAG_*` opcode constants. Internal transport
classes live in `diagmunge.transport`.

## Downloading a modem's qdb (`diagmunge.diagserv`)

Many modems serve their firmware build's message database (the qdb that turns
terse F3 debug messages back into text) over DIAG. `diagmunge.diagserv` lists
and downloads it. It needs the `decode` extra.

```python
import diagmunge
from diagmunge.diagserv import SERV_GUARD, NoFileServer, list_files, pull_all

client = diagmunge.DiagClient.from_serial("/dev/ttyUSB0", open_retries=5, guard=SERV_GUARD)
try:
    for f in list_files(client).files:          # one request; nothing is opened
        print(f.guid_file, f.size)
    for got in pull_all(client, "qdb/", on_progress=lambda done, total, line: print(line)):
        print(got.path or got.error)             # only whole files are written
except NoFileServer:
    print("this modem has no file server")
finally:
    client.close()
```

`SERV_GUARD` allows only the file-transfer requests (and everything the
read-only guard allows), so nothing else can reach the modem. A modem that
names a file but serves no bytes of it raises `NothingServed`. The same
functions back the command line:

```
python -m diagmunge.diagserv --port /dev/ttyUSB0 --list-only
python -m diagmunge.diagserv --port /dev/ttyUSB0 --pull-all --out qdb/
```

## The munge tools (`diagmunge.munge`)

Offline DIAG format converters, each a self-contained CLI:

| Tool | Purpose |
|------|---------|
| `python -m diagmunge.munge.hdlc_to_dlf` | raw HDLC stream → DLF record format |
| `python -m diagmunge.munge.capture_dlf_from_diag` | subscribe to log codes on a live device, capture frames → DLF |
| `python -m diagmunge.munge.dlf_to_pcap` | DIAG capture → Wireshark pcap: GSMTAP/LTE on UDP/4729, plus a sibling `.nr.pcap` (Exported-PDU/NR signalling) |
| `diagmunge.munge.replay` (library) | offline DLF/HDLC replay core: `replay_to_jsonl(dispatch=…, code_filter=…)` with an injected dispatch |
| `diagmunge.gsmtap` (library) | GSMTAP v2 encoder for decoded LTE RRC/NAS records (`encode`), plus GSMTAP v3 parse/convert |
| `diagmunge.exported_pdu` (library) | Wireshark Exported-PDU framing for NR RRC/NAS (pcap link type 252) |
| `diagmunge.pcap` (library) | stdlib-only pcap/pcapng writer and a synthetic Eth/IPv4/UDP frame builder |
| `diagmunge.gsmtap_sink` (library) | `GsmtapUdpSink`: send GSMTAP frames live over UDP to a listening Wireshark |

Console entry points `diagmunge-hdlc-to-dlf`, `diagmunge-capture-dlf`, and
`diagmunge-dlf-to-pcap` are declared for installed use. The munge tools
decode via `diaggrok` (the `munge` extra); a bare `import diagmunge` never
pulls it in.

### `dlf_to_pcap`: DIAG capture to a Wireshark pcap

Reads a DIAG/HDLC/DLF capture and encapsulates the signalling records into
a Wireshark-readable pcap. LTE RRC/NAS records become GSMTAP frames on
UDP/4729 in `<capture>.diaggrok.pcap`; NR RRC/NAS records become
Exported-PDU blocks in a sibling `<capture>.diaggrok.nr.pcap` (a separate
file because NR uses a different pcap link type). Frame timestamps come
from the capture's GNSS ts64→UTC calibration when the installed `diaggrok`
provides `diaggrok.ts64_cal` and the capture carries GNSS fixes. Otherwise
they use a synthetic monotonic clock, and the tool says so on stderr.

```bash
diagmunge-dlf-to-pcap capture.dlf
diagmunge-dlf-to-pcap capture.hdlc.zst -o out.pcap
diagmunge-dlf-to-pcap capture.dlf --log-code 0xB0C0
```

The encapsulation is clean-room, built on the GSMTAP protocol and the
Wireshark Exported-PDU header layout (GSMTAP values confirmed against tshark's
dissector output, `tests/test_gsmtap_constants_tshark.py`); `tshark` is used only as an output
oracle in the tests, never as a source.

## Installation

From [PyPI](https://pypi.org/project/diagmunge/):

```bash
pip install diagmunge
# with extras:
pip install "diagmunge[munge]"
```

Each PyPI version is the same code as the GitHub tag of the same number
(`diagmunge==2026.11.28` is tag `v2026.11.28`). If you only want a tool
(`diaggulp`, `diaggpsd`), install the tool; it pulls diagmunge itself.

## Dependencies

The core transport (TCP / UDP / raw-fd) is **stdlib-only**. Optional
extras cover the lazy integrations:

| Extra | Pulls | Used by |
|-------|-------|---------|
| `diagmunge[serial]` | `pyserial` | `DiagClient.from_serial()` |
| `diagmunge[libusb]` | `pyusb` | `DiagClient.from_libusb()` |
| `diagmunge[decode]` | `diaggrok` | `DiagClient.wait_for_log_codes()` |
| `diagmunge[munge]` | `diaggrok` | the `diagmunge.munge` CLI tools |

A serial port is locked with `flock` while it is open. If another program has
locked it, `from_serial()` and `ports.open_port()` raise `PortBusyError` and leave
its line settings and pending input alone.

`import diagmunge` never requires any of them; all are imported lazily
at their call sites. The `decode` and `munge` extras pull `diaggrok` from
PyPI, at least the release this diagmunge was tested against.

`diagmunge.diag_source` (the pcap-native DIAG record source behind
`diaggulp --pcap` replay) needs `diaggrok` too, and reads capture files with
`diaggulp`'s container reader, so install `diaggulp` to use it on a capture.

## Constellation position

```
                 diaggrok   (pure DECODE library; never depends on diagmunge)
                    ▲  (lazy: wait_for_log_codes -> diaggrok.frame.parse_outer_frame)
                    │
                 diagmunge  (this: shared DiagClient transport + munge tools)
                 ▲   ▲   ▲
                 │   │   └── diaggpsd
                 │   └────── diaggulp  (consumes diagmunge transport)
                 └────────── other tools/consumers
```

Dependency edges point inward. `diagmunge -> diaggrok` (lazy) is the only
cross-package edge; the reverse never exists.

## Roadmap

The semantic/foreign-format converters belong here too; that is the
*munge* in diagmunge. GSMTAP pcap output has now landed (`dlf_to_pcap`,
above); the remaining converters (WiGLE, Kismet, RINEX) are still to
follow.

## License

Apache License 2.0. See [`LICENSE`](https://github.com/lukejenkins/diagmunge/blob/main/LICENSE) and [`NOTICE`](https://github.com/lukejenkins/diagmunge/blob/main/NOTICE).

The measured QSH-trace masksets
([`src/diagmunge/data/`](https://github.com/lukejenkins/diagmunge/blob/main/src/diagmunge/data/QSH_MASKSET_MEASURED.md), also installed as `diagmunge/data/QSH_MASKSET_MEASURED.md`) come with
**no warranty**. Read their document, which also says how they were measured,
before arming one.
