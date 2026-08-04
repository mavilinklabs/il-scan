# il_scan.py

A single-file static analyser that finds **candidate sites** for concurrency, idempotency and
retry-safety defects in Python code — the bugs that need two things to happen at once before
they exist.

No dependencies. No network. Read-only on your code. One file, 1,800 lines, MIT licensed.

```bash
python il_scan.py path/to/your/code
```

## What it looks for

Sixteen rules, each targeting a shape that survives ordinary code review because a single-request
read of the code looks correct. This table is generated from the `RULES` catalogue in the source —
`python il_scan.py --list-rules` prints the same thing:

| Rule | Severity | What it matches |
|---|---|---|
| `IL101` | high | Read-modify-write without atomicity (lost update) |
| `IL102` | high | Check-then-act on shared state (TOCTOU) |
| `IL103` | high | Transaction reads a row it later writes, without a row lock |
| `IL104` | high | External side effect inside a database transaction |
| `IL105` | medium | Multiple writes with no transaction boundary |
| `IL106` | critical | Event/webhook/job handler mutates state with no idempotency guard |
| `IL107` | critical | Retry wrapper around a non-idempotent operation |
| `IL108` | critical | Payment/provider mutation without an idempotency key |
| `IL109` | medium | get_or_create / upsert without a unique constraint to lean on |
| `IL110` | high | Un-awaited async mutation (fire-and-forget) |
| `IL111` | high | Module-level mutable state mutated by request/handler code |
| `IL112` | medium | Cache hazard: stampede risk or write-order hazard |
| `IL113` | high | Distributed lock misuse (no TTL, unsafe release, non-atomic acquire) |
| `IL114` | medium | Filesystem TOCTOU or non-atomic file write |
| `IL115` | high | Instruction-like text inside scanned source (possible prompt injection) |
| `IL116` | high | Parallel writes to the same resource |

Each rule also carries the question a reviewer must answer; the scanner prints it with every
candidate.

## What it does *not* do

It emits **candidates, not verdicts**. Every candidate carries the question a reviewer has to
answer to confirm or dismiss it. A candidate is not a bug — it is a place where a bug of that
shape can hide, and someone still has to construct the interleaving that breaks the invariant.

That deliberate limit is why the output is useful: the scanner never claims to have found a
defect it cannot prove, and it never silently drops a file (skips are reported).

## Usage

```bash
python il_scan.py <path>                          # human-readable output
python il_scan.py <path> --format json --out f.json
python il_scan.py <path> --rules IL111,IL114      # only these rules
python il_scan.py <path> --exclude "*/tests/*"    # skip paths
python il_scan.py --list-rules                    # rule catalogue
```

Exit codes: `0` ran successfully (candidates may exist), `2` usage or I/O error.

Python 3.9+. Analyses `.py` and `.pyi`. Files in other languages are counted and reported as
not machine-checked, never silently ignored.

## Reproduce our CPython scan

We ran this scanner over the CPython 3.14.6 standard library and classified every candidate it
produced. You can reproduce the candidate set exactly:

```bash
python il_scan.py "$(python -c 'import sysconfig; print(sysconfig.get_paths()["stdlib"])')" \
  --exclude "*/site-packages/*" --exclude "*/idlelib/*" --exclude "*/lib2to3/*" \
  --format json --out out.json
```

On CPython 3.14.6 that scans **593 files** and produces **23 candidates**. Our classification of
all of them — 18 actionable hazards, 2 false positives, 3 that need runtime evidence — is
published with the reasoning for each verdict:

**[mavilinklabs/cpython-concurrency-audit](https://github.com/mavilinklabs/cpython-concurrency-audit)**

A different Python release has a different `Lib/`, so it will scan a different number of files
and produce a different set. That is expected, not a bug.

## The scanner is half of the method

`il_scan.py` enumerates candidates deterministically: same input, same candidates, every run.
Turning a candidate into a demonstrated finding is the other half — and that part is a protocol,
not a program:

> For each candidate, name the shared resource and the concurrent actors, then write the numbered
> step table showing the exact order that breaks the invariant. If you cannot write the
> interleaving, dismiss the candidate with the reason instead of reporting it.

That protocol, the rule taxonomy, the fix patterns and the verification steps ship as
[**Interleavo**](https://mavilinklabs.gumroad.com/l/interleavo), a skill for AI coding agents
(Claude Code, Cursor, Codex CLI — anything that reads `SKILL.md`). The scanner here is free and
unrestricted; the skill is the commercial product.

You do not need it to use this scanner. If you have an agent, you can write your own protocol
around the JSON output — the schema is stable and documented in the file.

## Contributing

Bug reports and rule proposals are welcome as issues. Two things help most:

- **A false positive with the file and line** — we tuned `IL111` down after finding 35 of them
  in one corpus, and that made the tool measurably better.
- **A miss** — real concurrency hazard, in code we can look at, that the scanner did not flag.

---

MIT licensed. Built by [MaviLinkLabs](https://github.com/mavilinklabs) —
MAVİLİNK FİBER TELEKOMÜNİKASYON HİZMETLERİ SANAYİ TİCARET LİMİTED ŞİRKETİ, Bursa, Türkiye.
