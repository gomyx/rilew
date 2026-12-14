# rilew

rilew: point it at your TLS certificates, get a list of pem split findings, nothing more.

rilew - pem split for TLS certificates, in Python

## More docs

- [Usage](./USAGE.md)
- [Design](./DESIGN.md)

## Motivation

The short version: wildcards cover exactly one label, not sub-subdomains. Also, clock skew on a client makes a fresh certificate look not-yet-valid.

## Getting it

```sh
pip install git+https://github.com/gomyx/rilew
```

Single file, standard library only. Works on Python 3.10 or newer.

## Running it

```sh
python -m rilew sample.tls
```

From code:

```python
from main import run

code = run(["--fail-fast", "sample.tls"])
raise SystemExit(code)
```

Exit codes: 0 clean, 1 findings, 2 unreadable input.

## Flags

| Option | Effect |
|---|---|
| `--format ndjson` | one JSON object per finding |
| `--fail-fast` | stop at the first finding |
| `--write` | save a repaired copy as <input>.fixed |
| `--limit N` | inspect at most N certificates |

## What it catches

- Intermediate certificates must be sent by the server; clients rarely fetch them.
- PEM bundles can hold certificates in any order, but servers expect leaf first.
- Public certificate lifetimes are capped and keep getting shorter.

## Questions

**How big can inputs be?**
Inputs are processed certificate by certificate, so size is bounded by disk, not memory.

**Why one file?**
So it can be vendored into a repo and reviewed in a few minutes.

**Will it modify my TLS certificates?**
No. `--write` creates a separate file and leaves the original alone.

**Is the ordering deterministic?**
Findings are ordered by position, then by rule name.


## Known gaps

Malformed certificates are flagged, not repaired.

## Helping out

Bug reports with a tiny reproducing certificate get fixed first.

## Notes on TLS certificates

Wildcards cover exactly one label, not sub-subdomains. Clock skew on a client makes a fresh certificate look not-yet-valid. Intermediate certificates must be sent by the server; clients rarely fetch them. PEM bundles can hold certificates in any order, but servers expect leaf first. Public certificate lifetimes are capped and keep getting shorter. The subject CN is ignored by modern clients when a SAN extension is present.

## Sample output

```
rilew [note] certificate #1: wildcards cover exactly one label, not sub-subdomains
rilew [repair] certificate #2: clock skew on a client makes a fresh certificate look not-ye
rilew [note] certificate #3: intermediate certificates must be sent by the server; client
rilew [repair] certificate #4: PEM bundles can hold certificates in any order, but servers 
rilew [note] certificate #5: public certificate lifetimes are capped and keep getting sho
rilew [repair] certificate #6: the subject CN is ignored by modern clients when a SAN exten
rilew [repair] certificate #7: wildcards cover exactly one label, not sub-subdomains
rilew [pass] certificate #8: clock skew on a client makes a fresh certificate look not-ye
```

## Tests

Each rule has a fixture under tests/ and an expected report; the runner diffs them exactly. A fixed bug gets a new fixture.

## Choices made

Flags only, no config file. Output is ordered and reproducible. Ambiguity is reported, never guessed.

## History

- v0.1.0: initial tagged release.
