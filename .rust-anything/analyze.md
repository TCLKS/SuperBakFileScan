# Rust migration plan: priceless-napier-ef20a8 (Python)

1 package, 1 source file (1404 lines), 4 test files, 0 UI files, grouped into 1 unit.

| Ready | Caution | Blocked | Keep in source language |
| ---: | ---: | ---: | ---: |
| 0 | 1 | 0 | 0 |

## Start here

Check runtime dependencies and side effects before porting. Priority combines readiness, loops, tests and size. Test counts show direct runtime imports.

| # | Unit | Status | Next step | Lines | Priority | Readiness | Tests | Bridge | Main risks |
| ---: | --- | --- | --- | ---: | ---: | ---: | ---: | --- | --- |
| 1 | `SuperBakFileScan.py` | caution | review | 1404 | 30 | 11 | 0 | PyO3 | Hash iteration order (24); String offsets and slicing (20); Regex features the `regex` crate lacks (1) |

### `SuperBakFileScan.py`

1404 lines in 1 file, full import wave 0, priority 30, readiness 11, bridge **PyO3**.

- Leaf: imports no other unit.
- Status caution: read its risks before you pick it.
- Hash iteration order x24: `SuperBakFileScan.py:206`, `SuperBakFileScan.py:210`, `SuperBakFileScan.py:213`
- String offsets and slicing x20: `SuperBakFileScan.py:356`, `SuperBakFileScan.py:358`, `SuperBakFileScan.py:385`
- Regex features the `regex` crate lacks x1: `SuperBakFileScan.py:299`
- Regexes built at runtime x1: `SuperBakFileScan.py:300`
- Dynamic typing x3: `SuperBakFileScan.py:469`, `SuperBakFileScan.py:471`, `SuperBakFileScan.py:960`
- Exceptions x33: `SuperBakFileScan.py:476`, `SuperBakFileScan.py:517`, `SuperBakFileScan.py:520`
- Number semantics x10: `SuperBakFileScan.py:224`
- Clock and random numbers x5: `SuperBakFileScan.py:989`, `SuperBakFileScan.py:1072`, `SuperBakFileScan.py:1152`

## Why these picks, and what is left to decide

- `SuperBakFileScan.py`: Pick 1 of 1: priority 30, readiness 11, 1404 lines, status caution. Runtime wave 0. Review the flagged boundaries before recording.
  - Check for time or randomness on this path. Pin those inputs before recording.
  - 8 of 38 exports cannot cross the bridge as declared: `bridge` keeps them in the original and says why.
  - Look at `SuperBakFileScan.py:989`, `SuperBakFileScan.py:206`, `SuperBakFileScan.py:210`, `SuperBakFileScan.py:213`, `SuperBakFileScan.py:356`.

## Order by package

The full import wave includes type-only dependencies. Use the runtime plan under Start here for port order.

### 1. root (`.`, portable, 4 test files)

| Full import wave | Unit | Status | Lines | Readiness | Bridge | Main risks |
| ---: | --- | --- | ---: | ---: | --- | --- |
| 0 | `SuperBakFileScan.py` | caution | 1404 | 11 | PyO3 | Hash iteration order (24); String offsets and slicing (20) |

## PyPI dependencies

| Package | Units | Rust | Fit | Note |
| --- | ---: | --- | --- | --- |
| `requests` | 1 | reqwest | good |  |
| `urllib3` | 1 | reqwest | good |  |

## Risk guide

- **String offsets and slicing** (High): Rust slices strings at UTF-8 byte offsets that fall on character boundaries. Convert offsets from the source's indexing units as needed and test with non-ASCII text.
- **Regex features the `regex` crate lacks** (High): Lookaround, backreferences and the `y` flag are not in the `regex` crate. Use `fancy-regex` for those patterns, or rewrite them, and test them on non-ASCII text: `\w`, `\b` and case-insensitive matching differ between engines even where a pattern compiles. JS `/i` without `u` never matches a non-ASCII letter to an ASCII one, Rust `(?i)` does (`ſ` matches `s`, the Kelvin sign `K` matches `k`): write `(?i-u)` or compare with `eq_ignore_ascii_case`.
- **Regexes built at runtime** (High): Patterns come from data or config, in the original language's regex syntax. Rust regex syntax differs, so user-visible behavior can change. Pin it with tests on real patterns.
- **Dynamic typing** (Medium): Values whose shape is checked at runtime need an explicit Rust enum or `serde_json::Value`.
- **Exceptions** (Low): Represent source exceptions with `Result`. Preserve the original exception type and message when errors cross the bridge.
- **Number semantics** (Low): Python ints have no width: `&`, `|`, `^` and `>>` work on any size and read a negative number as two's complement with endless sign bits (`(1 << 70) | 1` is exact). A Rust integer has a fixed width: pick `i64`, `i128` or a bignum crate deliberately, and test negative values and values past 64 bits.
- **Hash iteration order** (High): Set and map iteration order comes from the source language's hash function. A port cannot reproduce it: sort before output, or make the order part of the contract.
- **Clock and random numbers** (Low): Results that depend on the time or on random numbers differ on every run, so a plain recording cannot pin them down. Record with `record --pin-clock` (TS/JS with the napi bridge, Python): `Date.now()`, `new Date()` and `Math.random` (`time.time`, `datetime.now` and `random`) then return fixed values during record, diff and gate, and the port reads the same ones from `src/port/pinned.rs` (`now_ms()`, `random()`, a documented mulberry32). Or pass the time and the seed in as parameters.

## Whole app

Shape: **cli**.

| Entry point | Kind | Found from |
| --- | --- | --- |
| `SuperBakFileScan.py` | cli | `if __name__ == '__main__'` at SuperBakFileScan.py:1608 |

### Every dependency

| Dependency | Declared | Used by | Rust | Fit | Note |
| --- | --- | --- | --- | --- | --- |
| `requests` (also `urllib3`) | yes | 1 | reqwest | good |  |

### Pieces, in port order

- wave 0: `SuperBakFileScan.py` (1404 lines)

### Decisions for the user

**D1** (shape): The app is a cli, entered through SuperBakFileScan.py. Port every entry point, in that shape?

> Yes: a clap front door (`app front-door`) takes every command over first

**D2** (error text): `app replay` compares the original's error messages (standard error) byte for byte. Is their exact wording part of the contract (scripts or users match on it)?

> Keep it exact (the default) when anything reads the messages; otherwise record with `--stderr status-only`, so a case that fails with the original's exit code or status passes on other wording

