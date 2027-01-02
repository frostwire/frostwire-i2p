# Engineering

| Gate | Command | Bar |
|---|---|---|
| Format, lints | `make fmt-check clippy` | no warning, pedantic |
| Tests | `make test` | all pass; none uses the internet |
| Docs | `make doc doc-coverage doc-examples` | no warning; every public item documented; an example for each public item, and a guide with one on the crate page and each public module |
| Dependencies | `make deny` | `deny.toml` |
| Lowest direct dependency versions | `make min-versions` | the library builds and passes the RustSec advisory check |
| Oldest Rust | `make msrv` | 1.100 |
| Coverage | `make coverage` | the floors in the Makefile, which only go up |
| Fuzz corpora | `make fuzz-build fuzz-replay` | no crash |

Run `make gates` before each commit for formatting, lints, tests and docs. Push CI runs all but `make min-versions` on Linux
and the tests on macOS and Windows too.

- The library denies `indexing_slicing`, `arithmetic_side_effects`, `expect_used` and `panic`. Give each `#[expect]` a reason.
- Tests live in `tests/`. `tests/common` holds hops, gateways and floodfills written from the
  specifications, not from this crate, and a network of them in memory.
- Speed tests count work or compare workloads on the same machine. Avoid fixed time limits.
- A bug gets a test that fails without the fix.
- `audit.yml` runs `make deny` and `make min-versions` daily, `fuzz.yml` fuzzes every target for five minutes weekly. A red run
  comes first: reproduce the uploaded crash file with `cargo +nightly fuzz run TARGET FILE`, then fix it
  with a test that failed before.
- Fuzzing: `make fuzz TARGET=i2np FUZZ_SECONDS=600`, then `make fuzz-cmin TARGET=i2np` before
  committing the corpus, then `make fuzz-clean`. `examples/fuzz_seeds.rs` writes valid inputs.
- Live checks: `make live`. It asks reseed hosts only when fewer than 40 routers are known; keep its
  data directory between runs.
- Speed: `I2P_TRACE=FILE` makes `examples/router.rs` write a line about each destination, stream
  and tunnel every second. The last field of each `D` line counts remembered peers.
  Single transfers differ by a factor of three, so compare several runs of both builds, made at
  the same time.

## Transit interoperability

Run `scripts/interop/run.sh` from the checkout. It fetches the pinned Emissary crate
and Cargo dependencies on first use. Subsequent runs can use `CARGO_NET_OFFLINE=true`.
The test itself uses no sockets. The script stages the crate under `target/interop`
and registers our adapter inside its private test module. No production dependency
or upstream protocol code changes are needed.

Each creator builds a two-hop outbound tunnel and a one-hop inbound tunnel through
the other implementation. A delivery status message travels through the middle hop,
outbound endpoint and inbound gateway. Each creator checks the build replies and
the full recovered I2NP frame. The harness supplies links and a reply path, so it
does not verify transport negotiation, public reachability or live participation.

## Inbound gateway microbenchmark

Run `scripts/interop/run.sh bench` on macOS or Linux with Python 3.9+. Five fresh
processes per implementation alternate order. Each process initializes both fixtures,
uses a 1,000,000 KiB/s transit budget for both, warms up 256 times and verifies
50,000 distinct 768-byte payloads. The timer covers in-memory I2NP framing, forwarding,
decryption and verification. CPU seconds (user plus system) and peak RSS cover the
whole process, including setup and both fixtures. Emissary uses its asynchronous
test manager, FrostWire calls Core directly. These figures cannot establish a
whole-router speed or memory advantage.

On Apple silicon, the local medians on 2026-12-19 were

| Implementation | CPU seconds | Peak RSS MiB | Verified payload MiB/s |
|---|---:|---:|---:|
| FrostWire | 0.232 | 11.20 | 164.81 |
| Emissary 0.4.0 | 1.480 | 12.06 | 24.90 |

## A router under load

`make load` starts a router in a process of its own, links 990 others to it over real SSU2 and NTCP2
sockets on loopback, builds 470 tunnels through it, sends 0, 70, 1000 and 5000 cells a second and
prints the processor time of the router alone. 70 cells a second with that many links is what a
public router saw in December 2026. `LOAD_SAMPLE=DIR` adds a macOS `sample` profile of each step.

The percentages swing with whatever else the computer does. To compare two builds, run them in turns,
or count instructions (`proc_pid_rusage` on macOS, `perf stat` on Linux), which repeat within 2%.
