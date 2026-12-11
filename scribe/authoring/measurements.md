# Typed finding measurements

## Execution and mapping

These are local single-worker measurements on Apple M1 Max, darwin/arm64, Go 1.27.0. Each cell is the median of seven Go benchmark samples with `-cpu=1 -benchtime=350ms -benchmem`. The runtime benchmarks reuse the default compiled-program cache (128 entries, 16 MiB), create a fresh VM per invocation and check the finding count. The fixtures have zero network capabilities. The mapper benchmark times one completed SDK result with a shared 4,096-character run-data field and small independent metadata objects. Wall time, Go allocation bytes and allocation counts describe one operation in each row.

| Workload | Baseline µs/op | Changed µs/op | Baseline B/op | Changed B/op | Baseline allocs/op | Changed allocs/op |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Native action, 0 findings | 19.21 | 19.10 | 21,942 | 21,942 | 165 | 165 |
| Native action, 1 finding | 25.92 | 25.53 | 25,880 | 25,864 | 238 | 237 |
| Native action, 16 findings | 117.29 | 113.65 | 88,802 | 86,530 | 1,283 | 1,261 |
| Composed retention hook, meets policy | 438.52 | 415.76 | 291,489 | 249,535 | 3,156 | 2,819 |
| Composed retention hook, 1 policy finding | 1,184.89 | 1,120.04 | 888,772 | 727,614 | 9,366 | 8,133 |
| Scanner mapper, 0 findings | 0.024 | 0.024 | 0 | 0 | 0 | 0 |
| Scanner mapper, 1 finding | 5.86 | 5.77 | 6,649 | 6,649 | 42 | 42 |
| Scanner mapper, 16 findings | 95.20 | 37.12 | 106,385 | 37,502 | 657 | 584 |

The finding decoder previously grew Go slices as it appended findings and references. It now reserves their validated lengths. That change alone produced essentially the same wall time on the one-finding composed fixture. An allocation profile of the composed positive case attributed about 58% of sampled allocated bytes to `patternBuilder.emit` while building Lua string patterns. The authoring core uses patterns repeatedly to normalize and redact text. Starting the pattern item slice with at most 16 slots, capped by remaining input, brought the composed positive case down by about 161 KB of allocations per invocation. The matcher and its instruction accounting consume the same emitted items. VM state stays per invocation. Engine baseline `a8cf06e`, changed `ca75fce`. [Scribe change and native benchmark](https://github.com/SiriusScan/scribe/pull/28) · [Composed fixture benchmark](examples/composed_benchmark_test.go)

The scanner previously serialized the same run-level object for its 8 KiB size check once per finding. It now computes that decision once per completed result with findings. Each finding still gets its own metadata check, and oversized run data produces independent omission markers. The 16-finding benchmark allocated about 69 KB less per result. The snapshot still carries run data on each mapped record, so wire and database payloads have the same shape and repetition. Scanner baseline `68fbaa4`, changed `aa0de51`. [Scanner change and benchmark](https://github.com/SiriusScan/app-scanner/pull/30)

Wall-time differences of a few percent may reflect host load. The composed fixture includes module initialization, validation, sanitization and output conversion. It omits HTTP latency, TLS, concurrent scheduling, API submission and PostgreSQL writes. Use the normal loopback fixture and the actual batch/concurrency settings before making an installation-level throughput estimate.

### Reproduce the benchmarks

Set `CATALOG`, `ENGINE` and `SCANNER` to absolute checkout paths. Use the benchmark sources linked above. The composed benchmark uses exported SDK APIs and can run against either engine checkout. To reproduce the new native and mapper benchmarks on the baseline, copy only the benchmark functions/files into the indicated parent revision, or use a Go `-overlay`. Keep the source, target, arguments and benchmark flags identical on both sides.

```sh
out=$(mktemp -d)
python3 "$CATALOG/scribe/authoring/compose.py" \
  --spec "$CATALOG/scribe/authoring/examples/retention-policy.spec.lua" \
  --output "$out/retention-policy.lua"
export SCRIBE_EXAMPLE="$out/retention-policy.lua"

(cd "$ENGINE" && go test -run '^$' -bench '^BenchmarkTypedFindings$' \
  -benchmem -benchtime=350ms -count=7 -cpu=1 ./runtime/lua54)
(cd "$ENGINE" && go test -run '^$' -bench '^BenchmarkRetentionPolicy$' \
  -benchmem -benchtime=350ms -count=7 -cpu=1 \
  "$CATALOG/scribe/authoring/examples/composed_benchmark_test.go")
(cd "$SCANNER" && DB_HOST="$out" go test -run '^$' -bench '^BenchmarkMapTypedResult$' \
  -benchmem -benchtime=350ms -count=7 -cpu=1 ./internal/scribe)
```

The empty temporary socket directory keeps the mapper benchmark independent of a database. For allocation profiling, add `-memprofile="$out/retention.mem"` and `-o "$out/retention.test"` to the composed benchmark, then run `go tool pprof -sample_index=alloc_space -top "$out/retention.test" "$out/retention.mem"`.

## Source-aware PostgreSQL round trip

The executable retention hook ran through Scribe `v1.140.0` with synthetic SDK arguments. The scanner’s `MapResult` produced a `sirius.Vulnerability` which was serialized in the scanner’s `host` and `source` JSON envelope. An in-process Fiber request exercised the actual `AddHostWithSource` handler, catalog enrichment and the go-api `v0.0.38` report writer against a disposable PostgreSQL **16.12** cluster with migrations 001–012. This exercised the handler and database path without deploying a scanner, running the scan queue, or using an external target.

| Input or check | Observed result |
| --- | --- |
| Seven-day fixture, minimum 30 | One `SCRIBE-RETENTION-POLICY-BELOW-MINIMUM` record with `below_minimum` boolean true, `retention_days` numeric 7, `controls` an array and `policy` an object. |
| Precision probe | A test-only Lua integer `sequence = 9007199254740993` arrived exactly in the scanner JSON body. API `46d85f0` stored `9007199254740992`. API `14a7766` persisted the exact input. |
| Same VID and source reported on ports 443 and 8443 | One current association after both writes. The port changed to 8443, days to 9 and `last_seen` advanced. `first_seen` remained the timestamp of the original row. |
| Guide’s SQL query after the second report | `SCRIBE-RETENTION-POLICY-BELOW-MINIMUM`, port `8443`, confidence `0.9`, retained days `9`, minimum `30`, controls `["backup","retention"]`. |
| Source-aware read handler | `GET /host/127.0.0.1/sources` returned the complete snapshot and the original 16-digit integer in the response JSON after the precision fix. |

In an application acceptance test, submit the JSON body emitted by the mapper to a disposable API/database, query the junction with the SQL in the guide, then repeat on a second port. A test that only asserts the CLI JSON cannot detect a database conflict or number conversion at ingestion. [Guide and SQL query](typed-findings.md) · [API precision correction](https://github.com/SiriusScan/Sirius/pull/230)

The Scribe race suite, `go vet ./...`, a CGO-disabled CLI build and the pattern package on Go 1.24.1 passed. The scanner’s `internal/scribe` and `internal/scan` race tests, the API handler race tests, and the authoring core’s fixture suite passed. With disposable PostgreSQL and Valkey, three snapshot integration tests (`TestSnapshotAPIList`, `TestSnapshotAPIGetTrends`, `TestSnapshotAPIGetSpecific`) also failed on the unmodified Community API baseline. They exercise snapshot response/route contracts independently of source-report ingestion.
