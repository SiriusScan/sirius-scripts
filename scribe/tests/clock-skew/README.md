# Clock skew

`scribe/clock-skew.lua` summarizes clock samples supplied to a Scribe host task
(`target.port == 0`). Set `Script.Args.clock_samples` to an object with a dense
`samples` array and optional integer `srtt_us` from 0 through 2147483647. Each
sample has exactly `source`, `port`, and `delta_seconds`. The supported sources
are `http-date` and `ssl-date`, both TCP. Ports are integers from 1 through 65535.
`delta_seconds` is the contributor's structured `delta`, an integer with
absolute value at most 315537897599. The array holds up to 256 samples, with one
sample per `(port, source)` pair.

`dispatch_mode` defaults to `permissive`. Setting it to `disabled` skips the
host task. Endpoint tasks also skip. A missing measurement or empty array is
inconclusive with `missing_measurement`. Invalid fields, types, shape, sources
or duplicate pairs make the entire measurement inconclusive with
`invalid_measurement`. An oversized collection uses `input_limit` and invalid
top-level arguments use `invalid_args`. Inconclusive results carry an empty
`assessment.observations` object and a fixed reason code.

The reduction subtracts `srtt_us / 2000000` seconds from every delta. A supplied
SRTT, including zero, yields `srtt_basis: reported_host_srtt`. An absent SRTT
uses a zero correction and yields `srtt_basis: unavailable`. For valid nonempty
input, `assessment.observations` contains `srtt_basis` and four integer fields.

- `count` is the number of supplied samples.
- `mean_seconds` is the corrected arithmetic mean.
- `stddev_seconds` is the sample standard deviation with denominator `count - 1`,
  or zero for one sample. The common correction has no effect on deviation.
- `median_seconds` is the corrected lower middle value in sorted order.

Statistics are truncated toward zero. Measured zero is `observed`. The verdict
is always `unknown`, with no findings. The descriptor declares no capabilities
and uses the supplied facts offline. Source names, contributor ports and raw
times are omitted from the observations.

## Scope and differences from NSE

The caller supplies samples from already-selected `http-date` and `ssl-date`
results after validating both the structured XML `date` and `delta` upstream.
NSE `clock-skew` can consume more contributors through its registry and group
hosts after the scan. This descriptor reports a single host's supplied service
samples. Treat these as reported service-time offsets. An HTTP `Date` may come
from a cache or intermediary, or be obtained after following a redirect.

The correction uses the final host SRTT in Nmap's report. It can differ from
the SRTT present when NSE recorded a sample. NSE can suppress a zero-valued host
summary at normal verbosity. A default scan profile does not guarantee that
either contributor produces a valid measurement.

## Community scan profiles

Select `scribe:clock-skew` along with `http-date` or `ssl-date` when those
NSE scripts are appropriate for the scan. Selecting the native observation
alone schedules one offline task and adds no date probes. The scanner supplies
`clock_samples` and records the result under `host_observations.clock-skew` in
the Scribe tool-execution metadata. [Companion scanner PR](https://github.com/SiriusScan/app-scanner/pull/31)

## Offline tests

From the catalog root, run `python3 -B scribe/tests/clock-skew/test_clock_skew.py`.
The suite uses `SCRIBE_CLI`, a sibling `../scribe-cli`, or `scribe` on the path.
Set `SCRIBE_CONFIDENCE_CLI` to repeat the cases with a second native build.
The tests exercise syntax checks, list metadata and host execution with supplied
facts and explicit host flags. Coverage includes the upstream fixtures, sample
versus population deviation, the lower median, outliers, integer boundaries,
negative truncation, zero and SRTT provenance, endpoint and disabled skips,
invalid or duplicate inputs, and the sample-count limit. No scan runs.

The CLI converts empty JSON objects and arrays to the same Lua table, drops
null-valued object fields, and rejects null array entries before the rule runs.
The descriptor validates the input it receives after conversion.
