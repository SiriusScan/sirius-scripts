# Authoring a Scribe module that produces queryable Sirius findings

A module delivers a finding by **returning a Lua table**. In a catalog hook, put a contiguous list in `findings`, alongside `assessment`. Put the facts a database consumer will filter or aggregate in each finding’s `metadata` object. Return booleans, numbers, lists and nested objects as Lua values. The Community scanner maps these into a typed vulnerability record, and PostgreSQL stores its snapshot in `host_vulnerabilities.finding` (JSONB).

There is no database connection to open in Lua. `sirius.call(name, ...)` invokes a registered host capability. `ctx.http_get` and `ctx.http_head` wrap capabilities for collecting evidence. Calling `log`, printing JSON, or putting JSON text in `evidence` produces text. The interface for publishing a finding is the return value. [Engine finding type](https://github.com/SiriusScan/scribe/blob/v1.140.0/scribe.go) · [Native output decoder](https://github.com/SiriusScan/scribe/blob/v1.140.0/runtime/lua54/convert.go)

## 1. Choose the evidence and the record

Write down a single condition and the evidence that establishes it. For example, an observed retention period of seven days violates a named 30-day policy. A missing measurement leaves that condition unknown. A service banner, open port or software version can help identify a service. Each needs separate evidence before it supports a vulnerability conclusion.

| Where to put a value | Authoring example | Consumer |
| --- | --- | --- |
| `assessment.observations` | Which input was examined, status, sample count | Run-wide facts in `output.data.assessment.observations`. Copied into the metadata of a record **if one is created**. |
| `findings[i].metadata` | `below_minimum = true`, `retention_days = 7`, `policy = { minimum_days = 30 }` | Per-finding fields in JSONB at `metadata.finding_metadata`. |
| `findings[i].evidence` | A short sentence explaining the measurement | Human readers. The scanner caps this string at 512 UTF-8 bytes. |
| `identity` in a hook | An observed product, basis and corroborating signals | `output.data.identity.observed`. The core adds `identity.supplied` from target facts. |
| `reason` in a hook | `code = "missing_measurement"` and a short `detail` | Distinguishes unavailable evidence, an inconclusive check and ordinary inventory. |

Use a stable lowercase finding ID per condition and one spelling for each key. Put a schema version in custom metadata when consumers depend on its meaning. Store units in field names, such as `retention_days`. Treat identifiers with significant leading zeros as strings. Return only fields you are prepared to retain in the host record. Select allowlisted facts before returning anything derived from a body, header, cookie or user-supplied string.

## 2. Implement the catalog hook

A catalog module has two source layers. The author edits a `*.spec.lua` file, usually beside the module’s fixtures. The composer combines it with the shared core into one loadable descriptor. `ObservationCore.compose(MODULE_SPEC)` supplies the descriptor’s `rule(target, args)` and `action(target, args)`. The action calls `MODULE_SPEC.observe(ctx)` and builds the native result. The composer supplies the final `return ObservationCore.compose(MODULE_SPEC)` if the spec omits it. [Core and default limits](observation_template.lua) · [Composer](compose.py)

The executable **retention policy** example reads a synthetic integer from its caller. It performs zero network requests. It returns one finding below the threshold, an observation at or above the threshold, and an inconclusive result if the measurement is absent. Invalid input fails validation. The example is kept outside the published module directory. [Complete hook](examples/retention-policy.spec.lua)

The affirmative branch returns this shape. The complete hook supplies the validated `days` and `minimum_days` variables.

```lua
return {
  assessment = {
    verdict = "vulnerable", outcome = "matched", confidence = "high",
    observations = { input_kind = "synthetic_report" },
  },
  findings = {{
    id = "below-minimum",
    title = "Retention period below policy minimum",
    severity = "low",
    evidence = "The reported retention period is shorter than the policy requires.",
    metadata = {
      schema_version = 1, below_minimum = true, retention_days = days,
      policy = { minimum_days = minimum_days },
      controls = { "backup", "retention" },
    },
  }},
}
```

For an endpoint observation, declare the appropriate transport, capabilities, eligibility and budgets. Use `validate_args(args)` to reject unsupported or invalid inputs before module I/O. An optional `guard(target, args, mode)` can skip an ineligible endpoint. The default `permissive` mode admits unknown service identities on eligible transports. `identity-filtered` requires matching hints, and `disabled` skips the hook. A restrictive static planner match can exclude the target before either function runs. `target.confidence` depends on the host engine version. [Dispatch and acceptance contract](README.md)

For one read-only HTTP check, set `capabilities = { "http.head" }` and `limits = { max_requests = 1 }` when HEAD supplies the evidence you need. Call `local r = ctx.http_head("/")`. Check `r.ok` before reading `r.status`, then use `r.header_first(name)`, `r.header_values(name)` or `r.has_header(name)`. Check `r.header_truncated(name)` before drawing a conclusion that needs the whole header. For a representative GET, declare `"http.get"` and call `ctx.http_get(path)`. Use `r.body_slice` and `r.body_truncated`. A timeout, login wall, ambiguous response, truncated measurement or redirect can each warrant its own reason code. The hook’s body slice limits bytes inspected. The host HTTP client sets the network read limit.

The catalog’s Apache status module illustrates a policy decision. Its default positive match reports inventory. When `require_private_status = true` and the same response corroborates unauthenticated access, the module returns an affirmative policy finding with structured fields such as `matched_field_count`. The scanner revision below supplies an empty argument map when building Community tasks. CLI and SDK arguments can exercise that branch directly. A profile selecting a module ID alone does not activate a module-specific policy flag. [Apache hook](../tests/http-apache-server-status/http-apache-server-status.spec.lua) · [Scanner task construction](https://github.com/SiriusScan/app-scanner/blob/68fbaa435b2b99af8f52883793819b952f48002f/internal/scribe/runner.go)

## 3. Use the native action contract directly

A hand-written descriptor can return the same finding schema without the catalog hook. This complete example encodes the same policy with an integer input. The native action returns `verdict`, `data` and `findings` at the top level. The core’s `assessment` and `identity` envelope belongs to the hook interface.

```lua
return {
  api_version = 1,
  action = function(target, args)
    local days = args.retention_days
    if math.type(days) ~= "integer" or days < 0 or days > 36500 then
      return { verdict = "unknown", data = { measured = false } }
    end
    if days >= 30 then
      return { verdict = "unknown", data = { measured = true, retention_days = days } }
    end
    return {
      verdict = "vulnerable",
      data = { measured = true },
      findings = {{
        id = "below-minimum", title = "Retention period below policy minimum",
        severity = "low", evidence = "The reported period is below 30 days.",
        metadata = { schema_version = 1, below_minimum = true,
                     retention_days = days, policy = { minimum_days = 30 },
                     controls = { "backup", "retention" } },
      }},
    }
  end,
}
```

Every finding requires a nonempty `id`, nonempty `title`, and `severity` from `unknown`, `info`, `low`, `medium`, `high` or `critical`. IDs must be unique within a result. The optional fields are `evidence` (string), `references` (list of strings) and `metadata` (object). Unknown top-level return or finding fields cause an error. Put custom fields under `metadata`. Use contiguous integer keys starting at 1 for lists, and string keys for objects. Sparse, mixed-key or cyclic tables, nonfinite numbers and invalid UTF-8 fail conversion. An empty Lua table has no intrinsic array type. The engine recognizes it as an empty list in `findings` and `references`, and converts it to an object in generic metadata. Use a count or omit an optional empty list when the difference matters.

## 4. Know which results Community persists

The native engine produces an `sdk.Result` with independent `status` and `verdict`. `internal/scribe.MapResult` in app-scanner maps completed results. For each record `runScribePhase` collects, the scanner submits a host report with source `scribe` via `recordVulnerabilityResults` and `submitHostWithSource`. The normal Community route is `POST /host/with-source`. A scan with a resource subject uses its configured scoped ingestion route. The standalone CLI prints result JSON and performs no host submission. [Result mapper](https://github.com/SiriusScan/app-scanner/blob/68fbaa435b2b99af8f52883793819b952f48002f/internal/scribe/mapping.go) · [Scan phase](https://github.com/SiriusScan/app-scanner/blob/68fbaa435b2b99af8f52883793819b952f48002f/internal/scan/scribe_phase.go) · [Sender](https://github.com/SiriusScan/app-scanner/blob/68fbaa435b2b99af8f52883793819b952f48002f/internal/scan/manager.go)

| Terminal result | Vulnerability records submitted |
| --- | --- |
| Completed, affirmative findings present | One per finding. A `vulnerable` verdict maps to confidence 0.9. A completed `unknown` with findings still maps them, with confidence 0.5. |
| Completed, `vulnerable`, zero findings | One fallback record based on the manifest title, description, severity and first CVE, or `SCRIBE-<MODULE>`. |
| Completed, `unknown`, zero findings, review rule matches | One informational `SIRIUS-REVIEW-<CVE or MODULE>` with confidence 0.3, score 0 and no CVE ID on the record. The trigger is boolean `data.patch_review_candidate == true` or the manifest’s dotted `review.path` matching boolean true or a numeric threshold `review.min`. |
| Completed, ordinary `unknown` inventory or `not_vulnerable`, zero findings | Zero. The CLI/SDK result can still carry observations. The vulnerability ingestion path does not archive every inventory run. |
| Skipped, failed or cancelled | Zero. A clean verdict requires the engine’s declared product identification when its identification gate applies. Returning `not_vulnerable` together with findings is an error. |

A human-readable summary or `assessment.outcome = "matched"` alone creates no vulnerability row. To find out why a record is missing, inspect the CLI’s terminal `status` and `output.findings`, scanner selection and `records` count, then API submission and the database. A scan summary in Valkey can update even after source-aware submission fails.

### Exact mapping for an explicit finding

| Module or runtime field | Mapped `sirius.Vulnerability` |
| --- | --- |
| `id` | A CVE-shaped ID becomes uppercase `vid` and `cve_id`. A local ID becomes uppercase `SCRIBE-<MODULE>-<FINDING>`. The example yields `SCRIBE-RETENTION-POLICY-BELOW-MINIMUM`. |
| `title`, manifest description | `title` comes from the finding. The scanner builds `description` from the manifest description or title plus module attribution, capped at 2,000 characters. API enrichment can update descriptive catalog information for a CVE. |
| `severity` | The scanner assigns `riskScore` and `cvss_score` on its categorical scale. The scores are critical 9.5, high 7.5, medium 5.0, low 2.0, info/unknown 0. The record’s severity at zero is `informational`. These assigned scores carry no measured CVSS vector. Zero scores can be omitted in wire JSON. |
| `evidence`, `references` | `metadata.evidence` (trimmed and bounded), `metadata.references` (manifest references if the finding supplies none). |
| `metadata` | `metadata.finding_metadata` when nonempty. Type and nesting are preserved up to the size limit. |
| `output.data` | `metadata.data` on each mapped record. For a composed hook, the run facts are under `metadata.data.assessment.observations`. |
| Runtime provenance and endpoint | The scanner adds `metadata.module_id`, `module_sha256`, `verdict`, `engine`, `script`, `review`, `related_cve` and available port, protocol, service and service information. An explicit finding carries the `scribe` tag. |

`assessment.confidence` and observed identity confidence describe the hook’s evidence. The mapper assigns its own numeric record confidence from the mapping case above.

For example, the same measured number moves through these interfaces. Each step addresses a field directly.

| Reader | Path to the reported seven days |
| --- | --- |
| Module hook | `findings[1].metadata.retention_days` (Lua uses one-based indices) |
| Go SDK embedding Scribe | `result.Output.Findings[0].Metadata["retention_days"]` (the Lua bridge produces `int64` for Lua integers) |
| Standalone CLI JSON | `.output.findings[0].metadata.retention_days` |
| Scanner’s POST JSON body | `.host.vulnerabilities[0].metadata.finding_metadata.retention_days` |
| PostgreSQL association | `hv.finding #> '{metadata,finding_metadata,retention_days}'` |
| Source-aware GET JSON | `.vulnerability_sources[].finding.metadata.finding_metadata.retention_days` after selecting the source and VID |

### Storage, reads and updates

The Community API decodes the host report, enriches eligible catalog descriptions, and calls `host.AddHostWithSource` or `host.AddHostWithSourceAndJSONB`. Both use `AddReport`. The go-api repository writes the **full vulnerability snapshot** into the JSONB `finding` column of `host_vulnerabilities`. The shared `vulnerabilities` table holds the catalog’s VID, title, description and risk score. Use the source-specific snapshot for module evidence. The core migration that introduced it is `009_host_vulnerability_finding`. Older junction rows can have a null snapshot. [API handler](https://github.com/SiriusScan/Sirius/blob/46d85f010fd9edb3a7e5563bcff14b89971f8e49/sirius-api/handlers/host_handler.go) · [Writer and readback](https://github.com/SiriusScan/go-api/blob/v0.0.38/sirius/host/finding_repository.go)

The conflict key is `(host_id, vulnerability_id, source)`. A later full report with the same key replaces the snapshot and refreshes `last_seen`. It preserves `first_seen`. Two ports for the same host, VID and source therefore share one current snapshot. `port` and `service_info` are also projected onto the junction when supplied. A subsequent zero-finding Scribe run submits no vulnerability record and does not clear a prior row through this path.

Query the example directly with PostgreSQL JSONB operators. This query selects active records for the unscoped Community fixture host and preserves the JSON types of the selected values. The containment test requires a JSON boolean `true`. No evidence-text parsing is involved.

```sql
SELECT v.v_id, hv.port, hv.confidence,
       hv.finding #> '{metadata,finding_metadata,retention_days}' AS retention_days,
       hv.finding #> '{metadata,finding_metadata,policy,minimum_days}' AS minimum_days,
       hv.finding #> '{metadata,finding_metadata,controls}' AS controls
FROM host_vulnerabilities AS hv
JOIN hosts AS h ON h.id = hv.host_id
JOIN vulnerabilities AS v ON v.id = hv.vulnerability_id
WHERE h.owner_subject_id = '' AND h.ip = '127.0.0.1'
  AND h.deleted_at IS NULL AND v.deleted_at IS NULL
  AND hv.source = 'scribe' AND hv.status = 'active'
  AND v.v_id = 'SCRIBE-RETENTION-POLICY-BELOW-MINIMUM'
  AND hv.finding @> '{"metadata":{"finding_metadata":{"below_minimum":true}}}';
```

For an API consumer, the Community `GET /host/<IP>/sources` response exposes the complete snapshot in `vulnerability_sources[].finding`. Select the element with `source == "scribe"` and the expected `finding.vid`. The standard host view can choose one preferred source for a VID. Query scoped hosts through the authorized scoped read interface. [Source-aware response](https://github.com/SiriusScan/go-api/blob/v0.0.38/sirius/host/source_aware.go)

**Integer precision is version-sensitive.** With scanner `68fbaa4` (Scribe `v1.140.0`, go-api `v0.0.36`) and Community API `46d85f0` (go-api `v0.0.38`), a synthetic Lua integer `9007199254740993` reached the scanner request exactly, but the API’s generic metadata decode rounded it to `9007199254740992` before PostgreSQL. The companion API change preserves JSON numbers through source-report ingestion. A local resubmission stored `9007199254740993` exactly. Until that change is deployed, use strings for exact large identifiers. JavaScript clients also need a lossless decoder if they consume such values as numbers. [API precision correction](https://github.com/SiriusScan/Sirius/pull/230)

## 5. Set limits before returning evidence

| Layer | Relevant bounds |
| --- | --- |
| Observation core | Defaults of 8 findings, 8 references per finding, 256 bytes per string, 24 items per list, 200 output nodes, depth 6 and 8,192 budgeted output bytes. Hard configuration ceilings are 256 findings, 16 references, 512 bytes per string, 64 items per list, 4,096 nodes, depth 8 and 131,072 budgeted output bytes. The normalizer shares its traversal budget across observations and finding metadata. Finding IDs are sanitized to 96 bytes. |
| Native bridge | Maximum 256 findings, 64 references per finding, depth 32, 10,000 conversion nodes, 1 MiB conversion byte limit and a final 1 MiB encoded-output check. |
| Community mapper | Independently measures the **encoded JSON** of run `data` and each finding’s `metadata`. Values over 8,192 bytes become `{"omitted":true,"reason":"size limit","bytes":N}` in that slot. An unencodable value gets an omission marker. Other fields still map. |

A category module may report one finding per unique supported condition. Set `max_findings` to the size of the condition family, not to an expected match count, and raise `max_output_nodes` and `max_output_bytes` so every finding's metadata fits; the normalizer charges metadata against the same budget as observations. A result over any bound fails as a whole: the run reports status `error` with no findings and an `unknown` verdict, so neither a partial set nor a clean verdict reaches the mapper. The `findings exceed maximum N entries (M returned); result incomplete` message names the overflow. Title, evidence and references are bounded per string but not charged to the byte budget, so the native bridge's 1 MiB conversion check and the VM's 32 MiB memory limit remain the final atomic gate. Modules already in the catalog embed the core they were composed with and keep their previous ceilings until recomposed. [Capacity fixture](examples/condition-family.spec.lua)

Budget the fields your consumer needs first. Prefer a count, normalized category and a few validated values over full response copies. The core blocks sensitive keys and sanitizes strings, but a permitted key name can still carry a sensitive value. Fixture tests should check actual emitted values. [Core limits](observation_template.lua) · [Scanner bounds](https://github.com/SiriusScan/app-scanner/blob/68fbaa435b2b99af8f52883793819b952f48002f/internal/scribe/mapping.go)

## 6. Compose, run and register

From the catalog root, set `SCRIBE_CLI` to the absolute path of a native Scribe binary and run the offline example. Its positive case checks the emitted types and request count.

```sh
out=$(mktemp -d)
python3 scribe/authoring/compose.py \
  --spec scribe/authoring/examples/retention-policy.spec.lua \
  --output "$out/retention-policy.lua" --check-with "$SCRIBE_CLI"
"$SCRIBE_CLI" --dialect sirius --script "$out/retention-policy.lua" \
  --host 127.0.0.1 --protocol tcp --port 443 --args '{"retention_days":7}' |
  jq -e '.status == "completed" and .verdict == "vulnerable"
         and .output.data.io.requests_attempted == 0
         and (.output.findings | length) == 1
         and (.output.findings[0].metadata |
              .below_minimum == true and .retention_days == 7
              and .policy.minimum_days == 30 and .controls == ["backup","retention"])'
```

Repeat with `{"retention_days":30}` for `not_matched`, `{}` for `missing_measurement`, `{"retention_days":"7"}` for a validation error, and `{"dispatch_mode":"disabled"}` for a skip. None should produce findings. For network modules add positive, negative and ambiguous loopback fixtures, count actual requests including redirects, and assert omission of private fixture sentinels. `--check` and `--list-modules` verify loading and metadata. The positive run exercises the action and native result conversion. [Shared template test](verify_template.py)

For a production module, compose to `scribe/<id>.lua`. Add the member under `modules` in **`scribe/manifest.json`**. The repository-root manifest catalogs NSE scripts. Hash the exact composed bytes with `shasum -a 256 scribe/<id>.lua` or `sha256sum`. Replace the example digest with that output. Keep the offline tutorial fixture unregistered.

```json
"retention-policy": {
  "id": "retention-policy",
  "path": "scribe/retention-policy.lua",
  "sha256": "<64 lowercase hex characters from the composed file>",
  "dialect": "sirius",
  "min_api_version": 1,
  "title": "Retention policy",
  "description": "Checks a supplied retention measurement against a policy minimum.",
  "severity": "low",
  "capabilities": [],
  "enabled_by_default": false
}
```

Select an explicitly registered module as `scribe:<id>` in a Community scan profile. `enabled_by_default` controls default selection. An explicit `review` rule can refer to a per-run field, for example `{"path":"assessment.observations.needs_review"}` for a boolean or a numeric `path` plus `min`. The catalog loader at `68fbaa4` warns and substitutes the actual digest on a hash mismatch. Check the expected digest in release verification. With a valid manifest, only its entries are registered. A direct CLI run can therefore pass while Community drops the same module at admission. [Catalog manifest](../manifest.json) · [Catalog loader](https://github.com/SiriusScan/app-scanner/blob/68fbaa435b2b99af8f52883793819b952f48002f/internal/scribe/catalog.go) · [Community module channel](https://github.com/SiriusScan/Sirius/blob/46d85f010fd9edb3a7e5563bcff14b89971f8e49/documentation/dev/architecture/README.module-channel.md)

At catalog `3473fd9` the valid manifest contains one entry, and the Community profile fixture drops all 22 requested observation IDs. The separate registration revision `9c0d801` contains 27 entries. Its profile fixture admitted and completed all 26 selected observations, with zero vulnerability records on its inventory fixtures. These are revision-specific checks. [Registration PR](https://github.com/SiriusScan/sirius-scripts/pull/7)

## 7. Measure the module you intend to ship

Use a real native invocation and verify the output shape inside the benchmark. Separate execution, scanner mapping, network latency and database work. Caching a compiled program still creates a fresh Lua VM and executes module initialization, guards, evidence normalization and return conversion on each invocation. A script that returns an empty result has a different cost from a composed policy finding. The accompanying measurements include executable benchmarks, budgets, allocation profiles and a PostgreSQL round trip. [Engine and persistence measurements](measurements.md)
