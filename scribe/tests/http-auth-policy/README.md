# HTTP origin authentication policy

Select `scribe:http-auth-policy` to evaluate one credential-free GET to the selected endpoint. The default path is `/`. A scan profile can set `path` to another origin-form path without a query or fragment. The selected-origin request uses one scheme, a fresh connection and no redirects.

| Sirius VID | Affirmative evidence |
| --- | --- |
| `SCRIBE-HTTP-AUTH-POLICY-BASIC-OVER-HTTP` | A well-formed Basic challenge in the origin's 401 response over observed cleartext HTTP. |
| `SCRIBE-HTTP-AUTH-POLICY-PASSWORD-HTTP` | A static HTML password control whose form's declared submission action resolves to HTTP. Resolution uses the actual fetched URL and the first document base. |
| `SCRIBE-HTTP-AUTH-POLICY-DIGEST-MD5` | An RFC 7616 Digest challenge on the origin 401 response explicitly advertises MD5 or omits `algorithm`. The selected policy must disallow MD5. |

The form classifier accepts complete HTML from 200 or 401 responses up to 16 KiB. The observation covers static forms. A password field must have a name and participate in form submission. Submitter overrides, CSP and unsupported document encodings or URL forms can yield unknown. The host derives the fetched scheme from the response and uses the actual request authority. The observation records a declared action scheme without contacting that destination or submitting a form.

Under `scribe_policy_args.http-auth-policy`, set `disallow_digest_md5` to `true`, supply a `policy_id` of at most 64 permitted identifier characters and set `vantage_class` to `internal`, `external` or `loopback`. Missing policy leaves the Digest condition unknown. The other two conditions use the live result independently. The module is opt-in.

## Running the loopback suite

The production module uses the scanner's selected-origin adapter and the bounded form analysis in [app-scanner #34](https://github.com/SiriusScan/app-scanner/pull/34), which builds on [app-scanner #32](https://github.com/SiriusScan/app-scanner/pull/32). Bring in [app-scanner #33](https://github.com/SiriusScan/app-scanner/pull/33) for typed profile policy and [Sirius #231](https://github.com/SiriusScan/Sirius/pull/231) for Community profile configuration.

In a disposable scanner checkout with those scanner commits, copy the integration test into `internal/scribe` and run it against the scripts checkout.

```sh
cp "$SCRIBE_CATALOG/scribe/tests/http-auth-policy/integration_test.go" \
  internal/scribe/http_auth_policy_catalog_test.go
go test -race ./internal/scribe -run TestHTTPAuthPolicyRegisteredLoopback -count=1
go test ./internal/scribe -run '^$' -bench BenchmarkHTTPAuthPolicyLoopback -benchtime=75x -count=1
```

Export `SCRIBE_CATALOG` as the absolute scripts checkout path. Setting `SCRIBE_AUTH_POLICY_RECORD` to an output file captures the three mapped records from the production scanner runner. The test checks one capability invocation, one TCP connection, exact VIDs, typed metadata and omission of private fixture values. The two scheme-mismatch fixtures each connect once and complete zero application HTTP requests. The grouped fixture reaches the configured limit of three findings in one response.

The loopback benchmark compared one and three matches, with one request, one challenge-list parse and one HTML parse per run in both cases. On darwin/arm64 with the scanner's Scribe v1.140.0 pin and 75 iterations per case, the one-finding fixture took 3.15 ms/op and 18,316 allocs/op at 554 HTTP wire bytes/op. The three-finding fixture took 4.58 ms/op and 34,415 allocs/op at 549 HTTP wire bytes/op. These are local scanner measurements.

The three-record fixture was also ingested through Community's host-source API into disposable PostgreSQL. The source endpoint returned all three VIDs and typed JSONB fields. The vulnerability detail Host Evidence component rendered each record's fields for its own VID.
