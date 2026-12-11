# WebLogic T3 negotiation fixture

The native module sends the fixed plaintext T3 negotiation greeting and reads
only the first LF-terminated response line, with a 256-byte inspection limit.
It makes a second fixed exchange only when the first HELO version could echo
the client greeting. Confirmed echoes and unusable second replies preserve the
T3 observation and omit the version. Recognized status replies and VERS
replies without a validated version report low-confidence observations. Every
result has an unknown vulnerability verdict and publishes zero findings.

The [NSE original](../../../nse/weblogic-t3-info.nse) uses Nmap's version scan
rules and updates its port version record. The Scribe module defaults to
permissive dispatch on open plaintext TCP endpoints and emits structured
observations. Its version parser supports complete four- and five-part
versions and bounds the accepted echo candidates and suffixes.

From the repository root, regenerate the module and run its loopback suite.

```sh
python3 -B scribe/authoring/compose.py \
  --spec scribe/tests/weblogic-t3-info/weblogic-t3-info.spec.lua \
  --out scribe/weblogic-t3-info.lua
python3 -B scribe/tests/weblogic-t3-info/test_weblogic_t3_info.py \
  --scribe-cli /path/to/scribe-cli
```

The suite verifies exact requests, reply framing, version and echo handling,
dispatch, argument rejection, request budgets, output privacy, and byte-for-byte
composition parity. Use a CLI with target confidence support to exercise the
zero-connection conflicting-product skip. On older CLIs, the same fixture
checks that the endpoint remains eligible when the confidence field is absent.
