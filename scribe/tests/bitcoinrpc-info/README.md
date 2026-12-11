# Bitcoin REST active-chain height

The retained NSE script obtained `blocks` from authenticated `getinfo`. This
Community port makes one credential-free TCP HTTP GET to
`/rest/chaininfo.json` on the selected endpoint. Bitcoin Core exposes this
REST route when started with `-rest`. The v29.0 handler serializes the
`getblockchaininfo` result as a top-level JSON object with HTTP 200.
[REST contract](https://github.com/bitcoin/bitcoin/blob/f490f5562d4b20857ef8d042c050763795fd43da/doc/REST-interface.md#chaininfos) ·
[v29.0 handler](https://github.com/bitcoin/bitcoin/blob/f490f5562d4b20857ef8d042c050763795fd43da/src/rest.cpp#L583-L603)

The `blocks` observation is the endpoint's declared active-chain tip height,
with genesis at zero. The port accepts a canonical nonnegative JSON integer
through 2,147,483,647, the maximum of the signed 32-bit `int` used for
`CBlockIndex::nHeight` in v29.0 builds. It requires a complete object of at
most 16 KiB with a top-level `chain` of `main`, `test`, `testnet4`, `signet`
or `regtest`, a `headers` height in the same range and a 64-hex
`bestblockhash`. The source's `-1` missing-header sentinel supplies no
corroborating header height. Duplicate members, malformed JSON, nesting
beyond 32 levels, trailing data and truncated bodies make the observation
inconclusive. The evidence establishes a declaration from the endpoint.
[Field definitions and assignments](https://github.com/bitcoin/bitcoin/blob/f490f5562d4b20857ef8d042c050763795fd43da/src/rpc/blockchain.cpp#L1289-L1348) ·
[Signed height type](https://github.com/bitcoin/bitcoin/blob/f490f5562d4b20857ef8d042c050763795fd43da/src/chain.h#L145-L155) ·
[Chain names](https://github.com/bitcoin/bitcoin/blob/f490f5562d4b20857ef8d042c050763795fd43da/src/util/chaintype.cpp#L11-L24)

The module reports a generic HTTP family, using the final connection's TLS
metadata when supplied, with verdict `unknown` and zero findings. Only
`blocks` becomes an observation. Permissive dispatch is the default.
Optional identity-filtered and disabled modes and
`skip_conflicting_product_at` use ObservationCore. The request has a fixed
path and accepts no custom headers. Redirects and links trigger zero follow-up
requests.

`bitcoin-core-v29-regtest-genesis.json` is the raw response body captured from
a newly initialized Bitcoin Core v29.0.0 arm64 macOS daemon with `-regtest`,
`-rest=1`, a temporary data directory, loopback RPC binding, and P2P
networking and wallet disabled. The release archive matched the published
SHA-256. Both CLIs accepted the actual response directly from that isolated
daemon. Other loopback cases are synthetic, including nonzero and boundary
heights. The final TLS metadata and explicit host truncation flag are tested
with injected host replies because the standalone CLI does not provide them.
[Release checksums](https://bitcoincore.org/bin/bitcoin-core-29.0/SHA256SUMS)

```sh
SCRIBE_CLI=/path/to/scribe-cli python3 scribe/tests/bitcoinrpc-info/test_bitcoinrpc_info.py -v
```

The suite checks TCP-only metadata, `--check`, byte-for-byte recomposition,
wire behavior and output privacy. Lua 5.4 runs the injected metadata cases.
