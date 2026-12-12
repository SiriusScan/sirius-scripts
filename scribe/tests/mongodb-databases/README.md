# MongoDB database count

The `mongodb-databases` Scribe module sends one legacy `OP_QUERY` for
`admin.$cmd` with `{listDatabases = 1}` to the selected cleartext TCP
endpoint. It accepts no arguments and never accepts or sends credentials.
TLS targets are rejected as `tls_forbidden` and non-TCP targets as
`endpoint_mismatch`.

The reply must be a strict `OP_REPLY` (`responseTo` 12345, opcode 1, flags
0, one document) containing a complete, bounds-checked BSON document with
`ok` equal to 1 and a `databases` array of subdocuments keyed `"0"`, `"1"`,
and so on. Any `errmsg`, authentication failure, or `ok` other than 1 is
inconclusive and emits zero findings.

Only `mongodb_database_count` is reported. All database names, `sizeOnDisk`,
`empty`, `totalSize`, and `errmsg` values are strictly omitted. The verdict
is `unknown` and zero findings are emitted. Note that `OP_QUERY` is removed in
MongoDB 5.1+ (which returns an inconclusive `errmsg`/`invalid_response`), and
because `tcp.exchange` performs a single unframed read (`nil` selector), a reply
split across TCP segments yields `response_incomplete`.

Run the loopback fixtures:

```sh
python3 -B scribe/tests/mongodb-databases/test_mongodb_databases.py --scribe-cli /tmp/scribe-hex-cli
```
