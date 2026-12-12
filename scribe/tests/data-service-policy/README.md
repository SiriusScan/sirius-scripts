# Data service exposure policy (Redis, MongoDB, Elasticsearch, CouchDB, Memcached)

Enable `scribe:data-service-policy` in a Community saved profile and set
`scribe_policy_args` to evaluate one of six data-service exposure checks:

| `check` | Transport | Emitted VID |
| --- | --- | --- |
| `redis_info` | TCP (`require_authentication=true`) | `SCRIBE-DATA-SERVICE-POLICY-REDIS-INFO` |
| `mongo_rest` | HTTP/TCP (`require_authentication=true`) | `SCRIBE-DATA-SERVICE-POLICY-MONGO-REST` |
| `elastic_indices` | HTTP/TCP (`require_authentication=true`, `policy_id`, `vantage_class`) | `SCRIBE-DATA-SERVICE-POLICY-ELASTIC-INDICES` |
| `couchdb_inventory` | HTTP/TCP (`require_authentication=true`, `policy_id`, `vantage_class`) | `SCRIBE-DATA-SERVICE-POLICY-COUCHDB-INVENTORY` |
| `memcached_stats` | Cleartext TCP (`restrict_access=true`, `policy_id`, `vantage_class`) | `SCRIBE-DATA-SERVICE-POLICY-MEMCACHED-STATS` |
| `memcached_udp` | Cleartext UDP (`restrict_access=true`, `policy_id`, `vantage_class`) | `SCRIBE-DATA-SERVICE-POLICY-MEMCACHED-UDP` |

All checks validate strict schema/wire framing and emit typed counts only,
omitting database names, index names, UUIDs, file paths, and counter values.

Run the saved-profile fixture against a Community `app-scanner` checkout:

```sh
python3 scribe/tests/data-service-policy/verify_profile.py /path/to/app-scanner
```
