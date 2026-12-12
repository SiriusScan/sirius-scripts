# CoAP resource listing

The `coap-resources` Scribe module sends one confirmable CoAP GET for
`/.well-known/core` to the selected cleartext UDP endpoint. The first request
is a fixed 21-byte datagram with message ID `0x5300` and no token. Port 5683
is advisory. The module accepts no arguments.

The guard checks the pinned IP when supplied and otherwise checks the host as a
numeric IP. It allows unicast IPv4, IPv6, and loopback (`127.0.0.0/8`, `::1`).
It rejects `0.0.0.0/8`, `224.0.0.0/4`, `240.0.0.0/4`, `::`, `ff00::/8`,
hostnames, and the IPv4-mapped forms of the rejected IPv4 ranges. The
deprecated IPv4-compatible range `::/96` is rejected except for `::1`. All
checks run before the first exchange.

Each reply must be a piggybacked `2.05 Content` ACK with no token and the
request's message ID. Options are decoded with extended delta and length
nibbles. Unknown options, such as Size2, are skipped. A present Content-Format
must be `40` (`application/link-format`). The reply must carry a payload
marker and a non-empty payload.

When the first reply carries Block2, the module requests further blocks in
order with message IDs `0x5301` onward, up to 16 blocks. Block numbers must be
contiguous from zero. The block size and ETag must stay constant. Non-final
blocks must be full, and the final block may not exceed the block size. A
transfer that is still open after block 15, or that breaks any of these rules,
produces `block2_incomplete` with no count. A status or header failure on a
follow-up block also produces `block2_incomplete`.

The reassembled payload, at most 16,384 bytes of UTF-8, is parsed as RFC 6690
link format. Each link is `<URI-Reference>` with optional `;name`,
`;name=token`, or `;name="quoted string"` parameters, separated by commas.
Whitespace, empty URIs, unclosed quotes, missing `>`, and `<` or `>` inside a
URI or token are rejected. The module counts at most 1,024 links.

A valid listing produces an observed assessment with high confidence and the
observations `resource_count`, `block2_complete`, `block_count`, and
`obs_link_count` (links carrying an `obs` parameter). The vulnerability verdict
is unknown and no findings are emitted. URIs, titles, `rt` and `if` values,
ETags, and the payload are omitted.

| Reply | Reason code |
| --- | --- |
| Empty ACK (`0.00`) | `separate_response_unsupported` |
| `4.04 Not Found` | `resource_not_found` |
| Echoed request, wrong version, message ID, type, or token length | `not_coap` |
| Other non-`2.05` code | `unexpected_code` |
| Content-Format other than 40 | `unexpected_content_format` |
| Malformed options or missing payload | `invalid_response` |
| Block2 rule violation or more than 16 blocks | `block2_incomplete` |
| Invalid UTF-8 or link syntax | `invalid_link_format` |
| More than 1,024 links | `too_many_resources` |
| No reply or reply over 2,048 bytes | `transport_error` |

Run the loopback suite from the repository root.

```sh
python3 -B scribe/tests/coap-resources/test_coap_resources.py \
  --scribe-cli /path/to/scribe-cli
```

The suite serves replies from IPv4 and IPv6 loopback sockets and checks the
exact request bytes for every block. Address guard tests replace the exchange
with an in-memory fake, so they cannot send to the candidate addresses. The
no-reply case waits for the five-second UDP exchange ceiling.
