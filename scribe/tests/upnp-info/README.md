# UPnP device description inventory

The native module covers direct HTTP device descriptions from the retained NSE
script (blob `13001f4f1cbecad57f035f39721a52ba8870dc9f`). It issues one
credential-free GET to `/rootDesc.xml` on the selected TCP endpoint. It never
follows redirects, Location, URLBase, XML references, or other URLs. SSDP,
SOAP, UDP discovery, and the NSE override argument are outside this port.
[Retained NSE](../../../retained/nse/upnp-info.nse)

MiniUPnPd 2.3.9 defines the path, routes the GET to `genRootDesc`, and renders
a root, specification version, and device. The fixture was captured from
`genRootDesc` using the pinned source's `make -f Makefile.macosx testupnpdescgen`
harness, with its root file writer changed to `fwrite` to capture the raw
document. The fixture uses LF line endings and a final newline.
[Path](https://github.com/miniupnp/miniupnp/blob/d66872e34d9ff83a07f8b71371b13419b2089953/miniupnpd/miniupnpdpath.h#L15)
· [HTTP route](https://github.com/miniupnp/miniupnp/blob/d66872e34d9ff83a07f8b71371b13419b2089953/miniupnpd/upnphttp.c#L765)
· [Renderer](https://github.com/miniupnp/miniupnp/blob/d66872e34d9ff83a07f8b71371b13419b2089953/miniupnpd/upnpdescgen.c#L138)
· [Harness](https://github.com/miniupnp/miniupnp/blob/d66872e34d9ff83a07f8b71371b13419b2089953/miniupnpd/testupnpdescgen.c#L177)

The collector requires a complete HTTP 200 response within 16 KiB, with a
single `text/xml` or `application/xml` media type and an optional UTF-8
charset. It accepts XML 1.0 in UTF-8 with scoped namespace bindings, up to
32 open elements and 32 attributes per element. It recognizes a
`urn:schemas-upnp-org:device-1-0` root with one direct `specVersion` and
one direct `device` in that namespace. The required scalar fields use
literal text with optional surrounding XML whitespace. Major is positive,
minor is nonnegative, and both are bounded at 2,147,483,647. The direct
`deviceType` must have the form `urn:<namespace>:device:<type>:<positive version>`
with an ASCII URN namespace identifier and a type token of up to 64 ASCII
letters, digits, underscores, or hyphens starting with a letter. The
collector checks XML structure through the end of the document. DTDs, custom
entities, references in namespace bindings, relative namespace names,
and non-UTF-8 encodings are outside the supported grammar. Elsewhere the
scanner checks the five predefined XML escapes and numeric character
references without expanding them. Optional device fields only undergo
XML syntax checks.

The only document metadata is `spec_major` and `spec_minor`. The collector
reports generic HTTP identity after an HTTP response, retains an unknown
verdict, and emits zero findings. Shared dispatch defaults to permissive TCP
dispatch, including off-port endpoints and missing or conflicting service
facts. Identity-filtered dispatch requires a supplied HTTP service. Disabled
dispatch and invalid arguments cause zero connections. The shared product
cutoff has no effect because the module declares no product allowlist.

Run from the repository root. The suite checks wire requests and secondary
listeners, byte-for-byte recomposition, static checks, and TCP-only planning.

```sh
SCRIBE_CLI=/tmp/sirius-repos.NRkkgCHQ/scribe-cli \
  python3 scribe/tests/upnp-info/test_upnp_info.py -v
SCRIBE_CLI=/tmp/sirius-scribe-confidence-cli \
  python3 scribe/tests/upnp-info/test_upnp_info.py -v
```

The Community scanner read the renderer fixture over HTTP and HTTPS on
loopback. Each request yielded a declared specification version of 1.1.
