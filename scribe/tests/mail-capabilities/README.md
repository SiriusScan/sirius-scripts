# `mail-capabilities` Scribe module

Evaluates six catalog conditions on the selected TCP listener from its own live
greeting and affirmative, complete protocol capability reply via ordinary
`SMTP EHLO`, `IMAP CAPABILITY`, or `POP3 CAPA` without authentication or message
submission.

## Catalog conditions covered

| Catalog VID | Finding ID | Evidence class | Positive predicate |
| --- | --- | --- | --- |
| `SCRIBE-MAIL-CAPABILITIES-SMTP-CLEAR-AUTH` | `smtp-clear-auth` | `observed` | Complete plaintext SMTP `EHLO` advertises `AUTH` with `LOGIN` or `PLAIN` |
| `SCRIBE-MAIL-CAPABILITIES-POP-CLEAR-AUTH` | `pop-clear-auth` | `prerequisite` | Complete plaintext POP3 `CAPA` advertises `USER` or `SASL` `PLAIN`/`LOGIN` |
| `SCRIBE-MAIL-CAPABILITIES-IMAP-CLEAR-AUTH` | `imap-clear-auth` | `prerequisite` | Complete plaintext IMAP `CAPABILITY` advertises `AUTH=PLAIN` (`LOGIN` policy alone is separate) |
| `SCRIBE-MAIL-CAPABILITIES-SMTP-NO-STARTTLS` | `smtp-no-starttls` | `policy` | Complete plaintext SMTP `EHLO` on `service_role="submission"` omits `STARTTLS` under mandatory upgrade policy |
| `SCRIBE-MAIL-CAPABILITIES-IMAP-NO-STARTTLS` | `imap-no-starttls` | `policy` | Complete plaintext IMAP `CAPABILITY` omits `STARTTLS` under mandatory upgrade policy |
| `SCRIBE-MAIL-CAPABILITIES-POP-NO-STLS` | `pop-no-stls` | `policy` | Complete plaintext POP3 `CAPA` omits `STLS` under mandatory upgrade policy |

## Policy arguments (`policy_args`)

Declared in `scribe/manifest.json` using the shared Community profile policy
schema (`SiriusScan/Sirius#231`, `SiriusScan/app-scanner#33`):

- `require_starttls` (`boolean`): evaluate mandatory STARTTLS/STLS upgrade policy.
- `policy_id` (`identifier`): named deployment policy identifier (required when `require_starttls=true`).
- `vantage_class` (`enum`: `external`, `internal`, `dmz`, `partner`, `loopback`): observation vantage (required when `require_starttls=true`).
- `service_role` (`enum`: `submission`, `relay`, `mx`, `imap`, `pop3`, `unknown`): declared listener role (`submission` is required for `SMTP-NO-STARTTLS`; `mx`/`relay` are out of scope; omitted or `unknown` yields `unknown`).

Unknown or forged evidence keys in `args` are rejected before dialing (0 connections).

## Runtime capability dependency

Uses the bounded Go capability `mail.capabilities` (1 TCP connection maximum per
invocation, Go-side framing and RFC capability parsing, no raw banners or replies
returned to Lua):

- Engine capability: `SiriusScan/scribe` (`capability/mailcap`)
- Scanner capability: `SiriusScan/app-scanner` (`internal/scribe/mail.go`)

## Verification

```sh
python3 scribe/tests/mail-capabilities/verify.py --scribe-cli /path/to/scribe
```
