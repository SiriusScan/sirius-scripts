# RabbitMQ Community lifecycle observation

Select `scribe:amqp-server-properties` on a Community profile. The module invokes
the shared `amqp.negotiate` host capability once for the selected AMQP TCP endpoint.
It uses only an exact RabbitMQ product and release from the validated
`Connection.Start` and the UTC observation day supplied by the host. The exchange
ends after the greeting, before SASL or channel operations.

The shipped calendar records RabbitMQ’s
[Release Information](https://www.rabbitmq.com/release-information) as reviewed
on 2026-12-24. Its Community support column gives the end date for free security
updates and bug fixes. The published end date is treated as covered through the
end of that UTC day. Commercial and distribution support require separate
deployment evidence. Replace the calendar with a new reviewed snapshot when
upstream adds releases or updates support dates. A series past its end
date stays ended however old the calendar is. A series that still has support is
reported as `supported` through 2027-06-30. After that day its status is
`support_calendar_outdated`, with no finding. Unlisted versions, qualified
build labels, absent properties, and incomplete greetings produce unknown.

An ended track yields the informational
`SCRIBE-AMQP-SERVER-PROPERTIES-RABBITMQ-EOL` finding. Its typed metadata contains
the reported product and release, the source kind, the upstream support tier,
the support end date, the evaluation date, the policy review date, and the
boolean lifecycle result. The general vulnerability verdict remains unknown.

Run the Community profile fixture against an app-scanner checkout with the shared
AMQP capability and its Scribe SDK dependency.

```sh
python3 scribe/tests/amqp-server-properties/verify_profile.py /path/to/app-scanner
```

The test uses loopback greetings with both supported and ended Community tracks,
forged service discovery hints, out-of-catalog versions, a downstream suffix, and
a truncated frame. It checks the exact mapped VID, wire metadata types and
endpoint attribution, and verifies that the client closes after the greeting.
