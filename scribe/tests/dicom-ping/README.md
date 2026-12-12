# DICOM association check

The `dicom-ping` Scribe module sends one DICOM `A-ASSOCIATE-RQ` to the
selected cleartext TCP endpoint. It requires two policy arguments:
`calling_aet` and `called_aet`. No other arguments are allowed.

Each AET must be 1 to 16 bytes. It must start with a letter or a digit.
It can contain only letters, digits, dots, underscores, and hyphens.
Missing or invalid arguments produce an inconclusive assessment, and
the module makes no wire contact in that case.

An `A-ASSOCIATE-AC` or `A-ASSOCIATE-RJ` response produces
`dicom_association_accepted`, `association_rejected`, and `pdu_type`
observations. A reject does not show that a Called AET check is
enabled. The module omits both AETs, the implementation UID and
version, and all presentation contexts. It emits verdict `unknown`
and zero findings. Because `tcp.exchange` performs one unframed read per step
(`nil` selector), a reply split across TCP segments yields `response_incomplete`.

Run the loopback tests from the scripts checkout.

```sh
python3 -B scribe/tests/dicom-ping/test_dicom_ping.py --scribe-cli /tmp/scribe-hex-cli
```

The tests pass `-args '{"calling_aet":"ECHOSCU","called_aet":"ANY-SCP"}'`
as JSON to the Scribe CLI.
