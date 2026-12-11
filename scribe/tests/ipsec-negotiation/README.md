# ipsec-negotiation Profile Verification Harness

Exercises `scribe/ipsec-negotiation.lua` end-to-end through the Sirius Community scanner's Scribe catalog, saved profile admission, `ipsec.ike_probe` UDP capability, and vulnerability mapping against real loopback UDP IKE responders.

## Coverage

- **Rank 137 (`SCRIBE-IPSEC-NEGOTIATION-IKEV1`)**: Policy-gated deprecated IKEv1 acceptance (`disallow_ikev1=true` + `policy_id` + `vantage_class`), suppressed when policy scope is absent.
- **Rank 138 (`SCRIBE-IPSEC-NEGOTIATION-MAIN-DES`)**: Observed single DES (`selected_encr_id == 1`), including isolated DES + MODP-14 via conditional Probe 4.
- **Rank 139 (`SCRIBE-IPSEC-NEGOTIATION-MODP1`)**: Observed 768-bit MODP group 1 (`selected_dh_group == 1`), including isolated AES-128 + MODP-1 via conditional Probe 5.
- **Rank 140 (`SCRIBE-IPSEC-NEGOTIATION-MODP2`)**: Observed 1024-bit MODP group 2 (`selected_dh_group == 2`).
- **Clean / Inconclusive / Isolation controls**: IKEv2-only `INVALID_MAJOR_VERSION` early exit (1 probe), IKEv1 Notify-reject, cookie mismatch immediate bail (1 probe), silent UDP timeout immediate bail (1 probe), TLS-flagged UDP rejection, TCP rejection, decoy UDP port non-interference, wrong port skip, forged undeclared policy arg admission rejection, and `--fail-closed` verification against a scanner without `ipsec.ike_probe`.

## Usage

```bash
python3 verify_profile.py /path/to/app-scanner-batch4
python3 verify_profile.py --fail-closed /path/to/app-scanner-main
```
