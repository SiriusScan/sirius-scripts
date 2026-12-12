# HTTP content exposure (autoindex, mod_status, phpinfo, stub_status)

Enable `scribe:http-content-exposure` in a Community saved profile and set
`scribe_policy_args` to evaluate one of four HTTP content exposure checks:

| `check` | Default `path` | Emitted VID |
| --- | --- | --- |
| `autoindex` | `/` | `SCRIBE-HTTP-CONTENT-EXPOSURE-AUTOINDEX` |
| `apache_status` | `/server-status` | `SCRIBE-HTTP-CONTENT-EXPOSURE-APACHE-STATUS` |
| `phpinfo` | `/phpinfo.php` | `SCRIBE-HTTP-CONTENT-EXPOSURE-PHPINFO` |
| `nginx_status` | `/nginx_status` | `SCRIBE-HTTP-CONTENT-EXPOSURE-NGINX-STATUS` |

For `nginx_status`, also supply `"policy_id"`, `"vantage_class"`, and
`"restrict_metrics": true`. Setting `"public_by_policy": true` suppresses any
finding.

Each invocation performs at most one endpoint-bound `http.get` request, requires
an untruncated HTTP `200` response, rejects login/password pages, validates
corroborating structural markers, and omits filenames, hrefs, client IPs,
virtual hosts, request URLs, and PHP configuration/environment values.

Run the saved-profile fixture against a Community `app-scanner` checkout:

```sh
python3 scribe/tests/http-content-exposure/verify_profile.py /path/to/app-scanner
```
