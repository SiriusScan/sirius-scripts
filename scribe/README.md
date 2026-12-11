# Scribe

Native Sirius modules live directly in this directory. The following HTTP observations use the [shared authoring template](authoring/README.md). Each sends at most one credential-free request to the selected endpoint. Their default dispatch mode includes endpoints with missing or conflicting service labels and endpoints on nonstandard ports.

| Module | Evidence and interpretation |
| --- | --- |
| [http-auth](http-auth.lua) | Records the authentication schemes advertised by a 401 or 407 response. Accepts GET or HEAD. Incomplete challenges are inconclusive. |
| [http-robots-txt](http-robots-txt.lua) | Summarizes directives from one GET of `/robots.txt`. Listed paths and sitemaps are never fetched. |
| [http-apache-server-status](http-apache-server-status.lua) | Identifies Apache status pages using corroborating fields. Reports an observation by default. Set `require_private_status=true` to report confirmed unauthenticated access as a policy finding. |

Set `dispatch_mode` to `identity-filtered` to require matching service or product hints, or to `disabled` to skip before sending. Each module's [fixtures and authoring spec](tests/) document its evidence and limits.
