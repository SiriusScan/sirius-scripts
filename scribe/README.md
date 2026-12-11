# Scribe

Native Sirius modules live directly in this directory. The following HTTP observations use the [shared authoring template](authoring/README.md). All requests are credential-free and stay on the selected endpoint. The cross-domain policy module reads up to two documents. Each other module below sends at most one request. Their default dispatch mode includes endpoints with missing or conflicting service labels and endpoints on nonstandard ports.

| Module | Evidence and interpretation |
| --- | --- |
| [http-auth](http-auth.lua) | Records the authentication schemes advertised by a 401 or 407 response. Accepts GET or HEAD. Incomplete challenges are inconclusive. |
| [http-robots-txt](http-robots-txt.lua) | Summarizes directives from one GET of `/robots.txt`. Listed paths and sitemaps are never fetched. |
| [http-apache-server-status](http-apache-server-status.lua) | Identifies Apache status pages using corroborating fields. Reports an observation by default. Set `require_private_status=true` to report confirmed unauthenticated access as a policy finding. |
| [http-bigip-cookie](http-bigip-cookie.lua) | Identifies the cleartext IPv4 persistence-cookie format. Reports address scopes and counts. Backend endpoints, pool names and cookie values are omitted. |
| [http-cross-domain-policy](http-cross-domain-policy.lua) | Reads the Flash and Silverlight policy documents at their standard paths. Reports declared wildcards and scoped rules without fetching external resources. |
| [hadoop-datanode-info](hadoop-datanode-info.lua) | Recognizes a legacy Hadoop DataNode status page. Records whether it links to a local log directory. |
| [hadoop-tasktracker-info](hadoop-tasktracker-info.lua) | Recognizes a legacy MapReduce TaskTracker status page and records corroborated version and build information. Worker names and task details are omitted. |

Set `dispatch_mode` to `identity-filtered` to require matching service or product hints, or to `disabled` to skip before sending. Each module's [fixtures and authoring spec](tests/) document its evidence and limits.
