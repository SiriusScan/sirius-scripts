-- Run from the scripts checkout with Lua 5.4. Checks the affected-release
-- review's pre-request guards; the Community fixture exercises the real
-- release comparator.
local module = dofile("scribe/web-published-release.lua")
local target = { host = "127.0.0.1", ip = "127.0.0.1", protocol = "tcp", port = 8080 }

local calls = 0
sirius = {
  call = function()
    calls = calls + 1
    error("no request is expected")
  end,
}

-- Without release.match_rules the review fails closed before any request,
-- including the Drupal lifecycle read it would share.
release = { parse = function() end }
for _, args in ipairs({
  { wordpress_path = "/", review_affected_releases = true },
  { joomla_manifest_path = "/administrator/manifests/files/joomla.xml", review_affected_releases = true },
  { phpmyadmin_path = "/", review_affected_releases = true },
  { drupal_path = "/", review_affected_releases = true },
}) do
  local result = module.action(target, args)
  assert(result.verdict == "unknown", "verdict")
  assert(result.data.assessment.outcome == "unavailable", "outcome")
  assert(result.data.reason.code == "release_comparator_unavailable", "reason")
  assert(result.findings == nil, "findings")
end
release = nil
assert(module.action(target, { wordpress_path = "/", review_affected_releases = true }).data.reason.code
  == "release_comparator_unavailable")
assert(calls == 0)

-- Invalid selections are rejected before I/O.
release = { match_rules = function() error("no comparison is expected") end }
for _, args in ipairs({
  { wordpress_path = "/" },
  { phpmyadmin_path = "/", review_affected_releases = false },
  { siteinfo_path = "/w/api.php", review_affected_releases = true },
  { zabbix_api_path = "/api_jsonrpc.php", review_affected_releases = true },
  { wordpress_path = "/", drupal_path = "/", review_affected_releases = true },
  { wordpress_path = "/\195\169", review_affected_releases = true },
  { wordpress_path = "/", review_affected_releases = "true" },
  { wordpress_path = "/", review_affected_releases = true, endpoint_ip = "127.0.0.1" },
  { wordpress_path = "/", review_affected_releases = true, endpoint_ip = "127.0.0.1", endpoint_port = 0 },
  { wordpress_path = "/", review_affected_releases = true, product = "wordpress" },
}) do
  assert(not pcall(module.action, target, args))
end
assert(calls == 0)

-- An endpoint binding skips every other endpoint before any request.
local skipped = module.action(target, {
  wordpress_path = "/", review_affected_releases = true, endpoint_ip = "127.0.0.1", endpoint_port = 8081,
})
assert(skipped.data.assessment.outcome == "skipped" and skipped.data.reason.code == "endpoint_not_selected")
skipped = module.action(target, {
  drupal_path = "/", endpoint_ip = "127.0.0.2", endpoint_port = 8080,
})
assert(skipped.data.reason.code == "endpoint_not_selected")
assert(calls == 0)

-- A bound endpoint still runs, with one request.
sirius.call = function(capability, path, mode)
  calls = calls + 1
  assert(capability == "http.get" and path == "/" and mode == "selected-origin")
  return {
    status = 200,
    origin = { scheme = "http", host_class = "ip", headers_complete = true, observed_at = "2026-12-11T00:00:00Z" },
    headers = { ["content-type"] = { "text/html" } },
    body = '<html><head><meta name="generator" content="WordPress 6.3.2" /></head></html>',
  }
end
release = {
  match_rules = function(version, rules, options)
    assert(version == "6.3.2" and options.scheme == "numeric" and options.backport_risk == false)
    local results = {}
    for i, rule in ipairs(rules) do results[i] = { id = rule.id, in_range = false, outcome = "not_matched" } end
    return { release = { canonical = version }, results = results }
  end,
}
local clean = module.action(target, {
  wordpress_path = "/", review_affected_releases = true, endpoint_ip = "127.0.0.1", endpoint_port = 8080,
})
assert(calls == 1)
local review = clean.data.assessment.observations.affected_release_review
assert(clean.data.assessment.outcome == "not_matched" and clean.findings == nil)
assert(review.observed_release == "6.3.2" and review.evaluated_rules == 34 and review.matched_count == 0)
print("review guard checks passed")
