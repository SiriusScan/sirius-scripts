-- Run from the scripts checkout with lua5.4. Plain Lua has no release helper,
-- so a pinned affected-release review must fail closed before any request.
local module = dofile("scribe/http-app-release.lua")

local calls = {}
sirius = {
  call = function(capability, path, mode)
    calls[#calls + 1] = path
    assert(capability == "http.get" and mode == "selected-origin")
    return { status = 404, origin = { scheme = "http", headers_complete = true }, headers = {}, body = "" }
  end,
}

local target = { host = "127.0.0.1", ip = "127.0.0.1", protocol = "tcp", port = 8983 }
local pinned = { review_product = "solr", endpoint_ip = "127.0.0.1", endpoint_port = 8983 }

local result = module.action(target, pinned)
assert(#calls == 0, "review without the release helper must not dial")
assert(result.verdict == "unknown" and result.findings == nil)
assert(result.data.assessment.outcome == "unavailable")
assert(result.data.assessment.observations.affected_release_review.reason == "release_module_unavailable")
assert(result.data.reason.code == "release_module_unavailable")

-- An unpinned endpoint keeps the default lifecycle request.
result = module.action({ host = "127.0.0.1", ip = "127.0.0.1", protocol = "tcp", port = 9200 }, pinned)
assert(#calls == 1 and calls[1] == "/")
assert(result.verdict == "unknown" and result.findings == nil)

-- Review settings without a product, or a product without a pinned endpoint, are rejected.
for _, args in ipairs({
  { review_path = "/solr/admin/info/system" },
  { endpoint_ip = "127.0.0.1", endpoint_port = 8983 },
  { review_product = "solr" },
  { review_product = "solr", endpoint_ip = "127.0.0.1", endpoint_port = 0 },
  { review_product = "solr", endpoint_ip = "127.0.0.1", endpoint_port = 8983, review_path = "/a?b" },
  { review_product = "activemq", endpoint_ip = "127.0.0.1", endpoint_port = 8983 },
}) do
  local ok = pcall(module.action, target, args)
  assert(not ok, "invalid review settings were accepted")
end
assert(#calls == 1)
