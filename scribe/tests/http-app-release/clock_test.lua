-- Run from the scripts checkout with lua5.4.
local module = dofile("scribe/http-app-release.lua")

-- Community integration covers the real Go release parser and wire capability.
release = {
  parse = function(number, scheme)
    assert(number == "8.18.0" and scheme == "numeric")
    return { canonical = number, components = { 8, 18, 0 } }
  end,
}

local cases = {
  { outcome = "inconclusive" },
  { time = "2025-04-01T00:00:00Z", outcome = "inconclusive" },
  { time = "2025-10-22T23:59:59Z", outcome = "not_matched" },
  { time = "2025-10-23T00:00:00Z", outcome = "inconclusive" },
  { time = "2025-10-24T00:00:00Z", outcome = "matched", support = "within_published_term" },
  { time = "2027-07-15T23:59:59Z", outcome = "matched", support = "unknown" },
  { time = "2027-07-16T00:00:00Z", outcome = "matched", support = "past_published_term" },
}
local calls = 0
for _, case in ipairs(cases) do
  sirius = {
    call = function(capability, path, mode)
      calls = calls + 1
      assert(capability == "http.get" and path == "/" and mode == "selected-origin")
      return {
        status = 200,
        origin = { scheme = "http", host_class = "ip", headers_complete = true, observed_at = case.time },
        headers = {
          ["content-type"] = { "application/json;charset=UTF-8" },
          ["x-elastic-product"] = { "Elasticsearch" },
          date = { "Sat, 18 Jul 2027 00:00:00 GMT" },
        },
        body = [[
          {"name":"node","cluster_name":"elastic","cluster_uuid":"mJt0P152S32PusgZ4SlxUw",
           "tagline":"You Know, for Search",
           "version":{"number":"8.18.0","build_flavor":"default","build_type":"docker",
             "build_hash":"04e979aa50b657bebd4a0937389308de82c2bdad",
             "build_date":"2025-04-10T10:09:16.444104780Z","build_snapshot":false,"lucene_version":"9.12.1",
             "minimum_wire_compatibility_version":"7.17.0","minimum_index_compatibility_version":"7.0.0"}}
        ]],
      }
    end,
  }
  local result = module.action({ host = "127.0.0.1", protocol = "tcp", port = 9200 }, {})
  local assessment = result.data.assessment
  assert(result.verdict == "unknown")
  assert(assessment.outcome == case.outcome, tostring(case.time) .. " yielded " .. tostring(assessment.outcome))
  if case.support then
    assert(assessment.observations.vendor_support_term == case.support)
    assert(assessment.observations.deployment_support == "unknown")
  end
  assert(#(result.findings or {}) == (case.outcome == "matched" and 1 or 0))
end
assert(calls == #cases)
