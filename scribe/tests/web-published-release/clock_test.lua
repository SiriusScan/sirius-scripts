-- Run from the scripts checkout with Lua 5.4.
local module = dofile("scribe/web-published-release.lua")

-- The Community profile fixture exercises the actual Go release parser.
release = {
  parse = function(number, scheme)
    assert(scheme == "numeric")
    local major, minor, patch = number:match("^(%d+)%.(%d+)%.(%d+)$")
    return { canonical = number, components = { tonumber(major), tonumber(minor), tonumber(patch) } }
  end,
}

local cases = {
  { release = "1.42.7", outcome = "inconclusive" },
  { release = "1.42.7", at = "2025-06-29", outcome = "inconclusive" },
  { release = "1.42.6", at = "2025-06-29", outcome = "not_matched" },
  { release = "1.42.7", at = "2025-06-30", outcome = "inconclusive" },
  { release = "1.42.7", at = "2025-07-01", outcome = "matched" },
  { release = "1.45.0", at = "2026-11-30", outcome = "not_matched" },
  { release = "1.45.0", at = "2026-12-01", outcome = "inconclusive" },
  { release = "1.45.0", at = "2026-12-31", outcome = "inconclusive" },
  { release = "1.45.0", at = "2027-01-01", outcome = "matched" },
}
local target = { host = "127.0.0.1", protocol = "tcp", port = 8080 }
local calls = 0
for _, case in ipairs(cases) do
  sirius = {
    call = function(capability, path, mode)
      calls = calls + 1
      assert(capability == "http.get" and mode == "selected-origin")
      assert(path == "/wiki/api.php?action=query&meta=siteinfo&siprop=general&format=json&formatversion=2")
      return {
        status = 200,
        origin = {
          scheme = "http", host_class = "ip", headers_complete = true,
          observed_at = case.at and case.at .. "T00:00:00Z",
        },
        headers = {
          ["content-type"] = { "application/json" },
          date = { "Wed, 01 Jan 2031 00:00:00 GMT" },
        },
        body = ([[
          {
            "batchcomplete":true,"query":{"general":{
              "generator":"MediaWiki %s","lang":"en","mainpage":"Home","sitename":"Test",
              "server":"http://fixture.example","base":"http://fixture.example/wiki/Home",
              "servername":"fixture.example","articlepath":"/wiki/$1","script":"/wiki/index.php",
              "wikiid":"fixture","imagewhitelistenabled":false,"rtl":false,"timeoffset":0,"fallback":[]
            }}
          }
        ]]):format(case.release),
      }
    end,
  }
  local result = module.action(target, { siteinfo_path = "/wiki/api.php" })
  local outcome = result.data.assessment.outcome
  assert(result.verdict == "unknown" and outcome == case.outcome, tostring(case.at) .. ": " .. tostring(outcome))
  assert(#(result.findings or {}) == (outcome == "matched" and 1 or 0))
end
assert(calls == #cases)
assert(module.action(target, {}).data.assessment.outcome == "inconclusive")
assert(calls == #cases)

local function timestamped_response(at, headers, body)
  return {
    status = 200,
    origin = { scheme = "http", host_class = "ip", headers_complete = true, observed_at = at .. "T00:00:00Z" },
    headers = headers,
    body = body,
  }
end

for _, date in ipairs({ "2021-11-02", "2021-11-17", "2021-11-18" }) do
  sirius.call = function(name, path, mode)
    assert(name == "http.get" and path == "/public" and mode == "selected-origin")
    return timestamped_response(date, {
      ["content-type"] = { "text/html; charset=UTF-8" },
      ["x-generator"] = { "Drupal 8 (https://www.drupal.org)" },
    }, "<html></html>")
  end
  local result = module.action(target, { drupal_path = "/public" })
  assert(result.data.assessment.outcome == (date == "2021-11-18" and "matched" or "inconclusive"))
end

for _, case in ipairs({
  { at = "2026-12-10", release = "7.2.15", outcome = "inconclusive" },
  { at = "2026-12-11", release = "7.2.15", outcome = "matched" },
  { at = "2027-02-27", release = "6.0.40", outcome = "not_matched" },
  { at = "2027-02-28", release = "6.0.40", outcome = "inconclusive" },
  { at = "2027-03-01", release = "6.0.40", outcome = "matched" },
}) do
  sirius.call = function(name, path, body, mode)
    assert(name == "http.post" and path == "/selected" and mode == "selected-origin-json")
    assert(body == '{"jsonrpc":"2.0","method":"apiinfo.version","params":[],"id":1}')
    local older = case.release == "6.0.40"
    return timestamped_response(case.at, {
      ["content-type"] = { "application/json" },
      ["access-control-allow-origin"] = { "*" },
      ["access-control-allow-headers"] = { older and "Content-Type" or "Content-Type,Authorization" },
      ["access-control-allow-methods"] = { older and "POST" or "POST,OPTIONS" },
      ["access-control-max-age"] = { "1000" },
    }, ('{"jsonrpc":"2.0","result":"%s","id":1}'):format(case.release))
  end
  local result = module.action(target, { zabbix_api_path = "/selected" })
  assert(result.data.assessment.outcome == case.outcome)
end

sirius.call = function() error("multiple paths must be rejected before I/O") end
assert(not pcall(module.action, target, { siteinfo_path = "/api.php", drupal_path = "/public" }))
