-- Standalone unit tests for composed scribe/http-robots-txt.lua (ObservationCore + robots hook).
_G.log = function() end
local mod = dofile("scribe/http-robots-txt.lua")

assert(mod.api_version == 1, "api_version must be 1")
assert(type(mod.rule) == "function", "rule must be a function")
assert(type(mod.action) == "function", "action must be a function")

local function target(overrides)
  local base = {
    host = "127.0.0.1",
    ip = "127.0.0.1",
    port = 8080,
    protocol = "tcp",
    service = "http",
    product = "",
    version = "",
    state = "open",
    tls = false,
  }
  for k, v in pairs(overrides or {}) do
    base[k] = v
  end
  return base
end

-- Rule matrix checks
assert(mod.rule(target({port = 8080, service = "", state = "open"}), {}) == true)
assert(mod.rule(target({port = 443, service = "unknown", state = ""}), {}) == true)
assert(mod.rule(target({port = 54321, service = "http", state = "open"}), {}) == true)
assert(mod.rule(target({port = 54321, service = "https-alt", state = "open"}), {}) == true)
assert(mod.rule(target({port = 54321, service = "", state = "open"}), {}) == true)
assert(mod.rule(target({port = 54321, service = "unknown", state = "open"}), {}) == true)
assert(mod.rule(target({port = 80, service = "ssh", state = "open"}), {}) == true)
assert(mod.rule(target({port = 80, service = "http", protocol = "udp"}), {}) == false)
assert(mod.rule(target({port = 80, service = "http", state = "closed"}), {}) == false)
assert(mod.rule(target({port = 80, service = "http", state = "filtered"}), {}) == false)
assert(mod.rule(target({port = 0, service = "http", state = "open"}), {}) == false)
assert(mod.rule(target({port = 80, service = "http"}), {dispatch_mode = "disabled"}) == false)
assert(mod.rule(target({port = 80, service = ""}), {dispatch_mode = "identity-filtered"}) == false)
assert(mod.rule(target({port = 54321, service = "http"}), {dispatch_mode = "identity-filtered"}) == true)

local function with_mock_call(fn, test_fn)
  local prev = _G.sirius
  local calls = {}
  _G.sirius = {
    call = function(name, ...)
      calls[#calls + 1] = {name = name, args = {...}}
      return fn(name, ...)
    end
  }
  local ok, err = pcall(test_fn, calls)
  _G.sirius = prev
  if not ok then error(err) end
end

-- 1. Empty Disallow (valid RFC 9309 allow-all policy) + CR-only line endings
with_mock_call(function(name, path)
  assert(name == "http.get" and path == "/robots.txt")
  return {
    status = 200,
    headers = {["content-type"] = {"text/plain"}},
    body = "User-agent: *\rDisallow:\r"
  }
end, function(calls)
  local out = mod.action(target(), {})
  assert(#calls == 1)
  assert(out.verdict == "unknown")
  assert(out.findings == nil)
  local obs = out.data.assessment.observations
  assert(out.data.assessment.outcome == "observed")
  assert(obs.classification == "robots_txt_found")
  assert(obs.robots_txt_present == true)
  assert(obs.counts.recognized_directives == 2)
  assert(obs.counts.empty_disallow_directives == 1)
  assert(obs.counts.unique_disallowed_paths == 0)
  assert(obs.sample.disallow == nil)
end)

-- 2. Invalid UTF-8 bytes are sanitized cleanly without raising errors
with_mock_call(function()
  return {
    status = 200,
    headers = {["content-type"] = {"text/plain"}},
    body = "User-agent: *\nDisallow: /bad\xff\xfeutf8\n"
  }
end, function(calls)
  local out = mod.action(target(), {})
  assert(#calls == 1)
  local obs = out.data.assessment.observations
  assert(obs.classification == "robots_txt_found")
  assert(obs.sample.disallow[1] == "/badutf8")
  assert(utf8.len(obs.sample.disallow[1]) ~= nil)
end)

-- 3. 16 KiB body read ceiling (ObservationCore max_read_bytes) + max_entries hard ceiling (40)
with_mock_call(function()
  local lines = {"User-agent: *"}
  for i = 1, 1500 do
    lines[#lines + 1] = "Disallow: /path-" .. string.format("%04d", i)
  end
  return {
    status = 200,
    headers = {["content-type"] = {"text/plain"}},
    body = table.concat(lines, "\n")
  }
end, function(calls)
  local out = mod.action(target(), {max_entries = 9999})
  assert(#calls == 1)
  local obs = out.data.assessment.observations
  assert(obs.classification == "robots_txt_found")
  assert(obs.body_truncated == true)
  assert(obs.entries_truncated == true)
  assert(obs.max_entries == 40)
  assert(#obs.sample.disallow == 40)
end)

-- 4. Request failure handled cleanly with unknown verdict
with_mock_call(function()
  error("dial tcp 127.0.0.1:80: connection refused")
end, function(calls)
  local out = mod.action(target(), {})
  assert(#calls == 1)
  assert(out.verdict == "unknown")
  assert(out.findings == nil)
  assert(out.data.assessment.outcome == "unavailable")
  assert(out.data.assessment.observations.classification == "request_failed")
  assert(out.data.io.requests_attempted == 1)
  assert(out.data.io.requests_failed == 1)
end)

-- 5. Unrecognized plain text 200 (not HTML, no standard directives)
with_mock_call(function()
  return {
    status = 200,
    headers = {["content-type"] = {"text/plain"}},
    body = "Welcome to our API gateway.\nPlease authenticate.\n"
  }
end, function(calls)
  local out = mod.action(target(), {})
  assert(#calls == 1)
  assert(out.data.assessment.outcome == "inconclusive")
  assert(out.data.assessment.observations.classification == "unrecognized_content")
  assert(out.data.assessment.observations.ambiguous == true)
  assert(out.data.assessment.observations.robots_txt_present == false)
end)

-- 6. 404 Not Found
with_mock_call(function()
  return {status = 404, headers = {["content-type"] = {"text/plain"}}, body = "Not Found"}
end, function(calls)
  local out = mod.action(target(), {})
  assert(#calls == 1)
  assert(out.data.assessment.outcome == "not_matched")
  assert(out.data.assessment.observations.classification == "not_found")
  assert(out.data.assessment.observations.ambiguous == false)
  assert(out.data.assessment.observations.robots_txt_present == false)
end)

print("test_http_robots_txt_inspect.lua: all assertions passed")
