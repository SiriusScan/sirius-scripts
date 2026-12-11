local NAVIGATION = '<p><a href="/_commands">List all commands</a> | \r?\n' ..
  '<a href="/_replSet">Replica set status</a></p>'
local COMMANDS_INTRO = '<a title="These read-only context-less commands can be executed from the web interface. ' ..
  'Results are json format, unless ?text=1 is appended in which case the result is output as text ' ..
  'for easier human viewing">Commands</a>: '
local LINE_TEXT = "[^<>%z\1-\8\10-\31\127]"
local RELEASE_LIMIT = 64

-- The command strip is optional. Walk only adjacent anchors of the upstream
-- form, so a later pre block in another section cannot supply the version.
local function after_commands(body, pos)
  if body:sub(pos, pos + #COMMANDS_INTRO - 1) ~= COMMANDS_INTRO then return pos end
  pos = pos + #COMMANDS_INTRO
  while body:sub(pos, pos + 8) == '<a href="' do
    local command, after_href = body:match('^<a href="/([%w_%-]+)%?text=1"()', pos)
    if not after_href then return nil end
    local after_title = body:match('^ title="[^"<>]*"()', after_href)
    local label, after_link = body:match("^>([%w_%-]+)</a>[ \t\r\n]*()", after_title or after_href)
    if command ~= label then return nil end
    pos = after_link
  end
  return pos
end

local function status_release(body, truncated)
  local title, heading, pos = body:match(
    '^[ \t\r\n]*<html><head>[ \t\r\n]*<title>(' .. LINE_TEXT .. '+)</title>[ \t\r\n]*' ..
    '<style type="text/css" media="screen">[^<]*</style>[ \t\r\n]*</head>[ \t\r\n]*' ..
    '<body>[ \t\r\n]*<h2>(' .. LINE_TEXT .. '+)</h2>[ \t\r\n]*()'
  )
  if not pos or title ~= heading then return nil end
  if not title:match("^mongo[ds] %S+$") then return nil end

  -- The pinned server emits LF; allow CRLF in relayed markup as well.
  pos = body:match("^" .. NAVIGATION .. "[ \t\r\n]*()", pos)
  if not pos then return nil end
  pos = after_commands(body, pos)
  if not pos then return nil end

  local version
  version, pos = body:match(
    "^<pre>db version v([0-9]+%.[0-9]+%.[0-9]+)\r?\n" ..
    "git hash: " .. LINE_TEXT .. "+\r?\n()", pos
  )
  if not pos or #version > RELEASE_LIMIT then return nil end
  pos = body:match("^OpenSSL version: " .. LINE_TEXT .. "+\r?\n()", pos) or pos
  pos = body:match("^sys info: " .. LINE_TEXT .. "*\r?\nuptime: %-?[0-9]+ seconds\r?\n</pre>()", pos)
  if not pos then return nil end

  -- The next bytes start either the first plugin's boundary or the page
  -- close. Inspect the boundary only, even when a longer body was returned.
  local plugin, close = "<hr>", "</body></html>"
  if body:sub(pos, pos + #plugin - 1) == plugin or body:match("^" .. close .. "[ \t\r\n]*$", pos) then
    return version
  end
  if truncated and #body - pos + 1 < #close then
    local partial = body:sub(pos)
    if plugin:sub(1, #partial) == partial or close:sub(1, #partial) == partial then return version end
  end
  return nil
end

local REASONS = {
  transport_error = "The HTTP request did not yield a response.",
  redirect = "The HTTP response redirected.",
  access_denied = "The HTTP response denied access.",
  non_200_status = "The response status was outside the legacy status page observation.",
  unexpected_media_type = "The response lacked an unambiguous HTML media type.",
  missing_status_evidence = "The inspected prefix lacked a complete, corroborated legacy MongoDB status header.",
  legacy_version_observed = "The legacy MongoDB HTTP status page reported a release version.",
}

local function observe(ctx)
  local response = ctx.http_get("/")
  local status = response.ok and response.status or nil
  local function result(code, release)
    return {
      identity = status and status >= 100 and status <= 599 and {
        -- The scanner can switch schemes after a mismatch. Use the final connection.
        service = response.tls_parameters() and "https" or "http",
        product = release and "MongoDB" or nil,
        version = release,
        confidence = "high",
        signals = release and { "http_response", "legacy_mongodb_status_header" } or { "http_response" },
      } or nil,
      assessment = {
        verdict = "unknown",
        outcome = release and "observed" or (response.ok and "inconclusive" or "unavailable"),
        confidence = release and "high" or "none",
        summary = REASONS[code],
      },
      reason = { code = code, detail = REASONS[code] },
    }
  end

  if not response.ok then return result("transport_error") end
  if status >= 300 and status < 400 then return result("redirect") end
  if status == 401 or status == 403 then return result("access_denied") end
  if status ~= 200 then return result("non_200_status") end
  local types = response.header_values("content-type")
  if #types ~= 1 or response.header_truncated("content-type") then return result("unexpected_media_type") end
  local content_type = types[1]:lower()
  if not (content_type:match("^%s*text/html%s*$")
      or content_type:match("^%s*text/html%s*;%s*charset%s*=%s*utf%-8%s*$")
      or content_type:match('^%s*text/html%s*;%s*charset%s*=%s*"utf%-8"%s*$')) then
    return result("unexpected_media_type")
  end
  local release = status_release(response.body_slice, response.body_truncated)
  if release then return result("legacy_version_observed", release) end
  return result("missing_status_evidence")
end

local MODULE_SPEC = {
  id = "mongodb-info",
  name = "MongoDB Legacy HTTP Status Version",
  transport = "tcp",
  capabilities = { "http.get" },
  dispatch = {
    default_mode = "permissive",
    allowed_modes = { "disabled", "permissive", "identity-filtered" },
  },
  identity = {
    services = { "http", "https", "http-alt", "https-alt", "http-proxy", "https-proxy",
      "ssl/http", "ssl/https", "http-mgmt", "https-mgmt", "www", "www-http" },
    products = { "mongodb", "mongod", "mongos" },
  },
  limits = { max_requests = 1, max_path_bytes = 1, max_read_bytes = 16384 },
  validate_args = function(args)
    for key in pairs(args) do
      if key ~= "dispatch_mode" and key ~= "skip_conflicting_product_at" then
        return false, "Unsupported argument for the MongoDB HTTP status observation."
      end
    end
    local cutoff = args.skip_conflicting_product_at
    if cutoff ~= nil and (type(cutoff) ~= "number" or not (cutoff > 0 and cutoff <= 1)) then
      return false, "skip_conflicting_product_at must be a number greater than zero and at most one"
    end
    return true
  end,
  observe = observe,
}
