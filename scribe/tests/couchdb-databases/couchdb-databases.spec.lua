local PATH = "/_all_dbs"
local MAX_READ_BYTES = 16 * 1024
local byte = string.byte
local QUOTE, BACKSLASH = byte([["\]], 1, 2)
local OPEN, CLOSE, COMMA = byte("[],", 1, 3)
local UNICODE_ESCAPE = byte("u")
local SHORT_ESCAPES = {
  [QUOTE] = true, [BACKSLASH] = true, [byte("/")] = true,
  [byte("b")] = true, [byte("f")] = true, [byte("n")] = true,
  [byte("r")] = true, [byte("t")] = true,
}

-- Scanners return the next index, false for a valid but incomplete token,
-- or nil for an invalid token. Element bytes never become separate strings.
local function scan_hex_escape(body, pos, low_surrogate)
  local value, digits = 0, 0
  while digits < 4 do
    local b = byte(body, pos + digits)
    if not b then break end
    local digit
    if b >= 0x30 and b <= 0x39 then
      digit = b - 0x30
    elseif b >= 0x41 and b <= 0x46 then
      digit = b - 0x41 + 10
    elseif b >= 0x61 and b <= 0x66 then
      digit = b - 0x61 + 10
    else
      return nil
    end
    value, digits = value * 16 + digit, digits + 1
  end

  -- Check whether the available digits can still form an allowed code unit.
  local scale = 16 ^ (4 - digits)
  local first, last = value * scale, (value + 1) * scale - 1
  if low_surrogate then
    if last < 0xDC00 or first > 0xDFFF then return nil end
  elseif first >= 0xDC00 and last <= 0xDFFF then
    return nil
  end
  if digits < 4 then return false end
  return pos + 4, value
end

local function scan_escape(body, pos)
  local b = byte(body, pos)
  if not b then return false end
  if SHORT_ESCAPES[b] then return pos + 1 end
  if b ~= UNICODE_ESCAPE then return nil end

  local next_pos, unit = scan_hex_escape(body, pos + 1, false)
  if not next_pos then return next_pos end
  if unit < 0xD800 or unit > 0xDBFF then return next_pos end

  local slash, u = byte(body, next_pos, next_pos + 1)
  if not slash then return false end
  if slash ~= BACKSLASH then return nil end
  if not u then return false end
  if u ~= UNICODE_ESCAPE then return nil end
  return scan_hex_escape(body, next_pos + 2, true)
end

local function scan_utf8(body, pos, lead)
  local width, low, high = 0, 0x80, 0xBF
  if lead >= 0xC2 and lead <= 0xDF then
    width = 2
  elseif lead >= 0xE0 and lead <= 0xEF then
    width = 3
    if lead == 0xE0 then low = 0xA0 end
    if lead == 0xED then high = 0x9F end
  elseif lead >= 0xF0 and lead <= 0xF4 then
    width = 4
    if lead == 0xF0 then low = 0x90 end
    if lead == 0xF4 then high = 0x8F end
  else
    return nil
  end
  for offset = 1, width - 1 do
    local b = byte(body, pos + offset)
    if not b then return false end
    if b < low or b > high then return nil end
    low, high = 0x80, 0xBF
  end
  return pos + width
end

local function scan_string(body, pos)
  local start = pos
  while true do
    local b = byte(body, pos)
    if not b then return false end
    if b == QUOTE then
      if pos == start then return nil end
      return pos + 1
    end
    if b < 0x20 then return nil end
    if b == BACKSLASH then
      pos = scan_escape(body, pos + 1)
    elseif b >= 0x80 then
      pos = scan_utf8(body, pos, b)
    else
      pos = pos + 1
    end
    if not pos then return pos end
  end
end

local function count_entries(body, truncated)
  local eof = #body + 1
  local function skip_space(pos)
    return body:find("[^ \t\r\n]", pos) or eof
  end

  local count = 0
  local function incomplete()
    if not truncated then return nil, "invalid_array" end
    if count == 0 then return nil, "insufficient_prefix" end
    return count, "array_count_lower_bound"
  end

  local pos = skip_space(1)
  if pos == eof then return incomplete() end
  if byte(body, pos) ~= OPEN then return nil, "invalid_array" end
  pos = skip_space(pos + 1)
  if byte(body, pos) == CLOSE then
    if skip_space(pos + 1) ~= eof then return nil, "invalid_array" end
    if truncated then return incomplete() end
    return 0, "array_count"
  end

  while true do
    if pos == eof then return incomplete() end
    if byte(body, pos) ~= QUOTE then return nil, "invalid_array" end
    pos = scan_string(body, pos + 1)
    if pos == nil then return nil, "invalid_array" end
    if pos == false then return incomplete() end

    pos = skip_space(pos)
    if pos == eof then return incomplete() end
    local delimiter = byte(body, pos)
    if delimiter == CLOSE then
      if skip_space(pos + 1) ~= eof then return nil, "invalid_array" end
      if not truncated then return count + 1, "array_count" end
      if count == 0 then return incomplete() end
      return count + 1, "array_count_lower_bound"
    end
    if delimiter ~= COMMA then return nil, "invalid_array" end
    count = count + 1
    pos = skip_space(pos + 1)
  end
end

local function supports_content_type(response)
  local values = response.header_values("content-type")
  if #values ~= 1 or response.header_truncated("content-type") then return false end
  local media, parameters = values[1]:lower():match("^[ \t]*([^; \t]+)[ \t]*(.-)[ \t]*$")
  if media ~= "application/json" and media ~= "text/plain" then return false end
  return parameters == ""
    or parameters:match('^;[ \t]*charset[ \t]*=[ \t]*utf%-8$') ~= nil
    or parameters:match('^;[ \t]*charset[ \t]*=[ \t]*"utf%-8"$') ~= nil
end

local SUMMARIES = {
  array_count = "The response contained a complete JSON array of nonempty strings.",
  array_count_lower_bound = "The capped response prefix established a lower bound on JSON array entries.",
  invalid_array = "The response failed validation as a JSON array of nonempty strings.",
  insufficient_prefix = "The capped response did not establish a count of JSON array entries.",
  unexpected_media_type = "The response lacked a supported JSON or plain-text Content-Type.",
  access_denied = "The endpoint denied the unauthenticated request.",
  redirect = "The endpoint returned an HTTP redirect.",
  non_200_status = "The endpoint returned an unexpected HTTP status.",
  transport_error = "The request did not yield a usable HTTP response.",
}

local function result(reason, count)
  local observations
  local confidence, outcome = "none", "inconclusive"
  if count ~= nil then
    local exact = reason == "array_count"
    observations = {
      entry_count = count,
      completeness = exact and "complete" or "lower_bound",
    }
    confidence, outcome = exact and "high" or "medium", "observed"
  end
  return {
    assessment = {
      verdict = "unknown",
      outcome = outcome,
      confidence = confidence,
      summary = SUMMARIES[reason],
      observations = observations,
    },
    reason = { code = reason, detail = SUMMARIES[reason] },
  }
end

local function observe(ctx)
  local response = ctx.http_get(PATH)
  if not response.ok then return result("transport_error") end
  if response.status == 401 or response.status == 403 then return result("access_denied") end
  if response.status >= 300 and response.status < 400 then return result("redirect") end
  if response.status ~= 200 then return result("non_200_status") end
  if not supports_content_type(response) then return result("unexpected_media_type") end
  if response.body_truncated and #response.body_slice < MAX_READ_BYTES then
    return result("insufficient_prefix")
  end

  local count, reason = count_entries(response.body_slice, response.body_truncated)
  return result(reason, count)
end

local MODULE_SPEC = {
  id = "couchdb-databases",
  name = "CouchDB Database List Aggregate Observation",
  transport = "tcp",
  capabilities = { "http.get" },
  dispatch = {
    default_mode = "permissive",
    allowed_modes = { "disabled", "permissive", "identity-filtered" },
  },
  identity = {
    services = { "couchdb", "ssl/couchdb" },
    products = { "Apache CouchDB", "CouchDB" },
    advisory_ports = { 5984 },
  },
  limits = { max_requests = 1, max_path_bytes = #PATH, max_read_bytes = MAX_READ_BYTES },
  validate_args = function(args)
    for key in pairs(args) do
      if key ~= "dispatch_mode" and key ~= "skip_conflicting_product_at" then
        return false, "Unsupported argument for the database list observation."
      end
    end
    return true
  end,
  observe = observe,
}
