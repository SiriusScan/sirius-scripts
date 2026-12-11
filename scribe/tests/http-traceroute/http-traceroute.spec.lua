-- Count complete Via entries declared in a single response to HEAD /.
-- RFC 9110 sections 5.6 and 7.6.3, with nonempty list members and ports.
local TOKEN = "^[!#$%%&'*+%.%^_`|~0-9A-Za-z%-]+()"
local OWS = "^[ \t]*()"
local PORT = "^[0-9]+()"
local MAX_COMMENT_DEPTH = 8

local function advance(value, pos, pattern)
  return value:match(pattern, pos)
end

local function comment_byte(b)
  return b and (b == 9 or (b >= 32 and b ~= 127))
end

local function end_of_comment(value, pos)
  local depth = 1
  pos = pos + 1
  while pos <= #value do
    local b = value:byte(pos)
    if b == 40 then -- (
      depth = depth + 1
      if depth > MAX_COMMENT_DEPTH then return nil end
    elseif b == 41 then -- )
      depth = depth - 1
      if depth == 0 then return pos + 1 end
    elseif b == 92 then -- backslash quotes exactly one octet
      pos = pos + 1
      if not comment_byte(value:byte(pos)) then return nil end
    elseif not comment_byte(b) then
      return nil
    end
    pos = pos + 1
  end
end

local function end_of_entry(value, pos)
  local protocol_end = advance(value, pos, TOKEN)
  if not protocol_end then return nil end
  if value:byte(protocol_end) == 47 then -- /
    protocol_end = advance(value, protocol_end + 1, TOKEN)
    if not protocol_end then return nil end
  end

  pos = advance(value, protocol_end, OWS)
  if pos == protocol_end then return nil end
  local recipient_end = advance(value, pos, TOKEN)
  if not recipient_end then return nil end
  if value:byte(recipient_end) == 58 then -- :
    -- Only a URI host may carry a port. A pseudonym can use a wider token alphabet.
    if value:sub(pos, recipient_end - 1):find("[^A-Za-z0-9._~%-]") then return nil end
    recipient_end = advance(value, recipient_end + 1, PORT)
    if not recipient_end then return nil end
  end

  pos = advance(value, recipient_end, OWS)
  if pos > recipient_end and value:byte(pos) == 40 then
    pos = end_of_comment(value, pos)
    if not pos then return nil end
    pos = advance(value, pos, OWS)
  end
  return pos
end

local function count_via(resp)
  if resp.header_truncated("via") then return nil, "via_header_truncated" end
  local lines = resp.header_values("via")
  if #lines == 0 then return nil, "via_header_absent" end

  -- Each field line must be a complete list. Combining lines would insert a comma,
  -- which must never turn an incomplete line into part of a comment or entry.
  local count = 0
  for _, value in ipairs(lines) do
    local pos = advance(value, 1, OWS)
    if pos > #value then return nil, "via_header_empty" end
    while true do
      pos = end_of_entry(value, pos)
      if not pos then return nil, "via_header_malformed" end
      count = count + 1
      if pos > #value then break end
      if value:byte(pos) ~= 44 then return nil, "via_header_malformed" end
      pos = advance(value, pos + 1, OWS)
    end
  end
  return count, "via_metadata_observed"
end

local DETAILS = {
  via_metadata_observed = "Counted syntactically complete entries declared in Via.",
  via_header_absent = "The HTTP response did not include Via.",
  via_header_empty = "At least one Via field was empty.",
  via_header_truncated = "Via exceeded the bounded response field capture.",
  via_header_malformed = "Via did not match the accepted complete list syntax.",
  transport_error = "The request did not return a usable HTTP response.",
}

local function observe(ctx)
  local resp = ctx.http_head("/")
  local count, code, identity
  if resp.ok then
    count, code = count_via(resp)
    identity = {
      service = "http",
      confidence = "medium",
      basis = "Received an HTTP response to HEAD.",
    }
  else
    code = "transport_error"
  end
  return {
    identity = identity,
    assessment = {
      verdict = "unknown",
      outcome = count and "observed" or "inconclusive",
      confidence = count and "high" or "none",
      summary = DETAILS[code],
      observations = count and { via_entry_count = count } or nil,
    },
    reason = { code = code, detail = DETAILS[code] },
  }
end

local MODULE_SPEC = {
  id = "http-traceroute",
  name = "HTTP Via Metadata Observer",
  transport = "tcp",
  capabilities = { "http.head" },
  dispatch = {
    default_mode = "permissive",
    allowed_modes = { "disabled", "permissive", "identity-filtered" },
  },
  identity = {
    services = {
      "http", "https", "http-alt", "https-alt", "http-proxy", "https-proxy",
      "ssl/http", "ssl/https", "http-mgmt", "https-mgmt", "www", "www-http",
    },
    require_service = true,
  },
  limits = { max_requests = 1 },
  validate_args = function(args)
    for key in pairs(args) do
      if key ~= "dispatch_mode" and key ~= "skip_conflicting_product_at" then
        return false, "unsupported argument for HTTP Via observation"
      end
    end
    return true
  end,
  observe = observe,
}

return ObservationCore.compose(MODULE_SPEC)
