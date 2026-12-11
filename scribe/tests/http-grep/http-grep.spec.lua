-- Count distinct canonical IPv4 tokens in one complete root response.
-- scribe: {"match":{"protocols":["tcp"]}}

local MAX_BODY_BYTES = 16384
-- Scan maximal runs of bytes outside the documented ASCII delimiters.
local TOKEN = "[^ \t\r\n\"'<>()%[%]{},;=/?&#|!]+"
local IPV4 = "^(%d%d?%d?)%.(%d%d?%d?)%.(%d%d?%d?)%.(%d%d?%d?)$"

local function canonical_octet(octet)
  return (#octet == 1 or octet:sub(1, 1) ~= "0") and tonumber(octet) <= 255
end

local function count_addresses(body)
  local seen, count = {}, 0
  for token in body:gmatch(TOKEN) do
    if #token >= 7 and #token <= 15 and not seen[token] then
      local first, second, third, fourth = token:match(IPV4)
      if first and canonical_octet(first) and canonical_octet(second)
        and canonical_octet(third) and canonical_octet(fourth) then
        seen[token] = true
        count = count + 1
      end
    end
  end
  return count
end

local function single_header(resp, name)
  local values = resp.header_values(name)
  if #values == 1 and not resp.header_truncated(name) then
    return values[1]:match("^[ \t]*(.-)[ \t]*$")
  end
end

local function text_charset(resp)
  local value = single_header(resp, "content-type")
  if not value then return nil end
  value = value:lower()
  local media, parameters = value:match("^(text/[a-z]+)(.*)$")
  if media ~= "text/html" and media ~= "text/plain" then return nil end
  if parameters == "" then return "utf-8" end
  local charset = parameters:match("^[ \t]*;[ \t]*charset[ \t]*=[ \t]*([a-z0-9%-]+)$")
    or parameters:match('^[ \t]*;[ \t]*charset[ \t]*=[ \t]*"([a-z0-9%-]+)"$')
  if charset == "utf-8" or charset == "us-ascii" then return charset end
end

local REASONS = {
  observed = "Counted distinct canonical IPv4 tokens in the complete root response.",
  not_matched = "The complete root response contained no canonical IPv4 tokens.",
  transport_error = "The root request did not return a complete HTTP response.",
  response_truncated = "The complete root response exceeded the 16 KiB inspection limit.",
  redirect_not_followed = "The root response had an HTTP 3xx status.",
  access_denied = "The root response denied access or included an authentication challenge.",
  non_200_status = "The root response did not have HTTP status 200.",
  unsupported_media_type = "The root response did not declare a single supported text media type.",
  unsupported_content_encoding = "The root response did not use absent or identity content encoding.",
  incomplete_body = "The root response did not provide verifiable complete body framing.",
  invalid_text = "The root response did not contain supported textual bytes.",
}

local function result(code, count)
  local outcome = count == nil and "inconclusive" or code
  return {
    assessment = {
      verdict = "unknown",
      outcome = outcome,
      confidence = count == nil and "none" or "high",
      summary = REASONS[code],
      observations = count ~= nil and { ipv4_count = count } or nil,
    },
    reason = { code = code, detail = REASONS[code] },
  }
end

local function observe(ctx)
  local resp = ctx.http_get("/")
  if not resp.ok then
    local too_large = (resp.error or ""):find("HTTP response body exceeds", 1, true)
    return result(too_large and "response_truncated" or "transport_error")
  end
  if resp.status >= 300 and resp.status < 400 then return result("redirect_not_followed") end
  if resp.status == 401 or resp.status == 403 or resp.status == 407
    or resp.has_header("www-authenticate") or resp.has_header("proxy-authenticate") then
    return result("access_denied")
  end
  if resp.status ~= 200 then return result("non_200_status") end
  if resp.body_truncated then return result("response_truncated") end

  local charset = text_charset(resp)
  if not charset then return result("unsupported_media_type") end
  if resp.has_header("content-encoding") then
    local encoding = single_header(resp, "content-encoding")
    if not encoding or encoding:lower() ~= "identity" then
      return result("unsupported_content_encoding")
    end
  end

  -- The host reads through EOF and decodes chunk framing before exposing the
  -- body. Its normalized view uses the same empty string for a missing body.
  local body = resp.body_slice
  if resp.has_header("content-length") then
    local length = single_header(resp, "content-length")
    if not length or not length:match("^[0-9]+$") or tonumber(length) ~= #body then
      return result("incomplete_body")
    end
  elseif #body == 0 then
    return result("incomplete_body")
  end
  if resp.has_header("transfer-encoding") or resp.has_header("content-range") then
    return result("incomplete_body")
  end
  if not utf8.len(body) or body:find("[%z\1-\8\11\12\14-\31\127]")
    or body:find("\194[\128-\159]")
    or (charset == "us-ascii" and body:find("[\128-\255]")) then
    return result("invalid_text")
  end

  local count = count_addresses(body)
  return result(count > 0 and "observed" or "not_matched", count)
end

local MODULE_SPEC = {
  id = "http-grep",
  name = "HTTP Root IPv4 Token Count",
  transport = "tcp",
  capabilities = { "http.get" },
  dispatch = {
    default_mode = "permissive",
    allowed_modes = { "disabled", "permissive", "identity-filtered" },
  },
  identity = {
    services = { "http", "https", "http-alt", "https-alt", "http-proxy", "https-proxy",
      "ssl/http", "ssl/https", "http-mgmt", "https-mgmt", "www", "www-http" },
    require_service = true,
  },
  limits = { max_requests = 1, max_path_bytes = 1, max_read_bytes = MAX_BODY_BYTES },
  validate_args = function(args)
    for key in pairs(args) do
      if key ~= "dispatch_mode" and key ~= "skip_conflicting_product_at" then
        return false, "Unsupported argument for the IPv4 token observation."
      end
    end
    return true
  end,
  observe = observe,
}
