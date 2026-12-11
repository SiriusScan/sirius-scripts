-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

local SERVICE = "gpsd"
local PRODUCT = "gpsd"
local MAX_JSON_DEPTH = 8
local MAX_RELEASE_BYTES = 32
local MAX_PROTOCOL_VERSION = 65535
local INVALID_JSON = {}
local VERSION_FIELDS = { class = true, release = true, proto_major = true, proto_minor = true }
local ESCAPES = {
  ['"'] = '"', ['\\'] = '\\', ['/'] = '/', b = '\b', f = '\f',
  n = '\n', r = '\r', t = '\t',
}

-- Validate the whole JSON object while retaining only the fields used by the observation.
local function parse_version(line)
  if line:sub(-1) ~= "\n" or line:find("\n", 1, true) ~= #line or not utf8.len(line) then
    return nil
  end

  local pos = 1
  local version = {}

  local function invalid()
    error(INVALID_JSON, 0)
  end

  local function skip_space()
    pos = line:match("^[ \t\r\n]*()", pos)
  end

  local function take(token)
    if line:sub(pos, pos + #token - 1) == token then
      pos = pos + #token
      return true
    end
    return false
  end

  local function expect(token)
    if not take(token) then
      invalid()
    end
  end

  local function hex_quad()
    local hex = line:match("^([0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F])", pos)
    if not hex then
      invalid()
    end
    pos = pos + 4
    return tonumber(hex, 16)
  end

  local function read_escape()
    if take("u") then
      local code = hex_quad()
      if code >= 0xd800 and code <= 0xdbff then
        expect("\\u")
        local low = hex_quad()
        if low < 0xdc00 or low > 0xdfff then
          invalid()
        end
        code = 0x10000 + (code - 0xd800) * 0x400 + low - 0xdc00
      elseif code >= 0xdc00 and code <= 0xdfff then
        invalid()
      end
      return utf8.char(code)
    end
    local escaped = ESCAPES[line:sub(pos, pos)]
    if not escaped then
      invalid()
    end
    pos = pos + 1
    return escaped
  end

  local function read_string(capture)
    expect('"')
    local parts = capture and {} or nil
    while not take('"') do
      local text
      if take("\\") then
        text = read_escape()
      else
        text, pos = line:match('^([^"\\%z\1-\31]+)()', pos)
        if not text then
          invalid()
        end
      end
      if parts then
        parts[#parts + 1] = text
      end
    end
    return parts and table.concat(parts)
  end

  local function digits()
    local next_pos = line:match("^[0-9]+()", pos)
    if not next_pos then
      invalid()
    end
    pos = next_pos
  end

  local function read_number()
    local start = pos
    take("-")
    if not take("0") then
      digits()
    end
    if take(".") then
      digits()
    end
    if take("e") or take("E") then
      if not take("+") then
        take("-")
      end
      digits()
    end
    return line:sub(start, pos - 1)
  end

  local function read_field(key)
    if version[key] ~= nil then
      invalid()
    end
    if key == "class" or key == "release" then
      version[key] = read_string(true)
    else
      local token = read_number()
      if #token > 5 or not token:match("^[0-9]+$") then
        invalid()
      end
      local number = tonumber(token)
      if number > MAX_PROTOCOL_VERSION then
        invalid()
      end
      version[key] = number
    end
  end

  local read_value
  local function read_container(depth, is_object)
    if depth > MAX_JSON_DEPTH then
      invalid()
    end
    local close = is_object and "}" or "]"
    skip_space()
    if take(close) then
      return
    end
    repeat
      skip_space()
      local key
      if is_object then
        key = read_string(depth == 1)
        skip_space()
        expect(":")
        skip_space()
      end
      if key and VERSION_FIELDS[key] then
        read_field(key)
      else
        read_value(depth + 1)
      end
      skip_space()
    until not take(",")
    expect(close)
  end

  read_value = function(depth)
    if take("{") then
      read_container(depth, true)
    elseif take("[") then
      read_container(depth, false)
    elseif line:sub(pos, pos) == '"' then
      read_string(false)
    elseif not (take("true") or take("false") or take("null")) then
      read_number()
    end
  end

  skip_space()
  expect("{")
  read_container(1, true)
  skip_space()
  local release = version.release
  if pos == #line + 1 and version.class == "VERSION" and release
      and #release <= MAX_RELEASE_BYTES and release:match("^[0-9]+%.[0-9][0-9.]*$")
      and not release:find("..", 1, true) and release:sub(-1) ~= "."
      and version.proto_major ~= nil and version.proto_minor ~= nil then
    return version
  end
end

local function version_from_line(line)
  local ok, result = pcall(parse_version, line)
  if ok then
    return result
  end
  if result ~= INVALID_JSON then
    error(result, 0)
  end
end

local REASONS = {
  observed = "Recognized the self-reported gpsd VERSION greeting.",
  transport_error = "The gpsd greeting exchange failed.",
  response_incomplete = "The gpsd greeting was incomplete or exceeded the inspection limit.",
  request_budget_exceeded = "The gpsd greeting exchange exceeded the request budget.",
  signature_absent = "The first line did not contain a supported gpsd VERSION greeting.",
}

local function observe(ctx)
  local response = ctx.gpsd_greeting()
  local version = response.ok and version_from_line(response.data)
  local reason = version and "observed" or response.error_code or "signature_absent"
  return {
    identity = version and {
      service = SERVICE,
      product = PRODUCT,
      version = version.release,
      confidence = "high",
    } or nil,
    assessment = {
      verdict = "unknown",
      outcome = version and "observed" or "inconclusive",
      confidence = version and "high" or "none",
      summary = REASONS[reason],
      observations = version and {
        proto_major = version.proto_major,
        proto_minor = version.proto_minor,
      } or nil,
    },
    reason = { code = reason, detail = REASONS[reason] },
  }
end

local MODULE_SPEC = {
  id = "gpsd-info",
  name = "gpsd VERSION Greeting",
  transport = "tcp",
  tls_policy = "forbidden",
  capabilities = { "tcp.exchange" },
  dispatch = {
    default_mode = "permissive",
    allowed_modes = { "disabled", "permissive", "identity-filtered" },
  },
  identity = {
    services = { SERVICE, "gpsd-ng" },
    products = { PRODUCT },
    advisory_ports = { 2947 },
  },
  limits = { max_requests = 1, max_read_bytes = 2048 },
  validate_args = function(args)
    for key in pairs(args) do
      if key ~= "dispatch_mode" and key ~= "skip_conflicting_product_at" then
        return false, "Unsupported argument for the gpsd greeting observation."
      end
    end
    return true
  end,
  observe = observe,
}
