local PATH = "/rest/chaininfo.json"
local MAX_READ_BYTES = 16 * 1024
local MAX_HEIGHT = 2147483647
local MAX_JSON_DEPTH = 32
local CHAINS = { main = true, test = true, testnet4 = true, signet = true, regtest = true }
local ESCAPES = {
  ['"'] = '"', ['\\'] = '\\', ['/'] = '/',
  b = "\b", f = "\f", n = "\n", r = "\r", t = "\t",
}

-- Adapted from the bounded JSON string scanner in couchdb-databases.
-- This parser only accepts complete tokens. Decode names for duplicate detection.
local function hex_unit(body, pos)
  local hex = body:match("^([0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f])", pos)
  return hex and tonumber(hex, 16)
end

local function scan_escape(body, pos)
  local marker = body:sub(pos, pos)
  local short = ESCAPES[marker]
  if short then return pos + 1, short end
  if marker ~= "u" then return nil end

  local unit = hex_unit(body, pos + 1)
  if not unit or (unit >= 0xDC00 and unit <= 0xDFFF) then return nil end
  pos = pos + 5
  if unit >= 0xD800 and unit <= 0xDBFF then
    if body:sub(pos, pos + 1) ~= "\\u" then return nil end
    local low = hex_unit(body, pos + 2)
    if not low or low < 0xDC00 or low > 0xDFFF then return nil end
    unit = 0x10000 + (unit - 0xD800) * 0x400 + low - 0xDC00
    pos = pos + 6
  end
  return pos, utf8.char(unit)
end

local function scan_string(body, pos, decode)
  local parts = decode and {} or nil
  pos = pos + 1
  while true do
    local special = body:find('[%z\1-\31"\\]', pos)
    if not special then return nil end
    local marker = body:byte(special)
    if marker < 0x20 then return nil end
    if parts then parts[#parts + 1] = body:sub(pos, special - 1) end
    if marker == 0x22 then
      return special + 1, parts and table.concat(parts)
    end
    local escaped
    pos, escaped = scan_escape(body, special + 1)
    if not pos then return nil end
    if parts then parts[#parts + 1] = escaped end
  end
end

local function scan_number(body, pos)
  pos = body:match("^%-?0()", pos) or body:match("^%-?[1-9][0-9]*()", pos)
  if not pos then return nil end
  if body:sub(pos, pos) == "." then
    pos = body:match("^%.[0-9]+()", pos)
    if not pos then return nil end
  end
  if body:match("^[eE]", pos) then
    pos = body:match("^[eE][+-]?[0-9]+()", pos)
  end
  return pos
end

local function block_height(body)
  if not utf8.len(body) then return nil end
  local eof = #body + 1
  local function skip_space(pos)
    return body:find("[^ \t\r\n]", pos) or eof
  end

  local scan_value
  local function scan_object(pos, depth, spans)
    local seen = {}
    pos = skip_space(pos + 1)
    if body:sub(pos, pos) == "}" then return pos + 1 end
    while body:sub(pos, pos) == '"' do
      local after_key, key = scan_string(body, pos, true)
      if not after_key or seen[key] then return nil end
      seen[key] = true
      pos = skip_space(after_key)
      if body:sub(pos, pos) ~= ":" then return nil end
      local start = skip_space(pos + 1)
      pos = scan_value(start, depth + 1)
      if not pos then return nil end
      if spans and spans[key] == true then spans[key] = { start, pos - 1 } end
      pos = skip_space(pos)
      local delimiter = body:sub(pos, pos)
      if delimiter == "}" then return pos + 1 end
      if delimiter ~= "," then return nil end
      pos = skip_space(pos + 1)
    end
  end

  local function scan_array(pos, depth)
    pos = skip_space(pos + 1)
    if body:sub(pos, pos) == "]" then return pos + 1 end
    while true do
      pos = scan_value(pos, depth + 1)
      if not pos then return nil end
      pos = skip_space(pos)
      local delimiter = body:sub(pos, pos)
      if delimiter == "]" then return pos + 1 end
      if delimiter ~= "," then return nil end
      pos = skip_space(pos + 1)
    end
  end

  function scan_value(pos, depth)
    if depth > MAX_JSON_DEPTH then return nil end
    local marker = body:sub(pos, pos)
    if marker == "{" then return scan_object(pos, depth) end
    if marker == "[" then return scan_array(pos, depth) end
    if marker == '"' then return scan_string(body, pos, false) end
    return body:match("^true()", pos) or body:match("^false()", pos)
      or body:match("^null()", pos) or scan_number(body, pos)
  end

  local start = skip_space(1)
  if body:sub(start, start) ~= "{" then return nil end
  local spans = { chain = true, blocks = true, headers = true, bestblockhash = true }
  local after_object = scan_object(start, 1, spans)
  if not after_object or skip_space(after_object) ~= eof then return nil end

  local function string_field(span)
    if span == true or body:sub(span[1], span[1]) ~= '"' then return nil end
    local _, value = scan_string(body, span[1], true)
    return value
  end

  local function height_field(span)
    if span == true or span[2] - span[1] >= 10 then return nil end
    local token = body:sub(span[1], span[2])
    -- The JSON scan already rejected leading zeroes. Reject sign, fraction and exponent.
    if not token:match("^[0-9]+$") then return nil end
    local height = tonumber(token)
    if height <= MAX_HEIGHT then return height end
  end

  local chain = string_field(spans.chain)
  local hash = string_field(spans.bestblockhash)
  if not CHAINS[chain] or not hash or #hash ~= 64 or hash:find("[^0-9A-Fa-f]") then return nil end
  if height_field(spans.headers) == nil then return nil end
  return height_field(spans.blocks)
end

local REASONS = {
  transport_error = "The request did not yield a usable HTTP response.",
  access_denied = "The endpoint denied the unauthenticated request.",
  redirect = "The endpoint returned an HTTP redirect.",
  non_200_status = "The endpoint returned an unexpected HTTP status.",
  incomplete_body = "The HTTP body was incomplete or exceeded the inspection limit.",
  invalid_chaininfo = "The response lacked a complete, corroborated blockchain-info object.",
  chain_height_observed = "The endpoint declared an active-chain height.",
}

local function observe(ctx)
  local response = ctx.http_get(PATH)
  local status = response.ok and response.status or nil
  local function result(code, height)
    return {
      identity = status and status >= 100 and status <= 599 and {
        service = response.tls_parameters() and "https" or "http",
        confidence = "high",
        signals = { "http_response" },
      } or nil,
      assessment = {
        verdict = "unknown",
        outcome = height and "observed" or (response.ok and "inconclusive" or "unavailable"),
        confidence = height and "high" or "none",
        observations = height and { blocks = height } or nil,
        summary = REASONS[code],
      },
      reason = { code = code, detail = REASONS[code] },
    }
  end

  if not response.ok then return result("transport_error") end
  if status == 401 or status == 403 then return result("access_denied") end
  if status >= 300 and status < 400 then return result("redirect") end
  if status ~= 200 then return result("non_200_status") end
  if response.body_truncated then return result("incomplete_body") end
  local lengths = response.header_values("content-length")
  if #lengths > 0 and (#lengths ~= 1 or response.header_truncated("content-length")
      or response.has_header("transfer-encoding")
      or tonumber(lengths[1]:match("^[ \t]*([0-9]+)[ \t]*$") or "") ~= #response.body_slice) then
    return result("incomplete_body")
  end

  local height = block_height(response.body_slice)
  if height == nil then return result("invalid_chaininfo") end
  return result("chain_height_observed", height)
end

local MODULE_SPEC = {
  id = "bitcoinrpc-info",
  name = "Bitcoin REST Active-Chain Height",
  transport = "tcp",
  capabilities = { "http.get" },
  dispatch = {
    default_mode = "permissive",
    allowed_modes = { "disabled", "permissive", "identity-filtered" },
  },
  identity = {
    services = { "bitcoinrpc", "bitcoin-json-rpc", "ssl/bitcoinrpc", "http", "https", "ssl/http" },
    products = { "bitcoin core", "bitcoind", "bitcoin json-rpc" },
    advisory_ports = { 8332, 18332, 48332, 38332, 18443 },
  },
  limits = { max_requests = 1, max_path_bytes = #PATH, max_read_bytes = MAX_READ_BYTES },
  validate_args = function(args)
    for key in pairs(args) do
      if key ~= "dispatch_mode" and key ~= "skip_conflicting_product_at" then
        return false, "Unsupported argument for the Bitcoin REST height observation."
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
