-- Observe complete RFC1918 IPv4 attribute values in the negotiated leaf names.

local SIMPLE_ESCAPES = [[ "#+,;<=>\]]

local function is_rfc1918(value)
  local octets = { value:match("^([0-9]+)%.([0-9]+)%.([0-9]+)%.([0-9]+)$") }
  if #octets ~= 4 then return false end
  for i, octet in ipairs(octets) do
    if #octet > 3 or (#octet > 1 and octet:sub(1, 1) == "0") then return false end
    octets[i] = tonumber(octet)
    if octets[i] > 255 then return false end
  end
  local a, b = octets[1], octets[2]
  return a == 10 or (a == 172 and b >= 16 and b <= 31) or (a == 192 and b == 168)
end

local function read_attribute_value(name, start)
  local decoded = {}
  local cursor = start
  while cursor <= #name do
    local ch = name:sub(cursor, cursor)
    if ch == "," or ch == "+" then break end
    if ch == "\\" then
      local pair = name:sub(cursor + 1, cursor + 2)
      local escaped = name:sub(cursor + 1, cursor + 1)
      if pair:match("^%x%x$") then
        decoded[#decoded + 1] = string.char(tonumber(pair, 16))
        cursor = cursor + 2
      elseif escaped ~= "" and SIMPLE_ESCAPES:find(escaped, 1, true) then
        decoded[#decoded + 1] = escaped
        cursor = cursor + 1
      else
        return nil
      end
    else
      local next_char = name:sub(cursor + 1, cursor + 1)
      if ch == '"' or ch == "<" or ch == ">" or ch == ";" or ch:match("%c")
        or (ch == " " and (cursor == start or next_char == "" or next_char == "," or next_char == "+")) then
        return nil
      end
      decoded[#decoded + 1] = ch
    end
    cursor = cursor + 1
  end
  local value = table.concat(decoded)
  if not utf8.len(value) then return nil end
  return value, cursor
end

local function count_private_attributes(name)
  local count, cursor = 0, 1
  while cursor <= #name do
    local boundary = name:find("[,+=]", cursor)
    if not boundary or name:sub(boundary, boundary) ~= "=" then return nil end
    local key = name:sub(cursor, boundary - 1)
    local named = key:match("^[A-Za-z][A-Za-z0-9%-]*$")
    local oid = key:match("^[0-9]+%.[0-9%.]*[0-9]$")
      and not key:find("..", 1, true) and not ("." .. key):find("%.0[0-9]")
    if not named and not oid then return nil end

    local start = boundary + 1
    if name:sub(start, start) == "#" then
      -- The provider can render numeric OID values as opaque DER hex.
      cursor = name:find("[,+]", start) or #name + 1
      local hex = name:sub(start + 1, cursor - 1)
      if not oid or #hex % 2 ~= 0 or not hex:match("^%x+$") then return nil end
    else
      local value
      value, cursor = read_attribute_value(name, start)
      if value == nil then return nil end
      if named and is_rfc1918(value) then count = count + 1 end
    end

    if cursor == #name then return nil end -- trailing separator
    cursor = cursor + 1
  end
  return count
end

local function observe(ctx)
  local response = ctx.http_head("/")
  local observations = {}
  local found, complete = false, response.ok
  for _, field in ipairs({ "subject", "issuer" }) do
    local status = "unavailable"
    if response.ok then
      local name
      name, status = response.certificate_name(field)
      if status == "complete" then
        local count = count_private_attributes(name)
        if count == nil then
          status = "unparseable"
        else
          observations[field .. "_rfc1918_occurrences"] = count
          found = found or count > 0
        end
      end
    end
    observations[field .. "_status"] = status
    complete = complete and status == "complete"
  end

  local outcome, confidence, code, summary = "inconclusive", "none", "leaf_names_incomplete",
    "Complete, parseable leaf certificate subject and issuer names were unavailable."
  if found then
    outcome, confidence, code = "observed", "high", "leaf_name_rfc1918_observed"
    summary = "A complete leaf certificate name contains an RFC1918 IPv4 literal as an attribute value."
  elseif complete then
    outcome, confidence, code = "observed", "high", "leaf_name_rfc1918_absent"
    summary = "The leaf certificate subject and issuer contain zero matching RFC1918 IPv4 attribute values."
  elseif not response.ok then
    code = "transport_error"
    summary = "The HTTP request failed before leaf certificate names could be observed."
  end

  return {
    assessment = {
      verdict = "unknown",
      outcome = outcome,
      confidence = confidence,
      summary = summary,
      observations = observations,
    },
    reason = { code = code },
  }
end

local MODULE_SPEC = {
  id = "ssl-cert-intaddr",
  name = "Leaf Certificate RFC1918 IPv4 Name Observer",
  transport = "tcp",
  capabilities = { "http.head" },
  dispatch = { default_mode = "permissive" },
  identity = {
    services = { "https", "ssl/http", "ssl/https", "https-alt", "http", "http-alt" },
    advisory_ports = { 443, 8443 },
    require_service = true,
  },
  limits = {
    max_requests = 1,
    max_path_bytes = 1,
    max_read_bytes = 1,
  },
  validate_args = function(args)
    for key in pairs(args) do
      if key ~= "dispatch_mode" and key ~= "skip_conflicting_product_at" then
        return false, "unsupported argument for leaf certificate name observation"
      end
    end
    return true
  end,
  observe = observe,
}
