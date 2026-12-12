-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

-- MongoDB listDatabases count observation. It sends one legacy OP_QUERY for
-- admin.$cmd {listDatabases = 1} without credentials, counts the databases
-- array, and discards every name and size. Verdict "unknown", no findings.

local REQUEST_HEX = "3f00000039300000ffffffffd40700000000000061646d696e2e24636d640000000000ffffffff18000000106c697374446174616261736573000100000000"

local reasons = {
  invalid_args = "The MongoDB observation accepts no arguments.",
  tls_forbidden = "The MongoDB observation requires a cleartext endpoint.",
  endpoint_mismatch = "The target is not a TCP endpoint.",
  transport_error = "The MongoDB listDatabases exchange could not run.",
  response_incomplete = "The MongoDB reply was truncated or incomplete.",
  invalid_response = "The MongoDB reply was malformed or did not report success.",
  observed = "Counted the databases in the MongoDB listDatabases reply.",
}

local function assessment(code, observations)
  local observed = observations ~= nil
  return {
    verdict = "unknown",
    data = {
      schema_version = 1,
      assessment = {
        verdict = "unknown",
        outcome = observed and "observed" or "inconclusive",
        confidence = observed and "high" or "none",
        summary = reasons[code],
        observations = observations,
      },
      reason = { status = "unknown", code = code, detail = reasons[code] },
    },
  }
end

local function decode_hex(h)
  if type(h) ~= "string" or #h % 2 ~= 0 or not h:match("^%x*$") then return nil end
  return (h:gsub("%x%x", function(pair) return string.char(tonumber(pair, 16)) end))
end

local parse_doc

-- Reads a NUL-terminated name bounded by last. Returns name and next pos.
local function read_cstring(data, pos, last)
  for nul = pos, last do
    if data:byte(nul) == 0 then return data:sub(pos, nul - 1), nul + 1 end
  end
  return nil
end

local function read_bson_string(data, pos, last)
  if pos + 3 > last then return nil end
  local len = string.unpack("<i4", data, pos)
  if len < 1 or pos + 4 + len - 1 > last then return nil end
  local first, final = pos + 4, pos + 4 + len - 1
  if data:byte(final) ~= 0 then return nil end
  return data:sub(first, final - 1), final + 1
end

-- Parses one BSON value of type t at pos bounded by last (inclusive).
-- Returns value, next pos; value wrappers keep the element type visible.
local function parse_value(data, t, pos, last, depth)
  if t == 0x01 then
    if pos + 7 > last then return nil end
    return { t = t, v = string.unpack("<d", data, pos) }, pos + 8
  elseif t == 0x02 or t == 0x0D or t == 0x0E then
    local v, nxt = read_bson_string(data, pos, last)
    if v == nil then return nil end
    return { t = t, v = v }, nxt
  elseif t == 0x03 or t == 0x04 then
    local v, nxt = parse_doc(data, pos, last, depth + 1)
    if v == nil then return nil end
    return { t = t, v = v }, nxt
  elseif t == 0x05 then
    if pos + 4 > last then return nil end
    local len = string.unpack("<i4", data, pos)
    if len < 0 or pos + 5 + len - 1 > last then return nil end
    local subtype = data:byte(pos + 4)
    if subtype == 2 then
      if len < 4 or pos + 8 > last then return nil end
      local inner = string.unpack("<i4", data, pos + 5)
      if inner ~= len - 4 then return nil end
    end
    return { t = t }, pos + 5 + len
  elseif t == 0x06 or t == 0x0A or t == 0x7F or t == 0xFF then
    return { t = t }, pos
  elseif t == 0x07 then
    if pos + 11 > last then return nil end
    return { t = t }, pos + 12
  elseif t == 0x08 then
    if pos > last then return nil end
    local b = data:byte(pos)
    if b ~= 0 and b ~= 1 then return nil end
    return { t = t, v = b == 1 }, pos + 1
  elseif t == 0x09 or t == 0x11 or t == 0x12 then
    if pos + 7 > last then return nil end
    local v = string.unpack("<i8", data, pos)
    return { t = t, v = v }, pos + 8
  elseif t == 0x0B then
    local _, p1 = read_cstring(data, pos, last)
    if not p1 then return nil end
    local _, p2 = read_cstring(data, p1, last)
    if not p2 then return nil end
    return { t = t }, p2
  elseif t == 0x0C then
    local _, p1 = read_cstring(data, pos, last)
    if not p1 or p1 + 11 > last then return nil end
    return { t = t }, p1 + 12
  elseif t == 0x0F then
    if pos + 3 > last then return nil end
    local total = string.unpack("<i4", data, pos)
    if total < 8 or pos + total - 1 > last then return nil end
    local scope_last = pos + total - 1
    local _, p1 = read_bson_string(data, pos + 4, scope_last)
    if not p1 then return nil end
    local _, p2 = parse_doc(data, p1, scope_last, depth + 1)
    if not p2 or p2 ~= scope_last + 1 then return nil end
    return { t = t }, scope_last + 1
  elseif t == 0x10 then
    if pos + 3 > last then return nil end
    return { t = t, v = string.unpack("<i4", data, pos) }, pos + 4
  elseif t == 0x13 then
    if pos + 15 > last then return nil end
    return { t = t }, pos + 16
  end
  return nil
end

-- Parses a BSON document at pos bounded by last. Returns element list and
-- the position just past the document, or nil on any malformation.
parse_doc = function(data, pos, last, depth)
  if depth > 16 then return nil end
  if pos + 4 > last then return nil end
  local len = string.unpack("<i4", data, pos)
  if len < 5 or pos + len - 1 > last then return nil end
  local doc_last = pos + len - 1
  if data:byte(doc_last) ~= 0 then return nil end
  local elements = {}
  local cursor = pos + 4
  while cursor < doc_last do
    local t = data:byte(cursor)
    local name, nxt = read_cstring(data, cursor + 1, doc_last - 1)
    if name == nil then return nil end
    local value, after = parse_value(data, t, nxt, doc_last - 1, depth)
    if value == nil then return nil end
    elements[#elements + 1] = { name = name, t = t, v = value.v }
    cursor = after
  end
  if cursor ~= doc_last then return nil end
  return elements, doc_last + 1
end

local function action(target, args)
  if args ~= nil and (type(args) ~= "table" or next(args) ~= nil) then
    return assessment("invalid_args")
  end
  if target.tls == true then return assessment("tls_forbidden") end
  if target.protocol ~= "tcp"
    or math.type(target.port) ~= "integer"
    or target.port < 1 or target.port > 65535 then
    return assessment("endpoint_mismatch")
  end

  local ok, res = pcall(sirius.call, "tcp.exchange", REQUEST_HEX, nil, { encoding = "hex" })
  if not ok then return assessment("transport_error") end
  if type(res) ~= "table" then return assessment("invalid_response") end
  local data = decode_hex(res.data_hex)
  if data == nil then return assessment("invalid_response") end
  if #data == 0 then return assessment("transport_error") end
  if #data < 36 then return assessment("response_incomplete") end

  local msg_len, _, response_to, opcode = string.unpack("<i4i4i4i4", data, 1)
  if msg_len < 36 or msg_len > 65536 then return assessment("invalid_response") end
  if msg_len > #data then return assessment("response_incomplete") end
  if msg_len < #data then return assessment("invalid_response") end
  local flags, _, _, returned = string.unpack("<i4i8i4i4", data, 17)
  if response_to ~= 12345 or opcode ~= 1 or flags ~= 0 or returned ~= 1 then
    return assessment("invalid_response")
  end

  local elements, after = parse_doc(data, 37, #data, 1)
  if elements == nil or after ~= #data + 1 then return assessment("invalid_response") end

  local ok_value, databases
  for _, el in ipairs(elements) do
    if el.name == "errmsg" then return assessment("invalid_response") end
    if el.name == "ok" then ok_value = el end
    if el.name == "databases" then databases = el end
  end
  if ok_value == nil or ok_value.v ~= 1 then return assessment("invalid_response") end
  if databases == nil or databases.t ~= 0x04 or type(databases.v) ~= "table" then
    return assessment("invalid_response")
  end
  local array_elements = databases.v
  for i, el in ipairs(array_elements) do
    if el.name ~= tostring(i - 1) or el.t ~= 0x03 then
      return assessment("invalid_response")
    end
  end
  return assessment("observed", { mongodb_database_count = #array_elements })
end

return { api_version = 1, action = action }
