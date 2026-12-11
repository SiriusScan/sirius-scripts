-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["udp"]}}
local function unicast_ipv4(address, prefix_length)
  local a, b, c, d = address:match("^([0-9]+)%.([0-9]+)%.([0-9]+)%.([0-9]+)$")
  if not a then return false end
  for _, octet in ipairs({ a, b, c, d }) do
    if #octet > 3 or (#octet > 1 and octet:sub(1, 1) == "0") or tonumber(octet) > 255 then
      return false
    end
  end
  if tonumber(a) == 0 or tonumber(a) >= 224 then return false end
  -- /30 is the longest IPv4 subnet with a directed broadcast. In the
  -- absence of a prefix, any address ending in two 1 bits is ambiguous.
  if prefix_length == nil then return tonumber(d) % 4 ~= 3 end
  if prefix_length >= 31 then return true end
  local ip = ((tonumber(a) * 256 + tonumber(b)) * 256 + tonumber(c)) * 256 + tonumber(d)
  local subnet_size = 2 ^ (32 - prefix_length)
  local host_number = ip % subnet_size
  return host_number ~= 0 and host_number ~= subnet_size - 1
end

local function ipv6_groups(half)
  local groups = {}
  if half == "" then return groups end
  if not half:match("^[0-9a-f:]+$") or half:sub(1, 1) == ":" or half:sub(-1) == ":" then
    return nil
  end
  for group in half:gmatch("[^:]+") do
    if #group > 4 then return nil end
    groups[#groups + 1] = tonumber(group, 16)
  end
  return groups
end

local function unicast_ipv6(address)
  address = address:lower()
  local compressed = address:find("::", 1, true)
  local left = ipv6_groups(compressed and address:sub(1, compressed - 1) or address)
  local right = ipv6_groups(compressed and address:sub(compressed + 2) or "")
  if not left or not right or (compressed and address:find("::", compressed + 2)) then
    return false
  end
  local count = #left + #right
  if (compressed and count >= 8) or (not compressed and count ~= 8) then return false end

  -- Allow native global and unique-local unicast, and loopback.
  local first = left[1] or 0
  if (first >= 0x2000 and first <= 0x3fff) or (first >= 0xfc00 and first <= 0xfdff) then
    return true
  end
  local last = compressed and right[#right] or (not compressed and left[8])
  if last ~= 1 then return false end
  for i = 1, #left do
    if left[i] ~= (i == 8 and 1 or 0) then return false end
  end
  for i = 1, #right - 1 do
    if right[i] ~= 0 then return false end
  end
  return true
end

local function guard(target, args)
  -- udpcap uses IP when pinned and otherwise connects to Host.
  local address = target.ip ~= nil and target.ip ~= "" and target.ip or target.host
  if unicast_ipv4(address, args.ipv4_prefix_length) or unicast_ipv6(address) then
    return true
  end
  return false, "unicast_ip_required", "WS-Discovery requires a fixed eligible unicast IP."
end

local SOAP = "http://www.w3.org/2003/05/soap-envelope"
local XML = "http://www.w3.org/XML/1998/namespace"
local XMLNS = "http://www.w3.org/2000/xmlns/"
local DEVICE = {
  wsa = "http://schemas.xmlsoap.org/ws/2004/08/addressing",
  wsd = "http://schemas.xmlsoap.org/ws/2005/04/discovery",
  id = "urn:uuid:00000000-0000-4000-8000-000000000001",
}
local WCF = {
  wsa = "http://www.w3.org/2005/08/addressing",
  wsd = "http://docs.oasis-open.org/ws-dd/ns/discovery/2009/01",
  id = "urn:uuid:00000000-0000-4000-8000-000000000002",
}
local SPACE = "[ \t\r\n]"
local MAX_BYTES, MAX_DEPTH, MAX_ELEMENTS, MAX_ATTRS, MAX_MATCHES = 16384, 32, 512, 32, 64

local function xml_trim(value)
  local first = value:match("^" .. SPACE .. "*()")
  local last = #value
  while last >= first do
    local byte = value:byte(last)
    if byte ~= 32 and byte ~= 9 and byte ~= 10 and byte ~= 13 then break end
    last = last - 1
  end
  return value:sub(first, last)
end

local function invalid_xml()
  error("invalid XML", 0)
end

local function xml_char(cp)
  return cp == 9 or cp == 10 or cp == 13
    or (cp >= 0x20 and cp <= 0xD7FF)
    or (cp >= 0xE000 and cp <= 0xFFFD)
    or (cp >= 0x10000 and cp <= 0x10FFFF)
end

local function name_start(cp)
  return (cp >= 0x41 and cp <= 0x5A) or cp == 0x5F or (cp >= 0x61 and cp <= 0x7A)
    or (cp >= 0xC0 and cp <= 0xD6) or (cp >= 0xD8 and cp <= 0xF6)
    or (cp >= 0xF8 and cp <= 0x2FF) or (cp >= 0x370 and cp <= 0x37D)
    or (cp >= 0x37F and cp <= 0x1FFF) or (cp >= 0x200C and cp <= 0x200D)
    or (cp >= 0x2070 and cp <= 0x218F) or (cp >= 0x2C00 and cp <= 0x2FEF)
    or (cp >= 0x3001 and cp <= 0xD7FF) or (cp >= 0xF900 and cp <= 0xFDCF)
    or (cp >= 0xFDF0 and cp <= 0xFFFD) or (cp >= 0x10000 and cp <= 0xEFFFF)
end

local function ncname(value)
  if value:match("^[A-Za-z_][A-Za-z0-9_.%-]*$") then return true end
  if value == "" then return false end
  for offset, cp in utf8.codes(value) do
    if not name_start(cp) and (offset == 1 or not (
      cp == 0x2D or cp == 0x2E or (cp >= 0x30 and cp <= 0x39) or cp == 0xB7
      or (cp >= 0x300 and cp <= 0x36F) or (cp >= 0x203F and cp <= 0x2040)
    )) then
      return false
    end
  end
  return true
end

local function qname(value)
  local prefix, name = value:match("^([^:]+):([^:]+)$")
  if prefix and ncname(prefix) and ncname(name) then return prefix, name end
  if ncname(value) then return "", value end
  invalid_xml()
end

local ENTITIES = { lt = "<", gt = ">", amp = "&", apos = "'", quot = '"' }

local function decode_entities(value)
  local parts, pos = {}, 1
  while true do
    local first = value:find("&", pos)
    if not first then
      parts[#parts + 1] = value:sub(pos)
      return table.concat(parts)
    end
    parts[#parts + 1] = value:sub(pos, first - 1)
    local last = value:find(";", first + 1)
    if not last then invalid_xml() end
    local entity = value:sub(first + 1, last - 1)
    local decoded = ENTITIES[entity]
    if not decoded then
      local digits = entity:match("^#x([0-9a-fA-F]+)$")
      local base = digits and 16 or 10
      digits = digits or entity:match("^#([0-9]+)$")
      if not digits then invalid_xml() end
      digits = digits:match("^0*([0-9a-fA-F]*)$")
      -- Bound the conversion before tonumber can wrap an integer.
      local max_digits = base == 16 and 6 or 7
      local cp = #digits <= max_digits and tonumber(digits, base)
      if not cp or not xml_char(cp) then invalid_xml() end
      decoded = utf8.char(cp)
    end
    parts[#parts + 1] = decoded
    pos = last + 1
  end
end

local function resolve_namespace(scope, prefix)
  while scope do
    local uri = scope.bindings[prefix]
    if uri ~= nil then return uri end
    scope = scope.parent
  end
end

local function parse_xml(data)
  if #data > MAX_BYTES or not utf8.len(data) then invalid_xml() end
  if data:find("[%z\1-\8\11\12\14-\31]") or data:find("\239\191[\190\191]") then
    invalid_xml()
  end
  data = data:gsub("\r\n?", "\n")
  local pos = data:sub(1, 3) == "\239\187\191" and 4 or 1
  local elements = 0

  local function at(literal)
    return data:sub(pos, pos + #literal - 1) == literal
  end

  local function skip_space()
    local after = data:match("^" .. SPACE .. "*()", pos)
    local skipped = after > pos
    pos = after
    return skipped
  end

  local function read_name()
    local value, after = data:match("^([^ \t\r\n=/<>'\"?]+)()", pos)
    if not value then invalid_xml() end
    pos = after
    return value
  end

  local function read_value()
    skip_space()
    if not at("=") then invalid_xml() end
    pos = pos + 1
    skip_space()
    local quote = data:sub(pos, pos)
    if quote ~= '"' and quote ~= "'" then invalid_xml() end
    local stop = data:find(quote, pos + 1)
    if not stop then invalid_xml() end
    local value = data:sub(pos + 1, stop - 1)
    if value:find("<", 1, true) then invalid_xml() end
    pos = stop + 1
    return value
  end

  local function read_comment()
    local stop = data:find("%-%-", pos + 4)
    if not stop or data:sub(stop, stop + 2) ~= "-->" then invalid_xml() end
    pos = stop + 3
  end

  if at("<?xml") then
    pos = pos + 5
    local order = { version = 1, encoding = 2, standalone = 3 }
    local previous = 0
    while true do
      local start = pos
      skip_space()
      if at("?>") then break end
      if pos == start then invalid_xml() end
      local key = read_name()
      local rank = order[key]
      if not rank or rank <= previous or (previous == 0 and rank ~= 1) then invalid_xml() end
      local value = read_value()
      if (key == "version" and value ~= "1.0")
        or (key == "encoding" and value:lower() ~= "utf-8")
        or (key == "standalone" and value ~= "yes" and value ~= "no") then
        invalid_xml()
      end
      previous = rank
    end
    if previous == 0 or not at("?>") then invalid_xml() end
    pos = pos + 2
  end
  skip_space()
  while at("<!--") do
    read_comment()
    skip_space()
  end

  local function element(parent_ns, depth)
    elements = elements + 1
    if depth > MAX_DEPTH or elements > MAX_ELEMENTS or not at("<") then invalid_xml() end
    pos = pos + 1
    local tag = read_name()
    local prefix, name = qname(tag)
    local ns = { bindings = {}, parent = parent_ns }
    local raw_attrs, attr_count = {}, 0
    while skip_space() and not at(">") and not at("/>") do
      attr_count = attr_count + 1
      if attr_count > MAX_ATTRS then invalid_xml() end
      local attr = read_name()
      if raw_attrs[attr] ~= nil then invalid_xml() end
      local ap, an = qname(attr)
      local value = decode_entities((read_value():gsub(SPACE, " ")))
      raw_attrs[attr] = value
      if attr == "xmlns" or ap == "xmlns" then
        local bound = ap == "xmlns" and an or ""
        if bound == "xmlns" or value == XMLNS or (bound == "xml") ~= (value == XML)
          or (bound ~= "" and value == "") then
          invalid_xml()
        end
        ns.bindings[bound] = value
      end
    end

    local uri = resolve_namespace(ns, prefix)
    if not uri then invalid_xml() end
    local attrs = {}
    for attr, value in pairs(raw_attrs) do
      local ap, an = qname(attr)
      if attr ~= "xmlns" and ap ~= "xmlns" then
        local au = ap == "" and "" or resolve_namespace(ns, ap)
        if not au then invalid_xml() end
        attrs[au] = attrs[au] or {}
        if attrs[au][an] ~= nil then invalid_xml() end
        attrs[au][an] = value
      end
    end
    local node = { uri = uri, name = name, attrs = attrs, ns = ns, children = {}, text = "" }
    if at("/>") then
      pos = pos + 2
      return node
    end
    if not at(">") then invalid_xml() end
    pos = pos + 1

    local parts = {}
    while pos <= #data do
      if at("</") then
        pos = pos + 2
        if read_name() ~= tag then invalid_xml() end
        skip_space()
        if not at(">") then invalid_xml() end
        pos = pos + 1
        node.text = table.concat(parts)
        return node
      elseif at("<!--") then
        read_comment()
      elseif at("<![CDATA[") then
        local stop = data:find("%]%]>", pos + 9)
        if not stop then invalid_xml() end
        parts[#parts + 1] = data:sub(pos + 9, stop - 1)
        pos = stop + 3
      elseif at("<") then
        node.children[#node.children + 1] = element(ns, depth + 1)
      else
        local stop = data:find("<", pos)
        if not stop then invalid_xml() end
        local chunk = data:sub(pos, stop - 1)
        if chunk:find("]]>", 1, true) then invalid_xml() end
        parts[#parts + 1] = decode_entities(chunk)
        pos = stop
      end
    end
    invalid_xml()
  end

  local root = element({ bindings = { [""] = "", xml = XML } }, 1)
  skip_space()
  while at("<!--") do
    read_comment()
    skip_space()
  end
  if pos <= #data then invalid_xml() end
  return root
end

local function is_element(node, uri, name)
  return node.uri == uri and node.name == name
end

local function text_only(node)
  if #node.children == 0 then return xml_trim(node.text) end
end

local function valid_relationship(node, dialect)
  local relationship = (node.attrs[""] or {}).RelationshipType
  if not relationship then return true end
  relationship = xml_trim(relationship)
  if dialect == WCF then return relationship == WCF.wsa .. "/reply" end
  local prefix, name = qname(relationship)
  return name == "Reply" and resolve_namespace(node.ns, prefix) == DEVICE.wsa
end

local function validate_reply(data, dialect)
  local root = parse_xml(data)
  if not is_element(root, SOAP, "Envelope") or #root.children ~= 2 or xml_trim(root.text) ~= "" then
    return nil
  end
  local header, body = root.children[1], root.children[2]
  if not is_element(header, SOAP, "Header") or xml_trim(header.text) ~= ""
    or not is_element(body, SOAP, "Body") or #body.children ~= 1 or xml_trim(body.text) ~= "" then
    return nil
  end
  local action, relates
  for _, child in ipairs(header.children) do
    if is_element(child, dialect.wsa, "Action") then
      if action then return nil end
      action = child
    elseif is_element(child, dialect.wsa, "RelatesTo") then
      if relates then return nil end
      relates = child
    end
  end
  if not action or text_only(action) ~= dialect.wsd .. "/ProbeMatches"
    or not relates or text_only(relates) ~= dialect.id or not valid_relationship(relates, dialect) then
    return nil
  end

  local matches = body.children[1]
  local count = #matches.children
  if not is_element(matches, dialect.wsd, "ProbeMatches") or xml_trim(matches.text) ~= ""
    or count < 1 or count > MAX_MATCHES then
    return nil
  end
  local result = { count = count }
  local fields = { Types = "types_present", Scopes = "scopes_present", XAddrs = "xaddrs_present" }
  for _, match in ipairs(matches.children) do
    if not is_element(match, dialect.wsd, "ProbeMatch") or xml_trim(match.text) ~= "" then return nil end
    for _, child in ipairs(match.children) do
      if is_element(child, dialect.wsa, "EndpointReference") then
        for _, address in ipairs(child.children) do
          if is_element(address, dialect.wsa, "Address") and (text_only(address) or "") ~= "" then
            result.endpoint_reference_present = true
          end
        end
      elseif child.uri == dialect.wsd and fields[child.name] and (text_only(child) or "") ~= "" then
        result[fields[child.name]] = true
      end
    end
  end
  return result
end

local REASONS = {
  observed = "A directed WS-Discovery probe received correlated ProbeMatches.",
  transport_error = "A WS-Discovery exchange failed or its reply could not be delivered.",
  response_incomplete = "A WS-Discovery reply exceeded the read limit or was incomplete.",
  request_budget_exceeded = "A WS-Discovery exchange exceeded the request budget.",
  invalid_response = "The replies did not contain supported, correlated WS-Discovery ProbeMatches.",
}
local FAILURE_PRIORITY = { invalid_response = 1, transport_error = 2, response_incomplete = 3,
  request_budget_exceeded = 4 }

local function classify(reply, dialect)
  if not reply.ok and FAILURE_PRIORITY[reply.error_code] then return {}, reply.error_code end
  if reply.ok then
    local ok, result = pcall(validate_reply, reply.data, dialect)
    if ok and result then return result, "observed" end
  end
  return {}, "invalid_response"
end

local function observe(ctx)
  local device_reply = ctx.wsdd_probe_devices()
  local wcf_reply = ctx.wsdd_probe_wcf_services()
  local device, device_code = classify(device_reply, DEVICE)
  local wcf, wcf_code = classify(wcf_reply, WCF)
  local matched = device.count ~= nil or wcf.count ~= nil
  local reason = "observed"
  if not matched then
    reason = FAILURE_PRIORITY[device_code] >= FAILURE_PRIORITY[wcf_code] and device_code or wcf_code
  end
  return {
    assessment = {
      verdict = "unknown",
      outcome = matched and "observed" or "inconclusive",
      confidence = matched and "high" or "none",
      summary = REASONS[reason],
      observations = matched and {
        device_probe_attempted = device_reply.error_code ~= "request_budget_exceeded",
        wcf_probe_attempted = wcf_reply.error_code ~= "request_budget_exceeded",
        device_probe_matched = device.count ~= nil,
        wcf_probe_matched = wcf.count ~= nil,
        device_probe_match_count = device.count or 0,
        wcf_probe_match_count = wcf.count or 0,
        endpoint_reference_present = device.endpoint_reference_present or wcf.endpoint_reference_present or false,
        types_present = device.types_present or wcf.types_present or false,
        scopes_present = device.scopes_present or wcf.scopes_present or false,
        xaddrs_present = device.xaddrs_present or wcf.xaddrs_present or false,
      } or nil,
    },
    reason = { code = reason, detail = REASONS[reason] },
  }
end

local MODULE_SPEC = {
  id = "wsdd-discover",
  name = "Directed WS-Discovery Device and WCF Probe",
  transport = "udp",
  tls_policy = "forbidden",
  capabilities = { "udp.exchange" },
  dispatch = {
    default_mode = "permissive",
    allowed_modes = { "disabled", "permissive", "identity-filtered" },
  },
  identity = {
    services = { "ws-discovery", "wsdd" },
    products = { "WS-Discovery" },
    advisory_ports = { 3702 },
  },
  limits = { max_requests = 2, max_read_bytes = MAX_BYTES },
  validate_args = function(args)
    for key in pairs(args) do
      if key ~= "dispatch_mode" and key ~= "skip_conflicting_product_at" and key ~= "ipv4_prefix_length" then
        return false, "Unsupported argument for the WS-Discovery observation."
      end
    end
    local prefix = args.ipv4_prefix_length
    if prefix ~= nil and (type(prefix) ~= "number" or prefix % 1 ~= 0 or prefix < 0 or prefix > 32) then
      return false, "ipv4_prefix_length must be an integer from 0 to 32."
    end
    return true
  end,
  guard = guard,
  observe = observe,
}
