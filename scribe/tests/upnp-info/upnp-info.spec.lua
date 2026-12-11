local DEVICE_NS = "urn:schemas-upnp-org:device-1-0"
local XML_NS = "http://www.w3.org/XML/1998/namespace"
local XMLNS_NS = "http://www.w3.org/2000/xmlns/"
local FIELDS = {
  root = { specVersion = true, device = true },
  specVersion = { major = true, minor = true },
  device = { deviceType = true },
}
local PREDEFINED = { amp = true, lt = true, gt = true, apos = true, quot = true }

local function xml_char(cp)
  return cp == 9 or cp == 10 or cp == 13 or (cp >= 32 and cp <= 0xd7ff)
    or (cp >= 0xe000 and cp <= 0xfffd) or (cp >= 0x10000 and cp <= 0x10ffff)
end

local function unicode_name_start(cp)
  return (cp >= 0xc0 and cp <= 0xd6) or (cp >= 0xd8 and cp <= 0xf6)
    or (cp >= 0xf8 and cp <= 0x2ff) or (cp >= 0x370 and cp <= 0x37d)
    or (cp >= 0x37f and cp <= 0x1fff) or (cp >= 0x200c and cp <= 0x200d)
    or (cp >= 0x2070 and cp <= 0x218f) or (cp >= 0x2c00 and cp <= 0x2fef)
    or (cp >= 0x3001 and cp <= 0xd7ff) or (cp >= 0xf900 and cp <= 0xfdcf)
    or (cp >= 0xfdf0 and cp <= 0xfffd) or (cp >= 0x10000 and cp <= 0xeffff)
end

local function significant_digits(digits)
  -- The bundled Lua runtime does not anchor gsub patterns.
  local first = digits:find("[^0]")
  return first and digits:sub(first) or "0"
end

local function is_device_urn(value)
  local domain, name = value:match("^urn:([A-Za-z0-9%-]+):device:([A-Za-z][A-Za-z0-9_-]*):[1-9][0-9]*$")
  if not domain or #domain < 2 or #domain > 32 or #name > 64 then return false end
  -- A URN namespace identifier begins and ends with an alphanumeric character.
  return domain:match("^[A-Za-z0-9].*[A-Za-z0-9]$") ~= nil
end

-- Adapted from http-sitemap-generator's bounded XML scanner. Keep namespace
-- bindings on the open-element stack and validate the entire document.
local function declaration(src)
  if not utf8.len(src) then return end
  if src:find("[\000-\008\011\012\014-\031]") or src:find("\239\191[\190\191]") then return end
  local pos = src:sub(1, 3) == "\239\187\191" and 4 or 1
  local start = pos
  local stack, seen, numbers = {}, {}, {}
  local rooted = false
  local invalid = {}

  local function take(token)
    if src:sub(pos, pos + #token - 1) ~= token then return false end
    pos = pos + #token
    return true
  end

  local function expect(token)
    if not take(token) then error(invalid, 0) end
  end

  local function space()
    local _, last = src:find("^[ \t\r\n]+", pos)
    if not last then return false end
    pos = last + 1
    return true
  end

  local function ncname()
    local name = src:match("^[A-Za-z_\128-\255][A-Za-z0-9_.\128-\255-]*", pos)
    if not name then error(invalid, 0) end
    pos = pos + #name
    if name:find("[\128-\255]") then
      for i, cp in utf8.codes(name) do
        if cp >= 128 and not unicode_name_start(cp)
          and (i == 1 or (cp ~= 0xb7 and (cp < 0x300 or cp > 0x36f)
            and (cp < 0x203f or cp > 0x2040))) then
          error(invalid, 0)
        end
      end
    end
    return name
  end

  local function qname()
    local first = ncname()
    if not take(":") then return first, "", first end
    local second = ncname()
    return first .. ":" .. second, first, second
  end

  -- Check only predefined escapes and character references without decoding
  -- them. Declarations and all custom entities are outside the grammar.
  local function check_references(raw)
    local amp = raw:find("&")
    while amp do
      local _, last, ref = raw:find("^([#A-Za-z0-9]+);", amp + 1)
      if not ref then error(invalid, 0) end
      if not PREDEFINED[ref] then
        local hex = ref:match("^#x([0-9A-Fa-f]+)$")
        local digits = hex or ref:match("^#([0-9]+)$")
        if not digits then error(invalid, 0) end
        digits = significant_digits(digits)
        local cp = #digits <= 7 and tonumber(digits, hex and 16 or 10)
        if not cp or not xml_char(cp) then error(invalid, 0) end
      end
      amp = raw:find("&", last + 1)
    end
  end

  local function attribute_value()
    space()
    expect("=")
    space()
    local quote = src:sub(pos, pos)
    if quote ~= "'" and quote ~= '"' then error(invalid, 0) end
    local stop = src:find("[<" .. quote .. "]", pos + 1)
    if not stop or src:sub(stop, stop) == "<" then error(invalid, 0) end
    local raw = src:sub(pos + 1, stop - 1)
    check_references(raw)
    pos = stop + 1
    return raw
  end

  local function namespace(prefix)
    if prefix == "xml" then return XML_NS end
    for i = #stack, 1, -1 do
      local uri = stack[i].bindings[prefix]
      if uri ~= nil then return uri end
    end
    if prefix == "" then return "" end
    error(invalid, 0)
  end

  local function close_tag()
    local node = stack[#stack]
    if node.scalar then
      local value = node.value or ""
      if node.role == "deviceType" then
        if not is_device_urn(value) then error(invalid, 0) end
      else
        if not value:match("^[0-9]+$") then error(invalid, 0) end
        local digits = significant_digits(value)
        local number = #digits <= 10 and tonumber(digits)
        if not number or number > 2147483647 or (node.role == "major" and number == 0) then
          error(invalid, 0)
        end
        numbers[node.role] = number
      end
    end
    stack[#stack] = nil
  end

  local function open_tag(parent)
    if #stack >= 32 or (parent and parent.scalar) then error(invalid, 0) end
    local name, prefix, localname = qname()
    local node = { name = name, bindings = {} }
    local attrs, lexical, count, empty = {}, {}, 0, false
    while true do
      local separated = space()
      if take(">") then break end
      if take("/>") then
        empty = true
        break
      end
      count = count + 1
      if not separated or count > 32 then error(invalid, 0) end
      local attr, ap, leaf = qname()
      if lexical[attr] then error(invalid, 0) end
      lexical[attr] = true
      local value = attribute_value()
      if attr == "xmlns" or ap == "xmlns" then
        local declared = ap == "xmlns" and leaf or ""
        if declared == "xmlns" or value == XMLNS_NS or (declared == "xml") ~= (value == XML_NS)
          or (declared ~= "" and value == "") or (value ~= ""
            and (not value:match("^[A-Za-z][A-Za-z0-9+.%-]*:")
              or value:find("[^A-Za-z0-9%%:/?#%[%]@!$'()*+,;=._~%-]")
              or value:gsub("%%[A-Fa-f0-9][A-Fa-f0-9]", ""):find("%%"))) then
          error(invalid, 0)
        end
        node.bindings[declared] = value
      else
        attrs[#attrs + 1] = { ap, leaf }
      end
    end

    stack[#stack + 1] = node
    local uri = namespace(prefix)
    local expanded = {}
    for _, attr in ipairs(attrs) do
      local ns = attr[1] == "" and "" or namespace(attr[1])
      expanded[ns] = expanded[ns] or {}
      if expanded[ns][attr[2]] then error(invalid, 0) end
      expanded[ns][attr[2]] = true
    end
    if not parent then
      if rooted or uri ~= DEVICE_NS or localname ~= "root" then error(invalid, 0) end
      node.role, rooted = "root", true
    elseif parent.role and FIELDS[parent.role][localname] then
      if uri ~= DEVICE_NS or seen[localname] then error(invalid, 0) end
      seen[localname], node.role = true, localname
      node.scalar = FIELDS[localname] == nil
    end
    if empty then close_tag() end
  end

  local function through(pattern, width)
    local stop = src:find(pattern, pos)
    if not stop then error(invalid, 0) end
    pos = stop + width
    return stop
  end

  local function processing_instruction(at)
    local target = ncname()
    if target:lower() ~= "xml" then
      if take("?>") then return end
      if not space() then error(invalid, 0) end
      through("%?>", 2)
      return
    end

    if target ~= "xml" or at ~= start or not space() or ncname() ~= "version"
      or attribute_value() ~= "1.0" then error(invalid, 0) end
    local last = 0
    while space() and src:sub(pos, pos) ~= "?" do
      local attr = ncname()
      local value = attribute_value()
      if last < 1 and attr == "encoding" and value:lower() == "utf-8" then
        last = 1
      elseif last < 2 and attr == "standalone" and (value == "yes" or value == "no") then
        last = 2
      else
        error(invalid, 0)
      end
    end
    expect("?>")
  end

  local function scan()
    while pos <= #src do
      local node = stack[#stack]
      if take("</") then
        if not node then error(invalid, 0) end
        expect(node.name)
        space()
        expect(">")
        close_tag()
      elseif node and node.scalar and src:sub(pos, pos) == "<" then
        error(invalid, 0)
      elseif take("<!--") then
        through("%-%-", 2)
        expect(">")
      elseif take("<?") then
        processing_instruction(pos - 2)
      elseif node and take("<![CDATA[") then
        local from = pos
        local stop = through("%]%]>", 3)
        if node.role and src:sub(from, stop - 1):find("[^ \t\r\n]") then error(invalid, 0) end
      elseif take("<") then
        open_tag(node)
      elseif node then
        local stop = src:find("<", pos) or #src + 1
        local raw = src:sub(pos, stop - 1)
        if raw:find("]]>", 1, true) then error(invalid, 0) end
        check_references(raw)
        if node.scalar then
          local first = raw:find("[^ \t\r\n]")
          node.value = first and raw:match("^.*[^ \t\r\n]", first) or ""
        elseif node.role and raw:find("[^ \t\r\n]") then
          error(invalid, 0)
        end
        pos = stop
      elseif not space() then
        error(invalid, 0)
      end
    end
    if #stack ~= 0 or not numbers.major or numbers.minor == nil or not seen.deviceType then
      error(invalid, 0)
    end
  end

  local ok, problem = pcall(scan)
  if ok then return numbers.major, numbers.minor end
  if problem ~= invalid then error(problem, 0) end
end

local EVIDENCE = {
  observed = "A complete UPnP device description declared a specification version.",
  request_failed = "The endpoint did not provide a complete HTTP response.",
  document_absent = "The endpoint returned an HTTP absence status.",
  redirect_not_followed = "The endpoint returned a redirect.",
  unexpected_status = "The endpoint returned an unexpected HTTP status.",
  unsupported_representation = "The response did not declare a supported XML representation.",
  response_truncated = "The response exceeded the 16 KiB document limit.",
  invalid_description = "The response did not contain a complete supported UPnP device description.",
}

local function result(code, outcome, response_ok, major, minor)
  return {
    identity = response_ok and { service = "http", confidence = "high" } or nil,
    assessment = {
      verdict = "unknown",
      outcome = outcome,
      confidence = major and "high" or "none",
      summary = EVIDENCE[code],
      observations = major and { spec_major = major, spec_minor = minor } or nil,
    },
    reason = { code = code, detail = EVIDENCE[code] },
  }
end

local function observe(ctx)
  local resp = ctx.http_get("/rootDesc.xml")
  if not resp.ok then return result("request_failed", "unavailable") end
  if resp.status == 404 or resp.status == 410 then return result("document_absent", "not_matched", true) end
  if resp.status >= 300 and resp.status < 400 then return result("redirect_not_followed", "inconclusive", true) end
  if resp.status ~= 200 then return result("unexpected_status", "inconclusive", true) end
  if resp.body_truncated then return result("response_truncated", "inconclusive", true) end

  local types = resp.header_values("content-type")
  local media = #types == 1 and types[1]:lower() or ""
  local kind, params = media:match("^[ \t]*([a-z]+/xml)[ \t]*(.*)$")
  local utf8_xml = (kind == "text/xml" or kind == "application/xml")
    and (params == "" or params:match("^;[ \t]*charset[ \t]*=[ \t]*utf%-8[ \t]*$")
      or params:match('^;[ \t]*charset[ \t]*=[ \t]*"utf%-8"[ \t]*$'))
  local encodings = resp.header_values("content-encoding")
  if not utf8_xml or resp.header_truncated("content-type") or resp.has_header("content-range")
    or resp.header_truncated("content-encoding") or #encodings > 1
    or (#encodings == 1 and not encodings[1]:lower():match("^[ \t]*identity[ \t]*$")) then
    return result("unsupported_representation", "inconclusive", true)
  end

  local major, minor = declaration(resp.body_slice)
  if not major then return result("invalid_description", "inconclusive", true) end
  return result("observed", "observed", true, major, minor)
end

local MODULE_SPEC = {
  id = "upnp-info",
  name = "UPnP Device Description Inventory",
  transport = "tcp",
  capabilities = { "http.get" },
  dispatch = { default_mode = "permissive" },
  identity = {
    services = { "http", "https", "http-alt", "https-alt", "ssl/http", "ssl/https" },
    require_service = true,
  },
  limits = { max_requests = 1, max_read_bytes = 16384 },
  validate_args = function(args)
    for key in pairs(args) do
      if key ~= "dispatch_mode" and key ~= "skip_conflicting_product_at" then
        return false, "unsupported UPnP device description argument"
      end
    end
    return true
  end,
  observe = observe,
}
