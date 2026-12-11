-- Bounded inventory of the Sitemaps 0.9 document published at one fixed path.
local SITEMAPS_NS = "http://www.sitemaps.org/schemas/sitemap/0.9"
local XML_NS = "http://www.w3.org/XML/1998/namespace"
local SITEMAPS_ID, XML_ID = 1, 2
local XMLNS_NS = "http://www.w3.org/2000/xmlns/"
local ENTRY_NAME = { urlset = "url", sitemapindex = "sitemap" }
local PREDEFINED = { amp = true, lt = true, gt = true, apos = true, quot = true }
local MAX_DEPTH, MAX_ATTRIBUTES = 32, 32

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

-- Scan a single bounded prefix with an open-element stack and interned namespace
-- IDs. Never build a document tree or resolve entities.
local function parse_sitemap(src, truncated)
  local length, bad_byte = utf8.len(src)
  if not length then
    -- The HTTP capability supplies UTF-8. The shared byte slice can split its last rune.
    if not truncated or bad_byte < #src - 2 then return nil, nil, "invalid_xml" end
    src = src:sub(1, bad_byte - 1)
  end
  if src:find("[\000-\008\011\012\014-\031]") or src:find("\239\191[\190\191]") then
    return nil, nil, "invalid_xml"
  end

  local pos = src:sub(1, 3) == "\239\187\191" and 4 or 1
  local document_start = pos
  local stack, kind, count = {}, nil, 0
  local namespace_ids = { [SITEMAPS_NS] = SITEMAPS_ID, [XML_NS] = XML_ID, [""] = 0 }
  local next_namespace_id = XML_ID + 1
  local invalid, incomplete, wrong_root, limit = {}, {}, {}, {}

  local function starts(token)
    return src:sub(pos, pos + #token - 1) == token
  end

  local function take(token)
    if not starts(token) then return false end
    pos = pos + #token
    return true
  end

  local function expect(token)
    if take(token) then return end
    local tail = src:sub(pos, pos + #token - 1)
    error(tail == token:sub(1, #tail) and incomplete or invalid, 0)
  end

  local function space()
    local _, last = src:find("^[ \t\r\n]+", pos)
    if not last then return false end
    pos = last + 1
    return true
  end

  local function ncname()
    local part = src:match("^[A-Za-z_\128-\255][A-Za-z0-9_.\128-\255-]*", pos)
    if not part then error(pos > #src and incomplete or invalid, 0) end
    pos = pos + #part
    if part:find("[\128-\255]") then
      for i, cp in utf8.codes(part) do
        if cp >= 128 and not unicode_name_start(cp)
          and (i == 1 or (cp ~= 0xb7 and (cp < 0x300 or cp > 0x36f)
            and (cp < 0x203f or cp > 0x2040))) then
          error(invalid, 0)
        end
      end
    end
    return part
  end

  local function qname()
    local first = ncname()
    if take(":") then
      local second = ncname()
      return first .. ":" .. second, first, second
    end
    return first, "", first
  end

  -- Recognize XML's five predefined escapes and numeric references lexically.
  -- Numeric references only contribute a non-whitespace flag and never produce text.
  local function text_content(raw, at_cutoff)
    local cursor, nonspace = 1, false
    while true do
      local amp = raw:find("&", cursor)
      local literal = raw:sub(cursor, amp and amp - 1 or #raw)
      nonspace = nonspace or literal:find("[^ \t\r\n]") ~= nil
      if not amp then return nonspace end
      local first, last, ref = raw:find("^([#A-Za-z0-9]+);", amp + 1)
      if not first then
        local suffix = raw:sub(amp + 1)
        local partial = suffix:match("^#[0-9]*$") or suffix:match("^#x[0-9A-Fa-f]*$")
        for name in pairs(PREDEFINED) do
          partial = partial or suffix == name:sub(1, #suffix)
        end
        error(at_cutoff and partial and incomplete or invalid, 0)
      end
      if PREDEFINED[ref] then
        nonspace = true
      else
        local digits = ref:match("^#x([0-9A-Fa-f]+)$")
        local base = digits and 16 or 10
        digits = digits or ref:match("^#([0-9]+)$")
        if not digits then error(invalid, 0) end
        local _, zeros = digits:find("^0+")
        if zeros then digits = digits:sub(zeros + 1) end
        local cp = #digits <= 7 and tonumber(digits, base)
        if not cp or not xml_char(cp) then error(invalid, 0) end
        nonspace = nonspace or (cp ~= 9 and cp ~= 10 and cp ~= 13 and cp ~= 32)
      end
      cursor = last + 1
    end
  end

  local function attribute_value()
    space()
    expect("=")
    space()
    local quote = src:sub(pos, pos)
    if quote ~= "'" and quote ~= '"' then error(pos > #src and incomplete or invalid, 0) end
    local stop = src:find("[<" .. quote .. "]", pos + 1)
    if stop and src:sub(stop, stop) == "<" then error(invalid, 0) end
    local raw = src:sub(pos + 1, stop and stop - 1 or #src)
    text_content(raw, not stop)
    if not stop then error(incomplete, 0) end
    pos = stop + 1
    return raw
  end

  local function namespace(prefix)
    if prefix == "xml" then return XML_ID end
    for i = #stack, 1, -1 do
      local uri = stack[i].bindings[prefix]
      if uri ~= nil then return uri end
    end
    if prefix == "" then return 0 end
    error(invalid, 0)
  end

  local function close_tag()
    local node = stack[#stack]
    if node.loc and node.nonspace and not node.has_element then
      stack[2].valid_loc = true
    elseif node.entry and node.loc_count == 1 and node.valid_loc then
      count = count + 1
    end
    stack[#stack] = nil
  end

  local function open_tag()
    if #stack >= MAX_DEPTH then error(limit, 0) end
    local name, prefix, localname = qname()
    local node = { name = name, bindings = {} }
    local attrs, seen, attr_count, empty = {}, {}, 0, false
    while true do
      local separated = space()
      if take(">") then break end
      if take("/") then
        expect(">")
        empty = true
        break
      end
      if pos > #src then error(incomplete, 0) end
      if not separated then error(invalid, 0) end
      attr_count = attr_count + 1
      if attr_count > MAX_ATTRIBUTES then error(limit, 0) end
      local attr, ap, leaf = qname()
      if seen[attr] then error(invalid, 0) end
      seen[attr] = true
      local value = attribute_value()
      if attr == "xmlns" or ap == "xmlns" then
        local declared = ap == "xmlns" and leaf or ""
        if declared == "xmlns" or value == XMLNS_NS
          or (declared == "xml") ~= (value == XML_NS)
          or (declared ~= "" and value == "")
          or value:find("[& \t\r\n]") then
          error(invalid, 0)
        end
        -- Intern each URI so inherited long bindings never need rehashing per tag.
        local id = namespace_ids[value]
        if not id then
          id = next_namespace_id
          namespace_ids[value] = id
          next_namespace_id = id + 1
        end
        node.bindings[declared] = id
      else
        attrs[#attrs + 1] = { ap, leaf }
      end
    end

    local parent = stack[#stack]
    stack[#stack + 1] = node
    local element_ns = namespace(prefix)
    local expanded = {}
    for _, attr in ipairs(attrs) do
      -- An unprefixed attribute has no namespace, even under a default binding.
      local ns = attr[1] == "" and 0 or namespace(attr[1])
      if not expanded[ns] then expanded[ns] = {} end
      if expanded[ns][attr[2]] then error(invalid, 0) end
      expanded[ns][attr[2]] = true
    end

    if not parent then
      if element_ns ~= SITEMAPS_ID or not ENTRY_NAME[localname] then error(wrong_root, 0) end
      kind = localname
    else
      parent.has_element = true
      if element_ns == SITEMAPS_ID then
        if #stack == 2 and localname == ENTRY_NAME[kind] then
          node.entry, node.loc_count = true, 0
        elseif parent.entry and localname == "loc" then
          node.loc = true
          parent.loc_count = parent.loc_count + 1
        end
      end
    end
    if empty then close_tag() end
  end

  local function through(pattern, width)
    local stop = src:find(pattern, pos)
    if not stop then error(incomplete, 0) end
    pos = stop + width
    return stop
  end

  local function processing_instruction(start)
    local target = ncname()
    if target:lower() ~= "xml" then
      if take("?>") then return end
      if not space() then
        expect("?>")
        return
      end
      through("%?>", 2)
      return
    end

    if target ~= "xml" or start ~= document_start then error(invalid, 0) end
    if not space() then error(pos > #src and incomplete or invalid, 0) end
    if ncname() ~= "version" or attribute_value() ~= "1.0" then error(invalid, 0) end
    local last = 0
    while space() and not starts("?") and pos <= #src do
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
      if not starts("<") then
        if not node then
          if not space() then error(invalid, 0) end
        else
          local stop = src:find("<", pos)
          local raw = src:sub(pos, stop and stop - 1 or #src)
          if raw:find("]]>", 1, true) then error(invalid, 0) end
          local nonspace = text_content(raw, not stop)
          if node.loc and nonspace then node.nonspace = true end
          pos = stop or #src + 1
        end
      elseif take("<!--") then
        through("%-%-", 2)
        expect(">")
      elseif take("<?") then
        processing_instruction(pos - 2)
      elseif take("</") then
        if not node then error(invalid, 0) end
        expect(node.name)
        space()
        expect(">")
        close_tag()
      elseif node and take("<![CDATA[") then
        local content_start = pos
        local stop = through("%]%]>", 3)
        if node.loc and src:sub(content_start, stop - 1):find("[^ \t\r\n]") then
          node.nonspace = true
        end
      elseif starts("<!") then
        local tail = src:sub(pos)
        if tail == ("<!--"):sub(1, #tail)
          or (node and tail == ("<![CDATA["):sub(1, #tail)) then
          error(incomplete, 0)
        end
        error(invalid, 0) -- Includes all DTDs and other declarations.
      else
        if kind and not node then
          -- A trailing '<' may be the prefix of a comment or PI at the cutoff.
          error(pos == #src and incomplete or invalid, 0)
        end
        pos = pos + 1
        open_tag()
      end
    end
    if not kind or #stack ~= 0 then error(incomplete, 0) end
  end

  local ok, problem = pcall(scan)
  if ok or problem == incomplete then
    if truncated then
      if kind and count > 0 then return kind, count, "entry_count_lower_bound" end
      return nil, nil, "response_truncated"
    elseif ok then
      return kind, count, "sitemap_observed"
    end
    return nil, nil, "invalid_xml"
  end
  if problem == wrong_root then return nil, nil, "unrecognized_sitemap" end
  if problem == limit then return nil, nil, "xml_limits_exceeded" end
  if problem == invalid then return nil, nil, "invalid_xml" end
  error(problem, 0)
end

local EVIDENCE = {
  request_failed = "The endpoint did not provide a usable HTTP response.",
  sitemap_absent = "The endpoint returned an HTTP absence status.",
  access_denied = "The endpoint restricted access to the sitemap.",
  redirect_not_followed = "The endpoint returned a redirect.",
  unexpected_status = "The endpoint returned an unexpected HTTP status.",
  non_xml_response = "The response lacked a supported XML media type.",
  invalid_xml = "The response failed bounded XML validation.",
  unrecognized_sitemap = "The XML root did not identify a Sitemaps 0.9 document.",
  xml_limits_exceeded = "The XML exceeded the supported nesting or attribute limit.",
  response_truncated = "The response limit was reached before a complete entry was observed.",
  entry_count_lower_bound = "The response limit was reached after observing complete entries.",
  sitemap_observed = "A complete Sitemaps 0.9 document was observed.",
}

local function result(code, outcome, confidence, kind, count)
  return {
    assessment = {
      verdict = "unknown",
      outcome = outcome,
      confidence = confidence,
      summary = EVIDENCE[code],
      observations = {
        document_kind = kind,
        entry_count = count,
        count_complete = code == "sitemap_observed",
      },
    },
    reason = { code = code, detail = EVIDENCE[code] },
  }
end

local function observe(ctx)
  local response = ctx.http_get("/sitemap.xml")
  if not response.ok then return result("request_failed", "unavailable", "none") end
  local status = response.status
  if status == 404 or status == 410 then return result("sitemap_absent", "not_matched", "high") end
  if status == 401 or status == 403 or status == 407 then
    return result("access_denied", "inconclusive", "none")
  end
  if status >= 300 and status < 400 then
    return result("redirect_not_followed", "inconclusive", "none")
  end
  if status ~= 200 then return result("unexpected_status", "inconclusive", "none") end
  local types = response.header_values("content-type")
  local media = (#types == 1 and types[1] or ""):lower()
  media = media:match("^%s*([^;]+)") or ""
  media = media:gsub("%s+$", "")
  if response.header_truncated("content-type")
    or (media ~= "application/xml" and media ~= "text/xml"
      and not media:match("^[a-z]+/[a-z0-9_.%-]+%+xml$")) then
    return result("non_xml_response", "inconclusive", "none")
  end
  local kind, count, code = parse_sitemap(response.body_slice, response.body_truncated)
  if kind then
    return result(code, "observed", code == "sitemap_observed" and "high" or "medium", kind, count)
  end
  return result(code, "inconclusive", "none")
end

local MODULE_SPEC = {
  id = "http-sitemap-generator",
  name = "HTTP Declared Sitemap Inventory",
  transport = "tcp",
  capabilities = { "http.get" },
  dispatch = { default_mode = "permissive" },
  identity = {
    services = { "http", "https", "http-alt", "https-alt", "ssl/http", "ssl/https" },
    advisory_ports = { 80, 443, 8080, 8443 },
    require_service = true,
  },
  limits = { max_requests = 1, max_read_bytes = 16384 },
  validate_args = function(args)
    for key in pairs(args) do
      if key ~= "dispatch_mode" and key ~= "skip_conflicting_product_at" then
        return false, "unsupported sitemap argument"
      end
    end
    return true
  end,
  observe = observe,
}
