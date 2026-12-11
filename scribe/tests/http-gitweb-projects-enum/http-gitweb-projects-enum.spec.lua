-- Bounded Gitweb project-list inventory for the root response.

-- Tokenizer patterns from the HTTP markup comment inventory.
local RAW_TEXT = {
  script = true, style = true, textarea = true, title = true,
  xmp = true, iframe = true, noembed = true, noframes = true, noscript = true,
}

local REDIRECT = { [300] = true, [301] = true, [302] = true, [303] = true, [307] = true, [308] = true }
local DENIED = { [401] = true, [403] = true, [407] = true, [451] = true }

-- Bound each plain search as golua charges CPU for the whole search window
-- even when the match is at its start. Overlap only by the fixed needle length.
local function find_plain(body, needle, pos)
  while pos <= #body do
    local window = body:sub(pos, pos + 127 + #needle - 1)
    local offset = window:find(needle, 1, true)
    if offset then
      return pos + offset - 1
    end
    pos = pos + 128
  end
end

local function whitespace(b)
  return b == 32 or b == 9 or b == 10 or b == 13 or b == 12
end

local function letter(b)
  return b and ((b >= 65 and b <= 90) or (b >= 97 and b <= 122))
end

local function tag_boundary(b)
  return b == 62 or b == 47 or whitespace(b)
end

-- Quotes open attribute values only after '=', so a stray quote in a name
-- or an unquoted value cannot hide a later comment.
local function after_tag(body, pos)
  while pos <= #body do
    local b = body:byte(pos)
    if b == 62 then
      return pos + 1
    elseif b == 47 and body:byte(pos + 1) == 62 then
      return pos + 2, true
    elseif b == 61 then
      pos = pos + 1
      while whitespace(body:byte(pos)) do
        pos = pos + 1
      end
      local value = body:byte(pos)
      if value == 34 or value == 39 then
        local close = find_plain(body, string.char(value), pos + 1)
        if not close then return nil end
        pos = close + 1
      else
        while pos <= #body and not whitespace(body:byte(pos)) and body:byte(pos) ~= 62 do
          pos = pos + 1
        end
      end
    else
      pos = pos + 1
    end
  end
end

local function after_comment(body, pos)
  local first = body:byte(pos)
  if first == 62 then return pos + 1 end  -- <!-->
  if first == 45 and body:byte(pos + 1) == 62 then return pos + 2 end  -- <!--->
  local start = pos
  while true do
    local close = find_plain(body, ">", pos)
    if not close then return nil end
    if (close - start >= 2 and body:sub(close - 2, close - 1) == "--")
      or (close - start >= 3 and body:sub(close - 3, close - 1) == "--!") then
      return close + 1
    end
    pos = close + 1
  end
end

local function after_doctype(body, pos)
  -- Gitweb emits an XHTML internal subset even when serving text/html.
  -- Skip declarative text without interpreting entity definitions.
  local in_subset = false
  while pos <= #body do
    local b = body:byte(pos)
    if b == 62 and not in_subset then return pos + 1 end
    if b == 34 or b == 39 then
      local close = find_plain(body, string.char(b), pos + 1)
      if not close then return nil end
      pos = close
    elseif b == 60 and body:sub(pos, pos + 3) == "<!--" then
      local close = find_plain(body, "-->", pos + 4)
      if not close then return nil end
      pos = close + 2
    elseif b == 91 then
      in_subset = true
    elseif b == 93 then
      in_subset = false
    end
    pos = pos + 1
  end
end

local function after_raw_text(body, lower, name, pos)
  local end_tag = "</" .. name
  if name ~= "script" then
    while true do
      local start = find_plain(lower, end_tag, pos)
      if not start then return nil end
      pos = start + #end_tag
      if tag_boundary(body:byte(pos)) then return after_tag(body, pos) end
    end
  end

  -- Script data has escaped and double-escaped states. A closing tag in
  -- double-escaped data only returns to the escaped state.
  local state = "data"
  while pos <= #body do
    local b = body:byte(pos)
    if b == 60 then
      if state == "data" and body:sub(pos, pos + 3) == "<!--" then
        state = "escaped"
        pos = pos + 3
      elseif lower:sub(pos, pos + 7) == "</script" and tag_boundary(body:byte(pos + 8)) then
        if state ~= "double" then return after_tag(body, pos + 8) end
        state = "escaped"
        pos = pos + 7
      elseif state == "escaped" and lower:sub(pos, pos + 6) == "<script"
        and tag_boundary(body:byte(pos + 7)) then
        state = "double"
        pos = pos + 6
      end
    elseif b == 62 and state ~= "data" and body:sub(pos - 2, pos - 1) == "--" then
      state = "data"
    end
    pos = pos + 1
  end
end

local HEAD_ELEMENTS = {
  base = true, basefont = true, bgsound = true, link = true, meta = true,
  title = true, noscript = true, noframes = true, style = true, script = true,
  template = true,
}
local INERT = { template = true, svg = true, math = true, select = true }
local GROUP = { thead = true, tbody = true, tfoot = true }
local ATTRIBUTES = {
  meta = { name = true, content = true },
  table = { class = true },
  td = { class = true, colspan = true, rowspan = true },
  a = { class = true, href = true, title = true },
}

-- Like after_tag, only '=' starts a value. Keep the first occurrence of
-- each relevant attribute, as HTML does for duplicate attributes.
local function read_attributes(body, lower, pos, wanted)
  local attrs = {}
  while pos <= #body do
    local b = body:byte(pos)
    if b == 62 then return pos + 1, attrs end
    if whitespace(b) or b == 47 then
      pos = pos + 1
    else
      local first = pos
      repeat
        pos = pos + 1
        b = body:byte(pos)
      until not b or whitespace(b) or b == 61 or b == 62 or b == 47
      local name = lower:sub(first, pos - 1)
      while whitespace(body:byte(pos)) do pos = pos + 1 end
      local value = ""
      if body:byte(pos) == 61 then
        pos = pos + 1
        while whitespace(body:byte(pos)) do pos = pos + 1 end
        local quote = body:byte(pos)
        first = pos
        if quote == 34 or quote == 39 then
          first = pos + 1
          pos = find_plain(body, string.char(quote), first)
          if not pos then return nil end
          value = body:sub(first, pos - 1)
          pos = pos + 1
        else
          while pos <= #body and not whitespace(body:byte(pos)) and body:byte(pos) ~= 62 do
            pos = pos + 1
          end
          value = body:sub(first, pos - 1)
        end
      end
      if wanted[name] and attrs[name] == nil then attrs[name] = value end
    end
  end
end

local function has_class(attrs, expected)
  for token in (attrs.class or ""):gmatch("[^ \t\r\n\f]+") do
    if token == expected then return true end
  end
  return false
end

local function gitweb_generator(content)
  if not content then return false end
  local start = content:find("[^ \t\r\n\f]")
  if not start or content:sub(start, start + 5):lower() ~= "gitweb" then return false end
  local boundary = content:byte(start + 6)
  return boundary == nil or boundary == 47 or whitespace(boundary)
end

local function summary_href(href)
  if not href or href == "" or href:find("[%s%c#\\]") or href:match("^//")
    or href:match("^[%a][%w+%.%-]*:") then return nil end

  href = href:gsub("&amp;", "&")
  local query = href:match("%?(.*)$")
  if not query then
    -- PATH_INFO summary URLs omit the action. Require an action link in
    -- the row to corroborate this form.
    if href:sub(-1) ~= "/" then return href, true end
    return nil
  end

  local project, action
  for field in query:gmatch("[^&;]+") do
    local key, value = field:match("^([^=]+)=(.*)$")
    if key == "p" then
      if project ~= nil or value == "" then return nil end
      project = value
    elseif key == "a" then
      if action ~= nil or value ~= "summary" then return nil end
      action = value
    end
  end
  if project then return href, false end
end

local function scan(body)
  local lower = body:lower()
  local pos = body:sub(1, 3) == "\239\187\191" and 4 or 1
  local phase = "before_head"
  local inert = {}
  local generator, other_generator = false, false
  local depth, tables, count = 0, 0, 0
  local saw_data_row = false
  local active, table_closed, malformed_table, group, row

  local function active_tag(name, closing, attrs)
    if phase ~= "body" then
      if phase == "before_head" then
        if name == "html" and not closing then return end
        if name == "head" and not closing then
          phase = "head"
          return
        end
      elseif name == "meta" and not closing and (attrs.name or ""):lower() == "generator" then
        if gitweb_generator(attrs.content) then
          generator = true
        else
          other_generator = true
        end
        return
      elseif HEAD_ELEMENTS[name]
        or (closing and name ~= "head" and name ~= "body" and name ~= "html" and name ~= "br") then
        return
      end
      phase = "body"
    end

    if name == "table" then
      if not closing then
        depth = depth + 1
        if depth == 1 and has_class(attrs, "project_list") then
          active, tables, table_closed = true, tables + 1, false
        elseif row then
          row.valid = false
        end
      elseif depth > 0 then
        if depth == 1 and active then
          table_closed = not malformed_table and row == nil and group == nil
          active, group, row = nil, nil, nil
        end
        depth = depth - 1
      end
      return
    end

    if not active or depth ~= 1 then return end
    if GROUP[name] then
      if row or (closing and group ~= name) or (not closing and group) then
        malformed_table = true
        if row then row.valid = false end
      end
      group = not closing and name or nil
    elseif name == "tr" then
      if not closing then
        if row then malformed_table = true end
        row = { cells = 0, valid = true }
      elseif row then
        if row.cell then malformed_table = true end
        if row.valid and not row.cell and row.project and row.description
          and (not row.path_info or row.path_action) then count = count + 1 end
        row = nil
      end
    elseif row and name == "th" then
      row.valid = false
    elseif row and name == "td" then
      if not closing then
        saw_data_row = true
        if row.cell then
          malformed_table = true
          row.valid = false
        end
        row.cells = row.cells + 1
        row.cell = attrs
      else
        if row.anchor then
          malformed_table = true
          row.valid = false
        end
        row.cell, row.anchor = nil, nil
      end
    elseif row and row.cell and name == "a" then
      if not closing then
        if row.anchor then row.valid = false end
        row.anchor = { attrs = attrs }
      elseif row.anchor then
        local anchor = row.anchor
        local a = anchor.attrs
        local cell = row.cell
        local href, path_info = summary_href(a.href)
        if has_class(a, "list") and not cell.colspan and not cell.rowspan then
          if href and anchor.text and not a.title and not row.project and row.cells <= 2 then
            row.project, row.path_info, row.project_cell = href, path_info, row.cells
          elseif href and row.project == href and a.title and row.cells == row.project_cell + 1 then
            row.description = true
          end
        elseif row.path_info and has_class(cell, "link") and a.href then
          local base = row.project .. "/"
          local action = a.href:sub(#base + 1)
          if a.href:sub(1, #base) == base and (action == "shortlog" or action == "log" or action == "tree") then
            row.path_action = true
          end
        end
        row.anchor = nil
      end
    end
  end

  while pos <= #body do
    local start = find_plain(body, "<", pos) or (#body + 1)
    if #inert == 0 and (phase ~= "body" or (row and row.anchor))
      and start > pos and body:sub(pos, start - 1):find("[^ \t\r\n\f]") then
      phase = "body"
      if row and row.anchor and depth == 1 then row.anchor.text = true end
    end
    if start > #body then break end

    pos = start + 1
    local b = body:byte(pos)
    local closing = b == 47
    local first = closing and pos + 1 or pos
    if body:sub(start, start + 3) == "<!--" then
      pos = after_comment(body, start + 4)
    elseif body:sub(start, start + 8) == "<![CDATA[" then
      local close = find_plain(body, "]]>", start + 9)
      pos = close and close + 3
    elseif lower:sub(start, start + 8) == "<!doctype" then
      pos = after_doctype(body, start + 9)
    elseif letter(body:byte(first)) then
      local last = first + 1
      while last <= #body and not tag_boundary(body:byte(last)) do last = last + 1 end
      local name = lower:sub(first, last - 1)
      local attrs, self_closing
      if not closing and ATTRIBUTES[name] and #inert == 0 then
        pos, attrs = read_attributes(body, lower, last, ATTRIBUTES[name])
      else
        pos, self_closing = after_tag(body, last)
      end
      if not pos then break end
      if #inert == 0 then active_tag(name, closing, attrs) end
      if closing then
        if inert[#inert] == name then inert[#inert] = nil end
      elseif INERT[name] then
        -- Foreign elements can self-close; HTML template and select cannot.
        if not ((name == "svg" or name == "math") and self_closing) then
          inert[#inert + 1] = name
        end
      elseif RAW_TEXT[name] then
        pos = after_raw_text(body, lower, name, pos)
      elseif name == "plaintext" then
        break
      end
    elseif b == 33 or b == 63 or closing then
      local close = find_plain(body, ">", pos + 1)
      pos = close and close + 1
    elseif not b then
      pos = nil
    elseif #inert == 0 and phase ~= "body" then
      phase = "body"
    end
    if not pos then break end
  end

  return {
    generator = generator,
    other_generator = other_generator,
    tables = tables,
    count = count,
    saw_data_row = saw_data_row,
    finished = pos ~= nil and #inert == 0 and depth == 0 and table_closed,
  }
end

local REASONS = {
  transport_error = "The HTTP request did not yield a response.",
  redirect_not_followed = "The HTTP response redirected.",
  access_denied = "The HTTP response denied access.",
  non_200_status = "The response status was outside the project-list inventory.",
  non_html_response = "The response did not have a usable text/html media type.",
  missing_project_list_evidence = "The inspected HTML lacked corroborating Gitweb project-list evidence.",
  unrecognized_project_rows = "The table contained data rows but no identifiable project rows.",
  ambiguous_project_list = "The inspected HTML contained conflicting project-list evidence.",
  incomplete_markup = "The inspected HTML did not finish the project-list markup.",
  response_truncated = "The HTML inspection limit was reached before a count could be confirmed.",
  project_count_lower_bound = "Complete Gitweb project rows in the inspected prefix establish a lower bound.",
  project_list_empty = "The complete Gitweb project-list table contained zero identifiable project rows.",
  project_list_observed = "The complete Gitweb project-list table contained identifiable project rows.",
}

local function observe(ctx)
  local resp = ctx.http_get("/")
  local status = resp.ok and resp.status or nil
  local valid_status = status and status >= 100 and status <= 599
  local function result(code, count, complete)
    local confirmed = count ~= nil
    return {
      identity = valid_status and {
        service = ctx.target.tls and "https" or "http",
        confidence = "high",
        signals = { "http_response" },
      } or nil,
      assessment = {
        verdict = "unknown",
        outcome = confirmed and "observed" or (resp.ok and "inconclusive" or "unavailable"),
        confidence = confirmed and (complete and "high" or "medium") or "none",
        summary = REASONS[code],
        observations = {
          http_status = status,
          project_list_observed = confirmed,
          project_count = count,
          count_complete = complete == true,
        },
      },
      reason = { code = code, detail = REASONS[code] },
    }
  end

  if not resp.ok then return result("transport_error") end
  if REDIRECT[status] then return result("redirect_not_followed") end
  if DENIED[status] then return result("access_denied") end
  if status ~= 200 then return result("non_200_status") end
  local types = resp.header_values("content-type")
  local media = #types == 1 and
    (types[1]:match("^%s*([^;]-)%s*$") or types[1]:match("^%s*([^;]-)%s*;"))
  if not media or resp.header_truncated("content-type") or media:lower() ~= "text/html" then
    return result("non_html_response")
  end

  local body = resp.body_slice
  if body:find(string.char(0), 1, true) then return result("incomplete_markup") end
  local parsed = scan(body)
  if parsed.tables > 1 or (parsed.generator and parsed.other_generator) then
    return result("ambiguous_project_list")
  end
  local corroborated = parsed.generator and parsed.tables == 1
  if resp.body_truncated then
    if corroborated and parsed.count > 0 then return result("project_count_lower_bound", parsed.count, false) end
    return result("response_truncated")
  end
  if not corroborated then return result("missing_project_list_evidence") end
  if not parsed.finished then return result("incomplete_markup") end
  if parsed.count == 0 and parsed.saw_data_row then return result("unrecognized_project_rows") end
  return result(parsed.count > 0 and "project_list_observed" or "project_list_empty", parsed.count, true)
end

local MODULE_SPEC = {
  id = "http-gitweb-projects-enum",
  name = "HTTP Gitweb Project List Inventory",
  transport = "tcp",
  capabilities = { "http.get" },
  dispatch = {
    default_mode = "permissive",
    allowed_modes = { "disabled", "permissive", "identity-filtered" },
  },
  identity = {
    services = { "http", "https", "http-alt", "https-alt", "http-proxy", "https-proxy",
      "ssl/http", "ssl/https", "http-mgmt", "https-mgmt", "www", "www-http" },
    products = { "gitweb" },
    require_service = true,
  },
  limits = { max_requests = 1, max_path_bytes = 1, max_read_bytes = 16384 },
  validate_args = function(args)
    for key in pairs(args) do
      if key ~= "dispatch_mode" and key ~= "skip_conflicting_product_at" then
        return false, "Unsupported argument for the Gitweb project-list inventory."
      end
    end
    return true
  end,
  observe = observe,
}
