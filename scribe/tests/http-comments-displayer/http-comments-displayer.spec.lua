-- Bounded HTML markup comment inventory for the root response.
-- scribe: {"match":{"protocols":["tcp"]}}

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
  while pos <= #body do
    local b = body:byte(pos)
    if b == 62 then return pos + 1 end
    if b == 34 or b == 39 then
      local close = find_plain(body, string.char(b), pos + 1)
      if not close then return nil end
      pos = close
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

local function count_comments(body)
  -- Fold ASCII only so token offsets still address the original body.
  local lower = body:gsub("[A-Z]", string.lower)
  local count, pos = 0, 1
  while pos <= #body do
    local start = find_plain(body, "<", pos)
    if not start then break end
    pos = start + 1
    local b = body:byte(pos)
    local closing = b == 47
    local name_start = closing and (pos + 1) or pos
    if not body:byte(name_start) then
      return count, false
    elseif body:sub(start, start + 3) == "<!--" then
      pos = after_comment(body, start + 4)
      if not pos then return count, false end
      count = count + 1
    elseif body:sub(start, start + 8) == "<![CDATA[" then
      local close = find_plain(body, "]]>", start + 9)
      pos = close and (close + 3)
    elseif lower:sub(start, start + 8) == "<!doctype" then
      pos = after_doctype(body, start + 9)
    elseif letter(body:byte(name_start)) then
      local name_end = name_start + 1
      while name_end <= #body and not tag_boundary(body:byte(name_end)) do
        name_end = name_end + 1
      end
      local name = lower:sub(name_start, name_end - 1)
      pos = after_tag(body, name_end)
      if pos and not closing then
        if name == "plaintext" then return count, true end
        if RAW_TEXT[name] then pos = after_raw_text(body, lower, name, pos) end
      end
    elseif b == 33 or b == 63 or closing then
      -- Bogus declarations and end tags consume through the next '>'.
      local close = find_plain(body, ">", pos + 1)
      pos = close and (close + 1)
    end
    if not pos then return count, false end
  end
  return count, true
end

local REASONS = {
  transport_error = "The HTTP request did not yield a response.",
  malformed_http_response = "The HTTP response was malformed.",
  redirect_not_followed = "The response was an HTTP redirect.",
  access_denied = "The response denied access.",
  non_200_status = "The response had a status other than HTTP 200.",
  missing_content_type = "The response omitted Content-Type.",
  malformed_content_type = "The response had an unusable Content-Type.",
  non_html_content_type = "The response media type was outside the HTML inventory.",
  empty_body = "The HTML response body was empty.",
  malformed_html_body = "The inspected HTML contained a null byte.",
  response_truncated = "The response exceeded the HTML inspection limit.",
  incomplete_markup = "The inspected HTML ended inside a markup construct.",
  comments_observed = "The HTML inventory counted complete markup comments.",
  no_comments_observed = "The HTML inventory completed with zero markup comments.",
}

local function result(code, status, count, complete)
  local outcome = "inconclusive"
  if count > 0 then
    outcome = "observed"
  elseif complete then
    outcome = "not_matched"
  end
  return {
    assessment = {
      verdict = "unknown",
      outcome = outcome,
      confidence = complete and "high" or (count > 0 and "medium" or "none"),
      summary = REASONS[code],
      observations = { comment_count = count, count_complete = complete, http_status = status },
    },
    reason = { code = code, detail = REASONS[code] },
  }
end

local function observe(ctx)
  local resp = ctx.http_get("/")
  if not resp.ok then
    -- The core groups HTTP parser failures and connection failures together.
    -- Classify known parser errors without retaining text from the host error.
    local err = resp.error or ""
    if err:find("HTTP response body exceeds", 1, true) then
      return result("response_truncated", nil, 0, false)
    end
    local malformed = err:find("malformed HTTP", 1, true)
      or err:find("transport connection broken: malform", 1, true)
      or err:find("malformed MIME", 1, true)
      or err:find("invalid byte in chunk length", 1, true)
      or err:find("invalid Content-Length", 1, true)
    return result(malformed and "malformed_http_response" or "transport_error", nil, 0, false)
  end

  local status = resp.status
  if REDIRECT[status] then return result("redirect_not_followed", status, 0, false) end
  if DENIED[status] then return result("access_denied", status, 0, false) end
  if status < 100 or status > 599 then return result("malformed_http_response", nil, 0, false) end
  if status ~= 200 then return result("non_200_status", status, 0, false) end

  local types = resp.header_values("content-type")
  if #types == 0 then return result("missing_content_type", status, 0, false) end
  if #types ~= 1 or resp.header_truncated("content-type") then
    return result("malformed_content_type", status, 0, false)
  end
  local media = types[1]:match("^%s*([^;]-)%s*$") or types[1]:match("^%s*([^;]-)%s*;")
  if not media or not media:match("^[%w!#$%%&'*+.^_`|~%-]+/[%w!#$%%&'*+.^_`|~%-]+$") then
    return result("malformed_content_type", status, 0, false)
  end
  if media:lower() ~= "text/html" then return result("non_html_content_type", status, 0, false) end

  local body = resp.body_slice
  if #body == 0 then return result("empty_body", status, 0, false) end
  if body:find(string.char(0), 1, true) then return result("malformed_html_body", status, 0, false) end
  local count, complete = count_comments(body)
  if resp.body_truncated then return result("response_truncated", status, count, false) end
  if not complete then return result("incomplete_markup", status, count, false) end
  return result(count > 0 and "comments_observed" or "no_comments_observed", status, count, true)
end

local MODULE_SPEC = {
  id = "http-comments-displayer",
  name = "HTTP HTML Markup Comment Inventory",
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
  limits = {
    max_requests = 1,
    max_path_bytes = 1,
    max_read_bytes = 16384,
  },
  validate_args = function(args)
    for key in pairs(args) do
      if key ~= "dispatch_mode" and key ~= "skip_conflicting_product_at" then
        return false, "Unsupported argument for the HTML comment inventory."
      end
    end
    return true
  end,
  observe = observe,
}
