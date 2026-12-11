-- Bounded HTML and URL recognizer for the WordPress and Drupal root-page observers.

local MAX_TAG_BYTES = 4096
local MAX_ATTRS_PER_TAG = 64
local MAX_DEPTH = 128
local MAX_TOKENS = 1024
local WS = "[ \t\n\r\f]"

local VOID_TAGS = {
  area = true, base = true, br = true, col = true, embed = true, hr = true,
  img = true, input = true, link = true, meta = true, param = true,
  source = true, track = true, wbr = true,
}

local RAW_TEXT_TAGS = {
  script = true, style = true, title = true, textarea = true, xmp = true,
  iframe = true, noembed = true, noframes = true, noscript = true,
}

-- These contexts need tree-builder state to determine active references.
local UNSUPPORTED_TAGS = {
  svg = true, math = true, select = true, frameset = true, plaintext = true,
}

local JS_SCRIPT_TYPES = {
  [""] = true, ["module"] = true,
  ["application/ecmascript"] = true, ["application/javascript"] = true,
  ["application/x-ecmascript"] = true, ["application/x-javascript"] = true,
  ["text/ecmascript"] = true, ["text/javascript"] = true,
  ["text/javascript1.0"] = true, ["text/javascript1.1"] = true,
  ["text/javascript1.2"] = true, ["text/javascript1.3"] = true,
  ["text/javascript1.4"] = true, ["text/javascript1.5"] = true,
  ["text/jscript"] = true, ["text/livescript"] = true,
  ["text/x-ecmascript"] = true, ["text/x-javascript"] = true,
}

local function trim(text)
  local first = text:find("[^ \t\n\r\f]")
  if not first then return "" end
  local last = #text
  while text:sub(last, last):match(WS) do last = last - 1 end
  return text:sub(first, last)
end

local function is_script_reference(attrs)
  if attrs.src == nil then return false end
  local kind = attrs.type
  if kind == nil and attrs.language and attrs.language ~= "" then
    kind = "text/" .. attrs.language
  end
  return JS_SCRIPT_TYPES[trim(kind or ""):lower()] == true
end

local function is_stylesheet(rel)
  return (" " .. (rel or ""):lower():gsub(WS .. "+", " ") .. " "):find(" stylesheet ", 1, true) ~= nil
end

local function conventional_authority(authority)
  local host = authority
  if authority:find(":", 1, true) then
    local port
    host, port = authority:match("^([^:]+):([0-9]+)$")
    if not port or #port > 5 or tonumber(port) < 1 or tonumber(port) > 65535 then return false end
  end
  if #host > 253 or host:find("..", 1, true) or host:sub(1, 1) == "." or host:sub(-1) == "." then
    return false
  end
  local last_label = host:match("([^.]+)$")
  if last_label:match("^[0-9]+$") or last_label:lower():match("^0x[0-9a-f]*$") then
    -- Give numeric authorities only the conventional dotted-decimal form.
    if not host:match("^[0-9]+%.[0-9]+%.[0-9]+%.[0-9]+$") then return false end
    for octet in host:gmatch("[0-9]+") do
      if #octet > 3 or (#octet > 1 and octet:sub(1, 1) == "0") or tonumber(octet) > 255 then return false end
    end
    return true
  end
  for label in host:gmatch("[^.]+") do
    if #label > 63 or not label:match("^[A-Za-z0-9%-]+$")
      or label:sub(1, 1) == "-" or label:sub(-1) == "-" then
      return false
    end
  end
  return true
end

local function lexical_path(url)
  -- Query and fragment text cannot form any part of the path evidence.
  local path = trim(url):match("^[^?#]*")
  local scheme, rest = path:match("^([A-Za-z][A-Za-z0-9+%.%-]*):(.*)$")
  if scheme then
    scheme = scheme:lower()
    if (scheme ~= "http" and scheme ~= "https") or rest:sub(1, 2) ~= "//" then return nil end
    path = rest
  end
  if path:sub(1, 2) == "//" then
    local authority
    authority, path = path:match("^//([^/]+)(/.*)$")
    if not authority or not conventional_authority(authority) then return nil end
  end
  -- Require literal ASCII path segments. This rules out character-reference
  -- syntax, escapes at any depth, and URL normalizations that can move a slash.
  if not path:match("^[A-Za-z0-9._~/%-]+$") or path:sub(-1) == "/" then return nil end
  path = "/" .. path
  if path:find("/./", 1, true) or path:find("/../", 1, true)
    or path:sub(-2) == "/." or path:sub(-3) == "/.." then
    return nil
  end
  return path
end

-- Bound attributes to a single tag and keep only the first value for each name.
-- As in the nearby HTML observers, slash in an unquoted value is value text.
local function start_tag(body, lt, pos, capture)
  local attrs = capture and {} or nil
  local limit = math.min(#body, lt + MAX_TAG_BYTES - 1)
  local count = 0
  while pos <= limit do
    local spaced = body:match("^" .. WS .. "*()", pos)
    if spaced > limit then return nil end
    if body:sub(spaced, spaced) == ">" then return spaced + 1, attrs end
    if spaced < limit and body:sub(spaced, spaced + 1) == "/>" then return spaced + 2, attrs end
    if spaced == pos then return nil end

    local name, after_name = body:match([[^([^%s%c=<>/"'`]+)()]], spaced)
    if not name or after_name > limit then return nil end
    local value = ""
    pos = after_name
    local equals = body:match("^" .. WS .. "*()", pos)
    if body:sub(equals, equals) == "=" then
      pos = body:match("^" .. WS .. "*()", equals + 1)
      if pos > limit then return nil end
      local quote = body:sub(pos, pos)
      if quote == '"' or quote == "'" then
        local close = body:find(quote, pos + 1)
        if not close or close > limit then return nil end
        if capture then value = body:sub(pos + 1, close - 1) end
        pos = close + 1
      else
        value, pos = body:match([[^([^%s%c<>=`"']+)()]], pos)
        if not value or pos > limit then return nil end
      end
    end
    count = count + 1
    if count > MAX_ATTRS_PER_TAG then return nil end
    if capture then
      name = name:lower()
      if attrs[name] == nil then attrs[name] = value end
    end
  end
end

local function raw_text_end(body_lower, name, pos, accepts_wrapper)
  local needle = "</" .. name
  local search = pos
  while true do
    local first, last = body_lower:find(needle, search)
    if not first then return nil end
    local after = last + 1
    local delimiter = body_lower:sub(after, after)
    if delimiter == ">" or delimiter == "/" or delimiter:match(WS) then
      if name == "script" then
        local text = body_lower:sub(pos, first - 1)
        if text:find("<!--", 1, true) then
          -- A nested script start can enter the HTML double-escaped state,
          -- where the first apparent end tag remains script text.
          if not accepts_wrapper or text:find("<script", 1, true) or not accepts_wrapper(trim(text)) then
            return nil
          end
        end
      end
      return body_lower:match("^" .. WS .. "*>()", after)
    end
    search = after
  end
end

local function scan_html(body, counts, spec)
  if body:find("[%z\1-\8\11\14-\31\127]") then return nil end
  local lower = body:lower()
  local pos = (body:sub(1, 3) == "\239\187\191") and 4 or 1
  local template_depth, tokens = 0, 0
  local at_document_start = true
  local stack = {}
  while true do
    local lt = body:find("<", pos)
    if not lt then break end
    tokens = tokens + 1
    if tokens > MAX_TOKENS then return nil end
    if at_document_start and body:sub(pos, lt - 1):find("[^ \t\n\r\f]") then at_document_start = false end
    if body:sub(lt, lt + 3) == "<!--" then
      local first, last = body:find("%-%-!?>", lt + 4)
      if not first or last - first ~= 2 then return nil end
      local comment = body:sub(lt + 4, first - 1)
      if comment:match("^%-?>") or comment:find("<!--", 1, true) then return nil end
      pos = last + 1
    elseif lower:sub(lt, lt + 8) == "<!doctype" then
      if not at_document_start then return nil end
      at_document_start = false
      pos = lower:match("^<!doctype" .. WS .. "+html" .. WS .. "*>()", lt)
      if not pos and spec.public_doctype then
        local last = body:find(">", lt, true)
        if last and last - lt < 256 and body:sub(lt, last):gsub(WS .. "+", " ") == spec.public_doctype then
          pos = last + 1
        end
      end
      if not pos then return nil end
    else
      at_document_start = false
      local slash, name, after = lower:match("^<(/?)([a-z][a-z0-9:_%-]*)()", lt)
      if not name or UNSUPPORTED_TAGS[name] then return nil end
      if slash == "/" then
        pos = lower:match("^" .. WS .. "*>()", after)
        if not pos or stack[#stack] ~= name then return nil end
        stack[#stack] = nil
        if name == "template" then template_depth = template_depth - 1 end
      else
        local capture = template_depth == 0 and (name == "script" or name == "link")
        local attrs
        pos, attrs = start_tag(body, lt, after, capture)
        if not pos then return nil end
        if RAW_TEXT_TAGS[name] then
          pos = raw_text_end(lower, name, pos, spec.accepts_script_wrapper)
          if not pos then return nil end
        elseif not VOID_TAGS[name] then
          if #stack >= MAX_DEPTH then return nil end
          stack[#stack + 1] = name
          if name == "template" then template_depth = template_depth + 1 end
        end
        if capture then
          local url
          if name == "script" and is_script_reference(attrs) then
            url = attrs.src
          elseif name == "link" and is_stylesheet(attrs.rel) then
            url = attrs.href
          end
          local path = url and lexical_path(url)
          if path then spec.classify_path(path, counts) end
        end
      end
    end
  end
  return #stack == 0
end

local function no_counts(code, summary)
  return {
    assessment = {
      verdict = "unknown", outcome = "inconclusive", confidence = "none",
      summary = summary,
    },
    reason = { code = code, detail = summary },
  }
end

local function observe_root_asset_references(ctx, spec)
  local response = ctx.http_get("/")
  if not response.ok then
    return no_counts("transport_error", "No usable HTTP response from GET /.")
  end
  local status = response.status
  if status == 401 or status == 407 then
    return no_counts("auth_required", "GET / returned an authentication challenge.")
  end
  if status >= 300 and status < 400 then
    return no_counts("redirect_not_followed", "GET / returned a redirect.")
  end
  if status ~= 200 then return no_counts("non_200_status", "GET / did not return HTTP 200.") end

  local types = response.header_values("content-type")
  local media = #types == 1 and types[1]:lower() or ""
  local html = media:match("^%s*text/html%s*$")
    or media:match("^%s*text/html%s*;%s*charset%s*=%s*utf%-8%s*$")
    or media:match('^%s*text/html%s*;%s*charset%s*=%s*"utf%-8"%s*$')
  if not html or response.header_truncated("content-type") then
    return no_counts("unsupported_media_type", "Expected a text/html response from GET /.")
  end

  local encodings = response.header_values("content-encoding")
  if #encodings > 0 and (#encodings ~= 1 or response.header_truncated("content-encoding")
    or trim(encodings[1]):lower() ~= "identity") then
    return no_counts("unsupported_content_encoding", "GET / returned an unsupported content encoding.")
  end
  local body = response.body_slice
  local lengths = response.header_values("content-length")
  if response.body_truncated or (#lengths > 0 and (#lengths ~= 1
    or response.has_header("transfer-encoding") or response.header_truncated("content-length")
    or not trim(lengths[1]):match("^[0-9]+$") or tonumber(trim(lengths[1])) ~= #body)) then
    return no_counts("incomplete_body", "GET / did not yield a complete bounded HTML body.")
  end
  if body == "" then return no_counts("empty_body", "GET / returned an empty HTML body.") end

  local counts = {}
  for _, key in ipairs(spec.count_keys) do counts[key] = 0 end
  if not scan_html(body, counts, spec) then
    return no_counts("unsupported_html", "GET / returned malformed HTML or markup outside the supported subset.")
  end
  local outcome = "not_matched"
  for _, count in pairs(counts) do
    if count > 0 then
      outcome = "observed"
      break
    end
  end
  return {
    assessment = {
      verdict = "unknown",
      outcome = outcome,
      confidence = "medium",
      summary = spec.summary,
      observations = counts,
    },
  }
end

-- Each spec selects its document grammar and classifies local path text.
local function root_asset_reference_spec(spec)
  return {
    id = spec.id,
    name = spec.name,
    transport = "tcp",
    capabilities = { "http.get" },
    tls_policy = "any",
    dispatch = {
      default_mode = "permissive",
      allowed_modes = { "disabled", "permissive", "identity-filtered" },
    },
    identity = {
      services = {
        "http", "https", "http-alt", "https-alt",
        "http-proxy", "https-proxy", "ssl/http", "ssl/https",
        "http-mgmt", "https-mgmt", "www", "www-http",
      },
      products = spec.products,
      require_service = true,
    },
    limits = {
      max_requests = 1,
      max_read_bytes = 16384,
    },
    validate_args = function(args)
      for k in pairs(args) do
        if k ~= "dispatch_mode" and k ~= "skip_conflicting_product_at" then
          return false, "unsupported argument for fixed GET / observation"
        end
      end
      return true
    end,
    observe = function(ctx) return observe_root_asset_references(ctx, spec) end,
  }
end
