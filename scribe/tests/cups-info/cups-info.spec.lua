-- Read the aggregate queue states visible in the English CUPS /printers/ listing.
-- Schema: OpenPrinting CUPS v2.4.11 templates and the installed Apple CUPS templates.
local LIST_PATH = "/printers/"
local STATE_LABELS = { idle = "idle", processing = "processing", paused = "stopped", stopped = "stopped" }
local COLUMN_LABELS = { "queue name", "description", "location", "make and model", "status" }
local VOID_TAGS = { input = true, link = true, meta = true }

-- Read the generated HTML directly. Keep attributes separate from text and skip
-- comments and raw script/style text so they cannot supply inventory markers.
local function tokenize(body)
  local tokens, pos = {}, 1
  local lower = body:lower()
  while pos <= #body do
    if body:sub(pos, pos + 3) == "<!--" then
      local _, last = body:find("%-%->", pos + 4)
      if not last then return nil end
      pos = last + 1
    elseif body:sub(pos, pos) ~= "<" then
      local next_tag = body:find("<", pos) or (#body + 1)
      local value = body:sub(pos, next_tag - 1)
      local first = value:find("%S")
      if first then
        local last = #value + 1 - value:reverse():find("%S")
        tokens[#tokens + 1] = { tag = "#text", value = value:sub(first, last) }
      end
      pos = next_tag
    else
      local tag, next_pos = lower:match("^<(/?[%a][%w-]*)()", pos)
      if not tag then
        next_pos = lower:match("^<!doctype%s+html%s*>()", pos)
        if not next_pos then return nil end
        tag = "!doctype"
      end

      local attrs = {}
      if tag ~= "!doctype" then
        pos = next_pos
        local finish = VOID_TAGS[tag] and "^%s*/?>()" or "^%s*>()"
        next_pos = body:match(finish, pos)
        while not next_pos do
          if tag:sub(1, 1) == "/" then return nil end
          local name, quote, value_pos = lower:match("^%s+([%a][%w_-]*)%s*=%s*([\"'])()", pos)
          if not name or attrs[name] ~= nil then return nil end
          if name == "hidden" or name == "style" or name == "inert" then return nil end
          local last = body:find(quote, value_pos)
          if not last then return nil end
          attrs[name] = body:sub(value_pos, last - 1)
          pos = last + 1
          next_pos = body:match(finish, pos)
        end
      end
      tokens[#tokens + 1] = { tag = tag, attrs = attrs }
      pos = next_pos
      if tag == "script" or tag == "style" then
        local _, last = lower:find("</" .. tag .. "%s*>", pos)
        if not last then return nil end
        tokens[#tokens + 1] = { tag = "/" .. tag, attrs = {} }
        pos = last + 1
      end
    end
  end
  return tokens
end

local function parser(tokens)
  local pos = 1
  return function(tag)
    local token = tokens[pos]
    if token and token.tag == tag then
      pos = pos + 1
      return token.attrs or token.value
    end
  end, function() return tokens[pos] == nil end
end

local function plain(take, tag)
  local attrs = take(tag)
  return attrs and next(attrs) == nil
end

local function text_element(take, tag)
  if not plain(take, tag) then return nil end
  local value = take("#text") or ""
  if take("/" .. tag) then return value end
end

local function div_with_class(take, class, alternate)
  local attrs = take("div")
  return attrs and attrs.class and (attrs.class == class or attrs.class == alternate)
end

local function read_header(take)
  if not (take("!doctype") and take("html") and take("head")) then return false end
  local stylesheet, title
  while true do
    local link = take("link")
    if link then
      stylesheet = stylesheet or (link.rel == "stylesheet" and link.href == "/cups.css")
    else
      local meta = take("meta")
      if meta then
        if (meta["http-equiv"] or ""):lower() == "refresh" then return false end
      elseif take("script") then
        take("/script")
      elseif take("style") then
        take("/style")
      else
        local value = text_element(take, "title")
        if not value then break end
        if title then return false end
        if not value:lower():match("^printers %- cups %d[%w%.%-]*$") then return false end
        title = true
      end
    end
  end
  if not (stylesheet and title and take("/head") and take("body")
      and div_with_class(take, "cups-header", "header") and take("ul")) then
    return false
  end

  local active_printers = false
  while take("li") do
    local link = take("a")
    local label = take("#text")
    if not (link and label and take("/a") and take("/li")) then return false end
    if link.href == LIST_PATH and link.class == "active" and label:lower() == "printers" then
      active_printers = true
    end
  end
  return active_printers and take("/ul") and take("/div")
    and div_with_class(take, "cups-body", "body") and div_with_class(take, "row")
    and (text_element(take, "h1") or ""):lower() == "printers"
end

local function read_search(take)
  local form, paragraph = take("form"), take("p")
  if not (form and form.action == LIST_PATH and (form.method or ""):lower() == "get"
      and paragraph and (paragraph.align or ""):lower() == "center"
      and (text_element(take, "b") or ""):lower():gsub("%s+", " ") == "search in printers:") then
    return false
  end
  local query, search, clear = take("input"), take("input"), take("input")
  return query and (query.type or ""):lower() == "search" and (query.name or ""):lower() == "query"
    and search and (search.type or ""):lower() == "submit"
    and clear and (clear.type or ""):lower() == "submit" and (clear.name or ""):lower() == "clear"
    and take("/p") and take("/form")
end

-- CUPS emits a paging bar above and below the list on multipage results,
-- or a paging bar after the list in the Apple template.
local function read_pager(take, allow_controls)
  if not plain(take, "tr") then return false end
  for _ = 1, 2 do
    if not take("td") then return false end
    local filler = take("#text")
    if filler and filler ~= "&nbsp;" then return false end
    while true do
      local form = take("form")
      if not form then break end
      if not allow_controls or form.action ~= LIST_PATH or (form.method or ""):lower() ~= "get" then return false end
      local offset, submit
      while true do
        local input = take("input")
        if not input then break end
        local kind, name = (input.type or ""):lower(), (input.name or ""):lower()
        if kind == "hidden" and not submit then
          if name == "first" then
            offset = (input.value or ""):match("^%d+$")
          elseif name ~= "query" and name ~= "order" and name ~= "which_jobs" then
            return false
          end
        elseif kind == "submit" and not submit then
          submit = true
        else
          return false
        end
      end
      if not (offset and submit and take("/form")) then return false end
    end
    if not take("/td") then return false end
  end
  return take("/tr") and take("/table")
end

local function is_queue_link(href)
  if not href then return false end
  local path = href:match("^https?://[^/%s?#]+(/.*)$") or href:match("^ipps?://[^/%s?#]+(/.*)$") or href
  return path:match("^/printers/[^/%s?#]+$") ~= nil
end

local function read_list(take, count, states)
  if not (plain(take, "thead") and plain(take, "tr")) then return false end
  for _, label in ipairs(COLUMN_LABELS) do
    if (text_element(take, "th") or ""):lower() ~= label then return false end
  end
  if not (take("/tr") and take("/thead") and plain(take, "tbody")) then return false end

  for _ = 1, count do
    if not (plain(take, "tr") and plain(take, "td")) then return false end
    local link, label = take("a"), take("#text")
    if not (link and is_queue_link(link.href) and label and take("/a") and take("/td")) then return false end
    for _ = 1, 3 do
      if text_element(take, "td") == nil then return false end
    end
    local status = text_element(take, "td")
    if status == nil or not take("/tr") then return false end
    local state = status:lower()
    -- The optional state message is rendered after the label as:  - "message"
    state = state:match('^([a-z]+) %- ".*"$') or state
    local key = STATE_LABELS[state] or "unknown"
    states[key] = states[key] + 1
  end
  return take("/tbody") and take("/table")
end

local function read_footer(take, done)
  if not (take("/div") and take("/div") and div_with_class(take, "cups-footer", "footer")) then
    return false
  end
  if not take("#text") then return false end
  if take("a") and not (take("#text") and take("/a") and take("#text")) then return false end
  return take("/div") and take("/body") and take("/html") and done()
end

local function read_listing(body)
  local tokens = tokenize(body)
  if not tokens then return nil end
  local take, done = parser(tokens)
  if not (read_header(take) and read_search(take)) then return nil end

  local banner = take("p")
  local label = (take("#text") or ""):lower():gsub("%s+", " ")
  if not (banner and (banner.align or ""):lower() == "center" and take("/p")) then return nil end
  local states = { idle = 0, processing = 0, stopped = 0, unknown = 0 }
  local count = 0
  local paginated = false
  local saw_pager = false
  local table_attrs = take("table")
  if label ~= "no printers." then
    local displayed, total = label:match("^showing (%d+) of (%d+) printers?%.$")
    count, total = tonumber(displayed), tonumber(total)
    if not count or not total or count < 1 or count > total or count > #tokens then return nil end
    paginated = count < total
    if table_attrs and table_attrs.summary == "Paging Bar" then
      if not paginated or not read_pager(take, true) then return nil end
      saw_pager = true
      table_attrs = take("table")
    end
    if not (table_attrs and table_attrs.class == "list" and table_attrs.summary == "Printer List"
        and read_list(take, count, states) and take("/div")) then
      return nil
    end
    table_attrs = take("table")
  end
  if table_attrs then
    if table_attrs.summary ~= "Paging Bar" or not read_pager(take, paginated) then return nil end
    saw_pager = true
  end
  if paginated and not saw_pager then return nil end
  if not read_footer(take, done) then return nil end
  return { scope = "printers_listing_page", page_queue_count = count, state_counts = states }
end

local function inconclusive(code, summary, status)
  return {
    assessment = {
      verdict = "unknown",
      outcome = status and "inconclusive" or "unavailable",
      summary = summary,
      observations = status and { http_status = status } or nil,
    },
    reason = { code = code, detail = summary },
  }
end

local MODULE_SPEC = {
  id = "cups-info",
  name = "CUPS Printer Page Inventory",
  transport = "tcp",
  capabilities = { "http.get" },
  dispatch = { default_mode = "permissive" },
  identity = {
    services = { "ipp", "ipps", "cups", "http", "https" },
    products = { "cups" },
    advisory_ports = { 631 },
  },
  limits = { max_requests = 1, max_path_bytes = #LIST_PATH, max_read_bytes = 16384 },

  validate_args = function(args)
    for key in pairs(args) do
      if key ~= "dispatch_mode" and key ~= "skip_conflicting_product_at" then
        return false, "unsupported argument for CUPS printer page inventory"
      end
    end
    local cutoff = args.skip_conflicting_product_at
    if cutoff ~= nil and (type(cutoff) ~= "number" or not (cutoff > 0 and cutoff <= 1)) then
      return false, "skip_conflicting_product_at must be a number greater than zero and at most one"
    end
    return true
  end,

  observe = function(ctx)
    local response = ctx.http_get(LIST_PATH)
    if not response.ok then
      return inconclusive(response.error_code, "GET /printers/ did not yield a response.")
    end
    local status = response.status
    if status ~= 200 or response.has_header("www-authenticate") or response.has_header("proxy-authenticate")
        or response.has_header("location") or response.has_header("refresh") then
      return inconclusive("listing_unavailable", "GET /printers/ did not yield an accessible listing.", status)
    end
    if response.body_truncated then
      return inconclusive("listing_truncated", "The printer listing exceeded the 16 KiB parsing limit.", status)
    end
    local content_types = response.header_values("content-type")
    local content_type = content_types[1] and trim((content_types[1]:match("^([^;]+)") or "")):lower()
    if #content_types ~= 1 or content_type ~= "text/html" or response.header_truncated("content-type") then
      return inconclusive("listing_not_html", "GET /printers/ did not yield the expected HTML media type.", status)
    end

    local inventory = read_listing(response.body_slice)
    if not inventory then
      return inconclusive("listing_unconfirmed", "The complete CUPS printer listing could not be corroborated.", status)
    end
    return {
      identity = {
        product = "cups",
        service = ctx.target.tls and "https" or "http",
        confidence = "high",
      },
      assessment = {
        verdict = "unknown",
        outcome = "observed",
        confidence = "high",
        summary = "Observed aggregate advertised queue states on the CUPS printer listing page.",
        observations = inventory,
      },
      reason = { code = "page_inventory_observed", detail = "Counts describe the response to GET /printers/." },
    }
  end,
}
