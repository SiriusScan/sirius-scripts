-- Aggregate the first English CUPS active-jobs listing without retaining job data.
-- Markup from Apple CUPS 2.3.4 and OpenPrinting CUPS v2.4.11.
local LIST_PATH = "/jobs/"
local MAX_READ_BYTES = 16384
local PAGE_SIZE = 100
local COLUMN_LABELS = { "ID", "Name", "User", "Size", "Pages", "State", "Control" }
local VOID_TAGS = { br = true, input = true, link = true, meta = true }
local ACTIVE_BANNERS = {
  ["Jobs listed in print order; held jobs appear first."] = true,
  ["Active jobs listed in processing order▼; held jobs appear first."] = true,
}

-- Identify the stock header script independently of indentation. This fingerprint
-- distinguishes template variants; the job table supplies the inventory evidence.
local function stock_header_script(text)
  if #text ~= 428 then return false end
  local hash = 2166136261
  for i = 1, #text do
    hash = ((hash ~ text:byte(i)) * 16777619) & 0xffffffff
  end
  return hash == 0xb87b80e1
end

-- Read the generated HTML directly. Keep attributes separate from text and skip
-- comments and raw script/style text so they cannot supply inventory markers.
local function tokenize(body)
  if not utf8.len(body) or body:find("[%z\1-\8\11\12\14-\31\127]") then return nil end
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
          if name == "hidden" or name == "style" or name == "inert"
              or (name:sub(1, 2) == "on" and (tag ~= "body" or name ~= "onload")) then return nil end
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
        local first, last = lower:find("</" .. tag .. "%s*>", pos)
        if not last or first - pos > 2048 then return nil end
        local text = trim((body:sub(pos, first - 1):gsub("%s+", " ")))
        if tag == "style" and text ~= "html{display:none;}" then return nil end
        if tag == "script" and not stock_header_script(text) then return nil end
        tokens[#tokens + 1] = { tag = "/" .. tag, attrs = {} }
        pos = last + 1
      end
    end
  end
  return tokens
end

local function parser(tokens)
  local pos = 1
  return function(tag, value)
    local token = tokens[pos]
    if token and token.tag == tag and (value == nil or token.value == value) then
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
  local stylesheet, title, script, style
  while true do
    local link = take("link")
    if link then
      if not stylesheet and link.rel == "stylesheet" and link.href == "/cups.css" then
        stylesheet = true
      elseif link.rel ~= "shortcut icon" or link.href ~= "/apple-touch-icon.png" then
        return false
      end
    else
      local meta = take("meta")
      if meta then
        if (meta["http-equiv"] or ""):lower() == "refresh" then return false end
      elseif take("script") then
        if script or not take("/script") then return false end
        script = true
      elseif take("style") then
        if style or not take("/style") then return false end
        style = true
      else
        local value = text_element(take, "title")
        if not value then break end
        if title then return false end
        if not value:lower():match("^jobs %- cups %d[%w%.%-]*$") then return false end
        title = true
      end
    end
  end
  if not (stylesheet and title and (not style or script) and take("/head")) then return false end
  local body = take("body")
  if not (body and (not body.onload or body.onload == "check_cookies();")
      and div_with_class(take, "cups-header", "header") and take("ul")) then
    return false
  end

  local active_jobs = false
  while take("li") do
    local link = take("a")
    local label = take("#text")
    if not (link and label and take("/a") and take("/li")) then return false end
    if link.href == LIST_PATH and link.class == "active" and label:lower() == "jobs" then
      active_jobs = true
    end
  end
  return active_jobs and take("/ul") and take("/div")
    and div_with_class(take, "cups-body", "body") and div_with_class(take, "row")
    and (text_element(take, "h1") or ""):lower() == "jobs"
end

local function read_search(take)
  local form, paragraph = take("form"), take("p")
  if not (form and form.action == LIST_PATH and (form.method or ""):lower() == "get"
      and paragraph and (paragraph.align or ""):lower() == "center"
      and (text_element(take, "b") or ""):gsub("%s+", " ") == "Search in Jobs:") then
    return false
  end
  local query, search, clear = take("input"), take("input"), take("input")
  return query and (query.type or ""):lower() == "search" and (query.name or ""):lower() == "query"
    and query.value == "" and query.autosave == "org.cups.jobs"
    and search and (search.type or ""):lower() == "submit" and search.value == "Search"
    and clear and (clear.type or ""):lower() == "submit" and (clear.name or ""):lower() == "clear"
    and clear.value == "Clear" and take("/p") and take("/form")
end

local function hidden_input(take, name)
  local attrs = take("input")
  if attrs and (attrs.type or ""):lower() == "hidden" and (attrs.name or ""):lower() == name then
    return attrs.value
  end
end

local function read_submit(take, label)
  local attrs = take("input")
  return attrs and (attrs.type or ""):lower() == "submit" and attrs.value == label
end

local function read_switch(take, which, label)
  local form = take("form")
  return form and form.action == "/jobs" and (form.method or ""):lower() == "get"
    and hidden_input(take, "which_jobs") == which and read_submit(take, label) and take("/form")
end

local function read_banner(take)
  if not (read_switch(take, "completed", "Show Completed Jobs") and read_switch(take, "all", "Show All Jobs")) then
    return false
  end
  local attrs = take("p")
  return attrs and (attrs.align or ""):lower() == "center"
    and ACTIVE_BANNERS[take("#text")] and take("/p")
end

local function printer_link(href)
  local path = href:match("^https?://[^/%s?#]+(/.*)$") or href:match("^ipps?://[^/%s?#]+(/.*)$") or href
  return path:match("^/printers/[^/%s?#]+$") or path:match("^/classes/[^/%s?#]+$")
end

local function read_destination(take)
  if not plain(take, "td") then return nil end
  local link = take("a")
  if not (link and link.href and printer_link(link.href) and take("#text") and take("/a")) then return nil end
  local suffix = take("#text") or ""
  local id = suffix:match("^%-([1-9]%d*)&nbsp;$") or suffix:match("^%-([1-9]%d*) %(.+%)&nbsp;$")
  if id and take("/td") then return id, link.href end
end

local function read_state(take)
  if not plain(take, "td") then return nil end
  local label = take("#text")
  if label == "pending since" or label == "held since" or label == "processing since" then
    if not (plain(take, "br") and (take("#text") or ""):match("^.+&nbsp;$")) then return nil end
  elseif label ~= "stopped&nbsp;" then
    return nil
  end
  local br = take("br")
  if br then
    if next(br) then return nil end
    local message = text_element(take, "em")
    if not (message and message:match('^".*"$')) then return nil end
  end
  if take("/td") then return label end
end

local JOB_CONTROLS = {
  ["restart-job"] = "Reprint Job",
  ["release-job"] = "Release Job",
  ["hold-job"] = "Hold Job",
  ["cancel-job"] = "Cancel Job",
  ["move-job"] = "Move Job",
}

local function read_control(take, form, id, href)
  if form.action ~= LIST_PATH or (form.method or ""):lower() ~= "post"
      or not (hidden_input(take, "org.cups.sid") or ""):match("^%S+$") then
    return nil
  end
  local operation = hidden_input(take, "op")
  if not (JOB_CONTROLS[operation] and hidden_input(take, "job_id") == id) then return nil end
  if operation ~= "move-job" and hidden_input(take, "job_printer_uri") ~= href then return nil end
  if read_submit(take, JOB_CONTROLS[operation]) and take("/form") then return operation end
end

local function read_controls(take, id, href, state)
  if not plain(take, "td") then return false end
  local text = take("#text")
  local held_for_auth = state == "held since" and text == "Held for authentication."
  if text and not held_for_auth then return false end

  local sequence = {}
  while true do
    local form = take("form")
    if not form then break end
    local operation = read_control(take, form, id, href)
    if not operation then return false end
    sequence[#sequence + 1] = operation
    -- The shipped release form may have a literal colon after the closing tag.
    if operation == "release-job" and state == "held since" then take("#text", ":") end
  end

  local expected = "cancel-job move-job"
  if state == "pending since" then
    expected = "hold-job " .. expected
  elseif state == "held since" and not held_for_auth then
    expected = "release-job " .. expected
  elseif state == "stopped&nbsp;" and sequence[1] == "restart-job" then
    expected = "restart-job " .. expected
  end
  return table.concat(sequence, " ") == expected and take("#text") == "&nbsp;" and take("/td")
end

local function read_row(take, seen_ids)
  local id, href = read_destination(take)
  if not id or seen_ids[id] then return false end
  for _ = 1, 2 do
    if not (text_element(take, "td") or ""):match("^.+&nbsp;$") then return false end
  end
  if not (text_element(take, "td") or ""):match("^%d+k&nbsp;$") then return false end
  local pages = text_element(take, "td") or ""
  if pages ~= "Unknown&nbsp;" and not pages:match("^%d+&nbsp;$") then return false end
  local state = read_state(take)
  if not (state and read_controls(take, id, href, state) and take("/tr")) then return false end
  seen_ids[id] = true
  return true
end

local function read_list(take)
  local attrs = take("table")
  if not (attrs and attrs.class == "list" and attrs.summary == "Job List"
      and plain(take, "thead") and plain(take, "tr")) then return nil end
  for _, label in ipairs(COLUMN_LABELS) do
    if text_element(take, "th") ~= label then return nil end
  end
  if not (take("/tr") and take("/thead") and plain(take, "tbody")) then return nil end
  local count, seen_ids = 0, {}
  while true do
    local row = take("tr")
    if not row then break end
    if (row.valign or ""):lower() ~= "top" or next(row) ~= "valign" or next(row, "valign")
        or count == PAGE_SIZE or not read_row(take, seen_ids) then
      return nil
    end
    count = count + 1
  end
  if count > 0 and take("/tbody") and take("/table") then return count end
end

local function read_footer(take, done)
  if not (take("/div") and take("/div") and div_with_class(take, "cups-footer", "footer")) then
    return false
  end
  local text = take("#text")
  if text == "CUPS and the CUPS logo are trademarks of" then
    if not (take("a") and take("#text") == "Apple Inc." and take("/a")) then return false end
    text = take("#text")
  end
  return text and text:match("^Copyright &copy; .+ All rights reserved%.$")
    and take("/div") and take("/body") and take("/html") and done()
end

local function read_listing(body)
  local tokens = tokenize(body)
  if not tokens then return nil end
  local take, done = parser(tokens)
  if not (read_header(take) and read_search(take) and read_banner(take)) then return nil end
  -- Both shipped CGIs use 100 rows on a paged first response. The rendered
  -- controls alone exceed the byte limit at that size. Missing tables are also
  -- inconclusive: the CGI may render the same layout for empty and denied jobs.
  local count = read_list(take)
  if count and read_footer(take, done) then return count end
end

local function inconclusive(code, summary, outcome)
  return {
    assessment = { verdict = "unknown", outcome = outcome or "inconclusive", summary = summary },
    reason = { code = code, detail = summary },
  }
end

local MODULE_SPEC = {
  id = "cups-queue-info",
  name = "CUPS Active Jobs Page Inventory",
  transport = "tcp",
  capabilities = { "http.get" },
  dispatch = { default_mode = "permissive" },
  identity = {
    services = { "ipp", "ipps", "cups", "http", "https" },
    products = { "cups" },
    advisory_ports = { 631 },
  },
  limits = { max_requests = 1, max_path_bytes = #LIST_PATH, max_read_bytes = MAX_READ_BYTES },

  validate_args = function(args)
    for key in pairs(args) do
      if key ~= "dispatch_mode" and key ~= "skip_conflicting_product_at" then
        return false, "unsupported argument for CUPS active jobs page inventory"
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
      return inconclusive("transport_error", "GET /jobs/ did not yield a response.", "unavailable")
    end
    if response.status ~= 200 or response.has_header("www-authenticate") or response.has_header("proxy-authenticate")
        or response.has_header("location") or response.has_header("refresh") then
      return inconclusive("listing_unavailable", "GET /jobs/ did not yield an accessible listing.")
    end
    if response.body_truncated then
      return inconclusive("listing_truncated", "The jobs listing exceeded the 16 KiB parsing limit.")
    end
    local content_types = response.header_values("content-type")
    local media = #content_types == 1 and content_types[1]:lower() or ""
    local html = media:match("^%s*text/html%s*$")
      or media:match("^%s*text/html%s*;%s*charset%s*=%s*utf%-8%s*$")
      or media:match('^%s*text/html%s*;%s*charset%s*=%s*"utf%-8"%s*$')
    if not html or response.header_truncated("content-type") then
      return inconclusive("listing_not_html", "GET /jobs/ did not yield the expected HTML media type.")
    end

    local count = read_listing(response.body_slice)
    if not count then
      return inconclusive("listing_unconfirmed", "A complete CUPS active jobs page could not be corroborated.")
    end
    return {
      identity = {
        product = "cups",
        service = "http",
        confidence = "high",
      },
      assessment = {
        verdict = "unknown",
        outcome = "observed",
        confidence = "high",
        summary = "Observed the displayed job count on the CUPS active jobs page.",
        observations = { page_job_count = count, page_complete = true },
      },
    }
  end,
}
