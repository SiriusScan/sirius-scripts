-- Native Sirius observation spec for Apache HBase RegionServer HTTP status page
-- (zero-auth replacement for retained/nse/hbase-region-info.nse).
--
-- Composed with scribe/authoring/compose.py against observation_template.lua.
-- Makes one fixed-path, unauthenticated, read-only GET /rs-status request on
-- the caller-supplied endpoint. Corroborates HBase RegionServer identity and
-- extracts only validated version/status schema and aggregate numeric metrics.
-- Omits table names, region names/keys, filesystem paths, node lists (Master,
-- ZooKeeper quorum, RegionServer hostnames), compile users, commit hashes,
-- coprocessor identifiers, log paths/content, and row content. Never follows
-- redirects, issues secondary requests, adds external targets, or infers CVEs.
--
-- Observation only: always returns verdict = "unknown" with zero findings.

local FIXED_PATH = "/rs-status"
local MAX_TAG_LEN = 512
local MAX_INPUTS = 64
local MAX_FORMS = 16
local MAX_HEADINGS = 40
local MAX_ANCHORS = 96
local MAX_TABLES = 24
local MAX_ROWS_PER_TABLE = 48
local MAX_CELLS_PER_ROW = 8
local MAX_METRIC_TOKENS = 32

local REDIRECT_STATUSES = {
  [301] = true,
  [302] = true,
  [303] = true,
  [307] = true,
  [308] = true,
}

local LOGIN_PATH_MARKERS = {
  "/login",
  "/signin",
  "/sign%-in",
  "/logon",
  "/auth",
  "/sso",
  "/oauth",
  "/oidc",
  "/saml",
  "/adfs",
  "/cas/login",
  "/idp",
  "/session/new",
  "/accounts/login",
  "/users/sign_in",
}

local MASTER_HEADINGS = {
  ["master attributes"] = true,
  ["region servers"] = true,
  ["backup masters"] = true,
  ["dead region servers"] = true,
  ["catalog tables"] = true,
  ["user tables"] = true,
  ["procedures & locks"] = true,
}

local MASTER_ATTR_LABELS = {
  ["hbase root directory"] = true,
  ["load average"] = true,
  ["average load"] = true,
  ["hbase master start time"] = true,
  ["hbase master active time"] = true,
  ["master start time"] = true,
  ["master active time"] = true,
  ["is active master"] = true,
}

local LEGACY_METRIC_KEYS = {
  requests = "requests",
  requestspersecond = "requests_per_second",
  regions = "regions",
  numberofonlineregions = "regions",
  stores = "stores",
  numberofstores = "stores",
  storefiles = "storefiles",
  numberofstorefiles = "storefiles",
  storefileindexsize = "storefile_index_size_mb",
  storefileindexsizemb = "storefile_index_size_mb",
  memstoresize = "memstore_size_mb",
  memstoresizemb = "memstore_size_mb",
  compactionqueuesize = "compaction_queue_size",
  flushqueuesize = "flush_queue_size",
  usedheap = "used_heap_mb",
  usedheapmb = "used_heap_mb",
  maxheap = "max_heap_mb",
  maxheapmb = "max_heap_mb",
  blockcachesize = "block_cache_size_mb",
  blockcachesizemb = "block_cache_size_mb",
  blockcachefree = "block_cache_free_mb",
  blockcachefreemb = "block_cache_free_mb",
  blockcachecount = "block_cache_count",
  blockcachehitratio = "block_cache_hit_ratio",
}

local BASE_STATS_COLS = {
  ["requests per second"] = "requests_per_second",
  ["num. regions"] = "regions",
  ["number of regions"] = "regions",
  ["block locality"] = "block_locality",
  ["slow wal append count"] = "slow_wal_append_count",
}

local function trim_ws(s)
  if type(s) ~= "string" then
    return ""
  end
  return s:match("^%s*(.-)%s*$") or ""
end

local function collapse_ws(s)
  if type(s) ~= "string" then
    return ""
  end
  return trim_ws(s:gsub("[%c%s]+", " "))
end

local function strip_tags(s)
  if type(s) ~= "string" then
    return ""
  end
  if #s > 1024 then
    s = s:sub(1, 1024)
  end
  return collapse_ws(s:gsub("<[^>]*>", " "))
end

-- Safe plain substring search across Lua 5.4 and pinned golua (avoids
-- init-relative offsets when string.find(..., init, true) is called with init > 1).
local function find_plain(s, needle, init)
  init = init or 1
  if init <= 1 then
    return s:find(needle, 1, true)
  end
  if init > #s then
    return nil
  end
  local rel_s, rel_e = s:sub(init):find(needle, 1, true)
  if not rel_s then
    return nil
  end
  return init + rel_s - 1, init + rel_e - 1
end

local function is_tag_boundary(s, idx)
  local ch = s:sub(idx, idx)
  return ch ~= "" and (ch == ">" or ch == "/" or ch:match("%s") ~= nil)
end

local function extract_attr(open_tag, attr_name)
  local lower = open_tag:lower()
  local pos = 1
  local guard = 0
  while pos <= #lower and guard < 32 do
    guard = guard + 1
    local s, e = find_plain(lower, attr_name, pos)
    if not s then
      return nil
    end
    local prev = s > 1 and lower:sub(s - 1, s - 1) or " "
    if prev:match("[%s<]") then
      local eq = lower:match("^%s*=%s*()", e + 1)
      if eq then
        local q = open_tag:sub(eq, eq)
        if q == '"' or q == "'" then
          local close = find_plain(open_tag, q, eq + 1)
          if close then
            return trim_ws(open_tag:sub(eq + 1, close - 1))
          end
          return nil
        end
        local val = open_tag:match("^([^%s>\"']+)", eq)
        return val and trim_ws(val) or nil
      end
    end
    pos = e + 1
  end
  return nil
end

local function extract_elements(flat_lower, flat_raw, tag_name, max_inner_len, max_matches)
  local open_prefix = "<" .. tag_name
  local close_tag = "</" .. tag_name .. ">"
  local out = {}
  local pos = 1
  local scan_iters = 0
  local attempts = 0
  local limit_attempts = math.max(max_matches * 4, 24)

  while pos <= #flat_lower and scan_iters < 512 and attempts < limit_attempts and #out < max_matches do
    scan_iters = scan_iters + 1
    local start_pos = find_plain(flat_lower, open_prefix, pos)
    if not start_pos then
      break
    end
    local after_idx = start_pos + #open_prefix
    if is_tag_boundary(flat_lower, after_idx) then
      attempts = attempts + 1
      local gt_pos = find_plain(flat_lower, ">", after_idx)
      if not gt_pos or (gt_pos - start_pos) > MAX_TAG_LEN then
        pos = after_idx
      else
        local close_pos = find_plain(flat_lower, close_tag, gt_pos + 1)
        if close_pos and (close_pos - gt_pos) <= max_inner_len then
          out[#out + 1] = {
            open_tag = flat_lower:sub(start_pos, gt_pos),
            inner_lower = flat_lower:sub(gt_pos + 1, close_pos - 1),
            inner_raw = flat_raw:sub(gt_pos + 1, close_pos - 1),
          }
          pos = close_pos + #close_tag
        else
          pos = gt_pos + 1
        end
      end
    else
      pos = after_idx
    end
  end
  return out
end

local public_media_types = {
  ["text/html"] = true, ["application/xhtml+xml"] = true, ["application/json"] = true,
  ["text/plain"] = true, ["application/octet-stream"] = true, ["application/xml"] = true,
}
local public_schemes = { basic = true, bearer = true, digest = true, negotiate = true, ntlm = true }

local function normalized_media_type(raw)
  if type(raw) ~= "string" or raw == "" then
    return nil
  end
  local before_semi = raw:match("^([^;]+)")
  if not before_semi then
    return nil
  end
  local media = trim_ws(before_semi):lower()
  return public_media_types[media] and media or "other"
end

local function auth_scheme_only(raw)
  if type(raw) ~= "string" or raw == "" then
    return nil
  end
  local scheme = trim_ws(raw):lower():match("^([^%s,]+)")
  return public_schemes[scheme] and scheme or "other"
end

local function is_binary_body(body)
  local head = body:sub(1, 1024)
  if head:find("\0", 1, true) then
    return true
  end
  local control = 0
  for i = 1, #head do
    local b = head:byte(i)
    if b < 9 or (b > 13 and b < 32) or b == 127 then
      control = control + 1
    end
  end
  return #head > 0 and (control * 10 > #head)
end

local function is_login_redirect(location)
  if type(location) ~= "string" or location == "" then
    return false
  end
  local lower = trim_ws(location):lower()
  local rest = lower
  if lower:sub(1, 7) == "http://" or lower:sub(1, 8) == "https://" then
    local after_scheme = (lower:find("://", 1, true) or 1) + 3
    local cut = nil
    for _, sep in ipairs({ "/", "?", "#" }) do
      local idx = find_plain(lower, sep, after_scheme)
      if idx and (cut == nil or idx < cut) then
        cut = idx
      end
    end
    rest = cut and lower:sub(cut) or ""
  end

  local qpos = rest:find("?", 1, true)
  local fpos = rest:find("#", 1, true)
  local path_end = #rest + 1
  if qpos and qpos < path_end then
    path_end = qpos
  end
  if fpos and fpos < path_end then
    path_end = fpos
  end
  local path_part = rest:sub(1, path_end - 1)
  local query_part = qpos and rest:sub(qpos + 1, (fpos and fpos > qpos) and (fpos - 1) or #rest) or ""

  for i = 1, #LOGIN_PATH_MARKERS do
    if path_part:find(LOGIN_PATH_MARKERS[i]) then
      return true
    end
  end

  if query_part ~= "" and (
    query_part:find("returnurl=", 1, true)
    or query_part:find("redirect_uri=", 1, true)
    or query_part:find("samlrequest=", 1, true)
  ) and (
    lower:find("login", 1, true)
    or lower:find("signin", 1, true)
    or lower:find("auth", 1, true)
    or lower:find("sso", 1, true)
    or lower:find("oauth", 1, true)
    or lower:find("saml", 1, true)
  ) then
    return true
  end

  return false
end

local function detect_html_login_wall(flat_lower, title_text)
  local pos = 1
  local input_count = 0
  while pos <= #flat_lower and input_count < MAX_INPUTS do
    local s = find_plain(flat_lower, "<input", pos)
    if not s then
      break
    end
    if is_tag_boundary(flat_lower, s + 6) then
      input_count = input_count + 1
      local gt = find_plain(flat_lower, ">", s + 6)
      if not gt then
        break
      end
      if gt - s <= MAX_TAG_LEN then
        local t = (extract_attr(flat_lower:sub(s, gt), "type") or ""):lower()
        if t == "password" then
          return true, "html_login_form"
        end
      end
      pos = gt + 1
    else
      pos = s + 6
    end
  end

  local login_title = title_text ~= "" and (
    title_text:find("%f[%a]sign%s*in%f[%A]") ~= nil
    or title_text:find("%f[%a]log%s*in%f[%A]") ~= nil
    or title_text:find("%f[%a]login%f[%A]") ~= nil
    or title_text:find("single%s+sign%-on") ~= nil
    or title_text:find("authentication%s+required") ~= nil
  )

  local has_form = false
  local fpos = 1
  local fcount = 0
  while fpos <= #flat_lower and fcount < MAX_FORMS do
    local s = find_plain(flat_lower, "<form", fpos)
    if not s then
      break
    end
    if is_tag_boundary(flat_lower, s + 5) then
      has_form = true
      fcount = fcount + 1
      local gt = find_plain(flat_lower, ">", s + 5)
      if not gt then
        break
      end
      if gt - s <= MAX_TAG_LEN then
        local action = (extract_attr(flat_lower:sub(s, gt), "action") or ""):lower()
        if action:find("login", 1, true) or action:find("signin", 1, true)
          or action:find("sign-in", 1, true) or action:find("logon", 1, true)
          or action:find("auth", 1, true) or action:find("sso", 1, true) then
          if input_count > 0 or login_title then
            return true, "html_login_form"
          end
        end
      end
      fpos = gt + 1
    else
      fpos = s + 5
    end
  end

  if login_title and (
    has_form
    or flat_lower:find("oauth", 1, true)
    or flat_lower:find("saml", 1, true)
    or flat_lower:find("openid", 1, true)
    or flat_lower:find("single sign-on", 1, true)
  ) then
    return true, "html_login_page"
  end

  return false, nil
end

local function looks_like_error_heading(text)
  if text == "" then
    return false
  end
  return text:find("%f[%d]404%f[%D]") ~= nil
    or text:find("not%s+found") ~= nil
    or text:find("does%s+not%s+exist") ~= nil
    or text:find("error%s+404") ~= nil
end

local function is_soft_404_html(flat_lower, title_text, h1_texts)
  if looks_like_error_heading(title_text) then
    return true
  end
  for i = 1, #h1_texts do
    if looks_like_error_heading(h1_texts[i]) then
      return true
    end
  end
  return flat_lower:find("404%s+not%s+found") ~= nil
    or flat_lower:find("error%s+404%f[%D]") ~= nil
    or flat_lower:find("page%s+not%s+found") ~= nil
    or flat_lower:find("file%s+not%s+found") ~= nil
    or flat_lower:find("cannot%s+get%s+/") ~= nil
    or flat_lower:find("was%s+not%s+found%s+on%s+this%s+server") ~= nil
    or flat_lower:find("resource%s+not%s+found") ~= nil
    or flat_lower:find("does%s+not%s+exist") ~= nil
end

-- Strict semantic version validator. Strips commit revisions/hashes after comma
-- or whitespace and rejects bare IPv4 quads, hostnames, paths, and identifiers.
local function parse_validated_version(raw)
  if type(raw) ~= "string" or raw == "" then
    return nil
  end
  local cleaned = collapse_ws(raw)
  local token = cleaned:match("^([^,%s;]+)")
  if not token or #token < 3 or #token > 32 then
    return nil
  end
  if token:find("..", 1, true) or token:match("[%.%-]$") then
    return nil
  end
  if token:match("^%d+%.%d+%.%d+$") or token:match("^%d+%.%d+$") then
    return token
  end
  local suffix = token:lower():match("^%d+%.%d+%.%d+(%-.+)$")
  if suffix and (suffix == "-snapshot" or suffix:match("^%-rc%-?%d+$") or suffix:match("^%-cdh%d+[u%.%d]*$")
      or suffix:match("^%-alpha%-?%d*$") or suffix:match("^%-beta%-?%d*$")
      or suffix:match("^%-hadoop%d+[%.%d]*$") or suffix:match("^%-hdp%d+[%.%d]*$")) then
    return token
  end
  return nil
end

local function parse_nonneg_number(raw)
  if type(raw) ~= "string" or raw == "" then
    return nil
  end
  local tok = trim_ws(raw)
  if #tok > 20 then
    return nil
  end
  if not (tok:match("^%d+$") or tok:match("^%d+%.%d+$")) then
    return nil
  end
  local n = tonumber(tok)
  if n == nil or n ~= n or n == math.huge or n == -math.huge or n < 0 then
    return nil
  end
  return n
end

local function parse_legacy_metrics(raw)
  if type(raw) ~= "string" or raw == "" then
    return nil, 0
  end
  local metrics = {}
  local matched = 0
  local count = 0
  local pos = 1
  local len = #raw
  while pos <= len and count < MAX_METRIC_TOKENS do
    local comma = find_plain(raw, ",", pos)
    local chunk_end = comma and (comma - 1) or len
    local chunk = trim_ws(raw:sub(pos, chunk_end))
    count = count + 1
    if chunk ~= "" then
      local k, v = chunk:match("^([A-Za-z][A-Za-z0-9_]*)%s*=%s*([%d%.]+)$")
      if k and v then
        local canonical = LEGACY_METRIC_KEYS[k:lower()]
        if canonical and metrics[canonical] == nil then
          local num = parse_nonneg_number(v)
          if num ~= nil then
            metrics[canonical] = num
            matched = matched + 1
          end
        end
      end
    end
    if not comma then
      break
    end
    pos = comma + 1
  end
  if matched < 3 then
    return nil, 0
  end
  return metrics, matched
end

local function extract_row_cells(row_lower, row_raw)
  local cells = {}
  local pos = 1
  local count = 0
  while pos <= #row_lower and count < MAX_CELLS_PER_ROW do
    local cs_th = find_plain(row_lower, "<th", pos)
    local cs_td = find_plain(row_lower, "<td", pos)
    local cs, tag_name
    if cs_th and (not cs_td or cs_th < cs_td) then
      cs, tag_name = cs_th, "th"
    elseif cs_td then
      cs, tag_name = cs_td, "td"
    else
      break
    end
    if is_tag_boundary(row_lower, cs + 3) then
      local gt = find_plain(row_lower, ">", cs + 3)
      if not gt or (gt - cs) > MAX_TAG_LEN then
        break
      end
      local ce = find_plain(row_lower, "</" .. tag_name .. ">", gt + 1)
      if not ce or (ce - gt) > 768 then
        break
      end
      count = count + 1
      cells[count] = {
        tag = tag_name,
        raw = strip_tags(row_raw:sub(gt + 1, ce - 1)),
        lower = strip_tags(row_lower:sub(gt + 1, ce - 1)),
      }
      pos = ce + 5
    else
      pos = cs + 3
    end
  end
  return cells
end

local function analyze_hbase_rs_html(head, flat_lower, flat_raw, title_text)
  local h1_els = extract_elements(flat_lower, flat_raw, "h1", 256, 4)
  local h1_texts = {}
  for i = 1, #h1_els do
    h1_texts[i] = strip_tags(h1_els[i].inner_lower)
  end

  local signals = {}
  local seen_signals = {}
  local rs_primary = 0
  local rs_specific = 0
  local hbase_explicit = 0
  local master_primary = 0
  local master_role_heading = false
  local master_specific = 0

  local function record(name, flags)
    if seen_signals[name] then
      return
    end
    seen_signals[name] = true
    signals[#signals + 1] = name
    if flags then
      if flags.rs_primary then rs_primary = rs_primary + 1 end
      if flags.rs_specific then rs_specific = rs_specific + 1 end
      if flags.hbase then hbase_explicit = hbase_explicit + 1 end
    end
  end

  local has_error_heading = looks_like_error_heading(title_text)
  for i = 1, #h1_texts do
    if looks_like_error_heading(h1_texts[i]) then
      has_error_heading = true
    end
  end

  local has_closing_html = find_plain(flat_lower, "</html>") ~= nil
    or find_plain(flat_lower, "</body>") ~= nil

  -- 1. Title role classification (RegionServer vs Master)
  if not has_error_heading and title_text ~= "" then
    local is_rs_t = title_text:find("hbase%s+region%s*server") ~= nil
      or title_text:find("^region%s*server%s*:") ~= nil
    local is_master_t = (not is_rs_t) and (
      title_text:find("hbase%s+master") ~= nil
      or title_text:find("^master%s*:") ~= nil
    )
    if is_rs_t then
      record("rs_title", {
        rs_primary = true,
        hbase = title_text:find("hbase", 1, true) ~= nil,
      })
    elseif is_master_t then
      master_primary = master_primary + 1
      master_role_heading = true
    end
  end

  -- 2. H1 heading role classification (RegionServer vs Master)
  if not has_error_heading then
    for i = 1, #h1_texts do
      local h1 = h1_texts[i]
      local is_rs_h = h1:find("^hbase%s+region%s*server%f[%W]") ~= nil
        or h1:find("^region%s*server%f[%W]") ~= nil
      local is_master_h = (not is_rs_h) and (
        h1:find("^hbase%s+master%f[%W]") ~= nil
        or h1:find("^master%s*:") ~= nil
        or h1:find("^master%s+") ~= nil
        or h1 == "master"
      )
      if is_rs_h then
        record("rs_heading", {
          rs_primary = true,
          hbase = h1:find("hbase", 1, true) ~= nil,
        })
        break
      elseif is_master_h then
        master_primary = master_primary + 1
        master_role_heading = true
        break
      end
    end
  end

  -- 3. Section headings (H2 / H3)
  local sections = {
    region_server_attributes = false,
    software_attributes = false,
    online_regions = false,
    regions = false,
    server_metrics = false,
    block_cache = false,
    replication_status = false,
    tasks = false,
  }
  local saw_legacy_shape = false
  local saw_modern_shape = false

  for _, tag_name in ipairs({ "h2", "h3" }) do
    local els = extract_elements(flat_lower, flat_raw, tag_name, 192, MAX_HEADINGS)
    for i = 1, #els do
      local text = strip_tags(els[i].inner_lower)
      if text == "region server attributes" or text == "regionserver attributes" then
        sections.region_server_attributes = true
        saw_legacy_shape = true
        record("section_rs_attributes", { rs_specific = true })
      elseif text == "software attributes" then
        sections.software_attributes = true
        saw_modern_shape = true
        record("section_software_attributes")
      elseif text == "online regions" then
        sections.online_regions = true
        saw_legacy_shape = true
        record("section_online_regions", { rs_specific = true })
      elseif text == "regions" then
        sections.regions = true
        saw_modern_shape = true
        record("section_regions")
      elseif text == "server metrics" then
        sections.server_metrics = true
        saw_modern_shape = true
        record("section_server_metrics", { rs_specific = true })
      elseif text == "block cache" then
        sections.block_cache = true
        saw_modern_shape = true
        record("section_block_cache")
      elseif text == "replication status" then
        sections.replication_status = true
        saw_modern_shape = true
        record("section_replication_status")
      elseif text == "tasks" then
        sections.tasks = true
        record("section_tasks")
      elseif MASTER_HEADINGS[text] then
        master_specific = master_specific + 1
      end
    end
  end

  -- 4. Static assets and navigation links (never store raw hrefs or paths)
  if flat_lower:find("/static/hbase.css", 1, true)
    or flat_lower:find("/static/css/hbase.css", 1, true)
    or flat_lower:find("/static/hbase_logo", 1, true) then
    record("hbase_static_asset", { hbase = true })
  end
  if flat_lower:find('alt="hbase logo"', 1, true) or flat_lower:find("alt='hbase logo'", 1, true) then
    record("hbase_logo_alt", { hbase = true })
  end

  local nav_hits = 0
  local nav_seen = {}
  local anchors = extract_elements(flat_lower, flat_raw, "a", 160, MAX_ANCHORS)
  for i = 1, #anchors do
    local href = extract_attr(anchors[i].open_tag, "href")
    if href and href ~= "" then
      local base = (href:match("^([^?#]+)") or ""):lower()
      if base == "/rs-status" or base == "rs-status" or base == "/regionserver.jsp" or base == "regionserver.jsp" then
        record("rs_brand_link", { rs_primary = true, rs_specific = true })
        saw_modern_shape = saw_modern_shape or (base == "/rs-status" or base == "rs-status")
      elseif base == "/master-status" or base == "master-status" or base == "/master.jsp" or base == "master.jsp" then
        master_primary = master_primary + 1
      elseif base == "/logs/" or base == "/logs" or base == "/stacks"
        or base == "/loglevel" or base == "/jmx" or base == "/dump" or base == "/conf" then
        if not nav_seen[base] then
          nav_seen[base] = true
          nav_hits = nav_hits + 1
        end
      end
      if href:match("^https?://hbase%.apache%.org") or href:match("^https?://wiki%.apache%.org/lucene%-hadoop/hbase") then
        record("hbase_branding_link", { hbase = true })
      end
    end
  end
  if nav_hits >= 2 then
    record("hbase_ui_nav_links")
  end

  -- 5. Tables: Attribute table (version/status schema) and modern Base Stats table
  local attrs = {
    hbase_compiled_present = false,
    zookeeper_quorum_present = false,
    rs_start_time_present = false,
    hbase_master_ref_present = false,
    coprocessors_present = false,
  }
  local hbase_version = nil
  local hadoop_version = nil
  local metrics = nil
  local metrics_format = nil

  local tpos = 1
  local tcount = 0
  while tpos <= #flat_lower and tcount < MAX_TABLES do
    local ts = find_plain(flat_lower, "<table", tpos)
    if not ts then
      break
    end
    if is_tag_boundary(flat_lower, ts + 6) then
      tcount = tcount + 1
      local tgt = find_plain(flat_lower, ">", ts + 6)
      if not tgt then
        break
      end
      local te = find_plain(flat_lower, "</table>", tgt + 1)
      local t_end = te and (te - 1) or #flat_lower
      local t_lower = flat_lower:sub(tgt + 1, t_end)
      local t_raw = flat_raw:sub(tgt + 1, t_end)

      local rpos = 1
      local rcount = 0
      local base_stats_col_map = nil
      local base_stats_col_hits = 0

      while rpos <= #t_lower and rcount < MAX_ROWS_PER_TABLE do
        local rs = find_plain(t_lower, "<tr", rpos)
        if not rs then
          break
        end
        if is_tag_boundary(t_lower, rs + 3) then
          local rgt = find_plain(t_lower, ">", rs + 3)
          if not rgt then
            break
          end
          local re = find_plain(t_lower, "</tr>", rgt + 1)
          if not re or (re - rgt) > 2048 then
            rpos = rgt + 1
          else
            rcount = rcount + 1
            local cells = extract_row_cells(t_lower:sub(rgt + 1, re - 1), t_raw:sub(rgt + 1, re - 1))
            if #cells >= 2 then
              local c1 = cells[1].lower
              local c2_raw = cells[2].raw
              local c2_lower = cells[2].lower

              -- Check Base Stats header row (modern HBase RS)
              if rcount == 1 then
                local col_map = {}
                local hits = 0
                for ci = 1, #cells do
                  local mapped = BASE_STATS_COLS[cells[ci].lower]
                  if mapped then
                    col_map[ci] = mapped
                    hits = hits + 1
                  end
                end
                if hits >= 2 then
                  base_stats_col_map = col_map
                  base_stats_col_hits = hits
                elseif c1 == "attribute name" and c2_lower == "value" then
                  record("attributes_table_schema")
                end
              elseif base_stats_col_map and rcount == 2 and metrics == nil then
                local parsed_bs = {}
                local valid_nums = 0
                for ci, metric_name in pairs(base_stats_col_map) do
                  if cells[ci] then
                    local num = parse_nonneg_number(cells[ci].raw)
                    if num ~= nil then
                      parsed_bs[metric_name] = num
                      valid_nums = valid_nums + 1
                    end
                  end
                end
                if valid_nums >= 2 and base_stats_col_hits >= 2 then
                  metrics = parsed_bs
                  metrics_format = "base_stats_table"
                  saw_modern_shape = true
                  record("rs_base_stats_table", { rs_specific = true })
                end
              end

              -- Attribute name/value rows (never copy hostnames, paths, users, or IDs)
              if c1 == "hbase version" then
                local v = parse_validated_version(c2_raw)
                if v then
                  hbase_version = v
                  record("hbase_version_row", { hbase = true })
                end
              elseif c1 == "hbase compiled" then
                if c2_raw ~= "" then
                  attrs.hbase_compiled_present = true
                  record("hbase_compiled_row", { hbase = true })
                end
              elseif c1 == "hadoop version" then
                local v = parse_validated_version(c2_raw)
                if v then
                  hadoop_version = v
                  record("hadoop_version_row")
                end
              elseif c1 == "metrics" and metrics == nil then
                local parsed_m, m_count = parse_legacy_metrics(c2_raw)
                if parsed_m and m_count >= 3 then
                  metrics = parsed_m
                  metrics_format = "legacy_kv"
                  saw_legacy_shape = true
                  record("rs_metrics_row", { rs_specific = true })
                end
              elseif c1 == "zookeeper quorum" or c1 == "quorum" then
                if c2_raw ~= "" then
                  attrs.zookeeper_quorum_present = true
                  record("zk_quorum_row", { hbase = true })
                end
              elseif c1 == "rs start time" or c1 == "regionserver start time" then
                if c2_raw ~= "" then
                  attrs.rs_start_time_present = true
                  record("rs_start_time_row", { rs_specific = true })
                end
              elseif c1 == "hbase master" then
                if c2_raw ~= "" then
                  attrs.hbase_master_ref_present = true
                  record("hbase_master_ref_row", { rs_specific = true, hbase = true })
                end
              elseif c1 == "coprocessors" then
                if c2_raw ~= "" then
                  attrs.coprocessors_present = true
                end
              elseif MASTER_ATTR_LABELS[c1] then
                master_specific = master_specific + 1
              end
            end
            rpos = re + 5
          end
        else
          rpos = rs + 3
        end
      end

      tpos = te and (te + 8) or (#flat_lower + 1)
    else
      tpos = ts + 6
    end
  end

  table.sort(signals)

  local is_hbase_master = (master_role_heading and hbase_explicit >= 1) or (
    (master_primary >= 1 and (master_specific >= 1 or hbase_explicit >= 1))
    or (master_specific >= 2 and hbase_explicit >= 1)
  ) and (master_primary + master_specific > rs_primary + rs_specific)
    and (not seen_signals["rs_title"])
    and (not seen_signals["rs_heading"])

  local corroborated = (not is_hbase_master)
    and (not has_error_heading)
    and (rs_specific >= 1)
    and (rs_primary >= 1 or rs_specific >= 2)
    and (hbase_explicit >= 1)
    and (#signals >= 3)

  local schema_format = "mixed"
  if saw_legacy_shape and not saw_modern_shape then
    schema_format = "legacy_jsp"
  elseif saw_modern_shape and not saw_legacy_shape then
    schema_format = "modern_jamon"
  end

  local soft_404 = (not corroborated) and (not is_hbase_master)
    and is_soft_404_html(flat_lower, title_text, h1_texts)

  return {
    corroborated = corroborated,
    is_hbase_master = is_hbase_master,
    soft_404 = soft_404,
    has_closing_html = has_closing_html,
    rs_primary = rs_primary,
    rs_specific = rs_specific,
    hbase_explicit = hbase_explicit,
    signals = signals,
    schema_format = schema_format,
    hbase_version = hbase_version,
    hadoop_version = hadoop_version,
    attrs = attrs,
    sections = sections,
    metrics = metrics,
    metrics_format = metrics_format,
  }
end

local function make_result(identity, outcome, confidence, summary, obs, reason_code, reason_detail)
  return {
    identity = identity,
    assessment = {
      verdict = "unknown",
      outcome = outcome,
      confidence = confidence,
      summary = summary,
      observations = obs,
    },
    reason = {
      code = reason_code,
      detail = reason_detail,
    },
  }
end

local function no_id(basis)
  return {
    confidence = "none",
    basis = basis,
  }
end

local MODULE_SPEC = {
  id = "hbase-region-info",
  name = "Apache HBase RegionServer HTTP Status Observer",
  transport = "tcp",
  capabilities = { "http.get" },
  tls_policy = "any",
  dispatch = {
    default_mode = "permissive",
    allowed_modes = { "disabled", "permissive", "identity-filtered" },
  },
  identity = {
    services = {
      "hbase-region",
      "hbase-regionserver",
      "http",
      "https",
      "http-alt",
      "https-alt",
      "ssl/http",
      "ssl/https",
      "http-proxy",
      "https-proxy",
      "www",
      "www-http",
    },
    products = {
      "apache hbase",
      "apache hadoop hbase",
      "hbase",
      "hbase-region",
      "apache hbase regionserver",
      "hbase regionserver",
      "jetty",
      "mort bay jetty",
      "eclipse jetty",
    },
    advisory_ports = { 60030, 16030 },
  },
  limits = {
    max_requests = 1,
    max_path_bytes = 64,
    max_read_bytes = 16384,
    max_string_bytes = 256,
    max_list_items = 24,
    max_signals = 24,
    max_findings = 1,
    max_references = 4,
    max_output_bytes = 4096,
  },
  validate_args = function(args)
    for k, _ in pairs(args) do
      if k ~= "dispatch_mode" and k ~= "skip_conflicting_product_at" then
        return false, "unsupported argument (request path is fixed to " .. FIXED_PATH .. ")"
      end
    end
    return true
  end,
  observe = function(ctx)
    local res = ctx.http_get(FIXED_PATH)
    if not res.ok then
      return make_result(
        no_id("No valid HTTP response was received from " .. FIXED_PATH .. "."),
        "unavailable",
        "none",
        "Single bounded HTTP GET to " .. FIXED_PATH .. " failed.",
        {
          request_path = FIXED_PATH,
          classification = "request_failed",
          error_code = res.error_code or "transport_error",
        },
        res.error_code or "request_failed",
        "No valid HTTP response was available."
      )
    end

    local status = res.status
    local media_type = normalized_media_type(res.header_first("content-type"))
    local auth_scheme = auth_scheme_only(res.header_first("www-authenticate"))
      or auth_scheme_only(res.header_first("proxy-authenticate"))

    local function base_obs(classification)
      local obs = {
        request_path = FIXED_PATH,
        http_status = status,
        classification = classification,
        body_bytes = res.body_bytes,
        body_truncated = res.body_truncated == true,
      }
      if media_type then
        obs.content_type = media_type
      end
      return obs
    end

    -- 1. Authentication challenges (401/407 or non-200 with auth challenge header)
    if status == 401 or status == 407 or (status ~= 200 and auth_scheme) then
      local obs = base_obs("auth_required")
      obs.access_denied = true
      obs.auth_challenge_present = auth_scheme ~= nil
      if auth_scheme then
        obs.auth_scheme = auth_scheme
      end
      return make_result(
        no_id("HTTP " .. tostring(status) .. " authentication challenge at " .. FIXED_PATH .. "."),
        "inconclusive",
        "none",
        "Access to " .. FIXED_PATH .. " required authentication (HTTP " .. tostring(status) .. "); no credentials were sent.",
        obs,
        "authentication_required",
        "Endpoint returned an HTTP authentication challenge without exposing public RegionServer status."
      )
    end

    -- 2. Access denied (403)
    if status == 403 then
      local obs = base_obs("access_denied")
      obs.access_denied = true
      return make_result(
        no_id("HTTP 403 denied access to " .. FIXED_PATH .. "."),
        "inconclusive",
        "none",
        "Access to " .. FIXED_PATH .. " was denied (HTTP 403).",
        obs,
        "access_denied",
        "HTTP 403 denied access to " .. FIXED_PATH .. "; RegionServer status could not be inspected."
      )
    end

    -- 3. Redirects (never followed; never echo Location header)
    if REDIRECT_STATUSES[status] then
      local has_loc = res.has_header("location")
      if is_login_redirect(res.header_first("location")) then
        local obs = base_obs("auth_required")
        obs.redirect_location_present = has_loc
        obs.login_redirect = true
        return make_result(
          no_id("HTTP " .. tostring(status) .. " redirected " .. FIXED_PATH .. " to a login path."),
          "inconclusive",
          "none",
          "Endpoint redirected " .. FIXED_PATH .. " (HTTP " .. tostring(status) .. ") to a login endpoint; redirect not followed.",
          obs,
          "login_redirect",
          "Single fixed-path observation does not follow redirects to login or SSO endpoints."
        )
      end
      local obs = base_obs("redirect")
      obs.redirect_location_present = has_loc
      return make_result(
        no_id("HTTP " .. tostring(status) .. " redirect on " .. FIXED_PATH .. " was not followed."),
        "inconclusive",
        "none",
        "Endpoint redirected " .. FIXED_PATH .. " (HTTP " .. tostring(status) .. "); redirect not followed.",
        obs,
        "redirect_not_followed",
        "Single fixed-path observation does not follow HTTP redirects."
      )
    end

    -- 4. Not found / method not allowed / gone
    if status == 404 or status == 405 or status == 410 then
      return make_result(
        no_id("HTTP " .. tostring(status) .. " on " .. FIXED_PATH .. " did not serve a RegionServer status page."),
        "not_matched",
        "high",
        "Endpoint returned HTTP " .. tostring(status) .. " for " .. FIXED_PATH .. "; HBase RegionServer status page not found.",
        base_obs("not_found"),
        "endpoint_not_found",
        "HTTP " .. tostring(status) .. " confirmed " .. FIXED_PATH .. " was not served directly."
      )
    end

    -- 5. Other non-200 status codes
    if status ~= 200 then
      return make_result(
        no_id("Unexpected HTTP " .. tostring(status) .. " on " .. FIXED_PATH .. "."),
        "inconclusive",
        "none",
        "Endpoint returned unexpected HTTP " .. tostring(status) .. " for " .. FIXED_PATH .. ".",
        base_obs("unexpected_status"),
        "unexpected_http_status",
        "HTTP 200 is required to corroborate the Apache HBase RegionServer status page."
      )
    end

    -- 6. HTTP 200 with auth challenge header
    if auth_scheme then
      local obs = base_obs("auth_required")
      obs.access_denied = true
      obs.auth_challenge_present = true
      obs.auth_scheme = auth_scheme
      return make_result(
        no_id("HTTP 200 on " .. FIXED_PATH .. " included an authentication challenge header."),
        "inconclusive",
        "none",
        "HTTP 200 response at " .. FIXED_PATH .. " included an authentication challenge header.",
        obs,
        "authentication_required",
        "Authentication challenge header prevented unauthenticated RegionServer corroboration."
      )
    end

    local head = res.body_slice or ""
    if #head == 0 or trim_ws(head) == "" then
      return make_result(
        no_id("HTTP 200 on " .. FIXED_PATH .. " returned an empty body."),
        "inconclusive",
        "none",
        "HTTP 200 response for " .. FIXED_PATH .. " was empty.",
        base_obs("empty_response"),
        "empty_response_body",
        "Empty HTTP 200 body contained no HTML status schema to evaluate."
      )
    end

    if is_binary_body(head) then
      return make_result(
        no_id("HTTP 200 on " .. FIXED_PATH .. " returned binary data rather than HTML."),
        "not_matched",
        "high",
        "Binary HTTP 200 response at " .. FIXED_PATH .. " did not match HBase RegionServer HTML status schema.",
        base_obs("non_text_body"),
        "non_text_body",
        "Binary HTTP 200 payload is not an Apache HBase RegionServer HTML status page."
      )
    end

    if media_type ~= nil and media_type ~= "text/html" and media_type ~= "application/xhtml+xml" then
      return make_result(
        no_id("HTTP 200 on " .. FIXED_PATH .. " returned non-HTML Content-Type."),
        "not_matched",
        "high",
        "Non-HTML HTTP 200 response at " .. FIXED_PATH .. " did not match HBase RegionServer HTML status schema.",
        base_obs("non_html_content_type"),
        "non_html_content_type",
        "Apache HBase RegionServer /rs-status serves HTML rather than " .. media_type .. "."
      )
    end

    local flat_raw = head:gsub("[%c]+", " ")
    local flat_lower = flat_raw:lower()
    local title_els = extract_elements(flat_lower, flat_raw, "title", 256, 2)
    local title_text = title_els[1] and strip_tags(title_els[1].inner_lower) or ""

    -- 7. HTML login wall check
    local is_login, login_kind = detect_html_login_wall(flat_lower, title_text)
    if is_login then
      local obs = base_obs("auth_required")
      obs.login_form_present = true
      return make_result(
        no_id("HTTP 200 on " .. FIXED_PATH .. " presented an HTML login page."),
        "inconclusive",
        "none",
        "Endpoint returned a login wall at " .. FIXED_PATH .. " instead of a public RegionServer status page.",
        obs,
        "login_page_detected",
        "HTTP 200 response matched an HTML login wall (" .. tostring(login_kind) .. ")."
      )
    end

    local analysis = analyze_hbase_rs_html(head, flat_lower, flat_raw, title_text)

    -- 8. Explicit HBase Master disambiguation (negative)
    if analysis.is_hbase_master then
      local obs = base_obs("hbase_master")
      obs.complete_status_page = (res.body_truncated ~= true) and analysis.has_closing_html
      return make_result(
        no_id("HTTP 200 on " .. FIXED_PATH .. " matched Apache HBase Master rather than RegionServer."),
        "not_matched",
        "high",
        "Endpoint served an Apache HBase Master status schema at " .. FIXED_PATH .. ", not a RegionServer.",
        obs,
        "hbase_master_detected",
        "HBase Master role markers (Master title/heading/sections/attributes) exclude RegionServer identity."
      )
    end

    -- 9. Truncated bounded slice (distinct from denied/negative)
    if res.body_truncated == true then
      local obs = base_obs("truncated_response")
      obs.complete_status_page = false
      obs.matched_signal_count = #analysis.signals
      if #analysis.signals > 0 then
        obs.matched_signals = analysis.signals
      end
      if analysis.corroborated then
        if analysis.hbase_version then
          obs.hbase_version = analysis.hbase_version
        end
        return make_result(
          {
            service = "hbase-region",
            product = "Apache HBase",
            version = analysis.hbase_version,
            confidence = "low",
            signals = analysis.signals,
            basis = "Corroborating HBase RegionServer markers seen in bounded prefix before truncation.",
          },
          "inconclusive",
          "low",
          "HBase RegionServer status page at " .. FIXED_PATH .. " was truncated at " .. tostring(ctx.limits.max_read_bytes) .. " bytes; summary is incomplete.",
          obs,
          "response_truncated",
          "Response exceeded bounded read limit before the full RegionServer status document could be parsed."
        )
      end
      return make_result(
        no_id("Truncated HTTP 200 response on " .. FIXED_PATH .. " lacked corroborating HBase RegionServer schema."),
        "inconclusive",
        "none",
        "HTTP 200 response at " .. FIXED_PATH .. " was truncated at " .. tostring(ctx.limits.max_read_bytes) .. " bytes before corroboration.",
        obs,
        "response_truncated",
        "Bounded HTTP body slice was truncated before corroborating RegionServer markers were observed."
      )
    end

    -- 10. Soft 404 on HTTP 200
    if analysis.soft_404 then
      return make_result(
        no_id("HTTP 200 on " .. FIXED_PATH .. " matched soft-404 indicators."),
        "not_matched",
        "high",
        "HTTP 200 response at " .. FIXED_PATH .. " matched soft-404 indicators and is not an HBase RegionServer.",
        base_obs("soft_404"),
        "soft_404",
        "Soft-404 HTML response did not match Apache HBase RegionServer status schema."
      )
    end

    -- 11. Partial / unclosed HTML response
    if not analysis.has_closing_html then
      local obs = base_obs("partial_response")
      obs.complete_status_page = false
      obs.partial_response = true
      obs.matched_signal_count = #analysis.signals
      if #analysis.signals > 0 then
        obs.matched_signals = analysis.signals
      end
      if analysis.corroborated then
        if analysis.hbase_version then
          obs.hbase_version = analysis.hbase_version
        end
        return make_result(
          {
            service = "hbase-region",
            product = "Apache HBase",
            version = analysis.hbase_version,
            confidence = "low",
            signals = analysis.signals,
            basis = "Corroborating HBase RegionServer markers seen in an unclosed partial HTML response.",
          },
          "inconclusive",
          "low",
          "HBase RegionServer status response at " .. FIXED_PATH .. " ended before closing HTML tags; summary is incomplete.",
          obs,
          "partial_response",
          "HTML document ended before </body> or </html>; RegionServer status schema may be incomplete."
        )
      end
      return make_result(
        no_id("Unclosed partial HTTP 200 response on " .. FIXED_PATH .. " lacked corroborating RegionServer schema."),
        "inconclusive",
        "none",
        "Partial HTTP 200 response at " .. FIXED_PATH .. " lacked corroborating HBase RegionServer schema.",
        obs,
        "partial_response",
        "Response ended before closing HTML tags without corroborating RegionServer markers."
      )
    end

    -- 12. Ambiguous / uncorroborated complete HTML
    if not analysis.corroborated then
      if analysis.rs_primary > 0 or analysis.rs_specific > 0 or analysis.hbase_explicit > 0 then
        local obs = base_obs("ambiguous_response")
        obs.complete_status_page = true
        obs.matched_signal_count = #analysis.signals
        if #analysis.signals > 0 then
          obs.matched_signals = analysis.signals
        end
        return make_result(
          no_id("HTTP 200 HTML at " .. FIXED_PATH .. " contained partial markers without full RegionServer corroboration."),
          "inconclusive",
          "none",
          "HTTP 200 response at " .. FIXED_PATH .. " contained insufficient markers to corroborate an HBase RegionServer.",
          obs,
          "insufficient_corroboration",
          "Single or uncorroborated heading/attribute markers are inconclusive without RegionServer status schema."
        )
      end
      local obs = base_obs("not_hbase_regionserver")
      obs.complete_status_page = true
      return make_result(
        no_id("HTTP 200 HTML at " .. FIXED_PATH .. " did not match Apache HBase RegionServer status schema."),
        "not_matched",
        "high",
        "HTTP 200 response at " .. FIXED_PATH .. " is not an Apache HBase RegionServer status page.",
        obs,
        "not_hbase_regionserver",
        "Generic HTML response lacked Apache HBase RegionServer identity and status schema markers."
      )
    end

    -- 13. Corroborated Apache HBase RegionServer status observation
    local obs = base_obs("hbase_regionserver_status")
    obs.complete_status_page = true
    obs.schema_format = analysis.schema_format
    obs.matched_signal_count = #analysis.signals
    obs.matched_signals = analysis.signals
    if analysis.hbase_version then
      obs.hbase_version = analysis.hbase_version
    end
    if analysis.hadoop_version then
      obs.hadoop_version = analysis.hadoop_version
    end
    obs.attributes = analysis.attrs
    obs.sections = analysis.sections
    if analysis.metrics and analysis.metrics_format then
      obs.metrics_format = analysis.metrics_format
      obs.metrics = analysis.metrics
    end

    local conf = (#analysis.signals >= 4 or (analysis.hbase_version ~= nil and analysis.metrics ~= nil))
      and "high" or "medium"
    local summary = "Corroborated Apache HBase RegionServer status page at " .. FIXED_PATH
    if analysis.hbase_version then
      summary = summary .. " (HBase " .. analysis.hbase_version .. ")"
    end
    summary = summary .. ". Observation only; vulnerability verdict is unknown."

    return make_result(
      {
        service = "hbase-region",
        product = "Apache HBase",
        version = analysis.hbase_version,
        confidence = conf,
        signals = analysis.signals,
        basis = "Corroborated Apache HBase RegionServer /rs-status HTML identity and status schema.",
      },
      "observed",
      conf,
      summary,
      obs,
      "observation_only",
      "Read-only public status observation; no vulnerability or policy finding is inferred."
    )
  end,
}

return ObservationCore.compose(MODULE_SPEC)
