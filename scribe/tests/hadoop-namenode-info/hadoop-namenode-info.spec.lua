-- Native Sirius observation spec for Apache Hadoop NameNode HTTP status page
-- (zero-auth replacement for retained/nse/hadoop-namenode-info.nse).
--
-- Composed with scribe/authoring/compose.py against observation_template.lua.
-- Makes one fixed-path, credential-free, read-only GET request to
-- /dfshealth.jsp on the caller-supplied endpoint. Reports only corroborated
-- NameNode product/version and aggregate health fields without fetching
-- /dfsnodelist.jsp, following redirects/links, adding targets, or exposing
-- peer/node lists, private topology, names, paths, users, secrets, or raw
-- response bodies. Inventory observation only: always verdict = "unknown".

local FIXED_PATH = "/dfshealth.jsp"
local MAX_READ_BYTES = 16384
local MAX_TAG_SCAN_BYTES = 512
local MAX_INPUTS = 64
local MAX_FORMS = 16
local MAX_ANCHORS = 128
local MAX_ROWS = 128
local MAX_ROW_SLICE = 1024

local REDIRECT_STATUSES = { [301] = true, [302] = true, [303] = true, [307] = true, [308] = true }

local VALID_SIZE_UNITS = {
  b = "B", kb = "KB", mb = "MB", gb = "GB", tb = "TB", pb = "PB", eb = "EB",
  kib = "KiB", mib = "MiB", gib = "GiB", tib = "TiB", pib = "PiB", eib = "EiB",
}

local STORAGE_SIZE_LABELS = {
  ["configured capacity"] = "configured_capacity",
  ["dfs used"] = "dfs_used",
  ["non dfs used"] = "non_dfs_used",
  ["dfs remaining"] = "dfs_remaining",
}

local STORAGE_PERCENT_LABELS = {
  ["dfs used%"] = "dfs_used_percent",
  ["dfs remaining%"] = "dfs_remaining_percent",
}

local NODE_COUNT_LABELS = {
  ["live nodes"] = { field = "live_nodes", decomm = true },
  ["dead nodes"] = { field = "dead_nodes", decomm = true },
  ["decommissioning nodes"] = { field = "decommissioning_nodes", decomm = false },
}

local function trim(s)
  return type(s) == "string" and (s:match("^%s*(.-)%s*$") or "") or ""
end

local function collapse_ws(s)
  return type(s) == "string" and trim(s:gsub("[%c%s]+", " ")) or ""
end

local function strip_tags(s)
  if type(s) ~= "string" then return "" end
  if #s > 512 then s = s:sub(1, 512) end
  return collapse_ws(s:gsub("<[^>]*>", " "))
end

-- Work around pinned golua string.find(..., init, true) returning init-relative
-- offsets when init > 1 while remaining identical under standard Lua 5.4.
local function find_plain(s, needle, init)
  init = init or 1
  if init <= 1 then return s:find(needle, 1, true) end
  if init > #s then return nil end
  local rel_s, rel_e = s:sub(init):find(needle, 1, true)
  if not rel_s then return nil end
  return init + rel_s - 1, init + rel_e - 1
end

local function is_tag_boundary(s, idx)
  local ch = s:sub(idx, idx)
  return ch ~= "" and ch:match("[%s/>]") ~= nil
end

local function find_next_tag(s, prefix, init)
  local pos, iters = init, 0
  while pos <= #s and iters < 64 do
    iters = iters + 1
    local idx = find_plain(s, prefix, pos)
    if not idx then return nil end
    if is_tag_boundary(s, idx + #prefix) then return idx end
    pos = idx + #prefix
  end
  return nil
end

local function min_present(...)
  local best = nil
  for i = 1, select("#", ...) do
    local v = select(i, ...)
    if v and (best == nil or v < best) then best = v end
  end
  return best
end

local function extract_attr(tag, attr_name)
  local lower, pos, iters = tag:lower(), 1, 0
  while pos <= #lower and iters < 32 do
    iters = iters + 1
    local s, e = find_plain(lower, attr_name, pos)
    if not s then return nil end
    local prev = s > 1 and lower:sub(s - 1, s - 1) or " "
    if prev:match("[%s<]") then
      local eq = lower:match("^%s*=%s*()", e + 1)
      if eq then
        local q = tag:sub(eq, eq)
        if q == '"' or q == "'" then
          local close = find_plain(tag, q, eq + 1)
          return close and tag:sub(eq + 1, close - 1) or nil
        end
        return tag:match("^([^%s>\"']+)", eq)
      end
    end
    pos = e + 1
  end
  return nil
end

local function normalized_media_type(raw)
  if type(raw) ~= "string" or raw == "" then return nil end
  local before_semi = raw:match("^([^;]+)")
  local media = before_semi and trim(before_semi):lower() or ""
  return media:match("^[a-z0-9][a-z0-9%+%.%-]*/[a-z0-9][a-z0-9%+%.%-]*$") and media or nil
end

local function auth_scheme_only(raw)
  if type(raw) ~= "string" or raw == "" then return nil end
  local scheme = trim(raw):match("^([a-zA-Z][a-zA-Z0-9%-_]*)")
  return scheme and scheme:lower() or "present"
end

local function is_binary_body(body)
  local head = body:sub(1, 1024)
  if head:find("\0", 1, true) then return true end
  local control = 0
  for i = 1, #head do
    local b = head:byte(i)
    if b < 9 or (b > 13 and b < 32) or b == 127 then control = control + 1 end
  end
  return #head > 0 and (control * 10 > #head)
end

local function extract_tag_inners(flat_lower, tag_name, max_span, max_matches)
  local open_prefix, close_tag = "<" .. tag_name, "</" .. tag_name .. ">"
  local results, pos, attempts, iters = {}, 1, 0, 0
  local limit_attempts = math.max(max_matches * 4, 16)
  while iters < 256 and attempts < limit_attempts and #results < max_matches do
    iters = iters + 1
    local start_pos = find_plain(flat_lower, open_prefix, pos)
    if not start_pos then break end
    local after_idx = start_pos + #open_prefix
    if is_tag_boundary(flat_lower, after_idx) then
      attempts = attempts + 1
      local gt_pos = find_plain(flat_lower, ">", after_idx)
      if not gt_pos or (gt_pos - start_pos) > MAX_TAG_SCAN_BYTES then
        pos = after_idx
      else
        local close_pos = find_plain(flat_lower, close_tag, gt_pos + 1)
        if close_pos and (close_pos - gt_pos) <= max_span then
          results[#results + 1] = flat_lower:sub(gt_pos + 1, close_pos - 1)
          pos = close_pos + #close_tag
        else
          pos = gt_pos + 1
        end
      end
    else
      pos = after_idx
    end
  end
  return results
end

local function looks_like_error_heading(text)
  return text ~= "" and (
    text:find("%f[%d]404%f[%D]") ~= nil
    or text:find("not%s+found") ~= nil
    or text:find("does%s+not%s+exist") ~= nil
    or text:find("error%s+404") ~= nil
  )
end

local function is_soft_404_html(flat_lower, titles, h1s)
  for _, list in ipairs({ titles, h1s }) do
    for _, raw in ipairs(list) do
      if looks_like_error_heading(strip_tags(raw)) then return true end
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

local function detect_login_wall(flat_lower, titles)
  local pos, input_count, iters = 1, 0, 0
  while pos <= #flat_lower and input_count < MAX_INPUTS and iters < 256 do
    iters = iters + 1
    local s = find_plain(flat_lower, "<input", pos)
    if not s then break end
    if is_tag_boundary(flat_lower, s + 6) then
      input_count = input_count + 1
      local gt = find_plain(flat_lower, ">", s + 6)
      if not gt then break end
      if gt - s <= MAX_TAG_SCAN_BYTES and (extract_attr(flat_lower:sub(s, gt), "type") or ""):lower() == "password" then
        return true, "html_login_form"
      end
      pos = gt + 1
    else
      pos = s + 6
    end
  end

  local title = titles[1] and strip_tags(titles[1]) or ""
  local login_title = title:find("sign%s*in") ~= nil
    or title:find("log%s*in") ~= nil
    or title:find("single%s+sign%-on") ~= nil
    or title:find("authentication%s+required") ~= nil

  local form_count
  pos, form_count, iters = 1, 0, 0
  while pos <= #flat_lower and form_count < MAX_FORMS and iters < 128 do
    iters = iters + 1
    local s = find_plain(flat_lower, "<form", pos)
    if not s then break end
    if is_tag_boundary(flat_lower, s + 5) then
      form_count = form_count + 1
      local gt = find_plain(flat_lower, ">", s + 5)
      if not gt then break end
      if gt - s <= MAX_TAG_SCAN_BYTES then
        local tag = flat_lower:sub(s, gt)
        if (tag:find("login") or tag:find("signin") or tag:find("sign%-in") or tag:find("auth") or tag:find("sso"))
          and (input_count > 0 or login_title) then
          return true, "html_login_form"
        end
      end
      pos = gt + 1
    else
      pos = s + 5
    end
  end

  if login_title and (
    form_count > 0
    or flat_lower:find("oauth", 1, true)
    or flat_lower:find("saml", 1, true)
    or flat_lower:find("openid", 1, true)
    or flat_lower:find("single sign-on", 1, true)
  ) then
    return true, "html_login_page"
  end
  return false, nil
end

local function parse_timestamp_field(raw)
  local s = collapse_ws(raw)
  if #s < 4 or #s > 64 or not s:find("%d") then return nil end
  if s:find("://", 1, true) or s:find("@", 1, true) then return nil end
  return s:match("^[A-Za-z0-9%s:%-%+,%.]+$") and s or nil
end

local function parse_version_field(raw)
  if type(raw) ~= "string" or raw == "" then return nil, nil end
  local comma = raw:find(",", 1, true)
  local ver_raw = trim(comma and raw:sub(1, comma - 1) or raw)
  local rev_raw = comma and trim(raw:sub(comma + 1)) or ""
  if #ver_raw < 1 or #ver_raw > 64 or not ver_raw:match("^[0-9][A-Za-z0-9%.%_%+%-]*$") then
    return nil, nil
  end
  local revision = nil
  if rev_raw ~= "" then
    local tok = rev_raw:match("^([A-Za-z0-9][A-Za-z0-9%_%-]*)")
    if tok and #tok >= 2 and #tok <= 64 and tok:lower() ~= "unknown" then
      revision = tok
    end
  end
  return ver_raw, revision
end

-- Extract only compile timestamp from Hadoop's Compiled field, strictly
-- omitting builder usernames ("by <user>"), branch names ("from <branch>"),
-- and build hosts ("on <host>").
local function parse_compiled_field(raw)
  if type(raw) ~= "string" or raw == "" then return nil, false end
  local lower, cut_idx = raw:lower(), nil
  for _, pat in ipairs({ "%s+by%s+", "%s+from%s+", "%s+on%s+" }) do
    local idx = lower:find(pat)
    if idx and (cut_idx == nil or idx < cut_idx) then cut_idx = idx end
  end
  local date_part = trim(cut_idx and raw:sub(1, cut_idx - 1) or raw)
  return parse_timestamp_field(date_part), cut_idx ~= nil
end

local function parse_upgrades_field(raw)
  local lower = collapse_ws(raw):lower()
  if lower == "" then return nil end
  if lower:find("no upgrades in progress", 1, true) or lower:find("no upgrade in progress", 1, true) then
    return "none"
  end
  if lower:find("upgrade", 1, true) then
    if lower:find("in progress", 1, true) or lower:find("not finalized", 1, true) or lower:find("pending", 1, true) then
      return "in_progress"
    end
    if lower:find("completed", 1, true) or lower:find("finalized", 1, true) then
      return "completed"
    end
  end
  return nil
end

local function parse_capacity_size(raw)
  local s = collapse_ws(raw)
  if #s < 2 or #s > 32 then return nil end
  local num, unit = s:match("^([0-9]+%.?[0-9]*)%s*([A-Za-z]+)$")
  if not num or not unit or num:sub(-1) == "." then return nil end
  local canon = VALID_SIZE_UNITS[unit:lower()]
  local n = canon and tonumber(num)
  return (n and n >= 0) and (num .. " " .. canon) or nil
end

local function parse_percent(raw)
  local num = collapse_ws(raw):match("^([0-9]+%.?[0-9]*)%s*%%$")
  if not num or num:sub(-1) == "." then return nil end
  local n = tonumber(num)
  return (n and n >= 0 and n <= 100) and n or nil
end

local function parse_nonneg_int(raw, allow_decommissioned)
  local s = collapse_ws(raw)
  local digits = s:match("^(%d+)$")
  if not digits and allow_decommissioned then
    digits = s:lower():match("^(%d+)%s*%(decommissioned:%s*%d+%)$")
  end
  if not digits or #digits > 12 then return nil end
  local n = tonumber(digits)
  return (n and math.type(n) == "integer" and n >= 0) and n or nil
end

-- Extract label/value cell pairs from classic Hadoop JSP tables (handles both
-- unclosed <td>/<tr> and closed </td>/</tr> tags, plus 2-col and 3-col ':' layouts).
local function extract_table_pairs(flat_body, flat_lower, body_truncated)
  local pairs_out = {}
  if #flat_body ~= #flat_lower then return pairs_out end
  local pos, rows, iters = 1, 0, 0
  while pos <= #flat_lower and rows < MAX_ROWS and iters < 512 do
    iters = iters + 1
    local tr_s = find_next_tag(flat_lower, "<tr", pos)
    if not tr_s then break end
    local tr_gt = find_plain(flat_lower, ">", tr_s + 3)
    if not tr_gt then break end
    if tr_gt - tr_s > MAX_TAG_SCAN_BYTES then
      pos = tr_s + 3
    else
      rows = rows + 1
      local close_tr = find_plain(flat_lower, "</tr>", tr_gt + 1)
      local next_tr = find_next_tag(flat_lower, "<tr", tr_gt + 1)
      local close_tbl = find_plain(flat_lower, "</table>", tr_gt + 1)
      local row_end = min_present(close_tr, next_tr, close_tbl)
      if not row_end then
        if body_truncated then break end
        row_end = #flat_lower + 1
      end

      local slice_end = math.min(row_end - 1, tr_gt + MAX_ROW_SLICE)
      if slice_end > tr_gt then
        local row_l = flat_lower:sub(tr_gt + 1, slice_end)
        local row_r = flat_body:sub(tr_gt + 1, slice_end)
        local cells, cpos, citers = {}, 1, 0
        while cpos <= #row_l and #cells < 4 and citers < 16 do
          citers = citers + 1
          local cs = min_present(find_next_tag(row_l, "<td", cpos), find_next_tag(row_l, "<th", cpos))
          if not cs then break end
          local cgt = find_plain(row_l, ">", cs + 3)
          if not cgt or cgt - cs > MAX_TAG_SCAN_BYTES then break end
          local close_td = find_plain(row_l, "</td>", cgt + 1)
          local close_th = find_plain(row_l, "</th>", cgt + 1)
          local cend = min_present(
            close_td, close_th,
            find_next_tag(row_l, "<td", cgt + 1),
            find_next_tag(row_l, "<th", cgt + 1)
          ) or (#row_l + 1)
          cells[#cells + 1] = strip_tags(row_r:sub(cgt + 1, cend - 1))
          cpos = (cend == close_td or cend == close_th) and (cend + 5) or cend
        end

        if #cells >= 2 and cells[1] ~= "" then
          local label = trim(cells[1]:lower():gsub(":%s*$", ""))
          local val = (#cells >= 3 and cells[2] == ":") and cells[3] or (cells[2] ~= ":" and cells[2] or nil)
          if label ~= "" and val and val ~= "" then
            pairs_out[#pairs_out + 1] = { label = label, value = val }
          end
        end
      end

      pos = (row_end == close_tr) and (close_tr + 5)
        or (row_end == close_tbl) and (close_tbl + 8)
        or row_end
    end
  end
  return pairs_out
end

local function analyze_namenode_html(head, body_truncated)
  local flat_body = head:gsub("[%c]+", " ")
  local flat_lower = flat_body:lower()
  local signals, seen = {}, {}
  local primary_count, hdfs_specific_count, corroborating_count = 0, 0, 0

  local function record(name, category)
    if seen[name] then return end
    seen[name] = true
    signals[#signals + 1] = name
    if category == "primary" then
      primary_count = primary_count + 1
    elseif category == "hdfs" then
      hdfs_specific_count = hdfs_specific_count + 1
      corroborating_count = corroborating_count + 1
    else
      corroborating_count = corroborating_count + 1
    end
  end

  local has_closing_html = find_plain(flat_lower, "</html>") ~= nil or find_plain(flat_lower, "</body>") ~= nil
  local titles = extract_tag_inners(flat_lower, "title", 256, 2)
  local h1s = extract_tag_inners(flat_lower, "h1", 512, 4)

  local login_wall, login_reason = detect_login_wall(flat_lower, titles)
  if login_wall then
    return {
      login_wall = true, login_reason = login_reason, has_closing_html = has_closing_html,
      signals = {}, primary_count = 0, corroborating_count = 0, matched = false, soft_404 = false,
    }
  end

  for _, raw in ipairs(titles) do
    local text = strip_tags(raw)
    if not looks_like_error_heading(text) and text:find("hadoop", 1, true) and text:find("name%s*node%f[%W]") then
      record("namenode_title", "primary")
      break
    end
  end

  local ha_state = nil
  for _, raw in ipairs(h1s) do
    local text = strip_tags(raw)
    if not looks_like_error_heading(text) and text:find("name%s*node%f[%W]") then
      record("namenode_heading", "primary")
      if text:find("%(%s*active%s*%)") then ha_state = "active"
      elseif text:find("%(%s*standby%s*%)") then ha_state = "standby" end
      break
    end
  end

  local local_logs_heading = false
  for _, tag_name in ipairs({ "h2", "h3" }) do
    for _, raw in ipairs(extract_tag_inners(flat_lower, tag_name, 256, 16)) do
      local text = strip_tags(raw)
      if text == "cluster summary" then record("cluster_summary_heading", "hdfs")
      elseif text == "local logs" then local_logs_heading = true end
    end
  end

  -- Anchors: boolean signals only; never capture or output hrefs/paths.
  local pos, anchor_count, iters = 1, 0, 0
  while pos <= #flat_lower and anchor_count < MAX_ANCHORS and iters < 512 do
    iters = iters + 1
    local s = find_plain(flat_lower, "<a", pos)
    if not s then break end
    if flat_lower:sub(s + 2, s + 2):match("%s") then
      anchor_count = anchor_count + 1
      local gt = find_plain(flat_lower, ">", s + 3)
      if not gt then break end
      local close = find_plain(flat_lower, "</a>", gt + 1)
      if close and gt - s <= MAX_TAG_SCAN_BYTES and close - gt <= 256 then
        local href = trim(extract_attr(flat_lower:sub(s, gt), "href") or "")
        local href_base = href:match("^([^?#]+)") or ""
        local text = strip_tags(flat_lower:sub(gt + 1, close - 1))
        if href_base == "nn_browsedfscontent.jsp" or href_base:sub(-24) == "/nn_browsedfscontent.jsp"
          or text == "browse the filesystem" or text == "browse filesystem" then
          record("browse_filesystem_link", "hdfs")
        end
        if text == "namenode logs" or (local_logs_heading and (text == "log" or text == "logs")) then
          record("namenode_logs_link", "hdfs")
        end
        if text:find("hadoop", 1, true) then
          local rest = href:match("^https?://hadoop%.apache%.org(.*)$")
          if rest and (rest == "" or rest:sub(1, 1):match("[/%?#]")) then
            record("hadoop_branding", "support")
          end
        end
        pos = close + 4
      else
        pos = gt + 1
      end
    else
      pos = s + 2
    end
  end
  if flat_lower:find("/static/hadoop-logo", 1, true) then record("hadoop_branding", "support") end

  local started, version, revision, compiled_date, upgrade_status = nil, nil, nil, nil, nil
  local compiled_builder_omitted = false
  local storage, health = {}, {}
  local storage_core_count, node_count_fields = 0, 0

  for _, row in ipairs(extract_table_pairs(flat_body, flat_lower, body_truncated)) do
    local k, v = row.label, row.value
    local sz_key = STORAGE_SIZE_LABELS[k]
    local pct_key = STORAGE_PERCENT_LABELS[k]
    local nc_spec = NODE_COUNT_LABELS[k]
    if k == "started" and not started then
      started = parse_timestamp_field(v)
      if started then record("started_field", "meta") end
    elseif k == "version" and not version then
      version, revision = parse_version_field(v)
      if version then record("version_field", "meta") end
    elseif k == "compiled" and not compiled_date then
      compiled_date, compiled_builder_omitted = parse_compiled_field(v)
      if compiled_date then record("compiled_field", "meta") end
    elseif k == "upgrades" and not upgrade_status then
      upgrade_status = parse_upgrades_field(v)
      if upgrade_status then record("upgrades_field", "hdfs") end
    elseif sz_key and not storage[sz_key] then
      storage[sz_key] = parse_capacity_size(v)
      if storage[sz_key] then storage_core_count = storage_core_count + 1 end
    elseif pct_key and storage[pct_key] == nil then
      storage[pct_key] = parse_percent(v)
    elseif nc_spec and health[nc_spec.field] == nil then
      health[nc_spec.field] = parse_nonneg_int(v, nc_spec.decomm)
      if health[nc_spec.field] ~= nil then node_count_fields = node_count_fields + 1 end
    elseif (k == "number of under-replicated blocks" or k == "under-replicated blocks")
      and health.under_replicated_blocks == nil then
      health.under_replicated_blocks = parse_nonneg_int(v, false)
    end
  end

  if storage_core_count >= 2 then record("dfs_capacity_metrics", "hdfs") end
  if node_count_fields >= 1 then record("dfs_node_counts", "hdfs") end

  local files_s, blocks_s = flat_lower:match("(%d+)%s+files%s+and%s+directories,%s*(%d+)%s+blocks%s*=%s*%d+%s+total")
  if files_s and blocks_s then
    local f_n, b_n = parse_nonneg_int(files_s, false), parse_nonneg_int(blocks_s, false)
    if f_n ~= nil and b_n ~= nil then
      health.files_and_directories = f_n
      health.blocks = b_n
      record("dfs_summary_counts", "hdfs")
    end
  end

  local safe_mode_on = nil
  if flat_lower:find("safe mode is on", 1, true) then safe_mode_on = true
  elseif flat_lower:find("safe mode is off", 1, true) then safe_mode_on = false end

  table.sort(signals)
  local matched = (primary_count >= 1) and (hdfs_specific_count >= 1) and (corroborating_count >= 2)
  return {
    login_wall = false,
    has_closing_html = has_closing_html,
    matched = matched,
    soft_404 = (not matched) and is_soft_404_html(flat_lower, titles, h1s),
    primary_count = primary_count,
    signals = signals,
    started = started,
    version = version,
    revision = revision,
    compiled_date = compiled_date,
    compiled_builder_omitted = compiled_builder_omitted,
    upgrade_status = upgrade_status,
    ha_state = ha_state,
    safe_mode_on = safe_mode_on,
    storage = next(storage) ~= nil and storage or nil,
    health = next(health) ~= nil and health or nil,
  }
end

local function no_id_result(outcome, conf, code, basis, summary, detail, obs)
  return {
    identity = { confidence = "none", basis = basis },
    assessment = { verdict = "unknown", outcome = outcome, confidence = conf, summary = summary, observations = obs },
    reason = { code = code, detail = detail },
  }
end

local MODULE_SPEC = {
  id = "hadoop-namenode-info",
  name = "Apache Hadoop NameNode HTTP Status Observer",
  transport = "tcp",
  capabilities = { "http.get" },
  tls_policy = "any",
  dispatch = {
    default_mode = "permissive",
    allowed_modes = { "disabled", "permissive", "identity-filtered" },
  },
  identity = {
    services = {
      "hadoop-namenode", "http", "https", "http-alt", "https-alt",
      "ssl/http", "ssl/https", "http-proxy", "https-proxy", "www", "www-http",
    },
    products = {
      "apache hadoop", "hadoop", "hadoop-namenode", "hadoop namenode",
      "apache hadoop namenode", "jetty", "mort bay jetty", "eclipse jetty",
    },
    advisory_ports = { 50070, 50470, 9870, 9871 },
  },
  limits = {
    max_requests = 1,
    max_path_bytes = 64,
    max_read_bytes = MAX_READ_BYTES,
    max_string_bytes = 256,
    max_list_items = 24,
    max_signals = 16,
    max_findings = 1,
    max_references = 4,
    max_output_bytes = 8192,
  },
  validate_args = function(args)
    for k, _ in pairs(args) do
      if k ~= "dispatch_mode" and k ~= "skip_conflicting_product_at" then
        return false, "unsupported argument; only dispatch_mode and skip_conflicting_product_at are allowed (request path is fixed to " .. FIXED_PATH .. ")"
      end
    end
    return true
  end,
  observe = function(ctx)
    local resp = ctx.http_get(FIXED_PATH)
    if not resp.ok then
      return no_id_result(
        "unavailable", "none", resp.error_code or "request_failed",
        "No valid HTTP response received from " .. FIXED_PATH .. ".",
        "HTTP request to " .. FIXED_PATH .. " failed.",
        resp.error or "HTTP request failed.",
        { request_path = FIXED_PATH, classification = "request_failed" }
      )
    end

    local status = resp.status
    local media_type = normalized_media_type(resp.header_first("content-type"))
    local auth_scheme = auth_scheme_only(resp.header_first("www-authenticate"))
      or auth_scheme_only(resp.header_first("proxy-authenticate"))

    local function base_obs(classification)
      local obs = {
        request_path = FIXED_PATH,
        http_status = status,
        classification = classification,
        body_bytes = resp.body_bytes,
        body_truncated = resp.body_truncated == true,
      }
      if media_type then obs.content_type = media_type end
      return obs
    end

    if status == 401 or status == 403 or status == 407 then
      local obs = base_obs(status == 403 and "access_denied" or "auth_required")
      obs.access_denied = true
      obs.auth_challenge_present = auth_scheme ~= nil
      if auth_scheme then obs.auth_scheme = auth_scheme end
      return no_id_result(
        "inconclusive", "none", (status == 403) and "access_denied" or "authentication_required",
        "HTTP " .. tostring(status) .. " response denied access to " .. FIXED_PATH .. ".",
        "Access to " .. FIXED_PATH .. " was denied (HTTP " .. tostring(status) .. "); no credentials were sent.",
        "Endpoint returned HTTP " .. tostring(status) .. " without exposing public NameNode status.",
        obs
      )
    end

    if REDIRECT_STATUSES[status] then
      local obs = base_obs("redirect")
      obs.redirect_location_present = resp.has_header("location")
      return no_id_result(
        "inconclusive", "none", "redirect_not_followed",
        "HTTP " .. tostring(status) .. " redirect on " .. FIXED_PATH .. " was not followed.",
        "Endpoint redirected " .. FIXED_PATH .. " (HTTP " .. tostring(status) .. "); redirect not followed.",
        "Single fixed-path observation does not follow HTTP redirects.",
        obs
      )
    end

    if status ~= 200 then
      local not_found = (status == 404 or status == 405 or status == 410)
      return no_id_result(
        not_found and "not_matched" or "inconclusive",
        not_found and "medium" or "none",
        not_found and "endpoint_not_found" or "unexpected_http_status",
        "Non-200 HTTP status (" .. tostring(status) .. ") on " .. FIXED_PATH .. ".",
        "Endpoint returned HTTP " .. tostring(status) .. " for " .. FIXED_PATH .. ".",
        "HTTP 200 is required to inspect the NameNode status page.",
        base_obs(not_found and "not_found" or "unexpected_status")
      )
    end

    local head = resp.body_slice or ""
    if resp.body_bytes == 0 or trim(head) == "" then
      return no_id_result(
        "inconclusive", "none", "empty_response_body",
        "HTTP 200 response on " .. FIXED_PATH .. " had an empty body.",
        "HTTP 200 response for " .. FIXED_PATH .. " was empty.",
        "No HTML content was returned to evaluate NameNode status schema.",
        base_obs("empty_response")
      )
    end

    local is_html = (media_type == nil) or (media_type == "text/html") or (media_type == "application/xhtml+xml")
    if not is_html then
      return no_id_result(
        "not_matched", "medium", "non_html_response",
        "HTTP 200 response on " .. FIXED_PATH .. " used a non-HTML Content-Type.",
        "Non-HTML HTTP 200 response did not match Hadoop NameNode JSP status schema.",
        "NameNode /dfshealth.jsp renders an HTML status page.",
        base_obs("non_html_content_type")
      )
    end

    if is_binary_body(head) then
      return no_id_result(
        "inconclusive", "none", "malformed_response",
        "HTTP 200 response on " .. FIXED_PATH .. " contained binary or malformed control data.",
        "Malformed or binary HTTP 200 body on " .. FIXED_PATH .. " could not be evaluated as NameNode HTML.",
        "Binary or control-byte body does not match an HTML NameNode status page.",
        base_obs("malformed_response")
      )
    end

    if auth_scheme then
      local obs = base_obs("auth_required")
      obs.auth_challenge_present = true
      obs.auth_scheme = auth_scheme
      return no_id_result(
        "inconclusive", "none", "authentication_required",
        "HTTP 200 response on " .. FIXED_PATH .. " included an authentication challenge header.",
        "Authentication challenge header on " .. FIXED_PATH .. " prevented unauthenticated corroboration.",
        "Endpoint advertised an authentication challenge without exposing unauthenticated NameNode status.",
        obs
      )
    end

    local parsed = analyze_namenode_html(head, resp.body_truncated == true)

    if parsed.login_wall then
      local obs = base_obs("auth_required")
      obs.login_form_present = true
      obs.auth_wall_reason = parsed.login_reason
      return no_id_result(
        "inconclusive", "none", "login_page_detected",
        "HTTP 200 response on " .. FIXED_PATH .. " presented a login form or SSO page.",
        "Endpoint returned a login wall instead of a public NameNode status page.",
        "HTML login wall indicates an authentication gate rather than public NameNode status.",
        obs
      )
    end

    if parsed.matched then
      local obs = base_obs("namenode_status")
      obs.complete_status_page = parsed.has_closing_html and (resp.body_truncated ~= true)
      obs.matched_signal_count = #parsed.signals
      obs.matched_signals = parsed.signals
      if parsed.version then obs.version = parsed.version end
      if parsed.revision then obs.revision = parsed.revision end
      if parsed.compiled_date then
        obs.compiled_date = parsed.compiled_date
        obs.compiled_builder_omitted = parsed.compiled_builder_omitted
      end
      if parsed.started then obs.started = parsed.started end
      if parsed.upgrade_status then obs.upgrade_status = parsed.upgrade_status end
      if parsed.ha_state then obs.ha_state = parsed.ha_state end
      if parsed.safe_mode_on ~= nil then obs.safe_mode_on = parsed.safe_mode_on end
      if parsed.storage then obs.storage = parsed.storage end
      if parsed.health then obs.health = parsed.health end

      local conf = (obs.complete_status_page and (#parsed.signals >= 4 or parsed.version ~= nil)) and "high" or "medium"
      local parts = { "Observed Apache Hadoop NameNode HTTP status page at " .. FIXED_PATH }
      if parsed.version then parts[#parts + 1] = "version " .. parsed.version end
      if parsed.health and parsed.health.live_nodes ~= nil then
        parts[#parts + 1] = "live_nodes=" .. tostring(parsed.health.live_nodes)
      end
      if resp.body_truncated == true then
        parts[#parts + 1] = "truncated after " .. tostring(ctx.limits.max_read_bytes) .. " bytes"
      end

      return {
        identity = {
          service = "hadoop-namenode",
          product = "Apache Hadoop",
          version = parsed.version,
          confidence = conf,
          signals = parsed.signals,
          basis = "Corroborating Apache Hadoop NameNode " .. FIXED_PATH .. " HTML status signals observed.",
        },
        assessment = {
          verdict = "unknown",
          outcome = "observed",
          confidence = conf,
          summary = table.concat(parts, "; ") .. ".",
          observations = obs,
        },
        reason = {
          code = "observation_only",
          detail = "Read-only public NameNode status observation; no vulnerability or policy violation is inferred.",
        },
      }
    end

    if parsed.soft_404 then
      return no_id_result(
        "not_matched", "medium", "soft_404",
        "HTTP 200 response on " .. FIXED_PATH .. " matched soft-404 error indicators.",
        "Soft-404 HTTP 200 response on " .. FIXED_PATH .. " did not match Apache Hadoop NameNode.",
        "Error page markers indicated the status page was not served.",
        base_obs("soft_404")
      )
    end

    if resp.body_truncated == true then
      local obs = base_obs("truncated_response")
      obs.complete_status_page = false
      obs.matched_signal_count = #parsed.signals
      return no_id_result(
        "inconclusive", "none", "response_truncated",
        "Truncated HTTP 200 response on " .. FIXED_PATH .. " lacked corroborating NameNode markers.",
        "HTTP 200 response on " .. FIXED_PATH .. " was truncated at " .. tostring(ctx.limits.max_read_bytes) .. " bytes before corroborating NameNode markers.",
        "Response exceeded bounded read limit without establishing corroborating NameNode schema.",
        obs
      )
    end

    if not parsed.has_closing_html then
      local obs = base_obs("partial_response")
      obs.partial_response = true
      obs.matched_signal_count = #parsed.signals
      return no_id_result(
        "inconclusive", "none", "partial_response",
        "Partial or unclosed HTTP 200 HTML response lacked corroborating NameNode schema.",
        "Partial HTTP 200 response on " .. FIXED_PATH .. " lacked corroborating NameNode schema.",
        "HTML response ended without closing tags and without corroborating NameNode markers.",
        obs
      )
    end

    if parsed.primary_count > 0 then
      local obs = base_obs("insufficient_corroboration")
      obs.matched_signal_count = #parsed.signals
      return no_id_result(
        "inconclusive", "none", "insufficient_corroboration",
        "HTTP 200 response had a NameNode title or heading without corroborating HDFS status fields.",
        "HTTP 200 response on " .. FIXED_PATH .. " lacked corroborating Hadoop NameNode status fields.",
        "A NameNode title or heading alone is insufficient without corroborating HDFS status markers.",
        obs
      )
    end

    return no_id_result(
      "not_matched", "medium", "schema_not_matched",
      "HTTP 200 HTML response did not match corroborating Apache Hadoop NameNode status schema.",
      "HTTP 200 response on " .. FIXED_PATH .. " did not match Apache Hadoop NameNode status schema.",
      "Generic or other-daemon HTML without NameNode markers did not match.",
      base_obs("not_namenode")
    )
  end,
}

return ObservationCore.compose(MODULE_SPEC)
