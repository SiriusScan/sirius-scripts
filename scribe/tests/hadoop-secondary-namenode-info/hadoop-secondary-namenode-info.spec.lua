-- Native Sirius observation spec for Apache Hadoop Secondary NameNode HTTP
-- status page (zero-auth replacement for retained/nse/hadoop-secondary-namenode-info.nse).
--
-- Composed with scribe/authoring/compose.py against observation_template.lua.
-- Makes one fixed-path, credential-free, read-only GET request to /status.jsp
-- on the caller-supplied endpoint. Reports only corroborated Secondary NameNode
-- role, optional version metadata, and aggregate checkpoint state without
-- following redirects/links, adding targets, or exposing host/node names,
-- file paths, backend NameNode addresses, user details, or raw response bodies.
-- Inventory observation only: always verdict = "unknown".

local FIXED_PATH = "/status.jsp"
local MAX_READ_BYTES = 16384
local MAX_TAG_SCAN_BYTES = 512
local MAX_INPUTS = 64
local MAX_FORMS = 16
local MAX_ANCHORS = 64
local MAX_ROWS = 64
local MAX_ROW_SLICE = 512
local MAX_PRE_BLOCKS = 8
local MAX_PRE_BYTES = 4096
local MAX_PRE_LINES = 64
local MAX_LINE_BYTES = 256

local REDIRECT_STATUSES = { [301] = true, [302] = true, [303] = true, [307] = true, [308] = true }

local VALID_SIZE_UNITS = {
  b = "B", kb = "KB", mb = "MB", gb = "GB", tb = "TB", pb = "PB", eb = "EB",
  kib = "KiB", mib = "MiB", gib = "GiB", tib = "TiB", pib = "PiB", eib = "EiB",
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

local public_media_types = {
  ["text/html"] = true, ["application/xhtml+xml"] = true, ["application/json"] = true,
  ["text/plain"] = true, ["application/octet-stream"] = true, ["application/xml"] = true,
}
local public_schemes = { basic = true, bearer = true, digest = true, negotiate = true, ntlm = true }

local function normalized_media_type(raw)
  if type(raw) ~= "string" or raw == "" then return nil end
  local before_semi = raw:match("^([^;]+)")
  local media = before_semi and trim(before_semi):lower() or ""
  return public_media_types[media] and media or "other"
end

local function auth_scheme_only(raw)
  if type(raw) ~= "string" or raw == "" then return nil end
  local scheme = trim(raw):lower():match("^([^%s,]+)")
  return public_schemes[scheme] and scheme or "other"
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

local function parse_nonneg_int(raw)
  local digits = collapse_ws(raw):match("^(%d+)$")
  if not digits or #digits > 15 then return nil end
  local n = tonumber(digits)
  return (n and math.type(n) == "integer" and n >= 0) and n or nil
end

local function parse_timestamp_field(raw)
  local s = collapse_ws(raw)
  local weekday, month = s:match("^(%a%a%a) (%a%a%a) %d%d? %d%d:%d%d:%d%d %u%u%u?%u?%u? %d%d%d%d$")
  if weekday and (" Sun Mon Tue Wed Thu Fri Sat "):find(" " .. weekday .. " ", 1, true)
      and (" Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec "):find(" " .. month .. " ", 1, true) then
    return s
  end
  local clock = s:match("^%d%d%d%d%-%d%d%-%d%d[T ](.+)$")
  if clock then
    clock = clock:gsub("Z$", ""):gsub("[+-]%d%d:%d%d$", "")
    if clock:match("^%d%d:%d%d$") or clock:match("^%d%d:%d%d:%d%d$") or clock:match("^%d%d:%d%d:%d%d%.%d%d?%d?$") then
      return s
    end
  end
  return nil
end

local function parse_version_field(raw)
  if type(raw) ~= "string" or raw == "" then return nil, nil end
  local comma = raw:find(",", 1, true)
  local ver_raw = trim(comma and raw:sub(1, comma - 1) or raw)
  local rev_raw = comma and trim(raw:sub(comma + 1)) or ""
  local release, suffix = ver_raw:match("^(%d+%.%d+%.%d+)(.*)$")
  if not release then release, suffix = ver_raw:match("^(%d+%.%d+)(.*)$") end
  if not release or #ver_raw > 32 then
    return nil, nil
  end
  if suffix ~= "" then
    local tag = suffix:lower()
    if tag ~= "-snapshot" and not tag:match("^%-rc%-?%d+$") and not tag:match("^%-cdh%d+[u%.%d]*$")
        and not tag:match("^%-beta%-?%d*$") and not tag:match("^%-alpha%-?%d*$") then
      return nil, nil
    end
  end
  local revision = nil
  local hash = rev_raw:match("^r?(%x+)$")
  if (hash and #hash >= 7 and #hash <= 64) or (#rev_raw <= 16 and rev_raw:match("^r%d+$")) then
    revision = rev_raw
  end
  return ver_raw, revision
end

-- Extract only compile timestamp from Hadoop's Compiled field, omitting builder
-- usernames ("by <user>"), branch names ("from <branch>"), and build hosts ("on <host>").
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

local function parse_capacity_size(raw)
  local s = collapse_ws(raw)
  if #s < 2 or #s > 32 then return nil end
  local num, unit = s:match("^([0-9]+%.?[0-9]*)%s*([A-Za-z]+)$")
  if not num or not unit or num:sub(-1) == "." then return nil end
  local canon = VALID_SIZE_UNITS[unit:lower()]
  local n = canon and tonumber(num)
  return (n and n >= 0) and (num .. " " .. canon) or nil
end

local function parse_period_seconds(raw)
  local s = collapse_ws(raw):lower()
  local digits, unit = s:match("^(%d+)%s*([a-z]*)$")
  local n = digits and parse_nonneg_int(digits) or nil
  if not n then return nil end
  if unit == "" or unit == "s" or unit == "sec" or unit == "secs" or unit == "second" or unit == "seconds" then
    return n
  elseif unit == "m" or unit == "min" or unit == "mins" or unit == "minute" or unit == "minutes" then
    return n * 60
  elseif unit == "h" or unit == "hr" or unit == "hrs" or unit == "hour" or unit == "hours" then
    return n * 3600
  end
  return nil
end

local function parse_checkpoint_size(raw)
  local s = collapse_ws(raw)
  local main, bytes_str = s:match("^(.-)%s*%(%s*=%s*(%d+)%s+[Bb][Yy][Tt][Ee][Ss]?%s*%)$")
  local size_val = parse_capacity_size(main or s)
  local size_bytes = bytes_str and parse_nonneg_int(bytes_str) or nil
  return size_val, size_bytes
end

local function parse_transactions(raw)
  local s = collapse_ws(raw):lower()
  local digits = s:match("^(%d+)$")
    or s:match("^(%d+)%s+txns?$")
    or s:match("^(%d+)%s+transactions?$")
  return digits and parse_nonneg_int(digits) or nil
end

local function parse_last_checkpoint(raw)
  local s = collapse_ws(raw)
  local lower = s:lower()
  if lower == "" then return nil, nil, nil end
  if lower == "never" or lower == "none" or lower == "n/a" or lower == "(never)" or lower:find("%(%s*never%s*%)$") then
    return "never", nil, nil
  end
  local main, age_str = s:match("^(.-)%s*%(%s*(%d+)%s+[Ss][Ee][Cc][A-Za-z]*%s+[Aa][Gg][Oo]%s*%)$")
  local ts = parse_timestamp_field(main or s)
  if not ts then return nil, nil, nil end
  local age = age_str and parse_nonneg_int(age_str) or nil
  return "recorded", ts, age
end

-- Count configured checkpoint directories without retaining or emitting any paths.
local function parse_dir_list_count(raw)
  local s = collapse_ws(raw)
  if s == "" then return nil end
  local inner = s:match("^%[(.-)%]$")
  if inner == nil then
    return (s:find("/", 1, true) or s:find("\\", 1, true)) and 1 or nil
  end
  inner = trim(inner)
  if inner == "" then return 0 end
  local count = 0
  for item in inner:gmatch("[^,]+") do
    if trim(item) ~= "" then
      count = count + 1
      if count >= 64 then break end
    end
  end
  return count
end

-- Extract label/value cell pairs from classic Hadoop JSP tables (handles both
-- unclosed <td>/<tr> and closed </td>/</tr> tags, plus 2-col and 3-col ':' layouts).
local function extract_table_pairs(flat_body, flat_lower, body_truncated)
  local pairs_out = {}
  if #flat_body ~= #flat_lower then return pairs_out end
  local pos, rows, iters = 1, 0, 0
  while pos <= #flat_lower and rows < MAX_ROWS and iters < 256 do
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

-- Extract bounded "Label : Value" lines from <pre> blocks rendered by SecondaryNameNode.toString().
local function extract_pre_pairs(head, body_truncated)
  local pairs_out = {}
  local head_lower = head:lower()
  if #head ~= #head_lower then return pairs_out end
  local pos, blocks, iters = 1, 0, 0
  while pos <= #head_lower and blocks < MAX_PRE_BLOCKS and iters < 64 do
    iters = iters + 1
    local s = find_next_tag(head_lower, "<pre", pos)
    if not s then break end
    local gt = find_plain(head_lower, ">", s + 4)
    if not gt then break end
    if gt - s > MAX_TAG_SCAN_BYTES then
      pos = s + 4
    else
      blocks = blocks + 1
      local close_pre = find_plain(head_lower, "</pre>", gt + 1)
      local slice = nil
      if close_pre then
        if (close_pre - 1) <= (gt + MAX_PRE_BYTES) then
          slice = head:sub(gt + 1, close_pre - 1)
        else
          local raw_slice = head:sub(gt + 1, gt + MAX_PRE_BYTES)
          local last_nl = raw_slice:match("^.*()\n")
          slice = last_nl and raw_slice:sub(1, last_nl - 1) or ""
        end
        pos = close_pre + 6
      elseif body_truncated then
        local raw_slice = head:sub(gt + 1, math.min(#head, gt + MAX_PRE_BYTES))
        local last_nl = raw_slice:match("^.*()\n")
        slice = last_nl and raw_slice:sub(1, last_nl - 1) or ""
        pos = #head_lower + 1
      else
        pos = gt + 1
      end

      if slice and slice ~= "" then
        local lpos, lines = 1, 0
        while lpos <= #slice and lines < MAX_PRE_LINES do
          lines = lines + 1
          local nl = find_plain(slice, "\n", lpos)
          local line_end = nl and (nl - 1) or #slice
          local raw_line = slice:sub(lpos, math.min(line_end, lpos + MAX_LINE_BYTES - 1))
          lpos = nl and (nl + 1) or (#slice + 1)
          local clean_line = strip_tags(raw_line)
          local raw_label, raw_val = clean_line:match("^([A-Za-z][A-Za-z0-9%s%._%-]-)%s*:%s*(.+)$")
          if raw_label and raw_val then
            local label = collapse_ws(raw_label):lower()
            local val = collapse_ws(raw_val)
            if label ~= "" and val ~= "" then
              pairs_out[#pairs_out + 1] = { label = label, value = val }
            end
          end
        end
      end
    end
  end
  return pairs_out
end

local function analyze_secondary_namenode_html(head, body_truncated)
  local flat_body = head:gsub("[%c]+", " ")
  local flat_lower = flat_body:lower()
  local signals, seen = {}, {}
  local primary_count, secondary_specific_count, corroborating_count = 0, 0, 0

  local function record(name, category)
    if seen[name] then return end
    seen[name] = true
    signals[#signals + 1] = name
    if category == "primary" then
      primary_count = primary_count + 1
    elseif category == "secondary" then
      secondary_specific_count = secondary_specific_count + 1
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
    if not looks_like_error_heading(text) and text:find("hadoop", 1, true) and text:find("secondary%s*name%s*node%f[%W]") then
      record("secondary_namenode_title", "primary")
      break
    end
  end

  for _, raw in ipairs(h1s) do
    local text = strip_tags(raw)
    if not looks_like_error_heading(text) and text:find("secondary%s*name%s*node%f[%W]") then
      record("secondary_namenode_heading", "primary")
      break
    end
  end

  -- Anchors: boolean signals only; never capture or emit hrefs/paths.
  local logs_link_present = false
  local pos, anchor_count, iters = 1, 0, 0
  while pos <= #flat_lower and anchor_count < MAX_ANCHORS and iters < 256 do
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
        local text = strip_tags(flat_lower:sub(gt + 1, close - 1))
        if href ~= "" and (text == "logs" or text == "log" or text == "secondarynamenode logs" or text == "secondary namenode logs") then
          logs_link_present = true
          record("logs_link", "support")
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

  local started, version, revision, compiled_date = nil, nil, nil, nil
  local compiled_builder_omitted = false
  local checkpoint = {}

  local function ingest_kv(k, v)
    if (k == "started" or k == "start time") and not started then
      started = parse_timestamp_field(v)
      if started then record("started_field", "meta") end
    elseif k == "version" and not version then
      version, revision = parse_version_field(v)
      if version then record("version_field", "meta") end
    elseif k == "compiled" and not compiled_date then
      compiled_date, compiled_builder_omitted = parse_compiled_field(v)
      if compiled_date then record("compiled_field", "meta") end
    elseif (k == "namenode address" or k == "namenode") and not checkpoint.namenode_address_reported then
      if #v >= 1 and #v <= 256 then
        checkpoint.namenode_address_reported = true
        record("namenode_address_field", "support")
      end
    elseif (k == "last checkpoint time" or k == "last checkpoint") and not checkpoint.last_checkpoint_status then
      local status, ts, age = parse_last_checkpoint(v)
      if status then
        checkpoint.last_checkpoint_status = status
        if ts then checkpoint.last_checkpoint = ts end
        if age ~= nil then checkpoint.last_checkpoint_age_seconds = age end
        record("last_checkpoint_field", "secondary")
      end
    elseif k == "checkpoint period" and checkpoint.period_seconds == nil then
      local secs = parse_period_seconds(v)
      if secs ~= nil then
        checkpoint.period_seconds = secs
        record("checkpoint_period_field", "secondary")
      end
    elseif k == "checkpoint size" and checkpoint.size == nil then
      local sz, sz_bytes = parse_checkpoint_size(v)
      if sz then
        checkpoint.size = sz
        if sz_bytes ~= nil then checkpoint.size_bytes = sz_bytes end
        record("checkpoint_size_field", "secondary")
      end
    elseif k == "checkpoint transactions" and checkpoint.transactions == nil then
      local txns = parse_transactions(v)
      if txns ~= nil then
        checkpoint.transactions = txns
        record("checkpoint_transactions_field", "secondary")
      end
    elseif k == "checkpoint dirs" and checkpoint.dir_count == nil then
      local cnt = parse_dir_list_count(v)
      if cnt ~= nil then
        checkpoint.dir_count = cnt
        record("checkpoint_dirs_field", "secondary")
      end
    elseif k == "checkpoint edits dirs" and checkpoint.edits_dir_count == nil then
      local cnt = parse_dir_list_count(v)
      if cnt ~= nil then
        checkpoint.edits_dir_count = cnt
        record("checkpoint_edits_dirs_field", "secondary")
      end
    end
  end

  for _, row in ipairs(extract_table_pairs(flat_body, flat_lower, body_truncated)) do
    ingest_kv(row.label, row.value)
  end
  for _, row in ipairs(extract_pre_pairs(head, body_truncated)) do
    ingest_kv(row.label, row.value)
  end

  table.sort(signals)
  local matched = (primary_count >= 1) and (secondary_specific_count >= 1) and (corroborating_count >= 2)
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
    logs_link_present = logs_link_present,
    checkpoint = next(checkpoint) ~= nil and checkpoint or nil,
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
  id = "hadoop-secondary-namenode-info",
  name = "Apache Hadoop Secondary NameNode HTTP Status Observer",
  transport = "tcp",
  capabilities = { "http.get" },
  tls_policy = "any",
  dispatch = {
    default_mode = "permissive",
    allowed_modes = { "disabled", "permissive", "identity-filtered" },
  },
  identity = {
    services = {
      "hadoop-secondary-namenode", "http", "https", "http-alt", "https-alt",
      "ssl/http", "ssl/https", "http-proxy", "https-proxy", "www", "www-http",
    },
    products = {
      "apache hadoop", "hadoop", "hadoop-secondary-namenode", "hadoop secondary namenode",
      "apache hadoop secondary namenode", "jetty", "mort bay jetty", "eclipse jetty",
    },
    advisory_ports = { 50090, 50091, 9868, 9869 },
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
        "No valid HTTP response was available.",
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
        "Endpoint returned HTTP " .. tostring(status) .. " without exposing public Secondary NameNode status.",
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
        "HTTP 200 is required to inspect the Secondary NameNode status page.",
        base_obs(not_found and "not_found" or "unexpected_status")
      )
    end

    local head = resp.body_slice or ""
    if resp.body_bytes == 0 or trim(head) == "" then
      return no_id_result(
        "inconclusive", "none", "empty_response_body",
        "HTTP 200 response on " .. FIXED_PATH .. " had an empty body.",
        "HTTP 200 response for " .. FIXED_PATH .. " was empty.",
        "No HTML content was returned to evaluate Secondary NameNode status schema.",
        base_obs("empty_response")
      )
    end

    local is_html = (media_type == nil) or (media_type == "text/html") or (media_type == "application/xhtml+xml")
    if not is_html then
      return no_id_result(
        "not_matched", "medium", "non_html_response",
        "HTTP 200 response on " .. FIXED_PATH .. " used a non-HTML Content-Type.",
        "Non-HTML HTTP 200 response did not match Hadoop Secondary NameNode JSP status schema.",
        "Secondary NameNode /status.jsp renders an HTML status page.",
        base_obs("non_html_content_type")
      )
    end

    if is_binary_body(head) then
      return no_id_result(
        "inconclusive", "none", "malformed_response",
        "HTTP 200 response on " .. FIXED_PATH .. " contained binary or malformed control data.",
        "Malformed or binary HTTP 200 body on " .. FIXED_PATH .. " could not be evaluated as Secondary NameNode HTML.",
        "Binary or control-byte body does not match an HTML Secondary NameNode status page.",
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
        "Endpoint advertised an authentication challenge without exposing unauthenticated Secondary NameNode status.",
        obs
      )
    end

    local parsed = analyze_secondary_namenode_html(head, resp.body_truncated == true)

    if parsed.login_wall then
      local obs = base_obs("auth_required")
      obs.login_form_present = true
      obs.auth_wall_reason = parsed.login_reason
      return no_id_result(
        "inconclusive", "none", "login_page_detected",
        "HTTP 200 response on " .. FIXED_PATH .. " presented a login form or SSO page.",
        "Endpoint returned a login wall instead of a public Secondary NameNode status page.",
        "HTML login wall indicates an authentication gate rather than public Secondary NameNode status.",
        obs
      )
    end

    if parsed.matched then
      local obs = base_obs("secondary_namenode_status")
      obs.role = "secondary_namenode"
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
      if parsed.logs_link_present then obs.logs_link_present = true end
      if parsed.checkpoint then obs.checkpoint = parsed.checkpoint end

      local conf = (obs.complete_status_page and (#parsed.signals >= 4 or parsed.version ~= nil)) and "high" or "medium"
      local parts = { "Observed Apache Hadoop Secondary NameNode HTTP status page at " .. FIXED_PATH }
      if parsed.version then parts[#parts + 1] = "version " .. parsed.version end
      if parsed.checkpoint and parsed.checkpoint.period_seconds ~= nil then
        parts[#parts + 1] = "checkpoint_period_seconds=" .. tostring(parsed.checkpoint.period_seconds)
      end
      if resp.body_truncated == true then
        parts[#parts + 1] = "truncated after " .. tostring(ctx.limits.max_read_bytes) .. " bytes"
      end

      return {
        identity = {
          service = "hadoop-secondary-namenode",
          product = "Apache Hadoop",
          version = parsed.version,
          confidence = conf,
          signals = parsed.signals,
          basis = "Corroborating Apache Hadoop Secondary NameNode " .. FIXED_PATH .. " HTML status signals observed.",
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
          detail = "Read-only public Secondary NameNode status observation; no vulnerability or policy violation is inferred.",
        },
      }
    end

    if parsed.soft_404 then
      return no_id_result(
        "not_matched", "medium", "soft_404",
        "HTTP 200 response on " .. FIXED_PATH .. " matched soft-404 error indicators.",
        "Soft-404 HTTP 200 response on " .. FIXED_PATH .. " did not match Apache Hadoop Secondary NameNode.",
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
        "Truncated HTTP 200 response on " .. FIXED_PATH .. " lacked corroborating Secondary NameNode markers.",
        "HTTP 200 response on " .. FIXED_PATH .. " was truncated at " .. tostring(ctx.limits.max_read_bytes) .. " bytes before corroborating Secondary NameNode markers.",
        "Response exceeded bounded read limit without establishing corroborating Secondary NameNode schema.",
        obs
      )
    end

    if not parsed.has_closing_html then
      local obs = base_obs("partial_response")
      obs.partial_response = true
      obs.matched_signal_count = #parsed.signals
      return no_id_result(
        "inconclusive", "none", "partial_response",
        "Partial or unclosed HTTP 200 HTML response lacked corroborating Secondary NameNode schema.",
        "Partial HTTP 200 response on " .. FIXED_PATH .. " lacked corroborating Secondary NameNode schema.",
        "HTML response ended without closing tags and without corroborating Secondary NameNode markers.",
        obs
      )
    end

    if parsed.primary_count > 0 then
      local obs = base_obs("insufficient_corroboration")
      obs.matched_signal_count = #parsed.signals
      return no_id_result(
        "inconclusive", "none", "insufficient_corroboration",
        "HTTP 200 response had a Secondary NameNode title or heading without corroborating checkpoint status fields.",
        "HTTP 200 response on " .. FIXED_PATH .. " lacked corroborating Hadoop Secondary NameNode status fields.",
        "A Secondary NameNode title or heading alone is insufficient without corroborating checkpoint status markers.",
        obs
      )
    end

    return no_id_result(
      "not_matched", "medium", "schema_not_matched",
      "HTTP 200 HTML response did not match corroborating Apache Hadoop Secondary NameNode status schema.",
      "HTTP 200 response on " .. FIXED_PATH .. " did not match Apache Hadoop Secondary NameNode status schema.",
      "Generic or other-daemon HTML without Secondary NameNode markers did not match.",
      base_obs("not_secondary_namenode")
    )
  end,
}

return ObservationCore.compose(MODULE_SPEC)
