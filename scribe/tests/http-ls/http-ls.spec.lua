-- Native Sirius observation spec for HTTP directory-index configuration (http-ls).
--
-- Composed with scribe/authoring/compose.py against observation_template.lua.
-- Sends at most one unauthenticated, endpoint-bound HTTP GET to "/" (or a single
-- operator-selected origin-form path) and classifies directory-index exposure
-- using counts and corroborated schema signals only.
--
-- Security and privacy invariants:
--   * Never follows listed entries, downloads files, or computes checksums.
--   * Never follows redirects or guesses directories.
--   * Never emits filenames, hrefs, URLs, query values, raw headers, raw bodies,
--     or credentials in output, summaries, or logs.
--   * Always separates caller-supplied target identity from wire evidence.
--   * Always reports verdict = "unknown" (index observation alone does not
--     establish a vulnerability).
--
-- scribe: {"match":{"protocols":["tcp"]}}

local DEFAULT_PATH = "/"
local MAX_PATH_BYTES = 256
local MAX_SCAN_ROWS = 500
local MAX_TAG_BYTES = 512

local ALLOWED_ARGS = {
  dispatch_mode = true,
  skip_conflicting_product_at = true,
  path = true,
  url = true,
  ["http-ls.url"] = true,
  checksum = true,
  ["http-ls.checksum"] = true,
  ["ls.checksum"] = true,
  maxdepth = true,
  ["ls.maxdepth"] = true,
  ["http-ls.maxdepth"] = true,
  recursive = true,
  follow_redirects = true,
}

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
  "/accounts/login",
  "/users/sign_in",
  "/wp%-login%.php",
}

local PROSE_OR_APP_TAGS = {
  "<p>",
  "<p ",
  "<nav",
  "<article",
  "<main",
  "<section",
  "<header",
  "<footer",
  "<form",
}

local function trim(s)
  if type(s) ~= "string" then
    return ""
  end
  return s:match("^%s*(.-)%s*$") or ""
end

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

local function is_valid_origin_path(path)
  if type(path) ~= "string" or #path == 0 or #path > MAX_PATH_BYTES then
    return false
  end
  if path:sub(1, 1) ~= "/" or path:sub(1, 2) == "//" then
    return false
  end
  if path:find("[?#\\@]") then
    return false
  end
  for i = 1, #path do
    local b = path:byte(i)
    if b <= 32 or b >= 127 then
      return false
    end
  end
  return true
end

local function resolve_path_arg(args)
  local chosen = nil
  for _, key in ipairs({ "path", "url", "http-ls.url" }) do
    local val = args[key]
    if val ~= nil then
      if not is_valid_origin_path(val) then
        return nil, key .. " must be an origin-form path starting with '/' (no query, fragment, whitespace, or authority; max " .. tostring(MAX_PATH_BYTES) .. " bytes)"
      end
      if chosen ~= nil and chosen ~= val then
        return nil, "conflicting path/url arguments supplied"
      end
      chosen = val
    end
  end
  return chosen or DEFAULT_PATH, nil
end

local function validate_module_args(args)
  for k, _ in pairs(args) do
    if not ALLOWED_ARGS[k] then
      return false, "unsupported argument '" .. tostring(k) .. "'"
    end
  end

  for _, key in ipairs({ "checksum", "http-ls.checksum", "ls.checksum" }) do
    if args[key] ~= nil and args[key] ~= false then
      return false, "checksum mode is unsupported: module performs a single read-only index observation and never downloads files"
    end
  end

  for _, key in ipairs({ "maxdepth", "ls.maxdepth", "http-ls.maxdepth" }) do
    if args[key] ~= nil and args[key] ~= 0 then
      return false, "recursive traversal (" .. key .. ") is unsupported: module sends at most one request"
    end
  end

  if args.recursive ~= nil and args.recursive ~= false then
    return false, "recursive traversal is unsupported: module sends at most one request"
  end
  if args.follow_redirects ~= nil and args.follow_redirects ~= false then
    return false, "follow_redirects is unsupported: redirects are never followed"
  end

  local _, path_err = resolve_path_arg(args)
  if path_err then
    return false, path_err
  end
  return true
end

local function normalized_media_type(raw)
  if type(raw) ~= "string" or raw == "" then
    return nil
  end
  local before_semi = raw:match("^([^;]+)")
  local media = trim(before_semi or ""):lower()
  if media:match("^[a-z0-9][a-z0-9%+%.%-]*/[a-z0-9][a-z0-9%+%.%-]*$") then
    return media
  end
  return nil
end

local function extract_auth_schemes(resp)
  local seen = {}
  local schemes = {}
  for _, name in ipairs({ "www-authenticate", "proxy-authenticate" }) do
    for _, raw in ipairs(resp.header_values(name)) do
      if type(raw) == "string" then
        local token = trim(raw):match("^([A-Za-z][A-Za-z0-9%-_]*)")
        if token then
          local lowered = token:lower()
          if not seen[lowered] and #schemes < 4 then
            seen[lowered] = true
            schemes[#schemes + 1] = lowered
          end
        end
      end
    end
  end
  if #schemes == 0 then
    return nil
  end
  return schemes
end

local function parse_wire_server(raw)
  if type(raw) ~= "string" or raw == "" then
    return nil, nil
  end
  local cleaned = trim(raw)
  local prod, ver = cleaned:match("^([A-Za-z][A-Za-z0-9%-_]+)/([0-9][0-9%.%-_A-Za-z]*)")
  if prod then
    return prod:sub(1, 32):lower(), ver:sub(1, 24)
  end
  local bare = cleaned:match("^([A-Za-z][A-Za-z0-9%-_]+)")
  if bare then
    return bare:sub(1, 32):lower(), nil
  end
  return nil, nil
end

local function is_login_redirect(location)
  if type(location) ~= "string" or location == "" then
    return false
  end
  local lower = trim(location):lower()
  local rest = lower
  if lower:sub(1, 7) == "http://" or lower:sub(1, 8) == "https://" then
    local sep = find_plain(lower, "://", 1)
    local after = sep + 3
    local slash = find_plain(lower, "/", after)
    local qmark = find_plain(lower, "?", after)
    local fmark = find_plain(lower, "#", after)
    local cut = slash or qmark or fmark
    rest = cut and lower:sub(cut) or ""
  end
  local qpos = find_plain(rest, "?", 1)
  local fpos = find_plain(rest, "#", 1)
  local path_end = qpos or fpos or (#rest + 1)
  local path_part = rest:sub(1, path_end - 1)
  for i = 1, #LOGIN_PATH_MARKERS do
    if path_part:find(LOGIN_PATH_MARKERS[i]) then
      return true
    end
  end
  if qpos then
    local query_end = (fpos and fpos > qpos) and (fpos - 1) or #rest
    local query_part = rest:sub(qpos + 1, query_end)
    if (query_part:find("returnurl=", 1, true) or query_part:find("redirect_uri=", 1, true) or query_part:find("samlrequest=", 1, true))
      and (lower:find("login", 1, true) or lower:find("signin", 1, true) or lower:find("auth", 1, true) or lower:find("sso", 1, true) or lower:find("oauth", 1, true) or lower:find("saml", 1, true)) then
      return true
    end
  end
  return false
end

local function extract_tag_inner(flat_lower, tag_name, max_span)
  local open_prefix = "<" .. tag_name
  local close_tag = "</" .. tag_name .. ">"
  local pos = 1
  for _ = 1, 8 do
    local s_idx = find_plain(flat_lower, open_prefix, pos)
    if not s_idx then
      return nil
    end
    local after = s_idx + #open_prefix
    local ch = flat_lower:sub(after, after)
    if ch == ">" or ch == " " then
      local gt = find_plain(flat_lower, ">", after)
      if not gt or (gt - s_idx) > MAX_TAG_BYTES then
        return nil
      end
      local close_idx = find_plain(flat_lower, close_tag, gt + 1)
      if not close_idx or (close_idx - gt) > max_span then
        return nil
      end
      return flat_lower:sub(gt + 1, close_idx - 1)
    end
    pos = after
  end
  return nil
end

local function strip_tags(s)
  return trim((s or ""):gsub("<[^>]+>", " "):gsub("&nbsp;", " "):gsub("%s+", " "))
end

local function detect_html_login_wall(flat_lower)
  local input_count = 0
  for tag in flat_lower:gmatch("<input[^>]*>") do
    input_count = input_count + 1
    if input_count > 128 then
      break
    end
    if #tag <= MAX_TAG_BYTES and tag:find("type%s*=%s*[\"']?password[\"']?") then
      return true, "html_login_form"
    end
  end

  local title = strip_tags(extract_tag_inner(flat_lower, "title", 256))
  local login_title = title:find("sign%s*in")
    or title:find("log%s*in")
    or title:find("login")
    or title:find("single%s+sign%-on")
    or title:find("authentication%s+required")

  local has_form = false
  local form_count = 0
  for tag in flat_lower:gmatch("<form[^>]*>") do
    has_form = true
    form_count = form_count + 1
    if form_count > 16 then
      break
    end
    if #tag <= MAX_TAG_BYTES and (tag:find("login") or tag:find("signin") or tag:find("sign%-in") or tag:find("logon") or tag:find("auth") or tag:find("sso")) then
      if input_count > 0 or login_title then
        return true, "html_login_form"
      end
    end
  end

  if login_title and (has_form or flat_lower:find("oauth", 1, true) or flat_lower:find("saml", 1, true) or flat_lower:find("openid", 1, true)) then
    return true, "html_login_page"
  end
  return false, nil
end

local function is_binary_body(body)
  return body:sub(1, 1024):find("\0", 1, true) ~= nil
end

local function has_date_token(text)
  if text:find("%d%d%d%d%-%d%d%-%d%d%s+%d%d?:%d%d") then
    return true
  end
  if text:find("%d%d?%-[a-z][a-z][a-z]%-%d%d%d%d%s+%d%d?:%d%d") then
    return true
  end
  if text:find("%d%d%d%d%-[a-z][a-z][a-z]%-%d%d?%s+%d%d?:%d%d") then
    return true
  end
  if text:find("%d%d?/%d%d?/%d%d%d%d%s+%d%d?:%d%d%s*[ap]m") then
    return true
  end
  return false
end

local function classify_size_token(raw)
  local t = trim((raw or ""):gsub("&nbsp;", " "):gsub("%s+", " "))
  if t == "-" or t == "&lt;dir&gt;" or t == "<dir>" or t == "dir" then
    return true, true -- valid size, is_dir
  end
  if t:match("^%d[%d,]*%.?%d*%s*[kmgtpe]?i?b?$") then
    return true, false
  end
  return false, false
end

local function extract_first_anchor(fragment)
  local open_s, open_e = fragment:find("<a%s[^>]->")
  if not open_s or (open_e - open_s) > MAX_TAG_BYTES then
    return nil, nil, nil
  end
  local tag = fragment:sub(open_s, open_e)
  local href = tag:match("href%s*=%s*\"([^\"]+)\"") or tag:match("href%s*=%s*'([^']+)'")
  if not href then
    return nil, nil, nil
  end
  local close_s, close_e = find_plain(fragment, "</a>", open_e + 1)
  if not close_s or (close_s - open_e) > MAX_TAG_BYTES then
    return nil, nil, nil
  end
  local label = strip_tags(fragment:sub(open_e + 1, close_s - 1))
  return trim(href), label, close_e
end

local function is_parent_link(href, label)
  if href == "../" or href == ".." or href == "./" then
    return true
  end
  if label == "parent directory" or label == "to parent directory" or label == ".." or label == "../" then
    return true
  end
  return false
end

local function is_sort_href(href)
  return href:sub(1, 1) == "?"
end

local function is_external_or_fragment_href(href)
  if href == "" or href:sub(1, 1) == "#" or href:sub(1, 2) == "//" then
    return true
  end
  if href:match("^[a-z][a-z0-9%+%.%-]*:") then
    return true
  end
  return false
end

local function match_index_heading_text(text)
  if text == "" then
    return false, false, false
  end
  local std = (text:match("^index%s+of%s+/") ~= nil) or (text:match("^directory%s+listing%s+for%s+/") ~= nil)
  local strict_std = std and (text:find(" - ", 1, true) == nil)
  local iis = (not std) and (text:match("^[%w%.%-%:]+%s+%-%s+/") ~= nil)
  return std, strict_std, iis
end

local function count_apache_sort_keys(text)
  local seen = {}
  local n = 0
  for key in text:gmatch("%?c=([nmsd]);o=[ad]") do
    if not seen[key] then
      seen[key] = true
      n = n + 1
    end
  end
  return n
end

local function add_signal(list, seen, name)
  if not seen[name] then
    seen[name] = true
    list[#list + 1] = name
  end
end

local function scan_table_index(flat_lower)
  local has_table = find_plain(flat_lower, "<table", 1) ~= nil
  local res = {
    has_table = has_table,
    apache_sort_headers = false,
    index_table_columns = false,
    parent_links = 0,
    entries_total = 0,
    file_entries = 0,
    directory_entries = 0,
    dated_entries = 0,
    sized_entries = 0,
    scan_truncated = false,
  }
  if not has_table then
    return res
  end
  res.apache_sort_headers = count_apache_sort_keys(flat_lower) >= 2

  local has_name_col, has_mod_col, has_size_col = false, false, false
  local th_count = 0
  for cell in flat_lower:gmatch("<th[^>]*>(.-)</th>") do
    th_count = th_count + 1
    if th_count > 16 then
      break
    end
    local t = strip_tags(cell)
    if t == "name" or t == "filename" or t == "file name" then
      has_name_col = true
    elseif t == "last modified" or t == "modified" or t == "date" then
      has_mod_col = true
    elseif t == "size" then
      has_size_col = true
    end
  end
  if has_name_col and (has_mod_col or has_size_col) then
    res.index_table_columns = true
  end

  local rows_scanned = 0
  for row in flat_lower:gmatch("<tr[^>]*>(.-)</tr>") do
    rows_scanned = rows_scanned + 1
    if rows_scanned > MAX_SCAN_ROWS then
      res.scan_truncated = true
      break
    end
    local row_href, row_label = nil, nil
    local row_has_date = false
    local row_has_size, row_size_is_dir = false, false
    local td_count = 0
    for cell in row:gmatch("<td[^>]*>(.-)</td>") do
      td_count = td_count + 1
      if td_count > 12 then
        break
      end
      local is_anchor_cell = false
      if not row_href then
        local href, label = extract_first_anchor(cell)
        if href then
          row_href, row_label = href, label
          is_anchor_cell = true
        end
      end
      if not is_anchor_cell then
        local cell_text = strip_tags(cell)
        if not row_has_date and has_date_token(cell_text) then
          row_has_date = true
        elseif not row_has_size and cell_text ~= "" then
          local ok_sz, is_dir = classify_size_token(cell_text)
          if ok_sz then
            row_has_size = true
            row_size_is_dir = is_dir
          end
        end
      end
    end

    if row_href and not is_sort_href(row_href) then
      if is_parent_link(row_href, row_label) then
        res.parent_links = res.parent_links + 1
      elseif row_has_date and row_has_size then
        res.entries_total = res.entries_total + 1
        res.dated_entries = res.dated_entries + 1
        res.sized_entries = res.sized_entries + 1
        if row_href:sub(-1) == "/" or row_size_is_dir then
          res.directory_entries = res.directory_entries + 1
        else
          res.file_entries = res.file_entries + 1
        end
      end
    end
  end

  return res
end

local function scan_pre_index(raw_lower, body_truncated)
  local res = {
    has_pre = false,
    hr_pre = false,
    apache_sort_headers = false,
    pre_column_headers = false,
    iis_rows = 0,
    parent_links = 0,
    entries_total = 0,
    file_entries = 0,
    directory_entries = 0,
    dated_entries = 0,
    sized_entries = 0,
    scan_truncated = false,
  }

  local pre_s = find_plain(raw_lower, "<pre", 1)
  if not pre_s then
    return res
  end
  local ch = raw_lower:sub(pre_s + 4, pre_s + 4)
  if ch ~= ">" and ch ~= " " and ch ~= "\t" and ch ~= "\n" and ch ~= "\r" then
    return res
  end
  local pre_gt = find_plain(raw_lower, ">", pre_s + 4)
  if not pre_gt or (pre_gt - pre_s) > MAX_TAG_BYTES then
    return res
  end
  res.has_pre = true

  local prefix_window = raw_lower:sub(math.max(1, pre_s - 64), pre_s)
  if prefix_window:find("<hr", 1, true) then
    res.hr_pre = true
  end

  local pre_close = find_plain(raw_lower, "</pre>", pre_gt + 1)
  local block
  if pre_close then
    block = raw_lower:sub(pre_gt + 1, pre_close - 1)
  elseif body_truncated then
    block = raw_lower:sub(pre_gt + 1)
    local last_nl = block:match(".*()[\r\n]")
    if last_nl and last_nl > 1 then
      block = block:sub(1, last_nl - 1)
    else
      return res
    end
  else
    return res
  end

  if count_apache_sort_keys(block) >= 2 then
    res.apache_sort_headers = true
  end

  local normalized = block:gsub("\r\n", "\n"):gsub("\r", "\n"):gsub("<hr[^>]*>", "\n")
  local lines_scanned = 0
  for line in (normalized .. "\n"):gmatch("([^\n]*)\n") do
    lines_scanned = lines_scanned + 1
    if lines_scanned > MAX_SCAN_ROWS then
      res.scan_truncated = true
      break
    end
    local plain = strip_tags(line)
    if plain:find("name", 1, true) and (plain:find("last modified", 1, true) or plain:find("modified", 1, true)) and plain:find("size", 1, true) then
      res.pre_column_headers = true
    else
      local href, label, close_e = extract_first_anchor(line)
      if href and not is_sort_href(href) then
        if is_parent_link(href, label) then
          res.parent_links = res.parent_links + 1
        else
          local after = strip_tags(line:sub(close_e + 1))
          local a_pos = line:find("<a%s") or 1
          local raw_before = line:sub(1, a_pos - 1)
          local before = strip_tags(raw_before:gsub("<dir>", "&lt;dir&gt;"))
          local matched = false
          local is_dir = false

          if has_date_token(after) then
            local tail_token = after:match("(%S+)%s*$")
            local ok_sz, sz_dir = classify_size_token(tail_token)
            if ok_sz then
              matched = true
              is_dir = (href:sub(-1) == "/") or sz_dir
            end
          elseif has_date_token(before) then
            local tail_token = before:match("(%S+)%s*$")
            local ok_sz, sz_dir = classify_size_token(tail_token)
            if ok_sz then
              matched = true
              is_dir = (href:sub(-1) == "/") or sz_dir
              res.iis_rows = res.iis_rows + 1
            end
          end

          if matched then
            res.entries_total = res.entries_total + 1
            res.dated_entries = res.dated_entries + 1
            res.sized_entries = res.sized_entries + 1
            if is_dir then
              res.directory_entries = res.directory_entries + 1
            else
              res.file_entries = res.file_entries + 1
            end
          end
        end
      end
    end
  end

  return res
end

local function has_prose_or_app_tags(flat_lower)
  for i = 1, #PROSE_OR_APP_TAGS do
    if flat_lower:find(PROSE_OR_APP_TAGS[i], 1, true) then
      return true
    end
  end
  return false
end

local function scan_ul_index(flat_lower, body_truncated)
  local res = {
    has_ul = false,
    ul_closed = false,
    hr_framed = false,
    parent_links = 0,
    entries_total = 0,
    file_entries = 0,
    directory_entries = 0,
    external_links = 0,
    scan_truncated = false,
  }

  local ul_s = find_plain(flat_lower, "<ul", 1)
  if not ul_s then
    return res
  end
  local ch = flat_lower:sub(ul_s + 3, ul_s + 3)
  if ch ~= ">" and ch ~= " " then
    return res
  end
  local ul_gt = find_plain(flat_lower, ">", ul_s + 3)
  if not ul_gt or (ul_gt - ul_s) > MAX_TAG_BYTES then
    return res
  end
  res.has_ul = true

  local ul_close = find_plain(flat_lower, "</ul>", ul_gt + 1)
  local block
  if ul_close then
    res.ul_closed = true
    block = flat_lower:sub(ul_gt + 1, ul_close - 1)
    local before_hr = flat_lower:sub(math.max(1, ul_s - 64), ul_s):find("<hr", 1, true) ~= nil
    local after_hr = flat_lower:sub(ul_close + 5, math.min(#flat_lower, ul_close + 69)):find("<hr", 1, true) ~= nil
    res.hr_framed = before_hr and after_hr
  elseif body_truncated then
    block = flat_lower:sub(ul_gt + 1)
    local before_hr = flat_lower:sub(math.max(1, ul_s - 64), ul_s):find("<hr", 1, true) ~= nil
    res.hr_framed = before_hr
  else
    return res
  end

  local items_scanned = 0
  for item in block:gmatch("<li[^>]*>(.-)</li>") do
    items_scanned = items_scanned + 1
    if items_scanned > MAX_SCAN_ROWS then
      res.scan_truncated = true
      break
    end
    local href, label = extract_first_anchor(item)
    if href then
      if is_external_or_fragment_href(href) then
        res.external_links = res.external_links + 1
      elseif is_parent_link(href, label) then
        res.parent_links = res.parent_links + 1
      else
        res.entries_total = res.entries_total + 1
        if href:sub(-1) == "/" then
          res.directory_entries = res.directory_entries + 1
        else
          res.file_entries = res.file_entries + 1
        end
      end
    end
  end

  return res
end

local function analyze_directory_index(body_slice, body_truncated)
  local raw_lower = body_slice:lower()
  local flat_lower = raw_lower:gsub("[%c]+", " ")

  local title_text = strip_tags(extract_tag_inner(flat_lower, "title", 256))
  local h1_text = strip_tags(extract_tag_inner(flat_lower, "h1", 256))
  local h2_text = strip_tags(extract_tag_inner(flat_lower, "h2", 256))

  local title_std, title_strict, title_iis = match_index_heading_text(title_text)
  local h1_std, h1_strict, h1_iis = match_index_heading_text(h1_text)
  local h2_std, h2_strict, h2_iis = match_index_heading_text(h2_text)

  local heading_std = h1_std or h2_std
  local heading_strict = h1_strict or h2_strict
  local heading_iis = h1_iis or h2_iis

  local tbl = scan_table_index(flat_lower)
  local pre = scan_pre_index(raw_lower, body_truncated)
  local ul = scan_ul_index(flat_lower, body_truncated)

  local signals = {}
  local seen_signals = {}
  if title_std then add_signal(signals, seen_signals, "title_index_of") end
  if heading_std then add_signal(signals, seen_signals, "heading_index_of") end
  if title_iis and heading_iis then add_signal(signals, seen_signals, "iis_index_heading") end

  -- 1. Prefer HTML table index with dated+sized rows or explicit directory columns.
  if tbl.has_table and (title_std or heading_std) and (tbl.entries_total > 0 or (title_std and heading_std and (tbl.apache_sort_headers or tbl.index_table_columns))) then
    if tbl.apache_sort_headers then add_signal(signals, seen_signals, "apache_sort_headers") end
    if tbl.index_table_columns then add_signal(signals, seen_signals, "index_table_columns") end
    if tbl.entries_total > 0 then add_signal(signals, seen_signals, "dated_sized_table_rows") end
    if tbl.parent_links > 0 then add_signal(signals, seen_signals, "parent_directory_link") end
    return {
      matched = true,
      format = "html_table_index",
      signals = signals,
      scan_truncated = tbl.scan_truncated,
      counts = {
        entries_total = tbl.entries_total,
        file_entries = tbl.file_entries,
        directory_entries = tbl.directory_entries,
        parent_links = tbl.parent_links,
        dated_entries = tbl.dated_entries,
        sized_entries = tbl.sized_entries,
      },
    }
  end

  -- 2. Preformatted index (nginx, Apache classic <pre>, or IIS <pre>).
  local pre_title_ok = title_std or heading_std or (title_iis and heading_iis)
  if pre.has_pre and pre_title_ok and (pre.entries_total > 0 or (title_std and heading_std and (pre.apache_sort_headers or pre.pre_column_headers or (pre.hr_pre and pre.parent_links > 0)))) then
    if pre.hr_pre then add_signal(signals, seen_signals, "hr_pre_container") end
    if pre.apache_sort_headers then add_signal(signals, seen_signals, "apache_sort_headers") end
    if pre.pre_column_headers then add_signal(signals, seen_signals, "pre_column_headers") end
    if pre.entries_total > 0 then add_signal(signals, seen_signals, "dated_sized_pre_rows") end
    if pre.parent_links > 0 then add_signal(signals, seen_signals, "parent_directory_link") end
    local fmt = (pre.iis_rows > 0 or (title_iis and heading_iis)) and "iis_pre_index" or "pre_index"
    return {
      matched = true,
      format = fmt,
      signals = signals,
      scan_truncated = pre.scan_truncated,
      counts = {
        entries_total = pre.entries_total,
        file_entries = pre.file_entries,
        directory_entries = pre.directory_entries,
        parent_links = pre.parent_links,
        dated_entries = pre.dated_entries,
        sized_entries = pre.sized_entries,
      },
    }
  end

  -- 3. Simple <ul> listing (Python http.server / Apache non-FancyIndexing) with strict anti-lookalike corroboration.
  local has_address = flat_lower:find("<address>", 1, true) ~= nil or flat_lower:find("<address ", 1, true) ~= nil
  local clean_simple_page = not has_prose_or_app_tags(flat_lower)
  if ul.has_ul and title_strict and heading_strict and clean_simple_page and ul.external_links == 0 then
    local corroborated_ul = (ul.entries_total > 0 and (ul.hr_framed or ul.parent_links > 0 or has_address))
      or (ul.ul_closed and ul.hr_framed)
    if corroborated_ul then
      if ul.hr_framed then add_signal(signals, seen_signals, "hr_ul_container") end
      if ul.entries_total > 0 then add_signal(signals, seen_signals, "ul_entry_links") end
      if ul.parent_links > 0 then add_signal(signals, seen_signals, "parent_directory_link") end
      if has_address then add_signal(signals, seen_signals, "server_address_footer") end
      return {
        matched = true,
        format = "ul_index",
        signals = signals,
        scan_truncated = ul.scan_truncated,
        counts = {
          entries_total = ul.entries_total,
          file_entries = ul.file_entries,
          directory_entries = ul.directory_entries,
          parent_links = ul.parent_links,
          dated_entries = 0,
          sized_entries = 0,
        },
      }
    end
  end

  return {
    matched = false,
    format = "none",
    signals = signals,
    scan_truncated = false,
    counts = {
      entries_total = 0,
      file_entries = 0,
      directory_entries = 0,
      parent_links = tbl.parent_links + pre.parent_links + ul.parent_links,
      dated_entries = 0,
      sized_entries = 0,
    },
  }
end

local function build_wire_identity(resp, media_type, extra_signal)
  local server_prod, server_ver = parse_wire_server(resp.header_first("server"))
  local signals = { "http_status_" .. tostring(resp.status) }
  if media_type then
    signals[#signals + 1] = "content_type_" .. media_type:gsub("[^a-z0-9]+", "_")
  end
  if server_prod then
    signals[#signals + 1] = "server_header_present"
  end
  if extra_signal then
    signals[#signals + 1] = extra_signal
  end
  return {
    service = "http",
    product = server_prod,
    version = server_ver,
    confidence = (server_prod or extra_signal) and "medium" or "low",
    signals = signals,
    basis = "Derived strictly from the observed HTTP wire response; caller-supplied target identity is recorded separately.",
  }
end

local function observe_http_ls(ctx)
  local path = resolve_path_arg(ctx.args)
  local requested_root = (path == "/")

  local function base_obs(classification, resp, media_type)
    local obs = {
      inventory_only = true,
      proves_vulnerability = false,
      followed_entries = false,
      downloaded_files = false,
      checksums_computed = false,
      requested_root = requested_root,
      custom_path_selected = not requested_root,
      classification = classification,
      directory_index_observed = false,
    }
    if resp and resp.ok then
      obs.http_status = resp.status
      obs.body_bytes = resp.body_bytes
      obs.body_truncated = resp.body_truncated
      if media_type then
        obs.content_type = media_type
      end
    end
    return obs
  end

  local resp = ctx.http_get(path)
  if not resp.ok then
    return {
      identity = {
        confidence = "none",
        basis = "No HTTP response received over the target TCP endpoint.",
      },
      assessment = {
        verdict = "unknown",
        outcome = "unavailable",
        confidence = "none",
        summary = "HTTP GET request failed; directory-index configuration could not be observed.",
        observations = base_obs("request_failed", nil, nil),
      },
      reason = {
        code = resp.error_code or "request_failed",
        detail = resp.error or "HTTP request failed before a response was received.",
      },
    }
  end

  local status = resp.status
  local media_type = normalized_media_type(resp.header_first("content-type"))
  local auth_schemes = extract_auth_schemes(resp)
  local wire_identity = build_wire_identity(resp, media_type, nil)

  if status == 401 or status == 407 or (status ~= 200 and auth_schemes ~= nil) then
    local obs = base_obs("auth_required", resp, media_type)
    obs.auth_wall_reason = (status == 401 or status == 407) and ("http_status_" .. tostring(status)) or "auth_challenge_header"
    if auth_schemes then
      obs.auth_schemes = auth_schemes
    end
    return {
      identity = wire_identity,
      assessment = {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = "HTTP " .. tostring(status) .. " authentication challenge returned; no unauthenticated directory index observed.",
        observations = obs,
      },
      reason = {
        code = "auth_required",
        detail = "Endpoint requires authentication (HTTP " .. tostring(status) .. "); unauthenticated directory listing was not observed.",
      },
    }
  end

  if REDIRECT_STATUSES[status] then
    local location = resp.header_first("location")
    if is_login_redirect(location) then
      local obs = base_obs("auth_required", resp, media_type)
      obs.auth_wall_reason = "login_redirect"
      return {
        identity = wire_identity,
        assessment = {
          verdict = "unknown",
          outcome = "inconclusive",
          confidence = "none",
          summary = "HTTP " .. tostring(status) .. " redirected toward a login or SSO path; redirects are not followed.",
          observations = obs,
        },
        reason = {
          code = "auth_required",
          detail = "Endpoint redirected to a login or SSO location without serving an unauthenticated directory index.",
        },
      }
    end
    return {
      identity = wire_identity,
      assessment = {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = "HTTP " .. tostring(status) .. " redirect returned; redirects are not followed.",
        observations = base_obs("redirect", resp, media_type),
      },
      reason = {
        code = "redirect_not_followed",
        detail = "Endpoint returned a 3xx redirect; redirects are never followed by this observation.",
      },
    }
  end

  if status == 403 or status == 404 or status == 405 or status == 410 then
    local code = (status == 403) and "access_denied" or "not_found"
    return {
      identity = wire_identity,
      assessment = {
        verdict = "unknown",
        outcome = "not_matched",
        confidence = "high",
        summary = "HTTP " .. tostring(status) .. " returned; no unauthenticated directory index was served.",
        observations = base_obs(code, resp, media_type),
      },
      reason = {
        code = code,
        detail = "Endpoint returned HTTP " .. tostring(status) .. " rather than an unauthenticated directory index.",
      },
    }
  end

  if status ~= 200 then
    return {
      identity = wire_identity,
      assessment = {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = "Unexpected HTTP " .. tostring(status) .. " returned; directory-index state could not be determined.",
        observations = base_obs("unexpected_status", resp, media_type),
      },
      reason = {
        code = "unexpected_http_status",
        detail = "HTTP " .. tostring(status) .. " neither served a directory index nor confirmed absence.",
      },
    }
  end

  local is_html_like = (media_type == nil) or (media_type == "text/html") or (media_type == "application/xhtml+xml")
  if not is_html_like then
    return {
      identity = wire_identity,
      assessment = {
        verdict = "unknown",
        outcome = "not_matched",
        confidence = "high",
        summary = "HTTP 200 returned a non-HTML content type; not an HTML directory index.",
        observations = base_obs("non_html_content_type", resp, media_type),
      },
      reason = {
        code = "non_html_content_type",
        detail = "Response Content-Type is not HTML; HTML directory-index schema check did not match.",
      },
    }
  end

  local body = resp.body_slice or ""
  if #body == 0 then
    return {
      identity = wire_identity,
      assessment = {
        verdict = "unknown",
        outcome = "not_matched",
        confidence = "high",
        summary = "HTTP 200 returned an empty response body; no directory index observed.",
        observations = base_obs("empty_body", resp, media_type),
      },
      reason = {
        code = "empty_body",
        detail = "Empty HTTP 200 body does not contain a directory index.",
      },
    }
  end

  if is_binary_body(body) then
    return {
      identity = wire_identity,
      assessment = {
        verdict = "unknown",
        outcome = "not_matched",
        confidence = "high",
        summary = "HTTP 200 returned binary data rather than an HTML directory index.",
        observations = base_obs("binary_body", resp, media_type),
      },
      reason = {
        code = "binary_body",
        detail = "Response body contains binary data and is not an HTML directory index.",
      },
    }
  end

  local flat_lower = body:lower():gsub("[%c]+", " ")
  local is_login, login_reason = detect_html_login_wall(flat_lower)
  if is_login then
    local obs = base_obs("auth_required", resp, media_type)
    obs.auth_wall_reason = login_reason
    return {
      identity = wire_identity,
      assessment = {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = "HTTP 200 presented an HTML login wall; no unauthenticated directory index observed.",
        observations = obs,
      },
      reason = {
        code = "auth_required",
        detail = "HTTP 200 response matched an HTML login wall (" .. login_reason .. ").",
      },
    }
  end

  local parsed = analyze_directory_index(body, resp.body_truncated)
  local counts_complete = (not resp.body_truncated) and (not parsed.scan_truncated)

  if parsed.matched then
    local cls = resp.body_truncated and "directory_index_truncated" or "directory_index_observed"
    local obs = base_obs(cls, resp, media_type)
    obs.directory_index_observed = true
    obs.index_format = parsed.format
    obs.schema_signals = parsed.signals
    obs.counts = parsed.counts
    obs.counts_complete = counts_complete
    local idx_identity = build_wire_identity(resp, media_type, "index_schema_" .. parsed.format)
    local detail = resp.body_truncated
      and "Corroborated directory-index schema observed before response body truncation; entry counts are lower bounds and index presence alone does not establish a vulnerability."
      or "Corroborated unauthenticated directory-index configuration observed; index presence alone does not establish a vulnerability."
    return {
      identity = idx_identity,
      assessment = {
        verdict = "unknown",
        outcome = "observed",
        confidence = resp.body_truncated and "medium" or "high",
        summary = string.format(
          "Observed unauthenticated HTTP directory index (%s; %d entries: %d files, %d directories%s); configuration observation only.",
          parsed.format,
          parsed.counts.entries_total,
          parsed.counts.file_entries,
          parsed.counts.directory_entries,
          counts_complete and "" or ", truncated"
        ),
        observations = obs,
      },
      reason = {
        code = resp.body_truncated and "observation_only_truncated" or "observation_only",
        detail = detail,
      },
    }
  end

  if resp.body_truncated then
    local obs = base_obs("truncated_inconclusive", resp, media_type)
    obs.index_format = "none"
    obs.counts_complete = false
    if #parsed.signals > 0 then
      obs.schema_signals = parsed.signals
    end
    return {
      identity = wire_identity,
      assessment = {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = "HTTP 200 response exceeded read limit before corroborating directory-index schema signals were complete.",
        observations = obs,
      },
      reason = {
        code = "response_truncated",
        detail = "Response body was truncated at the bounded read limit before directory-index schema corroboration could complete.",
      },
    }
  end

  local obs = base_obs("not_directory_index", resp, media_type)
  obs.index_format = "none"
  obs.counts_complete = true
  if #parsed.signals > 0 then
    obs.schema_signals = parsed.signals
  end
  return {
    identity = wire_identity,
    assessment = {
      verdict = "unknown",
      outcome = "not_matched",
      confidence = "high",
      summary = "HTTP 200 HTML response did not match corroborated directory-index schema signals.",
      observations = obs,
    },
    reason = {
      code = "not_directory_index",
      detail = "Response lacked corroborated directory-index schema markers.",
    },
  }
end

local MODULE_SPEC = {
  id = "http-ls",
  name = "HTTP Directory Index Configuration Observer",
  transport = "tcp",
  capabilities = { "http.get" },
  tls_policy = "any",
  dispatch = {
    default_mode = "permissive",
    allowed_modes = { "disabled", "permissive", "identity-filtered" },
  },
  identity = {
    services = {
      "http",
      "https",
      "http-alt",
      "https-alt",
      "http-proxy",
      "https-proxy",
      "ssl/http",
      "ssl/https",
      "http-mgmt",
      "https-mgmt",
      "www",
      "www-http",
    },
    products = {},
    advisory_ports = { 80, 443, 8000, 8008, 8080, 8443 },
  },
  limits = {
    max_requests = 1,
    max_path_bytes = MAX_PATH_BYTES,
    max_read_bytes = 16384,
    max_string_bytes = 256,
    max_output_bytes = 8192,
  },
  validate_args = validate_module_args,
  observe = observe_http_ls,
}

return ObservationCore.compose(MODULE_SPEC)
