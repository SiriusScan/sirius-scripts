-- Read-only native Sirius observation spec for Apache HBase Master HTTP
-- status pages (native replacement for retained/nse/hbase-master-info.nse).
--
-- Composed with scribe/authoring/compose.py against observation_template.lua.
-- Issues a single fixed endpoint-bound credential-free GET /master.jsp,
-- corroborates HBase Master HTML structure and validated public version
-- fields, and omits peer addresses, table names, environment details, process
-- or build users, and logs. Never crawls, follows links or redirects, runs
-- commands, inspects unrelated resources, or asserts vulnerabilities.
--
-- Observation only: always returns verdict = "unknown" with zero findings.

local FIXED_PATH = "/master.jsp"
local MAX_TAG_SCAN_BYTES = 512
local MAX_ROWS = 96
local MAX_ROW_SLICE = 1024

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

local SAFE_VERSION_SUFFIXES = {
  "^%-snapshot$",
  "^%-alpha%-?%d*$",
  "^%-beta%-?%d*$",
  "^%-rc%-?%d+$",
  "^%-m%-?%d+$",
  "^%-hadoop%d+[%.%d]*$",
  "^%-cdh%d+[u%.%d]*$",
  "^%-hdp%d+[%.%d]*$",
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
  if #s > 512 then
    s = s:sub(1, 512)
  end
  return collapse_ws(s:gsub("<[^>]*>", " "))
end

-- Work around pinned golua string.find(..., init, true) returning init-relative
-- offsets when init > 1, while remaining identical under standard Lua 5.4.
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
  return ch == ">" or ch == " " or ch == "/"
end

local function find_next_tag(s, prefix, init)
  local pos = init or 1
  local iters = 0
  while pos <= #s and iters < 64 do
    iters = iters + 1
    local idx = find_plain(s, prefix, pos)
    if not idx then
      return nil
    end
    if is_tag_boundary(s, idx + #prefix) then
      return idx
    end
    pos = idx + #prefix
  end
  return nil
end

local function min_present(...)
  local best = nil
  for i = 1, select("#", ...) do
    local v = select(i, ...)
    if v and (best == nil or v < best) then
      best = v
    end
  end
  return best
end

local function normalized_media_type(raw)
  if type(raw) ~= "string" or raw == "" then
    return nil
  end
  local before_semi = raw:match("^([^;]+)")
  if not before_semi then
    return nil
  end
  local media = trim_ws(before_semi):lower()
  if media:match("^[a-z0-9][a-z0-9%+%.%-]*/[a-z0-9][a-z0-9%+%.%-]*$") then
    return media
  end
  return nil
end

local function auth_scheme_only(raw)
  if type(raw) ~= "string" or raw == "" then
    return nil
  end
  local scheme = trim_ws(raw):match("^([a-zA-Z][a-zA-Z0-9%-_]*)")
  return scheme and scheme:lower() or "present"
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
    local cut = min_present(
      find_plain(lower, "/", after_scheme),
      find_plain(lower, "?", after_scheme),
      find_plain(lower, "#", after_scheme)
    )
    rest = cut and lower:sub(cut) or ""
  end

  local qpos = rest:find("?", 1, true)
  local fpos = rest:find("#", 1, true)
  local path_end = min_present(qpos, fpos) or (#rest + 1)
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

local function extract_elements(flat_lower, tag_name, max_open_len, max_inner_len, max_matches)
  local open_prefix = "<" .. tag_name
  local close_tag = "</" .. tag_name .. ">"
  local results = {}
  local pos = 1
  local attempts = 0
  local scan_iters = 0
  local limit_attempts = math.max(max_matches * 4, 24)

  while scan_iters < 512 and attempts < limit_attempts and #results < max_matches do
    scan_iters = scan_iters + 1
    local start_pos = find_plain(flat_lower, open_prefix, pos)
    if not start_pos then
      break
    end
    local after_idx = start_pos + #open_prefix
    if is_tag_boundary(flat_lower, after_idx) then
      attempts = attempts + 1
      local gt_pos = find_plain(flat_lower, ">", after_idx)
      if not gt_pos or (gt_pos - start_pos) > max_open_len then
        pos = after_idx
      else
        local close_pos = find_plain(flat_lower, close_tag, gt_pos + 1)
        if close_pos and (close_pos - gt_pos) <= max_inner_len then
          results[#results + 1] = {
            open_tag = flat_lower:sub(start_pos, gt_pos),
            inner = flat_lower:sub(gt_pos + 1, close_pos - 1),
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
  return results
end

local function extract_href_attr(open_tag_lower)
  local s, e = open_tag_lower:find("[%s]href%s*=%s*")
  if not s then
    return nil
  end
  local q = open_tag_lower:sub(e + 1, e + 1)
  if q == '"' or q == "'" then
    local close = find_plain(open_tag_lower, q, e + 2)
    return close and trim_ws(open_tag_lower:sub(e + 2, close - 1)) or nil
  end
  local val = open_tag_lower:match("^([^%s>\"']+)", e + 1)
  return val and trim_ws(val) or nil
end

local function detect_html_login_wall(flat_lower, titles)
  local input_count = 0
  for tag in flat_lower:gmatch("<input[^>]*>") do
    input_count = input_count + 1
    if input_count > 128 then
      break
    end
    if #tag <= MAX_TAG_SCAN_BYTES and tag:find("type%s*=%s*[\"']?password[\"']?") then
      return true, "html_login_form"
    end
  end

  local title = titles[1] and strip_tags(titles[1].inner) or ""
  local is_master_prefixed = title:find("^hbase%s+master%f[%W]") ~= nil or title:find("^master%s*:") ~= nil
  local login_title = (not is_master_prefixed) and (
    title:find("%f[%a]sign%s*in%f[%A]") ~= nil
    or title:find("%f[%a]log%s*in%f[%A]") ~= nil
    or title:find("%f[%a]login%f[%A]") ~= nil
    or title:find("single%s+sign%-on") ~= nil
    or title:find("authentication%s+required") ~= nil
  )

  local has_form = false
  local form_count = 0
  for tag in flat_lower:gmatch("<form[^>]*>") do
    has_form = true
    form_count = form_count + 1
    if form_count > 16 then
      break
    end
    if #tag <= MAX_TAG_SCAN_BYTES and (
      tag:find("login") or tag:find("signin") or tag:find("sign%-in")
      or tag:find("logon") or tag:find("auth") or tag:find("sso")
    ) then
      if input_count > 0 or login_title then
        return true, "html_login_form"
      end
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

local function is_soft_404_html(flat_lower, titles, h1s)
  for _, el in ipairs(titles) do
    if looks_like_error_heading(strip_tags(el.inner)) then
      return true
    end
  end
  for _, el in ipairs(h1s) do
    if looks_like_error_heading(strip_tags(el.inner)) then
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

local function parse_validated_version(raw)
  if type(raw) ~= "string" or raw == "" then
    return nil
  end
  local tok = raw:match("^%s*([^,%s]+)")
  if not tok or #tok < 3 or #tok > 32 then
    return nil
  end
  if tok:find("..", 1, true) or tok:match("[%.%-]$") then
    return nil
  end
  local core, rest = tok:match("^(%d+%.%d+[%.%d]*)(.*)$")
  if not core or core:match("%.$") then
    return nil
  end
  if rest == "" then
    return core
  end
  local lower_rest = rest:lower()
  for i = 1, #SAFE_VERSION_SUFFIXES do
    if lower_rest:match(SAFE_VERSION_SUFFIXES[i]) then
      return tok
    end
  end
  return nil
end

local function is_load_average_value(raw)
  if type(raw) ~= "string" or raw == "" then
    return false
  end
  local s = collapse_ws(raw):lower()
  if s == "nan" then
    return true
  end
  local num = s:match("^(%d+%.?%d*)$")
  if not num or num:sub(-1) == "." then
    return false
  end
  local n = tonumber(num)
  return n ~= nil and n >= 0
end

local function extract_table_pairs(flat_body, flat_lower, body_truncated)
  local rows_out = {}
  if #flat_body ~= #flat_lower then
    return rows_out
  end

  local pos = 1
  local rows = 0
  local iters = 0
  while pos <= #flat_lower and rows < MAX_ROWS and iters < 384 do
    iters = iters + 1
    local tr_s = find_next_tag(flat_lower, "<tr", pos)
    if not tr_s then
      break
    end
    local tr_gt = find_plain(flat_lower, ">", tr_s + 3)
    if not tr_gt then
      break
    end
    if tr_gt - tr_s > MAX_TAG_SCAN_BYTES then
      pos = tr_s + 3
    else
      rows = rows + 1
      local close_tr = find_plain(flat_lower, "</tr>", tr_gt + 1)
      local next_tr = find_next_tag(flat_lower, "<tr", tr_gt + 1)
      local close_tbl = find_plain(flat_lower, "</table>", tr_gt + 1)
      local row_end = min_present(close_tr, next_tr, close_tbl)

      if not row_end then
        if body_truncated then
          break
        end
        row_end = #flat_lower + 1
      end

      local slice_limit = tr_gt + MAX_ROW_SLICE
      local slice_truncated = (row_end - 1) > slice_limit
      local slice_end = math.min(row_end - 1, slice_limit)
      if slice_end > tr_gt then
        local row_l = flat_lower:sub(tr_gt + 1, slice_end)
        local row_r = flat_body:sub(tr_gt + 1, slice_end)
        local cells = {}
        local cpos = 1
        local citers = 0
        while cpos <= #row_l and #cells < 3 and citers < 12 do
          citers = citers + 1
          local cs = min_present(find_next_tag(row_l, "<td", cpos), find_next_tag(row_l, "<th", cpos))
          if not cs then
            break
          end
          local cgt = find_plain(row_l, ">", cs + 3)
          if not cgt or cgt - cs > MAX_TAG_SCAN_BYTES then
            break
          end
          local close_td = find_plain(row_l, "</td>", cgt + 1)
          local close_th = find_plain(row_l, "</th>", cgt + 1)
          local next_td = find_next_tag(row_l, "<td", cgt + 1)
          local next_th = find_next_tag(row_l, "<th", cgt + 1)
          local cend = min_present(close_td, close_th, next_td, next_th)
          if not cend then
            if slice_truncated then
              break
            end
            cend = #row_l + 1
          end
          cells[#cells + 1] = strip_tags(row_r:sub(cgt + 1, cend - 1))
          cpos = (cend == close_td or cend == close_th) and (cend + 5) or cend
        end

        if #cells >= 2 and cells[1] ~= "" then
          local label = trim_ws(cells[1]:lower():gsub(":%s*$", ""))
          local val = (#cells >= 3 and cells[2] == ":") and cells[3] or (cells[2] ~= ":" and cells[2] or "")
          if label ~= "" and val ~= "" then
            rows_out[#rows_out + 1] = { label = label, value = val }
          end
        end
      end

      if row_end == close_tr then
        pos = close_tr + 5
      elseif row_end == close_tbl then
        pos = close_tbl + 8
      else
        pos = row_end
      end
    end
  end
  return rows_out
end

local function is_other_hbase_heading(text)
  local role = text:match("^hbase%s+(.+)$") or text
  return role:find("^region%s*server%f[%W]") ~= nil
    or role:find("^thrift%s*server%f[%W]") ~= nil
    or role:find("^rest%s*server%f[%W]") ~= nil
    or role:find("^stargate%f[%W]") ~= nil
end

local function analyze_hbase_master_html(head, flat_lower, titles, body_truncated)
  local flat_body = head:gsub("[%c]+", " ")
  local h1s = extract_elements(flat_lower, "h1", 256, 512, 4)

  local signals = {}
  local seen = {}
  local master_id_count = 0
  local explicit_master_id = false
  local hbase_id_count = 0
  local master_structure_count = 0
  local other_hbase_component = false

  local function record(name, is_master_id, is_hbase_id, is_master_struct)
    if seen[name] then
      return
    end
    seen[name] = true
    signals[#signals + 1] = name
    if is_master_id then
      master_id_count = master_id_count + 1
    end
    if is_hbase_id then
      hbase_id_count = hbase_id_count + 1
    end
    if is_master_struct then
      master_structure_count = master_structure_count + 1
    end
  end

  local has_error_heading = false
  for _, el in ipairs(titles) do
    local text = strip_tags(el.inner)
    if looks_like_error_heading(text) then
      has_error_heading = true
    elseif is_other_hbase_heading(text) then
      other_hbase_component = true
    end
  end
  for _, el in ipairs(h1s) do
    local text = strip_tags(el.inner)
    if looks_like_error_heading(text) then
      has_error_heading = true
    elseif is_other_hbase_heading(text) then
      other_hbase_component = true
    end
  end

  if not has_error_heading and not other_hbase_component then
    for _, el in ipairs(titles) do
      local text = strip_tags(el.inner)
      if text:find("^hbase%s+master%f[%W]") then
        explicit_master_id = true
        record("hbase_master_title", true, true, false)
        break
      elseif text:find("^master%s*:") then
        record("master_title", true, false, false)
        break
      end
    end
    for _, el in ipairs(h1s) do
      local text = strip_tags(el.inner)
      if text:find("^hbase%s+master%f[%W]") then
        explicit_master_id = true
        record("master_heading", true, true, false)
        break
      elseif text:find("^master%s*:") or text:find("^master%s+") then
        record("master_heading", true, false, false)
        break
      end
    end
  end

  local sections = {
    master_attributes = false,
    software_attributes = false,
    catalog_tables = false,
    user_tables = false,
    region_servers = false,
    dead_region_servers = false,
    backup_masters = false,
  }

  for _, tag_name in ipairs({ "h2", "h3" }) do
    local headings = extract_elements(flat_lower, tag_name, 256, 256, 24)
    for _, el in ipairs(headings) do
      local text = strip_tags(el.inner)
      if text == "master attributes" then
        sections.master_attributes = true
        record("section_master_attributes", false, false, true)
      elseif text == "software attributes" then
        sections.software_attributes = true
        record("section_software_attributes", false, false, false)
      elseif text == "catalog tables" then
        sections.catalog_tables = true
        record("section_catalog_tables", false, false, true)
      elseif text == "user tables" then
        sections.user_tables = true
        record("section_user_tables", false, false, true)
      elseif text == "region servers" then
        sections.region_servers = true
        record("section_region_servers", false, false, true)
      elseif text == "dead region servers" then
        sections.dead_region_servers = true
        record("section_dead_region_servers", false, false, true)
      elseif text == "backup masters" then
        sections.backup_masters = true
        record("section_backup_masters", false, false, true)
      elseif not explicit_master_id and (text:find("^region%s*server%s+attributes$") or text == "online regions"
        or text == "thrift attributes" or text == "rest attributes") then
        other_hbase_component = true
      end
    end
  end

  if flat_lower:find("/static/hbase", 1, true)
    or flat_lower:find("hbase.apache.org", 1, true)
    or flat_lower:find("lucene-hadoop/hbase", 1, true) then
    record("hbase_branding", false, true, false)
  end

  local anchors = extract_elements(flat_lower, "a", MAX_TAG_SCAN_BYTES, 96, 64)
  for _, el in ipairs(anchors) do
    local href = extract_href_attr(el.open_tag)
    if href and href ~= "" then
      local base = href:match("^([^?#]+)") or ""
      if base == "zk.jsp" or base:sub(-7) == "/zk.jsp" then
        record("zk_dump_link", false, false, true)
      end
      if href:match("^https?://hbase%.apache%.org") then
        record("hbase_branding", false, true, false)
      end
    end
  end

  local hbase_version = nil
  local hadoop_version = nil
  local rows = extract_table_pairs(flat_body, flat_lower, body_truncated)
  for _, row in ipairs(rows) do
    local k = row.label
    local v = row.value
    if k == "attribute name" and v:lower() == "value" then
      record("attribute_table_header", false, false, false)
    elseif k == "hbase version" then
      if not hbase_version then
        hbase_version = parse_validated_version(v)
      end
      if hbase_version then
        record("hbase_version_field", false, true, false)
      end
    elseif k == "hbase compiled" then
      record("hbase_compiled_field", false, true, false)
    elseif k == "hadoop version" then
      if not hadoop_version then
        hadoop_version = parse_validated_version(v)
      end
      if hadoop_version then
        record("hadoop_version_field", false, false, false)
      end
    elseif k == "hadoop compiled" then
      record("hadoop_compiled_field", false, false, false)
    elseif k == "hbase root directory" then
      record("hbase_root_directory_field", false, true, true)
    elseif k == "load average" or k == "average load" then
      if is_load_average_value(v) then
        record("load_average_field", false, false, true)
      end
    elseif k == "zookeeper quorum" then
      record("zookeeper_quorum_field", false, false, false)
    elseif k == "zookeeper base path" then
      record("zookeeper_base_path_field", false, false, false)
    end
  end

  table.sort(signals)
  local section_count = 0
  for _, present in pairs(sections) do
    if present then
      section_count = section_count + 1
    end
  end

  local matched = (not other_hbase_component)
    and (master_id_count >= 1)
    and (hbase_id_count >= 1)
    and (master_structure_count >= 1)
    and (#signals >= 3)
  local soft_404 = (not matched) and is_soft_404_html(flat_lower, titles, h1s)

  return {
    matched = matched,
    other_hbase_component = other_hbase_component and not matched,
    soft_404 = soft_404,
    explicit_master_id = explicit_master_id,
    signals = signals,
    hbase_version = hbase_version,
    hadoop_version = hadoop_version,
    sections = sections,
    section_count = section_count,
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

local MODULE_SPEC = {
  id = "hbase-master-info",
  name = "Apache HBase Master HTTP Status Observation",
  transport = "tcp",
  capabilities = { "http.get" },
  tls_policy = "any",
  dispatch = {
    default_mode = "permissive",
    allowed_modes = { "disabled", "permissive", "identity-filtered" },
  },
  identity = {
    services = {
      "hbase-master",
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
      "hbase",
      "apache hadoop hbase",
      "apache hbase master",
      "hbase master",
      "hbase-master",
      "jetty",
      "mort bay jetty",
      "eclipse jetty",
    },
    advisory_ports = { 60010, 16010 },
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
        return false, "unsupported argument '" .. tostring(k) .. "' (request path is fixed to " .. FIXED_PATH .. ")"
      end
    end
    return true
  end,
  observe = function(ctx)
    local res = ctx.http_get(FIXED_PATH)
    if not res.ok then
      return make_result(
        { confidence = "none", basis = "No valid HTTP response was received." },
        "unavailable",
        "none",
        "Single bounded HTTP GET to " .. FIXED_PATH .. " did not return a valid HTTP response.",
        {
          checked_path = FIXED_PATH,
          classification = "request_failed",
          error_code = res.error_code or "transport_error",
        },
        res.error_code or "request_failed",
        res.error or "HTTP request failed before a response was received."
      )
    end

    local status = res.status
    local media_type = normalized_media_type(res.header_first("content-type"))
    local auth_scheme = auth_scheme_only(res.header_first("www-authenticate"))
      or auth_scheme_only(res.header_first("proxy-authenticate"))
    local http_id = {
      service = ctx.target.tls and "https" or "http",
      confidence = "low",
      signals = { "http_status_" .. tostring(status) },
      basis = "Observed an HTTP response over the target TCP endpoint.",
    }

    local function base_obs(classification)
      local obs = {
        checked_path = FIXED_PATH,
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

    if status == 401 or status == 407 or (status ~= 200 and auth_scheme) then
      local obs = base_obs("auth_required")
      obs.auth_wall_reason = (status == 401 or status == 407)
        and ("http_status_" .. tostring(status))
        or "auth_challenge_header"
      if auth_scheme then
        obs.www_authenticate_scheme = auth_scheme
      end
      return make_result(
        http_id,
        "inconclusive",
        "none",
        "HTTP " .. tostring(status) .. " authentication challenge at " .. FIXED_PATH .. "; no credentials were sent.",
        obs,
        "auth_required",
        "Endpoint returned an HTTP authentication challenge without unauthenticated HBase Master status."
      )
    end

    if REDIRECT_STATUSES[status] then
      if is_login_redirect(res.header_first("location")) then
        local obs = base_obs("auth_required")
        obs.auth_wall_reason = "login_redirect"
        return make_result(
          http_id,
          "inconclusive",
          "none",
          "HTTP " .. tostring(status) .. " redirected " .. FIXED_PATH .. " to a login endpoint; redirects are not followed.",
          obs,
          "auth_required",
          "Endpoint redirected to a login or SSO path; redirects are not followed."
        )
      end
      return make_result(
        http_id,
        "inconclusive",
        "none",
        "HTTP " .. tostring(status) .. " redirect returned for " .. FIXED_PATH .. "; redirects are not followed.",
        base_obs("redirect"),
        "redirect_not_followed",
        "Endpoint returned a 3xx redirect without serving an HBase Master status page directly."
      )
    end

    if status == 403 then
      return make_result(
        http_id,
        "inconclusive",
        "none",
        "HTTP 403 access denied at " .. FIXED_PATH .. "; HBase Master status could not be inspected.",
        base_obs("access_denied"),
        "access_denied",
        "HTTP 403 denied access to " .. FIXED_PATH .. "."
      )
    end

    if status == 404 or status == 405 or status == 410 then
      return make_result(
        http_id,
        "not_matched",
        "high",
        "HTTP " .. tostring(status) .. " at " .. FIXED_PATH .. "; Apache HBase Master status page was not served.",
        base_obs("not_found"),
        "not_found",
        "HTTP " .. tostring(status) .. " did not serve " .. FIXED_PATH .. "."
      )
    end

    if status ~= 200 then
      return make_result(
        http_id,
        "inconclusive",
        "none",
        "Unexpected HTTP " .. tostring(status) .. " at " .. FIXED_PATH .. "; HBase Master presence could not be determined.",
        base_obs("unexpected_status"),
        "unexpected_http_status",
        "HTTP " .. tostring(status) .. " neither corroborated HBase Master nor confirmed absence."
      )
    end

    local head = res.body_slice or ""
    if #head == 0 or trim_ws(head) == "" then
      return make_result(
        http_id,
        "not_matched",
        "high",
        "HTTP 200 at " .. FIXED_PATH .. " returned an empty body.",
        base_obs("empty_response"),
        "empty_response",
        "Empty HTTP 200 body contained no HBase Master status markup."
      )
    end

    if is_binary_body(head) then
      return make_result(
        http_id,
        "not_matched",
        "high",
        "HTTP 200 at " .. FIXED_PATH .. " returned binary content rather than HTML.",
        base_obs("non_text_body"),
        "non_text_body",
        "Binary HTTP 200 response did not match HTML HBase Master status markup."
      )
    end

    if media_type ~= nil and media_type ~= "text/html" and media_type ~= "application/xhtml+xml" then
      return make_result(
        http_id,
        "not_matched",
        "high",
        "HTTP 200 at " .. FIXED_PATH .. " returned non-HTML media type " .. media_type .. ".",
        base_obs("non_html_content_type"),
        "non_html_content_type",
        "Non-HTML content type is ignored to avoid false-positive HBase Master parsing."
      )
    end

    local flat_lower = head:lower():gsub("[%c]+", " ")
    local titles = extract_elements(flat_lower, "title", 256, 256, 2)
    local is_login, login_reason = detect_html_login_wall(flat_lower, titles)
    if is_login then
      local obs = base_obs("auth_required")
      obs.auth_wall_reason = login_reason
      return make_result(
        http_id,
        "inconclusive",
        "none",
        "HTTP 200 at " .. FIXED_PATH .. " presented an HTML login wall.",
        obs,
        "auth_required",
        "HTTP 200 response matched an HTML login wall (" .. login_reason .. ")."
      )
    end

    if auth_scheme then
      local obs = base_obs("auth_required")
      obs.auth_wall_reason = "auth_challenge_header"
      obs.www_authenticate_scheme = auth_scheme
      return make_result(
        http_id,
        "inconclusive",
        "none",
        "HTTP 200 at " .. FIXED_PATH .. " included an authentication challenge header.",
        obs,
        "auth_required",
        "Authentication challenge header on HTTP 200 response prevented unauthenticated corroboration."
      )
    end

    local analysis = analyze_hbase_master_html(head, flat_lower, titles, res.body_truncated == true)

    if analysis.matched then
      local obs = base_obs("hbase_master_status")
      obs.matched_signal_count = #analysis.signals
      obs.matched_signals = analysis.signals
      obs.sections_detected_count = analysis.section_count
      obs.master_attributes_section = analysis.sections.master_attributes
      obs.software_attributes_section = analysis.sections.software_attributes
      obs.catalog_tables_section = analysis.sections.catalog_tables
      obs.user_tables_section = analysis.sections.user_tables
      obs.region_servers_section = analysis.sections.region_servers
      obs.dead_region_servers_section = analysis.sections.dead_region_servers
      obs.backup_masters_section = analysis.sections.backup_masters
      if analysis.hbase_version then
        obs.hbase_version = analysis.hbase_version
      end
      if analysis.hadoop_version then
        obs.hadoop_version = analysis.hadoop_version
      end

      local summary = "Corroborated Apache HBase Master status page at " .. FIXED_PATH
      if analysis.hbase_version then
        summary = summary .. " (HBase " .. analysis.hbase_version .. ")"
      end
      summary = summary .. ". Observation only; vulnerability verdict is unknown."

      return make_result(
        {
          service = "hbase-master",
          product = "Apache HBase",
          version = analysis.hbase_version,
          confidence = "high",
          signals = analysis.signals,
          basis = "Corroborated Apache HBase Master status structure on HTTP 200 at " .. FIXED_PATH .. ".",
        },
        "observed",
        "high",
        summary,
        obs,
        "observation_only",
        "Positive Apache HBase Master observation recorded; vulnerability verdict remains unknown."
      )
    end

    if analysis.other_hbase_component then
      return make_result(
        http_id,
        "not_matched",
        "high",
        "HTTP 200 at " .. FIXED_PATH .. " matched another HBase component rather than HBase Master.",
        base_obs("other_hbase_component"),
        "other_hbase_component",
        "HTML status page identified a non-Master HBase component (such as RegionServer, Thrift, or REST)."
      )
    end

    if analysis.soft_404 then
      return make_result(
        http_id,
        "not_matched",
        "high",
        "HTTP 200 at " .. FIXED_PATH .. " matched soft-404 indicators and did not corroborate HBase Master.",
        base_obs("soft_404"),
        "soft_404",
        "Soft-404 HTTP 200 response lacked corroborating Apache HBase Master markers."
      )
    end

    if res.body_truncated == true then
      local obs = base_obs("truncated_response")
      if #analysis.signals > 0 then
        obs.partial_signals = analysis.signals
      end
      return make_result(
        http_id,
        "inconclusive",
        "none",
        "HTTP 200 at " .. FIXED_PATH .. " was truncated at " .. tostring(ctx.limits.max_read_bytes) .. " bytes before corroboration.",
        obs,
        "truncated_response",
        "Bounded HTTP body slice was truncated before positive HBase Master corroboration could be completed."
      )
    end

    if analysis.explicit_master_id then
      local obs = base_obs("insufficient_corroboration")
      obs.partial_signals = analysis.signals
      return make_result(
        http_id,
        "inconclusive",
        "none",
        "HTTP 200 at " .. FIXED_PATH .. " contained an HBase Master heading without corroborating structure.",
        obs,
        "insufficient_corroboration",
        "HBase Master title or heading without corroborating Master sections and attributes is inconclusive."
      )
    end

    return make_result(
      http_id,
      "not_matched",
      "high",
      "HTTP 200 at " .. FIXED_PATH .. " did not match Apache HBase Master status markers.",
      base_obs("not_hbase_master"),
      "not_hbase_master",
      "HTTP 200 HTML response lacked Apache HBase Master-specific identity and status structure."
    )
  end,
}

return ObservationCore.compose(MODULE_SPEC)
