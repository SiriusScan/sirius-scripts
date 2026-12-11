-- Read-only native Sirius observation spec for Apache Hadoop TaskTracker HTTP
-- status pages (native replacement for nse/hadoop-tasktracker-info.nse).
--
-- Composed with scribe/authoring/compose.py against observation_template.lua.
-- Verifies Apache Hadoop TaskTracker presence using positive TaskTracker-specific
-- HTML corroboration in a single bounded HTTP GET request. Prioritizes version,
-- revision, compile date, and static status structure evidence; never enumerates
-- cluster nodes, job/task contents, logs, usernames, or target lists; never
-- sends credentials, follows redirects, or follows links.
--
-- Inventory/discovery observation only: always returns verdict = "unknown" with
-- no vulnerability findings, keeping validated policy or CVE determinations
-- independent of service identity.

local DEFAULT_PATH = "/tasktracker.jsp"
local MAX_PATH_BYTES = 256
local MAX_TAG_SCAN_BYTES = 512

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
  "/wp%-login%.php",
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
  local collapsed = s:gsub("[%c%s]+", " ")
  return trim_ws(collapsed)
end

local function is_valid_origin_path(path)
  if type(path) ~= "string" or #path == 0 or #path > MAX_PATH_BYTES then
    return false
  end
  if path:sub(1, 1) ~= "/" or path:sub(1, 2) == "//" then
    return false
  end
  if path:find("#", 1, true) or path:find("\\", 1, true) then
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
  local rel_start, rel_end = s:sub(init):find(needle, 1, true)
  if not rel_start then
    return nil
  end
  return init + rel_start - 1, init + rel_end - 1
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
  if scheme then
    return scheme:lower()
  end
  return "present"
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
    local scheme_sep = lower:find("://", 1, true)
    local after_scheme = scheme_sep + 3
    local slash = find_plain(lower, "/", after_scheme)
    local qmark = find_plain(lower, "?", after_scheme)
    local fmark = find_plain(lower, "#", after_scheme)
    local cut = nil
    for _, idx in ipairs({ slash, qmark, fmark }) do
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
  local query_part = ""
  if qpos then
    local query_end = (fpos and fpos > qpos) and (fpos - 1) or #rest
    query_part = rest:sub(qpos + 1, query_end)
  end

  for i = 1, #LOGIN_PATH_MARKERS do
    if path_part:find(LOGIN_PATH_MARKERS[i]) then
      return true
    end
  end

  if query_part ~= "" then
    local has_return_param = query_part:find("returnurl=", 1, true)
      or query_part:find("redirect_uri=", 1, true)
      or query_part:find("samlrequest=", 1, true)
    if has_return_param and (
      lower:find("login", 1, true)
      or lower:find("signin", 1, true)
      or lower:find("auth", 1, true)
      or lower:find("sso", 1, true)
      or lower:find("oauth", 1, true)
      or lower:find("saml", 1, true)
    ) then
      return true
    end
  end

  return false
end

local function strip_tags(s)
  if type(s) ~= "string" then
    return ""
  end
  return collapse_ws(s:gsub("<[^>]*>", " "))
end

local function extract_tag_inners(flat_lower, tag_name, max_span, max_matches)
  local open_prefix = "<" .. tag_name
  local close_tag = "</" .. tag_name .. ">"
  local results = {}
  local pos = 1
  local attempts = 0
  local scan_iters = 0
  local limit_attempts = math.max(max_matches * 4, 16)

  while scan_iters < 512 and attempts < limit_attempts and #results < max_matches do
    scan_iters = scan_iters + 1
    local start_pos = find_plain(flat_lower, open_prefix, pos)
    if not start_pos then
      break
    end
    local after_idx = start_pos + #open_prefix
    local next_char = flat_lower:sub(after_idx, after_idx)
    if next_char == ">" or next_char == " " or next_char == "/" then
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

local function detect_html_login_wall(flat_lower)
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

  local titles = extract_tag_inners(flat_lower, "title", 256, 2)
  local title = titles[1] and strip_tags(titles[1]) or ""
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
    if #tag <= MAX_TAG_SCAN_BYTES then
      if tag:find("login") or tag:find("signin") or tag:find("sign%-in") or tag:find("logon") or tag:find("auth") or tag:find("sso") then
        if input_count > 0 or login_title then
          return true, "html_login_form"
        end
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
  if text:find("%f[%d]404%f[%D]")
    or text:find("not%s+found")
    or text:find("page%s+not%s+found")
    or text:find("file%s+not%s+found")
    or text:find("does%s+not%s+exist")
    or text:find("error%s+404") then
    return true
  end
  return false
end

local function is_soft_404_html(flat_lower, titles, h1s)
  for _, raw in ipairs(titles) do
    if looks_like_error_heading(strip_tags(raw)) then
      return true
    end
  end
  for _, raw in ipairs(h1s) do
    if looks_like_error_heading(strip_tags(raw)) then
      return true
    end
  end
  if flat_lower:find("404%s+not%s+found")
    or flat_lower:find("error%s+404%f[%D]")
    or flat_lower:find("page%s+not%s+found")
    or flat_lower:find("file%s+not%s+found")
    or flat_lower:find("cannot%s+get%s+/")
    or flat_lower:find("was%s+not%s+found%s+on%s+this%s+server")
    or flat_lower:find("resource%s+not%s+found")
    or flat_lower:find("does%s+not%s+exist") then
    return true
  end
  return false
end

-- Extract the value immediately following <b>Label:</b> or <strong>Label:</strong>
-- while preserving original case from flat_body. When body_truncated is true,
-- require a following '<' tag boundary so truncated values are not misparsed.
local function extract_bold_field(flat_body, flat_lower, target_label, body_truncated)
  if #flat_body ~= #flat_lower then
    return nil
  end
  for _, tag_name in ipairs({ "b", "strong" }) do
    local open_prefix = "<" .. tag_name
    local close_tag = "</" .. tag_name .. ">"
    local pos = 1
    local attempts = 0
    local scan_iters = 0
    while scan_iters < 512 and attempts < 64 do
      scan_iters = scan_iters + 1
      local start_pos = find_plain(flat_lower, open_prefix, pos)
      if not start_pos then
        break
      end
      local after_idx = start_pos + #open_prefix
      local next_char = flat_lower:sub(after_idx, after_idx)
      if next_char == ">" or next_char == " " then
        attempts = attempts + 1
        local gt_pos = find_plain(flat_lower, ">", after_idx)
        if not gt_pos or (gt_pos - start_pos) > 128 then
          pos = after_idx
        else
          local close_pos = find_plain(flat_lower, close_tag, gt_pos + 1)
          if close_pos and (close_pos - gt_pos) <= 64 then
            local inner = collapse_ws(flat_lower:sub(gt_pos + 1, close_pos - 1))
            if inner == target_label then
              local val_start = close_pos + #close_tag
              local next_lt = find_plain(flat_lower, "<", val_start)
              if not next_lt and body_truncated then
                return nil
              end
              local val_end = next_lt and (next_lt - 1) or #flat_body
              if val_end >= val_start then
                if (val_end - val_start + 1) > 256 then
                  val_end = val_start + 255
                end
                local raw_val = collapse_ws(flat_body:sub(val_start, val_end))
                if raw_val ~= "" then
                  return raw_val
                end
              end
              return nil
            end
            pos = close_pos + #close_tag
          else
            pos = gt_pos + 1
          end
        end
      else
        pos = after_idx
      end
    end
  end
  return nil
end

local function parse_version_field(raw)
  if type(raw) ~= "string" or raw == "" then
    return nil, nil
  end
  local comma = raw:find(",", 1, true)
  local ver_raw = comma and trim_ws(raw:sub(1, comma - 1)) or trim_ws(raw)
  local rev_raw = comma and trim_ws(raw:sub(comma + 1)) or ""

  if #ver_raw < 1 or #ver_raw > 64 then
    return nil, nil
  end
  if not ver_raw:match("^[0-9][A-Za-z0-9%.%_%+%-]*$") then
    return nil, nil
  end

  local revision = nil
  if rev_raw ~= "" then
    local rev_tok = rev_raw:match("^([A-Za-z0-9][A-Za-z0-9%_%-]*)")
    if rev_tok and #rev_tok >= 2 and #rev_tok <= 64 and rev_tok:lower() ~= "unknown" then
      revision = rev_tok
    end
  end

  return ver_raw, revision
end

-- Extract only the compile date/timestamp from Hadoop's Compiled field,
-- strictly omitting builder usernames ("by <user>"), branch names ("from <branch>"),
-- and build hosts ("on <host>").
local function parse_compiled_field(raw)
  if type(raw) ~= "string" or raw == "" then
    return nil, false
  end
  local lower = raw:lower()
  local cut_idx = nil
  for _, pat in ipairs({ "%s+by%s+", "%s+from%s+", "%s+on%s+" }) do
    local s_idx = lower:find(pat)
    if s_idx and (cut_idx == nil or s_idx < cut_idx) then
      cut_idx = s_idx
    end
  end

  local date_part
  local builder_omitted = false
  if cut_idx then
    date_part = trim_ws(raw:sub(1, cut_idx - 1))
    builder_omitted = true
  else
    date_part = trim_ws(raw)
  end

  if #date_part < 4 or #date_part > 64 then
    return nil, builder_omitted
  end
  if not date_part:find("%d") then
    return nil, builder_omitted
  end
  if not date_part:match("^[A-Za-z0-9%s:%-%+/,%.]+$") then
    return nil, builder_omitted
  end
  return date_part, builder_omitted
end

local function has_local_logs_anchor(flat_lower)
  local pos = 1
  local attempts = 0
  local scan_iters = 0
  while scan_iters < 512 and attempts < 64 do
    scan_iters = scan_iters + 1
    local start_pos = find_plain(flat_lower, "<a", pos)
    if not start_pos then
      break
    end
    local after_idx = start_pos + 2
    local next_char = flat_lower:sub(after_idx, after_idx)
    if next_char == " " or next_char == ">" then
      attempts = attempts + 1
      local gt_pos = find_plain(flat_lower, ">", after_idx)
      if not gt_pos or (gt_pos - start_pos) > MAX_TAG_SCAN_BYTES then
        pos = after_idx
      else
        local tag_open = flat_lower:sub(start_pos, gt_pos)
        local close_pos = find_plain(flat_lower, "</a>", gt_pos + 1)
        if close_pos and (close_pos - gt_pos) <= 64 then
          if tag_open:find("href%s*=") then
            local inner = strip_tags(flat_lower:sub(gt_pos + 1, close_pos - 1))
            if inner == "log" or inner == "logs" or inner == "local logs" then
              return true
            end
          end
          pos = close_pos + 4
        else
          pos = gt_pos + 1
        end
      end
    else
      pos = after_idx
    end
  end
  return false
end

local function has_task_attempts_header(flat_lower)
  for _, tag_name in ipairs({ "td", "th" }) do
    local open_prefix = "<" .. tag_name
    local close_tag = "</" .. tag_name .. ">"
    local pos = 1
    local attempts = 0
    local scan_iters = 0
    while scan_iters < 512 and attempts < 64 do
      scan_iters = scan_iters + 1
      local start_pos = find_plain(flat_lower, open_prefix, pos)
      if not start_pos then
        break
      end
      local after_idx = start_pos + #open_prefix
      local next_char = flat_lower:sub(after_idx, after_idx)
      if next_char == ">" or next_char == " " then
        attempts = attempts + 1
        local gt_pos = find_plain(flat_lower, ">", after_idx)
        if not gt_pos or (gt_pos - start_pos) > 256 then
          pos = after_idx
        else
          local close_pos = find_plain(flat_lower, close_tag, gt_pos + 1)
          if close_pos and (close_pos - gt_pos) <= 64 then
            local inner = strip_tags(flat_lower:sub(gt_pos + 1, close_pos - 1))
            if inner == "task attempts" then
              local row_tail = flat_lower:sub(close_pos + #close_tag, math.min(#flat_lower, close_pos + 256))
              if row_tail:find("status", 1, true) or row_tail:find("progress", 1, true) then
                return true
              end
            end
            pos = close_pos + #close_tag
          else
            pos = gt_pos + 1
          end
        end
      else
        pos = after_idx
      end
    end
  end
  return false
end

local function analyze_tasktracker_html(head, body_truncated)
  local flat_body = head:gsub("[%c]+", " ")
  local flat_lower = flat_body:lower()

  local signals = {}
  local seen = {}
  local primary_count = 0
  local corroborating_count = 0
  local has_build_or_task_section = false

  local function record(name, category)
    if seen[name] then
      return
    end
    seen[name] = true
    signals[#signals + 1] = name
    if category == "primary" then
      primary_count = primary_count + 1
    elseif category == "build_or_task" then
      corroborating_count = corroborating_count + 1
      has_build_or_task_section = true
    else
      corroborating_count = corroborating_count + 1
    end
  end

  local titles = extract_tag_inners(flat_lower, "title", 256, 2)
  for _, raw in ipairs(titles) do
    local text = strip_tags(raw)
    if not looks_like_error_heading(text) and text:find("task%s*tracker%s+status%f[%W]") then
      record("tasktracker_title", "primary")
      break
    end
  end

  local h1s = extract_tag_inners(flat_lower, "h1", 512, 4)
  for _, raw in ipairs(h1s) do
    local text = strip_tags(raw)
    if not looks_like_error_heading(text) and text:find("task%s*tracker%s+status%f[%W]") then
      record("tasktracker_heading", "primary")
      break
    end
  end

  local version_raw = extract_bold_field(flat_body, flat_lower, "version:", body_truncated)
  local version, revision = parse_version_field(version_raw)
  if version then
    record("version_field", "build_or_task")
  end

  local compiled_raw = extract_bold_field(flat_body, flat_lower, "compiled:", body_truncated)
  local compiled_date, compiled_builder_omitted = parse_compiled_field(compiled_raw)
  if compiled_date then
    record("compiled_field", "build_or_task")
  end

  local running_tasks_section_present = false
  local non_running_tasks_section_present = false
  local running_jobs_tasks_section_present = false
  local local_logs_section_present = false

  local h2s = extract_tag_inners(flat_lower, "h2", 256, 16)
  for _, raw in ipairs(h2s) do
    local text = strip_tags(raw)
    if text == "running tasks" then
      running_tasks_section_present = true
      record("section_running_tasks", "build_or_task")
    elseif text == "non-running tasks" then
      non_running_tasks_section_present = true
      record("section_non_running_tasks", "build_or_task")
    elseif text == "tasks from running jobs" then
      running_jobs_tasks_section_present = true
      record("section_tasks_from_running_jobs", "build_or_task")
    elseif text == "local logs" then
      local_logs_section_present = true
      record("section_local_logs", "support")
    end
  end

  if has_task_attempts_header(flat_lower) then
    record("task_attempts_table_header", "build_or_task")
  end

  local local_logs_link_present = has_local_logs_anchor(flat_lower)
  if local_logs_link_present then
    record("local_logs_link", "support")
  end

  if flat_lower:find("/static/hadoop-logo", 1, true)
    or flat_lower:find("hadoop.apache.org", 1, true) then
    record("hadoop_branding", "support")
  end

  table.sort(signals)
  local matched = (primary_count >= 1) and (corroborating_count >= 2) and has_build_or_task_section
  local soft_404 = (not matched) and is_soft_404_html(flat_lower, titles, h1s)

  return {
    matched = matched,
    soft_404 = soft_404,
    primary_count = primary_count,
    corroborating_count = corroborating_count,
    signals = signals,
    version = version,
    revision = revision,
    compiled_date = compiled_date,
    compiled_builder_omitted = compiled_builder_omitted,
    running_tasks_section_present = running_tasks_section_present,
    non_running_tasks_section_present = non_running_tasks_section_present,
    running_jobs_tasks_section_present = running_jobs_tasks_section_present,
    local_logs_section_present = local_logs_section_present,
    local_logs_link_present = local_logs_link_present,
  }
end

local MODULE_SPEC = {
  id = "hadoop-tasktracker-info",
  name = "Apache Hadoop TaskTracker HTTP Status Observation",
  transport = "tcp",
  capabilities = { "http.get" },
  tls_policy = "any",
  dispatch = {
    default_mode = "permissive",
    allowed_modes = { "disabled", "permissive", "identity-filtered" },
  },
  identity = {
    services = {
      "hadoop-tasktracker",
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
      "apache hadoop",
      "hadoop",
      "apache hadoop tasktracker",
      "hadoop tasktracker",
      "hadoop-tasktracker",
    },
    advisory_ports = { 50060 },
  },
  limits = {
    max_requests = 1,
    max_path_bytes = MAX_PATH_BYTES,
    max_read_bytes = 16384,
    max_string_bytes = 512,
    max_list_items = 24,
    max_signals = 16,
    max_findings = 1,
    max_references = 4,
    max_output_bytes = 8192,
  },
  validate_args = function(args)
    if args.path ~= nil and not is_valid_origin_path(args.path) then
      return false, "args.path must be a bounded origin-form HTTP path"
    end
    return true
  end,
  observe = function(ctx)
    local path = (type(ctx.args.path) == "string" and ctx.args.path ~= "") and ctx.args.path or DEFAULT_PATH
    local res = ctx.http_get(path)
    path = path:match("^[^?]+") or "/"

    if not res.ok then
      return {
        identity = {
          confidence = "none",
          basis = "No valid HTTP response was received.",
        },
        assessment = {
          verdict = "unknown",
          outcome = "unavailable",
          confidence = "none",
          summary = "Single bounded HTTP GET to " .. path .. " did not return a valid HTTP response.",
          observations = {
            checked_path = path,
            classification = "request_failed",
            error_code = res.error_code or "transport_error",
          },
        },
        reason = {
          code = res.error_code or "request_failed",
          detail = res.error or "HTTP request failed before a response was received.",
        },
      }
    end

    local status = res.status
    local media_type = normalized_media_type(res.header_first("content-type"))
    local auth_scheme = auth_scheme_only(res.header_first("www-authenticate"))
      or auth_scheme_only(res.header_first("proxy-authenticate"))
    local http_identity = {
      service = ctx.target.tls and "https" or "http",
      confidence = "low",
      signals = { "http_status_" .. tostring(status) },
      basis = "Observed an HTTP response over the target TCP endpoint.",
    }

    local function base_obs(classification)
      local obs = {
        checked_path = path,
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

    if status == 401 or status == 407 then
      local obs = base_obs("auth_required")
      obs.auth_wall_reason = "http_status_" .. tostring(status)
      if auth_scheme then
        obs.www_authenticate_scheme = auth_scheme
      end
      return {
        identity = http_identity,
        assessment = {
          verdict = "unknown",
          outcome = "inconclusive",
          confidence = "none",
          summary = "HTTP " .. tostring(status) .. " authentication challenge at " .. path .. "; no credentials were sent.",
          observations = obs,
        },
        reason = {
          code = "auth_required",
          detail = "Endpoint returned an HTTP " .. tostring(status) .. " authentication challenge.",
        },
      }
    end

    if status ~= 200 and auth_scheme then
      local obs = base_obs("auth_required")
      obs.auth_wall_reason = "auth_challenge_header"
      obs.www_authenticate_scheme = auth_scheme
      return {
        identity = http_identity,
        assessment = {
          verdict = "unknown",
          outcome = "inconclusive",
          confidence = "none",
          summary = "HTTP " .. tostring(status) .. " returned an authentication challenge header at " .. path .. "; no credentials were sent.",
          observations = obs,
        },
        reason = {
          code = "auth_required",
          detail = "Endpoint returned an authentication challenge header.",
        },
      }
    end

    if REDIRECT_STATUSES[status] then
      local location = res.header_first("location")
      if is_login_redirect(location) then
        local obs = base_obs("auth_required")
        obs.auth_wall_reason = "login_redirect"
        return {
          identity = http_identity,
          assessment = {
            verdict = "unknown",
            outcome = "inconclusive",
            confidence = "none",
            summary = "HTTP " .. tostring(status) .. " redirected " .. path .. " to a login or SSO endpoint; redirects are not followed.",
            observations = obs,
          },
          reason = {
            code = "auth_required",
            detail = "Endpoint redirected to a login or SSO path; redirects are not followed.",
          },
        }
      end

      return {
        identity = http_identity,
        assessment = {
          verdict = "unknown",
          outcome = "inconclusive",
          confidence = "none",
          summary = "HTTP " .. tostring(status) .. " redirect returned for " .. path .. "; redirects are not followed.",
          observations = base_obs("redirect"),
        },
        reason = {
          code = "redirect_not_followed",
          detail = "Endpoint returned a 3xx redirect without serving a TaskTracker status page directly.",
        },
      }
    end

    if status == 403 then
      return {
        identity = http_identity,
        assessment = {
          verdict = "unknown",
          outcome = "inconclusive",
          confidence = "none",
          summary = "HTTP 403 access denied at " .. path .. "; TaskTracker status could not be inspected.",
          observations = base_obs("access_denied"),
        },
        reason = {
          code = "access_denied",
          detail = "HTTP 403 denied access to " .. path .. "; supplied service identity alone does not corroborate TaskTracker.",
        },
      }
    end

    if status == 404 or status == 405 or status == 410 then
      return {
        identity = http_identity,
        assessment = {
          verdict = "unknown",
          outcome = "not_matched",
          confidence = "high",
          summary = "HTTP " .. tostring(status) .. " at " .. path .. "; Apache Hadoop TaskTracker status page was not served at this path.",
          observations = base_obs("not_found"),
        },
        reason = {
          code = "not_found",
          detail = "HTTP " .. tostring(status) .. " did not serve " .. path .. "; supplied service metadata alone does not confirm TaskTracker.",
        },
      }
    end

    if status ~= 200 then
      return {
        identity = http_identity,
        assessment = {
          verdict = "unknown",
          outcome = "inconclusive",
          confidence = "none",
          summary = "Unexpected HTTP " .. tostring(status) .. " at " .. path .. "; TaskTracker presence could not be determined.",
          observations = base_obs("unexpected_status"),
        },
        reason = {
          code = "unexpected_http_status",
          detail = "HTTP " .. tostring(status) .. " neither corroborated TaskTracker nor confirmed absence.",
        },
      }
    end

    local head = res.body_slice or ""
    if #head == 0 or trim_ws(head) == "" then
      return {
        identity = http_identity,
        assessment = {
          verdict = "unknown",
          outcome = "not_matched",
          confidence = "high",
          summary = "HTTP 200 at " .. path .. " returned an empty body; no TaskTracker status evidence observed.",
          observations = base_obs("empty_response"),
        },
        reason = {
          code = "empty_response",
          detail = "Empty HTTP 200 body contained no TaskTracker status markup.",
        },
      }
    end

    if is_binary_body(head) then
      return {
        identity = http_identity,
        assessment = {
          verdict = "unknown",
          outcome = "not_matched",
          confidence = "high",
          summary = "HTTP 200 at " .. path .. " returned binary content rather than an HTML TaskTracker status page.",
          observations = base_obs("non_text_body"),
        },
        reason = {
          code = "non_text_body",
          detail = "Binary HTTP 200 response did not match HTML TaskTracker status markup.",
        },
      }
    end

    local is_html_like = (media_type == nil) or (media_type == "text/html") or (media_type == "application/xhtml+xml")
    if not is_html_like then
      return {
        identity = http_identity,
        assessment = {
          verdict = "unknown",
          outcome = "not_matched",
          confidence = "high",
          summary = "HTTP 200 at " .. path .. " returned non-HTML media type " .. media_type .. "; not an HTML TaskTracker status page.",
          observations = base_obs("non_html_content_type"),
        },
        reason = {
          code = "non_html_content_type",
          detail = "Non-HTML content type is ignored to avoid false-positive TaskTracker parsing.",
        },
      }
    end

    local flat_lower = head:lower():gsub("[%c]+", " ")
    local is_login, login_reason = detect_html_login_wall(flat_lower)
    if is_login then
      local obs = base_obs("auth_required")
      obs.auth_wall_reason = login_reason
      return {
        identity = http_identity,
        assessment = {
          verdict = "unknown",
          outcome = "inconclusive",
          confidence = "none",
          summary = "HTTP 200 at " .. path .. " presented an HTML login wall rather than an Apache Hadoop TaskTracker status page.",
          observations = obs,
        },
        reason = {
          code = "auth_required",
          detail = "HTTP 200 response matched an HTML login wall (" .. login_reason .. ").",
        },
      }
    end

    if auth_scheme then
      local obs = base_obs("auth_required")
      obs.auth_wall_reason = "auth_challenge_header"
      obs.www_authenticate_scheme = auth_scheme
      return {
        identity = http_identity,
        assessment = {
          verdict = "unknown",
          outcome = "inconclusive",
          confidence = "none",
          summary = "HTTP 200 at " .. path .. " included an authentication challenge header; status page could not be corroborated.",
          observations = obs,
        },
        reason = {
          code = "auth_required",
          detail = "Authentication challenge header on HTTP 200 response prevented unauthenticated corroboration.",
        },
      }
    end

    local analysis = analyze_tasktracker_html(head, res.body_truncated == true)

    if analysis.matched then
      local obs = base_obs("tasktracker_status")
      obs.matched_signal_count = #analysis.signals
      obs.matched_signals = analysis.signals
      obs.running_tasks_section_present = analysis.running_tasks_section_present
      obs.non_running_tasks_section_present = analysis.non_running_tasks_section_present
      obs.running_jobs_tasks_section_present = analysis.running_jobs_tasks_section_present
      obs.local_logs_link_present = analysis.local_logs_link_present
      if analysis.version then
        obs.version = analysis.version
      end
      if analysis.revision then
        obs.revision = analysis.revision
      end
      if analysis.compiled_date then
        obs.compiled_date = analysis.compiled_date
        obs.compiled_builder_omitted = analysis.compiled_builder_omitted
      end

      local summary_parts = { "Corroborated Apache Hadoop TaskTracker HTTP status page at " .. path }
      if analysis.version then
        if analysis.revision then
          summary_parts[#summary_parts + 1] = "version " .. analysis.version .. " (" .. analysis.revision .. ")"
        else
          summary_parts[#summary_parts + 1] = "version " .. analysis.version
        end
      end
      if analysis.compiled_date then
        summary_parts[#summary_parts + 1] = "compiled " .. analysis.compiled_date
      end
      local summary = table.concat(summary_parts, "; ") .. ". Inventory observation only; does not establish a policy violation or CVE verdict."

      return {
        identity = {
          service = "hadoop-tasktracker",
          product = "Apache Hadoop",
          version = analysis.version,
          confidence = "high",
          signals = analysis.signals,
          basis = "Corroborated Apache Hadoop TaskTracker status markers on HTTP 200 at " .. path .. ".",
        },
        assessment = {
          verdict = "unknown",
          outcome = "matched",
          confidence = "high",
          summary = summary,
          observations = obs,
        },
        reason = {
          code = "observation_only",
          detail = "Positive Apache Hadoop TaskTracker status observation recorded; service identity is independent of policy or CVE verdicts.",
        },
      }
    end

    if analysis.soft_404 then
      return {
        identity = http_identity,
        assessment = {
          verdict = "unknown",
          outcome = "not_matched",
          confidence = "high",
          summary = "HTTP 200 at " .. path .. " matched soft-404 error indicators and did not corroborate Apache Hadoop TaskTracker.",
          observations = base_obs("soft_404"),
        },
        reason = {
          code = "soft_404",
          detail = "Soft-404 HTTP 200 response lacked corroborating Apache Hadoop TaskTracker status markers.",
        },
      }
    end

    if res.body_truncated == true then
      local obs = base_obs("truncated_response")
      if #analysis.signals > 0 then
        obs.partial_signals = analysis.signals
      end
      return {
        identity = http_identity,
        assessment = {
          verdict = "unknown",
          outcome = "inconclusive",
          confidence = "none",
          summary = "HTTP 200 at " .. path .. " was truncated at " .. tostring(ctx.limits.max_read_bytes) .. " bytes before TaskTracker markers could be corroborated.",
          observations = obs,
        },
        reason = {
          code = "truncated_response",
          detail = "Bounded HTTP body slice was truncated before positive TaskTracker corroboration could be completed.",
        },
      }
    end

    if analysis.primary_count > 0 then
      local obs = base_obs("insufficient_corroboration")
      obs.partial_signals = analysis.signals
      return {
        identity = http_identity,
        assessment = {
          verdict = "unknown",
          outcome = "inconclusive",
          confidence = "none",
          summary = "HTTP 200 at " .. path .. " contained a TaskTracker title/heading without sufficient corroborating Hadoop build or status markers.",
          observations = obs,
        },
        reason = {
          code = "insufficient_corroboration",
          detail = "Single TaskTracker title or heading without corroborating build/status markers is inconclusive.",
        },
      }
    end

    return {
      identity = http_identity,
      assessment = {
        verdict = "unknown",
        outcome = "not_matched",
        confidence = "high",
        summary = "HTTP 200 at " .. path .. " did not match Apache Hadoop TaskTracker status markers.",
        observations = base_obs("not_tasktracker"),
      },
      reason = {
        code = "not_tasktracker",
        detail = "HTTP 200 HTML response lacked Apache Hadoop TaskTracker-specific identity and status markers.",
      },
    }
  end,
}

return ObservationCore.compose(MODULE_SPEC)
