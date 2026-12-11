-- Read-only native Sirius observation spec for Apache Hadoop JobTracker HTTP
-- status pages (native replacement for retained/nse/hadoop-jobtracker-info.nse).
--
-- Composed with scribe/authoring/compose.py against observation_template.lua.
-- Issues a single fixed endpoint-bound unauthenticated GET /jobtracker.jsp,
-- corroborates JobTracker-specific HTML structure, and reports only product,
-- optional validated version, and aggregate section indicators. Omits user
-- names, hostnames, job IDs/names/history, log paths, and peer addresses;
-- never follows redirects or fetches supplemental pages.
--
-- Observation only: always returns verdict = "unknown" with zero findings.

local FIXED_PATH = "/jobtracker.jsp"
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
}

local CLUSTER_SUMMARY_COLS = {
  ["running map tasks"] = true,
  ["running reduce tasks"] = true,
  ["total submissions"] = true,
  ["occupied map slots"] = true,
  ["occupied reduce slots"] = true,
  ["map task capacity"] = true,
  ["reduce task capacity"] = true,
  ["avg. tasks/node"] = true,
  ["blacklisted nodes"] = true,
  ["graylisted nodes"] = true,
  ["excluded nodes"] = true,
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
    local next_char = flat_lower:sub(after_idx, after_idx)
    if next_char == ">" or next_char == " " or next_char == "/" then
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
            close_end = close_pos + #close_tag - 1,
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
    if close then
      return trim_ws(open_tag_lower:sub(e + 2, close - 1))
    end
    return nil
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
  local login_title = title:find("%f[%a]sign%s*in%f[%A]")
    or title:find("%f[%a]log%s*in%f[%A]")
    or title:find("%f[%a]login%f[%A]")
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

local function extract_bold_fields(flat_body, flat_lower, body_truncated)
  local fields = {}
  if #flat_body ~= #flat_lower then
    return fields
  end
  for _, tag_name in ipairs({ "b", "strong" }) do
    local els = extract_elements(flat_lower, tag_name, 128, 48, 32)
    for _, el in ipairs(els) do
      local label = collapse_ws(el.inner)
      if (label == "state:" or label == "version:" or label == "identifier:") and fields[label] == nil then
        local val_start = el.close_end + 1
        local next_lt = find_plain(flat_lower, "<", val_start)
        if next_lt or not body_truncated then
          local val_end = next_lt and (next_lt - 1) or #flat_body
          if val_end >= val_start then
            if (val_end - val_start + 1) > 128 then
              val_end = val_start + 127
            end
            local raw_val = collapse_ws(flat_body:sub(val_start, val_end))
            if raw_val ~= "" then
              fields[label] = raw_val
            end
          end
        end
      end
    end
  end
  return fields
end

local function parse_validated_version(raw)
  if type(raw) ~= "string" or raw == "" then
    return nil
  end
  local comma = raw:find(",", 1, true)
  local ver = comma and trim_ws(raw:sub(1, comma - 1)) or trim_ws(raw)
  if #ver < 3 or #ver > 32 then
    return nil
  end
  if not ver:match("^%d+%.%d+") then
    return nil
  end
  if not ver:match("^[0-9][A-Za-z0-9%.%-]*$") then
    return nil
  end
  if ver:find("%.%.", 1, true) or ver:match("[%.%-]$") then
    return nil
  end
  return ver
end

local function has_cluster_summary_table(flat_lower)
  local matched_cols = {}
  local count = 0
  for _, tag_name in ipairs({ "th", "td" }) do
    local els = extract_elements(flat_lower, tag_name, 256, 64, 48)
    for _, el in ipairs(els) do
      local text = strip_tags(el.inner)
      if CLUSTER_SUMMARY_COLS[text] and not matched_cols[text] then
        matched_cols[text] = true
        count = count + 1
        if count >= 2 then
          return true
        end
      end
    end
  end
  return false
end

local function scan_jobtracker_links(flat_lower)
  local links = {
    tasktracker_nodes = false,
    job_history = false,
    local_logs = false,
    hadoop_branding = false,
  }
  local anchors = extract_elements(flat_lower, "a", MAX_TAG_SCAN_BYTES, 96, 96)
  for _, el in ipairs(anchors) do
    local href = extract_href_attr(el.open_tag)
    if href and href ~= "" then
      local base = href:match("^([^?#]+)") or ""
      if base == "machines.jsp" or base:sub(-13) == "/machines.jsp" then
        links.tasktracker_nodes = true
      end
      if base == "jobhistory.jsp" or base:sub(-15) == "/jobhistory.jsp"
        or base == "jobhistoryhome.jsp" or base:sub(-19) == "/jobhistoryhome.jsp" then
        links.job_history = true
      end
      local text = strip_tags(el.inner)
      if text == "log" or text == "logs" or text == "local logs" then
        links.local_logs = true
      end
      if href:match("^https?://hadoop%.apache%.org") then
        links.hadoop_branding = true
      end
    end
  end
  if flat_lower:find("/static/hadoop", 1, true) then
    links.hadoop_branding = true
  end
  return links
end

local function analyze_jobtracker_html(head, flat_lower, titles, body_truncated)
  local flat_body = head:gsub("[%c]+", " ")
  local h1s = extract_elements(flat_lower, "h1", 256, 512, 4)

  local signals = {}
  local seen = {}
  local primary_count = 0
  local jt_structure_count = 0
  local corroborating_count = 0

  local function record(name, kind)
    if seen[name] then
      return
    end
    seen[name] = true
    signals[#signals + 1] = name
    if kind == "primary" then
      primary_count = primary_count + 1
    elseif kind == "jt_structure" then
      jt_structure_count = jt_structure_count + 1
      corroborating_count = corroborating_count + 1
    else
      corroborating_count = corroborating_count + 1
    end
  end

  local has_error_heading = false
  for _, el in ipairs(titles) do
    if looks_like_error_heading(strip_tags(el.inner)) then
      has_error_heading = true
    end
  end
  for _, el in ipairs(h1s) do
    if looks_like_error_heading(strip_tags(el.inner)) then
      has_error_heading = true
    end
  end

  if not has_error_heading then
    for _, el in ipairs(titles) do
      if strip_tags(el.inner):find("hadoop%s+map/?reduce%s+administration") then
        record("jobtracker_title", "primary")
        break
      end
    end
    for _, el in ipairs(h1s) do
      if strip_tags(el.inner):find("hadoop%s+map/?reduce%s+administration") then
        record("jobtracker_heading", "primary")
        break
      end
    end
  end

  local sections = {
    cluster_summary = false,
    scheduling_info = false,
    running_jobs = false,
    completed_jobs = false,
    retired_jobs = false,
    failed_jobs = false,
    local_logs = false,
  }

  local h2s = extract_elements(flat_lower, "h2", 256, 256, 24)
  for _, el in ipairs(h2s) do
    local text = strip_tags(el.inner)
    if text:find("^cluster%s+summary%f[%W]") then
      sections.cluster_summary = true
      record("section_cluster_summary", "jt_structure")
    elseif text == "scheduling information" then
      sections.scheduling_info = true
      record("section_scheduling_info", "jt_structure")
    elseif text == "running jobs" then
      sections.running_jobs = true
      record("section_running_jobs", "jt_structure")
    elseif text == "completed jobs" then
      sections.completed_jobs = true
      record("section_completed_jobs", "jt_structure")
    elseif text == "retired jobs" then
      sections.retired_jobs = true
      record("section_retired_jobs", "jt_structure")
    elseif text == "failed jobs" then
      sections.failed_jobs = true
      record("section_failed_jobs", "jt_structure")
    elseif text == "local logs" then
      sections.local_logs = true
      record("section_local_logs", "support")
    end
  end

  if has_cluster_summary_table(flat_lower) then
    record("cluster_summary_table", "jt_structure")
  end

  local links = scan_jobtracker_links(flat_lower)
  if links.tasktracker_nodes then
    record("tasktracker_nodes_link", "jt_structure")
  end
  if links.job_history then
    record("job_history_link", "jt_structure")
  end
  if links.local_logs then
    record("local_logs_link", "support")
  end
  if links.hadoop_branding then
    record("hadoop_branding", "support")
  end

  local bold = extract_bold_fields(flat_body, flat_lower, body_truncated)
  local state_val = bold["state:"] and bold["state:"]:lower() or nil
  if state_val == "running" or state_val == "initializing" then
    record("state_field", "support")
  end

  local version = parse_validated_version(bold["version:"])
  if version then
    record("version_field", "support")
  end

  local ident = bold["identifier:"]
  if ident and #ident >= 6 and #ident <= 32 and ident:match("^%d+$") then
    record("identifier_field", "support")
  end

  table.sort(signals)
  local section_count = 0
  for _, present in pairs(sections) do
    if present then
      section_count = section_count + 1
    end
  end

  local matched = (primary_count >= 1) and (jt_structure_count >= 1) and (corroborating_count >= 2)
  local soft_404 = (not matched) and is_soft_404_html(flat_lower, titles, h1s)

  return {
    matched = matched,
    soft_404 = soft_404,
    primary_count = primary_count,
    signals = signals,
    version = version,
    sections = sections,
    section_count = section_count,
    links = links,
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
  id = "hadoop-jobtracker-info",
  name = "Apache Hadoop JobTracker HTTP Status Observation",
  transport = "tcp",
  capabilities = { "http.get" },
  tls_policy = "any",
  dispatch = {
    default_mode = "permissive",
    allowed_modes = { "disabled", "permissive", "identity-filtered" },
  },
  identity = {
    services = {
      "hadoop-jobtracker",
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
      "apache hadoop jobtracker",
      "hadoop jobtracker",
      "hadoop-jobtracker",
      "jetty",
      "mort bay jetty",
      "eclipse jetty",
    },
    advisory_ports = { 50030 },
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
        "Endpoint returned an HTTP authentication challenge without unauthenticated JobTracker status."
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
        "Endpoint returned a 3xx redirect without serving a JobTracker status page directly."
      )
    end

    if status == 403 then
      return make_result(
        http_id,
        "inconclusive",
        "none",
        "HTTP 403 access denied at " .. FIXED_PATH .. "; JobTracker status could not be inspected.",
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
        "HTTP " .. tostring(status) .. " at " .. FIXED_PATH .. "; Apache Hadoop JobTracker status page was not served.",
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
        "Unexpected HTTP " .. tostring(status) .. " at " .. FIXED_PATH .. "; JobTracker presence could not be determined.",
        base_obs("unexpected_status"),
        "unexpected_http_status",
        "HTTP " .. tostring(status) .. " neither corroborated JobTracker nor confirmed absence."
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
        "Empty HTTP 200 body contained no JobTracker status markup."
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
        "Binary HTTP 200 response did not match HTML JobTracker status markup."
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
        "Non-HTML content type is ignored to avoid false-positive JobTracker parsing."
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

    local analysis = analyze_jobtracker_html(head, flat_lower, titles, res.body_truncated == true)

    if analysis.matched then
      local obs = base_obs("jobtracker_status")
      obs.matched_signal_count = #analysis.signals
      obs.matched_signals = analysis.signals
      obs.sections_detected_count = analysis.section_count
      obs.cluster_summary_section = analysis.sections.cluster_summary
      obs.scheduling_info_section = analysis.sections.scheduling_info
      obs.running_jobs_section = analysis.sections.running_jobs
      obs.completed_jobs_section = analysis.sections.completed_jobs
      obs.retired_jobs_section = analysis.sections.retired_jobs
      obs.failed_jobs_section = analysis.sections.failed_jobs
      obs.local_logs_section = analysis.sections.local_logs
      obs.local_logs_link_present = analysis.links.local_logs
      obs.job_history_link_present = analysis.links.job_history
      obs.tasktracker_nodes_link_present = analysis.links.tasktracker_nodes
      if analysis.version then
        obs.version = analysis.version
      end

      local summary = "Corroborated Apache Hadoop JobTracker status page at " .. FIXED_PATH
      if analysis.version then
        summary = summary .. " (version " .. analysis.version .. ")"
      end
      summary = summary .. ". Observation only; vulnerability verdict is unknown."

      return make_result(
        {
          service = "hadoop-jobtracker",
          product = "Apache Hadoop",
          version = analysis.version,
          confidence = "high",
          signals = analysis.signals,
          basis = "Corroborated Apache Hadoop JobTracker status structure on HTTP 200 at " .. FIXED_PATH .. ".",
        },
        "observed",
        "high",
        summary,
        obs,
        "observation_only",
        "Positive Apache Hadoop JobTracker observation recorded; vulnerability verdict remains unknown."
      )
    end

    if analysis.soft_404 then
      return make_result(
        http_id,
        "not_matched",
        "high",
        "HTTP 200 at " .. FIXED_PATH .. " matched soft-404 indicators and did not corroborate JobTracker.",
        base_obs("soft_404"),
        "soft_404",
        "Soft-404 HTTP 200 response lacked corroborating Apache Hadoop JobTracker markers."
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
        "Bounded HTTP body slice was truncated before positive JobTracker corroboration could be completed."
      )
    end

    if analysis.primary_count > 0 then
      local obs = base_obs("insufficient_corroboration")
      obs.partial_signals = analysis.signals
      return make_result(
        http_id,
        "inconclusive",
        "none",
        "HTTP 200 at " .. FIXED_PATH .. " contained a JobTracker heading without corroborating structure.",
        obs,
        "insufficient_corroboration",
        "Single JobTracker title or heading without corroborating JobTracker sections is inconclusive."
      )
    end

    return make_result(
      http_id,
      "not_matched",
      "high",
      "HTTP 200 at " .. FIXED_PATH .. " did not match Apache Hadoop JobTracker status markers.",
      base_obs("not_jobtracker"),
      "not_jobtracker",
      "HTTP 200 HTML response lacked Apache Hadoop JobTracker-specific identity and section markers."
    )
  end,
}

return ObservationCore.compose(MODULE_SPEC)
