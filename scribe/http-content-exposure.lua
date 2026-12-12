-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"protocols":["tcp"]}

local allowed_args = {
  endpoint_ip = true,
  endpoint_port = true,
  check = true,
  path = true,
  public_by_policy = true,
  policy_id = true,
  vantage_class = true,
  restrict_metrics = true,
}

local valid_checks = {
  autoindex = true,
  apache_status = true,
  phpinfo = true,
  nginx_status = true,
}

local valid_vantages = {
  internal = true,
  external = true,
  loopback = true,
}

local MAX_LINK_SCAN = 500
local MAX_INPUT_SCAN = 64

local function find_plain(s, needle, init)
  init = init or 1
  if init <= 1 then return s:find(needle, 1, true) end
  if init > #s then return nil end
  local a, b = s:sub(init):find(needle, 1, true)
  if not a then return nil end
  return init + a - 1, init + b - 1
end

local function trim(s)
  if type(s) ~= "string" then return "" end
  return s:match("^%s*(.-)%s*$") or ""
end

local function valid_policy_id(value)
  return type(value) == "string"
    and #value >= 1
    and #value <= 253
    and value:match("^[A-Za-z0-9][A-Za-z0-9._-]*$") ~= nil
end

local function valid_path(value)
  if type(value) ~= "string" or #value == 0 or #value > 256 then
    return false
  end
  if value:sub(1, 1) ~= "/" or value:sub(1, 2) == "//" then
    return false
  end
  if value:find("[?#\\]") then
    return false
  end
  for i = 1, #value do
    local b = value:byte(i)
    if b <= 32 or b >= 127 then
      return false
    end
  end
  return true
end

local function header_first(headers, name)
  if type(headers) ~= "table" then return nil end
  local values = headers[name]
  if type(values) ~= "table" or type(values[1]) ~= "string" then
    return nil
  end
  return values[1]
end

local function media_type(headers)
  local raw = header_first(headers, "content-type")
  if not raw then return nil end
  local semi = find_plain(raw, ";", 1)
  if semi then
    raw = raw:sub(1, semi - 1)
  end
  return trim(raw):lower()
end

local function is_html_media(mt)
  return mt == nil or mt == "" or mt == "text/html" or mt == "application/xhtml+xml"
end

local function has_password_input(lower_body)
  local pos = 1
  for _ = 1, MAX_INPUT_SCAN do
    local s = find_plain(lower_body, "<input", pos)
    if not s then return false end
    local boundary = lower_body:sub(s + 6, s + 6)
    if boundary:match("[%s/>]") then
      local close = find_plain(lower_body, ">", s + 6)
      if not close then return false end
      local tag = lower_body:sub(s, close)
      if tag:match("type%s*=%s*[\"']?password[\"'>%s/]") then
        return true
      end
      pos = close + 1
    else
      pos = s + 6
    end
  end
  return false
end

local function tag_contains(lower_body, open_prefix, needle)
  local pos = 1
  for _ = 1, 16 do
    local s = find_plain(lower_body, open_prefix, pos)
    if not s then return false end
    local close_open = find_plain(lower_body, ">", s + #open_prefix)
    if not close_open then return false end
    local end_tag = "</" .. open_prefix:sub(2) .. ">"
    local e = find_plain(lower_body, end_tag, close_open + 1)
    if not e then return false end
    local inner = lower_body:sub(close_open + 1, e - 1)
    if find_plain(inner, needle, 1) then
      return true
    end
    pos = e + #end_tag
  end
  return false
end

local function is_relative_entry_href(href)
  local trimmed = trim(href)
  if trimmed == "" then return false end
  local lower = trimmed:lower()
  if lower:sub(1, 1) == "#"
    or lower:sub(1, 1) == "?"
    or lower:sub(1, 1) == "/"
    or lower == "."
    or lower == ".."
    or lower == "./"
    or lower == "../"
    or lower:sub(1, 5) == "http:"
    or lower:sub(1, 6) == "https:"
    or lower:sub(1, 7) == "mailto:"
    or lower:sub(1, 11) == "javascript:" then
    return false
  end
  return true
end

local function count_relative_links(body, lower_body)
  local pos = 1
  local count = 0
  for _ = 1, MAX_LINK_SCAN do
    local s = find_plain(lower_body, "<a", pos)
    if not s then break end
    local next_ch = lower_body:sub(s + 2, s + 2)
    if next_ch:match("[%s>]") then
      local close = find_plain(lower_body, ">", s + 2)
      if not close then break end
      local tag_lower = lower_body:sub(s, close)
      local tag_orig = body:sub(s, close)
      local href_pos = tag_lower:find("href%s*=")
      if href_pos then
        local eq = find_plain(tag_lower, "=", href_pos)
        local after_eq = trim(tag_orig:sub(eq + 1, -2))
        local quote = after_eq:sub(1, 1)
        local href = nil
        if quote == "\"" or quote == "'" then
          local end_q = find_plain(after_eq, quote, 2)
          if end_q then
            href = after_eq:sub(2, end_q - 1)
          end
        else
          href = after_eq:match("^([^%s>]+)")
        end
        if href and is_relative_entry_href(href) then
          count = count + 1
        end
      end
      pos = close + 1
    else
      pos = s + 2
    end
  end
  return count
end

local function eval_autoindex(resp)
  local mt = media_type(resp.headers)
  if not is_html_media(mt) then
    return { verdict = "not_vulnerable", data = { outcome = "not_matched" } }
  end
  local body = resp.body
  local lower = body:lower()
  if has_password_input(lower) then
    return { verdict = "not_vulnerable", data = { outcome = "not_matched" } }
  end

  local signals = {}
  local has_title = tag_contains(lower, "<title", "index of /")
  if has_title then
    signals[#signals + 1] = "title_index_of"
  end
  local has_heading = tag_contains(lower, "<h1", "index of /") or tag_contains(lower, "<h2", "index of /")
  if has_heading then
    signals[#signals + 1] = "heading_index_of"
  end
  local has_parent = find_plain(lower, "parent directory", 1) ~= nil
    or find_plain(lower, 'href="../"', 1) ~= nil
    or find_plain(lower, "href='../'", 1) ~= nil
    or find_plain(lower, 'href=".."', 1) ~= nil
  if has_parent then
    signals[#signals + 1] = "parent_directory"
  end

  local col_hits = 0
  if find_plain(lower, "last modified", 1) then col_hits = col_hits + 1 end
  if find_plain(lower, ">name<", 1) or find_plain(lower, "name</a>", 1) or find_plain(lower, "?c=n", 1) then col_hits = col_hits + 1 end
  if find_plain(lower, ">size<", 1) or find_plain(lower, "size</a>", 1) or find_plain(lower, "?c=s", 1) then col_hits = col_hits + 1 end
  if find_plain(lower, ">description<", 1) or find_plain(lower, "description</a>", 1) or find_plain(lower, "?c=d", 1) then col_hits = col_hits + 1 end
  if col_hits >= 2 then
    signals[#signals + 1] = "listing_columns"
  end

  local entry_count = count_relative_links(body, lower)
  local matched = (#signals >= 2) and (entry_count >= 1 or (has_title and has_heading and has_parent))
  if not matched then
    return { verdict = "not_vulnerable", data = { outcome = "not_matched" } }
  end

  local metadata = {
    schema_id = "http_autoindex",
    response_status = 200,
    public_by_policy = false,
    signals = signals,
    item_count = entry_count,
    observation_complete = true,
  }
  return {
    verdict = "vulnerable",
    findings = {{
      id = "autoindex",
      title = "HTTP directory index exposed to anonymous request",
      severity = "low",
      evidence = "The endpoint returned an unauthenticated directory listing page with corroborating autoindex markers; entry names and paths were omitted.",
      metadata = metadata,
      references = {
        "https://cwe.mitre.org/data/definitions/548.html",
        "https://www.tenable.com/plugins/nessus/40984",
      },
    }},
  }
end

local function eval_apache_status(resp)
  local mt = media_type(resp.headers)
  local body = resp.body
  local lower = body:lower()

  -- Explicitly reject nginx stub_status.
  if find_plain(lower, "active connections:", 1) and find_plain(lower, "server accepts handled requests", 1) then
    return { verdict = "not_vulnerable", data = { outcome = "not_matched" } }
  end

  local signals = {}
  if mt == "text/plain" or body:match("^Total Accesses:") or body:match("^Server Version:") then
    if find_plain(lower, "total accesses:", 1) then signals[#signals + 1] = "total_accesses" end
    if find_plain(lower, "busyworkers:", 1) then signals[#signals + 1] = "busy_workers" end
    if find_plain(lower, "idleworkers:", 1) then signals[#signals + 1] = "idle_workers" end
    if find_plain(lower, "scoreboard:", 1) then signals[#signals + 1] = "scoreboard" end
    if find_plain(lower, "server version:", 1) then signals[#signals + 1] = "server_version" end
    if find_plain(lower, "server uptime:", 1) then signals[#signals + 1] = "server_uptime" end

    local has_total = find_plain(lower, "total accesses:", 1) ~= nil
    local has_workers = find_plain(lower, "busyworkers:", 1) ~= nil or find_plain(lower, "idleworkers:", 1) ~= nil
    local has_board = find_plain(lower, "scoreboard:", 1) ~= nil
    if not (has_total and has_workers and has_board) then
      return { verdict = "not_vulnerable", data = { outcome = "not_matched" } }
    end
  elseif is_html_media(mt) then
    if has_password_input(lower) then
      return { verdict = "not_vulnerable", data = { outcome = "not_matched" } }
    end
    local has_identity = tag_contains(lower, "<title", "apache server status for")
      or tag_contains(lower, "<h1", "apache server status for")
    if not has_identity then
      return { verdict = "not_vulnerable", data = { outcome = "not_matched" } }
    end
    if find_plain(lower, "server version:", 1) then signals[#signals + 1] = "server_version" end
    if find_plain(lower, "server uptime:", 1) then signals[#signals + 1] = "server_uptime" end
    if find_plain(lower, "total accesses:", 1) then signals[#signals + 1] = "total_accesses" end
    if find_plain(lower, "requests currently being processed", 1) or find_plain(lower, "requests/sec", 1) then
      signals[#signals + 1] = "active_requests"
    end
    if find_plain(lower, "scoreboard key:", 1) or body:match("<[pP][rR][eE]>[^<]*[_%.SRWKDCLGI][%.SRWKDCLGI_]+") then
      signals[#signals + 1] = "scoreboard"
    end
    if #signals < 2 then
      return { verdict = "not_vulnerable", data = { outcome = "not_matched" } }
    end
  else
    return { verdict = "not_vulnerable", data = { outcome = "not_matched" } }
  end

  local metadata = {
    schema_id = "apache_mod_status",
    response_status = 200,
    public_by_policy = false,
    signals = signals,
    item_count = #signals,
    observation_complete = true,
  }
  return {
    verdict = "vulnerable",
    findings = {{
      id = "apache-status",
      title = "Apache HTTP Server mod_status page exposed",
      severity = "low",
      evidence = "The response matched Apache mod_status identity and operational counter markers; client IP addresses, virtual hosts, and request rows were omitted.",
      metadata = metadata,
      references = {
        "https://httpd.apache.org/docs/2.4/mod/mod_status.html",
        "https://www.tenable.com/plugins/nessus/10677",
      },
    }},
  }
end

local PHPINFO_SECTIONS = {
  { key = "system", pattern = ">system%s*<" },
  { key = "build_date", pattern = ">build date%s*<" },
  { key = "server_api", pattern = ">server api%s*<" },
  { key = "php_ini_path", pattern = ">configuration file %(php%.ini%) path%s*<" },
  { key = "loaded_config_file", pattern = ">loaded configuration file%s*<" },
  { key = "php_core", pattern = ">php core%s*<" },
  { key = "environment", pattern = ">environment%s*<" },
  { key = "php_variables", pattern = ">php variables%s*<" },
}

local function eval_phpinfo(resp)
  local mt = media_type(resp.headers)
  if not is_html_media(mt) then
    return { verdict = "not_vulnerable", data = { outcome = "not_matched" } }
  end
  local lower = resp.body:lower()
  if has_password_input(lower) then
    return { verdict = "not_vulnerable", data = { outcome = "not_matched" } }
  end

  local has_identity = tag_contains(lower, "<title", "phpinfo()")
    or tag_contains(lower, "<h1", "php version ")
  local has_structure = find_plain(lower, '<td class="e">', 1) ~= nil
    or find_plain(lower, "<td class='e'>", 1) ~= nil
    or find_plain(lower, '<tr class="h">', 1) ~= nil
    or find_plain(lower, "<tr class='h'>", 1) ~= nil
    or find_plain(lower, "zend engine", 1) ~= nil
  if not has_identity or not has_structure then
    return { verdict = "not_vulnerable", data = { outcome = "not_matched" } }
  end

  local signals = {}
  for _, sec in ipairs(PHPINFO_SECTIONS) do
    if lower:match(sec.pattern) then
      signals[#signals + 1] = sec.key
    end
  end
  if #signals < 3 then
    return { verdict = "not_vulnerable", data = { outcome = "not_matched" } }
  end

  local metadata = {
    schema_id = "phpinfo_html",
    response_status = 200,
    public_by_policy = false,
    signals = signals,
    item_count = #signals,
    observation_complete = true,
  }
  return {
    verdict = "vulnerable",
    findings = {{
      id = "phpinfo",
      title = "PHP diagnostic phpinfo page exposed",
      severity = "medium",
      evidence = "The response matched structured phpinfo() HTML markers across multiple configuration sections; configuration values, paths, and environment variables were omitted.",
      metadata = metadata,
      references = {
        "https://www.php.net/manual/en/function.phpinfo.php",
        "https://www.tenable.com/plugins/nessus/11229",
      },
    }},
  }
end

local function split_nonempty_lines(raw)
  local lines = {}
  local pos = 1
  local len = #raw
  while pos <= len do
    local nl = find_plain(raw, "\n", pos)
    local line
    if not nl then
      line = raw:sub(pos)
      pos = len + 1
    else
      line = raw:sub(pos, nl - 1)
      pos = nl + 1
    end
    if line:sub(-1) == "\r" then
      line = line:sub(1, -2)
    end
    if line ~= "" then
      lines[#lines + 1] = line
    end
  end
  return lines
end

local function eval_nginx_status(resp, args)
  if args.restrict_metrics ~= true
    or not valid_policy_id(args.policy_id)
    or not valid_vantages[args.vantage_class] then
    return {}
  end

  local mt = media_type(resp.headers)
  if mt == "text/html" or mt == "application/xhtml+xml" then
    return { verdict = "not_vulnerable", data = { outcome = "not_matched" } }
  end
  local body = resp.body
  if #body > 4096 then
    return { verdict = "not_vulnerable", data = { outcome = "not_matched" } }
  end
  local lower = body:lower()
  if find_plain(lower, "<html", 1) or find_plain(lower, "<!doctype", 1) then
    return { verdict = "not_vulnerable", data = { outcome = "not_matched" } }
  end

  local lines = split_nonempty_lines(body)
  if #lines ~= 4 then
    return { verdict = "not_vulnerable", data = { outcome = "not_matched" } }
  end

  local active_s = lines[1]:match("^Active connections:%s*(%d+)%s*$")
  local header_ok = lines[2]:match("^server accepts handled requests%s*$") ~= nil
  local accepts_s, handled_s, requests_s = lines[3]:match("^%s*(%d+)%s+(%d+)%s+(%d+)%s*$")
  local reading_s, writing_s, waiting_s = lines[4]:match("^Reading:%s*(%d+)%s+Writing:%s*(%d+)%s+Waiting:%s*(%d+)%s*$")

  local active = tonumber(active_s)
  local accepts = tonumber(accepts_s)
  local handled = tonumber(handled_s)
  local requests = tonumber(requests_s)
  local reading = tonumber(reading_s)
  local writing = tonumber(writing_s)
  local waiting = tonumber(waiting_s)

  if not active or not header_ok or not accepts or not handled or not requests or not reading or not writing or not waiting then
    return { verdict = "not_vulnerable", data = { outcome = "not_matched" } }
  end
  if accepts < handled or (reading + writing + waiting) ~= active then
    return { verdict = "not_vulnerable", data = { outcome = "not_matched" } }
  end

  local metadata = {
    schema_id = "nginx_stub_status",
    response_status = 200,
    public_by_policy = false,
    signals = {
      "active_connections",
      "accepts_handled_requests",
      "reading_writing_waiting",
    },
    item_count = 6,
    policy_id = args.policy_id,
    vantage_class = args.vantage_class,
    policy_match = true,
  }
  return {
    verdict = "vulnerable",
    findings = {{
      id = "nginx-status",
      title = "nginx stub_status metrics exposed across a restricted boundary",
      severity = "low",
      evidence = "The endpoint exposed internally consistent nginx stub_status connection and request counters under a policy restricting operational metrics.",
      metadata = metadata,
      references = {
        "https://nginx.org/en/docs/http/ngx_http_stub_status_module.html",
      },
    }},
  }
end

local DEFAULT_PATHS = {
  autoindex = "/",
  apache_status = "/server-status",
  phpinfo = "/phpinfo.php",
  nginx_status = "/nginx_status",
}

local function action(target, args)
  if type(args) ~= "table" then return {} end
  for key in pairs(args) do
    if not allowed_args[key] then return {} end
  end
  if target.protocol ~= "tcp"
    or target.ip == ""
    or target.ip ~= args.endpoint_ip
    or target.port ~= args.endpoint_port
    or not valid_checks[args.check] then
    return {}
  end

  if args.public_by_policy ~= nil and type(args.public_by_policy) ~= "boolean" then
    return {}
  end
  if args.public_by_policy == true then
    return { verdict = "not_vulnerable", data = { outcome = "not_matched", observation = { public_by_policy = true } } }
  end

  if args.policy_id ~= nil and not valid_policy_id(args.policy_id) then
    return {}
  end
  if args.vantage_class ~= nil and not valid_vantages[args.vantage_class] then
    return {}
  end
  if args.restrict_metrics ~= nil and type(args.restrict_metrics) ~= "boolean" then
    return {}
  end
  if args.check == "nginx_status" then
    if args.restrict_metrics ~= true
      or not valid_policy_id(args.policy_id)
      or not valid_vantages[args.vantage_class] then
      return {}
    end
  end

  local req_path = DEFAULT_PATHS[args.check]
  if args.path ~= nil then
    if not valid_path(args.path) then
      return {}
    end
    req_path = args.path
  end

  local ok, resp = pcall(sirius.call, "http.get", req_path)
  if not ok or type(resp) ~= "table" then
    return { verdict = "unknown", data = { outcome = "inconclusive" } }
  end
  if resp.truncated == true then
    return { verdict = "unknown", data = { outcome = "inconclusive" } }
  end
  if resp.status ~= 200 or type(resp.body) ~= "string" or #resp.body == 0 then
    return { verdict = "unknown", data = { outcome = "inconclusive" } }
  end

  if args.check == "autoindex" then
    return eval_autoindex(resp)
  elseif args.check == "apache_status" then
    return eval_apache_status(resp)
  elseif args.check == "phpinfo" then
    return eval_phpinfo(resp)
  end
  return eval_nginx_status(resp, args)
end

return { api_version = 1, action = action }
