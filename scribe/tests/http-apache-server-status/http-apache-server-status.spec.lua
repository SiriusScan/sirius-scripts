-- Read-only native Sirius observation spec for Apache HTTP Server mod_status
-- exposure (native replacement for nse/http-apache-server-status.nse).
--
-- Composed with scribe/authoring/compose.py against observation_template.lua.
-- Verifies uncredentialed exposure using corroborating Apache mod_status schema
-- markers in a single bounded HTTP GET request. Never crawls, never follows
-- redirects, and never collects requested URLs, user names, client addresses,
-- VHost request rows, or raw response bodies.

local DEFAULT_PATH = "/server-status"
local MAX_PATH_BYTES = 256
local MAX_AUTO_LINES = 200
local MAX_TAG_SCAN_BYTES = 512


local EXCLUDED_APACHE_PRODUCTS = {
  "tomcat",
  "activemq",
  "cassandra",
  "kafka",
  "zookeeper",
  "solr",
  "hadoop",
  "couchdb",
  "subversion",
  "mina",
  "thrift",
  "spark",
  "flink",
  "airflow",
  "guacamole",
  "struts",
  "axis",
  "traffic server",
  "trafficserver",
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
    local cut = slash or qmark or fmark
    rest = cut and lower:sub(cut) or ""
  end

  local qpos = rest:find("?", 1, true)
  local fpos = rest:find("#", 1, true)
  local path_end = qpos or fpos or (#rest + 1)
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

local function extract_tag_inner(flat_lower, tag_name, max_span)
  local open_prefix = "<" .. tag_name
  local close_tag = "</" .. tag_name .. ">"
  local pos = 1
  local attempts = 0
  while attempts < 8 do
    local start_pos = find_plain(flat_lower, open_prefix, pos)
    if not start_pos then
      return nil
    end
    attempts = attempts + 1
    local after_idx = start_pos + #open_prefix
    local next_char = flat_lower:sub(after_idx, after_idx)
    if next_char == ">" or next_char == " " then
      local gt_pos = find_plain(flat_lower, ">", after_idx)
      if not gt_pos or (gt_pos - start_pos) > MAX_TAG_SCAN_BYTES then
        return nil
      end
      local close_pos = find_plain(flat_lower, close_tag, gt_pos + 1)
      if not close_pos or (close_pos - gt_pos) > max_span then
        return nil
      end
      return flat_lower:sub(gt_pos + 1, close_pos - 1)
    end
    pos = after_idx
  end
  return nil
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

  local title = extract_tag_inner(flat_lower, "title", 256) or ""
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

local function detect_html_mod_status(flat_lower)
  local fields = {}
  local primary_count = 0
  local corroborating_count = 0
  local operational_count = 0

  local function record(name, category)
    fields[#fields + 1] = name
    if category == "primary" then
      primary_count = primary_count + 1
    elseif category == "operational" then
      corroborating_count = corroborating_count + 1
      operational_count = operational_count + 1
    else
      corroborating_count = corroborating_count + 1
    end
  end

  local title = extract_tag_inner(flat_lower, "title", 256)
  if title then
    local trimmed = trim_ws(title)
    if trimmed == "apache status" or trimmed:match("^apache%s+status%f[%W]") then
      record("html_title", "primary")
    end
  end

  local h1 = extract_tag_inner(flat_lower, "h1", 512)
  if h1 and h1:find("apache%s+server%s+status%f[%W]") then
    record("html_heading", "primary")
  end

  if flat_lower:find("server%s+version:%s*[^<]+</") then
    record("server_version", "metadata")
  end
  if flat_lower:find("server%s+mpm:%s*[^<]+</") then
    record("server_mpm", "metadata")
  end
  if flat_lower:find("server%s+built:%s*[^<]+</") then
    record("server_built", "metadata")
  end
  if flat_lower:find("current%s+time:%s*[^<]+</") then
    record("current_time", "operational")
  end
  if flat_lower:find("restart%s+time:%s*[^<]+</") then
    record("restart_time", "operational")
  end
  if flat_lower:find("parent%s+server%s+[%w%s]*generation:%s*%d+") then
    record("parent_server_generation", "operational")
  end
  if flat_lower:find("server%s+uptime:%s*[^<]+</") then
    record("server_uptime", "operational")
  end
  if flat_lower:find("server%s+load:%s*[%d%.]+") then
    record("server_load", "operational")
  end
  if flat_lower:find("total%s+accesses:%s*%d+") then
    record("total_accesses", "operational")
  end
  if flat_lower:find("%d+%s+requests?%s+currently%s+being%s+processed,%s*%d+%s+idle%s+[%w%-]*%s*workers?")
    or flat_lower:find("%d+%s+requests?%s+currently%s+being%s+processed,%s*%d+%s+idle%s+servers?") then
    record("worker_summary", "operational")
  end
  if flat_lower:find("scoreboard%s+key:") then
    record("scoreboard_key", "operational")
  end

  local pre_pos = 1
  local pre_attempts = 0
  while pre_attempts < 4 do
    local s = find_plain(flat_lower, "<pre", pre_pos)
    if not s then
      break
    end
    pre_attempts = pre_attempts + 1
    local after_idx = s + 4
    local next_char = flat_lower:sub(after_idx, after_idx)
    if next_char == ">" or next_char == " " then
      local gt = find_plain(flat_lower, ">", after_idx)
      if not gt or (gt - s) > MAX_TAG_SCAN_BYTES then
        break
      end
      local ce = find_plain(flat_lower, "</pre>", gt + 1)
      if not ce then
        break
      end
      if (ce - gt) <= 16384 then
        local compact = flat_lower:sub(gt + 1, ce - 1):gsub("%s+", "")
        if #compact >= 4 and compact:match("^[_srwkdclgi%.]+$") then
          record("scoreboard", "operational")
          break
        end
      end
      pre_pos = ce + 6
    else
      pre_pos = after_idx
    end
  end

  -- Detect static ExtendedStatus worker-table header markup only; never parse
  -- <td> rows, client addresses, VHosts, user names, or requested URLs.
  local extended_headers = (flat_lower:find(">srv</th>", 1, true) ~= nil)
    and (flat_lower:find(">pid</th>", 1, true) ~= nil)
    and (
      flat_lower:find(">client</th>", 1, true) ~= nil
      or flat_lower:find(">request</th>", 1, true) ~= nil
      or flat_lower:find(">vhost</th>", 1, true) ~= nil
    )

  table.sort(fields)
  local matched = (primary_count >= 1) and (corroborating_count >= 2) and (operational_count >= 1)
  return {
    matched = matched,
    format = matched and "html" or "none",
    matched_fields = fields,
    extended_status_headers_detected = matched and extended_headers or false,
  }
end

local function detect_auto_mod_status(head)
  local seen = {}
  local fields = {}
  local has_identity = false
  local has_uptime_or_accesses = false
  local has_scoreboard = false
  local has_busy = false
  local has_idle = false

  local function record(name)
    if not seen[name] then
      seen[name] = true
      fields[#fields + 1] = name
    end
  end

  local lines = 0
  for raw_line in (head .. "\n"):gmatch("([^\n]*)\n") do
    lines = lines + 1
    if lines > MAX_AUTO_LINES then
      break
    end
    local line = raw_line
    if line:sub(-1) == "\r" then
      line = line:sub(1, -2)
    end

    if line:match("^ServerVersion:%s*%S") then
      record("auto_server_version")
      has_identity = true
    elseif line:match("^ServerMPM:%s*%S") then
      record("auto_server_mpm")
      has_identity = true
    elseif line:match("^Server Built:%s*%S") then
      record("auto_server_built")
      has_identity = true
    elseif line:match("^CurrentTime:%s*%S") then
      record("auto_current_time")
    elseif line:match("^RestartTime:%s*%S") then
      record("auto_restart_time")
    elseif line:match("^ServerUptimeSeconds:%s*%d+%s*$") then
      record("auto_server_uptime_seconds")
      has_uptime_or_accesses = true
    elseif line:match("^ServerUptime:%s*%S") then
      record("auto_server_uptime")
      has_uptime_or_accesses = true
    elseif line:match("^Total Accesses:%s*%d+%s*$") then
      record("auto_total_accesses")
      has_uptime_or_accesses = true
    elseif line:match("^Total kBytes:%s*%d+%s*$") then
      record("auto_total_kbytes")
      has_uptime_or_accesses = true
    elseif line:match("^BusyWorkers:%s*%d+%s*$") then
      record("auto_busy_workers")
      has_busy = true
    elseif line:match("^IdleWorkers:%s*%d+%s*$") then
      record("auto_idle_workers")
      has_idle = true
    elseif line:match("^Scoreboard:%s*[_SRWKDCLGI%.]+%s*$") then
      record("auto_scoreboard")
      has_scoreboard = true
    end
  end

  table.sort(fields)
  local has_workers = has_scoreboard or (has_busy and has_idle)
  local matched = has_workers and (#fields >= 3) and (has_identity or has_uptime_or_accesses)
  return {
    matched = matched,
    format = matched and "auto" or "none",
    matched_fields = fields,
    extended_status_headers_detected = false,
  }
end

local MODULE_SPEC = {
  id = "http-apache-server-status",
  name = "Apache HTTP Server mod_status Exposure Observation",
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
      "ssl/http",
      "ssl/https",
      "http-proxy",
      "https-proxy",
      "www",
    },
    products = {
      "apache",
      "apache httpd",
      "apache http server",
    },
    advisory_ports = { 80, 443, 8080, 8443 },
  },
  limits = {
    max_requests = 1,
    max_path_bytes = MAX_PATH_BYTES,
    max_read_bytes = 16384,
    max_string_bytes = 512,
    max_signals = 16,
    max_findings = 1,
    max_references = 4,
    max_output_bytes = 8192,
  },
  validate_args = function(args)
    if args.require_private_status ~= nil and type(args.require_private_status) ~= "boolean" then
      return false, "args.require_private_status must be a boolean"
    end
    if args.path ~= nil and not is_valid_origin_path(args.path) then
      return false, "args.path must be a bounded origin-form HTTP path"
    end
    if args.enabled ~= nil and type(args.enabled) ~= "boolean" then
      return false, "args.enabled must be a boolean"
    end
    if args.disabled ~= nil and type(args.disabled) ~= "boolean" then
      return false, "args.disabled must be a boolean"
    end
    if args.skip ~= nil and type(args.skip) ~= "boolean" then
      return false, "args.skip must be a boolean"
    end
    return true
  end,
  guard = function(target, args, _mode)
    if args.enabled == false then
      return false, "disabled_by_arg", "Module disabled by args.enabled=false."
    end
    if args.disabled == true then
      return false, "disabled_by_arg", "Module disabled by args.disabled=true."
    end
    if args.skip == true then
      return false, "skipped_by_arg", "Module skipped by args.skip=true."
    end

    return true
  end,
  observe = function(ctx)
    local path = (type(ctx.args.path) == "string" and ctx.args.path ~= "") and ctx.args.path or DEFAULT_PATH
    local res = ctx.http_get(path)
    if not path:match("^[^?]+%?auto$") then path = path:match("^[^?]+") or "/" end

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
        body_truncated = res.body_truncated,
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
          summary = "HTTP " .. tostring(status) .. " authentication challenge at " .. path .. "; uncredentialed Apache mod_status exposure was not observed.",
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
      obs.auth_wall_reason = "www_authenticate_header"
      obs.www_authenticate_scheme = auth_scheme
      return {
        identity = http_identity,
        assessment = {
          verdict = "unknown",
          outcome = "inconclusive",
          confidence = "none",
          summary = "HTTP " .. tostring(status) .. " returned an authentication challenge header at " .. path .. "; uncredentialed Apache mod_status exposure was not observed.",
          observations = obs,
        },
        reason = {
          code = "auth_required",
          detail = "Endpoint returned a WWW-Authenticate challenge header.",
        },
      }
    end

    if status == 301 or status == 302 or status == 303 or status == 307 or status == 308 then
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
          detail = "Endpoint returned a 3xx redirect without exposing mod_status directly.",
        },
      }
    end

    if status == 403 or status == 404 or status == 405 or status == 410 then
      return {
        identity = http_identity,
        assessment = {
          verdict = "unknown",
          outcome = "not_matched",
          confidence = "high",
          summary = "HTTP " .. tostring(status) .. " at " .. path .. "; uncredentialed Apache mod_status was not exposed at this path.",
          observations = base_obs("not_exposed"),
        },
        reason = {
          code = "endpoint_not_exposed",
          detail = "HTTP " .. tostring(status) .. " denied or did not serve " .. path .. "; known service metadata alone does not imply exposure.",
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
          summary = "Unexpected HTTP " .. tostring(status) .. " at " .. path .. "; exposure could not be determined.",
          observations = base_obs("unexpected_status"),
        },
        reason = {
          code = "unexpected_http_status",
          detail = "HTTP " .. tostring(status) .. " neither exposed mod_status nor confirmed absence.",
        },
      }
    end

    -- HTTP 200: inspect bounded slice only.
    local head = res.body_slice or ""
    local flat_lower = head:lower():gsub("[%c]+", " ")
    local is_html_like = (media_type == nil) or (media_type == "text/html") or (media_type == "application/xhtml+xml")

    if is_html_like then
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
            summary = "HTTP 200 at " .. path .. " presented an HTML login wall rather than uncredentialed Apache mod_status.",
            observations = obs,
          },
          reason = {
            code = "auth_required",
            detail = "HTTP 200 response matched an HTML login wall (" .. login_reason .. ").",
          },
        }
      end
    end

    local schema = {
      matched = false,
      format = "none",
      matched_fields = {},
      extended_status_headers_detected = false,
    }
    if is_html_like then
      schema = detect_html_mod_status(flat_lower)
    end
    if not schema.matched and (media_type == nil or media_type == "text/plain") then
      local auto_schema = detect_auto_mod_status(head)
      if auto_schema.matched or (#auto_schema.matched_fields > #schema.matched_fields) then
        schema = auto_schema
      end
    end

    if schema.matched then
      local severity = schema.extended_status_headers_detected and "medium" or "low"
      local field_list = table.concat(schema.matched_fields, ", ")
      local evidence = "HTTP 200 at " .. path .. " matched corroborating Apache mod_status (" .. schema.format .. ") schema fields (" .. field_list .. ") without credentials."
      if schema.extended_status_headers_detected then
        evidence = evidence .. " Static ExtendedStatus worker table headers were present; worker rows, URLs, user names, and client addresses were not collected."
      end

      local obs = base_obs("exposed")
      obs.format = schema.format
      obs.matched_field_count = #schema.matched_fields
      obs.matched_fields = schema.matched_fields
      obs.extended_status_headers_detected = schema.extended_status_headers_detected

      return {
        identity = {
          service = ctx.target.tls and "https" or "http",
          product = "Apache httpd",
          confidence = "high",
          signals = schema.matched_fields,
          basis = "Observed corroborating Apache mod_status schema fields on HTTP 200 at " .. path .. ".",
        },
        assessment = {
          verdict = ctx.args.require_private_status and "vulnerable" or "unknown",
          outcome = ctx.args.require_private_status and "matched" or "observed",
          confidence = "high",
          summary = evidence,
          observations = obs,
        },
        reason = {
          code = ctx.args.require_private_status and "assessed" or "observation_only",
          detail = "Corroborating uncredentialed Apache mod_status schema verified on the wire.",
        },
        findings = ctx.args.require_private_status and {
          {
            id = "http-apache-server-status-exposed",
            title = "Apache status endpoint permits unauthenticated access contrary to policy",
            severity = severity,
            evidence = evidence,
            references = {
              "https://httpd.apache.org/docs/2.4/mod/mod_status.html",
            },
            metadata = {
              checked_path = path,
              format = schema.format,
              matched_field_count = #schema.matched_fields,
              matched_fields = schema.matched_fields,
              extended_status_headers_detected = schema.extended_status_headers_detected,
            },
          },
        } or nil,
      }
    end

    local obs = base_obs("ambiguous_200")
    obs.matched_field_count = #schema.matched_fields
    if #schema.matched_fields > 0 then
      obs.matched_fields = schema.matched_fields
    end

    return {
      identity = http_identity,
      assessment = {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = "HTTP 200 at " .. path .. " lacked corroborating Apache mod_status schema fields; treating response as ambiguous.",
        observations = obs,
      },
      reason = {
        code = "ambiguous_200",
        detail = "HTTP 200 response lacked corroborating Apache mod_status identity and operational schema fields.",
      },
    }
  end,
}
