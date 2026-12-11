-- Native Sirius observation spec for Apache Hadoop DataNode HTTP status page
-- (zero-auth replacement for nse/hadoop-datanode-info.nse).
--
-- Composed with scribe/authoring/compose.py against observation_template.lua.
-- Makes one fixed-path, read-only GET request to /browseDirectory.jsp on the
-- caller-supplied endpoint. Summarizes proven DataNode public status fields
-- and counts without crawling, following redirects, fetching files/logs,
-- exposing raw logs/bodies, or adding external targets.

local FIXED_PATH = "/browseDirectory.jsp"
local MAX_INPUTS = 64
local MAX_FORMS = 8
local MAX_HEADINGS = 32
local MAX_ANCHORS = 128
local MAX_TABLES = 8
local MAX_CELLS = 16
local MAX_ROWS = 200

local HDFS_HEADER_COLS = {
  replication = true,
  ["block size"] = true,
  ["modification time"] = true,
  permission = true,
  owner = true,
  group = true,
}

local function trim(s)
  return (s:match("^%s*(.-)%s*$")) or ""
end

local function collapse_ws(s)
  return trim(s:gsub("%s+", " "))
end

local function strip_tags(s)
  if #s > 256 then
    s = s:sub(1, 256)
  end
  return collapse_ws(s:gsub("<[^>]*>", " "))
end

-- Uses escaped pattern find so init > 1 returns absolute indices consistently across Lua VMs.
local function find_literal(s, needle, init)
  local pat = needle:gsub("([%^%$%(%)%%%.%[%]%*%+%-%?])", "%%%1")
  return s:find(pat, init or 1)
end

local function is_tag_boundary(s, idx)
  local ch = s:sub(idx, idx)
  return ch ~= "" and ch:match("[%s/>]") ~= nil
end

local function extract_attr(tag, attr_name)
  local lower = tag:lower()
  local pos = 1
  while pos <= #lower do
    local s, e = find_literal(lower, attr_name, pos)
    if not s then
      return nil
    end
    local prev = s > 1 and lower:sub(s - 1, s - 1) or " "
    if prev:match("[%s<]") then
      local eq = lower:match("^%s*=%s*()", e + 1)
      if eq then
        local q = tag:sub(eq, eq)
        if q == '"' or q == "'" then
          local close = find_literal(tag, q, eq + 1)
          if close then
            return tag:sub(eq + 1, close - 1)
          end
          return nil
        end
        return tag:match("^([^%s>\"']+)", eq)
      end
    end
    pos = e + 1
  end
  return nil
end

local function is_html_content_type(ct)
  if not ct or ct == "" then
    return true
  end
  local mime = trim(ct:match("^([^;]+)") or ""):lower()
  return mime == "" or mime == "text/html" or mime == "application/xhtml+xml"
end

local function normalize_safe_log_path(href)
  if type(href) ~= "string" then
    return nil
  end
  local p = trim(href)
  if p == "" or #p > 128 then
    return nil
  end
  if find_literal(p, ":") or find_literal(p, "?") or find_literal(p, "#")
    or find_literal(p, "\\") or find_literal(p, "..") or find_literal(p, "//") then
    return nil
  end
  if p:sub(1, 1) ~= "/" then
    p = "/" .. p
  end
  if #p < 2 or not p:match("^/[%w%._/%-]+$") then
    return nil
  end
  return p
end

local function has_dir_input(form_slice)
  local lower = form_slice:lower()
  local pos = 1
  local count = 0
  while pos <= #lower and count < 16 do
    local s = find_literal(lower, "<input", pos)
    if not s then
      break
    end
    if is_tag_boundary(lower, s + 6) then
      count = count + 1
      local gt = find_literal(lower, ">", s + 6)
      if not gt or gt - s > 512 then
        break
      end
      local tag = form_slice:sub(s, gt)
      local name_val = (extract_attr(tag, "name") or ""):lower()
      local id_val = (extract_attr(tag, "id") or ""):lower()
      if name_val == "dir" or id_val == "dir" then
        return true
      end
      pos = gt + 1
    else
      pos = s + 6
    end
  end
  return false
end

local function parse_datanode_html(body)
  local lower = body:lower()
  local parsed = {
    has_closing_html = find_literal(lower, "</html>") ~= nil or find_literal(lower, "</body>") ~= nil,
    datanode_title = false,
    browse_directory_form = false,
    dfs_home_link = false,
    local_logs_heading = false,
    local_logs_link = false,
    log_directory_path = nil,
    hdfs_listing_schema = false,
    directory_table_complete = false,
    directory_entry_count = nil,
    directory_empty = find_literal(lower, "empty directory") ~= nil,
    hadoop_footer = false,
    footer_year = nil,
    login_form_present = false,
  }

  -- 1. Title check
  do
    local ts = find_literal(lower, "<title")
    if ts and is_tag_boundary(lower, ts + 6) then
      local gt = find_literal(lower, ">", ts + 6)
      if gt and gt - ts <= 128 then
        local te = find_literal(lower, "</title>", gt + 1)
        if te and te - gt <= 256 then
          local title = collapse_ws(lower:sub(gt + 1, te - 1))
          if find_literal(title, "hadoop")
            and (find_literal(title, "dfsdirectorylisting") or find_literal(title, "datanode")) then
            parsed.datanode_title = true
          end
        end
      end
    end
  end

  -- 2. Password input check (auth/login wall guard)
  do
    local pos = 1
    local count = 0
    while pos <= #lower and count < MAX_INPUTS do
      local s = find_literal(lower, "<input", pos)
      if not s then
        break
      end
      if is_tag_boundary(lower, s + 6) then
        count = count + 1
        local gt = find_literal(lower, ">", s + 6)
        if not gt then
          break
        end
        if gt - s <= 512 then
          local t = (extract_attr(body:sub(s, gt), "type") or ""):lower()
          if t == "password" then
            parsed.login_form_present = true
            break
          end
        end
        pos = gt + 1
      else
        pos = s + 6
      end
    end
  end

  -- 3. Browse directory form check
  do
    local pos = 1
    local count = 0
    while pos <= #lower and count < MAX_FORMS do
      local s = find_literal(lower, "<form", pos)
      if not s then
        break
      end
      if is_tag_boundary(lower, s + 5) then
        count = count + 1
        local gt = find_literal(lower, ">", s + 5)
        if not gt then
          break
        end
        local open_tag = body:sub(s, math.min(gt, s + 512))
        local action = trim(extract_attr(open_tag, "action") or ""):lower()
        local action_base = action:match("^([^?#]+)") or ""
        if action_base == "browsedirectory.jsp"
          or action_base:sub(-20) == "/browsedirectory.jsp" then
          local fe = find_literal(lower, "</form>", gt + 1)
          local slice_end = math.min(#body, fe or (gt + 1024), gt + 1024)
          if has_dir_input(body:sub(gt + 1, slice_end)) then
            parsed.browse_directory_form = true
            break
          end
        end
        pos = gt + 1
      else
        pos = s + 5
      end
    end
  end

  -- 4. Local logs heading check
  do
    local pos = 1
    local count = 0
    while pos <= #lower and count < MAX_HEADINGS do
      local s = find_literal(lower, "<h", pos)
      if not s then
        break
      end
      local lvl = lower:sub(s + 2, s + 2)
      if lvl:match("[1-6]") and is_tag_boundary(lower, s + 3) then
        count = count + 1
        local gt = find_literal(lower, ">", s + 3)
        if not gt then
          break
        end
        local close = find_literal(lower, "</h" .. lvl .. ">", gt + 1)
        if close and close - gt <= 256 then
          if strip_tags(body:sub(gt + 1, close - 1)):lower() == "local logs" then
            parsed.local_logs_heading = true
            break
          end
        end
        pos = gt + 1
      else
        pos = s + 2
      end
    end
  end

  -- 5. Anchors: DFS home link, Local logs link, Hadoop footer
  do
    local pos = 1
    local count = 0
    while pos <= #lower and count < MAX_ANCHORS do
      local s = find_literal(lower, "<a", pos)
      if not s then
        break
      end
      if lower:sub(s + 2, s + 2):match("%s") then
        count = count + 1
        local gt = find_literal(lower, ">", s + 3)
        if not gt then
          break
        end
        local close = find_literal(lower, "</a>", gt + 1)
        if close and gt - s <= 512 and close - gt <= 256 then
          local href = extract_attr(body:sub(s, gt), "href")
          local text = strip_tags(body:sub(gt + 1, close - 1)):lower()
          if href then
            local href_l = trim(href):lower()
            local href_base = href_l:match("^([^?#]+)") or ""
            if href_base == "dfshealth.jsp" or href_base == "dfshealth.html"
              or href_base:sub(-14) == "/dfshealth.jsp"
              or href_base:sub(-15) == "/dfshealth.html" then
              parsed.dfs_home_link = true
            end

            if not parsed.local_logs_link and (text == "log" or text == "logs") then
              local after = lower:sub(close + 4, math.min(#lower, close + 36))
              local has_dir_word = after:match("^%s*directory%f[^%a]") ~= nil
              if parsed.local_logs_heading or has_dir_word then
                local safe_path = normalize_safe_log_path(href)
                if safe_path then
                  parsed.local_logs_link = true
                  parsed.log_directory_path = safe_path
                end
              end
            end

            if not parsed.hadoop_footer and find_literal(text, "hadoop") then
              local host_rest = href_l:match("^https?://hadoop%.apache%.org(.*)$")
              if host_rest and (host_rest == "" or host_rest:sub(1, 1):match("[/%?#]")) then
                parsed.hadoop_footer = true
                local after = body:sub(close + 4, math.min(#body, close + 28))
                local yr = tonumber(after:match("^%s*,?%s*(%d%d%d%d)%f[^%d]"))
                if yr and yr >= 2005 and yr <= 2099 then
                  parsed.footer_year = yr
                end
              end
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
  end

  -- 6. HDFS directory listing table schema and safe row count
  do
    local pos = 1
    local count = 0
    while pos <= #lower and count < MAX_TABLES do
      local s = find_literal(lower, "<table", pos)
      if not s then
        break
      end
      if is_tag_boundary(lower, s + 6) then
        count = count + 1
        local gt = find_literal(lower, ">", s + 6)
        if not gt then
          break
        end
        local te = find_literal(lower, "</table>", gt + 1)
        local t_end = te or #lower
        local t_lower = lower:sub(gt + 1, t_end)
        local t_raw = body:sub(gt + 1, t_end)

        local r1_s = find_literal(t_lower, "<tr", 1)
        if r1_s and is_tag_boundary(t_lower, r1_s + 3) then
          local r1_gt = find_literal(t_lower, ">", r1_s + 3)
          local r1_e = r1_gt and find_literal(t_lower, "</tr>", r1_gt + 1)
          if r1_gt and r1_e and r1_e - r1_gt <= 1024 then
            local row_l = t_lower:sub(r1_gt + 1, r1_e - 1)
            local row_r = t_raw:sub(r1_gt + 1, r1_e - 1)
            local cpos = 1
            local ccount = 0
            local has_name = false
            local seen_cols = {}
            local hdfs_col_count = 0
            while cpos <= #row_l and ccount < MAX_CELLS do
              local cs_th = find_literal(row_l, "<th", cpos)
              local cs_td = find_literal(row_l, "<td", cpos)
              local cs, tag_name
              if cs_th and (not cs_td or cs_th < cs_td) then
                cs, tag_name = cs_th, "th"
              elseif cs_td then
                cs, tag_name = cs_td, "td"
              else
                break
              end
              if is_tag_boundary(row_l, cs + 3) then
                ccount = ccount + 1
                local cgt = find_literal(row_l, ">", cs + 3)
                local ce = cgt and find_literal(row_l, "</" .. tag_name .. ">", cgt + 1)
                if cgt and ce then
                  local label = strip_tags(row_r:sub(cgt + 1, ce - 1)):lower()
                  if label == "name" then
                    has_name = true
                  elseif HDFS_HEADER_COLS[label] and not seen_cols[label] then
                    seen_cols[label] = true
                    hdfs_col_count = hdfs_col_count + 1
                  end
                  cpos = ce + 5
                else
                  break
                end
              else
                cpos = cs + 3
              end
            end

            if has_name and hdfs_col_count >= 3 then
              parsed.hdfs_listing_schema = true
              parsed.directory_table_complete = (te ~= nil)
              if te ~= nil then
                local rpos = r1_e + 5
                local rows = 0
                while rpos <= #t_lower and rows < MAX_ROWS do
                  local rs = find_literal(t_lower, "<tr", rpos)
                  if not rs then
                    break
                  end
                  if is_tag_boundary(t_lower, rs + 3) then
                    rows = rows + 1
                  end
                  rpos = rs + 3
                end
                parsed.directory_entry_count = rows
              end
              break
            end
          end
        end
        pos = te and (te + 8) or (#lower + 1)
      else
        pos = s + 6
      end
    end
  end

  return parsed
end

local function collect_signals(parsed)
  local signals = {}
  local specific = 0
  if parsed.datanode_title then
    signals[#signals + 1] = "datanode_title"
    specific = specific + 1
  end
  if parsed.browse_directory_form then
    signals[#signals + 1] = "browse_directory_form"
    specific = specific + 1
  end
  if parsed.dfs_home_link then
    signals[#signals + 1] = "dfs_home_link"
    specific = specific + 1
  end
  if parsed.hdfs_listing_schema then
    signals[#signals + 1] = "hdfs_listing_schema"
    specific = specific + 1
  end
  if parsed.local_logs_link then
    signals[#signals + 1] = "local_logs_link"
  end
  if parsed.hadoop_footer then
    signals[#signals + 1] = "hadoop_footer"
  end
  return signals, specific
end

local function no_id_result(outcome, conf, code, basis, summary, detail, obs)
  return {
    identity = { confidence = "none", basis = basis },
    assessment = {
      verdict = "unknown",
      outcome = outcome,
      confidence = conf,
      summary = summary,
      observations = obs,
    },
    reason = { code = code, detail = detail },
  }
end

local function partial_id_result(signals, code, basis, summary, detail, obs)
  return {
    identity = {
      service = "hadoop-datanode",
      product = "apache hadoop",
      confidence = "low",
      signals = signals,
      basis = basis,
    },
    assessment = {
      verdict = "unknown",
      outcome = "inconclusive",
      confidence = "low",
      summary = summary,
      observations = obs,
    },
    reason = { code = code, detail = detail },
  }
end

local MODULE_SPEC = {
  id = "hadoop-datanode-info",
  name = "Apache Hadoop DataNode HTTP Status Observer",
  transport = "tcp",
  capabilities = { "http.get" },
  tls_policy = "any",
  dispatch = {
    default_mode = "permissive",
    allowed_modes = { "disabled", "permissive", "identity-filtered" },
  },
  identity = {
    services = { "hadoop-datanode", "http", "https", "http-alt", "https-alt", "ssl/http", "ssl/https" },
    products = { "apache hadoop", "hadoop", "hadoop-datanode", "apache hadoop datanode", "jetty", "mort bay jetty", "eclipse jetty" },
    advisory_ports = { 50075, 50475, 9864, 9865 },
  },
  limits = {
    max_requests = 1,
    max_path_bytes = 64,
    max_read_bytes = 8192,
    max_string_bytes = 256,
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
    local resp = ctx.http_get(FIXED_PATH)
    if not resp.ok then
      return no_id_result(
        "unavailable", "none", resp.error_code or "request_failed",
        "No HTTP response received from " .. FIXED_PATH .. ".",
        "HTTP request to " .. FIXED_PATH .. " failed.",
        resp.error or "HTTP request failed.",
        { request_path = FIXED_PATH }
      )
    end

    local status = resp.status
    local obs = {
      request_path = FIXED_PATH,
      http_status = status,
      body_bytes = resp.body_bytes,
      body_truncated = resp.body_truncated,
    }

    if status == 401 or status == 403 or status == 407 then
      obs.access_denied = true
      obs.auth_challenge_present = resp.has_header("www-authenticate") or resp.has_header("proxy-authenticate")
      return no_id_result(
        "inconclusive", "none", (status == 403) and "access_denied" or "authentication_required",
        "HTTP " .. tostring(status) .. " response denied access to " .. FIXED_PATH .. ".",
        "Access to " .. FIXED_PATH .. " was denied (HTTP " .. tostring(status) .. ").",
        "Endpoint returned HTTP " .. tostring(status) .. " without exposing public DataNode status.",
        obs
      )
    end

    if status == 301 or status == 302 or status == 303 or status == 307 or status == 308 then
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
        "HTTP 200 is required to inspect the DataNode status page.",
        obs
      )
    end

    if resp.body_bytes == 0 then
      return no_id_result(
        "inconclusive", "none", "empty_response_body",
        "HTTP 200 response on " .. FIXED_PATH .. " had an empty body.",
        "HTTP 200 response for " .. FIXED_PATH .. " was empty.",
        "No HTML content was returned to evaluate DataNode status schema.",
        obs
      )
    end

    if not is_html_content_type(resp.header_first("content-type")) then
      obs.html_content_type = false
      return no_id_result(
        "not_matched", "medium", "non_html_response",
        "HTTP 200 response on " .. FIXED_PATH .. " used a non-HTML Content-Type.",
        "Non-HTML HTTP 200 response did not match Hadoop DataNode JSP status schema.",
        "DataNode browseDirectory.jsp renders an HTML status page.",
        obs
      )
    end

    local parsed = parse_datanode_html(resp.body_slice)
    if parsed.login_form_present then
      obs.login_form_present = true
      return no_id_result(
        "inconclusive", "none", "login_page_detected",
        "HTTP 200 response on " .. FIXED_PATH .. " contained a password login form.",
        "Endpoint returned a login form instead of a public DataNode status page.",
        "Password login form indicates authentication gate rather than public DataNode status.",
        obs
      )
    end

    local signals, specific_count = collect_signals(parsed)
    local corroborated = (specific_count >= 1 and #signals >= 2)
    obs.matched_signal_count = #signals

    if resp.body_truncated then
      obs.complete_status_page = false
      if parsed.log_directory_path then
        obs.local_log_link_present = true
        obs.log_directory_path = parsed.log_directory_path
      end
      if corroborated then
        return partial_id_result(
          signals, "response_truncated",
          "Corroborating Hadoop DataNode markers seen in bounded prefix before truncation.",
          "Hadoop DataNode status page was truncated at " .. tostring(ctx.limits.max_read_bytes) .. " bytes; summary is incomplete.",
          "Response exceeded bounded read limit before the full status page could be parsed.",
          obs
        )
      end
      return no_id_result(
        "inconclusive", "none", "response_truncated",
        "Truncated HTTP 200 response did not establish corroborating Hadoop DataNode markers.",
        "HTTP 200 response on " .. FIXED_PATH .. " was truncated before corroborating DataNode markers.",
        "Response exceeded bounded read limit without sufficient corroborating schema signals.",
        obs
      )
    end

    if not corroborated then
      if not parsed.has_closing_html then
        obs.partial_response = true
        return no_id_result(
          "inconclusive", "none", "partial_response",
          "Partial or unclosed HTTP 200 response lacked corroborating Hadoop DataNode schema.",
          "Partial HTTP 200 response on " .. FIXED_PATH .. " lacked corroborating DataNode schema.",
          "Response did not contain a complete HTML document with corroborating DataNode markers.",
          obs
        )
      end
      return no_id_result(
        "not_matched", (#signals == 0) and "medium" or "low", "schema_not_matched",
        "HTTP 200 HTML response did not match corroborating Hadoop DataNode status schema.",
        "HTTP 200 response on " .. FIXED_PATH .. " is not a proven Hadoop DataNode status page.",
        "Generic HTTP 200 or single-marker HTML is insufficient to identify a Hadoop DataNode.",
        obs
      )
    end

    if not parsed.has_closing_html then
      obs.complete_status_page = false
      obs.partial_response = true
      if parsed.log_directory_path then
        obs.local_log_link_present = true
        obs.log_directory_path = parsed.log_directory_path
      end
      return partial_id_result(
        signals, "partial_response",
        "Corroborating Hadoop DataNode markers seen in an unclosed partial HTML response.",
        "Hadoop DataNode status page ended before closing HTML tags; summary is incomplete.",
        "HTML response ended before </body> or </html>; status fields and counts may be incomplete.",
        obs
      )
    end

    obs.complete_status_page = true
    obs.local_log_link_present = parsed.local_logs_link
    if parsed.log_directory_path then
      obs.log_directory_path = parsed.log_directory_path
    end
    obs.browse_form_present = parsed.browse_directory_form
    obs.dfs_home_link_present = parsed.dfs_home_link
    obs.directory_listing_present = parsed.hdfs_listing_schema
    if parsed.directory_entry_count ~= nil then
      obs.directory_entry_count = parsed.directory_entry_count
    elseif parsed.directory_empty then
      obs.directory_empty = true
      obs.directory_entry_count = 0
    end
    obs.hadoop_footer_present = parsed.hadoop_footer
    if parsed.footer_year ~= nil then
      obs.footer_year = parsed.footer_year
    end

    local conf = (#signals >= 3 or parsed.local_logs_link) and "high" or "medium"
    local summary = parsed.log_directory_path
      and ("Observed Apache Hadoop DataNode status page linking to " .. parsed.log_directory_path .. ".")
      or "Observed Apache Hadoop DataNode public HTTP status page."

    return {
      identity = {
        service = "hadoop-datanode",
        product = "apache hadoop",
        confidence = conf,
        signals = signals,
        basis = "Corroborating Apache Hadoop DataNode /browseDirectory.jsp HTML schema signals observed.",
      },
      assessment = {
        verdict = "unknown",
        outcome = "observed",
        confidence = conf,
        summary = summary,
        observations = obs,
      },
      reason = {
        code = "observation_only",
        detail = "Read-only public status observation; no vulnerability or policy violation is inferred by default.",
      },
    }
  end,
}

return ObservationCore.compose(MODULE_SPEC)
