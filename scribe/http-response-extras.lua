-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

local allowed_args = {
  endpoint_ip = true,
  endpoint_port = true,
  path = true,
  check_internal_ip = true,
  check_trace = true,
}

local ALLOWED_STATES = {
  [""] = true,
  open = true,
  unfiltered = true,
  ["open|filtered"] = true,
}

local INSPECTED_HEADERS = {
  "location",
  "content-location",
  "server",
  "x-backend-server",
  "x-server-ip",
  "x-upstream",
  "x-forwarded-server",
  "via",
}

local TRACE_PROBE_HEADER = "X-Sirius-Trace-Check"
local TRACE_PROBE_VALUE = "sirius-trace-probe"
local MAX_HEADER_VALUES = 32
local MAX_HEADER_VALUE_LEN = 4096
local MAX_CHUNK_ITERATIONS = 128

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

local function is_tls(target)
  return target.tls == true or target.TLS == true
end

local function validate_target_and_args(target, args)
  if type(target) ~= "table" or type(args) ~= "table" then
    return false
  end
  for key in pairs(args) do
    if not allowed_args[key] then
      return false
    end
  end
  if target.protocol ~= "tcp" then
    return false
  end
  local state = type(target.state) == "string" and target.state:lower() or ""
  if not ALLOWED_STATES[state] then
    return false
  end
  if type(target.ip) ~= "string" or target.ip == "" then
    return false
  end
  if type(args.endpoint_ip) ~= "string" or args.endpoint_ip == "" or target.ip ~= args.endpoint_ip then
    return false
  end
  if type(args.endpoint_port) ~= "number"
    or args.endpoint_port < 1
    or args.endpoint_port > 65535
    or math.floor(args.endpoint_port) ~= args.endpoint_port
    or target.port ~= args.endpoint_port then
    return false
  end
  if args.path ~= nil and not valid_path(args.path) then
    return false
  end
  if args.check_internal_ip ~= nil and type(args.check_internal_ip) ~= "boolean" then
    return false
  end
  if args.check_trace ~= nil and type(args.check_trace) ~= "boolean" then
    return false
  end
  return true
end

local function is_valid_octet(str)
  if type(str) ~= "string" or #str == 0 or #str > 3 then
    return nil
  end
  if #str > 1 and str:sub(1, 1) == "0" then
    return nil
  end
  local n = tonumber(str)
  if not n or n < 0 or n > 255 or math.floor(n) ~= n then
    return nil
  end
  return n
end

local function classify_rfc1918(a, b, c, d)
  if a == 10 then
    return "rfc1918", "10.0.0.0/8"
  end
  if a == 172 and b >= 16 and b <= 31 then
    return "rfc1918", "172.16.0.0/12"
  end
  if a == 192 and b == 168 then
    return "rfc1918", "192.168.0.0/16"
  end
  return nil, nil
end

local function is_boundary_char(ch)
  if not ch or ch == "" then
    return true
  end
  return ch:match("[%w%.]") == nil
end

local function extract_ipv4_literals(text, reject_product_version)
  local found = {}
  if type(text) ~= "string" or text == "" then
    return found
  end
  if #text > MAX_HEADER_VALUE_LEN then
    text = text:sub(1, MAX_HEADER_VALUE_LEN)
  end
  local pos = 1
  local len = #text
  local steps = 0
  while pos <= len and steps < 128 do
    steps = steps + 1
    local s, e, o1, o2, o3, o4 = text:find("(%d+)%.(%d+)%.(%d+)%.(%d+)", pos)
    if not s then
      break
    end
    local prev = s > 1 and text:sub(s - 1, s - 1) or ""
    local next_ch = e < len and text:sub(e + 1, e + 1) or ""
    if is_boundary_char(prev) and is_boundary_char(next_ch) then
      local skip_version = false
      if reject_product_version and prev == "/" then
        local prev2 = s > 2 and text:sub(s - 2, s - 2) or ""
        if prev2 ~= "/" then
          skip_version = true
        end
      end
      if not skip_version then
        local a = is_valid_octet(o1)
        local b = is_valid_octet(o2)
        local c = is_valid_octet(o3)
        local d = is_valid_octet(o4)
        if a and b and c and d then
          found[#found + 1] = {
            ip = o1 .. "." .. o2 .. "." .. o3 .. "." .. o4,
            a = a,
            b = b,
            c = c,
            d = d,
          }
        end
      end
    end
    pos = e + 1
  end
  return found
end

local function build_excluded_ips(target, args, req_path)
  local excluded = {}
  local sources = { target.ip, target.host, args.endpoint_ip, req_path }
  for _, src in ipairs(sources) do
    if type(src) == "string" and src ~= "" then
      excluded[src] = true
      local lits = extract_ipv4_literals(src, false)
      for _, lit in ipairs(lits) do
        excluded[lit.ip] = true
      end
    end
  end
  return excluded
end

local function inspect_internal_ip_headers(headers, excluded_ips)
  local matched_headers = {}
  local first_match = nil
  for _, name in ipairs(INSPECTED_HEADERS) do
    local values = headers[name]
    if type(values) == "table" then
      local reject_product_ver = (name == "server")
      local header_matched = false
      local limit = #values
      if limit > MAX_HEADER_VALUES then
        limit = MAX_HEADER_VALUES
      end
      for i = 1, limit do
        local raw = values[i]
        if type(raw) == "string" and raw ~= "" then
          local lits = extract_ipv4_literals(raw, reject_product_ver)
          for _, lit in ipairs(lits) do
            if not excluded_ips[lit.ip] then
              local scope, cidr = classify_rfc1918(lit.a, lit.b, lit.c, lit.d)
              if scope then
                if not first_match then
                  first_match = {
                    header_name = name,
                    address_scope = scope,
                    cidr_block = cidr,
                    ip = lit.ip,
                  }
                end
                if not header_matched then
                  matched_headers[#matched_headers + 1] = name
                  header_matched = true
                end
              end
            end
          end
        end
      end
    end
  end
  return first_match, matched_headers
end

local function run_internal_ip_check(target, args, req_path)
  local method_used = "HEAD"
  local ok, resp = pcall(sirius.call, "http.head", req_path)
  local need_get = (not ok)
    or type(resp) ~= "table"
    or type(resp.status) ~= "number"
    or type(resp.headers) ~= "table"
    or resp.status == 405

  if need_get then
    method_used = "GET"
    ok, resp = pcall(sirius.call, "http.get", req_path)
  end

  if not ok or type(resp) ~= "table" or type(resp.status) ~= "number" or type(resp.headers) ~= "table" then
    return {
      complete = false,
      state = "inconclusive",
      reason = "http_request_failed",
    }
  end

  local excluded_ips = build_excluded_ips(target, args, req_path)
  local match, matched_headers = inspect_internal_ip_headers(resp.headers, excluded_ips)
  if match then
    return {
      complete = true,
      state = "matched",
      method = method_used,
      status = resp.status,
      match = match,
      matched_headers = matched_headers,
    }
  end

  if resp.truncated == true then
    return {
      complete = false,
      state = "inconclusive",
      method = method_used,
      status = resp.status,
      reason = "truncated_response",
    }
  end

  return {
    complete = true,
    state = "not_matched",
    method = method_used,
    status = resp.status,
  }
end

local function format_host_header(target)
  local host = (type(target.host) == "string" and target.host ~= "") and target.host or target.ip
  if host:find(":", 1, true) and host:sub(1, 1) ~= "[" then
    host = "[" .. host .. "]"
  end
  local tls_on = is_tls(target)
  if (not tls_on and target.port ~= 80) or (tls_on and target.port ~= 443) then
    return host .. ":" .. tostring(target.port)
  end
  return host
end

local function decode_chunked_body(raw)
  local out = {}
  local pos = 1
  local len = #raw
  for _ = 1, MAX_CHUNK_ITERATIONS do
    if pos > len then
      return nil
    end
    local line_end = find_plain(raw, "\r\n", pos)
    if not line_end then
      return nil
    end
    local size_line = raw:sub(pos, line_end - 1)
    local semi = find_plain(size_line, ";", 1)
    if semi then
      size_line = size_line:sub(1, semi - 1)
    end
    size_line = trim(size_line)
    if not size_line:match("^[0-9A-Fa-f]+$") then
      return nil
    end
    local chunk_size = tonumber(size_line, 16)
    if not chunk_size or chunk_size < 0 then
      return nil
    end
    pos = line_end + 2
    if chunk_size == 0 then
      return table.concat(out)
    end
    if pos + chunk_size - 1 > len then
      return nil
    end
    out[#out + 1] = raw:sub(pos, pos + chunk_size - 1)
    pos = pos + chunk_size
    if raw:sub(pos, pos + 1) ~= "\r\n" then
      return nil
    end
    pos = pos + 2
  end
  return nil
end

local function parse_raw_http_response(raw)
  if type(raw) ~= "string" or #raw == 0 then
    return nil, "empty_response"
  end
  local sep_start, sep_end = find_plain(raw, "\r\n\r\n", 1)
  local line_sep = "\r\n"
  if not sep_start then
    sep_start, sep_end = find_plain(raw, "\n\n", 1)
    line_sep = "\n"
  end
  if not sep_start then
    return nil, "incomplete_headers"
  end

  local head = raw:sub(1, sep_start - 1)
  local body = raw:sub(sep_end + 1)

  local first_nl = find_plain(head, "\n", 1)
  local status_line = first_nl and head:sub(1, first_nl - 1) or head
  if status_line:sub(-1) == "\r" then
    status_line = status_line:sub(1, -2)
  end

  local http_ver, status_str = status_line:match("^HTTP/(1%.[01])%s+(%d%d%d)")
  if not http_ver or not status_str then
    return nil, "non_http_status_line"
  end
  local status_code = tonumber(status_str)
  if not status_code then
    return nil, "invalid_status_code"
  end

  local headers = {}
  if first_nl then
    local pos = first_nl + 1
    local head_len = #head
    local line_count = 0
    while pos <= head_len and line_count < 128 do
      line_count = line_count + 1
      local nl = find_plain(head, "\n", pos)
      local line
      if nl then
        line = head:sub(pos, nl - 1)
        pos = nl + 1
      else
        line = head:sub(pos)
        pos = head_len + 1
      end
      if line:sub(-1) == "\r" then
        line = line:sub(1, -2)
      end
      local colon = find_plain(line, ":", 1)
      if colon and colon > 1 then
        local hname = trim(line:sub(1, colon - 1)):lower()
        local hval = trim(line:sub(colon + 1))
        if hname ~= "" then
          if not headers[hname] then
            headers[hname] = {}
          end
          headers[hname][#headers[hname] + 1] = hval
        end
      end
    end
  end

  local te_vals = headers["transfer-encoding"]
  if type(te_vals) == "table" then
    for _, v in ipairs(te_vals) do
      if find_plain(v:lower(), "chunked", 1) then
        local decoded = decode_chunked_body(body)
        if decoded ~= nil then
          body = decoded
        end
        break
      end
    end
  end

  return {
    version = http_ver,
    status = status_code,
    headers = headers,
    body = body,
    line_sep = line_sep,
  }, nil
end

local function is_message_http_content_type(headers)
  local ct_vals = headers["content-type"]
  if type(ct_vals) ~= "table" or type(ct_vals[1]) ~= "string" then
    return false
  end
  local raw = trim(ct_vals[1]):lower()
  if raw == "message/http" then
    return true
  end
  local semi = find_plain(raw, ";", 1)
  if semi then
    return trim(raw:sub(1, semi - 1)) == "message/http"
  end
  return false
end

local function body_echoes_trace(body, req_path)
  if type(body) ~= "string" or #body == 0 then
    return false
  end
  local expected_req_prefix = "TRACE " .. req_path
  local expected_hdr_name = TRACE_PROBE_HEADER:lower()
  local expected_hdr_val = TRACE_PROBE_VALUE:lower()

  local has_req_line = false
  local has_probe_hdr = false
  local saw_first_nonempty = false

  local pos = 1
  local len = #body
  local line_count = 0
  while pos <= len and line_count < 256 do
    line_count = line_count + 1
    local nl = find_plain(body, "\n", pos)
    local line
    if nl then
      line = body:sub(pos, nl - 1)
      pos = nl + 1
    else
      line = body:sub(pos)
      pos = len + 1
    end
    if line:sub(-1) == "\r" then
      line = line:sub(1, -2)
    end
    if not saw_first_nonempty and trim(line) ~= "" then
      saw_first_nonempty = true
      if line == expected_req_prefix
        or line:sub(1, #expected_req_prefix + 1) == (expected_req_prefix .. " ") then
        has_req_line = true
      end
    elseif saw_first_nonempty then
      local colon = find_plain(line, ":", 1)
      if colon and colon > 1 then
        local hname = trim(line:sub(1, colon - 1)):lower()
        local hval = trim(line:sub(colon + 1)):lower()
        if hname == expected_hdr_name and hval == expected_hdr_val then
          has_probe_hdr = true
        end
      end
    end
    if has_req_line and has_probe_hdr then
      return true
    end
  end
  return false
end

local function run_trace_check(target, req_path)
  local host_hdr = format_host_header(target)
  local req = "TRACE " .. req_path .. " HTTP/1.1\r\n"
    .. "Host: " .. host_hdr .. "\r\n"
    .. TRACE_PROBE_HEADER .. ": " .. TRACE_PROBE_VALUE .. "\r\n"
    .. "Connection: close\r\n\r\n"

  local ok, reply = pcall(sirius.call, "tcp.exchange", req, -1)
  if not ok or type(reply) ~= "table" or type(reply.data) ~= "string" or #reply.data == 0 then
    return {
      complete = false,
      state = "inconclusive",
      reason = "tcp_exchange_failed",
    }
  end

  local parsed, parse_err = parse_raw_http_response(reply.data)
  if not parsed then
    return {
      complete = false,
      state = "inconclusive",
      reason = parse_err or "malformed_http_response",
    }
  end

  local status_ok = (parsed.version == "1.0" or parsed.version == "1.1") and parsed.status == 200
  local ct_ok = is_message_http_content_type(parsed.headers)
  local echo_ok = status_ok and ct_ok and body_echoes_trace(parsed.body, req_path)

  if echo_ok then
    return {
      complete = true,
      state = "matched",
      http_version = parsed.version,
      status = parsed.status,
      content_type = "message/http",
    }
  end

  if reply.truncated == true then
    return {
      complete = false,
      state = "inconclusive",
      http_version = parsed.version,
      status = parsed.status,
      reason = "truncated_response",
    }
  end

  return {
    complete = true,
    state = "not_matched",
    http_version = parsed.version,
    status = parsed.status,
  }
end

local function rule(target, args)
  return validate_target_and_args(target, args)
end

local function action(target, args)
  if not validate_target_and_args(target, args) then
    return {
      verdict = "unknown",
      data = {
        outcome = "inconclusive",
        reason = "invalid_target_or_args",
        observation_complete = false,
      },
    }
  end

  local req_path = args.path or "/"
  local want_internal_ip = args.check_internal_ip ~= false
  local want_trace = args.check_trace ~= false
  local origin_class = is_tls(target) and "https" or "http"

  if not want_internal_ip and not want_trace then
    return {
      verdict = "unknown",
      data = {
        outcome = "inconclusive",
        reason = "no_checks_enabled",
        origin_class = origin_class,
        observation_complete = false,
      },
    }
  end

  local findings = {}
  local data = {
    origin_class = origin_class,
    checks = {},
  }

  local all_complete = true

  if want_internal_ip then
    local res = run_internal_ip_check(target, args, req_path)
    data.checks.internal_ip = {
      state = res.state,
      method = res.method,
      response_status = res.status,
      reason = res.reason,
    }
    if not res.complete then
      all_complete = false
    elseif res.state == "matched" then
      data.checks.internal_ip.header_name = res.match.header_name
      data.checks.internal_ip.address_scope = res.match.address_scope
      findings[#findings + 1] = {
        id = "internal-ip",
        title = "HTTP response header discloses an internal RFC1918 IPv4 address",
        severity = "low",
        evidence = string.format(
          "The HTTP %s response (%d) disclosed a private RFC1918 IPv4 address (%s, %s) in the %s header distinct from the target authority.",
          res.method, res.status, res.match.ip, res.match.cidr_block, res.match.header_name
        ),
        references = {
          "https://www.rfc-editor.org/rfc/rfc1918.html",
          "https://www.tenable.com/plugins/nessus/10759",
        },
        metadata = {
          condition_id = "SCRIBE-HTTP-RESPONSE-POLICY-INTERNAL-IP",
          evidence_class = "observed",
          response_status = res.status,
          origin_class = origin_class,
          header_state = "disclosed",
          header_name = res.match.header_name,
          matched_headers = res.matched_headers,
          address_scope = res.match.address_scope,
          cidr_block = res.match.cidr_block,
          disclosed_ip = res.match.ip,
          observation_complete = true,
        },
      }
    end
  end

  if want_trace then
    local res = run_trace_check(target, req_path)
    data.checks.trace = {
      state = res.state,
      http_version = res.http_version,
      response_status = res.status,
      reason = res.reason,
    }
    if not res.complete then
      all_complete = false
    elseif res.state == "matched" then
      findings[#findings + 1] = {
        id = "trace",
        title = "HTTP TRACE method enabled and echoing requests",
        severity = "low",
        evidence = string.format(
          "The endpoint returned HTTP/%s %d with Content-Type message/http and echoed the TRACE request line and probe header.",
          res.http_version, res.status
        ),
        references = {
          "https://www.rfc-editor.org/rfc/rfc9110.html",
          "https://www.tenable.com/plugins/nessus/11213",
        },
        metadata = {
          condition_id = "SCRIBE-HTTP-RESPONSE-POLICY-TRACE",
          evidence_class = "observed",
          response_status = res.status,
          origin_class = origin_class,
          header_state = "trace_echoed",
          directive = "TRACE",
          content_type = res.content_type,
          probe_header_echoed = true,
          observation_complete = true,
        },
      }
    end
  end

  data.observation_complete = all_complete
  data.finding_count = #findings

  if #findings > 0 then
    data.outcome = "matched"
    return {
      verdict = "vulnerable",
      data = data,
      findings = findings,
    }
  end

  if all_complete then
    data.outcome = "not_matched"
    return {
      verdict = "not_vulnerable",
      data = data,
    }
  end

  data.outcome = "inconclusive"
  return {
    verdict = "unknown",
    data = data,
  }
end

return {
  api_version = 1,
  rule = rule,
  action = action,
}
