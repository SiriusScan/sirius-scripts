-- Sirius dialect equivalent of nse/http-robots.txt.nse.
-- Bounded, read-only /robots.txt inventory observation; cannot prove vulnerability.
-- scribe: {"match":{"protocols":["tcp"]}}

local TARGET_PATH = "/robots.txt"
local MAX_SCAN_LINES = 2000
local DEFAULT_MAX_ENTRIES = 15
local HARD_MAX_ENTRIES = 40
local MAX_USER_AGENTS = 16
local MAX_ALLOW_ENTRIES = 10
local MAX_SITEMAP_ENTRIES = 5
local MAX_CRAWL_DELAY_ENTRIES = 5
local MAX_VALUE_LEN = 128

local HTML_MEDIA_TYPES = {
  ["text/html"] = true,
  ["application/xhtml+xml"] = true,
}

local ALLOWED_MEDIA_TYPES = {
  [""] = true,
  ["text/plain"] = true,
}

local REDIRECT_STATUSES = {
  [301] = true,
  [302] = true,
  [303] = true,
  [307] = true,
  [308] = true,
}

local function robots_trim(s)
  if type(s) ~= "string" then
    return ""
  end
  return s:match("^%s*(.-)%s*$") or ""
end

local function robots_truncate_utf8(s, max_len)
  if #s <= max_len then
    return s, false
  end
  local limit = max_len - 3
  if limit < 1 then
    return "...", true
  end
  local cut = s:sub(1, limit)
  while #cut > 0 and not utf8.len(cut) do
    cut = cut:sub(1, #cut - 1)
  end
  return cut .. "...", true
end

local function robots_clean_text(s, max_len)
  if type(s) ~= "string" then
    return "", false
  end
  local cleaned = s:gsub("[%z\1-\31\127]+", " ")
  cleaned = robots_trim(cleaned)
  if not utf8.len(cleaned) then
    cleaned = cleaned:gsub("[^\32-\126]", "")
    cleaned = robots_trim(cleaned)
  end
  return robots_truncate_utf8(cleaned, max_len or MAX_VALUE_LEN)
end

local function sanitize_rule_path(raw)
  local cleaned = robots_clean_text(raw, 4096)
  local redacted = false
  local qpos = cleaned:find("?", 1, true)
  if qpos then
    cleaned = cleaned:sub(1, qpos - 1) .. "?<redacted>"
    redacted = true
  end
  local out, final_truncated = robots_truncate_utf8(cleaned, MAX_VALUE_LEN)
  return out, redacted, final_truncated
end

local function sanitize_sitemap_url(raw)
  local cleaned = robots_clean_text(raw, 4096)
  local redacted = false
  local scheme, rest = cleaned:match("^(https?://)(.+)$")
  if scheme and rest then
    local slash_pos = rest:find("/", 1, true)
    local authority = slash_pos and rest:sub(1, slash_pos - 1) or rest
    local suffix = slash_pos and rest:sub(slash_pos) or ""
    local at_pos = authority:find("@", 1, true)
    if at_pos then
      authority = "<redacted>@" .. authority:sub(at_pos + 1)
      redacted = true
    end
    cleaned = scheme .. authority .. suffix
  end
  local qpos = cleaned:find("?", 1, true)
  if qpos then
    cleaned = cleaned:sub(1, qpos - 1) .. "?<redacted>"
    redacted = true
  end
  local out, final_truncated = robots_truncate_utf8(cleaned, MAX_VALUE_LEN)
  return out, redacted, final_truncated
end

local function resolve_max_entries(args)
  if type(args) ~= "table" or args.max_entries == nil then
    return DEFAULT_MAX_ENTRIES
  end
  local n = tonumber(args.max_entries)
  if not n or n ~= n or n == math.huge or n == -math.huge then
    return DEFAULT_MAX_ENTRIES
  end
  n = math.floor(n)
  if n < 1 then
    return 1
  end
  if n > HARD_MAX_ENTRIES then
    return HARD_MAX_ENTRIES
  end
  return n
end

local function extract_media_type(resp)
  local raw = resp.header_first("content-type")
  if not raw then
    return ""
  end
  local semi = raw:find(";", 1, true)
  local media = semi and raw:sub(1, semi - 1) or raw
  local clean = robots_clean_text(media, 64)
  return clean:lower()
end

local function extract_auth_schemes(resp)
  local seen = {}
  local schemes = {}
  for _, header_name in ipairs({"www-authenticate", "proxy-authenticate"}) do
    local values = resp.header_values(header_name)
    for _, raw in ipairs(values) do
      if type(raw) == "string" then
        local scheme = robots_trim(raw):match("^([A-Za-z][A-Za-z0-9!#$%%&'*+%-%.^_`|~]*)")
        if scheme then
          local clean = robots_clean_text(scheme, 32)
          local key = clean:lower()
          if clean ~= "" and not seen[key] and #schemes < 4 then
            seen[key] = true
            schemes[#schemes + 1] = clean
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

local function looks_like_html(body)
  local head = body:sub(1, 4096)
  local trimmed = robots_trim(head):lower()
  if trimmed:match("^<!doctype%s+html")
    or trimmed:match("^<html[%s>]")
    or trimmed:match("^<head[%s>]")
    or trimmed:match("^<body[%s>]")
    or trimmed:match("^<title[%s>]")
    or trimmed:match("^<meta[%s>]")
    or trimmed:match("^<script[%s>]")
    or trimmed:match("^<%?xml")
    or trimmed:match("^<!%-%-.*<html[%s>]")
    or trimmed:match("^<!%-%-.*<!doctype%s+html") then
    return true
  end

  local non_comment = {}
  local count = 0
  for line in head:gmatch("[^\r\n]+") do
    count = count + 1
    if count > 64 then
      break
    end
    local t = robots_trim(line)
    if t ~= "" and t:sub(1, 1) ~= "#" then
      non_comment[#non_comment + 1] = t:lower()
    end
  end
  local sample = table.concat(non_comment, "\n")
  if sample:match("<!doctype%s+html") then
    return true
  end
  local has_doc_tag = sample:match("<html[%s>]")
    or sample:match("<head[%s>]")
    or sample:match("<body[%s>]")
    or sample:match("<title[%s>]")
  local has_close_tag = sample:match("</html")
    or sample:match("</head")
    or sample:match("</body")
    or sample:match("</title")
    or sample:match("<script[%s>]")
  return (has_doc_tag ~= nil) and (has_close_tag ~= nil)
end

local function add_unique_bounded(list, seen, value, max_items)
  if seen[value] then
    return false, false
  end
  seen[value] = true
  if #list < max_items then
    list[#list + 1] = value
    return true, false
  end
  return true, true
end

local function parse_robots_body(body, body_truncated, max_entries)
  local scan_body = body
  if body_truncated then
    local last_nl = scan_body:match(".*()[\r\n]")
    if last_nl and last_nl > 1 then
      scan_body = scan_body:sub(1, last_nl - 1)
    end
  end
  scan_body = scan_body:gsub("\r\n", "\n"):gsub("\r", "\n")

  local counts = {
    lines_scanned = 0,
    comment_lines = 0,
    malformed_lines = 0,
    recognized_directives = 0,
    unknown_directives = 0,
    user_agent_directives = 0,
    unique_user_agents = 0,
    disallow_directives = 0,
    empty_disallow_directives = 0,
    unique_disallowed_paths = 0,
    allow_directives = 0,
    unique_allowed_paths = 0,
    sitemap_directives = 0,
    unique_sitemaps = 0,
    crawl_delay_directives = 0,
    redacted_entries = 0,
    truncated_values = 0,
  }

  local omitted = {
    user_agents = 0,
    disallow = 0,
    allow = 0,
    sitemaps = 0,
    crawl_delays = 0,
  }

  local user_agents, seen_ua = {}, {}
  local disallow, seen_disallow = {}, {}
  local allow, seen_allow = {}, {}
  local sitemaps, seen_sitemaps = {}, {}
  local crawl_delays, seen_delays = {}, {}

  local lines_truncated = false
  local iter_body = scan_body
  if #iter_body > 0 and iter_body:sub(-1) ~= "\n" then
    iter_body = iter_body .. "\n"
  end
  for raw_line in iter_body:gmatch("([^\n]*)\n") do
    if counts.lines_scanned >= MAX_SCAN_LINES then
      lines_truncated = true
      break
    end
    counts.lines_scanned = counts.lines_scanned + 1

    local hash_pos = raw_line:find("#", 1, true)
    local uncommented = hash_pos and raw_line:sub(1, hash_pos - 1) or raw_line
    local line = robots_trim(uncommented)
    if line == "" then
      if hash_pos then
        counts.comment_lines = counts.comment_lines + 1
      end
    else
      local raw_key, raw_val = line:match("^([A-Za-z][A-Za-z0-9%-]*)[ \t]*:[ \t]*(.*)$")
      if not raw_key then
        counts.malformed_lines = counts.malformed_lines + 1
      else
        local key = raw_key:lower()
        local val = robots_trim(raw_val)
        if key == "user-agent" then
          counts.recognized_directives = counts.recognized_directives + 1
          counts.user_agent_directives = counts.user_agent_directives + 1
          if val ~= "" then
            local clean, was_trunc = robots_clean_text(val, 64)
            if was_trunc then
              counts.truncated_values = counts.truncated_values + 1
            end
            if clean ~= "" then
              local added, was_omitted = add_unique_bounded(user_agents, seen_ua, clean, MAX_USER_AGENTS)
              if added then
                counts.unique_user_agents = counts.unique_user_agents + 1
                if was_omitted then
                  omitted.user_agents = omitted.user_agents + 1
                end
              end
            end
          end
        elseif key == "disallow" then
          counts.recognized_directives = counts.recognized_directives + 1
          counts.disallow_directives = counts.disallow_directives + 1
          if val == "" then
            counts.empty_disallow_directives = counts.empty_disallow_directives + 1
          else
            local clean, redacted, was_trunc = sanitize_rule_path(val)
            if redacted then
              counts.redacted_entries = counts.redacted_entries + 1
            end
            if was_trunc then
              counts.truncated_values = counts.truncated_values + 1
            end
            if clean ~= "" then
              local added, was_omitted = add_unique_bounded(disallow, seen_disallow, clean, max_entries)
              if added then
                counts.unique_disallowed_paths = counts.unique_disallowed_paths + 1
                if was_omitted then
                  omitted.disallow = omitted.disallow + 1
                end
              end
            end
          end
        elseif key == "allow" then
          counts.recognized_directives = counts.recognized_directives + 1
          counts.allow_directives = counts.allow_directives + 1
          if val ~= "" then
            local clean, redacted, was_trunc = sanitize_rule_path(val)
            if redacted then
              counts.redacted_entries = counts.redacted_entries + 1
            end
            if was_trunc then
              counts.truncated_values = counts.truncated_values + 1
            end
            if clean ~= "" then
              local added, was_omitted = add_unique_bounded(allow, seen_allow, clean, MAX_ALLOW_ENTRIES)
              if added then
                counts.unique_allowed_paths = counts.unique_allowed_paths + 1
                if was_omitted then
                  omitted.allow = omitted.allow + 1
                end
              end
            end
          end
        elseif key == "sitemap" then
          counts.recognized_directives = counts.recognized_directives + 1
          counts.sitemap_directives = counts.sitemap_directives + 1
          if val ~= "" then
            local clean, redacted, was_trunc = sanitize_sitemap_url(val)
            if redacted then
              counts.redacted_entries = counts.redacted_entries + 1
            end
            if was_trunc then
              counts.truncated_values = counts.truncated_values + 1
            end
            if clean ~= "" then
              local added, was_omitted = add_unique_bounded(sitemaps, seen_sitemaps, clean, MAX_SITEMAP_ENTRIES)
              if added then
                counts.unique_sitemaps = counts.unique_sitemaps + 1
                if was_omitted then
                  omitted.sitemaps = omitted.sitemaps + 1
                end
              end
            end
          end
        elseif key == "crawl-delay" then
          counts.recognized_directives = counts.recognized_directives + 1
          counts.crawl_delay_directives = counts.crawl_delay_directives + 1
          local numeric = val:match("^(%d+%.?%d*)$") or val:match("^(%.%d+)$")
          if numeric then
            local clean = robots_clean_text(numeric, 16)
            local added, was_omitted = add_unique_bounded(crawl_delays, seen_delays, clean, MAX_CRAWL_DELAY_ENTRIES)
            if added and was_omitted then
              omitted.crawl_delays = omitted.crawl_delays + 1
            end
          end
        else
          counts.unknown_directives = counts.unknown_directives + 1
        end
      end
    end
  end

  local sample = {}
  if #user_agents > 0 then sample.user_agents = user_agents end
  if #disallow > 0 then sample.disallow = disallow end
  if #allow > 0 then sample.allow = allow end
  if #sitemaps > 0 then sample.sitemaps = sitemaps end
  if #crawl_delays > 0 then sample.crawl_delays = crawl_delays end

  local directives_present = {
    user_agent = counts.user_agent_directives > 0,
    disallow = counts.disallow_directives > 0,
    allow = counts.allow_directives > 0,
    sitemap = counts.sitemap_directives > 0,
    crawl_delay = counts.crawl_delay_directives > 0,
  }

  local entries_truncated = (omitted.user_agents > 0)
    or (omitted.disallow > 0)
    or (omitted.allow > 0)
    or (omitted.sitemaps > 0)
    or (omitted.crawl_delays > 0)

  return {
    counts = counts,
    directives_present = directives_present,
    sample = sample,
    omitted = omitted,
    body_truncated = body_truncated,
    lines_truncated = lines_truncated,
    entries_truncated = entries_truncated,
  }
end

local function observe_robots(ctx)
  local max_entries = resolve_max_entries(ctx.args)
  local base_obs = {
    source_nse = "nse/http-robots.txt.nse",
    inventory_only = true,
    proves_vulnerability = false,
    path = TARGET_PATH,
    followed_paths = false,
    added_targets = false,
    robots_txt_present = false,
    ambiguous = false,
    max_entries = max_entries,
    max_read_bytes = ctx.limits.max_read_bytes,
    max_scan_lines = MAX_SCAN_LINES,
  }

  local resp = ctx.http_get(TARGET_PATH)
  if not resp.ok then
    base_obs.classification = "request_failed"
    base_obs.ambiguous = true
    return {
      identity = {
        confidence = "none",
        basis = "HTTP GET /robots.txt failed before receiving a response.",
      },
      assessment = {
        verdict = "unknown",
        outcome = "unavailable",
        confidence = "none",
        summary = "HTTP GET /robots.txt failed: " .. ctx.sanitize_text(resp.error or "transport error", 160),
        observations = base_obs,
      },
      reason = {
        code = resp.error_code or "request_failed",
        detail = "HTTP request failed; /robots.txt could not be inspected and no vulnerability verdict can be established.",
      },
    }
  end

  local status = resp.status
  local media_type = extract_media_type(resp)
  local auth_schemes = extract_auth_schemes(resp)
  local raw_body = resp.body_slice or ""
  local service_name = ctx.target.tls and "https" or "http"

  base_obs.status = status
  base_obs.body_bytes = resp.body_bytes
  base_obs.body_truncated = resp.body_truncated == true
  if media_type ~= "" then
    base_obs.content_type = media_type
  end
  if auth_schemes then
    base_obs.auth_schemes = auth_schemes
  end

  local http_identity = {
    service = service_name,
    confidence = "medium",
    signals = { "http_status_" .. tostring(status) },
    basis = "Endpoint returned an HTTP " .. tostring(status) .. " response to GET /robots.txt.",
  }

  if status == 401 or status == 407 then
    base_obs.classification = "auth_challenge"
    base_obs.ambiguous = true
    return {
      identity = http_identity,
      assessment = {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = "HTTP " .. tostring(status) .. " authentication challenge on /robots.txt; directives could not be inspected without credentials.",
        observations = base_obs,
      },
      reason = {
        code = "auth_challenge",
        detail = "Endpoint requires authentication for /robots.txt; inventory is ambiguous and cannot establish a vulnerability.",
      },
    }
  end

  if status == 403 then
    base_obs.classification = auth_schemes and "auth_challenge" or "access_denied"
    base_obs.ambiguous = true
    return {
      identity = http_identity,
      assessment = {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = "HTTP 403 access denied or challenge on /robots.txt; presence and directives remain ambiguous.",
        observations = base_obs,
      },
      reason = {
        code = base_obs.classification,
        detail = "HTTP 403 prevented reading /robots.txt; inventory is ambiguous and cannot establish a vulnerability.",
      },
    }
  end

  if REDIRECT_STATUSES[status] then
    base_obs.classification = "redirect"
    base_obs.ambiguous = true
    base_obs.redirected = true
    base_obs.location_present = resp.has_header("location")
    return {
      identity = http_identity,
      assessment = {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = "HTTP " .. tostring(status) .. " redirect on /robots.txt; redirects are not followed and destination targets are not fetched.",
        observations = base_obs,
      },
      reason = {
        code = "redirect_not_followed",
        detail = "Endpoint redirected /robots.txt; redirects are deliberately not followed.",
      },
    }
  end

  if status == 404 or status == 410 then
    base_obs.classification = "not_found"
    return {
      identity = http_identity,
      assessment = {
        verdict = "unknown",
        outcome = "not_matched",
        confidence = "medium",
        summary = "HTTP " .. tostring(status) .. " on /robots.txt; no robots exclusion policy was returned.",
        observations = base_obs,
      },
      reason = {
        code = "not_found",
        detail = "No /robots.txt policy was returned; inventory only and cannot establish a vulnerability.",
      },
    }
  end

  if status == 204 then
    base_obs.classification = "empty"
    return {
      identity = http_identity,
      assessment = {
        verdict = "unknown",
        outcome = "not_matched",
        confidence = "medium",
        summary = "HTTP 204 No Content on /robots.txt; no directives present.",
        observations = base_obs,
      },
      reason = {
        code = "empty_response",
        detail = "HTTP 204 contained no /robots.txt directives; inventory only.",
      },
    }
  end

  if status ~= 200 then
    base_obs.classification = "ambiguous_status"
    base_obs.ambiguous = true
    return {
      identity = http_identity,
      assessment = {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = "HTTP " .. tostring(status) .. " on /robots.txt; non-200 response is inconclusive.",
        observations = base_obs,
      },
      reason = {
        code = "ambiguous_status",
        detail = "Non-200 HTTP status could not be parsed as /robots.txt.",
      },
    }
  end

  if auth_schemes then
    base_obs.classification = "auth_challenge"
    base_obs.ambiguous = true
    return {
      identity = http_identity,
      assessment = {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = "HTTP 200 on /robots.txt included an authentication challenge header; response is ambiguous.",
        observations = base_obs,
      },
      reason = {
        code = "auth_challenge",
        detail = "Authentication challenge header on HTTP 200 response makes /robots.txt ambiguous.",
      },
    }
  end

  local body = raw_body
  if body:sub(1, 3) == "\239\187\191" then
    body = body:sub(4)
  end

  if #body == 0 or robots_trim(body) == "" then
    base_obs.classification = "empty"
    return {
      identity = http_identity,
      assessment = {
        verdict = "unknown",
        outcome = "not_matched",
        confidence = "medium",
        summary = "HTTP 200 /robots.txt returned an empty body with no directives.",
        observations = base_obs,
      },
      reason = {
        code = "empty_response",
        detail = "Empty /robots.txt body contains no directives; inventory only.",
      },
    }
  end

  if HTML_MEDIA_TYPES[media_type] then
    base_obs.classification = "generic_html"
    base_obs.html_detected = true
    base_obs.ambiguous = true
    return {
      identity = http_identity,
      assessment = {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = "HTTP 200 /robots.txt returned " .. media_type .. " instead of plain-text robots directives; ignored as generic HTML.",
        observations = base_obs,
      },
      reason = {
        code = "generic_html",
        detail = "HTML response on /robots.txt is ignored to avoid false-positive directive parsing.",
      },
    }
  end

  if not ALLOWED_MEDIA_TYPES[media_type] then
    base_obs.classification = "non_robots_content_type"
    base_obs.ambiguous = true
    return {
      identity = http_identity,
      assessment = {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = "HTTP 200 /robots.txt returned unsupported media type " .. media_type .. "; not parsed as robots.txt.",
        observations = base_obs,
      },
      reason = {
        code = "non_robots_content_type",
        detail = "Unsupported media type on /robots.txt; not parsed as robots directives.",
      },
    }
  end

  if is_binary_body(body) then
    base_obs.classification = "non_text_body"
    base_obs.ambiguous = true
    return {
      identity = http_identity,
      assessment = {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = "HTTP 200 /robots.txt returned non-text binary content; not parsed as robots.txt.",
        observations = base_obs,
      },
      reason = {
        code = "non_text_body",
        detail = "Binary response body on /robots.txt; not parsed as robots directives.",
      },
    }
  end

  if looks_like_html(body) then
    base_obs.classification = "generic_html"
    base_obs.html_detected = true
    base_obs.ambiguous = true
    return {
      identity = http_identity,
      assessment = {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = "HTTP 200 /robots.txt body contains HTML document markup; ignored as generic HTML.",
        observations = base_obs,
      },
      reason = {
        code = "generic_html",
        detail = "HTML document markup detected in /robots.txt body; ignored to avoid false positives.",
      },
    }
  end

  local parsed = parse_robots_body(body, resp.body_truncated == true, max_entries)
  base_obs.counts = parsed.counts
  base_obs.directives_present = parsed.directives_present
  base_obs.omitted = parsed.omitted
  base_obs.lines_truncated = parsed.lines_truncated
  base_obs.entries_truncated = parsed.entries_truncated
  if next(parsed.sample) ~= nil then
    base_obs.sample = parsed.sample
  end

  if parsed.counts.recognized_directives == 0 then
    if parsed.counts.comment_lines > 0
      and parsed.counts.malformed_lines == 0
      and parsed.counts.unknown_directives == 0 then
      base_obs.classification = "empty"
      return {
        identity = http_identity,
        assessment = {
          verdict = "unknown",
          outcome = "not_matched",
          confidence = "medium",
          summary = "HTTP 200 /robots.txt contained only comments and no recognized directives.",
          observations = base_obs,
        },
        reason = {
          code = "empty_response",
          detail = "Comment-only /robots.txt contains no directives; inventory only.",
        },
      }
    end
    base_obs.classification = "unrecognized_content"
    base_obs.ambiguous = true
    return {
      identity = http_identity,
      assessment = {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = "HTTP 200 /robots.txt contained no recognized standard robots.txt directives.",
        observations = base_obs,
      },
      reason = {
        code = "unrecognized_content",
        detail = "Plain-text HTTP 200 response lacked recognized RFC 9309 /robots.txt directives.",
      },
    }
  end

  base_obs.classification = "robots_txt_found"
  base_obs.robots_txt_present = true
  local shown_disallow = parsed.sample.disallow and #parsed.sample.disallow or 0
  return {
    identity = {
      service = service_name,
      confidence = "high",
      signals = { "http_status_200", "robots_txt_directives" },
      basis = "Endpoint returned HTTP 200 with recognized /robots.txt directives.",
    },
    assessment = {
      verdict = "unknown",
      outcome = "observed",
      confidence = "high",
      summary = string.format(
        "HTTP 200 /robots.txt parsed %d standard directive(s): %d unique user-agent(s), %d unique disallowed path(s) (%d shown), %d unique allowed path(s), %d unique sitemap(s). Inventory only; does not prove vulnerability.",
        parsed.counts.recognized_directives,
        parsed.counts.unique_user_agents,
        parsed.counts.unique_disallowed_paths,
        shown_disallow,
        parsed.counts.unique_allowed_paths,
        parsed.counts.unique_sitemaps
      ),
      observations = base_obs,
    },
    reason = {
      code = "inventory_only",
      detail = "Bounded /robots.txt directive inventory collected; robots.txt observations cannot prove a vulnerability.",
    },
  }
end

local MODULE_SPEC = {
  id = "http-robots-txt",
  name = "HTTP /robots.txt Bounded Inventory Observer",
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
    max_read_bytes = 16384,
    max_string_bytes = 256,
    max_list_items = 40,
    max_output_nodes = 256,
    max_output_bytes = 12288,
    max_output_depth = 6,
  },
  validate_args = function(args)
    if args.max_entries ~= nil then
      if type(args.max_entries) ~= "number" or args.max_entries ~= args.max_entries or args.max_entries == math.huge or args.max_entries == -math.huge then
        return false, "max_entries must be a finite number"
      end
    end
    return true
  end,
  observe = observe_robots,
}

return ObservationCore.compose(MODULE_SPEC)
