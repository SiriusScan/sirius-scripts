-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT

local POLICY = "https://www.mediawiki.org/wiki/Version_lifecycle"
local ARCHIVE = "https://releases.wikimedia.org/mediawiki/"
local SITEINFO = "https://www.mediawiki.org/wiki/API:Siteinfo"
local QUERY = "?action=query&meta=siteinfo&siprop=general&format=json&formatversion=2"

local CALENDAR_REVIEWED_ON = "2026-12-24"
local CALENDAR_VALID_THROUGH = "2027-06-30" -- last day a still-supported answer is trusted
local REVIEW_NOTE = " Support calendar reviewed on " .. CALENDAR_REVIEWED_ON .. "."

-- Archive timestamps bound which exact stable releases can be recognized.
-- The lifecycle table gives end-of-life to day or month precision.
local CALENDAR = {
  ["1.42"] = { cutoff = "2025-06-30", published = { [0] = "2024-06-27",
    "2024-06-27", "2024-09-30", "2024-10-01", "2025-02-03", "2025-02-03",
    "2025-04-10", "2025-06-30",
  } },
  ["1.43"] = { cutoff = "2027-12", published = { [0] = "2024-12-21",
    "2025-04-10", "2025-06-30", "2025-07-01", "2025-10-02", "2025-10-03",
    "2025-12-10", "2026-03-31", "2026-04-01", "2026-06-29", "2026-10-01",
    "2026-10-02", "2026-11-19", "2026-11-30", "2026-12-15", "2026-12-23",
  } },
  ["1.44"] = { cutoff = "2026-07-31", published = { [0] = "2025-07-02",
    "2025-10-02", "2025-10-03", "2025-12-10", "2026-03-31", "2026-04-01",
    "2026-06-29",
  } },
  ["1.45"] = { cutoff = "2026-12", published = { [0] = "2025-12-04",
    "2025-12-10", "2026-03-31", "2026-04-01", "2026-06-29", "2026-10-01",
    "2026-10-02", "2026-11-19", "2026-11-30", "2026-12-15", "2026-12-23",
  } },
  ["1.46"] = { cutoff = "2027-07", published = { [0] = "2026-06-30",
    "2026-10-01", "2026-10-02", "2026-11-19", "2026-11-30", "2026-12-15",
    "2026-12-23",
  } },
  ["1.47"] = { cutoff = "2029-11", published = { [0] = "2026-11-30",
    "2026-12-15", "2026-12-23",
  } },
}

-- The HTTP response limit bounds the JSON document. Preserve string escapes as supplied so
-- escaped spellings cannot establish identity. Reject escaped or repeated keys
-- anywhere in the document to avoid ambiguous declarations.
local function decode_json_object(body)
  local cursor = 1
  local function take(pattern, adjacent)
    local prefix = adjacent and "^" or "^[ \t\r\n]*"
    local first, last, capture = body:find(prefix .. pattern, cursor)
    if first then
      cursor = last + 1
      return capture or true
    end
  end

  local function read_string()
    if not take('"') then return nil end
    local start = cursor
    while true do
      local stop = body:find('["\\%c]', cursor)
      if not stop then return nil end
      local char = body:sub(stop, stop)
      if char == '"' then
        cursor = stop + 1
        return body:sub(start, stop - 1)
      end
      if char ~= "\\" then return nil end
      local escaped = body:sub(stop + 1, stop + 1)
      if escaped == "u" and body:sub(stop + 2, stop + 5):match("^%x%x%x%x$") then
        cursor = stop + 6
      elseif escaped ~= "" and ('"\\/bfnrt'):find(escaped, 1, true) then
        cursor = stop + 2
      else
        return nil
      end
    end
  end

  local read_value
  local function read_container(depth, object)
    local result = {}
    local close = object and "}" or "%]"
    if take(close) then return result end
    repeat
      local key = #result + 1
      if object then
        key = read_string()
        if not key or key:find("\\", 1, true) or result[key] ~= nil or not take(":") then return nil end
      end
      local value = read_value(depth + 1)
      if value == nil then return nil end
      result[key] = value
      if take(close) then return result end
    until not take(",")
  end

  local null = {}
  function read_value(depth)
    if depth > 12 then return nil end
    if take("{") then return read_container(depth, true) end
    if take("%[") then return read_container(depth, false) end
    if take("true") then return true end
    if take("false") then return false end
    if take("null") then return null end
    local number = take("(%-?[1-9]%d*)") or take("(%-?0)")
    if number then
      local first = cursor - #number
      if take("%.", true) and not take("%d+", true) then return nil end
      if take("[eE]", true) and not take("[+%-]?%d+", true) then return nil end
      return tonumber(body:sub(first, cursor - 1))
    end
    return read_string()
  end

  if not take("{") then return nil end
  local document = read_container(1, true)
  if document and take("$") then return document end
end

local function single_header(resp, name)
  local values = resp.header_values(name)
  if #values == 1 and not resp.header_truncated(name) then return values[1] end
end

local function direct_response(resp, media_type)
  if resp.status ~= 200 or not resp.origin_scheme or not resp.headers_complete
      or not resp.body_available or resp.body_truncated then return false end
  for _, header in ipairs({ "age", "via", "x-cache", "content-encoding", "content-disposition" }) do
    if resp.has_header(header) then return false end
  end
  local media = single_header(resp, "content-type")
  if not media then return false end
  local content_type = media:lower()
  return content_type == media_type
      or content_type:match("^" .. media_type .. "[ \t]*;[ \t]*charset[ \t]*=[ \t]*utf%-8$") ~= nil
end

local function mediawiki_release(resp)
  if not direct_response(resp, "application/json") or resp.has_header("mediawiki-api-error") then return nil end
  local doc = decode_json_object(resp.body_slice)
  if not doc or doc.batchcomplete ~= true or doc.error ~= nil or doc.errors ~= nil
      or doc.warnings ~= nil or doc.continue ~= nil or type(doc.query) ~= "table" then return nil end
  local general = doc.query.general
  if type(general) ~= "table" then return nil end
  for _, field in ipairs({ "mainpage", "sitename", "base", "generator", "lang",
      "server", "servername", "articlepath", "script", "wikiid" }) do
    if type(general[field]) ~= "string" or general[field] == "" then return nil end
  end
  if not general.base:match("^https?://") or general.script:sub(1, 1) ~= "/"
      or general.articlepath:sub(1, 1) ~= "/" or type(general.rtl) ~= "boolean"
      or type(general.timeoffset) ~= "number" or type(general.fallback) ~= "table" then return nil end
  return general.generator:match("^MediaWiki (%d+%.%d+%.%d+)$")
end

local function assessment(outcome, summary, observations, findings)
  return {
    assessment = {
      verdict = "unknown",
      outcome = outcome,
      confidence = (outcome == "matched" or outcome == "not_matched") and "high" or "none",
      summary = summary,
      observations = observations,
    },
    findings = findings,
  }
end

-- An old calendar still proves an ended release, never a supported one.
local function outdated_calendar(observations)
  local result = assessment("inconclusive", "The support calendar is too old to confirm that the release is still supported.", observations)
  result.reason = {
    code = "support_calendar_outdated",
    detail = "A still-supported answer is trusted through " .. CALENDAR_VALID_THROUGH .. "." .. REVIEW_NOTE,
  }
  return result
end

local function receipt_date(resp)
  local observed = resp.observed_at
  return observed and observed:match("^(%d%d%d%d%-%d%d%-%d%d)T%d%d:%d%d:%d%d[.%d]*Z$")
end

local function observe_mediawiki(resp)

  local version = mediawiki_release(resp)
  local parsed = version and release and release.parse and release.parse(version, "numeric")
  if not parsed or parsed.canonical ~= version or parsed.backport_risk or #parsed.components ~= 3 then
    return assessment("inconclusive", "A complete MediaWiki Siteinfo runtime release could not be established.")
  end

  local major, minor, patch = table.unpack(parsed.components)
  local term = CALENDAR[major .. "." .. minor]
  local published = term and term.published[patch]
  local evaluated_at = resp.observed_at
  local date = receipt_date(resp)
  if not published or not date or date < published then
    return assessment("inconclusive", "The release publication or observation date is outside the known calendar.")
  end

  local cutoff = term.cutoff
  local evaluation_date = date:sub(1, #cutoff)
  if evaluation_date == cutoff then
    return assessment("inconclusive", "The observation falls within the published end-of-life day or month.")
  end
  local observations = {
    deployment_support = "unknown", end_of_support = cutoff, policy_reviewed_on = CALENDAR_REVIEWED_ON,
  }
  if evaluation_date < cutoff then
    if date > CALENDAR_VALID_THROUGH then return outdated_calendar(observations) end
    return assessment("not_matched", "MediaWiki core is within its published upstream security-support term.", observations)
  end
  local summary = "MediaWiki core is past its published upstream security-support term."
  return assessment("matched", summary, observations, {{
    id = "mediawiki-eol",
    title = "MediaWiki release has reached upstream end of security support",
    severity = "medium",
    evidence = summary .. REVIEW_NOTE,
    references = { POLICY, ARCHIVE, SITEINFO },
    metadata = {
      product = "MediaWiki", release = version, component = "core",
      source_kind = "mediawiki_action_api_siteinfo", support_tier = "upstream_security_support",
      end_of_support = cutoff, policy_reviewed_on = CALENDAR_REVIEWED_ON,
      evaluated_at = evaluated_at, response_status = resp.status,
      credentialless = true,
    },
  }})
end

local DRUPAL = {
  ["7"] = { cutoff = "2025-01-05", reference = "https://www.drupal.org/psa-2023-06-07", site = "http://drupal.org" },
  -- The original Drupal 8 announcement gave November 2. Upstream published
  -- 8.9.20 on November 17 and records that later date in its lifecycle history.
  ["8"] = {
    cutoff = "2021-11-17", reference = "https://www.drupal.org/project/drupal/releases/8.9.20",
    site = "https://www.drupal.org",
  },
  ["9"] = { cutoff = "2023-11-01", reference = "https://www.drupal.org/psa-2023-11-01", site = "https://www.drupal.org" },
}

local function observe_drupal(resp)
  local generator = direct_response(resp, "text/html") and single_header(resp, "x-generator")
  local major, site
  if generator then major, site = generator:match("^Drupal (%d+) %(([^()]+)%)$") end
  local term = DRUPAL[major]
  local date = receipt_date(resp)
  if not term or site ~= term.site or not date or date <= term.cutoff then
    return assessment("inconclusive", "The response did not establish a Drupal core major past its whole-major cutoff.")
  end
  local summary = "The declared Drupal core major is past its published upstream security-support term."
  return assessment("matched", summary, {
    deployment_support = "unknown", policy_reviewed_on = CALENDAR_REVIEWED_ON,
  }, {{
    id = "drupal-core-eol",
    title = "Drupal core release has reached upstream end of security support",
    severity = "medium",
    evidence = summary .. REVIEW_NOTE,
    references = { term.reference, "https://www.drupal.org/about/core/policies/core-release-cycles/schedule#major-eol" },
    metadata = {
      product = "Drupal", component = "core", release_major = tonumber(major), release_precision = "major",
      source_kind = "drupal_core_x_generator", support_tier = "upstream_security_support",
      end_of_support = term.cutoff, policy_reviewed_on = CALENDAR_REVIEWED_ON,
      evaluated_at = resp.observed_at, response_status = resp.status,
      credentialless = true,
    },
  }})
end

local ZABBIX_POLICY = "https://www.zabbix.com/life_cycle_and_release_policy"
local ZABBIX_QUERY = '{"jsonrpc":"2.0","method":"apiinfo.version","params":[],"id":1}'
local ZABBIX = {
  ["6.0"] = { cutoff = "2027-02-28", published = {
    [0] = "2022-02-15", [1] = "2022-03-01", [2] = "2022-03-14", [3] = "2022-04-04",
    [4] = "2022-05-03", [5] = "2022-05-30", [6] = "2022-06-27", [7] = "2022-07-25",
    [8] = "2022-08-29", [9] = "2022-09-21", [10] = "2022-11-02", [11] = "2022-11-28",
    [12] = "2022-12-05", [13] = "2023-02-01", [14] = "2023-03-08", [15] = "2023-03-31",
    [16] = "2023-04-11", [17] = "2023-04-24", [18] = "2023-05-30", [19] = "2023-06-27",
    [20] = "2023-07-31", [21] = "2023-08-22", [22] = "2023-09-25", [23] = "2023-10-31",
    [24] = "2023-11-30", [25] = "2023-12-13", [26] = "2024-01-29", [27] = "2024-02-26",
    [28] = "2024-03-25", [29] = "2024-04-22", [30] = "2024-05-21", [31] = "2024-06-17",
    [32] = "2024-07-15", [33] = "2024-08-13", [34] = "2024-09-26", [35] = "2024-10-21",
    [36] = "2024-11-19", [37] = "2024-12-17", [38] = "2025-01-27", [39] = "2025-02-24",
    [40] = "2025-04-22", [41] = "2025-08-19", [42] = "2025-09-30", [43] = "2025-12-17",
    [44] = "2026-02-11", [45] = "2026-03-10", [46] = "2026-05-05", [47] = "2026-07-07",
    [48] = "2026-07-28", [49] = "2026-10-20",
  } },
  ["7.2"] = { unsupported_as_of = "2026-12-11", published = {
    [0] = "2024-12-10", [1] = "2024-12-20", [2] = "2025-01-06", [3] = "2025-01-28",
    [4] = "2025-02-25", [5] = "2025-03-27", [6] = "2025-04-23", [7] = "2025-05-20",
    [8] = "2025-06-18", [9] = "2025-06-20", [10] = "2025-06-27", [11] = "2025-07-22",
    [12] = "2025-08-19", [13] = "2025-10-01", [14] = "2025-10-28", [15] = "2025-12-17",
  } },
}

local function observe_zabbix(resp)
  local methods = single_header(resp, "access-control-allow-methods")
  local headers = (single_header(resp, "access-control-allow-headers") or ""):lower()
  local frontend_shape
  if methods == "POST" and headers == "content-type" then
    frontend_shape = "6.0"
  elseif methods == "POST,OPTIONS" and headers == "content-type,authorization" then
    frontend_shape = "7.2"
  end
  local response
  if frontend_shape and direct_response(resp, "application/json")
      and single_header(resp, "access-control-allow-origin") == "*"
      and single_header(resp, "access-control-max-age") == "1000" then
    response = decode_json_object(resp.body_slice)
  end
  local version
  if response and response.jsonrpc == "2.0" and math.type(response.id) == "integer" and response.id == 1
      and type(response.result) == "string" and response.result:match("^%d+%.%d+%.%d+$") then
    local count = 0
    for _ in pairs(response) do count = count + 1 end
    if count == 3 then version = response.result end
  end
  local parsed = version and release and release.parse and release.parse(version, "numeric")
  if not parsed or parsed.canonical ~= version or parsed.backport_risk or #parsed.components ~= 3 then
    return assessment("inconclusive", "The response did not establish an exact Zabbix frontend API release.")
  end
  local major, minor, patch = table.unpack(parsed.components)
  local branch = major .. "." .. minor
  local term = branch == frontend_shape and ZABBIX[branch]
  local date = receipt_date(resp)
  local publication = term and term.published[patch]
  if not publication or not date or date < publication then
    return assessment("inconclusive", "The Zabbix frontend API release is outside the verified upstream calendar.")
  end

  local observations = {
    deployment_support = "unknown", server_daemon_release = "unknown", policy_reviewed_on = CALENDAR_REVIEWED_ON,
  }
  if term.cutoff and date < term.cutoff then
    if date > CALENDAR_VALID_THROUGH then return outdated_calendar(observations) end
    return assessment("not_matched", "The Zabbix frontend API branch is within its published limited support term.", observations)
  end
  if (term.cutoff and date <= term.cutoff) or (term.unsupported_as_of and date < term.unsupported_as_of) then
    return assessment("inconclusive", "The observation does not establish that upstream limited support has ended.", observations)
  end

  local docs = "https://www.zabbix.com/documentation/" .. branch .. "/en/manual/api/reference/apiinfo/version"
  local summary = "The declared Zabbix web frontend API branch is outside upstream security support."
  return assessment("matched", summary, observations, {{
    id = "zabbix-eol",
    title = "Zabbix web frontend API release has reached upstream end of security support",
    severity = "medium",
    evidence = summary .. REVIEW_NOTE,
    references = { docs, ZABBIX_POLICY },
    metadata = {
      product = "Zabbix", component = "web_frontend_api", release = version, release_precision = "exact",
      source_kind = "zabbix_apiinfo_version", support_tier = "upstream_security_support",
      end_of_support = term.cutoff, unsupported_as_of = term.unsupported_as_of,
      policy_reviewed_on = CALENDAR_REVIEWED_ON,
      evaluated_at = resp.observed_at, response_status = resp.status, credentialless = true,
    },
  }})
end

local function observe(ctx)
  local path, evaluate
  if ctx.args.zabbix_api_path then
    path, evaluate = ctx.args.zabbix_api_path, observe_zabbix
  elseif ctx.args.drupal_path then
    path, evaluate = ctx.args.drupal_path, observe_drupal
  elseif ctx.args.siteinfo_path then
    path, evaluate = ctx.args.siteinfo_path .. QUERY, observe_mediawiki
  else
    return assessment("inconclusive", "Select a public release resource in the scan profile.")
  end
  local resp
  if ctx.args.zabbix_api_path then
    resp = ctx.http_post_selected_json(path)
  else
    resp = ctx.http_get_selected_origin(path)
  end
  if not resp.ok then
    return assessment("unavailable", "The selected origin did not return an HTTP response.")
  end
  return evaluate(resp)
end

local function validate_args(args)
  local paths = 0
  for key, value in pairs(args) do
    if key == "siteinfo_path" or key == "drupal_path" or key == "zabbix_api_path" then
      paths = paths + 1
      local max_path = key == "siteinfo_path" and 256 - #QUERY or 256
      if type(value) ~= "string" or #value > max_path or value:sub(1, 1) ~= "/"
          or value:sub(1, 2) == "//" or value:find("[%s%c?#\\]") then
        return false, key .. " must be an origin-form path without a query or fragment"
      end
    elseif key ~= "dispatch_mode" then
      return false, "unsupported web-published-release argument"
    end
  end
  if paths > 1 then return false, "select exactly one release resource path per invocation" end
  return true
end

local MODULE_SPEC = {
  id = "web-published-release",
  name = "Web-published release lifecycle",
  transport = "tcp",
  capabilities = { "http.get", "http.post" },
  read_only_json_query = ZABBIX_QUERY,
  limits = { max_requests = 1, max_read_bytes = 16384 },
  validate_args = validate_args,
  observe = observe,
}

return ObservationCore.compose(MODULE_SPEC)
