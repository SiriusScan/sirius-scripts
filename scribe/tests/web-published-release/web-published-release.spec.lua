-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT

local POLICY = "https://www.mediawiki.org/wiki/Version_lifecycle"
local ARCHIVE = "https://releases.wikimedia.org/mediawiki/"
local SITEINFO = "https://www.mediawiki.org/wiki/API:Siteinfo"
local QUERY = "?action=query&meta=siteinfo&siprop=general&format=json&formatversion=2"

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
    "2026-10-02", "2026-11-19", "2026-11-30",
  } },
  ["1.44"] = { cutoff = "2026-07-31", published = { [0] = "2025-07-02",
    "2025-10-02", "2025-10-03", "2025-12-10", "2026-03-31", "2026-04-01",
    "2026-06-29",
  } },
  ["1.45"] = { cutoff = "2026-12", published = { [0] = "2025-12-04",
    "2025-12-10", "2026-03-31", "2026-04-01", "2026-06-29", "2026-10-01",
    "2026-10-02", "2026-11-19", "2026-11-30",
  } },
  ["1.46"] = { cutoff = "2027-07", published = { [0] = "2026-06-30",
    "2026-10-01", "2026-10-02", "2026-11-19", "2026-11-30",
  } },
  ["1.47"] = { cutoff = "2029-11", published = { [0] = "2026-11-30",
  } },
}

-- Siteinfo is a bounded JSON document. Preserve string escapes as supplied so
-- escaped spellings cannot establish identity. Reject escaped or repeated keys
-- anywhere in the document to avoid ambiguous declarations.
local function decode_siteinfo(body)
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
    if take("%-?[1-9]%d*") or take("%-?0") then
      if take("%.", true) and not take("%d+", true) then return nil end
      if take("[eE]", true) and not take("[+%-]?%d+", true) then return nil end
      return 0
    end
    return read_string()
  end

  if not take("{") then return nil end
  local document = read_container(1, true)
  if document and take("$") then return document end
end

local function mediawiki_release(resp)
  if resp.status ~= 200 or not resp.origin_scheme or not resp.headers_complete
      or not resp.body_available or resp.body_truncated then return nil end
  for _, header in ipairs({ "age", "via", "x-cache", "content-encoding",
      "content-disposition", "mediawiki-api-error" }) do
    if resp.has_header(header) then return nil end
  end
  local media = resp.header_values("content-type")
  if #media ~= 1 or resp.header_truncated("content-type") then return nil end
  local content_type = media[1]:lower()
  if content_type ~= "application/json"
      and not content_type:match("^application/json[ \t]*;[ \t]*charset[ \t]*=[ \t]*utf%-8$") then return nil end

  local doc = decode_siteinfo(resp.body_slice)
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

local function observe(ctx)
  local path = ctx.args.siteinfo_path
  if path == nil then
    return assessment("inconclusive", "Select the public MediaWiki Action API path in the scan profile.")
  end
  local resp = ctx.http_get_selected_origin(path .. QUERY)
  if not resp.ok then
    return assessment("unavailable", "The selected origin did not return an HTTP response.")
  end
  local version = mediawiki_release(resp)
  local parsed = version and release and release.parse and release.parse(version, "numeric")
  if not parsed or parsed.canonical ~= version or parsed.backport_risk or #parsed.components ~= 3 then
    return assessment("inconclusive", "A complete MediaWiki Siteinfo runtime release could not be established.")
  end

  local major, minor, patch = table.unpack(parsed.components)
  local term = CALENDAR[major .. "." .. minor]
  local published = term and term.published[patch]
  local evaluated_at = resp.observed_at
  local date = evaluated_at and evaluated_at:match("^(%d%d%d%d%-%d%d%-%d%d)T%d%d:%d%d:%d%d[.%d]*Z$")
  if not published or not date or date < published then
    return assessment("inconclusive", "The release publication or observation date is outside the known calendar.")
  end

  local cutoff = term.cutoff
  local evaluation_date = date:sub(1, #cutoff)
  if evaluation_date == cutoff then
    return assessment("inconclusive", "The observation falls within the published end-of-life day or month.")
  end
  local observations = { deployment_support = "unknown", end_of_support = cutoff }
  if evaluation_date < cutoff then
    return assessment("not_matched", "MediaWiki core is within its published upstream security-support term.", observations)
  end
  local summary = "MediaWiki core is past its published upstream security-support term."
  return assessment("matched", summary, observations, {{
    id = "mediawiki-eol",
    title = "MediaWiki release has reached upstream end of security support",
    severity = "medium",
    evidence = summary,
    references = { POLICY, ARCHIVE, SITEINFO },
    metadata = {
      product = "MediaWiki", release = version, component = "core",
      source_kind = "mediawiki_action_api_siteinfo", support_tier = "upstream_security_support",
      end_of_support = cutoff, evaluated_at = evaluated_at, response_status = resp.status,
      credentialless = true,
    },
  }})
end

local function validate_args(args)
  for key in pairs(args) do
    if key ~= "siteinfo_path" and key ~= "dispatch_mode" then
      return false, "unsupported web-published-release argument"
    end
  end
  local path = args.siteinfo_path
  if path ~= nil and (type(path) ~= "string" or #path > 256 - #QUERY or path:sub(1, 1) ~= "/"
      or path:sub(1, 2) == "//" or path:find("[%s%c?#\\]")) then
    return false, "siteinfo_path must be an origin-form path without a query or fragment"
  end
  return true
end

local MODULE_SPEC = {
  id = "web-published-release",
  name = "Web-published release lifecycle",
  transport = "tcp",
  capabilities = { "http.get" },
  limits = { max_requests = 1, max_read_bytes = 16384 },
  validate_args = validate_args,
  observe = observe,
}

return ObservationCore.compose(MODULE_SPEC)
