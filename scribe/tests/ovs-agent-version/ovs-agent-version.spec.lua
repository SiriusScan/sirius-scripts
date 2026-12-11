-- Passive identity observation from the selected TCP endpoint's HTTP root.
local PRODUCT = "Oracle Virtual Server Agent"
local TITLE = "Python: OVSAgentServer Document"
local HTML_SPACE = "[ \t\n\r\f]"

local function normalize_space(value)
  local normalized = value:gsub(HTML_SPACE .. "+", " ")
  local first = normalized:sub(1, 1) == " " and 2 or 1
  local last = normalized:sub(-1) == " " and -2 or -1
  return normalized:sub(first, last)
end

-- Match the prefix emitted by pydoc. Only the expected elements may appear
-- before the end of the heading cell, so markup in inert contexts cannot count.
local function has_document_heading(body)
  local pos = body:sub(1, 3) == "\239\187\191" and 4 or 1

  local function skip_space()
    while pos <= #body do
      local window = body:sub(pos, pos + 127)
      local nonspace = window:find("[^ \t\n\r\f]")
      if nonspace then
        pos = pos + nonspace - 1
        return
      end
      pos = pos + #window
    end
  end

  local function literal(value)
    skip_space()
    if body:sub(pos, pos + #value - 1) ~= value then return false end
    pos = pos + #value
    return true
  end

  local function tag(expected)
    skip_space()
    -- Bound each lexical match. Quoted attribute contents remain in their tag.
    local window = body:sub(pos, pos + 1023)
    local name, at = window:match("^<(/?[%a][%w:-]*)()")
    if not name or name:lower() ~= expected then return nil end

    local attrs = {}
    while true do
      local after_space = at + window:sub(at):match("^" .. HTML_SPACE .. "*()") - 1
      local ending = window:sub(after_space, after_space + 1)
      if ending:sub(1, 1) == ">" or (ending == "/>" and (expected == "meta"
          or expected == "link" or expected == "br")) then
        pos = pos + after_space + (ending == "/>" and 1 or 0)
        return attrs
      end
      if after_space == at or expected:sub(1, 1) == "/" then return nil end
      local key, value_offset = window:sub(after_space):match(
        "^([%a_:][%w_:%.%-]*)" .. HTML_SPACE .. "*=" .. HTML_SPACE .. "*()")
      if not key then return nil end
      local value_at = after_space + value_offset - 1
      key = key:lower()
      if attrs[key] or key == "style" or key == "hidden" or key == "inert" or key == "aria-hidden" then
        return nil
      end

      local quote = window:sub(value_at, value_at)
      local value
      if quote == '"' or quote == "'" then
        local closing_offset = window:sub(value_at + 1):find(quote, 1, true)
        if not closing_offset then return nil end
        local last = value_at + closing_offset
        value, at = window:sub(value_at + 1, last - 1), last + 1
      else
        local value_offset_end
        value, value_offset_end = window:sub(value_at):match("^([^ \t\n\r\f\"'`=<>]+)()")
        if not value then return nil end
        at = value_at + value_offset_end - 1
      end
      attrs[key] = value
    end
  end

  local function peek(name)
    skip_space()
    local prefix = body:sub(pos, pos + #name + 2):lower()
    return prefix:match("^<" .. name .. "[ \t\n\r\f/>]") ~= nil
  end

  local function metadata()
    while peek("meta") or peek("link") do
      if peek("meta") then
        local attrs = tag("meta")
        if not attrs or (attrs["http-equiv"] and attrs["http-equiv"]:lower() ~= "content-type") then
          return false
        end
      elseif not tag("link") then
        return false
      end
    end
    return true
  end

  local function title_text(expected)
    local start = pos
    while pos <= #body do
      local window = body:sub(pos, pos + 127)
      local offset = window:find("<", 1, true)
      if offset then
        pos = pos + offset - 1
        return normalize_space(body:sub(start, pos - 1)) == expected
      end
      pos = pos + #window
    end
    return false
  end

  skip_space()
  local declaration = body:sub(pos, pos + 127):match("^(<![^>]*>)")
  if declaration then
    local doctype = normalize_space(declaration):lower()
    if doctype ~= "<!doctype>" and doctype ~= "<!doctype html>"
      and doctype ~= '<!doctype html public "-//w3c//dtd html 4.0 transitional//en">' then
      return false
    end
    pos = pos + #declaration
  end

  if not (tag("html") and tag("head") and metadata() and tag("title") and title_text(TITLE)
      and tag("/title") and metadata() and tag("/head") and tag("body")) then
    return false
  end

  local heading = tag("table")
  if not heading then return false end
  local legacy = heading.summary == "heading"
  if not legacy and heading.class ~= "heading" then return false end
  local row = tag("tr")
  local cell = tag("td")
  if not (row and cell and (legacy or cell.class == "title") and literal("&nbsp;") and tag("br")) then
    return false
  end
  if legacy and not (tag("font") and literal("&nbsp;") and tag("br")) then return false end
  if not (tag("big") and tag("big") and tag("strong") and title_text("OVSAgentServer")
      and tag("/strong") and tag("/big") and tag("/big")) then
    return false
  end
  if legacy and not tag("/font") then return false end
  return tag("/td") ~= nil
end

local REASONS = {
  observed = "The public pydoc signature is historically associated with Oracle Virtual Server Agent 2.2.",
  signature_absent = "The response did not contain the expected pydoc document heading and title.",
  response_truncated = "The complete signature was unavailable within the 16 KiB inspection limit.",
  unexpected_media_type = "The response did not declare a single complete HTML media type.",
  non_200_status = "The root response did not have HTTP status 200.",
  transport_error = "The root request did not yield a usable HTTP response.",
}

local function result(reason, response)
  local matched = reason == "observed"
  local observations = { http_status = response.status, body_truncated = response.body_truncated }
  if matched then observations.historical_version_association = "2.2" end
  local outcome = matched and "observed" or (reason == "signature_absent" and "not_matched" or "inconclusive")
  return {
    identity = matched and {
      service = "ovs-agent",
      product = PRODUCT,
      confidence = "medium",
      basis = "Public pydoc document title and server heading",
    } or nil,
    assessment = {
      verdict = "unknown",
      outcome = outcome,
      confidence = matched and "high" or "none",
      summary = REASONS[reason],
      observations = observations,
    },
    reason = { code = reason, detail = REASONS[reason] },
  }
end

local function observe(ctx)
  local resp = ctx.http_get("/")
  if not resp.ok then
    local too_large = (resp.error or ""):find("HTTP response body exceeds", 1, true)
    return result(too_large and "response_truncated" or "transport_error", resp)
  end
  if resp.status ~= 200 then return result("non_200_status", resp) end

  local types = resp.header_values("content-type")
  local media = #types == 1 and types[1]:lower() or ""
  local html = media:match("^%s*text/html%s*$")
    or media:match("^%s*text/html%s*;%s*charset%s*=%s*utf%-8%s*$")
    or media:match('^%s*text/html%s*;%s*charset%s*=%s*"utf%-8"%s*$')
  if not html or resp.header_truncated("content-type") then
    return result("unexpected_media_type", resp)
  end
  if has_document_heading(resp.body_slice) then return result("observed", resp) end
  return result(resp.body_truncated and "response_truncated" or "signature_absent", resp)
end

local MODULE_SPEC = {
  id = "ovs-agent-version",
  name = "Oracle Virtual Server Agent Public Documentation Observation",
  transport = "tcp",
  capabilities = { "http.get" },
  dispatch = {
    default_mode = "permissive",
    allowed_modes = { "disabled", "permissive", "identity-filtered" },
  },
  identity = {
    services = { "ovs-agent", "ssl/ovs-agent" },
    products = { PRODUCT },
  },
  limits = { max_requests = 1, max_path_bytes = 1, max_read_bytes = 16384 },
  validate_args = function(args)
    for key in pairs(args) do
      if key ~= "dispatch_mode" and key ~= "skip_conflicting_product_at" then
        return false, "Unsupported argument for the public documentation observation."
      end
    end
    return true
  end,
  observe = observe,
}
