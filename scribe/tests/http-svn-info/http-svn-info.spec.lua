-- The fixed internal subset emitted by mod_dav_svn. It is matched as text,
-- never interpreted. In particular, no entity declarations are accepted.
local INDEX_DTD = [[<!DOCTYPE svn [
  <!ELEMENT svn   (index)>
  <!ATTLIST svn   version CDATA #REQUIRED
                  href    CDATA #REQUIRED>
  <!ELEMENT index (updir?, (file | dir)*)>
  <!ATTLIST index name    CDATA #IMPLIED
                  path    CDATA #IMPLIED
                  rev     CDATA #IMPLIED
                  base    CDATA #IMPLIED>
  <!ELEMENT updir EMPTY>
  <!ATTLIST updir href    CDATA #REQUIRED>
  <!ELEMENT file  EMPTY>
  <!ATTLIST file  name    CDATA #REQUIRED
                  href    CDATA #REQUIRED>
  <!ELEMENT dir   EMPTY>
  <!ATTLIST dir   name    CDATA #REQUIRED
                  href    CDATA #REQUIRED>
]>
]]
local PROJECT_URL = "http://subversion.apache.org/"
local MAX_REVISION = "9223372036854775807"
local XML_ENTITIES = { amp = true, lt = true, gt = true, quot = true, apos = true }

local function revision_decimal(raw)
  if not raw or #raw > #MAX_REVISION or not raw:match("^[0-9]+$") then return nil end
  local first_nonzero = raw:find("[1-9]")
  local decimal = first_nonzero and raw:sub(first_nonzero) or "0"
  if #decimal == #MAX_REVISION and decimal > MAX_REVISION then return nil end
  return decimal
end

local function has_version_signature(raw)
  return raw and raw:match("^[0-9]+%.[0-9]+%.[0-9]+$") ~= nil
end

local function valid_xml_value(value)
  local pos = 1
  while true do
    local amp = value:find("&", pos, true)
    if not amp then return true end
    local entity
    entity, pos = value:match("^&([a-z]+);()", amp)
    if not entity or not XML_ENTITIES[entity] then return false end
  end
end

-- Accept the double-quoted attribute form emitted by repos.c. Each caller
-- supplies the complete set of attributes permitted on its element.
local function xml_attributes(body, pos, allowed)
  local attrs = {}
  while true do
    local name, value, next_pos = body:match('^[ \t\r\n]+([a-z]+)="([^"<]*)"()', pos)
    if not next_pos then return attrs, pos end
    if not allowed[name] or attrs[name] ~= nil or not valid_xml_value(value) then return nil end
    attrs[name], pos = value, next_pos
  end
end

local STYLESHEET_ATTRS = { type = true, href = true }
local SVN_ATTRS = { version = true, href = true }
local INDEX_ATTRS = { name = true, rev = true, path = true, base = true }
local ENTRY_ATTRS = { name = true, href = true }
local UPDIR_ATTRS = { href = true }

local function parse_xml(body)
  -- Preserve exact token boundaries while allowing CRLF in the fixed DTD.
  body = body:gsub("\r\n", "\n")
  local pos = body:match('^<%?xml version="1%.0"%?>[ \t\n]+<%?xml%-stylesheet()')
  if not pos then return false end
  local stylesheet
  stylesheet, pos = xml_attributes(body, pos, STYLESHEET_ATTRS)
  if not stylesheet or stylesheet.type ~= "text/xsl" or not stylesheet.href or stylesheet.href == "" then
    return false
  end
  pos = body:match("^[ \t\r\n]*%?>[ \t\r\n]*()", pos)
  if not pos or body:sub(pos, pos + #INDEX_DTD - 1) ~= INDEX_DTD then return false end
  pos = body:match("^[ \t\r\n]*<svn()", pos + #INDEX_DTD)
  if not pos then return false end
  local svn
  svn, pos = xml_attributes(body, pos, SVN_ATTRS)
  if not svn or svn.href ~= PROJECT_URL or not has_version_signature(svn.version) then return false end
  pos = body:match("^[ \t\r\n]*>[ \t\r\n]*<index()", pos)
  if not pos then return false end
  local index
  index, pos = xml_attributes(body, pos, INDEX_ATTRS)
  if not index or index.path ~= "/" then return false end
  local revision = revision_decimal(index.rev)
  if index.rev and not revision then return false end
  pos = body:match("^[ \t\r\n]*>[ \t\r\n]*()", pos)
  if not pos then return false end
  if body:sub(pos, pos + 5) == "<updir" then
    local updir
    updir, pos = xml_attributes(body, pos + 6, UPDIR_ATTRS)
    if not updir or updir.href ~= "../" then return false end
    pos = body:match("^[ \t\r\n]*/>[ \t\r\n]*()", pos)
    if not pos then return false end
  end
  while true do
    local kind, entry_start = body:match("^<([a-z]+)()", pos)
    if kind ~= "dir" and kind ~= "file" then break end
    local entry, entry_end = xml_attributes(body, entry_start, ENTRY_ATTRS)
    if not entry or not entry.name or entry.name == "" or not entry.href or entry.href == "" then return false end
    pos = body:match("^[ \t\r\n]*/>[ \t\r\n]*()", entry_end)
    if not pos then return false end
  end
  return body:match("^</index>[ \t\r\n]*</svn>[ \t\r\n]*$", pos) ~= nil, revision
end

local HTML_ATTRIBUTION = 'Powered by <a href="' .. PROJECT_URL .. '">Apache Subversion</a> version '
local function parse_html(body)
  local title, heading, pos = body:match(
    "^[ \t\r\n]*<html><head><title>([^<]*)</title></head>[ \t\r\n]*" ..
    "<body>[ \t\r\n]*<h2>([^<]*)</h2>[ \t\r\n]*<ul>[ \t\r\n]*()"
  )
  if not pos or title ~= heading then return false end
  local prefix, raw = title:match("^(.-)Revision ([0-9]+): /$")
  if not raw then return false end
  -- Repositories can add a name and/or basename before the revision.
  if prefix ~= "" and not (prefix:sub(-2) == ": " or prefix:sub(-3) == " - ") then return false end
  if prefix:find("Revision ", 1, true) then return false end
  local revision = revision_decimal(raw)
  if not revision then return false end
  while body:sub(pos, pos + 3) == "<li>" do
    pos = body:match('^<li><a href="[^"<]+">[^<]+</a></li>[ \t\r\n]*()', pos)
    if not pos then return false end
  end
  pos = body:match("^</ul>[ \t\r\n]*<hr noshade><em>()", pos)
  if not pos or body:sub(pos, pos + #HTML_ATTRIBUTION - 1) ~= HTML_ATTRIBUTION then return false end
  local version = body:match("^([0-9.]+)%.</em>[ \t\r\n]*</body></html>[ \t\r\n]*$", pos + #HTML_ATTRIBUTION)
  return has_version_signature(version), revision
end

local PARSERS = { ["text/html"] = parse_html, ["text/xml"] = parse_xml, ["application/xml"] = parse_xml }
local REASONS = {
  transport_error = "The HTTP request did not yield a response.",
  redirect = "The HTTP response redirected.",
  access_denied = "The HTTP response denied access.",
  non_200_status = "The response status was outside the repository-index observation.",
  unexpected_media_type = "The response did not have an unambiguous directory-index media type.",
  response_truncated = "The response exceeded the directory-index inspection limit.",
  missing_index_evidence = "The response lacked complete, corroborating Subversion root index markup.",
  root_index_observed = "The HTTP response contained a corroborated Subversion repository root directory index.",
}

local function observe(ctx)
  local resp = ctx.http_get("/")
  local status = resp.ok and resp.status or nil
  local function result(code, revision)
    local observed = code == "root_index_observed"
    return {
      identity = status and status >= 100 and status <= 599 and {
        -- The client can correct a supplied scheme after a protocol mismatch.
        service = "http",
        confidence = "high",
        signals = { "http_response" },
      } or nil,
      assessment = {
        verdict = "unknown",
        outcome = observed and "observed" or (resp.ok and "inconclusive" or "unavailable"),
        confidence = observed and "high" or "none",
        summary = REASONS[code],
        observations = {
          http_status = status,
          node_kind = observed and "directory" or nil,
          revision = revision,
        },
      },
      reason = { code = code, detail = REASONS[code] },
    }
  end

  if not resp.ok then return result("transport_error") end
  if status >= 300 and status < 400 then return result("redirect") end
  if status == 401 or status == 403 then return result("access_denied") end
  if status ~= 200 then return result("non_200_status") end
  local types = resp.header_values("content-type")
  if #types ~= 1 or resp.header_truncated("content-type") then return result("unexpected_media_type") end
  local content_type = types[1]:lower()
  local media = content_type:match("^%s*([^;,%s]+)%s*$")
    or content_type:match("^%s*([^;,%s]+)%s*;%s*charset%s*=%s*utf%-8%s*$")
    or content_type:match('^%s*([^;,%s]+)%s*;%s*charset%s*=%s*"utf%-8"%s*$')
  local parse = media and PARSERS[media]
  if not parse then return result("unexpected_media_type") end
  if resp.body_truncated then return result("response_truncated") end
  local body = resp.body_slice
  if body:find("[%z\1-\8\11\12\14-\31]") then return result("missing_index_evidence") end
  local found, revision = parse(body)
  if found then return result("root_index_observed", revision) end
  return result("missing_index_evidence")
end

local MODULE_SPEC = {
  id = "http-svn-info",
  name = "HTTP Subversion Repository Root Index",
  transport = "tcp",
  capabilities = { "http.get" },
  dispatch = {
    default_mode = "permissive",
    allowed_modes = { "disabled", "permissive", "identity-filtered" },
  },
  identity = {
    services = { "http", "https", "http-alt", "https-alt", "http-proxy", "https-proxy",
      "ssl/http", "ssl/https", "http-mgmt", "https-mgmt", "www", "www-http" },
    products = { "subversion", "svn", "apache subversion", "mod_dav_svn" },
    require_service = true,
  },
  limits = { max_requests = 1, max_path_bytes = 1, max_read_bytes = 16384 },
  validate_args = function(args)
    for key in pairs(args) do
      if key ~= "dispatch_mode" and key ~= "skip_conflicting_product_at" then
        return false, "Unsupported argument for the Subversion root index observation."
      end
    end
    return true
  end,
  observe = observe,
}
