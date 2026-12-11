-- Count rows on the default CPython 3.14 pydoc page served by DocXMLRPCServer.
local DOCUMENT_HEADING = [=[
<!DOCTYPE>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Python: XML-RPC Server Documentation</title>
<link rel="stylesheet" type="text/css" href="/pydoc.css"></head><body>
<table class="heading">
<tr class="heading-text decor">
<td class="title">&nbsp;<br><big><big><strong>XML-RPC Server Documentation</strong></big></big></td>
<td class="extra">&nbsp;</td></tr></table>
    <p>]=]

-- The renderer emits four spaces between the header row and content row.
local METHODS_HEADING = [=[</p>
<p>
<table class="section">
<tr class="decor functions-decor heading-text">
<td class="section-title" colspan=3>&nbsp;<br><strong class="bigsection">Methods</strong></td></tr>
]=] .. "    \n" .. [=[
<tr><td class="decor functions-decor"><span class="code">&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;</span></td><td>&nbsp;</td>
<td class="singlecolumn">]=]
local DOCUMENT_END = "</td></tr></table></body></html>"
local NAME_ENTITIES = { ["&amp;"] = "", ["&lt;"] = "", ["&gt;"] = "" }

local function documented_method_count(body)
  if not utf8.len(body) or body:find("[%z\1-\8\11\12\14-\31\127]") then return nil end

  local pos = 1

  local function consume(literal)
    if body:sub(pos, pos + #literal - 1) ~= literal then return false end
    pos = pos + #literal
    return true
  end

  local function read_text()
    -- Pattern search keeps the index relative to the full body in Scribe.
    local next_tag = body:find("<", pos)
    if not next_tag then return nil end
    local value = body:sub(pos, next_tag - 1)
    pos = next_tag
    return value
  end

  local function quoted_value()
    local _, last, value = body:find('^([^"<>%c]*)">', pos)
    if last then pos = last + 1 end
    return value
  end

  -- ServerHTMLDoc.markup emits escaped text, line breaks, links and strong
  -- text. Consume these within the description so they cannot become rows.
  local function description()
    while read_text() do
      if consume("</tt>") then return true end
      if consume('<a href="') then
        if not (quoted_value() and read_text() and consume("</a>")) then return false end
      elseif consume("<strong>") then
        if not (read_text() and consume("</strong>")) then return false end
      elseif not consume("<br>") then
        return false
      end
    end
    return false
  end

  if not consume(DOCUMENT_HEADING) then return nil end
  if consume("<tt>") and not description() then return nil end
  if not consume(METHODS_HEADING) then return nil end

  local count, seen = 0, {}
  while consume('<dl><dt><a name="-') do
    local name = quoted_value()
    if not (name and name:find("%S") and not seen[name] and consume("<strong>")) then return nil end
    -- pydoc escapes the same three characters in the anchor and the label.
    local remainder = name:gsub("&%a+;", NAME_ENTITIES)
    if remainder:find("&", 1, true) or read_text() ~= name or not consume("</strong></a>") then return nil end

    local signature = read_text()
    if not signature or signature:find("%c")
      or not (signature:match("^%(.*%)$") or signature:match("^%(.*%) %-> .+$"))
      or not consume("</dt>") then
      return nil
    end
    if consume("<dd><tt>") and not (description() and consume("</dd>")) then return nil end
    if not consume("</dl>\n") then return nil end
    seen[name] = true
    count = count + 1
  end

  -- The renderer uses the same content cell for zero entries and leaves it empty.
  if consume(DOCUMENT_END) and pos == #body + 1 then return count end
end

local REASONS = {
  observed = "Counted the method rows in the public XML-RPC documentation.",
  unrecognized_document = "The complete supported XML-RPC documentation layout was unavailable.",
  response_truncated = "The complete response was unavailable within the 16 KiB inspection limit.",
  unexpected_media_type = "The response did not declare a single supported HTML media type.",
  unsupported_representation = "The response did not supply a complete identity-encoded representation.",
  non_200_status = "The root response did not have HTTP status 200.",
  transport_error = "The root request did not yield a complete HTTP response.",
}

local function result(reason, count)
  return {
    assessment = {
      verdict = "unknown",
      outcome = count and "observed" or "inconclusive",
      confidence = count and "high" or "none",
      summary = REASONS[reason],
      observations = count and { documented_method_count = count } or nil,
    },
    reason = { code = reason, detail = REASONS[reason] },
  }
end

local function observe(ctx)
  local resp = ctx.http_get("/")
  if not resp.ok then
    local too_large = (resp.error or ""):find("HTTP response body exceeds", 1, true)
    return result(too_large and "response_truncated" or "transport_error")
  end
  if resp.status ~= 200 then return result("non_200_status") end
  if resp.body_truncated then return result("response_truncated") end

  local types = resp.header_values("content-type")
  local media = #types == 1 and types[1]:lower() or ""
  local html = media:match("^%s*text/html%s*$")
    or media:match("^%s*text/html%s*;%s*charset%s*=%s*utf%-8%s*$")
    or media:match('^%s*text/html%s*;%s*charset%s*=%s*"utf%-8"%s*$')
  if not html or resp.header_truncated("content-type") then return result("unexpected_media_type") end

  local encodings = resp.header_values("content-encoding")
  if resp.has_header("content-range") or resp.header_truncated("content-encoding") or #encodings > 1
    or (#encodings == 1 and not encodings[1]:lower():match("^[ \t]*identity[ \t]*$")) then
    return result("unsupported_representation")
  end
  local count = documented_method_count(resp.body_slice)
  if count == nil then return result("unrecognized_document") end
  return result("observed", count)
end

local MODULE_SPEC = {
  id = "xmlrpc-methods",
  name = "XML-RPC Public Documentation Method Count",
  transport = "tcp",
  capabilities = { "http.get" },
  dispatch = {
    default_mode = "permissive",
    allowed_modes = { "disabled", "permissive", "identity-filtered" },
  },
  identity = {
    services = { "xmlrpc", "xml-rpc", "ssl/xmlrpc", "ssl/xml-rpc" },
    products = { "XML-RPC Server", "DocXMLRPCServer" },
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
