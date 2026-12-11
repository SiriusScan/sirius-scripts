-- Read-only native Sirius observation spec for Apache Flume Master HTTP
-- status pages (native replacement for retained/nse/flume-master-info.nse).
--
-- Composed with scribe/authoring/compose.py against observation_template.lua.
-- Sends a single fixed endpoint-bound unauthenticated GET /flumemaster.jsp,
-- corroborates the Flume Master role with independent page structure, and
-- records only a validated numeric public version when present. Omits build
-- suffixes, revisions, compile metadata, ServerIDs, node/host names and IDs,
-- topology, flows, environment/config pages, redirects, links, and raw HTML.
--
-- Observation only: always returns verdict = "unknown" with zero findings.

-- scribe: {"match":{"protocols":["tcp"]}}

local FIXED_PATH = "/flumemaster.jsp"
local MAX_TAG_BYTES = 512

local REDIRECT_STATUSES = {
  [301] = true, [302] = true, [303] = true, [307] = true, [308] = true,
}

local LOGIN_PATH_MARKERS = {
  "/login", "/signin", "/sign%-in", "/logon", "/auth", "/sso",
  "/oauth", "/oidc", "/saml", "/adfs", "/cas/login", "/idp",
  "/session/new", "/accounts/login", "/users/sign_in",
}

local MASTER_MENU_PAGES = {
  ["flumemaster.jsp"] = true,
  ["masterconfig.jsp"] = true,
  ["mastercommand.jsp"] = true,
  ["masterenv.jsp"] = true,
  ["masterstaticconfig.jsp"] = true,
  ["mastermetrics.jsp"] = true,
  ["mastershell.jsp"] = true,
  ["masterreports.jsp"] = true,
}

local AGENT_MENU_PAGES = {
  ["flumeagent.jsp"] = true,
  ["flumenode.jsp"] = true,
  ["agentenv.jsp"] = true,
  ["agentstaticconfig.jsp"] = true,
  ["agentmetrics.jsp"] = true,
}

local MASTER_SECTION_PATTERNS = {
  "^node%s+status$",
  "^node%s+configuration$",
  "^node%s+mapping$",
  "^physical/logical%s+node%s+mapping$",
  "^logical/physical%s+node%s+mapping$",
  "^physical%s+nodes$",
  "^logical%s+nodes$",
  "^active%s+flows$",
  "^configured%s+flows$",
  "^flow%s+status$",
  "^command%s+history$",
  "^recent%s+commands$",
  "^master%s+status$",
  "^master%s+reports$",
  "^master%s+metrics$",
  "^master%s+configuration$",
}

local function trim_ws(s)
  if type(s) ~= "string" then return "" end
  return s:match("^%s*(.-)%s*$") or ""
end

local function collapse_ws(s)
  if type(s) ~= "string" then return "" end
  return trim_ws(s:gsub("[%c%s]+", " "))
end

local function strip_tags(s)
  if type(s) ~= "string" then return "" end
  if #s > MAX_TAG_BYTES then s = s:sub(1, MAX_TAG_BYTES) end
  return collapse_ws(s:gsub("<[^>]*>", " "))
end

-- Work around pinned golua string.find(..., init, true) returning init-relative
-- offsets when init > 1, while remaining identical under standard Lua 5.4.
local function find_plain(s, needle, init)
  init = init or 1
  if init <= 1 then return s:find(needle, 1, true) end
  if init > #s then return nil end
  local rs, re = s:sub(init):find(needle, 1, true)
  if not rs then return nil end
  return init + rs - 1, init + re - 1
end

local function is_tag_boundary(s, idx)
  local ch = s:sub(idx, idx)
  return ch == ">" or ch == " " or ch == "\t" or ch == "\n" or ch == "\r" or ch == "/"
end

local function min_present(...)
  local best = nil
  for i = 1, select("#", ...) do
    local v = select(i, ...)
    if v and (best == nil or v < best) then best = v end
  end
  return best
end

local public_media_types = {
  ["text/html"] = true, ["application/xhtml+xml"] = true, ["application/json"] = true,
  ["text/plain"] = true, ["application/octet-stream"] = true, ["application/xml"] = true,
}
local public_schemes = { basic = true, bearer = true, digest = true, negotiate = true, ntlm = true }

local function normalized_media_type(raw)
  if type(raw) ~= "string" or raw == "" then
    return nil
  end
  local before_semi = raw:match("^([^;]+)")
  if not before_semi then
    return nil
  end
  local media = trim_ws(before_semi):lower()
  return public_media_types[media] and media or "other"
end

local function auth_scheme_only(raw)
  if type(raw) ~= "string" or raw == "" then
    return nil
  end
  local scheme = trim_ws(raw):lower():match("^([^%s,]+)")
  return public_schemes[scheme] and scheme or "other"
end

local function is_binary_body(body)
  local head = body:sub(1, 1024)
  if head:find("\0", 1, true) then return true end
  local ctrl = 0
  for i = 1, #head do
    local b = head:byte(i)
    if b < 9 or (b > 13 and b < 32) or b == 127 then ctrl = ctrl + 1 end
  end
  return #head > 0 and (ctrl * 10 > #head)
end

local function is_login_redirect(location)
  if type(location) ~= "string" or location == "" then return false end
  local lower = trim_ws(location):lower()
  local rest = lower
  if lower:sub(1, 7) == "http://" or lower:sub(1, 8) == "https://" then
    local after = (lower:find("://", 1, true) or 1) + 3
    local cut = min_present(
      find_plain(lower, "/", after),
      find_plain(lower, "?", after),
      find_plain(lower, "#", after)
    )
    rest = cut and lower:sub(cut) or ""
  end
  local qpos = rest:find("?", 1, true)
  local fpos = rest:find("#", 1, true)
  local path_part = rest:sub(1, (min_present(qpos, fpos) or (#rest + 1)) - 1)
  local query_part = qpos and rest:sub(qpos + 1, (fpos and fpos > qpos) and (fpos - 1) or #rest) or ""
  for i = 1, #LOGIN_PATH_MARKERS do
    if path_part:find(LOGIN_PATH_MARKERS[i]) then return true end
  end
  if query_part ~= "" and (
    query_part:find("returnurl=", 1, true)
    or query_part:find("redirect_uri=", 1, true)
    or query_part:find("samlrequest=", 1, true)
  ) and (
    lower:find("login", 1, true) or lower:find("signin", 1, true)
    or lower:find("auth", 1, true) or lower:find("sso", 1, true)
    or lower:find("oauth", 1, true) or lower:find("saml", 1, true)
  ) then
    return true
  end
  return false
end

local function extract_elements(flat_lower, tag_name, max_inner, max_matches)
  local open_prefix = "<" .. tag_name
  local close_tag = "</" .. tag_name .. ">"
  local out, pos, iters = {}, 1, 0
  while iters < 384 and #out < max_matches do
    iters = iters + 1
    local s = find_plain(flat_lower, open_prefix, pos)
    if not s then break end
    local after = s + #open_prefix
    if is_tag_boundary(flat_lower, after) then
      local gt = find_plain(flat_lower, ">", after)
      if not gt or (gt - s) > MAX_TAG_BYTES then
        pos = after
      else
        local cl = find_plain(flat_lower, close_tag, gt + 1)
        if cl and (cl - gt) <= max_inner then
          out[#out + 1] = {
            open_tag = flat_lower:sub(s, gt),
            inner = flat_lower:sub(gt + 1, cl - 1),
            close_end = cl + #close_tag - 1,
          }
          pos = cl + #close_tag
        else
          pos = gt + 1
        end
      end
    else
      pos = after
    end
  end
  return out
end

local function extract_attr(open_tag_lower, attr_name)
  local s, e = open_tag_lower:find("[%s]" .. attr_name .. "%s*=%s*")
  if not s then return nil end
  local q = open_tag_lower:sub(e + 1, e + 1)
  if q == '"' or q == "'" then
    local cl = find_plain(open_tag_lower, q, e + 2)
    return cl and trim_ws(open_tag_lower:sub(e + 2, cl - 1)) or nil
  end
  local val = open_tag_lower:match("^([^%s>\"']+)", e + 1)
  return val and trim_ws(val) or nil
end

local function looks_like_error_heading(text)
  if text == "" then return false end
  return text:find("%f[%d]404%f[%D]") ~= nil
    or text:find("not%s+found") ~= nil
    or text:find("does%s+not%s+exist") ~= nil
    or text:find("error%s+404") ~= nil
end

local function is_soft_404_html(flat_lower, titles, h1s)
  for _, el in ipairs(titles) do
    if looks_like_error_heading(strip_tags(el.inner)) then return true end
  end
  for _, el in ipairs(h1s) do
    if looks_like_error_heading(strip_tags(el.inner)) then return true end
  end
  return flat_lower:find("404%s+not%s+found") ~= nil
    or flat_lower:find("error%s+404%f[%D]") ~= nil
    or flat_lower:find("page%s+not%s+found") ~= nil
    or flat_lower:find("file%s+not%s+found") ~= nil
    or flat_lower:find("cannot%s+get%s+/") ~= nil
    or flat_lower:find("was%s+not%s+found%s+on%s+this%s+server") ~= nil
    or flat_lower:find("resource%s+not%s+found") ~= nil
    or flat_lower:find("does%s+not%s+exist") ~= nil
end

local function detect_html_login_wall(flat_lower, titles)
  local input_count = 0
  for tag in flat_lower:gmatch("<input[^>]*>") do
    input_count = input_count + 1
    if input_count > 128 then break end
    if #tag <= MAX_TAG_BYTES and tag:find("type%s*=%s*[\"']?password[\"']?") then
      return true, "html_login_form"
    end
  end
  local title = titles[1] and strip_tags(titles[1].inner) or ""
  local is_master_prefixed = title:find("^flume%s+master%f[%W]") ~= nil
    or title:find("^apache%s+flume%s+master%f[%W]") ~= nil
  local login_title = (not is_master_prefixed) and (
    title:find("%f[%a]sign%s*in%f[%A]") ~= nil
    or title:find("%f[%a]log%s*in%f[%A]") ~= nil
    or title:find("%f[%a]login%f[%A]") ~= nil
    or title:find("single%s+sign%-on") ~= nil
    or title:find("authentication%s+required") ~= nil
  )
  local has_form, form_count = false, 0
  for tag in flat_lower:gmatch("<form[^>]*>") do
    has_form = true
    form_count = form_count + 1
    if form_count > 16 then break end
    if #tag <= MAX_TAG_BYTES and (
      tag:find("login") or tag:find("signin") or tag:find("sign%-in")
      or tag:find("logon") or tag:find("auth") or tag:find("sso")
    ) and (input_count > 0 or login_title) then
      return true, "html_login_form"
    end
  end
  if login_title and (
    has_form or flat_lower:find("oauth", 1, true)
    or flat_lower:find("saml", 1, true) or flat_lower:find("openid", 1, true)
    or flat_lower:find("single sign-on", 1, true)
  ) then
    return true, "html_login_page"
  end
  return false, nil
end

-- Extract only a validated numeric public version (major.minor or
-- major.minor.patch, 1..3 digits per segment). Omits any build/distro suffix
-- and commit revision; rejects IPv4 quads, paths, hostnames, and non-numeric values.
local function parse_numeric_public_version(raw)
  if type(raw) ~= "string" or raw == "" then return nil, false end
  local tok = trim_ws(raw):match("^([^,%s;]+)")
  if not tok or #tok < 3 or #tok > 64 then return nil, false end
  if tok:find("[/:@\\]") or tok:find("..", 1, true) then return nil, false end
  local major, minor, patch, rest = tok:match("^(%d+)%.(%d+)%.(%d+)(.*)$")
  local core
  if major then
    if #major > 3 or #minor > 3 or #patch > 3 then return nil, false end
    core = major .. "." .. minor .. "." .. patch
  else
    major, minor, rest = tok:match("^(%d+)%.(%d+)(.*)$")
    if not major or #major > 3 or #minor > 3 then return nil, false end
    core = major .. "." .. minor
  end
  if rest == "" then return core, false end
  -- Reject 4+ dotted numeric segments (e.g., IPv4 quads like 10.20.30.40) or
  -- malformed trailing characters; allow only a hyphen/plus build suffix and omit it.
  if rest:sub(1, 1) ~= "-" and rest:sub(1, 1) ~= "+" then return nil, false end
  if #rest < 2 or rest:match("[%.%-_+]$") or not rest:match("^[%-+][A-Za-z0-9%.%-_+]+$") then
    return nil, false
  end
  return core, true
end

local function is_flume_master_heading(text)
  if text == "" or looks_like_error_heading(text) then return false end
  return text:find("^flume%s+master%f[%W]") ~= nil
    or text:find("^apache%s+flume%s+master%f[%W]") ~= nil
end

local function is_other_flume_component_text(text)
  if text == "" or is_flume_master_heading(text) then return false end
  return text:find("flume%s+agent") ~= nil
    or text:find("flume%s+node") ~= nil
    or text:find("flume%s+collector") ~= nil
    or text:find("flume%-ng") ~= nil
    or text:find("flume%s+sink") ~= nil
    or text:find("flume%s+source") ~= nil
end

local function is_other_ecosystem_master_text(text)
  if text == "" or is_flume_master_heading(text) then return false end
  return text:find("hbase%s+master") ~= nil
    or text:find("hbase%s+region") ~= nil
    or text:find("hadoop%s+namenode") ~= nil
    or text:find("hadoop%s+datanode") ~= nil
    or text:find("jobtracker") ~= nil
    or text:find("tasktracker") ~= nil
    or text:find("spark%s+master") ~= nil
    or text:find("mesos%s+master") ~= nil
end

local function extract_metadata_fields(flat_lower, body_truncated)
  local meta = {
    has_version = false,
    version_raw = nil,
    version_complete = false,
    has_compiled = false,
    has_server_id = false,
  }

  local function record_field(label, val_raw, complete)
    local norm = trim_ws(label:lower():gsub(":%s*$", ""))
    local val = collapse_ws(val_raw)
    if val == "" then return end
    if norm == "version" and not meta.has_version then
      meta.has_version = true
      meta.version_raw = val
      meta.version_complete = complete
    elseif norm == "compiled" then
      meta.has_compiled = true
    elseif norm == "serverid" or norm == "server id" then
      meta.has_server_id = true
    end
  end

  -- Bold/strong metadata pattern used by Flume OG JSPs: <b>Version:</b> value
  for _, tag in ipairs({ "b", "strong" }) do
    local els = extract_elements(flat_lower, tag, 48, 24)
    for _, el in ipairs(els) do
      local label = trim_ws(strip_tags(el.inner):gsub(":%s*$", ""))
      if label == "version" or label == "compiled" or label == "serverid" or label == "server id" then
        local val_start = el.close_end + 1
        if val_start <= #flat_lower then
          -- Skip optional colon outside the closing </b> tag (e.g. <b>Version</b>: ...)
          local cpos = val_start
          while cpos <= #flat_lower and flat_lower:sub(cpos, cpos):match("[ \t:]") do
            cpos = cpos + 1
          end
          local slice_end = math.min(#flat_lower, cpos + 192)
          local tail = flat_lower:sub(cpos, slice_end)
          local lt = tail:find("<", 1, true)
          local nl = tail:find("[\r\n]")
          local stop = min_present(lt, nl)
          local raw_val = stop and tail:sub(1, stop - 1) or tail
          local complete = (not body_truncated) or (stop ~= nil)
            or (raw_val:find(",", 1, true) ~= nil)
            or (raw_val:match("^%S+%s+%S") ~= nil)
          record_field(label, raw_val, complete)
        end
      end
    end
  end

  -- Plain ServerID: <val> line used in Flume Master JSPs (value is never emitted).
  if not meta.has_server_id and flat_lower:find("%f[%a]server%s*id%s*:%s*[^<%s]+") then
    meta.has_server_id = true
  end

  -- Table key/value pattern: <th>Version</th><td>...</td> or <td>Version:</td><td>...</td>
  local trs = extract_elements(flat_lower, "tr", 512, 48)
  for _, tr in ipairs(trs) do
    local cells = {}
    local row_l = tr.inner
    local cpos, citers = 1, 0
    while cpos <= #row_l and #cells < 2 and citers < 6 do
      citers = citers + 1
      local td_s = find_plain(row_l, "<td", cpos)
      local th_s = find_plain(row_l, "<th", cpos)
      local cs = min_present(td_s, th_s)
      if not cs then break end
      local tag_name = (cs == td_s) and "td" or "th"
      if is_tag_boundary(row_l, cs + 3) then
        local gt = find_plain(row_l, ">", cs + 3)
        local cl = gt and find_plain(row_l, "</" .. tag_name .. ">", gt + 1)
        if gt and cl and (cl - gt) <= 256 then
          cells[#cells + 1] = strip_tags(row_l:sub(gt + 1, cl - 1))
          cpos = cl + 5
        else
          cpos = cs + 3
        end
      else
        cpos = cs + 3
      end
    end
    if #cells == 2 then
      record_field(cells[1], cells[2], true)
    end
  end

  return meta
end

-- Remove comments and raw script/style elements before matching dashboard headings.
local function status_markup(html)
  local parts, start, pos = {}, 1, 1
  while true do
    local lt = html:find("<[!s]", pos)
    if not lt then break end
    local opener = html:sub(lt, lt + 10)
    local tag = opener:match("^<(script)%f[%W]") or opener:match("^<(style)%f[%W]")
    local comment = opener:sub(1, 4) == "<!--"
    if tag or comment then
      parts[#parts + 1] = html:sub(start, lt - 1)
      parts[#parts + 1] = " "
      local _, last
      if comment and opener:sub(1, 5) == "<!-->" then
        last = lt + 4
      elseif comment and opener:sub(1, 6) == "<!--->" then
        last = lt + 5
      else
        _, last = html:find(comment and "%-%-!?>" or ("</" .. tag .. "%s*>"), lt + 1)
      end
      if not last then return table.concat(parts) end
      start, pos = last + 1, last + 1
    else
      pos = lt + 1
    end
  end
  if start == 1 then return html end
  parts[#parts + 1] = html:sub(start)
  return table.concat(parts)
end

local function analyze_flume_master_html(flat_lower, titles, body_truncated)
  local h1s = extract_elements(flat_lower, "h1", 256, 4)
  local h2s = extract_elements(flat_lower, "h2", 160, 24)
  local h3s = extract_elements(flat_lower, "h3", 160, 24)

  local master_role_title = false
  local master_role_heading = false
  local other_flume_component = false
  local other_ecosystem_master = false

  for _, el in ipairs(titles) do
    local t = strip_tags(el.inner)
    if not looks_like_error_heading(t) then
      if is_flume_master_heading(t) then
        master_role_title = true
      elseif is_other_flume_component_text(t) then
        other_flume_component = true
      elseif is_other_ecosystem_master_text(t) then
        other_ecosystem_master = true
      end
    end
  end

  for _, el in ipairs(h1s) do
    local t = strip_tags(el.inner)
    if not looks_like_error_heading(t) then
      if is_flume_master_heading(t) then
        master_role_heading = true
      elseif is_other_flume_component_text(t) then
        other_flume_component = true
      elseif is_other_ecosystem_master_text(t) then
        other_ecosystem_master = true
      end
    end
  end

  local master_section_count = 0
  local seen_sections = {}
  local function check_headings(list)
    for _, el in ipairs(list) do
      local t = strip_tags(el.inner)
      if not master_role_heading and (t == "flume master" or t:find("^flume%s+master%s+status")) then
        master_role_heading = true
      end
      for _, pat in ipairs(MASTER_SECTION_PATTERNS) do
        if t:find(pat) and not seen_sections[pat] then
          seen_sections[pat] = true
          master_section_count = master_section_count + 1
          break
        end
      end
    end
  end
  check_headings(h2s)
  check_headings(h3s)

  -- Check Master status table header columns (<th> only; data rows are never read).
  local ths = extract_elements(flat_lower, "th", 64, 48)
  local th_set = {}
  for _, el in ipairs(ths) do
    local col = strip_tags(el.inner)
    if col ~= "" then th_set[col] = true end
  end
  local master_table_schema = (th_set["logical node"] and (th_set["physical node"] or th_set["host"]))
    or (th_set["node"] and th_set["source"] and th_set["sink"])
    or (th_set["node"] and th_set["state"] and (th_set["version"] or th_set["last seen"] or th_set["host"]))
    or (th_set["command id"] and (th_set["state"] or th_set["command"]))
    or false

  -- Inspect local anchor href basenames for Master vs Agent JSP navigation menus.
  -- Links are never fetched and raw href values are never emitted.
  local master_links, agent_links = {}, {}
  local master_link_count, agent_link_count = 0, 0
  local anchors = extract_elements(flat_lower, "a", 128, 48)
  for _, el in ipairs(anchors) do
    local href = extract_attr(el.open_tag, "href")
    if href and not href:find("://", 1, true) then
      local clean = href:match("^([^?#]+)") or ""
      local base = clean:match("([^/]+)$") or clean
      if MASTER_MENU_PAGES[base] and not master_links[base] then
        master_links[base] = true
        master_link_count = master_link_count + 1
      elseif AGENT_MENU_PAGES[base] and not agent_links[base] then
        agent_links[base] = true
        agent_link_count = agent_link_count + 1
      end
    end
  end

  local flume_css = false
  local link_count = 0
  for tag in flat_lower:gmatch("<link[^>]*>") do
    link_count = link_count + 1
    if link_count > 16 then break end
    if #tag <= MAX_TAG_BYTES then
      local href = extract_attr(tag, "href")
      if href and href:find("flume%.css") then
        flume_css = true
        break
      end
    end
  end

  local meta = extract_metadata_fields(flat_lower, body_truncated)
  local flume_version, suffix_omitted = nil, false
  if meta.has_version and meta.version_complete then
    flume_version, suffix_omitted = parse_numeric_public_version(meta.version_raw)
  end

  local explicit_master_id = master_role_title or master_role_heading
  local master_menu_present = master_link_count >= 2
  local master_status_section_present = (master_section_count >= 1) or master_table_schema
  local version_metadata_present = meta.has_version and meta.has_compiled

  local signals = {}
  local master_specific_struct = 0
  local independent_struct = 0

  if master_role_title then signals[#signals + 1] = "master_role_title" end
  if master_role_heading then signals[#signals + 1] = "master_role_heading" end
  if master_menu_present then
    signals[#signals + 1] = "master_menu_links"
    master_specific_struct = master_specific_struct + 1
    independent_struct = independent_struct + 1
  end
  if meta.has_server_id then
    signals[#signals + 1] = "master_server_id_label"
    master_specific_struct = master_specific_struct + 1
    independent_struct = independent_struct + 1
  end
  if master_status_section_present then
    signals[#signals + 1] = "master_status_structure"
    master_specific_struct = master_specific_struct + 1
    independent_struct = independent_struct + 1
  end
  if version_metadata_present then
    signals[#signals + 1] = "version_compiled_metadata"
    independent_struct = independent_struct + 1
  end
  if flume_css then
    signals[#signals + 1] = "flume_stylesheet"
    independent_struct = independent_struct + 1
  end

  local non_master_lookalike = (not explicit_master_id) and (
    other_flume_component or other_ecosystem_master or (agent_link_count >= 2)
  )

  local matched = explicit_master_id
    and (not other_flume_component)
    and (not other_ecosystem_master)
    and (master_specific_struct >= 1)
    and (independent_struct >= 2)

  return {
    matched = matched,
    explicit_master_id = explicit_master_id,
    non_master_lookalike = non_master_lookalike,
    soft_404 = is_soft_404_html(flat_lower, titles, h1s),
    signals = signals,
    master_menu_present = master_menu_present,
    master_status_section_present = master_status_section_present,
    master_server_id_label_present = meta.has_server_id,
    version_metadata_present = version_metadata_present,
    flume_version = flume_version,
    version_suffix_omitted = suffix_omitted,
  }
end

local function make_result(identity, outcome, confidence, summary, obs, code, detail)
  return {
    identity = identity,
    assessment = {
      verdict = "unknown",
      outcome = outcome,
      confidence = confidence,
      summary = summary,
      observations = obs,
    },
    reason = {
      code = code,
      detail = detail,
    },
  }
end

local MODULE_SPEC = {
  id = "flume-master-info",
  name = "Apache Flume Master HTTP Status Observation",
  transport = "tcp",
  capabilities = { "http.get" },
  tls_policy = "any",
  dispatch = {
    default_mode = "permissive",
    allowed_modes = { "disabled", "permissive", "identity-filtered" },
  },
  identity = {
    services = {
      "flume-master",
      "http", "https", "http-alt", "https-alt",
      "ssl/http", "ssl/https", "http-proxy", "https-proxy",
      "www", "www-http",
    },
    products = {
      "apache flume",
      "flume",
      "flume-master",
      "apache flume master",
      "flume master",
      "cloudera flume",
      "jetty",
      "mort bay jetty",
      "eclipse jetty",
    },
    advisory_ports = { 35871 },
  },
  limits = {
    max_requests = 1,
    max_path_bytes = 64,
    max_read_bytes = 16384,
    max_string_bytes = 256,
    max_list_items = 24,
    max_signals = 16,
    max_findings = 1,
    max_references = 4,
    max_output_bytes = 4096,
  },
  validate_args = function(args)
    for k, _ in pairs(args) do
      if k ~= "dispatch_mode" and k ~= "skip_conflicting_product_at" then
        return false, "unsupported argument for the fixed Flume status request"
      end
    end
    return true
  end,
  observe = function(ctx)
    local res = ctx.http_get(FIXED_PATH)
    if not res.ok then
      return make_result(
        { confidence = "none", basis = "No valid HTTP response was received." },
        "unavailable", "none",
        "Single bounded HTTP GET to " .. FIXED_PATH .. " did not return a valid HTTP response.",
        {
          checked_path = FIXED_PATH,
          classification = "request_failed",
          error_code = res.error_code or "transport_error",
        },
        res.error_code or "request_failed",
        "No valid HTTP response was available."
      )
    end

    local status = res.status
    local media_type = normalized_media_type(res.header_first("content-type"))
    local auth_scheme = auth_scheme_only(res.header_first("www-authenticate"))
      or auth_scheme_only(res.header_first("proxy-authenticate"))
    local http_id = {
      service = ctx.target.tls and "https" or "http",
      confidence = "low",
      signals = { "http_status_" .. tostring(status) },
      basis = "Observed an HTTP response over the target TCP endpoint.",
    }

    local function base_obs(classification)
      local obs = {
        checked_path = FIXED_PATH,
        http_status = status,
        classification = classification,
        body_bytes = res.body_bytes,
        body_truncated = res.body_truncated == true,
      }
      if media_type then obs.content_type = media_type end
      return obs
    end

    if status == 401 or status == 407 or (status ~= 200 and auth_scheme) then
      local obs = base_obs("auth_required")
      obs.auth_wall_reason = (status == 401 or status == 407)
        and ("http_status_" .. tostring(status)) or "auth_challenge_header"
      if auth_scheme then obs.www_authenticate_scheme = auth_scheme end
      return make_result(
        http_id, "inconclusive", "none",
        "HTTP " .. tostring(status) .. " authentication challenge at " .. FIXED_PATH .. "; no credentials were sent.",
        obs, "auth_required",
        "Endpoint returned an HTTP authentication challenge without unauthenticated Flume Master status."
      )
    end

    if REDIRECT_STATUSES[status] then
      if is_login_redirect(res.header_first("location")) then
        local obs = base_obs("auth_required")
        obs.auth_wall_reason = "login_redirect"
        return make_result(
          http_id, "inconclusive", "none",
          "HTTP " .. tostring(status) .. " redirected " .. FIXED_PATH .. " to a login endpoint; redirects are not followed.",
          obs, "auth_required",
          "Endpoint redirected to a login or SSO path; redirects are not followed."
        )
      end
      return make_result(
        http_id, "inconclusive", "none",
        "HTTP " .. tostring(status) .. " redirect returned for " .. FIXED_PATH .. "; redirects are not followed.",
        base_obs("redirect"), "redirect_not_followed",
        "Endpoint returned a 3xx redirect without serving a Flume Master status page directly."
      )
    end

    if status == 403 then
      return make_result(
        http_id, "inconclusive", "none",
        "HTTP 403 access denied at " .. FIXED_PATH .. "; Flume Master status could not be inspected.",
        base_obs("access_denied"), "access_denied",
        "HTTP 403 denied access to " .. FIXED_PATH .. "."
      )
    end

    if status == 404 or status == 405 or status == 410 then
      return make_result(
        http_id, "not_matched", "high",
        "HTTP " .. tostring(status) .. " at " .. FIXED_PATH .. "; Apache Flume Master status page was not served.",
        base_obs("not_found"), "not_found",
        "HTTP " .. tostring(status) .. " did not serve " .. FIXED_PATH .. "."
      )
    end

    if status ~= 200 then
      return make_result(
        http_id, "inconclusive", "none",
        "Unexpected HTTP " .. tostring(status) .. " at " .. FIXED_PATH .. "; Flume Master presence could not be determined.",
        base_obs("unexpected_status"), "unexpected_http_status",
        "HTTP " .. tostring(status) .. " neither corroborated Flume Master nor confirmed absence."
      )
    end

    local head = res.body_slice or ""
    if #head == 0 or trim_ws(head) == "" then
      return make_result(
        http_id, "not_matched", "high",
        "HTTP 200 at " .. FIXED_PATH .. " returned an empty body.",
        base_obs("empty_response"), "empty_response",
        "Empty HTTP 200 body contained no Flume Master status markup."
      )
    end

    if is_binary_body(head) then
      return make_result(
        http_id, "not_matched", "high",
        "HTTP 200 at " .. FIXED_PATH .. " returned binary content rather than HTML.",
        base_obs("non_text_body"), "non_text_body",
        "Binary HTTP 200 response did not match HTML Flume Master status markup."
      )
    end

    if media_type ~= nil and media_type ~= "text/html" and media_type ~= "application/xhtml+xml" then
      return make_result(
        http_id, "not_matched", "high",
        "HTTP 200 at " .. FIXED_PATH .. " returned non-HTML media type " .. media_type .. ".",
        base_obs("non_html_content_type"), "non_html_content_type",
        "Non-HTML content type is ignored to avoid false-positive Flume Master parsing."
      )
    end

    local flat_lower = head:lower():gsub("[\0-\8\11\12\14-\31\127]", " ")
    flat_lower = status_markup(flat_lower)
    local titles = extract_elements(flat_lower, "title", 256, 2)
    local is_login, login_reason = detect_html_login_wall(flat_lower, titles)
    if is_login then
      local obs = base_obs("auth_required")
      obs.auth_wall_reason = login_reason
      return make_result(
        http_id, "inconclusive", "none",
        "HTTP 200 at " .. FIXED_PATH .. " presented an HTML login wall.",
        obs, "auth_required",
        "HTTP 200 response matched an HTML login wall (" .. login_reason .. ")."
      )
    end

    if auth_scheme then
      local obs = base_obs("auth_required")
      obs.auth_wall_reason = "auth_challenge_header"
      obs.www_authenticate_scheme = auth_scheme
      return make_result(
        http_id, "inconclusive", "none",
        "HTTP 200 at " .. FIXED_PATH .. " included an authentication challenge header.",
        obs, "auth_required",
        "Authentication challenge header on HTTP 200 response prevented unauthenticated corroboration."
      )
    end

    local analysis = analyze_flume_master_html(flat_lower, titles, res.body_truncated == true)

    if analysis.matched then
      local obs = base_obs("flume_master_status")
      obs.matched_signal_count = #analysis.signals
      obs.matched_signals = analysis.signals
      obs.master_menu_present = analysis.master_menu_present
      obs.master_status_section_present = analysis.master_status_section_present
      obs.master_server_id_label_present = analysis.master_server_id_label_present
      obs.version_metadata_present = analysis.version_metadata_present
      if analysis.flume_version then
        obs.flume_version = analysis.flume_version
        if analysis.version_suffix_omitted then
          obs.version_suffix_omitted = true
        end
      end

      local summary = "Corroborated Apache Flume Master status page at " .. FIXED_PATH
      if analysis.flume_version then
        summary = summary .. " (Flume " .. analysis.flume_version .. ")"
      end
      summary = summary .. ". Observation only; vulnerability verdict is unknown."

      return make_result(
        {
          service = "flume-master",
          product = "Apache Flume",
          version = analysis.flume_version,
          confidence = "high",
          signals = analysis.signals,
          basis = "Corroborated Apache Flume Master status structure on HTTP 200 at " .. FIXED_PATH .. ".",
        },
        "observed", "high", summary, obs,
        "observation_only",
        "Positive Apache Flume Master observation recorded; vulnerability verdict remains unknown."
      )
    end

    if analysis.non_master_lookalike then
      return make_result(
        http_id, "not_matched", "high",
        "HTTP 200 at " .. FIXED_PATH .. " matched a non-Master Flume or related status page rather than Flume Master.",
        base_obs("non_master_lookalike"), "non_master_lookalike",
        "HTML status page identified a non-Master component rather than Apache Flume Master."
      )
    end

    if analysis.soft_404 then
      return make_result(
        http_id, "not_matched", "high",
        "HTTP 200 at " .. FIXED_PATH .. " matched soft-404 indicators and did not corroborate Flume Master.",
        base_obs("soft_404"), "soft_404",
        "Soft-404 HTTP 200 response lacked corroborating Apache Flume Master markers."
      )
    end

    if res.body_truncated == true then
      local obs = base_obs("truncated_response")
      if #analysis.signals > 0 then obs.partial_signals = analysis.signals end
      return make_result(
        http_id, "inconclusive", "none",
        "HTTP 200 at " .. FIXED_PATH .. " was truncated at " .. tostring(ctx.limits.max_read_bytes) .. " bytes before corroboration.",
        obs, "truncated_response",
        "Bounded HTTP body slice was truncated before positive Flume Master corroboration could be completed."
      )
    end

    if analysis.explicit_master_id then
      local obs = base_obs("insufficient_corroboration")
      obs.partial_signals = analysis.signals
      return make_result(
        http_id, "inconclusive", "none",
        "HTTP 200 at " .. FIXED_PATH .. " contained a Flume Master heading without corroborating structure.",
        obs, "insufficient_corroboration",
        "Flume Master title or heading without independent Master page structure is inconclusive."
      )
    end

    return make_result(
      http_id, "not_matched", "high",
      "HTTP 200 at " .. FIXED_PATH .. " did not match Apache Flume Master status markers.",
      base_obs("not_flume_master"), "not_flume_master",
      "HTTP 200 HTML response lacked Apache Flume Master-specific identity and status structure."
    )
  end,
}

return ObservationCore.compose(MODULE_SPEC)
