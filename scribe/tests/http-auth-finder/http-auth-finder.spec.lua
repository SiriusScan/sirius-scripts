-- Native Sirius-dialect bounded root password-input form and HTTP challenge observer (http-auth-finder).
--
-- Composed with scribe/authoring/observation_template.lua (ObservationCore) via
-- scribe/authoring/compose.py.
--
-- Bounded native observation for the ordinary root-page portion of
-- retained/nse/http-auth-finder.nse:
--   * Wire budget: strictly 1 ordinary, same-endpoint, credential-free HTTP
--     GET / via Scribe's host HTTP capability. Never crawls links, never guesses
--     paths, never follows redirects, never submits forms, and never sends
--     custom headers, cookies, or credentials.
--   * Root-page observation only:
--       - On HTTP 401/407, notes whether the expected WWW-Authenticate or
--         Proxy-Authenticate challenge header is present without echoing raw
--         challenge headers, realms, schemes, nonces, or tokens (use http-auth
--         for structured scheme metadata).
--       - On HTTP 200 HTML/XHTML, scans only the bounded response slice (up to
--         16 KiB) with linear-time handling of HTML comments, CDATA, raw-text
--         elements (<script>, <style>, <textarea>, <title>, <xmp>, <iframe>,
--         <noembed>, <noframes>), inert <template> blocks, and HTML5 form
--         association (nested <input type="password"> and form="<id>"). Counts
--         forms containing an actual password input.
--   * No authentication or security claims: a password input field can belong
--     to a registration, signup, or password-reset form. Never claims a form
--     authenticates users, never identifies protected locations, and always
--     returns verdict = "unknown" with zero findings.
--   * Zero raw or private field retention: emits booleans, classifications,
--     and integer counts only; never emits form actions, names, IDs, input
--     values, placeholders, redirect targets, challenge header values, raw
--     headers, or response bodies.
--   * Dispatch: protocol-only static TCP match, permissive default (eligible on
--     missing, unknown, conflicting, and nonstandard-port targets), with shared
--     "identity-filtered", "disabled", and confidence-cutoff behavior sending
--     zero connects on skip or invalid arguments.
--
-- scribe: {"match":{"protocols":["tcp"]}}

local FIXED_PATH = "/"
local MAX_TAG_BYTES = 4096
local MAX_ATTRS_PER_TAG = 64
local MAX_SCAN_TOKENS = 4096
local MAX_FORMS = 128
local MAX_PASSWORD_INPUTS = 256
local MAX_DEFERRED_FORM_REFS = 128
local MAX_FORM_ID_BYTES = 256

local REDIRECT_STATUSES = {
  [300] = true,
  [301] = true,
  [302] = true,
  [303] = true,
  [307] = true,
  [308] = true,
}

local RAW_TEXT_TAGS = {
  script = true,
  style = true,
  textarea = true,
  title = true,
  xmp = true,
  iframe = true,
  noembed = true,
  noframes = true,
}

local FORM_WANTED_ATTRS = {
  id = true,
}

local INPUT_WANTED_ATTRS = {
  type = true,
  form = true,
}

local NAMED_ENTITIES = {
  amp = "&",
  lt = "<",
  gt = ">",
  quot = "\"",
  apos = "'",
}

local HTML_MARKUP_HINTS = {
  "<!doctype",
  "<html",
  "<head",
  "<body",
  "<form",
  "<input",
  "<title",
  "<meta",
  "<div",
  "<p",
}

local function is_ascii_ws(b)
  return b == 32 or b == 9 or b == 10 or b == 13 or b == 12
end

local function trim_ascii_ws(text)
  if type(text) ~= "string" then
    return ""
  end
  local s, e = 1, #text
  while s <= e and is_ascii_ws(text:byte(s)) do
    s = s + 1
  end
  while e >= s and is_ascii_ws(text:byte(e)) do
    e = e - 1
  end
  return s > e and "" or text:sub(s, e)
end

local function add_unique(list, seen, value)
  if not seen[value] then
    seen[value] = true
    list[#list + 1] = value
  end
end

-- Portable plain substring search from 1-based index `init`.
-- Avoids Scribe's pinned golua quirk where `s:find(needle, init, true)` with
-- `init > 1` returns indices relative to `init`.
local function find_plain(s, needle, init)
  init = init or 1
  if init <= 1 then
    return s:find(needle, 1, true)
  end
  if init > #s then
    return nil
  end
  local pat = needle:gsub("([%^%$%(%)%%%.%[%]%*%+%-%?])", "%%%1")
  return s:find(pat, init)
end

local function decode_html_entities(raw)
  if type(raw) ~= "string" or not find_plain(raw, "&", 1) then
    return raw or ""
  end
  local out, pos, len, count = {}, 1, #raw, 0
  while pos <= len do
    local amp = find_plain(raw, "&", pos)
    if not amp or count >= 128 then
      out[#out + 1] = raw:sub(pos)
      break
    end
    if amp > pos then
      out[#out + 1] = raw:sub(pos, amp - 1)
    end
    local semi = find_plain(raw, ";", amp + 1)
    local repl = nil
    if semi and (semi - amp) <= 12 then
      local entity = raw:sub(amp + 1, semi - 1)
      local lowered = entity:lower()
      if NAMED_ENTITIES[lowered] then
        repl = NAMED_ENTITIES[lowered]
      elseif entity:sub(1, 2) == "#x" or entity:sub(1, 2) == "#X" then
        local hex = entity:sub(3)
        if #hex >= 1 and #hex <= 6 and hex:match("^[0-9A-Fa-f]+$") then
          local cp = tonumber(hex, 16)
          if cp and cp >= 0 and cp <= 127 then
            repl = string.char(cp)
          end
        end
      elseif entity:sub(1, 1) == "#" then
        local dec = entity:sub(2)
        if #dec >= 1 and #dec <= 7 and dec:match("^%d+$") then
          local cp = tonumber(dec, 10)
          if cp and cp >= 0 and cp <= 127 then
            repl = string.char(cp)
          end
        end
      end
    end
    if repl ~= nil then
      out[#out + 1] = repl
      pos = semi + 1
      count = count + 1
    else
      out[#out + 1] = "&"
      pos = amp + 1
    end
  end
  return table.concat(out)
end

local function parse_media_type(raw)
  if type(raw) ~= "string" or raw == "" then
    return nil
  end
  local media = trim_ascii_ws(raw:match("^([^;]+)") or ""):lower()
  if media:match("^[a-z0-9][a-z0-9%+%.%-]*/[a-z0-9][a-z0-9%+%.%-]*$") then
    return media
  end
  return nil
end

local function is_binary_body(body)
  local check_len = math.min(#body, 2048)
  if check_len == 0 then
    return false
  end
  local ctrl = 0
  for i = 1, check_len do
    local b = body:byte(i)
    if b == 0 then
      return true
    end
    if b < 32 and b ~= 9 and b ~= 10 and b ~= 13 and b ~= 12 then
      ctrl = ctrl + 1
    end
  end
  return (ctrl * 10) > check_len
end

local function has_html_markup_hint(body_lower)
  local prefix = body_lower:sub(1, 2048)
  for _, token in ipairs(HTML_MARKUP_HINTS) do
    if prefix:find(token, 1, true) then
      return true
    end
  end
  return false
end

local function has_nonempty_header_value(values)
  if type(values) ~= "table" then
    return false
  end
  for i = 1, #values do
    if type(values[i]) == "string" and trim_ascii_ws(values[i]) ~= "" then
      return true
    end
  end
  return false
end

local function find_rawtext_close(body_lower, tag_name, start_pos)
  local needle = "</" .. tag_name
  local nlen, len, pos = #needle, #body_lower, start_pos
  while pos <= len do
    local s = find_plain(body_lower, needle, pos)
    if not s then
      return nil
    end
    local after = s + nlen
    local b = after <= len and body_lower:byte(after) or nil
    if b == 62 or b == 47 or is_ascii_ws(b) then
      local gt = find_plain(body_lower, ">", after)
      return gt and (gt + 1) or nil
    end
    pos = after
  end
  return nil
end

local function parse_start_tag(body, start_pos, wanted_attrs)
  local len = #body
  local max_end = math.min(len, start_pos + MAX_TAG_BYTES)
  local pos, attr_count = start_pos, 0
  local attrs = wanted_attrs and {} or nil

  while pos <= max_end do
    while pos <= max_end and is_ascii_ws(body:byte(pos)) do
      pos = pos + 1
    end
    if pos > max_end then
      break
    end
    local b = body:byte(pos)
    if b == 62 then -- '>'
      return pos, attrs, false, false, false
    end
    if b == 47 then -- '/'
      if pos + 1 <= max_end and body:byte(pos + 1) == 62 then
        return pos + 1, attrs, true, false, false
      end
      pos = pos + 1
    else
      local name_start = pos
      while pos <= max_end do
        local nb = body:byte(pos)
        if is_ascii_ws(nb) or nb == 61 or nb == 62 or nb == 47 then
          break
        end
        pos = pos + 1
      end
      local attr_name = wanted_attrs and body:sub(name_start, pos - 1):lower() or nil
      local keep = (wanted_attrs ~= nil and attr_name ~= nil and wanted_attrs[attr_name] == true and attrs[attr_name] == nil)
      while pos <= max_end and is_ascii_ws(body:byte(pos)) do
        pos = pos + 1
      end
      local attr_val = ""
      if pos <= max_end and body:byte(pos) == 61 then -- '='
        pos = pos + 1
        while pos <= max_end and is_ascii_ws(body:byte(pos)) do
          pos = pos + 1
        end
        if pos <= max_end then
          local qb = body:byte(pos)
          if qb == 34 or qb == 39 then -- '"' or "'"
            pos = pos + 1
            local rel_q = body:sub(pos, max_end):find(string.char(qb), 1, true)
            if not rel_q then
              local has_later = (max_end < len) and (find_plain(body, string.char(qb), max_end + 1) ~= nil)
              return nil, nil, false, (not has_later), has_later
            end
            local close_q = pos + rel_q - 1
            if keep then
              attr_val = body:sub(pos, close_q - 1)
            end
            pos = close_q + 1
          else
            local val_start = pos
            while pos <= max_end do
              local vb = body:byte(pos)
              if is_ascii_ws(vb) or vb == 62 then
                break
              end
              pos = pos + 1
            end
            if keep then
              attr_val = body:sub(val_start, pos - 1)
            end
          end
        end
      end
      attr_count = attr_count + 1
      if keep and attr_count <= MAX_ATTRS_PER_TAG then
        attrs[attr_name] = attr_val
      end
      if wanted_attrs and attr_count > MAX_ATTRS_PER_TAG then
        return nil, nil, false, false, true
      end
    end
  end

  local hit_eof = (pos > len)
  return nil, nil, false, hit_eof, (not hit_eof)
end

local function scan_html_password_forms(body, body_lower, is_xhtml, body_truncated)
  local len, pos, steps = #body, 1, 0
  local parse_truncated, limit_reached = false, false
  local diagnostics, diag_seen = {}, {}

  local forms = {}
  local form_by_id = {}
  local deferred_form_refs = {}
  local current_form = nil
  local template_depth = 0
  local standalone_password_inputs = 0
  local total_password_inputs_seen = 0

  local function mark_eof()
    if body_truncated then
      parse_truncated = true
    end
  end

  while pos <= len do
    local lt = find_plain(body, "<", pos)
    if not lt then
      break
    end
    steps = steps + 1
    if steps > MAX_SCAN_TOKENS then
      limit_reached = true
      add_unique(diagnostics, diag_seen, "scan_token_limit_reached")
      break
    end

    local b2 = lt + 1 <= len and body:byte(lt + 1) or nil
    if not b2 then
      mark_eof()
      break
    end

    if b2 == 33 then -- '!' comment / CDATA / declaration
      if body:sub(lt, lt + 3) == "<!--" then
        if body:sub(lt, lt + 4) == "<!-->" then
          pos = lt + 5
        elseif body:sub(lt, lt + 5) == "<!--->" then
          pos = lt + 6
        else
          local close_s, close_e = body:find("%-%-!?>", lt + 4)
          if not close_s then
            mark_eof()
            break
          end
          pos = close_e + 1
        end
      elseif body_lower:sub(lt, lt + 8) == "<![cdata[" then
        local close_s, close_e = find_plain(body, "]]>", lt + 9)
        if not close_s then
          mark_eof()
          break
        end
        pos = close_e + 1
      else
        local gt = find_plain(body, ">", lt + 2)
        if not gt then
          mark_eof()
          break
        end
        pos = gt + 1
      end
    elseif b2 == 63 then -- '?' processing instruction
      local gt = find_plain(body, ">", lt + 2)
      if not gt then
        mark_eof()
        break
      end
      pos = gt + 1
    elseif b2 == 47 then -- '/' closing tag
      local gt = find_plain(body, ">", lt + 2)
      if not gt then
        mark_eof()
        break
      end
      if template_depth > 0 and body_lower:sub(lt, lt + 9) == "</template" then
        local after = body:byte(lt + 10)
        if after == 62 or after == 47 or is_ascii_ws(after) then template_depth = template_depth - 1 end
      elseif template_depth == 0 and body_lower:sub(lt + 2, lt + 5) == "form" then
        local after_b = (lt + 6 <= len) and body:byte(lt + 6) or nil
        if after_b == 62 or after_b == 47 or is_ascii_ws(after_b) then
          current_form = nil
        end
      end
      pos = gt + 1
    elseif (b2 >= 65 and b2 <= 90) or (b2 >= 97 and b2 <= 122) then
      local name_end = lt + 1
      while name_end <= len do
        local nb = body:byte(name_end)
        if (nb >= 65 and nb <= 90) or (nb >= 97 and nb <= 122)
          or (nb >= 48 and nb <= 57) or nb == 45 or nb == 95 or nb == 58 then
          name_end = name_end + 1
        else
          break
        end
      end
      local after_b = name_end <= len and body:byte(name_end) or nil
      if not after_b then
        mark_eof()
        break
      end
      if not (is_ascii_ws(after_b) or after_b == 62 or after_b == 47) then
        pos = lt + 1
      else
        local tag_name = body_lower:sub(lt + 1, name_end - 1)
        local wanted = nil
        if template_depth == 0 and tag_name == "form" then
          wanted = FORM_WANTED_ATTRS
        elseif template_depth == 0 and tag_name == "input" then
          wanted = INPUT_WANTED_ATTRS
        end
        local tag_end, attrs, self_closing, hit_eof, hit_tag_limit = parse_start_tag(body, name_end, wanted)

        if not tag_end then
          if hit_eof then
            mark_eof()
            break
          end
          limit_reached = true
          add_unique(diagnostics, diag_seen, "tag_parse_limit_reached")
          break
        else
          pos = tag_end + 1
          if template_depth == 0 and tag_name == "form" then
            if current_form ~= nil then
              -- Per HTML5 tree construction, nested <form> start tags inside an open <form> are ignored.
              add_unique(diagnostics, diag_seen, "nested_form_tag")
            else
              if #forms >= MAX_FORMS then
                limit_reached = true
                add_unique(diagnostics, diag_seen, "form_limit_reached")
                break
              end
              local form_idx = #forms + 1
              forms[form_idx] = { has_password = false, password_inputs = 0 }
              if attrs and attrs["id"] ~= nil and attrs["id"] ~= "" then
                local form_id = decode_html_entities(attrs["id"])
                if #form_id > MAX_FORM_ID_BYTES then
                  limit_reached = true
                  add_unique(diagnostics, diag_seen, "form_id_limit_reached")
                elseif form_id ~= "" and form_by_id[form_id] == nil then
                  form_by_id[form_id] = form_idx
                end
              end
              if not (is_xhtml and self_closing) then
                current_form = form_idx
              end
            end
          elseif template_depth == 0 and tag_name == "input" then
            if attrs and attrs["type"] ~= nil then
              local input_type = decode_html_entities(attrs["type"]):lower()
              if input_type == "password" then
                if total_password_inputs_seen >= MAX_PASSWORD_INPUTS then
                  limit_reached = true
                  add_unique(diagnostics, diag_seen, "password_input_limit_reached")
                  break
                end
                total_password_inputs_seen = total_password_inputs_seen + 1
                if attrs["form"] ~= nil then
                  local ref_id = decode_html_entities(attrs["form"])
                  if ref_id == "" then
                    standalone_password_inputs = standalone_password_inputs + 1
                  elseif #ref_id > MAX_FORM_ID_BYTES or #deferred_form_refs >= MAX_DEFERRED_FORM_REFS then
                    limit_reached = true
                    add_unique(diagnostics, diag_seen, "form_ref_limit_reached")
                    standalone_password_inputs = standalone_password_inputs + 1
                  else
                    deferred_form_refs[#deferred_form_refs + 1] = ref_id
                  end
                elseif current_form ~= nil then
                  local f = forms[current_form]
                  f.has_password = true
                  f.password_inputs = f.password_inputs + 1
                else
                  standalone_password_inputs = standalone_password_inputs + 1
                end
              end
            end
          elseif tag_name == "template" then
            if not (is_xhtml and self_closing) then template_depth = template_depth + 1 end
          elseif tag_name == "plaintext" and not is_xhtml then
            break
          elseif RAW_TEXT_TAGS[tag_name] then
            if not (is_xhtml and self_closing) then
              local next_pos = find_rawtext_close(body_lower, tag_name, pos)
              if not next_pos then
                mark_eof()
                break
              end
              pos = next_pos
            end
          end
        end
      end
    else
      pos = lt + 1
    end
  end

  for i = 1, #deferred_form_refs do
    local form_idx = form_by_id[deferred_form_refs[i]]
    if form_idx ~= nil then
      local f = forms[form_idx]
      f.has_password = true
      f.password_inputs = f.password_inputs + 1
    else
      standalone_password_inputs = standalone_password_inputs + 1
    end
  end

  local forms_total = #forms
  local forms_with_password_input = 0
  local password_inputs_in_forms = 0
  for i = 1, forms_total do
    local f = forms[i]
    if f.has_password then
      forms_with_password_input = forms_with_password_input + 1
      password_inputs_in_forms = password_inputs_in_forms + f.password_inputs
    end
  end

  return {
    counts = {
      forms_total = forms_total,
      forms_with_password_input = forms_with_password_input,
      password_inputs_in_forms = password_inputs_in_forms,
      standalone_password_inputs = standalone_password_inputs,
      password_inputs_total = password_inputs_in_forms + standalone_password_inputs,
    },
    parse_truncated = parse_truncated,
    limit_reached = limit_reached,
    diagnostics = diagnostics,
  }
end

local function observe_http_auth_finder(ctx)
  local tls = ctx.target.tls == true
  local resp = ctx.http_get(FIXED_PATH)

  if not resp.ok then
    return {
      identity = {
        confidence = "none",
        basis = "No valid HTTP response was received from fixed path '/'.",
      },
      assessment = {
        verdict = "unknown",
        outcome = "unavailable",
        confidence = "none",
        summary = "Passive HTTP GET / failed before root-page forms or challenges could be observed.",
        observations = {
          method = "GET",
          request_path = FIXED_PATH,
          tls = tls,
          requests_sent = ctx.io_stats().requests_attempted,
          credentials_sent = false,
          crawled = false,
          redirect_followed = false,
          form_submitted = false,
          classification = "unavailable",
          http_challenge_observed = false,
          challenge_scope = "none",
          challenge_header_present = false,
          password_input_forms_observed = false,
          counts_complete = false,
        },
      },
      reason = {
        code = resp.error_code or "transport_error",
        detail = "Endpoint did not return a valid HTTP response.",
      },
    }
  end

  local status = resp.status
  local raw_ct = resp.header_first("content-type")
  local media_type = parse_media_type(raw_ct)
  local media_category = "non_html"
  if media_type == nil then
    media_category = (raw_ct == nil or trim_ascii_ws(raw_ct) == "") and "missing" or "non_html"
  elseif media_type == "text/html" then
    media_category = "html"
  elseif media_type == "application/xhtml+xml" then
    media_category = "xhtml"
  end

  local body = resp.body_slice or ""
  local body_truncated = resp.body_truncated == true
  local cl_raw = resp.header_first("content-length")
  local ce_raw = resp.header_first("content-encoding")
  if (not body_truncated) and cl_raw and (not ce_raw or trim_ascii_ws(ce_raw) == "") then
    local cl_num = tonumber(trim_ascii_ws(cl_raw))
    if cl_num and cl_num > #body then
      body_truncated = true
    end
  end

  local function base_obs(classification)
    return {
      method = "GET",
      request_path = FIXED_PATH,
      tls = tls,
      requests_sent = 1,
      credentials_sent = false,
      crawled = false,
      redirect_followed = false,
      form_submitted = false,
      http_status = status,
      media_type_category = media_category,
      body_bytes = resp.body_bytes or #body,
      body_truncated = body_truncated,
      parse_truncated = false,
      counts_complete = false,
      classification = classification,
      http_challenge_observed = false,
      challenge_scope = "none",
      challenge_header_present = false,
      password_input_forms_observed = false,
    }
  end

  local function make_identity(extra_signal)
    local signals = { "http_status_" .. tostring(status) }
    if extra_signal then
      signals[#signals + 1] = extra_signal
    end
    return {
      service = tls and "https" or "http",
      confidence = "medium",
      signals = signals,
      basis = "Observed valid HTTP status " .. tostring(status) .. " over " .. (tls and "TLS" or "plaintext TCP") .. ".",
    }
  end

  local function inconclusive(cls, code, summary, detail, conf, extra_obs)
    local obs = base_obs(cls)
    if extra_obs then
      for k, v in pairs(extra_obs) do
        obs[k] = v
      end
    end
    return {
      identity = make_identity(code),
      assessment = {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = conf or "none",
        summary = summary,
        observations = obs,
      },
      reason = {
        code = code,
        detail = detail,
      },
    }
  end

  -- 1. HTTP 401/407 challenge presence (without echoing raw header values or schemes).
  if status == 401 or status == 407 then
    local scope = (status == 401) and "origin" or "proxy"
    local header_name = (status == 401) and "www-authenticate" or "proxy-authenticate"
    local header_label = (status == 401) and "WWW-Authenticate" or "Proxy-Authenticate"
    local has_hdr = resp.has_header(header_name)
    local hdr_values = has_hdr and resp.header_values(header_name) or nil
    local nonempty_hdr = has_nonempty_header_value(hdr_values)
    local hdr_truncated = has_hdr and resp.header_truncated(header_name) or false

    if nonempty_hdr then
      local obs = base_obs("http_challenge_observed")
      obs.http_challenge_observed = true
      obs.challenge_scope = scope
      obs.challenge_header_present = true
      if hdr_truncated then
        obs.diagnostics = { "challenge_header_truncated" }
      end
      return {
        identity = make_identity("http_challenge_observed"),
        assessment = {
          verdict = "unknown",
          outcome = "observed",
          confidence = hdr_truncated and "medium" or "high",
          summary = "HTTP " .. tostring(status) .. " response on GET / included a " .. header_label .. " challenge header; inventory only.",
          observations = obs,
        },
        reason = {
          code = "http_challenge_observed",
          detail = "Observed HTTP " .. tostring(status) .. " with a " .. header_label .. " header on GET /; no credentials were sent, raw challenge values are omitted (use http-auth for scheme metadata), and no vulnerability is claimed.",
        },
      }
    end

    local diag_code
    if has_hdr then
      diag_code = "empty_challenge_header"
    elseif status == 407 then
      diag_code = "missing_proxy_authenticate_header"
    else
      diag_code = "missing_www_authenticate_header"
    end
    return inconclusive(
      "http_challenge_missing_header",
      "missing_challenge_header",
      "HTTP " .. tostring(status) .. " response on GET / lacked a non-empty " .. header_label .. " challenge header.",
      "Endpoint returned HTTP " .. tostring(status) .. " without a usable " .. header_label .. " header; HTTP challenge presence is incomplete.",
      "low",
      {
        challenge_scope = scope,
        challenge_header_present = false,
        diagnostics = { diag_code },
      }
    )
  end

  -- 2. Redirects are never followed and Location values are never emitted.
  if REDIRECT_STATUSES[status] then
    return inconclusive(
      "redirect_not_followed",
      "redirect_not_followed",
      "HTTP GET / returned redirect status " .. tostring(status) .. "; redirects are not followed.",
      "Endpoint returned an HTTP redirect; redirects are never followed by this single-page root observation."
    )
  end

  -- 3. Other non-200 HTTP statuses are not inspected as root landing HTML.
  if status ~= 200 then
    return inconclusive(
      "non_200_status",
      "non_200_http_status",
      "HTTP GET / returned non-200 status " .. tostring(status) .. "; root HTML was not inspected.",
      "Only HTTP 200 HTML responses are inspected for root-page forms containing a password input."
    )
  end

  if media_category == "non_html" then
    return inconclusive(
      "non_html_content_type",
      "non_html_content_type",
      "HTTP 200 response on GET / declared a non-HTML Content-Type; no HTML document was inspected.",
      "Response Content-Type is not HTML or XHTML; root-page form observation requires an HTML document."
    )
  end

  if #body == 0 then
    return inconclusive(
      "empty_body",
      "empty_body",
      "HTTP 200 response on GET / had an empty body; no HTML document was available to inspect.",
      "Empty HTTP 200 response body provided no HTML document to inspect."
    )
  end

  if is_binary_body(body) then
    return inconclusive(
      "binary_body",
      "binary_body",
      "HTTP 200 response on GET / contained binary data rather than HTML.",
      "Response body contained binary bytes rather than parseable HTML."
    )
  end

  local body_lower = body:lower()
  if media_category == "missing" and not has_html_markup_hint(body_lower) then
    return inconclusive(
      "non_html_content_type",
      "missing_content_type_non_html",
      "HTTP 200 response on GET / omitted Content-Type and lacked HTML markup.",
      "Response omitted Content-Type and did not contain recognizable HTML markup."
    )
  end

  local parsed = scan_html_password_forms(body, body_lower, media_category == "xhtml", body_truncated)
  local c = parsed.counts
  local counts_complete = (not body_truncated) and (not parsed.parse_truncated) and (not parsed.limit_reached)
  local forms_observed = c.forms_with_password_input > 0

  local diags = parsed.diagnostics
  local diag_seen = {}
  for i = 1, #diags do
    diag_seen[diags[i]] = true
  end
  if resp.has_header("www-authenticate") or resp.has_header("proxy-authenticate") then
    add_unique(diags, diag_seen, "challenge_header_without_401_or_407")
  end

  local classification, outcome, confidence, reason_code, reason_detail, summary
  if forms_observed then
    outcome = "observed"
    classification = counts_complete and "password_input_forms_observed" or "password_input_forms_observed_truncated"
    confidence = (counts_complete and media_category ~= "missing") and "high" or "medium"
    reason_code = classification
    reason_detail = counts_complete
      and "Observed one or more HTML forms containing a password input on GET /; a password input may belong to a login, registration, or password-reset form, so authentication enforcement, protected locations, and vulnerabilities are not inferred."
      or "Observed one or more HTML forms containing a password input on GET / before bounded read or parse limits were reached; counts are lower bounds, and authentication enforcement, protected locations, and vulnerabilities are not inferred."
    summary = string.format(
      "Observed %d HTML form(s) containing a password input on GET / (%d password input(s) in forms, %d total form(s)%s); inventory only, purpose not inferred.",
      c.forms_with_password_input,
      c.password_inputs_in_forms,
      c.forms_total,
      counts_complete and "" or ", truncated"
    )
  elseif not counts_complete then
    classification = "truncated_inconclusive"
    outcome = "inconclusive"
    confidence = "none"
    reason_code = body_truncated and "response_truncated" or "parse_limit_reached"
    reason_detail = "Response body or HTML scan reached bounded limits with 0 forms containing a password input in the inspected prefix; absence across the full document could not be confirmed."
    summary = "HTTP 200 HTML response on GET / reached bounded read or parse limits before full-page form inspection could complete."
  elseif c.standalone_password_inputs > 0 then
    classification = "standalone_password_input_without_form"
    outcome = "inconclusive"
    confidence = "low"
    reason_code = "standalone_password_input_without_form"
    reason_detail = "Inspected GET / HTML response with 0 forms containing a password input, but observed standalone password input element(s) outside any form; purpose and authentication behavior are not inferred."
    summary = string.format(
      "Inspected GET / HTML response; observed 0 forms containing a password input, but %d standalone password input(s) outside a form.",
      c.standalone_password_inputs
    )
  else
    classification = "no_password_input_forms"
    outcome = "not_matched"
    confidence = (media_category == "missing") and "medium" or "high"
    reason_code = "no_password_input_forms_observed"
    reason_detail = "Completed bounded single-page HTML inspection of GET / with 0 forms containing a password input and no HTTP 401/407 challenge; other paths were not crawled."
    summary = string.format(
      "Inspected GET / HTML response; observed 0 forms containing a password input across %d form(s) and no HTTP 401/407 challenge.",
      c.forms_total
    )
  end

  local obs = base_obs(classification)
  obs.parse_truncated = parsed.parse_truncated
  obs.counts_complete = counts_complete
  obs.password_input_forms_observed = forms_observed
  obs.counts = c
  if #diags > 0 then
    obs.diagnostics = diags
  end

  return {
    identity = make_identity(classification),
    assessment = {
      verdict = "unknown",
      outcome = outcome,
      confidence = confidence,
      summary = summary,
      observations = obs,
    },
    reason = {
      code = reason_code,
      detail = reason_detail,
    },
  }
end

local MODULE_SPEC = {
  id = "http-auth-finder",
  name = "HTTP Root Password-Input Form and Challenge Observer",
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
      "https-proxy",
      "ssl/http",
      "ssl/https",
      "http-mgmt",
      "https-mgmt",
      "www",
      "www-http",
    },
    products = {},
    advisory_ports = { 80, 443, 8000, 8008, 8080, 8081, 8088, 8180, 8443, 8888, 9080, 9090 },
    require_service = true,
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
    max_output_nodes = 200,
    max_output_bytes = 8192,
    max_output_depth = 6,
  },
  validate_args = function(args)
    for k, _ in pairs(args) do
      if k ~= "dispatch_mode" and k ~= "skip_conflicting_product_at" then
        return false, "unsupported argument (fixed single GET '/', no crawling, custom paths, headers, credentials, or redirect following)"
      end
    end
    return true
  end,
  observe = observe_http_auth_finder,
}
