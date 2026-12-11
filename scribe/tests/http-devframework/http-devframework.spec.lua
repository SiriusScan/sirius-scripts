-- Native Sirius-dialect declared HTML generator metadata observer (http-devframework).
--
-- Composed with scribe/authoring/observation_template.lua (ObservationCore) via
-- scribe/authoring/compose.py.
--
-- Bounded native observation for the declared generator metadata subset of
-- retained/nse/http-devframework.nse:
--   * Wire budget: strictly 1 ordinary, endpoint-bound, unauthenticated HTTP
--     GET / via Scribe's host HTTP capability. Never crawls links, never probes
--     extra paths, never follows redirects, never sends cookies or credentials,
--     and never loads external or user-supplied Lua fingerprint files.
--   * Scope: inventories explicit HTML <head> <meta name="generator" content="...">
--     declarations against a short documented allowlist of publicly self-declared
--     software family names. Versions, arbitrary/unlisted generator strings,
--     cookies, headers, and raw response bodies are omitted.
--   * Distinctions:
--       - Distinguishes absent, unlisted, partial/malformed, conflicting,
--         truncated, and inert/non-head lookalike markup (<body>, <template>,
--         comments, CDATA, and raw-text elements).
--       - Separates self-declared HTML metadata from observed runtime identity:
--         observed identity records HTTP/HTTPS service only and never promotes
--         <meta name="generator"> into identity.product or identity.version.
--   * Inventory only: always returns verdict = "unknown" with zero findings;
--     never performs CVE or vulnerability inference.
--   * Dispatch: protocol-only static TCP match, permissive default (eligible on
--     missing, unknown, conflicting, and nonstandard-port targets), with shared
--     "identity-filtered" and "disabled" modes sending zero connects on skip.
--
-- scribe: {"match":{"protocols":["tcp"]}}

local FIXED_PATH = "/"
local MAX_TAG_BYTES = 4096
local MAX_ATTRS_PER_TAG = 64
local MAX_HEAD_META_TAGS = 256
local MAX_SCAN_TOKENS = 4096
local MAX_CONTENT_BYTES = 512

local REDIRECT_STATUSES = {
  [300] = true, [301] = true, [302] = true,
  [303] = true, [307] = true, [308] = true,
}

-- Elements permitted inside <head> (HTML5); any other start tag implicitly closes <head>.
local HEAD_ALLOWED_TAGS = {
  base = true, basefont = true, bgsound = true, link = true, meta = true,
  title = true, noscript = true, noframes = true, style = true, script = true,
  template = true,
}

-- Elements whose interior is raw text / RCDATA / fallback text rather than active HTML tags.
local RAW_TEXT_TAGS = {
  script = true, style = true, title = true, textarea = true,
  xmp = true, iframe = true, noembed = true, noframes = true, noscript = true,
}

local NAMED_ENTITIES = { amp = "&", lt = "<", gt = ">", quot = "\"", apos = "'" }
local HTML_MARKUP_HINTS = {
  "<!doctype", "<html", "<head", "<body", "<meta", "<title", "<link", "<script", "<div", "<p",
}

-- Short documented allowlist of publicly self-declared software family names
-- commonly emitted in HTML <head> <meta name="generator" content="...">.
-- Matched strictly at the start of a declaration (case-insensitive) followed by
-- end-of-string or a non-word delimiter; versions and trailing details are discarded.
local GENERATOR_ALLOWLIST = {
  { family = "wordpress",   prefixes = { "wordpress.com", "wordpress" } },
  { family = "drupal",      prefixes = { "drupal" } },
  { family = "joomla",      prefixes = { "joomla!", "joomla" } },
  { family = "mediawiki",   prefixes = { "mediawiki" } },
  { family = "typo3",       prefixes = { "typo3" } },
  { family = "ghost",       prefixes = { "ghost" } },
  { family = "moodle",      prefixes = { "moodle" } },
  { family = "magento",     prefixes = { "magento" } },
  { family = "prestashop",  prefixes = { "prestashop" } },
  { family = "shopify",     prefixes = { "shopify" } },
  { family = "wix",         prefixes = { "wix.com", "wix" } },
  { family = "squarespace", prefixes = { "squarespace" } },
  { family = "hugo",        prefixes = { "hugo" } },
  { family = "jekyll",      prefixes = { "jekyll" } },
  { family = "gatsby",      prefixes = { "gatsby" } },
  { family = "nextjs",      prefixes = { "next.js" } },
  { family = "nuxt",        prefixes = { "nuxt.js", "nuxt" } },
  { family = "astro",       prefixes = { "astro" } },
  { family = "eleventy",    prefixes = { "eleventy" } },
  { family = "docusaurus",  prefixes = { "docusaurus" } },
  { family = "mkdocs",      prefixes = { "mkdocs" } },
  { family = "sphinx",      prefixes = { "sphinx" } },
}

local function is_ascii_ws(b)
  return b == 32 or b == 9 or b == 10 or b == 13 or b == 12
end

local function is_ascii_alpha(b)
  return (b >= 65 and b <= 90) or (b >= 97 and b <= 122)
end

local function is_tag_name_byte(b)
  return is_ascii_alpha(b) or (b >= 48 and b <= 57) or b == 45 or b == 95 or b == 58
end

local function is_family_boundary(b)
  if b == nil then return true end
  return is_ascii_ws(b)
    or b == 47 or b == 45 or b == 59 or b == 44
    or b == 40 or b == 58 or b == 43 or b == 124
end

local function trim_ascii_ws(text)
  if type(text) ~= "string" then return "" end
  local s, e = 1, #text
  while s <= e and is_ascii_ws(text:byte(s)) do s = s + 1 end
  while e >= s and is_ascii_ws(text:byte(e)) do e = e - 1 end
  return s > e and "" or text:sub(s, e)
end

local function add_unique(list, seen, value)
  if not seen[value] then
    seen[value] = true
    list[#list + 1] = value
  end
end

local function find_plain(s, needle, init)
  init = init or 1
  if init <= 1 then return s:find(needle, 1, true) end
  if init > #s then return nil end
  local pat = needle:gsub("([%^%$%(%)%%%.%[%]%*%+%-%?])", "%%%1")
  return s:find(pat, init)
end

local function has_non_ws_in_range(s, start_idx, end_idx)
  for i = start_idx, end_idx do
    if not is_ascii_ws(s:byte(i)) then return true end
  end
  return false
end

local function decode_html_entities(raw)
  if type(raw) ~= "string" or not raw:find("&", 1, true) then return raw or "" end
  local out, pos, len, count = {}, 1, #raw, 0
  while pos <= len do
    local amp = raw:find("&", pos)
    if not amp or count >= 64 then
      out[#out + 1] = raw:sub(pos)
      break
    end
    if amp > pos then out[#out + 1] = raw:sub(pos, amp - 1) end
    local semi = raw:find(";", amp + 1)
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
          if cp and cp >= 0 and cp <= 127 then repl = string.char(cp) end
        end
      elseif entity:sub(1, 1) == "#" then
        local dec = entity:sub(2)
        if #dec >= 1 and #dec <= 7 and dec:match("^%d+$") then
          local cp = tonumber(dec, 10)
          if cp and cp >= 0 and cp <= 127 then repl = string.char(cp) end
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
  if type(raw) ~= "string" or raw == "" then return nil end
  local media = trim_ascii_ws(raw:match("^([^;]+)") or ""):lower()
  if media:match("^[a-z0-9][a-z0-9%+%.%-]*/[a-z0-9][a-z0-9%+%.%-]*$") then return media end
  return nil
end

local function is_binary_body(body)
  local check_len = math.min(#body, 2048)
  if check_len == 0 then return false end
  local ctrl = 0
  for i = 1, check_len do
    local b = body:byte(i)
    if b == 0 then return true end
    if b < 32 and b ~= 9 and b ~= 10 and b ~= 13 and b ~= 12 then ctrl = ctrl + 1 end
  end
  return (ctrl * 10) > check_len
end

local function has_html_markup_hint(body_lower)
  local prefix = body_lower:sub(1, 2048)
  for _, token in ipairs(HTML_MARKUP_HINTS) do
    if prefix:find(token, 1, true) then return true end
  end
  return false
end

local function match_allowlist_prefix(segment_lower)
  if segment_lower == "" then return nil end
  for _, entry in ipairs(GENERATOR_ALLOWLIST) do
    for _, pfx in ipairs(entry.prefixes) do
      local plen = #pfx
      if #segment_lower >= plen and segment_lower:sub(1, plen) == pfx then
        if is_family_boundary(segment_lower:byte(plen + 1)) then
          return entry.family
        end
      end
    end
  end
  return nil
end

-- Classify a single <meta name="generator" content="..."> value without retaining raw text.
-- Returns status ("empty" | "allowlisted" | "unlisted"), matched_families (array).
local function classify_generator_content(raw_content)
  if type(raw_content) ~= "string" then return "empty", {} end
  local clipped = #raw_content > MAX_CONTENT_BYTES and raw_content:sub(1, MAX_CONTENT_BYTES) or raw_content
  local cleaned = trim_ascii_ws(decode_html_entities(clipped))
  if cleaned == "" then return "empty", {} end

  local lower = cleaned:lower()
  local primary = match_allowlist_prefix(lower)
  if not primary then
    return "unlisted", {}
  end

  local families, seen = { primary }, { [primary] = true }
  -- Check separated secondary segments (e.g. "WordPress 6.5, Drupal 10") for explicit
  -- conflicting allowlisted declarations without misclassifying version/metadata tails.
  local sep_pos = 1
  local sep_steps = 0
  while sep_pos <= #lower and sep_steps < 16 do
    sep_steps = sep_steps + 1
    local idx = lower:find("[,;|/+]", sep_pos)
    if not idx then break end
    local tail = trim_ascii_ws(lower:sub(idx + 1))
    local extra = match_allowlist_prefix(tail)
    if extra then add_unique(families, seen, extra) end
    sep_pos = idx + 1
  end

  return "allowlisted", families
end

local function contains_generator_lookalike(seg_lower)
  local pos, len, steps = 1, #seg_lower, 0
  while pos <= len and steps < 32 do
    steps = steps + 1
    local s = find_plain(seg_lower, "<meta", pos)
    if not s then return false end
    local after = s + 5
    local b = after <= len and seg_lower:byte(after) or nil
    if b and (is_ascii_ws(b) or b == 47 or b == 62) then
      local gt = seg_lower:find(">", after)
      local tag_end = gt or math.min(len, s + 512)
      if (tag_end - s) <= 512 then
        local tag = seg_lower:sub(s, tag_end)
        if tag:find("name%s*=%s*[\"']?generator[\"']?[%s/>]")
          or tag:find("name%s*=%s*[\"']?generator[\"']?$") then
          return true
        end
      end
      pos = (gt and gt + 1) or (s + 5)
    else
      pos = s + 5
    end
  end
  return false
end

local function find_rawtext_close(body_lower, tag_name, start_pos)
  local needle = "</" .. tag_name
  local nlen, len, pos = #needle, #body_lower, start_pos
  while pos <= len do
    local s = find_plain(body_lower, needle, pos)
    if not s then return nil, nil end
    local after = s + nlen
    local b = after <= len and body_lower:byte(after) or nil
    if b == 62 or b == 47 or is_ascii_ws(b) then
      local gt = body_lower:find(">", after)
      if not gt then return nil, nil end
      return gt + 1, s
    end
    pos = after
  end
  return nil, nil
end

local function parse_start_tag(body, start_pos, capture_attrs)
  local len = #body
  local max_end = math.min(len, start_pos + MAX_TAG_BYTES)
  local pos, attr_count = start_pos, 0
  local attrs = capture_attrs and {} or nil

  while pos <= max_end do
    while pos <= max_end and is_ascii_ws(body:byte(pos)) do pos = pos + 1 end
    if pos > max_end then break end
    local b = body:byte(pos)
    if b == 62 then return pos, attrs, false, false, false end
    if b == 47 then
      if pos + 1 <= max_end and body:byte(pos + 1) == 62 then
        return pos + 1, attrs, true, false, false
      end
      pos = pos + 1
    else
      local name_start = pos
      while pos <= max_end do
        local nb = body:byte(pos)
        if is_ascii_ws(nb) or nb == 61 or nb == 62 or nb == 47 then break end
        pos = pos + 1
      end
      local attr_name = capture_attrs and body:sub(name_start, pos - 1):lower() or nil
      while pos <= max_end and is_ascii_ws(body:byte(pos)) do pos = pos + 1 end
      local attr_val = ""
      if pos <= max_end and body:byte(pos) == 61 then
        pos = pos + 1
        while pos <= max_end and is_ascii_ws(body:byte(pos)) do pos = pos + 1 end
        if pos <= max_end then
          local qb = body:byte(pos)
          if qb == 34 or qb == 39 then
            pos = pos + 1
            local close_q = body:find(string.char(qb), pos)
            if not close_q or close_q > max_end then
              local has_later = (close_q ~= nil)
              return nil, nil, false, (not has_later), has_later
            end
            if capture_attrs then attr_val = body:sub(pos, close_q - 1) end
            pos = close_q + 1
          else
            local val_start = pos
            while pos <= max_end do
              local vb = body:byte(pos)
              if is_ascii_ws(vb) or vb == 62 then break end
              pos = pos + 1
            end
            if capture_attrs then attr_val = body:sub(val_start, pos - 1) end
          end
        end
      end
      attr_count = attr_count + 1
      if capture_attrs and attr_name and attr_name ~= "" and attr_count <= MAX_ATTRS_PER_TAG then
        if attrs[attr_name] == nil then attrs[attr_name] = attr_val end
      end
      if capture_attrs and attr_count > MAX_ATTRS_PER_TAG then
        return nil, nil, false, false, true
      end
    end
  end

  local hit_eof = (pos > len)
  return nil, nil, false, hit_eof, (not hit_eof)
end

local function scan_html_head_generators(body, body_lower, is_xhtml, body_truncated)
  local len, steps = #body, 0
  local pos = (body:sub(1, 3) == "\239\187\191") and 4 or 1
  local head_state = "before_head"
  local template_depth = 0
  local head_closed = false
  local head_parse_truncated = false
  local head_limit_reached = false
  local single_tag_conflict = false
  local declared_families, family_seen = {}, {}
  local diagnostics, diag_seen = {}, {}

  local counts = {
    head_meta_tags_total = 0,
    head_generator_tags_total = 0,
    allowlisted_head_generators = 0,
    distinct_declared_families = 0,
    unlisted_head_generators = 0,
    empty_head_generators = 0,
    malformed_head_meta_tags = 0,
    body_meta_generators = 0,
    template_generator_lookalikes = 0,
    comment_generator_lookalikes = 0,
    rawtext_generator_lookalikes = 0,
    inert_or_non_head_lookalikes = 0,
  }

  local function close_head()
    head_state = "in_body"
    head_closed = true
  end

  local function mark_eof_construct()
    if not head_closed then
      head_parse_truncated = true
      add_unique(diagnostics, diag_seen, body_truncated and "head_truncated" or "head_parse_truncated")
    end
  end

  local function handle_head_meta(attrs)
    local raw_name = attrs and attrs["name"]
    if raw_name == nil then return end
    if decode_html_entities(raw_name):lower() ~= "generator" then return end

    counts.head_generator_tags_total = counts.head_generator_tags_total + 1
    local status, families = classify_generator_content(attrs["content"])
    if status == "empty" then
      counts.empty_head_generators = counts.empty_head_generators + 1
      add_unique(diagnostics, diag_seen, "empty_or_missing_content")
    elseif status == "unlisted" then
      counts.unlisted_head_generators = counts.unlisted_head_generators + 1
      add_unique(diagnostics, diag_seen, "unlisted_generator_omitted")
    else
      counts.allowlisted_head_generators = counts.allowlisted_head_generators + 1
      if #families > 1 then
        single_tag_conflict = true
        add_unique(diagnostics, diag_seen, "single_tag_conflicting_families")
      end
      for _, fam in ipairs(families) do
        add_unique(declared_families, family_seen, fam)
      end
    end
  end

  while pos <= len do
    local lt = body:find("<", pos)
    if not lt then
      if (not head_closed) and has_non_ws_in_range(body, pos, len) then
        close_head()
      end
      break
    end
    if template_depth == 0 and (not head_closed) and lt > pos and has_non_ws_in_range(body, pos, lt - 1) then
      close_head()
    end

    steps = steps + 1
    if steps > MAX_SCAN_TOKENS then
      if not head_closed then
        head_limit_reached = true
        add_unique(diagnostics, diag_seen, "scan_token_limit_reached")
      end
      break
    end

    local b2 = lt + 1 <= len and body:byte(lt + 1) or nil
    if not b2 then mark_eof_construct(); break end

    if b2 == 33 then -- '!' comment, CDATA, or declaration
      if body:sub(lt, lt + 3) == "<!--" then
        if body:sub(lt, lt + 4) == "<!-->" then
          pos = lt + 5
        elseif body:sub(lt, lt + 5) == "<!--->" then
          pos = lt + 6
        else
          local close_s, close_e = body:find("%-%-!?>", lt + 4)
          if not close_s then mark_eof_construct(); break end
          if contains_generator_lookalike(body_lower:sub(lt + 4, close_s - 1)) then
            counts.comment_generator_lookalikes = counts.comment_generator_lookalikes + 1
          end
          pos = close_e + 1
        end
      elseif body_lower:sub(lt, lt + 8) == "<![cdata[" then
        local close_s, close_e = find_plain(body, "]]>", lt + 9)
        if not close_s then mark_eof_construct(); break end
        if contains_generator_lookalike(body_lower:sub(lt + 9, close_s - 1)) then
          counts.comment_generator_lookalikes = counts.comment_generator_lookalikes + 1
        end
        pos = close_e + 1
      else
        local gt = body:find(">", lt + 2)
        if not gt then mark_eof_construct(); break end
        pos = gt + 1
      end
    elseif b2 == 63 then -- '?' processing instruction
      local gt = body:find(">", lt + 2)
      if not gt then mark_eof_construct(); break end
      pos = gt + 1
    elseif b2 == 47 then -- '/' closing tag
      local name_end = lt + 2
      while name_end <= len and is_tag_name_byte(body:byte(name_end)) do
        name_end = name_end + 1
      end
      local gt = body:find(">", name_end)
      if not gt then mark_eof_construct(); break end
      local close_name = body_lower:sub(lt + 2, name_end - 1)
      if close_name == "template" and template_depth > 0 then
        template_depth = template_depth - 1
      elseif template_depth == 0 and close_name == "head" and not head_closed then
        close_head()
      end
      pos = gt + 1
    elseif is_ascii_alpha(b2) then
      local name_end = lt + 1
      while name_end <= len and is_tag_name_byte(body:byte(name_end)) do
        name_end = name_end + 1
      end
      local after_b = name_end <= len and body:byte(name_end) or nil
      if not after_b then
        if (not head_closed) and body_lower:sub(lt + 1, name_end - 1) == "meta" then
          counts.malformed_head_meta_tags = counts.malformed_head_meta_tags + 1
        end
        mark_eof_construct()
        break
      end
      if not (is_ascii_ws(after_b) or after_b == 62 or after_b == 47) then
        if not head_closed then close_head() end
        pos = lt + 1
      else
        local tag_name = body_lower:sub(lt + 1, name_end - 1)
        if template_depth > 0 or tag_name == "html" then
          -- Template contents and the root element do not change the active head.
        elseif tag_name == "head" then
          if head_state == "before_head" then head_state = "in_head" end
        elseif HEAD_ALLOWED_TAGS[tag_name] then
          if head_state == "before_head" then head_state = "in_head" end
        elseif not head_closed then
          close_head()
        end

        local capture = (tag_name == "meta")
        local tag_end, attrs, self_closing, hit_eof, hit_tag_limit = parse_start_tag(body, name_end, capture)
        if not tag_end then
          if hit_eof then
            if capture and head_state == "in_head" then
              counts.malformed_head_meta_tags = counts.malformed_head_meta_tags + 1
            end
            mark_eof_construct()
            break
          end
          if (not head_closed) and (capture or hit_tag_limit) then
            head_limit_reached = true
            add_unique(diagnostics, diag_seen, "tag_parse_limit_reached")
            if capture then
              counts.malformed_head_meta_tags = counts.malformed_head_meta_tags + 1
            end
          end
          local fallback_gt = body:find(">", name_end)
          if not fallback_gt then mark_eof_construct(); break end
          pos = fallback_gt + 1
        else
          pos = tag_end + 1
          if tag_name == "meta" then
            if template_depth > 0 then
              if attrs and decode_html_entities(attrs["name"] or ""):lower() == "generator" then
                counts.template_generator_lookalikes = counts.template_generator_lookalikes + 1
              end
            elseif head_state == "in_head" then
              counts.head_meta_tags_total = counts.head_meta_tags_total + 1
              if counts.head_meta_tags_total > MAX_HEAD_META_TAGS then
                counts.head_meta_tags_total = MAX_HEAD_META_TAGS
                head_limit_reached = true
                add_unique(diagnostics, diag_seen, "head_meta_limit_reached")
                break
              end
              handle_head_meta(attrs)
            elseif attrs and attrs["name"] ~= nil
              and decode_html_entities(attrs["name"]):lower() == "generator" then
              counts.body_meta_generators = counts.body_meta_generators + 1
            end
          elseif tag_name == "template" then
            if not (is_xhtml and self_closing) then template_depth = template_depth + 1 end
          elseif RAW_TEXT_TAGS[tag_name] then
            if not (is_xhtml and self_closing) then
              local next_pos, close_start = find_rawtext_close(body_lower, tag_name, pos)
              if not next_pos then mark_eof_construct(); break end
              if contains_generator_lookalike(body_lower:sub(pos, close_start - 1)) then
                counts.rawtext_generator_lookalikes = counts.rawtext_generator_lookalikes + 1
              end
              pos = next_pos
            end
          end
        end
      end
    else
      if not head_closed then close_head() end
      pos = lt + 1
    end
  end

  table.sort(declared_families)
  counts.distinct_declared_families = #declared_families
  counts.inert_or_non_head_lookalikes = counts.body_meta_generators
    + counts.template_generator_lookalikes
    + counts.comment_generator_lookalikes
    + counts.rawtext_generator_lookalikes

  local head_complete = head_closed
    or ((not body_truncated) and (not head_parse_truncated) and (not head_limit_reached))

  return {
    declared_families = declared_families,
    counts = counts,
    head_closed = head_closed,
    head_complete = head_complete,
    head_parse_truncated = head_parse_truncated,
    head_limit_reached = head_limit_reached,
    single_tag_conflict = single_tag_conflict,
    diagnostics = diagnostics,
  }
end

local function observe_http_devframework(ctx)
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
        summary = "Passive HTTP GET / failed before HTML generator metadata could be observed.",
        observations = {
          method = "GET",
          request_path = FIXED_PATH,
          tls = tls,
          requests_sent = ctx.io_stats().requests_attempted,
          credentials_sent = false,
          crawled = false,
          redirect_followed = false,
          evidence_kind = "self_declared_html_head_meta_generator",
          authoritative_runtime_identity = false,
          head_complete = false,
          classification = "unavailable",
          declared_generator_observed = false,
          conflict_detected = false,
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
    if cl_num and cl_num > #body then body_truncated = true end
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
      evidence_kind = "self_declared_html_head_meta_generator",
      authoritative_runtime_identity = false,
      http_status = status,
      media_type_category = media_category,
      body_bytes = resp.body_bytes or #body,
      body_truncated = body_truncated,
      head_complete = false,
      classification = classification,
      declared_generator_observed = false,
      conflict_detected = false,
    }
  end

  -- Observed runtime identity records HTTP/HTTPS protocol service only; HTML
  -- meta generator tags are self-declared document metadata, never proof of runtime product.
  local function make_identity(extra_signal)
    local signals = { "http_status_" .. tostring(status) }
    if extra_signal then signals[#signals + 1] = extra_signal end
    return {
      service = tls and "https" or "http",
      confidence = "medium",
      signals = signals,
      basis = "Observed valid HTTP status " .. tostring(status) .. " over "
        .. (tls and "TLS" or "plaintext TCP")
        .. "; HTML meta generator declarations are self-declared document metadata and do not prove runtime identity.",
    }
  end

  local function inconclusive(cls, code, summary, detail)
    return {
      identity = make_identity(code),
      assessment = {
        verdict = "unknown",
        outcome = "inconclusive",
        confidence = "none",
        summary = summary,
        observations = base_obs(cls),
      },
      reason = { code = code, detail = detail },
    }
  end

  if REDIRECT_STATUSES[status] then
    return inconclusive(
      "redirect_not_followed", "redirect_not_followed",
      "HTTP GET / returned redirect status " .. tostring(status) .. "; redirects are not followed.",
      "Endpoint returned an HTTP redirect; redirects are never followed by this single-page observation."
    )
  end
  if status == 401 or status == 407 then
    return inconclusive(
      "auth_required", "auth_required",
      "HTTP GET / returned authentication challenge " .. tostring(status) .. "; credentials are never sent.",
      "Endpoint required authentication; unauthenticated single-page inspection could not read HTML head metadata."
    )
  end
  if status ~= 200 then
    return inconclusive(
      "non_200_status", "non_200_http_status",
      "HTTP GET / returned non-200 status " .. tostring(status) .. "; HTML head generator metadata was not inspected.",
      "Only HTTP 200 HTML responses are inspected for landing-page generator metadata."
    )
  end
  if media_category == "non_html" then
    return inconclusive(
      "non_html_content_type", "non_html_content_type",
      "HTTP 200 response on GET / declared a non-HTML Content-Type; no HTML head was inspected.",
      "Response Content-Type is not HTML or XHTML; generator metadata observation requires an HTML document."
    )
  end
  if #body == 0 then
    return inconclusive(
      "empty_body", "empty_body",
      "HTTP 200 response on GET / had an empty body; no HTML head was available to inspect.",
      "Empty HTTP 200 response body provided no HTML document to inspect."
    )
  end
  if is_binary_body(body) then
    return inconclusive(
      "binary_body", "binary_body",
      "HTTP 200 response on GET / contained binary data rather than HTML.",
      "Response body contained binary bytes rather than parseable HTML."
    )
  end

  local body_lower = body:lower()
  if media_category == "missing" and not has_html_markup_hint(body_lower) then
    return inconclusive(
      "non_html_content_type", "missing_content_type_non_html",
      "HTTP 200 response on GET / omitted Content-Type and lacked HTML markup.",
      "Response omitted Content-Type and did not contain recognizable HTML markup."
    )
  end

  local parsed = scan_html_head_generators(body, body_lower, media_category == "xhtml", body_truncated)
  local c = parsed.counts
  local families = parsed.declared_families
  local family_count = #families
  local has_conflict = (family_count > 1)
    or (family_count == 1 and c.unlisted_head_generators > 0)
    or parsed.single_tag_conflict
  local has_partial_meta = (c.empty_head_generators > 0) or (c.malformed_head_meta_tags > 0)

  local classification, outcome, confidence, reason_code, reason_detail, summary
  local declared_observed = (family_count > 0)

  if has_conflict then
    classification = "conflicting_declared_generators"
    outcome = "inconclusive"
    confidence = "low"
    reason_code = "conflicting_declared_generators"
    reason_detail = "HTML <head> contained conflicting meta name=generator declarations; self-declared metadata does not establish a single family or runtime identity."
    summary = string.format(
      "Observed conflicting HTML <head> meta generator declarations on GET / (%d allowlisted family name(s), %d unlisted declaration(s)); self-declared metadata only.",
      family_count, c.unlisted_head_generators
    )
  elseif family_count == 1 then
    outcome = "observed"
    if parsed.head_complete and not has_partial_meta then
      classification = "declared_generator_observed"
      confidence = (media_category == "missing") and "medium" or "high"
      reason_code = "declared_generator_observed"
      reason_detail = "Observed an explicit allowlisted HTML <head> meta name=generator declaration on GET /; self-declared document metadata only, versions omitted, and runtime identity is not proven."
      summary = "Observed self-declared HTML <head> generator family '" .. families[1] .. "' on GET / (versions omitted; not authoritative runtime identity)."
    else
      classification = "declared_generator_observed_partial"
      confidence = "medium"
      reason_code = "declared_generator_observed_partial"
      reason_detail = "Observed an allowlisted HTML <head> meta name=generator declaration before head inspection completed cleanly or alongside malformed/empty generator markup; self-declared metadata only."
      summary = "Observed self-declared HTML <head> generator family '" .. families[1] .. "' on GET / with partial or truncated <head> markup (not authoritative runtime identity)."
    end
  elseif has_partial_meta then
    classification = "partial_or_malformed_generator"
    outcome = "inconclusive"
    confidence = "none"
    reason_code = "partial_or_malformed_generator"
    reason_detail = "HTML <head> contained empty, missing-content, or malformed/truncated meta generator markup with no valid allowlisted declaration."
    summary = "Inspected GET / HTML <head>; found partial or malformed meta generator markup without a valid allowlisted family declaration."
  elseif not parsed.head_complete then
    outcome = "inconclusive"
    confidence = "none"
    if body_truncated or parsed.head_limit_reached then
      classification = "truncated_head_inconclusive"
      reason_code = "head_truncated"
      reason_detail = "HTML <head> reached bounded read or scan limits with 0 allowlisted generator declarations in the inspected prefix; absence could not be confirmed."
      summary = "HTTP 200 HTML response on GET / reached bounded read or scan limits before <head> finished."
    else
      classification = "malformed_head_inconclusive"
      reason_code = "malformed_head_markup"
      reason_detail = "HTML <head> ended inside an unclosed tag, comment, template, or raw-text construct with 0 allowlisted generator declarations; absence could not be confirmed."
      summary = "HTTP 200 HTML response on GET / contained unclosed markup in <head> before generator inspection could complete."
    end
  elseif c.unlisted_head_generators > 0 then
    classification = "unlisted_declared_generator"
    outcome = "not_matched"
    confidence = (media_category == "missing") and "medium" or "high"
    reason_code = "unlisted_declared_generator"
    reason_detail = "Completed HTML <head> inspection on GET /; found non-empty meta name=generator declaration(s) outside the documented allowlist (arbitrary names and versions omitted)."
    summary = string.format(
      "Inspected GET / HTML <head>; observed %d unlisted meta generator declaration(s) outside the allowlist (raw values omitted).",
      c.unlisted_head_generators
    )
  elseif c.inert_or_non_head_lookalikes > 0 then
    classification = "inert_or_non_head_generator_only"
    outcome = "not_matched"
    confidence = (media_category == "missing") and "medium" or "high"
    reason_code = "inert_or_non_head_generator_only"
    reason_detail = "Completed HTML <head> inspection on GET / with 0 active <head> meta name=generator declarations; only inert or non-head lookalike markup was observed."
    summary = string.format(
      "Inspected GET / HTML <head>; observed 0 active <head> generator declarations (%d inert or non-head lookalike(s) ignored).",
      c.inert_or_non_head_lookalikes
    )
  else
    classification = "no_declared_generator"
    outcome = "not_matched"
    confidence = (media_category == "missing") and "medium" or "high"
    reason_code = "no_declared_generator"
    reason_detail = "Completed HTML <head> inspection on GET / with 0 active <head> meta name=generator declarations and 0 inert or non-head lookalikes."
    summary = "Inspected GET / HTML <head>; observed 0 declared meta generator tags."
  end

  local obs = base_obs(classification)
  obs.head_complete = parsed.head_complete
  obs.declared_generator_observed = declared_observed
  obs.conflict_detected = has_conflict
  if family_count > 0 then obs.declared_families = families end
  obs.counts = c
  if #parsed.diagnostics > 0 then obs.diagnostics = parsed.diagnostics end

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
  id = "http-devframework",
  name = "HTTP Declared Generator Metadata Observer",
  transport = "tcp",
  capabilities = { "http.get" },
  tls_policy = "any",
  dispatch = {
    default_mode = "permissive",
    allowed_modes = { "disabled", "permissive", "identity-filtered" },
  },
  identity = {
    services = {
      "http", "https", "http-alt", "https-alt",
      "http-proxy", "https-proxy", "ssl/http", "ssl/https",
      "http-mgmt", "https-mgmt", "www", "www-http",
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
        return false, "unsupported argument (fixed single GET '/', allowlisted head meta generator only; no rapid/crawler/fingerprintfile/path/header/cookie options)"
      end
    end
    return true
  end,
  observe = observe_http_devframework,
}
