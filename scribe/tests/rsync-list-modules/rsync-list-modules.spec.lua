-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

local function valid_greeting(line)
  local version, extension = line:match("^@RSYNCD: ([0-9]+)(.*)$")
  if not version or #version > 9 then return false end
  version = tonumber(version)
  if version < 25 then return false end
  if extension == "" then return version < 30 end
  local choices = extension:match("^%.[0-9]+(.*)$")
  if not choices then return false end
  if choices == "" then return version < 32 end
  return choices:match("^ [A-Za-z0-9_%-]+[ A-Za-z0-9_%-]*$") ~= nil
end

local function listing_row(row)
  local field = row:match("^([^\t]+)\t")
  if not field then return false end
  local name = #field == 15 and field:gsub(" +$", "") or field
  return name ~= "" and name:sub(1, 1) ~= " " and not name:find("  ", 1, true)
    and name:sub(-1) ~= " "
    and not name:find("/", 1, true) and not name:find("]", 1, true)
    and name:gsub(" ", ""):lower() ~= "global"
end

local function listing_count(data)
  local greeting_end = data:find("\n", 1, true)
  if not greeting_end or not valid_greeting((data:sub(1, greeting_end - 1):gsub("\r$", ""))) then
    return nil, "invalid_greeting"
  end
  local position = greeting_end + 1
  local count, has_text, ambiguous = 0, false, false
  while position <= #data do
    local ending = data:find("\n", position)
    if not ending then break end
    local row = data:sub(position, ending - 1):gsub("\r$", "")
    position = ending + 1
    if row == "@RSYNCD: EXIT" then
      if position <= #data then return nil, "invalid_menu" end
      if ambiguous or (has_text and count == 0) then return nil, "ambiguous_menu" end
      return count, "observed"
    elseif row:sub(1, 6) == "@ERROR" or row:sub(1, 8) == "@RSYNCD:" then
      return nil, "unexpected_control"
    elseif row:find("[%z\1-\8\10-\31\127]") then
      return nil, "invalid_menu"
    elseif row == "" then
      -- Upstream appends LF to the MOTD. If the file already ends in LF, a
      -- blank line separates the listing from any preceding MOTD rows.
      count, has_text, ambiguous = 0, false, false
    elseif listing_row(row) then
      count = count + 1
    else
      has_text = true
      ambiguous = ambiguous or count > 0 or row:find("\t", 1, true) ~= nil
    end
  end
  return nil, "incomplete_menu"
end

local REASONS = {
  observed = "Counted visible listing-shaped rows in the rsync daemon response.",
  transport_error = "The rsync exchange did not yield a complete TCP response.",
  response_incomplete = "The rsync response was incomplete or exceeded the inspection limit.",
  request_budget_exceeded = "The rsync exchange exceeded the request budget.",
  invalid_greeting = "The response lacked a supported rsync daemon greeting.",
  unexpected_control = "The rsync response contained an error or an unexpected control line.",
  invalid_menu = "The rsync response had invalid menu framing.",
  incomplete_menu = "The rsync response lacked a complete menu terminator.",
  ambiguous_menu = "The rsync response did not corroborate a listing-shaped row count.",
}

local function observe(ctx)
  local response = ctx.rsync_module_list()
  local count, reason = nil, response.error_code
  if response.ok then count, reason = listing_count(response.data) end
  return {
    assessment = {
      verdict = "unknown",
      outcome = count and "observed" or "inconclusive",
      confidence = count and "high" or "none",
      summary = REASONS[reason],
      observations = count and { listing_row_count = count } or nil,
    },
    reason = { code = reason, detail = REASONS[reason] },
  }
end

local MODULE_SPEC = {
  id = "rsync-list-modules",
  name = "Rsync Daemon Module Listing",
  transport = "tcp",
  tls_policy = "forbidden",
  capabilities = { "tcp.exchange" },
  dispatch = {
    default_mode = "permissive",
    allowed_modes = { "disabled", "permissive", "identity-filtered" },
  },
  identity = {
    services = { "rsync" },
    products = { "rsync", "rsyncd", "openrsync" },
  },
  limits = { max_requests = 1, max_read_bytes = 16384 },
  validate_args = function(args)
    for key in pairs(args) do
      if key ~= "dispatch_mode" and key ~= "skip_conflicting_product_at" then
        return false, "Unsupported argument for the rsync daemon module listing."
      end
    end
    return true
  end,
  observe = observe,
}
