-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

local OTHER_SELECTABLE_TYPES = {
  ["2"] = true, ["4"] = true, ["5"] = true, ["6"] = true, ["7"] = true,
  ["8"] = true, ["9"] = true, T = true, g = true, I = true, h = true, s = true,
}

local function valid_host(host)
  host = host:gsub("%.$", "")
  if #host == 0 or #host > 253 or host:sub(1, 1) == "." or host:find("..", 1, true)
      or host:sub(-1) == "." then
    return false
  end
  for label in host:gmatch("[^.]+") do
    if #label > 63 or label:find("[^A-Za-z0-9%-]") or label:sub(1, 1) == "-" or label:sub(-1) == "-" then
      return false
    end
  end
  return true
end

local function menu_counts(data)
  local counts = { selectable_entry_count = 0, text_count = 0, directory_count = 0, other_entry_count = 0 }
  local position, has_parent = 1, false
  local has_menu_row, has_error = false, false
  while position <= #data do
    local ending = data:find("\r\n", position)
    if not ending then break end
    local row = data:sub(position, ending - 1)
    position = ending + 2
    if row == "." then
      if position <= #data then return nil, "invalid_menu" end
      if has_error then return nil, "menu_error" end
      if not has_menu_row then return nil, "ambiguous_menu" end
      return counts, "observed"
    end

    -- Selectors are opaque. Empty selectors are valid, including on directory rows.
    local item_type = row:sub(1, 1)
    local title, _, host, port_text, extra = row:sub(2):match("^([^\t]*)\t([^\t]*)\t([^\t]*)\t([0-9]+)(.*)$")
    if not title or row:find("[%z\1-\8\10-\31\127]") or not valid_host(host)
        or #port_text > 5 or (extra ~= "" and extra:sub(1, 1) ~= "\t") then
      return nil, "invalid_menu"
    end
    local port = tonumber(port_text)
    if port > 65535 then return nil, "invalid_menu" end

    if item_type == "3" or item_type == "i" then
      has_error = has_error or item_type == "3"
      has_menu_row = true
      has_parent = false
    elseif item_type == "+" then
      if not has_parent or port == 0 then return nil, "invalid_menu" end
    elseif item_type == "0" or item_type == "1" or OTHER_SELECTABLE_TYPES[item_type] then
      if port == 0 or not title:find("%S") then return nil, "invalid_menu" end
      has_menu_row = true
      has_parent = true
      counts.selectable_entry_count = counts.selectable_entry_count + 1
      local category = item_type == "0" and "text_count" or item_type == "1" and "directory_count"
        or "other_entry_count"
      counts[category] = counts[category] + 1
    else
      return nil, "invalid_menu"
    end
  end
  return nil, "incomplete_menu"
end

local REASONS = {
  observed = "Counted selectable entries advertised in the Gopher root menu.",
  transport_error = "The root exchange did not yield a complete TCP response.",
  response_incomplete = "The root response was incomplete or exceeded the inspection limit.",
  request_budget_exceeded = "The root exchange exceeded the request budget.",
  invalid_menu = "The response did not have a supported Gopher menu structure.",
  incomplete_menu = "The response lacked a complete Gopher menu terminator.",
  ambiguous_menu = "The response contained only the menu terminator.",
  menu_error = "The Gopher root menu contained an error row.",
}

local function observe(ctx)
  local response = ctx.gopher_root()
  local counts, reason = nil, response.error_code
  if response.ok then counts, reason = menu_counts(response.data) end
  return {
    assessment = {
      verdict = "unknown",
      outcome = counts and "observed" or "inconclusive",
      confidence = counts and "high" or "none",
      summary = REASONS[reason],
      observations = counts,
    },
    reason = { code = reason, detail = REASONS[reason] },
  }
end

local MODULE_SPEC = {
  id = "gopher-ls",
  name = "Gopher Root Menu Inventory",
  transport = "tcp",
  tls_policy = "forbidden",
  capabilities = { "tcp.exchange" },
  dispatch = {
    default_mode = "permissive",
    allowed_modes = { "disabled", "permissive", "identity-filtered" },
  },
  identity = {
    services = { "gopher" },
    products = { "Gopher", "Gophernicus", "Pygopherd", "geomyidae" },
  },
  limits = { max_requests = 1, max_read_bytes = 16384 },
  validate_args = function(args)
    for key in pairs(args) do
      if key ~= "dispatch_mode" and key ~= "skip_conflicting_product_at" then
        return false, "Unsupported argument for the Gopher root menu observation."
      end
    end
    return true
  end,
  observe = observe,
}
