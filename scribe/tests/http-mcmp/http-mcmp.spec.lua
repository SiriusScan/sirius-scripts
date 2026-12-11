-- Inventory of the self-declared Server product from one fixed HEAD /.
-- Upstream modcluster/mod_cluster at 45265ef9c1f53c71af5241f9deae19fd839263c8
-- registers MOD_CLUSTER_EXPOSED_VERSION ("mod_cluster/1.3.20.Final").

local PRODUCT = "mod_cluster"
local TOKEN = "^[!#$%%&'*+%.%^_`|~0-9A-Za-z%-]+()"
local MAX_COMMENT_DEPTH = 8
local MAX_VERSION_BYTES = 32

local function comment_byte(b)
  return b and (b == 9 or (b >= 32 and b ~= 127))
end

local function end_of_comment(value, pos)
  local depth = 1
  pos = pos + 1
  while pos <= #value do
    local b = value:byte(pos)
    if b == 40 then -- (
      depth = depth + 1
      if depth > MAX_COMMENT_DEPTH then return nil end
    elseif b == 41 then -- )
      depth = depth - 1
      if depth == 0 then return pos + 1 end
    elseif b == 92 then -- quoted-pair
      pos = pos + 1
      if not comment_byte(value:byte(pos)) then return nil end
    elseif not comment_byte(b) then
      return nil
    end
    pos = pos + 1
  end
end

local function is_supported_version(version)
  if not version or #version > MAX_VERSION_BYTES then return false end
  local numeric = version:gsub("%.Final$", "")
  return numeric:match("^[0-9][0-9.]*%.[0-9]+$") ~= nil
    and not numeric:find("..", 1, true)
end

local function parse_server(value)
  -- RFC 9110: Server = product *( RWS ( product / comment ) )
  local pos = value:match("^[ \t]*()")
  local found
  local first = true
  repeat
    if not first and value:byte(pos) == 40 then
      pos = end_of_comment(value, pos)
      if not pos then return nil, "server_malformed" end
    else
      local name_end = value:match(TOKEN, pos)
      if not name_end then return nil, "server_malformed" end
      local name = value:sub(pos, name_end - 1)
      pos = name_end
      local version
      if value:byte(pos) == 47 then -- /
        local version_end = value:match(TOKEN, pos + 1)
        if not version_end then return nil, "server_malformed" end
        version = value:sub(pos + 1, version_end - 1)
        pos = version_end
      end
      if name == PRODUCT then
        if found ~= nil then return nil, "server_ambiguous" end
        found = version or false
      end
    end
    first = false
    if pos > #value then break end
    local next_pos = value:match("^[ \t]+()", pos)
    if not next_pos then return nil, "server_malformed" end
    pos = next_pos
  until pos > #value
  if found == nil then return nil, "server_product_absent" end
  if not is_supported_version(found) then return nil, "server_version_unsupported" end
  return found, "server_version_advertised"
end

local function inspect(response)
  if not response.ok then return nil, "transport_error" end
  local status = response.status
  if status == 401 or status == 407
      or response.has_header("www-authenticate") or response.has_header("proxy-authenticate") then
    return nil, "http_auth_challenge"
  end
  if status < 200 or status >= 300 then return nil, "http_status_ineligible" end
  if response.body_truncated or response.header_truncated("server") then
    return nil, "server_truncated"
  end
  local fields = response.header_values("server")
  if #fields == 0 then return nil, "server_absent" end
  if #fields ~= 1 then return nil, "server_ambiguous" end
  return parse_server(fields[1])
end

local DETAILS = {
  transport_error = "HEAD did not return a usable HTTP response.",
  http_auth_challenge = "The HTTP response indicated an authentication challenge.",
  http_status_ineligible = "HEAD did not return a final 2xx response.",
  server_absent = "The HTTP response omitted Server.",
  server_ambiguous = "The Server field or the mod_cluster product was repeated.",
  server_malformed = "The Server field did not match the accepted product and comment syntax.",
  server_product_absent = "Server did not contain an exact mod_cluster product token.",
  server_truncated = "The response exceeded the bounded capture.",
  server_version_advertised = "Server explicitly advertised a mod_cluster version.",
  server_version_unsupported = "The mod_cluster product lacked a supported version.",
}

local function observe(ctx)
  local response = ctx.http_head("/")
  local version, code = inspect(response)
  local identity, observations
  if response.ok then
    identity = {
      service = response.tls_parameters() and "https" or "http",
      confidence = "medium",
      basis = "Received an HTTP response to HEAD.",
    }
    observations = { http_status = response.status, advertised_version = version }
  end
  return {
    identity = identity,
    assessment = {
      verdict = "unknown",
      outcome = version and "observed" or "inconclusive",
      confidence = version and "high" or "none",
      summary = DETAILS[code],
      observations = observations,
    },
    reason = { code = code, detail = DETAILS[code] },
  }
end

local MODULE_SPEC = {
  id = "http-mcmp",
  name = "HTTP mod_cluster Advertised Version Observer",
  transport = "tcp",
  capabilities = { "http.head" },
  dispatch = {
    default_mode = "permissive",
    allowed_modes = { "disabled", "permissive", "identity-filtered" },
  },
  identity = {
    services = {
      "http", "https", "http-alt", "https-alt", "http-proxy", "https-proxy",
      "ssl/http", "ssl/https", "http-mgmt", "https-mgmt", "www", "www-http",
    },
    products = { "mod_cluster", "mod-cluster", "mod cluster" },
  },
  limits = { max_requests = 1, max_path_bytes = 1 },
  validate_args = function(args)
    for key in pairs(args) do
      if key ~= "dispatch_mode" and key ~= "skip_conflicting_product_at" then
        return false, "Unsupported argument for the mod_cluster Server observation."
      end
    end
    local cutoff = args.skip_conflicting_product_at
    if cutoff ~= nil and (type(cutoff) ~= "number" or not (cutoff > 0 and cutoff <= 1)) then
      return false, "skip_conflicting_product_at must be a number greater than zero and at most one"
    end
    return true
  end,
  observe = observe,
}
