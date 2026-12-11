-- Assess the selected listener using one protocol-specific pre-auth observation.
-- The policy describes one endpoint. The greeting supplies all protocol evidence.
local REFERENCE = "https://mariadb.com/docs/server/reference/clientserver-protocol/1-connecting/connection"

local function greeting(packet)
  if type(packet) ~= "string" or #packet < 5 then return nil end
  local low, mid, high, sequence, protocol = packet:byte(1, 5)
  local size = low | (mid << 8) | (high << 16)
  if size ~= #packet - 4 or size > 1024 or sequence ~= 0 or protocol ~= 10 then return nil end

  local version_end = packet:find("%z", 6)
  if not version_end then return nil end
  local version = packet:sub(6, version_end - 1)
  if #version > 128 or not version:match("^%d+%.%d+%.%d+") or version:find("[^!-~]") then return nil end

  -- Connection ID, first challenge part, filler, and Protocol 4.1 fields.
  local first = version_end + 1
  if #packet < first + 30 or packet:byte(first + 12) ~= 0 then return nil end
  local caps = string.unpack("<I2", packet, first + 13)
  local extended = string.unpack("<I2", packet, first + 18)
  local plugin_auth = (extended & 0x0008) ~= 0
  local secure_connection = (caps & 0x8000) ~= 0
  local auth_length = packet:byte(first + 20)
  if (caps & 0x0200) == 0 or packet:byte(first + 15) == 0 then return nil end
  if packet:sub(first + 21, first + 26) ~= string.rep("\0", 6) then return nil end
  -- MariaDB uses the final four reserved bytes for its extended capabilities.
  if (caps & 1) ~= 0 and packet:sub(first + 27, first + 30) ~= string.rep("\0", 4) then return nil end

  local next_field = first + 31
  if plugin_auth then
    if not secure_connection or auth_length < 9 then return nil end
  elseif auth_length ~= 0 then
    return nil
  end
  if secure_connection then
    local challenge_end = next_field + math.max(13, auth_length - 8) - 1
    if packet:byte(challenge_end) ~= 0 then return nil end
    next_field = challenge_end + 1
  end
  if plugin_auth then
    local plugin = packet:sub(next_field, -2)
    if packet:byte(-1) ~= 0 or not plugin:match("^[%w_]+$") then return nil end
  elseif next_field ~= #packet + 1 then
    return nil
  end
  return caps, size
end

local function identifier(value)
  return type(value) == "string" and #value <= 253 and value:match("^[A-Za-z0-9][A-Za-z0-9._-]*$")
end

local TDS_REFERENCE = "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/60f56408-0188-4cd5-8b90-25c6f2423868"

local function assess_tds(policy)
  local ok, reply = pcall(sirius.call, "tds.prelogin")
  if not ok or type(reply) ~= "table" or reply.observation_complete ~= true
    or reply.transport_encrypted ~= false or type(reply.major) ~= "number" or reply.major <= 0
    or type(reply.build) ~= "number" or reply.build <= 0
    or (reply.instance_validity ~= nil and reply.instance_validity ~= 0)
    or reply.fedauth_required or reply.unknown_token_count then
    return {}
  end

  -- MS-TDS 2.2.6.5.1: our standard ENCRYPT_OFF request leads to
  -- login-packet-only encryption with OFF, or no encryption with NOT_SUP.
  local code, mode = reply.encryption_code, reply.encryption_mode
  local login_encryption = code == 0 and mode == "encrypt_off"
  if not login_encryption and not (code == 2 and mode == "encrypt_not_sup") then
    return {}
  end
  return {
    findings = {{
      id = "tds-clear",
      title = "SQL Server permits an unencrypted application channel against policy",
      severity = "low",
      evidence = login_encryption
        and "The TDS PRELOGIN selected ENCRYPT_OFF, which specifies encryption for the login packet only."
        or "The TDS PRELOGIN selected ENCRYPT_NOT_SUP, which permits an unencrypted connection.",
      metadata = {
        protocol = "tds",
        transport_mode = login_encryption and "login-packet-only" or "unencrypted",
        tls_offered = login_encryption,
        negotiation_complete = true,
        transport_encrypted = false,
        policy_id = policy.policy_id,
        vantage_class = policy.vantage_class,
        policy_match = true,
        source_kind = "live-tds-prelogin",
        encryption_code = code,
        encryption_mode = mode,
        request_bytes = reply.request_bytes,
        packet_bytes = reply.packet_bytes,
        packet_count = reply.packet_count,
      },
      references = { TDS_REFERENCE },
    }},
  }
end

return {
  api_version = 1,
  action = function(target, args)
    local vantage = args.vantage_class
    if target.protocol ~= "tcp" or type(args.endpoint_ip) ~= "string"
      or args.endpoint_ip == "" or target.ip ~= args.endpoint_ip or target.port ~= args.endpoint_port
      or args.require_tls ~= true or not identifier(args.policy_id)
      or (vantage ~= "internal" and vantage ~= "external" and vantage ~= "loopback") then
      return {}
    end

    if args.database_protocol == "tds" then return assess_tds(args) end
    if target.tls or (args.database_protocol ~= nil and args.database_protocol ~= "mysql") then return {} end

    local ok, reply = pcall(sirius.call, "tcp.exchange", "", { frame = "mysql_packet" })
    if not ok or type(reply) ~= "table" or reply.truncated then return {} end
    local hex = reply.packet_hex
    if type(hex) ~= "string" or #hex > 2056 or #hex % 2 ~= 0 or hex:find("[^0-9a-f]") then return {} end
    local packet = hex:gsub("..", function(byte) return string.char(tonumber(byte, 16)) end)
    local caps, size = greeting(packet)
    if not caps then return {} end
    local offered = (caps & 0x0800) ~= 0
    local metadata = {
      protocol = "mysql", transport_mode = "mysql-greeting",
      tls_offered = offered, negotiation_complete = true,
      policy_id = args.policy_id, vantage_class = vantage, policy_match = not offered,
      source_kind = "live-mysql-greeting", capability_flags_lower = caps, greeting_payload_bytes = size,
    }
    if offered then return { data = metadata } end
    return {
      findings = {{
        id = "mysql-no-tls",
        title = "MySQL greeting lacks TLS capability",
        severity = "low",
        evidence = "The complete MySQL protocol 10 server greeting does not advertise CLIENT_SSL.",
        metadata = metadata,
        references = { REFERENCE },
      }},
    }
  end,
}
