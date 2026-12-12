-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

-- Opt-in JDWP debugger-attach observation. One TCP session sends the JDWP
-- handshake and one VirtualMachine.Version command (command set 1, command 1).
-- It sends no other JDWP command and returns verdict "unknown" with no findings.

local HANDSHAKE = "JDWP-Handshake"
local HANDSHAKE_HEX = "4a4457502d48616e647368616b65"
-- length 11, id 1, flags 0, command set 1, command 1
local VERSION_HEX = "0000000b00000001000101"
local MAX_REPLY = 16384

local reasons = {
  invalid_args = "The JDWP observation accepts no arguments.",
  tls_forbidden = "The JDWP observation requires a cleartext endpoint.",
  endpoint_mismatch = "The target is not a TCP endpoint.",
  transport_error = "The JDWP handshake and Version exchange could not run.",
  not_jdwp = "The endpoint did not return a JDWP handshake and Version reply.",
  response_incomplete = "The JDWP Version reply was incomplete.",
  invalid_response = "The JDWP Version reply was malformed.",
  observed = "Observed a JDWP debugger endpoint and its Version reply.",
  error_reply = "Observed a JDWP debugger endpoint that returned a Version error.",
}

local function assessment(code, observations)
  local observed = observations ~= nil
  return {
    verdict = "unknown",
    data = {
      schema_version = 1,
      assessment = {
        verdict = "unknown",
        outcome = observed and "observed" or "inconclusive",
        confidence = observed and "high" or "none",
        summary = reasons[code],
        observations = observations,
      },
      reason = { status = "unknown", code = code, detail = reasons[code] },
    },
  }
end

local function decode_hex(h)
  if type(h) ~= "string" or #h % 2 ~= 0 or not h:match("^%x*$") then
    return nil
  end
  return (h:gsub("%x%x", function(pair) return string.char(tonumber(pair, 16)) end))
end

-- Reads a JDWP string (u32 length plus bytes) bounded by last.
local function read_string(buf, pos, last)
  if pos + 3 > last then return nil end
  local len = string.unpack(">I4", buf, pos)
  pos = pos + 4
  if len > last - pos + 1 then return nil end
  return buf:sub(pos, pos + len - 1), pos + len
end

local function read_i4(buf, pos, last)
  if pos + 3 > last then return nil end
  return string.unpack(">i4", buf, pos)
end

-- Replaces control characters and truncates to max_chars code points.
local function clean_text(s, max_chars)
  s = s:gsub("[%z\1-\31\127]", " "):gsub("  +", " "):match("^%s*(.-)%s*$")
  if utf8.len(s) > max_chars then
    s = s:sub(1, utf8.offset(s, max_chars + 1) - 1)
  end
  return s
end

local function action(target, args)
  if args ~= nil and (type(args) ~= "table" or next(args) ~= nil) then return assessment("invalid_args") end
  if target.tls == true then return assessment("tls_forbidden") end
  if target.protocol ~= "tcp" then return assessment("endpoint_mismatch") end

  local ok, res = pcall(sirius.call, "tcp.exchange",
    { { HANDSHAKE_HEX, 14 }, { VERSION_HEX } }, { encoding = "hex" })
  if not ok then return assessment("transport_error") end
  if type(res) ~= "table" or type(res.replies) ~= "table"
    or type(res.replies[1]) ~= "table" or type(res.replies[2]) ~= "table" then
    return assessment("invalid_response")
  end
  local reply1 = decode_hex(res.replies[1].data_hex)
  local reply2 = decode_hex(res.replies[2].data_hex)
  if not reply1 or not reply2 then return assessment("invalid_response") end
  if #reply1 ~= 14 or reply1 ~= HANDSHAKE then return assessment("not_jdwp") end

  if #reply2 > MAX_REPLY then return assessment("invalid_response") end
  if #reply2 < 11 then return assessment("response_incomplete") end
  local pkt_len, pkt_id, flags, err_code = string.unpack(">I4 I4 B I2", reply2)
  if pkt_id ~= 1 or flags ~= 0x80 then return assessment("not_jdwp") end
  if pkt_len < 11 or pkt_len > MAX_REPLY then return assessment("invalid_response") end
  if #reply2 < pkt_len then return assessment("response_incomplete") end
  if #reply2 > pkt_len then return assessment("invalid_response") end

  if err_code ~= 0 then
    if pkt_len ~= 11 then return assessment("invalid_response") end
    return assessment("error_reply", {
      jdwp_detected = true,
      handshake_echoed = true,
      version_reply = false,
      error_code = err_code,
    })
  end

  local last = pkt_len
  local description, major, minor, vm_version, vm_name
  local pos = 12
  description, pos = read_string(reply2, pos, last)
  if not description then return assessment("invalid_response") end
  major, pos = read_i4(reply2, pos, last)
  if not major then return assessment("invalid_response") end
  minor, pos = read_i4(reply2, pos, last)
  if not minor then return assessment("invalid_response") end
  vm_version, pos = read_string(reply2, pos, last)
  if not vm_version then return assessment("invalid_response") end
  vm_name, pos = read_string(reply2, pos, last)
  if not vm_name or pos ~= pkt_len + 1 then return assessment("invalid_response") end

  if not utf8.len(description) or not utf8.len(vm_version) or not utf8.len(vm_name) then
    return assessment("invalid_response")
  end
  if major < 0 or major > 1000 or minor < 0 or minor > 1000 then
    return assessment("invalid_response")
  end

  local observations = {
    jdwp_detected = true,
    handshake_echoed = true,
    version_reply = true,
    jdwp_major = major,
    jdwp_minor = minor,
  }
  local desc_line = clean_text(description:match("^[^\n]*"), 256)
  if desc_line ~= "" then observations.description_line = desc_line end
  if #vm_version <= 64 and vm_version:match("^[0-9A-Za-z._+-]+$") then
    observations.vm_version = vm_version
  end
  local name = clean_text(vm_name, 128)
  if name ~= "" then observations.vm_name = name end
  return assessment("observed", observations)
end

return { api_version = 1, action = action }
