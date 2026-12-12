local function is_canonical_decimal(s, max_digits)
  if #s == 0 or #s > max_digits then
    return false
  end
  if #s > 1 and s:byte(1) == 48 then -- leading '0'
    return false
  end
  return s:match("^%d+$") ~= nil
end

local function classify_ipv4_scope(o1, o2, o3)
  if o1 == 10 or (o1 == 172 and o2 >= 16 and o2 <= 31) or (o1 == 192 and o2 == 168) then
    return "rfc1918_private", true
  end
  if o1 == 127 then
    return "loopback", true
  end
  if o1 == 169 and o2 == 254 then
    return "link_local", true
  end
  if o1 == 100 and o2 >= 64 and o2 <= 127 then
    return "cgnat_shared", true
  end
  if (o1 == 192 and o2 == 0 and o3 == 2)
    or (o1 == 198 and o2 == 51 and o3 == 100)
    or (o1 == 203 and o2 == 0 and o3 == 113) then
    return "documentation", false
  end
  if o1 == 0 or o1 >= 224 then
    return "reserved", false
  end
  return "public", false
end

local function has_disallowed_value_bytes(s)
  if utf8.len(s) == nil then
    return true
  end
  for i = 1, #s do
    local b = s:byte(i)
    if b <= 32 or b >= 127 then
      return true
    end
  end
  return false
end

local function classify_bigip_value(raw_value, pair_truncated_by_header_cap)
  if pair_truncated_by_header_cap then
    return {
      status = "truncated",
      detail_code = "header_line_truncated",
    }
  end

  local val = trim_ows(raw_value)
  if val == "" then
    return {
      status = "truncated",
      detail_code = "empty_cookie_value",
    }
  end

  if val:sub(1, 1) == "\"" then
    if #val < 2 or val:sub(#val, #val) ~= "\"" then
      return {
        status = "truncated",
        detail_code = "unterminated_quoted_value",
      }
    end
    val = val:sub(2, #val - 1)
    if val == "" then
      return {
        status = "truncated",
        detail_code = "empty_cookie_value",
      }
    end
  end

  if has_disallowed_value_bytes(val) then
    return {
      status = "unrecognized",
      detail_code = "malformed_cookie_value",
    }
  end

  -- Exact K6917 IPv4 default-route-domain format: <uint32_le>.<uint16_le>.0000
  local ip_str, port_str, suffix = val:match("^(%d+)%.(%d+)%.(%d+)$")
  if ip_str and port_str and suffix then
    if suffix == "0000" then
      if not is_canonical_decimal(ip_str, 10) or not is_canonical_decimal(port_str, 5) then
        return {
          status = "unrecognized",
          detail_code = "non_canonical_integer",
        }
      end
      local ip_num = tonumber(ip_str)
      local port_num = tonumber(port_str)
      if not ip_num or ip_num < 0 or ip_num >= 0x100000000 then
        return {
          status = "unrecognized",
          detail_code = "ipv4_out_of_range",
        }
      end
      if not port_num or port_num < 0 or port_num >= 0x10000 then
        return {
          status = "unrecognized",
          detail_code = "port_out_of_range",
        }
      end
      if ip_num == 0 or port_num == 0 then
        return {
          status = "unrecognized",
          detail_code = "zero_address_or_port",
        }
      end

      local o1 = ip_num & 0xFF
      local o2 = (ip_num >> 8) & 0xFF
      local o3 = (ip_num >> 16) & 0xFF
      local scope, is_internal = classify_ipv4_scope(o1, o2, o3)
      return {
        status = "decoded",
        scope = scope,
        internal_address_disclosed = is_internal,
      }
    end

    if suffix:match("^0+$") and #suffix < 4 then
      if not is_canonical_decimal(ip_str, 10) or not is_canonical_decimal(port_str, 5) then
        return {
          status = "unrecognized",
          detail_code = "non_canonical_integer",
        }
      end
      local ip_num = tonumber(ip_str)
      local port_num = tonumber(port_str)
      if not ip_num or ip_num < 0 or ip_num >= 0x100000000 then
        return {
          status = "unrecognized",
          detail_code = "ipv4_out_of_range",
        }
      end
      if not port_num or port_num < 0 or port_num >= 0x10000 then
        return {
          status = "unrecognized",
          detail_code = "port_out_of_range",
        }
      end
      if ip_num == 0 or port_num == 0 then
        return {
          status = "unrecognized",
          detail_code = "zero_address_or_port",
        }
      end
      return {
        status = "truncated",
        detail_code = "truncated_reserved_suffix",
      }
    end

    return {
      status = "unrecognized",
      detail_code = "invalid_reserved_suffix",
    }
  end

  -- Syntactically truncated IPv4 K6917 prefixes (verify present numeric fields are in range)
  local trunc_ip, trunc_port = val:match("^(%d+)%.(%d+)%.?$")
  if trunc_ip and trunc_port then
    if not is_canonical_decimal(trunc_ip, 10) or not is_canonical_decimal(trunc_port, 5) then
      return {
        status = "unrecognized",
        detail_code = "non_canonical_integer",
      }
    end
    local ip_num = tonumber(trunc_ip)
    local port_num = tonumber(trunc_port)
    if not ip_num or ip_num < 0 or ip_num >= 0x100000000 then
      return {
        status = "unrecognized",
        detail_code = "ipv4_out_of_range",
      }
    end
    if not port_num or port_num < 0 or port_num >= 0x10000 then
      return {
        status = "unrecognized",
        detail_code = "port_out_of_range",
      }
    end
    if ip_num == 0 or port_num == 0 then
      return {
        status = "unrecognized",
        detail_code = "zero_address_or_port",
      }
    end
    return {
      status = "truncated",
      detail_code = "truncated_missing_reserved_suffix",
    }
  end

  local only_ip_dot = val:match("^(%d+)%.$")
  if only_ip_dot then
    if is_canonical_decimal(only_ip_dot, 10) then
      local ip_num = tonumber(only_ip_dot)
      if ip_num and ip_num > 0 and ip_num < 0x100000000 then
        return {
          status = "truncated",
          detail_code = "truncated_missing_port_and_reserved",
        }
      end
    end
    return {
      status = "unrecognized",
      detail_code = "ipv4_out_of_range",
    }
  end

  if val:match("^%d+$") then
    if is_canonical_decimal(val, 10) then
      local ip_num = tonumber(val)
      if ip_num and ip_num > 0 and ip_num < 0x100000000 then
        return {
          status = "truncated",
          detail_code = "truncated_ipv4_value",
        }
      end
    end
    return {
      status = "unrecognized",
      detail_code = "ipv4_out_of_range",
    }
  end

  -- Encrypted/opaque BIG-IP persistence cookies ("!...") are never decoded or retained.
  if val:sub(1, 1) == "!" then
    return {
      status = "unrecognized",
      detail_code = "encrypted_or_opaque_value",
    }
  end

  -- K6917 IPv6 or non-default route-domain variants (outside IPv4 default-RD port scope)
  if val:match("^vi" .. string.rep("%x", 32) .. "%.%d+$")
    or val:match("^rd%d+o" .. string.rep("%x", 32) .. "o%d+$") then
    return {
      status = "unrecognized",
      detail_code = "unsupported_k6917_variant",
    }
  end
  if val:match("^vi%x%x%x%x%x%x%x%x+%.?$")
    or val:match("^rd%d+o%x%x%x%x%x%x%x%x+o?$") then
    return {
      status = "truncated",
      detail_code = "truncated_k6917_variant",
    }
  end

  return {
    status = "unrecognized",
    detail_code = "unrecognized_format",
  }
end
