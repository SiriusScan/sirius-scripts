-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"protocols":["tcp"]}

local allowed_args = {
  endpoint_ip = true,
  endpoint_port = true,
  policy_id = true,
  vantage_class = true,
  boundary_policy = true,
  check = true,
  enforce_policy = true,
  path = true,
}

local valid_checks = {
  kubelet_metrics = true,
  k8s_workloads = true,
  docker_inventory = true,
  etcd_members = true,
  etcd_no_peer_tls = true,
  etcd_all = true,
  prometheus_targets = true,
  consul_catalog = true,
  rabbitmq_overview = true,
  spring_env = true,
  spring_mappings = true,
  spring_threads = true,
  spring_all = true,
  hadoop_nodes = true,
  hbase_master = true,
}

local valid_vantages = {
  internal = true,
  external = true,
  loopback = true,
}

local MAX_JSON_BYTES = 262144
local MAX_JSON_DEPTH = 20
local MAX_JSON_VALUES = 8000
local JSON_NULL = {}

local function find_plain(s, needle, init)
  init = init or 1
  if init <= 1 then return s:find(needle, 1, true) end
  if init > #s then return nil end
  local a, b = s:sub(init):find(needle, 1, true)
  if not a then return nil end
  return init + a - 1, init + b - 1
end

local function trim(s)
  if type(s) ~= "string" then return "" end
  return s:match("^%s*(.-)%s*$") or ""
end

local function valid_identifier(value)
  return type(value) == "string"
    and #value >= 1
    and #value <= 253
    and value:match("^[A-Za-z0-9][A-Za-z0-9._-]*$") ~= nil
end

local function valid_path(value)
  if type(value) ~= "string" or #value == 0 or #value > 256 then
    return false
  end
  if value:sub(1, 1) ~= "/" or value:sub(1, 2) == "//" then
    return false
  end
  if value:find("[?#\\]") then
    return false
  end
  for i = 1, #value do
    local b = value:byte(i)
    if b <= 32 or b >= 127 then
      return false
    end
  end
  return true
end

local function header_first(headers, name)
  if type(headers) ~= "table" then return nil end
  local values = headers[name]
  if type(values) ~= "table" or type(values[1]) ~= "string" then
    return nil
  end
  return values[1]
end

local function media_type(headers)
  local raw = header_first(headers, "content-type")
  if not raw then return nil end
  local semi = find_plain(raw, ";", 1)
  if semi then
    raw = raw:sub(1, semi - 1)
  end
  return trim(raw):lower()
end

-- Bounded RFC 8259 JSON parser tracking array identity separately so empty []
-- and {} remain distinguishable without mutating parsed tables.
local function parse_json(src)
  if type(src) ~= "string" or #src == 0 or #src > MAX_JSON_BYTES then
    return nil, nil, "invalid size"
  end

  local len = #src
  local pos = 1
  local value_count = 0
  local arrays = {}

  local function skip_ws()
    while pos <= len do
      local b = src:byte(pos)
      if b == 32 or b == 9 or b == 10 or b == 13 then
        pos = pos + 1
      else
        break
      end
    end
  end

  local function utf8_encode(cp)
    if cp <= 0x7F then
      return string.char(cp)
    elseif cp <= 0x7FF then
      return string.char(0xC0 + math.floor(cp / 64), 0x80 + (cp % 64))
    elseif cp <= 0xFFFF then
      return string.char(
        0xE0 + math.floor(cp / 4096),
        0x80 + (math.floor(cp / 64) % 64),
        0x80 + (cp % 64)
      )
    elseif cp <= 0x10FFFF then
      return string.char(
        0xF0 + math.floor(cp / 262144),
        0x80 + (math.floor(cp / 4096) % 64),
        0x80 + (math.floor(cp / 64) % 64),
        0x80 + (cp % 64)
      )
    end
    return nil
  end

  local function parse_hex4()
    if pos + 3 > len then return nil end
    local hex = src:sub(pos, pos + 3)
    if not hex:match("^[0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F]$") then
      return nil
    end
    pos = pos + 4
    return tonumber(hex, 16)
  end

  local function parse_string()
    if src:byte(pos) ~= 34 then return nil, "expected string" end
    pos = pos + 1
    local parts = {}
    local start = pos
    while pos <= len do
      local b = src:byte(pos)
      if b == 34 then
        if pos > start then
          parts[#parts + 1] = src:sub(start, pos - 1)
        end
        pos = pos + 1
        return table.concat(parts)
      elseif b == 92 then
        if pos > start then
          parts[#parts + 1] = src:sub(start, pos - 1)
        end
        pos = pos + 1
        if pos > len then return nil, "unterminated escape" end
        local esc = src:byte(pos)
        pos = pos + 1
        if esc == 34 then parts[#parts + 1] = "\""
        elseif esc == 92 then parts[#parts + 1] = "\\"
        elseif esc == 47 then parts[#parts + 1] = "/"
        elseif esc == 98 then parts[#parts + 1] = "\b"
        elseif esc == 102 then parts[#parts + 1] = "\f"
        elseif esc == 110 then parts[#parts + 1] = "\n"
        elseif esc == 114 then parts[#parts + 1] = "\r"
        elseif esc == 116 then parts[#parts + 1] = "\t"
        elseif esc == 117 then
          local cp = parse_hex4()
          if not cp then return nil, "invalid unicode escape" end
          if cp >= 0xD800 and cp <= 0xDBFF then
            if src:sub(pos, pos + 1) == "\\u" then
              pos = pos + 2
              local low = parse_hex4()
              if not low or low < 0xDC00 or low > 0xDFFF then
                return nil, "invalid surrogate pair"
              end
              cp = 0x10000 + ((cp - 0xD800) * 1024) + (low - 0xDC00)
            else
              return nil, "unpaired high surrogate"
            end
          elseif cp >= 0xDC00 and cp <= 0xDFFF then
            return nil, "unpaired low surrogate"
          end
          local encoded = utf8_encode(cp)
          if not encoded then return nil, "invalid codepoint" end
          parts[#parts + 1] = encoded
        else
          return nil, "invalid escape"
        end
        start = pos
      elseif b < 32 then
        return nil, "unescaped control character"
      else
        pos = pos + 1
      end
    end
    return nil, "unterminated string"
  end

  local parse_value

  local function parse_number()
    local slice = src:sub(pos, pos + 127)
    local int_part = slice:match("^-?%d+")
    if not int_part then return nil, "invalid number" end
    if int_part:match("^-?0%d") then
      return nil, "leading zero in number"
    end
    local end_rel = #int_part
    if slice:byte(end_rel + 1) == 46 then
      local frac = slice:sub(end_rel + 1):match("^%.%d+")
      if not frac then return nil, "invalid fraction" end
      end_rel = end_rel + #frac
    end
    local exp_ch = slice:byte(end_rel + 1)
    if exp_ch == 101 or exp_ch == 69 then
      local exp = slice:sub(end_rel + 1):match("^[eE][%+%-]?%d+")
      if not exp then return nil, "invalid exponent" end
      end_rel = end_rel + #exp
    end
    local num = tonumber(slice:sub(1, end_rel))
    if not num then return nil, "number out of range" end
    pos = pos + end_rel
    return num
  end

  local function parse_array(depth)
    pos = pos + 1
    local arr = {}
    arrays[arr] = true
    skip_ws()
    if pos <= len and src:byte(pos) == 93 then
      pos = pos + 1
      return arr
    end
    while true do
      local item, err = parse_value(depth + 1)
      if err then return nil, err end
      arr[#arr + 1] = item
      skip_ws()
      if pos > len then return nil, "unterminated array" end
      local b = src:byte(pos)
      if b == 93 then
        pos = pos + 1
        return arr
      elseif b == 44 then
        pos = pos + 1
      else
        return nil, "expected comma or closing bracket"
      end
    end
  end

  local function parse_object(depth)
    pos = pos + 1
    local obj = {}
    skip_ws()
    if pos <= len and src:byte(pos) == 125 then
      pos = pos + 1
      return obj
    end
    while true do
      skip_ws()
      if pos > len or src:byte(pos) ~= 34 then
        return nil, "expected object key"
      end
      local key, kerr = parse_string()
      if kerr then return nil, kerr end
      value_count = value_count + 1
      if value_count > MAX_JSON_VALUES then
        return nil, "too many JSON values"
      end
      skip_ws()
      if pos > len or src:byte(pos) ~= 58 then
        return nil, "expected colon"
      end
      pos = pos + 1
      local val, verr = parse_value(depth + 1)
      if verr then return nil, verr end
      obj[key] = val
      skip_ws()
      if pos > len then return nil, "unterminated object" end
      local b = src:byte(pos)
      if b == 125 then
        pos = pos + 1
        return obj
      elseif b == 44 then
        pos = pos + 1
      else
        return nil, "expected comma or closing brace"
      end
    end
  end

  parse_value = function(depth)
    if depth > MAX_JSON_DEPTH then
      return nil, "nesting too deep"
    end
    value_count = value_count + 1
    if value_count > MAX_JSON_VALUES then
      return nil, "too many JSON values"
    end
    skip_ws()
    if pos > len then return nil, "unexpected EOF" end
    local b = src:byte(pos)
    if b == 34 then
      return parse_string()
    elseif b == 123 then
      return parse_object(depth)
    elseif b == 91 then
      return parse_array(depth)
    elseif b == 116 and src:sub(pos, pos + 3) == "true" then
      pos = pos + 4
      return true
    elseif b == 102 and src:sub(pos, pos + 4) == "false" then
      pos = pos + 5
      return false
    elseif b == 110 and src:sub(pos, pos + 3) == "null" then
      pos = pos + 4
      return JSON_NULL
    elseif b == 45 or (b >= 48 and b <= 57) then
      return parse_number()
    end
    return nil, "unexpected token"
  end

  local root, err = parse_value(1)
  if err then return nil, nil, err end
  skip_ws()
  if pos <= len then
    return nil, nil, "trailing characters"
  end
  return root, arrays, nil
end

local function is_array(v, arrays)
  return type(v) == "table" and arrays[v] == true
end

local function is_object(v, arrays)
  return type(v) == "table" and v ~= JSON_NULL and arrays[v] ~= true
end

local function build_finding(args, id, title, severity, evidence, ref, product, resource_class, item_count, extra_meta)
  local metadata = {
    product = product,
    resource_class = resource_class,
    schema_match = true,
    authenticated = false,
    item_count = item_count,
    boundary_policy = args.boundary_policy,
    policy_id = args.policy_id,
    vantage_class = args.vantage_class,
    policy_match = true,
  }
  if extra_meta then
    for k, v in pairs(extra_meta) do
      metadata[k] = v
    end
  end
  return {
    id = id,
    title = title,
    severity = severity,
    evidence = evidence,
    metadata = metadata,
    references = { ref },
  }
end

local function http_get_ok(req_path)
  local ok, resp = pcall(sirius.call, "http.get", req_path)
  if not ok or type(resp) ~= "table" or resp.truncated == true then
    return nil
  end
  if resp.status ~= 200 or type(resp.body) ~= "string" or #resp.body == 0 then
    return nil
  end
  return resp
end

local function check_kubelet_metrics(args)
  local resp = http_get_ok(args.path or "/metrics")
  if not resp then return nil end
  local mt = media_type(resp.headers)
  if mt == "text/html" or mt == "application/xhtml+xml" then
    return nil
  end
  local lower = resp.body:lower()
  if find_plain(lower, "<html", 1) or find_plain(lower, "<!doctype", 1) then
    return nil
  end

  local families = {}
  local family_count = 0
  local sample_count = 0
  local pos = 1
  local len = #resp.body
  while pos <= len do
    local nl = find_plain(resp.body, "\n", pos)
    local line
    if not nl then
      line = resp.body:sub(pos)
      pos = len + 1
    else
      line = resp.body:sub(pos, nl - 1)
      pos = nl + 1
    end
    if line:sub(-1) == "\r" then
      line = line:sub(1, -2)
    end
    if line ~= "" and line:sub(1, 1) ~= "#" then
      local metric = line:match("^([A-Za-z_:][A-Za-z0-9_:]*)")
      if metric and metric:sub(1, 8) == "kubelet_" then
        local rest = line:sub(#metric + 1)
        if rest:sub(1, 1) == "{" then
          local close = find_plain(rest, "}", 2)
          if not close then
            rest = ""
          else
            rest = rest:sub(close + 1)
          end
        end
        local val_tok = rest:match("^[ \t]+([^ \t]+)")
        if val_tok and (tonumber(val_tok) ~= nil or val_tok == "NaN" or val_tok == "+Inf" or val_tok == "-Inf") then
          sample_count = sample_count + 1
          if not families[metric] then
            families[metric] = true
            family_count = family_count + 1
          end
        end
      end
    end
  end

  if family_count < 2 or sample_count < 2 then
    return nil
  end
  return build_finding(
    args,
    "kubelet-metrics",
    "Kubelet operational metrics accessible without authentication",
    "medium",
    "An unauthenticated Prometheus metrics response exposed multiple kubelet_ metric families under a policy requiring authenticated kubelet metrics; labels and node names were omitted.",
    "https://kubernetes.io/docs/reference/access-authn-authz/kubelet-authn-authz/",
    "kubelet",
    "kubelet_metrics",
    sample_count
  )
end

local K8S_WORKLOAD_KINDS = {
  PodList = true,
  DeploymentList = true,
  DaemonSetList = true,
  StatefulSetList = true,
  ReplicaSetList = true,
  JobList = true,
}

local function check_k8s_workloads(args)
  local resp = http_get_ok(args.path or "/api/v1/pods")
  if not resp or media_type(resp.headers) ~= "application/json" then
    return nil
  end
  local root, arrays = parse_json(resp.body)
  if not is_object(root, arrays)
    or not K8S_WORKLOAD_KINDS[root.kind]
    or type(root.apiVersion) ~= "string" or root.apiVersion == ""
    or not is_object(root.metadata, arrays)
    or not is_array(root.items, arrays)
    or #root.items < 1 then
    return nil
  end
  for _, item in ipairs(root.items) do
    if not is_object(item, arrays) or not is_object(item.metadata, arrays) then
      return nil
    end
  end
  return build_finding(
    args,
    "k8s-workloads",
    "Kubernetes workload inventory exposed to anonymous users",
    "high",
    "An unauthenticated Kubernetes API response returned a structured workload list; pod names, namespaces, and specifications were omitted.",
    "https://kubernetes.io/docs/reference/access-authn-authz/authentication/#anonymous-requests",
    "kubernetes",
    "pod_list",
    #root.items
  )
end

local function check_docker_inventory(args)
  local resp = http_get_ok(args.path or "/containers/json")
  if not resp or media_type(resp.headers) ~= "application/json" then
    return nil
  end
  local api_ver = header_first(resp.headers, "api-version")
  if type(api_ver) ~= "string" or not api_ver:match("^%d+%.%d+$") then
    return nil
  end
  local root, arrays = parse_json(resp.body)
  if not is_array(root, arrays) or #root < 1 then
    return nil
  end
  for _, item in ipairs(root) do
    if not is_object(item, arrays)
      or type(item.Id) ~= "string" or item.Id == ""
      or type(item.Image) ~= "string" or item.Image == ""
      or type(item.State) ~= "string" or item.State == "" then
      return nil
    end
  end
  return build_finding(
    args,
    "docker-inventory",
    "Container inventory exposed through unauthenticated Docker API",
    "high",
    "An unauthenticated Docker API /containers/json response returned container inventory records; container IDs, names, and images were omitted.",
    "https://docs.docker.com/engine/security/protect-access/",
    "docker",
    "container_inventory",
    #root,
    { api_version = api_ver }
  )
end

local function check_etcd(args, mode)
  local resp = http_get_ok(args.path or "/v2/members")
  if not resp or media_type(resp.headers) ~= "application/json" then
    return {}
  end
  local root, arrays = parse_json(resp.body)
  if not is_object(root, arrays) or not is_array(root.members, arrays) or #root.members < 1 then
    return {}
  end

  local http_peers = 0
  local https_peers = 0
  for _, m in ipairs(root.members) do
    if not is_object(m, arrays)
      or type(m.id) ~= "string" or m.id == ""
      or not is_array(m.peerURLs, arrays) or #m.peerURLs < 1
      or not is_array(m.clientURLs, arrays) then
      return {}
    end
    for _, u in ipairs(m.peerURLs) do
      if type(u) ~= "string" then return {} end
      if u:match("^http://[^%s]+$") then
        http_peers = http_peers + 1
      elseif u:match("^https://[^%s]+$") then
        https_peers = https_peers + 1
      else
        return {}
      end
    end
  end

  local out = {}
  if mode == "etcd_members" or mode == "etcd_all" then
    out[#out + 1] = build_finding(
      args,
      "etcd-members",
      "etcd cluster membership exposed across restricted boundary",
      "high",
      "An unauthenticated etcd members response returned cluster member records; member IDs and URLs were omitted.",
      "https://etcd.io/docs/v3.5/op-guide/security/",
      "etcd",
      "cluster_members",
      #root.members
    )
  end
  if (mode == "etcd_no_peer_tls" or mode == "etcd_all") and http_peers >= 1 then
    out[#out + 1] = build_finding(
      args,
      "etcd-no-peer-tls",
      "etcd advertises cleartext HTTP peer transport URLs",
      "medium",
      "An unauthenticated etcd members response advertised cleartext http:// peer URLs under a policy requiring peer TLS; peer URLs were omitted.",
      "https://etcd.io/docs/v3.5/op-guide/security/",
      "etcd",
      "peer_transport_urls",
      http_peers,
      {
        http_peer_url_count = http_peers,
        https_peer_url_count = https_peers,
      }
    )
  end
  return out
end

local PROM_HEALTH_STATES = { up = true, down = true, unknown = true }

local function check_prometheus_targets(args)
  local resp = http_get_ok(args.path or "/api/v1/targets")
  if not resp or media_type(resp.headers) ~= "application/json" then
    return nil
  end
  local root, arrays = parse_json(resp.body)
  if not is_object(root, arrays)
    or root.status ~= "success"
    or not is_object(root.data, arrays)
    or not is_array(root.data.activeTargets, arrays)
    or #root.data.activeTargets < 1 then
    return nil
  end
  for _, item in ipairs(root.data.activeTargets) do
    if not is_object(item, arrays)
      or type(item.scrapeUrl) ~= "string" or item.scrapeUrl == ""
      or not PROM_HEALTH_STATES[item.health]
      or not is_object(item.labels, arrays) then
      return nil
    end
  end
  return build_finding(
    args,
    "prometheus-targets",
    "Prometheus scrape-target inventory exposed outside policy",
    "low",
    "An unauthenticated Prometheus /api/v1/targets response exposed active scrape targets; scrape URLs and target labels were omitted.",
    "https://prometheus.io/docs/operating/security/",
    "prometheus",
    "scrape_targets",
    #root.data.activeTargets
  )
end

local function check_consul_catalog(args)
  local resp = http_get_ok(args.path or "/v1/catalog/services")
  if not resp or media_type(resp.headers) ~= "application/json" then
    return nil
  end
  local idx = header_first(resp.headers, "x-consul-index")
  if type(idx) ~= "string" or not idx:match("^%d+$") then
    return nil
  end
  local root, arrays = parse_json(resp.body)
  if not is_object(root, arrays) then
    return nil
  end
  local count = 0
  for k, v in pairs(root) do
    if type(k) ~= "string" or k == "" or not is_array(v, arrays) then
      return nil
    end
    for _, tag in ipairs(v) do
      if type(tag) ~= "string" then
        return nil
      end
    end
    count = count + 1
  end
  if count < 1 then
    return nil
  end
  return build_finding(
    args,
    "consul-catalog",
    "Consul service catalog readable across ACL boundary",
    "medium",
    "An unauthenticated Consul /v1/catalog/services response exposed registered service entries; service names and tags were omitted.",
    "https://developer.hashicorp.com/consul/docs/secure/acl",
    "consul",
    "service_catalog",
    count
  )
end

local function count_numeric_fields(tbl)
  local count = 0
  for _, v in pairs(tbl) do
    if type(v) == "number" then
      count = count + 1
    end
  end
  return count
end

local function check_rabbitmq_overview(args)
  local resp = http_get_ok(args.path or "/api/overview")
  if not resp or media_type(resp.headers) ~= "application/json" then
    return nil
  end
  local root, arrays = parse_json(resp.body)
  if not is_object(root, arrays)
    or type(root.management_version) ~= "string" or root.management_version == ""
    or type(root.rabbitmq_version) ~= "string" or root.rabbitmq_version == "" then
    return nil
  end
  local agg_count = 0
  if is_object(root.object_totals, arrays) then
    agg_count = count_numeric_fields(root.object_totals)
  end
  if agg_count == 0 and is_object(root.queue_totals, arrays) then
    agg_count = count_numeric_fields(root.queue_totals)
  end
  if agg_count < 1 then
    return nil
  end
  return build_finding(
    args,
    "rabbitmq-overview",
    "RabbitMQ management overview accessible without credentials",
    "medium",
    "An unauthenticated RabbitMQ management /api/overview JSON response disclosed operational aggregates under a policy requiring management authentication.",
    "https://www.rabbitmq.com/docs/management",
    "rabbitmq",
    "management_overview",
    agg_count
  )
end

local function is_spring_media(headers)
  local mt = media_type(headers)
  return mt == "application/json"
    or mt == "application/vnd.spring-boot.actuator.v3+json"
    or mt == "application/vnd.spring-boot.actuator.v2+json"
end

local function check_spring_env(args, req_path)
  local resp = http_get_ok(req_path)
  if not resp or not is_spring_media(resp.headers) then
    return nil
  end
  local root, arrays = parse_json(resp.body)
  if not is_object(root, arrays) or not is_array(root.propertySources, arrays) or #root.propertySources < 1 then
    return nil
  end
  for _, ps in ipairs(root.propertySources) do
    if not is_object(ps, arrays) or type(ps.name) ~= "string" or ps.name == "" or not is_object(ps.properties, arrays) then
      return nil
    end
  end
  return build_finding(
    args,
    "spring-env",
    "Spring Boot Actuator env diagnostics exposed without authentication",
    "high",
    "An unauthenticated Spring Boot Actuator env response disclosed property-source structure; property source names, keys, and values were omitted.",
    "https://docs.spring.io/spring-boot/reference/actuator/endpoints.html",
    "spring_boot",
    "actuator_env",
    #root.propertySources
  )
end

local function check_spring_mappings(args, req_path)
  local resp = http_get_ok(req_path)
  if not resp or not is_spring_media(resp.headers) then
    return nil
  end
  local root, arrays = parse_json(resp.body)
  if not is_object(root, arrays) or not is_object(root.contexts, arrays) then
    return nil
  end
  local total = 0
  local has_context = false
  for _, ctx_obj in pairs(root.contexts) do
    if not is_object(ctx_obj, arrays) or not is_object(ctx_obj.mappings, arrays) then
      return nil
    end
    has_context = true
    local m = ctx_obj.mappings
    if is_object(m.dispatcherServlets, arrays) then
      for _, routes in pairs(m.dispatcherServlets) do
        if not is_array(routes, arrays) then return nil end
        total = total + #routes
      end
    end
    if is_array(m.servlets, arrays) then
      total = total + #m.servlets
    end
    if is_array(m.servletFilters, arrays) then
      total = total + #m.servletFilters
    end
  end
  if not has_context or total < 1 then
    return nil
  end
  return build_finding(
    args,
    "spring-mappings",
    "Spring Boot Actuator request mappings exposed without authentication",
    "low",
    "An unauthenticated Spring Boot Actuator mappings response disclosed application request mappings; URL patterns and handler classes were omitted.",
    "https://docs.spring.io/spring-boot/reference/actuator/endpoints.html",
    "spring_boot",
    "actuator_mappings",
    total
  )
end

local VALID_JVM_THREAD_STATES = {
  NEW = true,
  RUNNABLE = true,
  BLOCKED = true,
  WAITING = true,
  TIMED_WAITING = true,
  TERMINATED = true,
}

local function check_spring_threads(args, req_path)
  local resp = http_get_ok(req_path)
  if not resp or not is_spring_media(resp.headers) then
    return nil
  end
  local root, arrays = parse_json(resp.body)
  if not is_object(root, arrays) or not is_array(root.threads, arrays) or #root.threads < 1 then
    return nil
  end
  for _, th in ipairs(root.threads) do
    if not is_object(th, arrays)
      or type(th.threadName) ~= "string" or th.threadName == ""
      or type(th.threadId) ~= "number"
      or not VALID_JVM_THREAD_STATES[th.threadState]
      or not is_array(th.stackTrace, arrays) then
      return nil
    end
  end
  return build_finding(
    args,
    "spring-threads",
    "Spring Boot Actuator JVM thread dump accessible without authentication",
    "medium",
    "An unauthenticated Spring Boot Actuator threaddump response disclosed JVM thread structures; thread names and stack frames were omitted.",
    "https://docs.spring.io/spring-boot/reference/actuator/endpoints.html",
    "spring_boot",
    "actuator_threaddump",
    #root.threads
  )
end

local HADOOP_AGGREGATE_KEYS = {
  "NumLiveDataNodes",
  "NumDeadDataNodes",
  "CapacityTotal",
  "CapacityUsed",
  "CapacityRemaining",
  "BlocksTotal",
  "FilesTotal",
}

local function check_hadoop_nodes(args)
  local resp = http_get_ok(args.path or "/jmx?qry=Hadoop:service=NameNode,name=FSNamesystem")
  if not resp or media_type(resp.headers) ~= "application/json" then
    return nil
  end
  local root, arrays = parse_json(resp.body)
  if not is_object(root, arrays) or not is_array(root.beans, arrays) or #root.beans < 1 then
    return nil
  end
  for _, bean in ipairs(root.beans) do
    if is_object(bean, arrays)
      and type(bean.name) == "string"
      and bean.name:match("^Hadoop:service=NameNode,name=FSNamesystem") then
      local hits = 0
      for _, k in ipairs(HADOOP_AGGREGATE_KEYS) do
        if type(bean[k]) == "number" then
          hits = hits + 1
        end
      end
      if hits >= 3 then
        local count = hits
        if type(bean.NumLiveDataNodes) == "number" and type(bean.NumDeadDataNodes) == "number" then
          count = math.floor(bean.NumLiveDataNodes + bean.NumDeadDataNodes)
        end
        return build_finding(
          args,
          "hadoop-nodes",
          "HDFS NameNode health dashboard exposed outside management scope",
          "medium",
          "An unauthenticated Hadoop NameNode JMX FSNamesystem response disclosed cluster health aggregates; node hostnames and paths were omitted.",
          "https://hadoop.apache.org/docs/stable/hadoop-project-dist/hadoop-common/SecureMode.html",
          "hadoop_namenode",
          "namenode_health",
          count
        )
      end
    end
  end
  return nil
end

local function check_hbase_master(args)
  local resp = http_get_ok(args.path or "/jmx?qry=Hadoop:service=HBase,name=Master,sub=Server")
  if not resp or media_type(resp.headers) ~= "application/json" then
    return nil
  end
  local root, arrays = parse_json(resp.body)
  if not is_object(root, arrays) or not is_array(root.beans, arrays) or #root.beans < 1 then
    return nil
  end
  for _, bean in ipairs(root.beans) do
    if is_object(bean, arrays)
      and type(bean.name) == "string"
      and bean.name:match("^Hadoop:service=HBase,name=Master,sub=Server") then
      local hits = 0
      if type(bean.numRegionServers) == "number" then hits = hits + 1 end
      if type(bean.numDeadRegionServers) == "number" then hits = hits + 1 end
      if type(bean.averageLoad) == "number" then hits = hits + 1 end
      if type(bean.clusterRequests) == "number" then hits = hits + 1 end
      if type(bean.IsActiveMaster) == "boolean"
        or bean["tag.isActiveMaster"] == "true"
        or bean["tag.isActiveMaster"] == "false" then
        hits = hits + 1
      end
      if hits >= 2 then
        local count = hits
        if type(bean.numRegionServers) == "number" and type(bean.numDeadRegionServers) == "number" then
          count = math.floor(bean.numRegionServers + bean.numDeadRegionServers)
        end
        return build_finding(
          args,
          "hbase-master",
          "HBase Master status exposed outside management scope",
          "medium",
          "An unauthenticated HBase Master JMX Server response disclosed operational status markers; regionserver hostnames and table names were omitted.",
          "https://hbase.apache.org/book.html",
          "hbase_master",
          "master_status",
          count
        )
      end
    end
  end
  return nil
end

local SINGLE_CHECKS = {
  kubelet_metrics = check_kubelet_metrics,
  k8s_workloads = check_k8s_workloads,
  docker_inventory = check_docker_inventory,
  prometheus_targets = check_prometheus_targets,
  consul_catalog = check_consul_catalog,
  rabbitmq_overview = check_rabbitmq_overview,
  hadoop_nodes = check_hadoop_nodes,
  hbase_master = check_hbase_master,
}

local function action(target, args)
  if type(args) ~= "table" then return {} end
  for key in pairs(args) do
    if not allowed_args[key] then return {} end
  end
  if target.protocol ~= "tcp"
    or target.ip == ""
    or target.ip ~= args.endpoint_ip
    or target.port ~= args.endpoint_port
    or args.enforce_policy ~= true
    or not valid_identifier(args.policy_id)
    or not valid_vantages[args.vantage_class]
    or not valid_identifier(args.boundary_policy)
    or not valid_checks[args.check] then
    return {}
  end

  if args.path ~= nil then
    if args.check == "spring_all" or not valid_path(args.path) then
      return {}
    end
  end

  local findings = {}
  if args.check == "etcd_members" or args.check == "etcd_no_peer_tls" or args.check == "etcd_all" then
    findings = check_etcd(args, args.check)
  elseif args.check == "spring_env" then
    local f = check_spring_env(args, args.path or "/actuator/env")
    if f then findings[#findings + 1] = f end
  elseif args.check == "spring_mappings" then
    local f = check_spring_mappings(args, args.path or "/actuator/mappings")
    if f then findings[#findings + 1] = f end
  elseif args.check == "spring_threads" then
    local f = check_spring_threads(args, args.path or "/actuator/threaddump")
    if f then findings[#findings + 1] = f end
  elseif args.check == "spring_all" then
    local f1 = check_spring_env(args, "/actuator/env")
    if f1 then findings[#findings + 1] = f1 end
    local f2 = check_spring_mappings(args, "/actuator/mappings")
    if f2 then findings[#findings + 1] = f2 end
    local f3 = check_spring_threads(args, "/actuator/threaddump")
    if f3 then findings[#findings + 1] = f3 end
  else
    local fn = SINGLE_CHECKS[args.check]
    local f = fn(args)
    if f then findings[#findings + 1] = f end
  end

  if #findings == 0 then
    return { verdict = "not_vulnerable", data = { outcome = "not_matched" } }
  end
  return { verdict = "vulnerable", findings = findings }
end

return { api_version = 1, action = action }
