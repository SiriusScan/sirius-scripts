-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

local POLICY = "https://www.elastic.co/support/eol"
local RELEASES = "https://github.com/elastic/elasticsearch/releases"
local CALENDAR_AS_OF = "2026-12-11"
local BUILD_TYPES = { deb = true, rpm = true, docker = true, tar = true, zip = true }
-- The lifecycle evidence is a small root-info document. Larger root responses
-- stay inconclusive even though affected-release review reads up to
-- REVIEW_READ_BYTES from its selected product resource.
local LIFECYCLE_READ_BYTES = 4096

-- Elastic policy sections 2–3. Minor maintenance can end before support for
-- the major. Dates for superseded minors are the replacing GA dates.
local TERMS = {
  ["7.17"] = { maintenance = "2025-04-15", support = "2026-01-15" },
  ["8.17"] = { maintenance = "2025-07-29", support = "2027-07-15" },
  ["8.18"] = { maintenance = "2025-10-23", support = "2027-07-15" },
  ["8.19"] = { maintenance = "2027-01-15", support = "2027-07-15" },
  ["9.0"]  = { maintenance = "2025-10-23" },
  ["9.1"]  = { maintenance = "2026-02-03" },
  ["9.2"]  = { maintenance = "2026-05-05" },
  ["9.3"]  = { maintenance = "2026-08-04" },
  ["9.4"]  = { maintenance = "2026-12-07" },
  ["9.5"]  = {},
  ["9.6"]  = {},
}

-- GA builds from Elastic's release tags, frozen on CALENDAR_AS_OF.
local PUBLICATIONS = {
  ["7.17"] = [[
    0:20220201:bee86328705acaa9a6daede7140defd4d9ec56bd 1:20220228:e5acb99f822233d62d6444ce45a4543dc1c8059a
    2:20220331:de7261de50d90919ae53b0eff9413fd7e5307301 3:20220420:5ad023604c8d7416c9eb6c0eadb62b14e766caff
    4:20220524:79878662c54c886ae89206c685d9f1051a9d6411 5:20220628:8d61b4f7ddf931f219e3745f295ed2bbc50c8e84
    6:20220824:f65e9d338dc1d07b642e14a27f338990148ee5b6 7:20221025:78dcaaa8cee33438b91eca7f5c7f56a70fec9e80
    8:20221208:120eabe1c8a0cb2ae87cffc109a5b65d213e9df1 9:20230202:ef48222227ee6b9e70e502f0f0daa52435ee634d
    10:20230502:fecd68e3150eda0c307ab9a9d7557f5d5fd71349 11:20230629:eeedb98c60326ea3d46caef960fb4c77958fb885
    12:20230725:e3b0c3d3c5c130e1dc6d567d6baef1c73eeb2059 13:20230906:2b211dbb8bfdecaf7f5b44d356bdfe54b1050c13
    14:20231010:774e3bfa4d52e2834e4d9d8d669d77e4e5c1017f 15:20231113:0b8ecfb4378335f4689c4223d1f1115f16bef3ba
    16:20231212:2b23fa076334f8d4651aeebe458a955a2ae23218 17:20240123:aba4da413a368e296dfc64fb20897334d0340aa1
    18:20240206:8682172c2130b9a411b1bd5ff37c9792367de6b0 19:20240326:92f290e9537478f85ff3fe3ab39945c1a49a6c1a
    20:20240410:b26557f585b7d95c71a5549e571a6bcd2667697d 21:20240503:d38e4b028f4a9784bb74de339ac1b877e2dbea6f
    22:20240613:38e9ca2e81304a821c50862dafab089ca863944b 23:20240730:61d76462eecaf09ada684d1b5d319b5ff6865a83
    24:20240910:fcf25fff740db6ab3ed5d145c58d70e4c3528ea7 25:20241022:f9b6b57d1d0f76e2d14291c04fb50abeb642cfbf
    26:20241203:f40328375bfa289242f942fb3d992032ab662e14 27:20250114:0f88dde84795b30ca0d2c0c4796643ec5938aeb5
    28:20250225:139cb5a961d8de68b8e02c45cc47f5289a3623af 29:20250624:580aff1a0064ce4c93293aaab6fcc55e22c10d1c
  ]],
  ["8.17"] = [[
    0:20241212:2b6a7fed44faa321997703718f07ee0420804b41 1:20250121:d4b391d925c31d262eb767b8b2db8f398103f909
    2:20250211:747663ddda3421467150de0e4301e8d4bc636b0c 3:20250304:a091390de485bd4b127884f7e565c0cad59b10d2
    4:20250325:c63c7f5f8ce7d2e4805b7b3d842e7e792d84dda1 5:20250415:55fce5db33c28431e3a504c47d359ddbeadde69d
    6:20250506:dbcbbbd0bc4924cfeb28929dc05d82d662c527b7 7:20250603:7e0ac58561b31b851200221380b3a6c5243d5b37
    8:20250624:03c9f64f104b1d5272d2ff2a8d8937441edd1cac 9:20250722:df00e82fe908c499d28fe75db8454b62a05f7b02
    10:20250812:e5c4b2af120c131ea2885730f6693cb7d40a0a63
  ]],
  ["8.18"] = [[
    0:20250415:04e979aa50b657bebd4a0937389308de82c2bdad 1:20250506:df116ec6455476a07daafc3ded80e2bb1a3385ed
    2:20250529:c6b8d8d951c631db715485edc1a74190cdce4189 3:20250624:28fc77664903e7de48ba5632e5d8bfeb5e3ed39c
    4:20250722:43b24f613cf25fd3f3369df174e9535a99512aec 5:20250812:1fe650052fafd984ded08146c77c6b71b7da7dec
    6:20250828:970b6c3ae853753ae66a12c1208c85a3c9728d92 7:20250916:4ee681e2f5c63d2cd0aea062bb3a4c247ec2ffe0
    8:20251006:c1310008a98b8bb63c9fc08e763de1d065b943ce
  ]],
  ["8.19"] = [[
    0:20250729:93788a8c2882eb5b606510680fac214cff1c7a22 1:20250807:1acccd8ae6b2a8703127d01cf1401aeec1c1b714
    2:20250812:c1c00e18ef14acd650768ff01f037eaede0c1f7b 3:20250828:1fde05a4d63448377eceb8fd3d51ce16ca3f02a9
    4:20250918:aa0a7826e719b392e7782716b323c4fb8fa3b392 5:20251006:d6dd0417f05cd69706f4f103c69bbb8b7688db9c
    6:20251023:d2c42d91a1eb9e14b1a37c4d87eb2533ec859e2b 7:20251111:198d86868932741b4e0d184425510217febc27d1
    8:20251202:e34ace04b64e9bfa3f9e785b08e6d81f8efe314b 9:20251219:f60dd5fdef48c4b6cf97721154cd49b3b4794fb0
    10:20260113:493241b351be6d9f40d52a1406c91a23b4148821 11:20260203:c5253e1bcb0268a5dafed9dee18e16fd3144d7d6
    12:20260226:840cd2a58b052d1632219ee0b8dcc0f364226287 13:20260319:f6279a2167a248af2bb287409231fb0cf52aa0db
    14:20260408:f9adf4c29021dbda28cae7d9c11924471798723d 15:20260430:d9256c374e649e04ff0fa2dafd43402d35a3fb3a
    16:20260528:0ecfe314ed6ddebb736091bf37b3b6758209b73b 17:20260623:402bbb9d596fffa14980c1dd23afca6c7c765908
    18:20260630:e8ac685d1710aae2c9fc9ca61e2956ab9424d5f8 19:20260721:0b6bd198d583b8566336c0db61afb70b346c6882
    20:20260811:91f5381ece296ddc32b554f997269478b9224af8 21:20260901:4fe44c255c3d0da06779b921e132cdc555ed9aff
    22:20260923:3b2a41103de35e0af4064d647974032fcc1bcde9 23:20261006:6940e499f8a38841809b8e295a20c6421c95d9e4
    24:20261102:908773e3c727faf1e4b109d60b84cdb74484743f 25:20261110:104cb8651ae63460f8147c582dcdbf5c38451712
    26:20261123:c4a373185f14fffc55d2c04c3def6368addab03b
  ]],
  ["9.0"] = [[
    0:20250415:112859b85d50de2a7e63f73c8fc70b99eea24291 1:20250506:73f7594ea00db50aa7e941e151a5b3985f01e364
    2:20250603:0a58bc1dc7a4ae5412db66624aab968370bd44ce 3:20250624:cc7302afc8499e83262ba2ceaa96451681f0609d
    4:20250722:e03b6699309ed1458e07dbcd94918b36f5ffee9e 5:20250812:abacf6d19441c06668da7264241312caee03cef5
    6:20250828:c519c0e3cfc2464e0eb0c09996b683e40b4235cd 7:20250916:c6d8fb31b39450a223671e79141dd1c4b2759b5f
    8:20251006:936f7cf370e0d7952bb71a98629284c3c0e0d00e
  ]],
  ["9.1"] = [[
    0:20250729:00e7d33bf08f1476229d9d1642e2da46cfebdd53 1:20250807:5e94055934defa56e454868b7783b2a3b683785e
    2:20250812:ca1a70216fbdefbef3c65b1dff04903ea5964ef5 3:20250828:0c781091a2f57de895a73a1391ff8426c0153c8d
    4:20250918:0b7fe68d2e369469ff9e9f344ab6df64ab9c5293 5:20251006:90ee222e7e0136dd8ddbb34015538f3a00c129b7
    6:20251023:382e36e0fbb3c0c80703cd48691ea265d7f931d9 7:20251111:49e091e266fdfecd2b3a96f9d390719838fb742d
    8:20251202:50f58de526b746a6cc07f0cbec0e0d510f13ce52 9:20251219:5cf7cb8c6f69b8c284f3ea738db6932703574d3d
    10:20260113:f2e019bd8110088070638ca779ec1543188c0f43
  ]],
  ["9.2"] = [[
    0:20251023:25d88452371273dd27356c98598287b669a03eae 1:20251111:4ad0ef0e98a2e72fafbd79a19fa5cae2f026117d
    2:20251202:ed771e6976fac1a085affabd45433234a4babeaf 3:20251219:d8972a71dbbd64ff17f2f4dba9ca2c3fe09fb100
    4:20260113:dfc5c38614c29a598e132c035b66160d3d350894 5:20260203:c26a2652b4f4e323c18bdb4f56f0038c8aece886
    6:20260226:b6e59ddaac5fc0c537d10132b2a1d5511ff8b1b5 7:20260319:39e49969374b9cb20b84dc00f7d505d67480deeb
    8:20260408:cdb2d7a7a46dfe4ef7c3f859b94fb86ba8e652e1
  ]],
  ["9.3"] = [[
    0:20260203:17b451d8979a29e31935fe1eb901310350b30e62 1:20260226:0dd66e52ba3aa076cf498264e46339dbb71f0269
    2:20260319:43a703737aab6baefa748bc7b69e4054926f2b2c 3:20260408:640408e2dfd2af9fbfe5079e1575f93d8909a5f5
    4:20260430:69a3e6c50ebb57a1fdbf3f235be9f11061ac7d86 5:20260528:7dcc32bebba091844c0207f9dae8fda6c7d08542
    6:20260623:1f1ab65304a7633cd6511a1fa2b65c914064e724 7:20260630:8a1aee1fa2521e4355e4586014854bf740707344
    8:20260721:171dd53e53c29b91f45d2d87857a3f74db48cca5
  ]],
  ["9.4"] = [[
    0:20260505:2e8528e92361c3399724226deaf2b46f933e925b 1:20260512:3c7c6027c5769d860d87448e2749f4c550a239da
    2:20260528:c402c2b36d90eae29c0182f86bd9050fd0b746cc 3:20260630:45f6a06b1b441b41fe711059b8720013173e7c89
    4:20260721:77cd231096e56b56ac1d24445a9430a252622e6d 5:20260811:adc1f04ffdd393d1977990338d5512c5eaf1ce94
    6:20260901:10011cbc74640115d0ffac0cef7c925aec4754f5 7:20260915:9093bd876e86f531329aad3704ec9ab607c909c8
    8:20261006:c042abbb0eaaaa61b49beef21d517468861a4db2 9:20261102:1370365b7b234866238d2121782bca7613e2d7c1
    10:20261123:598c938bcfcbc648b9446ade1367c6aadb7fd369
  ]],
  ["9.5"] = [[
    0:20260804:8d4246a64bc255212407b1b313fe402391299c88 1:20260811:0e1cdd500cb446f51b847d131747da3cc500eee1
    2:20260820:b42549c72e6e040825b13e5d8ebf7ff63886b24d 3:20260903:367ec317ec5f668dd864d41be06052a567102fec
    4:20260915:9170df19cae1adb107b7b489b4d82dec66d7a337 5:20261006:48acba663b09e70b115dd879329141506c377890
    6:20261102:fd1e8011342a0988e432b999cea4bf884ca120ed 7:20261123:d16690c781d994379d7d7be885c266543c2f6991
  ]],
  ["9.6"] = [[
    0:20261207:652adcbb4f0ec11fa3948fb0a1a1192149dcc5cf
  ]],
}

-- Parse the bounded root-info schema. The upstream document has only objects,
-- strings and booleans, with the version object nested exactly one level.
-- Reject escaped keys/values and duplicate fields to avoid ambiguous identity.
local function root_info(body)
  local cursor = 1
  local function take(pattern)
    local first, last, value = body:find("^[ \t\r\n]*" .. pattern, cursor)
    if not first then return nil end
    cursor = last + 1
    return value or true
  end

  local function object(allow_nested)
    if not take("{") then return nil end
    local fields = {}
    if take("}") then return fields end
    repeat
      local key = take('"([a-z_]+)"')
      if not key or fields[key] ~= nil or not take(":") then return nil end
      local value = take('"([^"\\%c]*)"')
      if value == nil then
        if take("true") then
          value = true
        elseif take("false") then
          value = false
        elseif allow_nested and key == "version" then
          value = object(false)
        end
      end
      if value == nil then return nil end
      fields[key] = value
      if take("}") then return fields end
    until not take(",")
    return nil
  end

  local info = object(true)
  if info and take("$") then return info end
end

local function exact_header(resp, name)
  if resp.header_truncated(name) then return nil end
  local values = resp.header_values(name)
  if #values == 1 then return values[1] end
end

local function response_release(resp)
  if resp.status ~= 200 or not resp.origin_scheme or not resp.headers_complete
      or not resp.body_available or resp.body_truncated
      or resp.body_bytes > LIFECYCLE_READ_BYTES then return nil end
  for _, header in ipairs({ "age", "via", "x-cache", "x-amzn-requestid", "x-opensearch-product",
      "x-envoy-upstream-service-time", "content-encoding", "content-disposition" }) do
    if resp.has_header(header) then return nil end
  end
  if resp.has_header("server") and exact_header(resp, "server") ~= "Elasticsearch" then return nil end
  local media = exact_header(resp, "content-type")
  if not media or not (media:lower() == "application/json"
      or media:lower():match("^application/json[ \t]*;[ \t]*charset[ \t]*=[ \t]*utf%-8$")) then return nil end
  if exact_header(resp, "x-elastic-product") ~= "Elasticsearch" then return nil end

  local info = root_info(resp.body_slice)
  local version = info and info.version
  if type(version) ~= "table" or info.tagline ~= "You Know, for Search"
      or type(info.name) ~= "string" or info.name == ""
      or type(info.cluster_name) ~= "string" or info.cluster_name == ""
      or type(info.cluster_uuid) ~= "string" or not info.cluster_uuid:match("^[%w_%-]+$")
      or #info.cluster_uuid ~= 22
      or version.distribution ~= nil or version.build_flavor ~= "default"
      or not BUILD_TYPES[version.build_type] or version.build_snapshot ~= false
      or type(version.build_hash) ~= "string" or #version.build_hash ~= 40
      or not version.build_hash:match("^[0-9a-f]+$") then return nil end
  for _, key in ipairs({ "number", "lucene_version", "minimum_wire_compatibility_version",
      "minimum_index_compatibility_version" }) do
    if type(version[key]) ~= "string" or not version[key]:match("^%d+%.%d+%.%d+$") then return nil end
  end
  local build_date = type(version.build_date) == "string"
    and version.build_date:match("^(%d%d%d%d%-%d%d%-%d%d)T%d%d:%d%d:%d%d[.%d]*Z$")
  if build_date then return version.number, version.build_hash, build_date end
end

local function assessment(outcome, summary, observations, findings)
  return {
    assessment = {
      verdict = "unknown",
      outcome = outcome,
      confidence = (outcome == "matched" or outcome == "not_matched") and "high" or "none",
      summary = summary,
      observations = observations,
    },
    findings = findings,
  }
end

local function evaluate_lifecycle(resp)
  local number, build, build_date = response_release(resp)
  if not number or not release or not release.parse then
    return assessment("inconclusive", "A complete upstream Elasticsearch runtime release could not be established.")
  end
  local parsed = release.parse(number, "numeric")
  if not parsed or parsed.canonical ~= number or parsed.backport_risk or #parsed.components ~= 3 then
    return assessment("inconclusive", "The Elasticsearch runtime release was ambiguous.")
  end
  local major, minor, patch = table.unpack(parsed.components)
  local branch = major .. "." .. minor
  local publications = PUBLICATIONS[branch]
  local published = publications and publications:match("%s" .. patch .. ":(%d+):" .. build .. "%s")
  local evaluated_at = resp.observed_at
  local date = evaluated_at and evaluated_at:match("^(%d%d%d%d%-%d%d%-%d%d)T%d%d:%d%d:%d%d[.%d]*Z$")
  if not published or not date or build_date:gsub("-", "") > published
      or date:gsub("-", "") < published then
    return assessment("inconclusive", "The release publication or trusted observation time could not be established.")
  end

  local term = TERMS[branch]
  local support_state = "unknown"
  if term.support and date ~= term.support then
    support_state = date < term.support and "within_published_term" or "past_published_term"
  elseif major == 9 and date < "2028-04-15" then
    -- The 9.x maintenance floor is 2027-10-15, plus six months of support.
    support_state = "within_published_term"
  end
  local observations = {
    vendor_support_term = support_state,
    vendor_end_of_support_date = term.support,
    deployment_support = "unknown",
  }

  local cutoff = term.maintenance
  if cutoff and date > cutoff then
    local summary = "The Elasticsearch release train is past Elastic's published upstream security maintenance term."
    return assessment("matched", summary, observations, {{
      id = "elasticsearch-eol",
      title = "Elasticsearch release has reached upstream end of security support",
      severity = "medium",
      evidence = summary,
      references = { POLICY, RELEASES },
      metadata = {
        product = "Elasticsearch", release = number, edition = "default", build = build,
        source_kind = "elasticsearch_root_info", support_tier = "upstream_security_maintenance",
        end_of_support_date = cutoff, evaluated_at = evaluated_at,
      },
    }})
  end
  if (cutoff and date < cutoff) or (not cutoff and date <= CALENDAR_AS_OF) then
    return assessment("not_matched", "The release train was within the published upstream maintenance term.", observations)
  end
  return assessment("inconclusive", "The maintenance cutoff is on the observation day or the calendar needs updating.",
    observations)
end

-- Affected-release review (opt-in). Selecting review_product with the pinned
-- endpoint_ip/endpoint_port reviews that one endpoint against advisory ranges
-- and emits prerequisite-only SIRIUS-REVIEW findings. Other endpoints keep the
-- default lifecycle observation. Elasticsearch review reuses the lifecycle's
-- root response, so each invocation still makes at most one request.
local REVIEW_READ_BYTES = 262144
local MAX_JSON_DEPTH = 20
local MAX_JSON_VALUES = 16000
local JSON_NULL = {}

-- The scanner's release helper is the same global the lifecycle uses. Scanners
-- without it leave the global unset, and review then fails closed.
local function release_rules()
  if type(release) == "table" and type(release.match_rules) == "function" then
    return release
  end
end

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

local function media_type(resp)
  local raw = resp.header("content-type")
  if not raw then return nil end
  local semi = find_plain(raw, ";", 1)
  if semi then
    raw = raw:sub(1, semi - 1)
  end
  return trim(raw):lower()
end

local function is_html_media(mt)
  return mt == nil or mt == "" or mt == "text/html" or mt == "application/xhtml+xml"
end

-- Bounded RFC 8259 JSON parser tracking array identity separately so empty []
-- and {} remain distinguishable without mutating parsed tables.
local function parse_json(src)
  if type(src) ~= "string" or #src == 0 or #src > REVIEW_READ_BYTES then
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

local function is_object(v, arrays)
  return type(v) == "table" and v ~= JSON_NULL and arrays[v] ~= true
end

local function extract_json_object_at(src, start_pos, max_bytes)
  if type(src) ~= "string" or start_pos < 1 or start_pos > #src or src:byte(start_pos) ~= 123 then
    return nil
  end
  local limit = math.min(#src, start_pos + max_bytes - 1)
  local depth = 0
  local in_string = false
  local escaped = false
  for i = start_pos, limit do
    local b = src:byte(i)
    if in_string then
      if escaped then
        escaped = false
      elseif b == 92 then
        escaped = true
      elseif b == 34 then
        in_string = false
      end
    else
      if b == 34 then
        in_string = true
      elseif b == 123 then
        depth = depth + 1
      elseif b == 125 then
        depth = depth - 1
        if depth == 0 then
          return src:sub(start_pos, i)
        end
      end
    end
  end
  return nil
end

local BACKPORT_SUBSTRINGS = {
  "ubuntu", "debian", "dfsg", "bpo", "rhel", "centos", "fedora", "amzn", "almalinux",
  "rocky", "suse", "sles", "opensuse", "alpine", "backport", "security", "hotfix",
  "patch", "custom", "redhat", "red hat", "canonical", "bitnami", "homebrew", "wolfi",
  "chainguard", "distro",
}

local function has_distro_token(text)
  if type(text) ~= "string" or text == "" then
    return false
  end
  local lower = text:lower()
  if find_plain(lower, "~", 1) then
    return true
  end
  for _, tok in ipairs(BACKPORT_SUBSTRINGS) do
    if find_plain(lower, tok, 1) then
      return true
    end
  end
  if lower:match("[%-+%.]deb%d")
    or lower:match("[%-+%.]el%d+")
    or lower:match("[%-+%.]fc%d+")
    or lower:match("[%-+%.]apk")
    or lower:match("%-r%d+$") then
    return true
  end
  return false
end

local PRERELEASE_SUBSTRINGS = { "alpha", "beta", "snapshot", "nightly", "canary", "preview", "milestone" }

local function has_prerelease_token(lower_ver)
  for _, tok in ipairs(PRERELEASE_SUBSTRINGS) do
    if find_plain(lower_ver, tok, 1) then
      return true
    end
  end
  if lower_ver:match("[%-%.]rc%d*")
    or lower_ver:match("[%-%.]pre%d*")
    or lower_ver:match("[%-%.]dev%d*")
    or lower_ver:match("%-m%d+$")
    or lower_ver:match("%-ea%d*$") then
    return true
  end
  return false
end

local function classify_version(raw, extra_state)
  if type(raw) ~= "string" then
    return nil, "invalid_version", nil
  end
  if not utf8.len(raw) then
    return nil, "invalid_version", nil
  end
  local s = trim(raw)
  if s == "" or #s > 64 or s:find("[%c%s]") then
    return nil, "invalid_version", nil
  end
  if s:match("^[vV]%d") then
    s = s:sub(2)
  end

  if type(extra_state) == "table" and extra_state.backport_risk == true then
    return nil, "backport_risk", { backport_risk = true, raw = s }
  end
  if has_distro_token(s) then
    return nil, "backport_risk", { backport_risk = true, raw = s }
  end
  local lower = s:lower()
  if (type(extra_state) == "table" and extra_state.prerelease == true) or has_prerelease_token(lower) then
    return nil, "prerelease_version", { prerelease = true, raw = s }
  end

  local maj, min, pat = s:match("^(%d+)%.(%d+)%.(%d+)$")
  if maj then
    if maj:match("^0%d") or min:match("^0%d") or pat:match("^0%d") then
      return nil, "invalid_version", nil
    end
    return s, nil, nil
  end

  if s:match("^%d+%.%d+%.%d+[%-+~._]") then
    return nil, "backport_risk", { backport_risk = true, raw = s }
  end
  if s:match("^%d+%.%d+$") then
    return nil, "incomplete_version", nil
  end
  return nil, "invalid_version", nil
end

local function has_forbidden_cross_headers(resp)
  return resp.header("x-elastic-product") ~= nil
    or resp.header("kbn-name") ~= nil
    or resp.header("kbn-version") ~= nil
end

local function extract_elasticsearch(resp)
  local elastic_hdr = resp.header("x-elastic-product")
  if elastic_hdr ~= nil and elastic_hdr ~= "Elasticsearch" then
    return nil, nil, { err = "product_mismatch" }
  end
  if resp.header("kbn-name") ~= nil or resp.header("kbn-version") ~= nil then
    return nil, nil, { err = "product_mismatch" }
  end
  if media_type(resp) ~= "application/json" then
    return nil, nil, { err = "unexpected_media_type" }
  end
  if #resp.body == 0 then
    return nil, nil, { err = "empty_body" }
  end
  local root, arrays = parse_json(resp.body)
  if not is_object(root, arrays) then
    return nil, nil, { err = "invalid_json" }
  end
  if root.tagline ~= "You Know, for Search" or not is_object(root.version, arrays) then
    return nil, nil, { err = "missing_attribution" }
  end
  if type(root.version.number) ~= "string" then
    return nil, nil, { err = "missing_version" }
  end
  if type(root.version.lucene_version) ~= "string" and type(root.cluster_name) ~= "string" then
    return nil, nil, { err = "missing_attribution" }
  end
  if root.version.build_snapshot == true then
    return root.version.number, "root_json", { prerelease = true }
  end
  if type(root.version.build_flavor) == "string" then
    local flavor = root.version.build_flavor:lower()
    if flavor == "custom" or flavor == "distro" then
      return root.version.number, "root_json", { backport_risk = true }
    end
  end
  return root.version.number, "root_json", nil
end

local function extract_couchdb(resp)
  if has_forbidden_cross_headers(resp) then
    return nil, nil, { err = "product_mismatch" }
  end
  if media_type(resp) ~= "application/json" then
    return nil, nil, { err = "unexpected_media_type" }
  end
  if #resp.body == 0 then
    return nil, nil, { err = "empty_body" }
  end
  local root, arrays = parse_json(resp.body)
  if not is_object(root, arrays) then
    return nil, nil, { err = "invalid_json" }
  end
  if root.couchdb ~= "Welcome" then
    return nil, nil, { err = "missing_attribution" }
  end
  if type(root.version) ~= "string" then
    return nil, nil, { err = "missing_version" }
  end
  if is_object(root.vendor, arrays) and type(root.vendor.name) == "string" then
    if has_distro_token(root.vendor.name) then
      return root.version, "root_json", { backport_risk = true }
    end
  end
  local srv_hdr = resp.header("server")
  if srv_hdr and find_plain(srv_hdr:lower(), "couchdb/", 1) and has_distro_token(srv_hdr) then
    return root.version, "root_json", { backport_risk = true }
  end
  return root.version, "root_json", nil
end

local function extract_solr(resp)
  if has_forbidden_cross_headers(resp) then
    return nil, nil, { err = "product_mismatch" }
  end
  local mt = media_type(resp)
  if mt ~= nil and mt ~= "" and mt ~= "application/json" and mt ~= "text/plain" then
    return nil, nil, { err = "unexpected_media_type" }
  end
  if #resp.body == 0 then
    return nil, nil, { err = "empty_body" }
  end
  local root, arrays = parse_json(resp.body)
  if not is_object(root, arrays) then
    return nil, nil, { err = "invalid_json" }
  end
  if not is_object(root.lucene, arrays) then
    return nil, nil, { err = "missing_attribution" }
  end
  if not is_object(root.responseHeader, arrays)
    and type(root.lucene["lucene-spec-version"]) ~= "string"
    and type(root.lucene["solr-impl-version"]) ~= "string" then
    return nil, nil, { err = "missing_attribution" }
  end
  if type(root.lucene["solr-spec-version"]) ~= "string" then
    return nil, nil, { err = "missing_version" }
  end
  return root.lucene["solr-spec-version"], "system_info_json", nil
end

local function extract_grafana_boot_version(body)
  if #body == 0 or #body > REVIEW_READ_BYTES then
    return nil, "invalid_body"
  end
  local lower = body:lower()
  local has_title = find_plain(lower, "<title>grafana", 1) ~= nil
  local saw_boot_marker = false
  local search_pos = 1

  for _ = 1, 8 do
    local boot_pos = find_plain(body, "grafanaBootData", search_pos)
    if not boot_pos then
      break
    end
    saw_boot_marker = true
    local bi_key_pos = find_plain(body, '"buildInfo"', boot_pos)
    if has_title or bi_key_pos then
      local eq_pos = find_plain(body, "=", boot_pos + 15)
      if eq_pos and eq_pos - (boot_pos + 15) <= 16 then
        local brace_pos = eq_pos + 1
        while brace_pos <= #body do
          local b = body:byte(brace_pos)
          if b == 32 or b == 9 or b == 10 or b == 13 then
            brace_pos = brace_pos + 1
          else
            break
          end
        end
        local raw_obj = extract_json_object_at(body, brace_pos, REVIEW_READ_BYTES)
        if raw_obj then
          local boot, arrays = parse_json(raw_obj)
          if is_object(boot, arrays) then
            if is_object(boot.settings, arrays)
              and is_object(boot.settings.buildInfo, arrays)
              and type(boot.settings.buildInfo.version) == "string" then
              return boot.settings.buildInfo.version, nil
            end
            if is_object(boot.buildInfo, arrays) and type(boot.buildInfo.version) == "string" then
              return boot.buildInfo.version, nil
            end
            if type(boot.version) == "string" then
              return boot.version, nil
            end
          end
        end
      end

      if bi_key_pos and bi_key_pos - boot_pos <= 131072 then
        local colon_pos = find_plain(body, ":", bi_key_pos + 11)
        if colon_pos and colon_pos - (bi_key_pos + 11) <= 16 then
          local brace_pos = colon_pos + 1
          while brace_pos <= #body do
            local b = body:byte(brace_pos)
            if b == 32 or b == 9 or b == 10 or b == 13 then
              brace_pos = brace_pos + 1
            else
              break
            end
          end
          local raw_bi = extract_json_object_at(body, brace_pos, 16384)
          if raw_bi then
            local bi, arrays = parse_json(raw_bi)
            if is_object(bi, arrays)
              and type(bi.version) == "string"
              and (type(bi.commit) == "string" or type(bi.edition) == "string" or type(bi.env) == "string") then
              return bi.version, nil
            end
          end
        end
      end
    end
    search_pos = boot_pos + 15
  end

  if not saw_boot_marker then
    return nil, "missing_attribution"
  end
  return nil, "missing_version"
end

local function extract_grafana(resp)
  if has_forbidden_cross_headers(resp) then
    return nil, nil, { err = "product_mismatch" }
  end
  local mt = media_type(resp)
  if mt == "application/json" then
    if #resp.body == 0 then
      return nil, nil, { err = "empty_body" }
    end
    local root, arrays = parse_json(resp.body)
    if not is_object(root, arrays) then
      return nil, nil, { err = "invalid_json" }
    end
    if root.couchdb ~= nil or root.tagline ~= nil or root.lucene ~= nil then
      return nil, nil, { err = "product_mismatch" }
    end
    if type(root.database) ~= "string" or root.database == ""
      or type(root.commit) ~= "string" or root.commit == "" then
      return nil, nil, { err = "missing_attribution" }
    end
    if type(root.version) ~= "string" then
      return nil, nil, { err = "missing_version" }
    end
    return root.version, "health_json", nil
  elseif is_html_media(mt) then
    local ver, verr = extract_grafana_boot_version(resp.body)
    if not ver then
      return nil, nil, { err = verr or "missing_version" }
    end
    return ver, "login_boot_data", nil
  end
  return nil, nil, { err = "unexpected_media_type" }
end

local function extract_kibana(resp)
  local elastic_hdr = resp.header("x-elastic-product")
  if elastic_hdr ~= nil and elastic_hdr ~= "Kibana" then
    return nil, nil, { err = "product_mismatch" }
  end
  local kbn_name = resp.header("kbn-name")
  if kbn_name ~= nil and trim(kbn_name):lower() ~= "kibana" then
    return nil, nil, { err = "product_mismatch" }
  end
  local kbn_version = resp.header("kbn-version")
  local attributed_hdr = (kbn_name ~= nil and trim(kbn_name):lower() == "kibana")
    or (elastic_hdr == "Kibana")

  local mt = media_type(resp)
  if mt == "application/json" then
    if #resp.body == 0 then
      return nil, nil, { err = "empty_body" }
    end
    local root, arrays = parse_json(resp.body)
    if not is_object(root, arrays) then
      return nil, nil, { err = "invalid_json" }
    end
    if root.tagline ~= nil or root.couchdb ~= nil or root.lucene ~= nil then
      return nil, nil, { err = "product_mismatch" }
    end
    if not is_object(root.version, arrays) or type(root.version.number) ~= "string" then
      return nil, nil, { err = "missing_version" }
    end
    if root.version.lucene_version ~= nil then
      return nil, nil, { err = "product_mismatch" }
    end
    local body_attributed = is_object(root.status, arrays) and is_object(root.status.overall, arrays)
    if not attributed_hdr and not body_attributed then
      return nil, nil, { err = "missing_attribution" }
    end
    if kbn_version ~= nil and trim(kbn_version) ~= "" and trim(kbn_version) ~= trim(root.version.number) then
      return nil, nil, { err = "conflicting_version" }
    end
    if root.version.build_snapshot == true then
      return root.version.number, "status_json", { prerelease = true }
    end
    return root.version.number, "status_json", nil
  elseif is_html_media(mt) then
    if not attributed_hdr then
      return nil, nil, { err = "missing_attribution" }
    end
    if kbn_version == nil or trim(kbn_version) == "" then
      return nil, nil, { err = "missing_version" }
    end
    return kbn_version, "kbn_version_header", nil
  end
  return nil, nil, { err = "unexpected_media_type" }
end

local function extract_ofbiz(resp)
  if has_forbidden_cross_headers(resp) then
    return nil, nil, { err = "product_mismatch" }
  end
  if not is_html_media(media_type(resp)) then
    return nil, nil, { err = "unexpected_media_type" }
  end
  local body = resp.body
  if #body == 0 or #body > REVIEW_READ_BYTES then
    return nil, nil, { err = "invalid_body" }
  end
  local lower = body:lower()
  local has_context = find_plain(lower, "the apache software foundation", 1) ~= nil
    or (find_plain(lower, "ofbiz", 1) ~= nil and (
      find_plain(lower, "webtools", 1) ~= nil
      or find_plain(lower, "checklogin", 1) ~= nil
      or find_plain(lower, 'name="username"', 1) ~= nil
      or find_plain(lower, "name='username'", 1) ~= nil
    ))
  if not has_context then
    return nil, nil, { err = "missing_attribution" }
  end

  local pos = 1
  local found_ofbiz_anchor = false
  for _ = 1, 16 do
    local url_pos = find_plain(lower, "ofbiz.apache.org", pos)
    if not url_pos then
      break
    end
    local search_start = math.max(1, url_pos - 256)
    local open_a = nil
    local p = search_start
    while p <= url_pos do
      local hit = find_plain(lower, "<a", p)
      if not hit or hit > url_pos then
        break
      end
      open_a = hit
      p = hit + 2
    end
    if open_a then
      local open_end = find_plain(lower, ">", url_pos)
      if open_end and open_end - open_a <= 320 then
        local close_a = find_plain(lower, "</a>", open_end + 1)
        if close_a and close_a - open_end <= 128 then
          local inner = lower:sub(open_end + 1, close_a - 1)
          if find_plain(inner, "apache ofbiz", 1) then
            found_ofbiz_anchor = true
            local tail = body:sub(close_a + 4, close_a + 80)
            local before_tag = tail:match("^([^<]*)") or ""
            local candidate = trim((before_tag:gsub("^[:%-]+", "")))
            local clower = candidate:lower()
            if clower:sub(1, 7) == "release" then
              candidate = trim(candidate:sub(8))
            elseif clower:sub(1, 7) == "version" then
              candidate = trim(candidate:sub(8))
            end
            candidate = trim(candidate:gsub("^[:%-]+", ""))
            local tok = candidate:match("^([%w%.%+%-~_]+)")
            if tok and tok:match("^[vV]?%d") then
              return tok, "footer_html", nil
            end
          end
        end
      end
    end
    pos = url_pos + 16
  end

  if not found_ofbiz_anchor then
    return nil, nil, { err = "missing_attribution" }
  end
  return nil, nil, { err = "missing_version" }
end

local PRODUCT_SPECS = {
  elasticsearch = {
    label = "Elasticsearch",
    default_path = "/",
    extract = extract_elasticsearch,
    rules = {
      {
        id = "CVE-2026-78605",
        has_unverified_prerequisites = true,
        ranges = {
          { exact = "9.5.0" },
          { min = "8.18.0", max = "8.19.20", max_exclusive = true },
          { min = "9.0.0", max = "9.4.5", max_exclusive = true },
        },
      },
    },
    references = {
      ["CVE-2026-78605"] = {
        "https://nvd.nist.gov/vuln/detail/CVE-2026-78605",
        "https://discuss.elastic.co/t/elasticsearch-8-19-20-9-4-5-9-5-1-security-update-esa-2026-141/390092",
      },
    },
  },
  couchdb = {
    label = "Apache CouchDB",
    default_path = "/",
    extract = extract_couchdb,
    rules = {
      {
        id = "CVE-2022-24706",
        has_unverified_prerequisites = true,
        ranges = {
          { max = "3.2.2", max_exclusive = true },
        },
      },
      {
        id = "CVE-2020-1955",
        has_unverified_prerequisites = true,
        ranges = {
          { exact = "3.0.0" },
        },
      },
    },
    references = {
      ["CVE-2022-24706"] = {
        "https://nvd.nist.gov/vuln/detail/CVE-2022-24706",
        "https://lists.apache.org/thread/w24wo0h8nlctfps65txvk0oc5hdcnv00",
      },
      ["CVE-2020-1955"] = {
        "https://nvd.nist.gov/vuln/detail/CVE-2020-1955",
        "https://docs.couchdb.org/en/master/cve/2020-1955.html",
      },
    },
  },
  solr = {
    label = "Apache Solr",
    default_path = "/solr/admin/info/system",
    query = "?wt=json",
    extract = extract_solr,
    rules = {
      {
        id = "CVE-2020-13957",
        has_unverified_prerequisites = true,
        ranges = {
          { min = "6.6.0", max = "6.6.6" },
          { min = "7.0.0", max = "7.7.3" },
          { min = "8.0.0", max = "8.6.2" },
        },
      },
      {
        id = "CVE-2021-27905",
        has_unverified_prerequisites = true,
        ranges = {
          { max = "8.8.2", max_exclusive = true },
        },
      },
      {
        id = "CVE-2021-29943",
        has_unverified_prerequisites = true,
        ranges = {
          { max = "8.8.2", max_exclusive = true },
        },
      },
      {
        id = "CVE-2021-44548",
        has_unverified_prerequisites = true,
        ranges = {
          { max = "8.11.1", max_exclusive = true },
        },
      },
      {
        id = "CVE-2017-12629",
        has_unverified_prerequisites = true,
        ranges = {
          { min = "5.5.0", max = "5.5.4" },
          { min = "6.0.0", max = "6.6.1" },
          { min = "7.0.0", max = "7.0.1" },
        },
      },
      {
        id = "CVE-2021-29262",
        has_unverified_prerequisites = true,
        ranges = {
          { max = "8.8.2", max_exclusive = true },
        },
      },
      {
        id = "CVE-2019-0192",
        has_unverified_prerequisites = true,
        ranges = {
          { min = "5.0.0", max = "5.5.5" },
          { min = "6.0.0", max = "6.6.5" },
        },
      },
      {
        id = "CVE-2019-12409",
        has_unverified_prerequisites = true,
        ranges = {
          { exact = "8.1.1" },
          { exact = "8.2.0" },
        },
      },
    },
    references = {
      ["CVE-2020-13957"] = {
        "https://nvd.nist.gov/vuln/detail/CVE-2020-13957",
        "https://mail-archives.us.apache.org/mod_mbox/www-announce/202010.mbox/%3CCAECwjAWCVLoVaZy%3DTNRQ6Wk9KWVxdPRiGS8NT%2BPHMJCxbbsEVg%40mail.gmail.com%3E",
      },
      ["CVE-2021-27905"] = {
        "https://nvd.nist.gov/vuln/detail/CVE-2021-27905",
        "https://lists.apache.org/thread.html/r0ddc3a82bd7523b1453cb7a5e09eb5559517145425074a42eb326b10%40%3Cannounce.apache.org%3E",
      },
      ["CVE-2021-29943"] = {
        "https://nvd.nist.gov/vuln/detail/CVE-2021-29943",
        "https://lists.apache.org/thread.html/r91dd0ff556e0c9aab4c92852e0e540c59d4633718ce12881558cf44d%40%3Cusers.solr.apache.org%3E",
      },
      ["CVE-2021-44548"] = {
        "https://nvd.nist.gov/vuln/detail/CVE-2021-44548",
        "https://solr.apache.org/security.html#cve-2021-44548-apache-solr-information-disclosure-vulnerability-through-dataimporthandler",
      },
      ["CVE-2017-12629"] = {
        "https://nvd.nist.gov/vuln/detail/CVE-2017-12629",
        "https://s.apache.org/FJDl",
      },
      ["CVE-2021-29262"] = {
        "https://nvd.nist.gov/vuln/detail/CVE-2021-29262",
        "https://lists.apache.org/thread.html/r536da4c4e4e406f7843461cc754a3d0a3fe575aa576e2b71a9cd57d0%40%3Cannounce.apache.org%3E",
      },
      ["CVE-2019-0192"] = {
        "https://nvd.nist.gov/vuln/detail/CVE-2019-0192",
        "https://www.cve.org/CVERecord?id=CVE-2019-0192",
      },
      ["CVE-2019-12409"] = {
        "https://nvd.nist.gov/vuln/detail/CVE-2019-12409",
        "https://www.cve.org/CVERecord?id=CVE-2019-12409",
      },
    },
  },
  grafana = {
    label = "Grafana",
    default_path = "/api/health",
    extract = extract_grafana,
    rules = {
      {
        id = "CVE-2026-27880",
        has_unverified_prerequisites = true,
        ranges = {
          { max = "12.1.0", max_exclusive = true },
          { min = "12.1.10", max = "12.2.0", max_exclusive = true },
          { min = "12.2.8", max = "12.3.0", max_exclusive = true },
          { min = "12.3.6", max = "12.4.0", max_exclusive = true },
        },
      },
      {
        id = "CVE-2025-41115",
        has_unverified_prerequisites = true,
        ranges = {
          { min = "12.0.0", max = "12.2.1", max_exclusive = true },
        },
      },
    },
    references = {
      ["CVE-2026-27880"] = {
        "https://nvd.nist.gov/vuln/detail/CVE-2026-27880",
        "https://grafana.com/security/security-advisories/cve-2026-27880",
      },
      ["CVE-2025-41115"] = {
        "https://nvd.nist.gov/vuln/detail/CVE-2025-41115",
        "https://www.cve.org/CVERecord?id=CVE-2025-41115",
      },
    },
  },
  kibana = {
    label = "Kibana",
    default_path = "/api/status",
    extract = extract_kibana,
    rules = {
      {
        id = "CVE-2026-33463",
        has_unverified_prerequisites = true,
        ranges = {
          { min = "8.0.0", max = "8.19.16", max_exclusive = true },
          { min = "9.0.0", max = "9.3.5", max_exclusive = true },
        },
      },
      {
        id = "CVE-2018-17246",
        has_unverified_prerequisites = true,
        ranges = {
          { min = "5.0.0", max = "5.6.13", max_exclusive = true },
          { min = "6.0.0", max = "6.4.3", max_exclusive = true },
        },
      },
    },
    references = {
      ["CVE-2026-33463"] = {
        "https://nvd.nist.gov/vuln/detail/CVE-2026-33463",
        "https://discuss.elastic.co/t/8-19-16-9-3-5-security-update-esa-2026-33/386551",
      },
      ["CVE-2018-17246"] = {
        "https://nvd.nist.gov/vuln/detail/CVE-2018-17246",
        "https://discuss.elastic.co/t/elastic-stack-6-4-3-and-5-6-13-security-update/155594",
      },
    },
  },
  ofbiz = {
    label = "Apache OFBiz",
    default_path = "/webtools/control/main",
    extract = extract_ofbiz,
    rules = {
      {
        id = "CVE-2024-45195",
        has_unverified_prerequisites = true,
        ranges = {
          { max = "18.12.16", max_exclusive = true },
        },
      },
    },
    references = {
      ["CVE-2024-45195"] = {
        "https://nvd.nist.gov/vuln/detail/CVE-2024-45195",
        "https://issues.apache.org/jira/browse/OFBIZ-13130",
      },
    },
  },
}

local function is_rule_match(r)
  if type(r) ~= "table" then
    return false
  end
  return r.in_range == true and (r.outcome == "matched" or r.reason == "prerequisites_unverified")
end

-- Reject inconsistent review settings before dispatch. Admission has already
-- typed each declared argument.
local function validate_args(args)
  local product = args.review_product
  if product == nil then
    if args.review_path ~= nil or args.endpoint_ip ~= nil or args.endpoint_port ~= nil then
      return false, "review_path, endpoint_ip and endpoint_port require review_product"
    end
    return true
  end
  if type(product) ~= "string" or not PRODUCT_SPECS[product] then
    return false, "unsupported review_product"
  end
  if type(args.endpoint_ip) ~= "string" or args.endpoint_ip == "" then
    return false, "review_product requires endpoint_ip"
  end
  local port = args.endpoint_port
  if type(port) ~= "number" or port < 1 or port > 65535 or port ~= math.floor(port) then
    return false, "review_product requires endpoint_port in 1..65535"
  end
  if args.review_path ~= nil and not valid_path(args.review_path) then
    return false, "review_path must be an origin-form path without query or fragment"
  end
  return true
end

-- The pinned endpoint is reviewed. Every other endpoint gets the default
-- lifecycle observation. Supplied product, version and CPE facts are ignored.
local function review_selection(target, args)
  local spec = PRODUCT_SPECS[args.review_product]
  if not spec or target.protocol ~= "tcp" or type(target.ip) ~= "string" or target.ip == ""
      or target.ip ~= args.endpoint_ip or target.port ~= args.endpoint_port then
    return nil
  end
  local path = args.review_path or spec.default_path
  return {
    product = args.review_product,
    spec = spec,
    request_path = path .. (spec.query or ""),
    reuse_root = args.review_product == "elasticsearch" and path == "/",
  }
end

local function review_result(product, outcome, reason, extra)
  local data = { product = product, outcome = outcome, reason = reason }
  for k, v in pairs(extra or {}) do
    data[k] = v
  end
  return data
end

-- Returns review observations, review findings and whether the release
-- evaluated cleanly against every rule.
local function evaluate_review(review, view, rules)
  local product, spec = review.product, review.spec
  if view.body_truncated then
    return review_result(product, "unknown", "response_truncated")
  end
  if view.status == 401 or view.status == 403 then
    return review_result(product, "unknown", "auth_required", { http_status = view.status })
  end
  if view.status ~= 200 then
    return review_result(product, "unknown", "unexpected_http_status", { http_status = view.status })
  end

  local resp = { header = view.header_first, body = view.body_slice }
  local raw_version, signal_source, extra_state = spec.extract(resp)
  if not raw_version then
    local reason = (type(extra_state) == "table" and extra_state.err) or "missing_version"
    return review_result(product, "unknown", reason)
  end

  local clean_version, class_err, class_meta = classify_version(raw_version, extra_state)
  if not clean_version then
    if class_err == "backport_risk" and type(class_meta) == "table" then
      return review_result(product, "unknown", "backport_or_custom_build", {
        observed_release = class_meta.raw, signal_source = signal_source, backport_risk = true,
      })
    elseif class_err == "prerelease_version" and type(class_meta) == "table" then
      return review_result(product, "unknown", "prerelease_version", {
        observed_release = class_meta.raw, signal_source = signal_source, backport_risk = false, prerelease = true,
      })
    end
    return review_result(product, "unknown", class_err or "invalid_version", { signal_source = signal_source })
  end

  local m_ok, batch, m_err = pcall(rules.match_rules, clean_version, spec.rules, {
    scheme = "numeric",
    backport_risk = false,
  })
  if not m_ok or type(batch) ~= "table" or m_err ~= nil
    or type(batch.release) ~= "table" or type(batch.results) ~= "table" then
    return review_result(product, "unknown", "release_match_failed", {
      observed_release = clean_version, signal_source = signal_source,
    })
  end

  local canonical = clean_version
  if type(batch.release.canonical) == "string" and batch.release.canonical ~= "" then
    canonical = batch.release.canonical
  end
  if batch.release.backport_risk == true then
    return review_result(product, "unknown", "backport_or_custom_build", {
      observed_release = canonical, signal_source = signal_source, backport_risk = true,
    })
  end
  if type(batch.release.prerelease) == "string" and batch.release.prerelease ~= "" then
    return review_result(product, "unknown", "prerelease_version", {
      observed_release = canonical, signal_source = signal_source, backport_risk = false, prerelease = true,
    })
  end

  local findings = {}
  local seen_cve = {}
  for _, r in ipairs(batch.results) do
    if is_rule_match(r) then
      local cve = r.id
      if type(cve) == "string" and cve ~= "" and not seen_cve[cve] then
        seen_cve[cve] = true
        local match_outcome = type(r.outcome) == "string" and r.outcome ~= "" and r.outcome or "unknown"
        local match_reason = type(r.reason) == "string" and r.reason ~= "" and r.reason or "prerequisites_unverified"
        findings[#findings + 1] = {
          id = "review-" .. string.lower(cve),
          title = string.format("%s %s falls within affected release range for %s (patch review)", spec.label, canonical, cve),
          severity = "info",
          evidence = string.format(
            "Unauthenticated %s endpoint reported release %s matching the advisory range for %s; component, configuration, and backport prerequisites remain unverified.",
            spec.label,
            canonical,
            cve
          ),
          references = spec.references[cve],
          metadata = {
            evidence_class = "affected_release",
            review = true,
            related_cve = cve,
            advisory_id = cve,
            product = product,
            observed_release = canonical,
            match_outcome = match_outcome,
            match_reason = match_reason,
            exploitation_verified = false,
            backport_risk = false,
          },
        }
      end
    end
  end

  local observed = {
    observed_release = canonical, signal_source = signal_source, matched_count = #findings, backport_risk = false,
  }
  if #findings > 0 then
    return review_result(product, "matched_review", nil, observed), findings
  end
  if type(batch.unknown_count) == "number" and batch.unknown_count > 0 then
    observed.matched_count = nil
    return review_result(product, "unknown", "inconclusive_rule_evaluation", observed)
  end
  return review_result(product, "not_vulnerable", nil, observed), nil, true
end

local REVIEW_SUMMARY = {
  matched_review = "The reviewed release falls within affected advisory ranges; prerequisites remain unverified.",
  not_vulnerable = "The reviewed release is outside every affected advisory range.",
  unavailable = "Affected-release review needs the release helper and made no request.",
}

local function observe_review(ctx, review)
  local rules = release_rules()
  if not rules then
    -- Fail closed before any request when the scanner lacks the release helper.
    local obs = review_result(review.product, "unavailable", "release_module_unavailable")
    return {
      assessment = {
        verdict = "unknown", outcome = "unavailable", confidence = "none",
        summary = REVIEW_SUMMARY.unavailable, observations = { affected_release_review = obs },
      },
      reason = { code = "release_module_unavailable", detail = REVIEW_SUMMARY.unavailable },
    }
  end

  local resp = ctx.http_get_selected_origin(review.request_path)
  local observations, findings = {}, {}
  local review_obs, review_findings, clean
  if resp.ok then
    if review.reuse_root then
      local lifecycle = evaluate_lifecycle(resp)
      for k, v in pairs(lifecycle.assessment.observations or {}) do
        observations[k] = v
      end
      observations.lifecycle_outcome = lifecycle.assessment.outcome
      for _, finding in ipairs(lifecycle.findings or {}) do
        findings[#findings + 1] = finding
      end
    end
    review_obs, review_findings, clean = evaluate_review(review, resp, rules)
  else
    review_obs = review_result(review.product, "unknown", "http_request_failed")
  end
  observations.affected_release_review = review_obs
  for _, finding in ipairs(review_findings or {}) do
    findings[#findings + 1] = finding
  end

  local verdict, outcome = "unknown", "inconclusive"
  if #findings > 0 then
    outcome = "matched"
  elseif clean then
    verdict, outcome = "not_vulnerable", "not_matched"
  elseif not resp.ok then
    outcome = "unavailable"
  end
  local summary = REVIEW_SUMMARY[review_obs.outcome]
    or "The affected-release review could not establish an attributable upstream release."
  local result = {
    assessment = {
      verdict = verdict,
      outcome = outcome,
      confidence = (outcome == "matched" or outcome == "not_matched") and "high" or "none",
      summary = summary,
      observations = observations,
    },
    findings = findings,
  }
  if verdict == "unknown" and review_obs.reason then
    result.reason = { code = review_obs.reason, detail = summary }
  end
  return result
end

local function observe(ctx)
  local review = review_selection(ctx.target, ctx.args)
  if review then
    return observe_review(ctx, review)
  end
  local resp = ctx.http_get_selected_origin("/")
  if not resp.ok then
    return assessment("unavailable", "The selected service did not return an HTTP response.")
  end
  return evaluate_lifecycle(resp)
end

local MODULE_SPEC = {
  id = "http-app-release",
  name = "HTTP application release lifecycle",
  transport = "tcp",
  capabilities = { "http.get" },
  limits = { max_requests = 1, max_read_bytes = REVIEW_READ_BYTES },
  validate_args = validate_args,
  observe = observe,
}

return ObservationCore.compose(MODULE_SPEC)
