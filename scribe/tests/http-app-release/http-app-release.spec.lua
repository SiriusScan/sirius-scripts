-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

local POLICY = "https://www.elastic.co/support/eol"
local RELEASES = "https://github.com/elastic/elasticsearch/releases"
local CALENDAR_REVIEWED_ON = "2026-12-24"
-- Last day a still-maintained answer is trusted.
local CALENDAR_VALID_THROUGH = "2027-06-30"
local BUILD_TYPES = { deb = true, rpm = true, docker = true, tar = true, zip = true }

-- Elastic policy sections 2–3. Minor maintenance can end before support for
-- the major. Dates for superseded minors are the replacing GA dates: a 9.x minor
-- ends when the second minor after it ships. Elastic's release API plans the
-- 9.7.0 and 9.8.0 feature freezes for 2027-02-08 and 2027-05-03, and no 8.x or 9.x
-- minor has shipped sooner than 23 days after its freeze. recheck_by is the day
-- before that.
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
  ["9.5"]  = { recheck_by = "2027-03-02" }, -- ends with 9.7
  ["9.6"]  = { recheck_by = "2027-05-25" }, -- ends with 9.8
}

-- GA builds from Elastic's release tags, frozen on CALENDAR_REVIEWED_ON.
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
    26:20261123:c4a373185f14fffc55d2c04c3def6368addab03b 27:20261222:5d1577a0c2f953c0d874566f035376d893662d3b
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
    8:20261215:2097d40679e90ca9c27e06bbe7f2c831fc68c213 9:20261222:1bafa8e5d61acbf87d126443807d3bf50e694aab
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
      or not resp.body_available or resp.body_truncated then return nil end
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

local function assessment(outcome, summary, observations, findings, reason)
  return {
    assessment = {
      verdict = "unknown",
      outcome = outcome,
      confidence = (outcome == "matched" or outcome == "not_matched") and "high" or "none",
      summary = summary,
      observations = observations,
    },
    findings = findings,
    reason = reason,
  }
end

local function observe(ctx)
  local resp = ctx.http_get_selected_origin("/")
  if not resp.ok then
    return assessment("unavailable", "The selected service did not return an HTTP response.")
  end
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
    -- The 9.x maintenance floor is 2027-10-15, plus six months of support. The
    -- 10.0 release can only extend it, so the term is unknown from that day on.
    support_state = "within_published_term"
  end
  local observations = {
    vendor_support_term = support_state,
    vendor_end_of_support_date = term.support,
    deployment_support = "unknown",
    policy_reviewed_on = CALENDAR_REVIEWED_ON,
  }

  local cutoff = term.maintenance
  if cutoff and date > cutoff then
    local summary = "The Elasticsearch release train is past Elastic's published upstream security maintenance term."
    return assessment("matched", summary, observations, {{
      id = "elasticsearch-eol",
      title = "Elasticsearch release has reached upstream end of security support",
      severity = "medium",
      evidence = summary .. " Support calendar reviewed on " .. CALENDAR_REVIEWED_ON .. ".",
      references = { POLICY, RELEASES },
      metadata = {
        product = "Elasticsearch", release = number, edition = "default", build = build,
        source_kind = "elasticsearch_root_info", support_tier = "upstream_security_maintenance",
        end_of_support_date = cutoff, evaluated_at = evaluated_at,
        policy_reviewed_on = CALENDAR_REVIEWED_ON,
      },
    }})
  end
  if date == cutoff then
    return assessment("inconclusive", "The upstream maintenance cutoff is on the observation day.", observations)
  end
  if date <= (term.recheck_by or CALENDAR_VALID_THROUGH) then
    return assessment("not_matched", "The release train was within the published upstream maintenance term.", observations)
  end
  return assessment("inconclusive", "The support calendar is too old to confirm that the release train is still maintained.",
    observations, nil, {
      code = "support_calendar_outdated",
      detail = "The support calendar was reviewed on " .. CALENDAR_REVIEWED_ON .. " and needs updating.",
    })
end

local MODULE_SPEC = {
  id = "http-app-release",
  name = "HTTP application release lifecycle",
  transport = "tcp",
  capabilities = { "http.get" },
  limits = { max_requests = 1, max_read_bytes = 4096 },
  observe = observe,
}

return ObservationCore.compose(MODULE_SPEC)
