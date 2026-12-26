-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- Native Sirius Scribe module for virtualization-public-build (catalog rank 165):
--   - SCRIBE-VIRTUALIZATION-PUBLIC-BUILD-VMWARE-ESXI-EOL (lifecycle)
--
-- Acquires one normal, credential-free, read-only vSphere Web Services
-- RetrieveServiceContent response (POST /sdk, urn:vim25) via the bounded Go
-- "vmware.about" capability on an operator-selected TCP endpoint under the
-- explicit role "esxi-host-management".
--
-- Never performs Login, creates sessions, stores cookies, follows redirects,
-- queries host or VM inventory, guesses resources, or probes features or
-- vulnerabilities. Target inventory (product, version, CPE, banner) and
-- unexpected/forged arguments never establish a positive or clean verdict.
--
-- Build attribution uses exact published build membership corroborated from
-- Broadcom KB 316595 (legacy KB 2143832) and official Broadcom release notes
-- rather than numeric intervals. Unlisted builds, cross-branch or cross-update
-- (version, build) mismatches, contradictory apiVersion updates, and
-- observations predating the matched build's publication date yield
-- inconclusive.
--
-- scribe: {"match":{"protocols":["tcp"]}}

local CALENDAR_REVIEWED_ON = "2026-12-24"
local CALENDAR_VALID_THROUGH = "2027-06-30"
local BUILD_CATALOG_URL = "https://knowledge.broadcom.com/external/article/316595"
local EOTG_LIST_URL = "https://ftpdocs.broadcom.com/cadocs/0/contentimages/Product_EOTG_Dates.pdf"
local LIFECYCLE_PORTAL_URL = "https://support.broadcom.com/group/ecx/productlifecycle"

local REQUIRED_SERVICE_ROLE = "esxi-host-management"

local ALLOWED_ARGS = {
  service_role = true,
}

local SELECTED_SERVICES = {
  [""] = true,
  unknown = true,
  https = true,
  ["ssl/http"] = true,
  http = true,
  ["https-alt"] = true,
  ["vmware-esxi"] = true,
  esxi = true,
  ["vmware-soap"] = true,
  ["vmware-https"] = true,
  ["vmware-hostd"] = true,
}

-- Officially corroborated Broadcom ESXi release branches (6.0 through 9.1)
-- reviewed 2026-12-11. Older branches (4.0-5.5) are intentionally omitted
-- because Broadcom's Product Lifecycle portal is login-gated (HTTP 403) and no
-- live public Broadcom KB states their End of General Support dates.
--
-- Under Broadcom/VMware's lifecycle policy, General Support is the upstream
-- security-support tier (maintenance updates, bug fixes, and security patches).
-- Technical Guidance provides no new security patches or bug fixes and is
-- honored only on valid pre-acquisition VMware contracts (not Broadcom
-- subscription contracts). Paid Extended Support and customer entitlement
-- cannot be determined pre-auth.
local BRANCHES = {
  ["6.0"] = {
    general_support_end = "2020-03-12",
    technical_guidance_end = "2022-03-12",
    tg_legacy_vmware_only = false,
    date_source = "broadcom_kb_318892",
    lifecycle_url = "https://knowledge.broadcom.com/external/article/318892",
  },
  ["6.5"] = {
    general_support_end = "2022-10-15",
    technical_guidance_end = "2023-11-15",
    tg_legacy_vmware_only = false,
    date_source = "broadcom_kb_326984",
    lifecycle_url = "https://knowledge.broadcom.com/external/article/326984",
  },
  ["6.7"] = {
    general_support_end = "2022-10-15",
    technical_guidance_end = "2023-11-15",
    tg_legacy_vmware_only = false,
    date_source = "broadcom_kb_326984",
    lifecycle_url = "https://knowledge.broadcom.com/external/article/326984",
  },
  ["7.0"] = {
    general_support_end = "2025-10-02",
    technical_guidance_end = "2027-04-02",
    tg_legacy_vmware_only = true,
    date_source = "broadcom_kb_415405",
    lifecycle_url = "https://knowledge.broadcom.com/external/article/415405",
  },
  ["8.0"] = {
    general_support_end = "2027-10-11",
    technical_guidance_end = "2029-10-11",
    tg_legacy_vmware_only = true,
    date_source = "broadcom_kb_459135",
    lifecycle_url = "https://knowledge.broadcom.com/external/article/459135",
  },
  ["9.0"] = {
    general_support_end = "2027-09-17",
    technical_guidance_end = nil,
    tg_legacy_vmware_only = false,
    date_source = "broadcom_vcf_blog_2026_10_13",
    lifecycle_url = "https://blogs.vmware.com/cloud-foundation/2026/10/13/customer-favorite-capabilities-accelerating-your-path-to-vcf-9-1-1/",
  },
  ["9.1"] = {
    -- Broadcom's public Oct 13, 2026 blog gives month precision ("August 2028");
    -- exact day is behind the login-gated Broadcom Product Lifecycle portal.
    general_support_end = "2028-08",
    general_support_end_month_only = true,
    technical_guidance_end = nil,
    tg_legacy_vmware_only = false,
    date_source = "broadcom_vcf_blog_2026_10_13_month_only",
    lifecycle_url = "https://blogs.vmware.com/cloud-foundation/2026/10/13/customer-favorite-capabilities-accelerating-your-path-to-vcf-9-1-1/",
  },
}

-- Exact documented ESXi builds corroborated from Broadcom KB 316595 (legacy
-- KB 2143832) and official Broadcom release-notes PDFs (esxi650-202403001.pdf,
-- esxi670-202403001.pdf).
--
-- Format per entry:
--   build:branch:version:api_update:published[:patch4][:ext]
-- where:
--   branch     = major.minor lifecycle branch
--   version    = exact 3-part AboutInfo.version (major.minor.update/maint)
--   api_update = expected 3rd component of AboutInfo.apiVersion when present
--                ("-" means 6.0/6.5 2-part apiVersion; integer means exact
--                update/maintenance level for 6.7/7.0/8.0/9.x)
--   published  = YYYY-MM-DD first publication date from Broadcom KB 316595 /
--                official Broadcom release notes
--   patch4     = optional exact 4th version component for 9.x (e.g. 0100)
--   ext        = "ext" for official post-EOGS Extended Support patch builds
local PUBLISHED_BUILD_ROWS = [[
  2494585:6.0:6.0.0:-:2015-03-12
  2615704:6.0:6.0.0:-:2015-04-09
  2715440:6.0:6.0.0:-:2015-05-14
  2809209:6.0:6.0.0:-:2015-07-07
  3029758:6.0:6.0.0:-:2015-09-10
  3073146:6.0:6.0.0:-:2015-10-06
  3247720:6.0:6.0.0:-:2015-11-25
  3380124:6.0:6.0.0:-:2016-01-07
  3568940:6.0:6.0.0:-:2016-02-23
  3620759:6.0:6.0.0:-:2016-03-16
  3825889:6.0:6.0.0:-:2016-05-12
  4192238:6.0:6.0.0:-:2016-08-04
  4510822:6.0:6.0.0:-:2016-10-17
  4600944:6.0:6.0.0:-:2016-11-22
  5050593:6.0:6.0.0:-:2017-02-24
  5224934:6.0:6.0.0:-:2017-03-28
  5251621:6.0:6.0.0:-:2017-03-28
  5251623:6.0:6.0.0:-:2017-03-28
  5572656:6.0:6.0.0:-:2017-06-06
  6765062:6.0:6.0.0:-:2017-10-05
  6921384:6.0:6.0.0:-:2017-11-09
  7504637:6.0:6.0.0:-:2018-01-09
  7967664:6.0:6.0.0:-:2018-03-20
  8934903:6.0:6.0.0:-:2018-06-28
  9239799:6.0:6.0.0:-:2018-07-26
  9313334:6.0:6.0.0:-:2018-08-14
  9919195:6.0:6.0.0:-:2018-09-13
  10474991:6.0:6.0.0:-:2018-10-23
  10719132:6.0:6.0.0:-:2018-11-09
  13003896:6.0:6.0.0:-:2019-03-28
  13635687:6.0:6.0.0:-:2019-05-14
  14513180:6.0:6.0.0:-:2019-09-12
  15018929:6.0:6.0.0:-:2019-11-12
  15169789:6.0:6.0.0:-:2019-12-05
  15517548:6.0:6.0.0:-:2020-02-20

  4564106:6.5:6.5.0:-:2016-11-15
  4887370:6.5:6.5.0:-:2017-02-02
  5146843:6.5:6.5.0:-:2017-03-09
  5146846:6.5:6.5.0:-:2017-03-09
  5224529:6.5:6.5.0:-:2017-03-28
  5310538:6.5:6.5.0:-:2017-04-18
  5969303:6.5:6.5.0:-:2017-07-27
  6765664:6.5:6.5.0:-:2017-10-05
  7388607:6.5:6.5.0:-:2017-12-19
  7967591:6.5:6.5.0:-:2018-03-20
  8294253:6.5:6.5.0:-:2018-05-03
  8935087:6.5:6.5.0:-:2018-06-28
  9298722:6.5:6.5.0:-:2018-08-14
  10175896:6.5:6.5.0:-:2018-10-02
  10390116:6.5:6.5.0:-:2018-10-23
  10719125:6.5:6.5.0:-:2018-11-09
  10884925:6.5:6.5.0:-:2018-11-29
  11925212:6.5:6.5.0:-:2019-01-31
  13004031:6.5:6.5.0:-:2019-03-28
  13635690:6.5:6.5.0:-:2019-05-14
  13932383:6.5:6.5.0:-:2019-07-02
  14320405:6.5:6.5.0:-:2019-08-20
  14874964:6.5:6.5.0:-:2019-10-24
  14990892:6.5:6.5.0:-:2019-11-12
  15177306:6.5:6.5.0:-:2019-12-05
  15256549:6.5:6.5.0:-:2019-12-19
  16207673:6.5:6.5.0:-:2020-05-28
  16389870:6.5:6.5.0:-:2020-06-30
  16576891:6.5:6.5.0:-:2020-07-30
  16901156:6.5:6.5.0:-:2020-10-15
  17097218:6.5:6.5.0:-:2020-11-04
  17167537:6.5:6.5.0:-:2020-11-19
  17477841:6.5:6.5.0:-:2021-02-23
  18071574:6.5:6.5.0:-:2021-07-13
  18678235:6.5:6.5.0:-:2021-10-12
  19092475:6.5:6.5.0:-:2022-02-15
  19588618:6.5:6.5.0:-:2022-05-12
  19997716:6.5:6.5.0:-:2022-07-12
  20502893:6.5:6.5.0:-:2022-10-06
  23084120:6.5:6.5.0:-:2024-03-05::ext

  8169922:6.7:6.7.0:0:2018-04-17
  8941472:6.7:6.7.0:0:2018-06-28
  9214924:6.7:6.7.0:0:2018-07-26
  9484548:6.7:6.7.0:0:2018-08-14
  10176752:6.7:6.7.0:0:2018-10-02
  10302608:6.7:6.7.0:1:2018-10-16
  10764712:6.7:6.7.0:1:2018-11-09
  11675023:6.7:6.7.0:1:2019-01-17
  13004448:6.7:6.7.0:1:2019-03-28
  13006603:6.7:6.7.0:2:2019-04-11
  13473784:6.7:6.7.0:2:2019-04-30
  13644319:6.7:6.7.0:2:2019-05-14
  13981272:6.7:6.7.0:2:2019-06-20
  14320388:6.7:6.7.0:3:2019-08-20
  15018017:6.7:6.7.0:3:2019-11-12
  15160138:6.7:6.7.0:3:2019-12-05
  15820472:6.7:6.7.0:3:2020-04-07
  16075168:6.7:6.7.0:3:2020-04-28
  16316930:6.7:6.7.0:3:2020-06-09
  16713306:6.7:6.7.0:3:2020-08-20
  16773714:6.7:6.7.0:3:2020-10-15
  17098360:6.7:6.7.0:3:2020-11-04
  17167734:6.7:6.7.0:3:2020-11-19
  17499825:6.7:6.7.0:3:2021-02-23
  17700523:6.7:6.7.0:3:2021-03-18
  18828794:6.7:6.7.0:3:2021-11-23
  19195723:6.7:6.7.0:3:2022-01-25
  19898906:6.7:6.7.0:3:2022-06-14
  19997733:6.7:6.7.0:3:2022-07-12
  20497097:6.7:6.7.0:3:2022-10-06
  23084122:6.7:6.7.0:3:2024-03-05::ext

  15843807:7.0:7.0.0:0:2020-04-02
  16324942:7.0:7.0.0:0:2020-06-23
  16850804:7.0:7.0.1:1:2020-10-06
  17119627:7.0:7.0.1:1:2020-11-04
  17168206:7.0:7.0.1:1:2020-11-19
  17325551:7.0:7.0.1:1:2020-12-17
  17551050:7.0:7.0.1:1:2021-02-02
  19324898:7.0:7.0.1:1:2022-02-15
  17630552:7.0:7.0.2:2:2021-03-09
  17867351:7.0:7.0.2:2:2021-04-29
  18426014:7.0:7.0.2:2:2021-08-24
  18538813:7.0:7.0.2:2:2021-09-14
  19290878:7.0:7.0.2:2:2022-02-15
  19193900:7.0:7.0.3:3:2022-01-27
  19482537:7.0:7.0.3:3:2022-03-29
  19898904:7.0:7.0.3:3:2022-06-14
  20036589:7.0:7.0.3:3:2022-07-12
  20328353:7.0:7.0.3:3:2022-09-01
  20842708:7.0:7.0.3:3:2022-12-08
  21053776:7.0:7.0.3:3:2023-01-31
  21313628:7.0:7.0.3:3:2023-02-21
  21424296:7.0:7.0.3:3:2023-03-30
  21686933:7.0:7.0.3:3:2023-05-03
  21930508:7.0:7.0.3:3:2023-07-07
  22348816:7.0:7.0.3:3:2023-09-28
  23307199:7.0:7.0.3:3:2024-04-11
  23794027:7.0:7.0.3:3:2024-05-21
  24411414:7.0:7.0.3:3:2024-12-12
  24585291:7.0:7.0.3:3:2025-03-04
  24723872:7.0:7.0.3:3:2025-05-20
  24784741:7.0:7.0.3:3:2025-07-15

  20513097:8.0:8.0.0:0:2022-10-11
  20842819:8.0:8.0.0:0:2022-12-08
  21203435:8.0:8.0.0:0:2023-02-14
  21493926:8.0:8.0.0:0:2023-03-30
  24118393:8.0:8.0.0:0:2024-10-07
  24569005:8.0:8.0.0:0:2025-03-11
  24814147:8.0:8.0.0:0:2025-07-15
  25191479:8.0:8.0.0:0:2026-02-13
  21495797:8.0:8.0.1:1:2023-04-18
  21813344:8.0:8.0.1:1:2023-06-01
  22088125:8.0:8.0.1:1:2023-07-27
  23299997:8.0:8.0.1:1:2024-03-05
  22380479:8.0:8.0.2:2:2023-09-21
  23305546:8.0:8.0.2:2:2024-02-29
  23825572:8.0:8.0.2:2:2024-05-21
  24585300:8.0:8.0.2:2:2025-03-04
  24789317:8.0:8.0.2:2:2025-07-15
  25626445:8.0:8.0.2:2:2026-08-03
  24022510:8.0:8.0.3:3:2024-06-25
  24280767:8.0:8.0.3:3:2024-09-17
  24414501:8.0:8.0.3:3:2024-12-12
  24585383:8.0:8.0.3:3:2025-03-04
  24674464:8.0:8.0.3:3:2025-04-10
  24784735:8.0:8.0.3:3:2025-07-15
  24859861:8.0:8.0.3:3:2025-07-29
  25067014:8.0:8.0.3:3:2025-12-15
  25205845:8.0:8.0.3:3:2026-02-24
  25429389:8.0:8.0.3:3:2026-05-27
  25595708:8.0:8.0.3:3:2026-07-29
  25926933:8.0:8.0.3:3:2026-11-19

  24755229:9.0:9.0.0:0:2025-06-17:0
  24813472:9.0:9.0.0:0:2025-07-15:0100
  24957456:9.0:9.0.1:1:2025-09-29:0
  25148076:9.0:9.0.2:2:2026-01-20:0
  25595025:9.0:9.0.2:2:2026-07-26:0100
  25953133:9.0:9.0.2:2:2026-11-24:0200

  25370933:9.1:9.1.0:0:2026-05-12:0
  25433460:9.1:9.1.0:0:2026-06-05:0100
  25557999:9.1:9.1.0:0:2026-07-13:0200
  25714478:9.1:9.1.1:1:2026-09-03:0
  25782009:9.1:9.1.1:1:2026-10-12:0100
  25946735:9.1:9.1.2:2:2026-11-24:0
]]

local PUBLISHED_BUILDS = {}
for row in PUBLISHED_BUILD_ROWS:gmatch("%S+") do
  local fields = {}
  for part in (row .. ":"):gmatch("([^:]*):") do
    fields[#fields + 1] = part
  end
  local b_id = fields[1]
  local b_branch = fields[2]
  local b_version = fields[3]
  local b_api_update = fields[4] ~= "-" and tonumber(fields[4]) or nil
  local b_published = fields[5]
  local b_patch4 = fields[6] ~= "" and fields[6] or nil
  local b_ext = fields[7] == "ext"
  PUBLISHED_BUILDS[b_id] = {
    branch = b_branch,
    version = b_version,
    api_update = b_api_update,
    published = b_published,
    patch4 = b_patch4,
    extended = b_ext,
  }
end

local function selected(target)
  if type(target) ~= "table" or target.protocol ~= "tcp"
      or type(target.port) ~= "number" or math.type(target.port) ~= "integer"
      or target.port < 1 or target.port > 65535 then
    return false
  end
  local state = type(target.state) == "string" and target.state:lower() or ""
  if state ~= "" and state ~= "open" then
    return false
  end
  local service = type(target.service) == "string" and target.service:lower() or ""
  return SELECTED_SERVICES[service] == true
end

local function make_result(outcome, reason, observations)
  return {
    verdict = "unknown",
    data = {
      outcome = outcome,
      reason = reason,
      observations = observations,
    },
  }
end

local function parse_nonneg_int(token)
  if type(token) ~= "string" or not token:match("^[0-9]+$") then
    return nil
  end
  if #token > 1 and token:sub(1, 1) == "0" then
    return nil
  end
  local num = tonumber(token)
  if not num or math.type(num) ~= "integer" or num < 0 then
    return nil
  end
  return num
end

local function parse_esxi_version(version)
  if type(version) ~= "string" then
    return nil
  end
  local parts = {}
  for part in (version .. "."):gmatch("([^.]*)%.") do
    parts[#parts + 1] = part
  end
  if #parts ~= 3 and #parts ~= 4 then
    return nil
  end
  local major = parse_nonneg_int(parts[1])
  local minor = parse_nonneg_int(parts[2])
  local update = parse_nonneg_int(parts[3])
  if major == nil or minor == nil or update == nil then
    return nil
  end
  local patch4 = nil
  if #parts == 4 then
    -- 9.x four-part VCF version strings allow zero-padded patch tokens such as
    -- "0100" / "0200" or "0". Earlier releases only use 3-part versions.
    if major < 9 or not parts[4]:match("^[0-9]+$") or #parts[4] > 4 then
      return nil
    end
    patch4 = parts[4]
  end
  return major, minor, update, patch4
end

local function parse_api_version(api_version)
  if type(api_version) ~= "string" then
    return nil
  end
  local parts = {}
  for part in (api_version .. "."):gmatch("([^.]*)%.") do
    parts[#parts + 1] = part
  end
  if #parts < 2 or #parts > 4 then
    return nil
  end
  local nums = {}
  for i = 1, #parts do
    local n = parse_nonneg_int(parts[i])
    if n == nil then
      return nil
    end
    nums[i] = n
  end
  return nums[1], nums[2], nums[3], nums[4]
end

local function parse_build_number(build)
  if type(build) ~= "string" or not build:match("^[1-9][0-9]*$") or #build > 12 then
    return nil
  end
  local n = tonumber(build)
  if not n or math.type(n) ~= "integer" or n <= 0 then
    return nil
  end
  return n
end

local function validate_role_args(args)
  if args == nil then
    return nil, "explicit_service_role_required"
  end
  if type(args) ~= "table" then
    return nil, "invalid_policy_arguments"
  end
  for k, _ in pairs(args) do
    if not ALLOWED_ARGS[k] then
      return nil, "unexpected_policy_argument"
    end
  end
  local role = args.service_role
  if role == nil then
    return nil, "explicit_service_role_required"
  end
  if role ~= REQUIRED_SERVICE_ROLE then
    return nil, "unsupported_service_role"
  end
  return role, nil
end

return {
  api_version = 1,
  rule = selected,
  action = function(target, args)
    if not selected(target) then
      return make_result("inconclusive", "endpoint_not_selected")
    end

    -- Enforce explicit operator role before making any network request.
    local service_role, role_err = validate_role_args(args)
    if role_err ~= nil then
      return make_result("inconclusive", role_err, {
        schema_version = 1,
        source_kind = "vmware_vim25_retrieve_service_content",
        required_service_role = REQUIRED_SERVICE_ROLE,
      })
    end

    local ok, reply = pcall(sirius.call, "vmware.about")
    if not ok or type(reply) ~= "table" then
      return make_result("unavailable", "vmware_about_unavailable", {
        schema_version = 1,
        service_role = service_role,
        source_kind = "vmware_vim25_retrieve_service_content",
      })
    end

    local observed_at = reply.observed_at
    local base_obs = {
      schema_version = 1,
      service_role = service_role,
      source_kind = "vmware_vim25_retrieve_service_content",
      http_status = reply.http_status,
      transport_encrypted = reply.transport_encrypted == true,
      evaluated_at = observed_at,
      policy_reviewed_on = CALENDAR_REVIEWED_ON,
      edition = "unknown",
    }

    if reply.observation_complete ~= true then
      if reply.soap_fault == true then
        base_obs.soap_fault = true
      end
      local reason = type(reply.failure_reason) == "string" and reply.failure_reason ~= ""
        and reply.failure_reason or "vmware_about_incomplete"
      return make_result("inconclusive", reason, base_obs)
    end

    local day = type(observed_at) == "string"
      and observed_at:match("^(%d%d%d%d%-%d%d%-%d%d)T%d%d:%d%d:%d%dZ$")
    if not day or observed_at < "2023-01-01T00:00:00Z" or day >= "2038-01-01" then
      return make_result("inconclusive", "unsupported_clock", base_obs)
    end

    if reply.proxy_header_present == true then
      return make_result("inconclusive", "intermediary_proxy_detected", base_obs)
    end
    if reply.session_cookie_present == true then
      return make_result("inconclusive", "unexpected_session_cookie", base_obs)
    end
    if type(reply.unknown_about_field_count) == "number" and reply.unknown_about_field_count > 0 then
      return make_result("inconclusive", "unrecognized_about_field", base_obs)
    end

    local api_type = type(reply.api_type) == "string" and reply.api_type or ""
    local product_line_id = type(reply.product_line_id) == "string" and reply.product_line_id or ""
    local os_type = type(reply.os_type) == "string" and reply.os_type or ""
    local name = type(reply.name) == "string" and reply.name or ""
    local full_name = type(reply.full_name) == "string" and reply.full_name or ""
    local vendor = type(reply.vendor) == "string" and reply.vendor or ""
    local version = type(reply.version) == "string" and reply.version or ""
    local build = type(reply.build) == "string" and reply.build or ""
    local api_version = type(reply.api_version) == "string" and reply.api_version or ""
    local license_product_name = type(reply.license_product_name) == "string" and reply.license_product_name or ""
    local license_product_version = type(reply.license_product_version) == "string" and reply.license_product_version or ""

    base_obs.api_type = api_type
    base_obs.product_line_id = product_line_id
    base_obs.os_type = os_type

    -- Strictly distinguish ESXi/hostd from vCenter and other VMware or non-VMware software.
    if api_type == "VirtualCenter" or product_line_id == "vpx"
        or license_product_name == "VMware VirtualCenter Server" then
      return make_result("inconclusive", "vcenter_server_not_esxi_host", base_obs)
    end
    if product_line_id == "esxio" then
      return make_result("inconclusive", "esxio_dpu_not_standard_esxi_host", base_obs)
    end
    if product_line_id == "esx" then
      return make_result("inconclusive", "legacy_esx_classic_product_line", base_obs)
    end
    if product_line_id == "gsx" then
      return make_result("inconclusive", "vmware_server_gsx_not_esxi", base_obs)
    end
    if api_type ~= "HostAgent" or product_line_id ~= "embeddedEsx" then
      return make_result("inconclusive", "non_esxi_product_line", base_obs)
    end
    if os_type == "vmnix-arm64" then
      return make_result("inconclusive", "unsupported_esxi_arm64_architecture", base_obs)
    end
    if os_type ~= "vmnix-x86" then
      return make_result("inconclusive", "non_esxi_os_type", base_obs)
    end
    if reply.instance_uuid_present == true then
      return make_result("inconclusive", "unexpected_instance_uuid_on_hostd", base_obs)
    end
    if license_product_name ~= "" and license_product_name ~= "VMware ESX Server" then
      return make_result("inconclusive", "unexpected_license_product_name", base_obs)
    end

    -- Verify exact version, build, and cross-field corroboration.
    local major, minor, update, patch4 = parse_esxi_version(version)
    if major == nil or minor == nil or update == nil then
      return make_result("inconclusive", "invalid_esxi_version", base_obs)
    end
    if major <= 8 then
      if vendor ~= "VMware, Inc." then
        return make_result("inconclusive", "unexpected_vendor_identity", base_obs)
      end
      if name ~= "VMware ESXi" then
        return make_result("inconclusive", "unexpected_product_name", base_obs)
      end
    else
      if vendor ~= "VMware, Inc." and vendor ~= "Broadcom, Inc." then
        return make_result("inconclusive", "unexpected_vendor_identity", base_obs)
      end
      if name ~= "VMware ESXi" and name ~= "VMware ESX" then
        return make_result("inconclusive", "unexpected_product_name", base_obs)
      end
    end
    local build_num = parse_build_number(build)
    if build_num == nil then
      return make_result("inconclusive", "invalid_esxi_build", base_obs)
    end
    if full_name ~= (name .. " " .. version .. " build-" .. build) then
      return make_result("inconclusive", "full_name_mismatch", base_obs)
    end
    local api_major, api_minor, api_update = parse_api_version(api_version)
    if api_major ~= major or api_minor ~= minor then
      return make_result("inconclusive", "api_version_mismatch", base_obs)
    end
    if major >= 7 and api_update ~= nil and api_update ~= update then
      return make_result("inconclusive", "api_version_mismatch", base_obs)
    end
    if license_product_version ~= "" then
      local lic_major_s, lic_minor_s = license_product_version:match("^([0-9]+)%.([0-9]+)$")
      local lic_major = parse_nonneg_int(lic_major_s)
      local lic_minor = parse_nonneg_int(lic_minor_s)
      if lic_major ~= major or lic_minor == nil then
        return make_result("inconclusive", "license_product_version_mismatch", base_obs)
      end
    end

    local branch_key = tostring(major) .. "." .. tostring(minor)
    local version_3part = branch_key .. "." .. tostring(update)
    local branch = BRANCHES[branch_key]
    base_obs.release = branch_key
    base_obs.version = version
    base_obs.build = build
    base_obs.api_version = api_version

    if not branch then
      return make_result("inconclusive", "branch_outside_published_catalog", base_obs)
    end

    -- Exact documented build membership and (version/update, build) tuple verification.
    local entry = PUBLISHED_BUILDS[build]
    if not entry then
      return make_result("inconclusive", "build_not_in_published_catalog", base_obs)
    end
    if entry.branch ~= branch_key or entry.version ~= version_3part then
      return make_result("inconclusive", "version_build_mismatch", base_obs)
    end
    if patch4 ~= nil and patch4 ~= entry.patch4 then
      return make_result("inconclusive", "version_build_mismatch", base_obs)
    end
    if entry.api_update ~= nil then
      if api_update ~= nil then
        if api_update ~= entry.api_update then
          return make_result("inconclusive", "api_version_mismatch", base_obs)
        end
      elseif entry.api_update ~= 0 then
        -- Builds from U1+ on 6.7 / 7.0+ declare a non-zero update in apiVersion.
        return make_result("inconclusive", "api_version_mismatch", base_obs)
      end
    elseif api_update ~= nil and api_update ~= 0 then
      return make_result("inconclusive", "api_version_mismatch", base_obs)
    end

    -- Observation must not predate the matched build's first publication date.
    base_obs.build_published_date = entry.published
    if day < entry.published then
      return make_result("inconclusive", "observation_precedes_build_publication_date", base_obs)
    end

    local general_support_ended = false
    if branch.general_support_end_month_only then
      -- The day is unknown, so only the end month itself is undecided.
      local month = day:sub(1, 7)
      if month == branch.general_support_end then
        return make_result("inconclusive", "support_cutoff_imprecise", base_obs)
      end
      general_support_ended = month > branch.general_support_end
    else
      if day == branch.general_support_end then
        return make_result("inconclusive", "support_cutoff_boundary_day", base_obs)
      end
      general_support_ended = day > branch.general_support_end
    end

    local tg_end = branch.technical_guidance_end
    local tg_ended = nil
    local lifecycle_phase = "general_support"
    if tg_end ~= nil then
      if day > tg_end then
        tg_ended = true
      elseif day < tg_end then
        tg_ended = false
      end
    end
    if general_support_ended then
      if tg_end ~= nil and day <= tg_end then
        lifecycle_phase = "technical_guidance_no_security_patches"
      else
        lifecycle_phase = "end_of_service_life"
      end
    end

    local is_extended_build = entry.extended == true
    local evidence = {
      schema_version = 1,
      catalog_condition_id = "SCRIBE-VIRTUALIZATION-PUBLIC-BUILD-VMWARE-ESXI-EOL",
      evidence_class = "lifecycle",
      decision_scope = "upstream_lifecycle_observation",
      service_role = service_role,
      source_kind = "vmware_vim25_retrieve_service_content",
      product = "VMware ESXi",
      product_line_id = product_line_id,
      api_type = api_type,
      os_type = os_type,
      release = branch_key,
      version = version,
      build = build,
      build_published_date = entry.published,
      api_version = api_version,
      edition = "unknown",
      support_tier = "upstream_general_support",
      lifecycle_phase = lifecycle_phase,
      general_support_end_date = branch.general_support_end,
      end_of_support_date = branch.general_support_end,
      general_support_ended = general_support_ended,
      security_support_ended = general_support_ended,
      technical_guidance_includes_security_patches = false,
      technical_guidance_legacy_vmware_only = branch.tg_legacy_vmware_only == true,
      extended_support_build_observed = is_extended_build,
      extended_support_entitlement_verified = false,
      deployment_support_verified = false,
      prerequisites_verified = true,
      transport_encrypted = reply.transport_encrypted == true,
      evaluated_at = observed_at,
      policy_reviewed_on = CALENDAR_REVIEWED_ON,
      official_date_source = branch.date_source,
    }
    if tg_end ~= nil then
      evidence.technical_guidance_end_date = tg_end
      if tg_ended ~= nil then
        evidence.technical_guidance_ended = tg_ended
      end
    end

    if not general_support_ended then
      -- Broadcom can still change the end date of a supported branch.
      if day > CALENDAR_VALID_THROUGH then
        return make_result("inconclusive", "support_calendar_outdated", evidence)
      end
      return make_result("not_matched", "general_support_active", evidence)
    end

    local tg_note
    if tg_end ~= nil and day <= tg_end then
      if branch.tg_legacy_vmware_only then
        tg_note = " Technical Guidance runs through " .. tg_end
          .. " for valid legacy VMware contracts only (does not apply to Broadcom contracts and includes no new security patches)."
      else
        tg_note = " Technical Guidance runs through " .. tg_end .. " with no new security patches."
      end
    elseif tg_end ~= nil then
      tg_note = " Technical Guidance also ended on " .. tg_end .. "."
    else
      tg_note = ""
    end

    local ext_note = is_extended_build
      and " Observed build is a post-EOGS Extended Support patch; active customer Extended Support entitlement, edition, and deployment support cannot be verified pre-auth."
      or " Edition, paid Extended Support, and customer support entitlement cannot be verified pre-auth."

    local refs = { branch.lifecycle_url, BUILD_CATALOG_URL }
    if branch.lifecycle_url ~= EOTG_LIST_URL and tg_end ~= nil then
      refs[#refs + 1] = EOTG_LIST_URL
    end
    refs[#refs + 1] = LIFECYCLE_PORTAL_URL

    local output = make_result("matched", "upstream_end_of_security_support_reached", evidence)
    output.findings = {
      {
        id = "vmware-esxi-eol",
        title = "VMware ESXi release has reached upstream end of security support",
        severity = "info",
        evidence = "VMware ESXi " .. version .. " (branch " .. branch_key .. ", build " .. build
          .. ", published " .. entry.published .. ", productLineId=embeddedEsx, apiType=HostAgent)"
          .. " was observed via RetrieveServiceContent. Upstream General Support (security patches) ended on "
          .. branch.general_support_end .. "." .. tg_note .. ext_note
          .. " Support calendar reviewed on " .. CALENDAR_REVIEWED_ON .. ".",
        references = refs,
        metadata = evidence,
      },
    }
    return output
  end,
}
