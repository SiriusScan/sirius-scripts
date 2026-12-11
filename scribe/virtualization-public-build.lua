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
-- scribe: {"match":{"protocols":["tcp"]}}

local POLICY_REVIEWED_ON = "2026-12-11"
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

-- Official VMware/Broadcom ESXi release branches, published KB 316595 (legacy
-- KB 2143832) build ranges, and upstream lifecycle dates reviewed 2026-12-11.
--
-- Under Broadcom/VMware's lifecycle policy, General Support is the upstream
-- security-support tier (maintenance updates, bug fixes, and security patches).
-- Technical Guidance provides no new security patches or bug fixes and is
-- honored only on valid pre-acquisition VMware contracts (not Broadcom
-- subscription contracts). Paid Extended Support and customer entitlement
-- cannot be determined pre-auth.
local BRANCHES = {
  ["4.0"] = {
    released = "2009-05-21",
    ranges = { { 164009, 2167889 } },
    general_support_end = "2014-05-21",
    technical_guidance_end = "2016-05-21",
    tg_legacy_vmware_only = false,
    date_source = "vmware_lifecycle_matrix_archive_and_broadcom_eotg_pdf",
    lifecycle_url = EOTG_LIST_URL,
  },
  ["4.1"] = {
    released = "2010-07-13",
    ranges = { { 260247, 2168595 } },
    general_support_end = "2014-05-21",
    technical_guidance_end = "2016-05-21",
    tg_legacy_vmware_only = false,
    date_source = "vmware_lifecycle_matrix_archive_and_broadcom_eotg_pdf",
    lifecycle_url = EOTG_LIST_URL,
  },
  ["5.0"] = {
    released = "2011-08-24",
    ranges = { { 469512, 3982828 } },
    general_support_end = "2016-08-24",
    technical_guidance_end = "2018-08-24",
    tg_legacy_vmware_only = false,
    date_source = "vmware_lifecycle_matrix_archive_and_broadcom_eotg_pdf",
    lifecycle_url = EOTG_LIST_URL,
  },
  ["5.1"] = {
    released = "2012-09-10",
    ranges = { { 799733, 3872664 } },
    general_support_end = "2016-08-24",
    technical_guidance_end = "2018-08-24",
    tg_legacy_vmware_only = false,
    date_source = "vmware_lifecycle_matrix_archive_and_broadcom_eotg_pdf",
    lifecycle_url = EOTG_LIST_URL,
  },
  ["5.5"] = {
    released = "2013-09-19",
    ranges = { { 1331820, 9919047 } },
    general_support_end = "2018-09-19",
    technical_guidance_end = "2020-09-19",
    tg_legacy_vmware_only = false,
    date_source = "vmware_lifecycle_matrix_archive_and_broadcom_eotg_pdf",
    lifecycle_url = EOTG_LIST_URL,
  },
  ["6.0"] = {
    released = "2015-03-12",
    ranges = { { 2494585, 15517548 } },
    general_support_end = "2020-03-12",
    technical_guidance_end = "2022-03-12",
    tg_legacy_vmware_only = false,
    date_source = "broadcom_kb_318892",
    lifecycle_url = "https://knowledge.broadcom.com/external/article/318892",
  },
  ["6.5"] = {
    released = "2016-11-15",
    ranges = { { 4564106, 20502893 } },
    extended_support_builds = { [23084120] = true },
    general_support_end = "2022-10-15",
    technical_guidance_end = "2023-11-15",
    tg_legacy_vmware_only = false,
    date_source = "broadcom_kb_326984",
    lifecycle_url = "https://knowledge.broadcom.com/external/article/326984",
  },
  ["6.7"] = {
    released = "2018-04-17",
    ranges = { { 8169922, 20497097 } },
    extended_support_builds = { [23084122] = true, [24514018] = true },
    general_support_end = "2022-10-15",
    technical_guidance_end = "2023-11-15",
    tg_legacy_vmware_only = false,
    date_source = "broadcom_kb_326984",
    lifecycle_url = "https://knowledge.broadcom.com/external/article/326984",
  },
  ["7.0"] = {
    released = "2020-04-02",
    ranges = { { 15843807, 24784741 } },
    general_support_end = "2025-10-02",
    technical_guidance_end = "2027-04-02",
    tg_legacy_vmware_only = true,
    date_source = "broadcom_kb_415405",
    lifecycle_url = "https://knowledge.broadcom.com/external/article/415405",
  },
  ["8.0"] = {
    released = "2022-10-11",
    ranges = { { 20513097, 25926933 } },
    general_support_end = "2027-10-11",
    technical_guidance_end = "2029-10-11",
    tg_legacy_vmware_only = true,
    date_source = "broadcom_kb_459135",
    lifecycle_url = "https://knowledge.broadcom.com/external/article/459135",
  },
  ["9.0"] = {
    released = "2025-06-17",
    ranges = { { 24755229, 25953133 } },
    general_support_end = "2027-09-17",
    technical_guidance_end = nil,
    tg_legacy_vmware_only = false,
    date_source = "broadcom_vcf_blog_2026_10_13",
    lifecycle_url = "https://blogs.vmware.com/cloud-foundation/2026/10/13/customer-favorite-capabilities-accelerating-your-path-to-vcf-9-1-1/",
  },
  ["9.1"] = {
    released = "2026-05-12",
    ranges = { { 25370933, 25946735 } },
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

local function parse_api_major_minor(api_version)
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
  return nums[1], nums[2]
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

local function match_published_build(branch, build_num)
  for _, span in ipairs(branch.ranges) do
    if build_num >= span[1] and build_num <= span[2] then
      return true, false
    end
  end
  if branch.extended_support_builds and branch.extended_support_builds[build_num] then
    return true, true
  end
  return false, false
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
      policy_reviewed_on = POLICY_REVIEWED_ON,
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
    if not day or observed_at < "2023-01-01T00:00:00Z" or observed_at >= "2027-01-01T00:00:00Z" then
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
    if vendor ~= "VMware, Inc." then
      return make_result("inconclusive", "unexpected_vendor_identity", base_obs)
    end
    if license_product_name ~= "" and license_product_name ~= "VMware ESX Server" then
      return make_result("inconclusive", "unexpected_license_product_name", base_obs)
    end

    -- Verify exact version, build, and cross-field corroboration.
    local major, minor = parse_esxi_version(version)
    if major == nil or minor == nil then
      return make_result("inconclusive", "invalid_esxi_version", base_obs)
    end
    local build_num = parse_build_number(build)
    if build_num == nil then
      return make_result("inconclusive", "invalid_esxi_build", base_obs)
    end
    if major <= 8 then
      if name ~= "VMware ESXi" then
        return make_result("inconclusive", "unexpected_product_name", base_obs)
      end
    else
      if name ~= "VMware ESXi" and name ~= "VMware ESX" then
        return make_result("inconclusive", "unexpected_product_name", base_obs)
      end
    end
    if full_name ~= (name .. " " .. version .. " build-" .. build) then
      return make_result("inconclusive", "full_name_mismatch", base_obs)
    end
    local api_major, api_minor = parse_api_major_minor(api_version)
    if api_major ~= major or api_minor ~= minor then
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
    local branch = BRANCHES[branch_key]
    base_obs.release = branch_key
    base_obs.version = version
    base_obs.build = build
    base_obs.api_version = api_version

    if not branch then
      return make_result("inconclusive", "branch_outside_published_catalog", base_obs)
    end

    local build_known, is_extended_build = match_published_build(branch, build_num)
    if not build_known then
      return make_result("inconclusive", "build_outside_published_catalog", base_obs)
    end

    if day < branch.released then
      return make_result("inconclusive", "observation_precedes_release_date", base_obs)
    end

    local general_support_ended = false
    if branch.general_support_end_month_only then
      local month_start = branch.general_support_end .. "-01"
      if day >= month_start then
        return make_result("inconclusive", "support_cutoff_imprecise", base_obs)
      end
      general_support_ended = false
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
      policy_reviewed_on = POLICY_REVIEWED_ON,
      official_date_source = branch.date_source,
    }
    if tg_end ~= nil then
      evidence.technical_guidance_end_date = tg_end
      if tg_ended ~= nil then
        evidence.technical_guidance_ended = tg_ended
      end
    end

    if not general_support_ended then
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
          .. ", productLineId=embeddedEsx, apiType=HostAgent) was observed via RetrieveServiceContent."
          .. " Upstream General Support (security patches) ended on " .. branch.general_support_end
          .. "." .. tg_note .. ext_note,
        references = refs,
        metadata = evidence,
      },
    }
    return output
  end,
}
