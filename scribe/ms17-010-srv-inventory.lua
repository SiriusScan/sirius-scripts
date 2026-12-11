-- Patch verification using the installed srv.sys file version.
-- scribe: {"match":{"products":["Windows SMB Server"]}}

local advisory = "https://support.microsoft.com/help/4023262"
local fixed_revision = {
  ["6.1.7601"] = 23689,   -- Windows 7 SP1 and Windows Server 2008 R2 SP1
  ["6.2.9200"] = 22099,   -- Windows 8 and Windows Server 2012
  ["6.3.9600"] = 18604,   -- Windows 8.1 and Windows Server 2012 R2
  ["10.0.10240"] = 17319, -- Windows 10 version 1507
  ["10.0.10586"] = 839,   -- Windows 10 version 1511
  ["10.0.14393"] = 953,   -- Windows 10 version 1607 and Windows Server 2016
}

return {
  api_version = 1,
  action = function(target, args)
    local version = target.version
    local data = { evidence_type = "endpoint_inventory", file = "srv.sys", advisory = advisory }
    if target.product ~= "Windows SMB Server" or type(version) ~= "string" or #version > 23 then
      return { verdict = "unknown", data = data }
    end

    local build, revision = version:match("^(%d+%.%d+%.%d+)%.(%d+)$")
    local fixed = fixed_revision[build]
    if not fixed or #revision > 5 or tonumber(revision) > 65535 then
      return { verdict = "unknown", data = data }
    end

    data.installed_version = version
    data.minimum_fixed_version = build .. "." .. fixed
    if tonumber(revision) >= fixed then
      return { verdict = "not_vulnerable", data = data }
    end
    if args.smb1_server_enabled ~= true then
      return { verdict = "unknown", data = data }
    end

    return {
      verdict = "vulnerable",
      data = data,
      findings = {{
        id = "MS17-010",
        title = "SMBv1 is enabled and srv.sys predates the MS17-010 fix",
        severity = "critical",
        evidence = "Installed srv.sys " .. version .. "; first fixed version " .. data.minimum_fixed_version,
        references = {advisory},
      }},
    }
  end,
}
