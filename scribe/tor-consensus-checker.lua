-- scribe: {"match":{}}
-- Host-only primary IPv4 membership from an operator's authenticated Tor snapshot.

local function output(listed, reason)
  return {
    verdict = "unknown",
    data = {
      schema_version = 1,
      assessment = {
        verdict = "unknown",
        outcome = reason and "inconclusive" or "observed",
        source = reason == nil and "operator_tor_consensus_snapshot" or nil,
        observations = { listed_in_consensus = listed },
      },
      reason = reason and { status = "unknown", code = reason } or nil,
    },
  }
end

return {
  api_version = 1,
  rule = function(target)
    return target.port == 0
  end,
  action = function(_, args)
    for key in pairs(args) do
      if key ~= "tor_consensus" then return output(nil, "invalid_args") end
    end

    local snapshot = args.tor_consensus
    if snapshot == nil then return output(nil, "missing_measurement") end
    if type(snapshot) ~= "table" then return output(nil, "invalid_measurement") end
    for key in pairs(snapshot) do
      if key ~= "listed_in_consensus" then return output(nil, "invalid_measurement") end
    end

    local listed = snapshot.listed_in_consensus
    if type(listed) ~= "boolean" then return output(nil, "invalid_measurement") end
    return output(listed)
  end,
}
