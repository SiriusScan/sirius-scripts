-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

local mysql_notices = "https://www.mysql.com/support/eol-notice.html"
local mysql_model = "https://dev.mysql.com/doc/refman/26.10/en/mysql-releases.html"
local maria_policy = "https://mariadb.org/about/#maintenance-policy"
local maria_model = "https://mariadb.com/docs/release-notes/community-server/about/release-model"
local mysql_notes = "https://dev.mysql.com/doc/relnotes/mysql/"
local maria_notes = "https://mariadb.com/docs/release-notes/community-server/"
local CALENDAR_REVIEWED_ON = "2026-12-24"
local CALENDAR_VALID_THROUGH = "2027-06-30"

-- Fields are first GA date, first ended date, minimum GA patch, final patch
-- where confirmed, and the vendor notice or successor release notes. A train
-- that ends when its successor ships has recheck_by, the day before that
-- release is expected, until the successor's date is known.
local mysql = {
  ["5.5"] = {"2010-12-03", "2018-12-31", 8, 63, mysql_notices},
  ["5.6"] = {"2013-02-01", "2021-02-01", 10, 51, mysql_notices},
  ["5.7"] = {"2015-10-21", "2023-10-25", 9, 44, mysql_notices},
  ["8.0"] = {"2018-04-19", "2026-04-21", 11, 46, mysql_notices},
  -- Oracle publishes only a month for the end of Extended Support: April 2032
  -- for 8.4 and April 2034 for 9.7. The day is added once a notice gives it.
  ["8.4"] = {"2024-04-30"},
  ["9.7"] = {"2026-04-21"},
  -- Innovation. 27.1 is due with Oracle's 2027-01-19 Critical Patch Update.
  ["26.10"] = {"2026-10-20", recheck_by = "2027-01-18"},
  ["8.1"] = {"2023-07-18", "2023-10-25", 0, 0, mysql_notes .. "8.4/en/news-8-2-0.html"},
  ["8.2"] = {"2023-10-25", "2024-01-16", 0, 0, mysql_notes .. "8.4/en/news-8-3-0.html"},
  ["8.3"] = {"2024-01-16", "2024-04-30", 0, 0, mysql_notes .. "8.4/en/news-8-4-0.html"},
  ["9.0"] = {"2024-07-01", "2024-10-15", 0, 1, mysql_notes .. "9.7/en/news-9-1-0.html"},
  ["9.1"] = {"2024-10-15", "2025-01-21", 0, 2, mysql_notes .. "9.7/en/news-9-2-0.html"},
  ["9.2"] = {"2025-01-21", "2025-04-15", 0, 2, mysql_notes .. "9.7/en/news-9-3-0.html"},
  ["9.3"] = {"2025-04-15", "2025-07-22", 0, 2, mysql_notes .. "9.7/en/news-9-4-0.html"},
  ["9.4"] = {"2025-07-22", "2025-10-21", 0, 2, mysql_notes .. "9.7/en/news-9-5-0.html"},
  ["9.5"] = {"2025-10-21", "2026-01-20", 0, 2, mysql_notes .. "9.7/en/news-9-6-0.html"},
  ["9.6"] = {"2026-01-20", "2026-04-21", 0, 1, mysql_notes .. "9.7/en/news-9-7-0.html"},
  ["26.7"] = {"2026-07-28", "2026-10-20", 0, 1, mysql_notes .. "26.10/en/news-26-10-0.html"},
}

local mariadb = {
  ["5.1"] = {"2010-02-01", "2015-02-01", 42, 67},
  ["5.2"] = {"2010-11-10", "2015-11-10", 3, 14},
  ["5.3"] = {"2012-02-29", "2017-03-01", 5, 12},
  ["5.5"] = {"2012-04-11", "2020-04-11", 23, 68},
  ["10.0"] = {"2014-03-31", "2019-03-31", 10, 38},
  ["10.1"] = {"2015-10-17", "2020-10-17", 8, 48},
  ["10.2"] = {"2017-05-23", "2022-05-23", 6, 44},
  ["10.3"] = {"2018-05-25", "2023-05-25", 7, 39},
  ["10.4"] = {"2019-06-18", "2024-06-18", 6, 34},
  ["10.5"] = {"2020-06-24", "2025-06-24", 4, 29},
  ["10.6"] = {"2021-07-06", "2026-07-06", 3, 28},
  ["10.11"] = {"2023-02-16", "2028-02-16", 2},
  ["11.4"] = {"2024-05-29", "2029-05-29", 2},
  -- The Foundation publishes two extra years of source security fixes
  -- after the Community binary window for these newer LTS series.
  ["11.8"] = {"2025-06-04", "2030-06-04", 2},
  ["12.3"] = {"2026-05-28", "2031-06-12", 2},
  ["12.0"] = {"2025-08-07", "2025-11-18", 2, 2, maria_notes .. "old-releases/12.1/12.1.2"},
  ["12.1"] = {"2025-11-18", "2026-02-12", 2, 2, maria_notes .. "old-releases/12.2/12.2.2"},
  ["12.2"] = {"2026-02-12", "2026-05-28", 2, 2, maria_notes .. "12.3/12.3.2"},
  ["13.0"] = {"2026-09-15", "2026-11-23", 2, 2, maria_notes .. "13.1/13.1.2"},
  -- Rolling. MariaDB's tracker schedules 13.2.2, the next GA, for 2027-02-04.
  ["13.1"] = {"2026-11-23", nil, 2, recheck_by = "2027-02-03"},
}

local function selected(target)
  if target.protocol ~= "tcp" or target.port == nil or target.port <= 0
      or target.tls or (target.state and target.state ~= "" and target.state ~= "open") then
    return false
  end
  local service = (target.service or ""):lower()
  return service == "mysql" or service == "mariadb"
    or ((service == "" or service == "unknown") and target.port == 3306)
end

local mysql_editions = {
  community = "community",
  ["community-log"] = "community",
  commercial = "commercial",
  ["commercial-log"] = "commercial",
}
local maria_editions = { MariaDB = true, ["MariaDB-log"] = true }

local function identify(version)
  -- The optional 5.5.5 compatibility prefix is meaningful only alongside
  -- MariaDB's own suffix. A bare version can also be sent by a fork or proxy.
  local core, suffix = version:match("^([^-]+)%-(.+)$")
  if core == "5.5.5" and suffix then
    local actual, marker = suffix:match("^([^-]+)%-(.+)$")
    if maria_editions[marker] then
      return actual, "MariaDB Server", "unverified", mariadb, "mariadb-server-eol"
    end
    return nil
  end
  if maria_editions[suffix] then
    return core, "MariaDB Server", "unverified", mariadb, "mariadb-server-eol"
  end
  if mysql_editions[suffix] then
    return core, "MySQL Server", mysql_editions[suffix], mysql, "mysql-server-eol"
  end
end

local function result(outcome, reason, observations)
  return { verdict = "unknown", data = { outcome = outcome, reason = reason, observations = observations } }
end

return {
  api_version = 1,
  rule = selected,
  action = function(target)
    if not selected(target) then
      return result("inconclusive", "endpoint_not_selected")
    end
    local ok, greeting = pcall(sirius.call, "tcp.exchange", "", {frame = "mysql_greeting"})
    if not ok or type(greeting) ~= "table" or type(greeting.server_version) ~= "string" then
      return result("inconclusive", "greeting_unavailable")
    end
    local observed_at = greeting.observed_at
    local day = type(observed_at) == "string" and observed_at:match("^(%d%d%d%d%-%d%d%-%d%d)T%d%d:%d%d:%d%dZ$")
    if not day or day < "2023-01-01" or day >= "2038-01-01" then
      return result("inconclusive", "unsupported_clock")
    end
    local core, product, edition, calendar, id = identify(greeting.server_version)
    if not core or type(release) ~= "table" then
      return result("inconclusive", "product_or_release_unavailable")
    end
    local parsed = release.parse(core, "numeric")
    if not parsed or parsed.prerelease or #parsed.components ~= 3 then
      return result("inconclusive", "release_unrecognized")
    end
    local train = calendar[parsed.branch]
    local patch = parsed.components[3]
    if not train or day < train[1] or patch < (train[3] or 0) or (train[4] and patch > train[4]) then
      return result("inconclusive", "release_outside_calendar")
    end

    local model = mysql_model
    local source = train[5] or mysql_model
    local tier = "oracle_upstream_security_fixes"
    if calendar == mariadb then
      model = train[5] and maria_model or maria_policy
      source = train[5] or maria_policy
      tier = "mariadb_upstream_community_security_fixes"
    end
    local ended = train[2] ~= nil and day >= train[2]
    local evidence = {
      schema_version = 1,
      catalog_condition_id = "SCRIBE-MYSQL-GREETING-" .. id:upper(),
      evidence_class = "lifecycle",
      decision_scope = "upstream_lifecycle_observation",
      source_kind = "mysql_protocol_v10_greeting",
      product = product,
      edition = edition,
      release = parsed.canonical,
      release_train = parsed.branch,
      support_tier = tier,
      end_of_support_date = train[2],
      evaluated_at = observed_at,
      end_of_support_reached = ended,
      prerequisites_verified = true,
      deployment_support_verified = false,
      policy_reviewed_on = CALENDAR_REVIEWED_ON,
    }
    if not ended and day > (train.recheck_by or CALENDAR_VALID_THROUGH) then
      return result("inconclusive", "support_calendar_outdated", evidence)
    end
    if not ended then
      return result("not_matched", "upstream_end_of_support_not_reached", evidence)
    end
    local output = result("matched", "upstream_end_of_support_reached", evidence)
    output.findings = {{
      id = id,
      title = product .. " release has reached upstream end of security support",
      severity = "info",
      evidence = product .. " " .. parsed.canonical
        .. " was observed in the server greeting. The upstream security-fix period ended on " .. train[2]
        .. ". Support calendar reviewed on " .. CALENDAR_REVIEWED_ON .. ".",
      references = source == model and {source} or {source, model},
      metadata = evidence,
    }}
    return output
  end,
}
