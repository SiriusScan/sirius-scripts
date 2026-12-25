-- Dated upstream EOL branches only. The release lists contain final public
-- artifacts from the vendors' Maven Central metadata, joined to the observed
-- branch by exact equality. There are no ordered version ranges to compare.
-- Every branch here had already ended when it was listed, so no answer depends
-- on the scanner clock or expires with the calendar.
local CALENDAR_REVIEWED_ON = "2026-12-24"
local TOMCAT = {
  ["7.0"] = {
    date = "2021-03-31",
    notice = "https://tomcat.apache.org/tomcat-70-eol.html",
    releases = [[
      0 2 4 5 6 8 11 12 14 16 19 20 21 22 23 25 26 27 28 29
      30 32 33 34 35 37 39 40 41 42 47 50 52 53 54 55 56 57 59 61
      62 63 64 65 67 68 69 70 72 73 75 76 77 78 79 81 82 84 85 86
      88 90 91 92 93 94 96 99 100 103 104 105 106 107 108 109
    ]],
  },
  ["8.0"] = {
    date = "2018-06-30",
    notice = "https://tomcat.apache.org/tomcat-80-eol.html",
    releases = [[
      1 3 5 8 9 11 12 14 15 17 18 20 21 22 23 24 26 27 28 29
      30 32 33 35 36 37 38 39 41 42 43 44 45 46 47 48 49 50 51 52
      53
    ]],
  },
  ["8.5"] = {
    date = "2024-03-31",
    notice = "https://tomcat.apache.org/tomcat-85-eol.html",
    releases = [[
      0 2 3 4 5 6 8 9 11 12 13 14 15 16 19 20 21 23 24 27
      28 29 30 31 32 33 34 35 37 38 39 40 41 42 43 45 46 47 49 50
      51 53 54 55 56 57 58 59 60 61 63 64 65 66 68 69 70 71 72 73
      75 76 77 78 79 81 82 83 84 85 86 87 88 89 90 91 92 93 94 95
      96 97 98 99 100
    ]],
  },
  ["10.0"] = {
    date = "2022-10-31",
    notice = "https://tomcat.apache.org/tomcat-10.0-eol.html",
    releases = [[
      0 2 4 5 6 7 8 10 11 12 13 14 16 17 18 20 21 22 23 26
      27
    ]],
  },
}

local JETTY = {
  ["9.4"] = {
    date = "2025-01",
    notice = "https://github.com/jetty/jetty.project/issues/7958",
    releases = [[
      0.v20161208 0.v20180619 1.v20170120 1.v20180619 2.v20170220 2.v20180619 3.v20170317 3.v20180619 4.v20170414 4.v20180619
      5.v20170502 5.v20180619 6.v20170531 6.v20180619 7.v20170914 7.v20180619 8.v20171121 8.v20180619 9.v20180320 10.v20180503
      11.v20180605 12.v20180830 13.v20181111 14.v20181114 15.v20190215 16.v20190411 17.v20190418 18.v20190429 19.v20190610 20.v20190813
      21.v20190926 22.v20191022 23.v20191118 24.v20191120 25.v20191220 26.v20200117 27.v20200227 28.v20200408 29.v20200521 30.v20200611
      31.v20200723 32.v20200930 33.v20201020 34.v20201102 35.v20201120 36.v20210114 37.v20210219 38.v20210224 39.v20210325 40.v20210413
      41.v20210516 42.v20210604 43.v20210629 44.v20210927 45.v20220203 46.v20220331 47.v20220610 48.v20220622 49.v20220914 50.v20221201
      51.v20230217 52.v20230823 53.v20231009 54.v20240208 55.v20240627 56.v20240826 57.v20241219 58.v20250814
    ]],
  },
  ["10.0"] = {
    date = "2025-01-01",
    notice = "https://github.com/jetty/jetty.project/issues/10485",
    releases = [[
      0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19
      20 21 22 23 24 25 26
    ]],
  },
  ["11.0"] = {
    date = "2025-01-01",
    notice = "https://github.com/jetty/jetty.project/issues/10485",
    releases = [[
      0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19
      20 21 22 23 24 25 26
    ]],
  },
}

local TOMCAT_RULE = {
  id = "apache-tomcat-eol",
  product = "Apache Tomcat",
  source_kind = "tomcat_welcome_page",
  branches = TOMCAT,
}
local JETTY_RULE = {
  id = "eclipse-jetty-eol",
  product = "Eclipse Jetty",
  source_kind = "jetty_server_header",
  branches = JETTY,
}

for _, rule in ipairs({ TOMCAT_RULE, JETTY_RULE }) do
  for _, branch in pairs(rule.branches) do
    local listed = {}
    for patch in branch.releases:gmatch("%S+") do listed[patch] = true end
    branch.releases = listed
  end
end

local function tomcat_release(resp)
  if not resp.body_available or resp.body_truncated or resp.has_header("content-encoding")
      or resp.has_header("content-disposition") or resp.header_truncated("content-type") then
    return nil
  end
  local types = resp.header_values("content-type")
  local content_type = #types == 1 and types[1]:lower()
  if not content_type or (content_type ~= "text/html"
      and not content_type:match("^text/html[ \t]*;[ \t]*charset=utf%-8$")) then
    return nil
  end

  -- Apache's ROOT/index.jsp renders ServletContext.getServerInfo() in both
  -- places. Generic app titles, error reports and user-controlled labels are
  -- insufficient evidence. The stock page uses this exact container markup.
  local body = resp.body_slice
  local title = body:match("<title>Apache Tomcat/([0-9.]+)</title>")
  local heading = body:match('<div id="asf%-box">%s*<h1>Apache Tomcat/([0-9.]+)</h1>%s*</div>')
  if title and title == heading and body:match("^%s*<!DOCTYPE html>%s*<html lang=\"en\">")
      and body:find("you've successfully installed Tomcat. Congratulations!", 1, true) then
    return title
  end
end

local function observed_release(resp)
  if not resp.ok or not resp.headers_complete or not resp.origin_scheme or resp.status ~= 200
      or resp.header_truncated("server") or resp.has_header("via") then
    return nil
  end
  local servers = resp.header_values("server")
  if #servers > 1 then return nil end

  local server = servers[1]
  local tomcat = tomcat_release(resp)
  if tomcat and (not server or server == "Apache Tomcat/" .. tomcat) then
    return TOMCAT_RULE, tomcat
  end
  -- Jetty's HttpGenerator emits this single product token. An intermediary
  -- banner, combined product tokens, and vendor-suffixed versions stay unknown.
  local jetty = server and server:match("^Jetty%(([0-9.]+v?[0-9]*)%)$")
  if jetty and not tomcat then return JETTY_RULE, jetty end
end

local function observe(ctx)
  local path = ctx.args.path or "/"
  local resp = ctx.http_get_selected_origin(path)
  local rule, version = observed_release(resp)
  local branch, patch
  if version then branch, patch = version:match("^([0-9]+%.[0-9]+)%.(.+)$") end
  local schedule = rule and rule.branches[branch]
  local matched = schedule ~= nil and schedule.releases[patch] == true
  local findings = {}
  if matched then
    findings[1] = {
      id = rule.id,
      title = rule.product .. " release has reached upstream end of security support",
      severity = "medium",
      evidence = "The selected HTTP resource reported " .. rule.product .. " " .. version
        .. ". The project lists upstream security EOL as " .. schedule.date
        .. ". Commercial and distribution maintenance were not assessed."
        .. " Support calendar reviewed on " .. CALENDAR_REVIEWED_ON .. ".",
      metadata = {
        product = rule.product,
        release = version,
        branch = branch,
        source_kind = rule.source_kind,
        support_tier = "upstream",
        end_of_support_date = schedule.date,
        support_date_precision = #schedule.date == 7 and "month" or "day",
        lifecycle_verified_on = CALENDAR_REVIEWED_ON,
        deployment_support = "unknown",
        upstream_eol = true,
        response_status = resp.status,
        response_scheme = resp.origin_scheme,
      },
      references = { schedule.notice },
    }
  end
  return {
    identity = {
      service = resp.origin_scheme,
      product = matched and rule.product or nil,
      version = matched and version or nil,
      confidence = matched and "high" or "none",
    },
    assessment = {
      verdict = "unknown",
      outcome = matched and "matched" or "inconclusive",
      confidence = matched and "high" or "none",
      summary = matched and "Observed a public container release on an upstream EOL branch."
        or "Upstream EOL was not established from the selected resource.",
      observations = {
        lifecycle_state = matched and "upstream_eol" or "unknown",
        lifecycle_verified_on = CALENDAR_REVIEWED_ON,
      },
    },
    findings = findings,
  }
end

local MODULE_SPEC = {
  id = "http-container-release",
  name = "HTTP Container Release",
  transport = "tcp",
  capabilities = { "http.get" },
  limits = { max_requests = 1, max_read_bytes = 16384, max_path_bytes = 1024 },
  validate_args = function(args)
    local path = args.path
    if path ~= nil and (type(path) ~= "string" or #path > 1024 or path:sub(1, 1) ~= "/"
        or path:sub(1, 2) == "//" or path:find("[?#\\%s%c]")) then
      return false, "path must select one origin-form HTTP resource"
    end
    return true
  end,
  observe = observe,
}
