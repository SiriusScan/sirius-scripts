-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- scribe: {"match":{"protocols":["tcp"]}}

local POLICY_REVIEWED_ON = "2026-12-11"
local BUILD_CATALOG_URL = "https://learn.microsoft.com/en-us/troubleshoot/sql/releases/download-and-install-latest-updates"
local LIFECYCLE_BASE = "https://learn.microsoft.com/en-us/lifecycle/products/"
local ESU_FAQ_URL = "https://learn.microsoft.com/en-us/lifecycle/faq/sql-server-extended-security-updates"
local FIXED_POLICY_URL = "https://learn.microsoft.com/en-us/lifecycle/policies/fixed"

local SELECTED_SERVICES = {
  ["ms-sql-s"] = true,
  mssql = true,
  tds = true,
  sqlserver = true,
  ["ms-sql"] = true,
}

-- Managed cloud SQL suffixes excluded conservatively because managed services
-- follow cloud lifecycles and can report compatibility engine versions.
local MANAGED_CLOUD_SUFFIXES = {
  ".database.windows.net",
  ".database.usgovcloudapi.net",
  ".database.chinacloudapi.cn",
  ".database.cloudapi.de",
  ".sql.azuresynapse.net",
  ".sqlondemand.azuresynapse.net",
  ".rds.amazonaws.com",
  ".database.azure.com",
  ".fabric.microsoft.com",
}

local VALID_ENCRYPTION_MODES = {
  encrypt_off = true,
  encrypt_on = true,
  encrypt_not_sup = true,
  encrypt_req = true,
}

-- Official Microsoft SQL Server build ranges (KB321185) and Fixed Lifecycle
-- dates reviewed on 2026-12-11. Cutoff timestamps represent the first UTC
-- second after 23:59:59 Pacific Time (Redmond, WA) on the published end date.
local TRACKS = {
  -- SQL Server 2000 (8.0)
  {
    major = 8, minor = 0, ranges = {{194, 383}},
    product_release = "SQL Server 2000", release = "8.0-rtm", released = "2000-11-30",
    mainstream_end = "2008-04-08", mainstream_cutoff = "2008-04-09T07:00:00Z",
    extended_end = "2013-04-09", extended_cutoff = "2013-04-10T07:00:00Z",
    track_end = "2002-07-11", track_cutoff = "2002-07-12T07:00:00Z",
    superseded_sp = true, lifecycle_url = FIXED_POLICY_URL,
  },
  {
    major = 8, minor = 0, ranges = {{384, 533}},
    product_release = "SQL Server 2000", release = "8.0-sp1", released = "2001-06-12",
    mainstream_end = "2008-04-08", mainstream_cutoff = "2008-04-09T07:00:00Z",
    extended_end = "2013-04-09", extended_cutoff = "2013-04-10T07:00:00Z",
    track_end = "2003-01-31", track_cutoff = "2003-02-01T08:00:00Z",
    superseded_sp = true, lifecycle_url = FIXED_POLICY_URL,
  },
  {
    major = 8, minor = 0, ranges = {{534, 759}},
    product_release = "SQL Server 2000", release = "8.0-sp2", released = "2001-11-30",
    mainstream_end = "2008-04-08", mainstream_cutoff = "2008-04-09T07:00:00Z",
    extended_end = "2013-04-09", extended_cutoff = "2013-04-10T07:00:00Z",
    track_end = "2004-01-31", track_cutoff = "2004-02-01T08:00:00Z",
    superseded_sp = true, lifecycle_url = FIXED_POLICY_URL,
  },
  {
    major = 8, minor = 0, ranges = {{760, 2038}},
    product_release = "SQL Server 2000", release = "8.0-sp3", released = "2003-01-17",
    mainstream_end = "2008-04-08", mainstream_cutoff = "2008-04-09T07:00:00Z",
    extended_end = "2013-04-09", extended_cutoff = "2013-04-10T07:00:00Z",
    track_end = "2007-07-10", track_cutoff = "2007-07-11T07:00:00Z",
    superseded_sp = true, lifecycle_url = FIXED_POLICY_URL,
  },
  {
    major = 8, minor = 0, ranges = {{2039, 2283}},
    product_release = "SQL Server 2000", release = "8.0-sp4", released = "2005-05-06",
    mainstream_end = "2008-04-08", mainstream_cutoff = "2008-04-09T07:00:00Z",
    extended_end = "2013-04-09", extended_cutoff = "2013-04-10T07:00:00Z",
    track_end = "2013-04-09", track_cutoff = "2013-04-10T07:00:00Z",
    superseded_sp = false, lifecycle_url = FIXED_POLICY_URL,
  },

  -- SQL Server 2005 (9.0)
  {
    major = 9, minor = 0, ranges = {{1399, 2046}},
    product_release = "SQL Server 2005", release = "9.0-rtm", released = "2006-01-14",
    mainstream_end = "2011-04-12", mainstream_cutoff = "2011-04-13T07:00:00Z",
    extended_end = "2016-04-12", extended_cutoff = "2016-04-13T07:00:00Z",
    track_end = "2007-07-10", track_cutoff = "2007-07-11T07:00:00Z",
    superseded_sp = true, lifecycle_url = LIFECYCLE_BASE .. "microsoft-sql-server-2005",
  },
  {
    major = 9, minor = 0, ranges = {{2047, 3041}},
    product_release = "SQL Server 2005", release = "9.0-sp1", released = "2006-04-18",
    mainstream_end = "2011-04-12", mainstream_cutoff = "2011-04-13T07:00:00Z",
    extended_end = "2016-04-12", extended_cutoff = "2016-04-13T07:00:00Z",
    track_end = "2008-04-08", track_cutoff = "2008-04-09T07:00:00Z",
    superseded_sp = true, lifecycle_url = LIFECYCLE_BASE .. "microsoft-sql-server-2005",
  },
  {
    major = 9, minor = 0, ranges = {{3042, 3356}},
    product_release = "SQL Server 2005", release = "9.0-sp2", released = "2007-02-19",
    mainstream_end = "2011-04-12", mainstream_cutoff = "2011-04-13T07:00:00Z",
    extended_end = "2016-04-12", extended_cutoff = "2016-04-13T07:00:00Z",
    track_end = "2010-01-12", track_cutoff = "2010-01-13T08:00:00Z",
    superseded_sp = true, lifecycle_url = LIFECYCLE_BASE .. "microsoft-sql-server-2005",
  },
  {
    major = 9, minor = 0, ranges = {{4035, 4340}},
    product_release = "SQL Server 2005", release = "9.0-sp3", released = "2008-12-15",
    mainstream_end = "2011-04-12", mainstream_cutoff = "2011-04-13T07:00:00Z",
    extended_end = "2016-04-12", extended_cutoff = "2016-04-13T07:00:00Z",
    track_end = "2012-01-10", track_cutoff = "2012-01-11T08:00:00Z",
    superseded_sp = true, lifecycle_url = LIFECYCLE_BASE .. "microsoft-sql-server-2005",
  },
  {
    major = 9, minor = 0, ranges = {{5000, 5324}},
    product_release = "SQL Server 2005", release = "9.0-sp4", released = "2010-12-13",
    mainstream_end = "2011-04-12", mainstream_cutoff = "2011-04-13T07:00:00Z",
    extended_end = "2016-04-12", extended_cutoff = "2016-04-13T07:00:00Z",
    track_end = "2016-04-12", track_cutoff = "2016-04-13T07:00:00Z",
    superseded_sp = false, lifecycle_url = LIFECYCLE_BASE .. "microsoft-sql-server-2005",
  },

  -- SQL Server 2008 (10.0)
  {
    major = 10, minor = 0, ranges = {{1600, 1835}},
    product_release = "SQL Server 2008", release = "10.0-rtm", released = "2008-08-06",
    mainstream_end = "2014-07-08", mainstream_cutoff = "2014-07-09T07:00:00Z",
    extended_end = "2019-07-09", extended_cutoff = "2019-07-10T07:00:00Z",
    track_end = "2010-04-13", track_cutoff = "2010-04-14T07:00:00Z",
    superseded_sp = true, lifecycle_url = LIFECYCLE_BASE .. "microsoft-sql-server-2008",
  },
  {
    major = 10, minor = 0, ranges = {{2531, 2850}},
    product_release = "SQL Server 2008", release = "10.0-sp1", released = "2009-03-31",
    mainstream_end = "2014-07-08", mainstream_cutoff = "2014-07-09T07:00:00Z",
    extended_end = "2019-07-09", extended_cutoff = "2019-07-10T07:00:00Z",
    track_end = "2011-10-11", track_cutoff = "2011-10-12T07:00:00Z",
    superseded_sp = true, lifecycle_url = LIFECYCLE_BASE .. "microsoft-sql-server-2008",
  },
  {
    major = 10, minor = 0, ranges = {{4000, 4371}},
    product_release = "SQL Server 2008", release = "10.0-sp2", released = "2010-09-24",
    mainstream_end = "2014-07-08", mainstream_cutoff = "2014-07-09T07:00:00Z",
    extended_end = "2019-07-09", extended_cutoff = "2019-07-10T07:00:00Z",
    track_end = "2012-10-09", track_cutoff = "2012-10-10T07:00:00Z",
    superseded_sp = true, lifecycle_url = LIFECYCLE_BASE .. "microsoft-sql-server-2008",
  },
  {
    -- Conservative IA64 upper bound (x86/x64 SP3 ended 2015-10-13; IA64 SP3 ended 2019-07-09).
    major = 10, minor = 0, ranges = {{5500, 5890}},
    product_release = "SQL Server 2008", release = "10.0-sp3", released = "2011-10-06",
    mainstream_end = "2014-07-08", mainstream_cutoff = "2014-07-09T07:00:00Z",
    extended_end = "2019-07-09", extended_cutoff = "2019-07-10T07:00:00Z",
    track_end = "2019-07-09", track_cutoff = "2019-07-10T07:00:00Z",
    superseded_sp = true, lifecycle_url = LIFECYCLE_BASE .. "microsoft-sql-server-2008",
  },
  {
    major = 10, minor = 0, ranges = {{6000, 6814}},
    product_release = "SQL Server 2008", release = "10.0-sp4", released = "2014-07-07",
    mainstream_end = "2014-07-08", mainstream_cutoff = "2014-07-09T07:00:00Z",
    extended_end = "2019-07-09", extended_cutoff = "2019-07-10T07:00:00Z",
    track_end = "2019-07-09", track_cutoff = "2019-07-10T07:00:00Z",
    esu_end = "2023-07-11", esu_cutoff = "2023-07-12T07:00:00Z",
    superseded_sp = false, lifecycle_url = LIFECYCLE_BASE .. "microsoft-sql-server-2008",
  },

  -- SQL Server 2008 R2 (10.50)
  {
    major = 10, minor = 50, ranges = {{1600, 1815}},
    product_release = "SQL Server 2008 R2", release = "10.50-rtm", released = "2010-05-10",
    mainstream_end = "2014-07-08", mainstream_cutoff = "2014-07-09T07:00:00Z",
    extended_end = "2019-07-09", extended_cutoff = "2019-07-10T07:00:00Z",
    track_end = "2012-07-10", track_cutoff = "2012-07-11T07:00:00Z",
    superseded_sp = true, lifecycle_url = LIFECYCLE_BASE .. "microsoft-sql-server-2008-r2",
  },
  {
    major = 10, minor = 50, ranges = {{2500, 2881}},
    product_release = "SQL Server 2008 R2", release = "10.50-sp1", released = "2011-07-12",
    mainstream_end = "2014-07-08", mainstream_cutoff = "2014-07-09T07:00:00Z",
    extended_end = "2019-07-09", extended_cutoff = "2019-07-10T07:00:00Z",
    track_end = "2013-10-08", track_cutoff = "2013-10-09T07:00:00Z",
    superseded_sp = true, lifecycle_url = LIFECYCLE_BASE .. "microsoft-sql-server-2008-r2",
  },
  {
    -- Conservative IA64 upper bound (x86/x64 SP2 ended 2015-10-13; IA64 SP2 ended 2019-07-09).
    major = 10, minor = 50, ranges = {{4000, 4339}},
    product_release = "SQL Server 2008 R2", release = "10.50-sp2", released = "2012-07-26",
    mainstream_end = "2014-07-08", mainstream_cutoff = "2014-07-09T07:00:00Z",
    extended_end = "2019-07-09", extended_cutoff = "2019-07-10T07:00:00Z",
    track_end = "2019-07-09", track_cutoff = "2019-07-10T07:00:00Z",
    superseded_sp = true, lifecycle_url = LIFECYCLE_BASE .. "microsoft-sql-server-2008-r2",
  },
  {
    major = 10, minor = 50, ranges = {{6000, 6785}},
    product_release = "SQL Server 2008 R2", release = "10.50-sp3", released = "2014-07-07",
    mainstream_end = "2014-07-08", mainstream_cutoff = "2014-07-09T07:00:00Z",
    extended_end = "2019-07-09", extended_cutoff = "2019-07-10T07:00:00Z",
    track_end = "2019-07-09", track_cutoff = "2019-07-10T07:00:00Z",
    esu_end = "2023-07-11", esu_cutoff = "2023-07-12T07:00:00Z",
    superseded_sp = false, lifecycle_url = LIFECYCLE_BASE .. "microsoft-sql-server-2008-r2",
  },

  -- SQL Server 2012 (11.0)
  {
    major = 11, minor = 0, ranges = {{2100, 2424}},
    product_release = "SQL Server 2012", release = "11.0-rtm", released = "2012-03-06",
    mainstream_end = "2017-07-11", mainstream_cutoff = "2017-07-12T07:00:00Z",
    extended_end = "2022-07-12", extended_cutoff = "2022-07-13T07:00:00Z",
    track_end = "2014-01-14", track_cutoff = "2014-01-15T08:00:00Z",
    superseded_sp = true, lifecycle_url = LIFECYCLE_BASE .. "microsoft-sql-server-2012",
  },
  {
    major = 11, minor = 0, ranges = {{3000, 3513}},
    product_release = "SQL Server 2012", release = "11.0-sp1", released = "2012-11-07",
    mainstream_end = "2017-07-11", mainstream_cutoff = "2017-07-12T07:00:00Z",
    extended_end = "2022-07-12", extended_cutoff = "2022-07-13T07:00:00Z",
    track_end = "2015-07-14", track_cutoff = "2015-07-15T07:00:00Z",
    superseded_sp = true, lifecycle_url = LIFECYCLE_BASE .. "microsoft-sql-server-2012",
  },
  {
    major = 11, minor = 0, ranges = {{5058, 5678}},
    product_release = "SQL Server 2012", release = "11.0-sp2", released = "2014-06-10",
    mainstream_end = "2017-07-11", mainstream_cutoff = "2017-07-12T07:00:00Z",
    extended_end = "2022-07-12", extended_cutoff = "2022-07-13T07:00:00Z",
    track_end = "2017-01-10", track_cutoff = "2017-01-11T08:00:00Z",
    superseded_sp = true, lifecycle_url = LIFECYCLE_BASE .. "microsoft-sql-server-2012",
  },
  {
    major = 11, minor = 0, ranges = {{6020, 6614}},
    product_release = "SQL Server 2012", release = "11.0-sp3", released = "2015-11-20",
    mainstream_end = "2017-07-11", mainstream_cutoff = "2017-07-12T07:00:00Z",
    extended_end = "2022-07-12", extended_cutoff = "2022-07-13T07:00:00Z",
    track_end = "2018-10-09", track_cutoff = "2018-10-10T07:00:00Z",
    superseded_sp = true, lifecycle_url = LIFECYCLE_BASE .. "microsoft-sql-server-2012",
  },
  {
    major = 11, minor = 0, ranges = {{7001, 7512}},
    product_release = "SQL Server 2012", release = "11.0-sp4", released = "2017-10-04",
    mainstream_end = "2017-07-11", mainstream_cutoff = "2017-07-12T07:00:00Z",
    extended_end = "2022-07-12", extended_cutoff = "2022-07-13T07:00:00Z",
    track_end = "2022-07-12", track_cutoff = "2022-07-13T07:00:00Z",
    esu_end = "2025-07-08", esu_cutoff = "2025-07-09T07:00:00Z",
    superseded_sp = false, lifecycle_url = LIFECYCLE_BASE .. "microsoft-sql-server-2012",
  },

  -- SQL Server 2014 (12.0). Build 12.0.2000 is excluded separately due to
  -- Azure SQL Database / Managed Instance collision.
  {
    major = 12, minor = 0, ranges = {{2254, 2569}},
    product_release = "SQL Server 2014", release = "12.0-rtm", released = "2014-04-21",
    mainstream_end = "2019-07-09", mainstream_cutoff = "2019-07-10T07:00:00Z",
    extended_end = "2024-07-09", extended_cutoff = "2024-07-10T07:00:00Z",
    track_end = "2016-07-12", track_cutoff = "2016-07-13T07:00:00Z",
    superseded_sp = true, lifecycle_url = LIFECYCLE_BASE .. "sql-server-2014",
  },
  {
    major = 12, minor = 0, ranges = {{4100, 4522}},
    product_release = "SQL Server 2014", release = "12.0-sp1", released = "2015-04-14",
    mainstream_end = "2019-07-09", mainstream_cutoff = "2019-07-10T07:00:00Z",
    extended_end = "2024-07-09", extended_cutoff = "2024-07-10T07:00:00Z",
    track_end = "2017-10-10", track_cutoff = "2017-10-11T07:00:00Z",
    superseded_sp = true, lifecycle_url = LIFECYCLE_BASE .. "sql-server-2014",
  },
  {
    major = 12, minor = 0, ranges = {{5000, 5687}},
    product_release = "SQL Server 2014", release = "12.0-sp2", released = "2016-07-11",
    mainstream_end = "2019-07-09", mainstream_cutoff = "2019-07-10T07:00:00Z",
    extended_end = "2024-07-09", extended_cutoff = "2024-07-10T07:00:00Z",
    track_end = "2020-01-14", track_cutoff = "2020-01-15T08:00:00Z",
    superseded_sp = true, lifecycle_url = LIFECYCLE_BASE .. "sql-server-2014",
  },
  {
    major = 12, minor = 0, ranges = {{6024, 6449}},
    product_release = "SQL Server 2014", release = "12.0-sp3", released = "2018-10-30",
    mainstream_end = "2019-07-09", mainstream_cutoff = "2019-07-10T07:00:00Z",
    extended_end = "2024-07-09", extended_cutoff = "2024-07-10T07:00:00Z",
    track_end = "2024-07-09", track_cutoff = "2024-07-10T07:00:00Z",
    esu_end = "2027-07-12", esu_cutoff = "2027-07-13T07:00:00Z",
    superseded_sp = false, lifecycle_url = LIFECYCLE_BASE .. "sql-server-2014",
  },

  -- SQL Server 2016 (13.0)
  {
    major = 13, minor = 0, ranges = {{1601, 2218}},
    product_release = "SQL Server 2016", release = "13.0-rtm", released = "2016-06-01",
    mainstream_end = "2021-07-13", mainstream_cutoff = "2021-07-14T07:00:00Z",
    extended_end = "2026-07-14", extended_cutoff = "2026-07-15T07:00:00Z",
    track_end = "2018-01-09", track_cutoff = "2018-01-10T08:00:00Z",
    superseded_sp = true, lifecycle_url = LIFECYCLE_BASE .. "sql-server-2016",
  },
  {
    major = 13, minor = 0, ranges = {{4001, 4604}},
    product_release = "SQL Server 2016", release = "13.0-sp1", released = "2016-11-15",
    mainstream_end = "2021-07-13", mainstream_cutoff = "2021-07-14T07:00:00Z",
    extended_end = "2026-07-14", extended_cutoff = "2026-07-15T07:00:00Z",
    track_end = "2019-07-09", track_cutoff = "2019-07-10T07:00:00Z",
    superseded_sp = true, lifecycle_url = LIFECYCLE_BASE .. "sql-server-2016",
  },
  {
    major = 13, minor = 0, ranges = {{5026, 5893}},
    product_release = "SQL Server 2016", release = "13.0-sp2", released = "2018-04-24",
    mainstream_end = "2021-07-13", mainstream_cutoff = "2021-07-14T07:00:00Z",
    extended_end = "2026-07-14", extended_cutoff = "2026-07-15T07:00:00Z",
    track_end = "2022-10-11", track_cutoff = "2022-10-12T07:00:00Z",
    superseded_sp = true, lifecycle_url = LIFECYCLE_BASE .. "sql-server-2016",
  },
  {
    major = 13, minor = 0, ranges = {{6300, 6500}},
    product_release = "SQL Server 2016", release = "13.0-sp3", released = "2021-09-15",
    mainstream_end = "2021-07-13", mainstream_cutoff = "2021-07-14T07:00:00Z",
    extended_end = "2026-07-14", extended_cutoff = "2026-07-15T07:00:00Z",
    track_end = "2026-07-14", track_cutoff = "2026-07-15T07:00:00Z",
    esu_end = "2029-07-17", esu_cutoff = "2029-07-18T07:00:00Z",
    superseded_sp = false, lifecycle_url = LIFECYCLE_BASE .. "sql-server-2016",
  },
  {
    major = 13, minor = 0, ranges = {{7000, 7095}},
    product_release = "SQL Server 2016", release = "13.0-sp3-acp", released = "2022-05-19",
    mainstream_end = "2021-07-13", mainstream_cutoff = "2021-07-14T07:00:00Z",
    extended_end = "2026-07-14", extended_cutoff = "2026-07-15T07:00:00Z",
    track_end = "2026-07-14", track_cutoff = "2026-07-15T07:00:00Z",
    esu_end = "2029-07-17", esu_cutoff = "2029-07-18T07:00:00Z",
    superseded_sp = false, lifecycle_url = LIFECYCLE_BASE .. "sql-server-2016",
  },

  -- SQL Server 2017 (14.0): modern servicing model (no service packs)
  {
    major = 14, minor = 0, ranges = {{1000, 1000}, {2000, 2160}, {3006, 3580}},
    product_release = "SQL Server 2017", release = "14.0", released = "2017-09-29",
    mainstream_end = "2022-10-11", mainstream_cutoff = "2022-10-12T07:00:00Z",
    extended_end = "2027-10-12", extended_cutoff = "2027-10-13T07:00:00Z",
    track_end = "2027-10-12", track_cutoff = "2027-10-13T07:00:00Z",
    superseded_sp = false, lifecycle_url = LIFECYCLE_BASE .. "sql-server-2017",
  },

  -- SQL Server 2019 (15.0). Build 15.0.2000 is excluded separately due to
  -- Azure SQL Edge / Babelfish collision.
  {
    major = 15, minor = 0, ranges = {{2070, 2220}, {4003, 4520}},
    product_release = "SQL Server 2019", release = "15.0", released = "2019-11-04",
    mainstream_end = "2025-02-28", mainstream_cutoff = "2025-03-01T08:00:00Z",
    extended_end = "2030-01-08", extended_cutoff = "2030-01-09T08:00:00Z",
    track_end = "2030-01-08", track_cutoff = "2030-01-09T08:00:00Z",
    superseded_sp = false, lifecycle_url = LIFECYCLE_BASE .. "sql-server-2019",
  },

  -- SQL Server 2022 (16.0)
  {
    major = 16, minor = 0, ranges = {{1000, 1000}, {1050, 1230}, {4003, 4335}},
    product_release = "SQL Server 2022", release = "16.0", released = "2022-11-16",
    mainstream_end = "2028-01-11", mainstream_cutoff = "2028-01-12T08:00:00Z",
    extended_end = "2033-01-11", extended_cutoff = "2033-01-12T08:00:00Z",
    track_end = "2033-01-11", track_cutoff = "2033-01-12T08:00:00Z",
    superseded_sp = false, lifecycle_url = LIFECYCLE_BASE .. "sql-server-2022",
  },

  -- SQL Server 2025 (17.0)
  {
    major = 17, minor = 0, ranges = {{1000, 1000}, {1050, 1165}, {4006, 5075}},
    product_release = "SQL Server 2025", release = "17.0", released = "2025-11-18",
    mainstream_end = "2031-01-06", mainstream_cutoff = "2031-01-07T08:00:00Z",
    extended_end = "2036-01-06", extended_cutoff = "2036-01-07T08:00:00Z",
    track_end = "2036-01-06", track_cutoff = "2036-01-07T08:00:00Z",
    superseded_sp = false, lifecycle_url = LIFECYCLE_BASE .. "sql-server-2025",
  },
}

local function selected(target)
  if type(target) ~= "table" or target.protocol ~= "tcp" or target.port == nil or target.port <= 0
      or (target.state and target.state ~= "" and target.state ~= "open") then
    return false
  end
  local service = (target.service or ""):lower()
  return SELECTED_SERVICES[service] == true
    or ((service == "" or service == "unknown") and target.port == 1433)
end

local function is_managed_cloud_host(host)
  if type(host) ~= "string" or host == "" then
    return false
  end
  local normalized = host:lower():gsub("%.+$", "")
  for _, suffix in ipairs(MANAGED_CLOUD_SUFFIXES) do
    if #normalized > #suffix and normalized:sub(-#suffix) == suffix then
      return true
    end
  end
  return false
end

local function match_track(major, minor, build)
  for _, track in ipairs(TRACKS) do
    if track.major == major and track.minor == minor then
      for _, span in ipairs(track.ranges) do
        if build >= span[1] and build <= span[2] then
          return track
        end
      end
    end
  end
  return nil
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

return {
  api_version = 1,
  rule = selected,
  action = function(target)
    if not selected(target) then
      return make_result("inconclusive", "endpoint_not_selected")
    end
    if is_managed_cloud_host(target.host) then
      return make_result("inconclusive", "managed_cloud_endpoint_excluded", {
        source_kind = "tds_prelogin_version",
        managed_cloud_excluded = true,
      })
    end

    local ok, reply = pcall(sirius.call, "tds.prelogin")
    if not ok or type(reply) ~= "table" or reply.observation_complete ~= true
        or type(reply.major) ~= "number" or type(reply.minor) ~= "number"
        or type(reply.build) ~= "number" or type(reply.subbuild) ~= "number"
        or type(reply.version) ~= "string" then
      return make_result("inconclusive", "prelogin_unavailable")
    end

    local observed_at = reply.observed_at
    local day = type(observed_at) == "string"
      and observed_at:match("^(%d%d%d%d%-%d%d%-%d%d)T%d%d:%d%d:%d%dZ$")
    if not day or observed_at < "2023-01-01T00:00:00Z" or observed_at >= "2027-01-01T00:00:00Z" then
      return make_result("inconclusive", "unsupported_clock", {
        build = reply.version,
        evaluated_at = observed_at,
      })
    end

    local base_obs = {
      schema_version = 1,
      source_kind = "tds_prelogin_version",
      build = reply.version,
      subbuild = reply.subbuild,
      transport_encrypted = reply.transport_encrypted == true,
      encryption_mode = reply.encryption_mode,
      evaluated_at = observed_at,
      policy_reviewed_on = POLICY_REVIEWED_ON,
      edition = "unknown",
    }

    if reply.fedauth_token_present == true or reply.nonce_present == true then
      return make_result("inconclusive", "federated_auth_managed_service_indicator", base_obs)
    end
    if reply.subbuild ~= 0 then
      return make_result("inconclusive", "non_zero_subbuild", base_obs)
    end
    if type(reply.unknown_token_count) == "number" and reply.unknown_token_count > 0 then
      return make_result("inconclusive", "unrecognized_prelogin_option", base_obs)
    end
    if type(reply.encryption_mode) ~= "string" or not VALID_ENCRYPTION_MODES[reply.encryption_mode] then
      return make_result("inconclusive", "unexpected_prelogin_encryption_option", base_obs)
    end
    if reply.instance_validity ~= nil and reply.instance_validity ~= 0 then
      return make_result("inconclusive", "instance_mismatch_or_proxy", base_obs)
    end
    if reply.transport_encrypted == true and reply.major < 16 then
      return make_result("inconclusive", "prelogin_over_tls_inconsistent_with_release", base_obs)
    end

    -- Explicit conservative exclusions for documented version collisions.
    if reply.major == 12 and reply.minor == 0 and reply.build == 2000 then
      return make_result("inconclusive", "azure_sql_managed_version_collision", base_obs)
    end
    if reply.major == 15 and reply.minor == 0 and reply.build == 2000 then
      return make_result("inconclusive", "azure_sql_edge_or_proxy_version_collision", base_obs)
    end

    local track = match_track(reply.major, reply.minor, reply.build)
    if not track then
      return make_result("inconclusive", "build_outside_published_catalog", base_obs)
    end
    if day < track.released then
      return make_result("inconclusive", "observation_precedes_release_date", base_obs)
    end

    local mainstream_ended = observed_at >= track.mainstream_cutoff
    local extended_ended = observed_at >= track.extended_cutoff
    local track_ended = observed_at >= track.track_cutoff
    local paid_esu_available = track.esu_end ~= nil
    local paid_esu_program_active = track.esu_cutoff ~= nil and observed_at < track.esu_cutoff

    local support_tier = track.superseded_sp
      and "microsoft_fixed_lifecycle_service_pack"
      or "microsoft_fixed_lifecycle_extended_support"

    local lifecycle_phase = "mainstream_support"
    if track_ended then
      lifecycle_phase = "end_of_support"
    elseif mainstream_ended then
      lifecycle_phase = "extended_support"
    end

    local evidence = {
      schema_version = 1,
      catalog_condition_id = "SCRIBE-TDS-PRELOGIN-BUILD-MICROSOFT-SQL-SERVER-EOL",
      evidence_class = "lifecycle",
      decision_scope = "upstream_lifecycle_observation",
      source_kind = "tds_prelogin_version",
      product = "Microsoft SQL Server",
      product_release = track.product_release,
      release = track.release,
      build = reply.version,
      edition = "unknown",
      support_tier = support_tier,
      lifecycle_phase = lifecycle_phase,
      mainstream_support_end_date = track.mainstream_end,
      extended_support_end_date = track.extended_end,
      end_of_support_date = track.track_end,
      mainstream_support_ended = mainstream_ended,
      extended_support_ended = extended_ended,
      end_of_support_reached = track_ended,
      paid_esu_available = paid_esu_available,
      paid_esu_program_active = paid_esu_program_active,
      paid_esu_entitlement_verified = false,
      transport_encrypted = reply.transport_encrypted == true,
      encryption_mode = reply.encryption_mode,
      evaluated_at = observed_at,
      policy_reviewed_on = POLICY_REVIEWED_ON,
      prerequisites_verified = true,
      deployment_support_verified = false,
    }
    if track.esu_end then
      evidence.paid_esu_end_date = track.esu_end
    end

    if not track_ended then
      local active_reason = mainstream_ended and "extended_support_active" or "mainstream_support_active"
      return make_result("not_matched", active_reason, evidence)
    end

    local esu_note
    if paid_esu_program_active then
      esu_note = " Paid Extended Security Updates (Critical only, eligible editions through "
        .. track.esu_end .. ") and edition cannot be verified pre-auth."
    elseif paid_esu_available then
      esu_note = " Paid Extended Security Updates also ended on " .. track.esu_end .. "."
    else
      esu_note = " No paid Extended Security Updates cover this servicing track."
    end

    local refs = { track.lifecycle_url, BUILD_CATALOG_URL }
    if paid_esu_available then
      refs[#refs + 1] = ESU_FAQ_URL
    end

    local output = make_result("matched", "upstream_end_of_support_reached", evidence)
    output.findings = {{
      id = "microsoft-sql-server-eol",
      title = "Microsoft SQL Server release has reached upstream end of security support",
      severity = "info",
      evidence = "Microsoft " .. track.product_release .. " (" .. track.release .. ", build "
        .. reply.version .. ") was observed in TDS PRELOGIN. Mainstream support ended on "
        .. track.mainstream_end .. " and upstream security support for this track ended on "
        .. track.track_end .. "." .. esu_note,
      references = refs,
      metadata = evidence,
    }}
    return output
  end,
}
