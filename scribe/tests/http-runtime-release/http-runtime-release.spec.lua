-- Upstream calendar and public stable release indexes checked 2026-12-11.
-- Each entry records the final support day and exact release suffix/publication
-- pairs (YYYYMMDD). See the module README for the upstream sources.
local CALENDAR_AS_OF = "2026-12-11"
local PHP_SUPPORT = {
  ["4.0"] = { end_date = "2001-06-23", published = [[
    0:20000522 1:20000628 2:20000829 3:20001011 4:20001219 5:20010430 6:20010623
  ]] },
  ["4.1"] = { end_date = "2002-03-12", published = [[
    0:20011210 1:20011226 2:20020312
  ]] },
  ["4.2"] = { end_date = "2002-09-06", published = [[
    0:20020422 1:20020513 2:20020722 3:20020906
  ]] },
  ["4.3"] = { end_date = "2005-03-31", published = [[
    0:20021227 1:20030217 2:20030529 3:20030825 4:20031103 5:20040326 6:20040415 7:20040603 8:20040713
    9:20040922 10:20041215 11:20050331
  ]] },
  ["4.4"] = { end_date = "2008-08-07", published = [[
    0:20050711 1:20051031 2:20060113 3:20060803 4:20060817 5:20070214 6:20070301 7:20070503 8:20080103
    9:20080807
  ]] },
  ["5.0"] = { end_date = "2005-09-05", published = [[
    0:20040713 1:20040812 2:20040923 3:20041215 4:20050331 5:20050905
  ]] },
  ["5.1"] = { end_date = "2006-08-24", published = [[
    0:20051124 1:20051128 2:20060112 3:20060502 4:20060504 5:20060817 6:20060824
  ]] },
  ["5.2"] = { end_date = "2011-01-06", published = [[
    0:20061102 1:20070208 2:20070503 3:20070531 4:20070830 5:20071108 6:20080501 8:20081208 9:20090226
    10:20090618 11:20090917 12:20091217 13:20100225 14:20100722 15:20101209 16:20101216 17:20110106
  ]] },
  ["5.3"] = { end_date = "2014-08-14", published = [[
    0:20090630 1:20091119 2:20100304 3:20100722 4:20101209 5:20110106 6:20110319 7:20110818 8:20110823
    9:20120110 10:20120202 11:20120426 12:20120503 13:20120508 14:20120614 15:20120719 16:20120816
    17:20120913 18:20121018 19:20121122 20:20121220 21:20130117 22:20130221 23:20130314 24:20130411
    25:20130509 26:20130606 27:20130711 28:20130711 29:20140814
  ]] },
  ["5.4"] = { end_date = "2015-09-03", published = [[
    0:20120301 1:20120426 2:20120503 3:20120508 4:20120614 5:20120719 6:20120816 7:20120913 8:20121018
    9:20121122 10:20121220 11:20130117 12:20130221 13:20130314 14:20130411 15:20130509 16:20130509
    17:20130704 18:20130704 19:20130822 20:20130919 21:20131017 22:20131114 23:20131212 24:20140109
    25:20140206 26:20140306 27:20140403 28:20140502 29:20140529 30:20140626 31:20140724 32:20140821
    33:20140918 34:20141016 35:20141113 36:20141218 37:20150122 38:20150219 39:20150319 40:20150416
    41:20150514 42:20150611 43:20150709 44:20150806 45:20150903
  ]] },
  ["5.5"] = { end_date = "2016-07-21", published = [[
    0:20130620 1:20130718 2:20130815 3:20130822 4:20130919 5:20131017 6:20131114 7:20131212 8:20140109
    9:20140206 10:20140306 11:20140403 12:20140430 13:20140529 14:20140626 15:20140724 16:20140821
    17:20140918 18:20141016 19:20141113 20:20141218 21:20150122 22:20150220 23:20150220 24:20150416
    25:20150514 26:20150611 27:20150709 28:20150806 29:20150903 30:20151001 31:20160107 32:20160204
    33:20160303 34:20160331 35:20160331 36:20160526 37:20160623 38:20160721
  ]] },
  ["5.6"] = { end_date = "2018-12-31", published = [[
    0:20140828 1:20141002 2:20141016 3:20141113 4:20141218 5:20150122 6:20150219 7:20150319 8:20150416
    9:20150514 10:20150611 11:20150710 12:20150806 13:20150903 14:20151001 15:20151029 16:20151126
    17:20160107 18:20160204 19:20160303 20:20160331 21:20160428 22:20160526 23:20160623 24:20160721
    25:20160818 26:20160915 27:20161013 28:20161110 29:20161208 30:20170119 31:20170706 32:20171026
    33:20180104 34:20180301 35:20180329 36:20180426 37:20180719 38:20180913 39:20181206 40:20190110
  ]] },
  ["7.0"] = { end_date = "2019-01-10", published = [[
    0:20151203 1:20151217 2:20160107 3:20160204 4:20160303 5:20160331 6:20160428 7:20160526 8:20160623
    9:20160721 10:20160818 11:20160915 12:20161013 13:20161110 14:20161208 15:20170119 16:20170216
    17:20170330 18:20170413 19:20170511 20:20170608 21:20170706 22:20170803 23:20170831 24:20170928
    25:20171026 26:20171123 27:20180104 28:20180301 29:20180329 30:20180426 31:20180719 32:20180913
    33:20190110
  ]] },
  ["7.1"] = { end_date = "2019-12-01", published = [[
    0:20161201 1:20170119 2:20170216 3:20170316 4:20170413 5:20170511 6:20170608 7:20170706 8:20170803
    9:20170831 10:20170928 11:20171026 12:20171123 13:20180104 14:20180201 15:20180301 16:20180329
    17:20180426 18:20180524 19:20180621 20:20180816 21:20180913 22:20180913 23:20181011 24:20181108
    25:20181206 26:20190110 27:20190307 28:20190502 29:20190502 30:20190530 31:20190801 32:20190829
    33:20191024
  ]] },
  ["7.2"] = { end_date = "2020-11-30", published = [[
    0:20171130 1:20180104 2:20180201 3:20180301 4:20180329 5:20180426 6:20180524 7:20180621 8:20180719
    9:20180816 10:20180913 11:20181011 12:20181108 13:20181206 14:20190207 15:20190307 16:20190404
    17:20190502 18:20190530 19:20190530 20:20190704 21:20190801 22:20190829 23:20190926 24:20191024
    25:20191121 26:20191218 27:20200123 28:20200220 29:20200319 30:20200416 31:20200514 32:20200709
    33:20200806 34:20201001
  ]] },
  ["7.3"] = { end_date = "2021-12-06", published = [[
    0:20181206 1:20190110 2:20190207 3:20190307 4:20190404 5:20190502 6:20190530 7:20190704 8:20190801
    9:20190829 10:20190926 11:20191024 12:20191121 13:20191218 14:20200123 15:20200220 16:20200319
    17:20200416 18:20200514 19:20200611 20:20200709 21:20200806 22:20200903 23:20201001 24:20201029
    25:20201126 26:20210107 27:20210204 28:20210429 29:20210701 30:20210826 31:20210923 32:20211028
    33:20211118
  ]] },
  ["7.4"] = { end_date = "2022-11-28", published = [[
    0:20191128 1:20191218 2:20200123 3:20200220 4:20200319 5:20200416 6:20200514 7:20200611 8:20200709
    9:20200806 10:20200903 11:20201001 12:20201029 13:20201126 14:20210107 15:20210204 16:20210304
    18:20210429 19:20210506 20:20210603 21:20210701 22:20210729 23:20210826 24:20210923 25:20211021
    26:20211118 27:20211216 28:20220217 29:20220414 30:20220609 32:20220929 33:20221103
  ]] },
  ["8.0"] = { end_date = "2023-11-26", published = [[
    0:20201126 1:20210107 2:20210204 3:20210304 5:20210429 6:20210506 7:20210603 8:20210701 9:20210729
    10:20210826 11:20210923 12:20211021 13:20211118 14:20211216 15:20220120 16:20220217 17:20220317
    18:20220414 19:20220512 20:20220609 21:20220707 22:20220804 23:20220901 24:20220929 25:20221027
    26:20221124 27:20230105 28:20230214 29:20230608 30:20230803
  ]] },
  ["8.1"] = { end_date = "2025-12-31", published = [[
    0:20211125 1:20211216 2:20220120 3:20220217 4:20220317 5:20220414 6:20220512 7:20220609 8:20220707
    9:20220804 10:20220901 11:20220929 12:20221027 13:20221124 14:20230105 15:20230202 16:20230214
    17:20230316 18:20230413 19:20230511 20:20230608 21:20230706 22:20230803 23:20230831 24:20230928
    25:20231026 26:20231123 27:20231221 28:20240411 29:20240606 30:20240926 31:20241121 32:20250313
    33:20250703 34:20251218
  ]] },
  ["8.2"] = { end_date = "2026-12-31", published = [[
    0:20221208 1:20230105 2:20230202 3:20230214 4:20230316 5:20230413 6:20230511 7:20230608 8:20230706
    9:20230803 10:20230831 11:20230928 12:20231026 13:20231123 14:20231221 15:20240118 16:20240215
    17:20240314 18:20240411 19:20240509 20:20240606 21:20240704 22:20240801 23:20240829 24:20240926
    25:20241024 26:20241121 27:20241219 28:20250313 29:20250703 30:20251218 31:20260507 32:20260702
    33:20260730 34:20260924 35:20261021 36:20261119
  ]] },
  ["8.3"] = { end_date = "2027-12-31", published = [[
    0:20231123 1:20231221 2:20240118 3:20240215 4:20240314 6:20240411 7:20240509 8:20240606 9:20240704
    10:20240801 11:20240829 12:20240926 13:20241024 14:20241121 15:20241219 16:20250116 17:20250213
    19:20250313 20:20250410 21:20250508 22:20250605 23:20250703 24:20250731 25:20250828 26:20250925
    27:20251023 28:20251120 29:20251218 30:20260115 31:20260507 32:20260702 33:20260730 35:20260924
    36:20261021 37:20261119
  ]] },
  ["8.4"] = { end_date = "2028-12-31", published = [[
    1:20241121 2:20241219 3:20250116 4:20250213 5:20250313 6:20250410 7:20250508 8:20250605 10:20250703
    11:20250731 12:20250828 13:20250925 14:20251023 15:20251120 16:20251218 17:20260115 18:20260212
    19:20260312 20:20260409 21:20260507 22:20260604 23:20260702 24:20260730 25:20260827 26:20260924
    27:20261021 28:20261119
  ]] },
  ["8.5"] = { end_date = "2029-12-31", published = [[
    0:20251120 1:20251218 2:20260115 3:20260212 4:20260312 5:20260409 6:20260507 7:20260604 8:20260702
    9:20260730 10:20260827 11:20260924 12:20261021 13:20261119
  ]] },
  ["8.6"] = { end_date = "2030-12-31", published = [[
    0:20261119
  ]] },
}
local function assessment(outcome, summary, observations, findings)
  return {
    assessment = {
      verdict = "unknown",
      outcome = outcome,
      confidence = (outcome == "matched" or outcome == "not_matched") and "medium" or "none",
      summary = summary,
      observations = observations,
    },
    findings = findings,
  }
end

-- Opt-in affected-release review (review_affected_releases = true). It reads the
-- same selected-origin response as the lifecycle check, so it sends no extra
-- request. Each finding is a zero-risk review record mapped by the scanner to
-- SIRIUS-REVIEW-<CVE>; extension, SAPI, platform and vendor backport state stay
-- unverified. Without the shared release helper the guard skips the endpoint
-- before any request is sent.
local PhpAffectedRelease = (function()
  -- The scanner exposes the shared helper as the `release` global (the same
  -- table `require("release")` returns) only when it is pinned.
  local function available()
    return type(release) == "table" and type(release.parse) == "function"
      and type(release.match_rules) == "function"
  end

  local function find_plain(s, needle)
    return s:find(needle, 1, true)
  end

  local function strip(s)
    if type(s) ~= "string" then return "" end
    return s:match("^%s*(.-)%s*$") or ""
  end

  local BACKPORT_SUBSTRINGS = {
    "ubuntu",
    "debian",
    "red hat",
    "redhat",
    "centos",
    "fedora",
    "alpine",
    "opensuse",
    "sles",
    "amazon linux",
    "oracle linux",
    "rocky",
    "almalinux",
    "mageia",
    "gentoo",
    "cloudlinux",
    "raspbian",
    "backport",
    "dfsg",
  }

  local BACKPORT_PATTERNS = {
    "[%+%-~%.]deb%d",
    "[%+%-~%.]el%d",
    "[%+%-~%.]fc%d",
    "[%+%-~%.]mga%d",
    "[%+%-~%.]lp%d",
    "[%+%-~%.]amzn%d",
    "[%s%(%+%-%.,;/]remi[%s%)%+%-%.,;/]",
    "[%s%(%+%-%.,;/]rhel[%s%)%+%-%.,;/]",
    "[%s%(%+%-%.,;/]suse[%s%)%+%-%.,;/]",
    "[%s%(%+%-%.,;/]kali[%s%)%+%-%.,;/]",
    "[%s%(%+%-%.,;/]el[6789][%s%)%+%-%.,;/]",
    "[%s%(%+%-%.,;/]el10[%s%)%+%-%.,;/]",
    "[%s%(%+%-%.,;/]amzn%d*[%s%)%+%-%.,;/]",
  }

  local function has_backport_marker(lower_text)
    for _, sub in ipairs(BACKPORT_SUBSTRINGS) do
      if find_plain(lower_text, sub) then
        return true
      end
    end
    local padded = " " .. lower_text .. " "
    for _, pat in ipairs(BACKPORT_PATTERNS) do
      if padded:find(pat) then
        return true
      end
    end
    return false
  end

  local function parse_strict_triplet(ver_str)
    local a, b, c = ver_str:match("^(%d+)%.(%d+)%.(%d+)$")
    if not a then return nil end
    if (#a > 1 and a:sub(1, 1) == "0")
      or (#b > 1 and b:sub(1, 1) == "0")
      or (#c > 1 and c:sub(1, 1) == "0") then
      return nil
    end
    return a .. "." .. b .. "." .. c
  end

  local PHP_RULES = {
    {
      id = "CVE-2026-7262",
      ranges = {
        { min = "8.2.0", max = "8.2.31", max_exclusive = true },
        { min = "8.3.0", max = "8.3.31", max_exclusive = true },
        { min = "8.4.0", max = "8.4.21", max_exclusive = true },
        { min = "8.5.0", max = "8.5.6", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2026-14355",
      ranges = {
        { min = "8.2.0", max = "8.2.32", max_exclusive = true },
        { min = "8.3.0", max = "8.3.32", max_exclusive = true },
        { min = "8.4.0", max = "8.4.23", max_exclusive = true },
        { min = "8.5.0", max = "8.5.8", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2026-17543",
      ranges = {
        { min = "8.2.0", max = "8.2.33", max_exclusive = true },
        { min = "8.3.0", max = "8.3.33", max_exclusive = true },
        { min = "8.4.0", max = "8.4.24", max_exclusive = true },
        { min = "8.5.0", max = "8.5.9", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2026-17544",
      ranges = {
        { min = "8.4.0", max = "8.4.24", max_exclusive = true },
        { min = "8.5.0", max = "8.5.9", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2026-17545",
      require_platform = "windows",
      ranges = {
        { min = "8.2.0", max = "8.2.34", max_exclusive = true },
        { min = "8.3.0", max = "8.3.35", max_exclusive = true },
        { min = "8.4.0", max = "8.4.26", max_exclusive = true },
        { min = "8.5.0", max = "8.5.11", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2026-6104",
      ranges = {
        { min = "8.4.0", max = "8.4.21", max_exclusive = true },
        { min = "8.5.0", max = "8.5.6", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2026-6722",
      ranges = {
        { min = "8.2.0", max = "8.2.31", max_exclusive = true },
        { min = "8.3.0", max = "8.3.31", max_exclusive = true },
        { min = "8.4.0", max = "8.4.21", max_exclusive = true },
        { min = "8.5.0", max = "8.5.6", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2026-7258",
      require_platform = "netbsd",
      ranges = {
        { min = "8.2.0", max = "8.2.21", max_exclusive = true },
        { min = "8.3.0", max = "8.3.31", max_exclusive = true },
        { min = "8.4.0", max = "8.4.21", max_exclusive = true },
        { min = "8.5.0", max = "8.5.6", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2026-7261",
      ranges = {
        { min = "8.2.0", max = "8.2.31", max_exclusive = true },
        { min = "8.3.0", max = "8.3.31", max_exclusive = true },
        { min = "8.4.0", max = "8.4.21", max_exclusive = true },
        { min = "8.5.0", max = "8.5.6", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2026-7263",
      ranges = {
        { min = "8.4.0", max = "8.4.21", max_exclusive = true },
        { min = "8.5.0", max = "8.5.6", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2026-7568",
      ranges = {
        { min = "8.2.0", max = "8.2.31", max_exclusive = true },
        { min = "8.3.0", max = "8.3.31", max_exclusive = true },
        { min = "8.4.0", max = "8.4.21", max_exclusive = true },
        { min = "8.5.0", max = "8.5.6", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2022-31631",
      ranges = {
        { min = "8.0.0", max = "8.0.27", max_exclusive = true },
        { min = "8.1.0", max = "8.1.15", max_exclusive = true },
        { min = "8.2.0", max = "8.2.2", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2024-11235",
      ranges = {
        { min = "8.3.0", max = "8.3.19", max_exclusive = true },
        { min = "8.4.0", max = "8.4.5", max_exclusive = true },
      },
      has_unverified_prerequisites = false,
    },
    {
      id = "CVE-2025-1217",
      ranges = {
        { min = "8.1.0", max = "8.1.32", max_exclusive = true },
        { min = "8.2.0", max = "8.2.28", max_exclusive = true },
        { min = "8.3.0", max = "8.3.19", max_exclusive = true },
        { min = "8.4.0", max = "8.4.5", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2025-1219",
      ranges = {
        { min = "8.1.0", max = "8.1.32", max_exclusive = true },
        { min = "8.2.0", max = "8.2.28", max_exclusive = true },
        { min = "8.3.0", max = "8.3.19", max_exclusive = true },
        { min = "8.4.0", max = "8.4.5", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2025-1220",
      ranges = {
        { min = "8.1.0", max = "8.1.33", max_exclusive = true },
        { min = "8.2.0", max = "8.2.29", max_exclusive = true },
        { min = "8.3.0", max = "8.3.23", max_exclusive = true },
        { min = "8.4.0", max = "8.4.10", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2025-14177",
      ranges = {
        { min = "8.1.0", max = "8.1.34", max_exclusive = true },
        { min = "8.2.0", max = "8.2.30", max_exclusive = true },
        { min = "8.3.0", max = "8.3.29", max_exclusive = true },
        { min = "8.4.0", max = "8.4.16", max_exclusive = true },
        { exact = "8.5.0" },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2025-14178",
      ranges = {
        { min = "8.1.0", max = "8.1.34", max_exclusive = true },
        { min = "8.2.0", max = "8.2.30", max_exclusive = true },
        { min = "8.3.0", max = "8.3.29", max_exclusive = true },
        { min = "8.4.0", max = "8.4.16", max_exclusive = true },
        { min = "8.5.0", max = "8.5.1", max_exclusive = true },
      },
      has_unverified_prerequisites = false,
    },
    {
      id = "CVE-2025-14180",
      ranges = {
        { min = "8.1.0", max = "8.1.34", max_exclusive = true },
        { min = "8.2.0", max = "8.2.30", max_exclusive = true },
        { min = "8.3.0", max = "8.3.29", max_exclusive = true },
        { min = "8.4.0", max = "8.4.16", max_exclusive = true },
        { min = "8.5.0", max = "8.5.1", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2025-1734",
      ranges = {
        { min = "8.1.0", max = "8.1.32", max_exclusive = true },
        { min = "8.2.0", max = "8.2.28", max_exclusive = true },
        { min = "8.3.0", max = "8.3.19", max_exclusive = true },
        { min = "8.4.0", max = "8.4.5", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2025-1735",
      ranges = {
        { min = "8.1.0", max = "8.1.33", max_exclusive = true },
        { min = "8.2.0", max = "8.2.29", max_exclusive = true },
        { min = "8.3.0", max = "8.3.23", max_exclusive = true },
        { min = "8.4.0", max = "8.4.10", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2025-1736",
      ranges = {
        { min = "8.1.0", max = "8.1.32", max_exclusive = true },
        { min = "8.2.0", max = "8.2.28", max_exclusive = true },
        { min = "8.3.0", max = "8.3.19", max_exclusive = true },
        { min = "8.4.0", max = "8.4.5", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2025-1861",
      ranges = {
        { min = "8.1.0", max = "8.1.31", max_exclusive = true },
        { min = "8.2.0", max = "8.2.26", max_exclusive = true },
        { min = "8.3.0", max = "8.3.14", max_exclusive = true },
        { min = "8.4.0", max = "8.4.5", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2025-6491",
      ranges = {
        { min = "8.1.0", max = "8.1.33", max_exclusive = true },
        { min = "8.2.0", max = "8.2.29", max_exclusive = true },
        { min = "8.3.0", max = "8.3.23", max_exclusive = true },
        { min = "8.4.0", max = "8.4.10", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2024-11233",
      ranges = {
        { min = "8.1.0", max = "8.1.31", max_exclusive = true },
        { min = "8.2.0", max = "8.2.26", max_exclusive = true },
        { min = "8.3.0", max = "8.3.14", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2024-11234",
      ranges = {
        { min = "8.1.0", max = "8.1.31", max_exclusive = true },
        { min = "8.2.0", max = "8.2.26", max_exclusive = true },
        { min = "8.3.0", max = "8.3.14", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2024-11236",
      ranges = {
        { min = "8.1.0", max = "8.1.31", max_exclusive = true },
        { min = "8.2.0", max = "8.2.26", max_exclusive = true },
        { min = "8.3.0", max = "8.3.14", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2024-1874",
      ranges = {
        { min = "8.1.0", max = "8.1.28", max_exclusive = true },
        { min = "8.2.0", max = "8.2.18", max_exclusive = true },
        { min = "8.3.0", max = "8.3.5", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2024-2757",
      ranges = {
        { min = "8.3.0", max = "8.3.5", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2024-4577",
      ranges = {
        { min = "8.1.0", max = "8.1.29", max_exclusive = true },
        { min = "8.2.0", max = "8.2.20", max_exclusive = true },
        { min = "8.3.0", max = "8.3.8", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2024-5458",
      ranges = {
        { min = "7.3.27", max = "7.3.33" },
        { min = "7.4.15", max = "7.4.33" },
        { min = "8.0.2", max = "8.0.30" },
        { min = "8.1.0", max = "8.1.29", max_exclusive = true },
        { min = "8.2.0", max = "8.2.20", max_exclusive = true },
        { min = "8.3.0", max = "8.3.8", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2024-8927",
      ranges = {
        { min = "8.1.0", max = "8.1.30", max_exclusive = true },
        { min = "8.2.0", max = "8.2.24", max_exclusive = true },
        { min = "8.3.0", max = "8.3.12", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2024-8932",
      ranges = {
        { min = "8.1.0", max = "8.1.31", max_exclusive = true },
        { min = "8.2.0", max = "8.2.26", max_exclusive = true },
        { min = "8.3.0", max = "8.3.14", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2023-0662",
      ranges = {
        { min = "8.0.0", max = "8.0.28", max_exclusive = true },
        { min = "8.1.0", max = "8.1.16", max_exclusive = true },
        { min = "8.2.0", max = "8.2.3", max_exclusive = true },
      },
      has_unverified_prerequisites = false,
    },
    {
      id = "CVE-2023-3823",
      ranges = {
        { min = "8.0.0", max = "8.0.30", max_exclusive = true },
        { min = "8.1.0", max = "8.1.22", max_exclusive = true },
        { min = "8.2.0", max = "8.2.9", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2023-3824",
      ranges = {
        { min = "8.0.0", max = "8.0.30", max_exclusive = true },
        { min = "8.1.0", max = "8.1.22", max_exclusive = true },
        { min = "8.2.0", max = "8.2.9", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2021-21708",
      ranges = {
        { min = "7.4.0", max = "7.4.28", max_exclusive = true },
        { min = "8.0.0", max = "8.0.16", max_exclusive = true },
        { min = "8.1.0", max = "8.1.3", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
    {
      id = "CVE-2022-31625",
      ranges = {
        { min = "7.4.0", max = "7.4.30", max_exclusive = true },
        { min = "8.0.0", max = "8.0.20", max_exclusive = true },
        { min = "8.1.0", max = "8.1.7", max_exclusive = true },
      },
      has_unverified_prerequisites = true,
    },
  }

  local RULE_META = {
    ["CVE-2026-7262"] = {
      title = "PHP SOAP apache:Map decoder NULL pointer dereference (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2026-7262",
        "https://github.com/php/php-src/security/advisories/GHSA-hmxp-6pc4-f3vv",
      },
    },
    ["CVE-2026-14355"] = {
      title = "PHP ext/openssl AES-WRAP-PAD memory corruption (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2026-14355",
        "https://github.com/php/php-src/security/advisories/GHSA-7jrw-539f-x6vr",
      },
    },
    ["CVE-2026-17543"] = {
      title = "PHP ext-pgsql SQL injection via backslash breakout (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2026-17543",
        "https://github.com/php/php-src/security/advisories/GHSA-7qpv-r5mr-78m4",
      },
    },
    ["CVE-2026-17544"] = {
      title = "PHP bccomp() out-of-bounds write (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2026-17544",
        "https://github.com/php/php-src/security/advisories/GHSA-x692-q9x7-8c3f",
      },
    },
    ["CVE-2026-17545"] = {
      title = "PHP on Windows reserved device names DoS (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2026-17545",
        "https://github.com/php/php-src/security/advisories/GHSA-9f67-6fw4-hpfp",
      },
    },
    ["CVE-2026-6104"] = {
      title = "PHP mb_convert_encoding() global buffer over-read (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2026-6104",
        "https://github.com/php/php-src/security/advisories/GHSA-74r9-qxhc-fx53",
      },
    },
    ["CVE-2026-6722"] = {
      title = "PHP SOAP Apache map use-after-free (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2026-6722",
        "https://github.com/php/php-src/security/advisories/GHSA-85c2-q967-79q5",
      },
    },
    ["CVE-2026-7258"] = {
      title = "PHP urldecode() out-of-bounds read on NetBSD (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2026-7258",
        "https://github.com/php/php-src/security/advisories/GHSA-m8rr-4c36-8gq4",
      },
    },
    ["CVE-2026-7261"] = {
      title = "PHP SoapServer session-persisted object use-after-free (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2026-7261",
        "https://github.com/php/php-src/security/advisories/GHSA-m33r-qmcv-p97q",
      },
    },
    ["CVE-2026-7263"] = {
      title = "PHP DOMNode::C14N() DoS (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2026-7263",
        "https://github.com/php/php-src/security/advisories/GHSA-4jhr-8w89-j733",
      },
    },
    ["CVE-2026-7568"] = {
      title = "PHP metaphone() signed integer overflow (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2026-7568",
        "https://github.com/php/php-src/security/advisories/GHSA-96wq-48vp-hh57",
      },
    },
    ["CVE-2022-31631"] = {
      title = "PHP PDO::quote() unquoted string return (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2022-31631",
        "https://bugs.php.net/bug.php?id=81740",
      },
    },
    ["CVE-2024-11235"] = {
      title = "PHP php_request_shutdown reference counting use-after-free (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2024-11235",
        "https://github.com/php/php-src/security/advisories/GHSA-rwp7-7vc6-8477",
      },
    },
    ["CVE-2025-1217"] = {
      title = "PHP HTTP stream wrapper folded header parser issue (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2025-1217",
        "https://github.com/php/php-src/security/advisories/GHSA-v8xr-gpvj-cx9g",
      },
    },
    ["CVE-2025-1219"] = {
      title = "PHP libxml streams redirect content-type confusion (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2025-1219",
        "https://github.com/php/php-src/security/advisories/GHSA-p3x9-6h7p-cgfc",
      },
    },
    ["CVE-2025-1220"] = {
      title = "PHP null byte termination in hostnames (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2025-1220",
        "https://github.com/php/php-src/security/advisories/GHSA-3cr5-j632-f35r",
      },
    },
    ["CVE-2025-14177"] = {
      title = "PHP getimagesize memory information leak (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2025-14177",
        "https://www.cve.org/CVERecord?id=CVE-2025-14177",
      },
    },
    ["CVE-2025-14178"] = {
      title = "PHP array_merge() heap buffer overflow (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2025-14178",
        "https://github.com/php/php-src/security/advisories/GHSA-h96m-rvf9-jgm2",
      },
    },
    ["CVE-2025-14180"] = {
      title = "PHP PDO quoting NULL pointer dereference (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2025-14180",
        "https://github.com/php/php-src/security/advisories/GHSA-8xr5-qppj-gvwj",
      },
    },
    ["CVE-2025-1734"] = {
      title = "PHP HTTP stream wrapper invalid header name acceptance (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2025-1734",
        "https://github.com/php/php-src/security/advisories/GHSA-pcmh-g36c-qc44",
      },
    },
    ["CVE-2025-1735"] = {
      title = "PHP pgsql extension missing escape error check (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2025-1735",
        "https://github.com/php/php-src/security/advisories/GHSA-hrwm-9436-5mv3",
      },
    },
    ["CVE-2025-1736"] = {
      -- "basic-auth": the shared output redaction rewrites "basic <token>".
      title = "PHP HTTP stream wrapper basic-auth header check issue (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2025-1736",
        "https://github.com/php/php-src/security/advisories/GHSA-hgf5-96fm-v528",
      },
    },
    ["CVE-2025-1861"] = {
      title = "PHP HTTP stream wrapper redirect location truncation (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2025-1861",
        "https://github.com/php/php-src/security/advisories/GHSA-52jp-hrpf-2jff",
      },
    },
    ["CVE-2025-6491"] = {
      title = "PHP SOAP extension XML namespace prefix NULL pointer dereference (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2025-6491",
        "https://github.com/php/php-src/security/advisories/GHSA-453j-q27h-5p8x",
      },
    },
    ["CVE-2024-11233"] = {
      title = "PHP convert.quoted-printable-decode filter overread (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2024-11233",
        "https://github.com/php/php-src/security/advisories/GHSA-r977-prxv-hc43",
      },
    },
    ["CVE-2024-11234"] = {
      title = "PHP stream context proxy URI CRLF injection (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2024-11234",
        "https://www.cve.org/CVERecord?id=CVE-2024-11234",
      },
    },
    ["CVE-2024-11236"] = {
      title = "PHP firebird and dblib quoter integer overflow (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2024-11236",
        "https://www.cve.org/CVERecord?id=CVE-2024-11236",
      },
    },
    ["CVE-2024-1874"] = {
      title = "PHP proc_open() command injection via array parameter (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2024-1874",
        "https://github.com/php/php-src/security/advisories/GHSA-pc52-254m-w9w7",
      },
    },
    ["CVE-2024-2757"] = {
      title = "PHP mb_encode_mimeheader infinite loop DoS (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2024-2757",
        "https://github.com/php/php-src/security/advisories/GHSA-fjp9-9hwx-59fq",
      },
    },
    ["CVE-2024-4577"] = {
      title = "PHP-CGI argument injection (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2024-4577",
        "https://www.cve.org/CVERecord?id=CVE-2024-4577",
      },
    },
    ["CVE-2024-5458"] = {
      title = "PHP filter_var FILTER_VALIDATE_URL bypass (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2024-5458",
        "https://github.com/php/php-src/security/advisories/GHSA-w8qr-v226-r27w",
      },
    },
    ["CVE-2024-8927"] = {
      title = "PHP-CGI cgi.force_redirect bypass (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2024-8927",
        "https://github.com/php/php-src/security/advisories/GHSA-94p6-54jq-9mwp",
      },
    },
    ["CVE-2024-8932"] = {
      title = "PHP ldap_escape out-of-bounds access (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2024-8932",
        "https://github.com/php/php-src/security/advisories/GHSA-g665-fm4p-vhff",
      },
    },
    ["CVE-2023-0662"] = {
      title = "PHP multipart request body parsing DoS (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2023-0662",
        "https://www.cve.org/CVERecord?id=CVE-2023-0662",
      },
    },
    ["CVE-2023-3823"] = {
      title = "PHP XML external entity loading issue (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2023-3823",
        "https://www.cve.org/CVERecord?id=CVE-2023-3823",
      },
    },
    ["CVE-2023-3824"] = {
      title = "PHP phar_dir_read() buffer overflow and overread (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2023-3824",
        "https://www.cve.org/CVERecord?id=CVE-2023-3824",
      },
    },
    ["CVE-2021-21708"] = {
      title = "PHP php_filter_float() use-after-free (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2021-21708",
        "https://bugs.php.net/bug.php?id=81708",
      },
    },
    ["CVE-2022-31625"] = {
      title = "PHP php_pgsql_free_params() invalid free (release review)",
      references = {
        "https://nvd.nist.gov/vuln/detail/CVE-2022-31625",
        "https://bugs.php.net/bug.php?id=81720",
      },
    },
  }


  -- Platform hints come only from the same response's Server and X-Powered-By
  -- fields; conflicting or absent hints leave the platform unknown.
  local function detect_platform(headers)
    local saw_windows = false
    local saw_netbsd = false
    local saw_other = false
    for _, hname in ipairs({ "server", "x-powered-by" }) do
      for _, raw in ipairs(headers[hname]) do
        local lower = raw:lower()
        if find_plain(lower, "microsoft-iis")
          or find_plain(lower, "win32")
          or find_plain(lower, "win64")
          or find_plain(lower, "(windows)") then
          saw_windows = true
        elseif find_plain(lower, "netbsd") then
          saw_netbsd = true
        elseif find_plain(lower, "(unix)")
          or find_plain(lower, "(linux)")
          or find_plain(lower, "freebsd")
          or find_plain(lower, "openbsd")
          or find_plain(lower, "darwin") then
          saw_other = true
        end
      end
    end
    if saw_windows and not saw_netbsd and not saw_other then
      return "windows"
    end
    if saw_netbsd and not saw_windows and not saw_other then
      return "netbsd"
    end
    if saw_other and not saw_windows and not saw_netbsd then
      return "unix"
    end
    return nil
  end

  -- A release is attributed only from exact PHP/<major>.<minor>.<patch> tokens.
  -- Distribution or backport markers, prereleases, incomplete tokens and
  -- conflicting versions across both fields leave the review inconclusive.
  local function extract_php(headers)
    local observed_versions = {}
    local backport_candidate = nil
    local saw_backport = false
    local saw_prerelease = false
    local saw_incomplete = false
    local source_kind = nil

    local sources = {
      { name = "x-powered-by", kind = "http_x_powered_by" },
      { name = "server", kind = "http_server_header" },
    }

    for _, src in ipairs(sources) do
      for _, raw in ipairs(headers[src.name]) do
        local trimmed = strip(raw)
        if trimmed ~= "" then
          local lower = trimmed:lower()
          if has_backport_marker(lower) then
            saw_backport = true
          end
          for tok in trimmed:gmatch("[^%s,;]+") do
            local tlower = tok:lower()
            if tlower == "php" and src.name == "x-powered-by" then
              saw_incomplete = true
            elseif tlower:sub(1, 4) == "php/" then
              local ver_part = tok:sub(5)
              local ver_lower = ver_part:lower()
              if has_backport_marker(ver_lower) then
                saw_backport = true
              end
              local strict = parse_strict_triplet(ver_part)
              if strict then
                observed_versions[strict] = true
                if not source_kind then
                  source_kind = src.kind
                end
              else
                local prefix = ver_part:match("^(%d+%.%d+%.%d+)")
                if prefix then
                  local clean_prefix = parse_strict_triplet(prefix)
                  if clean_prefix then
                    backport_candidate = clean_prefix
                  end
                end
                if ver_lower:match("rc%d*$")
                  or ver_lower:match("alpha%d*$")
                  or ver_lower:match("beta%d*$")
                  or ver_lower:match("%-dev$") then
                  saw_prerelease = true
                elseif ver_part:match("[%+%-~]") then
                  saw_backport = true
                else
                  saw_incomplete = true
                end
              end
            end
          end
        end
      end
    end

    local distinct = {}
    for v in pairs(observed_versions) do
      distinct[#distinct + 1] = v
    end

    if saw_backport then
      return {
        version = (#distinct == 1) and distinct[1] or backport_candidate,
        source_kind = source_kind or "http_header",
        backport_risk = true,
        reason = "backport_risk",
      }
    end
    if saw_prerelease then
      return { reason = "prerelease_ambiguous", backport_risk = false }
    end
    if #distinct > 1 then
      return { reason = "ambiguous_php_release", backport_risk = false }
    end
    if #distinct == 1 then
      if saw_incomplete then
        return { reason = "ambiguous_php_release", backport_risk = false }
      end
      return {
        version = distinct[1],
        source_kind = source_kind,
        backport_risk = false,
        platform = detect_platform(headers),
      }
    end
    if saw_incomplete then
      return { reason = "incomplete_release", backport_risk = false }
    end
    return { reason = "php_release_not_observed", backport_risk = false }
  end

  local function inconclusive(reason, extra)
    local out = { outcome = "inconclusive", reason = reason, product = "php" }
    for k, v in pairs(extra or {}) do out[k] = v end
    return out, {}
  end

  local function evaluate(parsed_hdr)
    local ver_str = parsed_hdr.version
    local backport_risk = parsed_hdr.backport_risk == true

    local ok_p, parsed, parse_err = pcall(release.parse, ver_str, "numeric")
    if not ok_p or type(parsed) ~= "table" or (parse_err ~= nil and parse_err ~= "") then
      return inconclusive("release_parse_failed", { backport_risk = backport_risk })
    end
    if parsed.prerelease ~= nil and parsed.prerelease ~= "" then
      return inconclusive("prerelease_ambiguous", { backport_risk = backport_risk })
    end

    local canonical = ver_str
    if type(parsed.canonical) == "string" and parsed.canonical ~= "" then
      canonical = parsed.canonical
    end

    local opts = { scheme = "numeric", backport_risk = backport_risk }
    if type(parsed_hdr.platform) == "string" and parsed_hdr.platform ~= "" then
      opts.platform = parsed_hdr.platform
    end

    local ok_m, batch, match_err = pcall(release.match_rules, ver_str, PHP_RULES, opts)
    if not ok_m or type(batch) ~= "table" or (match_err ~= nil and match_err ~= "") then
      return inconclusive("release_match_failed", { observed_release = canonical, backport_risk = backport_risk })
    end

    if type(batch.release) == "table" then
      if type(batch.release.canonical) == "string" and batch.release.canonical ~= "" then
        canonical = batch.release.canonical
      end
      if batch.release.prerelease ~= nil and batch.release.prerelease ~= "" then
        return inconclusive("prerelease_ambiguous", { observed_release = canonical, backport_risk = backport_risk })
      end
    end

    local rule_results = batch.results
    if type(rule_results) ~= "table" then
      return inconclusive("release_match_invalid_result", { observed_release = canonical, backport_risk = backport_risk })
    end

    if backport_risk or (type(batch.release) == "table" and batch.release.backport_risk == true) then
      return inconclusive("backport_risk", { observed_release = canonical, backport_risk = true })
    end

    local findings = {}
    local saw_unknown = false
    local unknown_reason = nil
    for _, r in ipairs(rule_results) do
      if type(r) == "table" then
        local cve = r.id
        if r.in_range == true and (r.outcome == "matched" or r.reason == "prerequisites_unverified") then
          local meta = RULE_META[cve]
          if meta then
            local match_outcome = (type(r.outcome) == "string" and r.outcome ~= "") and r.outcome or "unknown"
            local match_reason = (type(r.reason) == "string" and r.reason ~= "") and r.reason or match_outcome
            findings[#findings + 1] = {
              id = "review-" .. string.lower(cve),
              title = meta.title,
              severity = "info",
              evidence = string.format(
                "HTTP response exposed PHP/%s within affected range for %s; extension, SAPI, platform, and vendor backport state remain unverified.",
                canonical,
                cve
              ),
              references = meta.references,
              metadata = {
                evidence_class = "affected_release",
                review = true,
                related_cve = cve,
                advisory_id = cve,
                product = "php",
                observed_release = canonical,
                match_outcome = match_outcome,
                match_reason = match_reason,
                exploitation_verified = false,
                backport_risk = false,
              },
            }
          end
        elseif r.outcome == "unknown" then
          saw_unknown = true
          if not unknown_reason and type(r.reason) == "string" and r.reason ~= "" then
            unknown_reason = r.reason
          end
        end
      end
    end

    local summary = {
      product = "php",
      observed_release = canonical,
      source_kind = parsed_hdr.source_kind,
      evaluated_rules = #PHP_RULES,
      matched_count = #findings,
      backport_risk = false,
    }
    if #findings > 0 then
      summary.outcome = "matched"
    elseif saw_unknown then
      summary.outcome = "inconclusive"
      summary.reason = unknown_reason or "unknown"
    else
      summary.outcome = "not_matched"
    end
    return summary, findings
  end

  -- Returns a bounded summary for assessment.observations and the review findings.
  local function review(resp)
    if not available() then
      return { outcome = "unavailable", reason = "release_helper_unavailable" }, {}
    end
    if resp.header_truncated("x-powered-by") or resp.header_truncated("server") then
      return inconclusive("header_truncated")
    end
    local headers = {
      ["x-powered-by"] = resp.header_values("x-powered-by"),
      server = resp.header_values("server"),
    }
    local parsed_hdr = extract_php(headers)
    if parsed_hdr.backport_risk then
      if parsed_hdr.version then
        return evaluate(parsed_hdr)
      end
      return inconclusive("backport_risk", { backport_risk = true })
    end
    if not parsed_hdr.version then
      return {
        outcome = (parsed_hdr.reason == "php_release_not_observed") and "not_matched" or "inconclusive",
        reason = parsed_hdr.reason or "incomplete_release",
        product = "php",
        backport_risk = false,
      }, {}
    end
    return evaluate(parsed_hdr)
  end

  return { available = available, review = review }
end)()

-- Adds the review to a lifecycle result without altering the lifecycle finding.
local function with_affected_release_review(result, resp)
  local summary, review_findings = PhpAffectedRelease.review(resp)
  local observations = {}
  if type(result.assessment.observations) == "table" then
    for k, v in pairs(result.assessment.observations) do observations[k] = v end
  end
  observations.affected_release_review = summary
  result.assessment.observations = observations
  if #review_findings > 0 then
    local merged = {}
    for _, finding in ipairs(result.findings or {}) do merged[#merged + 1] = finding end
    for _, finding in ipairs(review_findings) do merged[#merged + 1] = finding end
    result.findings = merged
  end
  return result
end


local function lifecycle_assessment(resp)
  local values = resp.header_values("x-powered-by")
  local version = #values == 1 and not resp.header_truncated("x-powered-by")
    and values[1]:match("^PHP/([0-9.]+)$")
  if not version or #version > 32 or not version:match("^%d+%.%d+%.%d+$") then
    return assessment("inconclusive", "The selected response lacked a single exact PHP version declaration.")
  end
  if type(release) ~= "table" or type(release.parse) ~= "function" then
    return assessment("unavailable", "The shared release parser is unavailable.")
  end
  local parsed = release.parse(version, "numeric")
  if not parsed or parsed.canonical ~= version or parsed.backport_risk
      or version:match("^0%d") or version:match("%.0%d") then
    return assessment("inconclusive", "The declared PHP version is ambiguous.")
  end

  local major, minor, patch = table.unpack(parsed.components)
  local branch = tostring(major) .. "." .. tostring(minor)
  local support = PHP_SUPPORT[branch]
  local publication = support and support.published:match("%s" .. tostring(patch) .. ":(%d+)")
  local evaluated_at = resp.observed_at
  local date = evaluated_at and evaluated_at:match("^(%d%d%d%d%-%d%d%-%d%d)T%d%d:%d%d:%d%d[.%d]*Z$")
  if not publication or not date or date:gsub("-", "") < publication then
    return assessment("inconclusive", "The release publication or trusted response time could not be established.")
  end

  local obs = {
    evidence_class = "lifecycle",
    product = "PHP runtime",
    release = version,
    branch = branch,
    release_published_date = publication:gsub("^(%d%d%d%d)(%d%d)(%d%d)$", "%1-%2-%3"),
    source_kind = "php_version_declaration_header",
    release_scope = "declared_version",
    edition = "unknown",
    packaging = "unknown",
    patch_state = "unknown",
    prerequisites_verified = false,
    support_tier = "upstream_security",
    deployment_support_state = "unknown",
    end_of_support_date = support.end_date,
    evaluated_at = evaluated_at,
    lifecycle_verified_on = CALENDAR_AS_OF,
    response_status = resp.status,
    response_scheme = resp.origin_scheme,
  }
  if date < support.end_date then
    return assessment("not_matched", "The declared PHP release is within its published upstream security support window at observation time.", obs)
  end
  if date == support.end_date or support.end_date >= CALENDAR_AS_OF then
    return assessment("inconclusive", "The upstream cutoff has no verified elapsed support day.", obs)
  end
  obs.upstream_eol = true
  local summary = "The response declares PHP " .. version .. ". The published upstream security support cutoff for this release has passed. Deployment support and patch status are unknown."
  return assessment("matched", summary, obs, {{
    id = "php-runtime-eol",
    title = "Declared PHP release is past its upstream security support cutoff",
    severity = "medium",
    evidence = summary,
    metadata = obs,
    references = { "https://www.php.net/eol.php", "https://www.php.net/supported-versions.php" },
  }})
end

local function observe(ctx)
  local resp = ctx.http_get_selected_origin(ctx.args.path)
  if not resp.ok then
    return assessment("unavailable", "The selected application resource yielded no HTTP response.")
  end
  if not resp.headers_complete or not resp.origin_scheme or resp.status < 200 or resp.status >= 300
      or resp.has_header("via") or resp.has_header("age") then
    return assessment("inconclusive", "A complete, direct successful response is required.")
  end

  if ctx.args.runtime_role == "nodejs-application" then
    return assessment("inconclusive", "The selected response cannot establish a Node.js runtime release.")
  end

  local result = lifecycle_assessment(resp)
  if ctx.args.review_affected_releases == true then
    return with_affected_release_review(result, resp)
  end
  return result
end

local MODULE_SPEC = {
  id = "http-runtime-release",
  name = "HTTP runtime release declarations and lifecycle",
  transport = "tcp",
  identity = { services = { "http", "https", "ssl/http" } },
  capabilities = { "http.get" },
  -- One request in every mode. The finding and output ceilings admit the largest
  -- affected-release review (30 records) beside one lifecycle finding.
  limits = {
    max_requests = 1, max_read_bytes = 1024, max_path_bytes = 1024,
    max_findings = 32, max_output_nodes = 512, max_output_bytes = 16384,
  },
  validate_args = function(args)
    local path = args.path
    if type(path) ~= "string" or #path > 1024 or path:sub(1, 1) ~= "/"
        or path:sub(1, 2) == "//" or path:find("[?#\\%s%c]") then
      return false, "path must select one origin-form HTTP resource"
    end
    if args.runtime_role ~= "php-application" and args.runtime_role ~= "nodejs-application" then
      return false, "runtime_role must select an application runtime role"
    end
    local review = args.review_affected_releases
    if review ~= nil and type(review) ~= "boolean" then
      return false, "review_affected_releases must be a boolean"
    end
    if review == true and args.runtime_role ~= "php-application" then
      return false, "review_affected_releases requires runtime_role php-application"
    end
    if (args.endpoint_ip == nil) ~= (args.endpoint_port == nil) then
      return false, "endpoint_ip and endpoint_port must be supplied together"
    end
    if args.endpoint_ip ~= nil and (type(args.endpoint_ip) ~= "string" or args.endpoint_ip == ""
        or math.type(args.endpoint_port) ~= "integer" or args.endpoint_port < 1 or args.endpoint_port > 65535) then
      return false, "endpoint_ip and endpoint_port must name one TCP endpoint"
    end
    return true
  end,
  -- An optional endpoint binding skips every other endpoint, and a selected
  -- review fails closed on a scanner without the shared release helper. Both
  -- decisions are made before any request.
  guard = function(target, args)
    if args.endpoint_ip ~= nil and (target.ip ~= args.endpoint_ip or target.port ~= args.endpoint_port) then
      return false, "endpoint_not_selected", "The profile binds this module to another endpoint; no request was sent."
    end
    if args.review_affected_releases == true and not PhpAffectedRelease.available() then
      return false, "release_helper_unavailable",
        "Affected-release review requires the shared release helper; no request was sent."
    end
    return true
  end,
  observe = observe,
}

return ObservationCore.compose(MODULE_SPEC)
