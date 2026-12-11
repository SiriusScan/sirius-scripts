-- Observe conventional WordPress asset path references in one root HTML response.
-- The recognizer covers ordinary, balanced HTML markup and lexical URL paths.
-- See the fixture README for the supported subset and inconclusive cases.
-- scribe: {"match":{"protocols":["tcp"]}}

-- scribe-include: root-asset-references

local MODULE_SPEC = root_asset_reference_spec({
  id = "http-wordpress-enum",
  name = "HTTP WordPress Asset Reference Observer",
  products = {},
  summary = "Counted supported WordPress asset path references in the root HTML response.",
  count_keys = { "plugin_references", "theme_references" },
  classify_path = function(path, counts)
    if path:find("/wp%-content/plugins/[^/]+/[^/]+") then
      counts.plugin_references = counts.plugin_references + 1
    end
    if path:find("/wp%-content/themes/[^/]+/[^/]+") then
      counts.theme_references = counts.theme_references + 1
    end
  end,
})
