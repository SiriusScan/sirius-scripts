-- Observe conventional Drupal 7 asset path references in one root HTML response.
-- See the fixture README for the supported HTML and lexical URL subset.
-- scribe: {"match":{"protocols":["tcp"]}}

-- scribe-include: root-asset-references

local MODULE_SPEC = root_asset_reference_spec({
  id = "http-drupal-enum",
  name = "HTTP Drupal Asset Reference Observer",
  products = { "drupal" },
  summary = "Counted supported Drupal asset path references in the root HTML response.",
  count_keys = { "module_references", "theme_references" },
  public_doctype = '<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML+RDFa 1.0//EN" "http://www.w3.org/MarkUp/DTD/xhtml-rdfa-1.dtd">',
  accepts_script_wrapper = function(lower_text)
    local prefix, suffix = "<!--//--><![cdata[//><!--", "//--><!]]>"
    return lower_text:sub(1, #prefix) == prefix and lower_text:sub(-#suffix) == suffix
  end,
  classify_path = function(path, counts)
    if path:find("/sites/all/modules/[^/]+/[^/]+")
      or path:find("/sites/default/modules/[^/]+/[^/]+") then
      counts.module_references = counts.module_references + 1
    end
    if path:find("/sites/all/themes/[^/]+/[^/]+")
      or path:find("/sites/default/themes/[^/]+/[^/]+") then
      counts.theme_references = counts.theme_references + 1
    end
  end,
})
