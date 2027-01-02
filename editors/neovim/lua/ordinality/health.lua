local cli = require("ordinality.cli")
local config = require("ordinality.config")

local M = {}

local function check_module_available(mod_name)
  local ok = pcall(require, mod_name)
  return ok
end

--- `:checkhealth ordinality` entrypoint.
function M.check()
  vim.health.start("ordinality.nvim")

  -- 1. Neovim version check (0.10+ required for vim.system / vim.json).
  local ver = vim.version()
  local ver_str = string.format("%d.%d.%d", ver.major, ver.minor, ver.patch)
  if vim.fn.has("nvim-0.10") == 1 then
    vim.health.ok("Neovim version " .. ver_str .. " (>= 0.10 required)")
  else
    vim.health.error("Neovim " .. ver_str .. " is unsupported; Neovim 0.10+ is required for vim.system.")
  end

  -- 2. `ord` executable and `ord version --json` check.
  local exe = config.values.executable or "ord"
  if vim.fn.executable(exe) ~= 1 then
    vim.health.error(
      string.format("`%s` executable not found on PATH (configure via setup({ executable = ... })).", exe)
    )
  else
    vim.health.ok(string.format("Found `%s` executable.", exe))
    local ver_data, ver_err = cli.version()
    if ver_err or not ver_data then
      vim.health.warn("Failed to query `ord version --json`: " .. tostring(ver_err or "unknown error"))
    else
      local version_label = tostring(ver_data.version or "unknown")
      local commit_label = ver_data.commit and (" (" .. tostring(ver_data.commit) .. ")") or ""
      local product = tostring(ver_data.product or "Ordinality")
      vim.health.ok(string.format("%s CLI version: %s%s", product, version_label, commit_label))
    end
  end

  -- 3. Enclosing `.ord` repository detection.
  local repo_root = cli.find_repo_root()
  if repo_root then
    vim.health.ok("Detected enclosing .ord repository: " .. repo_root)
  else
    vim.health.info("Current buffer/working directory is not inside an Ordinality (.ord) repository.")
  end

  -- 4. Optional picker availability.
  local pref = config.values.picker or "auto"
  local pickers = require("ordinality.pickers")
  local has_telescope = check_module_available("telescope.pickers")
  local has_fzf = check_module_available("fzf-lua")
  local has_snacks = pickers.detect_snacks_picker() ~= nil
  if has_telescope then
    vim.health.ok("Optional picker available: telescope.nvim")
  else
    vim.health.info("Optional picker telescope.nvim not installed.")
  end
  if has_fzf then
    vim.health.ok("Optional picker available: fzf-lua")
  else
    vim.health.info("Optional picker fzf-lua not installed.")
  end
  if has_snacks then
    vim.health.ok("Optional picker available: snacks.picker")
  else
    vim.health.info("Optional picker snacks.picker not installed.")
  end
  vim.health.ok(string.format("Built-in vim.ui.select fallback available (configured picker: %s).", pref))
end

return M
