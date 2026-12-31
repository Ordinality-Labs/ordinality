local cli = require("ordinality.cli")
local config = require("ordinality.config")

local M = {}

M.namespace = vim.api.nvim_create_namespace("ordinality_blame")
local active_buffers = {}

---@param bufnr integer|nil
function M.clear(bufnr)
  bufnr = bufnr or vim.api.nvim_get_current_buf()
  if vim.api.nvim_buf_is_valid(bufnr) then
    vim.api.nvim_buf_clear_namespace(bufnr, M.namespace, 0, -1)
  end
  active_buffers[bufnr] = nil
end

---@param bufnr integer|nil
---@return boolean
function M.is_enabled(bufnr)
  bufnr = bufnr or vim.api.nvim_get_current_buf()
  return active_buffers[bufnr] == true
end

---@param line table
---@return string
local function format_blame_line(line)
  local chg = cli.short_id(line.change_id, 8)
  local signer = line.signer or "unknown"
  if #signer > 20 then
    signer = signer:sub(1, 20)
  end
  local date_str = ""
  if type(line.timestamp) == "string" and #line.timestamp >= 10 then
    date_str = line.timestamp:sub(1, 10)
  end
  local prefix = (config.values.blame and config.values.blame.prefix) or "  "
  return string.format("%s%s · %s · %s", prefix, chg, signer, date_str)
end

---@param bufnr integer|nil
---@param opts { repo_root?: string, env?: table }|nil
---@return boolean, string|nil
function M.render(bufnr, opts)
  bufnr = bufnr or vim.api.nvim_get_current_buf()
  local buf_name = vim.api.nvim_buf_get_name(bufnr)
  if buf_name == "" then
    return false, "Current buffer is not backed by a file."
  end
  local repo_root = (opts and opts.repo_root) or cli.find_repo_root(buf_name)
  if not repo_root then
    return false, "File is not inside an Ordinality (.ord) repository."
  end
  local rel_path = cli.rel_path(repo_root, buf_name)
  if not rel_path then
    return false, "Cannot resolve repository-relative path for buffer."
  end

  local data, err = cli.blame(rel_path, { repo_root = repo_root, env = opts and opts.env })
  if err or not data then
    return false, err or "Failed to load blame data."
  end

  vim.api.nvim_buf_clear_namespace(bufnr, M.namespace, 0, -1)
  local line_count = vim.api.nvim_buf_line_count(bufnr)
  local hl = (config.values.blame and config.values.blame.highlight) or "Comment"

  for _, entry in ipairs(data.lines or {}) do
    local lnum = (entry.line_number or 0) - 1
    if lnum >= 0 and lnum < line_count then
      vim.api.nvim_buf_set_extmark(bufnr, M.namespace, lnum, 0, {
        virt_text = { { format_blame_line(entry), hl } },
        virt_text_pos = "eol",
      })
    end
  end

  active_buffers[bufnr] = true
  return true, nil
end

---@param bufnr integer|nil
---@param opts { repo_root?: string, env?: table }|nil
---@return boolean, string|nil
function M.toggle(bufnr, opts)
  bufnr = bufnr or vim.api.nvim_get_current_buf()
  if M.is_enabled(bufnr) then
    M.clear(bufnr)
    return false, nil
  end
  local ok, err = M.render(bufnr, opts)
  if not ok then
    vim.notify(err or "Ordinality blame failed", vim.log.levels.ERROR)
    return false, err
  end
  return true, nil
end

return M
