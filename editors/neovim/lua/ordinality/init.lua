local blame = require("ordinality.blame")
local cli = require("ordinality.cli")
local config = require("ordinality.config")
local highlights = require("ordinality.highlights")
local pickers = require("ordinality.pickers")
local ui = require("ordinality.ui")

local M = {}

M.cli = cli
M.blame = blame
M.highlights = highlights
M.ui = ui
M.pickers = pickers
M.config = config

local function register_default_keymaps()
  local km = config.values.keymaps
  if not km or not km.enabled then
    return
  end
  local p = km.prefix or "<leader>o"
  vim.keymap.set("n", p .. "s", M.status, { desc = "Ordinality: Status" })
  vim.keymap.set("n", p .. "b", M.toggle_blame, { desc = "Ordinality: Toggle Blame" })
  vim.keymap.set("n", p .. "h", M.file_history, { desc = "Ordinality: File History" })
  vim.keymap.set("n", p .. "l", M.log, { desc = "Ordinality: Revision Log" })
  vim.keymap.set("n", p .. "w", M.save, { desc = "Ordinality: Save" })
  vim.keymap.set("n", p .. "d", M.describe, { desc = "Ordinality: Describe" })
  vim.keymap.set("n", p .. "u", M.undo, { desc = "Ordinality: Undo" })
end

---@param opts table|nil
function M.setup(opts)
  config.setup(opts)
  highlights.setup()
  register_default_keymaps()

  local group = vim.api.nvim_create_augroup("OrdinalityNvim", { clear = true })
  vim.api.nvim_create_autocmd("ColorScheme", {
    group = group,
    callback = function()
      highlights.setup()
    end,
  })
  vim.api.nvim_create_autocmd("BufWritePost", {
    group = group,
    callback = function(ev)
      if blame.is_enabled(ev.buf) then
        blame.render(ev.buf)
      end
    end,
  })
end

function M.status(opts)
  local bufnr, winid, err = ui.open_status(opts)
  if err then
    vim.notify(err, vim.log.levels.ERROR)
    return nil, nil, err
  end
  return bufnr, winid, nil
end

function M.toggle_blame(bufnr, opts)
  return blame.toggle(bufnr, opts)
end

function M.file_history(file_path, opts)
  local bufnr, winid, err = ui.open_file_history(file_path, opts)
  if err then
    vim.notify(err, vim.log.levels.ERROR)
    return nil, nil, err
  end
  return bufnr, winid, nil
end

function M.log(opts)
  local bufnr, winid, err = ui.open_log(opts)
  if err then
    vim.notify(err, vim.log.levels.ERROR)
    return nil, nil, err
  end
  return bufnr, winid, nil
end

---@param message string|nil
---@param opts table|nil
function M.save(message, opts)
  local run = function(msg)
    if not msg or vim.trim(msg) == "" then
      return nil, "Save message cannot be empty."
    end
    local data, err = cli.save(msg, opts)
    if err then
      vim.notify(err, vim.log.levels.ERROR)
      return nil, err
    end
    vim.notify("Ordinality: saved working copy.", vim.log.levels.INFO)
    return data, nil
  end

  if message and message ~= "" then
    return run(message)
  end
  vim.ui.input({ prompt = "Ordinality save message: " }, function(input)
    if input and vim.trim(input) ~= "" then
      run(input)
    end
  end)
  return nil, nil
end

---@param message string|nil
---@param revision string|nil
---@param opts table|nil
function M.describe(message, revision, opts)
  local run = function(msg)
    if not msg or vim.trim(msg) == "" then
      return nil, "Description cannot be empty."
    end
    local data, err = cli.describe(msg, revision, opts)
    if err then
      vim.notify(err, vim.log.levels.ERROR)
      return nil, err
    end
    vim.notify("Ordinality: updated description.", vim.log.levels.INFO)
    return data, nil
  end

  if message and message ~= "" then
    return run(message)
  end
  vim.ui.input({ prompt = "Ordinality describe message: " }, function(input)
    if input and vim.trim(input) ~= "" then
      run(input)
    end
  end)
  return nil, nil
end

---@param target string|nil
---@param switch_opts table|nil
---@param opts table|nil
function M.switch(target, switch_opts, opts)
  local run = function(dest)
    if not dest or vim.trim(dest) == "" then
      return nil, "Switch target cannot be empty."
    end
    local data, err = cli.switch(dest, switch_opts, opts)
    if err then
      vim.notify(err, vim.log.levels.ERROR)
      return nil, err
    end
    vim.notify("Ordinality: switched to " .. dest, vim.log.levels.INFO)
    return data, nil
  end

  if target and target ~= "" then
    return run(target)
  end
  vim.ui.input({ prompt = "Ordinality switch target (branch or revision): " }, function(input)
    if input and vim.trim(input) ~= "" then
      run(input)
    end
  end)
  return nil, nil
end

---@param undo_opts table|nil
---@param opts table|nil
function M.undo(undo_opts, opts)
  local data, err = cli.undo(undo_opts, opts)
  if err then
    vim.notify(err, vim.log.levels.ERROR)
    return nil, err
  end
  vim.notify("Ordinality: undo completed.", vim.log.levels.INFO)
  return data, nil
end

return M
