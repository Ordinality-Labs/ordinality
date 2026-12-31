local blame = require("ordinality.blame")
local cli = require("ordinality.cli")
local config = require("ordinality.config")
local health = require("ordinality.health")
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
M.health = health

---@class OrdinalityStatusEntry
---@field repo_root string
---@field change_id string|nil
---@field short_change_id string|nil
---@field branch string|nil
---@field dirty boolean
---@field conflicts integer

---@type table<integer, OrdinalityStatusEntry>
local status_cache = {}
---@type table<integer, integer>
local status_generations = {}

---@param bufnr integer
local function clear_status_cache(bufnr)
  status_cache[bufnr] = nil
  status_generations[bufnr] = (status_generations[bufnr] or 0) + 1
end

---@param val any
---@return string|nil
local function non_empty_str(val)
  if type(val) == "string" and val ~= "" then
    return val
  end
  return nil
end

--- Refresh the per-buffer working-copy status cache asynchronously.
--- Never blocks the Neovim main thread; drops stale responses via generation counter.
---@param bufnr integer|nil
---@param opts { repo_root?: string, env?: table }|nil
---@param callback fun(entry: OrdinalityStatusEntry|nil, err: string|nil)|nil
function M.refresh_status_async(bufnr, opts, callback)
  bufnr = bufnr or vim.api.nvim_get_current_buf()
  if not vim.api.nvim_buf_is_valid(bufnr) then
    if callback then
      vim.schedule(function()
        callback(nil, "Buffer is no longer valid.")
      end)
    end
    return
  end

  local buf_name = vim.api.nvim_buf_get_name(bufnr)
  local start_path = (buf_name ~= "" and buf_name) or vim.fn.getcwd()
  local repo_root = (opts and opts.repo_root) or cli.find_repo_root(start_path)
  if not repo_root then
    clear_status_cache(bufnr)
    if callback then
      vim.schedule(function()
        callback(nil, nil)
      end)
    end
    return
  end

  local gen = (status_generations[bufnr] or 0) + 1
  status_generations[bufnr] = gen
  local cli_opts = { repo_root = repo_root, env = opts and opts.env }

  local pending = 2
  local status_data = nil
  local status_err = nil
  local branch_data = nil

  local function finalize()
    pending = pending - 1
    if pending > 0 then
      return
    end
    if not vim.api.nvim_buf_is_valid(bufnr) or status_generations[bufnr] ~= gen then
      if callback then
        callback(nil, "stale")
      end
      return
    end
    if not status_data then
      if callback then
        callback(nil, status_err)
      end
      return
    end

    local change_id = non_empty_str(status_data.working_copy)
    local short_change_id = non_empty_str(status_data.working_copy_prefix)
      or (change_id and cli.short_id(change_id, 8))
      or nil

    local branch = nil
    if type(branch_data) == "table" and type(branch_data.head) == "table" then
      branch = non_empty_str(branch_data.head.branch)
    end
    if not branch and type(status_data.git) == "table" and type(status_data.git.head) == "table" then
      branch = non_empty_str(status_data.git.head.branch)
    end

    local changes = type(status_data.changes) == "table" and status_data.changes or {}
    local conflicts = type(status_data.conflicts) == "table" and status_data.conflicts or {}

    local entry = {
      repo_root = repo_root,
      change_id = change_id,
      short_change_id = short_change_id,
      branch = branch,
      dirty = #changes > 0,
      conflicts = #conflicts,
    }
    status_cache[bufnr] = entry
    if callback then
      callback(entry, nil)
    end
  end

  cli.status_async(cli_opts, function(data, err)
    status_data = data
    status_err = err
    finalize()
  end)

  cli.branch_list_async(cli_opts, function(data)
    branch_data = data
    finalize()
  end)
end

--- Return cached working-copy metadata for `bufnr` without spawning any subprocess.
---@param bufnr integer|nil
---@return OrdinalityStatusEntry|nil
function M.current_change(bufnr)
  bufnr = bufnr or vim.api.nvim_get_current_buf()
  return status_cache[bufnr]
end

--- Return formatted cached statusline text for `bufnr` without spawning any subprocess.
---@param bufnr integer|nil
---@return string
function M.statusline(bufnr)
  local entry = M.current_change(bufnr)
  if not entry then
    return ""
  end
  local label
  if entry.branch and entry.short_change_id then
    label = string.format("%s (%s)", entry.branch, entry.short_change_id)
  elseif entry.branch then
    label = entry.branch
  elseif entry.short_change_id then
    label = entry.short_change_id
  else
    return ""
  end
  local suffix = ""
  if entry.dirty then
    suffix = suffix .. "*"
  end
  if entry.conflicts and entry.conflicts > 0 then
    suffix = suffix .. "!"
  end
  return "ord:" .. label .. suffix
end

local function register_default_keymaps()
  local km = config.values.keymaps
  if not km or not km.enabled then
    return
  end
  local p = km.prefix or "<leader>o"
  vim.keymap.set("n", p .. "s", M.status, { desc = "Ordinality: Status" })
  vim.keymap.set("n", p .. "b", M.toggle_blame, { desc = "Ordinality: Toggle Blame" })
  vim.keymap.set("n", p .. "B", M.blame_hover, { desc = "Ordinality: Blame Hover" })
  vim.keymap.set("n", p .. "h", M.file_history, { desc = "Ordinality: File History" })
  vim.keymap.set("n", p .. "l", M.log, { desc = "Ordinality: Revision Log" })
  vim.keymap.set("n", p .. "o", M.ops, { desc = "Ordinality: Operations" })
  vim.keymap.set("n", p .. "w", M.save, { desc = "Ordinality: Save" })
  vim.keymap.set("n", p .. "d", M.describe, { desc = "Ordinality: Describe" })
  vim.keymap.set("n", p .. "u", function()
    M.undo({ interactive = true })
  end, { desc = "Ordinality: Undo" })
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
  vim.api.nvim_create_autocmd("BufEnter", {
    group = group,
    callback = function(ev)
      M.refresh_status_async(ev.buf)
    end,
  })
  vim.api.nvim_create_autocmd("BufWritePost", {
    group = group,
    callback = function(ev)
      if blame.is_enabled(ev.buf) then
        blame.refresh_async(ev.buf)
      end
      M.refresh_status_async(ev.buf)
    end,
  })
  vim.api.nvim_create_autocmd("BufWipeout", {
    group = group,
    callback = function(ev)
      clear_status_cache(ev.buf)
      blame.clear(ev.buf)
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

function M.blame_hover(bufnr, opts)
  local float_buf, winid, err = blame.hover(bufnr, opts)
  if err then
    vim.notify(err, vim.log.levels.ERROR)
    return nil, nil, err
  end
  return float_buf, winid, nil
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

function M.ops(opts)
  local open_opts = vim.tbl_extend("force", opts or {}, {
    on_undo = function(undo_data)
      M.refresh_status_async(vim.api.nvim_get_current_buf(), opts)
      if opts and type(opts.on_undo) == "function" then
        opts.on_undo(undo_data)
      end
    end,
  })
  local bufnr, winid, err = ui.open_ops(open_opts)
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
    M.refresh_status_async(vim.api.nvim_get_current_buf(), opts)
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
    M.refresh_status_async(vim.api.nvim_get_current_buf(), opts)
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
  local run = function(dest, extra_switch_opts)
    if not dest or vim.trim(dest) == "" then
      return nil, "Switch target cannot be empty."
    end
    local merged_switch = vim.tbl_extend("force", switch_opts or {}, extra_switch_opts or {})
    local data, err = cli.switch(dest, merged_switch, opts)
    if err then
      vim.notify(err, vim.log.levels.ERROR)
      return nil, err
    end
    vim.notify("Ordinality: switched to " .. dest, vim.log.levels.INFO)
    M.refresh_status_async(vim.api.nvim_get_current_buf(), opts)
    return data, nil
  end

  if target and target ~= "" then
    return run(target)
  end

  local picker_opts = vim.tbl_extend("force", opts or {}, {
    prompt = "Switch Ordinality Branch",
  })
  local ok, pick_err = pickers.pick_branch(function(branch)
    if branch and branch.name then
      run(branch.name)
    end
  end, picker_opts)

  if not ok and pick_err == "No branches found." then
    local rev_ok, rev_err = pickers.pick_revision(function(rev)
      if rev and rev.revision then
        run(rev.revision, { detach = true })
      end
    end, vim.tbl_extend("force", opts or {}, { prompt = "Switch Ordinality Revision" }))
    if not rev_ok and rev_err then
      vim.notify(rev_err, vim.log.levels.ERROR)
      return nil, rev_err
    end
  elseif not ok and pick_err then
    vim.notify(pick_err, vim.log.levels.ERROR)
    return nil, pick_err
  end
  return nil, nil
end

---@param on_select fun(rev: table)|nil
---@param opts { repo_root?: string, limit?: integer, prompt?: string, env?: table }|nil
---@return boolean, string|nil
function M.pick_revision(on_select, opts)
  local callback = on_select or function(rev)
    if rev and rev.revision then
      M.switch(rev.revision, { detach = true }, opts)
    end
  end
  local ok, err = pickers.pick_revision(callback, opts)
  if not ok and err then
    vim.notify(err, vim.log.levels.ERROR)
    return false, err
  end
  return ok, err
end

---@param undo_opts table|nil
---@param opts table|nil
function M.undo(undo_opts, opts)
  local is_interactive = undo_opts == nil
    or (
      type(undo_opts) == "table"
      and undo_opts.interactive == true
      and not (undo_opts.op and undo_opts.op ~= "")
      and not undo_opts.dry_run
    )

  if is_interactive then
    return ui.confirm_undo({}, opts, function(data, err, cancelled)
      if not cancelled and not err and data then
        M.refresh_status_async(vim.api.nvim_get_current_buf(), opts)
      end
    end)
  end

  local data, err = cli.undo(undo_opts, opts)
  if err then
    vim.notify(err, vim.log.levels.ERROR)
    return nil, err
  end
  vim.notify("Ordinality: undo completed.", vim.log.levels.INFO)
  M.refresh_status_async(vim.api.nvim_get_current_buf(), opts)
  return data, nil
end

return M
