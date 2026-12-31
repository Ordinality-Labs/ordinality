local blame = require("ordinality.blame")
local cli = require("ordinality.cli")
local config = require("ordinality.config")
local health = require("ordinality.health")
local highlights = require("ordinality.highlights")
local pickers = require("ordinality.pickers")
local refresh = require("ordinality.refresh")
local ui = require("ordinality.ui")

local M = {}

M.cli = cli
M.blame = blame
M.highlights = highlights
M.ui = ui
M.pickers = pickers
M.config = config
M.health = health

M.refresh_status_async = refresh.refresh_status_async
M.sync_after_mutation = refresh.sync_after_mutation
M.current_change = refresh.current_change
M.statusline = refresh.statusline

local function register_default_keymaps()
  local km = config.values.keymaps
  if not km or not km.enabled then
    return
  end
  local p = km.prefix or "<leader>o"
  vim.keymap.set("n", p .. "s", M.status_async, { desc = "Ordinality: Status" })
  vim.keymap.set("n", p .. "b", M.toggle_blame_async, { desc = "Ordinality: Toggle Blame" })
  vim.keymap.set("n", p .. "B", M.blame_hover_async, { desc = "Ordinality: Blame Hover" })
  vim.keymap.set("n", p .. "h", M.file_history_async, { desc = "Ordinality: File History" })
  vim.keymap.set("n", p .. "l", M.log_async, { desc = "Ordinality: Revision Log" })
  vim.keymap.set("n", p .. "o", M.ops_async, { desc = "Ordinality: Operations" })
  vim.keymap.set("n", p .. "w", M.save_async, { desc = "Ordinality: Save" })
  vim.keymap.set("n", p .. "d", M.describe_async, { desc = "Ordinality: Describe" })
  vim.keymap.set("n", p .. "u", function()
    M.undo_async({ interactive = true })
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
      refresh.schedule_buf_enter_refresh(ev.buf)
    end,
  })
  vim.api.nvim_create_autocmd("BufWritePost", {
    group = group,
    callback = function(ev)
      if not refresh.is_refreshable_file_buffer(ev.buf) then
        return
      end
      if blame.is_enabled(ev.buf) then
        blame.refresh_async(ev.buf)
      end
      M.refresh_status_async(ev.buf, { force = true })
    end,
  })
  vim.api.nvim_create_autocmd("BufWipeout", {
    group = group,
    callback = function(ev)
      refresh.clear_buffer_status(ev.buf)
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

function M.status_async(opts, callback)
  return ui.open_status_async(opts, function(bufnr, winid, err)
    if err and err ~= "stale" then
      vim.notify(err, vim.log.levels.ERROR)
    end
    if callback then
      callback(bufnr, winid, err)
    end
  end)
end

function M.toggle_blame(bufnr, opts)
  return blame.toggle(bufnr, opts)
end

function M.toggle_blame_async(bufnr, opts, callback)
  return blame.toggle_async(bufnr, opts, callback)
end

function M.blame_hover(bufnr, opts)
  local float_buf, winid, err = blame.hover(bufnr, opts)
  if err then
    vim.notify(err, vim.log.levels.ERROR)
    return nil, nil, err
  end
  return float_buf, winid, nil
end

function M.blame_hover_async(bufnr, opts, callback)
  return blame.hover_async(bufnr, opts, function(float_buf, winid, err)
    if err and err ~= "stale" then
      vim.notify(err, vim.log.levels.ERROR)
    end
    if callback then
      callback(float_buf, winid, err)
    end
  end)
end

function M.file_history(file_path, opts)
  local bufnr, winid, err = ui.open_file_history(file_path, opts)
  if err then
    vim.notify(err, vim.log.levels.ERROR)
    return nil, nil, err
  end
  return bufnr, winid, nil
end

function M.file_history_async(file_path, opts, callback)
  return ui.open_file_history_async(file_path, opts, function(bufnr, winid, err)
    if err and err ~= "stale" then
      vim.notify(err, vim.log.levels.ERROR)
    end
    if callback then
      callback(bufnr, winid, err)
    end
  end)
end

function M.log(opts)
  local bufnr, winid, err = ui.open_log(opts)
  if err then
    vim.notify(err, vim.log.levels.ERROR)
    return nil, nil, err
  end
  return bufnr, winid, nil
end

function M.log_async(opts, callback)
  return ui.open_log_async(opts, function(bufnr, winid, err)
    if err and err ~= "stale" then
      vim.notify(err, vim.log.levels.ERROR)
    end
    if callback then
      callback(bufnr, winid, err)
    end
  end)
end

function M.ops(opts)
  local open_opts = vim.tbl_extend("force", opts or {}, {
    on_undo = function(undo_data, undo_repo_root)
      M.sync_after_mutation(vim.tbl_extend("force", opts or {}, { repo_root = undo_repo_root or (opts and opts.repo_root) }))
      if opts and type(opts.on_undo) == "function" then
        opts.on_undo(undo_data, undo_repo_root)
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

function M.ops_async(opts, callback)
  local open_opts = vim.tbl_extend("force", opts or {}, {
    on_undo = function(undo_data, undo_repo_root)
      M.sync_after_mutation(vim.tbl_extend("force", opts or {}, { repo_root = undo_repo_root or (opts and opts.repo_root) }))
      if opts and type(opts.on_undo) == "function" then
        opts.on_undo(undo_data, undo_repo_root)
      end
    end,
  })
  return ui.open_ops_async(open_opts, function(bufnr, winid, err)
    if err and err ~= "stale" then
      vim.notify(err, vim.log.levels.ERROR)
    end
    if callback then
      callback(bufnr, winid, err)
    end
  end)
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
    M.refresh_status_async(vim.api.nvim_get_current_buf(), vim.tbl_extend("force", opts or {}, { force = true }))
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
---@param opts table|nil
---@param callback fun(data: table|nil, err: string|nil)|nil
function M.save_async(message, opts, callback)
  local run = function(msg)
    if not msg or vim.trim(msg) == "" then
      if callback then
        vim.schedule(function()
          callback(nil, "Save message cannot be empty.")
        end)
      end
      return
    end
    cli.save_async(msg, opts, function(data, err)
      if err then
        vim.notify(err, vim.log.levels.ERROR)
        if callback then
          callback(nil, err)
        end
        return
      end
      vim.notify("Ordinality: saved working copy.", vim.log.levels.INFO)
      M.refresh_status_async(vim.api.nvim_get_current_buf(), vim.tbl_extend("force", opts or {}, { force = true }))
      if callback then
        callback(data, nil)
      end
    end)
  end

  if message and message ~= "" then
    run(message)
    return
  end
  vim.ui.input({ prompt = "Ordinality save message: " }, function(input)
    if input and vim.trim(input) ~= "" then
      run(input)
    elseif callback then
      callback(nil, nil)
    end
  end)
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
    M.refresh_status_async(vim.api.nvim_get_current_buf(), vim.tbl_extend("force", opts or {}, { force = true }))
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

---@param message string|nil
---@param revision string|nil
---@param opts table|nil
---@param callback fun(data: table|nil, err: string|nil)|nil
function M.describe_async(message, revision, opts, callback)
  local run = function(msg)
    if not msg or vim.trim(msg) == "" then
      if callback then
        vim.schedule(function()
          callback(nil, "Description cannot be empty.")
        end)
      end
      return
    end
    cli.describe_async(msg, revision, opts, function(data, err)
      if err then
        vim.notify(err, vim.log.levels.ERROR)
        if callback then
          callback(nil, err)
        end
        return
      end
      vim.notify("Ordinality: updated description.", vim.log.levels.INFO)
      M.refresh_status_async(vim.api.nvim_get_current_buf(), vim.tbl_extend("force", opts or {}, { force = true }))
      if callback then
        callback(data, nil)
      end
    end)
  end

  if message and message ~= "" then
    run(message)
    return
  end
  vim.ui.input({ prompt = "Ordinality describe message: " }, function(input)
    if input and vim.trim(input) ~= "" then
      run(input)
    elseif callback then
      callback(nil, nil)
    end
  end)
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
    M.sync_after_mutation(opts)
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

---@param target string|nil
---@param switch_opts table|nil
---@param opts table|nil
---@param callback fun(data: table|nil, err: string|nil)|nil
function M.switch_async(target, switch_opts, opts, callback)
  local run = function(dest, extra_switch_opts)
    if not dest or vim.trim(dest) == "" then
      if callback then
        vim.schedule(function()
          callback(nil, "Switch target cannot be empty.")
        end)
      end
      return
    end
    local merged_switch = vim.tbl_extend("force", switch_opts or {}, extra_switch_opts or {})
    cli.switch_async(dest, merged_switch, opts, function(data, err)
      if err then
        vim.notify(err, vim.log.levels.ERROR)
        if callback then
          callback(nil, err)
        end
        return
      end
      vim.notify("Ordinality: switched to " .. dest, vim.log.levels.INFO)
      M.sync_after_mutation(opts)
      if callback then
        callback(data, nil)
      end
    end)
  end

  if target and target ~= "" then
    run(target)
    return
  end

  local picker_opts = vim.tbl_extend("force", opts or {}, {
    prompt = "Switch Ordinality Branch",
  })
  pickers.pick_branch_async(function(branch)
    if branch and branch.name then
      run(branch.name)
    end
  end, picker_opts, function(ok, pick_err)
    if not ok and pick_err == "No branches found." then
      pickers.pick_revision_async(function(rev)
        if rev and rev.revision then
          run(rev.revision, { detach = true })
        end
      end, vim.tbl_extend("force", opts or {}, { prompt = "Switch Ordinality Revision" }), function(rev_ok, rev_err)
        if not rev_ok and rev_err and rev_err ~= "stale" then
          vim.notify(rev_err, vim.log.levels.ERROR)
          if callback then
            callback(nil, rev_err)
          end
        end
      end)
    elseif not ok and pick_err and pick_err ~= "stale" then
      vim.notify(pick_err, vim.log.levels.ERROR)
      if callback then
        callback(nil, pick_err)
      end
    end
  end)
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

---@param on_select fun(rev: table)|nil
---@param opts { repo_root?: string, limit?: integer, prompt?: string, env?: table }|nil
---@param on_done fun(ok: boolean, err: string|nil)|nil
---@return integer generation
function M.pick_revision_async(on_select, opts, on_done)
  local select_cb = on_select or function(rev)
    if rev and rev.revision then
      M.switch_async(rev.revision, { detach = true }, opts)
    end
  end
  return pickers.pick_revision_async(select_cb, opts, function(ok, err)
    if not ok and err and err ~= "stale" then
      vim.notify(err, vim.log.levels.ERROR)
    end
    if on_done then
      on_done(ok, err)
    end
  end)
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
        M.sync_after_mutation(opts)
      end
    end)
  end

  local data, err = cli.undo(undo_opts, opts)
  if err then
    vim.notify(err, vim.log.levels.ERROR)
    return nil, err
  end
  vim.notify("Ordinality: undo completed.", vim.log.levels.INFO)
  M.sync_after_mutation(opts)
  return data, nil
end

---@param undo_opts table|nil
---@param opts table|nil
---@param callback fun(data: table|nil, err: string|nil, cancelled?: boolean)|nil
function M.undo_async(undo_opts, opts, callback)
  local is_interactive = undo_opts == nil
    or (
      type(undo_opts) == "table"
      and undo_opts.interactive == true
      and not (undo_opts.op and undo_opts.op ~= "")
      and not undo_opts.dry_run
    )

  if is_interactive then
    return ui.confirm_undo_async({}, opts, function(data, err, cancelled)
      if not cancelled and not err and data then
        M.sync_after_mutation(opts)
      end
      if callback then
        callback(data, err, cancelled)
      end
    end)
  end

  cli.undo_async(undo_opts, opts, function(data, err)
    if err then
      vim.notify(err, vim.log.levels.ERROR)
      if callback then
        callback(nil, err, false)
      end
      return
    end
    vim.notify("Ordinality: undo completed.", vim.log.levels.INFO)
    M.sync_after_mutation(opts)
    if callback then
      callback(data, nil, false)
    end
  end)
end

return M
