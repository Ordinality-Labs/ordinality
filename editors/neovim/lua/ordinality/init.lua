local blame = require("ordinality.blame")
local cli = require("ordinality.cli")
local config = require("ordinality.config")
local conflicts = require("ordinality.conflicts")
local health = require("ordinality.health")
local highlights = require("ordinality.highlights")
local pickers = require("ordinality.pickers")
local signs = require("ordinality.signs")
local ui = require("ordinality.ui")
local workflows = require("ordinality.workflows")

local M = {}

M.cli = cli
M.blame = blame
M.conflicts = conflicts
M.highlights = highlights
M.signs = signs
M.ui = ui
M.pickers = pickers
M.config = config
M.health = health
M.workflows = workflows

---@class OrdinalityStatusEntry
---@field repo_root string
---@field change_id string|nil
---@field short_change_id string|nil
---@field branch string|nil
---@field dirty boolean
---@field conflicts integer

---@type table<integer, string>
local buf_to_repo = {}
---@type table<string, OrdinalityStatusEntry>
local repo_status_cache = {}
---@type table<string, integer>
local repo_generations = {}
---@type table<string, { generation: integer, callbacks: function[] }>
local repo_in_flight = {}
---@type table<string, uv_timer_t>
local repo_debounce_timers = {}

---@param repo_root string
local function stop_debounce_timer(repo_root)
  local timer = repo_debounce_timers[repo_root]
  repo_debounce_timers[repo_root] = nil
  if timer and not timer:is_closing() then
    pcall(function()
      timer:stop()
      timer:close()
    end)
  end
end

---@param bufnr integer
local function clear_buffer_status(bufnr)
  local root = buf_to_repo[bufnr]
  buf_to_repo[bufnr] = nil
  if not root then
    return
  end
  for b, mapped_root in pairs(buf_to_repo) do
    if mapped_root == root and vim.api.nvim_buf_is_valid(b) then
      return
    end
  end
  stop_debounce_timer(root)
  repo_status_cache[root] = nil
  repo_in_flight[root] = nil
  repo_generations[root] = (repo_generations[root] or 0) + 1
end

---@param bufnr integer
---@return boolean
local function is_refreshable_file_buffer(bufnr)
  if not vim.api.nvim_buf_is_valid(bufnr) then
    return false
  end
  if vim.bo[bufnr].buftype ~= "" then
    return false
  end
  return vim.api.nvim_buf_get_name(bufnr) ~= ""
end

---@param val any
---@return string|nil
local function non_empty_str(val)
  if type(val) == "string" and val ~= "" then
    return val
  end
  return nil
end

--- Refresh the repository-keyed working-copy status cache asynchronously.
--- Never blocks the Neovim main thread; deduplicates in-flight requests per repository
--- and drops stale responses via a repository generation counter.
---@param bufnr integer|nil
---@param opts { repo_root?: string, env?: table, force?: boolean }|nil
---@param callback fun(entry: OrdinalityStatusEntry|nil, err: string|nil)|nil
function M.refresh_status_async(bufnr, opts, callback)
  bufnr = bufnr or vim.api.nvim_get_current_buf()
  opts = opts or {}
  if not vim.api.nvim_buf_is_valid(bufnr) then
    if callback then
      vim.schedule(function()
        callback(nil, "Buffer is no longer valid.")
      end)
    end
    return
  end

  local repo_root = opts.repo_root
  if repo_root and repo_root ~= "" then
    repo_root = vim.fs.normalize(repo_root)
  else
    if not is_refreshable_file_buffer(bufnr) then
      clear_buffer_status(bufnr)
      if callback then
        vim.schedule(function()
          callback(nil, nil)
        end)
      end
      return
    end
    local buf_name = vim.api.nvim_buf_get_name(bufnr)
    local found = cli.find_repo_root(buf_name)
    if not found then
      clear_buffer_status(bufnr)
      if callback then
        vim.schedule(function()
          callback(nil, nil)
        end)
      end
      return
    end
    repo_root = vim.fs.normalize(found)
  end

  buf_to_repo[bufnr] = repo_root

  if opts.force then
    stop_debounce_timer(repo_root)
    repo_in_flight[repo_root] = nil
  elseif repo_in_flight[repo_root] then
    if callback then
      table.insert(repo_in_flight[repo_root].callbacks, callback)
    end
    return
  end

  local gen = (repo_generations[repo_root] or 0) + 1
  repo_generations[repo_root] = gen
  local flight = { generation = gen, callbacks = {} }
  if callback then
    table.insert(flight.callbacks, callback)
  end
  repo_in_flight[repo_root] = flight

  local cli_opts = { repo_root = repo_root, env = opts.env }
  local pending = 2
  local status_data = nil
  local status_err = nil
  local branch_data = nil

  local function notify_callbacks(entry, err)
    for _, cb in ipairs(flight.callbacks) do
      cb(entry, err)
    end
  end

  local function finalize()
    pending = pending - 1
    if pending > 0 then
      return
    end
    if repo_in_flight[repo_root] == flight then
      repo_in_flight[repo_root] = nil
    end
    if repo_generations[repo_root] ~= gen then
      notify_callbacks(nil, "stale")
      return
    end
    if not status_data then
      notify_callbacks(nil, status_err)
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
    repo_status_cache[repo_root] = entry
    notify_callbacks(entry, nil)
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

---@param bufnr integer
local function schedule_buf_enter_refresh(bufnr)
  if not is_refreshable_file_buffer(bufnr) then
    return
  end
  local buf_name = vim.api.nvim_buf_get_name(bufnr)
  local found = cli.find_repo_root(buf_name)
  if not found then
    clear_buffer_status(bufnr)
    return
  end
  local repo_root = vim.fs.normalize(found)
  buf_to_repo[bufnr] = repo_root

  local debounce_ms = tonumber(config.values.status_debounce_ms)
  if debounce_ms == nil then
    debounce_ms = 100
  end
  if debounce_ms <= 0 then
    M.refresh_status_async(bufnr, { repo_root = repo_root })
    return
  end

  stop_debounce_timer(repo_root)
  local timer = vim.uv.new_timer()
  repo_debounce_timers[repo_root] = timer
  timer:start(
    debounce_ms,
    0,
    vim.schedule_wrap(function()
      if repo_debounce_timers[repo_root] == timer then
        stop_debounce_timer(repo_root)
      end
      if vim.api.nvim_buf_is_valid(bufnr) then
        M.refresh_status_async(bufnr, { repo_root = repo_root })
      end
    end)
  )
end

--- Synchronize open buffers, inline blame, and repository status cache after a
--- working-copy mutation (`switch`, `undo`, or `ops` undo).
--- Never discards unsaved edits in modified buffers.
---@param opts { repo_root?: string, env?: table }|nil
---@param callback fun(entry: OrdinalityStatusEntry|nil, err: string|nil)|nil
function M.sync_after_mutation(opts, callback)
  opts = opts or {}
  local cur_buf = vim.api.nvim_get_current_buf()
  local repo_root = opts.repo_root or buf_to_repo[cur_buf] or cli.find_repo_root()
  if not repo_root then
    if callback then
      vim.schedule(function()
        callback(nil, nil)
      end)
    end
    return
  end
  local norm_root = vim.fs.normalize(repo_root)
  stop_debounce_timer(norm_root)
  repo_status_cache[norm_root] = nil

  local target_buf = nil
  for _, b in ipairs(vim.api.nvim_list_bufs()) do
    if vim.api.nvim_buf_is_valid(b) and vim.api.nvim_buf_is_loaded(b) and vim.bo[b].buftype == "" then
      local name = vim.api.nvim_buf_get_name(b)
      if name ~= "" and cli.rel_path(norm_root, name) ~= nil then
        buf_to_repo[b] = norm_root
        if not target_buf or b == cur_buf then
          target_buf = b
        end
        if not vim.bo[b].modified and vim.uv.fs_stat(name) ~= nil then
          pcall(vim.api.nvim_cmd, {
            cmd = "checktime",
            args = { tostring(b) },
            mods = { silent = true },
          }, {})
        end
        if blame.is_enabled(b) then
          blame.refresh_async(b, { repo_root = norm_root, env = opts.env })
        end
        if signs.is_enabled() then
          signs.refresh(b, { repo_root = norm_root })
        end
        conflicts.refresh_buffer(b)
      end
    end
  end

  M.refresh_status_async(target_buf or cur_buf, {
    repo_root = norm_root,
    env = opts.env,
    force = true,
  }, callback)
end

--- Return cached working-copy metadata for `bufnr` without spawning any subprocess.
---@param bufnr integer|nil
---@return OrdinalityStatusEntry|nil
function M.current_change(bufnr)
  bufnr = bufnr or vim.api.nvim_get_current_buf()
  local root = buf_to_repo[bufnr]
  if not root then
    return nil
  end
  return repo_status_cache[root]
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
  vim.keymap.set("n", p .. "s", M.status_async, { desc = "Ordinality: Status" })
  vim.keymap.set("n", p .. "b", M.toggle_blame_async, { desc = "Ordinality: Toggle Blame" })
  vim.keymap.set("n", p .. "B", M.blame_hover_async, { desc = "Ordinality: Blame Hover" })
  vim.keymap.set("n", p .. "h", M.file_history_async, { desc = "Ordinality: File History" })
  vim.keymap.set("n", p .. "l", M.log_async, { desc = "Ordinality: Revision Log" })
  vim.keymap.set("n", p .. "e", M.evolog_async, { desc = "Ordinality: Evolution Log" })
  vim.keymap.set("n", p .. "o", M.ops_async, { desc = "Ordinality: Operations" })
  vim.keymap.set("n", p .. "w", M.save_async, { desc = "Ordinality: Save" })
  vim.keymap.set("n", p .. "d", M.describe_async, { desc = "Ordinality: Describe" })
  vim.keymap.set("n", p .. "u", function()
    M.undo_async({ interactive = true })
  end, { desc = "Ordinality: Undo" })
  vim.keymap.set("n", "]c", M.next_hunk, { desc = "Ordinality: Next Hunk" })
  vim.keymap.set("n", "[c", M.prev_hunk, { desc = "Ordinality: Previous Hunk" })
  vim.keymap.set("n", p .. "p", M.preview_hunk, { desc = "Ordinality: Preview Hunk" })
  vim.keymap.set("n", p .. "r", M.reset_hunk_async, { desc = "Ordinality: Reset Hunk" })
  vim.keymap.set("n", p .. "c", M.conflicts_async, { desc = "Ordinality: Conflicts" })
  conflicts.register_keymaps(p, {
    next = M.next_conflict,
    prev = M.prev_conflict,
    pick = M.conflict_pick_async,
  })
  vim.keymap.set("n", p .. "z", M.stash_async, { desc = "Ordinality: Stash" })
  vim.keymap.set("n", p .. "a", M.agents_async, { desc = "Ordinality: Agent Runs" })
end

---@param opts table|nil
function M.setup(opts)
  config.setup(opts)
  highlights.setup()
  register_default_keymaps()

  local on_mutated = function(mutated_repo_root)
    M.sync_after_mutation({ repo_root = mutated_repo_root })
  end
  signs.set_on_mutated(on_mutated)
  conflicts.set_on_mutated(on_mutated)
  workflows.set_on_mutated(on_mutated)

  local group = vim.api.nvim_create_augroup("OrdinalityNvim", { clear = true })
  vim.api.nvim_create_autocmd("ColorScheme", {
    group = group,
    callback = function()
      highlights.setup()
      conflicts.refresh_all_buffers()
    end,
  })
  vim.api.nvim_create_autocmd("BufEnter", {
    group = group,
    callback = function(ev)
      schedule_buf_enter_refresh(ev.buf)
      if signs.is_enabled() then
        signs.schedule_refresh(ev.buf)
      end
      conflicts.refresh_buffer(ev.buf)
    end,
  })
  vim.api.nvim_create_autocmd("BufWritePost", {
    group = group,
    callback = function(ev)
      if not is_refreshable_file_buffer(ev.buf) then
        return
      end
      if blame.is_enabled(ev.buf) then
        blame.refresh_async(ev.buf)
      end
      if signs.is_enabled() then
        signs.refresh(ev.buf)
      end
      conflicts.refresh_buffer(ev.buf)
      M.refresh_status_async(ev.buf, { force = true })
    end,
  })
  vim.api.nvim_create_autocmd({ "TextChanged", "TextChangedI" }, {
    group = group,
    callback = function(ev)
      if signs.is_enabled() and is_refreshable_file_buffer(ev.buf) then
        signs.schedule_refresh(ev.buf)
      end
      conflicts.schedule_refresh(ev.buf)
    end,
  })
  vim.api.nvim_create_autocmd("BufWipeout", {
    group = group,
    callback = function(ev)
      clear_buffer_status(ev.buf)
      blame.clear(ev.buf)
      signs.on_buf_wipeout(ev.buf)
      conflicts.on_buf_wipeout(ev.buf)
    end,
  })
end

---@param opts table|nil
---@return table
local function with_mutation_sync(opts)
  local base_opts = opts or {}
  local user_on_mutation = base_opts.on_mutation
  return vim.tbl_extend("force", base_opts, {
    on_mutation = function(mutated_repo_root)
      M.sync_after_mutation({
        repo_root = mutated_repo_root or base_opts.repo_root,
        env = base_opts.env,
      })
      if type(user_on_mutation) == "function" then
        user_on_mutation(mutated_repo_root)
      end
    end,
  })
end

function M.status(opts)
  local bufnr, winid, err = ui.open_status(with_mutation_sync(opts))
  if err then
    vim.notify(err, vim.log.levels.ERROR)
    return nil, nil, err
  end
  return bufnr, winid, nil
end

function M.status_async(opts, callback)
  return ui.open_status_async(with_mutation_sync(opts), function(bufnr, winid, err)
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
  local bufnr, winid, err = ui.open_log(with_mutation_sync(opts))
  if err then
    vim.notify(err, vim.log.levels.ERROR)
    return nil, nil, err
  end
  return bufnr, winid, nil
end

function M.log_async(opts, callback)
  return ui.open_log_async(with_mutation_sync(opts), function(bufnr, winid, err)
    if err and err ~= "stale" then
      vim.notify(err, vim.log.levels.ERROR)
    end
    if callback then
      callback(bufnr, winid, err)
    end
  end)
end

local function normalize_evolog_args(revision, opts)
  if type(revision) == "table" then
    local merged = vim.tbl_extend("force", {}, opts or {})
    if revision.limit ~= nil and merged.limit == nil then
      merged.limit = revision.limit
    end
    return revision.revision, merged
  end
  return revision, opts
end

function M.evolog(revision, opts)
  local target_rev, merged_opts = normalize_evolog_args(revision, opts)
  local bufnr, winid, err = ui.open_evolog(target_rev, merged_opts)
  if err then
    vim.notify(err, vim.log.levels.ERROR)
    return nil, nil, err
  end
  return bufnr, winid, nil
end

function M.evolog_async(revision, opts, callback)
  local target_rev, merged_opts = normalize_evolog_args(revision, opts)
  return ui.open_evolog_async(target_rev, merged_opts, function(bufnr, winid, err)
    if err and err ~= "stale" then
      vim.notify(err, vim.log.levels.ERROR)
    end
    if callback then
      callback(bufnr, winid, err)
    end
  end)
end

function M.ops(opts)
  local bufnr, winid, err = ui.open_ops(with_mutation_sync(opts))
  if err then
    vim.notify(err, vim.log.levels.ERROR)
    return nil, nil, err
  end
  return bufnr, winid, nil
end

function M.ops_async(opts, callback)
  return ui.open_ops_async(with_mutation_sync(opts), function(bufnr, winid, err)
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

-- Gutter diff signs & hunks
function M.toggle_signs(enable, bufnr) return signs.toggle(enable, bufnr) end
function M.refresh_signs(bufnr, opts, callback) return signs.refresh(bufnr, opts, callback) end
function M.next_hunk(bufnr) return signs.next_hunk(bufnr) end
function M.prev_hunk(bufnr) return signs.prev_hunk(bufnr) end
function M.preview_hunk(bufnr) return signs.preview_hunk(bufnr) end
function M.reset_hunk_async(bufnr, opts, callback) return signs.reset_hunk_async(bufnr, opts, callback) end
function M.reset_file_async(bufnr, opts, callback) return signs.reset_file_async(bufnr, opts, callback) end

-- Conflict resolution
function M.conflicts_async(query, opts, callback) return conflicts.open_conflicts_async(query, opts, callback) end
function M.resolve_take_async(take_opts, opts, callback) return conflicts.take_async(take_opts, opts, callback) end
function M.resolve_mark_resolved_async(mark_opts, opts, callback) return conflicts.mark_resolved_async(mark_opts, opts, callback) end
function M.refresh_conflicts(bufnr) return conflicts.refresh_buffer(bufnr) end
function M.next_conflict(bufnr) return conflicts.next_conflict(bufnr) end
function M.prev_conflict(bufnr) return conflicts.prev_conflict(bufnr) end
function M.conflict_take_async(side, opts, callback) return conflicts.take_hunk_async(side, opts, callback) end
function M.conflict_pick_async(opts, callback) return conflicts.pick_hunk_async(opts, callback) end

-- Daily workflows (restore, rebase, squash, abandon, stash, redo, branches, agents)
function M.restore_async(restore_opts, opts, callback)
  return workflows.restore_async(restore_opts, opts, callback)
end

function M.rebase_async(rebase_opts, opts, callback)
  return workflows.rebase_async(rebase_opts, opts, callback)
end

function M.squash_async(squash_opts, opts, callback)
  return workflows.squash_async(squash_opts, opts, callback)
end

function M.abandon_async(abandon_opts, opts, callback)
  return workflows.abandon_async(abandon_opts, opts, callback)
end

function M.redo_async(opts, callback)
  return workflows.redo_async(opts, callback)
end

function M.stash_async(opts, callback)
  return workflows.open_stash_async(opts, callback)
end

function M.stash_push_async(push_opts, opts, callback)
  return workflows.stash_push_async(push_opts, opts, callback)
end

function M.stash_pop_async(select_opts, opts, callback)
  return workflows.stash_pop_async(select_opts, opts, callback)
end

function M.stash_apply_async(select_opts, opts, callback)
  return workflows.stash_apply_async(select_opts, opts, callback)
end

function M.stash_drop_async(select_opts, opts, callback)
  return workflows.stash_drop_async(select_opts, opts, callback)
end

function M.branch_create_async(name, create_opts, opts, callback)
  return workflows.branch_create_async(name, create_opts, opts, callback)
end

function M.branch_delete_async(name, opts, callback)
  return workflows.branch_delete_async(name, opts, callback)
end

function M.agents_async(opts, callback)
  return workflows.open_agents_async(opts, callback)
end

function M.agent_rollback_async(run_id, opts, callback)
  return workflows.agent_rollback_async(run_id, opts, callback)
end

return M
