local blame = require("ordinality.blame")
local cli = require("ordinality.cli")
local config = require("ordinality.config")

local M = {}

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

M.clear_buffer_status = clear_buffer_status
M.is_refreshable_file_buffer = is_refreshable_file_buffer
M.schedule_buf_enter_refresh = schedule_buf_enter_refresh

return M
