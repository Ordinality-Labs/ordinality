local cli = require("ordinality.cli")
local highlights = require("ordinality.highlights")
local ui = require("ordinality.ui")

local M = {}

M.namespace = vim.api.nvim_create_namespace("ordinality_workflows")

highlights.setup()

---@type fun(repo_root: string|nil)|nil
local on_mutated_cb = nil

---@param fn fun(repo_root: string|nil)|nil
function M.set_on_mutated(fn)
  on_mutated_cb = fn
end

---@param text string
local function yank_text(text)
  vim.fn.setreg('"', text)
  pcall(vim.fn.setreg, "+", text)
  vim.notify("Yanked: " .. text, vim.log.levels.INFO)
end

---@param action_label string
---@param data table|nil
---@return string
function M.summarize_dry_run(action_label, data)
  if type(data) ~= "table" then
    return action_label
  end
  local parts = {}
  if data.noop then
    table.insert(parts, "no-op")
  end
  if type(data.run_id) == "string" and data.run_id ~= "" then
    table.insert(parts, "run " .. data.run_id)
  end
  if type(data.op_id) == "string" and data.op_id ~= "" then
    table.insert(parts, "op " .. cli.short_id(data.op_id))
  end
  if type(data.abandoned_count) == "number" then
    table.insert(parts, string.format("%d abandoned", data.abandoned_count))
  end
  if type(data.replayed_descendants) == "number" and data.replayed_descendants > 0 then
    table.insert(parts, string.format("%d replayed", data.replayed_descendants))
  end
  if type(data.rebased_count) == "number" then
    table.insert(parts, string.format("%d rebased", data.rebased_count))
  end
  if type(data.plans) == "table" and #data.plans > 0 then
    table.insert(parts, string.format("%d file(s) affected", #data.plans))
  end
  if type(data.restored_paths) == "table" and #data.restored_paths > 0 then
    table.insert(parts, string.format("%d path(s)", #data.restored_paths))
  elseif type(data.paths) == "table" and #data.paths > 0 then
    table.insert(parts, string.format("%d path(s)", #data.paths))
  end
  if type(data.conflicts) == "table" and #data.conflicts > 0 then
    table.insert(parts, string.format("%d conflict(s)", #data.conflicts))
  end
  if type(data.label) == "string" and data.label ~= "" then
    table.insert(parts, data.label)
  end
  if #parts == 0 then
    return action_label
  end
  return action_label .. " (" .. table.concat(parts, ", ") .. ")"
end

---@param action_label string
---@param dry_run_fn fun(cb: fun(data: table|nil, err: string|nil))
---@param execute_fn fun(cb: fun(data: table|nil, err: string|nil))
---@param opts { repo_root?: string, confirm?: boolean }|nil
---@param callback fun(data: table|nil, err: string|nil, meta?: table)|nil
function M.confirm_dry_run_async(action_label, dry_run_fn, execute_fn, opts, callback)
  opts = opts or {}
  local repo_root = opts.repo_root or cli.find_repo_root()
  if not repo_root then
    local err = "Not inside an Ordinality (.ord) repository."
    vim.notify("Ordinality: " .. err, vim.log.levels.WARN)
    if callback then
      callback(nil, err, { cancelled = false })
    end
    return
  end

  local function run_mutation(preview)
    execute_fn(function(data, err)
      if err then
        vim.notify("Ordinality " .. action_label .. " failed: " .. err, vim.log.levels.ERROR)
        if callback then
          callback(nil, err, { cancelled = false, preview = preview })
        end
        return
      end
      if on_mutated_cb then
        on_mutated_cb(repo_root)
      end
      vim.notify("Ordinality: " .. action_label .. " completed", vim.log.levels.INFO)
      if callback then
        callback(data, nil, { cancelled = false, preview = preview })
      end
    end)
  end

  if opts.confirm == false then
    run_mutation(nil)
    return
  end

  dry_run_fn(function(preview, preview_err)
    if preview_err then
      vim.notify("Ordinality " .. action_label .. " preview failed: " .. preview_err, vim.log.levels.ERROR)
      if callback then
        callback(nil, preview_err, { cancelled = false })
      end
      return
    end
    local summary = M.summarize_dry_run(action_label, preview)
    vim.ui.select({
      { id = "confirm", label = "Confirm: " .. summary },
      { id = "cancel", label = "Cancel" },
    }, {
      prompt = "Ordinality " .. action_label .. " Preview (dry-run)",
      format_item = function(item)
        return item.label
      end,
    }, function(choice)
      if not choice or choice.id ~= "confirm" then
        vim.notify("Ordinality: " .. action_label .. " cancelled", vim.log.levels.INFO)
        if callback then
          callback(nil, nil, { cancelled = true, preview = preview })
        end
        return
      end
      run_mutation(preview)
    end)
  end)
end

---@param title string
---@param filetype string
---@return integer buf, integer win, integer width
local function open_float_browser(title, filetype)
  local buf = vim.api.nvim_create_buf(false, true)
  vim.bo[buf].buftype = "nofile"
  vim.bo[buf].bufhidden = "wipe"
  vim.bo[buf].swapfile = false
  vim.bo[buf].filetype = filetype

  local columns = vim.o.columns
  local total_lines = vim.o.lines
  local width = math.max(54, math.floor(columns * 0.8))
  local height = math.max(10, math.floor(total_lines * 0.65))
  local win = vim.api.nvim_open_win(buf, true, {
    relative = "editor",
    width = width,
    height = height,
    row = math.max(1, math.floor((total_lines - height) / 2)),
    col = math.max(1, math.floor((columns - width) / 2)),
    style = "minimal",
    border = "rounded",
    title = " " .. title .. " ",
    title_pos = "center",
  })
  vim.wo[win].cursorline = true
  vim.wo[win].wrap = false
  return buf, win, width
end

---@param buf integer
---@param lines string[]
---@param marks table[]
local function set_float_lines(buf, lines, marks)
  if not vim.api.nvim_buf_is_valid(buf) then
    return
  end
  vim.bo[buf].modifiable = true
  vim.api.nvim_buf_set_lines(buf, 0, -1, false, lines)
  vim.bo[buf].modifiable = false
  vim.api.nvim_buf_clear_namespace(buf, M.namespace, 0, -1)
  for _, m in ipairs(marks or {}) do
    local row = m[1]
    local text = lines[row + 1] or ""
    if #text > 0 then
      vim.api.nvim_buf_set_extmark(buf, M.namespace, row, 0, {
        end_row = row,
        end_col = #text,
        hl_group = m[2],
      })
    end
  end
end

---@param query { revision?: string }|nil
---@param opts { repo_root?: string }|nil
---@param callback fun(buf: integer|nil, win: integer|nil, err: string|nil)|nil
function M.open_evolog_async(query, opts, callback)
  query = query or {}
  opts = opts or {}
  local repo_root = opts.repo_root or cli.find_repo_root()
  if not repo_root then
    local err = "Not inside an Ordinality (.ord) repository."
    vim.notify("Ordinality: " .. err, vim.log.levels.WARN)
    if callback then
      callback(nil, nil, err)
    end
    return
  end

  local buf, win, width = open_float_browser("Ordinality Evolog", "ordinality-evolog")
  local line_to_entry = {}

  local function render(data, err)
    line_to_entry = {}
    local lines = {}
    local marks = {}
    if err then
      table.insert(lines, "Error loading evolog: " .. err)
      table.insert(marks, { 0, "OrdinalityDeleted" })
    else
      local entries = (type(data) == "table" and data.entries) or {}
      local rev = (type(data) == "table" and data.revision) or (query.revision or "@")
      table.insert(
        lines,
        string.format("Evolog for %s (%d) — <CR> show revision, y yank rev, r refresh, q close", tostring(rev), #entries)
      )
      table.insert(marks, { 0, "OrdinalityHeader" })
      table.insert(lines, string.rep("─", math.min(width - 2, 76)))
      table.insert(marks, { 1, "OrdinalityMuted" })
      if #entries == 0 then
        table.insert(lines, "  No evolution entries.")
        table.insert(marks, { 2, "OrdinalityMuted" })
      else
        for _, e in ipairs(entries) do
          local marker = e.is_working_copy and "@" or "o"
          local rev_short = cli.short_id(e.revision, 8)
          local op_part = (e.op_type and e.op_type ~= "") and ("[" .. e.op_type .. "] ") or ""
          local desc = (e.description and e.description ~= "") and e.description or "(no description)"
          local first_line = vim.split(desc, "\n", { plain = true })[1] or desc
          local line = string.format("  %s %s  %s%s", marker, rev_short, op_part, first_line)
          table.insert(lines, line)
          line_to_entry[#lines] = e
          table.insert(marks, { #lines - 1, e.is_working_copy and "OrdinalityCurrent" or "OrdinalityRevision" })
        end
      end
    end
    set_float_lines(buf, lines, marks)
  end

  local function refresh(cb)
    cli.evolog_async(query, { repo_root = repo_root }, function(data, err)
      render(data, err)
      if cb then
        cb(data, err)
      end
    end)
  end

  local function close_win()
    if vim.api.nvim_win_is_valid(win) then
      pcall(vim.api.nvim_win_close, win, true)
    end
  end

  local map_opts = { buffer = buf, silent = true, nowait = true }
  vim.keymap.set("n", "q", close_win, map_opts)
  vim.keymap.set("n", "<Esc>", close_win, map_opts)
  vim.keymap.set("n", "r", function()
    refresh()
  end, map_opts)
  vim.keymap.set("n", "y", function()
    local e = line_to_entry[vim.api.nvim_win_get_cursor(win)[1]]
    if e and e.revision then
      yank_text(e.revision)
    end
  end, map_opts)
  vim.keymap.set("n", "<CR>", function()
    local e = line_to_entry[vim.api.nvim_win_get_cursor(win)[1]]
    if e and e.revision then
      ui.open_show_async(e.revision, { repo_root = repo_root })
    end
  end, map_opts)

  refresh(function(_, err)
    if callback then
      callback(buf, win, err)
    end
  end)
  return buf, win
end

---@param restore_opts { from?: string, paths?: string[], hunk?: string }|nil
---@param opts { repo_root?: string, confirm?: boolean }|nil
---@param callback fun(data: table|nil, err: string|nil, meta?: table)|nil
function M.restore_async(restore_opts, opts, callback)
  restore_opts = restore_opts or {}
  opts = opts or {}
  local repo_root = opts.repo_root or cli.find_repo_root()
  local dry_req = vim.tbl_extend("force", restore_opts, { dry_run = true })
  M.confirm_dry_run_async(
    "restore",
    function(cb)
      cli.restore_async(dry_req, { repo_root = repo_root }, cb)
    end,
    function(cb)
      cli.restore_async(restore_opts, { repo_root = repo_root }, cb)
    end,
    vim.tbl_extend("force", opts, { repo_root = repo_root }),
    callback
  )
end

---@param rebase_opts { source?: string, branch?: string, revision?: string, destination: string|string[] }
---@param opts { repo_root?: string, confirm?: boolean }|nil
---@param callback fun(data: table|nil, err: string|nil, meta?: table)|nil
function M.rebase_async(rebase_opts, opts, callback)
  rebase_opts = rebase_opts or {}
  opts = opts or {}
  local repo_root = opts.repo_root or cli.find_repo_root()
  local dry_req = vim.tbl_extend("force", rebase_opts, { dry_run = true })
  M.confirm_dry_run_async(
    "rebase",
    function(cb)
      cli.rebase_async(dry_req, { repo_root = repo_root }, cb)
    end,
    function(cb)
      cli.rebase_async(rebase_opts, { repo_root = repo_root }, cb)
    end,
    vim.tbl_extend("force", opts, { repo_root = repo_root }),
    callback
  )
end

---@param squash_opts { from?: string, into?: string, revision?: string, message?: string }|nil
---@param opts { repo_root?: string, confirm?: boolean }|nil
---@param callback fun(data: table|nil, err: string|nil, meta?: table)|nil
function M.squash_async(squash_opts, opts, callback)
  squash_opts = squash_opts or {}
  opts = opts or {}
  local repo_root = opts.repo_root or cli.find_repo_root()
  local dry_req = vim.tbl_extend("force", squash_opts, { dry_run = true })
  M.confirm_dry_run_async(
    "squash",
    function(cb)
      cli.squash_async(dry_req, { repo_root = repo_root }, cb)
    end,
    function(cb)
      cli.squash_async(squash_opts, { repo_root = repo_root }, cb)
    end,
    vim.tbl_extend("force", opts, { repo_root = repo_root }),
    callback
  )
end

---@param abandon_opts { revisions?: string[] }|nil
---@param opts { repo_root?: string, confirm?: boolean }|nil
---@param callback fun(data: table|nil, err: string|nil, meta?: table)|nil
function M.abandon_async(abandon_opts, opts, callback)
  abandon_opts = abandon_opts or {}
  opts = opts or {}
  local repo_root = opts.repo_root or cli.find_repo_root()
  local dry_req = vim.tbl_extend("force", abandon_opts, { dry_run = true })
  M.confirm_dry_run_async(
    "abandon",
    function(cb)
      cli.abandon_async(dry_req, { repo_root = repo_root }, cb)
    end,
    function(cb)
      cli.abandon_async(abandon_opts, { repo_root = repo_root }, cb)
    end,
    vim.tbl_extend("force", opts, { repo_root = repo_root }),
    callback
  )
end

---@param opts { repo_root?: string, confirm?: boolean }|nil
---@param callback fun(data: table|nil, err: string|nil, meta?: table)|nil
function M.redo_async(opts, callback)
  opts = opts or {}
  local repo_root = opts.repo_root or cli.find_repo_root()
  M.confirm_dry_run_async(
    "redo",
    function(cb)
      cli.redo_async({ dry_run = true }, { repo_root = repo_root }, cb)
    end,
    function(cb)
      cli.redo_async({}, { repo_root = repo_root }, cb)
    end,
    vim.tbl_extend("force", opts, { repo_root = repo_root }),
    callback
  )
end

---@param run_id string
---@param opts { repo_root?: string, confirm?: boolean }|nil
---@param callback fun(data: table|nil, err: string|nil, meta?: table)|nil
function M.agent_rollback_async(run_id, opts, callback)
  opts = opts or {}
  local repo_root = opts.repo_root or cli.find_repo_root()
  M.confirm_dry_run_async(
    "undo --run " .. tostring(run_id),
    function(cb)
      cli.undo_run_async(run_id, { dry_run = true }, { repo_root = repo_root }, cb)
    end,
    function(cb)
      cli.undo_run_async(run_id, { yes = true }, { repo_root = repo_root }, cb)
    end,
    vim.tbl_extend("force", opts, { repo_root = repo_root }),
    callback
  )
end

---@param push_opts { name?: string, message?: string, paths?: string[] }|nil
---@param opts { repo_root?: string }|nil
---@param callback fun(data: table|nil, err: string|nil)|nil
function M.stash_push_async(push_opts, opts, callback)
  opts = opts or {}
  local repo_root = opts.repo_root or cli.find_repo_root()
  if not repo_root then
    local err = "Not inside an Ordinality (.ord) repository."
    vim.notify("Ordinality: " .. err, vim.log.levels.WARN)
    if callback then
      callback(nil, err)
    end
    return
  end
  cli.stash_push_async(push_opts or {}, { repo_root = repo_root }, function(data, err)
    if err then
      vim.notify("Ordinality stash push failed: " .. err, vim.log.levels.ERROR)
      if callback then
        callback(nil, err)
      end
      return
    end
    if on_mutated_cb then
      on_mutated_cb(repo_root)
    end
    vim.notify("Ordinality: stashed working-copy edits", vim.log.levels.INFO)
    if callback then
      callback(data, nil)
    end
  end)
end

---@param select_opts { selector?: string }|nil
---@param opts { repo_root?: string }|nil
---@param callback fun(data: table|nil, err: string|nil)|nil
function M.stash_pop_async(select_opts, opts, callback)
  opts = opts or {}
  local repo_root = opts.repo_root or cli.find_repo_root()
  if not repo_root then
    local err = "Not inside an Ordinality (.ord) repository."
    vim.notify("Ordinality: " .. err, vim.log.levels.WARN)
    if callback then
      callback(nil, err)
    end
    return
  end
  cli.stash_pop_async(select_opts or {}, { repo_root = repo_root }, function(data, err)
    if err then
      vim.notify("Ordinality stash pop failed: " .. err, vim.log.levels.ERROR)
      if callback then
        callback(nil, err)
      end
      return
    end
    if on_mutated_cb then
      on_mutated_cb(repo_root)
    end
    vim.notify("Ordinality: popped stash", vim.log.levels.INFO)
    if callback then
      callback(data, nil)
    end
  end)
end

---@param select_opts { selector?: string }|nil
---@param opts { repo_root?: string }|nil
---@param callback fun(data: table|nil, err: string|nil)|nil
function M.stash_apply_async(select_opts, opts, callback)
  opts = opts or {}
  local repo_root = opts.repo_root or cli.find_repo_root()
  if not repo_root then
    local err = "Not inside an Ordinality (.ord) repository."
    vim.notify("Ordinality: " .. err, vim.log.levels.WARN)
    if callback then
      callback(nil, err)
    end
    return
  end
  cli.stash_apply_async(select_opts or {}, { repo_root = repo_root }, function(data, err)
    if err then
      vim.notify("Ordinality stash apply failed: " .. err, vim.log.levels.ERROR)
      if callback then
        callback(nil, err)
      end
      return
    end
    if on_mutated_cb then
      on_mutated_cb(repo_root)
    end
    vim.notify("Ordinality: applied stash", vim.log.levels.INFO)
    if callback then
      callback(data, nil)
    end
  end)
end

---@param select_opts { selector?: string }|nil
---@param opts { repo_root?: string, confirm?: boolean }|nil
---@param callback fun(data: table|nil, err: string|nil, meta?: table)|nil
function M.stash_drop_async(select_opts, opts, callback)
  select_opts = select_opts or {}
  opts = opts or {}
  local repo_root = opts.repo_root or cli.find_repo_root()
  local dry_req = vim.tbl_extend("force", select_opts, { dry_run = true })
  M.confirm_dry_run_async(
    "stash drop",
    function(cb)
      cli.stash_drop_async(dry_req, { repo_root = repo_root }, cb)
    end,
    function(cb)
      cli.stash_drop_async(select_opts, { repo_root = repo_root }, cb)
    end,
    vim.tbl_extend("force", opts, { repo_root = repo_root }),
    callback
  )
end

---@param opts { repo_root?: string }|nil
---@param callback fun(buf: integer|nil, win: integer|nil, err: string|nil)|nil
function M.open_stash_async(opts, callback)
  opts = opts or {}
  local repo_root = opts.repo_root or cli.find_repo_root()
  if not repo_root then
    local err = "Not inside an Ordinality (.ord) repository."
    vim.notify("Ordinality: " .. err, vim.log.levels.WARN)
    if callback then
      callback(nil, nil, err)
    end
    return
  end

  local buf, win, width = open_float_browser("Ordinality Stash", "ordinality-stash")
  local line_to_stash = {}

  local function stash_selector(entry)
    if entry.name and entry.name ~= "" then
      return entry.name
    end
    if entry.index ~= nil then
      return tostring(entry.index)
    end
    return entry.label or "0"
  end

  local function render(data, err)
    line_to_stash = {}
    local lines = {}
    local marks = {}
    if err then
      table.insert(lines, "Error loading stashes: " .. err)
      table.insert(marks, { 0, "OrdinalityDeleted" })
    else
      local stashes = (type(data) == "table" and data.stashes) or {}
      table.insert(
        lines,
        string.format("Stashes (%d) — p pop, a apply, d drop, y yank, r refresh, q close", #stashes)
      )
      table.insert(marks, { 0, "OrdinalityHeader" })
      table.insert(lines, string.rep("─", math.min(width - 2, 76)))
      table.insert(marks, { 1, "OrdinalityMuted" })
      if #stashes == 0 then
        table.insert(lines, "  No stashes.")
        table.insert(marks, { 2, "OrdinalityMuted" })
      else
        for _, s in ipairs(stashes) do
          local label = s.label or (s.index ~= nil and ("stash@{" .. tostring(s.index) .. "}") or s.name or "")
          local name_part = (s.name and s.name ~= "" and s.name ~= label) and (" (" .. s.name .. ")") or ""
          local msg = (s.message and s.message ~= "") and s.message or "(no message)"
          table.insert(lines, string.format("  %s%s  %s", label, name_part, msg))
          line_to_stash[#lines] = s
          table.insert(marks, { #lines - 1, "OrdinalityRevision" })
        end
      end
    end
    set_float_lines(buf, lines, marks)
  end

  local function refresh(cb)
    cli.stash_list_async({ repo_root = repo_root }, function(data, err)
      render(data, err)
      if cb then
        cb(data, err)
      end
    end)
  end

  local function close_win()
    if vim.api.nvim_win_is_valid(win) then
      pcall(vim.api.nvim_win_close, win, true)
    end
  end

  local map_opts = { buffer = buf, silent = true, nowait = true }
  vim.keymap.set("n", "q", close_win, map_opts)
  vim.keymap.set("n", "<Esc>", close_win, map_opts)
  vim.keymap.set("n", "r", function()
    refresh()
  end, map_opts)
  vim.keymap.set("n", "y", function()
    local s = line_to_stash[vim.api.nvim_win_get_cursor(win)[1]]
    if s then
      yank_text(stash_selector(s))
    end
  end, map_opts)
  vim.keymap.set("n", "p", function()
    local s = line_to_stash[vim.api.nvim_win_get_cursor(win)[1]]
    if s then
      M.stash_pop_async({ selector = stash_selector(s) }, { repo_root = repo_root }, function(_, err)
        if not err then
          refresh()
        end
      end)
    end
  end, map_opts)
  vim.keymap.set("n", "a", function()
    local s = line_to_stash[vim.api.nvim_win_get_cursor(win)[1]]
    if s then
      M.stash_apply_async({ selector = stash_selector(s) }, { repo_root = repo_root }, function(_, err)
        if not err then
          refresh()
        end
      end)
    end
  end, map_opts)
  vim.keymap.set("n", "d", function()
    local s = line_to_stash[vim.api.nvim_win_get_cursor(win)[1]]
    if s then
      M.stash_drop_async({ selector = stash_selector(s) }, { repo_root = repo_root }, function(_, err, meta)
        if not err and not (meta and meta.cancelled) then
          refresh()
        end
      end)
    end
  end, map_opts)

  refresh(function(_, err)
    if callback then
      callback(buf, win, err)
    end
  end)
  return buf, win
end

---@param name string
---@param create_opts { revision?: string }|nil
---@param opts { repo_root?: string }|nil
---@param callback fun(data: table|nil, err: string|nil)|nil
function M.branch_create_async(name, create_opts, opts, callback)
  opts = opts or {}
  local repo_root = opts.repo_root or cli.find_repo_root()
  if not repo_root then
    local err = "Not inside an Ordinality (.ord) repository."
    vim.notify("Ordinality: " .. err, vim.log.levels.WARN)
    if callback then
      callback(nil, err)
    end
    return
  end
  cli.branch_create_async(name, create_opts or {}, { repo_root = repo_root }, function(data, err)
    if err then
      vim.notify("Ordinality branch create failed: " .. err, vim.log.levels.ERROR)
      if callback then
        callback(nil, err)
      end
      return
    end
    if on_mutated_cb then
      on_mutated_cb(repo_root)
    end
    vim.notify("Ordinality: created branch " .. name, vim.log.levels.INFO)
    if callback then
      callback(data, nil)
    end
  end)
end

---@param name string
---@param opts { repo_root?: string, confirm?: boolean }|nil
---@param callback fun(data: table|nil, err: string|nil, meta?: table)|nil
function M.branch_delete_async(name, opts, callback)
  opts = opts or {}
  local repo_root = opts.repo_root or cli.find_repo_root()
  if not repo_root then
    local err = "Not inside an Ordinality (.ord) repository."
    vim.notify("Ordinality: " .. err, vim.log.levels.WARN)
    if callback then
      callback(nil, err, { cancelled = false })
    end
    return
  end

  local function run_delete()
    cli.branch_delete_async(name, { repo_root = repo_root }, function(data, err)
      if err then
        vim.notify("Ordinality branch delete failed: " .. err, vim.log.levels.ERROR)
        if callback then
          callback(nil, err, { cancelled = false })
        end
        return
      end
      if on_mutated_cb then
        on_mutated_cb(repo_root)
      end
      vim.notify("Ordinality: deleted branch " .. name, vim.log.levels.INFO)
      if callback then
        callback(data, nil, { cancelled = false })
      end
    end)
  end

  if opts.confirm == false then
    run_delete()
    return
  end

  vim.ui.select({
    { id = "confirm", label = "Confirm: delete branch " .. tostring(name) },
    { id = "cancel", label = "Cancel" },
  }, {
    prompt = "Ordinality branch delete Preview",
    format_item = function(item)
      return item.label
    end,
  }, function(choice)
    if not choice or choice.id ~= "confirm" then
      vim.notify("Ordinality: branch delete cancelled", vim.log.levels.INFO)
      if callback then
        callback(nil, nil, { cancelled = true })
      end
      return
    end
    run_delete()
  end)
end

---@param opts { repo_root?: string }|nil
---@param callback fun(buf: integer|nil, win: integer|nil, err: string|nil)|nil
function M.open_agents_async(opts, callback)
  opts = opts or {}
  local repo_root = opts.repo_root or cli.find_repo_root()
  if not repo_root then
    local err = "Not inside an Ordinality (.ord) repository."
    vim.notify("Ordinality: " .. err, vim.log.levels.WARN)
    if callback then
      callback(nil, nil, err)
    end
    return
  end

  local buf, win, width = open_float_browser("Ordinality Agent Runs", "ordinality-agents")
  local line_to_run = {}

  local function render(data, err)
    line_to_run = {}
    local lines = {}
    local marks = {}
    if err then
      table.insert(lines, "Error loading agent runs: " .. err)
      table.insert(marks, { 0, "OrdinalityDeleted" })
    else
      local runs = (type(data) == "table" and data.runs) or {}
      table.insert(
        lines,
        string.format("Agent Runs (%d) — <CR>/u rollback run, y yank run_id, r refresh, q close", #runs)
      )
      table.insert(marks, { 0, "OrdinalityHeader" })
      table.insert(lines, string.rep("─", math.min(width - 2, 76)))
      table.insert(marks, { 1, "OrdinalityMuted" })
      if #runs == 0 then
        table.insert(lines, "  No recorded agent runs.")
        table.insert(marks, { 2, "OrdinalityMuted" })
      else
        for _, r in ipairs(runs) do
          local status = r.undone and "undone" or tostring(r.status or "unknown")
          local workload = (r.workload and r.workload ~= "") and (" [" .. r.workload .. "]") or ""
          local ops = string.format("%d ops", r.operations or 0)
          local desc = (r.description and r.description ~= "") and ("  " .. r.description) or ""
          local line = string.format("  %-14s %-10s (%s)%s%s", tostring(r.run_id or ""), status, ops, workload, desc)
          table.insert(lines, line)
          line_to_run[#lines] = r
          table.insert(marks, { #lines - 1, r.undone and "OrdinalityMuted" or "OrdinalityBranch" })
        end
      end
    end
    set_float_lines(buf, lines, marks)
  end

  local function refresh(cb)
    cli.agent_list_async({ repo_root = repo_root }, function(data, err)
      render(data, err)
      if cb then
        cb(data, err)
      end
    end)
  end

  local function close_win()
    if vim.api.nvim_win_is_valid(win) then
      pcall(vim.api.nvim_win_close, win, true)
    end
  end

  local map_opts = { buffer = buf, silent = true, nowait = true }
  vim.keymap.set("n", "q", close_win, map_opts)
  vim.keymap.set("n", "<Esc>", close_win, map_opts)
  vim.keymap.set("n", "r", function()
    refresh()
  end, map_opts)
  vim.keymap.set("n", "y", function()
    local r = line_to_run[vim.api.nvim_win_get_cursor(win)[1]]
    if r and r.run_id then
      yank_text(r.run_id)
    end
  end, map_opts)
  local function trigger_rollback()
    local r = line_to_run[vim.api.nvim_win_get_cursor(win)[1]]
    if r and r.run_id then
      M.agent_rollback_async(r.run_id, { repo_root = repo_root }, function(_, err, meta)
        if not err and not (meta and meta.cancelled) then
          refresh()
        end
      end)
    end
  end
  vim.keymap.set("n", "<CR>", trigger_rollback, map_opts)
  vim.keymap.set("n", "u", trigger_rollback, map_opts)

  refresh(function(_, err)
    if callback then
      callback(buf, win, err)
    end
  end)
  return buf, win
end

return M
