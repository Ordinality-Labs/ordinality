local cli = require("ordinality.cli")
local inline = require("ordinality.conflict_inline")
local highlights = require("ordinality.highlights")

local M = {}

M.namespace = vim.api.nvim_create_namespace("ordinality_conflicts")
M.inline = inline
M.inline_namespace = inline.namespace
M.parse_lines = inline.parse_lines
M.refresh_buffer = inline.refresh_buffer
M.schedule_refresh = inline.schedule_refresh
M.refresh_all_buffers = inline.refresh_all_buffers
M.clear_inline = inline.clear
M.on_buf_wipeout = inline.on_buf_wipeout
M.get_blocks = inline.get_blocks
M.get_block_at_cursor = inline.get_block_at_cursor
M.next_conflict = inline.next_conflict
M.prev_conflict = inline.prev_conflict
M.take_hunk_async = inline.take_hunk_async
M.pick_hunk_async = inline.pick_hunk_async
M.register_keymaps = inline.register_keymaps

highlights.setup()

---@type fun(repo_root: string|nil)|nil
local on_mutated_cb = nil

---@param fn fun(repo_root: string|nil)|nil
function M.set_on_mutated(fn)
  on_mutated_cb = fn
end

---@param preferred integer|nil
---@return integer|nil
local function find_origin_win(preferred)
  if preferred and vim.api.nvim_win_is_valid(preferred) then
    local cfg = vim.api.nvim_win_get_config(preferred)
    if cfg.relative == "" then
      return preferred
    end
  end
  for _, w in ipairs(vim.api.nvim_tabpage_list_wins(0)) do
    if vim.api.nvim_win_is_valid(w) then
      local cfg = vim.api.nvim_win_get_config(w)
      if cfg.relative == "" then
        return w
      end
    end
  end
  return nil
end

---@param text string
local function yank_text(text)
  vim.fn.setreg('"', text)
  pcall(vim.fn.setreg, "+", text)
  vim.notify("Yanked: " .. text, vim.log.levels.INFO)
end

---@param origin_win integer|nil
---@param close_win integer|nil
---@param repo_root string
---@param rel_path string
local function open_file_in_origin(origin_win, close_win, repo_root, rel_path)
  local abs_path = repo_root .. "/" .. rel_path
  if vim.fn.filereadable(abs_path) ~= 1 then
    vim.notify("File does not exist on disk: " .. rel_path, vim.log.levels.WARN)
    return false
  end
  local target_win = find_origin_win(origin_win)
  if close_win and vim.api.nvim_win_is_valid(close_win) then
    pcall(vim.api.nvim_win_close, close_win, true)
  end
  if target_win and vim.api.nvim_win_is_valid(target_win) then
    vim.api.nvim_set_current_win(target_win)
  else
    vim.cmd("enew")
  end
  vim.cmd("edit " .. vim.fn.fnameescape(abs_path))
  return true
end

---@param take_opts { side: string, paths: string[], hunk?: integer, revision?: string, dry_run?: boolean }
---@param opts { repo_root?: string }|nil
---@param callback fun(data: table|nil, err: string|nil)|nil
function M.take_async(take_opts, opts, callback)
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
  cli.resolve_take_async(take_opts, { repo_root = repo_root }, function(data, err)
    if err then
      vim.notify("Ordinality resolve --take failed: " .. err, vim.log.levels.ERROR)
      if callback then
        callback(nil, err)
      end
      return
    end
    if not take_opts.dry_run and on_mutated_cb then
      on_mutated_cb(repo_root)
    end
    local hunk_suffix = take_opts.hunk and string.format(" (hunk #%d)", math.floor(take_opts.hunk)) or ""
    vim.notify(
      string.format(
        "Ordinality: took '%s'%s for %s",
        tostring(take_opts.side or ""),
        hunk_suffix,
        table.concat(take_opts.paths or {}, ", ")
      ),
      vim.log.levels.INFO
    )
    if callback then
      callback(data, nil)
    end
  end)
end

---@param mark_opts { paths: string[], allow_markers?: boolean, revision?: string, dry_run?: boolean }
---@param opts { repo_root?: string }|nil
---@param callback fun(data: table|nil, err: string|nil)|nil
function M.mark_resolved_async(mark_opts, opts, callback)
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
  cli.resolve_mark_resolved_async(mark_opts, { repo_root = repo_root }, function(data, err)
    if err then
      vim.notify("Ordinality resolve --mark-resolved failed: " .. err, vim.log.levels.ERROR)
      if callback then
        callback(nil, err)
      end
      return
    end
    if not mark_opts.dry_run and on_mutated_cb then
      on_mutated_cb(repo_root)
    end
    vim.notify(
      "Ordinality: marked resolved " .. table.concat(mark_opts.paths or {}, ", "),
      vim.log.levels.INFO
    )
    if callback then
      callback(data, nil)
    end
  end)
end

---@param conflict table
---@return string[]
local function available_sides_for_conflict(conflict)
  local sides = {}
  local seen = {}
  if conflict.multi_sided and type(conflict.sides) == "table" and #conflict.sides > 0 then
    for _, s in ipairs(conflict.sides) do
      local label = type(s) == "table" and s.label or nil
      if type(label) == "string" and (label:match("^side%-%d+$") or label:match("^base%-%d+$")) and not seen[label] then
        seen[label] = true
        table.insert(sides, label)
      end
    end
  end
  if #sides == 0 then
    sides = { "ours", "theirs", "base", "both" }
  end
  return sides
end

---@param query { revision?: string }|nil
---@param opts { repo_root?: string, origin_win?: integer }|nil
---@param callback fun(buf: integer|nil, win: integer|nil, err: string|nil)|nil
function M.open_conflicts_async(query, opts, callback)
  query = query or {}
  opts = opts or {}
  local origin_win = opts.origin_win or vim.api.nvim_get_current_win()
  local repo_root = opts.repo_root or cli.find_repo_root()
  if not repo_root then
    local err = "Not inside an Ordinality (.ord) repository."
    vim.notify("Ordinality: " .. err, vim.log.levels.WARN)
    if callback then
      callback(nil, nil, err)
    end
    return
  end

  local show_help = false
  local line_to_conflict = {}
  local buf = vim.api.nvim_create_buf(false, true)
  vim.bo[buf].buftype = "nofile"
  vim.bo[buf].bufhidden = "wipe"
  vim.bo[buf].swapfile = false
  vim.bo[buf].filetype = "ordinality-conflicts"

  local columns = vim.o.columns
  local total_lines = vim.o.lines
  local width = math.max(50, math.floor(columns * 0.78))
  local height = math.max(10, math.floor(total_lines * 0.6))
  local win = vim.api.nvim_open_win(buf, true, {
    relative = "editor",
    width = width,
    height = height,
    row = math.max(1, math.floor((total_lines - height) / 2)),
    col = math.max(1, math.floor((columns - width) / 2)),
    style = "minimal",
    border = "rounded",
    title = " Ordinality Conflicts ",
    title_pos = "center",
  })
  vim.wo[win].cursorline = true
  vim.wo[win].wrap = false

  local function render(data, err)
    if not vim.api.nvim_buf_is_valid(buf) then
      return
    end
    line_to_conflict = {}
    local lines = {}
    local marks = {}

    if err then
      table.insert(lines, "Error loading conflicts: " .. err)
      table.insert(marks, { 0, "OrdinalityConflict" })
    else
      local conflicts = (type(data) == "table" and data.conflicts) or {}
      local rev = (type(data) == "table" and data.revision) or (query.revision or "@")
      table.insert(
        lines,
        string.format("Conflicts in %s (%d) — <CR> open, t take side, m mark resolved, r refresh, ? help, q close", tostring(rev), #conflicts)
      )
      table.insert(marks, { 0, "OrdinalityHeader" })
      if show_help then
        table.insert(lines, "  Keys: <CR>/o open file | t take side | m mark resolved | y yank path | r refresh | q close")
        table.insert(marks, { #lines - 1, "OrdinalityMuted" })
      end
      table.insert(lines, string.rep("─", math.min(width - 2, 76)))
      table.insert(marks, { #lines - 1, "OrdinalityMuted" })

      if #conflicts == 0 then
        table.insert(lines, "  No conflicts.")
        table.insert(marks, { #lines - 1, "OrdinalityAdded" })
      else
        for _, c in ipairs(conflicts) do
          local hunk_part = ""
          if c.hunk_count and c.hunk_count > 0 then
            hunk_part = string.format(" [%d hunks]", c.hunk_count)
          end
          local mod_part = (c.modified_on_disk or c.modified) and " (modified)" or ""
          local line = string.format("  ! %-14s %s%s%s", tostring(c.kind or "conflict"), tostring(c.path or ""), hunk_part, mod_part)
          table.insert(lines, line)
          line_to_conflict[#lines] = c
          table.insert(marks, { #lines - 1, "OrdinalityConflict" })
        end
      end
    end

    vim.bo[buf].modifiable = true
    vim.api.nvim_buf_set_lines(buf, 0, -1, false, lines)
    vim.bo[buf].modifiable = false
    vim.api.nvim_buf_clear_namespace(buf, M.namespace, 0, -1)
    for _, m in ipairs(marks) do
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

  local function refresh(cb)
    cli.resolve_list_async(query, { repo_root = repo_root }, function(data, err)
      render(data, err)
      if cb then
        cb(data, err)
      end
    end)
  end

  local function current_conflict()
    if not vim.api.nvim_win_is_valid(win) then
      return nil
    end
    local row = vim.api.nvim_win_get_cursor(win)[1]
    return line_to_conflict[row]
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
  vim.keymap.set("n", "?", function()
    show_help = not show_help
    refresh()
  end, map_opts)
  vim.keymap.set("n", "y", function()
    local c = current_conflict()
    if c and c.path then
      yank_text(c.path)
    end
  end, map_opts)
  local open_fn = function()
    local c = current_conflict()
    if c and c.path then
      open_file_in_origin(origin_win, win, repo_root, c.path)
    end
  end
  vim.keymap.set("n", "<CR>", open_fn, map_opts)
  vim.keymap.set("n", "o", open_fn, map_opts)
  vim.keymap.set("n", "t", function()
    local c = current_conflict()
    if not c or not c.path then
      return
    end
    local sides = available_sides_for_conflict(c)
    vim.ui.select(sides, {
      prompt = "Take side for " .. c.path .. ":",
    }, function(side)
      if not side or side == "" then
        return
      end
      M.take_async({ side = side, paths = { c.path }, revision = query.revision }, { repo_root = repo_root }, function(_, err)
        if not err then
          refresh()
        end
      end)
    end)
  end, map_opts)
  vim.keymap.set("n", "m", function()
    local c = current_conflict()
    if not c or not c.path then
      return
    end
    M.mark_resolved_async({ paths = { c.path }, revision = query.revision }, { repo_root = repo_root }, function(_, err)
      if not err then
        refresh()
      end
    end)
  end, map_opts)

  refresh(function(_, err)
    if callback then
      callback(buf, win, err)
    end
  end)
  return buf, win
end

return M
