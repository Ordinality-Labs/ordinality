local cli = require("ordinality.cli")

local M = {}

---@type table<string, integer>
local ui_generations = {}

---@param key string
---@return integer
local function next_generation(key)
  local gen = (ui_generations[key] or 0) + 1
  ui_generations[key] = gen
  return gen
end

---@param title string
---@param lines string[]
---@param opts { filetype?: string, floating?: boolean }|nil
---@return integer bufnr, integer winid
function M.open_scratch_window(title, lines, opts)
  opts = opts or {}
  local bufnr = vim.api.nvim_create_buf(false, true)
  vim.bo[bufnr].buftype = "nofile"
  vim.bo[bufnr].bufhidden = "wipe"
  vim.bo[bufnr].swapfile = false
  vim.bo[bufnr].filetype = opts.filetype or "ordinality"
  vim.api.nvim_buf_set_lines(bufnr, 0, -1, false, lines)
  vim.bo[bufnr].modifiable = false

  local winid
  if opts.floating ~= false then
    local columns = vim.o.columns
    local total_lines = vim.o.lines
    local width = math.max(40, math.floor(columns * 0.78))
    local height = math.max(10, math.min(#lines + 2, math.floor(total_lines * 0.72)))
    local row = math.max(1, math.floor((total_lines - height) / 2))
    local col = math.max(1, math.floor((columns - width) / 2))
    winid = vim.api.nvim_open_win(bufnr, true, {
      relative = "editor",
      width = width,
      height = height,
      row = row,
      col = col,
      style = "minimal",
      border = "rounded",
      title = " " .. title .. " ",
      title_pos = "center",
    })
  else
    vim.cmd("botright split")
    winid = vim.api.nvim_get_current_win()
    vim.api.nvim_win_set_buf(winid, bufnr)
  end

  vim.keymap.set("n", "q", function()
    if vim.api.nvim_win_is_valid(winid) then
      vim.api.nvim_win_close(winid, true)
    end
  end, { buffer = bufnr, silent = true, desc = "Close Ordinality window" })

  return bufnr, winid
end

---@param rel_path string
---@param from_rev string|nil
---@param to_rev string|nil
---@param left_lines string[]
---@param right_lines string[]
---@return integer left_buf, integer right_buf
local function open_file_diff_buffers(rel_path, from_rev, to_rev, left_lines, right_lines)
  vim.cmd("tabnew")
  local left_buf = vim.api.nvim_get_current_buf()
  vim.bo[left_buf].buftype = "nofile"
  vim.bo[left_buf].bufhidden = "wipe"
  vim.bo[left_buf].swapfile = false
  vim.api.nvim_buf_set_lines(left_buf, 0, -1, false, left_lines)
  vim.bo[left_buf].modifiable = false
  pcall(vim.api.nvim_buf_set_name, left_buf, string.format("ord://%s/%s", from_rev or "empty", rel_path))
  vim.cmd("diffthis")

  vim.cmd("vnew")
  local right_buf = vim.api.nvim_get_current_buf()
  vim.bo[right_buf].buftype = "nofile"
  vim.bo[right_buf].bufhidden = "wipe"
  vim.bo[right_buf].swapfile = false
  vim.api.nvim_buf_set_lines(right_buf, 0, -1, false, right_lines)
  vim.bo[right_buf].modifiable = false
  pcall(vim.api.nvim_buf_set_name, right_buf, string.format("ord://%s/%s", to_rev or "working-copy", rel_path))
  vim.cmd("diffthis")

  return left_buf, right_buf
end

--- Open a side-by-side diff between `from_rev` (or empty) and `to_rev` (or working copy) for `rel_path`.
---@param repo_root string
---@param rel_path string
---@param from_rev string|nil
---@param to_rev string|nil
---@param opts { env?: table }|nil
---@return integer left_buf, integer right_buf
function M.open_file_diff(repo_root, rel_path, from_rev, to_rev, opts)
  local left_lines = {}
  if from_rev and from_rev ~= "" then
    left_lines = cli.file_show(rel_path, from_rev, { repo_root = repo_root, env = opts and opts.env })
  end

  local right_lines = {}
  if to_rev and to_rev ~= "" then
    right_lines = cli.file_show(rel_path, to_rev, { repo_root = repo_root, env = opts and opts.env })
  else
    local abs_path = repo_root .. "/" .. rel_path
    if vim.fn.filereadable(abs_path) == 1 then
      right_lines = vim.fn.readfile(abs_path)
    end
  end

  return open_file_diff_buffers(rel_path, from_rev, to_rev, left_lines, right_lines)
end

--- Open a side-by-side diff asynchronously without blocking Neovim.
---@param repo_root string
---@param rel_path string
---@param from_rev string|nil
---@param to_rev string|nil
---@param opts { env?: table }|nil
---@param callback fun(left_buf: integer|nil, right_buf: integer|nil, err: string|nil)|nil
---@return integer generation
function M.open_file_diff_async(repo_root, rel_path, from_rev, to_rev, opts, callback)
  local expected_gen = next_generation("diff")
  local cli_opts = { repo_root = repo_root, env = opts and opts.env }
  local need_left = type(from_rev) == "string" and from_rev ~= ""
  local need_right = type(to_rev) == "string" and to_rev ~= ""
  local pending = (need_left and 1 or 0) + (need_right and 1 or 0)
  local left_lines = {}
  local right_lines = {}

  if not need_right then
    local abs_path = repo_root .. "/" .. rel_path
    if vim.fn.filereadable(abs_path) == 1 then
      right_lines = vim.fn.readfile(abs_path)
    end
  end

  local function finish()
    if ui_generations.diff ~= expected_gen then
      if callback then
        callback(nil, nil, "stale")
      end
      return
    end
    local left_buf, right_buf = open_file_diff_buffers(rel_path, from_rev, to_rev, left_lines, right_lines)
    if callback then
      callback(left_buf, right_buf, nil)
    end
  end

  if pending == 0 then
    vim.schedule(finish)
    return expected_gen
  end

  local function step()
    pending = pending - 1
    if pending == 0 then
      finish()
    end
  end

  if need_left then
    cli.file_show_async(rel_path, from_rev, cli_opts, function(lines)
      left_lines = lines or {}
      step()
    end)
  end
  if need_right then
    cli.file_show_async(rel_path, to_rev, cli_opts, function(lines)
      right_lines = lines or {}
      step()
    end)
  end

  return expected_gen
end

---@param repo_root string
---@param data table
---@param opts { repo_root?: string, env?: table, async?: boolean }|nil
---@return integer bufnr, integer winid
local function render_status_window(repo_root, data, opts)
  local lines = {}
  local wc_label = data.working_copy_prefix or cli.short_id(data.working_copy, 8)
  local branch_str = ""
  if data.git and data.git.head and data.git.head.branch and data.git.head.branch ~= vim.NIL then
    branch_str = " (" .. tostring(data.git.head.branch) .. ")"
  end
  table.insert(lines, string.format("Ordinality Status — @ %s%s", wc_label, branch_str))
  table.insert(lines, string.rep("─", 56))

  local line_to_change = {}
  local changes = data.changes or {}
  local conflicts = data.conflicts or {}

  if #conflicts > 0 then
    table.insert(lines, string.format("Conflicts (%d):", #conflicts))
    for _, c in ipairs(conflicts) do
      table.insert(lines, string.format("  ! [%s] %s", c.kind or "conflict", c.path))
      line_to_change[#lines] = { path = c.path, kind = c.kind }
    end
    table.insert(lines, "")
  end

  if #changes == 0 and #conflicts == 0 then
    table.insert(lines, "  (working copy clean)")
  else
    table.insert(lines, string.format("Working Copy Changes (%d):", #changes))
    for _, c in ipairs(changes) do
      local tag = c.kind == "added" and "A" or c.kind == "deleted" and "D" or "M"
      table.insert(lines, string.format("  %s %s", tag, c.path))
      line_to_change[#lines] = { path = c.path, kind = c.kind }
    end
  end

  table.insert(lines, "")
  table.insert(lines, "[<CR> diff · q close]")

  local bufnr, winid = M.open_scratch_window("Ordinality Status", lines, { filetype = "ordinality-status" })
  vim.keymap.set("n", "<CR>", function()
    if not vim.api.nvim_win_is_valid(winid) then
      return
    end
    local row = vim.api.nvim_win_get_cursor(winid)[1]
    local entry = line_to_change[row]
    if entry then
      if opts and opts.async then
        M.open_file_diff_async(repo_root, entry.path, "@-", nil, opts)
      else
        M.open_file_diff(repo_root, entry.path, "@-", nil, opts)
      end
    end
  end, { buffer = bufnr, silent = true, desc = "Open diff for changed file" })

  return bufnr, winid
end

--- Render working copy status in a floating window.
---@param opts { repo_root?: string, env?: table }|nil
---@return integer|nil bufnr, integer|nil winid, string|nil err
function M.open_status(opts)
  local repo_root = (opts and opts.repo_root) or cli.find_repo_root()
  if not repo_root then
    return nil, nil, "Not inside an Ordinality (.ord) repository."
  end
  local data, err = cli.status({ repo_root = repo_root, env = opts and opts.env })
  if err or not data then
    return nil, nil, err or "Failed to query ord status."
  end
  local bufnr, winid = render_status_window(repo_root, data, opts)
  return bufnr, winid, nil
end

--- Render working copy status asynchronously in a floating window.
---@param opts { repo_root?: string, env?: table }|nil
---@param callback fun(bufnr: integer|nil, winid: integer|nil, err: string|nil)|nil
---@return integer|nil generation
function M.open_status_async(opts, callback)
  local repo_root = (opts and opts.repo_root) or cli.find_repo_root()
  if not repo_root then
    if callback then
      vim.schedule(function()
        callback(nil, nil, "Not inside an Ordinality (.ord) repository.")
      end)
    end
    return nil
  end
  local expected_gen = next_generation("status")
  local async_opts = vim.tbl_extend("force", opts or {}, { async = true })
  cli.status_async({ repo_root = repo_root, env = opts and opts.env }, function(data, err)
    if ui_generations.status ~= expected_gen then
      if callback then
        callback(nil, nil, "stale")
      end
      return
    end
    if err or not data then
      if callback then
        callback(nil, nil, err or "Failed to query ord status.")
      end
      return
    end
    local bufnr, winid = render_status_window(repo_root, data, async_opts)
    if callback then
      callback(bufnr, winid, nil)
    end
  end)
  return expected_gen
end

---@param repo_root string
---@param rel_path string
---@param data table
---@param opts { repo_root?: string, limit?: integer, env?: table, async?: boolean }|nil
---@return integer bufnr, integer winid
local function render_file_history_window(repo_root, rel_path, data, opts)
  local lines = {
    "File History (--follow): " .. rel_path,
    string.rep("─", 64),
  }
  local line_to_rev = {}
  local revisions = data.revisions or {}
  if #revisions == 0 then
    table.insert(lines, "  (no revisions found for this file)")
  else
    for _, rev in ipairs(revisions) do
      local marker = rev.working_copy and "@" or (rev.has_conflict and "x" or "o")
      local first_line = vim.split(rev.description or "", "\n", { plain = true })[1]
      if not first_line or first_line == "" then
        first_line = "(no description)"
      end
      local date_str = (type(rev.timestamp) == "string" and rev.timestamp:sub(1, 10)) or ""
      table.insert(
        lines,
        string.format(
          "%s %s  %s  %-18s  %s",
          marker,
          cli.short_id(rev.change_id, 8),
          date_str,
          (rev.signer or ""):sub(1, 18),
          first_line
        )
      )
      line_to_rev[#lines] = rev
    end
  end
  table.insert(lines, "")
  table.insert(lines, "[<CR> diff vs parent · q close]")

  local bufnr, winid = M.open_scratch_window("Ordinality File History", lines, { filetype = "ordinality-history" })
  vim.keymap.set("n", "<CR>", function()
    if not vim.api.nvim_win_is_valid(winid) then
      return
    end
    local row = vim.api.nvim_win_get_cursor(winid)[1]
    local rev = line_to_rev[row]
    if rev then
      local parent_rev = (rev.parents and rev.parents[1]) or nil
      if opts and opts.async then
        M.open_file_diff_async(repo_root, rel_path, parent_rev, rev.revision, opts)
      else
        M.open_file_diff(repo_root, rel_path, parent_rev, rev.revision, opts)
      end
    end
  end, { buffer = bufnr, silent = true, desc = "Open revision diff for file" })

  return bufnr, winid
end

--- Render per-file rename-following history (`ord log --follow --json`) in a floating window.
---@param file_path string|nil
---@param opts { repo_root?: string, limit?: integer, env?: table }|nil
---@return integer|nil bufnr, integer|nil winid, string|nil err
function M.open_file_history(file_path, opts)
  local target = file_path or vim.api.nvim_buf_get_name(0)
  if target == "" then
    return nil, nil, "No file path provided for history."
  end
  local repo_root = (opts and opts.repo_root) or cli.find_repo_root(target)
  if not repo_root then
    return nil, nil, "File is not inside an Ordinality (.ord) repository."
  end
  local rel_path = cli.rel_path(repo_root, target) or target
  local data, err = cli.log({
    paths = { rel_path },
    follow = true,
    limit = (opts and opts.limit) or 50,
  }, { repo_root = repo_root, env = opts and opts.env })
  if err or not data then
    return nil, nil, err or "Failed to load file history."
  end
  local bufnr, winid = render_file_history_window(repo_root, rel_path, data, opts)
  return bufnr, winid, nil
end

--- Render per-file rename-following history asynchronously in a floating window.
---@param file_path string|nil
---@param opts { repo_root?: string, limit?: integer, env?: table }|nil
---@param callback fun(bufnr: integer|nil, winid: integer|nil, err: string|nil)|nil
---@return integer|nil generation
function M.open_file_history_async(file_path, opts, callback)
  local target = file_path or vim.api.nvim_buf_get_name(0)
  if target == "" then
    if callback then
      vim.schedule(function()
        callback(nil, nil, "No file path provided for history.")
      end)
    end
    return nil
  end
  local repo_root = (opts and opts.repo_root) or cli.find_repo_root(target)
  if not repo_root then
    if callback then
      vim.schedule(function()
        callback(nil, nil, "File is not inside an Ordinality (.ord) repository.")
      end)
    end
    return nil
  end
  local rel_path = cli.rel_path(repo_root, target) or target
  local expected_gen = next_generation("file_history")
  local async_opts = vim.tbl_extend("force", opts or {}, { async = true })
  cli.log_async({
    paths = { rel_path },
    follow = true,
    limit = (opts and opts.limit) or 50,
  }, { repo_root = repo_root, env = opts and opts.env }, function(data, err)
    if ui_generations.file_history ~= expected_gen then
      if callback then
        callback(nil, nil, "stale")
      end
      return
    end
    if err or not data then
      if callback then
        callback(nil, nil, err or "Failed to load file history.")
      end
      return
    end
    local bufnr, winid = render_file_history_window(repo_root, rel_path, data, async_opts)
    if callback then
      callback(bufnr, winid, nil)
    end
  end)
  return expected_gen
end

---@param rev table
---@param shown table
---@return integer bufnr, integer winid
local function open_revision_details_window(rev, shown)
  local detail_lines = {
    string.format("Revision %s (Change %s)", cli.short_id(rev.revision, 12), cli.short_id(rev.change_id, 12)),
    rev.description or "(no description)",
    string.rep("─", 56),
  }
  for _, f in ipairs(shown.files or {}) do
    table.insert(detail_lines, string.format("  %-9s %s", f.change or "modified", f.path))
  end
  return M.open_scratch_window("Revision Details", detail_lines, { filetype = "ordinality-show" })
end

---@param repo_root string
---@param data table
---@param opts { repo_root?: string, limit?: integer, revision?: string, env?: table, async?: boolean }|nil
---@return integer bufnr, integer winid
local function render_log_window(repo_root, data, opts)
  local lines = {
    "Ordinality Revision Log",
    string.rep("─", 72),
  }
  local line_to_rev = {}
  local revisions = data.revisions or {}
  for _, rev in ipairs(revisions) do
    local glyph = rev.working_copy and "@" or (rev.has_conflict and "×" or (#(rev.parents or {}) > 1 and "◈" or "○"))
    local refs = {}
    for _, b in ipairs(rev.branches or {}) do
      table.insert(refs, b)
    end
    for _, rm in ipairs(rev.remotes or {}) do
      table.insert(refs, rm)
    end
    for _, t in ipairs(rev.tags or {}) do
      table.insert(refs, "tag:" .. t)
    end
    if rev.has_conflict then
      table.insert(refs, "conflict")
    end
    local ref_str = (#refs > 0) and (" [" .. table.concat(refs, ", ") .. "]") or ""
    local first_line = vim.split(rev.description or "", "\n", { plain = true })[1]
    if not first_line or first_line == "" then
      first_line = "(no description)"
    end
    table.insert(
      lines,
      string.format("%s %s%s %s — %s", glyph, cli.short_id(rev.change_id, 8), ref_str, first_line, rev.signer or "")
    )
    line_to_rev[#lines] = rev
  end
  table.insert(lines, "")
  table.insert(lines, "[<CR> show changed files · q close]")

  local bufnr, winid = M.open_scratch_window("Ordinality Log", lines, { filetype = "ordinality-log" })
  vim.keymap.set("n", "<CR>", function()
    if not vim.api.nvim_win_is_valid(winid) then
      return
    end
    local row = vim.api.nvim_win_get_cursor(winid)[1]
    local rev = line_to_rev[row]
    if not rev then
      return
    end
    if opts and opts.async then
      local expected_show_gen = next_generation("show")
      cli.show_async(rev.revision, { repo_root = repo_root, env = opts and opts.env }, function(shown, show_err)
        if ui_generations.show ~= expected_show_gen then
          return
        end
        if show_err or not shown then
          vim.notify(show_err or "Failed to show revision", vim.log.levels.ERROR)
          return
        end
        open_revision_details_window(rev, shown)
      end)
      return
    end
    local shown, show_err = cli.show(rev.revision, { repo_root = repo_root, env = opts and opts.env })
    if show_err or not shown then
      vim.notify(show_err or "Failed to show revision", vim.log.levels.ERROR)
      return
    end
    open_revision_details_window(rev, shown)
  end, { buffer = bufnr, silent = true, desc = "Inspect revision changed files" })

  return bufnr, winid
end

--- Render repository revision log with compact DAG prefixes and ref badges.
---@param opts { repo_root?: string, limit?: integer, revision?: string, env?: table }|nil
---@return integer|nil bufnr, integer|nil winid, string|nil err
function M.open_log(opts)
  local repo_root = (opts and opts.repo_root) or cli.find_repo_root()
  if not repo_root then
    return nil, nil, "Not inside an Ordinality (.ord) repository."
  end
  local data, err = cli.log({
    all = not (opts and opts.revision),
    revision = opts and opts.revision,
    limit = (opts and opts.limit) or 50,
  }, { repo_root = repo_root, env = opts and opts.env })
  if err or not data then
    return nil, nil, err or "Failed to load revision log."
  end
  local bufnr, winid = render_log_window(repo_root, data, opts)
  return bufnr, winid, nil
end

--- Render repository revision log asynchronously in a floating window.
---@param opts { repo_root?: string, limit?: integer, revision?: string, env?: table }|nil
---@param callback fun(bufnr: integer|nil, winid: integer|nil, err: string|nil)|nil
---@return integer|nil generation
function M.open_log_async(opts, callback)
  local repo_root = (opts and opts.repo_root) or cli.find_repo_root()
  if not repo_root then
    if callback then
      vim.schedule(function()
        callback(nil, nil, "Not inside an Ordinality (.ord) repository.")
      end)
    end
    return nil
  end
  local expected_gen = next_generation("log")
  local async_opts = vim.tbl_extend("force", opts or {}, { async = true })
  cli.log_async({
    all = not (opts and opts.revision),
    revision = opts and opts.revision,
    limit = (opts and opts.limit) or 50,
  }, { repo_root = repo_root, env = opts and opts.env }, function(data, err)
    if ui_generations.log ~= expected_gen then
      if callback then
        callback(nil, nil, "stale")
      end
      return
    end
    if err or not data then
      if callback then
        callback(nil, nil, err or "Failed to load revision log.")
      end
      return
    end
    local bufnr, winid = render_log_window(repo_root, data, async_opts)
    if callback then
      callback(bufnr, winid, nil)
    end
  end)
  return expected_gen
end

--- Format a dry-run undo payload (`ord undo --dry-run --json`) into a concise summary string.
---@param preview table|nil
---@return string
function M.format_undo_preview(preview)
  if type(preview) ~= "table" then
    return "Undo operation"
  end
  local op_id = (preview.target_op_id and preview.target_op_id ~= vim.NIL)
      and cli.short_id(preview.target_op_id, 8)
    or "working-copy"
  local op_type = preview.target_op_type or "op"
  local sum = preview.working_copy_summary or {}
  local total = tonumber(sum.total) or 0
  if total == 0 then
    return string.format("undo %s (%s) — no working copy file changes", op_id, op_type)
  end
  local parts = {}
  if (tonumber(sum.revert) or 0) > 0 then
    table.insert(parts, tostring(sum.revert) .. " revert")
  end
  if (tonumber(sum.restore) or 0) > 0 then
    table.insert(parts, tostring(sum.restore) .. " restore")
  end
  if (tonumber(sum.remove) or 0) > 0 then
    table.insert(parts, tostring(sum.remove) .. " remove")
  end
  local detail = (#parts > 0) and table.concat(parts, ", ") or (tostring(total) .. " file(s)")
  return string.format("undo %s (%s) — %d file(s): %s", op_id, op_type, total, detail)
end

---@param preview table
---@param on_confirm fun()
---@param on_cancel fun()
local function prompt_undo_confirmation(preview, on_confirm, on_cancel)
  local summary = M.format_undo_preview(preview)
  local choices = {
    { id = "confirm", label = "Confirm: " .. summary },
    { id = "cancel", label = "Cancel" },
  }
  local changed = preview.working_copy_changes or {}
  local prompt_lines = { "Ordinality Undo Preview: " .. summary }
  local max_paths = math.min(#changed, 5)
  for i = 1, max_paths do
    local c = changed[i]
    table.insert(prompt_lines, string.format("  [%s] %s", c.action or "change", c.path or ""))
  end
  if #changed > max_paths then
    table.insert(prompt_lines, string.format("  ... and %d more", #changed - max_paths))
  end

  vim.ui.select(choices, {
    prompt = table.concat(prompt_lines, "\n"),
    format_item = function(item)
      return item.label
    end,
  }, function(choice)
    if not choice or choice.id ~= "confirm" then
      vim.notify("Ordinality: undo cancelled.", vim.log.levels.INFO)
      on_cancel()
      return
    end
    on_confirm()
  end)
end

--- Preview an undo via `ord undo --dry-run --json` and confirm with `vim.ui.select` before mutating.
---@param undo_opts { op?: string }|nil
---@param opts { repo_root?: string, env?: table }|nil
---@param on_done fun(data: table|nil, err: string|nil, cancelled: boolean)|nil
---@return table|nil preview, string|nil err
function M.confirm_undo(undo_opts, opts, on_done)
  undo_opts = undo_opts or {}
  local preview, err = cli.undo({ op = undo_opts.op, dry_run = true }, opts)
  if err or not preview then
    vim.notify(err or "Failed to preview undo.", vim.log.levels.ERROR)
    if on_done then
      on_done(nil, err or "Failed to preview undo.", false)
    end
    return nil, err or "Failed to preview undo."
  end

  prompt_undo_confirmation(preview, function()
    local data, apply_err = cli.undo({ op = undo_opts.op }, opts)
    if apply_err then
      vim.notify(apply_err, vim.log.levels.ERROR)
      if on_done then
        on_done(nil, apply_err, false)
      end
      return
    end
    vim.notify("Ordinality: undo completed.", vim.log.levels.INFO)
    if on_done then
      on_done(data, nil, false)
    end
  end, function()
    if on_done then
      on_done(nil, nil, true)
    end
  end)

  return preview, nil
end

--- Preview and confirm an undo asynchronously without blocking Neovim.
---@param undo_opts { op?: string }|nil
---@param opts { repo_root?: string, env?: table }|nil
---@param on_done fun(data: table|nil, err: string|nil, cancelled: boolean)|nil
---@return integer generation
function M.confirm_undo_async(undo_opts, opts, on_done)
  undo_opts = undo_opts or {}
  local expected_gen = next_generation("confirm_undo")
  cli.undo_async({ op = undo_opts.op, dry_run = true }, opts, function(preview, err)
    if ui_generations.confirm_undo ~= expected_gen then
      if on_done then
        on_done(nil, "stale", false)
      end
      return
    end
    if err or not preview then
      vim.notify(err or "Failed to preview undo.", vim.log.levels.ERROR)
      if on_done then
        on_done(nil, err or "Failed to preview undo.", false)
      end
      return
    end
    prompt_undo_confirmation(preview, function()
      cli.undo_async({ op = undo_opts.op }, opts, function(data, apply_err)
        if apply_err then
          vim.notify(apply_err, vim.log.levels.ERROR)
          if on_done then
            on_done(nil, apply_err, false)
          end
          return
        end
        vim.notify("Ordinality: undo completed.", vim.log.levels.INFO)
        if on_done then
          on_done(data, nil, false)
        end
      end)
    end, function()
      if on_done then
        on_done(nil, nil, true)
      end
    end)
  end)
  return expected_gen
end

---@param repo_root string
---@param data table
---@param opts { repo_root?: string, limit?: integer, env?: table, on_undo?: fun(data: table), async?: boolean }|nil
---@return integer bufnr, integer winid
local function render_ops_window(repo_root, data, opts)
  local cli_opts = { repo_root = repo_root, env = opts and opts.env }
  local lines = {
    "Ordinality Operations",
    string.rep("─", 76),
  }
  local line_to_op = {}
  local operations = data.operations or {}
  if #operations == 0 then
    table.insert(lines, "  (no operations recorded)")
  else
    for _, op in ipairs(operations) do
      local op_short = cli.short_id(op.op_id, 8)
      local op_type = op.op_type or "unknown"
      local signer = (op.signer or ""):sub(1, 18)
      local ts = (type(op.timestamp) == "string" and op.timestamp:sub(1, 19)) or ""
      local undone_tag = op.undone and " [undone]" or ""
      table.insert(
        lines,
        string.format("  %s  %-14s  %-18s  %s%s", op_short, op_type, signer, ts, undone_tag)
      )
      line_to_op[#lines] = op
    end
  end
  table.insert(lines, "")
  table.insert(lines, "[<CR> preview & undo · q close]")

  local bufnr, winid = M.open_scratch_window("Ordinality Operations", lines, { filetype = "ordinality-ops" })
  vim.keymap.set("n", "<CR>", function()
    if not vim.api.nvim_win_is_valid(winid) then
      return
    end
    local row = vim.api.nvim_win_get_cursor(winid)[1]
    local op = line_to_op[row]
    if not op or not op.op_id then
      return
    end
    local function handle_undo(undo_data, undo_err, cancelled)
      if not cancelled and not undo_err and undo_data then
        if opts and type(opts.on_undo) == "function" then
          opts.on_undo(undo_data, repo_root)
        end
        if vim.api.nvim_win_is_valid(winid) then
          vim.api.nvim_win_close(winid, true)
        end
      end
    end
    if opts and opts.async then
      M.confirm_undo_async({ op = op.op_id }, cli_opts, handle_undo)
    else
      M.confirm_undo({ op = op.op_id }, cli_opts, handle_undo)
    end
  end, { buffer = bufnr, silent = true, desc = "Preview and undo selected operation" })

  return bufnr, winid
end

--- Render repository operation log (`ord op log --json`) in a floating browser.
--- Pressing `<CR>` previews and confirms `ord undo --op <id>`.
---@param opts { repo_root?: string, limit?: integer, env?: table, on_undo?: fun(data: table) }|nil
---@return integer|nil bufnr, integer|nil winid, string|nil err
function M.open_ops(opts)
  local repo_root = (opts and opts.repo_root) or cli.find_repo_root()
  if not repo_root then
    return nil, nil, "Not inside an Ordinality (.ord) repository."
  end
  local cli_opts = { repo_root = repo_root, env = opts and opts.env }
  local data, err = cli.op_log({ limit = (opts and opts.limit) or 50 }, cli_opts)
  if err or not data then
    return nil, nil, err or "Failed to load operation log."
  end
  local bufnr, winid = render_ops_window(repo_root, data, opts)
  return bufnr, winid, nil
end

--- Render repository operation log asynchronously in a floating browser.
---@param opts { repo_root?: string, limit?: integer, env?: table, on_undo?: fun(data: table) }|nil
---@param callback fun(bufnr: integer|nil, winid: integer|nil, err: string|nil)|nil
---@return integer|nil generation
function M.open_ops_async(opts, callback)
  local repo_root = (opts and opts.repo_root) or cli.find_repo_root()
  if not repo_root then
    if callback then
      vim.schedule(function()
        callback(nil, nil, "Not inside an Ordinality (.ord) repository.")
      end)
    end
    return nil
  end
  local expected_gen = next_generation("ops")
  local cli_opts = { repo_root = repo_root, env = opts and opts.env }
  local async_opts = vim.tbl_extend("force", opts or {}, { async = true })
  cli.op_log_async({ limit = (opts and opts.limit) or 50 }, cli_opts, function(data, err)
    if ui_generations.ops ~= expected_gen then
      if callback then
        callback(nil, nil, "stale")
      end
      return
    end
    if err or not data then
      if callback then
        callback(nil, nil, err or "Failed to load operation log.")
      end
      return
    end
    local bufnr, winid = render_ops_window(repo_root, data, async_opts)
    if callback then
      callback(bufnr, winid, nil)
    end
  end)
  return expected_gen
end

return M
