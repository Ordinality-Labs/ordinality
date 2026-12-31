local cli = require("ordinality.cli")
local diff = require("ordinality.ui.diff")
local window = require("ordinality.ui.window")

local M = {}

local function render_file_history_lines(rel_path, data)
  local header = "File History (--follow): " .. rel_path
  local sep = string.rep("─", 64)
  local lines = { header, sep }
  local marks = {
    { 0, 0, #header, "OrdinalityHeader" },
    { 1, 0, #sep, "OrdinalitySeparator" },
  }
  local line_to_rev = {}
  local revisions = data.revisions or {}

  if #revisions == 0 then
    local empty_line = "  (no revisions found for this file)"
    table.insert(lines, empty_line)
    table.insert(marks, { #lines - 1, 0, #empty_line, "OrdinalityDim" })
  else
    local current_path = rel_path
    for _, rev in ipairs(revisions) do
      local marker = rev.working_copy and "@" or (rev.has_conflict and "x" or "o")
      local marker_hl = rev.working_copy and "OrdinalityWorkingCopy"
        or (rev.has_conflict and "OrdinalityConflict" or "OrdinalityGlyph")
      local raw_desc = window.is_non_empty_str(rev.description) and rev.description or ""
      local first_line = vim.split(raw_desc, "\n", { plain = true })[1]
      local is_empty_desc = not window.is_non_empty_str(first_line)
      if is_empty_desc then
        first_line = "(no description)"
      end
      local chg = cli.short_id(rev.change_id, 8)
      local date_str = (type(rev.timestamp) == "string" and rev.timestamp:sub(1, 10)) or ""
      local signer_str = string.format("%-18s", (window.is_non_empty_str(rev.signer) and rev.signer or ""):sub(1, 18))
      local file_entry = (type(rev.files) == "table" and rev.files[1]) or nil
      local status = (file_entry and window.is_non_empty_str(file_entry.status)) and file_entry.status or nil
      local entry_path = (file_entry and window.is_non_empty_str(file_entry.path)) and file_entry.path or nil
      local entry_old_path = (file_entry and window.is_non_empty_str(file_entry.old_path)) and file_entry.old_path or nil

      local to_path = entry_path or current_path
      local from_path = entry_old_path or to_path
      if status == "added" then
        from_path = nil
      elseif status == "deleted" then
        to_path = nil
      end

      if entry_old_path then
        current_path = entry_old_path
      elseif entry_path then
        current_path = entry_path
      end

      local line = string.format("%s %s  %s  %s  %s", marker, chg, date_str, signer_str, first_line)
      table.insert(lines, line)

      local row0 = #lines - 1
      local pos = 0
      table.insert(marks, { row0, pos, pos + #marker, marker_hl })
      pos = pos + #marker + 1
      table.insert(marks, { row0, pos, pos + #chg, "OrdinalityChangeId" })
      pos = pos + #chg + 2
      if #date_str > 0 then
        table.insert(marks, { row0, pos, pos + #date_str, "OrdinalityDate" })
      end
      pos = pos + #date_str + 2
      table.insert(marks, { row0, pos, pos + #signer_str, "OrdinalitySigner" })
      pos = pos + #signer_str + 2
      if is_empty_desc then
        table.insert(marks, { row0, pos, pos + #first_line, "OrdinalityDim" })
      end

      line_to_rev[#lines] = {
        rev = rev,
        from_path = from_path,
        to_path = to_path,
        status = status,
      }
    end
  end

  table.insert(lines, "")
  local footer = "[<CR> diff vs parent · o open · r refresh · y yank · ? help · q close]"
  table.insert(lines, footer)
  table.insert(marks, { #lines - 1, 0, #footer, "OrdinalityFooter" })

  return lines, marks, line_to_rev
end

---@param repo_root string
---@param rel_path string
---@param query table
---@param initial_data table|nil
---@param opts { repo_root?: string, limit?: integer, env?: table, async?: boolean }|nil
---@return integer bufnr, integer winid
local function open_file_history_window(repo_root, rel_path, query, initial_data, opts)
  local cli_opts = { repo_root = repo_root, env = opts and opts.env }

  local controller = window.create_managed_window({
    title = "Ordinality File History",
    filetype = "ordinality-history",
    repo_root = repo_root,
    initial_data = initial_data,
    fetch_async = function(on_done)
      cli.log_async(query, cli_opts, on_done)
    end,
    render = function(data)
      return render_file_history_lines(rel_path, data)
    end,
    help_items = {
      { "<CR>", "Open side-by-side diff vs first parent" },
      { "o", "Open file in previous editing window" },
      { "r", "Refresh history asynchronously in place" },
      { "y", "Yank selected change ID (or file path)" },
      { "?", "Toggle this keymap legend" },
      { "q", "Close window" },
    },
    get_open_path = function()
      return rel_path
    end,
    get_yank_value = function(row, line_map)
      local entry = line_map[row]
      local rev = entry and entry.rev
      if rev then
        return rev.change_id or rev.revision
      end
      return rel_path
    end,
  })

  vim.keymap.set("n", "<CR>", function()
    local row = controller.current_row()
    local entry = row and controller.state.line_map[row]
    if entry and entry.rev then
      local parent_rev = (entry.rev.parents and entry.rev.parents[1]) or nil
      local diff_opts = vim.tbl_extend("force", opts or {}, {
        from_path = entry.from_path,
        to_path = entry.to_path,
        status = entry.status,
      })
      local target_path = entry.to_path or entry.from_path or rel_path
      if opts and opts.async then
        diff.open_file_diff_async(repo_root, target_path, parent_rev, entry.rev.revision, diff_opts)
      else
        diff.open_file_diff(repo_root, target_path, parent_rev, entry.rev.revision, diff_opts)
      end
    end
  end, { buffer = controller.bufnr, silent = true, desc = "Open revision diff for file" })

  return controller.bufnr, controller.winid
end

--- Render per-file rename-following history (`ord log --follow --json`) in a floating window.
---@param file_path string|nil
---@param opts { repo_root?: string, limit?: integer, env?: table, async?: boolean }|nil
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
  local query = {
    paths = { rel_path },
    follow = true,
    name_status = true,
    limit = (opts and opts.limit) or 50,
  }
  local cli_opts = { repo_root = repo_root, env = opts and opts.env }

  local initial_data = nil
  if not (opts and opts.async) then
    local data, err = cli.log(query, cli_opts)
    if err or not data then
      return nil, nil, err or "Failed to load file history."
    end
    initial_data = data
  end

  local bufnr, winid = open_file_history_window(repo_root, rel_path, query, initial_data, opts)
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
  local query = {
    paths = { rel_path },
    follow = true,
    name_status = true,
    limit = (opts and opts.limit) or 50,
  }
  local expected_gen = window.next_generation("file_history")
  local async_opts = vim.tbl_extend("force", opts or {}, { async = true })
  cli.log_async(query, { repo_root = repo_root, env = opts and opts.env }, function(data, err)
    if window.generations.file_history ~= expected_gen then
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
    local bufnr, winid = open_file_history_window(repo_root, rel_path, query, data, async_opts)
    if callback then
      callback(bufnr, winid, nil)
    end
  end)
  return expected_gen
end

---@param rev table
---@param shown table
---@return string[] lines, table[] marks, table line_to_file
local function render_revision_details_lines(rev, shown)
  local rev_id = cli.short_id(shown.revision or rev.revision, 12)
  local chg_id = cli.short_id(shown.change_id or rev.change_id, 12)
  local hdr_prefix = "Revision "
  local hdr_mid = " (Change "
  local header = hdr_prefix .. rev_id .. hdr_mid .. chg_id .. ")"

  local lines = { header }
  local marks = {
    { 0, 0, #hdr_prefix, "OrdinalityHeader" },
    { 0, #hdr_prefix, #hdr_prefix + #rev_id, "OrdinalityRevisionId" },
    { 0, #hdr_prefix + #rev_id, #hdr_prefix + #rev_id + #hdr_mid, "OrdinalityHeader" },
    { 0, #hdr_prefix + #rev_id + #hdr_mid, #hdr_prefix + #rev_id + #hdr_mid + #chg_id, "OrdinalityChangeId" },
    { 0, #header - 1, #header, "OrdinalityHeader" },
  }

  local raw_desc = window.is_non_empty_str(shown.description) and shown.description
    or (window.is_non_empty_str(rev.description) and rev.description or "")
  if raw_desc == "" then
    table.insert(lines, "(no description)")
    table.insert(marks, { #lines - 1, 0, #lines[#lines], "OrdinalityDim" })
  else
    for _, desc_line in ipairs(vim.split(raw_desc:gsub("\r\n", "\n"), "\n", { plain = true })) do
      table.insert(lines, desc_line)
    end
  end

  local sep = string.rep("─", 56)
  table.insert(lines, sep)
  table.insert(marks, { #lines - 1, 0, #sep, "OrdinalitySeparator" })

  local line_to_file = {}
  local files = shown.files or {}
  if #files == 0 then
    local empty_line = "  (no changed files)"
    table.insert(lines, empty_line)
    table.insert(marks, { #lines - 1, 0, #empty_line, "OrdinalityDim" })
  else
    local sec = string.format("Changed Files (%d):", #files)
    table.insert(lines, sec)
    table.insert(marks, { #lines - 1, 0, #sec, "OrdinalitySection" })
    for _, f in ipairs(files) do
      local tag, hl_group = window.change_tag_and_hl(f.change)
      local line = string.format("  %s %s", tag, f.path)
      table.insert(lines, line)
      table.insert(marks, { #lines - 1, 2, 2 + #tag, hl_group })
      line_to_file[#lines] = f
    end
  end

  table.insert(lines, "")
  local footer = "[<CR> diff vs parent · o open · r refresh · y yank · ? help · q close]"
  table.insert(lines, footer)
  table.insert(marks, { #lines - 1, 0, #footer, "OrdinalityFooter" })

  return lines, marks, line_to_file
end

---@param rev table
---@param repo_root string
---@param initial_data table|nil
---@param opts { repo_root?: string, env?: table, origin_win?: integer, parent_win?: integer, async?: boolean }|nil
---@return integer bufnr, integer winid
local function open_revision_details_window(rev, repo_root, initial_data, opts)
  local cli_opts = { repo_root = repo_root, env = opts and opts.env }

  local controller = window.create_managed_window({
    title = "Revision Details",
    filetype = "ordinality-show",
    repo_root = repo_root,
    origin_win = opts and opts.origin_win,
    parent_win = opts and opts.parent_win,
    initial_data = initial_data,
    fetch_async = function(on_done)
      cli.show_async(rev.revision, cli_opts, on_done)
    end,
    render = function(shown)
      return render_revision_details_lines(rev, shown)
    end,
    help_items = {
      { "<CR>", "Open side-by-side diff vs first parent" },
      { "o", "Open file in previous editing window" },
      { "r", "Refresh revision details asynchronously" },
      { "y", "Yank selected file path (or change ID)" },
      { "?", "Toggle this keymap legend" },
      { "q", "Close window" },
    },
    get_open_path = function(row, line_map)
      local f = line_map[row]
      return f and f.path or nil
    end,
    get_yank_value = function(row, line_map)
      local f = line_map[row]
      if f and window.is_non_empty_str(f.path) then
        return f.path
      end
      return rev.change_id or rev.revision
    end,
  })

  vim.keymap.set("n", "<CR>", function()
    local row = controller.current_row()
    local f = row and controller.state.line_map[row]
    if not f or not window.is_non_empty_str(f.path) then
      return
    end
    local shown = controller.state.data
    local parent_rev = (rev.parents and rev.parents[1])
      or (shown and shown.parents and shown.parents[1])
      or nil
    local diff_opts = vim.tbl_extend("force", opts or {}, {
      status = f.change,
      from_path = window.is_non_empty_str(f.old_path) and f.old_path or nil,
      to_path = f.path,
    })
    if opts and opts.async then
      diff.open_file_diff_async(repo_root, f.path, parent_rev, rev.revision, diff_opts)
    else
      diff.open_file_diff(repo_root, f.path, parent_rev, rev.revision, diff_opts)
    end
  end, { buffer = controller.bufnr, silent = true, desc = "Open side-by-side diff for changed file" })

  return controller.bufnr, controller.winid
end

--- Open interactive Revision Details window for `rev`, allowing `<CR>` diff drill-down.
---@param rev table
---@param opts { repo_root?: string, env?: table, origin_win?: integer, parent_win?: integer, async?: boolean }|nil
---@return integer|nil bufnr, integer|nil winid, string|nil err
function M.open_revision_details(rev, opts)
  local repo_root = (opts and opts.repo_root) or cli.find_repo_root()
  if not repo_root then
    return nil, nil, "Not inside an Ordinality (.ord) repository."
  end
  local cli_opts = { repo_root = repo_root, env = opts and opts.env }

  local initial_data = nil
  if not (opts and opts.async) then
    local shown, show_err = cli.show(rev.revision, cli_opts)
    if show_err or not shown then
      return nil, nil, show_err or "Failed to show revision."
    end
    initial_data = shown
  end

  local bufnr, winid = open_revision_details_window(rev, repo_root, initial_data, opts)
  return bufnr, winid, nil
end

---@param data table
---@return string[] lines, table[] marks, table line_to_rev

M.open_revision_details_window = open_revision_details_window

return M
