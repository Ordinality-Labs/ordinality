local cli = require("ordinality.cli")
local history = require("ordinality.ui.history")
local window = require("ordinality.ui.window")

local M = {}

local function render_log_lines(data)
  local header = "Ordinality Revision Log"
  local sep = string.rep("─", 72)
  local lines = { header, sep }
  local marks = {
    { 0, 0, #header, "OrdinalityHeader" },
    { 1, 0, #sep, "OrdinalitySeparator" },
  }
  local line_to_rev = {}
  local revisions = data.revisions or {}

  for _, rev in ipairs(revisions) do
    local glyph = rev.working_copy and "@"
      or (rev.has_conflict and "×" or (#(rev.parents or {}) > 1 and "◈" or "○"))
    local glyph_hl = rev.working_copy and "OrdinalityWorkingCopy"
      or (rev.has_conflict and "OrdinalityConflict" or (#(rev.parents or {}) > 1 and "OrdinalityMerge" or "OrdinalityGlyph"))

    local ref_entries = {}
    for _, b in ipairs(rev.branches or {}) do
      table.insert(ref_entries, { text = b, hl = "OrdinalityRef" })
    end
    for _, rm in ipairs(rev.remotes or {}) do
      table.insert(ref_entries, { text = rm, hl = "OrdinalityRef" })
    end
    for _, t in ipairs(rev.tags or {}) do
      table.insert(ref_entries, { text = "tag:" .. t, hl = "OrdinalityTag" })
    end
    if rev.has_conflict then
      table.insert(ref_entries, { text = "conflict", hl = "OrdinalityConflict" })
    end

    local chg = cli.short_id(rev.change_id, 8)
    local ref_texts = {}
    for _, item in ipairs(ref_entries) do
      table.insert(ref_texts, item.text)
    end
    local ref_str = (#ref_texts > 0) and (" [" .. table.concat(ref_texts, ", ") .. "]") or ""

    local raw_desc = window.is_non_empty_str(rev.description) and rev.description or ""
    local first_line = vim.split(raw_desc, "\n", { plain = true })[1]
    local is_empty_desc = not window.is_non_empty_str(first_line)
    if is_empty_desc then
      first_line = "(no description)"
    end
    local signer = window.is_non_empty_str(rev.signer) and rev.signer or ""
    local line = string.format("%s %s%s %s — %s", glyph, chg, ref_str, first_line, signer)
    table.insert(lines, line)

    local row0 = #lines - 1
    local pos = 0
    table.insert(marks, { row0, pos, pos + #glyph, glyph_hl })
    pos = pos + #glyph + 1
    table.insert(marks, { row0, pos, pos + #chg, "OrdinalityChangeId" })
    pos = pos + #chg

    if #ref_entries > 0 then
      -- Highlight brackets as Ref and each badge with its specific highlight group.
      table.insert(marks, { row0, pos + 1, pos + #ref_str, "OrdinalityRef" })
      local badge_pos = pos + 2 -- skip " ["
      for idx, item in ipairs(ref_entries) do
        table.insert(marks, { row0, badge_pos, badge_pos + #item.text, item.hl })
        badge_pos = badge_pos + #item.text + (idx < #ref_entries and 2 or 0)
      end
      pos = pos + #ref_str
    end

    pos = pos + 1 -- space before description
    if is_empty_desc then
      table.insert(marks, { row0, pos, pos + #first_line, "OrdinalityDim" })
    end
    pos = pos + #first_line
    local dash_prefix = " — "
    if #signer > 0 then
      table.insert(marks, { row0, pos + #dash_prefix, #line, "OrdinalitySigner" })
    end

    line_to_rev[#lines] = rev
  end

  table.insert(lines, "")
  local footer = "[<CR> details · s switch · d describe · y yank · r refresh · ? help · q close]"
  table.insert(lines, footer)
  table.insert(marks, { #lines - 1, 0, #footer, "OrdinalityFooter" })

  return lines, marks, line_to_rev
end

---@param repo_root string
---@param query table
---@param initial_data table|nil
---@param opts { repo_root?: string, limit?: integer, revision?: string, env?: table, async?: boolean, on_mutation?: fun(repo_root: string) }|nil
---@return integer bufnr, integer winid
local function open_log_window(repo_root, query, initial_data, opts)
  local cli_opts = { repo_root = repo_root, env = opts and opts.env }

  local controller = window.create_managed_window({
    title = "Ordinality Log",
    filetype = "ordinality-log",
    repo_root = repo_root,
    initial_data = initial_data,
    fetch_async = function(on_done)
      cli.log_async(query, cli_opts, on_done)
    end,
    render = render_log_lines,
    help_items = {
      { "<CR>", "Open Revision Details (drill down into file diffs)" },
      { "s", "Switch working copy to selected branch/revision" },
      { "d", "Describe selected revision" },
      { "y", "Yank selected change ID" },
      { "r", "Refresh revision log asynchronously in place" },
      { "?", "Toggle this keymap legend" },
      { "q", "Close window" },
    },
    get_yank_value = function(row, line_map)
      local rev = line_map[row]
      return rev and (rev.change_id or rev.revision) or nil
    end,
  })

  local bufnr = controller.bufnr

  vim.keymap.set("n", "<CR>", function()
    local row = controller.current_row()
    local rev = row and controller.state.line_map[row]
    if not rev then
      return
    end
    local detail_opts = {
      repo_root = repo_root,
      env = opts and opts.env,
      origin_win = controller.origin_win,
      parent_win = controller.winid,
      async = opts and opts.async,
    }
    if opts and opts.async then
      local expected_show_gen = window.next_generation("show")
      cli.show_async(rev.revision, cli_opts, function(shown, show_err)
        if window.generations.show ~= expected_show_gen then
          return
        end
        if show_err or not shown then
          vim.notify(show_err or "Failed to show revision", vim.log.levels.ERROR)
          return
        end
        history.open_revision_details_window(rev, repo_root, shown, detail_opts)
      end)
      return
    end
    local _, _, detail_err = history.open_revision_details(rev, detail_opts)
    if detail_err then
      vim.notify(detail_err, vim.log.levels.ERROR)
    end
  end, { buffer = bufnr, silent = true, desc = "Inspect revision changed files" })

  vim.keymap.set("n", "s", function()
    local row = controller.current_row()
    local rev = row and controller.state.line_map[row]
    if not rev then
      return
    end
    local target = rev.revision
    local switch_opts = { detach = true }
    if rev.branches and #rev.branches > 0 then
      target = rev.branches[1]
      switch_opts = {}
    end
    cli.switch_async(target, switch_opts, cli_opts, function(_, err)
      if err then
        vim.notify(err, vim.log.levels.ERROR)
        return
      end
      vim.notify("Ordinality: switched to " .. tostring(target), vim.log.levels.INFO)
      window.notify_mutation(opts, repo_root)
      controller.refresh()
    end)
  end, { buffer = bufnr, silent = true, desc = "Switch to selected revision or branch" })

  vim.keymap.set("n", "d", function()
    local row = controller.current_row()
    local rev = row and controller.state.line_map[row]
    if not rev then
      return
    end
    local default_desc = window.is_non_empty_str(rev.description)
      and vim.split(rev.description, "\n", { plain = true })[1]
      or ""
    vim.ui.input({ prompt = "Ordinality describe message: ", default = default_desc }, function(input)
      if not input or vim.trim(input) == "" then
        return
      end
      cli.describe_async(input, rev.revision, cli_opts, function(_, err)
        if err then
          vim.notify(err, vim.log.levels.ERROR)
          return
        end
        vim.notify("Ordinality: updated description.", vim.log.levels.INFO)
        window.notify_mutation(opts, repo_root)
        controller.refresh()
      end)
    end)
  end, { buffer = bufnr, silent = true, desc = "Describe selected revision and refresh log" })

  return controller.bufnr, controller.winid
end

--- Render repository revision log with compact DAG prefixes and ref badges.
---@param opts { repo_root?: string, limit?: integer, revision?: string, env?: table, async?: boolean, on_mutation?: fun(repo_root: string) }|nil
---@return integer|nil bufnr, integer|nil winid, string|nil err
function M.open_log(opts)
  local repo_root = (opts and opts.repo_root) or cli.find_repo_root()
  if not repo_root then
    return nil, nil, "Not inside an Ordinality (.ord) repository."
  end
  local query = {
    all = not (opts and opts.revision),
    revision = opts and opts.revision,
    limit = (opts and opts.limit) or 50,
  }
  local cli_opts = { repo_root = repo_root, env = opts and opts.env }

  local initial_data = nil
  if not (opts and opts.async) then
    local data, err = cli.log(query, cli_opts)
    if err or not data then
      return nil, nil, err or "Failed to load revision log."
    end
    initial_data = data
  end

  local bufnr, winid = open_log_window(repo_root, query, initial_data, opts)
  return bufnr, winid, nil
end

--- Render repository revision log asynchronously in a floating window.
---@param opts { repo_root?: string, limit?: integer, revision?: string, env?: table, on_mutation?: fun(repo_root: string) }|nil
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
  local query = {
    all = not (opts and opts.revision),
    revision = opts and opts.revision,
    limit = (opts and opts.limit) or 50,
  }
  local expected_gen = window.next_generation("log")
  local async_opts = vim.tbl_extend("force", opts or {}, { async = true })
  cli.log_async(query, { repo_root = repo_root, env = opts and opts.env }, function(data, err)
    if window.generations.log ~= expected_gen then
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
    local bufnr, winid = open_log_window(repo_root, query, data, async_opts)
    if callback then
      callback(bufnr, winid, nil)
    end
  end)
  return expected_gen
end

--- Format a dry-run undo payload (`ord undo --dry-run --json`) into a concise summary string.
---@param preview table|nil
---@return string

return M
