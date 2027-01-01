local cli = require("ordinality.cli")
local diff = require("ordinality.ui.diff")
local ops = require("ordinality.ui.ops")
local window = require("ordinality.ui.window")

local M = {}

local function render_status_lines(data)
  local lines = {}
  local marks = {}
  local line_to_change = {}

  local wc_label = data.working_copy_prefix or cli.short_id(data.working_copy, 8)
  local branch_str = ""
  if data.git and data.git.head and window.is_non_empty_str(data.git.head.branch) then
    branch_str = " (" .. tostring(data.git.head.branch) .. ")"
  end
  local prefix = "Ordinality Status — "
  local wc_part = "@ " .. tostring(wc_label)
  local header = prefix .. wc_part .. branch_str
  table.insert(lines, header)
  table.insert(marks, { 0, 0, #prefix, "OrdinalityHeader" })
  table.insert(marks, { 0, #prefix, #prefix + #wc_part, "OrdinalityWorkingCopy" })
  if branch_str ~= "" then
    table.insert(marks, { 0, #prefix + #wc_part, #header, "OrdinalityRef" })
  end

  local sep = string.rep("─", 56)
  table.insert(lines, sep)
  table.insert(marks, { 1, 0, #sep, "OrdinalitySeparator" })

  local changes = data.changes or {}
  local conflicts = data.conflicts or {}

  if #conflicts > 0 then
    local conf_hdr = string.format("Conflicts (%d):", #conflicts)
    table.insert(lines, conf_hdr)
    table.insert(marks, { #lines - 1, 0, #conf_hdr, "OrdinalityConflict" })
    for _, c in ipairs(conflicts) do
      local kind_label = "[" .. tostring(c.kind or "conflict") .. "]"
      local line = string.format("  ! %s %s", kind_label, c.path)
      table.insert(lines, line)
      local row0 = #lines - 1
      table.insert(marks, { row0, 2, 2 + 2 + #kind_label, "OrdinalityConflict" })
      line_to_change[#lines] = { path = c.path, kind = c.kind }
    end
    table.insert(lines, "")
  end

  if #changes == 0 and #conflicts == 0 then
    local clean_line = "  (working copy clean)"
    table.insert(lines, clean_line)
    table.insert(marks, { #lines - 1, 0, #clean_line, "OrdinalityDim" })
  else
    local chg_hdr = string.format("Working Copy Changes (%d):", #changes)
    table.insert(lines, chg_hdr)
    table.insert(marks, { #lines - 1, 0, #chg_hdr, "OrdinalitySection" })
    for _, c in ipairs(changes) do
      local tag, hl_group = window.change_tag_and_hl(c.kind)
      local line = string.format("  %s %s", tag, c.path)
      table.insert(lines, line)
      table.insert(marks, { #lines - 1, 2, 2 + #tag, hl_group })
      line_to_change[#lines] = { path = c.path, kind = c.kind }
    end
  end

  table.insert(lines, "")
  local footer = "[<CR> diff · o open · r refresh · w save · d describe · u undo · y yank · ? help · q close]"
  table.insert(lines, footer)
  table.insert(marks, { #lines - 1, 0, #footer, "OrdinalityFooter" })

  return lines, marks, line_to_change
end

---@param repo_root string
---@param initial_data table|nil
---@param opts { repo_root?: string, env?: table, async?: boolean, on_mutation?: fun(repo_root: string) }|nil
---@return integer bufnr, integer winid
local function open_status_window(repo_root, initial_data, opts)
  local cli_opts = { repo_root = repo_root, env = opts and opts.env }

  local controller = window.create_managed_window({
    title = "Ordinality Status",
    filetype = "ordinality-status",
    repo_root = repo_root,
    initial_data = initial_data,
    fetch_async = function(on_done)
      cli.status_async(cli_opts, on_done)
    end,
    render = render_status_lines,
    help_items = {
      { "<CR>", "Open side-by-side diff vs @-" },
      { "o", "Open file in previous editing window" },
      { "r", "Refresh status asynchronously in place" },
      { "w", "Save working copy (ord save)" },
      { "d", "Describe working copy (ord describe)" },
      { "u", "Preview and undo last operation (ord undo)" },
      { "y", "Yank selected file path or working-copy change ID" },
      { "?", "Toggle this keymap legend" },
      { "q", "Close window" },
    },
    get_open_path = function(row, line_map)
      local entry = line_map[row]
      return entry and entry.path or nil
    end,
    get_yank_value = function(row, line_map, data)
      local entry = line_map[row]
      if entry and window.is_non_empty_str(entry.path) then
        return entry.path
      end
      if data then
        return data.working_copy or data.working_copy_prefix
      end
      return nil
    end,
  })

  local bufnr = controller.bufnr

  vim.keymap.set("n", "<CR>", function()
    local row = controller.current_row()
    local entry = row and controller.state.line_map[row]
    if entry then
      local diff_opts = vim.tbl_extend("force", opts or {}, { status = entry.kind })
      if opts and opts.async then
        diff.open_file_diff_async(repo_root, entry.path, "@-", nil, diff_opts)
      else
        diff.open_file_diff(repo_root, entry.path, "@-", nil, diff_opts)
      end
    end
  end, { buffer = bufnr, silent = true, desc = "Open diff for changed file" })

  vim.keymap.set("n", "w", function()
    vim.ui.input({ prompt = "Ordinality save message: " }, function(input)
      if not input or vim.trim(input) == "" then
        return
      end
      cli.save_async(input, cli_opts, function(_, err)
        if err then
          vim.notify(err, vim.log.levels.ERROR)
          return
        end
        vim.notify("Ordinality: saved working copy.", vim.log.levels.INFO)
        window.notify_mutation(opts, repo_root)
        controller.refresh()
      end)
    end)
  end, { buffer = bufnr, silent = true, desc = "Save working copy and refresh status" })

  vim.keymap.set("n", "d", function()
    vim.ui.input({ prompt = "Ordinality describe message: " }, function(input)
      if not input or vim.trim(input) == "" then
        return
      end
      cli.describe_async(input, nil, cli_opts, function(_, err)
        if err then
          vim.notify(err, vim.log.levels.ERROR)
          return
        end
        vim.notify("Ordinality: updated description.", vim.log.levels.INFO)
        window.notify_mutation(opts, repo_root)
        controller.refresh()
      end)
    end)
  end, { buffer = bufnr, silent = true, desc = "Describe working copy and refresh status" })

  vim.keymap.set("n", "u", function()
    ops.confirm_undo_async({}, cli_opts, function(data, err, cancelled)
      if cancelled or err or not data then
        return
      end
      window.notify_mutation(opts, repo_root)
      controller.refresh()
    end)
  end, { buffer = bufnr, silent = true, desc = "Preview and undo last operation and refresh status" })

  return controller.bufnr, controller.winid
end

--- Render working copy status in a floating window.
---@param opts { repo_root?: string, env?: table, async?: boolean, on_mutation?: fun(repo_root: string) }|nil
---@return integer|nil bufnr, integer|nil winid, string|nil err
function M.open_status(opts)
  local repo_root = (opts and opts.repo_root) or cli.find_repo_root()
  if not repo_root then
    return nil, nil, "Not inside an Ordinality (.ord) repository."
  end
  local cli_opts = { repo_root = repo_root, env = opts and opts.env }

  local initial_data = nil
  if not (opts and opts.async) then
    local data, err = cli.status(cli_opts)
    if err or not data then
      return nil, nil, err or "Failed to query ord status."
    end
    initial_data = data
  end

  local bufnr, winid = open_status_window(repo_root, initial_data, opts)
  return bufnr, winid, nil
end

--- Render working copy status asynchronously in a floating window.
---@param opts { repo_root?: string, env?: table, on_mutation?: fun(repo_root: string) }|nil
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
  local expected_gen = window.next_generation("status")
  local async_opts = vim.tbl_extend("force", opts or {}, { async = true })
  cli.status_async({ repo_root = repo_root, env = opts and opts.env }, function(data, err)
    if window.generations.status ~= expected_gen then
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
    local bufnr, winid = open_status_window(repo_root, data, async_opts)
    if callback then
      callback(bufnr, winid, nil)
    end
  end)
  return expected_gen
end

---@param rel_path string
---@param data table
---@return string[] lines, table[] marks, table line_to_rev

return M
