local cli = require("ordinality.cli")
local window = require("ordinality.ui.window")

local M = {}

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
  local expected_gen = window.next_generation("confirm_undo")
  cli.undo_async({ op = undo_opts.op, dry_run = true }, opts, function(preview, err)
    if window.generations.confirm_undo ~= expected_gen then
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

---@param data table
---@return string[] lines, table[] marks, table line_to_op
local function render_ops_lines(data)
  local header = "Ordinality Operations"
  local sep = string.rep("─", 76)
  local lines = { header, sep }
  local marks = {
    { 0, 0, #header, "OrdinalityHeader" },
    { 1, 0, #sep, "OrdinalitySeparator" },
  }
  local line_to_op = {}
  local operations = data.operations or {}
  if #operations == 0 then
    local empty_line = "  (no operations recorded)"
    table.insert(lines, empty_line)
    table.insert(marks, { #lines - 1, 0, #empty_line, "OrdinalityDim" })
  else
    for _, op in ipairs(operations) do
      local op_short = cli.short_id(op.op_id, 8)
      local op_type = op.op_type or "unknown"
      local op_type_col = string.format("%-14s", op_type)
      local signer = (window.is_non_empty_str(op.signer) and op.signer or ""):sub(1, 18)
      local signer_col = string.format("%-18s", signer)
      local ts = (type(op.timestamp) == "string" and op.timestamp:sub(1, 19)) or ""
      local undone_tag = op.undone and " [undone]" or ""
      local line = string.format("  %s  %s  %s  %s%s", op_short, op_type_col, signer_col, ts, undone_tag)
      table.insert(lines, line)
      local row0 = #lines - 1
      if op.undone then
        table.insert(marks, { row0, 0, #line, "OrdinalityDim" })
      else
        local pos = 2
        table.insert(marks, { row0, pos, pos + #op_short, "OrdinalityRevisionId" })
        pos = pos + #op_short + 2
        table.insert(marks, { row0, pos, pos + #op_type_col, "OrdinalitySection" })
        pos = pos + #op_type_col + 2
        if #signer > 0 then
          table.insert(marks, { row0, pos, pos + #signer, "OrdinalitySigner" })
        end
        pos = pos + #signer_col + 2
        if #ts > 0 then
          table.insert(marks, { row0, pos, pos + #ts, "OrdinalityDate" })
        end
      end
      line_to_op[#lines] = op
    end
  end
  table.insert(lines, "")
  local footer = "[<CR> preview & undo · r refresh · y yank · ? help · q close]"
  table.insert(lines, footer)
  table.insert(marks, { #lines - 1, 0, #footer, "OrdinalityFooter" })

  return lines, marks, line_to_op
end

---@param repo_root string
---@param initial_data table|nil
---@param opts { repo_root?: string, limit?: integer, env?: table, on_undo?: fun(data: table, repo_root?: string), on_mutation?: fun(repo_root: string), async?: boolean }|nil
---@return integer bufnr, integer winid
local function render_ops_window(repo_root, initial_data, opts)
  local cli_opts = { repo_root = repo_root, env = opts and opts.env }
  local query = { limit = (opts and opts.limit) or 50 }

  local controller = window.create_managed_window({
    title = "Ordinality Operations",
    filetype = "ordinality-ops",
    repo_root = repo_root,
    initial_data = initial_data,
    fetch_async = function(on_done)
      cli.op_log_async(query, cli_opts, on_done)
    end,
    render = render_ops_lines,
    help_items = {
      { "<CR>", "Preview and undo selected operation (ord undo --op)" },
      { "r", "Refresh operations log asynchronously in place" },
      { "y", "Yank selected operation ID" },
      { "?", "Toggle this keymap legend" },
      { "q", "Close window" },
    },
    get_yank_value = function(row, line_map)
      local op = line_map[row]
      return op and op.op_id or nil
    end,
  })

  local bufnr = controller.bufnr

  vim.keymap.set("n", "<CR>", function()
    local row = controller.current_row()
    local op = row and controller.state.line_map[row]
    if not op or not op.op_id then
      return
    end
    local function handle_undo(undo_data, undo_err, cancelled)
      if not cancelled and not undo_err and undo_data then
        window.notify_mutation(opts, repo_root)
        if opts and type(opts.on_undo) == "function" then
          opts.on_undo(undo_data, repo_root)
        end
        controller.refresh()
      end
    end
    if opts and opts.async then
      M.confirm_undo_async({ op = op.op_id }, cli_opts, handle_undo)
    else
      M.confirm_undo({ op = op.op_id }, cli_opts, handle_undo)
    end
  end, { buffer = bufnr, silent = true, desc = "Preview and undo selected operation" })

  return controller.bufnr, controller.winid
end

--- Render repository operation log (`ord op log --json`) in a floating browser.
--- Pressing `<CR>` previews and confirms `ord undo --op <id>`.
---@param opts { repo_root?: string, limit?: integer, env?: table, on_undo?: fun(data: table, repo_root?: string), on_mutation?: fun(repo_root: string), async?: boolean }|nil
---@return integer|nil bufnr, integer|nil winid, string|nil err
function M.open_ops(opts)
  local repo_root = (opts and opts.repo_root) or cli.find_repo_root()
  if not repo_root then
    return nil, nil, "Not inside an Ordinality (.ord) repository."
  end
  local cli_opts = { repo_root = repo_root, env = opts and opts.env }
  local initial_data = nil
  if not (opts and opts.async) then
    local data, err = cli.op_log({ limit = (opts and opts.limit) or 50 }, cli_opts)
    if err or not data then
      return nil, nil, err or "Failed to load operation log."
    end
    initial_data = data
  end
  local bufnr, winid = render_ops_window(repo_root, initial_data, opts)
  return bufnr, winid, nil
end

--- Render repository operation log asynchronously in a floating browser.
---@param opts { repo_root?: string, limit?: integer, env?: table, on_undo?: fun(data: table, repo_root?: string), on_mutation?: fun(repo_root: string) }|nil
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
  local expected_gen = window.next_generation("ops")
  local cli_opts = { repo_root = repo_root, env = opts and opts.env }
  local async_opts = vim.tbl_extend("force", opts or {}, { async = true })
  cli.op_log_async({ limit = (opts and opts.limit) or 50 }, cli_opts, function(data, err)
    if window.generations.ops ~= expected_gen then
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
