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

  local bufnr, winid = window.open_scratch_window("Ordinality Operations", lines, { filetype = "ordinality-ops" })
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
