local cli = require("ordinality.cli")

local ops_views = {}

---@param M table
---@param ctx table
function ops_views.attach(M, ctx)
  local ui_generations = ctx.ui_generations
  local next_generation = ctx.next_generation
  local is_non_empty_str = ctx.is_non_empty_str
  local change_tag_and_hl = ctx.change_tag_and_hl
  local format_file_stat_suffix = ctx.format_file_stat_suffix
  local create_managed_window = ctx.create_managed_window

  ---@param branch table
  ---@return string
  local function format_branch_delta_range(branch)
    local before = is_non_empty_str(branch.before) and cli.short_id(branch.before, 8) or nil
    local after = is_non_empty_str(branch.after) and cli.short_id(branch.after, 8) or nil
    if before and after then
      return before .. " → " .. after
    elseif after then
      return "→ " .. after
    elseif before then
      return before .. " → (deleted)"
    end
    return ""
  end

  --- Format a concise human-readable summary of an `ord op restore --dry-run --json` response.
  ---@param preview table|nil
  ---@return string
  function M.format_op_restore_preview(preview)
    if type(preview) ~= "table" then
      return "Restore operation"
    end
    local op_id = is_non_empty_str(preview.target_op_id) and cli.short_id(preview.target_op_id, 8) or "op"
    local op_type = is_non_empty_str(preview.target_op_type) and preview.target_op_type or "op"
    local sum = type(preview.working_copy_summary) == "table" and preview.working_copy_summary or {}
    local total = tonumber(sum.total) or 0
    local branch_count = type(preview.branches) == "table" and #preview.branches or 0
    local file_desc
    if total == 0 then
      file_desc = "no working copy file changes"
    else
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
      file_desc = string.format("%d file(s): %s", total, detail)
    end
    if branch_count > 0 then
      return string.format("restore %s (%s) — %s, %d branch(es)", op_id, op_type, file_desc, branch_count)
    end
    return string.format("restore %s (%s) — %s", op_id, op_type, file_desc)
  end

  ---@param preview table
  ---@param on_confirm fun()
  ---@param on_cancel fun()
  local function prompt_op_restore_confirmation(preview, on_confirm, on_cancel)
    local summary = M.format_op_restore_preview(preview)
    local choices = {
      { id = "confirm", label = "Confirm: " .. summary },
      { id = "cancel", label = "Cancel" },
    }
    local changed = type(preview.working_copy_changes) == "table" and preview.working_copy_changes or {}
    local branches = type(preview.branches) == "table" and preview.branches or {}
    local prompt_lines = { "Ordinality Op Restore Preview: " .. summary }
    local max_paths = math.min(#changed, 5)
    for i = 1, max_paths do
      local c = changed[i]
      table.insert(prompt_lines, string.format("  [%s] %s", c.action or "change", c.path or ""))
    end
    if #changed > max_paths then
      table.insert(prompt_lines, string.format("  ... and %d more file(s)", #changed - max_paths))
    end
    local max_branches = math.min(#branches, 5)
    for i = 1, max_branches do
      local b = branches[i]
      local range = format_branch_delta_range(b)
      local detail = range ~= "" and (b.status .. " " .. range) or (b.status or "changed")
      table.insert(prompt_lines, string.format("  [branch] %s (%s)", b.name or "", detail))
    end
    if #branches > max_branches then
      table.insert(prompt_lines, string.format("  ... and %d more branch(es)", #branches - max_branches))
    end

    vim.ui.select(choices, {
      prompt = table.concat(prompt_lines, "\n"),
      format_item = function(item)
        return item.label
      end,
    }, function(choice)
      if not choice or choice.id ~= "confirm" then
        vim.notify("Ordinality: op restore cancelled.", vim.log.levels.INFO)
        on_cancel()
        return
      end
      on_confirm()
    end)
  end

  --- Preview an operation restore via `ord op restore --dry-run --json` and confirm with `vim.ui.select`.
  ---@param op_id string
  ---@param opts { repo_root?: string, env?: table }|nil
  ---@param on_done fun(data: table|nil, err: string|nil, cancelled: boolean)|nil
  ---@return table|nil preview, string|nil err
  function M.confirm_op_restore(op_id, opts, on_done)
    local preview, err = cli.op_restore(op_id, { dry_run = true }, opts)
    if err or not preview then
      vim.notify(err or "Failed to preview operation restore.", vim.log.levels.ERROR)
      if on_done then
        on_done(nil, err or "Failed to preview operation restore.", false)
      end
      return nil, err or "Failed to preview operation restore."
    end

    prompt_op_restore_confirmation(preview, function()
      local data, apply_err = cli.op_restore(op_id, { yes = true }, opts)
      if apply_err then
        vim.notify(apply_err, vim.log.levels.ERROR)
        if on_done then
          on_done(nil, apply_err, false)
        end
        return
      end
      vim.notify("Ordinality: operation restored.", vim.log.levels.INFO)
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

  --- Preview and confirm an operation restore asynchronously without blocking Neovim.
  ---@param op_id string
  ---@param opts { repo_root?: string, env?: table }|nil
  ---@param on_done fun(data: table|nil, err: string|nil, cancelled: boolean)|nil
  ---@return integer generation
  function M.confirm_op_restore_async(op_id, opts, on_done)
    local expected_gen = next_generation("confirm_op_restore")
    cli.op_restore_async(op_id, { dry_run = true }, opts, function(preview, err)
      if ui_generations.confirm_op_restore ~= expected_gen then
        if on_done then
          on_done(nil, "stale", false)
        end
        return
      end
      if err or not preview then
        vim.notify(err or "Failed to preview operation restore.", vim.log.levels.ERROR)
        if on_done then
          on_done(nil, err or "Failed to preview operation restore.", false)
        end
        return
      end
      prompt_op_restore_confirmation(preview, function()
        cli.op_restore_async(op_id, { yes = true }, opts, function(data, apply_err)
          if apply_err then
            vim.notify(apply_err, vim.log.levels.ERROR)
            if on_done then
              on_done(nil, apply_err, false)
            end
            return
          end
          vim.notify("Ordinality: operation restored.", vim.log.levels.INFO)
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
  ---@return string[] lines, table[] marks, table line_to_item
  local function render_op_details_lines(data)
    local op_short = cli.short_id(data.op_id, 12)
    local op_type = is_non_empty_str(data.op_type) and data.op_type or "unknown"
    local undone_suffix = data.undone and " [undone]" or ""
    local hdr_prefix = "Operation "
    local hdr_mid = " (" .. op_type .. ")" .. undone_suffix
    local header = hdr_prefix .. op_short .. hdr_mid

    local lines = { header }
    local marks = {
      { 0, 0, #hdr_prefix, "OrdinalityHeader" },
      { 0, #hdr_prefix, #hdr_prefix + #op_short, "OrdinalityRevisionId" },
      { 0, #hdr_prefix + #op_short, #header, data.undone and "OrdinalityDim" or "OrdinalityHeader" },
    }

    if is_non_empty_str(data.timestamp) then
      local ts_line = "Time:   " .. data.timestamp
      table.insert(lines, ts_line)
      table.insert(marks, { #lines - 1, 0, 5, "OrdinalityDim" })
      table.insert(marks, { #lines - 1, 8, #ts_line, "OrdinalityDate" })
    end
    if is_non_empty_str(data.signer) then
      local signer_line = "Signer: " .. data.signer
      table.insert(lines, signer_line)
      table.insert(marks, { #lines - 1, 0, 7, "OrdinalityDim" })
      table.insert(marks, { #lines - 1, 8, #signer_line, "OrdinalitySigner" })
    end
    if is_non_empty_str(data.workload) then
      local wl_line = "Workload: " .. data.workload
      table.insert(lines, wl_line)
      table.insert(marks, { #lines - 1, 0, 9, "OrdinalityDim" })
    end
    if is_non_empty_str(data.agent_run) then
      local run_line = "Agent Run: " .. data.agent_run
      table.insert(lines, run_line)
      table.insert(marks, { #lines - 1, 0, 10, "OrdinalityDim" })
    end

    local sep = string.rep("─", 72)
    table.insert(lines, sep)
    table.insert(marks, { #lines - 1, 0, #sep, "OrdinalitySeparator" })

    local line_to_item = {}
    local has_content = false

    local wc = type(data.working_copy) == "table" and data.working_copy or nil
    if wc then
      local before = is_non_empty_str(wc.before) and cli.short_id(wc.before, 10) or "(none)"
      local after = is_non_empty_str(wc.after) and cli.short_id(wc.after, 10) or "(none)"
      local wc_line
      if wc.changed then
        has_content = true
        wc_line = string.format("Working Copy: %s → %s", before, after)
        table.insert(lines, wc_line)
        table.insert(marks, { #lines - 1, 0, 13, "OrdinalitySection" })
      else
        wc_line = string.format("Working Copy: %s (unchanged)", after)
        table.insert(lines, wc_line)
        table.insert(marks, { #lines - 1, 0, 13, "OrdinalitySection" })
        table.insert(marks, { #lines - 1, 14, #wc_line, "OrdinalityDim" })
      end
    end

    local branches = type(data.branches) == "table" and data.branches or {}
    if #branches > 0 then
      has_content = true
      local sec = string.format("Branches (%d):", #branches)
      table.insert(lines, sec)
      table.insert(marks, { #lines - 1, 0, #sec, "OrdinalitySection" })
      for _, b in ipairs(branches) do
        local range = format_branch_delta_range(b)
        local status = is_non_empty_str(b.status) and b.status or "changed"
        local b_line = range ~= "" and string.format("  %s  %s  %s", b.name or "", status, range)
          or string.format("  %s  %s", b.name or "", status)
        table.insert(lines, b_line)
        local row0 = #lines - 1
        local name_len = #(b.name or "")
        if name_len > 0 then
          table.insert(marks, { row0, 2, 2 + name_len, "OrdinalityRef" })
        end
        line_to_item[#lines] = { kind = "branch", branch = b }
      end
    end

    local created = type(data.created_revisions) == "table" and data.created_revisions or {}
    if #created > 0 then
      has_content = true
      local sec = string.format("Created Revisions (%d):", #created)
      table.insert(lines, sec)
      table.insert(marks, { #lines - 1, 0, #sec, "OrdinalitySection" })
      for _, rev in ipairs(created) do
        local chg = cli.short_id(rev.change_id, 8)
        local rev_short = cli.short_id(rev.revision, 8)
        local raw_desc = is_non_empty_str(rev.description) and rev.description or ""
        local first_line = vim.split(raw_desc, "\n", { plain = true })[1]
        local is_empty = not is_non_empty_str(first_line)
        if is_empty then
          first_line = "(no description)"
        end
        local r_line = string.format("  %s  %s  %s", chg, rev_short, first_line)
        table.insert(lines, r_line)
        local row0 = #lines - 1
        local pos = 2
        table.insert(marks, { row0, pos, pos + #chg, "OrdinalityChangeId" })
        pos = pos + #chg + 2
        table.insert(marks, { row0, pos, pos + #rev_short, "OrdinalityRevisionId" })
        pos = pos + #rev_short + 2
        if is_empty then
          table.insert(marks, { row0, pos, pos + #first_line, "OrdinalityDim" })
        end
        line_to_item[#lines] = { kind = "revision", revision = rev }
      end
    end

    local stat = type(data.stat) == "table" and data.stat or {}
    if #stat > 0 then
      has_content = true
      local sec = string.format("Changed Files (%d):", #stat)
      table.insert(lines, sec)
      table.insert(marks, { #lines - 1, 0, #sec, "OrdinalitySection" })
      for _, f in ipairs(stat) do
        local tag, hl_group = change_tag_and_hl(f.status)
        local suffix = format_file_stat_suffix(f)
        local f_line = suffix and string.format("  %s %s  (%s)", tag, f.path or "", suffix)
          or string.format("  %s %s", tag, f.path or "")
        table.insert(lines, f_line)
        local row0 = #lines - 1
        table.insert(marks, { row0, 2, 2 + #tag, hl_group })
        if suffix then
          table.insert(marks, { row0, #f_line - #suffix - 2, #f_line, "OrdinalityDim" })
        end
        line_to_item[#lines] = { kind = "file", file = f }
      end
    end

    if not has_content then
      local empty_line = "  (no operation details)"
      table.insert(lines, empty_line)
      table.insert(marks, { #lines - 1, 0, #empty_line, "OrdinalityDim" })
    end

    table.insert(lines, "")
    local footer = "[<CR> diff file · o open · r refresh · y yank · ? help · q close]"
    table.insert(lines, footer)
    table.insert(marks, { #lines - 1, 0, #footer, "OrdinalityFooter" })

    return lines, marks, line_to_item
  end

  ---@param op_id string
  ---@param repo_root string
  ---@param initial_data table|nil
  ---@param opts { repo_root?: string, env?: table, origin_win?: integer, parent_win?: integer, async?: boolean }|nil
  ---@return integer bufnr, integer winid
  local function open_op_details_window(op_id, repo_root, initial_data, opts)
    local cli_opts = { repo_root = repo_root, env = opts and opts.env }

    local controller = create_managed_window({
      title = "Operation Details",
      filetype = "ordinality-op-show",
      repo_root = repo_root,
      origin_win = opts and opts.origin_win,
      parent_win = opts and opts.parent_win,
      initial_data = initial_data,
      fetch_async = function(on_done)
        cli.op_show_async(op_id, { stat = true }, cli_opts, on_done)
      end,
      render = render_op_details_lines,
      help_items = {
        { "<CR>", "Open side-by-side diff for selected changed file" },
        { "o", "Open file in previous editing window" },
        { "r", "Refresh operation details asynchronously" },
        { "y", "Yank selected file path, revision ID, or operation ID" },
        { "?", "Toggle this keymap legend" },
        { "q", "Close window" },
      },
      get_open_path = function(row, line_map)
        local item = line_map[row]
        if item and item.kind == "file" and item.file and is_non_empty_str(item.file.path) then
          return item.file.path
        end
        return nil
      end,
      get_yank_value = function(row, line_map, data)
        local item = line_map[row]
        if item and item.kind == "file" and item.file and is_non_empty_str(item.file.path) then
          return item.file.path
        end
        if item and item.kind == "revision" and item.revision then
          return item.revision.revision or item.revision.change_id
        end
        if item and item.kind == "branch" and item.branch and is_non_empty_str(item.branch.name) then
          return item.branch.name
        end
        return (data and data.op_id) or op_id
      end,
    })

    vim.keymap.set("n", "<CR>", function()
      local row = controller.current_row()
      local item = row and controller.state.line_map[row]
      if not item or item.kind ~= "file" or not item.file or not is_non_empty_str(item.file.path) then
        return
      end
      local data = controller.state.data or {}
      local wc = type(data.working_copy) == "table" and data.working_copy or {}
      local from_rev = is_non_empty_str(wc.before) and wc.before or nil
      local to_rev = is_non_empty_str(wc.after) and wc.after or nil
      local f = item.file
      local diff_opts = vim.tbl_extend("force", opts or {}, {
        status = f.status,
        from_path = is_non_empty_str(f.old_path) and f.old_path or nil,
        to_path = f.path,
      })
      if opts and opts.async then
        M.open_file_diff_async(repo_root, f.path, from_rev, to_rev, diff_opts)
      else
        M.open_file_diff(repo_root, f.path, from_rev, to_rev, diff_opts)
      end
    end, { buffer = controller.bufnr, silent = true, desc = "Open side-by-side diff for changed file" })

    return controller.bufnr, controller.winid
  end

  --- Open interactive Operation Details window (`ord op show --stat --json`).
  ---@param op_id string
  ---@param opts { repo_root?: string, env?: table, origin_win?: integer, parent_win?: integer, async?: boolean }|nil
  ---@return integer|nil bufnr, integer|nil winid, string|nil err
  function M.open_op_details(op_id, opts)
    local repo_root = (opts and opts.repo_root) or cli.find_repo_root()
    if not repo_root then
      return nil, nil, "Not inside an Ordinality (.ord) repository."
    end
    local cli_opts = { repo_root = repo_root, env = opts and opts.env }
    local initial_data = nil
    if not (opts and opts.async) then
      local data, err = cli.op_show(op_id, { stat = true }, cli_opts)
      if err or not data then
        return nil, nil, err or "Failed to load operation details."
      end
      initial_data = data
    end
    local bufnr, winid = open_op_details_window(op_id, repo_root, initial_data, opts)
    return bufnr, winid, nil
  end

  --- Open interactive Operation Details window asynchronously with generation guard.
  ---@param op_id string
  ---@param opts { repo_root?: string, env?: table, origin_win?: integer, parent_win?: integer }|nil
  ---@param callback fun(bufnr: integer|nil, winid: integer|nil, err: string|nil)|nil
  ---@return integer|nil generation
  function M.open_op_details_async(op_id, opts, callback)
    local repo_root = (opts and opts.repo_root) or cli.find_repo_root()
    if not repo_root then
      if callback then
        vim.schedule(function()
          callback(nil, nil, "Not inside an Ordinality (.ord) repository.")
        end)
      end
      return nil
    end
    local expected_gen = next_generation("op_show")
    local cli_opts = { repo_root = repo_root, env = opts and opts.env }
    local async_opts = vim.tbl_extend("force", opts or {}, { async = true })
    cli.op_show_async(op_id, { stat = true }, cli_opts, function(data, err)
      if ui_generations.op_show ~= expected_gen then
        if callback then
          callback(nil, nil, "stale")
        end
        return
      end
      if err or not data then
        if callback then
          callback(nil, nil, err or "Failed to load operation details.")
        end
        return
      end
      local bufnr, winid = open_op_details_window(op_id, repo_root, data, async_opts)
      if callback then
        callback(bufnr, winid, nil)
      end
    end)
    return expected_gen
  end

  ---@param query { from: string, to?: string }
  ---@param data table
  ---@return string[] lines, table[] marks, table line_to_file
  local function render_op_diff_lines(query, data)
    local from_op = type(data.from) == "table" and data.from or {}
    local to_op = type(data.to) == "table" and data.to or {}
    local from_id = is_non_empty_str(from_op.op_id) and from_op.op_id or query.from
    local to_id = is_non_empty_str(to_op.op_id) and to_op.op_id or query.to
    local from_short = cli.short_id(from_id, 10)
    local to_label = is_non_empty_str(query.to) and cli.short_id(to_id, 10) or "@"
    local hdr_prefix = "Operation Diff "
    local hdr_arrow = " → "
    local header = hdr_prefix .. from_short .. hdr_arrow .. to_label

    local lines = { header }
    local marks = {
      { 0, 0, #hdr_prefix, "OrdinalityHeader" },
      { 0, #hdr_prefix, #hdr_prefix + #from_short, "OrdinalityRevisionId" },
      { 0, #hdr_prefix + #from_short, #hdr_prefix + #from_short + #hdr_arrow, "OrdinalityHeader" },
      { 0, #hdr_prefix + #from_short + #hdr_arrow, #header, "OrdinalityRevisionId" },
    }

    local from_meta = string.format(
      "From: %s (%s%s)",
      cli.short_id(from_id, 12),
      is_non_empty_str(from_op.op_type) and from_op.op_type or "op",
      is_non_empty_str(from_op.timestamp) and (", " .. from_op.timestamp:sub(1, 19)) or ""
    )
    table.insert(lines, from_meta)
    table.insert(marks, { #lines - 1, 0, 5, "OrdinalityDim" })

    local to_meta = string.format(
      "To:   %s (%s%s)",
      cli.short_id(to_id or "@", 12),
      is_non_empty_str(to_op.op_type) and to_op.op_type or "op",
      is_non_empty_str(to_op.timestamp) and (", " .. to_op.timestamp:sub(1, 19)) or ""
    )
    table.insert(lines, to_meta)
    table.insert(marks, { #lines - 1, 0, 3, "OrdinalityDim" })

    local sep = string.rep("─", 72)
    table.insert(lines, sep)
    table.insert(marks, { #lines - 1, 0, #sep, "OrdinalitySeparator" })

    local wc = type(data.working_copy) == "table" and data.working_copy or nil
    if wc then
      local before = is_non_empty_str(wc.before) and cli.short_id(wc.before, 10) or "(none)"
      local after = is_non_empty_str(wc.after) and cli.short_id(wc.after, 10) or "(none)"
      local wc_line = wc.changed and string.format("Working Copy: %s → %s", before, after)
        or string.format("Working Copy: %s (unchanged)", after)
      table.insert(lines, wc_line)
      table.insert(marks, { #lines - 1, 0, 13, "OrdinalitySection" })
      if not wc.changed then
        table.insert(marks, { #lines - 1, 14, #wc_line, "OrdinalityDim" })
      end
    end

    local branches = type(data.branches) == "table" and data.branches or {}
    if #branches > 0 then
      local sec = string.format("Branches (%d):", #branches)
      table.insert(lines, sec)
      table.insert(marks, { #lines - 1, 0, #sec, "OrdinalitySection" })
      for _, b in ipairs(branches) do
        local range = format_branch_delta_range(b)
        local status = is_non_empty_str(b.status) and b.status or "changed"
        local b_line = range ~= "" and string.format("  %s  %s  %s", b.name or "", status, range)
          or string.format("  %s  %s", b.name or "", status)
        table.insert(lines, b_line)
        local name_len = #(b.name or "")
        if name_len > 0 then
          table.insert(marks, { #lines - 1, 2, 2 + name_len, "OrdinalityRef" })
        end
      end
    end

    local line_to_file = {}
    local stat = type(data.stat) == "table" and data.stat or {}
    if #stat == 0 then
      local empty_line = "  (no changed files)"
      table.insert(lines, empty_line)
      table.insert(marks, { #lines - 1, 0, #empty_line, "OrdinalityDim" })
    else
      local sec = string.format("Changed Files (%d):", #stat)
      table.insert(lines, sec)
      table.insert(marks, { #lines - 1, 0, #sec, "OrdinalitySection" })
      for _, f in ipairs(stat) do
        local tag, hl_group = change_tag_and_hl(f.status)
        local suffix = format_file_stat_suffix(f)
        local f_line = suffix and string.format("  %s %s  (%s)", tag, f.path or "", suffix)
          or string.format("  %s %s", tag, f.path or "")
        table.insert(lines, f_line)
        local row0 = #lines - 1
        table.insert(marks, { row0, 2, 2 + #tag, hl_group })
        if suffix then
          table.insert(marks, { row0, #f_line - #suffix - 2, #f_line, "OrdinalityDim" })
        end
        line_to_file[#lines] = f
      end
    end

    table.insert(lines, "")
    local footer = "[<CR> diff file · o open · r refresh · y yank · ? help · q close]"
    table.insert(lines, footer)
    table.insert(marks, { #lines - 1, 0, #footer, "OrdinalityFooter" })

    return lines, marks, line_to_file
  end

  ---@param query { from: string, to?: string }
  ---@param repo_root string
  ---@param initial_data table|nil
  ---@param opts { repo_root?: string, env?: table, origin_win?: integer, parent_win?: integer, async?: boolean }|nil
  ---@return integer bufnr, integer winid
  local function open_op_diff_window(query, repo_root, initial_data, opts)
    local cli_opts = { repo_root = repo_root, env = opts and opts.env }
    local diff_query = { from = query.from, to = query.to, stat = true }

    local controller = create_managed_window({
      title = "Operation Diff",
      filetype = "ordinality-op-diff",
      repo_root = repo_root,
      origin_win = opts and opts.origin_win,
      parent_win = opts and opts.parent_win,
      initial_data = initial_data,
      fetch_async = function(on_done)
        cli.op_diff_async(diff_query, cli_opts, on_done)
      end,
      render = function(data)
        return render_op_diff_lines(query, data)
      end,
      help_items = {
        { "<CR>", "Open side-by-side diff for selected changed file" },
        { "o", "Open file in previous editing window" },
        { "r", "Refresh operation diff asynchronously" },
        { "y", "Yank selected file path (or operation range)" },
        { "?", "Toggle this keymap legend" },
        { "q", "Close window" },
      },
      get_open_path = function(row, line_map)
        local f = line_map[row]
        return f and is_non_empty_str(f.path) and f.path or nil
      end,
      get_yank_value = function(row, line_map)
        local f = line_map[row]
        if f and is_non_empty_str(f.path) then
          return f.path
        end
        return query.from .. ".." .. (is_non_empty_str(query.to) and query.to or "@")
      end,
    })

    vim.keymap.set("n", "<CR>", function()
      local row = controller.current_row()
      local f = row and controller.state.line_map[row]
      if not f or not is_non_empty_str(f.path) then
        return
      end
      local data = controller.state.data or {}
      local wc = type(data.working_copy) == "table" and data.working_copy or {}
      local from_rev = is_non_empty_str(wc.before) and wc.before or nil
      local to_rev = is_non_empty_str(wc.after) and wc.after or nil
      local diff_opts = vim.tbl_extend("force", opts or {}, {
        status = f.status,
        from_path = is_non_empty_str(f.old_path) and f.old_path or nil,
        to_path = f.path,
      })
      if opts and opts.async then
        M.open_file_diff_async(repo_root, f.path, from_rev, to_rev, diff_opts)
      else
        M.open_file_diff(repo_root, f.path, from_rev, to_rev, diff_opts)
      end
    end, { buffer = controller.bufnr, silent = true, desc = "Open side-by-side diff for changed file" })

    return controller.bufnr, controller.winid
  end

  --- Open interactive Operation Diff window (`ord op diff --from <op1> [--to <op2>] --stat --json`).
  ---@param query { from: string, to?: string }
  ---@param opts { repo_root?: string, env?: table, origin_win?: integer, parent_win?: integer, async?: boolean }|nil
  ---@return integer|nil bufnr, integer|nil winid, string|nil err
  function M.open_op_diff(query, opts)
    local repo_root = (opts and opts.repo_root) or cli.find_repo_root()
    if not repo_root then
      return nil, nil, "Not inside an Ordinality (.ord) repository."
    end
    local cli_opts = { repo_root = repo_root, env = opts and opts.env }
    local initial_data = nil
    if not (opts and opts.async) then
      local data, err = cli.op_diff({ from = query.from, to = query.to, stat = true }, cli_opts)
      if err or not data then
        return nil, nil, err or "Failed to load operation diff."
      end
      initial_data = data
    end
    local bufnr, winid = open_op_diff_window(query, repo_root, initial_data, opts)
    return bufnr, winid, nil
  end

  --- Open interactive Operation Diff window asynchronously with generation guard.
  ---@param query { from: string, to?: string }
  ---@param opts { repo_root?: string, env?: table, origin_win?: integer, parent_win?: integer }|nil
  ---@param callback fun(bufnr: integer|nil, winid: integer|nil, err: string|nil)|nil
  ---@return integer|nil generation
  function M.open_op_diff_async(query, opts, callback)
    local repo_root = (opts and opts.repo_root) or cli.find_repo_root()
    if not repo_root then
      if callback then
        vim.schedule(function()
          callback(nil, nil, "Not inside an Ordinality (.ord) repository.")
        end)
      end
      return nil
    end
    local expected_gen = next_generation("op_diff")
    local cli_opts = { repo_root = repo_root, env = opts and opts.env }
    local async_opts = vim.tbl_extend("force", opts or {}, { async = true })
    cli.op_diff_async({ from = query.from, to = query.to, stat = true }, cli_opts, function(data, err)
      if ui_generations.op_diff ~= expected_gen then
        if callback then
          callback(nil, nil, "stale")
        end
        return
      end
      if err or not data then
        if callback then
          callback(nil, nil, err or "Failed to load operation diff.")
        end
        return
      end
      local bufnr, winid = open_op_diff_window(query, repo_root, data, async_opts)
      if callback then
        callback(bufnr, winid, nil)
      end
    end)
    return expected_gen
  end
end

return ops_views
