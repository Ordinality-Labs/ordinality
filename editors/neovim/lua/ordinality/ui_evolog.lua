local cli = require("ordinality.cli")

local evolog_views = {}

---@param M table
---@param ctx table
function evolog_views.attach(M, ctx)
  local ui_generations = ctx.ui_generations
  local next_generation = ctx.next_generation
  local is_non_empty_str = ctx.is_non_empty_str
  local change_tag_and_hl = ctx.change_tag_and_hl
  local format_file_stat_suffix = ctx.format_file_stat_suffix
  local create_managed_window = ctx.create_managed_window
  local open_revision_details_window = ctx.open_revision_details_window

  ---@param entry table|nil
  ---@return string|nil
  local function first_predecessor(entry)
    if type(entry) ~= "table" or type(entry.predecessors) ~= "table" then
      return nil
    end
    for _, p in ipairs(entry.predecessors) do
      if type(p) == "string" then
        local trimmed = vim.trim(p)
        if trimmed ~= "" then
          return trimmed
        end
      end
    end
    return nil
  end

  ---@param entry table
  ---@param from_rev string
  ---@param data table
  ---@return string[] lines, table[] marks, table line_to_file
  local function render_evolog_diff_lines(entry, from_rev, data)
    local actual_from = is_non_empty_str(data.from) and data.from or from_rev
    local actual_to = is_non_empty_str(data.to) and data.to or entry.revision
    local from_short = cli.short_id(actual_from, 10)
    local to_short = cli.short_id(actual_to, 10)
    local chg_short = is_non_empty_str(entry.change_id) and cli.short_id(entry.change_id, 10) or nil

    local hdr_prefix = "Evolution Interdiff "
    local hdr_arrow = " → "
    local header = hdr_prefix .. from_short .. hdr_arrow .. to_short
    local marks = {
      { 0, 0, #hdr_prefix, "OrdinalityHeader" },
      { 0, #hdr_prefix, #hdr_prefix + #from_short, "OrdinalityRevisionId" },
      { 0, #hdr_prefix + #from_short, #hdr_prefix + #from_short + #hdr_arrow, "OrdinalityHeader" },
      { 0, #hdr_prefix + #from_short + #hdr_arrow, #header, "OrdinalityRevisionId" },
    }
    if chg_short then
      local chg_mid = " (Change "
      local chg_start = #header + #chg_mid
      header = header .. chg_mid .. chg_short .. ")"
      table.insert(marks, { 0, chg_start - #chg_mid, chg_start, "OrdinalityHeader" })
      table.insert(marks, { 0, chg_start, chg_start + #chg_short, "OrdinalityChangeId" })
      table.insert(marks, { 0, #header - 1, #header, "OrdinalityHeader" })
    end

    local lines = { header }
    local raw_desc = is_non_empty_str(entry.description) and entry.description or ""
    if raw_desc == "" then
      table.insert(lines, "(no description)")
      table.insert(marks, { #lines - 1, 0, #lines[#lines], "OrdinalityDim" })
    else
      for _, desc_line in ipairs(vim.split(raw_desc:gsub("\r\n", "\n"), "\n", { plain = true })) do
        table.insert(lines, desc_line)
      end
    end

    local sep = string.rep("─", 72)
    table.insert(lines, sep)
    table.insert(marks, { #lines - 1, 0, #sep, "OrdinalitySeparator" })

    local line_to_file = {}
    local files = type(data.files) == "table" and data.files or {}
    if #files == 0 then
      local empty_line = "  (no file changes)"
      table.insert(lines, empty_line)
      table.insert(marks, { #lines - 1, 0, #empty_line, "OrdinalityDim" })
    else
      local sec = string.format("Changed Files (%d):", #files)
      table.insert(lines, sec)
      table.insert(marks, { #lines - 1, 0, #sec, "OrdinalitySection" })
      for _, f in ipairs(files) do
        local tag, hl_group = change_tag_and_hl(f.change)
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

  ---@param entry table
  ---@param from_rev string
  ---@param repo_root string
  ---@param initial_data table|nil
  ---@param opts { repo_root?: string, env?: table, origin_win?: integer, parent_win?: integer, async?: boolean }|nil
  ---@return integer bufnr, integer winid
  local function open_evolog_diff_window(entry, from_rev, repo_root, initial_data, opts)
    local cli_opts = { repo_root = repo_root, env = opts and opts.env }
    local diff_query = { from = from_rev, to = entry.revision, stat = true }

    local controller = create_managed_window({
      title = "Evolution Interdiff",
      filetype = "ordinality-evolog-diff",
      repo_root = repo_root,
      origin_win = opts and opts.origin_win,
      parent_win = opts and opts.parent_win,
      initial_data = initial_data,
      fetch_async = function(on_done)
        cli.diff_async(diff_query, cli_opts, on_done)
      end,
      render = function(data)
        return render_evolog_diff_lines(entry, from_rev, data)
      end,
      help_items = {
        { "<CR>", "Open side-by-side interdiff for selected file" },
        { "o", "Open file in previous editing window" },
        { "r", "Refresh predecessor interdiff asynchronously" },
        { "y", "Yank selected file path (or revision ID)" },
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
        return entry.revision or entry.change_id
      end,
    })

    vim.keymap.set("n", "<CR>", function()
      local row = controller.current_row()
      local f = row and controller.state.line_map[row]
      if not f or not is_non_empty_str(f.path) then
        return
      end
      local data = controller.state.data or {}
      local actual_from = is_non_empty_str(data.from) and data.from or from_rev
      local actual_to = is_non_empty_str(data.to) and data.to or entry.revision
      local diff_opts = vim.tbl_extend("force", opts or {}, {
        status = f.change,
        from_path = is_non_empty_str(f.old_path) and f.old_path or nil,
        to_path = f.path,
      })
      if opts and opts.async then
        M.open_file_diff_async(repo_root, f.path, actual_from, actual_to, diff_opts)
      else
        M.open_file_diff(repo_root, f.path, actual_from, actual_to, diff_opts)
      end
    end, { buffer = controller.bufnr, silent = true, desc = "Open side-by-side interdiff for file" })

    return controller.bufnr, controller.winid
  end

  --- Open interactive Evolution Interdiff window (`ord diff --from <pred> --to <rev> --stat --json`).
  ---@param entry table
  ---@param from_rev string
  ---@param opts { repo_root?: string, env?: table, origin_win?: integer, parent_win?: integer, async?: boolean }|nil
  ---@return integer|nil bufnr, integer|nil winid, string|nil err
  function M.open_evolog_diff(entry, from_rev, opts)
    local repo_root = (opts and opts.repo_root) or cli.find_repo_root()
    if not repo_root then
      return nil, nil, "Not inside an Ordinality (.ord) repository."
    end
    local cli_opts = { repo_root = repo_root, env = opts and opts.env }
    local initial_data = nil
    if not (opts and opts.async) then
      local data, err = cli.diff({ from = from_rev, to = entry.revision, stat = true }, cli_opts)
      if err or not data then
        return nil, nil, err or "Failed to load predecessor interdiff."
      end
      initial_data = data
    end
    local bufnr, winid = open_evolog_diff_window(entry, from_rev, repo_root, initial_data, opts)
    return bufnr, winid, nil
  end

  --- Open interactive Evolution Interdiff window asynchronously with generation guard.
  ---@param entry table
  ---@param from_rev string
  ---@param opts { repo_root?: string, env?: table, origin_win?: integer, parent_win?: integer }|nil
  ---@param callback fun(bufnr: integer|nil, winid: integer|nil, err: string|nil)|nil
  ---@return integer|nil generation
  function M.open_evolog_diff_async(entry, from_rev, opts, callback)
    local repo_root = (opts and opts.repo_root) or cli.find_repo_root()
    if not repo_root then
      if callback then
        vim.schedule(function()
          callback(nil, nil, "Not inside an Ordinality (.ord) repository.")
        end)
      end
      return nil
    end
    local expected_gen = next_generation("evolog_diff")
    local cli_opts = { repo_root = repo_root, env = opts and opts.env }
    local async_opts = vim.tbl_extend("force", opts or {}, { async = true })
    cli.diff_async({ from = from_rev, to = entry.revision, stat = true }, cli_opts, function(data, err)
      if ui_generations.evolog_diff ~= expected_gen then
        if callback then
          callback(nil, nil, "stale")
        end
        return
      end
      if err or not data then
        if callback then
          callback(nil, nil, err or "Failed to load predecessor interdiff.")
        end
        return
      end
      local bufnr, winid = open_evolog_diff_window(entry, from_rev, repo_root, data, async_opts)
      if callback then
        callback(bufnr, winid, nil)
      end
    end)
    return expected_gen
  end

  ---@param target_rev string
  ---@param data table
  ---@param diff_mode string|nil
  ---@return string[] lines, table[] marks, table line_to_entry
  local function render_evolog_lines(target_rev, data, diff_mode)
    local mode = (diff_mode == "parent") and "parent" or "predecessor"
    local entries = (type(data) == "table" and type(data.entries) == "table") and data.entries or {}
    local chg_label = (#entries > 0 and is_non_empty_str(entries[1].change_id))
        and cli.short_id(entries[1].change_id, 12)
      or nil
    local hdr_prefix = "Ordinality Evolution Log"
    local header = hdr_prefix
    local marks = {}
    if chg_label then
      local mid = " — "
      local rev_suffix = " (" .. tostring(target_rev) .. ")"
      header = hdr_prefix .. mid .. chg_label .. rev_suffix
      table.insert(marks, { 0, 0, #hdr_prefix + #mid, "OrdinalityHeader" })
      table.insert(marks, { 0, #hdr_prefix + #mid, #hdr_prefix + #mid + #chg_label, "OrdinalityChangeId" })
      table.insert(marks, { 0, #hdr_prefix + #mid + #chg_label, #header, "OrdinalityDim" })
    else
      header = hdr_prefix .. " (" .. tostring(target_rev) .. ")"
      table.insert(marks, { 0, 0, #header, "OrdinalityHeader" })
    end

    local sep = string.rep("─", 76)
    local lines = { header, sep }
    table.insert(marks, { 1, 0, #sep, "OrdinalitySeparator" })

    local line_to_entry = {}
    if #entries == 0 then
      local empty_line = "  (no evolution entries found)"
      table.insert(lines, empty_line)
      table.insert(marks, { #lines - 1, 0, #empty_line, "OrdinalityDim" })
    else
      for _, entry in ipairs(entries) do
        local is_wc = entry.is_working_copy == true
        local marker = is_wc and "@" or "o"
        local marker_hl = is_wc and "OrdinalityWorkingCopy" or "OrdinalityGlyph"
        local rev_short = cli.short_id(entry.revision, 8)
        local op_type = is_non_empty_str(entry.op_type) and entry.op_type or "unknown"
        local op_col = string.format("%-14s", op_type:sub(1, 14))
        local ts = (type(entry.timestamp) == "string" and entry.timestamp:sub(1, 19)) or ""
        local signer = (is_non_empty_str(entry.signer) and entry.signer or ""):sub(1, 18)
        local signer_col = string.format("%-18s", signer)

        local tag_str = ""
        if type(entry.tags) == "table" and #entry.tags > 0 then
          tag_str = " [" .. table.concat(entry.tags, ", ") .. "]"
        end

        local raw_desc = is_non_empty_str(entry.description) and entry.description or ""
        local first_line = vim.split(raw_desc, "\n", { plain = true })[1]
        local is_empty_desc = not is_non_empty_str(first_line)
        if is_empty_desc then
          first_line = "(no description)"
        end

        local line = string.format("%s %s  %s  %s  %s%s  %s", marker, rev_short, op_col, ts, signer_col, tag_str, first_line)
        table.insert(lines, line)

        local row0 = #lines - 1
        local pos = 0
        table.insert(marks, { row0, pos, pos + #marker, marker_hl })
        pos = pos + #marker + 1
        table.insert(marks, { row0, pos, pos + #rev_short, "OrdinalityRevisionId" })
        pos = pos + #rev_short + 2
        table.insert(marks, { row0, pos, pos + #op_col, "OrdinalitySection" })
        pos = pos + #op_col + 2
        if #ts > 0 then
          table.insert(marks, { row0, pos, pos + #ts, "OrdinalityDate" })
        end
        pos = pos + #ts + 2
        if #signer > 0 then
          table.insert(marks, { row0, pos, pos + #signer, "OrdinalitySigner" })
        end
        pos = pos + #signer_col
        if #tag_str > 0 then
          table.insert(marks, { row0, pos + 1, pos + #tag_str, "OrdinalityTag" })
          pos = pos + #tag_str
        end
        pos = pos + 2
        if is_empty_desc then
          table.insert(marks, { row0, pos, pos + #first_line, "OrdinalityDim" })
        end

        line_to_entry[#lines] = entry
      end
    end

    table.insert(lines, "")
    local cr_label = (mode == "predecessor") and "interdiff" or "parent diff"
    local footer = string.format("[<CR> %s · m mode:%s · r refresh · y yank · ? help · q close]", cr_label, mode)
    table.insert(lines, footer)
    table.insert(marks, { #lines - 1, 0, #footer, "OrdinalityFooter" })

    return lines, marks, line_to_entry
  end

  ---@param repo_root string
  ---@param revision string
  ---@param initial_data table|nil
  ---@param opts { repo_root?: string, limit?: integer, env?: table, origin_win?: integer, parent_win?: integer, async?: boolean, diff_mode?: string }|nil
  ---@return integer bufnr, integer winid
  local function open_evolog_window(repo_root, revision, initial_data, opts)
    local cli_opts = {
      repo_root = repo_root,
      env = opts and opts.env,
      limit = opts and opts.limit,
    }
    local diff_mode = (opts and opts.diff_mode == "parent") and "parent" or "predecessor"

    local controller = create_managed_window({
      title = "Ordinality Evolution Log",
      filetype = "ordinality-evolog",
      repo_root = repo_root,
      origin_win = opts and opts.origin_win,
      parent_win = opts and opts.parent_win,
      initial_data = initial_data,
      fetch_async = function(on_done)
        cli.evolog_async(revision, cli_opts, on_done)
      end,
      render = function(data)
        return render_evolog_lines(revision, data, diff_mode)
      end,
      help_items = {
        { "<CR>", "Open predecessor interdiff (or parent details if mode=parent / no predecessor)" },
        { "m", "Toggle diff mode between predecessor interdiff and parent diff" },
        { "r", "Refresh evolution log asynchronously in place" },
        { "y", "Yank selected revision ID or change ID" },
        { "?", "Toggle this keymap legend" },
        { "q", "Close window" },
      },
      get_yank_value = function(row, line_map)
        local entry = line_map[row]
        if not entry then
          return nil
        end
        return (is_non_empty_str(entry.revision) and entry.revision)
          or (is_non_empty_str(entry.change_id) and entry.change_id)
          or nil
      end,
    })

    local bufnr = controller.bufnr

    vim.keymap.set("n", "m", function()
      diff_mode = (diff_mode == "predecessor") and "parent" or "predecessor"
      if controller.state.data then
        controller.render(controller.state.data)
      end
      vim.notify("Ordinality Evolog: diff mode set to " .. diff_mode .. ".", vim.log.levels.INFO)
    end, { buffer = bufnr, silent = true, desc = "Toggle evolog diff mode (predecessor/parent)" })

    vim.keymap.set("n", "<CR>", function()
      local row = controller.current_row()
      local entry = row and controller.state.line_map[row]
      if not entry or not is_non_empty_str(entry.revision) then
        return
      end
      local detail_opts = {
        repo_root = repo_root,
        env = opts and opts.env,
        origin_win = controller.origin_win,
        parent_win = controller.winid,
        async = opts and opts.async,
      }
      local pred = first_predecessor(entry)
      if diff_mode == "predecessor" and pred then
        if opts and opts.async then
          M.open_evolog_diff_async(entry, pred, detail_opts, function(_, _, diff_err)
            if diff_err and diff_err ~= "stale" then
              vim.notify(diff_err, vim.log.levels.ERROR)
            end
          end)
        else
          local _, _, diff_err = M.open_evolog_diff(entry, pred, detail_opts)
          if diff_err then
            vim.notify(diff_err, vim.log.levels.ERROR)
          end
        end
        return
      end
      if opts and opts.async then
        local expected_show_gen = next_generation("show")
        cli.show_async(entry.revision, { repo_root = repo_root, env = opts and opts.env }, function(shown, show_err)
          if ui_generations.show ~= expected_show_gen then
            return
          end
          if show_err or not shown then
            vim.notify(show_err or "Failed to show revision", vim.log.levels.ERROR)
            return
          end
          open_revision_details_window(entry, repo_root, shown, detail_opts)
        end)
        return
      end
      local _, _, detail_err = M.open_revision_details(entry, detail_opts)
      if detail_err then
        vim.notify(detail_err, vim.log.levels.ERROR)
      end
    end, { buffer = bufnr, silent = true, desc = "Inspect evolution interdiff or revision details" })

    return controller.bufnr, controller.winid
  end

  --- Render Change ID evolution history (`ord evolog -r <rev> --json`) in a managed floating window.
  ---@param revision string|nil
  ---@param opts { repo_root?: string, limit?: integer, env?: table, origin_win?: integer, parent_win?: integer, async?: boolean }|nil
  ---@return integer|nil bufnr, integer|nil winid, string|nil err
  function M.open_evolog(revision, opts)
    local repo_root = (opts and opts.repo_root) or cli.find_repo_root()
    if not repo_root then
      return nil, nil, "Not inside an Ordinality (.ord) repository."
    end
    local target_rev = is_non_empty_str(revision) and revision or "@"
    local cli_opts = {
      repo_root = repo_root,
      env = opts and opts.env,
      limit = opts and opts.limit,
    }

    local initial_data = nil
    if not (opts and opts.async) then
      local data, err = cli.evolog(target_rev, cli_opts)
      if err or not data then
        return nil, nil, err or "Failed to load evolution log."
      end
      initial_data = data
    end

    local bufnr, winid = open_evolog_window(repo_root, target_rev, initial_data, opts)
    return bufnr, winid, nil
  end

  --- Render Change ID evolution history asynchronously in a managed floating window.
  ---@param revision string|nil
  ---@param opts { repo_root?: string, limit?: integer, env?: table, origin_win?: integer, parent_win?: integer }|nil
  ---@param callback fun(bufnr: integer|nil, winid: integer|nil, err: string|nil)|nil
  ---@return integer|nil generation
  function M.open_evolog_async(revision, opts, callback)
    local repo_root = (opts and opts.repo_root) or cli.find_repo_root()
    if not repo_root then
      if callback then
        vim.schedule(function()
          callback(nil, nil, "Not inside an Ordinality (.ord) repository.")
        end)
      end
      return nil
    end
    local target_rev = is_non_empty_str(revision) and revision or "@"
    local expected_gen = next_generation("evolog")
    local async_opts = vim.tbl_extend("force", opts or {}, { async = true })
    local cli_opts = {
      repo_root = repo_root,
      env = opts and opts.env,
      limit = opts and opts.limit,
    }
    cli.evolog_async(target_rev, cli_opts, function(data, err)
      if ui_generations.evolog ~= expected_gen then
        if callback then
          callback(nil, nil, "stale")
        end
        return
      end
      if err or not data then
        if callback then
          callback(nil, nil, err or "Failed to load evolution log.")
        end
        return
      end
      local bufnr, winid = open_evolog_window(repo_root, target_rev, data, async_opts)
      if callback then
        callback(bufnr, winid, nil)
      end
    end)
    return expected_gen
  end
end

return evolog_views
