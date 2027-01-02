local cli = require("ordinality.cli")
local highlights = require("ordinality.highlights")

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

M.namespace = vim.api.nvim_create_namespace("ordinality_ui")

highlights.setup()

---@param lines string[]|nil
---@return string[]
local function normalize_lines(lines)
  local normalized = {}
  for _, line in ipairs(lines or {}) do
    local text = tostring(line):gsub("\r\n", "\n")
    if text:find("\n", 1, true) then
      for _, part in ipairs(vim.split(text, "\n", { plain = true })) do
        table.insert(normalized, part)
      end
    else
      table.insert(normalized, text)
    end
  end
  return normalized
end

---@param v any
---@return boolean
local function is_non_empty_str(v)
  return type(v) == "string" and v ~= ""
end

---@param kind string|nil
---@return string tag, string hl_group
local function change_tag_and_hl(kind)
  if kind == "added" then
    return "A", "OrdinalityAdded"
  elseif kind == "deleted" then
    return "D", "OrdinalityDeleted"
  elseif kind == "renamed" then
    return "R", "OrdinalityModified"
  end
  return "M", "OrdinalityModified"
end

---@param bufnr integer
---@param marks table[]
local function apply_extmarks(bufnr, marks)
  if not vim.api.nvim_buf_is_valid(bufnr) then
    return
  end
  vim.api.nvim_buf_clear_namespace(bufnr, M.namespace, 0, -1)
  local line_count = vim.api.nvim_buf_line_count(bufnr)
  for _, m in ipairs(marks or {}) do
    local row = m[1]
    local col_start = m[2]
    local col_end = m[3]
    local hl_group = m[4]
    if row >= 0 and row < line_count and col_end > col_start and hl_group then
      local line_text = vim.api.nvim_buf_get_lines(bufnr, row, row + 1, false)[1] or ""
      local max_col = #line_text
      local s = math.min(col_start, max_col)
      local e = math.min(col_end, max_col)
      if e > s then
        vim.api.nvim_buf_set_extmark(bufnr, M.namespace, row, s, {
          end_row = row,
          end_col = e,
          hl_group = hl_group,
        })
      end
    end
  end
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
---@param close_wins integer[]
---@param repo_root string
---@param rel_path string
---@return boolean
local function open_file_in_origin(origin_win, close_wins, repo_root, rel_path)
  local abs_path = repo_root .. "/" .. rel_path
  if vim.fn.filereadable(abs_path) ~= 1 then
    vim.notify("File does not exist on disk: " .. rel_path, vim.log.levels.WARN)
    return false
  end
  local target_win = find_origin_win(origin_win)
  for _, w in ipairs(close_wins or {}) do
    if w and vim.api.nvim_win_is_valid(w) then
      pcall(vim.api.nvim_win_close, w, true)
    end
  end
  if target_win and vim.api.nvim_win_is_valid(target_win) then
    vim.api.nvim_set_current_win(target_win)
  else
    vim.cmd("enew")
  end
  vim.cmd("edit " .. vim.fn.fnameescape(abs_path))
  return true
end

---@param line_count integer
---@return table
local function compute_float_layout(line_count)
  local columns = vim.o.columns
  local total_lines = vim.o.lines
  local width = math.max(40, math.floor(columns * 0.78))
  local height = math.max(10, math.min(line_count + 2, math.floor(total_lines * 0.72)))
  local row = math.max(1, math.floor((total_lines - height) / 2))
  local col = math.max(1, math.floor((columns - width) / 2))
  return {
    relative = "editor",
    width = width,
    height = height,
    row = row,
    col = col,
  }
end

---@param title string
---@param lines string[]
---@param opts { filetype?: string, floating?: boolean, highlights?: table[] }|nil
---@return integer bufnr, integer winid
function M.open_scratch_window(title, lines, opts)
  opts = opts or {}
  highlights.setup()
  local safe_lines = normalize_lines(lines)
  local bufnr = vim.api.nvim_create_buf(false, true)
  vim.bo[bufnr].buftype = "nofile"
  vim.bo[bufnr].bufhidden = "wipe"
  vim.bo[bufnr].swapfile = false
  vim.bo[bufnr].filetype = opts.filetype or "ordinality"
  vim.api.nvim_buf_set_lines(bufnr, 0, -1, false, safe_lines)
  vim.bo[bufnr].modifiable = false

  local winid
  if opts.floating ~= false then
    local layout = compute_float_layout(#safe_lines)
    winid = vim.api.nvim_open_win(bufnr, true, {
      relative = layout.relative,
      width = layout.width,
      height = layout.height,
      row = layout.row,
      col = layout.col,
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

  if opts.highlights then
    apply_extmarks(bufnr, opts.highlights)
  end

  vim.keymap.set("n", "q", function()
    if vim.api.nvim_win_is_valid(winid) then
      vim.api.nvim_win_close(winid, true)
    end
  end, { buffer = bufnr, silent = true, desc = "Close Ordinality window" })

  return bufnr, winid
end

---@param spec table
---@return table controller
local function create_managed_window(spec)
  local origin_win = find_origin_win(spec.origin_win or vim.api.nvim_get_current_win())
  local initial_lines = { "Loading..." }
  local bufnr, winid = M.open_scratch_window(spec.title, initial_lines, {
    filetype = spec.filetype,
    floating = spec.floating,
  })
  apply_extmarks(bufnr, { { 0, 0, #initial_lines[1], "OrdinalityDim" } })

  local state = {
    bufnr = bufnr,
    winid = winid,
    origin_win = origin_win,
    data = nil,
    line_map = {},
    show_help = false,
    refresh_gen = 0,
  }

  local controller = {
    bufnr = bufnr,
    winid = winid,
    origin_win = origin_win,
    state = state,
  }

  function controller.render(data)
    if not (vim.api.nvim_buf_is_valid(bufnr) and vim.api.nvim_win_is_valid(winid)) then
      return
    end
    state.data = data
    local cursor = vim.api.nvim_win_get_cursor(winid)
    local lines, marks, line_map = spec.render(data)
    state.line_map = line_map or {}

    if state.show_help and spec.help_items and #spec.help_items > 0 then
      local sep = string.rep("─", 56)
      table.insert(lines, sep)
      table.insert(marks, { #lines - 1, 0, #sep, "OrdinalitySeparator" })
      local heading = "Keymap Legend (press ? to hide):"
      table.insert(lines, heading)
      table.insert(marks, { #lines - 1, 0, #heading, "OrdinalitySection" })
      for _, item in ipairs(spec.help_items) do
        local key_str = string.format("%-6s", item[1])
        local line = "  " .. key_str .. " " .. item[2]
        table.insert(lines, line)
        local row0 = #lines - 1
        table.insert(marks, { row0, 2, 2 + #item[1], "OrdinalityKey" })
        table.insert(marks, { row0, 2 + #key_str + 1, #line, "OrdinalityFooter" })
      end
    end

    vim.bo[bufnr].modifiable = true
    vim.api.nvim_buf_set_lines(bufnr, 0, -1, false, lines)
    vim.bo[bufnr].modifiable = false
    apply_extmarks(bufnr, marks)

    local win_cfg = vim.api.nvim_win_get_config(winid)
    if win_cfg.relative ~= "" then
      local layout = compute_float_layout(#lines)
      pcall(vim.api.nvim_win_set_config, winid, layout)
    end

    local target_row = math.max(1, math.min(cursor[1], #lines))
    pcall(vim.api.nvim_win_set_cursor, winid, { target_row, 0 })
  end

  function controller.refresh()
    if not (vim.api.nvim_buf_is_valid(bufnr) and vim.api.nvim_win_is_valid(winid)) then
      return nil
    end
    state.refresh_gen = state.refresh_gen + 1
    local expected_gen = state.refresh_gen
    spec.fetch_async(function(new_data, err)
      if state.refresh_gen ~= expected_gen then
        return
      end
      if not (vim.api.nvim_buf_is_valid(bufnr) and vim.api.nvim_win_is_valid(winid)) then
        return
      end
      if err or not new_data then
        vim.notify(err or ("Failed to refresh " .. spec.title), vim.log.levels.ERROR)
        return
      end
      controller.render(new_data)
    end)
    return expected_gen
  end

  function controller.current_row()
    if not vim.api.nvim_win_is_valid(winid) then
      return nil
    end
    return vim.api.nvim_win_get_cursor(winid)[1]
  end

  vim.keymap.set("n", "r", function()
    controller.refresh()
  end, { buffer = bufnr, silent = true, desc = "Refresh Ordinality window" })

  vim.keymap.set("n", "?", function()
    state.show_help = not state.show_help
    if state.data then
      controller.render(state.data)
    end
  end, { buffer = bufnr, silent = true, desc = "Toggle Ordinality keymap legend" })

  if spec.get_open_path then
    vim.keymap.set("n", "o", function()
      local row = controller.current_row()
      if not row then
        return
      end
      local rel = spec.get_open_path(row, state.line_map, state.data)
      if not rel then
        return
      end
      local close_wins = { winid }
      if spec.parent_win then
        table.insert(close_wins, spec.parent_win)
      end
      open_file_in_origin(origin_win, close_wins, spec.repo_root, rel)
    end, { buffer = bufnr, silent = true, desc = "Open file in previous window" })
  end

  if spec.get_yank_value then
    vim.keymap.set("n", "y", function()
      local row = controller.current_row()
      if not row then
        return
      end
      local val = spec.get_yank_value(row, state.line_map, state.data)
      if is_non_empty_str(val) then
        yank_text(val)
      end
    end, { buffer = bufnr, silent = true, desc = "Yank selected change ID or file path" })
  end

  if spec.initial_data then
    controller.render(spec.initial_data)
  else
    controller.refresh()
  end

  return controller
end

---@param rel_path string
---@param from_rev string|nil
---@param to_rev string|nil
---@param left_lines string[]
---@param right_lines string[]
---@param opts { from_path?: string, to_path?: string, skip_left?: boolean, skip_right?: boolean }|nil
---@return integer left_buf, integer right_buf, nil
local function open_file_diff_buffers(rel_path, from_rev, to_rev, left_lines, right_lines, opts)
  opts = opts or {}
  local from_path = opts.from_path or rel_path
  local to_path = opts.to_path or rel_path
  local skip_left = opts.skip_left == true
  local skip_right = opts.skip_right == true

  vim.cmd("tabnew")
  local diff_tab = vim.api.nvim_get_current_tabpage()
  local left_buf = vim.api.nvim_get_current_buf()
  vim.bo[left_buf].buftype = "nofile"
  vim.bo[left_buf].bufhidden = "wipe"
  vim.bo[left_buf].swapfile = false
  vim.api.nvim_buf_set_lines(left_buf, 0, -1, false, left_lines)
  vim.bo[left_buf].modifiable = false
  local left_label = (not skip_left and from_rev and from_rev ~= "" and from_rev) or "empty"
  pcall(vim.api.nvim_buf_set_name, left_buf, string.format("ord://%s/%s", left_label, from_path or rel_path))
  vim.cmd("diffthis")

  vim.cmd("rightbelow vnew")
  local right_buf = vim.api.nvim_get_current_buf()
  vim.bo[right_buf].buftype = "nofile"
  vim.bo[right_buf].bufhidden = "wipe"
  vim.bo[right_buf].swapfile = false
  vim.api.nvim_buf_set_lines(right_buf, 0, -1, false, right_lines)
  vim.bo[right_buf].modifiable = false
  local right_label = skip_right and "empty" or (to_rev and to_rev ~= "" and to_rev) or "working-copy"
  pcall(vim.api.nvim_buf_set_name, right_buf, string.format("ord://%s/%s", right_label, to_path or rel_path))
  vim.cmd("diffthis")

  local ft_path = to_path or from_path or rel_path
  local detected_ft = vim.filetype.match({ filename = ft_path, buf = right_buf })
    or vim.filetype.match({ filename = ft_path, buf = left_buf })
    or vim.filetype.match({ filename = ft_path })
  if is_non_empty_str(detected_ft) then
    pcall(function()
      vim.bo[left_buf].filetype = detected_ft
      vim.bo[right_buf].filetype = detected_ft
    end)
  end

  local function close_diff_tab()
    local tabs = vim.api.nvim_list_tabpages()
    if #tabs > 1 and vim.api.nvim_tabpage_is_valid(diff_tab) then
      local tabnr = vim.api.nvim_tabpage_get_number(diff_tab)
      pcall(vim.cmd, tostring(tabnr) .. "tabclose")
    else
      local wins = vim.api.nvim_tabpage_list_wins(0)
      for i = #wins, 2, -1 do
        if vim.api.nvim_win_is_valid(wins[i]) then
          pcall(vim.api.nvim_win_close, wins[i], true)
        end
      end
      pcall(vim.cmd, "enew")
    end
    for _, b in ipairs({ left_buf, right_buf }) do
      if vim.api.nvim_buf_is_valid(b) then
        pcall(vim.api.nvim_buf_delete, b, { force = true })
      end
    end
  end

  for _, b in ipairs({ left_buf, right_buf }) do
    vim.keymap.set("n", "q", close_diff_tab, {
      buffer = b,
      silent = true,
      desc = "Close Ordinality diff tab",
    })
  end

  return left_buf, right_buf, nil
end

--- Open a side-by-side diff between `from_rev` (or empty) and `to_rev` (or working copy) for `rel_path`.
--- Supports distinct `opts.from_path` / `opts.to_path` for renames and skips missing sides for added/deleted files.
---@param repo_root string
---@param rel_path string
---@param from_rev string|nil
---@param to_rev string|nil
---@param opts { env?: table, from_path?: string, to_path?: string, status?: string, kind?: string }|nil
---@return integer|nil left_buf, integer|nil right_buf, string|nil err
function M.open_file_diff(repo_root, rel_path, from_rev, to_rev, opts)
  opts = opts or {}
  local status = opts.status or opts.kind
  local from_path = (type(opts.from_path) == "string" and opts.from_path ~= "" and opts.from_path) or rel_path
  local to_path = (type(opts.to_path) == "string" and opts.to_path ~= "" and opts.to_path) or rel_path
  local skip_left = status == "added"
  local skip_right = status == "deleted"

  local left_lines = {}
  if not skip_left and from_rev and from_rev ~= "" and from_path and from_path ~= "" then
    local lines, err = cli.file_show(from_path, from_rev, { repo_root = repo_root, env = opts.env })
    if err then
      vim.notify(err, vim.log.levels.ERROR)
      return nil, nil, err
    end
    left_lines = lines or {}
  end

  local right_lines = {}
  if not skip_right then
    if to_rev and to_rev ~= "" then
      if to_path and to_path ~= "" then
        local lines, err = cli.file_show(to_path, to_rev, { repo_root = repo_root, env = opts.env })
        if err then
          vim.notify(err, vim.log.levels.ERROR)
          return nil, nil, err
        end
        right_lines = lines or {}
      end
    elseif to_path and to_path ~= "" then
      local abs_path = repo_root .. "/" .. to_path
      if vim.fn.filereadable(abs_path) == 1 then
        right_lines = vim.fn.readfile(abs_path)
      end
    end
  end

  return open_file_diff_buffers(rel_path, from_rev, to_rev, left_lines, right_lines, {
    from_path = from_path,
    to_path = to_path,
    skip_left = skip_left,
    skip_right = skip_right,
  })
end

--- Open a side-by-side diff asynchronously without blocking Neovim.
--- Supports distinct `opts.from_path` / `opts.to_path` for renames and skips missing sides for added/deleted files.
---@param repo_root string
---@param rel_path string
---@param from_rev string|nil
---@param to_rev string|nil
---@param opts { env?: table, from_path?: string, to_path?: string, status?: string, kind?: string }|nil
---@param callback fun(left_buf: integer|nil, right_buf: integer|nil, err: string|nil)|nil
---@return integer generation
function M.open_file_diff_async(repo_root, rel_path, from_rev, to_rev, opts, callback)
  opts = opts or {}
  local expected_gen = next_generation("diff")
  local cli_opts = { repo_root = repo_root, env = opts.env }
  local status = opts.status or opts.kind
  local from_path = (type(opts.from_path) == "string" and opts.from_path ~= "" and opts.from_path) or rel_path
  local to_path = (type(opts.to_path) == "string" and opts.to_path ~= "" and opts.to_path) or rel_path
  local skip_left = status == "added"
  local skip_right = status == "deleted"
  local need_left = not skip_left
    and type(from_rev) == "string"
    and from_rev ~= ""
    and type(from_path) == "string"
    and from_path ~= ""
  local need_right = not skip_right
    and type(to_rev) == "string"
    and to_rev ~= ""
    and type(to_path) == "string"
    and to_path ~= ""
  local pending = (need_left and 1 or 0) + (need_right and 1 or 0)
  local left_lines = {}
  local right_lines = {}
  local first_err = nil

  if not skip_right and not need_right and type(to_path) == "string" and to_path ~= "" then
    local abs_path = repo_root .. "/" .. to_path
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
    if first_err then
      vim.notify(first_err, vim.log.levels.ERROR)
      if callback then
        callback(nil, nil, first_err)
      end
      return
    end
    local left_buf, right_buf = open_file_diff_buffers(rel_path, from_rev, to_rev, left_lines, right_lines, {
      from_path = from_path,
      to_path = to_path,
      skip_left = skip_left,
      skip_right = skip_right,
    })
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
    cli.file_show_async(from_path, from_rev, cli_opts, function(lines, err)
      if err and not first_err then
        first_err = err
      end
      left_lines = lines or {}
      step()
    end)
  end
  if need_right then
    cli.file_show_async(to_path, to_rev, cli_opts, function(lines, err)
      if err and not first_err then
        first_err = err
      end
      right_lines = lines or {}
      step()
    end)
  end

  return expected_gen
end

---@param data table
---@return string[] lines, table[] marks, table line_to_change
local function render_status_lines(data)
  local lines = {}
  local marks = {}
  local line_to_change = {}

  local wc_label = data.working_copy_prefix or cli.short_id(data.working_copy, 8)
  local branch_str = ""
  if data.git and data.git.head and is_non_empty_str(data.git.head.branch) then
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
      local tag, hl_group = change_tag_and_hl(c.kind)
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

---@param opts table|nil
---@param repo_root string
local function notify_mutation(opts, repo_root)
  if opts and type(opts.on_mutation) == "function" then
    opts.on_mutation(repo_root)
  end
end

---@param repo_root string
---@param initial_data table|nil
---@param opts { repo_root?: string, env?: table, async?: boolean, on_mutation?: fun(repo_root: string) }|nil
---@return integer bufnr, integer winid
local function open_status_window(repo_root, initial_data, opts)
  local cli_opts = { repo_root = repo_root, env = opts and opts.env }

  local controller = create_managed_window({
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
      if entry and is_non_empty_str(entry.path) then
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
        M.open_file_diff_async(repo_root, entry.path, "@-", nil, diff_opts)
      else
        M.open_file_diff(repo_root, entry.path, "@-", nil, diff_opts)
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
        notify_mutation(opts, repo_root)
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
        notify_mutation(opts, repo_root)
        controller.refresh()
      end)
    end)
  end, { buffer = bufnr, silent = true, desc = "Describe working copy and refresh status" })

  vim.keymap.set("n", "u", function()
    M.confirm_undo_async({}, cli_opts, function(data, err, cancelled)
      if cancelled or err or not data then
        return
      end
      notify_mutation(opts, repo_root)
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
      local raw_desc = is_non_empty_str(rev.description) and rev.description or ""
      local first_line = vim.split(raw_desc, "\n", { plain = true })[1]
      local is_empty_desc = not is_non_empty_str(first_line)
      if is_empty_desc then
        first_line = "(no description)"
      end
      local chg = cli.short_id(rev.change_id, 8)
      local date_str = (type(rev.timestamp) == "string" and rev.timestamp:sub(1, 10)) or ""
      local signer_str = string.format("%-18s", (is_non_empty_str(rev.signer) and rev.signer or ""):sub(1, 18))
      local file_entry = (type(rev.files) == "table" and rev.files[1]) or nil
      local status = (file_entry and is_non_empty_str(file_entry.status)) and file_entry.status or nil
      local entry_path = (file_entry and is_non_empty_str(file_entry.path)) and file_entry.path or nil
      local entry_old_path = (file_entry and is_non_empty_str(file_entry.old_path)) and file_entry.old_path or nil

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

  local controller = create_managed_window({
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
        M.open_file_diff_async(repo_root, target_path, parent_rev, entry.rev.revision, diff_opts)
      else
        M.open_file_diff(repo_root, target_path, parent_rev, entry.rev.revision, diff_opts)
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
  local expected_gen = next_generation("file_history")
  local async_opts = vim.tbl_extend("force", opts or {}, { async = true })
  cli.log_async(query, { repo_root = repo_root, env = opts and opts.env }, function(data, err)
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

  local raw_desc = is_non_empty_str(shown.description) and shown.description
    or (is_non_empty_str(rev.description) and rev.description or "")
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
      local tag, hl_group = change_tag_and_hl(f.change)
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

  local controller = create_managed_window({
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
      if f and is_non_empty_str(f.path) then
        return f.path
      end
      return rev.change_id or rev.revision
    end,
  })

  vim.keymap.set("n", "<CR>", function()
    local row = controller.current_row()
    local f = row and controller.state.line_map[row]
    if not f or not is_non_empty_str(f.path) then
      return
    end
    local shown = controller.state.data
    local parent_rev = (rev.parents and rev.parents[1])
      or (shown and shown.parents and shown.parents[1])
      or nil
    local diff_opts = vim.tbl_extend("force", opts or {}, {
      status = f.change,
      from_path = is_non_empty_str(f.old_path) and f.old_path or nil,
      to_path = f.path,
    })
    if opts and opts.async then
      M.open_file_diff_async(repo_root, f.path, parent_rev, rev.revision, diff_opts)
    else
      M.open_file_diff(repo_root, f.path, parent_rev, rev.revision, diff_opts)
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

    local raw_desc = is_non_empty_str(rev.description) and rev.description or ""
    local first_line = vim.split(raw_desc, "\n", { plain = true })[1]
    local is_empty_desc = not is_non_empty_str(first_line)
    if is_empty_desc then
      first_line = "(no description)"
    end
    local signer = is_non_empty_str(rev.signer) and rev.signer or ""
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
  local footer = "[<CR> details · e evolog · s switch · d describe · y yank · r refresh · ? help · q close]"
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

  local controller = create_managed_window({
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
      { "e", "Open Change ID evolution history (ord evolog)" },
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
      local expected_show_gen = next_generation("show")
      cli.show_async(rev.revision, cli_opts, function(shown, show_err)
        if ui_generations.show ~= expected_show_gen then
          return
        end
        if show_err or not shown then
          vim.notify(show_err or "Failed to show revision", vim.log.levels.ERROR)
          return
        end
        open_revision_details_window(rev, repo_root, shown, detail_opts)
      end)
      return
    end
    local _, _, detail_err = M.open_revision_details(rev, detail_opts)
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
      notify_mutation(opts, repo_root)
      controller.refresh()
    end)
  end, { buffer = bufnr, silent = true, desc = "Switch to selected revision or branch" })

  vim.keymap.set("n", "d", function()
    local row = controller.current_row()
    local rev = row and controller.state.line_map[row]
    if not rev then
      return
    end
    local default_desc = is_non_empty_str(rev.description)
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
        notify_mutation(opts, repo_root)
        controller.refresh()
      end)
    end)
  end, { buffer = bufnr, silent = true, desc = "Describe selected revision and refresh log" })

  vim.keymap.set("n", "e", function()
    local row = controller.current_row()
    local rev = row and controller.state.line_map[row]
    if not rev or not is_non_empty_str(rev.revision) then
      return
    end
    local evolog_opts = {
      repo_root = repo_root,
      env = opts and opts.env,
      origin_win = controller.origin_win,
      parent_win = controller.winid,
      async = opts and opts.async,
    }
    if opts and opts.async then
      M.open_evolog_async(rev.revision, evolog_opts, function(_, _, ev_err)
        if ev_err and ev_err ~= "stale" then
          vim.notify(ev_err, vim.log.levels.ERROR)
        end
      end)
      return
    end
    local _, _, ev_err = M.open_evolog(rev.revision, evolog_opts)
    if ev_err then
      vim.notify(ev_err, vim.log.levels.ERROR)
    end
  end, { buffer = bufnr, silent = true, desc = "Open evolution history for selected revision" })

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
  local expected_gen = next_generation("log")
  local async_opts = vim.tbl_extend("force", opts or {}, { async = true })
  cli.log_async(query, { repo_root = repo_root, env = opts and opts.env }, function(data, err)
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
    local data, apply_err = cli.undo({ op = undo_opts.op, yes = true }, opts)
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
      cli.undo_async({ op = undo_opts.op, yes = true }, opts, function(data, apply_err)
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
---@param compare_from_op table|nil
---@return string[] lines, table[] marks, table line_to_op
local function render_ops_lines(data, compare_from_op)
  local header = "Ordinality Operations"
  local sep = string.rep("─", 76)
  local lines = { header, sep }
  local marks = {
    { 0, 0, #header, "OrdinalityHeader" },
    { 1, 0, #sep, "OrdinalitySeparator" },
  }
  local line_to_op = {}
  local compare_from_id = compare_from_op and compare_from_op.op_id or nil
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
      local signer = (is_non_empty_str(op.signer) and op.signer or ""):sub(1, 18)
      local signer_col = string.format("%-18s", signer)
      local ts = (type(op.timestamp) == "string" and op.timestamp:sub(1, 19)) or ""
      local undone_tag = op.undone and " [undone]" or ""
      local from_tag = (compare_from_id and op.op_id == compare_from_id) and " [from]" or ""
      local line = string.format("  %s  %s  %s  %s%s%s", op_short, op_type_col, signer_col, ts, undone_tag, from_tag)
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
      if #from_tag > 0 then
        table.insert(marks, { row0, #line - #from_tag + 1, #line, "OrdinalityTag" })
      end
      line_to_op[#lines] = op
    end
  end
  if compare_from_id then
    table.insert(lines, "")
    local hint = string.format(
      "  Compare source: %s — move to target op and press D to diff (D on same op to clear)",
      cli.short_id(compare_from_id, 10)
    )
    table.insert(lines, hint)
    table.insert(marks, { #lines - 1, 0, #hint, "OrdinalityTag" })
  end
  table.insert(lines, "")
  local footer = "[<CR> details · d diff @ · D diff range · u undo · R restore · r refresh · y yank · ? help · q close]"
  table.insert(lines, footer)
  table.insert(marks, { #lines - 1, 0, #footer, "OrdinalityFooter" })

  return lines, marks, line_to_op
end

---@param file table
---@return string|nil
local function format_file_stat_suffix(file)
  if type(file) ~= "table" then
    return nil
  end
  if file.binary then
    return "binary"
  end
  if type(file.insertions) == "number" or type(file.deletions) == "number" then
    return string.format("+%d -%d", tonumber(file.insertions) or 0, tonumber(file.deletions) or 0)
  end
  return nil
end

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

---@param repo_root string
---@param initial_data table|nil
---@param opts { repo_root?: string, limit?: integer, env?: table, on_undo?: fun(data: table, repo_root?: string), on_restore?: fun(data: table, repo_root?: string), on_mutation?: fun(repo_root: string), async?: boolean }|nil
---@return integer bufnr, integer winid
local function render_ops_window(repo_root, initial_data, opts)
  local cli_opts = { repo_root = repo_root, env = opts and opts.env }
  local query = { limit = (opts and opts.limit) or 50 }
  local compare_from_op = nil

  local controller = create_managed_window({
    title = "Ordinality Operations",
    filetype = "ordinality-ops",
    repo_root = repo_root,
    initial_data = initial_data,
    fetch_async = function(on_done)
      cli.op_log_async(query, cli_opts, on_done)
    end,
    render = function(data)
      return render_ops_lines(data, compare_from_op)
    end,
    help_items = {
      { "<CR>", "Open Operation Details (ord op show --stat)" },
      { "d", "Open Operation Diff against current state @ (ord op diff)" },
      { "D", "Mark source op, then press D on target op for range diff" },
      { "u", "Preview and undo selected operation (ord undo --op)" },
      { "R", "Preview and restore repository to selected operation (ord op restore)" },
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

  local function child_window_opts()
    return {
      repo_root = repo_root,
      env = opts and opts.env,
      origin_win = controller.origin_win,
      parent_win = controller.winid,
      async = opts and opts.async,
    }
  end

  vim.keymap.set("n", "<CR>", function()
    local row = controller.current_row()
    local op = row and controller.state.line_map[row]
    if not op or not is_non_empty_str(op.op_id) then
      return
    end
    local detail_opts = child_window_opts()
    if opts and opts.async then
      M.open_op_details_async(op.op_id, detail_opts, function(_, _, detail_err)
        if detail_err and detail_err ~= "stale" then
          vim.notify(detail_err, vim.log.levels.ERROR)
        end
      end)
    else
      local _, _, detail_err = M.open_op_details(op.op_id, detail_opts)
      if detail_err then
        vim.notify(detail_err, vim.log.levels.ERROR)
      end
    end
  end, { buffer = bufnr, silent = true, desc = "Open operation details" })

  vim.keymap.set("n", "d", function()
    local row = controller.current_row()
    local op = row and controller.state.line_map[row]
    if not op or not is_non_empty_str(op.op_id) then
      return
    end
    local diff_opts = child_window_opts()
    if opts and opts.async then
      M.open_op_diff_async({ from = op.op_id }, diff_opts, function(_, _, diff_err)
        if diff_err and diff_err ~= "stale" then
          vim.notify(diff_err, vim.log.levels.ERROR)
        end
      end)
    else
      local _, _, diff_err = M.open_op_diff({ from = op.op_id }, diff_opts)
      if diff_err then
        vim.notify(diff_err, vim.log.levels.ERROR)
      end
    end
  end, { buffer = bufnr, silent = true, desc = "Diff selected operation against @" })

  vim.keymap.set("n", "D", function()
    local row = controller.current_row()
    local op = row and controller.state.line_map[row]
    if not op or not is_non_empty_str(op.op_id) then
      return
    end
    if not compare_from_op then
      compare_from_op = op
      if controller.state.data then
        controller.render(controller.state.data)
      end
      vim.notify(
        string.format("Compare source set to %s — select target op and press D to diff.", cli.short_id(op.op_id, 10)),
        vim.log.levels.INFO
      )
      return
    end
    local from_id = compare_from_op.op_id
    compare_from_op = nil
    if controller.state.data then
      controller.render(controller.state.data)
    end
    if from_id == op.op_id then
      vim.notify("Target operation cannot be the same as source operation; compare mark cleared.", vim.log.levels.INFO)
      return
    end
    local diff_opts = child_window_opts()
    if opts and opts.async then
      M.open_op_diff_async({ from = from_id, to = op.op_id }, diff_opts, function(_, _, diff_err)
        if diff_err and diff_err ~= "stale" then
          vim.notify(diff_err, vim.log.levels.ERROR)
        end
      end)
    else
      local _, _, diff_err = M.open_op_diff({ from = from_id, to = op.op_id }, diff_opts)
      if diff_err then
        vim.notify(diff_err, vim.log.levels.ERROR)
      end
    end
  end, { buffer = bufnr, silent = true, desc = "Compare two operations (ord op diff)" })

  vim.keymap.set("n", "u", function()
    local row = controller.current_row()
    local op = row and controller.state.line_map[row]
    if not op or not op.op_id then
      return
    end
    local function handle_undo(undo_data, undo_err, cancelled)
      if not cancelled and not undo_err and undo_data then
        notify_mutation(opts, repo_root)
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

  vim.keymap.set("n", "R", function()
    local row = controller.current_row()
    local op = row and controller.state.line_map[row]
    if not op or not is_non_empty_str(op.op_id) then
      return
    end
    local function handle_restore(restore_data, restore_err, cancelled)
      if not cancelled and not restore_err and restore_data then
        notify_mutation(opts, repo_root)
        if opts and type(opts.on_restore) == "function" then
          opts.on_restore(restore_data, repo_root)
        end
        controller.refresh()
      end
    end
    if opts and opts.async then
      M.confirm_op_restore_async(op.op_id, cli_opts, handle_restore)
    else
      M.confirm_op_restore(op.op_id, cli_opts, handle_restore)
    end
  end, { buffer = bufnr, silent = true, desc = "Preview and restore repository to selected operation" })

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
  local chg_label = (#entries > 0 and is_non_empty_str(entries[1].change_id)) and cli.short_id(entries[1].change_id, 12)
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

return M
