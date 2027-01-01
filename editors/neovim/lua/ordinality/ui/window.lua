local cli = require("ordinality.cli")
local highlights = require("ordinality.highlights")

local M = {}

---@type table<string, integer>
local ui_generations = {}
M.generations = ui_generations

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

---@param opts table|nil
---@param repo_root string
local function notify_mutation(opts, repo_root)
  if opts and type(opts.on_mutation) == "function" then
    opts.on_mutation(repo_root)
  end
end

M.next_generation = next_generation
M.normalize_lines = normalize_lines
M.is_non_empty_str = is_non_empty_str
M.change_tag_and_hl = change_tag_and_hl
M.apply_extmarks = apply_extmarks
M.find_origin_win = find_origin_win
M.yank_text = yank_text
M.open_file_in_origin = open_file_in_origin
M.compute_float_layout = compute_float_layout
M.create_managed_window = create_managed_window
M.notify_mutation = notify_mutation

return M
