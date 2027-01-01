local cli = require("ordinality.cli")
local config = require("ordinality.config")
local highlights = require("ordinality.highlights")

local M = {}

M.namespace = vim.api.nvim_create_namespace("ordinality_signs")

highlights.setup()

---@class OrdinalityHunk
---@field index integer
---@field start_a integer
---@field count_a integer
---@field start_b integer
---@field count_b integer
---@field kind "add"|"change"|"delete"

---@class OrdinalitySignState
---@field gen integer
---@field timer table|nil
---@field repo_root string|nil
---@field rel_path string|nil
---@field base_lines string[]
---@field hunks OrdinalityHunk[]

---@type table<integer, OrdinalitySignState>
local state_by_buf = {}

---@type boolean|nil
local runtime_enabled = nil

---@type fun(repo_root: string|nil)|nil
local on_mutated_cb = nil

---@param fn fun(repo_root: string|nil)|nil
function M.set_on_mutated(fn)
  on_mutated_cb = fn
end

---@return table
local function signs_cfg()
  return config.values.signs or {}
end

---@return boolean
function M.is_enabled()
  if runtime_enabled ~= nil then
    return runtime_enabled
  end
  local cfg = signs_cfg()
  if cfg.enabled == nil then
    return true
  end
  return cfg.enabled == true
end

---@param bufnr integer
---@return OrdinalitySignState
local function ensure_state(bufnr)
  local st = state_by_buf[bufnr]
  if not st then
    st = {
      gen = 0,
      timer = nil,
      repo_root = nil,
      rel_path = nil,
      base_lines = {},
      hunks = {},
    }
    state_by_buf[bufnr] = st
  end
  return st
end

---@param st OrdinalitySignState|nil
local function stop_timer(st)
  if st and st.timer then
    pcall(st.timer.stop, st.timer)
    pcall(st.timer.close, st.timer)
    st.timer = nil
  end
end

---@param bufnr integer|nil
function M.clear(bufnr)
  bufnr = bufnr or vim.api.nvim_get_current_buf()
  local st = state_by_buf[bufnr]
  if st then
    st.gen = st.gen + 1
    stop_timer(st)
    st.hunks = {}
  end
  if vim.api.nvim_buf_is_valid(bufnr) then
    vim.api.nvim_buf_clear_namespace(bufnr, M.namespace, 0, -1)
  end
end

---@param bufnr integer
function M.on_buf_wipeout(bufnr)
  local st = state_by_buf[bufnr]
  if st then
    stop_timer(st)
    state_by_buf[bufnr] = nil
  end
end

---@param lines string[]
---@return string
local function lines_to_diff_text(lines)
  if #lines == 0 then
    return ""
  end
  return table.concat(lines, "\n") .. "\n"
end

---@param base_lines string[]
---@param cur_lines string[]
---@return OrdinalityHunk[]
function M.compute_hunks(base_lines, cur_lines)
  local base_text = lines_to_diff_text(base_lines or {})
  local cur_text = lines_to_diff_text(cur_lines or {})
  if base_text == cur_text then
    return {}
  end
  local indices = vim.diff(base_text, cur_text, { result_type = "indices" })
  if type(indices) ~= "table" then
    return {}
  end
  local hunks = {}
  for idx, entry in ipairs(indices) do
    local start_a = entry[1] or 0
    local count_a = entry[2] or 0
    local start_b = entry[3] or 0
    local count_b = entry[4] or 0
    local kind = "change"
    if count_a == 0 and count_b > 0 then
      kind = "add"
    elseif count_a > 0 and count_b == 0 then
      kind = "delete"
    end
    table.insert(hunks, {
      index = idx,
      start_a = start_a,
      count_a = count_a,
      start_b = start_b,
      count_b = count_b,
      kind = kind,
    })
  end
  return hunks
end

---@param bufnr integer
---@param hunks OrdinalityHunk[]
local function render_signs(bufnr, hunks)
  if not vim.api.nvim_buf_is_valid(bufnr) then
    return
  end
  vim.api.nvim_buf_clear_namespace(bufnr, M.namespace, 0, -1)
  local line_count = vim.api.nvim_buf_line_count(bufnr)
  if line_count <= 0 then
    return
  end
  local cfg = signs_cfg()
  local priority = cfg.priority or 6
  local add_char = cfg.add or "┃"
  local change_char = cfg.change or "┃"
  local delete_char = cfg.delete or "▁"
  local topdelete_char = cfg.topdelete or "‾"
  local changedelete_char = cfg.changedelete or "~"

  for _, h in ipairs(hunks) do
    if h.kind == "add" then
      local first_row = math.max(0, h.start_b - 1)
      local last_row = math.min(line_count - 1, h.start_b + h.count_b - 2)
      for row = first_row, last_row do
        vim.api.nvim_buf_set_extmark(bufnr, M.namespace, row, 0, {
          sign_text = add_char,
          sign_hl_group = "OrdinalityAdded",
          priority = priority,
        })
      end
    elseif h.kind == "delete" then
      local row = h.start_b == 0 and 0 or math.min(line_count - 1, math.max(0, h.start_b - 1))
      local ch = h.start_b == 0 and topdelete_char or delete_char
      vim.api.nvim_buf_set_extmark(bufnr, M.namespace, row, 0, {
        sign_text = ch,
        sign_hl_group = "OrdinalityDeleted",
        priority = priority,
      })
    else
      local first_row = math.max(0, h.start_b - 1)
      local last_row = math.min(line_count - 1, h.start_b + h.count_b - 2)
      for row = first_row, last_row do
        local ch = (row == last_row and h.count_a > h.count_b) and changedelete_char or change_char
        vim.api.nvim_buf_set_extmark(bufnr, M.namespace, row, 0, {
          sign_text = ch,
          sign_hl_group = "OrdinalityModified",
          priority = priority,
        })
      end
    end
  end
end

---@param err string|nil
---@return boolean
local function is_not_found_error(err)
  if type(err) ~= "string" then
    return false
  end
  local lower = err:lower()
  return lower:find("not found", 1, true) ~= nil
    or lower:find("does not exist", 1, true) ~= nil
    or lower:find("no such", 1, true) ~= nil
    or lower:find("missing", 1, true) ~= nil
    or lower:find("not present", 1, true) ~= nil
end

---@param bufnr integer|nil
---@param opts { repo_root?: string, revision?: string }|nil
---@param callback fun(hunks: OrdinalityHunk[]|nil, err: string|nil)|nil
function M.refresh(bufnr, opts, callback)
  bufnr = (bufnr and bufnr ~= 0) and bufnr or vim.api.nvim_get_current_buf()
  opts = opts or {}

  if not M.is_enabled() then
    M.clear(bufnr)
    if callback then
      callback({}, nil)
    end
    return
  end

  if not vim.api.nvim_buf_is_valid(bufnr) or vim.bo[bufnr].buftype ~= "" then
    if callback then
      callback({}, nil)
    end
    return
  end

  local abs_path = vim.api.nvim_buf_get_name(bufnr)
  if abs_path == "" then
    M.clear(bufnr)
    if callback then
      callback({}, nil)
    end
    return
  end

  local repo_root = opts.repo_root or cli.find_repo_root(abs_path)
  if not repo_root then
    M.clear(bufnr)
    if callback then
      callback({}, nil)
    end
    return
  end

  local rel = cli.rel_path(repo_root, abs_path)
  if not rel then
    M.clear(bufnr)
    if callback then
      callback({}, nil)
    end
    return
  end

  local st = ensure_state(bufnr)
  st.gen = st.gen + 1
  local gen = st.gen
  st.repo_root = repo_root
  st.rel_path = rel

  local rev = opts.revision or "@-"
  cli.file_show_async(rel, rev, { repo_root = repo_root }, function(base_lines, err)
    local cur_st = state_by_buf[bufnr]
    if not cur_st or cur_st.gen ~= gen or not vim.api.nvim_buf_is_valid(bufnr) then
      return
    end
    if err then
      if is_not_found_error(err) then
        base_lines = {}
      else
        cur_st.base_lines = {}
        cur_st.hunks = {}
        vim.api.nvim_buf_clear_namespace(bufnr, M.namespace, 0, -1)
        if callback then
          callback(nil, err)
        end
        return
      end
    end

    local cur_lines = vim.api.nvim_buf_get_lines(bufnr, 0, -1, false)
    if #cur_lines == 1 and cur_lines[1] == "" and #(base_lines or {}) == 0 then
      cur_lines = {}
    end
    local hunks = M.compute_hunks(base_lines or {}, cur_lines)
    cur_st.base_lines = base_lines or {}
    cur_st.hunks = hunks
    render_signs(bufnr, hunks)
    if callback then
      callback(hunks, nil)
    end
  end)
end

---@param bufnr integer|nil
function M.schedule_refresh(bufnr)
  bufnr = (bufnr and bufnr ~= 0) and bufnr or vim.api.nvim_get_current_buf()
  if not M.is_enabled() then
    return
  end
  if not vim.api.nvim_buf_is_valid(bufnr) or vim.bo[bufnr].buftype ~= "" then
    return
  end
  local st = ensure_state(bufnr)
  stop_timer(st)
  local delay = signs_cfg().debounce_ms or 120
  local uv = vim.uv or vim.loop
  if not uv or delay <= 0 then
    M.refresh(bufnr)
    return
  end
  local timer = uv.new_timer()
  st.timer = timer
  timer:start(delay, 0, function()
    stop_timer(st)
    vim.schedule(function()
      if vim.api.nvim_buf_is_valid(bufnr) then
        M.refresh(bufnr)
      end
    end)
  end)
end

---@param bufnr integer|nil
---@return OrdinalityHunk[]
function M.get_hunks(bufnr)
  bufnr = (bufnr and bufnr ~= 0) and bufnr or vim.api.nvim_get_current_buf()
  local st = state_by_buf[bufnr]
  if not st then
    return {}
  end
  return vim.deepcopy(st.hunks or {})
end

---@param h OrdinalityHunk
---@return integer
local function hunk_anchor_line(h)
  return (h.start_b and h.start_b > 0) and h.start_b or 1
end

---@param bufnr integer|nil
---@return OrdinalityHunk|nil
function M.get_hunk_at_cursor(bufnr)
  bufnr = (bufnr and bufnr ~= 0) and bufnr or vim.api.nvim_get_current_buf()
  local st = state_by_buf[bufnr]
  if not st or #(st.hunks or {}) == 0 then
    return nil
  end
  local cursor_line = vim.api.nvim_win_get_cursor(0)[1]
  for _, h in ipairs(st.hunks) do
    if h.kind == "delete" then
      local anchor = hunk_anchor_line(h)
      if cursor_line == anchor then
        return h
      end
    else
      local last = h.start_b + math.max(1, h.count_b) - 1
      if cursor_line >= h.start_b and cursor_line <= last then
        return h
      end
    end
  end
  return nil
end

---@param bufnr integer|nil
---@return OrdinalityHunk|nil
function M.next_hunk(bufnr)
  bufnr = (bufnr and bufnr ~= 0) and bufnr or vim.api.nvim_get_current_buf()
  local st = state_by_buf[bufnr]
  if not st or #(st.hunks or {}) == 0 then
    vim.notify("Ordinality: no hunks in buffer", vim.log.levels.INFO)
    return nil
  end
  local cursor_line = vim.api.nvim_win_get_cursor(0)[1]
  local target = nil
  for _, h in ipairs(st.hunks) do
    if hunk_anchor_line(h) > cursor_line then
      target = h
      break
    end
  end
  if not target then
    target = st.hunks[1]
  end
  vim.api.nvim_win_set_cursor(0, { hunk_anchor_line(target), 0 })
  return target
end

---@param bufnr integer|nil
---@return OrdinalityHunk|nil
function M.prev_hunk(bufnr)
  bufnr = (bufnr and bufnr ~= 0) and bufnr or vim.api.nvim_get_current_buf()
  local st = state_by_buf[bufnr]
  if not st or #(st.hunks or {}) == 0 then
    vim.notify("Ordinality: no hunks in buffer", vim.log.levels.INFO)
    return nil
  end
  local cursor_line = vim.api.nvim_win_get_cursor(0)[1]
  local target = nil
  for i = #st.hunks, 1, -1 do
    local h = st.hunks[i]
    if hunk_anchor_line(h) < cursor_line then
      target = h
      break
    end
  end
  if not target then
    target = st.hunks[#st.hunks]
  end
  vim.api.nvim_win_set_cursor(0, { hunk_anchor_line(target), 0 })
  return target
end

---@param bufnr integer|nil
---@return integer|nil preview_buf, integer|nil preview_win
function M.preview_hunk(bufnr)
  bufnr = (bufnr and bufnr ~= 0) and bufnr or vim.api.nvim_get_current_buf()
  local st = state_by_buf[bufnr]
  local h = M.get_hunk_at_cursor(bufnr)
  if not st or not h then
    vim.notify("Ordinality: no hunk at cursor", vim.log.levels.INFO)
    return nil, nil
  end

  local cur_lines = vim.api.nvim_buf_get_lines(bufnr, 0, -1, false)
  local base_lines = st.base_lines or {}
  local lines = {
    string.format(
      "@@ -%d,%d +%d,%d @@ (%s, hunk %d/%d)",
      h.start_a,
      h.count_a,
      h.start_b,
      h.count_b,
      h.kind,
      h.index,
      #st.hunks
    ),
  }
  local hl_marks = { { 0, "OrdinalityHeader" } }

  if h.count_a > 0 then
    for i = h.start_a, h.start_a + h.count_a - 1 do
      table.insert(lines, "-" .. (base_lines[i] or ""))
      table.insert(hl_marks, { #lines - 1, "OrdinalityDeleted" })
    end
  end
  if h.count_b > 0 then
    for i = h.start_b, h.start_b + h.count_b - 1 do
      table.insert(lines, "+" .. (cur_lines[i] or ""))
      table.insert(hl_marks, { #lines - 1, "OrdinalityAdded" })
    end
  end

  local pbuf = vim.api.nvim_create_buf(false, true)
  vim.bo[pbuf].buftype = "nofile"
  vim.bo[pbuf].bufhidden = "wipe"
  vim.bo[pbuf].swapfile = false
  vim.bo[pbuf].filetype = "diff"
  vim.api.nvim_buf_set_lines(pbuf, 0, -1, false, lines)
  vim.bo[pbuf].modifiable = false

  for _, m in ipairs(hl_marks) do
    local row = m[1]
    local line_text = lines[row + 1] or ""
    if #line_text > 0 then
      vim.api.nvim_buf_set_extmark(pbuf, M.namespace, row, 0, {
        end_row = row,
        end_col = #line_text,
        hl_group = m[2],
      })
    end
  end

  local max_w = 24
  for _, l in ipairs(lines) do
    max_w = math.max(max_w, #l)
  end
  local width = math.min(math.max(max_w + 2, 32), math.max(32, math.floor(vim.o.columns * 0.75)))
  local height = math.min(#lines, math.max(4, math.floor(vim.o.lines * 0.4)))

  local pwin = vim.api.nvim_open_win(pbuf, true, {
    relative = "cursor",
    row = 1,
    col = 0,
    width = width,
    height = height,
    style = "minimal",
    border = "rounded",
    title = " Ordinality Hunk Preview ",
    title_pos = "center",
  })

  local close_fn = function()
    if vim.api.nvim_win_is_valid(pwin) then
      pcall(vim.api.nvim_win_close, pwin, true)
    end
  end
  vim.keymap.set("n", "q", close_fn, { buffer = pbuf, silent = true, nowait = true })
  vim.keymap.set("n", "<Esc>", close_fn, { buffer = pbuf, silent = true, nowait = true })
  return pbuf, pwin
end

---@param preview_data table|nil
---@param title string
---@param on_confirm fun()
---@param on_cancel fun()|nil
local function confirm_restore_preview(preview_data, title, on_confirm, on_cancel)
  local summary = title
  if type(preview_data) == "table" then
    local paths = preview_data.restored_paths or preview_data.paths or preview_data.changed_paths
    if type(paths) == "table" and #paths > 0 then
      summary = summary .. " (" .. table.concat(paths, ", ") .. ")"
    end
  end
  vim.ui.select({
    { id = "confirm", label = "Confirm: " .. summary },
    { id = "cancel", label = "Cancel" },
  }, {
    prompt = "Ordinality Restore Preview (dry-run)",
    format_item = function(item)
      return item.label
    end,
  }, function(choice)
    if choice and choice.id == "confirm" then
      on_confirm()
    elseif on_cancel then
      on_cancel()
    end
  end)
end

---@param bufnr integer|nil
---@param opts { confirm?: boolean, from?: string }|nil
---@param callback fun(data: table|nil, err: string|nil)|nil
function M.reset_hunk_async(bufnr, opts, callback)
  bufnr = (bufnr and bufnr ~= 0) and bufnr or vim.api.nvim_get_current_buf()
  opts = opts or {}
  local st = state_by_buf[bufnr]
  local h = M.get_hunk_at_cursor(bufnr)
  if not st or not st.repo_root or not st.rel_path or not h then
    local err = "No hunk at cursor to reset."
    vim.notify("Ordinality: " .. err, vim.log.levels.WARN)
    if callback then
      callback(nil, err)
    end
    return
  end

  local repo_root = st.repo_root
  local hunk_spec = st.rel_path .. ":" .. tostring(h.index)
  local restore_req = { from = opts.from, hunk = hunk_spec }

  local function execute_reset()
    cli.restore_async(restore_req, { repo_root = repo_root }, function(data, err)
      if err then
        vim.notify("Ordinality restore hunk failed: " .. err, vim.log.levels.ERROR)
        if callback then
          callback(nil, err)
        end
        return
      end
      if vim.api.nvim_buf_is_valid(bufnr) then
        pcall(vim.cmd, "checktime")
        M.refresh(bufnr, { repo_root = repo_root })
      end
      if on_mutated_cb then
        on_mutated_cb(repo_root)
      end
      vim.notify("Ordinality: reset hunk " .. hunk_spec, vim.log.levels.INFO)
      if callback then
        callback(data, nil)
      end
    end)
  end

  if opts.confirm == false then
    execute_reset()
    return
  end

  local dry_req = vim.tbl_extend("force", restore_req, { dry_run = true })
  cli.restore_async(dry_req, { repo_root = repo_root }, function(preview, preview_err)
    if preview_err then
      vim.notify("Ordinality restore preview failed: " .. preview_err, vim.log.levels.ERROR)
      if callback then
        callback(nil, preview_err)
      end
      return
    end
    confirm_restore_preview(preview, "reset hunk " .. hunk_spec, execute_reset, function()
      vim.notify("Ordinality: restore hunk cancelled", vim.log.levels.INFO)
      if callback then
        callback(nil, nil)
      end
    end)
  end)
end

---@param bufnr integer|nil
---@param opts { confirm?: boolean, from?: string }|nil
---@param callback fun(data: table|nil, err: string|nil)|nil
function M.reset_file_async(bufnr, opts, callback)
  bufnr = (bufnr and bufnr ~= 0) and bufnr or vim.api.nvim_get_current_buf()
  opts = opts or {}
  local abs_path = vim.api.nvim_buf_get_name(bufnr)
  local repo_root = (state_by_buf[bufnr] and state_by_buf[bufnr].repo_root) or cli.find_repo_root(abs_path)
  if not repo_root or abs_path == "" then
    local err = "Current buffer is not inside an Ordinality repository."
    vim.notify("Ordinality: " .. err, vim.log.levels.WARN)
    if callback then
      callback(nil, err)
    end
    return
  end
  local rel = cli.rel_path(repo_root, abs_path)
  if not rel then
    local err = "Current buffer is outside the Ordinality repository."
    vim.notify("Ordinality: " .. err, vim.log.levels.WARN)
    if callback then
      callback(nil, err)
    end
    return
  end

  local restore_req = { from = opts.from, paths = { rel } }

  local function execute_reset()
    cli.restore_async(restore_req, { repo_root = repo_root }, function(data, err)
      if err then
        vim.notify("Ordinality restore failed: " .. err, vim.log.levels.ERROR)
        if callback then
          callback(nil, err)
        end
        return
      end
      if vim.api.nvim_buf_is_valid(bufnr) then
        pcall(vim.cmd, "checktime")
        M.refresh(bufnr, { repo_root = repo_root })
      end
      if on_mutated_cb then
        on_mutated_cb(repo_root)
      end
      vim.notify("Ordinality: restored " .. rel, vim.log.levels.INFO)
      if callback then
        callback(data, nil)
      end
    end)
  end

  if opts.confirm == false then
    execute_reset()
    return
  end

  local dry_req = vim.tbl_extend("force", restore_req, { dry_run = true })
  cli.restore_async(dry_req, { repo_root = repo_root }, function(preview, preview_err)
    if preview_err then
      vim.notify("Ordinality restore preview failed: " .. preview_err, vim.log.levels.ERROR)
      if callback then
        callback(nil, preview_err)
      end
      return
    end
    confirm_restore_preview(preview, "restore " .. rel, execute_reset, function()
      vim.notify("Ordinality: restore cancelled", vim.log.levels.INFO)
      if callback then
        callback(nil, nil)
      end
    end)
  end)
end

---@param enable boolean|nil
---@param bufnr integer|nil
---@return boolean enabled
function M.toggle(enable, bufnr)
  if type(enable) == "boolean" then
    runtime_enabled = enable
  else
    runtime_enabled = not M.is_enabled()
  end
  if runtime_enabled then
    for _, b in ipairs(vim.api.nvim_list_bufs()) do
      if vim.api.nvim_buf_is_loaded(b) and vim.bo[b].buftype == "" then
        M.refresh(b)
      end
    end
  else
    for _, b in ipairs(vim.api.nvim_list_bufs()) do
      M.clear(b)
    end
    if bufnr then
      M.clear(bufnr)
    end
  end
  return runtime_enabled
end

return M
