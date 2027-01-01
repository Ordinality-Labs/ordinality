local cli = require("ordinality.cli")
local config = require("ordinality.config")
local highlights = require("ordinality.highlights")

local M = {}

---@param v any
---@return boolean
local function is_non_empty_str(v)
  return type(v) == "string" and v ~= ""
end

M.namespace = vim.api.nvim_create_namespace("ordinality_blame")

---@class OrdinalityBlameState
---@field enabled boolean
---@field generation integer
---@field lines_by_number table<integer, table>
---@field repo_root string|nil
---@field env table|nil
---@field cursor_autocmd_id integer|nil
---@field wipeout_autocmd_id integer|nil

---@type table<integer, OrdinalityBlameState>
local buffer_state = {}
local hover_generation = 0

---@param bufnr integer
---@return OrdinalityBlameState
local function ensure_state(bufnr)
  local st = buffer_state[bufnr]
  if not st then
    st = {
      enabled = false,
      generation = 0,
      lines_by_number = {},
      repo_root = nil,
      env = nil,
      cursor_autocmd_id = nil,
      wipeout_autocmd_id = nil,
    }
    buffer_state[bufnr] = st
  end
  return st
end

---@param id integer|nil
local function safe_del_autocmd(id)
  if id then
    pcall(vim.api.nvim_del_autocmd, id)
  end
end

--- Parse an ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SS...`) into Unix epoch seconds.
---@param iso string|nil
---@return integer|nil
local function parse_iso_utc(iso)
  if type(iso) ~= "string" then
    return nil
  end
  local y, m, d, H, Min, S = iso:match("^(%d%d%d%d)%-(%d%d)%-(%d%d)[T ](%d%d):(%d%d):(%d%d)")
  if not y then
    return nil
  end
  local local_ts = os.time({
    year = tonumber(y),
    month = tonumber(m),
    day = tonumber(d),
    hour = tonumber(H),
    min = tonumber(Min),
    sec = tonumber(S),
  })
  if not local_ts then
    return nil
  end
  -- Adjust local-time os.time() offset back to UTC.
  local now = os.time()
  local utc_now = os.time(os.date("!*t", now))
  local tz_offset = os.difftime(now, utc_now)
  return math.floor(local_ts + tz_offset)
end

--- Normalize a timestamp (epoch seconds, epoch milliseconds, or ISO-8601 string) to epoch seconds.
---@param time_val number|string|nil
---@return integer|nil
local function to_epoch_seconds(time_val)
  if type(time_val) == "number" then
    if time_val > 1e12 then
      return math.floor(time_val / 1000)
    end
    return math.floor(time_val)
  end
  if type(time_val) == "string" then
    return parse_iso_utc(time_val)
  end
  return nil
end

--- Format a timestamp as a concise relative string (e.g. `3d ago`).
---@param time_val number|string|nil
---@param now_epoch integer|nil
---@return string
function M.format_relative_time(time_val, now_epoch)
  local epoch = to_epoch_seconds(time_val)
  if not epoch then
    if type(time_val) == "string" and #time_val >= 10 then
      return time_val:sub(1, 10)
    end
    return ""
  end
  local now = now_epoch or os.time()
  local diff = math.max(0, math.floor(now - epoch))
  if diff < 60 then
    return "just now"
  elseif diff < 3600 then
    return string.format("%dm ago", math.floor(diff / 60))
  elseif diff < 86400 then
    return string.format("%dh ago", math.floor(diff / 3600))
  elseif diff < 86400 * 7 then
    return string.format("%dd ago", math.floor(diff / 86400))
  elseif diff < 86400 * 30 then
    return string.format("%dw ago", math.floor(diff / (86400 * 7)))
  elseif diff < 86400 * 365 then
    return string.format("%dmo ago", math.floor(diff / (86400 * 30)))
  else
    return string.format("%dy ago", math.floor(diff / (86400 * 365)))
  end
end

---@param line table
---@return string
local function format_blame_line(line)
  local chg = cli.short_id(line.change_id, 8)
  local signer = line.signer or "unknown"
  if #signer > 20 then
    signer = signer:sub(1, 20)
  end
  local blame_cfg = config.values.blame or {}
  local use_relative = blame_cfg.relative_time ~= false
  local date_str = ""
  if use_relative then
    date_str = M.format_relative_time(line.time or line.timestamp)
  elseif type(line.timestamp) == "string" and #line.timestamp >= 10 then
    date_str = line.timestamp:sub(1, 10)
  end
  local prefix = blame_cfg.prefix or "  "
  return string.format("%s%s · %s · %s", prefix, chg, signer, date_str)
end

---@param bufnr integer
---@return integer|nil
local function get_buffer_cursor_line(bufnr)
  if vim.api.nvim_get_current_buf() == bufnr then
    local ok, pos = pcall(vim.api.nvim_win_get_cursor, 0)
    if ok and pos then
      return pos[1]
    end
  end
  local winid = vim.fn.bufwinid(bufnr)
  if winid and winid ~= -1 and vim.api.nvim_win_is_valid(winid) then
    local ok, pos = pcall(vim.api.nvim_win_get_cursor, winid)
    if ok and pos then
      return pos[1]
    end
  end
  return 1
end

---@param provenance table|nil
---@return string|nil badge, string|nil hl_group
function M.format_provenance_badge(provenance)
  if type(provenance) ~= "table" then
    return nil, nil
  end
  local kind = is_non_empty_str(provenance.signer_kind) and provenance.signer_kind or "unknown"
  local trust = is_non_empty_str(provenance.trust_status) and provenance.trust_status or nil

  if kind == "working_copy" or trust == "unsaved" then
    return "[working_copy · unsaved]", "OrdinalityProvenanceWorkingCopy"
  end
  if provenance.revoked == true or trust == "revoked" then
    return string.format("[%s · revoked]", kind), "OrdinalityProvenanceRevoked"
  end
  if trust == "trusted" or (trust == nil and provenance.trusted == true) then
    if kind == "agent" then
      return "[agent · trusted]", "OrdinalityProvenanceAgent"
    elseif kind == "human" then
      return "[human · trusted]", "OrdinalityProvenanceTrusted"
    end
    return string.format("[%s · trusted]", kind), "OrdinalityProvenanceUnknown"
  end
  if trust == "untrusted" then
    return string.format("[%s · untrusted]", kind), "OrdinalityProvenanceUntrusted"
  end
  local status = trust or "unknown"
  return string.format("[%s · %s]", kind, status), "OrdinalityProvenanceUnknown"
end

---@param entry table
---@param hl string
---@return table[]
local function build_blame_virt_text(entry, hl)
  local chunks = { { format_blame_line(entry), hl } }
  local blame_cfg = config.values.blame or {}
  if blame_cfg.show_provenance ~= false and type(entry.provenance) == "table" then
    local badge, badge_hl = M.format_provenance_badge(entry.provenance)
    if badge then
      table.insert(chunks, { " · ", hl })
      table.insert(chunks, { badge, badge_hl or hl })
    end
  end
  return chunks
end

---@param bufnr integer
---@param st OrdinalityBlameState
local function apply_extmarks(bufnr, st)
  if not vim.api.nvim_buf_is_valid(bufnr) then
    return
  end
  highlights.setup()
  vim.api.nvim_buf_clear_namespace(bufnr, M.namespace, 0, -1)
  local line_count = vim.api.nvim_buf_line_count(bufnr)
  local blame_cfg = config.values.blame or {}
  local hl = blame_cfg.highlight or "Comment"
  local mode = blame_cfg.mode or "all"

  if mode == "current_line" then
    local cur_line = get_buffer_cursor_line(bufnr)
    if cur_line and cur_line >= 1 and cur_line <= line_count then
      local entry = st.lines_by_number[cur_line]
      if entry then
        vim.api.nvim_buf_set_extmark(bufnr, M.namespace, cur_line - 1, 0, {
          virt_text = build_blame_virt_text(entry, hl),
          virt_text_pos = "eol",
        })
      end
    end
    return
  end

  for lnum_1, entry in pairs(st.lines_by_number) do
    local lnum = lnum_1 - 1
    if lnum >= 0 and lnum < line_count then
      vim.api.nvim_buf_set_extmark(bufnr, M.namespace, lnum, 0, {
        virt_text = build_blame_virt_text(entry, hl),
        virt_text_pos = "eol",
      })
    end
  end
end

---@param bufnr integer
---@param st OrdinalityBlameState
local function sync_autocmds(bufnr, st)
  safe_del_autocmd(st.cursor_autocmd_id)
  st.cursor_autocmd_id = nil

  local mode = (config.values.blame and config.values.blame.mode) or "all"
  if mode == "current_line" then
    st.cursor_autocmd_id = vim.api.nvim_create_autocmd({ "CursorMoved", "CursorMovedI" }, {
      buffer = bufnr,
      callback = function()
        local cur = buffer_state[bufnr]
        if cur and cur.enabled and vim.api.nvim_buf_is_valid(bufnr) then
          apply_extmarks(bufnr, cur)
        end
      end,
    })
  end

  if not st.wipeout_autocmd_id then
    st.wipeout_autocmd_id = vim.api.nvim_create_autocmd("BufWipeout", {
      buffer = bufnr,
      once = true,
      callback = function()
        M.clear(bufnr)
      end,
    })
  end
end

---@param bufnr integer
---@param opts { repo_root?: string, env?: table }|nil
---@return string|nil repo_root, string|nil rel_path, string|nil err
local function resolve_buffer_target(bufnr, opts)
  if not vim.api.nvim_buf_is_valid(bufnr) then
    return nil, nil, "Buffer is no longer valid."
  end
  local buf_name = vim.api.nvim_buf_get_name(bufnr)
  if buf_name == "" then
    return nil, nil, "Current buffer is not backed by a file."
  end
  local st = buffer_state[bufnr]
  local repo_root = (opts and opts.repo_root) or (st and st.repo_root) or cli.find_repo_root(buf_name)
  if not repo_root then
    return nil, nil, "File is not inside an Ordinality (.ord) repository."
  end
  local rel_path = cli.rel_path(repo_root, buf_name)
  if not rel_path then
    return nil, nil, "Cannot resolve repository-relative path for buffer."
  end
  return repo_root, rel_path, nil
end

---@param data table
---@return table<integer, table>
local function index_blame_lines(data)
  local indexed = {}
  for _, entry in ipairs(data.lines or {}) do
    if type(entry.line_number) == "number" and entry.line_number >= 1 then
      indexed[entry.line_number] = entry
    end
  end
  return indexed
end

---@param bufnr integer|nil
function M.clear(bufnr)
  bufnr = bufnr or vim.api.nvim_get_current_buf()
  local st = buffer_state[bufnr]
  if st then
    safe_del_autocmd(st.cursor_autocmd_id)
    safe_del_autocmd(st.wipeout_autocmd_id)
    st.enabled = false
    st.generation = st.generation + 1
  end
  if vim.api.nvim_buf_is_valid(bufnr) then
    vim.api.nvim_buf_clear_namespace(bufnr, M.namespace, 0, -1)
  end
  buffer_state[bufnr] = nil
end

---@param bufnr integer|nil
---@return boolean
function M.is_enabled(bufnr)
  bufnr = bufnr or vim.api.nvim_get_current_buf()
  local st = buffer_state[bufnr]
  return st ~= nil and st.enabled == true
end

--- Inspect cached blame state for a buffer (used for hover and tests).
---@param bufnr integer|nil
---@return OrdinalityBlameState|nil
function M.get_state(bufnr)
  bufnr = bufnr or vim.api.nvim_get_current_buf()
  return buffer_state[bufnr]
end

---@param bufnr integer|nil
---@param opts { repo_root?: string, env?: table }|nil
---@return boolean, string|nil
function M.render(bufnr, opts)
  bufnr = bufnr or vim.api.nvim_get_current_buf()
  local repo_root, rel_path, target_err = resolve_buffer_target(bufnr, opts)
  if not repo_root or not rel_path then
    return false, target_err
  end
  local st = ensure_state(bufnr)
  local env = (opts and opts.env) or st.env
  local data, err = cli.blame(rel_path, { repo_root = repo_root, env = env })
  if err or not data then
    return false, err or "Failed to load blame data."
  end

  st.enabled = true
  st.generation = st.generation + 1
  st.repo_root = repo_root
  st.env = env
  st.lines_by_number = index_blame_lines(data)
  sync_autocmds(bufnr, st)
  apply_extmarks(bufnr, st)
  return true, nil
end

--- Refresh active inline blame asynchronously without blocking Neovim.
--- Drops stale responses using a per-buffer generation counter.
---@param bufnr integer|nil
---@param opts { repo_root?: string, env?: table }|nil
---@param callback fun(ok: boolean, err: string|nil)|nil
---@return integer|nil generation
function M.refresh_async(bufnr, opts, callback)
  bufnr = bufnr or vim.api.nvim_get_current_buf()
  local repo_root, rel_path, target_err = resolve_buffer_target(bufnr, opts)
  if not repo_root or not rel_path then
    if callback then
      vim.schedule(function()
        callback(false, target_err)
      end)
    end
    return nil
  end

  local st = ensure_state(bufnr)
  local was_enabled = st.enabled == true
  st.enabled = true
  st.repo_root = repo_root
  st.env = (opts and opts.env) or st.env
  st.generation = st.generation + 1
  local expected_gen = st.generation

  cli.blame_async(rel_path, { repo_root = repo_root, env = st.env }, function(data, err)
    if not vim.api.nvim_buf_is_valid(bufnr) then
      if callback then
        callback(false, "Buffer is no longer valid.")
      end
      return
    end
    local cur = buffer_state[bufnr]
    if not cur or not cur.enabled or cur.generation ~= expected_gen then
      if callback then
        callback(false, "stale")
      end
      return
    end
    if err or not data then
      if not was_enabled then
        cur.enabled = false
      end
      if callback then
        callback(false, err or "Failed to load blame data.")
      end
      return
    end
    cur.lines_by_number = index_blame_lines(data)
    sync_autocmds(bufnr, cur)
    apply_extmarks(bufnr, cur)
    if callback then
      callback(true, nil)
    end
  end)

  return expected_gen
end

---@param bufnr integer|nil
---@param opts { repo_root?: string, env?: table }|nil
---@return boolean, string|nil
function M.toggle(bufnr, opts)
  bufnr = bufnr or vim.api.nvim_get_current_buf()
  if M.is_enabled(bufnr) then
    M.clear(bufnr)
    return false, nil
  end
  local ok, err = M.render(bufnr, opts)
  if not ok then
    vim.notify(err or "Ordinality blame failed", vim.log.levels.ERROR)
    return false, err
  end
  return true, nil
end

--- Toggle inline blame asynchronously without blocking the editor main thread.
---@param bufnr integer|nil
---@param opts { repo_root?: string, env?: table }|nil
---@param callback fun(enabled: boolean, err: string|nil)|nil
---@return integer|nil generation
function M.toggle_async(bufnr, opts, callback)
  bufnr = bufnr or vim.api.nvim_get_current_buf()
  if M.is_enabled(bufnr) then
    M.clear(bufnr)
    if callback then
      vim.schedule(function()
        callback(false, nil)
      end)
    end
    return nil
  end
  return M.refresh_async(bufnr, opts, function(ok, err)
    if not ok and err ~= "stale" then
      vim.notify(err or "Ordinality blame failed", vim.log.levels.ERROR)
    end
    if callback then
      callback(ok, err)
    end
  end)
end

---@param entry table
---@param shown table|nil
---@param ctx { bufnr?: integer, source_winid?: integer, repo_root?: string, rel_path?: string, env?: table, async?: boolean }|nil
---@return integer float_buf, integer winid
local function render_hover_window(entry, shown, ctx)
  ctx = ctx or {}
  highlights.setup()
  local source_winid = ctx.source_winid
  local full_rev = (shown and shown.revision) or entry.revision or ""
  local full_chg = (shown and shown.change_id) or entry.change_id or ""
  local signer = (shown and shown.signer) or entry.signer or "unknown"
  local ts_raw = (shown and shown.time) or entry.timestamp or ""
  local rel_time = M.format_relative_time(entry.time or entry.timestamp)
  local ts_display = ts_raw
  if rel_time ~= "" then
    ts_display = (ts_raw ~= "" and (ts_raw .. " (" .. rel_time .. ")")) or rel_time
  end
  local description = (shown and shown.description) or ""
  if description == "" then
    description = "(no description)"
  end

  local lines = {
    "Revision: " .. full_rev,
    "Change:   " .. full_chg,
    "Signer:   " .. signer,
    "Time:     " .. ts_display,
  }
  local marks = {}
  if is_non_empty_str(entry.origin_path) then
    table.insert(lines, "Origin:   " .. entry.origin_path)
  end

  local prov = entry.provenance
  if type(prov) == "table" then
    local _, prov_hl = M.format_provenance_badge(prov)
    if is_non_empty_str(prov.signer_kind) then
      table.insert(lines, "Signer Kind:       " .. prov.signer_kind)
    end
    if is_non_empty_str(prov.trust_status) then
      local label = "Trust Status:      "
      local line = label .. prov.trust_status
      table.insert(lines, line)
      if prov_hl then
        table.insert(marks, { #lines - 1, #label, #line, prov_hl })
      end
    end
    if is_non_empty_str(prov.key_id) then
      local local_note = prov.is_local_device == true and " (local device)" or ""
      table.insert(lines, "Key ID:            " .. prov.key_id .. local_note)
    end
    if is_non_empty_str(prov.label) then
      table.insert(lines, "Label:             " .. prov.label)
    end
    if is_non_empty_str(prov.revocation_reason) then
      local label = "Revocation Reason: "
      local line = label .. prov.revocation_reason
      table.insert(lines, line)
      table.insert(marks, { #lines - 1, #label, #line, "OrdinalityProvenanceRevoked" })
    end
    if is_non_empty_str(prov.run_id) then
      table.insert(lines, "Agent Run ID:      " .. prov.run_id)
    end
    if is_non_empty_str(prov.workload) then
      table.insert(lines, "Workload:          " .. prov.workload)
    end
    if type(prov.delegator) == "table" then
      local del = prov.delegator
      local del_parts = {}
      if is_non_empty_str(del.label) then
        table.insert(del_parts, del.label)
      end
      if is_non_empty_str(del.key_id) then
        table.insert(del_parts, del.key_id)
      end
      if is_non_empty_str(del.trust_status) then
        table.insert(del_parts, "(" .. del.trust_status .. ")")
      end
      if is_non_empty_str(del.revocation_reason) then
        table.insert(del_parts, "— " .. del.revocation_reason)
      end
      if #del_parts > 0 then
        table.insert(lines, "Delegator:         " .. table.concat(del_parts, " "))
      end
    end
    if is_non_empty_str(prov.operation_tag) then
      table.insert(lines, "Operation Tag:     " .. prov.operation_tag)
    end
  end

  local sep = string.rep("─", 56)
  table.insert(lines, sep)
  table.insert(marks, { #lines - 1, 0, #sep, "OrdinalitySeparator" })
  for _, dline in ipairs(vim.split(description, "\n", { plain = true })) do
    table.insert(lines, dline)
  end
  table.insert(lines, "")
  local footer = "[d diff · e evolog · b blame · y yank · q / <Esc> close]"
  table.insert(lines, footer)
  table.insert(marks, { #lines - 1, 0, #footer, "OrdinalityFooter" })

  local float_buf = vim.api.nvim_create_buf(false, true)
  vim.bo[float_buf].buftype = "nofile"
  vim.bo[float_buf].bufhidden = "wipe"
  vim.bo[float_buf].swapfile = false
  vim.bo[float_buf].filetype = "ordinality-blame-hover"
  vim.api.nvim_buf_set_lines(float_buf, 0, -1, false, lines)
  vim.bo[float_buf].modifiable = false

  for _, m in ipairs(marks) do
    vim.api.nvim_buf_set_extmark(float_buf, M.namespace, m[1], m[2], {
      end_row = m[1],
      end_col = m[3],
      hl_group = m[4],
    })
  end

  local max_width = 40
  for _, l in ipairs(lines) do
    max_width = math.max(max_width, vim.fn.strdisplaywidth(l) + 2)
  end
  local width = math.min(max_width, math.max(40, math.floor(vim.o.columns * 0.78)))
  local height = math.min(#lines, math.max(6, math.floor(vim.o.lines * 0.5)))

  local win_opts = {
    width = width,
    height = height,
    style = "minimal",
    border = "rounded",
    title = " Ordinality Blame ",
    title_pos = "center",
  }
  if source_winid and vim.api.nvim_win_is_valid(source_winid) and vim.api.nvim_get_current_win() ~= source_winid then
    win_opts.relative = "win"
    win_opts.win = source_winid
    win_opts.row = 1
    win_opts.col = 1
  else
    win_opts.relative = "cursor"
    win_opts.row = 1
    win_opts.col = 0
  end

  local winid = vim.api.nvim_open_win(float_buf, true, win_opts)

  local function close_win()
    if vim.api.nvim_win_is_valid(winid) then
      vim.api.nvim_win_close(winid, true)
    end
  end

  vim.keymap.set("n", "d", function()
    close_win()
    if not is_non_empty_str(ctx.repo_root) or not is_non_empty_str(ctx.rel_path) then
      vim.notify("Cannot open diff: missing repository path context.", vim.log.levels.WARN)
      return
    end
    local ui = require("ordinality.ui")
    local from_rev = (shown and type(shown.parents) == "table" and shown.parents[1]) or nil
    local to_rev = is_non_empty_str(full_rev) and full_rev or nil
    local file_entry = nil
    if shown and type(shown.files) == "table" then
      for _, f in ipairs(shown.files) do
        if f.path == ctx.rel_path or (is_non_empty_str(entry.origin_path) and f.path == entry.origin_path) then
          file_entry = f
          break
        end
      end
    end
    local target_path = (file_entry and is_non_empty_str(file_entry.path) and file_entry.path)
      or (is_non_empty_str(entry.origin_path) and entry.origin_path)
      or ctx.rel_path
    local from_path = (file_entry and is_non_empty_str(file_entry.old_path) and file_entry.old_path) or target_path
    local diff_opts = {
      env = ctx.env,
      from_path = from_path,
      to_path = target_path,
      status = file_entry and file_entry.change or nil,
    }
    if ctx.async then
      ui.open_file_diff_async(ctx.repo_root, target_path, from_rev, to_rev, diff_opts)
    else
      ui.open_file_diff(ctx.repo_root, target_path, from_rev, to_rev, diff_opts)
    end
  end, { buffer = float_buf, silent = true, desc = "Open file diff against first parent" })

  vim.keymap.set("n", "e", function()
    close_win()
    local ui = require("ordinality.ui")
    local target_rev = (is_non_empty_str(full_rev) and full_rev)
      or (is_non_empty_str(full_chg) and full_chg)
      or "@"
    local evolog_opts = {
      repo_root = ctx.repo_root,
      env = ctx.env,
      origin_win = source_winid,
      async = ctx.async,
    }
    if ctx.async then
      ui.open_evolog_async(target_rev, evolog_opts, function(_, _, ev_err)
        if ev_err and ev_err ~= "stale" then
          vim.notify(ev_err, vim.log.levels.ERROR)
        end
      end)
    else
      local _, _, ev_err = ui.open_evolog(target_rev, evolog_opts)
      if ev_err then
        vim.notify(ev_err, vim.log.levels.ERROR)
      end
    end
  end, { buffer = float_buf, silent = true, desc = "Open evolution log for revision" })

  vim.keymap.set("n", "b", function()
    close_win()
    local target_buf = ctx.bufnr
    if not target_buf or not vim.api.nvim_buf_is_valid(target_buf) then
      return
    end
    local toggle_opts = { repo_root = ctx.repo_root, env = ctx.env }
    if ctx.async then
      M.toggle_async(target_buf, toggle_opts)
    else
      M.toggle(target_buf, toggle_opts)
    end
  end, { buffer = float_buf, silent = true, desc = "Toggle full-file inline blame" })

  vim.keymap.set("n", "y", function()
    local target_id = (is_non_empty_str(full_chg) and full_chg) or full_rev
    if is_non_empty_str(target_id) then
      vim.fn.setreg('"', target_id)
      pcall(vim.fn.setreg, "+", target_id)
      vim.notify("Yanked: " .. target_id, vim.log.levels.INFO)
    end
  end, { buffer = float_buf, silent = true, desc = "Yank Change ID" })

  vim.keymap.set("n", "q", close_win, { buffer = float_buf, silent = true, desc = "Close blame hover" })
  vim.keymap.set("n", "<Esc>", close_win, { buffer = float_buf, silent = true, desc = "Close blame hover" })

  return float_buf, winid
end

--- Open a floating card with full revision details for the cursor line.
---@param bufnr integer|nil
---@param opts { repo_root?: string, env?: table, line?: integer }|nil
---@return integer|nil bufnr, integer|nil winid, string|nil err
function M.hover(bufnr, opts)
  bufnr = bufnr or vim.api.nvim_get_current_buf()
  local repo_root, rel_path, target_err = resolve_buffer_target(bufnr, opts)
  if not repo_root or not rel_path then
    return nil, nil, target_err
  end
  local st = buffer_state[bufnr]
  local env = (opts and opts.env) or (st and st.env)
  local line_num = (opts and opts.line) or get_buffer_cursor_line(bufnr) or 1

  local entry = st and st.lines_by_number and st.lines_by_number[line_num]
  if not entry then
    local data, err = cli.blame(rel_path, { repo_root = repo_root, env = env })
    if err or not data then
      return nil, nil, err or "Failed to load blame data."
    end
    local indexed = index_blame_lines(data)
    if st then
      st.lines_by_number = indexed
    end
    entry = indexed[line_num]
  end

  if not entry then
    return nil, nil, "No blame information for line " .. tostring(line_num) .. "."
  end

  local shown = nil
  if entry.revision and entry.revision ~= "" then
    shown = cli.show(entry.revision, { repo_root = repo_root, env = env })
  end

  local float_buf, winid = render_hover_window(entry, shown, {
    bufnr = bufnr,
    source_winid = vim.api.nvim_get_current_win(),
    repo_root = repo_root,
    rel_path = rel_path,
    env = env,
    async = false,
  })
  return float_buf, winid, nil
end

--- Open a floating revision card asynchronously without blocking Neovim.
--- Drops superseded requests or requests whose source buffer/window closed.
---@param bufnr integer|nil
---@param opts { repo_root?: string, env?: table, line?: integer }|nil
---@param callback fun(float_buf: integer|nil, winid: integer|nil, err: string|nil)|nil
---@return integer|nil generation
function M.hover_async(bufnr, opts, callback)
  bufnr = bufnr or vim.api.nvim_get_current_buf()
  local repo_root, rel_path, target_err = resolve_buffer_target(bufnr, opts)
  if not repo_root or not rel_path then
    if callback then
      vim.schedule(function()
        callback(nil, nil, target_err)
      end)
    end
    return nil
  end

  local source_winid = vim.api.nvim_get_current_win()
  local st = buffer_state[bufnr]
  local env = (opts and opts.env) or (st and st.env)
  local line_num = (opts and opts.line) or get_buffer_cursor_line(bufnr) or 1

  hover_generation = hover_generation + 1
  local expected_gen = hover_generation

  local function is_stale()
    if hover_generation ~= expected_gen then
      return true
    end
    if not vim.api.nvim_buf_is_valid(bufnr) then
      return true
    end
    if not vim.api.nvim_win_is_valid(source_winid) then
      return true
    end
    if vim.api.nvim_win_get_buf(source_winid) ~= bufnr then
      return true
    end
    return false
  end

  local function open_with_entry(entry)
    if is_stale() then
      if callback then
        callback(nil, nil, "stale")
      end
      return
    end
    if not entry then
      if callback then
        callback(nil, nil, "No blame information for line " .. tostring(line_num) .. ".")
      end
      return
    end
    if entry.revision and entry.revision ~= "" then
      cli.show_async(entry.revision, { repo_root = repo_root, env = env }, function(shown)
        if is_stale() then
          if callback then
            callback(nil, nil, "stale")
          end
          return
        end
        local float_buf, winid = render_hover_window(entry, shown, {
          bufnr = bufnr,
          source_winid = source_winid,
          repo_root = repo_root,
          rel_path = rel_path,
          env = env,
          async = true,
        })
        if callback then
          callback(float_buf, winid, nil)
        end
      end)
      return
    end
    vim.schedule(function()
      if is_stale() then
        if callback then
          callback(nil, nil, "stale")
        end
        return
      end
      local float_buf, winid = render_hover_window(entry, nil, {
        bufnr = bufnr,
        source_winid = source_winid,
        repo_root = repo_root,
        rel_path = rel_path,
        env = env,
        async = true,
      })
      if callback then
        callback(float_buf, winid, nil)
      end
    end)
  end

  local cached_entry = st and st.lines_by_number and st.lines_by_number[line_num]
  if cached_entry then
    open_with_entry(cached_entry)
    return expected_gen
  end

  cli.blame_async(rel_path, { repo_root = repo_root, env = env }, function(data, err)
    if is_stale() then
      if callback then
        callback(nil, nil, "stale")
      end
      return
    end
    if err or not data then
      if callback then
        callback(nil, nil, err or "Failed to load blame data.")
      end
      return
    end
    local indexed = index_blame_lines(data)
    local cur = buffer_state[bufnr]
    if cur then
      cur.lines_by_number = indexed
    end
    open_with_entry(indexed[line_num])
  end)

  return expected_gen
end

return M
