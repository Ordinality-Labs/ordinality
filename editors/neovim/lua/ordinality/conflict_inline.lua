local cli = require("ordinality.cli")
local config = require("ordinality.config")
local highlights = require("ordinality.highlights")

local M = {}

M.namespace = vim.api.nvim_create_namespace("ordinality_conflict_inline")

highlights.setup()

---@class OrdinalityConflictSection
---@field selector string
---@field start_line integer 1-based inclusive
---@field end_line integer 1-based inclusive
---@field hl_group string

---@class OrdinalityConflictBlock
---@field hunk_index integer 1-based hunk index matching `ord resolve --hunk`
---@field kind "undo-run"|"merge"|"rebase"|"multi"
---@field start_line integer 1-based inclusive
---@field end_line integer 1-based inclusive
---@field available_sides string[]
---@field sides_count integer|nil
---@field marker_lines integer[] 1-based marker lines
---@field sections OrdinalityConflictSection[]

---@class OrdinalityConflictBufState
---@field timer table|nil
---@field blocks OrdinalityConflictBlock[]
---@field parse_err string|nil

---@type table<integer, OrdinalityConflictBufState>
local state_by_buf = {}

local DIFF3_MARKER_SPECS = {
  {
    kind = "undo-run",
    current = "<<<<<<< current",
    base = "||||||| after agent run",
    other = "=======",
    end_marker = ">>>>>>> before agent run",
  },
  {
    kind = "merge",
    current = "<<<<<<< ours",
    base = "||||||| base",
    other = "=======",
    end_marker = ">>>>>>> theirs",
  },
  {
    kind = "rebase",
    current = "<<<<<<< ours (destination)",
    base = "||||||| base",
    other = "=======",
    end_marker = ">>>>>>> theirs (rebased)",
  },
}

local STACKED_MULTI_END = ">>>>>>> conflict ends"

---@param line string
---@return string
local function strip_cr(line)
  if line:sub(-1) == "\r" then
    return line:sub(1, -2)
  end
  return line
end

---@param line string
---@return string|nil kind ("side"|"base"), integer|nil ordinal
local function parse_multi_section_marker(line)
  local side_num = line:match("^%+%+%+%+%+%+%+ side ([1-9]%d*)$")
  if side_num then
    return "side", tonumber(side_num)
  end
  local base_num = line:match("^%-%-%-%-%-%-%- base ([1-9]%d*)$")
  if base_num then
    return "base", tonumber(base_num)
  end
  return nil, nil
end

---@param line string
---@param line_no integer
---@return table|nil
local function match_opening_line(line, line_no)
  for _, spec in ipairs(DIFF3_MARKER_SPECS) do
    if line == spec.current then
      return {
        kind = "diff3",
        spec = spec,
        start_line = line_no,
        seen_base = false,
        seen_other = false,
        marker_lines = { line_no },
        current_start = line_no + 1,
        current_end = nil,
        base_start = nil,
        base_end = nil,
        other_start = nil,
      }
    end
  end
  local sides_str = line:match("^<<<<<<< conflict %(([1-9]%d*) sides%)$")
  if sides_str then
    return {
      kind = "multi",
      start_line = line_no,
      sides_count = tonumber(sides_str),
      marker_lines = { line_no },
      available_sides = {},
      seen_sides = {},
      add_count = 0,
      sections = {},
      active_section = nil,
    }
  end
  return nil
end

---@param line string
---@return boolean
local function is_non_open_conflict_marker(line)
  if line == STACKED_MULTI_END or line == "=======" then
    return true
  end
  if parse_multi_section_marker(line) ~= nil then
    return true
  end
  for _, spec in ipairs(DIFF3_MARKER_SPECS) do
    if line == spec.base or line == spec.end_marker then
      return true
    end
  end
  return false
end

--- Parse all Ordinality conflict marker blocks from buffer lines with fail-closed validation.
--- Supports `undo-run`, `merge`, `rebase`, and stacked multi-sided conflict blocks.
--- Returns `(blocks, nil)` when valid (including when there are no conflicts),
--- or `({}, err)` when markers are nested, mismatched, out-of-order, stray, or unclosed.
---@param lines string[]
---@return OrdinalityConflictBlock[], string|nil
function M.parse_lines(lines)
  local blocks = {}
  local current = nil

  for i = 1, #lines do
    local line = strip_cr(lines[i] or "")
    local maybe_open = match_opening_line(line, i)
    if maybe_open then
      if current then
        return {}, string.format("Nested or unclosed conflict marker at line %d.", i)
      end
      current = maybe_open
    elseif not current then
      if is_non_open_conflict_marker(line) then
        return {}, string.format("Stray conflict marker outside block at line %d.", i)
      end
    elseif current.kind == "diff3" then
      local spec = current.spec
      if line == spec.base then
        if current.seen_base or current.seen_other then
          return {}, string.format("Unexpected base conflict marker at line %d.", i)
        end
        current.seen_base = true
        current.current_end = i - 1
        current.base_start = i + 1
        table.insert(current.marker_lines, i)
      elseif line == spec.other then
        if current.seen_other then
          return {}, string.format("Duplicate separator marker at line %d.", i)
        end
        current.seen_other = true
        if current.seen_base then
          current.base_end = i - 1
        else
          current.current_end = i - 1
        end
        current.other_start = i + 1
        table.insert(current.marker_lines, i)
      elseif line == spec.end_marker then
        if not current.seen_other then
          return {}, string.format("Closing conflict marker before '=======' at line %d.", i)
        end
        table.insert(current.marker_lines, i)
        local is_undo = spec.kind == "undo-run"
        local ours_label = is_undo and "current" or "ours"
        local base_label = is_undo and "after" or "base"
        local theirs_label = is_undo and "before" or "theirs"

        local available_sides
        local sections = {}
        if current.current_start <= (current.current_end or 0) then
          table.insert(sections, {
            selector = ours_label,
            start_line = current.current_start,
            end_line = current.current_end,
            hl_group = "OrdinalityConflictOurs",
          })
        end
        if current.seen_base then
          available_sides = { ours_label, base_label, theirs_label }
          if current.base_start <= (current.base_end or 0) then
            table.insert(sections, {
              selector = base_label,
              start_line = current.base_start,
              end_line = current.base_end,
              hl_group = "OrdinalityConflictBase",
            })
          end
        else
          available_sides = { ours_label, theirs_label }
        end
        if current.other_start <= i - 1 then
          table.insert(sections, {
            selector = theirs_label,
            start_line = current.other_start,
            end_line = i - 1,
            hl_group = "OrdinalityConflictTheirs",
          })
        end

        table.insert(blocks, {
          hunk_index = #blocks + 1,
          kind = spec.kind,
          start_line = current.start_line,
          end_line = i,
          available_sides = available_sides,
          sides_count = nil,
          marker_lines = current.marker_lines,
          sections = sections,
        })
        current = nil
      elseif is_non_open_conflict_marker(line) then
        return {}, string.format("Mismatched conflict marker inside diff3 block at line %d.", i)
      end
    else
      -- Stacked multi-sided block
      local sec_kind, sec_num = parse_multi_section_marker(line)
      if sec_kind then
        if current.active_section then
          current.active_section.end_line = i - 1
          if current.active_section.start_line <= current.active_section.end_line then
            table.insert(current.sections, current.active_section)
          end
        end
        table.insert(current.marker_lines, i)
        local key = string.format("%s-%d", sec_kind, sec_num)
        if not current.seen_sides[key] then
          current.seen_sides[key] = true
          table.insert(current.available_sides, key)
        end
        if sec_kind == "side" then
          current.add_count = current.add_count + 1
        end
        current.active_section = {
          selector = key,
          start_line = i + 1,
          end_line = i,
          hl_group = sec_kind == "base" and "OrdinalityConflictBase" or "OrdinalityConflictMulti",
        }
      elseif line == STACKED_MULTI_END then
        if current.active_section then
          current.active_section.end_line = i - 1
          if current.active_section.start_line <= current.active_section.end_line then
            table.insert(current.sections, current.active_section)
          end
          current.active_section = nil
        end
        if #current.available_sides == 0 or current.add_count ~= current.sides_count then
          return {}, string.format(
            "Stacked conflict at line %d declared %d side(s) but found %d.",
            current.start_line,
            current.sides_count,
            current.add_count
          )
        end
        table.insert(current.marker_lines, i)
        table.insert(blocks, {
          hunk_index = #blocks + 1,
          kind = "multi",
          start_line = current.start_line,
          end_line = i,
          available_sides = current.available_sides,
          sides_count = current.sides_count,
          marker_lines = current.marker_lines,
          sections = current.sections,
        })
        current = nil
      elseif is_non_open_conflict_marker(line) then
        return {}, string.format("Mismatched conflict marker inside multi-sided block at line %d.", i)
      end
    end
  end

  if current then
    return {}, string.format("Unclosed conflict block starting at line %d.", current.start_line)
  end

  return blocks, nil
end

---@return table
local function conflicts_cfg()
  return config.values.conflicts or {}
end

---@return boolean
function M.is_enabled()
  local cfg = conflicts_cfg()
  if cfg.enabled == nil then
    return true
  end
  return cfg.enabled == true
end

---@param bufnr integer
---@return OrdinalityConflictBufState
local function ensure_state(bufnr)
  local st = state_by_buf[bufnr]
  if not st then
    st = {
      timer = nil,
      blocks = {},
      parse_err = nil,
    }
    state_by_buf[bufnr] = st
  end
  return st
end

---@param st OrdinalityConflictBufState|nil
local function stop_timer(st)
  if st and st.timer then
    pcall(st.timer.stop, st.timer)
    pcall(st.timer.close, st.timer)
    st.timer = nil
  end
end

---@param bufnr integer|nil
function M.clear(bufnr)
  bufnr = (bufnr and bufnr ~= 0) and bufnr or vim.api.nvim_get_current_buf()
  local st = state_by_buf[bufnr]
  if st then
    stop_timer(st)
    st.blocks = {}
    st.parse_err = nil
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

---@param block OrdinalityConflictBlock
---@param total integer
---@return string
local function format_hint(block, total)
  local kind_label = block.kind == "multi"
      and string.format("multi %d sides", block.sides_count or #block.available_sides)
    or block.kind
  local sides_str = table.concat(block.available_sides, "|")
  return string.format(
    "  [Conflict #%d/%d (%s) · :OrdConflictTake %s | :OrdConflictPick]",
    block.hunk_index,
    total,
    kind_label,
    sides_str
  )
end

---@param bufnr integer
---@param blocks OrdinalityConflictBlock[]
local function render_blocks(bufnr, blocks)
  if not vim.api.nvim_buf_is_valid(bufnr) then
    return
  end
  vim.api.nvim_buf_clear_namespace(bufnr, M.namespace, 0, -1)
  if #blocks == 0 or not M.is_enabled() then
    return
  end

  local cfg = conflicts_cfg()
  local show_hl = cfg.highlights ~= false
  local show_vt = cfg.virtual_text ~= false
  if not show_hl and not show_vt then
    return
  end

  local priority = tonumber(cfg.priority) or 200
  local total = #blocks
  local line_count = vim.api.nvim_buf_line_count(bufnr)

  for _, block in ipairs(blocks) do
    if show_hl then
      for _, line_no in ipairs(block.marker_lines) do
        if line_no >= 1 and line_no <= line_count then
          vim.api.nvim_buf_set_extmark(bufnr, M.namespace, line_no - 1, 0, {
            line_hl_group = "OrdinalityConflictHeader",
            priority = priority,
          })
        end
      end
      for _, sec in ipairs(block.sections) do
        local first = math.max(1, sec.start_line)
        local last = math.min(line_count, sec.end_line)
        for line_no = first, last do
          vim.api.nvim_buf_set_extmark(bufnr, M.namespace, line_no - 1, 0, {
            line_hl_group = sec.hl_group,
            priority = priority,
          })
        end
      end
    end
    if show_vt and block.start_line >= 1 and block.start_line <= line_count then
      vim.api.nvim_buf_set_extmark(bufnr, M.namespace, block.start_line - 1, 0, {
        virt_text = { { format_hint(block, total), "OrdinalityConflictHint" } },
        virt_text_pos = "eol",
        priority = priority,
      })
    end
  end
end

--- Synchronously parse and refresh inline conflict overlays for `bufnr`.
--- Never spawns any subprocess.
---@param bufnr integer|nil
---@return OrdinalityConflictBlock[], string|nil
function M.refresh_buffer(bufnr)
  bufnr = (bufnr and bufnr ~= 0) and bufnr or vim.api.nvim_get_current_buf()
  if not vim.api.nvim_buf_is_valid(bufnr) or vim.bo[bufnr].buftype ~= "" then
    return {}, nil
  end
  local st = ensure_state(bufnr)
  stop_timer(st)

  local lines = vim.api.nvim_buf_get_lines(bufnr, 0, -1, false)
  local blocks, parse_err = M.parse_lines(lines)
  st.blocks = blocks
  st.parse_err = parse_err

  if parse_err or not M.is_enabled() then
    vim.api.nvim_buf_clear_namespace(bufnr, M.namespace, 0, -1)
  else
    render_blocks(bufnr, blocks)
  end
  return blocks, parse_err
end

--- Schedule a debounced overlay refresh for `bufnr` (used by TextChanged/TextChangedI).
---@param bufnr integer|nil
function M.schedule_refresh(bufnr)
  bufnr = (bufnr and bufnr ~= 0) and bufnr or vim.api.nvim_get_current_buf()
  if not vim.api.nvim_buf_is_valid(bufnr) or vim.bo[bufnr].buftype ~= "" then
    return
  end
  if not M.is_enabled() then
    M.clear(bufnr)
    return
  end
  local st = ensure_state(bufnr)
  stop_timer(st)
  local delay = tonumber(conflicts_cfg().debounce_ms)
  if delay == nil then
    delay = 80
  end
  local uv = vim.uv or vim.loop
  if not uv or delay <= 0 then
    M.refresh_buffer(bufnr)
    return
  end
  local timer = uv.new_timer()
  st.timer = timer
  timer:start(delay, 0, function()
    stop_timer(st)
    vim.schedule(function()
      if vim.api.nvim_buf_is_valid(bufnr) then
        M.refresh_buffer(bufnr)
      end
    end)
  end)
end

--- Refresh inline conflict overlays across all loaded normal buffers.
function M.refresh_all_buffers()
  for _, b in ipairs(vim.api.nvim_list_bufs()) do
    if vim.api.nvim_buf_is_valid(b) and vim.api.nvim_buf_is_loaded(b) and vim.bo[b].buftype == "" then
      M.refresh_buffer(b)
    end
  end
end

---@param bufnr integer|nil
---@return OrdinalityConflictBlock[], string|nil
function M.get_blocks(bufnr)
  return M.refresh_buffer(bufnr)
end

---@param bufnr integer|nil
---@param cursor_line integer|nil 1-based line override
---@return OrdinalityConflictBlock|nil, string|nil
function M.get_block_at_cursor(bufnr, cursor_line)
  bufnr = (bufnr and bufnr ~= 0) and bufnr or vim.api.nvim_get_current_buf()
  local blocks, parse_err = M.refresh_buffer(bufnr)
  if parse_err then
    return nil, parse_err
  end
  local line_no = cursor_line or vim.api.nvim_win_get_cursor(0)[1]
  for _, block in ipairs(blocks) do
    if line_no >= block.start_line and line_no <= block.end_line then
      return block, nil
    end
  end
  return nil, nil
end

---@param bufnr integer|nil
---@param direction 1|-1
---@return OrdinalityConflictBlock|nil
local function jump_conflict(bufnr, direction)
  bufnr = (bufnr and bufnr ~= 0) and bufnr or vim.api.nvim_get_current_buf()
  local blocks, parse_err = M.refresh_buffer(bufnr)
  if parse_err then
    vim.notify("Ordinality: malformed conflict markers — " .. parse_err, vim.log.levels.WARN)
    return nil
  end
  if #blocks == 0 then
    vim.notify("Ordinality: no conflict hunks in buffer", vim.log.levels.INFO)
    return nil
  end

  local cursor_line = vim.api.nvim_win_get_cursor(0)[1]
  local target = nil
  local wrapped = false

  if direction > 0 then
    for _, block in ipairs(blocks) do
      if block.start_line > cursor_line then
        target = block
        break
      end
    end
    if not target then
      target = blocks[1]
      wrapped = true
    end
  else
    for i = #blocks, 1, -1 do
      local block = blocks[i]
      if block.start_line < cursor_line then
        target = block
        break
      end
    end
    if not target then
      target = blocks[#blocks]
      wrapped = true
    end
  end

  vim.api.nvim_win_set_cursor(0, { target.start_line, 0 })
  local wrap_note = wrapped and (direction > 0 and " (wrapped to first)" or " (wrapped to last)") or ""
  vim.notify(
    string.format("Ordinality: conflict hunk %d/%d (%s)%s", target.hunk_index, #blocks, target.kind, wrap_note),
    vim.log.levels.INFO
  )
  return target
end

---@param bufnr integer|nil
---@return OrdinalityConflictBlock|nil
function M.next_conflict(bufnr)
  return jump_conflict(bufnr, 1)
end

---@param bufnr integer|nil
---@return OrdinalityConflictBlock|nil
function M.prev_conflict(bufnr)
  return jump_conflict(bufnr, -1)
end

---@param sides string[]
---@param side string
---@return boolean
local function is_valid_side(sides, side)
  for _, s in ipairs(sides) do
    if s == side then
      return true
    end
  end
  return false
end

---@param bufnr integer
---@param opts { repo_root?: string }|nil
---@return { repo_root: string, rel_path: string, block: OrdinalityConflictBlock }|nil, string|nil
local function validate_hunk_context(bufnr, opts)
  opts = opts or {}
  if not vim.api.nvim_buf_is_valid(bufnr) or vim.bo[bufnr].buftype ~= "" then
    return nil, "Current buffer is not a file buffer."
  end
  local abs_path = vim.api.nvim_buf_get_name(bufnr)
  if abs_path == "" then
    return nil, "Current buffer has no file path on disk."
  end
  if vim.bo[bufnr].modified then
    return nil, "Buffer has unsaved changes. Save (:w) or reload (:e!) before resolving a conflict hunk."
  end
  local block, parse_err = M.get_block_at_cursor(bufnr)
  if parse_err then
    return nil, "Malformed conflict markers: " .. parse_err
  end
  if not block then
    return nil, "Cursor is not inside a conflict hunk."
  end
  local repo_root = opts.repo_root or cli.find_repo_root(abs_path)
  if not repo_root then
    return nil, "Not inside an Ordinality (.ord) repository."
  end
  local rel_path = cli.rel_path(repo_root, abs_path)
  if not rel_path then
    return nil, "File is outside the Ordinality repository."
  end
  return {
    repo_root = repo_root,
    rel_path = rel_path,
    block = block,
  }, nil
end

--- Resolve the conflict hunk at the cursor by taking `side` via `ord resolve --take <side> --hunk <N>`.
---@param side string
---@param opts { bufnr?: integer, repo_root?: string, revision?: string, dry_run?: boolean }|nil
---@param callback fun(data: table|nil, err: string|nil)|nil
function M.take_hunk_async(side, opts, callback)
  opts = opts or {}
  local bufnr = (opts.bufnr and opts.bufnr ~= 0) and opts.bufnr or vim.api.nvim_get_current_buf()
  local ctx, err = validate_hunk_context(bufnr, opts)
  if not ctx then
    vim.notify("Ordinality: " .. err, vim.log.levels.WARN)
    if callback then
      callback(nil, err)
    end
    return
  end

  local trimmed_side = vim.trim(tostring(side or ""))
  if trimmed_side == "" or not is_valid_side(ctx.block.available_sides, trimmed_side) then
    local side_err = string.format(
      "Invalid side '%s' for %s conflict hunk #%d. Valid sides: %s",
      trimmed_side,
      ctx.block.kind,
      ctx.block.hunk_index,
      table.concat(ctx.block.available_sides, ", ")
    )
    vim.notify("Ordinality: " .. side_err, vim.log.levels.WARN)
    if callback then
      callback(nil, side_err)
    end
    return
  end

  local conflicts = require("ordinality.conflicts")
  conflicts.take_async({
    side = trimmed_side,
    paths = { ctx.rel_path },
    hunk = ctx.block.hunk_index,
    revision = opts.revision,
    dry_run = opts.dry_run,
  }, { repo_root = ctx.repo_root }, callback)
end

--- Interactively pick a valid side for the conflict hunk at the cursor and resolve it.
---@param opts { bufnr?: integer, repo_root?: string, revision?: string, dry_run?: boolean }|nil
---@param callback fun(data: table|nil, err: string|nil)|nil
function M.pick_hunk_async(opts, callback)
  opts = opts or {}
  local bufnr = (opts.bufnr and opts.bufnr ~= 0) and opts.bufnr or vim.api.nvim_get_current_buf()
  local ctx, err = validate_hunk_context(bufnr, opts)
  if not ctx then
    vim.notify("Ordinality: " .. err, vim.log.levels.WARN)
    if callback then
      callback(nil, err)
    end
    return
  end

  local block = ctx.block
  vim.ui.select(block.available_sides, {
    prompt = string.format("Take side for conflict hunk #%d (%s):", block.hunk_index, block.kind),
  }, function(choice)
    if not choice or choice == "" then
      if callback then
        callback(nil, nil)
      end
      return
    end
    M.take_hunk_async(choice, opts, callback)
  end)
end

--- Register opt-in conflict keymaps when `config.values.keymaps.enabled` is true.
---@param prefix string
---@param handlers { next: function, prev: function, pick: function }
function M.register_keymaps(prefix, handlers)
  local cfg = conflicts_cfg()
  local ckm = cfg.keymaps
  if ckm == false then
    return
  end
  if type(ckm) == "table" and ckm.enabled == false then
    return
  end
  local next_lhs = (type(ckm) == "table" and ckm.next) or "]x"
  local prev_lhs = (type(ckm) == "table" and ckm.prev) or "[x"
  local pick_lhs = (type(ckm) == "table" and ckm.pick) or (prefix .. "x")

  if next_lhs and next_lhs ~= "" then
    vim.keymap.set("n", next_lhs, handlers.next, { desc = "Ordinality: Next Conflict Hunk" })
  end
  if prev_lhs and prev_lhs ~= "" then
    vim.keymap.set("n", prev_lhs, handlers.prev, { desc = "Ordinality: Previous Conflict Hunk" })
  end
  if pick_lhs and pick_lhs ~= "" then
    vim.keymap.set("n", pick_lhs, handlers.pick, { desc = "Ordinality: Pick Conflict Hunk Side" })
  end
end

return M
