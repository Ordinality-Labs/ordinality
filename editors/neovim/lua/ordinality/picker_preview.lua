local cli = require("ordinality.cli")
local config = require("ordinality.config")
local highlights = require("ordinality.highlights")

local M = {}

M.namespace = vim.api.nvim_create_namespace("ordinality_picker_preview")

highlights.setup()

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

---@param item table|nil
---@return string|nil
function M.resolve_target(item)
  if type(item) ~= "table" then
    return nil
  end
  if is_non_empty_str(item.revision) then
    return item.revision
  end
  if is_non_empty_str(item.name) then
    return item.name
  end
  if is_non_empty_str(item.change_id) then
    return item.change_id
  end
  return nil
end

---@param item table|nil
---@return string|nil
function M.resolve_yank_id(item)
  if type(item) ~= "table" then
    return nil
  end
  if is_non_empty_str(item.change_id) then
    return item.change_id
  end
  if is_non_empty_str(item.revision) then
    return item.revision
  end
  if is_non_empty_str(item.name) then
    return item.name
  end
  return nil
end

---@param key any
---@return string|nil
function M.to_fzf_key(key)
  if not is_non_empty_str(key) then
    return nil
  end
  local trimmed = vim.trim(key)
  if trimmed == "" then
    return nil
  end
  local mod, ch = trimmed:match("^<([CcMmAaSs])%-([^>]+)>$")
  if mod and ch then
    local m = mod:lower()
    local prefix = (m == "c" and "ctrl")
      or ((m == "m" or m == "a") and "alt")
      or (m == "s" and "shift")
    if prefix then
      return prefix .. "-" .. ch:lower()
    end
  end
  return trimmed:lower()
end

---@param opts table|nil
---@return boolean
function M.is_preview_enabled(opts)
  if type(opts) == "table" and opts.preview ~= nil then
    return opts.preview ~= false
  end
  local picker_cfg = config.values.pickers
  if type(picker_cfg) == "table" and picker_cfg.preview ~= nil then
    return picker_cfg.preview ~= false
  end
  return true
end

---@param opts table|nil
---@return { details: string|false|nil, evolog: string|false|nil, yank: string|false|nil }
function M.resolve_action_keys(opts)
  local defaults = (config.defaults.pickers and config.defaults.pickers.actions) or {}
  local cfg_actions = (config.values.pickers and config.values.pickers.actions) or {}
  local opt_actions = (type(opts) == "table" and type(opts.action_keys) == "table" and opts.action_keys) or {}
  local keys = {}
  for _, name in ipairs({ "details", "evolog", "yank" }) do
    local val = opt_actions[name]
    if val == nil then
      val = cfg_actions[name]
    end
    if val == nil then
      val = defaults[name]
    end
    if is_non_empty_str(val) then
      keys[name] = val
    else
      keys[name] = false
    end
  end
  return keys
end

---@param item table
---@param shown table|nil
---@return table[]
local function collect_refs(item, shown)
  local seen = {}
  local refs = {}
  local function add(text, hl)
    if is_non_empty_str(text) and not seen[text] then
      seen[text] = true
      table.insert(refs, { text = text, hl = hl })
    end
  end

  if is_non_empty_str(item.name) then
    local label = item.active and ("* " .. item.name) or item.name
    add(label, item.active and "OrdinalityWorkingCopy" or "OrdinalityRef")
  end
  for _, src in ipairs({ shown, item }) do
    if type(src) == "table" then
      for _, b in ipairs(src.branches or {}) do
        add(b, "OrdinalityRef")
      end
      for _, rm in ipairs(src.remotes or {}) do
        add(rm, "OrdinalityRef")
      end
      for _, t in ipairs(src.tags or {}) do
        add("tag:" .. t, "OrdinalityTag")
      end
      if src.has_conflict then
        add("conflict", "OrdinalityConflict")
      end
    end
  end
  return refs
end

---@param item table|nil
---@param shown table|nil
---@param opts { loading?: boolean, err?: string|nil, action_keys?: table }|nil
---@return string[] lines, table[] marks
function M.format_preview(item, shown, opts)
  opts = opts or {}
  item = type(item) == "table" and item or {}
  shown = type(shown) == "table" and shown or nil

  local lines = {}
  local marks = {}

  local function push_kv(label, value, hl)
    if not is_non_empty_str(value) then
      return
    end
    local line = label .. value
    table.insert(lines, line)
    table.insert(marks, { #lines - 1, 0, #label, "OrdinalitySection" })
    if hl then
      table.insert(marks, { #lines - 1, #label, #line, hl })
    end
  end

  local rev_id = (shown and is_non_empty_str(shown.revision) and shown.revision)
    or (is_non_empty_str(item.revision) and item.revision)
    or ""
  local chg_id = (shown and is_non_empty_str(shown.change_id) and shown.change_id)
    or (is_non_empty_str(item.change_id) and item.change_id)
    or ""
  local signer = (shown and is_non_empty_str(shown.signer) and shown.signer)
    or (is_non_empty_str(item.signer) and item.signer)
    or ""
  local ts = (shown and is_non_empty_str(shown.time) and shown.time)
    or (is_non_empty_str(item.time) and item.time)
    or (is_non_empty_str(item.timestamp) and item.timestamp)
    or ""

  if rev_id ~= "" then
    push_kv("Revision: ", cli.short_id(rev_id, 16), "OrdinalityRevisionId")
  end
  if chg_id ~= "" then
    push_kv("Change:   ", cli.short_id(chg_id, 16), "OrdinalityChangeId")
  end
  if signer ~= "" then
    push_kv("Signer:   ", signer, "OrdinalitySigner")
  end
  if ts ~= "" then
    push_kv("Time:     ", ts, "OrdinalityDate")
  end

  local refs = collect_refs(item, shown)
  if #refs > 0 then
    local label = "Refs:     "
    local parts = {}
    local pos = #label
    local row = #lines
    for i, r in ipairs(refs) do
      if i > 1 then
        table.insert(parts, ", ")
        pos = pos + 2
      end
      table.insert(parts, r.text)
      table.insert(marks, { row, pos, pos + #r.text, r.hl })
      pos = pos + #r.text
    end
    table.insert(lines, label .. table.concat(parts, ""))
    table.insert(marks, { row, 0, #label, "OrdinalitySection" })
  end

  if type(item.upstream) == "table" and is_non_empty_str(item.upstream.name) then
    local up = item.upstream.name
    if item.upstream.gone then
      up = up .. " (gone)"
    else
      local ahead = tonumber(item.upstream.ahead) or 0
      local behind = tonumber(item.upstream.behind) or 0
      if ahead > 0 or behind > 0 then
        up = string.format("%s (+%d/-%d)", up, ahead, behind)
      end
    end
    push_kv("Upstream: ", up, item.upstream.gone and "OrdinalityConflict" or "OrdinalityRef")
  end

  local sep = string.rep("─", 52)
  table.insert(lines, sep)
  table.insert(marks, { #lines - 1, 0, #sep, "OrdinalitySeparator" })

  local raw_desc = (shown and is_non_empty_str(shown.description) and shown.description)
    or (is_non_empty_str(item.description) and item.description)
    or ""
  if raw_desc == "" then
    local empty = opts.loading and "Loading description..." or "(no description)"
    table.insert(lines, empty)
    table.insert(marks, { #lines - 1, 0, #empty, "OrdinalityDim" })
  else
    for _, desc_line in ipairs(vim.split(raw_desc:gsub("\r\n", "\n"), "\n", { plain = true })) do
      table.insert(lines, desc_line)
    end
  end

  table.insert(lines, sep)
  table.insert(marks, { #lines - 1, 0, #sep, "OrdinalitySeparator" })

  if opts.loading then
    local loading = "Loading changed files..."
    table.insert(lines, loading)
    table.insert(marks, { #lines - 1, 0, #loading, "OrdinalityDim" })
  elseif is_non_empty_str(opts.err) then
    local err_line = "Preview error: " .. tostring(opts.err)
    table.insert(lines, err_line)
    table.insert(marks, { #lines - 1, 0, #err_line, "OrdinalityConflict" })
  elseif shown then
    local files = type(shown.files) == "table" and shown.files or {}
    if #files == 0 then
      local empty_files = "  (no changed files)"
      table.insert(lines, empty_files)
      table.insert(marks, { #lines - 1, 0, #empty_files, "OrdinalityDim" })
    else
      local sec = string.format("Changed Files (%d):", #files)
      table.insert(lines, sec)
      table.insert(marks, { #lines - 1, 0, #sec, "OrdinalitySection" })
      for _, f in ipairs(files) do
        local tag, hl_group = change_tag_and_hl(f.change)
        local display_path = tostring(f.path or "")
        if f.change == "renamed" and is_non_empty_str(f.old_path) then
          display_path = f.old_path .. " -> " .. display_path
        end
        local stat_suffix = ""
        if type(f.insertions) == "number" or type(f.deletions) == "number" then
          stat_suffix = string.format(" (+%d/-%d)", tonumber(f.insertions) or 0, tonumber(f.deletions) or 0)
        end
        local line = string.format("  %s %s%s", tag, display_path, stat_suffix)
        table.insert(lines, line)
        table.insert(marks, { #lines - 1, 2, 2 + #tag, hl_group })
      end
    end
  end

  local keys = opts.action_keys
  if type(keys) == "table" then
    local parts = {}
    if is_non_empty_str(keys.details) then
      table.insert(parts, keys.details .. " details")
    end
    if is_non_empty_str(keys.evolog) then
      table.insert(parts, keys.evolog .. " evolog")
    end
    if is_non_empty_str(keys.yank) then
      table.insert(parts, keys.yank .. " yank")
    end
    if #parts > 0 then
      table.insert(lines, "")
      local footer = "[" .. table.concat(parts, " · ") .. "]"
      table.insert(lines, footer)
      table.insert(marks, { #lines - 1, 0, #footer, "OrdinalityFooter" })
    end
  end

  return lines, marks
end

---@param bufnr integer|nil
---@param lines string[]
---@param marks table[]|nil
function M.apply_to_buffer(bufnr, lines, marks)
  if type(bufnr) ~= "number" or not vim.api.nvim_buf_is_valid(bufnr) then
    return
  end
  highlights.setup()
  local was_modifiable = vim.bo[bufnr].modifiable
  vim.bo[bufnr].modifiable = true
  vim.api.nvim_buf_set_lines(bufnr, 0, -1, false, lines or {})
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
  vim.bo[bufnr].modifiable = was_modifiable
end

--- Create a per-picker-session async preview loader with caching and stale-response cancellation.
---@param cli_opts { repo_root?: string, env?: table }|nil
---@param preview_opts { action_keys?: table }|nil
function M.new_session(cli_opts, preview_opts)
  cli_opts = cli_opts or {}
  preview_opts = preview_opts or {}

  local session = {
    cache = {},
    seq = 0,
    cancelled = false,
  }

  function session:cancel()
    self.cancelled = true
    self.seq = self.seq + 1
  end

  ---@param target string|nil
  ---@return table|nil
  function session:get_cached(target)
    if not is_non_empty_str(target) then
      return nil
    end
    local entry = self.cache[target]
    return entry and entry.data or nil
  end

  ---@param item table|nil
  ---@param on_render fun(lines: string[], marks: table[], meta: { loading: boolean, cached: boolean, target: string|nil })
  function session:load(item, on_render)
    if type(on_render) ~= "function" then
      return
    end
    local target = M.resolve_target(item)
    self.seq = self.seq + 1
    local expected_seq = self.seq

    if not target then
      local lines, marks = M.format_preview(item, nil, {
        err = "No revision target available.",
        action_keys = preview_opts.action_keys,
      })
      on_render(lines, marks, { loading = false, cached = false, target = nil })
      return
    end

    local cached = self.cache[target]
    if cached then
      local lines, marks = M.format_preview(item, cached.data, {
        err = cached.err,
        action_keys = preview_opts.action_keys,
      })
      on_render(lines, marks, { loading = false, cached = true, target = target })
      return
    end

    local loading_lines, loading_marks = M.format_preview(item, nil, {
      loading = true,
      action_keys = preview_opts.action_keys,
    })
    on_render(loading_lines, loading_marks, { loading = true, cached = false, target = target })

    cli.show_async(target, cli_opts, function(shown, err)
      if shown and not err then
        self.cache[target] = { data = shown, err = nil }
      end
      if self.cancelled or expected_seq ~= self.seq then
        return
      end
      local lines, marks = M.format_preview(item, shown, {
        err = err,
        action_keys = preview_opts.action_keys,
      })
      on_render(lines, marks, { loading = false, cached = false, target = target })
    end)
  end

  return session
end

--- Execute a secondary picker action ("details" | "evolog" | "yank") without switching branches.
---@param action_name "details"|"evolog"|"yank"
---@param item table|nil
---@param opts { repo_root?: string, env?: table, actions?: table }|nil
---@return boolean, string|nil
function M.run_action(action_name, item, opts)
  opts = opts or {}
  if type(item) ~= "table" then
    return false, "No item selected."
  end

  if type(opts.actions) == "table" and type(opts.actions[action_name]) == "function" then
    opts.actions[action_name](item)
    return true, nil
  end

  local cli_opts = { repo_root = opts.repo_root, env = opts.env }

  if action_name == "yank" then
    local val = M.resolve_yank_id(item)
    if not val then
      return false, "No revision or change ID to yank."
    end
    vim.fn.setreg('"', val)
    pcall(vim.fn.setreg, "+", val)
    vim.notify("Yanked: " .. val, vim.log.levels.INFO)
    return true, nil
  end

  local target = M.resolve_target(item)
  if not target then
    return false, "No revision target available."
  end

  if action_name == "details" then
    local ui = require("ordinality.ui")
    local rev = {
      revision = is_non_empty_str(item.revision) and item.revision or target,
      change_id = item.change_id,
      description = item.description,
      signer = item.signer,
      parents = item.parents,
      branches = item.branches or (is_non_empty_str(item.name) and { item.name } or nil),
      tags = item.tags,
    }
    local _, _, err = ui.open_revision_details(rev, vim.tbl_extend("force", cli_opts, { async = true }))
    if err then
      vim.notify(err, vim.log.levels.ERROR)
      return false, err
    end
    return true, nil
  end

  if action_name == "evolog" then
    local ord = require("ordinality")
    ord.evolog_async(target, cli_opts)
    return true, nil
  end

  return false, "Unknown picker action: " .. tostring(action_name)
end

return M
