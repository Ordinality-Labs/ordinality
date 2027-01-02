local cli = require("ordinality.cli")
local config = require("ordinality.config")
local picker_preview = require("ordinality.picker_preview")

local M = {}

M.preview = picker_preview

local picker_generation = 0

---@return integer
local function next_picker_gen()
  picker_generation = picker_generation + 1
  return picker_generation
end

---@param obj any
---@return boolean
local function is_callable_picker(obj)
  if type(obj) == "function" then
    return true
  end
  if type(obj) == "table" then
    if type(obj.pick) == "function" then
      return true
    end
    local mt = getmetatable(obj)
    if type(mt) == "table" and type(mt.__call) == "function" then
      return true
    end
  end
  return false
end

--- Detect whether `Snacks.picker` is installed and callable without raising errors.
---@return any|nil
function M.detect_snacks_picker()
  local ok_sp, sp = pcall(require, "snacks.picker")
  if ok_sp and is_callable_picker(sp) then
    return sp
  end
  local ok_s, snacks = pcall(require, "snacks")
  if ok_s and type(snacks) == "table" and is_callable_picker(snacks.picker) then
    return snacks.picker
  end
  if type(_G.Snacks) == "table" and is_callable_picker(_G.Snacks.picker) then
    return _G.Snacks.picker
  end
  return nil
end

---@param rev table
---@return string
local function format_rev_entry(rev)
  local first_line = vim.split(rev.description or "", "\n", { plain = true })[1]
  if not first_line or first_line == "" then
    first_line = "(no description)"
  end
  local refs = {}
  for _, b in ipairs(rev.branches or {}) do
    table.insert(refs, b)
  end
  for _, t in ipairs(rev.tags or {}) do
    table.insert(refs, "tag:" .. t)
  end
  local ref_str = (#refs > 0) and (" [" .. table.concat(refs, ", ") .. "]") or ""
  return string.format("%s%s %s (%s)", cli.short_id(rev.change_id, 8), ref_str, first_line, rev.signer or "")
end

---@param branch table
---@return string
local function format_branch_entry(branch)
  local active = branch.active and "*" or " "
  local name = branch.name or "(unnamed)"
  local chg = cli.short_id(branch.change_id, 8)
  local rev = cli.short_id(branch.revision, 8)
  local upstream = ""
  if type(branch.upstream) == "table" and branch.upstream.name then
    if branch.upstream.gone then
      upstream = string.format(" [%s: gone]", branch.upstream.name)
    else
      local ahead = tonumber(branch.upstream.ahead) or 0
      local behind = tonumber(branch.upstream.behind) or 0
      if ahead > 0 or behind > 0 then
        upstream = string.format(" [%s: +%d/-%d]", branch.upstream.name, ahead, behind)
      else
        upstream = string.format(" [%s]", branch.upstream.name)
      end
    end
  end
  return string.format("%s %s (%s / %s)%s", active, name, chg, rev, upstream)
end

---@param session table
---@param prompt string
---@return table|nil
local function build_telescope_previewer(session, prompt)
  local ok_prev, previewers = pcall(require, "telescope.previewers")
  if not ok_prev or type(previewers.new_buffer_previewer) ~= "function" then
    return nil
  end
  return previewers.new_buffer_previewer({
    title = prompt .. " Preview",
    get_buffer_by_name = function(_, entry)
      local item = entry and entry.value
      local target = picker_preview.resolve_target(item)
      return target and ("ordinality-preview://" .. target) or nil
    end,
    define_preview = function(self, entry)
      local bufnr = self and self.state and self.state.bufnr
      local winid = self and self.state and self.state.winid
      if type(winid) == "number" and vim.api.nvim_win_is_valid(winid) then
        pcall(vim.api.nvim_set_option_value, "wrap", true, { win = winid })
      end
      local item = entry and entry.value
      session:load(item, function(lines, marks)
        picker_preview.apply_to_buffer(bufnr, lines, marks)
      end)
    end,
  })
end

---@param session table
---@param by_label table<string, table>
---@return table|nil
local function build_fzf_previewer(session, by_label)
  local ok_builtin, builtin = pcall(require, "fzf-lua.previewer.builtin")
  if not ok_builtin or type(builtin) ~= "table" or type(builtin.base) ~= "table" or type(builtin.base.extend) ~= "function" then
    return nil
  end

  local OrdPreviewer = builtin.base:extend()

  function OrdPreviewer:new(o, opts, fzf_win)
    OrdPreviewer.super.new(self, o, opts, fzf_win)
    setmetatable(self, OrdPreviewer)
    return self
  end

  function OrdPreviewer:gen_winopts()
    return vim.tbl_extend("force", OrdPreviewer.super.gen_winopts(self) or {}, {
      wrap = true,
      number = false,
      relativenumber = false,
    })
  end

  function OrdPreviewer:populate_preview_buf(entry_str)
    local item = entry_str and by_label[entry_str] or nil
    local tmpbuf = self:get_tmp_buffer()
    session:load(item, function(lines, marks)
      if not vim.api.nvim_buf_is_valid(tmpbuf) then
        return
      end
      picker_preview.apply_to_buffer(tmpbuf, lines, marks)
      if type(self.set_preview_buf) == "function" then
        self:set_preview_buf(tmpbuf)
      end
    end)
  end

  return OrdPreviewer
end

---@param items table[]
---@param prompt string
---@param format_item fun(item: table): string
---@param ordinal_fn fun(item: table, display: string): string
---@param on_select fun(item: table)
---@param opts table|nil
---@return boolean, string|nil
local function dispatch_picker(items, prompt, format_item, ordinal_fn, on_select, opts)
  opts = opts or {}
  local pref = config.values.picker or "auto"
  local preview_enabled = picker_preview.is_preview_enabled(opts)
  local action_keys = picker_preview.resolve_action_keys(opts)
  local cli_opts = { repo_root = opts.repo_root, env = opts.env }
  local action_opts = { repo_root = opts.repo_root, env = opts.env, actions = opts.actions }

  if pref == "auto" or pref == "telescope" then
    local ok_pickers, pickers = pcall(require, "telescope.pickers")
    local ok_finders, finders = pcall(require, "telescope.finders")
    local ok_conf, conf = pcall(require, "telescope.config")
    local ok_actions, actions = pcall(require, "telescope.actions")
    local ok_state, action_state = pcall(require, "telescope.actions.state")
    if ok_pickers and ok_finders and ok_conf and ok_actions and ok_state then
      local session = picker_preview.new_session(cli_opts, { action_keys = action_keys })
      local previewer = preview_enabled and build_telescope_previewer(session, prompt) or nil
      local picker_spec = {
        prompt_title = prompt,
        finder = finders.new_table({
          results = items,
          entry_maker = function(item)
            local display = format_item(item)
            return {
              value = item,
              display = display,
              ordinal = ordinal_fn(item, display),
            }
          end,
        }),
        sorter = conf.values.generic_sorter({}),
        previewer = previewer,
        attach_mappings = function(prompt_bufnr, map)
          local function close_and_get()
            local selection = action_state.get_selected_entry()
            session:cancel()
            actions.close(prompt_bufnr)
            return selection and selection.value or nil
          end

          actions.select_default:replace(function()
            local item = close_and_get()
            if item then
              on_select(item)
            end
          end)

          if type(map) == "function" then
            for _, action_name in ipairs({ "details", "evolog", "yank" }) do
              local key = action_keys[action_name]
              if type(key) == "string" and key ~= "" then
                local handler = function()
                  local item = close_and_get()
                  if item then
                    picker_preview.run_action(action_name, item, action_opts)
                  end
                end
                map("i", key, handler)
                map("n", key, handler)
              end
            end
          end
          return true
        end,
      }
      pickers.new({}, picker_spec):find()
      return true, nil
    end
  end

  if pref == "auto" or pref == "fzf-lua" then
    local ok_fzf, fzf = pcall(require, "fzf-lua")
    if ok_fzf and type(fzf.fzf_exec) == "function" then
      local session = picker_preview.new_session(cli_opts, { action_keys = action_keys })
      local by_label = {}
      local labels = {}
      for _, item in ipairs(items) do
        local label = format_item(item)
        by_label[label] = item
        table.insert(labels, label)
      end

      local fzf_actions = {
        ["default"] = function(selected)
          session:cancel()
          if selected and selected[1] and by_label[selected[1]] then
            on_select(by_label[selected[1]])
          end
        end,
      }
      for _, action_name in ipairs({ "details", "evolog", "yank" }) do
        local fzf_key = picker_preview.to_fzf_key(action_keys[action_name])
        if fzf_key then
          fzf_actions[fzf_key] = function(selected)
            session:cancel()
            if selected and selected[1] and by_label[selected[1]] then
              picker_preview.run_action(action_name, by_label[selected[1]], action_opts)
            end
          end
        end
      end

      local fzf_opts = {
        prompt = prompt .. "> ",
        actions = fzf_actions,
        winopts = {
          preview = {
            hidden = preview_enabled and "nohidden" or "hidden",
          },
        },
      }
      if preview_enabled then
        local fzf_previewer = build_fzf_previewer(session, by_label)
        if fzf_previewer then
          fzf_opts.previewer = fzf_previewer
        end
      end

      fzf.fzf_exec(labels, fzf_opts)
      return true, nil
    end
  end

  if pref == "auto" or pref == "snacks" or pref == "snacks.picker" then
    local snacks_picker = M.detect_snacks_picker()
    if snacks_picker then
      local session = picker_preview.new_session(cli_opts, { action_keys = action_keys })
      local snacks_items = {}
      for idx, item in ipairs(items) do
        local display = format_item(item)
        table.insert(snacks_items, {
          idx = idx,
          text = ordinal_fn(item, display),
          label = display,
          item = item,
          value = item,
        })
      end

      local snacks_actions = {}
      local win_keys = {}
      for _, action_name in ipairs({ "details", "evolog", "yank" }) do
        local key = action_keys[action_name]
        if type(key) == "string" and key ~= "" then
          local act_id = "ordinality_" .. action_name
          snacks_actions[act_id] = function(picker, entry)
            local target_entry = entry or (picker and type(picker.current) == "function" and picker:current()) or nil
            local item = target_entry and (target_entry.item or target_entry.value) or nil
            session:cancel()
            if picker and type(picker.close) == "function" then
              picker:close()
            end
            if item then
              picker_preview.run_action(action_name, item, action_opts)
            end
          end
          win_keys[key] = { act_id, mode = { "i", "n" } }
        end
      end

      local snacks_opts = {
        title = prompt,
        items = snacks_items,
        format = function(entry)
          return { { entry.label or entry.text or "" } }
        end,
        confirm = function(picker, entry)
          local target_entry = entry or (picker and type(picker.current) == "function" and picker:current()) or nil
          local item = target_entry and (target_entry.item or target_entry.value) or nil
          session:cancel()
          if picker and type(picker.close) == "function" then
            picker:close()
          end
          if item then
            on_select(item)
          end
        end,
        on_close = function()
          session:cancel()
        end,
        actions = snacks_actions,
        win = {
          input = { keys = win_keys },
          list = { keys = win_keys },
        },
      }

      if preview_enabled then
        snacks_opts.preview = function(ctx)
          if not ctx then
            return
          end
          local entry = ctx.item
          local item = entry and (entry.item or entry.value or entry) or nil
          if type(ctx.win) == "number" and vim.api.nvim_win_is_valid(ctx.win) then
            pcall(vim.api.nvim_set_option_value, "wrap", true, { win = ctx.win })
          end
          if ctx.preview and type(ctx.preview.set_title) == "function" then
            pcall(ctx.preview.set_title, ctx.preview, prompt .. " Preview")
          end
          session:load(item, function(lines, marks)
            picker_preview.apply_to_buffer(ctx.buf, lines, marks)
          end)
        end
      else
        snacks_opts.preview = "none"
        snacks_opts.layout = { preview = false }
      end

      if type(snacks_picker) == "table" and type(snacks_picker.pick) == "function" then
        snacks_picker.pick(snacks_opts)
      else
        snacks_picker(snacks_opts)
      end
      return true, nil
    end
  end

  vim.ui.select(items, {
    prompt = prompt,
    format_item = format_item,
  }, function(choice)
    if choice then
      on_select(choice)
    end
  end)
  return true, nil
end

--- Pick a revision using Telescope, fzf-lua, Snacks.picker, or Neovim's built-in `vim.ui.select`.
---@param on_select fun(rev: table)
---@param opts { repo_root?: string, limit?: integer, prompt?: string, env?: table, preview?: boolean, action_keys?: table, actions?: table }|nil
---@return boolean, string|nil
function M.pick_revision(on_select, opts)
  opts = opts or {}
  local data, err = cli.log({ all = true, limit = opts.limit or config.values.log_limit or 50 }, opts)
  if err or not data then
    return false, err or "Failed to load revisions."
  end
  local revisions = data.revisions or {}
  if #revisions == 0 then
    return false, "No revisions found."
  end

  local prompt = opts.prompt or "Ordinality Revisions"
  return dispatch_picker(revisions, prompt, format_rev_entry, function(rev, display)
    return display .. " " .. (rev.revision or "")
  end, on_select, opts)
end

--- Pick a branch using `ord branch list --json` via Telescope, fzf-lua, Snacks.picker, or `vim.ui.select`.
---@param on_select fun(branch: table)
---@param opts { repo_root?: string, prompt?: string, env?: table, preview?: boolean, action_keys?: table, actions?: table }|nil
---@return boolean, string|nil
function M.pick_branch(on_select, opts)
  opts = opts or {}
  local data, err = cli.branch_list(opts)
  if err or not data then
    return false, err or "Failed to load branches."
  end
  local branches = data.branches or {}
  if #branches == 0 then
    return false, "No branches found."
  end

  local prompt = opts.prompt or "Ordinality Branches"
  return dispatch_picker(branches, prompt, format_branch_entry, function(branch, display)
    return (branch.name or "") .. " " .. display .. " " .. (branch.revision or "")
  end, on_select, opts)
end

--- Pick a revision asynchronously using `cli.log_async`.
---@param on_select fun(rev: table)
---@param opts { repo_root?: string, limit?: integer, prompt?: string, env?: table, preview?: boolean, action_keys?: table, actions?: table }|nil
---@param on_done fun(ok: boolean, err: string|nil)|nil
---@return integer generation
function M.pick_revision_async(on_select, opts, on_done)
  opts = opts or {}
  local expected_gen = next_picker_gen()
  cli.log_async({ all = true, limit = opts.limit or config.values.log_limit or 50 }, opts, function(data, err)
    if expected_gen ~= picker_generation then
      if on_done then
        on_done(false, "stale")
      end
      return
    end
    if err or not data then
      if on_done then
        on_done(false, err or "Failed to load revisions.")
      end
      return
    end
    local revisions = data.revisions or {}
    if #revisions == 0 then
      if on_done then
        on_done(false, "No revisions found.")
      end
      return
    end
    local prompt = opts.prompt or "Ordinality Revisions"
    local ok, dispatch_err = dispatch_picker(revisions, prompt, format_rev_entry, function(rev, display)
      return display .. " " .. (rev.revision or "")
    end, on_select, opts)
    if on_done then
      on_done(ok, dispatch_err)
    end
  end)
  return expected_gen
end

--- Pick a branch asynchronously using `cli.branch_list_async`.
---@param on_select fun(branch: table)
---@param opts { repo_root?: string, prompt?: string, env?: table, preview?: boolean, action_keys?: table, actions?: table }|nil
---@param on_done fun(ok: boolean, err: string|nil)|nil
---@return integer generation
function M.pick_branch_async(on_select, opts, on_done)
  opts = opts or {}
  local expected_gen = next_picker_gen()
  cli.branch_list_async(opts, function(data, err)
    if expected_gen ~= picker_generation then
      if on_done then
        on_done(false, "stale")
      end
      return
    end
    if err or not data then
      if on_done then
        on_done(false, err or "Failed to load branches.")
      end
      return
    end
    local branches = data.branches or {}
    if #branches == 0 then
      if on_done then
        on_done(false, "No branches found.")
      end
      return
    end
    local prompt = opts.prompt or "Ordinality Branches"
    local ok, dispatch_err = dispatch_picker(branches, prompt, format_branch_entry, function(branch, display)
      return (branch.name or "") .. " " .. display .. " " .. (branch.revision or "")
    end, on_select, opts)
    if on_done then
      on_done(ok, dispatch_err)
    end
  end)
  return expected_gen
end

return M
