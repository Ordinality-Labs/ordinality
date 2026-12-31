local cli = require("ordinality.cli")
local config = require("ordinality.config")

local M = {}

local picker_generation = 0

---@return integer
local function next_picker_gen()
  picker_generation = picker_generation + 1
  return picker_generation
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

---@param items table[]
---@param prompt string
---@param format_item fun(item: table): string
---@param ordinal_fn fun(item: table, display: string): string
---@param on_select fun(item: table)
---@return boolean, string|nil
local function dispatch_picker(items, prompt, format_item, ordinal_fn, on_select)
  local pref = config.values.picker or "auto"

  if pref == "auto" or pref == "telescope" then
    local ok_pickers, pickers = pcall(require, "telescope.pickers")
    local ok_finders, finders = pcall(require, "telescope.finders")
    local ok_conf, conf = pcall(require, "telescope.config")
    local ok_actions, actions = pcall(require, "telescope.actions")
    local ok_state, action_state = pcall(require, "telescope.actions.state")
    if ok_pickers and ok_finders and ok_conf and ok_actions and ok_state then
      pickers
        .new({}, {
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
          attach_mappings = function(prompt_bufnr)
            actions.select_default:replace(function()
              actions.close(prompt_bufnr)
              local selection = action_state.get_selected_entry()
              if selection and selection.value then
                on_select(selection.value)
              end
            end)
            return true
          end,
        })
        :find()
      return true, nil
    end
  end

  if pref == "auto" or pref == "fzf-lua" then
    local ok_fzf, fzf = pcall(require, "fzf-lua")
    if ok_fzf and type(fzf.fzf_exec) == "function" then
      local by_label = {}
      local labels = {}
      for _, item in ipairs(items) do
        local label = format_item(item)
        by_label[label] = item
        table.insert(labels, label)
      end
      fzf.fzf_exec(labels, {
        prompt = prompt .. "> ",
        actions = {
          ["default"] = function(selected)
            if selected and selected[1] and by_label[selected[1]] then
              on_select(by_label[selected[1]])
            end
          end,
        },
      })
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

--- Pick a revision using Telescope, fzf-lua, or Neovim's built-in `vim.ui.select`.
---@param on_select fun(rev: table)
---@param opts { repo_root?: string, limit?: integer, prompt?: string, env?: table }|nil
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
  end, on_select)
end

--- Pick a branch using `ord branch list --json` via Telescope, fzf-lua, or `vim.ui.select`.
---@param on_select fun(branch: table)
---@param opts { repo_root?: string, prompt?: string, env?: table }|nil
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
  end, on_select)
end

--- Pick a revision asynchronously using `cli.log_async`.
---@param on_select fun(rev: table)
---@param opts { repo_root?: string, limit?: integer, prompt?: string, env?: table }|nil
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
    end, on_select)
    if on_done then
      on_done(ok, dispatch_err)
    end
  end)
  return expected_gen
end

--- Pick a branch asynchronously using `cli.branch_list_async`.
---@param on_select fun(branch: table)
---@param opts { repo_root?: string, prompt?: string, env?: table }|nil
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
    end, on_select)
    if on_done then
      on_done(ok, dispatch_err)
    end
  end)
  return expected_gen
end

return M
