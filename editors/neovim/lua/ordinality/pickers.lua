local cli = require("ordinality.cli")
local config = require("ordinality.config")

local M = {}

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

  local pref = config.values.picker or "auto"
  local prompt = opts.prompt or "Ordinality Revisions"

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
            results = revisions,
            entry_maker = function(rev)
              local display = format_rev_entry(rev)
              return {
                value = rev,
                display = display,
                ordinal = display .. " " .. (rev.revision or ""),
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
      for _, rev in ipairs(revisions) do
        local label = format_rev_entry(rev)
        by_label[label] = rev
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

  vim.ui.select(revisions, {
    prompt = prompt,
    format_item = format_rev_entry,
  }, function(choice)
    if choice then
      on_select(choice)
    end
  end)
  return true, nil
end

return M
