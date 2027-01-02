if vim.g.loaded_ordinality then
  return
end
vim.g.loaded_ordinality = true

local function ord()
  return require("ordinality")
end

vim.api.nvim_create_user_command("OrdStatus", function()
  ord().status_async()
end, { desc = "Open Ordinality working copy status" })

vim.api.nvim_create_user_command("OrdBlame", function()
  ord().toggle_blame_async()
end, { desc = "Toggle inline virtual-text blame for the current file" })

vim.api.nvim_create_user_command("OrdBlameHover", function()
  ord().blame_hover_async()
end, { desc = "Show floating blame revision card for the cursor line" })

vim.api.nvim_create_user_command("OrdOps", function(opts)
  local limit = tonumber(opts.args)
  ord().ops_async(limit and { limit = limit } or nil)
end, { nargs = "?", desc = "Open Ordinality operation log browser (ord op log)" })

vim.api.nvim_create_user_command("OrdHistory", function(opts)
  local path = opts.args ~= "" and opts.args or nil
  ord().file_history_async(path)
end, { nargs = "?", complete = "file", desc = "Show rename-following file history (ord log --follow)" })

vim.api.nvim_create_user_command("OrdLog", function(opts)
  local rev = opts.args ~= "" and opts.args or nil
  ord().log_async({ revision = rev })
end, { nargs = "?", desc = "Open Ordinality revision log graph" })

vim.api.nvim_create_user_command("OrdEvolog", function(opts)
  local rev = opts.args ~= "" and opts.args or nil
  ord().evolog_async(rev)
end, { nargs = "?", desc = "Open Change ID evolution history (ord evolog)" })

vim.api.nvim_create_user_command("OrdSave", function(opts)
  local msg = opts.args ~= "" and opts.args or nil
  ord().save_async(msg)
end, { nargs = "?", desc = "Save working copy changes (ord save)" })

vim.api.nvim_create_user_command("OrdDescribe", function(opts)
  local msg = opts.args ~= "" and opts.args or nil
  ord().describe_async(msg)
end, { nargs = "?", desc = "Update current revision description (ord describe)" })

vim.api.nvim_create_user_command("OrdSwitch", function(opts)
  local target = opts.args ~= "" and opts.args or nil
  ord().switch_async(target)
end, { nargs = "?", desc = "Switch to a branch or revision (ord switch)" })

vim.api.nvim_create_user_command("OrdUndo", function(opts)
  local op = opts.args ~= "" and opts.args or nil
  if op then
    ord().undo_async({ op = op, yes = true })
  else
    ord().undo_async({ interactive = true })
  end
end, { nargs = "?", desc = "Preview and undo the last Ordinality operation (ord undo)" })

vim.api.nvim_create_user_command("OrdPick", function()
  ord().pick_revision_async(function(rev)
    if rev and rev.revision then
      ord().switch_async(rev.revision, { detach = true })
    end
  end, { prompt = "Switch to Ordinality Revision" })
end, { desc = "Pick a revision (Telescope / fzf-lua / Snacks.picker / vim.ui.select)" })

local function current_rel_path()
  local o = ord()
  local abs = vim.api.nvim_buf_get_name(0)
  if abs == "" then
    return nil
  end
  local root = o.cli.find_repo_root(abs)
  if not root then
    return nil
  end
  return o.cli.rel_path(root, abs)
end

vim.api.nvim_create_user_command("OrdSigns", function(opts)
  local arg = vim.trim(opts.args or ""):lower()
  if arg == "on" or arg == "enable" then
    ord().toggle_signs(true)
  elseif arg == "off" or arg == "disable" then
    ord().toggle_signs(false)
  else
    ord().toggle_signs()
  end
end, { nargs = "?", desc = "Toggle Ordinality gutter diff signs (on|off|toggle)" })

vim.api.nvim_create_user_command("OrdNextHunk", function()
  ord().next_hunk()
end, { desc = "Jump to next Ordinality diff hunk in current buffer" })

vim.api.nvim_create_user_command("OrdPrevHunk", function()
  ord().prev_hunk()
end, { desc = "Jump to previous Ordinality diff hunk in current buffer" })

vim.api.nvim_create_user_command("OrdPreviewHunk", function()
  ord().preview_hunk()
end, { desc = "Open floating preview of Ordinality diff hunk at cursor" })

vim.api.nvim_create_user_command("OrdResetHunk", function()
  ord().reset_hunk_async()
end, { desc = "Reset Ordinality diff hunk at cursor via ord restore (with dry-run preview)" })

vim.api.nvim_create_user_command("OrdConflicts", function(opts)
  local rev = opts.args ~= "" and opts.args or nil
  ord().conflicts_async(rev and { revision = rev } or nil)
end, { nargs = "?", desc = "Open Ordinality conflicts browser (ord resolve --list)" })

vim.api.nvim_create_user_command("OrdResolveTake", function(opts)
  local fargs = opts.fargs or {}
  local side = fargs[1]
  local paths = {}
  for i = 2, #fargs do
    table.insert(paths, fargs[i])
  end
  if #paths == 0 then
    local rel = current_rel_path()
    if rel then
      paths = { rel }
    end
  end
  if #paths == 0 then
    vim.notify("Ordinality: specify a path or open a file inside the repository.", vim.log.levels.WARN)
    return
  end
  if side and side ~= "" then
    ord().resolve_take_async({ side = side, paths = paths })
    return
  end
  vim.ui.select({ "ours", "theirs", "base", "both" }, { prompt = "Take conflict side:" }, function(choice)
    if choice and choice ~= "" then
      ord().resolve_take_async({ side = choice, paths = paths })
    end
  end)
end, { nargs = "*", complete = "file", desc = "Take a conflict side (ord resolve --take <side> [paths...])" })

vim.api.nvim_create_user_command("OrdResolveMark", function(opts)
  local paths = opts.fargs or {}
  if #paths == 0 then
    local rel = current_rel_path()
    if rel then
      paths = { rel }
    end
  end
  if #paths == 0 then
    vim.notify("Ordinality: specify a path or open a file inside the repository.", vim.log.levels.WARN)
    return
  end
  ord().resolve_mark_resolved_async({ paths = paths })
end, { nargs = "*", complete = "file", desc = "Mark conflict path(s) resolved (ord resolve --mark-resolved)" })

vim.api.nvim_create_user_command("OrdConflictNext", function()
  ord().next_conflict()
end, { desc = "Jump to next Ordinality conflict hunk in current buffer" })

vim.api.nvim_create_user_command("OrdConflictPrev", function()
  ord().prev_conflict()
end, { desc = "Jump to previous Ordinality conflict hunk in current buffer" })

vim.api.nvim_create_user_command("OrdConflictTake", function(opts)
  local side = vim.trim(opts.args or "")
  if side ~= "" then
    ord().conflict_take_async(side)
  else
    ord().conflict_pick_async()
  end
end, {
  nargs = "?",
  complete = function(arg_lead)
    local block = ord().conflicts.get_block_at_cursor()
    local sides = (block and block.available_sides) or { "ours", "theirs", "base", "current", "before", "after" }
    local matches = {}
    for _, s in ipairs(sides) do
      if arg_lead == "" or s:sub(1, #arg_lead) == arg_lead then
        table.insert(matches, s)
      end
    end
    return matches
  end,
  desc = "Resolve conflict hunk at cursor via ord resolve --take <side> --hunk <N>",
})

vim.api.nvim_create_user_command("OrdConflictPick", function()
  ord().conflict_pick_async()
end, { desc = "Interactively pick a side for the conflict hunk at cursor" })

vim.api.nvim_create_user_command("OrdRestore", function(opts)
  local fargs = opts.fargs or {}
  local from_rev = nil
  local paths = {}
  local i = 1
  while i <= #fargs do
    if fargs[i] == "--from" and fargs[i + 1] then
      from_rev = fargs[i + 1]
      i = i + 2
    else
      table.insert(paths, fargs[i])
      i = i + 1
    end
  end
  if #paths == 0 then
    local rel = current_rel_path()
    if rel then
      paths = { rel }
    end
  end
  ord().restore_async({ from = from_rev, paths = paths })
end, { nargs = "*", complete = "file", desc = "Restore file(s) from parent or revision with dry-run preview (ord restore)" })

vim.api.nvim_create_user_command("OrdRebase", function(opts)
  local fargs = opts.fargs or {}
  local dest = fargs[1]
  local src = fargs[2]
  local run = function(d)
    if not d or vim.trim(d) == "" then
      return
    end
    ord().rebase_async({ destination = d, source = src })
  end
  if dest and dest ~= "" then
    run(dest)
  else
    vim.ui.input({ prompt = "Rebase destination revision/branch: " }, run)
  end
end, { nargs = "*", desc = "Rebase revisions onto destination with dry-run preview (ord rebase)" })

vim.api.nvim_create_user_command("OrdSquash", function(opts)
  local msg = opts.args ~= "" and opts.args or nil
  ord().squash_async(msg and { message = msg } or {})
end, { nargs = "?", desc = "Squash working copy into parent with dry-run preview (ord squash)" })

vim.api.nvim_create_user_command("OrdAbandon", function(opts)
  local revs = opts.fargs or {}
  ord().abandon_async(#revs > 0 and { revisions = revs } or {})
end, { nargs = "*", desc = "Abandon revision(s) with dry-run preview (ord abandon)" })

vim.api.nvim_create_user_command("OrdStash", function(opts)
  local fargs = opts.fargs or {}
  local sub = (fargs[1] or "list"):lower()
  local rest = fargs[2]
  if sub == "list" then
    ord().stash_async()
  elseif sub == "push" then
    local msg = #fargs > 1 and table.concat(vim.list_slice(fargs, 2), " ") or nil
    ord().stash_push_async(msg and { message = msg } or {})
  elseif sub == "pop" then
    ord().stash_pop_async(rest and { selector = rest } or {})
  elseif sub == "apply" then
    ord().stash_apply_async(rest and { selector = rest } or {})
  elseif sub == "drop" then
    ord().stash_drop_async(rest and { selector = rest } or {})
  else
    vim.notify("Ordinality: usage :OrdStash [list|push|pop|apply|drop] [arg]", vim.log.levels.WARN)
  end
end, {
  nargs = "*",
  complete = function()
    return { "list", "push", "pop", "apply", "drop" }
  end,
  desc = "Manage Ordinality stashes (list|push|pop|apply|drop)",
})

vim.api.nvim_create_user_command("OrdRedo", function()
  ord().redo_async()
end, { desc = "Redo last undone Ordinality operation with dry-run preview (ord redo)" })

vim.api.nvim_create_user_command("OrdBranchCreate", function(opts)
  local fargs = opts.fargs or {}
  local name = fargs[1]
  local rev = fargs[2]
  local run = function(n)
    if not n or vim.trim(n) == "" then
      return
    end
    ord().branch_create_async(vim.trim(n), rev and { revision = rev } or {})
  end
  if name and name ~= "" then
    run(name)
  else
    vim.ui.input({ prompt = "New branch name: " }, run)
  end
end, { nargs = "*", desc = "Create a new Ordinality branch (ord branch create)" })

vim.api.nvim_create_user_command("OrdBranchDelete", function(opts)
  local name = vim.trim(opts.args or "")
  local run = function(n)
    if not n or vim.trim(n) == "" then
      return
    end
    ord().branch_delete_async(vim.trim(n))
  end
  if name ~= "" then
    run(name)
  else
    vim.ui.input({ prompt = "Branch name to delete: " }, run)
  end
end, { nargs = "?", desc = "Delete an Ordinality branch (ord branch delete)" })

vim.api.nvim_create_user_command("OrdAgents", function()
  ord().agents_async()
end, { desc = "Open Ordinality agent runs browser (ord agent list)" })

vim.api.nvim_create_user_command("OrdAgentRollback", function(opts)
  local run_id = vim.trim(opts.args or "")
  local run = function(id)
    if not id or vim.trim(id) == "" then
      return
    end
    ord().agent_rollback_async(vim.trim(id))
  end
  if run_id ~= "" then
    run(run_id)
  else
    vim.ui.input({ prompt = "Agent run ID to roll back: " }, run)
  end
end, { nargs = "?", desc = "Roll back an Ordinality agent run with dry-run preview (ord undo --run)" })
