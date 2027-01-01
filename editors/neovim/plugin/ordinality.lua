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
    ord().undo_async({ op = op })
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
end, { desc = "Pick a revision (Telescope / fzf-lua / vim.ui.select)" })
