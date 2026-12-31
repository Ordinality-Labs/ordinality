if vim.g.loaded_ordinality then
  return
end
vim.g.loaded_ordinality = true

local function ord()
  return require("ordinality")
end

vim.api.nvim_create_user_command("OrdStatus", function()
  ord().status()
end, { desc = "Open Ordinality working copy status" })

vim.api.nvim_create_user_command("OrdBlame", function()
  ord().toggle_blame()
end, { desc = "Toggle inline virtual-text blame for the current file" })

vim.api.nvim_create_user_command("OrdBlameHover", function()
  ord().blame_hover()
end, { desc = "Show floating blame revision card for the cursor line" })

vim.api.nvim_create_user_command("OrdOps", function(opts)
  local limit = tonumber(opts.args)
  ord().ops(limit and { limit = limit } or nil)
end, { nargs = "?", desc = "Open Ordinality operation log browser (ord op log)" })

vim.api.nvim_create_user_command("OrdHistory", function(opts)
  local path = opts.args ~= "" and opts.args or nil
  ord().file_history(path)
end, { nargs = "?", complete = "file", desc = "Show rename-following file history (ord log --follow)" })

vim.api.nvim_create_user_command("OrdLog", function(opts)
  local rev = opts.args ~= "" and opts.args or nil
  ord().log({ revision = rev })
end, { nargs = "?", desc = "Open Ordinality revision log graph" })

vim.api.nvim_create_user_command("OrdSave", function(opts)
  local msg = opts.args ~= "" and opts.args or nil
  ord().save(msg)
end, { nargs = "?", desc = "Save working copy changes (ord save)" })

vim.api.nvim_create_user_command("OrdDescribe", function(opts)
  local msg = opts.args ~= "" and opts.args or nil
  ord().describe(msg)
end, { nargs = "?", desc = "Update current revision description (ord describe)" })

vim.api.nvim_create_user_command("OrdSwitch", function(opts)
  local target = opts.args ~= "" and opts.args or nil
  ord().switch(target)
end, { nargs = "?", desc = "Switch to a branch or revision (ord switch)" })

vim.api.nvim_create_user_command("OrdUndo", function(opts)
  local op = opts.args ~= "" and opts.args or nil
  if op then
    ord().undo({ op = op })
  else
    ord().undo({ interactive = true })
  end
end, { nargs = "?", desc = "Preview and undo the last Ordinality operation (ord undo)" })

vim.api.nvim_create_user_command("OrdPick", function()
  ord().pickers.pick_revision(function(rev)
    if rev and rev.revision then
      ord().switch(rev.revision, { detach = true })
    end
  end, { prompt = "Switch to Ordinality Revision" })
end, { desc = "Pick a revision (Telescope / fzf-lua / vim.ui.select)" })
