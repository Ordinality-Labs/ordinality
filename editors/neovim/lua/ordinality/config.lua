local M = {}

M.defaults = {
  executable = "ord",
  lock_timeout = "5s",
  log_limit = 50,
  status_debounce_ms = 100,
  picker = "auto", -- "auto" | "telescope" | "fzf-lua" | "snacks" | "select"
  pickers = {
    preview = true,
    actions = {
      details = "<C-o>",
      evolog = "<C-e>",
      yank = "<C-y>",
    },
  },
  blame = {
    highlight = "Comment",
    prefix = "  ",
    mode = "all", -- "all" | "current_line"
    relative_time = true,
    show_provenance = true,
  },
  signs = {
    enabled = false,
    debounce_ms = 120,
    priority = 6,
    add = "┃",
    change = "┃",
    delete = "▁",
    topdelete = "‾",
    changedelete = "~",
  },
  conflicts = {
    enabled = true,
    highlights = true,
    virtual_text = true,
    debounce_ms = 80,
    priority = 200,
    keymaps = {
      enabled = true,
      next = "]x",
      prev = "[x",
      pick = nil, -- defaults to <keymaps.prefix>x when keymaps.enabled is true
    },
  },
  keymaps = {
    enabled = false,
    prefix = "<leader>o",
  },
}

M.values = vim.deepcopy(M.defaults)

---@param opts table|nil
function M.setup(opts)
  M.values = vim.tbl_deep_extend("force", vim.deepcopy(M.defaults), opts or {})
  return M.values
end

return M
