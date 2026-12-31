local cli = require("ordinality.cli")
local window = require("ordinality.ui.window")

local M = {}

local function open_file_diff_buffers(rel_path, from_rev, to_rev, left_lines, right_lines, opts)
  opts = opts or {}
  local from_path = opts.from_path or rel_path
  local to_path = opts.to_path or rel_path
  local skip_left = opts.skip_left == true
  local skip_right = opts.skip_right == true

  vim.cmd("tabnew")
  local diff_tab = vim.api.nvim_get_current_tabpage()
  local left_buf = vim.api.nvim_get_current_buf()
  vim.bo[left_buf].buftype = "nofile"
  vim.bo[left_buf].bufhidden = "wipe"
  vim.bo[left_buf].swapfile = false
  vim.api.nvim_buf_set_lines(left_buf, 0, -1, false, left_lines)
  vim.bo[left_buf].modifiable = false
  local left_label = (not skip_left and from_rev and from_rev ~= "" and from_rev) or "empty"
  pcall(vim.api.nvim_buf_set_name, left_buf, string.format("ord://%s/%s", left_label, from_path or rel_path))
  vim.cmd("diffthis")

  vim.cmd("rightbelow vnew")
  local right_buf = vim.api.nvim_get_current_buf()
  vim.bo[right_buf].buftype = "nofile"
  vim.bo[right_buf].bufhidden = "wipe"
  vim.bo[right_buf].swapfile = false
  vim.api.nvim_buf_set_lines(right_buf, 0, -1, false, right_lines)
  vim.bo[right_buf].modifiable = false
  local right_label = skip_right and "empty" or (to_rev and to_rev ~= "" and to_rev) or "working-copy"
  pcall(vim.api.nvim_buf_set_name, right_buf, string.format("ord://%s/%s", right_label, to_path or rel_path))
  vim.cmd("diffthis")

  local ft_path = to_path or from_path or rel_path
  local detected_ft = vim.filetype.match({ filename = ft_path, buf = right_buf })
    or vim.filetype.match({ filename = ft_path, buf = left_buf })
    or vim.filetype.match({ filename = ft_path })
  if window.is_non_empty_str(detected_ft) then
    pcall(function()
      vim.bo[left_buf].filetype = detected_ft
      vim.bo[right_buf].filetype = detected_ft
    end)
  end

  local function close_diff_tab()
    local tabs = vim.api.nvim_list_tabpages()
    if #tabs > 1 and vim.api.nvim_tabpage_is_valid(diff_tab) then
      local tabnr = vim.api.nvim_tabpage_get_number(diff_tab)
      pcall(vim.cmd, tostring(tabnr) .. "tabclose")
    else
      local wins = vim.api.nvim_tabpage_list_wins(0)
      for i = #wins, 2, -1 do
        if vim.api.nvim_win_is_valid(wins[i]) then
          pcall(vim.api.nvim_win_close, wins[i], true)
        end
      end
      pcall(vim.cmd, "enew")
    end
    for _, b in ipairs({ left_buf, right_buf }) do
      if vim.api.nvim_buf_is_valid(b) then
        pcall(vim.api.nvim_buf_delete, b, { force = true })
      end
    end
  end

  for _, b in ipairs({ left_buf, right_buf }) do
    vim.keymap.set("n", "q", close_diff_tab, {
      buffer = b,
      silent = true,
      desc = "Close Ordinality diff tab",
    })
  end

  return left_buf, right_buf, nil
end

--- Open a side-by-side diff between `from_rev` (or empty) and `to_rev` (or working copy) for `rel_path`.
--- Supports distinct `opts.from_path` / `opts.to_path` for renames and skips missing sides for added/deleted files.
---@param repo_root string
---@param rel_path string
---@param from_rev string|nil
---@param to_rev string|nil
---@param opts { env?: table, from_path?: string, to_path?: string, status?: string, kind?: string }|nil
---@return integer|nil left_buf, integer|nil right_buf, string|nil err
function M.open_file_diff(repo_root, rel_path, from_rev, to_rev, opts)
  opts = opts or {}
  local status = opts.status or opts.kind
  local from_path = (type(opts.from_path) == "string" and opts.from_path ~= "" and opts.from_path) or rel_path
  local to_path = (type(opts.to_path) == "string" and opts.to_path ~= "" and opts.to_path) or rel_path
  local skip_left = status == "added"
  local skip_right = status == "deleted"

  local left_lines = {}
  if not skip_left and from_rev and from_rev ~= "" and from_path and from_path ~= "" then
    local lines, err = cli.file_show(from_path, from_rev, { repo_root = repo_root, env = opts.env })
    if err then
      vim.notify(err, vim.log.levels.ERROR)
      return nil, nil, err
    end
    left_lines = lines or {}
  end

  local right_lines = {}
  if not skip_right then
    if to_rev and to_rev ~= "" then
      if to_path and to_path ~= "" then
        local lines, err = cli.file_show(to_path, to_rev, { repo_root = repo_root, env = opts.env })
        if err then
          vim.notify(err, vim.log.levels.ERROR)
          return nil, nil, err
        end
        right_lines = lines or {}
      end
    elseif to_path and to_path ~= "" then
      local abs_path = repo_root .. "/" .. to_path
      if vim.fn.filereadable(abs_path) == 1 then
        right_lines = vim.fn.readfile(abs_path)
      end
    end
  end

  return open_file_diff_buffers(rel_path, from_rev, to_rev, left_lines, right_lines, {
    from_path = from_path,
    to_path = to_path,
    skip_left = skip_left,
    skip_right = skip_right,
  })
end

--- Open a side-by-side diff asynchronously without blocking Neovim.
--- Supports distinct `opts.from_path` / `opts.to_path` for renames and skips missing sides for added/deleted files.
---@param repo_root string
---@param rel_path string
---@param from_rev string|nil
---@param to_rev string|nil
---@param opts { env?: table, from_path?: string, to_path?: string, status?: string, kind?: string }|nil
---@param callback fun(left_buf: integer|nil, right_buf: integer|nil, err: string|nil)|nil
---@return integer generation
function M.open_file_diff_async(repo_root, rel_path, from_rev, to_rev, opts, callback)
  opts = opts or {}
  local expected_gen = window.next_generation("diff")
  local cli_opts = { repo_root = repo_root, env = opts.env }
  local status = opts.status or opts.kind
  local from_path = (type(opts.from_path) == "string" and opts.from_path ~= "" and opts.from_path) or rel_path
  local to_path = (type(opts.to_path) == "string" and opts.to_path ~= "" and opts.to_path) or rel_path
  local skip_left = status == "added"
  local skip_right = status == "deleted"
  local need_left = not skip_left
    and type(from_rev) == "string"
    and from_rev ~= ""
    and type(from_path) == "string"
    and from_path ~= ""
  local need_right = not skip_right
    and type(to_rev) == "string"
    and to_rev ~= ""
    and type(to_path) == "string"
    and to_path ~= ""
  local pending = (need_left and 1 or 0) + (need_right and 1 or 0)
  local left_lines = {}
  local right_lines = {}
  local first_err = nil

  if not skip_right and not need_right and type(to_path) == "string" and to_path ~= "" then
    local abs_path = repo_root .. "/" .. to_path
    if vim.fn.filereadable(abs_path) == 1 then
      right_lines = vim.fn.readfile(abs_path)
    end
  end

  local function finish()
    if window.generations.diff ~= expected_gen then
      if callback then
        callback(nil, nil, "stale")
      end
      return
    end
    if first_err then
      vim.notify(first_err, vim.log.levels.ERROR)
      if callback then
        callback(nil, nil, first_err)
      end
      return
    end
    local left_buf, right_buf = open_file_diff_buffers(rel_path, from_rev, to_rev, left_lines, right_lines, {
      from_path = from_path,
      to_path = to_path,
      skip_left = skip_left,
      skip_right = skip_right,
    })
    if callback then
      callback(left_buf, right_buf, nil)
    end
  end

  if pending == 0 then
    vim.schedule(finish)
    return expected_gen
  end

  local function step()
    pending = pending - 1
    if pending == 0 then
      finish()
    end
  end

  if need_left then
    cli.file_show_async(from_path, from_rev, cli_opts, function(lines, err)
      if err and not first_err then
        first_err = err
      end
      left_lines = lines or {}
      step()
    end)
  end
  if need_right then
    cli.file_show_async(to_path, to_rev, cli_opts, function(lines, err)
      if err and not first_err then
        first_err = err
      end
      right_lines = lines or {}
      step()
    end)
  end

  return expected_gen
end

---@param data table
---@return string[] lines, table[] marks, table line_to_change

return M
