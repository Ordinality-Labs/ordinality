local config = require("ordinality.config")

local M = {}

M.ENVELOPE_SCHEMA = "ordinality.cli.v1"

--- Find the nearest enclosing directory containing `.ord`.
---@param start_path string|nil
---@return string|nil
function M.find_repo_root(start_path)
  local path = start_path
  if not path or path == "" then
    local buf_name = vim.api.nvim_buf_get_name(0)
    path = (buf_name ~= "" and buf_name) or vim.fn.getcwd()
  end
  if vim.fn.isdirectory(path) == 0 then
    path = vim.fs.dirname(path)
  end
  if not path or path == "" then
    return nil
  end
  local found = vim.fs.find(".ord", { path = path, upward = true, limit = 1 })[1]
  if not found then
    return nil
  end
  return vim.fs.dirname(found)
end

--- Compute repository-relative POSIX path for a file inside `repo_root`.
---@param repo_root string
---@param abs_path string
---@return string|nil
function M.rel_path(repo_root, abs_path)
  local norm_root = vim.fs.normalize(repo_root)
  local norm_file = vim.fs.normalize(abs_path)
  if norm_root:sub(-1) ~= "/" then
    norm_root = norm_root .. "/"
  end
  if norm_file:sub(1, #norm_root) ~= norm_root then
    return nil
  end
  local rel = norm_file:sub(#norm_root + 1)
  if rel == "" or rel == ".ord" or rel:sub(1, 5) == ".ord/" then
    return nil
  end
  return rel
end

--- Shorten an Ordinality change/revision ID (stripping optional prefix like `chg:`).
---@param id string|nil
---@param len integer|nil
---@return string
function M.short_id(id, len)
  if not id or id == "" then
    return ""
  end
  local n = len or 8
  local colon = id:find(":", 1, true)
  local body = colon and id:sub(colon + 1) or id
  if #body > n then
    return body:sub(1, n)
  end
  return body
end

--- Parse an `ordinality.cli.v1` JSON envelope.
---@param stdout string
---@param stderr string
---@param code integer
---@return table|nil, string|nil
function M.parse_envelope(stdout, stderr, code)
  local raw = (stdout and stdout ~= "") and stdout or stderr or ""
  local ok, parsed = pcall(vim.json.decode, raw)
  if not ok or type(parsed) ~= "table" then
    local detail = (stderr and stderr ~= "") and stderr or stdout or ("exit code " .. tostring(code))
    return nil, "ord JSON parse error: " .. vim.trim(detail)
  end
  if parsed.schema ~= M.ENVELOPE_SCHEMA then
    return nil, "unexpected ord CLI schema: " .. tostring(parsed.schema)
  end
  if not parsed.ok then
    local err = parsed.error or {}
    local msg = err.message or ("ord command failed (exit " .. tostring(code) .. ")")
    if err.kind and err.kind ~= "" then
      msg = "[" .. err.kind .. "] " .. msg
    end
    if err.hint and err.hint ~= "" then
      msg = msg .. " (hint: " .. err.hint .. ")"
    end
    return nil, msg
  end
  return parsed.data, nil
end

---@param args string[]
---@param opts { repo_root?: string, env?: table }|nil
---@return string[]|nil, string|nil
local function build_json_cmd(args, opts)
  opts = opts or {}
  local repo_root = opts.repo_root or M.find_repo_root()
  if not repo_root then
    return nil, "Not inside an Ordinality (.ord) repository."
  end
  local cmd = {
    config.values.executable or "ord",
    "-C",
    repo_root,
    "--lock-timeout",
    config.values.lock_timeout or "5s",
    "--no-pager",
    "--json",
  }
  for _, a in ipairs(args) do
    table.insert(cmd, a)
  end
  return cmd, nil
end

--- Execute `ord --json` synchronously via `vim.system`.
---@param args string[]
---@param opts { repo_root?: string, env?: table }|nil
---@return table|nil, string|nil
function M.call_json(args, opts)
  opts = opts or {}
  local cmd, err = build_json_cmd(args, opts)
  if not cmd then
    return nil, err
  end
  local res = vim.system(cmd, { text = true, env = opts.env }):wait()
  return M.parse_envelope(res.stdout or "", res.stderr or "", res.code or 1)
end

--- Execute `ord --json` asynchronously via `vim.system` and deliver results on `vim.schedule`.
---@param args string[]
---@param opts { repo_root?: string, env?: table }|nil
---@param on_done fun(data: table|nil, err: string|nil)
function M.call_json_async(args, opts, on_done)
  opts = opts or {}
  local cmd, err = build_json_cmd(args, opts)
  if not cmd then
    vim.schedule(function()
      on_done(nil, err)
    end)
    return
  end
  vim.system(cmd, { text = true, env = opts.env }, function(res)
    vim.schedule(function()
      local data, parse_err = M.parse_envelope(res.stdout or "", res.stderr or "", res.code or 1)
      on_done(data, parse_err)
    end)
  end)
end

--- Read file contents at a given revision (`ord file show -r <rev> -- <rel_path>`).
---@param rel_path string
---@param revision string
---@param opts { repo_root?: string, env?: table }|nil
---@return string[], string|nil
function M.file_show(rel_path, revision, opts)
  opts = opts or {}
  local repo_root = opts.repo_root or M.find_repo_root()
  if not repo_root then
    return {}, "Not inside an Ordinality (.ord) repository."
  end
  local cmd = {
    config.values.executable or "ord",
    "-C",
    repo_root,
    "--lock-timeout",
    config.values.lock_timeout or "5s",
    "--no-pager",
    "file",
    "show",
    "-r",
    revision,
    "--",
    rel_path,
  }
  local res = vim.system(cmd, { text = true, env = opts.env }):wait()
  if res.code ~= 0 then
    return {}, nil
  end
  local content = res.stdout or ""
  if content == "" then
    return {}, nil
  end
  local lines = vim.split(content, "\n", { plain = true })
  if lines[#lines] == "" then
    table.remove(lines, #lines)
  end
  return lines, nil
end

---@param query { limit?: integer, all?: boolean, revision?: string, paths?: string[], follow?: boolean, grep?: string, author?: string }|nil
---@return string[]
local function build_log_args(query)
  query = query or {}
  local args = { "log" }
  local has_rev = type(query.revision) == "string" and query.revision ~= ""
  local include_all = query.all
  if include_all == nil then
    include_all = not has_rev
  end
  if include_all then
    table.insert(args, "--all")
  end
  if has_rev then
    table.insert(args, "-r")
    table.insert(args, query.revision)
  end
  local limit = query.limit or config.values.log_limit or 50
  if limit and limit > 0 then
    table.insert(args, "-n")
    table.insert(args, tostring(math.floor(limit)))
  end
  if query.grep and query.grep ~= "" then
    table.insert(args, "--grep")
    table.insert(args, query.grep)
  end
  if query.author and query.author ~= "" then
    table.insert(args, "--author")
    table.insert(args, query.author)
  end
  local paths = query.paths or {}
  if query.follow and #paths == 1 then
    table.insert(args, "--follow")
  end
  if #paths > 0 then
    table.insert(args, "--")
    for _, p in ipairs(paths) do
      table.insert(args, p)
    end
  end
  return args
end

---@param message string
---@param revision string|nil
---@return string[]
local function build_describe_args(message, revision)
  local args = { "describe" }
  if revision and revision ~= "" then
    table.insert(args, "-r")
    table.insert(args, revision)
  end
  table.insert(args, "-m")
  table.insert(args, message)
  return args
end

---@param target string
---@param switch_opts table|nil
---@return string[]
local function build_switch_args(target, switch_opts)
  switch_opts = switch_opts or {}
  local args = { "switch" }
  if switch_opts.create then
    table.insert(args, "-c")
  end
  if switch_opts.detach then
    table.insert(args, "--detach")
  end
  if switch_opts.carry then
    table.insert(args, "--carry")
  end
  table.insert(args, "--")
  table.insert(args, target)
  return args
end

---@param undo_opts table|nil
---@return string[]
local function build_undo_args(undo_opts)
  undo_opts = undo_opts or {}
  local args = { "undo" }
  if undo_opts.op and undo_opts.op ~= "" then
    table.insert(args, "--op")
    table.insert(args, undo_opts.op)
  end
  if undo_opts.dry_run then
    table.insert(args, "--dry-run")
  end
  return args
end

function M.status(opts)
  return M.call_json({ "status", "--no-snapshot" }, opts)
end

function M.status_async(opts, on_done)
  return M.call_json_async({ "status", "--no-snapshot" }, opts, on_done)
end

---@param query { limit?: integer, all?: boolean, revision?: string, paths?: string[], follow?: boolean, grep?: string, author?: string }|nil
---@param opts { repo_root?: string, env?: table }|nil
function M.log(query, opts)
  return M.call_json(build_log_args(query), opts)
end

function M.log_async(query, opts, on_done)
  return M.call_json_async(build_log_args(query), opts, on_done)
end

function M.blame(rel_path, opts)
  return M.call_json({ "blame", "--", rel_path }, opts)
end

function M.show(revision, opts)
  return M.call_json({ "show", "--stat", revision }, opts)
end

function M.show_async(revision, opts, on_done)
  return M.call_json_async({ "show", "--stat", revision }, opts, on_done)
end

function M.save(message, opts)
  return M.call_json({ "save", "-m", message, "--non-interactive" }, opts)
end

function M.save_async(message, opts, on_done)
  return M.call_json_async({ "save", "-m", message, "--non-interactive" }, opts, on_done)
end

function M.describe(message, revision, opts)
  return M.call_json(build_describe_args(message, revision), opts)
end

function M.describe_async(message, revision, opts, on_done)
  return M.call_json_async(build_describe_args(message, revision), opts, on_done)
end

function M.switch(target, switch_opts, opts)
  return M.call_json(build_switch_args(target, switch_opts), opts)
end

function M.switch_async(target, switch_opts, opts, on_done)
  return M.call_json_async(build_switch_args(target, switch_opts), opts, on_done)
end

function M.undo(undo_opts, opts)
  return M.call_json(build_undo_args(undo_opts), opts)
end

function M.undo_async(undo_opts, opts, on_done)
  return M.call_json_async(build_undo_args(undo_opts), opts, on_done)
end

return M
