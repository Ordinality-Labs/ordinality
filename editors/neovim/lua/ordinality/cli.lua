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

--- Build the `ord --json` command vector.
---@param args string[]
---@param opts { repo_root?: string, env?: table, no_repo?: boolean }|nil
---@return string[]|nil, string|nil
local function build_json_cmd(args, opts)
  opts = opts or {}
  local cmd = {
    config.values.executable or "ord",
  }
  if not opts.no_repo then
    local repo_root = opts.repo_root or M.find_repo_root()
    if not repo_root then
      return nil, "Not inside an Ordinality (.ord) repository."
    end
    table.insert(cmd, "-C")
    table.insert(cmd, repo_root)
    table.insert(cmd, "--lock-timeout")
    table.insert(cmd, config.values.lock_timeout or "5s")
  end
  table.insert(cmd, "--no-pager")
  table.insert(cmd, "--non-interactive")
  table.insert(cmd, "--json")
  for _, a in ipairs(args) do
    table.insert(cmd, a)
  end
  return cmd, nil
end

--- Execute `ord --json` synchronously via `vim.system`.
---@param args string[]
---@param opts { repo_root?: string, env?: table, no_repo?: boolean }|nil
---@return table|nil, string|nil
function M.call_json(args, opts)
  opts = opts or {}
  local cmd, cmd_err = build_json_cmd(args, opts)
  if not cmd then
    return nil, cmd_err
  end
  local ok, res = pcall(function()
    return vim.system(cmd, { text = true, env = opts.env }):wait()
  end)
  if not ok or type(res) ~= "table" then
    return nil, "ord execution failed: " .. tostring(res)
  end
  return M.parse_envelope(res.stdout or "", res.stderr or "", res.code or 1)
end

--- Execute `ord --json` asynchronously via `vim.system` and `vim.schedule`.
---@param args string[]
---@param opts { repo_root?: string, env?: table, no_repo?: boolean }|nil
---@param callback fun(data: table|nil, err: string|nil)
---@return table|nil system_obj
function M.call_json_async(args, opts, callback)
  opts = opts or {}
  local cmd, cmd_err = build_json_cmd(args, opts)
  if not cmd then
    vim.schedule(function()
      callback(nil, cmd_err)
    end)
    return nil
  end
  local ok, obj = pcall(vim.system, cmd, { text = true, env = opts.env }, function(res)
    local data, err = M.parse_envelope(res.stdout or "", res.stderr or "", res.code or 1)
    vim.schedule(function()
      callback(data, err)
    end)
  end)
  if not ok then
    vim.schedule(function()
      callback(nil, "ord execution failed: " .. tostring(obj))
    end)
    return nil
  end
  return obj
end

--- Build command vector for `ord file show -r <rev> -- <rel_path>`.
---@param rel_path string
---@param revision string
---@param opts { repo_root?: string, env?: table }|nil
---@return string[]|nil, string|nil
local function build_file_show_cmd(rel_path, revision, opts)
  opts = opts or {}
  local repo_root = opts.repo_root or M.find_repo_root()
  if not repo_root then
    return nil, "Not inside an Ordinality (.ord) repository."
  end
  return {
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
  }, nil
end

---@param res table
---@return string[]|nil, string|nil
local function parse_file_show_result(res)
  if type(res) ~= "table" then
    return nil, "ord execution failed: " .. tostring(res)
  end
  if res.code ~= 0 then
    local detail = vim.trim((res.stderr and res.stderr ~= "" and res.stderr) or (res.stdout or ""))
    if detail == "" then
      detail = string.format("ord file show failed (exit %s)", tostring(res.code))
    end
    return nil, detail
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

--- Read file contents at a given revision (`ord file show -r <rev> -- <rel_path>`).
---@param rel_path string
---@param revision string
---@param opts { repo_root?: string, env?: table }|nil
---@return string[]|nil, string|nil
function M.file_show(rel_path, revision, opts)
  opts = opts or {}
  local cmd, cmd_err = build_file_show_cmd(rel_path, revision, opts)
  if not cmd then
    return nil, cmd_err
  end
  local ok, res = pcall(function()
    return vim.system(cmd, { text = true, env = opts.env }):wait()
  end)
  if not ok or type(res) ~= "table" then
    return nil, "ord execution failed: " .. tostring(res)
  end
  return parse_file_show_result(res)
end

--- Read file contents at a given revision asynchronously via `vim.system` and `vim.schedule`.
---@param rel_path string
---@param revision string
---@param opts { repo_root?: string, env?: table }|nil
---@param callback fun(lines: string[]|nil, err: string|nil)
---@return table|nil system_obj
function M.file_show_async(rel_path, revision, opts, callback)
  opts = opts or {}
  local cmd, cmd_err = build_file_show_cmd(rel_path, revision, opts)
  if not cmd then
    vim.schedule(function()
      callback(nil, cmd_err)
    end)
    return nil
  end
  local ok, obj = pcall(vim.system, cmd, { text = true, env = opts.env }, function(res)
    local lines, err = parse_file_show_result(res)
    vim.schedule(function()
      callback(lines, err)
    end)
  end)
  if not ok then
    vim.schedule(function()
      callback(nil, "ord execution failed: " .. tostring(obj))
    end)
    return nil
  end
  return obj
end

function M.status(opts)
  return M.call_json({ "status", "--no-snapshot" }, opts)
end

function M.status_async(opts, callback)
  return M.call_json_async({ "status", "--no-snapshot" }, opts, callback)
end

---@param query { limit?: integer, op_type?: string, author?: string, reverse?: boolean }|nil
local function build_op_log_args(query)
  query = query or {}
  local args = { "op", "log" }
  local limit = query.limit or config.values.log_limit or 50
  if limit and limit > 0 then
    table.insert(args, "-n")
    table.insert(args, tostring(math.floor(limit)))
  end
  if query.op_type and query.op_type ~= "" then
    table.insert(args, "--op-type")
    table.insert(args, query.op_type)
  end
  if query.author and query.author ~= "" then
    table.insert(args, "--author")
    table.insert(args, query.author)
  end
  if query.reverse then
    table.insert(args, "--reverse")
  end
  return args
end

---@param query { limit?: integer, op_type?: string, author?: string, reverse?: boolean }|nil
---@param opts { repo_root?: string, env?: table }|nil
function M.op_log(query, opts)
  return M.call_json(build_op_log_args(query), opts)
end

---@param query { limit?: integer, op_type?: string, author?: string, reverse?: boolean }|nil
---@param opts { repo_root?: string, env?: table }|nil
---@param callback fun(data: table|nil, err: string|nil)
function M.op_log_async(query, opts, callback)
  return M.call_json_async(build_op_log_args(query), opts, callback)
end

---@param op_id string
---@param show_opts { stat?: boolean, patch?: boolean }|nil
---@return string[]
local function build_op_show_args(op_id, show_opts)
  show_opts = show_opts or {}
  local args = { "op", "show" }
  if show_opts.stat then
    table.insert(args, "--stat")
  end
  if show_opts.patch then
    table.insert(args, "--patch")
  end
  table.insert(args, "--")
  table.insert(args, tostring(op_id or ""))
  return args
end

---@param op_id string
---@param show_opts { stat?: boolean, patch?: boolean, repo_root?: string, env?: table }|nil
---@param opts { repo_root?: string, env?: table }|nil
function M.op_show(op_id, show_opts, opts)
  local call_opts = opts
  if call_opts == nil and type(show_opts) == "table" and (show_opts.repo_root ~= nil or show_opts.env ~= nil) then
    call_opts = show_opts
  end
  return M.call_json(build_op_show_args(op_id, show_opts), call_opts)
end

---@param op_id string
---@param show_opts { stat?: boolean, patch?: boolean, repo_root?: string, env?: table }|nil
---@param opts { repo_root?: string, env?: table }|fun(data: table|nil, err: string|nil)|nil
---@param callback fun(data: table|nil, err: string|nil)|nil
function M.op_show_async(op_id, show_opts, opts, callback)
  local call_opts = opts
  local cb = callback
  if type(opts) == "function" and callback == nil then
    cb = opts
    call_opts = show_opts
  elseif call_opts == nil and type(show_opts) == "table" and (show_opts.repo_root ~= nil or show_opts.env ~= nil) then
    call_opts = show_opts
  end
  return M.call_json_async(build_op_show_args(op_id, show_opts), call_opts, cb)
end

---@param query { from?: string, to?: string, stat?: boolean, patch?: boolean }|string|nil
---@return string[]
local function build_op_diff_args(query)
  if type(query) == "string" then
    query = { from = query }
  else
    query = query or {}
  end
  local args = { "op", "diff" }
  if query.stat then
    table.insert(args, "--stat")
  end
  if query.patch then
    table.insert(args, "--patch")
  end
  if type(query.from) == "string" and query.from ~= "" then
    table.insert(args, "--from")
    table.insert(args, query.from)
  end
  if type(query.to) == "string" and query.to ~= "" then
    table.insert(args, "--to")
    table.insert(args, query.to)
  end
  return args
end

---@param query { from?: string, to?: string, stat?: boolean, patch?: boolean }|string|nil
---@param opts { repo_root?: string, env?: table }|nil
function M.op_diff(query, opts)
  return M.call_json(build_op_diff_args(query), opts)
end

---@param query { from?: string, to?: string, stat?: boolean, patch?: boolean }|string|nil
---@param opts { repo_root?: string, env?: table }|nil
---@param callback fun(data: table|nil, err: string|nil)
function M.op_diff_async(query, opts, callback)
  return M.call_json_async(build_op_diff_args(query), opts, callback)
end

---@param op_id string
---@param restore_opts { dry_run?: boolean, yes?: boolean, force?: boolean, stat?: boolean, patch?: boolean }|nil
---@return string[]
local function build_op_restore_args(op_id, restore_opts)
  restore_opts = restore_opts or {}
  local args = { "op", "restore" }
  if restore_opts.dry_run then
    table.insert(args, "--dry-run")
  end
  if restore_opts.yes then
    table.insert(args, "--yes")
  end
  if restore_opts.force then
    table.insert(args, "--force")
  end
  if restore_opts.stat then
    table.insert(args, "--stat")
  end
  if restore_opts.patch then
    table.insert(args, "--patch")
  end
  table.insert(args, "--")
  table.insert(args, tostring(op_id or ""))
  return args
end

---@param op_id string
---@param restore_opts { dry_run?: boolean, yes?: boolean, force?: boolean, stat?: boolean, patch?: boolean, repo_root?: string, env?: table }|nil
---@param opts { repo_root?: string, env?: table }|nil
function M.op_restore(op_id, restore_opts, opts)
  local call_opts = opts
  if call_opts == nil and type(restore_opts) == "table" and (restore_opts.repo_root ~= nil or restore_opts.env ~= nil) then
    call_opts = restore_opts
  end
  return M.call_json(build_op_restore_args(op_id, restore_opts), call_opts)
end

---@param op_id string
---@param restore_opts { dry_run?: boolean, yes?: boolean, force?: boolean, stat?: boolean, patch?: boolean, repo_root?: string, env?: table }|nil
---@param opts { repo_root?: string, env?: table }|fun(data: table|nil, err: string|nil)|nil
---@param callback fun(data: table|nil, err: string|nil)|nil
function M.op_restore_async(op_id, restore_opts, opts, callback)
  local call_opts = opts
  local cb = callback
  if type(opts) == "function" and callback == nil then
    cb = opts
    call_opts = restore_opts
  elseif call_opts == nil and type(restore_opts) == "table" and (restore_opts.repo_root ~= nil or restore_opts.env ~= nil) then
    call_opts = restore_opts
  end
  return M.call_json_async(build_op_restore_args(op_id, restore_opts), call_opts, cb)
end

---@param opts { repo_root?: string, env?: table }|nil
function M.branch_list(opts)
  return M.call_json({ "branch", "list" }, opts)
end

---@param opts { repo_root?: string, env?: table }|nil
---@param callback fun(data: table|nil, err: string|nil)
function M.branch_list_async(opts, callback)
  return M.call_json_async({ "branch", "list" }, opts, callback)
end

---@param opts { env?: table }|nil
function M.version(opts)
  local call_opts = vim.tbl_extend("force", opts or {}, { no_repo = true })
  return M.call_json({ "version" }, call_opts)
end

---@param opts { env?: table }|nil
---@param callback fun(data: table|nil, err: string|nil)
function M.version_async(opts, callback)
  local call_opts = vim.tbl_extend("force", opts or {}, { no_repo = true })
  return M.call_json_async({ "version" }, call_opts, callback)
end
---@param query { limit?: integer, all?: boolean, revision?: string, paths?: string[], follow?: boolean, name_status?: boolean, grep?: string, author?: string }|nil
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
  if query.name_status then
    table.insert(args, "--name-status")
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
  if undo_opts.run and undo_opts.run ~= "" then
    table.insert(args, "--run")
    table.insert(args, undo_opts.run)
  end
  if undo_opts.yes then
    table.insert(args, "--yes")
  end
  if undo_opts.dry_run then
    table.insert(args, "--dry-run")
  end
  return args
end

---@param query { limit?: integer, all?: boolean, revision?: string, paths?: string[], follow?: boolean, name_status?: boolean, grep?: string, author?: string }|nil
---@param opts { repo_root?: string, env?: table }|nil
function M.log(query, opts)
  return M.call_json(build_log_args(query), opts)
end

---@param query { limit?: integer, all?: boolean, revision?: string, paths?: string[], follow?: boolean, name_status?: boolean, grep?: string, author?: string }|nil
---@param opts { repo_root?: string, env?: table }|nil
---@param callback fun(data: table|nil, err: string|nil)
function M.log_async(query, opts, callback)
  return M.call_json_async(build_log_args(query), opts, callback)
end

function M.blame(rel_path, opts)
  return M.call_json({ "blame", "--", rel_path }, opts)
end

function M.blame_async(rel_path, opts, callback)
  return M.call_json_async({ "blame", "--", rel_path }, opts, callback)
end

function M.show(revision, opts)
  return M.call_json({ "show", "--stat", revision }, opts)
end

function M.show_async(revision, opts, callback)
  return M.call_json_async({ "show", "--stat", revision }, opts, callback)
end

---@param revision string|{ revision?: string, limit?: integer }|nil
---@param query { limit?: integer }|nil
---@return string[]
local function build_evolog_args(revision, query)
  local rev = "@"
  local limit_val = query and query.limit
  if type(revision) == "table" then
    if type(revision.revision) == "string" and revision.revision ~= "" then
      rev = revision.revision
    end
    if revision.limit ~= nil then
      limit_val = revision.limit
    end
  elseif type(revision) == "string" and revision ~= "" then
    rev = revision
  end
  local args = { "evolog", "-r", rev }
  local limit = tonumber(limit_val)
  if limit and limit > 0 then
    table.insert(args, "-n")
    table.insert(args, tostring(math.floor(limit)))
  end
  return args
end

---@param revision string|nil
---@param opts { repo_root?: string, env?: table, limit?: integer }|nil
function M.evolog(revision, opts)
  return M.call_json(build_evolog_args(revision, opts), opts)
end

---@param revision string|nil
---@param opts { repo_root?: string, env?: table, limit?: integer }|nil
---@param callback fun(data: table|nil, err: string|nil)
function M.evolog_async(revision, opts, callback)
  return M.call_json_async(build_evolog_args(revision, opts), opts, callback)
end

---@param query { revision?: string, from?: string, to?: string, stat?: boolean, name_only?: boolean, name_status?: boolean, paths?: string[] }|nil
---@return string[]
local function build_diff_args(query)
  query = query or {}
  local args = { "diff" }
  if type(query.revision) == "string" and query.revision ~= "" then
    table.insert(args, "-r")
    table.insert(args, query.revision)
  end
  if type(query.from) == "string" and query.from ~= "" then
    table.insert(args, "--from")
    table.insert(args, query.from)
  end
  if type(query.to) == "string" and query.to ~= "" then
    table.insert(args, "--to")
    table.insert(args, query.to)
  end
  if query.stat then
    table.insert(args, "--stat")
  end
  if query.name_only then
    table.insert(args, "--name-only")
  end
  if query.name_status then
    table.insert(args, "--name-status")
  end
  if type(query.paths) == "table" and #query.paths > 0 then
    table.insert(args, "--")
    for _, path in ipairs(query.paths) do
      if type(path) == "string" and path ~= "" then
        table.insert(args, path)
      end
    end
  end
  return args
end

---@param query { revision?: string, from?: string, to?: string, stat?: boolean, name_only?: boolean, name_status?: boolean, paths?: string[] }|nil
---@param opts { repo_root?: string, env?: table }|nil
function M.diff(query, opts)
  return M.call_json(build_diff_args(query), opts)
end

---@param query { revision?: string, from?: string, to?: string, stat?: boolean, name_only?: boolean, name_status?: boolean, paths?: string[] }|nil
---@param opts { repo_root?: string, env?: table }|nil
---@param callback fun(data: table|nil, err: string|nil)
function M.diff_async(query, opts, callback)
  return M.call_json_async(build_diff_args(query), opts, callback)
end

local function build_save_args(message)
  return { "save", "-m", message, "--non-interactive" }
end

function M.save(message, opts)
  return M.call_json(build_save_args(message), opts)
end

function M.save_async(message, opts, callback)
  return M.call_json_async(build_save_args(message), opts, callback)
end

function M.describe(message, revision, opts)
  return M.call_json(build_describe_args(message, revision), opts)
end

function M.describe_async(message, revision, opts, callback)
  return M.call_json_async(build_describe_args(message, revision), opts, callback)
end

function M.switch(target, switch_opts, opts)
  return M.call_json(build_switch_args(target, switch_opts), opts)
end

function M.switch_async(target, switch_opts, opts, callback)
  return M.call_json_async(build_switch_args(target, switch_opts), opts, callback)
end

function M.undo(undo_opts, opts)
  return M.call_json(build_undo_args(undo_opts), opts)
end

function M.undo_async(undo_opts, opts, callback)
  return M.call_json_async(build_undo_args(undo_opts), opts, callback)
end

---@param run_id string
---@param run_opts { dry_run?: boolean, yes?: boolean }|nil
---@param opts { repo_root?: string, env?: table }|nil
function M.undo_run(run_id, run_opts, opts)
  local merged = vim.tbl_extend("force", run_opts or {}, { run = run_id })
  return M.call_json(build_undo_args(merged), opts)
end

---@param run_id string
---@param run_opts { dry_run?: boolean, yes?: boolean }|nil
---@param opts { repo_root?: string, env?: table }|nil
---@param callback fun(data: table|nil, err: string|nil)
function M.undo_run_async(run_id, run_opts, opts, callback)
  local merged = vim.tbl_extend("force", run_opts or {}, { run = run_id })
  return M.call_json_async(build_undo_args(merged), opts, callback)
end

---@param redo_opts { dry_run?: boolean }|nil
---@return string[]
local function build_redo_args(redo_opts)
  redo_opts = redo_opts or {}
  local args = { "redo" }
  if redo_opts.dry_run then
    table.insert(args, "--dry-run")
  end
  return args
end

function M.redo(redo_opts, opts)
  return M.call_json(build_redo_args(redo_opts), opts)
end

function M.redo_async(redo_opts, opts, callback)
  return M.call_json_async(build_redo_args(redo_opts), opts, callback)
end

---@param query { revision?: string }|nil
---@return string[]
local function build_resolve_list_args(query)
  query = query or {}
  local args = { "resolve", "--list" }
  if query.revision and query.revision ~= "" then
    table.insert(args, "-r")
    table.insert(args, query.revision)
  end
  return args
end

function M.resolve_list(query, opts)
  return M.call_json(build_resolve_list_args(query), opts)
end

function M.resolve_list_async(query, opts, callback)
  return M.call_json_async(build_resolve_list_args(query), opts, callback)
end

---@param take_opts { side: string, paths: string[], hunk?: integer, revision?: string, dry_run?: boolean }
---@return string[]
local function build_resolve_take_args(take_opts)
  take_opts = take_opts or {}
  local args = { "resolve", "--take", tostring(take_opts.side or "") }
  if take_opts.hunk then
    table.insert(args, "--hunk")
    table.insert(args, tostring(math.floor(take_opts.hunk)))
  end
  if take_opts.revision and take_opts.revision ~= "" then
    table.insert(args, "-r")
    table.insert(args, take_opts.revision)
  end
  if take_opts.dry_run then
    table.insert(args, "--dry-run")
  end
  local paths = take_opts.paths or {}
  if #paths > 0 then
    table.insert(args, "--")
    for _, p in ipairs(paths) do
      table.insert(args, p)
    end
  end
  return args
end

function M.resolve_take(take_opts, opts)
  return M.call_json(build_resolve_take_args(take_opts), opts)
end

function M.resolve_take_async(take_opts, opts, callback)
  return M.call_json_async(build_resolve_take_args(take_opts), opts, callback)
end

---@param mark_opts { paths: string[], allow_markers?: boolean, revision?: string, dry_run?: boolean }
---@return string[]
local function build_resolve_mark_resolved_args(mark_opts)
  mark_opts = mark_opts or {}
  local args = { "resolve", "--mark-resolved" }
  if mark_opts.allow_markers then
    table.insert(args, "--allow-markers")
  end
  if mark_opts.revision and mark_opts.revision ~= "" then
    table.insert(args, "-r")
    table.insert(args, mark_opts.revision)
  end
  if mark_opts.dry_run then
    table.insert(args, "--dry-run")
  end
  local paths = mark_opts.paths or {}
  if #paths > 0 then
    table.insert(args, "--")
    for _, p in ipairs(paths) do
      table.insert(args, p)
    end
  end
  return args
end

function M.resolve_mark_resolved(mark_opts, opts)
  return M.call_json(build_resolve_mark_resolved_args(mark_opts), opts)
end

function M.resolve_mark_resolved_async(mark_opts, opts, callback)
  return M.call_json_async(build_resolve_mark_resolved_args(mark_opts), opts, callback)
end

---@param restore_opts { from?: string, paths?: string[], hunk?: string, dry_run?: boolean }|nil
---@return string[]
local function build_restore_args(restore_opts)
  restore_opts = restore_opts or {}
  local args = { "restore" }
  if restore_opts.from and restore_opts.from ~= "" then
    table.insert(args, "--from")
    table.insert(args, restore_opts.from)
  end
  if restore_opts.hunk and restore_opts.hunk ~= "" then
    table.insert(args, "--hunk")
    table.insert(args, restore_opts.hunk)
  end
  if restore_opts.dry_run then
    table.insert(args, "--dry-run")
  end
  local paths = restore_opts.paths or {}
  if #paths > 0 then
    table.insert(args, "--")
    for _, p in ipairs(paths) do
      table.insert(args, p)
    end
  end
  return args
end

function M.restore(restore_opts, opts)
  return M.call_json(build_restore_args(restore_opts), opts)
end

function M.restore_async(restore_opts, opts, callback)
  return M.call_json_async(build_restore_args(restore_opts), opts, callback)
end

---@param rebase_opts { source?: string, branch?: string, revision?: string, destination: string|string[], dry_run?: boolean }
---@return string[]
local function build_rebase_args(rebase_opts)
  rebase_opts = rebase_opts or {}
  local args = { "rebase" }
  if rebase_opts.source and rebase_opts.source ~= "" then
    table.insert(args, "-s")
    table.insert(args, rebase_opts.source)
  elseif rebase_opts.branch and rebase_opts.branch ~= "" then
    table.insert(args, "-b")
    table.insert(args, rebase_opts.branch)
  elseif rebase_opts.revision and rebase_opts.revision ~= "" then
    table.insert(args, "-r")
    table.insert(args, rebase_opts.revision)
  end
  local dest = rebase_opts.destination
  if type(dest) == "table" then
    for _, d in ipairs(dest) do
      if d and d ~= "" then
        table.insert(args, "-d")
        table.insert(args, d)
      end
    end
  elseif type(dest) == "string" and dest ~= "" then
    table.insert(args, "-d")
    table.insert(args, dest)
  end
  if rebase_opts.dry_run then
    table.insert(args, "--dry-run")
  end
  return args
end

function M.rebase(rebase_opts, opts)
  return M.call_json(build_rebase_args(rebase_opts), opts)
end

function M.rebase_async(rebase_opts, opts, callback)
  return M.call_json_async(build_rebase_args(rebase_opts), opts, callback)
end

---@param squash_opts { from?: string, into?: string, revision?: string, message?: string, dry_run?: boolean }|nil
---@return string[]
local function build_squash_args(squash_opts)
  squash_opts = squash_opts or {}
  local args = { "squash" }
  if squash_opts.from and squash_opts.from ~= "" then
    table.insert(args, "--from")
    table.insert(args, squash_opts.from)
  end
  if squash_opts.into and squash_opts.into ~= "" then
    table.insert(args, "--into")
    table.insert(args, squash_opts.into)
  end
  if squash_opts.revision and squash_opts.revision ~= "" then
    table.insert(args, "-r")
    table.insert(args, squash_opts.revision)
  end
  if squash_opts.message and squash_opts.message ~= "" then
    table.insert(args, "-m")
    table.insert(args, squash_opts.message)
  end
  if squash_opts.dry_run then
    table.insert(args, "--dry-run")
  end
  return args
end

function M.squash(squash_opts, opts)
  return M.call_json(build_squash_args(squash_opts), opts)
end

function M.squash_async(squash_opts, opts, callback)
  return M.call_json_async(build_squash_args(squash_opts), opts, callback)
end

---@param abandon_opts { revisions?: string[], dry_run?: boolean }|nil
---@return string[]
local function build_abandon_args(abandon_opts)
  abandon_opts = abandon_opts or {}
  local args = { "abandon" }
  if abandon_opts.dry_run then
    table.insert(args, "--dry-run")
  end
  local revs = abandon_opts.revisions or {}
  if #revs > 0 then
    table.insert(args, "--")
    for _, r in ipairs(revs) do
      table.insert(args, r)
    end
  end
  return args
end

function M.abandon(abandon_opts, opts)
  return M.call_json(build_abandon_args(abandon_opts), opts)
end

function M.abandon_async(abandon_opts, opts, callback)
  return M.call_json_async(build_abandon_args(abandon_opts), opts, callback)
end

---@param push_opts { name?: string, message?: string, paths?: string[], dry_run?: boolean }|nil
---@return string[]
local function build_stash_push_args(push_opts)
  push_opts = push_opts or {}
  local args = { "stash", "push" }
  if push_opts.name and push_opts.name ~= "" then
    table.insert(args, "--name")
    table.insert(args, push_opts.name)
  end
  if push_opts.message and push_opts.message ~= "" then
    table.insert(args, "-m")
    table.insert(args, push_opts.message)
  end
  if push_opts.dry_run then
    table.insert(args, "--dry-run")
  end
  local paths = push_opts.paths or {}
  if #paths > 0 then
    table.insert(args, "--")
    for _, p in ipairs(paths) do
      table.insert(args, p)
    end
  end
  return args
end

function M.stash_push(push_opts, opts)
  return M.call_json(build_stash_push_args(push_opts), opts)
end

function M.stash_push_async(push_opts, opts, callback)
  return M.call_json_async(build_stash_push_args(push_opts), opts, callback)
end

function M.stash_list(opts)
  return M.call_json({ "stash", "list" }, opts)
end

function M.stash_list_async(opts, callback)
  return M.call_json_async({ "stash", "list" }, opts, callback)
end

---@param action "pop"|"apply"|"drop"
---@param select_opts { selector?: string, dry_run?: boolean }|nil
---@return string[]
local function build_stash_select_args(action, select_opts)
  select_opts = select_opts or {}
  local args = { "stash", action }
  if select_opts.dry_run then
    table.insert(args, "--dry-run")
  end
  if select_opts.selector and select_opts.selector ~= "" then
    table.insert(args, "--")
    table.insert(args, select_opts.selector)
  end
  return args
end

function M.stash_pop(select_opts, opts)
  return M.call_json(build_stash_select_args("pop", select_opts), opts)
end

function M.stash_pop_async(select_opts, opts, callback)
  return M.call_json_async(build_stash_select_args("pop", select_opts), opts, callback)
end

function M.stash_apply(select_opts, opts)
  return M.call_json(build_stash_select_args("apply", select_opts), opts)
end

function M.stash_apply_async(select_opts, opts, callback)
  return M.call_json_async(build_stash_select_args("apply", select_opts), opts, callback)
end

function M.stash_drop(select_opts, opts)
  return M.call_json(build_stash_select_args("drop", select_opts), opts)
end

function M.stash_drop_async(select_opts, opts, callback)
  return M.call_json_async(build_stash_select_args("drop", select_opts), opts, callback)
end

---@param name string
---@param create_opts { revision?: string }|nil
---@return string[]
local function build_branch_create_args(name, create_opts)
  create_opts = create_opts or {}
  local args = { "branch", "create" }
  if create_opts.revision and create_opts.revision ~= "" then
    table.insert(args, "-r")
    table.insert(args, create_opts.revision)
  end
  table.insert(args, "--")
  table.insert(args, name)
  return args
end

function M.branch_create(name, create_opts, opts)
  return M.call_json(build_branch_create_args(name, create_opts), opts)
end

function M.branch_create_async(name, create_opts, opts, callback)
  return M.call_json_async(build_branch_create_args(name, create_opts), opts, callback)
end

function M.branch_delete(name, opts)
  return M.call_json({ "branch", "delete", "--", name }, opts)
end

function M.branch_delete_async(name, opts, callback)
  return M.call_json_async({ "branch", "delete", "--", name }, opts, callback)
end

function M.agent_list(opts)
  return M.call_json({ "agent", "list" }, opts)
end

function M.agent_list_async(opts, callback)
  return M.call_json_async({ "agent", "list" }, opts, callback)
end

return M
