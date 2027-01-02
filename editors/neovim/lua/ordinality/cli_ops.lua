local config = require("ordinality.config")

local ops_cli = {}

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

---@param M table
function ops_cli.attach(M)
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
end

return ops_cli
