-- Headless Neovim 0.10+ integration test suite for editors/neovim/.
-- Run via: nvim --headless -u NONE -c "luafile editors/neovim/tests/run_tests.lua"

local function fail(msg)
  io.stderr:write("FAIL: " .. tostring(msg) .. "\n")
  vim.cmd("cq 1")
end

local function assert_eq(actual, expected, label)
  if actual ~= expected then
    fail(string.format("%s: expected %s, got %s", label or "assert_eq", vim.inspect(expected), vim.inspect(actual)))
  end
end

local function assert_ok(cond, label)
  if not cond then
    fail(label or "assertion failed")
  end
end

local function trigger_buf_keymap(bufnr, lhs)
  local maps = vim.api.nvim_buf_get_keymap(bufnr, "n")
  for _, m in ipairs(maps) do
    if m.lhs == lhs and type(m.callback) == "function" then
      m.callback()
      return
    end
  end
  fail("buffer keymap not found: " .. tostring(lhs))
end

local function find_line_matching(bufnr, pattern)
  local lines = vim.api.nvim_buf_get_lines(bufnr, 0, -1, false)
  for idx, line in ipairs(lines) do
    if line:find(pattern, 1, true) then
      return idx, line
    end
  end
  return nil, nil
end

local function assert_has_ordinality_extmarks(bufnr, ns, label)
  local marks = vim.api.nvim_buf_get_extmarks(bufnr, ns, 0, -1, { details = true })
  assert_ok(#marks > 0, (label or "window") .. ": expected non-empty highlight extmarks")
  local found_ord_hl = false
  for _, m in ipairs(marks) do
    local hl = m[4] and m[4].hl_group
    if type(hl) == "string" and hl:sub(1, 10) == "Ordinality" then
      found_ord_hl = true
      break
    end
  end
  assert_ok(found_ord_hl, (label or "window") .. ": expected Ordinality* highlight group on extmarks")
end

local function with_input_stub(value, fn)
  local orig_input = vim.ui.input
  vim.ui.input = function(_, on_confirm)
    on_confirm(value)
  end
  local ok, err = pcall(fn)
  vim.ui.input = orig_input
  if not ok then
    error(err)
  end
end

-- Locate repository root and plugin directory relative to this script.
local script_path = debug.getinfo(1, "S").source:sub(2)
local tests_dir = vim.fs.dirname(vim.fs.normalize(script_path))
local plugin_dir = vim.fs.dirname(tests_dir)
local repo_root = vim.fs.dirname(vim.fs.dirname(plugin_dir))

vim.opt.runtimepath:prepend(plugin_dir)

local ord_bin = vim.env.ORD_BIN or (repo_root .. "/target/debug/ord")
assert_ok(vim.fn.executable(ord_bin) == 1, "ord binary not found or not executable at: " .. ord_bin)

-- Create temporary .ord repo and key directory.
local tmp_base = vim.fn.tempname()
local test_repo = tmp_base .. "/repo"
local key_dir = tmp_base .. "/keys"
vim.fn.mkdir(test_repo, "p")
vim.fn.mkdir(key_dir, "p", tonumber("0700", 8))

local test_env = {
  ORD_KEY_DIR = key_dir,
  PQVCS_KEY_DIR = key_dir,
  PQVCS_SIGN_KEY_DIR = key_dir,
  ORD_ALLOW_UNENCRYPTED_KEY = "1",
}

local function cleanup()
  pcall(vim.fn.delete, tmp_base, "rf")
end

local run_inspection_hardening_tests
local run_mutation_sync_and_ops_tests
local run_signs_tests
local run_conflicts_tests
local run_daily_workflows_tests
local run_vimdoc_and_commands_tests
local run_evolog_provenance_and_hover_tests
local run_ops_evolog_drilldown_tests

local function run_suite()
  -- Initialize repository.
  local init_res = vim.system({ ord_bin, "-C", test_repo, "init", "--non-interactive" }, {
    text = true,
    env = test_env,
  }):wait()
  assert_eq(init_res.code, 0, "ord init exit code: " .. (init_res.stderr or ""))

  -- Load plugin and configure executable.
  vim.cmd("runtime plugin/ordinality.lua")
  local ord = require("ordinality")
  ord.setup({ executable = ord_bin, lock_timeout = "5s" })

  -- Verify user commands are registered.
  local commands = vim.api.nvim_get_commands({})
  for _, name in ipairs({
    "OrdStatus",
    "OrdBlame",
    "OrdBlameHover",
    "OrdOps",
    "OrdHistory",
    "OrdLog",
    "OrdEvolog",
    "OrdSave",
    "OrdDescribe",
    "OrdSwitch",
    "OrdUndo",
    "OrdPick",
  }) do
    assert_ok(commands[name] ~= nil, "expected user command :" .. name)
  end

  -- 1. Create file, verify status & save.
  local file_a = test_repo .. "/hello.txt"
  vim.fn.writefile({ "hello world", "second line" }, file_a)
  vim.cmd("edit " .. vim.fn.fnameescape(file_a))

  assert_eq(ord.cli.find_repo_root(file_a), test_repo, "find_repo_root")

  local st_buf, st_win, st_err = ord.status({ repo_root = test_repo, env = test_env })
  assert_eq(st_err, nil, "status error")
  assert_ok(st_buf and st_win, "status window opened")
  local st_lines = table.concat(vim.api.nvim_buf_get_lines(st_buf, 0, -1, false), "\n")
  assert_ok(st_lines:find("hello.txt", 1, true) ~= nil, "status output lists hello.txt")
  vim.api.nvim_win_close(st_win, true)

  local saved, save_err = ord.save("initial hello", { repo_root = test_repo, env = test_env })
  assert_eq(save_err, nil, "save error")
  assert_ok(saved ~= nil, "save returned data")

  -- 2. Describe current working copy revision.
  local desc_data, desc_err = ord.describe("updated description", nil, { repo_root = test_repo, env = test_env })
  assert_eq(desc_err, nil, "describe error")
  assert_ok(desc_data ~= nil, "describe returned data")

  -- 3. Toggle inline virtual-text blame on hello.txt.
  vim.cmd("edit " .. vim.fn.fnameescape(file_a))
  local bufnr = vim.api.nvim_get_current_buf()
  local enabled, blame_err = ord.toggle_blame(bufnr, { repo_root = test_repo, env = test_env })
  assert_eq(blame_err, nil, "blame error")
  assert_eq(enabled, true, "blame enabled")
  local marks = vim.api.nvim_buf_get_extmarks(bufnr, ord.blame.namespace, 0, -1, { details = true })
  assert_ok(#marks >= 2, "expected >=2 virtual-text blame extmarks, got " .. tostring(#marks))
  assert_ok(marks[1][4].virt_text ~= nil, "expected virt_text on blame extmark")

  -- Toggle blame off clears extmarks.
  local enabled_after = ord.toggle_blame(bufnr, { repo_root = test_repo, env = test_env })
  assert_eq(enabled_after, false, "blame disabled on second toggle")
  local marks_after = vim.api.nvim_buf_get_extmarks(bufnr, ord.blame.namespace, 0, -1, {})
  assert_eq(#marks_after, 0, "blame extmarks cleared")

  -- 4. Rename file, save again, and verify per-file --follow history & diff.
  local file_b = test_repo .. "/renamed.txt"
  vim.fn.rename(file_a, file_b)
  vim.fn.writefile({ "hello world", "second line", "third line" }, file_b)
  local _, save2_err = ord.save("rename hello to renamed", { repo_root = test_repo, env = test_env })
  assert_eq(save2_err, nil, "second save error")

  local hist_buf, hist_win, hist_err = ord.file_history(file_b, { repo_root = test_repo, env = test_env })
  assert_eq(hist_err, nil, "file_history error")
  assert_ok(hist_buf and hist_win, "file_history window opened")
  local hist_text = table.concat(vim.api.nvim_buf_get_lines(hist_buf, 0, -1, false), "\n")
  assert_ok(hist_text:find("rename hello to renamed", 1, true) ~= nil, "history contains rename commit")
  assert_ok(hist_text:find("initial hello", 1, true) ~= nil, "history follows rename to earlier commit")
  vim.api.nvim_win_close(hist_win, true)

  -- 5. Revision log viewer.
  local log_buf, log_win, log_err = ord.log({ repo_root = test_repo, env = test_env })
  assert_eq(log_err, nil, "log error")
  assert_ok(log_buf and log_win, "log window opened")
  local log_text = table.concat(vim.api.nvim_buf_get_lines(log_buf, 0, -1, false), "\n")
  assert_ok(log_text:find("Ordinality Revision Log", 1, true) ~= nil, "log header rendered")
  vim.api.nvim_win_close(log_win, true)

  -- 6. Undo last operation (backwards-compatible non-interactive Lua API).
  local undo_data, undo_err = ord.undo({}, { repo_root = test_repo, env = test_env })
  assert_eq(undo_err, nil, "undo error")
  assert_ok(undo_data ~= nil, "undo returned data")

  -- 7. CLI wrappers: version, op_log, branch_list, and call_json_async.
  local ver_data, ver_err = ord.cli.version({ env = test_env })
  assert_eq(ver_err, nil, "cli.version error")
  assert_ok(ver_data ~= nil and ver_data.version ~= nil, "cli.version returned version")

  local ops_data, ops_err = ord.cli.op_log({ limit = 20 }, { repo_root = test_repo, env = test_env })
  assert_eq(ops_err, nil, "cli.op_log error")
  assert_ok(ops_data and type(ops_data.operations) == "table" and #ops_data.operations >= 2, "cli.op_log returned operations")

  local br_data, br_err = ord.cli.branch_list({ repo_root = test_repo, env = test_env })
  assert_eq(br_err, nil, "cli.branch_list error")
  assert_ok(br_data and type(br_data.branches) == "table", "cli.branch_list returned branches")

  local async_done = false
  local async_data, async_err = nil, nil
  ord.cli.call_json_async({ "status", "--no-snapshot" }, { repo_root = test_repo, env = test_env }, function(d, e)
    async_data = d
    async_err = e
    async_done = true
  end)
  assert_ok(vim.wait(5000, function() return async_done end, 10), "call_json_async completed")
  assert_eq(async_err, nil, "call_json_async error")
  assert_ok(async_data ~= nil and async_data.working_copy ~= nil, "call_json_async returned working_copy")

  -- 8. Relative timestamps, current_line blame mode, hover card, async BufWritePost refresh & stale drop.
  assert_eq(ord.blame.format_relative_time(1000, 1010), "just now", "relative time just now")
  assert_eq(ord.blame.format_relative_time(1000, 1000 + 3 * 86400), "3d ago", "relative time 3d ago")

  -- Create a saved file for blame tests.
  local blame_file = test_repo .. "/blame_test.txt"
  vim.fn.writefile({ "alpha", "beta", "gamma" }, blame_file)
  local _, save_blame_err = ord.save("add blame_test", { repo_root = test_repo, env = test_env })
  assert_eq(save_blame_err, nil, "save blame_test error")

  vim.cmd("edit " .. vim.fn.fnameescape(blame_file))
  local bbuf = vim.api.nvim_get_current_buf()

  -- Test relative_time = true in all mode.
  ord.config.values.blame.mode = "all"
  ord.config.values.blame.relative_time = true
  local b_ok, b_err = ord.toggle_blame(bbuf, { repo_root = test_repo, env = test_env })
  assert_eq(b_err, nil, "blame toggle error")
  assert_eq(b_ok, true, "blame enabled")
  local rel_marks = vim.api.nvim_buf_get_extmarks(bbuf, ord.blame.namespace, 0, -1, { details = true })
  assert_ok(#rel_marks == 3, "expected 3 blame extmarks in all mode, got " .. tostring(#rel_marks))
  local first_virt = rel_marks[1][4].virt_text[1][1]
  assert_ok(first_virt:find("ago", 1, true) ~= nil or first_virt:find("just now", 1, true) ~= nil, "relative time rendered: " .. first_virt)

  -- Test current_line mode and CursorMoved update.
  ord.toggle_blame(bbuf, { repo_root = test_repo, env = test_env }) -- off
  ord.config.values.blame.mode = "current_line"
  local cl_ok, cl_err = ord.toggle_blame(bbuf, { repo_root = test_repo, env = test_env })
  assert_eq(cl_err, nil, "current_line blame error")
  assert_eq(cl_ok, true, "current_line blame enabled")
  vim.api.nvim_win_set_cursor(0, { 2, 0 })
  vim.api.nvim_exec_autocmds("CursorMoved", { buffer = bbuf })
  local cl_marks = vim.api.nvim_buf_get_extmarks(bbuf, ord.blame.namespace, 0, -1, { details = true })
  assert_eq(#cl_marks, 1, "current_line mode renders exactly 1 extmark")
  assert_eq(cl_marks[1][2], 1, "current_line extmark is on line 2 (0-indexed 1)")

  -- Test :OrdBlameHover floating card.
  local hbuf, hwin, herr = ord.blame_hover(bbuf, { repo_root = test_repo, env = test_env, line = 2 })
  assert_eq(herr, nil, "blame_hover error")
  assert_ok(hbuf and hwin, "blame_hover opened floating window")
  local htext = table.concat(vim.api.nvim_buf_get_lines(hbuf, 0, -1, false), "\n")
  assert_ok(htext:find("Revision:", 1, true) ~= nil, "blame_hover shows Revision")
  assert_ok(htext:find("Signer:", 1, true) ~= nil, "blame_hover shows Signer")
  assert_ok(htext:find("add blame_test", 1, true) ~= nil, "blame_hover shows description")
  vim.api.nvim_win_close(hwin, true)

  -- Test async refresh via BufWritePost and stale generation drop on rapid saves.
  ord.config.values.blame.mode = "all"
  local stale_result = nil
  local fresh_done = false
  local fresh_ok = false
  local gen1 = ord.blame.refresh_async(bbuf, { repo_root = test_repo, env = test_env }, function(_, err)
    stale_result = err
  end)
  local gen2 = ord.blame.refresh_async(bbuf, { repo_root = test_repo, env = test_env }, function(ok_res)
    fresh_ok = ok_res
    fresh_done = true
  end)
  assert_ok(gen1 and gen2 and gen2 > gen1, "generation counter incremented")
  assert_ok(vim.wait(5000, function() return fresh_done and stale_result ~= nil end, 10), "rapid async blame settled")
  assert_eq(stale_result, "stale", "stale async blame response dropped")
  assert_eq(fresh_ok, true, "latest async blame response applied")

  -- Verify BufWritePost does not call vim.system():wait().
  local orig_system = vim.system
  local wait_called = false
  local async_system_called = false
  vim.system = function(cmd, opts, on_exit)
    if on_exit then
      async_system_called = true
      return orig_system(cmd, opts, on_exit)
    end
    local obj = orig_system(cmd, opts)
    return setmetatable({}, {
      __index = function(_, k)
        if k == "wait" then
          return function(_, ...)
            wait_called = true
            return obj:wait(...)
          end
        end
        return obj[k]
      end,
    })
  end
  vim.api.nvim_exec_autocmds("BufWritePost", { buffer = bbuf })
  vim.wait(500, function() return async_system_called end, 10)
  vim.system = orig_system
  assert_eq(async_system_called, true, "BufWritePost spawned async vim.system")
  assert_eq(wait_called, false, "BufWritePost never called :wait()")

  -- 9. Interactive :OrdUndo preview (cancel & confirm) and :OrdOps floating browser.
  local orig_select = vim.ui.select
  local select_prompts = {}
  -- Cancel first: verify dry-run preview shown and no mutation occurs.
  local ops_before = ord.cli.op_log({ limit = 50 }, { repo_root = test_repo, env = test_env })
  vim.ui.select = function(items, opts, on_choice)
    table.insert(select_prompts, opts.prompt or "")
    on_choice(items[2]) -- Cancel
  end
  local preview_data, preview_err = ord.undo({ interactive = true }, { repo_root = test_repo, env = test_env })
  assert_eq(preview_err, nil, "interactive undo dry-run preview error")
  assert_ok(preview_data and preview_data.dry_run == true, "interactive undo ran dry-run first")
  assert_ok(#select_prompts == 1 and select_prompts[1]:find("Ordinality Undo Preview", 1, true) ~= nil, "vim.ui.select showed undo preview")
  local ops_after_cancel = ord.cli.op_log({ limit = 50 }, { repo_root = test_repo, env = test_env })
  assert_eq(#ops_after_cancel.operations, #ops_before.operations, "cancelled undo did not mutate repo")

  -- Confirm interactive undo.
  vim.ui.select = function(items, _, on_choice)
    on_choice(items[1]) -- Confirm
  end
  local _, confirm_err = ord.undo({ interactive = true }, { repo_root = test_repo, env = test_env })
  assert_eq(confirm_err, nil, "confirmed interactive undo error")
  local ops_after_confirm = ord.cli.op_log({ limit = 50 }, { repo_root = test_repo, env = test_env })
  assert_ok(#ops_after_confirm.operations > #ops_before.operations, "confirmed undo recorded undo op")
  vim.ui.select = orig_select

  -- :OrdOps floating browser (including <CR> dry-run preview + cancel).
  local ops_buf, ops_win, ops_ui_err = ord.ops({ repo_root = test_repo, env = test_env })
  assert_eq(ops_ui_err, nil, "ord.ops error")
  assert_ok(ops_buf and ops_win, "ord.ops opened floating window")
  local ops_text = table.concat(vim.api.nvim_buf_get_lines(ops_buf, 0, -1, false), "\n")
  assert_ok(ops_text:find("Ordinality Operations", 1, true) ~= nil, "ops browser header rendered")
  assert_ok(ops_text:find("[undone]", 1, true) ~= nil, "ops browser displays undone state")
  -- Trigger u on the first operation row (line 3) and cancel after verifying dry-run preview.
  local ops_u_preview = nil
  vim.ui.select = function(items, opts, on_choice)
    ops_u_preview = opts.prompt or ""
    on_choice(items[2]) -- Cancel
  end
  vim.api.nvim_win_set_cursor(ops_win, { 3, 0 })
  local u_maps = vim.api.nvim_buf_get_keymap(ops_buf, "n")
  local u_cb = nil
  for _, km in ipairs(u_maps) do
    if km.lhs == "u" then
      u_cb = km.callback
      break
    end
  end
  assert_ok(type(u_cb) == "function", "ops browser registered u keymap")
  u_cb()
  vim.ui.select = orig_select
  assert_ok(ops_u_preview and ops_u_preview:find("Ordinality Undo Preview", 1, true) ~= nil, "ops u previewed undo")
  vim.api.nvim_win_close(ops_win, true)

  -- 10. Branch picker & argument-less :OrdSwitch.
  local _, save_clean_err = ord.save("re-save before branch switch", { repo_root = test_repo, env = test_env })
  assert_eq(save_clean_err, nil, "re-save before branch switch error")
  local _, br_create_err = ord.switch("feature-picker", { create = true }, { repo_root = test_repo, env = test_env })
  assert_eq(br_create_err, nil, "create branch feature-picker error")

  local picked_branches = nil
  vim.ui.select = function(items, opts, on_choice)
    picked_branches = items
    for _, item in ipairs(items) do
      if item.name == "main" then
        on_choice(item)
        return
      end
    end
    on_choice(items[1])
  end
  ord.config.values.picker = "select"
  ord.switch(nil, nil, { repo_root = test_repo, env = test_env })
  vim.ui.select = orig_select
  assert_ok(picked_branches ~= nil and #picked_branches >= 2, "argument-less switch opened branch picker with branches")
  local br_after_switch = ord.cli.branch_list({ repo_root = test_repo, env = test_env })
  assert_eq(br_after_switch.head.branch, "main", "branch picker switched back to main")

  -- 11. :checkhealth ordinality.
  local health_reports = { ok = {}, warn = {}, error = {}, info = {}, start = {} }
  local orig_health = vim.health
  vim.health = {
    start = function(msg) table.insert(health_reports.start, msg) end,
    ok = function(msg) table.insert(health_reports.ok, msg) end,
    warn = function(msg) table.insert(health_reports.warn, msg) end,
    error = function(msg) table.insert(health_reports.error, msg) end,
    info = function(msg) table.insert(health_reports.info, msg) end,
  }
  local health_ok, health_err = pcall(require("ordinality.health").check)
  vim.health = orig_health
  assert_ok(health_ok, "health.check ran without error: " .. tostring(health_err))
  assert_eq(#health_reports.error, 0, "health.check reported 0 errors")
  assert_ok(#health_reports.ok >= 3, "health.check reported Neovim version, ord binary, and repo/picker ok")

  -- 12. Async statusline cache (current_change / statusline never block; BufWipeout cleans up).
  local status_done = false
  ord.refresh_status_async(bbuf, { repo_root = test_repo, env = test_env }, function()
    status_done = true
  end)
  assert_ok(vim.wait(5000, function() return status_done end, 10), "refresh_status_async completed")

  -- Verify statusline() and current_change() never invoke vim.system synchronously.
  local sl_spawned = false
  vim.system = function(...)
    sl_spawned = true
    return orig_system(...)
  end
  local cc = ord.current_change(bbuf)
  local sl = ord.statusline(bbuf)
  vim.system = orig_system
  assert_eq(sl_spawned, false, "statusline() must never spawn a subprocess")
  assert_ok(cc ~= nil and cc.short_change_id ~= nil, "current_change returned cached change info")
  assert_ok(sl:find("ord:", 1, true) == 1, "statusline returned formatted ord: string, got: " .. sl)
  assert_ok(sl:find("main", 1, true) ~= nil, "statusline includes active branch name: " .. sl)

  -- Verify BufWipeout cleans up blame and statusline caches.
  vim.api.nvim_buf_delete(bbuf, { force = true })
  assert_eq(ord.current_change(bbuf), nil, "BufWipeout cleared statusline cache")
  assert_eq(ord.blame.get_state(bbuf), nil, "BufWipeout cleared blame cache")

  -- 13. New async CLI wrappers: log_async, save_async, describe_async, switch_async, file_show_async.
  local async_file = test_repo .. "/async_cli.txt"
  vim.fn.writefile({ "async line 1", "async line 2" }, async_file)
  local save_async_done, save_async_data, save_async_err = false, nil, nil
  ord.cli.save_async("async save commit", { repo_root = test_repo, env = test_env }, function(d, e)
    save_async_data, save_async_err, save_async_done = d, e, true
  end)
  assert_ok(vim.wait(5000, function() return save_async_done end, 10), "cli.save_async completed")
  assert_eq(save_async_err, nil, "cli.save_async error")
  assert_ok(save_async_data ~= nil, "cli.save_async returned data")

  local desc_async_done, desc_async_data, desc_async_err = false, nil, nil
  ord.cli.describe_async("async described commit", nil, { repo_root = test_repo, env = test_env }, function(d, e)
    desc_async_data, desc_async_err, desc_async_done = d, e, true
  end)
  assert_ok(vim.wait(5000, function() return desc_async_done end, 10), "cli.describe_async completed")
  assert_eq(desc_async_err, nil, "cli.describe_async error")
  assert_ok(desc_async_data ~= nil, "cli.describe_async returned data")

  local log_async_done, log_async_data, log_async_err = false, nil, nil
  ord.cli.log_async({ limit = 10 }, { repo_root = test_repo, env = test_env }, function(d, e)
    log_async_data, log_async_err, log_async_done = d, e, true
  end)
  assert_ok(vim.wait(5000, function() return log_async_done end, 10), "cli.log_async completed")
  assert_eq(log_async_err, nil, "cli.log_async error")
  assert_ok(log_async_data and type(log_async_data.revisions) == "table" and #log_async_data.revisions >= 1, "cli.log_async returned revisions")

  local show_async_done, show_async_lines, show_async_err = false, nil, nil
  ord.cli.file_show_async("async_cli.txt", "@-", { repo_root = test_repo, env = test_env }, function(lines, e)
    show_async_lines, show_async_err, show_async_done = lines, e, true
  end)
  assert_ok(vim.wait(5000, function() return show_async_done end, 10), "cli.file_show_async completed")
  assert_eq(show_async_err, nil, "cli.file_show_async error")
  assert_eq(show_async_lines[1], "async line 1", "cli.file_show_async line 1")

  local sw_async_done, sw_async_err = false, nil
  ord.cli.switch_async("async-branch", { create = true }, { repo_root = test_repo, env = test_env }, function(_, e)
    sw_async_err, sw_async_done = e, true
  end)
  assert_ok(vim.wait(5000, function() return sw_async_done end, 10), "cli.switch_async create completed")
  assert_eq(sw_async_err, nil, "cli.switch_async create error")

  local sw_back_done, sw_back_err = false, nil
  ord.cli.switch_async("main", nil, { repo_root = test_repo, env = test_env }, function(_, e)
    sw_back_err, sw_back_done = e, true
  end)
  assert_ok(vim.wait(5000, function() return sw_back_done end, 10), "cli.switch_async main completed")
  assert_eq(sw_back_err, nil, "cli.switch_async main error")

  -- Export test_env into process environment so user commands (:Ord*) inherit key dir.
  local saved_env = {}
  for k, v in pairs(test_env) do
    saved_env[k] = vim.env[k]
    vim.env[k] = v
  end

  local function restore_env()
    for k, _ in pairs(test_env) do
      vim.env[k] = saved_env[k]
    end
  end

  local function with_no_wait_guard(fn)
    local guard_orig = vim.system
    local wait_calls = 0
    local async_calls = 0
    local spawned_cmds = {}
    vim.system = function(cmd, opts, on_exit)
      table.insert(spawned_cmds, cmd)
      if on_exit then
        async_calls = async_calls + 1
        return guard_orig(cmd, opts, on_exit)
      end
      local obj = guard_orig(cmd, opts)
      return setmetatable({}, {
        __index = function(_, k)
          if k == "wait" then
            return function(_, ...)
              wait_calls = wait_calls + 1
              return obj:wait(...)
            end
          end
          return obj[k]
        end,
      })
    end
    local ok_run, run_err = pcall(fn, function()
      return wait_calls, async_calls, spawned_cmds
    end)
    vim.system = guard_orig
    if not ok_run then
      error(run_err)
    end
    return wait_calls, async_calls, spawned_cmds
  end

  local function find_win_by_filetype(ft)
    for _, w in ipairs(vim.api.nvim_list_wins()) do
      if vim.api.nvim_win_is_valid(w) then
        local b = vim.api.nvim_win_get_buf(w)
        if vim.bo[b].filetype == ft then
          return w, b
        end
      end
    end
    return nil, nil
  end

  -- 14. Interactive user commands never call vim.system(...):wait().
  vim.cmd("edit " .. vim.fn.fnameescape(async_file))
  local async_buf = vim.api.nvim_get_current_buf()
  ord.config.values.picker = "select"

  local wait_count, async_count = with_no_wait_guard(function()
    -- :OrdStatus
    vim.cmd("OrdStatus")
    assert_ok(vim.wait(5000, function() return find_win_by_filetype("ordinality-status") ~= nil end, 10), ":OrdStatus opened async")
    local w = find_win_by_filetype("ordinality-status")
    vim.api.nvim_win_close(w, true)

    -- :OrdLog
    vim.cmd("OrdLog")
    assert_ok(vim.wait(5000, function() return find_win_by_filetype("ordinality-log") ~= nil end, 10), ":OrdLog opened async")
    w = find_win_by_filetype("ordinality-log")
    vim.api.nvim_win_close(w, true)

    -- :OrdEvolog
    vim.cmd("OrdEvolog")
    assert_ok(vim.wait(5000, function() return find_win_by_filetype("ordinality-evolog") ~= nil end, 10), ":OrdEvolog opened async")
    w = find_win_by_filetype("ordinality-evolog")
    vim.api.nvim_win_close(w, true)

    -- :OrdOps
    vim.cmd("OrdOps")
    assert_ok(vim.wait(5000, function() return find_win_by_filetype("ordinality-ops") ~= nil end, 10), ":OrdOps opened async")
    w = find_win_by_filetype("ordinality-ops")
    vim.api.nvim_win_close(w, true)

    -- :OrdHistory
    vim.cmd("OrdHistory")
    assert_ok(vim.wait(5000, function() return find_win_by_filetype("ordinality-history") ~= nil end, 10), ":OrdHistory opened async")
    w = find_win_by_filetype("ordinality-history")
    vim.api.nvim_win_close(w, true)

    -- :OrdBlame (on) & :OrdBlameHover & :OrdBlame (off)
    vim.cmd("OrdBlame")
    assert_ok(vim.wait(5000, function()
      return #vim.api.nvim_buf_get_extmarks(async_buf, ord.blame.namespace, 0, -1, {}) >= 2
    end, 10), ":OrdBlame rendered extmarks async")

    vim.cmd("OrdBlameHover")
    assert_ok(vim.wait(5000, function() return find_win_by_filetype("ordinality-blame-hover") ~= nil end, 10), ":OrdBlameHover opened async")
    w = find_win_by_filetype("ordinality-blame-hover")
    vim.api.nvim_win_close(w, true)

    vim.cmd("OrdBlame")
    assert_eq(ord.blame.is_enabled(async_buf), false, ":OrdBlame toggled off")

    -- :OrdPick (cancel selection)
    local pick_opened = false
    vim.ui.select = function(_, _, on_choice)
      pick_opened = true
      on_choice(nil)
    end
    vim.cmd("OrdPick")
    assert_ok(vim.wait(5000, function() return pick_opened end, 10), ":OrdPick opened picker async")
    vim.ui.select = orig_select

    -- :OrdSave and :OrdDescribe
    vim.fn.writefile({ "async line 1", "async line 2", "async line 3" }, async_file)
    vim.cmd("OrdSave async-cmd-save")
    assert_ok(vim.wait(5000, function()
      local entry = ord.current_change(async_buf)
      return entry ~= nil and entry.dirty == false
    end, 20), ":OrdSave completed async")
    vim.cmd("OrdDescribe async-cmd-described")
    vim.wait(300, function() return false end, 20)

    -- :OrdSwitch (argument-less picker cancel)
    local sw_pick_opened = false
    vim.ui.select = function(_, _, on_choice)
      sw_pick_opened = true
      on_choice(nil)
    end
    vim.cmd("OrdSwitch")
    assert_ok(vim.wait(5000, function() return sw_pick_opened end, 10), ":OrdSwitch opened branch picker async")
    vim.ui.select = orig_select

    -- :OrdUndo (interactive preview cancel)
    local undo_pick_opened = false
    vim.ui.select = function(items, _, on_choice)
      undo_pick_opened = true
      on_choice(items[2]) -- Cancel
    end
    vim.cmd("OrdUndo")
    assert_ok(vim.wait(5000, function() return undo_pick_opened end, 10), ":OrdUndo opened preview async")
    vim.ui.select = orig_select
  end)
  assert_eq(wait_count, 0, "interactive user commands must never call vim.system(...):wait()")
  assert_ok(async_count >= 9, "interactive user commands spawned async vim.system calls")

  -- 15. Stale-result generation guard on async UI and hover cards.
  local stale_status_err = nil
  local fresh_status_win = nil
  ord.ui.open_status_async({ repo_root = test_repo, env = test_env }, function(_, _, e)
    stale_status_err = e
  end)
  ord.ui.open_status_async({ repo_root = test_repo, env = test_env }, function(_, winid, e)
    assert_eq(e, nil, "fresh open_status_async error")
    fresh_status_win = winid
  end)
  assert_ok(vim.wait(5000, function() return stale_status_err ~= nil and fresh_status_win ~= nil end, 10), "stale/fresh open_status_async settled")
  assert_eq(stale_status_err, "stale", "superseded open_status_async dropped as stale")
  if vim.api.nvim_win_is_valid(fresh_status_win) then
    vim.api.nvim_win_close(fresh_status_win, true)
  end

  local stale_hover_err = nil
  local fresh_hover_win = nil
  ord.blame.hover_async(async_buf, { repo_root = test_repo, env = test_env, line = 1 }, function(_, _, e)
    stale_hover_err = e
  end)
  ord.blame.hover_async(async_buf, { repo_root = test_repo, env = test_env, line = 1 }, function(_, winid, e)
    assert_eq(e, nil, "fresh hover_async error")
    fresh_hover_win = winid
  end)
  assert_ok(vim.wait(5000, function() return stale_hover_err ~= nil and fresh_hover_win ~= nil end, 10), "stale/fresh hover_async settled")
  assert_eq(stale_hover_err, "stale", "superseded hover_async dropped as stale")
  if vim.api.nvim_win_is_valid(fresh_hover_win) then
    vim.api.nvim_win_close(fresh_hover_win, true)
  end

  -- 16. BufEnter filtering (help, terminal, quickfix, floating scratch, unnamed) & debounced repo cache.
  -- Drain any pending debounce timer scheduled when closing the hover window in test 15.
  vim.wait(150, function() return false end, 20)
  ord.config.values.status_debounce_ms = 60
  local nonfile_wait, nonfile_async, nonfile_cmds = with_no_wait_guard(function()
    -- Help buffer
    local help_buf = vim.api.nvim_create_buf(false, true)
    vim.bo[help_buf].buftype = "help"
    vim.api.nvim_set_current_buf(help_buf)

    -- Terminal buffer
    vim.cmd("enew")
    vim.fn.termopen({ "true" })
    local term_buf = vim.api.nvim_get_current_buf()
    assert_eq(vim.bo[term_buf].buftype, "terminal", "entered terminal buffer")
    vim.api.nvim_exec_autocmds("BufEnter", { buffer = term_buf })

    -- Quickfix buffer
    vim.cmd("copen")
    local qf_win = vim.api.nvim_get_current_win()
    assert_eq(vim.bo[vim.api.nvim_get_current_buf()].buftype, "quickfix", "entered quickfix buffer")
    vim.api.nvim_win_close(qf_win, true)

    -- Floating scratch buffer
    local scratch_buf = vim.api.nvim_create_buf(false, true)
    vim.bo[scratch_buf].buftype = "nofile"
    local scratch_win = vim.api.nvim_open_win(scratch_buf, true, {
      relative = "editor",
      width = 20,
      height = 5,
      row = 1,
      col = 1,
      style = "minimal",
    })
    vim.api.nvim_win_close(scratch_win, true)

    -- Unnamed empty buffer (must not fall back to getcwd())
    vim.cmd("enew")
    assert_eq(vim.api.nvim_buf_get_name(0), "", "entered unnamed buffer")

    vim.wait(150, function() return false end, 20)
  end)
  assert_eq(nonfile_wait, 0, "non-file BufEnter never called :wait()")
  assert_eq(nonfile_async, 0, "non-file BufEnter spawned zero ord subprocesses, got: " .. vim.inspect(nonfile_cmds))

  -- Debounced BufEnter across multiple file buffers in the same repository.
  local cache_f1 = test_repo .. "/cache_1.txt"
  local cache_f2 = test_repo .. "/cache_2.txt"
  local cache_f3 = test_repo .. "/cache_3.txt"
  vim.fn.writefile({ "c1" }, cache_f1)
  vim.fn.writefile({ "c2" }, cache_f2)
  vim.fn.writefile({ "c3" }, cache_f3)

  ord.config.values.status_debounce_ms = 80
  local b1 = vim.fn.bufadd(cache_f1)
  local b2 = vim.fn.bufadd(cache_f2)
  local b3 = vim.fn.bufadd(cache_f3)
  vim.fn.bufload(b1)
  vim.fn.bufload(b2)
  vim.fn.bufload(b3)

  local debounce_wait, debounce_async = with_no_wait_guard(function(get_counts)
    vim.api.nvim_set_current_buf(b1)
    vim.api.nvim_set_current_buf(b2)
    vim.api.nvim_set_current_buf(b3)
    assert_ok(vim.wait(5000, function()
      local _, ac = get_counts()
      return ac >= 2 and ord.current_change(b3) ~= nil
    end, 20), "debounced BufEnter refresh completed")
    vim.wait(150, function() return false end, 20)
  end)
  assert_eq(debounce_wait, 0, "debounced BufEnter never called :wait()")
  assert_eq(debounce_async, 2, "rapid BufEnter in same repo coalesced into 1 refresh cycle (status + branch list)")
  assert_ok(ord.current_change(b1) ~= nil and ord.current_change(b2) ~= nil and ord.current_change(b3) ~= nil, "all buffers in repo share cached status")

  -- In-flight request deduplication for the same repo root.
  local dedup_cb1, dedup_cb2 = false, false
  local dedup_wait, dedup_async = with_no_wait_guard(function()
    ord.refresh_status_async(b1, { repo_root = test_repo, env = test_env }, function(entry)
      assert_ok(entry ~= nil, "dedup cb1 received entry")
      dedup_cb1 = true
    end)
    ord.refresh_status_async(b2, { repo_root = test_repo, env = test_env }, function(entry)
      assert_ok(entry ~= nil, "dedup cb2 received entry")
      dedup_cb2 = true
    end)
    assert_ok(vim.wait(5000, function() return dedup_cb1 and dedup_cb2 end, 10), "deduped refresh callbacks settled")
  end)
  assert_eq(dedup_wait, 0, "deduped refresh never called :wait()")
  assert_eq(dedup_async, 2, "concurrent refresh_status_async deduplicated to 1 refresh cycle")

  -- 17. Post-mutation sync (:OrdSwitch, :OrdUndo, :OrdOps undo):
  --     reloads unmodified buffers, preserves modified buffers, refreshes inline blame & status cache.
  local sync_unmod = test_repo .. "/sync_unmod.txt"
  local sync_mod = test_repo .. "/sync_mod.txt"
  vim.fn.writefile({ "main-only-line" }, sync_unmod)
  vim.fn.writefile({ "main-mod-disk" }, sync_mod)
  local _, sync_save1_err = ord.save("sync base on main", { repo_root = test_repo, env = test_env })
  assert_eq(sync_save1_err, nil, "sync base save error")

  local _, sync_br_err = ord.switch("sync-branch", { create = true }, { repo_root = test_repo, env = test_env })
  assert_eq(sync_br_err, nil, "create sync-branch error")
  vim.fn.writefile({ "branch-line-1", "branch-line-2" }, sync_unmod)
  vim.fn.writefile({ "branch-mod-disk" }, sync_mod)
  local _, sync_save2_err = ord.save("sync update on branch", { repo_root = test_repo, env = test_env })
  assert_eq(sync_save2_err, nil, "sync branch save error")

  vim.cmd("edit " .. vim.fn.fnameescape(sync_mod))
  local mod_buf = vim.api.nvim_get_current_buf()
  vim.api.nvim_buf_set_lines(mod_buf, 0, -1, false, { "unsaved local edit" })
  assert_eq(vim.bo[mod_buf].modified, true, "mod_buf marked modified")

  vim.cmd("edit " .. vim.fn.fnameescape(sync_unmod))
  local unmod_buf = vim.api.nvim_get_current_buf()
  assert_eq(vim.bo[unmod_buf].modified, false, "unmod_buf is unmodified")
  local sync_bl_ok, sync_bl_err = ord.toggle_blame(unmod_buf, { repo_root = test_repo, env = test_env })
  assert_eq(sync_bl_err, nil, "enable blame on unmod_buf error")
  assert_eq(sync_bl_ok, true, "blame enabled on unmod_buf")
  assert_eq(#vim.api.nvim_buf_get_extmarks(unmod_buf, ord.blame.namespace, 0, -1, {}), 2, "2 blame extmarks on sync-branch")

  -- 17a. :OrdSwitch main reloads unmod_buf, preserves mod_buf, refreshes blame & repo status cache.
  local sw_sync_wait = with_no_wait_guard(function()
    vim.cmd("OrdSwitch main")
    assert_ok(vim.wait(5000, function()
      local lines = vim.api.nvim_buf_get_lines(unmod_buf, 0, -1, false)
      local marks_now = vim.api.nvim_buf_get_extmarks(unmod_buf, ord.blame.namespace, 0, -1, {})
      local entry = ord.current_change(unmod_buf)
      return #lines == 1 and lines[1] == "main-only-line" and #marks_now == 1 and entry ~= nil and entry.branch == "main"
    end, 20), ":OrdSwitch synced unmodified buffer, blame extmarks, and repo status cache")
  end)
  assert_eq(sw_sync_wait, 0, ":OrdSwitch never called :wait()")
  assert_eq(vim.bo[mod_buf].modified, true, ":OrdSwitch preserved modified flag on mod_buf")
  assert_eq(vim.api.nvim_buf_get_lines(mod_buf, 0, -1, false)[1], "unsaved local edit", ":OrdSwitch preserved unsaved edits")

  -- 17b. :OrdUndo (confirm) reloads unmod_buf back to sync-branch, preserves mod_buf, refreshes blame.
  local undo_sync_wait = with_no_wait_guard(function()
    vim.ui.select = function(items, _, on_choice)
      on_choice(items[1]) -- Confirm
    end
    vim.cmd("OrdUndo")
    assert_ok(vim.wait(5000, function()
      local lines = vim.api.nvim_buf_get_lines(unmod_buf, 0, -1, false)
      local marks_now = vim.api.nvim_buf_get_extmarks(unmod_buf, ord.blame.namespace, 0, -1, {})
      local entry = ord.current_change(unmod_buf)
      return #lines == 2 and lines[1] == "branch-line-1" and #marks_now == 2 and entry ~= nil and entry.branch == "sync-branch"
    end, 20), ":OrdUndo synced unmodified buffer, blame extmarks, and repo status cache")
    vim.ui.select = orig_select
  end)
  assert_eq(undo_sync_wait, 0, ":OrdUndo never called :wait()")
  assert_eq(vim.bo[mod_buf].modified, true, ":OrdUndo preserved modified flag on mod_buf")
  assert_eq(vim.api.nvim_buf_get_lines(mod_buf, 0, -1, false)[1], "unsaved local edit", ":OrdUndo preserved unsaved edits")

  -- 17c. :OrdOps <CR> undo of a switch op reloads unmod_buf and refreshes blame extmarks.
  local _, prep_sw_err = ord.switch("main", nil, { repo_root = test_repo, env = test_env })
  assert_eq(prep_sw_err, nil, "prep switch to main before :OrdOps undo")
  assert_ok(vim.wait(5000, function()
    local lines = vim.api.nvim_buf_get_lines(unmod_buf, 0, -1, false)
    local marks_now = vim.api.nvim_buf_get_extmarks(unmod_buf, ord.blame.namespace, 0, -1, {})
    return #lines == 1 and lines[1] == "main-only-line" and #marks_now == 1
  end, 20), "prep switch to main synced unmod_buf before :OrdOps test")

  local ops_sync_wait = with_no_wait_guard(function()
    vim.cmd("OrdOps")
    assert_ok(vim.wait(5000, function() return find_win_by_filetype("ordinality-ops") ~= nil end, 10), ":OrdOps opened async for undo sync")
    local owin, obuf = find_win_by_filetype("ordinality-ops")
    -- Find the top non-undone switch operation row in the ops browser.
    local obuf_lines = vim.api.nvim_buf_get_lines(obuf, 0, -1, false)
    local switch_row = 3
    for idx, line in ipairs(obuf_lines) do
      if idx >= 3 and line:find("switch", 1, true) and not line:find("[undone]", 1, true) then
        switch_row = idx
        break
      end
    end
    vim.api.nvim_win_set_cursor(owin, { switch_row, 0 })
    local omaps = vim.api.nvim_buf_get_keymap(obuf, "n")
    local ou = nil
    for _, km in ipairs(omaps) do
      if km.lhs == "u" then
        ou = km.callback
        break
      end
    end
    assert_ok(type(ou) == "function", ":OrdOps registered u handler")
    vim.ui.select = function(items, _, on_choice)
      on_choice(items[1]) -- Confirm undo of the switch op
    end
    ou()
    local synced_ops = vim.wait(5000, function()
      local lines = vim.api.nvim_buf_get_lines(unmod_buf, 0, -1, false)
      local marks_now = vim.api.nvim_buf_get_extmarks(unmod_buf, ord.blame.namespace, 0, -1, {})
      local entry = ord.current_change(unmod_buf)
      return #lines == 2 and lines[1] == "branch-line-1" and #marks_now == 2 and entry ~= nil and entry.branch == "sync-branch"
    end, 20)
    assert_ok(
      synced_ops,
      string.format(
        ":OrdOps undo synced unmodified buffer, blame extmarks, and repo status cache (lines=%s, marks=%d, entry=%s, disk=%s)",
        vim.inspect(vim.api.nvim_buf_get_lines(unmod_buf, 0, -1, false)),
        #vim.api.nvim_buf_get_extmarks(unmod_buf, ord.blame.namespace, 0, -1, {}),
        vim.inspect(ord.current_change(unmod_buf)),
        vim.inspect(vim.fn.readfile(sync_unmod))
      )
    )
    assert_ok(vim.api.nvim_win_is_valid(owin), ":OrdOps window stays open and refreshes in place after undo")
    vim.api.nvim_win_close(owin, true)
    vim.ui.select = orig_select
  end)
  assert_eq(ops_sync_wait, 0, ":OrdOps undo never called :wait()")
  assert_eq(vim.bo[mod_buf].modified, true, ":OrdOps undo preserved modified flag on mod_buf")
  assert_eq(vim.api.nvim_buf_get_lines(mod_buf, 0, -1, false)[1], "unsaved local edit", ":OrdOps undo preserved unsaved edits")

  restore_env()

  -- 18. Linkable default Ordinality* highlight groups (and user override preservation).
  for _, group in ipairs({
    "OrdinalityHeader",
    "OrdinalityWorkingCopy",
    "OrdinalityConflict",
    "OrdinalityAdded",
    "OrdinalityModified",
    "OrdinalityDeleted",
    "OrdinalityRef",
    "OrdinalityTag",
    "OrdinalityFooter",
  }) do
    local hl = vim.api.nvim_get_hl(0, { name = group, link = true })
    assert_ok(hl and hl.link ~= nil, "expected default link for highlight group " .. group)
  end
  vim.api.nvim_set_hl(0, "OrdinalityHeader", { bold = true, fg = 0x112233 })
  ord.highlights.setup()
  local overridden = vim.api.nvim_get_hl(0, { name = "OrdinalityHeader", link = true })
  assert_eq(overridden.fg, 0x112233, "default=true must preserve user highlight override")

  -- 19. Side-by-side diff filetype detection (known, nil, single-sided) and `q` tab close.
  local lua_file = test_repo .. "/sample.lua"
  vim.fn.writefile({ "local x = 1", "return x" }, lua_file)
  local _, lua_save1_err = ord.save("add sample.lua", { repo_root = test_repo, env = test_env })
  assert_eq(lua_save1_err, nil, "save sample.lua error")

  vim.fn.writefile({ "local x = 2", "return x" }, lua_file)
  local tabs_before = #vim.api.nvim_list_tabpages()
  local left_buf, right_buf = ord.ui.open_file_diff(test_repo, "sample.lua", "@-", nil, { env = test_env })
  assert_eq(#vim.api.nvim_list_tabpages(), tabs_before + 1, "diff opened in a new tabpage")
  assert_eq(vim.bo[left_buf].filetype, "lua", "diff left buffer filetype detected as lua")
  assert_eq(vim.bo[right_buf].filetype, "lua", "diff right buffer filetype detected as lua")

  -- Closing from right_buf via `q` closes the diff tab and wipes both scratch buffers.
  trigger_buf_keymap(right_buf, "q")
  assert_eq(#vim.api.nvim_list_tabpages(), tabs_before, "diff tab closed on q from right buffer")
  assert_eq(vim.api.nvim_buf_is_valid(left_buf), false, "left diff buffer wiped on q")
  assert_eq(vim.api.nvim_buf_is_valid(right_buf), false, "right diff buffer wiped on q")

  -- Diff with unknown extension (vim.filetype.match -> nil) and single-sided (from_rev = nil) stays safe and closes from left_buf.
  local unknown_file = test_repo .. "/blob.zzzzunknown"
  vim.fn.writefile({ "opaque content" }, unknown_file)
  local u_left, u_right = ord.ui.open_file_diff(test_repo, "blob.zzzzunknown", nil, nil, { env = test_env })
  assert_ok(vim.api.nvim_buf_is_valid(u_left) and vim.api.nvim_buf_is_valid(u_right), "unknown-ext diff buffers valid")
  trigger_buf_keymap(u_left, "q")
  assert_eq(#vim.api.nvim_list_tabpages(), tabs_before, "diff tab closed on q from left buffer")
  assert_eq(vim.api.nvim_buf_is_valid(u_left), false, "unknown-ext left buffer wiped")
  assert_eq(vim.api.nvim_buf_is_valid(u_right), false, "unknown-ext right buffer wiped")

  -- 20. :OrdStatus highlights + interactive keymaps (y, ?, r, o, w, d, u).
  vim.cmd("enew")
  local orig_edit_win = vim.api.nvim_get_current_win()
  local s_buf, s_win, s_err = ord.status({ repo_root = test_repo, env = test_env })
  assert_eq(s_err, nil, "status open error")
  assert_has_ordinality_extmarks(s_buf, ord.ui.namespace, "OrdStatus")

  -- `?` toggles compact keymap legend on and off.
  trigger_buf_keymap(s_buf, "?")
  assert_ok(find_line_matching(s_buf, "Keymap Legend") ~= nil, "? toggles keymap legend on")
  trigger_buf_keymap(s_buf, "?")
  assert_eq(find_line_matching(s_buf, "Keymap Legend"), nil, "? toggles keymap legend off")

  -- `y` yanks file path on a file line and working-copy ID on header line.
  local sample_row = find_line_matching(s_buf, "sample.lua")
  assert_ok(sample_row ~= nil, "status lists sample.lua")
  vim.api.nvim_win_set_cursor(s_win, { sample_row, 0 })
  trigger_buf_keymap(s_buf, "y")
  assert_eq(vim.fn.getreg('"'), "sample.lua", "y in status yanks selected file path")

  vim.api.nvim_win_set_cursor(s_win, { 1, 0 })
  trigger_buf_keymap(s_buf, "y")
  assert_ok(#vim.fn.getreg('"') > 0, "y on status header yanks working-copy change ID")

  -- `r` refreshes status asynchronously in place.
  local extra_file = test_repo .. "/fresh_refresh.lua"
  vim.fn.writefile({ "return true" }, extra_file)
  trigger_buf_keymap(s_buf, "r")
  local refreshed = vim.wait(5000, function()
    return find_line_matching(s_buf, "fresh_refresh.lua") ~= nil
  end, 25)
  assert_ok(refreshed, "r in status refreshed buffer asynchronously in place")

  -- `o` opens target file in previous editing window.
  local fresh_row = find_line_matching(s_buf, "fresh_refresh.lua")
  assert_ok(fresh_row ~= nil, "fresh_refresh.lua present after refresh")
  vim.api.nvim_win_set_cursor(s_win, { fresh_row, 0 })
  trigger_buf_keymap(s_buf, "o")
  assert_eq(vim.api.nvim_get_current_win(), orig_edit_win, "o returned focus to previous editing window")
  assert_eq(vim.fs.normalize(vim.api.nvim_buf_get_name(0)), vim.fs.normalize(extra_file), "o opened target file")

  -- Re-open status to test `w` (save), `d` (describe), and `u` (undo) with in-place refresh.
  local s2_buf, s2_win, s2_err = ord.status({ repo_root = test_repo, env = test_env })
  assert_eq(s2_err, nil, "status reopen error")
  with_input_stub("save via status keymap", function()
    trigger_buf_keymap(s2_buf, "w")
  end)
  local saved_clean = vim.wait(5000, function()
    return find_line_matching(s2_buf, "(working copy clean)") ~= nil
  end, 25)
  assert_ok(saved_clean, "w in status saved working copy and refreshed to clean")

  with_input_stub("describe via status keymap", function()
    trigger_buf_keymap(s2_buf, "d")
  end)
  local described = vim.wait(5000, function()
    local log_res = ord.cli.log({ revision = "@", all = false, limit = 1 }, { repo_root = test_repo, env = test_env })
    return log_res and log_res.revisions and log_res.revisions[1]
      and log_res.revisions[1].description == "describe via status keymap"
  end, 25)
  assert_ok(described, "d in status updated working copy description")

  do
    local status_undo_prompt = nil
    vim.ui.select = function(items, select_opts, on_choice)
      status_undo_prompt = select_opts and select_opts.prompt or ""
      on_choice(items[1]) -- Confirm
    end
    trigger_buf_keymap(s2_buf, "u")
    local undone = vim.wait(5000, function()
      local log_res = ord.cli.log({ revision = "@", all = false, limit = 1 }, { repo_root = test_repo, env = test_env })
      return log_res and log_res.revisions and log_res.revisions[1]
        and log_res.revisions[1].description ~= "describe via status keymap"
    end, 25)
    vim.ui.select = orig_select
    assert_ok(status_undo_prompt and status_undo_prompt:find("Ordinality Undo Preview", 1, true) ~= nil, "u in status showed dry-run preview before mutating")
    assert_ok(undone, "u in status undid last operation after confirmation")
  end
  vim.api.nvim_win_close(s2_win, true)

  -- 21. :OrdHistory highlights + y/r keymaps.
  local h_buf, h_win, h_err = ord.file_history(lua_file, { repo_root = test_repo, env = test_env })
  assert_eq(h_err, nil, "file_history lua_file error")
  assert_has_ordinality_extmarks(h_buf, ord.ui.namespace, "OrdHistory")
  local h_row = find_line_matching(h_buf, "add sample.lua")
  assert_ok(h_row ~= nil, "file_history lists add sample.lua commit")
  vim.api.nvim_win_set_cursor(h_win, { h_row, 0 })
  trigger_buf_keymap(h_buf, "y")
  assert_ok(#vim.fn.getreg('"') >= 8, "y in file_history yanks change ID")
  trigger_buf_keymap(h_buf, "r")
  vim.wait(200, function() return false end)
  assert_ok(find_line_matching(h_buf, "add sample.lua") ~= nil, "r in file_history preserves content after async refresh")
  vim.api.nvim_win_close(h_win, true)

  -- 22. :OrdLog highlights + `<CR>` Revision Details -> `<CR>` syntax diff drill-down + d/s/y keymaps.
  local l_buf, l_win, l_err = ord.log({ repo_root = test_repo, env = test_env })
  assert_eq(l_err, nil, "log reopen error")
  assert_has_ordinality_extmarks(l_buf, ord.ui.namespace, "OrdLog")

  local lua_commit_row = find_line_matching(l_buf, "add sample.lua")
  assert_ok(lua_commit_row ~= nil, "log lists add sample.lua revision")
  vim.api.nvim_win_set_cursor(l_win, { lua_commit_row, 0 })

  -- `y` yanks change ID from log.
  trigger_buf_keymap(l_buf, "y")
  local yanked_chg = vim.fn.getreg('"')
  assert_ok(#yanked_chg >= 8, "y in log yanks change ID")

  -- `<CR>` opens Revision Details popup with highlights and line-to-file mapping.
  trigger_buf_keymap(l_buf, "<CR>")
  local detail_win = vim.api.nvim_get_current_win()
  local detail_buf = vim.api.nvim_win_get_buf(detail_win)
  assert_ok(detail_win ~= l_win, "<CR> in log opened Revision Details window")
  assert_eq(vim.bo[detail_buf].filetype, "ordinality-show", "Revision Details filetype")
  assert_has_ordinality_extmarks(detail_buf, ord.ui.namespace, "Revision Details")

  local detail_file_row = find_line_matching(detail_buf, "  A sample.lua")
  assert_ok(detail_file_row ~= nil, "Revision Details lists added sample.lua with A tag")
  vim.api.nvim_win_set_cursor(detail_win, { detail_file_row, 0 })

  -- `<CR>` on file line in Revision Details opens syntax-highlighted side-by-side diff tab.
  local tabs_before_drill = #vim.api.nvim_list_tabpages()
  trigger_buf_keymap(detail_buf, "<CR>")
  assert_eq(#vim.api.nvim_list_tabpages(), tabs_before_drill + 1, "<CR> in Revision Details opened diff tab")
  local drill_wins = vim.api.nvim_tabpage_list_wins(0)
  assert_eq(#drill_wins, 2, "side-by-side diff has 2 windows")
  local drill_buf_1 = vim.api.nvim_win_get_buf(drill_wins[1])
  local drill_buf_2 = vim.api.nvim_win_get_buf(drill_wins[2])
  assert_eq(vim.bo[drill_buf_1].filetype, "lua", "drill-down diff buffer 1 has lua filetype")
  assert_eq(vim.bo[drill_buf_2].filetype, "lua", "drill-down diff buffer 2 has lua filetype")
  trigger_buf_keymap(drill_buf_2, "q")
  assert_eq(#vim.api.nvim_list_tabpages(), tabs_before_drill, "q closed drill-down diff tab")
  assert_eq(vim.api.nvim_buf_is_valid(drill_buf_1), false, "drill-down diff buffer 1 wiped")
  assert_eq(vim.api.nvim_buf_is_valid(drill_buf_2), false, "drill-down diff buffer 2 wiped")

  -- Close Revision Details and test `d` (describe) and `s` (switch) in :OrdLog.
  if vim.api.nvim_win_is_valid(detail_win) then
    vim.api.nvim_win_close(detail_win, true)
  end
  vim.api.nvim_set_current_win(l_win)
  vim.api.nvim_win_set_cursor(l_win, { lua_commit_row, 0 })
  with_input_stub("add sample.lua (edited)", function()
    trigger_buf_keymap(l_buf, "d")
  end)
  local log_described = vim.wait(5000, function()
    return find_line_matching(l_buf, "add sample.lua (edited)") ~= nil
  end, 25)
  assert_ok(log_described, "d in log updated description and refreshed log in place")

  -- `s` switches to selected revision (detached) and refreshes log in place.
  local before_wc = ord.cli.status({ repo_root = test_repo, env = test_env })
  local switch_row = find_line_matching(l_buf, "add sample.lua (edited)")
  assert_ok(switch_row ~= nil, "edited revision visible in log")
  vim.api.nvim_win_set_cursor(l_win, { switch_row, 0 })
  trigger_buf_keymap(l_buf, "s")
  local switched = vim.wait(5000, function()
    local after_wc = ord.cli.status({ repo_root = test_repo, env = test_env })
    return after_wc and before_wc and after_wc.working_copy ~= before_wc.working_copy
  end, 25)
  assert_ok(switched, "s in log switched working copy and refreshed log")
  vim.api.nvim_win_close(l_win, true)

  -- 23. Async loading (`async = true`) and safe cancellation when window closes early.
  local a_buf, a_win, a_err = ord.status({ repo_root = test_repo, env = test_env, async = true })
  assert_eq(a_err, nil, "async status open error")
  assert_ok(a_buf and a_win, "async status opened immediately")
  vim.api.nvim_win_close(a_win, true)
  vim.wait(300, function() return false end)
  assert_eq(vim.api.nvim_buf_is_valid(a_buf), false, "closed async status buffer wiped cleanly")
  run_inspection_hardening_tests(ord)
  run_mutation_sync_and_ops_tests(ord)
  run_evolog_provenance_and_hover_tests(ord)

  io.stdout:write("OK: all editors/neovim headless tests passed\n")
end

run_inspection_hardening_tests = function(ord)
  -- Helper to capture vim.notify calls.
  local function with_captured_notify(fn)
    local notices = {}
    local orig_notify = vim.notify
    vim.notify = function(msg, level)
      table.insert(notices, { msg = msg, level = level })
    end
    local call_ok, call_err = pcall(fn, notices)
    vim.notify = orig_notify
    if not call_ok then
      error(call_err)
    end
    return notices
  end

  -- 19. Multi-line commit description in :OrdLog and embedded newlines in open_scratch_window.
  local scratch_buf, scratch_win = ord.ui.open_scratch_window("Scratch Test", { "line one\nline two", "line three" })
  assert_ok(scratch_buf and scratch_win, "open_scratch_window handled embedded newlines")
  local scratch_lines = vim.api.nvim_buf_get_lines(scratch_buf, 0, -1, false)
  assert_eq(#scratch_lines, 3, "open_scratch_window split embedded newline into 3 lines")
  assert_eq(scratch_lines[1], "line one", "scratch line 1")
  assert_eq(scratch_lines[2], "line two", "scratch line 2")
  assert_eq(scratch_lines[3], "line three", "scratch line 3")
  vim.api.nvim_win_close(scratch_win, true)

  local ml_file = test_repo .. "/multiline.txt"
  vim.fn.writefile({ "ml content" }, ml_file)
  local _, ml_save_err = ord.save(
    "multiline subject\n\nbody line two\nbody line three",
    { repo_root = test_repo, env = test_env }
  )
  assert_eq(ml_save_err, nil, "multiline save error")

  local ml_log_buf, ml_log_win, ml_log_err = ord.log({ repo_root = test_repo, env = test_env })
  assert_eq(ml_log_err, nil, "multiline log error")
  local ml_row = find_line_matching(ml_log_buf, "multiline subject")
  assert_ok(ml_row ~= nil, "found multiline commit row in :OrdLog")
  vim.api.nvim_win_set_cursor(ml_log_win, { ml_row, 0 })
  local ml_notices = with_captured_notify(function()
    trigger_buf_keymap(ml_log_buf, "<CR>")
  end)
  assert_eq(#ml_notices, 0, ":OrdLog <CR> on multiline commit produced no errors")
  local ml_detail_buf = vim.api.nvim_get_current_buf()
  local ml_detail_win = vim.api.nvim_get_current_win()
  assert_eq(vim.bo[ml_detail_buf].filetype, "ordinality-show", "Revision Details window opened")
  local ml_detail_text = table.concat(vim.api.nvim_buf_get_lines(ml_detail_buf, 0, -1, false), "\n")
  assert_ok(ml_detail_text:find("multiline subject", 1, true) ~= nil, "detail contains subject")
  assert_ok(ml_detail_text:find("body line two", 1, true) ~= nil, "detail contains body line two")
  assert_ok(ml_detail_text:find("body line three", 1, true) ~= nil, "detail contains body line three")
  vim.api.nvim_win_close(ml_detail_win, true)
  vim.api.nvim_win_close(ml_log_win, true)

  -- 20. Rename-aware :OrdHistory diffs (added, pre-rename modified, and rename commits).
  local hist_old = test_repo .. "/hist_old.txt"
  local hist_new = test_repo .. "/hist_new.txt"
  vim.fn.writefile({ "v1 line 1", "v1 line 2" }, hist_old)
  local _, h1_err = ord.save("hist add old", { repo_root = test_repo, env = test_env })
  assert_eq(h1_err, nil, "hist add save error")

  vim.fn.writefile({ "v1 line 1", "v2 line 2" }, hist_old)
  local _, h2_err = ord.save("hist edit old", { repo_root = test_repo, env = test_env })
  assert_eq(h2_err, nil, "hist edit save error")

  vim.fn.rename(hist_old, hist_new)
  vim.fn.writefile({ "v1 line 1", "v2 line 2", "v3 renamed line" }, hist_new)
  local _, h3_err = ord.save("hist rename old to new", { repo_root = test_repo, env = test_env })
  assert_eq(h3_err, nil, "hist rename save error")

  local rh_buf, rh_win, rh_err = ord.file_history(hist_new, { repo_root = test_repo, env = test_env })
  assert_eq(rh_err, nil, "rename file_history error")

  -- 20a. Rename commit: left has hist_old v2, right has hist_new v3.
  local rename_row = find_line_matching(rh_buf, "hist rename old to new")
  assert_ok(rename_row ~= nil, "found rename commit row in :OrdHistory")
  vim.api.nvim_win_set_cursor(rh_win, { rename_row, 0 })
  local rename_notices = with_captured_notify(function()
    trigger_buf_keymap(rh_buf, "<CR>")
  end)
  assert_eq(#rename_notices, 0, "rename commit diff produced no error notifications")
  local diff_wins = vim.api.nvim_tabpage_list_wins(0)
  assert_eq(#diff_wins, 2, "rename commit opened 2 diff windows")
  local left_content = table.concat(vim.api.nvim_buf_get_lines(vim.api.nvim_win_get_buf(diff_wins[1]), 0, -1, false), "\n")
  local right_content = table.concat(vim.api.nvim_buf_get_lines(vim.api.nvim_win_get_buf(diff_wins[2]), 0, -1, false), "\n")
  assert_ok(left_content:find("v2 line 2", 1, true) ~= nil, "rename diff left has pre-rename v2 content")
  assert_ok(right_content:find("v3 renamed line", 1, true) ~= nil, "rename diff right has post-rename v3 content")
  vim.cmd("tabclose")

  -- 20b. Pre-rename modified commit: left has hist_old v1, right has hist_old v2.
  local edit_row = find_line_matching(rh_buf, "hist edit old")
  assert_ok(edit_row ~= nil, "found pre-rename edit commit row in :OrdHistory")
  vim.api.nvim_set_current_win(rh_win)
  vim.api.nvim_win_set_cursor(rh_win, { edit_row, 0 })
  local edit_notices = with_captured_notify(function()
    trigger_buf_keymap(rh_buf, "<CR>")
  end)
  assert_eq(#edit_notices, 0, "pre-rename edit diff produced no error notifications")
  local edit_wins = vim.api.nvim_tabpage_list_wins(0)
  assert_eq(#edit_wins, 2, "pre-rename edit opened 2 diff windows")
  local edit_left = table.concat(vim.api.nvim_buf_get_lines(vim.api.nvim_win_get_buf(edit_wins[1]), 0, -1, false), "\n")
  local edit_right = table.concat(vim.api.nvim_buf_get_lines(vim.api.nvim_win_get_buf(edit_wins[2]), 0, -1, false), "\n")
  assert_ok(edit_left:find("v1 line 2", 1, true) ~= nil, "pre-rename edit diff left has v1 content")
  assert_ok(edit_right:find("v2 line 2", 1, true) ~= nil, "pre-rename edit diff right has v2 content")
  vim.cmd("tabclose")

  -- 20c. Pre-rename added commit: left is empty, right has hist_old v1, zero errors.
  local add_row = find_line_matching(rh_buf, "hist add old")
  assert_ok(add_row ~= nil, "found pre-rename add commit row in :OrdHistory")
  vim.api.nvim_set_current_win(rh_win)
  vim.api.nvim_win_set_cursor(rh_win, { add_row, 0 })
  local add_notices = with_captured_notify(function()
    trigger_buf_keymap(rh_buf, "<CR>")
  end)
  assert_eq(#add_notices, 0, "pre-rename add diff produced no error notifications")
  local add_wins = vim.api.nvim_tabpage_list_wins(0)
  assert_eq(#add_wins, 2, "pre-rename add opened 2 diff windows")
  local add_left = vim.api.nvim_buf_get_lines(vim.api.nvim_win_get_buf(add_wins[1]), 0, -1, false)
  local add_right = table.concat(vim.api.nvim_buf_get_lines(vim.api.nvim_win_get_buf(add_wins[2]), 0, -1, false), "\n")
  assert_eq(table.concat(add_left, "\n"), "", "pre-rename add diff left is empty")
  assert_ok(add_right:find("v1 line 1", 1, true) ~= nil, "pre-rename add diff right has v1 content")
  vim.cmd("tabclose")
  vim.api.nvim_win_close(rh_win, true)

  -- 21. cli.file_show error handling, empty tracked file, :OrdStatus added/deleted diffs, and open_file_diff abort.
  -- 21a. Empty tracked file (exit 0, empty stdout) returns {}, nil.
  local empty_file = test_repo .. "/empty.txt"
  vim.fn.writefile({}, empty_file)
  local _, empty_save_err = ord.save("add empty file", { repo_root = test_repo, env = test_env })
  assert_eq(empty_save_err, nil, "save empty file error")
  local empty_lines, empty_show_err = ord.cli.file_show("empty.txt", "@-", { repo_root = test_repo, env = test_env })
  assert_eq(empty_show_err, nil, "empty tracked file must not return error")
  assert_ok(type(empty_lines) == "table" and #empty_lines == 0, "empty tracked file returns empty table")

  -- 21b. Missing path at valid revision returns nil, err.
  local miss_lines, miss_err = ord.cli.file_show("does_not_exist.txt", "@-", { repo_root = test_repo, env = test_env })
  assert_eq(miss_lines, nil, "missing path returns nil lines")
  assert_ok(type(miss_err) == "string" and miss_err ~= "", "missing path returns non-empty error")

  -- 21c. Invalid revision returns nil, err.
  local badrev_lines, badrev_err = ord.cli.file_show("empty.txt", "nonexistent_rev_xyz", { repo_root = test_repo, env = test_env })
  assert_eq(badrev_lines, nil, "invalid revision returns nil lines")
  assert_ok(type(badrev_err) == "string" and badrev_err ~= "", "invalid revision returns non-empty error")

  -- 21d. Missing executable returns nil, err via pcall.
  local orig_exec = ord.config.values.executable
  ord.config.values.executable = "/nonexistent/ord-does-not-exist"
  local noexec_lines, noexec_err = ord.cli.file_show("empty.txt", "@-", { repo_root = test_repo, env = test_env })
  ord.config.values.executable = orig_exec
  assert_eq(noexec_lines, nil, "missing executable returns nil lines")
  assert_ok(type(noexec_err) == "string" and noexec_err ~= "", "missing executable returns non-empty error")

  -- 21e. open_file_diff aborts tab creation and notifies on CLI error.
  local err_tabs_before = #vim.api.nvim_list_tabpages()
  local diff_err_l, diff_err_r, diff_err_msg
  local diff_err_notices = with_captured_notify(function()
    diff_err_l, diff_err_r, diff_err_msg = ord.ui.open_file_diff(
      test_repo,
      "empty.txt",
      "nonexistent_rev_xyz",
      "@-",
      { env = test_env }
    )
  end)
  assert_eq(diff_err_l, nil, "open_file_diff returns nil left_buf on error")
  assert_eq(diff_err_r, nil, "open_file_diff returns nil right_buf on error")
  assert_ok(type(diff_err_msg) == "string" and diff_err_msg ~= "", "open_file_diff returns error message")
  assert_eq(#vim.api.nvim_list_tabpages(), err_tabs_before, "open_file_diff did not open empty tab on error")
  assert_ok(#diff_err_notices >= 1 and diff_err_notices[1].level == vim.log.levels.ERROR, "open_file_diff notified at ERROR level")

  -- 21f. :OrdStatus <CR> on added and deleted files renders existing side vs empty side with zero errors.
  local status_added = test_repo .. "/status_added.txt"
  vim.fn.writefile({ "brand new added line" }, status_added)
  vim.fn.delete(ml_file)

  local st2_buf, st2_win, st2_err = ord.status({ repo_root = test_repo, env = test_env })
  assert_eq(st2_err, nil, "status for added/deleted error")

  local added_row = find_line_matching(st2_buf, "status_added.txt")
  assert_ok(added_row ~= nil, "found added file row in :OrdStatus")
  vim.api.nvim_win_set_cursor(st2_win, { added_row, 0 })
  local st_add_notices = with_captured_notify(function()
    trigger_buf_keymap(st2_buf, "<CR>")
  end)
  assert_eq(#st_add_notices, 0, ":OrdStatus <CR> on added file produced no errors")
  local st_add_wins = vim.api.nvim_tabpage_list_wins(0)
  assert_eq(#st_add_wins, 2, ":OrdStatus added file opened 2 diff windows")
  assert_eq(table.concat(vim.api.nvim_buf_get_lines(vim.api.nvim_win_get_buf(st_add_wins[1]), 0, -1, false), "\n"), "", "added file left buffer is empty")
  assert_ok(table.concat(vim.api.nvim_buf_get_lines(vim.api.nvim_win_get_buf(st_add_wins[2]), 0, -1, false), "\n"):find("brand new added line", 1, true) ~= nil, "added file right buffer has new content")
  vim.cmd("tabclose")

  local deleted_row = find_line_matching(st2_buf, "multiline.txt")
  assert_ok(deleted_row ~= nil, "found deleted file row in :OrdStatus")
  vim.api.nvim_set_current_win(st2_win)
  vim.api.nvim_win_set_cursor(st2_win, { deleted_row, 0 })
  local st_del_notices = with_captured_notify(function()
    trigger_buf_keymap(st2_buf, "<CR>")
  end)
  assert_eq(#st_del_notices, 0, ":OrdStatus <CR> on deleted file produced no errors")
  local st_del_wins = vim.api.nvim_tabpage_list_wins(0)
  assert_eq(#st_del_wins, 2, ":OrdStatus deleted file opened 2 diff windows")
  assert_ok(table.concat(vim.api.nvim_buf_get_lines(vim.api.nvim_win_get_buf(st_del_wins[1]), 0, -1, false), "\n"):find("ml content", 1, true) ~= nil, "deleted file left buffer has previous content")
  assert_eq(table.concat(vim.api.nvim_buf_get_lines(vim.api.nvim_win_get_buf(st_del_wins[2]), 0, -1, false), "\n"), "", "deleted file right buffer is empty")
  vim.cmd("tabclose")
  vim.api.nvim_win_close(st2_win, true)

  -- 22. :OrdPick error notifications outside a repository and on empty revision lists.
  local outside_dir = tmp_base .. "/outside_repo"
  vim.fn.mkdir(outside_dir, "p")
  local prev_cwd = vim.fn.getcwd()
  vim.cmd("enew!")
  vim.cmd("cd " .. vim.fn.fnameescape(outside_dir))
  local pick_out_notices = with_captured_notify(function(notices)
    vim.cmd("OrdPick")
    vim.wait(2000, function()
      return #notices >= 1
    end, 10)
  end)
  vim.cmd("cd " .. vim.fn.fnameescape(prev_cwd))
  assert_ok(
    #pick_out_notices >= 1 and pick_out_notices[1].level == vim.log.levels.ERROR,
    ":OrdPick outside .ord repo triggers vim.notify at ERROR level"
  )
  assert_ok(
    pick_out_notices[1].msg:find("Ordinality", 1, true) ~= nil,
    ":OrdPick outside .ord repo includes repository error message: " .. tostring(pick_out_notices[1].msg)
  )

  local orig_cli_log = ord.cli.log
  ord.cli.log = function()
    return { revisions = {} }, nil
  end
  local pick_empty_ok, pick_empty_err
  local pick_empty_notices = with_captured_notify(function()
    pick_empty_ok, pick_empty_err = ord.pick_revision(function() end, { repo_root = test_repo, env = test_env })
  end)
  ord.cli.log = orig_cli_log
  assert_eq(pick_empty_ok, false, "pick_revision returns false on empty revisions")
  assert_eq(pick_empty_err, "No revisions found.", "pick_revision returns No revisions found.")
  assert_ok(
    #pick_empty_notices >= 1
      and pick_empty_notices[1].level == vim.log.levels.ERROR
      and pick_empty_notices[1].msg == "No revisions found.",
    ":OrdPick / pick_revision notifies ERROR on empty revisions"
  )
end

run_mutation_sync_and_ops_tests = function(ord)
  -- 23. :OrdStatus u dry-run confirmation (cancel vs confirm) and post-mutation sync (w, d, u).
  local orig_select = vim.ui.select
  local orig_sync = ord.sync_after_mutation
  local sync_calls = 0
  ord.sync_after_mutation = function(sync_opts, cb)
    sync_calls = sync_calls + 1
    return orig_sync(sync_opts, cb)
  end

  local mut_file = test_repo .. "/mut_sync_test.txt"
  vim.fn.writefile({ "v1-content" }, mut_file)
  vim.cmd("edit " .. vim.fn.fnameescape(mut_file))
  local mut_buf = vim.api.nvim_get_current_buf()

  local user_mut_roots = {}
  local st_buf, st_win, st_err = ord.status({
    repo_root = test_repo,
    env = test_env,
    on_mutation = function(r)
      table.insert(user_mut_roots, r)
    end,
  })
  assert_eq(st_err, nil, "mutation sync status open error")

  -- 23a. `w` in :OrdStatus invokes sync_after_mutation and user on_mutation.
  local sync_before_w = sync_calls
  with_input_stub("mut sync save v1", function()
    trigger_buf_keymap(st_buf, "w")
  end)
  assert_ok(vim.wait(5000, function()
    return sync_calls > sync_before_w
      and #user_mut_roots >= 1
      and find_line_matching(st_buf, "(working copy clean)") ~= nil
  end, 25), ":OrdStatus w triggered sync_after_mutation and refreshed")
  assert_eq(user_mut_roots[#user_mut_roots], test_repo, ":OrdStatus w passed repo_root to on_mutation")

  -- 23b. `d` in :OrdStatus invokes sync_after_mutation.
  local sync_before_d = sync_calls
  with_input_stub("mut sync described v1", function()
    trigger_buf_keymap(st_buf, "d")
  end)
  assert_ok(vim.wait(5000, function()
    return sync_calls > sync_before_d
  end, 25), ":OrdStatus d triggered sync_after_mutation")

  -- 23c. `u` in :OrdStatus shows dry-run preview; cancelling does NOT mutate or sync.
  local ops_before_cancel = ord.cli.op_log({ limit = 50 }, { repo_root = test_repo, env = test_env })
  local sync_before_cancel = sync_calls
  local cancel_prompt = nil
  vim.ui.select = function(items, select_opts, on_choice)
    cancel_prompt = select_opts and select_opts.prompt or ""
    on_choice(items[2]) -- Cancel
  end
  trigger_buf_keymap(st_buf, "u")
  assert_ok(vim.wait(5000, function()
    return cancel_prompt ~= nil
  end, 20), ":OrdStatus u opened confirmation prompt")
  vim.ui.select = orig_select
  assert_ok(cancel_prompt:find("Ordinality Undo Preview", 1, true) ~= nil, ":OrdStatus u showed dry-run preview")
  vim.wait(150, function() return false end, 20)
  local ops_after_cancel = ord.cli.op_log({ limit = 50 }, { repo_root = test_repo, env = test_env })
  assert_eq(#ops_after_cancel.operations, #ops_before_cancel.operations, ":OrdStatus u cancel did not mutate repo")
  assert_eq(sync_calls, sync_before_cancel, ":OrdStatus u cancel did not call sync_after_mutation")

  -- 23d. `u` in :OrdStatus confirming mutates repo and triggers sync_after_mutation.
  local sync_before_confirm = sync_calls
  local confirm_prompt = nil
  vim.ui.select = function(items, select_opts, on_choice)
    confirm_prompt = select_opts and select_opts.prompt or ""
    on_choice(items[1]) -- Confirm
  end
  trigger_buf_keymap(st_buf, "u")
  assert_ok(vim.wait(5000, function()
    return sync_calls > sync_before_confirm
  end, 25), ":OrdStatus u confirm triggered sync_after_mutation")
  vim.ui.select = orig_select
  assert_ok(confirm_prompt and confirm_prompt:find("Ordinality Undo Preview", 1, true) ~= nil, ":OrdStatus u confirm showed preview")
  vim.api.nvim_win_close(st_win, true)

  -- 24. :OrdLog `d` and `s` invoke sync_after_mutation, reload unmodified buffers, refresh blame, preserve modified buffers.
  local mut_dirty_file = test_repo .. "/mut_dirty.txt"
  vim.fn.writefile({ "v2-line-1", "v2-line-2" }, mut_file)
  vim.fn.writefile({ "disk-dirty-base" }, mut_dirty_file)
  local _, mut_save2_err = ord.save("mut sync save v2", { repo_root = test_repo, env = test_env })
  assert_eq(mut_save2_err, nil, "mut sync save v2 error")

  vim.cmd("edit " .. vim.fn.fnameescape(mut_dirty_file))
  local mut_dirty_buf = vim.api.nvim_get_current_buf()
  vim.api.nvim_buf_set_lines(mut_dirty_buf, 0, -1, false, { "unsaved log switch edit" })
  assert_eq(vim.bo[mut_dirty_buf].modified, true, "mut_dirty_buf marked modified")

  vim.cmd("edit! " .. vim.fn.fnameescape(mut_file))
  mut_buf = vim.api.nvim_get_current_buf()
  assert_eq(vim.bo[mut_buf].modified, false, "mut_buf is unmodified")
  local bl_ok, bl_err = ord.toggle_blame(mut_buf, { repo_root = test_repo, env = test_env })
  assert_eq(bl_err, nil, "enable blame on mut_buf error")
  assert_eq(bl_ok, true, "blame enabled on mut_buf")

  local log_buf, log_win, log_err = ord.log({ repo_root = test_repo, env = test_env })
  assert_eq(log_err, nil, "mut sync log open error")

  -- 24a. `d` in :OrdLog invokes sync_after_mutation.
  local v1_row = find_line_matching(log_buf, "mut sync save v1")
  assert_ok(v1_row ~= nil, "log lists mut sync save v1")
  vim.api.nvim_win_set_cursor(log_win, { v1_row, 0 })
  local sync_before_log_d = sync_calls
  with_input_stub("mut sync save v1 (log-described)", function()
    trigger_buf_keymap(log_buf, "d")
  end)
  assert_ok(vim.wait(5000, function()
    return sync_calls > sync_before_log_d
      and find_line_matching(log_buf, "mut sync save v1 (log-described)") ~= nil
  end, 25), ":OrdLog d triggered sync_after_mutation and refreshed log")

  -- 24b. `s` in :OrdLog invokes sync_after_mutation, reloads mut_buf to v1, refreshes blame, preserves mut_dirty_buf.
  local v1_switch_row = find_line_matching(log_buf, "mut sync save v1 (log-described)")
  assert_ok(v1_switch_row ~= nil, "log lists updated v1 revision")
  vim.api.nvim_win_set_cursor(log_win, { v1_switch_row, 0 })
  local sync_before_log_s = sync_calls
  trigger_buf_keymap(log_buf, "s")
  assert_ok(vim.wait(5000, function()
    local lines = vim.api.nvim_buf_get_lines(mut_buf, 0, -1, false)
    local marks_now = vim.api.nvim_buf_get_extmarks(mut_buf, ord.blame.namespace, 0, -1, {})
    return sync_calls > sync_before_log_s
      and #lines == 1
      and lines[1] == "v1-content"
      and #marks_now == 1
  end, 25), ":OrdLog s synced unmodified buffer and blame extmarks")
  assert_eq(vim.bo[mut_dirty_buf].modified, true, ":OrdLog s preserved modified flag on mut_dirty_buf")
  assert_eq(vim.api.nvim_buf_get_lines(mut_dirty_buf, 0, -1, false)[1], "unsaved log switch edit", ":OrdLog s preserved unsaved edits")
  vim.api.nvim_win_close(log_win, true)
  ord.toggle_blame(mut_buf, { repo_root = test_repo, env = test_env })
  vim.api.nvim_buf_delete(mut_dirty_buf, { force = true })

  -- 25. controller.refresh() per-window generation guard drops stale out-of-order responses.
  local gen_buf, gen_win, gen_err = ord.status({ repo_root = test_repo, env = test_env })
  assert_eq(gen_err, nil, "refresh_gen status open error")
  local orig_status_async = ord.cli.status_async
  local queued_cbs = {}
  ord.cli.status_async = function(_, cb)
    table.insert(queued_cbs, cb)
  end
  trigger_buf_keymap(gen_buf, "r")
  trigger_buf_keymap(gen_buf, "r")
  assert_eq(#queued_cbs, 2, "two overlapping controller.refresh() calls queued")

  -- Deliver newer (2nd) response first.
  queued_cbs[2]({
    working_copy = "newerchange123456",
    working_copy_prefix = "newercha",
    changes = { { kind = "added", path = "newer_gen_file.lua" } },
    conflicts = {},
  }, nil)
  assert_ok(find_line_matching(gen_buf, "newer_gen_file.lua") ~= nil, "newer refresh rendered")

  -- Deliver older (1st) response last: must be ignored.
  queued_cbs[1]({
    working_copy = "stalechange123456",
    working_copy_prefix = "stalecha",
    changes = { { kind = "added", path = "stale_gen_file.lua" } },
    conflicts = {},
  }, nil)
  ord.cli.status_async = orig_status_async
  assert_ok(find_line_matching(gen_buf, "newer_gen_file.lua") ~= nil, "stale refresh did not overwrite newer render")
  assert_eq(find_line_matching(gen_buf, "stale_gen_file.lua"), nil, "stale refresh content was dropped")
  vim.api.nvim_win_close(gen_win, true)

  -- 26. :OrdOps managed float: highlights, ?, y, r, and <CR> confirmed undo with on_mutation + on_undo + in-place refresh.
  local ops_on_undo_calls = 0
  local ops_on_mut_calls = 0
  local ops_buf, ops_win, ops_err = nil, nil, nil
  local ops_opened = false
  ord.ops_async({
    repo_root = test_repo,
    env = test_env,
    on_undo = function(undo_data, r)
      if undo_data and r == test_repo then
        ops_on_undo_calls = ops_on_undo_calls + 1
      end
    end,
    on_mutation = function(r)
      if r == test_repo then
        ops_on_mut_calls = ops_on_mut_calls + 1
      end
    end,
  }, function(b, w, e)
    ops_buf, ops_win, ops_err = b, w, e
    ops_opened = true
  end)
  assert_ok(vim.wait(5000, function() return ops_opened end, 10), "ord.ops_async opened")
  assert_eq(ops_err, nil, "ord.ops_async error")
  assert_ok(ops_buf and ops_win, "ord.ops_async returned bufnr and winid")
  assert_has_ordinality_extmarks(ops_buf, ord.ui.namespace, "OrdOps")

  -- `?` toggles keymap legend on and off.
  trigger_buf_keymap(ops_buf, "?")
  assert_ok(find_line_matching(ops_buf, "Keymap Legend") ~= nil, "? in :OrdOps toggles legend on")
  trigger_buf_keymap(ops_buf, "?")
  assert_eq(find_line_matching(ops_buf, "Keymap Legend"), nil, "? in :OrdOps toggles legend off")

  -- `y` yanks selected operation ID.
  vim.api.nvim_win_set_cursor(ops_win, { 3, 0 })
  trigger_buf_keymap(ops_buf, "y")
  local yanked_op = vim.fn.getreg('"')
  assert_ok(type(yanked_op) == "string" and #yanked_op >= 8, "y in :OrdOps yanks operation ID")

  -- `r` refreshes operations log in place.
  local first_op_before_r = vim.api.nvim_buf_get_lines(ops_buf, 2, 3, false)[1]
  local _, desc_for_r_err = ord.describe("trigger new op for ops refresh", nil, { repo_root = test_repo, env = test_env })
  assert_eq(desc_for_r_err, nil, "describe before ops r refresh error")
  trigger_buf_keymap(ops_buf, "r")
  assert_ok(vim.wait(5000, function()
    return vim.api.nvim_buf_get_lines(ops_buf, 2, 3, false)[1] ~= first_op_before_r
  end, 25), "r in :OrdOps refreshed operations list in place")

  -- `u` confirmed undo invokes sync_after_mutation, on_mutation, on_undo, and refreshes in place.
  local first_op_before_u = vim.api.nvim_buf_get_lines(ops_buf, 2, 3, false)[1]
  local sync_before_ops_u = sync_calls
  vim.api.nvim_win_set_cursor(ops_win, { 3, 0 })
  vim.ui.select = function(items, _, on_choice)
    on_choice(items[1]) -- Confirm
  end
  trigger_buf_keymap(ops_buf, "u")
  assert_ok(vim.wait(5000, function()
    return sync_calls > sync_before_ops_u
      and ops_on_mut_calls == 1
      and ops_on_undo_calls == 1
      and vim.api.nvim_buf_get_lines(ops_buf, 2, 3, false)[1] ~= first_op_before_u
  end, 25), ":OrdOps u ran undo, called sync_after_mutation + on_mutation + on_undo, and refreshed in place")
  vim.ui.select = orig_select
  assert_ok(vim.api.nvim_win_is_valid(ops_win), ":OrdOps window remained open after in-place refresh")
  vim.api.nvim_win_close(ops_win, true)

  ord.sync_after_mutation = orig_sync

  run_signs_tests(ord, test_repo, test_env)
  run_conflicts_tests(ord, test_repo, test_env)
  run_daily_workflows_tests(ord, test_repo, test_env)
  run_vimdoc_and_commands_tests(ord, plugin_dir)
end

run_signs_tests = function(ord, test_repo, test_env)
  local signs_path = test_repo .. "/signs_demo.txt"
  vim.fn.writefile({ "alpha", "beta", "gamma", "delta", "epsilon" }, signs_path)
  local _, save_err = ord.save("signs baseline", { repo_root = test_repo, env = test_env })
  assert_eq(save_err, nil, "signs baseline save error")

  vim.cmd("edit " .. vim.fn.fnameescape(signs_path))
  local buf = vim.api.nvim_get_current_buf()

  -- Enable signs and introduce change (line 2), delete (line 4), and add (line 6).
  assert_eq(ord.toggle_signs(true), true, "toggle_signs(true) enables signs")
  vim.api.nvim_buf_set_lines(buf, 0, -1, false, { "alpha", "BETA", "gamma", "epsilon", "zeta" })
  vim.cmd("silent write")

  local refreshed = false
  local got_hunks, got_err = nil, nil
  ord.refresh_signs(buf, { repo_root = test_repo }, function(hunks, err)
    got_hunks, got_err = hunks, err
    refreshed = true
  end)
  assert_ok(vim.wait(5000, function() return refreshed end, 15), "signs.refresh completed")
  assert_eq(got_err, nil, "signs.refresh error")
  assert_ok(type(got_hunks) == "table" and #got_hunks >= 2, "signs.refresh detected multiple hunks")

  local marks = vim.api.nvim_buf_get_extmarks(buf, ord.signs.namespace, 0, -1, { details = true })
  assert_ok(#marks > 0, "signs rendered extmarks in ordinality_signs namespace")
  local seen_hls = {}
  for _, m in ipairs(marks) do
    if m[4] and m[4].sign_hl_group then
      seen_hls[m[4].sign_hl_group] = true
    end
  end
  assert_ok(seen_hls.OrdinalityModified, "signs rendered OrdinalityModified extmark")
  assert_ok(seen_hls.OrdinalityAdded or seen_hls.OrdinalityDeleted, "signs rendered add/delete extmark")

  -- Hunk navigation (]c / [c).
  vim.api.nvim_win_set_cursor(0, { 1, 0 })
  local h1 = ord.next_hunk(buf)
  assert_ok(h1 ~= nil, "next_hunk jumped to first hunk")
  local line_after_h1 = vim.api.nvim_win_get_cursor(0)[1]
  local h2 = ord.next_hunk(buf)
  assert_ok(h2 ~= nil, "next_hunk jumped to second hunk")
  local line_after_h2 = vim.api.nvim_win_get_cursor(0)[1]
  assert_ok(line_after_h2 ~= line_after_h1, "next_hunk moved to a different hunk line")
  local hp = ord.prev_hunk(buf)
  assert_ok(hp ~= nil, "prev_hunk jumped back")
  assert_eq(vim.api.nvim_win_get_cursor(0)[1], line_after_h1, "prev_hunk returned to previous hunk")

  -- Floating hunk preview.
  local pbuf, pwin = ord.preview_hunk(buf)
  assert_ok(pbuf and pwin and vim.api.nvim_win_is_valid(pwin), "preview_hunk opened floating window")
  local plines = vim.api.nvim_buf_get_lines(pbuf, 0, -1, false)
  assert_ok(plines[1] and plines[1]:find("@@", 1, true) ~= nil, "preview_hunk rendered unified header")
  vim.api.nvim_win_close(pwin, true)

  -- Reset hunk with dry-run confirmation: Cancel preserves edit, Confirm restores hunk.
  local orig_select = vim.ui.select
  local cancel_done = false
  vim.ui.select = function(items, _, on_choice)
    on_choice(items[2]) -- Cancel
  end
  ord.reset_hunk_async(buf, { confirm = true }, function()
    cancel_done = true
  end)
  assert_ok(vim.wait(5000, function() return cancel_done end, 15), "reset_hunk cancel settled")
  assert_eq(vim.fn.readfile(signs_path)[2], "BETA", "cancelled reset_hunk left file modified")

  local confirm_done, confirm_err = false, nil
  vim.ui.select = function(items, _, on_choice)
    on_choice(items[1]) -- Confirm
  end
  ord.reset_hunk_async(buf, { confirm = true }, function(_, err)
    confirm_err = err
    confirm_done = true
  end)
  assert_ok(vim.wait(5000, function() return confirm_done end, 15), "reset_hunk confirm settled")
  assert_eq(confirm_err, nil, "reset_hunk confirm error")
  assert_eq(vim.fn.readfile(signs_path)[2], "beta", "confirmed reset_hunk restored line 2")

  -- Reset entire file via ord restore.
  local rf_done, rf_err = false, nil
  ord.reset_file_async(buf, { confirm = true }, function(_, err)
    rf_err = err
    rf_done = true
  end)
  assert_ok(vim.wait(5000, function() return rf_done end, 15), "reset_file confirm settled")
  vim.ui.select = orig_select
  assert_eq(rf_err, nil, "reset_file confirm error")
  assert_eq(vim.fn.readfile(signs_path)[4], "delta", "reset_file restored whole file")

  -- Toggle off clears signs.
  assert_eq(ord.toggle_signs(false, buf), false, "toggle_signs(false) disables signs")
  assert_eq(#vim.api.nvim_buf_get_extmarks(buf, ord.signs.namespace, 0, -1, {}), 0, "toggle_signs(false) cleared extmarks")
end

run_conflicts_tests = function(ord, test_repo, test_env)
  local cfile = test_repo .. "/conflict_demo.txt"
  vim.fn.writefile({ "base-line" }, cfile)
  local _, base_err = ord.save("conflict base", { repo_root = test_repo, env = test_env })
  assert_eq(base_err, nil, "conflict base save error")

  -- Create branch-a with side-a edit.
  local _, sw_a_err = ord.cli.switch("conflict-a", { create = true }, { repo_root = test_repo, env = test_env })
  assert_eq(sw_a_err, nil, "switch -c conflict-a error")
  vim.fn.writefile({ "side-a-line" }, cfile)
  local _, save_a_err = ord.save("side a change", { repo_root = test_repo, env = test_env })
  assert_eq(save_a_err, nil, "save side-a error")

  -- Switch back to main with side-b edit.
  local _, sw_m_err = ord.cli.switch("main", {}, { repo_root = test_repo, env = test_env })
  assert_eq(sw_m_err, nil, "switch main error")
  vim.fn.writefile({ "side-b-line" }, cfile)
  local _, save_b_err = ord.save("side b change", { repo_root = test_repo, env = test_env })
  assert_eq(save_b_err, nil, "save side-b error")

  -- Switch to conflict-a and rebase onto main to produce a real conflict.
  local _, sw_a2_err = ord.cli.switch("conflict-a", {}, { repo_root = test_repo, env = test_env })
  assert_eq(sw_a2_err, nil, "switch conflict-a error")
  local _, reb_err = ord.cli.rebase({ destination = "main" }, { repo_root = test_repo, env = test_env })
  assert_eq(reb_err, nil, "rebase to trigger conflict error")

  local list_data, list_err = ord.cli.resolve_list({}, { repo_root = test_repo, env = test_env })
  assert_eq(list_err, nil, "resolve_list error")
  assert_ok(type(list_data) == "table" and #(list_data.conflicts or {}) >= 1, "resolve_list found conflict")

  -- Open :OrdConflicts floating browser and resolve via `t` keymap.
  local opened, cbuf, cwin, cerr = false, nil, nil, nil
  ord.conflicts_async({}, { repo_root = test_repo }, function(b, w, e)
    cbuf, cwin, cerr = b, w, e
    opened = true
  end)
  assert_ok(vim.wait(5000, function() return opened end, 15), "conflicts_async opened")
  assert_eq(cerr, nil, "conflicts_async error")
  assert_ok(cbuf and cwin and vim.api.nvim_win_is_valid(cwin), "conflicts browser window valid")

  local conflict_line = nil
  for i, l in ipairs(vim.api.nvim_buf_get_lines(cbuf, 0, -1, false)) do
    if l:find("conflict_demo.txt", 1, true) then
      conflict_line = i
      break
    end
  end
  assert_ok(conflict_line ~= nil, "conflicts browser listed conflict_demo.txt")

  -- Take side via `t` keymap.
  local orig_select = vim.ui.select
  vim.api.nvim_win_set_cursor(cwin, { conflict_line, 0 })
  vim.ui.select = function(items, _, on_choice)
    on_choice(items[1])
  end
  local maps = vim.api.nvim_buf_get_keymap(cbuf, "n")
  local t_cb = nil
  for _, m in ipairs(maps) do
    if m.lhs == "t" then
      t_cb = m.callback
      break
    end
  end
  assert_ok(type(t_cb) == "function", "conflicts browser mapped `t`")
  t_cb()
  assert_ok(vim.wait(5000, function()
    local d = ord.cli.resolve_list({}, { repo_root = test_repo, env = test_env })
    return type(d) == "table" and #(d.conflicts or {}) == 0
  end, 50), "conflicts browser `t` resolved conflict")
  vim.ui.select = orig_select
  if vim.api.nvim_win_is_valid(cwin) then
    vim.api.nvim_win_close(cwin, true)
  end

  -- Clean up back to main and delete conflict-a.
  ord.cli.switch("main", {}, { repo_root = test_repo, env = test_env })
  ord.cli.branch_delete("conflict-a", { repo_root = test_repo, env = test_env })
  dofile(tests_dir .. "/conflict_inline_tests.lua")(ord, test_repo, test_env, { assert_eq = assert_eq, assert_ok = assert_ok })
end

run_daily_workflows_tests = function(ord, test_repo, test_env)
  local orig_select = vim.ui.select

  -- 1. Branch create & delete.
  local bc_done, bc_err = false, nil
  ord.branch_create_async("daily-branch", {}, { repo_root = test_repo }, function(_, err)
    bc_err = err
    bc_done = true
  end)
  assert_ok(vim.wait(5000, function() return bc_done end, 15), "branch_create_async settled")
  assert_eq(bc_err, nil, "branch_create_async error")
  local blist = ord.cli.branch_list({ repo_root = test_repo, env = test_env })
  local found_branch = false
  for _, b in ipairs((blist and blist.branches) or {}) do
    if b.name == "daily-branch" then
      found_branch = true
      break
    end
  end
  assert_ok(found_branch, "branch_create created daily-branch")

  local bd_cancel_done, bd_cancel_meta = false, nil
  vim.ui.select = function(items, _, on_choice)
    on_choice(items[2]) -- Cancel
  end
  ord.branch_delete_async("daily-branch", { repo_root = test_repo }, function(_, _, meta)
    bd_cancel_meta = meta
    bd_cancel_done = true
  end)
  assert_ok(vim.wait(5000, function() return bd_cancel_done end, 15), "branch_delete_async cancel settled")
  assert_eq(bd_cancel_meta and bd_cancel_meta.cancelled, true, "branch_delete_async cancel reported cancelled")

  vim.ui.select = function(items, _, on_choice)
    on_choice(items[1]) -- Confirm
  end
  local bd_done, bd_err = false, nil
  ord.branch_delete_async("daily-branch", { repo_root = test_repo }, function(_, err)
    bd_err = err
    bd_done = true
  end)
  assert_ok(vim.wait(5000, function() return bd_done end, 15), "branch_delete_async settled")
  assert_eq(bd_err, nil, "branch_delete_async error")

  -- 2. Evolog browser.
  local evo_done, evo_buf, evo_win, evo_err = false, nil, nil, nil
  ord.evolog_async({}, { repo_root = test_repo }, function(b, w, e)
    evo_buf, evo_win, evo_err = b, w, e
    evo_done = true
  end)
  assert_ok(vim.wait(5000, function() return evo_done end, 15), "evolog_async settled")
  assert_eq(evo_err, nil, "evolog_async error")
  assert_ok(evo_buf and evo_win and vim.api.nvim_win_is_valid(evo_win), "evolog window valid")
  assert_ok(vim.api.nvim_buf_get_lines(evo_buf, 0, 1, false)[1]:find("Ordinality Evolution Log", 1, true) ~= nil, "evolog header rendered")
  vim.api.nvim_win_close(evo_win, true)

  -- 3. Stash push, list browser, apply, drop (with dry-run cancel + confirm).
  local sfile = test_repo .. "/stash_demo.txt"
  vim.fn.writefile({ "stash-v1" }, sfile)
  ord.save("stash base", { repo_root = test_repo, env = test_env })
  vim.fn.writefile({ "stash-v2" }, sfile)

  local sp_done, sp_err = false, nil
  ord.stash_push_async({ message = "nvim-wip" }, { repo_root = test_repo }, function(_, err)
    sp_err = err
    sp_done = true
  end)
  assert_ok(vim.wait(5000, function() return sp_done end, 15), "stash_push_async settled")
  assert_eq(sp_err, nil, "stash_push_async error")
  assert_eq(vim.fn.readfile(sfile)[1], "stash-v1", "stash_push reset working copy")

  local sl_done, sl_buf, sl_win, sl_err = false, nil, nil, nil
  ord.stash_async({ repo_root = test_repo }, function(b, w, e)
    sl_buf, sl_win, sl_err = b, w, e
    sl_done = true
  end)
  assert_ok(vim.wait(5000, function() return sl_done end, 15), "stash_async browser settled")
  assert_eq(sl_err, nil, "stash_async browser error")
  local stash_text = table.concat(vim.api.nvim_buf_get_lines(sl_buf, 0, -1, false), "\n")
  assert_ok(stash_text:find("nvim-wip", 1, true) ~= nil, "stash browser listed nvim-wip")
  vim.api.nvim_win_close(sl_win, true)

  local sa_done, sa_err = false, nil
  ord.stash_apply_async({ selector = "0" }, { repo_root = test_repo }, function(_, err)
    sa_err = err
    sa_done = true
  end)
  assert_ok(vim.wait(5000, function() return sa_done end, 15), "stash_apply_async settled")
  assert_eq(sa_err, nil, "stash_apply_async error")
  assert_eq(vim.fn.readfile(sfile)[1], "stash-v2", "stash_apply re-applied edit")

  -- Stash drop: dry-run cancel then confirm.
  local sd_cancel_done, sd_cancel_meta = false, nil
  vim.ui.select = function(items, _, on_choice)
    on_choice(items[2]) -- Cancel
  end
  ord.stash_drop_async({ selector = "0" }, { repo_root = test_repo }, function(_, _, meta)
    sd_cancel_meta = meta
    sd_cancel_done = true
  end)
  assert_ok(vim.wait(5000, function() return sd_cancel_done end, 15), "stash_drop cancel settled")
  assert_eq(sd_cancel_meta and sd_cancel_meta.cancelled, true, "stash_drop cancel reported cancelled")

  local sd_ok_done, sd_ok_err = false, nil
  vim.ui.select = function(items, _, on_choice)
    on_choice(items[1]) -- Confirm
  end
  ord.stash_drop_async({ selector = "0" }, { repo_root = test_repo }, function(_, err)
    sd_ok_err = err
    sd_ok_done = true
  end)
  assert_ok(vim.wait(5000, function() return sd_ok_done end, 15), "stash_drop confirm settled")
  assert_eq(sd_ok_err, nil, "stash_drop confirm error")

  -- 4. Restore with dry-run cancel + confirm.
  local r_cancel_done, r_cancel_meta = false, nil
  vim.ui.select = function(items, _, on_choice)
    on_choice(items[2]) -- Cancel
  end
  ord.restore_async({ paths = { "stash_demo.txt" } }, { repo_root = test_repo }, function(_, _, meta)
    r_cancel_meta = meta
    r_cancel_done = true
  end)
  assert_ok(vim.wait(5000, function() return r_cancel_done end, 15), "restore cancel settled")
  assert_eq(r_cancel_meta and r_cancel_meta.cancelled, true, "restore cancel reported cancelled")
  assert_eq(vim.fn.readfile(sfile)[1], "stash-v2", "restore cancel kept modified file")

  local r_ok_done, r_ok_err = false, nil
  vim.ui.select = function(items, _, on_choice)
    on_choice(items[1]) -- Confirm
  end
  ord.restore_async({ paths = { "stash_demo.txt" } }, { repo_root = test_repo }, function(_, err)
    r_ok_err = err
    r_ok_done = true
  end)
  assert_ok(vim.wait(5000, function() return r_ok_done end, 15), "restore confirm settled")
  assert_eq(r_ok_err, nil, "restore confirm error")
  assert_eq(vim.fn.readfile(sfile)[1], "stash-v1", "restore confirm reverted file")

  -- 5. Squash with dry-run confirm.
  vim.fn.writefile({ "squash-child" }, sfile)
  local sq_done, sq_err = false, nil
  ord.squash_async({ message = "squashed into parent" }, { repo_root = test_repo }, function(_, err)
    sq_err = err
    sq_done = true
  end)
  assert_ok(vim.wait(5000, function() return sq_done end, 15), "squash_async settled")
  assert_eq(sq_err, nil, "squash_async error")

  -- 6. Abandon with dry-run confirm.
  vim.fn.writefile({ "abandon-me" }, test_repo .. "/abandon_demo.txt")
  ord.save("throwaway commit", { repo_root = test_repo, env = test_env })
  local ab_done, ab_err = false, nil
  ord.abandon_async({ revisions = { "@-" } }, { repo_root = test_repo }, function(_, err)
    ab_err = err
    ab_done = true
  end)
  assert_ok(vim.wait(5000, function() return ab_done end, 15), "abandon_async settled")
  assert_eq(ab_err, nil, "abandon_async error")

  -- 7. Undo + Redo with dry-run confirm.
  local _, u_err = ord.cli.undo({}, { repo_root = test_repo, env = test_env })
  assert_eq(u_err, nil, "undo before redo error")
  local rd_done, rd_err = false, nil
  ord.redo_async({ repo_root = test_repo }, function(_, err)
    rd_err = err
    rd_done = true
  end)
  assert_ok(vim.wait(5000, function() return rd_done end, 15), "redo_async settled")
  assert_eq(rd_err, nil, "redo_async error")

  -- 8. Agent runs browser + agent rollback dry-run preview & confirm flow.
  local ag_done, ag_buf, ag_win, ag_err = false, nil, nil, nil
  ord.agents_async({ repo_root = test_repo }, function(b, w, e)
    ag_buf, ag_win, ag_err = b, w, e
    ag_done = true
  end)
  assert_ok(vim.wait(5000, function() return ag_done end, 15), "agents_async settled")
  assert_eq(ag_err, nil, "agents_async error")
  assert_ok(ag_buf and ag_win and vim.api.nvim_win_is_valid(ag_win), "agents browser window valid")
  local ag_maps = vim.api.nvim_buf_get_keymap(ag_buf, "n")
  local has_cr, has_u = false, false
  for _, km in ipairs(ag_maps) do
    if km.lhs == "<CR>" then has_cr = true end
    if km.lhs == "u" then has_u = true end
  end
  assert_ok(has_cr, "agents browser binds <CR> to rollback")
  assert_ok(has_u, "agents browser binds u to rollback")
  vim.api.nvim_win_close(ag_win, true)

  -- Verify agent_rollback_async executes --dry-run first and --yes only on confirm.
  local orig_undo_run_async = ord.cli.undo_run_async
  local calls = {}
  ord.cli.undo_run_async = function(run_id, run_opts, _, cb)
    table.insert(calls, { run_id = run_id, dry_run = run_opts.dry_run == true, yes = run_opts.yes == true })
    vim.schedule(function()
      cb({ run_id = run_id, dry_run = run_opts.dry_run == true, plans = { { path = "a.txt", action = "revert" } } }, nil)
    end)
  end

  local rb_cancel_done, rb_cancel_meta = false, nil
  vim.ui.select = function(items, _, on_choice)
    on_choice(items[2]) -- Cancel
  end
  ord.agent_rollback_async("run-42", { repo_root = test_repo }, function(_, _, meta)
    rb_cancel_meta = meta
    rb_cancel_done = true
  end)
  assert_ok(vim.wait(5000, function() return rb_cancel_done end, 15), "agent_rollback cancel settled")
  assert_eq(rb_cancel_meta and rb_cancel_meta.cancelled, true, "agent_rollback cancel reported cancelled")
  assert_eq(#calls, 1, "agent_rollback cancel only called dry-run")
  assert_eq(calls[1].dry_run, true, "agent_rollback first call used --dry-run")

  local rb_ok_done, rb_ok_err = false, nil
  vim.ui.select = function(items, _, on_choice)
    on_choice(items[1]) -- Confirm
  end
  ord.agent_rollback_async("run-42", { repo_root = test_repo }, function(_, err)
    rb_ok_err = err
    rb_ok_done = true
  end)
  assert_ok(vim.wait(5000, function() return rb_ok_done end, 15), "agent_rollback confirm settled")
  ord.cli.undo_run_async = orig_undo_run_async
  vim.ui.select = orig_select
  assert_eq(rb_ok_err, nil, "agent_rollback confirm error")
  assert_eq(#calls, 3, "agent_rollback confirm called dry-run then --yes")
  assert_eq(calls[3].yes, true, "agent_rollback execution passed --yes")
end

run_vimdoc_and_commands_tests = function(_, plugin_root)
  local cmds = vim.api.nvim_get_commands({})
  local required = {
    "OrdSigns",
    "OrdNextHunk",
    "OrdPrevHunk",
    "OrdPreviewHunk",
    "OrdResetHunk",
    "OrdConflicts", "OrdResolveTake", "OrdResolveMark",
    "OrdConflictNext", "OrdConflictPrev", "OrdConflictTake", "OrdConflictPick",
    "OrdEvolog",
    "OrdRestore",
    "OrdRebase",
    "OrdSquash",
    "OrdAbandon",
    "OrdStash",
    "OrdRedo",
    "OrdBranchCreate",
    "OrdBranchDelete",
    "OrdAgents",
    "OrdAgentRollback",
  }
  for _, name in ipairs(required) do
    assert_ok(cmds[name] ~= nil, "user command :" .. name .. " registered")
  end

  local doc_dir = plugin_root .. "/doc"
  vim.cmd("helptags " .. vim.fn.fnameescape(doc_dir))
  local ok_help, help_err = pcall(vim.cmd, "help ordinality")
  assert_ok(ok_help, ":help ordinality succeeded (" .. tostring(help_err) .. ")")
  local help_buf = vim.api.nvim_get_current_buf()
  local first_line = vim.api.nvim_buf_get_lines(help_buf, 0, 1, false)[1] or ""
  assert_ok(first_line:find("ordinality.txt", 1, true) ~= nil, ":help ordinality opened ordinality.txt")
  vim.cmd("helpclose")
  -- Clean up generated tags file so the working tree stays clean.
  vim.fn.delete(doc_dir .. "/tags")
end

run_evolog_provenance_and_hover_tests = function(ord)
  local function find_win_by_ft(ft)
    for _, win in ipairs(vim.api.nvim_list_wins()) do
      if vim.api.nvim_win_is_valid(win) then
        local b = vim.api.nvim_win_get_buf(win)
        if vim.bo[b].filetype == ft then
          return win, b
        end
      end
    end
    return nil, nil
  end

  -- 27. Provenance highlight groups are defined with default = true and preserve user overrides.
  for _, group in ipairs({
    "OrdinalityProvenanceTrusted",
    "OrdinalityProvenanceAgent",
    "OrdinalityProvenanceUntrusted",
    "OrdinalityProvenanceRevoked",
    "OrdinalityProvenanceWorkingCopy",
    "OrdinalityProvenanceUnknown",
  }) do
    assert_ok(ord.highlights.groups[group] ~= nil, "expected provenance highlight spec: " .. group)
    assert_eq(ord.highlights.groups[group].default, true, group .. " must set default = true")
    local hl = vim.api.nvim_get_hl(0, { name = group })
    assert_ok(type(hl) == "table" and next(hl) ~= nil, group .. " is defined in Neovim")
  end
  vim.api.nvim_set_hl(0, "OrdinalityProvenanceTrusted", { fg = 0x00ff00, bold = true })
  ord.highlights.setup()
  local custom_prov_hl = vim.api.nvim_get_hl(0, { name = "OrdinalityProvenanceTrusted", link = false })
  assert_eq(custom_prov_hl.fg, 0x00ff00, "user override on OrdinalityProvenanceTrusted preserved")

  -- 28. Provenance badge formatting for all signer kinds and trust states.
  local b_text, b_hl
  b_text, b_hl = ord.blame.format_provenance_badge({ signer_kind = "human", trust_status = "trusted", trusted = true })
  assert_eq(b_text, "[human · trusted]", "human trusted badge text")
  assert_eq(b_hl, "OrdinalityProvenanceTrusted", "human trusted badge hl")

  b_text, b_hl = ord.blame.format_provenance_badge({ signer_kind = "agent", trust_status = "trusted", trusted = true })
  assert_eq(b_text, "[agent · trusted]", "agent trusted badge text")
  assert_eq(b_hl, "OrdinalityProvenanceAgent", "agent trusted badge hl")

  b_text, b_hl = ord.blame.format_provenance_badge({ signer_kind = "human", trust_status = "untrusted" })
  assert_eq(b_text, "[human · untrusted]", "human untrusted badge text")
  assert_eq(b_hl, "OrdinalityProvenanceUntrusted", "human untrusted badge hl")

  b_text, b_hl = ord.blame.format_provenance_badge({ signer_kind = "agent", trust_status = "revoked", revoked = true })
  assert_eq(b_text, "[agent · revoked]", "agent revoked badge text")
  assert_eq(b_hl, "OrdinalityProvenanceRevoked", "agent revoked badge hl")

  b_text, b_hl = ord.blame.format_provenance_badge({ signer_kind = "working_copy", trust_status = "unsaved" })
  assert_eq(b_text, "[working_copy · unsaved]", "working_copy unsaved badge text")
  assert_eq(b_hl, "OrdinalityProvenanceWorkingCopy", "working_copy unsaved badge hl")

  b_text, b_hl = ord.blame.format_provenance_badge(nil)
  assert_eq(b_text, nil, "nil provenance produces nil badge")
  assert_eq(b_hl, nil, "nil provenance produces nil hl")

  -- 29. Inline blame provenance badges & blame.show_provenance toggle & absent provenance fallback.
  local prov_file = test_repo .. "/provenance_test.txt"
  vim.fn.writefile({ "prov line 1", "prov line 2" }, prov_file)
  local _, p_save1_err = ord.save("prov initial", { repo_root = test_repo, env = test_env })
  assert_eq(p_save1_err, nil, "prov initial save error")
  vim.fn.writefile({ "prov line 1", "prov line 2 updated" }, prov_file)
  local _, p_save2_err = ord.save("prov update", { repo_root = test_repo, env = test_env })
  assert_eq(p_save2_err, nil, "prov update save error")
  local _, p_desc_err = ord.describe("prov update evolved", nil, { repo_root = test_repo, env = test_env })
  assert_eq(p_desc_err, nil, "prov describe error")

  vim.cmd("edit " .. vim.fn.fnameescape(prov_file))
  local pbuf = vim.api.nvim_get_current_buf()
  ord.config.values.blame.mode = "all"
  ord.config.values.blame.show_provenance = true

  local p_ok, p_err = ord.toggle_blame(pbuf, { repo_root = test_repo, env = test_env })
  assert_eq(p_err, nil, "prov blame toggle error")
  assert_eq(p_ok, true, "prov blame enabled")
  local p_marks = vim.api.nvim_buf_get_extmarks(pbuf, ord.blame.namespace, 0, -1, { details = true })
  assert_eq(#p_marks, 2, "prov blame rendered 2 extmarks")
  local vt = p_marks[1][4].virt_text
  assert_ok(#vt >= 3, "inline blame includes provenance badge chunks when show_provenance=true")
  assert_ok(vt[3][1]:find("%[.+%]") ~= nil, "provenance badge chunk formatted: " .. tostring(vt[3][1]))
  assert_ok(vt[3][2]:sub(1, 20) == "OrdinalityProvenance", "provenance badge uses OrdinalityProvenance* hl: " .. tostring(vt[3][2]))

  -- Disable show_provenance: inline badge omitted, hover still shows provenance.
  ord.toggle_blame(pbuf, { repo_root = test_repo, env = test_env })
  ord.config.values.blame.show_provenance = false
  local p2_ok, p2_err = ord.toggle_blame(pbuf, { repo_root = test_repo, env = test_env })
  assert_eq(p2_err, nil, "prov blame disabled toggle error")
  assert_eq(p2_ok, true, "prov blame re-enabled")
  local p2_marks = vim.api.nvim_buf_get_extmarks(pbuf, ord.blame.namespace, 0, -1, { details = true })
  assert_eq(#p2_marks[1][4].virt_text, 1, "inline blame omits provenance badge when show_provenance=false")

  local ph_buf, ph_win, ph_err = ord.blame_hover(pbuf, { repo_root = test_repo, env = test_env, line = 1 })
  assert_eq(ph_err, nil, "hover with show_provenance=false error")
  local ph_text = table.concat(vim.api.nvim_buf_get_lines(ph_buf, 0, -1, false), "\n")
  assert_ok(ph_text:find("Signer Kind:", 1, true) ~= nil, "hover still shows Signer Kind when show_provenance=false")
  assert_ok(ph_text:find("Trust Status:", 1, true) ~= nil, "hover still shows Trust Status when show_provenance=false")
  vim.api.nvim_win_close(ph_win, true)
  ord.toggle_blame(pbuf, { repo_root = test_repo, env = test_env })
  ord.config.values.blame.show_provenance = true

  -- Backwards compatibility when line.provenance is absent from older ord blame --json.
  local orig_cli_blame = ord.cli.blame
  local orig_cli_show = ord.cli.show
  ord.cli.blame = function()
    return {
      revision = "sha384:legacyrev1234",
      path = "provenance_test.txt",
      lines = {
        {
          line_number = 1,
          change_id = "legacychg12345678",
          revision = "sha384:legacyrev1234",
          time = 1700000000,
          timestamp = "2023-11-14T22:13:20Z",
          signer = "legacy-user",
          content = "prov line 1",
        },
      },
    }, nil
  end
  ord.cli.show = function()
    return {
      revision = "sha384:legacyrev1234",
      change_id = "legacychg12345678",
      signer = "legacy-user",
      time = "2023-11-14T22:13:20Z",
      description = "legacy commit",
      parents = {},
      files = {},
    }, nil
  end
  local leg_ok, leg_err = ord.toggle_blame(pbuf, { repo_root = test_repo, env = test_env })
  assert_eq(leg_err, nil, "legacy blame error")
  assert_eq(leg_ok, true, "legacy blame enabled")
  local leg_marks = vim.api.nvim_buf_get_extmarks(pbuf, ord.blame.namespace, 0, -1, { details = true })
  assert_eq(#leg_marks[1][4].virt_text, 1, "legacy blame without provenance renders 1 virt_text chunk")
  local leg_hbuf, leg_hwin, leg_herr = ord.blame_hover(pbuf, { repo_root = test_repo, env = test_env, line = 1 })
  assert_eq(leg_herr, nil, "legacy hover error")
  local leg_htext = table.concat(vim.api.nvim_buf_get_lines(leg_hbuf, 0, -1, false), "\n")
  assert_eq(leg_htext:find("Signer Kind:", 1, true), nil, "legacy hover omits Signer Kind when provenance absent")
  vim.api.nvim_win_close(leg_hwin, true)
  ord.toggle_blame(pbuf, { repo_root = test_repo, env = test_env })

  -- 30. Hover renders all structured provenance fields (agent, revoked, delegator, local device, run_id, workload, operation_tag).
  ord.cli.blame = function()
    return {
      revision = "sha384:agentrev12345",
      path = "provenance_test.txt",
      lines = {
        {
          line_number = 1,
          change_id = "agentchg12345678",
          revision = "sha384:agentrev12345",
          time = 1700000000,
          timestamp = "2023-11-14T22:13:20Z",
          signer = "ci-bot",
          provenance = {
            signer_kind = "agent",
            key_id = "key:agent123",
            is_local_device = true,
            label = "ci-bot",
            trusted = false,
            revoked = true,
            revocation_reason = "rotated key",
            trust_status = "revoked",
            operation_tag = "agent_edit",
            run_id = "run:abc999",
            workload = "code-review",
            delegator = {
              label = "Alice",
              key_id = "key:alice456",
              trust_status = "trusted",
              revocation_reason = vim.NIL,
            },
          },
          content = "prov line 1",
        },
      },
    }, nil
  end
  local full_hbuf, full_hwin, full_herr = ord.blame_hover(pbuf, { repo_root = test_repo, env = test_env, line = 1 })
  ord.cli.blame = orig_cli_blame
  ord.cli.show = orig_cli_show
  assert_eq(full_herr, nil, "full provenance hover error")
  local full_htext = table.concat(vim.api.nvim_buf_get_lines(full_hbuf, 0, -1, false), "\n")
  for _, expected_substr in ipairs({
    "Signer Kind:       agent",
    "Trust Status:      revoked",
    "Key ID:            key:agent123 (local device)",
    "Label:             ci-bot",
    "Revocation Reason: rotated key",
    "Agent Run ID:      run:abc999",
    "Workload:          code-review",
    "Delegator:         Alice key:alice456 (trusted)",
    "Operation Tag:     agent_edit",
    "[d diff · e evolog · b blame · y yank · q / <Esc> close]",
  }) do
    assert_ok(full_htext:find(expected_substr, 1, true) ~= nil, "hover missing expected provenance field: " .. expected_substr)
  end
  vim.api.nvim_win_close(full_hwin, true)

  -- 31. Hover interactive keymaps: y (yank Change ID), <Esc> (close), q (close), b (toggle blame), d (diff), e (evolog).
  local h1_buf, h1_win, h1_err = ord.blame_hover(pbuf, { repo_root = test_repo, env = test_env, line = 2 })
  assert_eq(h1_err, nil, "hover for actions error")
  -- `y` yanks Change ID.
  trigger_buf_keymap(h1_buf, "y")
  local yanked_chg = vim.fn.getreg('"')
  assert_ok(type(yanked_chg) == "string" and #yanked_chg >= 8, "hover y yanked Change ID: " .. tostring(yanked_chg))
  -- `<Esc>` closes hover.
  trigger_buf_keymap(h1_buf, "<Esc>")
  assert_eq(vim.api.nvim_win_is_valid(h1_win), false, "hover <Esc> closed window")

  -- `q` closes hover.
  local h2_buf, h2_win, h2_err = ord.blame_hover(pbuf, { repo_root = test_repo, env = test_env, line = 2 })
  assert_eq(h2_err, nil, "hover for q error")
  trigger_buf_keymap(h2_buf, "q")
  assert_eq(vim.api.nvim_win_is_valid(h2_win), false, "hover q closed window")

  -- `b` toggles full-file inline blame on source buffer.
  assert_eq(ord.blame.is_enabled(pbuf), false, "blame initially off before hover b")
  local h3_buf, h3_win, h3_err = ord.blame_hover(pbuf, { repo_root = test_repo, env = test_env, line = 2 })
  assert_eq(h3_err, nil, "hover for b error")
  trigger_buf_keymap(h3_buf, "b")
  assert_eq(vim.api.nvim_win_is_valid(h3_win), false, "hover b closed hover window")
  assert_eq(ord.blame.is_enabled(pbuf), true, "hover b enabled inline blame on source buffer")
  ord.toggle_blame(pbuf, { repo_root = test_repo, env = test_env })

  -- `d` opens side-by-side file diff against first parent.
  local tabs_before_d = #vim.api.nvim_list_tabpages()
  local h4_buf, h4_win, h4_err = ord.blame_hover(pbuf, { repo_root = test_repo, env = test_env, line = 2 })
  assert_eq(h4_err, nil, "hover for d error")
  trigger_buf_keymap(h4_buf, "d")
  assert_eq(vim.api.nvim_win_is_valid(h4_win), false, "hover d closed hover window")
  assert_eq(#vim.api.nvim_list_tabpages(), tabs_before_d + 1, "hover d opened diff tab")
  local diff_wins = vim.api.nvim_tabpage_list_wins(0)
  assert_eq(#diff_wins, 2, "hover d opened 2 side-by-side diff windows")
  vim.cmd("tabclose")

  -- `e` opens managed evolution log window for the revision.
  local h5_buf, h5_win, h5_err = ord.blame_hover(pbuf, { repo_root = test_repo, env = test_env, line = 2 })
  assert_eq(h5_err, nil, "hover for e error")
  trigger_buf_keymap(h5_buf, "e")
  assert_eq(vim.api.nvim_win_is_valid(h5_win), false, "hover e closed hover window")
  local hev_win, hev_buf = find_win_by_ft("ordinality-evolog")
  assert_ok(hev_win ~= nil and hev_buf ~= nil, "hover e opened managed evolog window")
  local hev_text = table.concat(vim.api.nvim_buf_get_lines(hev_buf, 0, -1, false), "\n")
  assert_ok(hev_text:find("Ordinality Evolution Log", 1, true) ~= nil, "hover e evolog header rendered")
  vim.api.nvim_win_close(hev_win, true)

  -- 32. cli.evolog / cli.evolog_async and managed :OrdEvolog window (<CR>, y, r, ?, q, stale drop).
  local evo_data, evo_err = ord.cli.evolog(nil, { repo_root = test_repo, env = test_env })
  assert_eq(evo_err, nil, "cli.evolog default @ error")
  assert_ok(evo_data and type(evo_data.entries) == "table" and #evo_data.entries >= 2, "cli.evolog returned >=2 evolution entries")

  local evo_async_done = false
  local evo_async_data, evo_async_err = nil, nil
  ord.cli.evolog_async("@", { repo_root = test_repo, env = test_env }, function(d, e)
    evo_async_data, evo_async_err = d, e
    evo_async_done = true
  end)
  assert_ok(vim.wait(5000, function() return evo_async_done end, 10), "cli.evolog_async completed")
  assert_eq(evo_async_err, nil, "cli.evolog_async error")
  assert_eq(#evo_async_data.entries, #evo_data.entries, "cli.evolog_async entry count matches sync")

  local ev_buf, ev_win, ev_open_err = ord.evolog(nil, { repo_root = test_repo, env = test_env })
  assert_eq(ev_open_err, nil, "ord.evolog error")
  assert_ok(ev_buf and ev_win, "ord.evolog opened floating window")
  assert_eq(vim.bo[ev_buf].filetype, "ordinality-evolog", "evolog filetype")
  assert_has_ordinality_extmarks(ev_buf, ord.ui.namespace, "OrdEvolog")
  local ev_lines = vim.api.nvim_buf_get_lines(ev_buf, 0, -1, false)
  local ev_text = table.concat(ev_lines, "\n")
  assert_ok(ev_text:find("Ordinality Evolution Log", 1, true) ~= nil, "evolog header rendered")
  assert_ok(ev_text:find("prov update evolved", 1, true) ~= nil, "evolog shows evolved description")
  assert_ok(ev_lines[3]:sub(1, 1) == "@", "evolog marks working copy entry with @")

  -- `?` toggles keymap legend on and off.
  trigger_buf_keymap(ev_buf, "?")
  assert_ok(find_line_matching(ev_buf, "Keymap Legend") ~= nil, "? in :OrdEvolog toggles legend on")
  trigger_buf_keymap(ev_buf, "?")
  assert_eq(find_line_matching(ev_buf, "Keymap Legend"), nil, "? in :OrdEvolog toggles legend off")

  -- `y` yanks selected entry's revision ID.
  vim.api.nvim_win_set_cursor(ev_win, { 3, 0 })
  trigger_buf_keymap(ev_buf, "y")
  local yanked_evo_id = vim.fn.getreg('"')
  assert_eq(yanked_evo_id, evo_data.entries[1].revision, "y in :OrdEvolog yanks revision ID")

  -- `<CR>` opens Revision Details for the historical evolution entry.
  vim.api.nvim_win_set_cursor(ev_win, { 4, 0 })
  trigger_buf_keymap(ev_buf, "<CR>")
  local det_win, det_buf = find_win_by_ft("ordinality-show")
  assert_ok(det_win ~= nil and det_buf ~= nil, "<CR> in :OrdEvolog opened Revision Details window")
  local det_text = table.concat(vim.api.nvim_buf_get_lines(det_buf, 0, -1, false), "\n")
  assert_ok(det_text:find("Revision ", 1, true) ~= nil, "Revision Details header rendered from evolog")
  vim.api.nvim_win_close(det_win, true)

  -- `r` refreshes asynchronously in place.
  vim.api.nvim_set_current_win(ev_win)
  local _, desc2_err = ord.describe("prov update evolved again", nil, { repo_root = test_repo, env = test_env })
  assert_eq(desc2_err, nil, "describe before evolog r refresh")
  trigger_buf_keymap(ev_buf, "r")
  assert_ok(vim.wait(5000, function()
    return find_line_matching(ev_buf, "prov update evolved again") ~= nil
  end, 25), "r in :OrdEvolog refreshed evolution entries asynchronously in place")

  -- `q` closes the evolution log window.
  trigger_buf_keymap(ev_buf, "q")
  assert_eq(vim.api.nvim_win_is_valid(ev_win), false, "q in :OrdEvolog closed window")

  -- Explicit revision argument (`@-`).
  local ev_prev_buf, ev_prev_win, ev_prev_err = ord.evolog("@-", { repo_root = test_repo, env = test_env })
  assert_eq(ev_prev_err, nil, "ord.evolog @- error")
  assert_ok(ev_prev_buf and ev_prev_win, "ord.evolog @- opened window")
  local ev_prev_text = table.concat(vim.api.nvim_buf_get_lines(ev_prev_buf, 0, -1, false), "\n")
  assert_ok(ev_prev_text:find("(@-)", 1, true) ~= nil, "ord.evolog @- shows target revision in header")
  vim.api.nvim_win_close(ev_prev_win, true)

  -- Stale generation guard on open_evolog_async.
  local stale_ev_err = nil
  local fresh_ev_win = nil
  local fresh_ev_done = false
  ord.evolog_async("@", { repo_root = test_repo, env = test_env }, function(_, _, err)
    stale_ev_err = err
  end)
  ord.evolog_async("@", { repo_root = test_repo, env = test_env }, function(_, w, err)
    assert_eq(err, nil, "fresh evolog_async error")
    fresh_ev_win = w
    fresh_ev_done = true
  end)
  assert_ok(vim.wait(5000, function() return fresh_ev_done and stale_ev_err ~= nil end, 10), "rapid evolog_async settled")
  assert_eq(stale_ev_err, "stale", "stale evolog_async response dropped")
  assert_ok(fresh_ev_win and vim.api.nvim_win_is_valid(fresh_ev_win), "fresh evolog_async window opened")
  vim.api.nvim_win_close(fresh_ev_win, true)

  -- 33. Pressing `e` on a revision row in :OrdLog opens the managed evolution log window.
  local log_e_buf, log_e_win, log_e_err = ord.log({ repo_root = test_repo, env = test_env })
  assert_eq(log_e_err, nil, "ord.log for e test error")
  local target_log_row = find_line_matching(log_e_buf, "prov update evolved again")
  assert_ok(target_log_row ~= nil, "found evolved revision in :OrdLog")
  vim.api.nvim_win_set_cursor(log_e_win, { target_log_row, 0 })
  trigger_buf_keymap(log_e_buf, "e")
  local log_ev_win, log_ev_buf = find_win_by_ft("ordinality-evolog")
  assert_ok(log_ev_win ~= nil and log_ev_buf ~= nil, "e in :OrdLog opened managed evolog window")
  local log_ev_text = table.concat(vim.api.nvim_buf_get_lines(log_ev_buf, 0, -1, false), "\n")
  assert_ok(log_ev_text:find("prov update evolved again", 1, true) ~= nil, "evolog from :OrdLog shows selected revision history")
  vim.api.nvim_win_close(log_ev_win, true)
  vim.api.nvim_win_close(log_e_win, true)
  -- 34. Optional default keymap `<leader>oe` is registered when keymaps.enabled = true.
  ord.setup({ executable = ord_bin, lock_timeout = "5s", keymaps = { enabled = true, prefix = "<leader>o" } })
  local leader = vim.g.mapleader or "\\"
  local ev_keymap = vim.fn.maparg(leader .. "oe", "n", false, true)
  assert_ok(type(ev_keymap) == "table" and ev_keymap.desc == "Ordinality: Evolution Log", "default keymap <leader>oe registered")
  pcall(vim.keymap.del, "n", "<leader>oe")
  ord.setup({ executable = ord_bin, lock_timeout = "5s", keymaps = { enabled = false } })

  run_ops_evolog_drilldown_tests(ord, test_repo, test_env, find_win_by_ft)
  dofile(tests_dir .. "/picker_tests.lua")(ord, test_repo, test_env, { assert_eq = assert_eq, assert_ok = assert_ok, find_win_by_ft = find_win_by_ft, assert_has_ordinality_extmarks = assert_has_ordinality_extmarks })
end

-- 35. CLI wrappers (op_show, op_diff, op_restore, diff), :OrdOps drill-downs & restore, and :OrdEvolog interdiffs.
run_ops_evolog_drilldown_tests = function(ord, test_repo, test_env, find_win_by_ft)
  local drill_file = test_repo .. "/drilldown_demo.txt"
  vim.fn.writefile({ "line-1-initial" }, drill_file)
  local _, drill_save1_err = ord.save("drilldown v1", { repo_root = test_repo, env = test_env })
  assert_eq(drill_save1_err, nil, "drilldown v1 save error")
  local ops_v1 = ord.cli.op_log({ limit = 20 }, { repo_root = test_repo, env = test_env })
  assert_ok(ops_v1 and ops_v1.operations and #ops_v1.operations >= 2, "op_log after drilldown v1")
  local op_v1 = ops_v1.operations[1].op_id

  -- Also create a branch delta so op_show / op_diff cover branches too.
  local _, drill_br_err = ord.cli.branch_create("drill-branch", nil, { repo_root = test_repo, env = test_env })
  assert_eq(drill_br_err, nil, "drill-branch create error")
  local ops_br = ord.cli.op_log({ limit = 20 }, { repo_root = test_repo, env = test_env })
  local op_br = nil
  for _, op in ipairs(ops_br.operations) do
    if op.op_type == "branch" then
      op_br = op.op_id
      break
    end
  end
  assert_ok(op_br ~= nil, "found branch op for drill-branch")

  vim.fn.writefile({ "line-1-initial", "line-2-added" }, drill_file)
  local _, drill_save2_err = ord.save("drilldown v2", { repo_root = test_repo, env = test_env })
  assert_eq(drill_save2_err, nil, "drilldown v2 save error")
  local ops_v2 = ord.cli.op_log({ limit = 20 }, { repo_root = test_repo, env = test_env })
  local op_v2 = ops_v2.operations[1].op_id -- save
  local op_v2_snap = nil
  for _, op in ipairs(ops_v2.operations) do
    if op.op_type == "snapshot" then
      op_v2_snap = op.op_id
      break
    end
  end
  assert_ok(op_v2_snap ~= nil, "found snapshot op for drilldown v2")

  -- 35a. Verify `--` separator before positional op IDs and sync/async CLI wrappers.
  local captured_args = {}
  local orig_call_json = ord.cli.call_json
  ord.cli.call_json = function(args, _)
    table.insert(captured_args, args)
    return { ok = true }, nil
  end
  ord.cli.op_show("-weird-op", { stat = true, patch = true }, { repo_root = test_repo, env = test_env })
  ord.cli.op_restore("-weird-op", { dry_run = true }, { repo_root = test_repo, env = test_env })
  ord.cli.op_restore("-weird-op", { yes = true }, { repo_root = test_repo, env = test_env })
  ord.cli.op_diff({ from = "opA", to = "opB", stat = true }, { repo_root = test_repo, env = test_env })
  ord.cli.diff({ from = "revA", to = "revB", stat = true }, { repo_root = test_repo, env = test_env })
  ord.cli.call_json = orig_call_json

  assert_eq(table.concat(captured_args[1], " "), "op show --stat --patch -- -weird-op", "op_show passes -- before op_id")
  assert_eq(table.concat(captured_args[2], " "), "op restore --dry-run -- -weird-op", "op_restore dry_run passes -- before op_id")
  assert_eq(table.concat(captured_args[3], " "), "op restore --yes -- -weird-op", "op_restore yes passes -- before op_id")
  assert_eq(table.concat(captured_args[4], " "), "op diff --stat --from opA --to opB", "op_diff passes --stat --from --to")
  assert_eq(table.concat(captured_args[5], " "), "diff --from revA --to revB --stat", "diff passes --from --to --stat")

  -- Real CLI calls (sync & async) + error handling.
  local show_data, show_err = ord.cli.op_show(op_v2_snap, { stat = true }, { repo_root = test_repo, env = test_env })
  assert_eq(show_err, nil, "cli.op_show sync error")
  assert_eq(show_data.op_id, op_v2_snap, "cli.op_show returned matching op_id")
  assert_ok(type(show_data.stat) == "table" and #show_data.stat >= 1, "cli.op_show --stat returned changed files")
  assert_ok(type(show_data.working_copy) == "table", "cli.op_show returned working_copy delta")

  local show_async_done, show_async_data, show_async_err = false, nil, nil
  ord.cli.op_show_async(op_v2_snap, { stat = true }, { repo_root = test_repo, env = test_env }, function(d, e)
    show_async_data, show_async_err = d, e
    show_async_done = true
  end)
  assert_ok(vim.wait(5000, function() return show_async_done end, 10), "cli.op_show_async completed")
  assert_eq(show_async_err, nil, "cli.op_show_async error")
  assert_eq(show_async_data.op_id, op_v2_snap, "cli.op_show_async op_id")

  local _, bad_show_err = ord.cli.op_show("nonexistent-op-id-xyz", { stat = true }, { repo_root = test_repo, env = test_env })
  assert_ok(type(bad_show_err) == "string" and #bad_show_err > 0, "cli.op_show surfaces error cleanly")

  local op_diff_data, op_diff_err = ord.cli.op_diff({ from = op_v1, to = op_v2, stat = true }, { repo_root = test_repo, env = test_env })
  assert_eq(op_diff_err, nil, "cli.op_diff sync error")
  assert_ok(type(op_diff_data.stat) == "table" and #op_diff_data.stat >= 1, "cli.op_diff returned stat files")
  assert_ok(type(op_diff_data.branches) == "table" and #op_diff_data.branches >= 1, "cli.op_diff returned branch deltas")

  local op_diff_async_done, op_diff_async_data, op_diff_async_err = false, nil, nil
  ord.cli.op_diff_async({ from = op_v1, stat = true }, { repo_root = test_repo, env = test_env }, function(d, e)
    op_diff_async_data, op_diff_async_err = d, e
    op_diff_async_done = true
  end)
  assert_ok(vim.wait(5000, function() return op_diff_async_done end, 10), "cli.op_diff_async completed")
  assert_eq(op_diff_async_err, nil, "cli.op_diff_async error")
  assert_ok(op_diff_async_data and type(op_diff_async_data.stat) == "table", "cli.op_diff_async returned stat")

  local op_res_dry, op_res_dry_err = ord.cli.op_restore(op_v1, { dry_run = true }, { repo_root = test_repo, env = test_env })
  assert_eq(op_res_dry_err, nil, "cli.op_restore --dry-run sync error")
  assert_eq(op_res_dry.dry_run, true, "cli.op_restore dry_run flag")
  assert_eq(op_res_dry.target_op_id, op_v1, "cli.op_restore target_op_id")

  local op_res_async_done, op_res_async_data, op_res_async_err = false, nil, nil
  ord.cli.op_restore_async(op_v1, { dry_run = true }, { repo_root = test_repo, env = test_env }, function(d, e)
    op_res_async_data, op_res_async_err = d, e
    op_res_async_done = true
  end)
  assert_ok(vim.wait(5000, function() return op_res_async_done end, 10), "cli.op_restore_async completed")
  assert_eq(op_res_async_err, nil, "cli.op_restore_async error")
  assert_eq(op_res_async_data.dry_run, true, "cli.op_restore_async dry_run")

  -- 35b. :OrdOps <CR> opens Operation Details without mutating repo, and drills into file diff.
  local ops_count_before_inspect = #(ord.cli.op_log({ limit = 50 }, { repo_root = test_repo, env = test_env }).operations)
  local ops_d_buf, ops_d_win, ops_d_err = ord.ops({ repo_root = test_repo, env = test_env })
  assert_eq(ops_d_err, nil, "ord.ops for drilldown error")
  local ops_d_text = table.concat(vim.api.nvim_buf_get_lines(ops_d_buf, 0, -1, false), "\n")
  assert_ok(ops_d_text:find("<CR> details", 1, true) ~= nil, ":OrdOps footer documents <CR> details")
  assert_ok(ops_d_text:find("R restore", 1, true) ~= nil, ":OrdOps footer documents R restore")

  local row_v2 = find_line_matching(ops_d_buf, ord.cli.short_id(op_v2, 8))
  local row_v2_snap = find_line_matching(ops_d_buf, ord.cli.short_id(op_v2_snap, 8))
  local row_br = find_line_matching(ops_d_buf, ord.cli.short_id(op_br, 8))
  local row_v1 = find_line_matching(ops_d_buf, ord.cli.short_id(op_v1, 8))
  assert_ok(row_v2 and row_v2_snap and row_br and row_v1, "located op_v2, op_v2_snap, op_br, op_v1 rows in :OrdOps")

  -- Press <CR> on op_v2_snap (snapshot with file stat & created revision).
  vim.api.nvim_win_set_cursor(ops_d_win, { row_v2_snap, 0 })
  trigger_buf_keymap(ops_d_buf, "<CR>")
  local op_show_win, op_show_buf = find_win_by_ft("ordinality-op-show")
  assert_ok(op_show_win ~= nil and op_show_buf ~= nil, "<CR> in :OrdOps opened Operation Details window")
  local op_show_text = table.concat(vim.api.nvim_buf_get_lines(op_show_buf, 0, -1, false), "\n")
  assert_ok(op_show_text:find("Operation ", 1, true) ~= nil, "Operation Details header rendered")
  assert_ok(op_show_text:find("Working Copy:", 1, true) ~= nil, "Operation Details shows Working Copy section")
  assert_ok(op_show_text:find("Created Revisions", 1, true) ~= nil, "Operation Details shows Created Revisions section")
  assert_ok(op_show_text:find("drilldown_demo.txt", 1, true) ~= nil, "Operation Details shows changed file")
  local ops_count_after_inspect = #(ord.cli.op_log({ limit = 50 }, { repo_root = test_repo, env = test_env }).operations)
  assert_eq(ops_count_after_inspect, ops_count_before_inspect, "<CR> in :OrdOps did not mutate repository")

  -- Drill down from Operation Details file row into side-by-side diff.
  local file_row_in_op_show = find_line_matching(op_show_buf, "drilldown_demo.txt")
  assert_ok(file_row_in_op_show ~= nil, "found drilldown_demo.txt in Operation Details")
  local tabs_before_diff = #vim.api.nvim_list_tabpages()
  vim.api.nvim_win_set_cursor(op_show_win, { file_row_in_op_show, 0 })
  trigger_buf_keymap(op_show_buf, "<CR>")
  assert_ok(#vim.api.nvim_list_tabpages() > tabs_before_diff, "<CR> in Operation Details opened side-by-side diff tab")
  vim.cmd("tabclose!")
  if vim.api.nvim_win_is_valid(op_show_win) then
    vim.api.nvim_win_close(op_show_win, true)
  end

  -- Also verify branch delta rendering in Operation Details on op_br.
  vim.api.nvim_set_current_win(ops_d_win)
  vim.api.nvim_win_set_cursor(ops_d_win, { row_br, 0 })
  trigger_buf_keymap(ops_d_buf, "<CR>")
  local br_show_win, br_show_buf = find_win_by_ft("ordinality-op-show")
  assert_ok(br_show_win ~= nil and br_show_buf ~= nil, "<CR> on branch op opened Operation Details")
  local br_show_text = table.concat(vim.api.nvim_buf_get_lines(br_show_buf, 0, -1, false), "\n")
  assert_ok(br_show_text:find("Branches (1):", 1, true) ~= nil and br_show_text:find("drill-branch", 1, true) ~= nil, "Operation Details renders branch deltas: " .. br_show_text)
  vim.api.nvim_win_close(br_show_win, true)

  -- 35c. :OrdOps `d` opens Operation Diff against `@`, and `<CR>` on a changed file opens side-by-side diff.
  vim.api.nvim_set_current_win(ops_d_win)
  vim.api.nvim_win_set_cursor(ops_d_win, { row_v1, 0 })
  trigger_buf_keymap(ops_d_buf, "d")
  local op_diff_win, op_diff_buf = find_win_by_ft("ordinality-op-diff")
  assert_ok(op_diff_win ~= nil and op_diff_buf ~= nil, "d in :OrdOps opened Operation Diff against @")
  local op_diff_text = table.concat(vim.api.nvim_buf_get_lines(op_diff_buf, 0, -1, false), "\n")
  assert_ok(op_diff_text:find("Operation Diff", 1, true) ~= nil and op_diff_text:find("→ @", 1, true) ~= nil, "Operation Diff header shows → @")
  assert_ok(op_diff_text:find("drilldown_demo.txt", 1, true) ~= nil, "Operation Diff lists changed file")
  local file_row_in_op_diff = find_line_matching(op_diff_buf, "drilldown_demo.txt")
  assert_ok(file_row_in_op_diff ~= nil, "found drilldown_demo.txt in Operation Diff")
  local tabs_before_op_diff = #vim.api.nvim_list_tabpages()
  vim.api.nvim_win_set_cursor(op_diff_win, { file_row_in_op_diff, 0 })
  trigger_buf_keymap(op_diff_buf, "<CR>")
  assert_ok(#vim.api.nvim_list_tabpages() > tabs_before_op_diff, "<CR> in Operation Diff opened side-by-side diff tab")
  vim.cmd("tabclose!")
  if vim.api.nvim_win_is_valid(op_diff_win) then
    vim.api.nvim_win_close(op_diff_win, true)
  end

  -- 35d. :OrdOps `D` marks source op, clears on same op, and diffs two distinct ops.
  vim.api.nvim_set_current_win(ops_d_win)
  vim.api.nvim_win_set_cursor(ops_d_win, { row_v1, 0 })
  trigger_buf_keymap(ops_d_buf, "D")
  assert_ok(find_line_matching(ops_d_buf, "[from]") ~= nil, "first D marked source operation with [from]")
  -- Pressing D on same row clears mark without opening Operation Diff.
  trigger_buf_keymap(ops_d_buf, "D")
  assert_eq(find_line_matching(ops_d_buf, "[from]"), nil, "second D on same op cleared mark")
  assert_eq(find_win_by_ft("ordinality-op-diff"), nil, "same-op D did not open Operation Diff")
  -- Mark op_v1, move to op_v2, press D -> opens range Operation Diff.
  vim.api.nvim_win_set_cursor(ops_d_win, { row_v1, 0 })
  trigger_buf_keymap(ops_d_buf, "D")
  vim.api.nvim_win_set_cursor(ops_d_win, { row_v2, 0 })
  trigger_buf_keymap(ops_d_buf, "D")
  local range_win, range_buf = find_win_by_ft("ordinality-op-diff")
  assert_ok(range_win ~= nil and range_buf ~= nil, "D across two distinct ops opened Operation Diff")
  local range_text = table.concat(vim.api.nvim_buf_get_lines(range_buf, 0, -1, false), "\n")
  assert_ok(range_text:find("drilldown_demo.txt", 1, true) ~= nil, "range Operation Diff shows changed file")
  assert_ok(range_text:find("drill-branch", 1, true) ~= nil, "range Operation Diff shows branch delta")
  vim.api.nvim_win_close(range_win, true)
  vim.api.nvim_win_close(ops_d_win, true)

  -- 35e. :OrdOps `R` dry-run restore confirmation: cancel leaves repo & sync_after_mutation unchanged; confirm restores & syncs.
  local orig_select_35 = vim.ui.select
  local orig_sync_35 = ord.sync_after_mutation
  local restore_sync_calls = 0
  ord.sync_after_mutation = function(sync_opts, cb)
    restore_sync_calls = restore_sync_calls + 1
    return orig_sync_35(sync_opts, cb)
  end

  local unsaved_file = test_repo .. "/unsaved_restore_guard.txt"
  vim.fn.writefile({ "disk-v1" }, unsaved_file)
  vim.cmd("edit " .. vim.fn.fnameescape(unsaved_file))
  local unsaved_buf = vim.api.nvim_get_current_buf()
  vim.api.nvim_buf_set_lines(unsaved_buf, 0, -1, false, { "unsaved-editor-edit" })
  assert_eq(vim.bo[unsaved_buf].modified, true, "unsaved_buf marked modified")

  vim.cmd("edit! " .. vim.fn.fnameescape(drill_file))
  local drill_buf = vim.api.nvim_get_current_buf()
  assert_eq(vim.bo[drill_buf].modified, false, "drill_buf unmodified")
  assert_eq(#vim.api.nvim_buf_get_lines(drill_buf, 0, -1, false), 2, "drill_buf has 2 lines before restore")

  local on_restore_calls = 0
  local ops_r_buf, ops_r_win, ops_r_err = ord.ops({
    repo_root = test_repo,
    env = test_env,
    on_restore = function(data, r)
      if data and r == test_repo then
        on_restore_calls = on_restore_calls + 1
      end
    end,
  })
  assert_eq(ops_r_err, nil, "ord.ops for restore test error")
  local row_v1_r = find_line_matching(ops_r_buf, ord.cli.short_id(op_v1, 8))
  assert_ok(row_v1_r ~= nil, "found op_v1 row in :OrdOps for restore")

  -- Cancel restore preview on op_v1.
  local ops_before_r_cancel = #(ord.cli.op_log({ limit = 50 }, { repo_root = test_repo, env = test_env }).operations)
  local sync_before_r_cancel = restore_sync_calls
  local r_cancel_prompt = nil
  vim.ui.select = function(items, select_opts, on_choice)
    r_cancel_prompt = select_opts and select_opts.prompt or ""
    on_choice(items[2]) -- Cancel
  end
  vim.api.nvim_win_set_cursor(ops_r_win, { row_v1_r, 0 })
  trigger_buf_keymap(ops_r_buf, "R")
  vim.ui.select = orig_select_35
  assert_ok(r_cancel_prompt and r_cancel_prompt:find("Ordinality Op Restore Preview", 1, true) ~= nil, "R showed dry-run restore preview")
  local ops_after_r_cancel = #(ord.cli.op_log({ limit = 50 }, { repo_root = test_repo, env = test_env }).operations)
  assert_eq(ops_after_r_cancel, ops_before_r_cancel, "canceling R did not mutate operation count")
  assert_eq(restore_sync_calls, sync_before_r_cancel, "canceling R did not call sync_after_mutation")
  assert_eq(on_restore_calls, 0, "canceling R did not call on_restore")

  -- Confirm restore on op_v1: restores drill_file to 1 line, calls sync_after_mutation, preserves unsaved_buf.
  local sync_before_r_confirm = restore_sync_calls
  vim.ui.select = function(items, _, on_choice)
    on_choice(items[1]) -- Confirm
  end
  vim.api.nvim_win_set_cursor(ops_r_win, { row_v1_r, 0 })
  trigger_buf_keymap(ops_r_buf, "R")
  vim.ui.select = orig_select_35
  assert_ok(vim.wait(5000, function()
    local lines = vim.api.nvim_buf_get_lines(drill_buf, 0, -1, false)
    return restore_sync_calls > sync_before_r_confirm
      and on_restore_calls == 1
      and #lines == 1
      and lines[1] == "line-1-initial"
  end, 25), "confirming R restored file, called sync_after_mutation, and reloaded unmodified buffer")
  assert_eq(vim.bo[unsaved_buf].modified, true, "R restore preserved modified flag on unsaved_buf")
  assert_eq(vim.api.nvim_buf_get_lines(unsaved_buf, 0, -1, false)[1], "unsaved-editor-edit", "R restore preserved unsaved edits")
  vim.api.nvim_win_close(ops_r_win, true)
  vim.api.nvim_buf_delete(unsaved_buf, { force = true })
  ord.sync_after_mutation = orig_sync_35

  -- 35f. :OrdEvolog predecessor interdiff default, `m` mode toggle, file diff drill-down, and no-predecessor fallback.
  local evo_inter_file = test_repo .. "/evolog_interdiff.txt"
  vim.fn.writefile({ "evo-v1" }, evo_inter_file)
  local _, evo_st1_err = ord.cli.status({ repo_root = test_repo, env = test_env })
  assert_eq(evo_st1_err, nil, "evolog interdiff initial snapshot error")
  -- Evolve the same working-copy change with a file edit so the predecessor interdiff has a changed file.
  vim.fn.writefile({ "evo-v1", "evo-v2-line" }, evo_inter_file)
  local _, evo_d1_err = ord.describe("evolog interdiff evolved", nil, { repo_root = test_repo, env = test_env })
  assert_eq(evo_d1_err, nil, "evolog interdiff describe error")
  local evo_entries = ord.cli.evolog("@", { repo_root = test_repo, env = test_env })
  assert_ok(evo_entries and #evo_entries.entries >= 2, "evolog has >=2 entries")
  local latest_pred = evo_entries.entries[1].predecessors and evo_entries.entries[1].predecessors[1]
  assert_ok(type(latest_pred) == "string" and #latest_pred > 0, "latest evolog entry has predecessor")

  -- Test cli.diff / cli.diff_async on predecessor -> revision.
  local inter_diff, inter_diff_err = ord.cli.diff({ from = latest_pred, to = evo_entries.entries[1].revision, stat = true }, { repo_root = test_repo, env = test_env })
  assert_eq(inter_diff_err, nil, "cli.diff sync error")
  assert_ok(type(inter_diff.files) == "table", "cli.diff returned files table")

  local diff_async_done, diff_async_data, diff_async_err = false, nil, nil
  ord.cli.diff_async({ from = latest_pred, to = evo_entries.entries[1].revision, stat = true }, { repo_root = test_repo, env = test_env }, function(d, e)
    diff_async_data, diff_async_err = d, e
    diff_async_done = true
  end)
  assert_ok(vim.wait(5000, function() return diff_async_done end, 10), "cli.diff_async completed")
  assert_eq(diff_async_err, nil, "cli.diff_async error")
  assert_ok(type(diff_async_data.files) == "table", "cli.diff_async returned files table")

  local ev_m_buf, ev_m_win, ev_m_err = ord.evolog("@", { repo_root = test_repo, env = test_env })
  assert_eq(ev_m_err, nil, "ord.evolog for mode test error")
  local ev_m_text = table.concat(vim.api.nvim_buf_get_lines(ev_m_buf, 0, -1, false), "\n")
  assert_ok(ev_m_text:find("mode:predecessor", 1, true) ~= nil, ":OrdEvolog defaults to mode:predecessor")

  -- Find an evolog entry with a non-empty predecessor interdiff file list (or row 3).
  local interdiff_entry_row = 3
  for idx, entry in ipairs(evo_entries.entries) do
    local p = entry.predecessors and entry.predecessors[1]
    if type(p) == "string" and p ~= "" then
      local d = ord.cli.diff({ from = p, to = entry.revision, stat = true }, { repo_root = test_repo, env = test_env })
      if d and type(d.files) == "table" and #d.files > 0 then
        interdiff_entry_row = 2 + idx
        break
      end
    end
  end
  vim.api.nvim_win_set_cursor(ev_m_win, { interdiff_entry_row, 0 })
  trigger_buf_keymap(ev_m_buf, "<CR>")
  local idiff_win, idiff_buf = find_win_by_ft("ordinality-evolog-diff")
  assert_ok(idiff_win ~= nil and idiff_buf ~= nil, "<CR> on entry with predecessor opened Evolution Interdiff")
  local idiff_text = table.concat(vim.api.nvim_buf_get_lines(idiff_buf, 0, -1, false), "\n")
  assert_ok(idiff_text:find("Evolution Interdiff", 1, true) ~= nil, "Evolution Interdiff header rendered")
  local evo_file_row = find_line_matching(idiff_buf, "evolog_interdiff.txt")
  assert_ok(evo_file_row ~= nil, "Evolution Interdiff lists evolog_interdiff.txt")
  local tabs_before_evo_diff = #vim.api.nvim_list_tabpages()
  vim.api.nvim_win_set_cursor(idiff_win, { evo_file_row, 0 })
  trigger_buf_keymap(idiff_buf, "<CR>")
  assert_ok(#vim.api.nvim_list_tabpages() > tabs_before_evo_diff, "<CR> in Evolution Interdiff opened side-by-side diff tab")
  vim.cmd("tabclose!")
  if vim.api.nvim_win_is_valid(idiff_win) then
    vim.api.nvim_win_close(idiff_win, true)
  end

  -- Row 4 (oldest entry, no predecessor) -> <CR> falls back cleanly to Revision Details (`ordinality-show`).
  vim.api.nvim_set_current_win(ev_m_win)
  local last_entry_row = 2 + #evo_entries.entries
  vim.api.nvim_win_set_cursor(ev_m_win, { last_entry_row, 0 })
  trigger_buf_keymap(ev_m_buf, "<CR>")
  local fallback_win, fallback_buf = find_win_by_ft("ordinality-show")
  assert_ok(fallback_win ~= nil and fallback_buf ~= nil, "<CR> on entry without predecessor fell back to Revision Details")
  vim.api.nvim_win_close(fallback_win, true)

  -- Press `m` to toggle to parent mode -> footer updates to mode:parent and <CR> on row 3 opens Revision Details.
  vim.api.nvim_set_current_win(ev_m_win)
  trigger_buf_keymap(ev_m_buf, "m")
  local ev_parent_text = table.concat(vim.api.nvim_buf_get_lines(ev_m_buf, 0, -1, false), "\n")
  assert_ok(ev_parent_text:find("mode:parent", 1, true) ~= nil, "m toggled :OrdEvolog to mode:parent")
  vim.api.nvim_win_set_cursor(ev_m_win, { 3, 0 })
  trigger_buf_keymap(ev_m_buf, "<CR>")
  local pshow_win, _ = find_win_by_ft("ordinality-show")
  assert_ok(pshow_win ~= nil, "<CR> in parent mode opened Revision Details")
  vim.api.nvim_win_close(pshow_win, true)
  vim.api.nvim_win_close(ev_m_win, true)

  -- 35g. workflows.open_evolog_async delegates to ui.open_evolog_async with predecessor interdiff & `m` toggle.
  local wf_ev_done, wf_ev_buf, wf_ev_win, wf_ev_err = false, nil, nil, nil
  ord.workflows.open_evolog_async({ revision = "@" }, { repo_root = test_repo, env = test_env }, function(b, w, e)
    wf_ev_buf, wf_ev_win, wf_ev_err = b, w, e
    wf_ev_done = true
  end)
  assert_ok(vim.wait(5000, function() return wf_ev_done end, 10), "workflows.open_evolog_async completed")
  assert_eq(wf_ev_err, nil, "workflows.open_evolog_async error")
  assert_ok(wf_ev_buf and wf_ev_win, "workflows.open_evolog_async opened managed window")
  local wf_ev_text = table.concat(vim.api.nvim_buf_get_lines(wf_ev_buf, 0, -1, false), "\n")
  assert_ok(wf_ev_text:find("mode:predecessor", 1, true) ~= nil, "workflows.open_evolog_async supports predecessor interdiff mode")
  vim.api.nvim_win_close(wf_ev_win, true)

  -- 35h. Stale generation guards on open_op_details_async, open_op_diff_async, and open_evolog_diff_async.
  local stale_op_show_err, fresh_op_show_win, fresh_op_show_done = nil, nil, false
  ord.ui.open_op_details_async(op_v2, { repo_root = test_repo, env = test_env }, function(_, _, e)
    stale_op_show_err = e
  end)
  ord.ui.open_op_details_async(op_v2, { repo_root = test_repo, env = test_env }, function(_, w, e)
    assert_eq(e, nil, "fresh open_op_details_async error")
    fresh_op_show_win = w
    fresh_op_show_done = true
  end)
  assert_ok(vim.wait(5000, function() return fresh_op_show_done and stale_op_show_err ~= nil end, 10), "rapid open_op_details_async settled")
  assert_eq(stale_op_show_err, "stale", "stale open_op_details_async dropped")
  if fresh_op_show_win and vim.api.nvim_win_is_valid(fresh_op_show_win) then
    vim.api.nvim_win_close(fresh_op_show_win, true)
  end

  local stale_op_diff_err, fresh_op_diff_win, fresh_op_diff_done = nil, nil, false
  ord.ui.open_op_diff_async({ from = op_v1, to = op_v2 }, { repo_root = test_repo, env = test_env }, function(_, _, e)
    stale_op_diff_err = e
  end)
  ord.ui.open_op_diff_async({ from = op_v1, to = op_v2 }, { repo_root = test_repo, env = test_env }, function(_, w, e)
    assert_eq(e, nil, "fresh open_op_diff_async error")
    fresh_op_diff_win = w
    fresh_op_diff_done = true
  end)
  assert_ok(vim.wait(5000, function() return fresh_op_diff_done and stale_op_diff_err ~= nil end, 10), "rapid open_op_diff_async settled")
  assert_eq(stale_op_diff_err, "stale", "stale open_op_diff_async dropped")
  if fresh_op_diff_win and vim.api.nvim_win_is_valid(fresh_op_diff_win) then
    vim.api.nvim_win_close(fresh_op_diff_win, true)
  end

  local stale_ev_diff_err, fresh_ev_diff_win, fresh_ev_diff_done = nil, nil, false
  ord.ui.open_evolog_diff_async(evo_entries.entries[1], latest_pred, { repo_root = test_repo, env = test_env }, function(_, _, e)
    stale_ev_diff_err = e
  end)
  ord.ui.open_evolog_diff_async(evo_entries.entries[1], latest_pred, { repo_root = test_repo, env = test_env }, function(_, w, e)
    assert_eq(e, nil, "fresh open_evolog_diff_async error")
    fresh_ev_diff_win = w
    fresh_ev_diff_done = true
  end)
  assert_ok(vim.wait(5000, function() return fresh_ev_diff_done and stale_ev_diff_err ~= nil end, 10), "rapid open_evolog_diff_async settled")
  assert_eq(stale_ev_diff_err, "stale", "stale open_evolog_diff_async dropped")
  if fresh_ev_diff_win and vim.api.nvim_win_is_valid(fresh_ev_diff_win) then
    vim.api.nvim_win_close(fresh_ev_diff_win, true)
  end
end

local ok, err = pcall(run_suite)
cleanup()
if not ok then
  fail(err)
end
vim.cmd("qa!")
