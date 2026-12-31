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
  -- Trigger <CR> on the first operation row (line 3) and cancel after verifying dry-run preview.
  local ops_cr_preview = nil
  vim.ui.select = function(items, opts, on_choice)
    ops_cr_preview = opts.prompt or ""
    on_choice(items[2]) -- Cancel
  end
  vim.api.nvim_win_set_cursor(ops_win, { 3, 0 })
  local cr_maps = vim.api.nvim_buf_get_keymap(ops_buf, "n")
  local cr_cb = nil
  for _, km in ipairs(cr_maps) do
    if km.lhs == "<CR>" then
      cr_cb = km.callback
      break
    end
  end
  assert_ok(type(cr_cb) == "function", "ops browser registered <CR> keymap")
  cr_cb()
  vim.ui.select = orig_select
  assert_ok(ops_cr_preview and ops_cr_preview:find("Ordinality Undo Preview", 1, true) ~= nil, "ops <CR> previewed undo")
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

  -- Helper to find <CR> callback on a scratch buffer.
  local function find_cr_callback(buf)
    for _, km in ipairs(vim.api.nvim_buf_get_keymap(buf, "n")) do
      if km.lhs == "<CR>" then
        return km.callback
      end
    end
    return nil
  end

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

  -- 13. Multi-line commit description in :OrdLog and embedded newlines in open_scratch_window.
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
  local ml_log_lines = vim.api.nvim_buf_get_lines(ml_log_buf, 0, -1, false)
  local ml_row = nil
  for i, line in ipairs(ml_log_lines) do
    if line:find("multiline subject", 1, true) then
      ml_row = i
      break
    end
  end
  assert_ok(ml_row ~= nil, "found multiline commit row in :OrdLog")
  vim.api.nvim_win_set_cursor(ml_log_win, { ml_row, 0 })
  local ml_cr = find_cr_callback(ml_log_buf)
  assert_ok(type(ml_cr) == "function", ":OrdLog registered <CR> keymap")
  local ml_notices = with_captured_notify(function()
    ml_cr()
  end)
  assert_eq(#ml_notices, 0, ":OrdLog <CR> on multiline commit produced no errors")
  local detail_buf = vim.api.nvim_get_current_buf()
  local detail_win = vim.api.nvim_get_current_win()
  assert_eq(vim.bo[detail_buf].filetype, "ordinality-show", "Revision Details window opened")
  local detail_text = table.concat(vim.api.nvim_buf_get_lines(detail_buf, 0, -1, false), "\n")
  assert_ok(detail_text:find("multiline subject", 1, true) ~= nil, "detail contains subject")
  assert_ok(detail_text:find("body line two", 1, true) ~= nil, "detail contains body line two")
  assert_ok(detail_text:find("body line three", 1, true) ~= nil, "detail contains body line three")
  vim.api.nvim_win_close(detail_win, true)
  vim.api.nvim_win_close(ml_log_win, true)

  -- 14. Rename-aware :OrdHistory diffs (added, pre-rename modified, and rename commits).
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
  local rh_lines = vim.api.nvim_buf_get_lines(rh_buf, 0, -1, false)
  local rh_cr = find_cr_callback(rh_buf)
  assert_ok(type(rh_cr) == "function", ":OrdHistory registered <CR> keymap")

  local function find_row(lines_tbl, needle)
    for i, line in ipairs(lines_tbl) do
      if line:find(needle, 1, true) then
        return i
      end
    end
    return nil
  end

  -- 14a. Rename commit: left has hist_old v2, right has hist_new v3.
  local rename_row = find_row(rh_lines, "hist rename old to new")
  assert_ok(rename_row ~= nil, "found rename commit row in :OrdHistory")
  vim.api.nvim_win_set_cursor(rh_win, { rename_row, 0 })
  local rename_notices = with_captured_notify(function()
    rh_cr()
  end)
  assert_eq(#rename_notices, 0, "rename commit diff produced no error notifications")
  local diff_wins = vim.api.nvim_tabpage_list_wins(0)
  assert_eq(#diff_wins, 2, "rename commit opened 2 diff windows")
  local left_content = table.concat(vim.api.nvim_buf_get_lines(vim.api.nvim_win_get_buf(diff_wins[1]), 0, -1, false), "\n")
  local right_content = table.concat(vim.api.nvim_buf_get_lines(vim.api.nvim_win_get_buf(diff_wins[2]), 0, -1, false), "\n")
  assert_ok(left_content:find("v2 line 2", 1, true) ~= nil, "rename diff left has pre-rename v2 content")
  assert_ok(right_content:find("v3 renamed line", 1, true) ~= nil, "rename diff right has post-rename v3 content")
  vim.cmd("tabclose")

  -- 14b. Pre-rename modified commit: left has hist_old v1, right has hist_old v2.
  local edit_row = find_row(rh_lines, "hist edit old")
  assert_ok(edit_row ~= nil, "found pre-rename edit commit row in :OrdHistory")
  vim.api.nvim_set_current_win(rh_win)
  vim.api.nvim_win_set_cursor(rh_win, { edit_row, 0 })
  local edit_notices = with_captured_notify(function()
    rh_cr()
  end)
  assert_eq(#edit_notices, 0, "pre-rename edit diff produced no error notifications")
  local edit_wins = vim.api.nvim_tabpage_list_wins(0)
  assert_eq(#edit_wins, 2, "pre-rename edit opened 2 diff windows")
  local edit_left = table.concat(vim.api.nvim_buf_get_lines(vim.api.nvim_win_get_buf(edit_wins[1]), 0, -1, false), "\n")
  local edit_right = table.concat(vim.api.nvim_buf_get_lines(vim.api.nvim_win_get_buf(edit_wins[2]), 0, -1, false), "\n")
  assert_ok(edit_left:find("v1 line 2", 1, true) ~= nil, "pre-rename edit diff left has v1 content")
  assert_ok(edit_right:find("v2 line 2", 1, true) ~= nil, "pre-rename edit diff right has v2 content")
  vim.cmd("tabclose")

  -- 14c. Pre-rename added commit: left is empty, right has hist_old v1, zero errors.
  local add_row = find_row(rh_lines, "hist add old")
  assert_ok(add_row ~= nil, "found pre-rename add commit row in :OrdHistory")
  vim.api.nvim_set_current_win(rh_win)
  vim.api.nvim_win_set_cursor(rh_win, { add_row, 0 })
  local add_notices = with_captured_notify(function()
    rh_cr()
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

  -- 15. cli.file_show error handling, empty tracked file, :OrdStatus added/deleted diffs, and open_file_diff abort.
  -- 15a. Empty tracked file (exit 0, empty stdout) returns {}, nil.
  local empty_file = test_repo .. "/empty.txt"
  vim.fn.writefile({}, empty_file)
  local _, empty_save_err = ord.save("add empty file", { repo_root = test_repo, env = test_env })
  assert_eq(empty_save_err, nil, "save empty file error")
  local empty_lines, empty_show_err = ord.cli.file_show("empty.txt", "@-", { repo_root = test_repo, env = test_env })
  assert_eq(empty_show_err, nil, "empty tracked file must not return error")
  assert_ok(type(empty_lines) == "table" and #empty_lines == 0, "empty tracked file returns empty table")

  -- 15b. Missing path at valid revision returns nil, err.
  local miss_lines, miss_err = ord.cli.file_show("does_not_exist.txt", "@-", { repo_root = test_repo, env = test_env })
  assert_eq(miss_lines, nil, "missing path returns nil lines")
  assert_ok(type(miss_err) == "string" and miss_err ~= "", "missing path returns non-empty error")

  -- 15c. Invalid revision returns nil, err.
  local badrev_lines, badrev_err = ord.cli.file_show("empty.txt", "nonexistent_rev_xyz", { repo_root = test_repo, env = test_env })
  assert_eq(badrev_lines, nil, "invalid revision returns nil lines")
  assert_ok(type(badrev_err) == "string" and badrev_err ~= "", "invalid revision returns non-empty error")

  -- 15d. Missing executable returns nil, err via pcall.
  local orig_exec = ord.config.values.executable
  ord.config.values.executable = "/nonexistent/ord-does-not-exist"
  local noexec_lines, noexec_err = ord.cli.file_show("empty.txt", "@-", { repo_root = test_repo, env = test_env })
  ord.config.values.executable = orig_exec
  assert_eq(noexec_lines, nil, "missing executable returns nil lines")
  assert_ok(type(noexec_err) == "string" and noexec_err ~= "", "missing executable returns non-empty error")

  -- 15e. open_file_diff aborts tab creation and notifies on CLI error.
  local tabs_before = #vim.api.nvim_list_tabpages()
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
  assert_eq(#vim.api.nvim_list_tabpages(), tabs_before, "open_file_diff did not open empty tab on error")
  assert_ok(#diff_err_notices >= 1 and diff_err_notices[1].level == vim.log.levels.ERROR, "open_file_diff notified at ERROR level")

  -- 15f. :OrdStatus <CR> on added and deleted files renders existing side vs empty side with zero errors.
  local status_added = test_repo .. "/status_added.txt"
  vim.fn.writefile({ "brand new added line" }, status_added)
  vim.fn.delete(ml_file)

  local st2_buf, st2_win, st2_err = ord.status({ repo_root = test_repo, env = test_env })
  assert_eq(st2_err, nil, "status for added/deleted error")
  local st2_lines = vim.api.nvim_buf_get_lines(st2_buf, 0, -1, false)
  local st2_cr = find_cr_callback(st2_buf)
  assert_ok(type(st2_cr) == "function", ":OrdStatus registered <CR> keymap")

  local added_row = find_row(st2_lines, "status_added.txt")
  assert_ok(added_row ~= nil, "found added file row in :OrdStatus")
  vim.api.nvim_win_set_cursor(st2_win, { added_row, 0 })
  local st_add_notices = with_captured_notify(function()
    st2_cr()
  end)
  assert_eq(#st_add_notices, 0, ":OrdStatus <CR> on added file produced no errors")
  local st_add_wins = vim.api.nvim_tabpage_list_wins(0)
  assert_eq(#st_add_wins, 2, ":OrdStatus added file opened 2 diff windows")
  assert_eq(table.concat(vim.api.nvim_buf_get_lines(vim.api.nvim_win_get_buf(st_add_wins[1]), 0, -1, false), "\n"), "", "added file left buffer is empty")
  assert_ok(table.concat(vim.api.nvim_buf_get_lines(vim.api.nvim_win_get_buf(st_add_wins[2]), 0, -1, false), "\n"):find("brand new added line", 1, true) ~= nil, "added file right buffer has new content")
  vim.cmd("tabclose")

  local deleted_row = find_row(st2_lines, "multiline.txt")
  assert_ok(deleted_row ~= nil, "found deleted file row in :OrdStatus")
  vim.api.nvim_set_current_win(st2_win)
  vim.api.nvim_win_set_cursor(st2_win, { deleted_row, 0 })
  local st_del_notices = with_captured_notify(function()
    st2_cr()
  end)
  assert_eq(#st_del_notices, 0, ":OrdStatus <CR> on deleted file produced no errors")
  local st_del_wins = vim.api.nvim_tabpage_list_wins(0)
  assert_eq(#st_del_wins, 2, ":OrdStatus deleted file opened 2 diff windows")
  assert_ok(table.concat(vim.api.nvim_buf_get_lines(vim.api.nvim_win_get_buf(st_del_wins[1]), 0, -1, false), "\n"):find("ml content", 1, true) ~= nil, "deleted file left buffer has previous content")
  assert_eq(table.concat(vim.api.nvim_buf_get_lines(vim.api.nvim_win_get_buf(st_del_wins[2]), 0, -1, false), "\n"), "", "deleted file right buffer is empty")
  vim.cmd("tabclose")
  vim.api.nvim_win_close(st2_win, true)

  -- 16. :OrdPick error notifications outside a repository and on empty revision lists.
  local outside_dir = tmp_base .. "/outside_repo"
  vim.fn.mkdir(outside_dir, "p")
  local prev_cwd = vim.fn.getcwd()
  vim.cmd("enew!")
  vim.cmd("cd " .. vim.fn.fnameescape(outside_dir))
  local pick_out_notices = with_captured_notify(function()
    vim.cmd("OrdPick")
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

  io.stdout:write("OK: all editors/neovim headless tests passed\n")
end

local ok, err = pcall(run_suite)
cleanup()
if not ok then
  fail(err)
end
vim.cmd("qa!")
