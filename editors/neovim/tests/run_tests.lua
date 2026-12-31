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
  for _, name in ipairs({ "OrdStatus", "OrdBlame", "OrdHistory", "OrdLog", "OrdSave", "OrdDescribe", "OrdSwitch", "OrdUndo" }) do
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

  -- 6. Undo last operation.
  local undo_data, undo_err = ord.undo({}, { repo_root = test_repo, env = test_env })
  assert_eq(undo_err, nil, "undo error")
  assert_ok(undo_data ~= nil, "undo returned data")

  -- 7. Linkable default Ordinality* highlight groups (and user override preservation).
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

  -- 8. Side-by-side diff filetype detection (known, nil, single-sided) and `q` tab close.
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

  -- 9. :OrdStatus highlights + interactive keymaps (y, ?, r, o, w, d, u).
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

  trigger_buf_keymap(s2_buf, "u")
  local undone = vim.wait(5000, function()
    local log_res = ord.cli.log({ revision = "@", all = false, limit = 1 }, { repo_root = test_repo, env = test_env })
    return log_res and log_res.revisions and log_res.revisions[1]
      and log_res.revisions[1].description ~= "describe via status keymap"
  end, 25)
  assert_ok(undone, "u in status undid last operation")
  vim.api.nvim_win_close(s2_win, true)

  -- 10. :OrdHistory highlights + y/r keymaps.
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

  -- 11. :OrdLog highlights + `<CR>` Revision Details -> `<CR>` syntax diff drill-down + d/s/y keymaps.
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

  -- 12. Async loading (`async = true`) and safe cancellation when window closes early.
  local a_buf, a_win, a_err = ord.status({ repo_root = test_repo, env = test_env, async = true })
  assert_eq(a_err, nil, "async status open error")
  assert_ok(a_buf and a_win, "async status opened immediately")
  vim.api.nvim_win_close(a_win, true)
  vim.wait(300, function() return false end)
  assert_eq(vim.api.nvim_buf_is_valid(a_buf), false, "closed async status buffer wiped cleanly")

  io.stdout:write("OK: all editors/neovim headless tests passed\n")
end

local ok, err = pcall(run_suite)
cleanup()
if not ok then
  fail(err)
end
vim.cmd("qa!")
