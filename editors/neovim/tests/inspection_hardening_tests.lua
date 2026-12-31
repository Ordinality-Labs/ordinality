return function(ctx)
  local ord = ctx.ord
  local test_repo = ctx.test_repo
  local test_env = ctx.test_env
  local tmp_base = ctx.tmp_base
  local assert_eq = ctx.assert_eq
  local assert_ok = ctx.assert_ok
  local trigger_buf_keymap = ctx.trigger_buf_keymap
  local find_line_matching = ctx.find_line_matching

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
