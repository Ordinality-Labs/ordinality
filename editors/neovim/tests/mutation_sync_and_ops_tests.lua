return function(ctx)
  local ord = ctx.ord
  local test_repo = ctx.test_repo
  local test_env = ctx.test_env
  local assert_eq = ctx.assert_eq
  local assert_ok = ctx.assert_ok
  local trigger_buf_keymap = ctx.trigger_buf_keymap
  local find_line_matching = ctx.find_line_matching
  local assert_has_ordinality_extmarks = ctx.assert_has_ordinality_extmarks
  local with_input_stub = ctx.with_input_stub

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

  -- `<CR>` confirmed undo invokes sync_after_mutation, on_mutation, on_undo, and refreshes in place.
  local first_op_before_cr = vim.api.nvim_buf_get_lines(ops_buf, 2, 3, false)[1]
  local sync_before_ops_cr = sync_calls
  vim.api.nvim_win_set_cursor(ops_win, { 3, 0 })
  vim.ui.select = function(items, _, on_choice)
    on_choice(items[1]) -- Confirm
  end
  trigger_buf_keymap(ops_buf, "<CR>")
  assert_ok(vim.wait(5000, function()
    return sync_calls > sync_before_ops_cr
      and ops_on_mut_calls == 1
      and ops_on_undo_calls == 1
      and vim.api.nvim_buf_get_lines(ops_buf, 2, 3, false)[1] ~= first_op_before_cr
  end, 25), ":OrdOps <CR> ran undo, called sync_after_mutation + on_mutation + on_undo, and refreshed in place")
  vim.ui.select = orig_select
  assert_ok(vim.api.nvim_win_is_valid(ops_win), ":OrdOps window remained open after in-place refresh")
  vim.api.nvim_win_close(ops_win, true)

  ord.sync_after_mutation = orig_sync
end
