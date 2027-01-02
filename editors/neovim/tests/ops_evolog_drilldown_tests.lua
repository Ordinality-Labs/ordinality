-- 35. CLI wrappers (op_show, op_diff, op_restore, diff), :OrdOps drill-downs & restore, and :OrdEvolog interdiffs.
return function(ord, test_repo, test_env, helpers)
  local assert_eq = helpers.assert_eq
  local assert_ok = helpers.assert_ok
  local trigger_buf_keymap = helpers.trigger_buf_keymap
  local find_line_matching = helpers.find_line_matching
  local find_win_by_ft = helpers.find_win_by_ft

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
