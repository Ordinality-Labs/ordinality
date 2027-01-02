-- Headless Neovim tests for inline conflict parsing, highlights, navigation, and per-hunk take actions.
return function(ord, test_repo, test_env, helpers)
  local assert_eq = helpers.assert_eq
  local assert_ok = helpers.assert_ok
  local ci = ord.conflicts.inline

  -- 1. Highlight groups are defined with default = true and preserve user overrides.
  for _, group in ipairs({
    "OrdinalityConflictHeader",
    "OrdinalityConflictOurs",
    "OrdinalityConflictBase",
    "OrdinalityConflictTheirs",
    "OrdinalityConflictMulti",
    "OrdinalityConflictHint",
  }) do
    assert_ok(ord.highlights.groups[group] ~= nil, "expected highlight spec: " .. group)
    assert_eq(ord.highlights.groups[group].default, true, group .. " must set default = true")
    local hl = vim.api.nvim_get_hl(0, { name = group })
    assert_ok(type(hl) == "table" and next(hl) ~= nil, group .. " is defined in Neovim")
  end
  vim.api.nvim_set_hl(0, "OrdinalityConflictHeader", { fg = 0x123456, bold = true })
  ord.highlights.setup()
  local custom_hdr = vim.api.nvim_get_hl(0, { name = "OrdinalityConflictHeader", link = false })
  assert_eq(custom_hdr.fg, 0x123456, "user override on OrdinalityConflictHeader preserved")

  -- 2. Parse all four Ordinality conflict formats (merge, rebase, undo-run, multi-sided) + CRLF.
  local merge_lines = {
    "header",
    "<<<<<<< ours\r",
    "ours-1",
    "||||||| base",
    "base-1",
    "=======",
    "theirs-1",
    ">>>>>>> theirs",
    "middle",
    "<<<<<<< ours",
    "ours-2",
    "=======",
    "theirs-2",
    ">>>>>>> theirs",
  }
  local blocks, err = ci.parse_lines(merge_lines)
  assert_eq(err, nil, "merge parse err")
  assert_eq(#blocks, 2, "merge block count")
  assert_eq(blocks[1].kind, "merge", "block 1 kind")
  assert_eq(blocks[1].hunk_index, 1, "block 1 hunk_index")
  assert_eq(blocks[1].start_line, 2, "block 1 start_line")
  assert_eq(blocks[1].end_line, 8, "block 1 end_line")
  assert_eq(table.concat(blocks[1].available_sides, ","), "ours,base,theirs", "block 1 sides")
  assert_eq(#blocks[1].sections, 3, "block 1 has 3 sections")
  assert_eq(blocks[1].sections[1].hl_group, "OrdinalityConflictOurs", "ours hl")
  assert_eq(blocks[1].sections[2].hl_group, "OrdinalityConflictBase", "base hl")
  assert_eq(blocks[1].sections[3].hl_group, "OrdinalityConflictTheirs", "theirs hl")
  assert_eq(blocks[2].hunk_index, 2, "block 2 hunk_index")
  assert_eq(table.concat(blocks[2].available_sides, ","), "ours,theirs", "block 2 without base sides")

  local rebase_lines = {
    "<<<<<<< ours (destination)",
    "dest line",
    "||||||| base",
    "base line",
    "=======",
    "rebased line",
    ">>>>>>> theirs (rebased)",
  }
  local r_blocks, r_err = ci.parse_lines(rebase_lines)
  assert_eq(r_err, nil, "rebase parse err")
  assert_eq(#r_blocks, 1, "rebase block count")
  assert_eq(r_blocks[1].kind, "rebase", "rebase kind")
  assert_eq(table.concat(r_blocks[1].available_sides, ","), "ours,base,theirs", "rebase sides")

  local undo_lines = {
    "<<<<<<< current",
    "cur line",
    "||||||| after agent run",
    "after line",
    "=======",
    "before line",
    ">>>>>>> before agent run",
  }
  local u_blocks, u_err = ci.parse_lines(undo_lines)
  assert_eq(u_err, nil, "undo-run parse err")
  assert_eq(#u_blocks, 1, "undo-run block count")
  assert_eq(u_blocks[1].kind, "undo-run", "undo-run kind")
  assert_eq(table.concat(u_blocks[1].available_sides, ","), "current,after,before", "undo-run sides")

  local multi_lines = {
    "<<<<<<< conflict (3 sides)",
    "+++++++ side 1",
    "one",
    "------- base 1",
    "orig",
    "+++++++ side 2",
    "two",
    "+++++++ side 3",
    "three",
    ">>>>>>> conflict ends",
  }
  local m_blocks, m_err = ci.parse_lines(multi_lines)
  assert_eq(m_err, nil, "multi parse err")
  assert_eq(#m_blocks, 1, "multi block count")
  assert_eq(m_blocks[1].kind, "multi", "multi kind")
  assert_eq(m_blocks[1].sides_count, 3, "multi sides_count")
  assert_eq(table.concat(m_blocks[1].available_sides, ","), "side-1,base-1,side-2,side-3", "multi sides")
  assert_eq(m_blocks[1].sections[1].hl_group, "OrdinalityConflictMulti", "multi side hl")
  assert_eq(m_blocks[1].sections[2].hl_group, "OrdinalityConflictBase", "multi base hl")

  -- 3. Fail-closed parsing on malformed markers.
  local malformed_cases = {
    nested = {
      "<<<<<<< ours",
      "<<<<<<< ours",
      "a",
      "=======",
      "b",
      ">>>>>>> theirs",
      ">>>>>>> theirs",
    },
    mismatched_end = {
      "<<<<<<< ours",
      "a",
      "=======",
      "b",
      ">>>>>>> theirs (rebased)",
    },
    unclosed = {
      "<<<<<<< ours",
      "a",
      "=======",
      "b",
    },
    stray_sep = {
      "hello",
      "=======",
      "world",
    },
    end_before_sep = {
      "<<<<<<< ours",
      "a",
      ">>>>>>> theirs",
    },
    multi_wrong_count = {
      "<<<<<<< conflict (3 sides)",
      "+++++++ side 1",
      "a",
      "+++++++ side 2",
      "b",
      ">>>>>>> conflict ends",
    },
  }
  for name, lines in pairs(malformed_cases) do
    local bad_blocks, bad_err = ci.parse_lines(lines)
    assert_eq(#bad_blocks, 0, "malformed case " .. name .. " must return 0 blocks")
    assert_ok(type(bad_err) == "string" and #bad_err > 0, "malformed case " .. name .. " must return error")
  end

  -- 4. Extmark placement, virtual-text hints, clearing on malformed edit, and config toggles.
  local scratch = vim.api.nvim_create_buf(true, false)
  vim.api.nvim_set_current_buf(scratch)
  vim.api.nvim_buf_set_lines(scratch, 0, -1, false, merge_lines)
  local parsed_buf = ord.refresh_conflicts(scratch)
  assert_eq(#parsed_buf, 2, "refresh_conflicts returned 2 blocks")

  local marks = vim.api.nvim_buf_get_extmarks(scratch, ord.conflicts.inline_namespace, 0, -1, { details = true })
  local hl_seen = {}
  local vt_count = 0
  for _, m in ipairs(marks) do
    local d = m[4] or {}
    if d.line_hl_group then
      hl_seen[d.line_hl_group] = (hl_seen[d.line_hl_group] or 0) + 1
    end
    if d.virt_text and #d.virt_text > 0 then
      vt_count = vt_count + 1
      assert_eq(d.virt_text[1][2], "OrdinalityConflictHint", "virtual text uses OrdinalityConflictHint")
    end
  end
  assert_ok((hl_seen.OrdinalityConflictHeader or 0) >= 7, "header extmarks placed")
  assert_ok((hl_seen.OrdinalityConflictOurs or 0) >= 2, "ours extmarks placed")
  assert_ok((hl_seen.OrdinalityConflictBase or 0) >= 1, "base extmarks placed")
  assert_ok((hl_seen.OrdinalityConflictTheirs or 0) >= 2, "theirs extmarks placed")
  assert_eq(vt_count, 2, "virtual text hint placed on both conflict blocks")

  -- 5. Hunk navigation (OrdConflictNext / OrdConflictPrev) with wrap-around.
  vim.api.nvim_win_set_cursor(0, { 1, 0 })
  vim.cmd("OrdConflictNext")
  assert_eq(vim.api.nvim_win_get_cursor(0)[1], 2, "OrdConflictNext jumped to hunk 1")
  vim.cmd("OrdConflictNext")
  assert_eq(vim.api.nvim_win_get_cursor(0)[1], 10, "OrdConflictNext jumped to hunk 2")
  vim.cmd("OrdConflictNext")
  assert_eq(vim.api.nvim_win_get_cursor(0)[1], 2, "OrdConflictNext wrapped to hunk 1")
  vim.cmd("OrdConflictPrev")
  assert_eq(vim.api.nvim_win_get_cursor(0)[1], 10, "OrdConflictPrev wrapped to hunk 2")
  vim.cmd("OrdConflictPrev")
  assert_eq(vim.api.nvim_win_get_cursor(0)[1], 2, "OrdConflictPrev jumped to hunk 1")

  -- Malformed edit clears stale extmarks.
  vim.api.nvim_buf_set_lines(scratch, 0, -1, false, malformed_cases.unclosed)
  ord.refresh_conflicts(scratch)
  local cleared_marks = vim.api.nvim_buf_get_extmarks(scratch, ord.conflicts.inline_namespace, 0, -1, {})
  assert_eq(#cleared_marks, 0, "malformed markers cleared stale extmarks")

  -- Config toggles disable virtual_text or highlights cleanly.
  local orig_cfg = vim.deepcopy(ord.config.values.conflicts)
  ord.config.values.conflicts.virtual_text = false
  vim.api.nvim_buf_set_lines(scratch, 0, -1, false, multi_lines)
  ord.refresh_conflicts(scratch)
  local no_vt_marks = vim.api.nvim_buf_get_extmarks(scratch, ord.conflicts.inline_namespace, 0, -1, { details = true })
  local found_multi_hl = false
  for _, m in ipairs(no_vt_marks) do
    assert_eq(m[4].virt_text, nil, "virtual_text = false suppresses hints")
    if m[4].line_hl_group == "OrdinalityConflictMulti" then
      found_multi_hl = true
    end
  end
  assert_ok(found_multi_hl, "multi-sided highlight applied when highlights = true")
  ord.config.values.conflicts = orig_cfg
  vim.api.nvim_buf_delete(scratch, { force = true })

  -- 6. Real multi-hunk conflict in an isolated repo: guards (modified, malformed, invalid side) + per-hunk take & reload.
  local iso_base = vim.fn.tempname()
  local iso_repo = iso_base .. "/repo"
  vim.fn.mkdir(iso_repo, "p")
  local ord_bin = ord.config.values.executable
  local init_res = vim.system({ ord_bin, "-C", iso_repo, "init", "--non-interactive" }, {
    text = true,
    env = test_env,
  }):wait()
  assert_eq(init_res.code, 0, "isolated repo init exit code: " .. (init_res.stderr or ""))

  local mfile = iso_repo .. "/multi_hunk_conflict.txt"
  vim.fn.writefile({
    "line-1-base",
    "ctx-a",
    "ctx-b",
    "ctx-c",
    "ctx-d",
    "ctx-e",
    "line-2-base",
  }, mfile)
  local _, b_err = ord.save("multi-hunk base", { repo_root = iso_repo, env = test_env })
  assert_eq(b_err, nil, "multi-hunk base save error")

  local _, sw1_err = ord.cli.switch("inline-hunk-a", { create = true }, { repo_root = iso_repo, env = test_env })
  assert_eq(sw1_err, nil, "switch -c inline-hunk-a error")
  vim.fn.writefile({
    "line-1-side-a",
    "ctx-a",
    "ctx-b",
    "ctx-c",
    "ctx-d",
    "ctx-e",
    "line-2-side-a",
  }, mfile)
  local _, s1_err = ord.save("multi-hunk side-a", { repo_root = iso_repo, env = test_env })
  assert_eq(s1_err, nil, "save multi-hunk side-a error")

  local _, sw2_err = ord.cli.switch("main", {}, { repo_root = iso_repo, env = test_env })
  assert_eq(sw2_err, nil, "switch main error")
  vim.fn.writefile({
    "line-1-side-b",
    "ctx-a",
    "ctx-b",
    "ctx-c",
    "ctx-d",
    "ctx-e",
    "line-2-side-b",
  }, mfile)
  local _, s2_err = ord.save("multi-hunk side-b", { repo_root = iso_repo, env = test_env })
  assert_eq(s2_err, nil, "save multi-hunk side-b error")

  local _, sw3_err = ord.cli.switch("inline-hunk-a", {}, { repo_root = iso_repo, env = test_env })
  assert_eq(sw3_err, nil, "switch inline-hunk-a error")
  local _, reb_err = ord.cli.rebase({ destination = "main" }, { repo_root = iso_repo, env = test_env })
  assert_eq(reb_err, nil, "rebase multi-hunk error")

  vim.cmd("edit " .. vim.fn.fnameescape(mfile))
  local mbuf = vim.api.nvim_get_current_buf()
  local mblocks, merr = ord.refresh_conflicts(mbuf)
  assert_eq(merr, nil, "real conflict file parsed cleanly")
  assert_eq(#mblocks, 2, "real conflict file has 2 hunks")

  -- Guard: modified buffer aborts without calling CLI.
  local orig_resolve_take = ord.cli.resolve_take_async
  local cli_called = 0
  ord.cli.resolve_take_async = function(...)
    cli_called = cli_called + 1
    return orig_resolve_take(...)
  end

  vim.api.nvim_win_set_cursor(0, { mblocks[1].start_line, 0 })
  vim.bo[mbuf].modified = true
  local mod_err = nil
  ord.conflict_take_async("ours", { bufnr = mbuf, repo_root = iso_repo }, function(_, e)
    mod_err = e
  end)
  assert_ok(type(mod_err) == "string" and mod_err:find("unsaved", 1, true) ~= nil, "modified buffer guard rejected take")
  assert_eq(cli_called, 0, "modified buffer guard did not call CLI")
  vim.bo[mbuf].modified = false

  -- Guard: invalid side for rebase hunk aborts without calling CLI.
  local bad_side_err = nil
  ord.conflict_take_async("before", { bufnr = mbuf, repo_root = iso_repo }, function(_, e)
    bad_side_err = e
  end)
  assert_ok(type(bad_side_err) == "string" and bad_side_err:find("Invalid side", 1, true) ~= nil, "invalid side rejected")
  assert_eq(cli_called, 0, "invalid side guard did not call CLI")

  -- Guard: malformed buffer aborts without calling CLI.
  local orig_lines = vim.api.nvim_buf_get_lines(mbuf, 0, -1, false)
  vim.api.nvim_buf_set_lines(mbuf, 0, -1, false, malformed_cases.unclosed)
  vim.bo[mbuf].modified = false
  local mal_err = nil
  ord.conflict_take_async("ours", { bufnr = mbuf, repo_root = iso_repo }, function(_, e)
    mal_err = e
  end)
  assert_ok(type(mal_err) == "string" and mal_err:find("Malformed", 1, true) ~= nil, "malformed block rejected")
  assert_eq(cli_called, 0, "malformed block guard did not call CLI")
  vim.api.nvim_buf_set_lines(mbuf, 0, -1, false, orig_lines)
  vim.bo[mbuf].modified = false

  -- Restore real CLI wrapper and verify --hunk dispatch on hunk #1.
  local dispatched_opts = nil
  ord.cli.resolve_take_async = function(take_opts, c_opts, cb)
    dispatched_opts = take_opts
    return orig_resolve_take(take_opts, c_opts, cb)
  end

  vim.api.nvim_win_set_cursor(0, { mblocks[1].start_line, 0 })
  local take1_done, take1_err = false, nil
  ord.conflict_take_async("ours", { bufnr = mbuf, repo_root = iso_repo }, function(_, e)
    take1_err = e
    take1_done = true
  end)
  assert_ok(vim.wait(5000, function() return take1_done end, 20), "conflict_take_async hunk 1 settled")
  assert_eq(take1_err, nil, "conflict_take_async hunk 1 error")
  assert_ok(dispatched_opts ~= nil, "dispatched take_opts recorded")
  assert_eq(dispatched_opts.side, "ours", "dispatched side = ours")
  assert_eq(dispatched_opts.hunk, 1, "dispatched hunk = 1")
  assert_eq(dispatched_opts.paths[1], "multi_hunk_conflict.txt", "dispatched path")

  -- Buffer should reload and now have 1 remaining conflict hunk (hunk 2 intact).
  assert_ok(vim.wait(5000, function()
    local rem = ord.refresh_conflicts(mbuf)
    return #rem == 1
  end, 25), "after resolving hunk 1, buffer reloaded with 1 remaining hunk")

  local after_hunk1_text = table.concat(vim.api.nvim_buf_get_lines(mbuf, 0, -1, false), "\n")
  assert_ok(after_hunk1_text:find("line-1-side-b", 1, true) ~= nil, "hunk 1 resolved to destination (ours)")
  assert_ok(after_hunk1_text:find("line-2-side-a", 1, true) ~= nil, "hunk 2 still present")

  -- Resolve remaining hunk via OrdConflictPick (vim.ui.select stub).
  local rem_blocks = ord.refresh_conflicts(mbuf)
  vim.api.nvim_win_set_cursor(0, { rem_blocks[1].start_line, 0 })
  local orig_select = vim.ui.select
  local picked_items = nil
  vim.ui.select = function(items, _, on_choice)
    picked_items = items
    on_choice("theirs")
  end
  local pick_done, pick_err = false, nil
  ord.conflict_pick_async({ bufnr = mbuf, repo_root = iso_repo }, function(_, e)
    pick_err = e
    pick_done = true
  end)
  vim.ui.select = orig_select
  assert_ok(vim.wait(5000, function() return pick_done end, 20), "conflict_pick_async settled")
  assert_eq(pick_err, nil, "conflict_pick_async error")
  assert_eq(table.concat(picked_items or {}, ","), "ours,base,theirs", "picker offered valid rebase sides")
  assert_eq(dispatched_opts.side, "theirs", "picker dispatched theirs")
  assert_eq(dispatched_opts.hunk, 1, "picker dispatched hunk 1 for remaining hunk")

  assert_ok(vim.wait(5000, function()
    local rem = ord.refresh_conflicts(mbuf)
    return #rem == 0
  end, 25), "after resolving second hunk, 0 conflict blocks remain")
  assert_eq(#vim.api.nvim_buf_get_extmarks(mbuf, ord.conflicts.inline_namespace, 0, -1, {}), 0, "all inline extmarks cleared")

  ord.cli.resolve_take_async = orig_resolve_take
  vim.api.nvim_buf_delete(mbuf, { force = true })
  pcall(vim.fn.delete, iso_base, "rf")

  -- 7. Opt-in keymaps registered under keymaps.enabled = true without colliding with ]c/[c/<leader>oc.
  ord.setup({ executable = ord_bin, lock_timeout = "5s", keymaps = { enabled = true, prefix = "<leader>o" } })
  local leader = vim.g.mapleader or "\\"
  local km_next = vim.fn.maparg("]x", "n", false, true)
  local km_prev = vim.fn.maparg("[x", "n", false, true)
  local km_pick = vim.fn.maparg(leader .. "ox", "n", false, true)
  local km_diff_next = vim.fn.maparg("]c", "n", false, true)
  assert_eq(km_next.desc, "Ordinality: Next Conflict Hunk", "]x mapped")
  assert_eq(km_prev.desc, "Ordinality: Previous Conflict Hunk", "[x mapped")
  assert_eq(km_pick.desc, "Ordinality: Pick Conflict Hunk Side", "<leader>ox mapped")
  assert_eq(km_diff_next.desc, "Ordinality: Next Hunk", "]c diff hunk mapping preserved")
  pcall(vim.keymap.del, "n", "]x")
  pcall(vim.keymap.del, "n", "[x")
  pcall(vim.keymap.del, "n", "<leader>ox")
  ord.setup({ executable = ord_bin, lock_timeout = "5s", keymaps = { enabled = false } })
end
