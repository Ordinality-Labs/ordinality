return function(ctx)
  local ord = ctx.ord
  local test_repo = ctx.test_repo
  local test_env = ctx.test_env
  local async_file = ctx.async_file
  local assert_eq = ctx.assert_eq
  local assert_ok = ctx.assert_ok
  local trigger_buf_keymap = ctx.trigger_buf_keymap
  local find_line_matching = ctx.find_line_matching
  local assert_has_ordinality_extmarks = ctx.assert_has_ordinality_extmarks
  local with_input_stub = ctx.with_input_stub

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
    local ocr = nil
    for _, km in ipairs(omaps) do
      if km.lhs == "<CR>" then
        ocr = km.callback
        break
      end
    end
    assert_ok(type(ocr) == "function", ":OrdOps registered <CR> handler")
    vim.ui.select = function(items, _, on_choice)
      on_choice(items[1]) -- Confirm undo of the switch op
    end
    ocr()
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
end
