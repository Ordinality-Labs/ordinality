-- Headless tests for picker live previews, caching/stale handling, secondary actions,
-- Snacks.picker backend, config overrides, and :checkhealth diagnostics.

return function(ord, test_repo, test_env, h)
  local assert_eq = h.assert_eq
  local assert_ok = h.assert_ok
  local find_win_by_ft = h.find_win_by_ft
  local assert_has_ordinality_extmarks = h.assert_has_ordinality_extmarks

  local pickers = require("ordinality.pickers")
  local preview = require("ordinality.picker_preview")

  local function with_stubbed_modules(stubs, fn)
    local saved = {}
    local saved_snacks_global = _G.Snacks
    for name, mod in pairs(stubs) do
      saved[name] = package.loaded[name]
      if mod == false then
        package.loaded[name] = nil
      else
        package.loaded[name] = mod
      end
    end
    local ok, err = pcall(fn)
    for name, orig in pairs(saved) do
      package.loaded[name] = orig
    end
    _G.Snacks = saved_snacks_global
    if not ok then
      error(err)
    end
  end

  local function close_wins_by_ft(ft)
    for _, w in ipairs(vim.api.nvim_list_wins()) do
      if vim.api.nvim_win_is_valid(w) then
        local b = vim.api.nvim_win_get_buf(w)
        if vim.bo[b].filetype == ft then
          pcall(vim.api.nvim_win_close, w, true)
        end
      end
    end
  end

  local saved_picker = ord.config.values.picker
  local saved_pickers_cfg = vim.deepcopy(ord.config.values.pickers)

  -- A. Preview formatting (revision + branch + highlights + error/loading).
  do
    local rev_item = {
      revision = "sha384:abcdef1234567890abcdef",
      change_id = "kzvqprstuvwxyz123456",
      signer = "alice@example.com",
      branches = { "main" },
      tags = { "v1.0" },
      description = "Subject line",
    }
    local shown = {
      revision = "sha384:abcdef1234567890abcdef",
      change_id = "kzvqprstuvwxyz123456",
      signer = "alice@example.com",
      time = "2027-01-01T12:00:00Z",
      description = "Subject line\n\nFull body paragraph explaining why.",
      files = {
        { path = "src/new.lua", change = "added", insertions = 10, deletions = 0 },
        { path = "src/old.lua", change = "deleted" },
        { path = "src/renamed.lua", old_path = "src/orig.lua", change = "renamed" },
      },
    }
    local lines, marks = preview.format_preview(rev_item, shown, {
      action_keys = { details = "<C-o>", evolog = "<C-e>", yank = "<C-y>" },
    })
    local text = table.concat(lines, "\n")
    assert_ok(text:find("Full body paragraph explaining why.", 1, true) ~= nil, "preview includes full multi-line description")
    assert_ok(text:find("alice@example.com", 1, true) ~= nil, "preview includes signer")
    assert_ok(text:find("main", 1, true) ~= nil and text:find("tag:v1.0", 1, true) ~= nil, "preview includes refs and tags")
    assert_ok(text:find("Changed Files (3):", 1, true) ~= nil, "preview includes changed-file count")
    assert_ok(text:find("A src/new.lua (+10/-0)", 1, true) ~= nil, "preview formats added file with stats")
    assert_ok(text:find("R src/orig.lua -> src/renamed.lua", 1, true) ~= nil, "preview formats renamed file")
    assert_ok(text:find("<C-o> details", 1, true) ~= nil, "preview includes action keymap footer")

    local tmp_buf = vim.api.nvim_create_buf(false, true)
    preview.apply_to_buffer(tmp_buf, lines, marks)
    assert_has_ordinality_extmarks(tmp_buf, preview.namespace, "picker preview buffer")
    vim.api.nvim_buf_delete(tmp_buf, { force = true })

    local br_lines = preview.format_preview({
      name = "feature/live-preview",
      active = true,
      revision = "sha384:1111222233334444",
      change_id = "abcdefgh12345678",
      upstream = { name = "origin/feature/live-preview", ahead = 2, behind = 1 },
    }, nil, { loading = true })
    local br_text = table.concat(br_lines, "\n")
    assert_ok(br_text:find("* feature/live-preview", 1, true) ~= nil, "branch preview shows active branch ref")
    assert_ok(br_text:find("origin/feature/live-preview (+2/-1)", 1, true) ~= nil, "branch preview shows upstream counts")
    assert_ok(br_text:find("Loading changed files...", 1, true) ~= nil, "loading preview shows loading indicator")

    local err_lines = preview.format_preview(rev_item, nil, { err = "boom" })
    assert_ok(table.concat(err_lines, "\n"):find("Preview error: boom", 1, true) ~= nil, "error preview shows error text")
  end

  -- B. Preview session caching & stale async response discarding.
  do
    local orig_show_async = ord.cli.show_async
    local pending = {}
    local calls = {}
    ord.cli.show_async = function(target, _opts, cb)
      table.insert(calls, target)
      table.insert(pending, { target = target, cb = cb })
    end

    local ok_session, err_session = pcall(function()
      local session = preview.new_session({ repo_root = test_repo, env = test_env }, {})
      local rendered = {}
      local item_a = { revision = "rev-a", change_id = "chg-a", description = "First" }
      local item_b = { revision = "rev-b", change_id = "chg-b", description = "Second" }

      session:load(item_a, function(lines, _marks, meta)
        table.insert(rendered, { text = table.concat(lines, "\n"), meta = meta })
      end)
      assert_eq(#calls, 1, "first highlight invokes show_async")
      assert_eq(rendered[#rendered].meta.loading, true, "first render is loading state")

      -- Rapidly move to rev-b before rev-a finishes.
      session:load(item_b, function(lines, _marks, meta)
        table.insert(rendered, { text = table.concat(lines, "\n"), meta = meta })
      end)
      assert_eq(#calls, 2, "second highlight invokes show_async for rev-b")

      -- Complete rev-b first, then rev-a out of order.
      pending[2].cb({ revision = "rev-b", change_id = "chg-b", description = "Body B", files = {} }, nil)
      local count_after_b = #rendered
      assert_ok(rendered[count_after_b].text:find("Body B", 1, true) ~= nil, "rev-b preview rendered")

      pending[1].cb({ revision = "rev-a", change_id = "chg-a", description = "Body A", files = {} }, nil)
      assert_eq(#rendered, count_after_b, "stale rev-a response was discarded and did not overwrite rev-b")

      -- Moving back to rev-a hits cache without spawning another show_async call.
      local cached_meta = nil
      local cached_text = nil
      session:load(item_a, function(lines, _marks, meta)
        cached_text = table.concat(lines, "\n")
        cached_meta = meta
      end)
      assert_eq(#calls, 2, "cached rev-a did not re-invoke show_async")
      assert_eq(cached_meta.cached, true, "cached rev-a marked cached=true")
      assert_ok(cached_text:find("Body A", 1, true) ~= nil, "cached rev-a rendered full Body A")

      -- Cancel discards in-flight responses.
      local item_c = { revision = "rev-c", change_id = "chg-c" }
      local c_final_called = false
      session:load(item_c, function(_lines, _marks, meta)
        if not meta.loading then
          c_final_called = true
        end
      end)
      session:cancel()
      pending[3].cb({ revision = "rev-c", description = "Body C", files = {} }, nil)
      assert_eq(c_final_called, false, "session:cancel discarded in-flight response")
    end)

    ord.cli.show_async = orig_show_async
    if not ok_session then
      error(err_session)
    end
  end

  -- C. Stubbed Telescope backend: async preview + secondary actions + preview=false.
  do
    local captured_spec = nil
    local selected_entry = nil
    local closed_count = 0
    local mapped_keys = { i = {}, n = {} }

    local telescope_stubs = {
      ["telescope.pickers"] = {
        new = function(_opts, spec)
          captured_spec = spec
          return {
            find = function()
              if spec.finder and spec.finder.results and #spec.finder.results > 0 then
                selected_entry = spec.finder.entry_maker(spec.finder.results[1])
              end
              if spec.attach_mappings then
                spec.attach_mappings(42, function(mode, lhs, cb)
                  mapped_keys[mode] = mapped_keys[mode] or {}
                  mapped_keys[mode][lhs] = cb
                end)
              end
            end,
          }
        end,
      },
      ["telescope.finders"] = {
        new_table = function(t)
          return t
        end,
      },
      ["telescope.config"] = {
        values = {
          generic_sorter = function()
            return {}
          end,
        },
      },
      ["telescope.actions"] = {
        select_default = {
          replace = function(_self, fn)
            mapped_keys.default = fn
          end,
        },
        close = function()
          closed_count = closed_count + 1
        end,
      },
      ["telescope.actions.state"] = {
        get_selected_entry = function()
          return selected_entry
        end,
      },
      ["telescope.previewers"] = {
        new_buffer_previewer = function(cfg)
          return cfg
        end,
      },
    }

    with_stubbed_modules(telescope_stubs, function()
      ord.config.values.picker = "telescope"
      ord.config.values.pickers.preview = true
      local select_called = false
      local ok, err = pickers.pick_revision(function()
        select_called = true
      end, { repo_root = test_repo, env = test_env })
      assert_eq(ok, true, "telescope pick_revision ok")
      assert_eq(err, nil, "telescope pick_revision err")
      assert_ok(captured_spec ~= nil and captured_spec.previewer ~= nil, "telescope picker attached previewer")

      -- Exercise live async previewer against real test_repo `ord show --stat`.
      local pbuf = vim.api.nvim_create_buf(false, true)
      captured_spec.previewer.define_preview({ state = { bufnr = pbuf } }, selected_entry)
      assert_ok(vim.wait(5000, function()
        local txt = table.concat(vim.api.nvim_buf_get_lines(pbuf, 0, -1, false), "\n")
        return txt:find("Changed Files", 1, true) ~= nil or txt:find("(no changed files)", 1, true) ~= nil
      end, 20), "telescope async previewer populated real ord show --stat output")
      assert_has_ordinality_extmarks(pbuf, preview.namespace, "telescope preview buffer")
      vim.api.nvim_buf_delete(pbuf, { force = true })

      -- Secondary action: yank (`<C-y>`) does not trigger on_select.
      assert_ok(type(mapped_keys.i["<C-y>"]) == "function", "telescope mapped <C-y> in insert mode")
      assert_ok(type(mapped_keys.n["<C-y>"]) == "function", "telescope mapped <C-y> in normal mode")
      mapped_keys.i["<C-y>"]()
      assert_eq(select_called, false, "telescope yank action did not trigger on_select")
      assert_eq(vim.fn.getreg('"'), selected_entry.value.change_id, "telescope yank copied change_id")

      -- Secondary action: details (`<C-o>`) opens Revision Details window.
      assert_ok(type(mapped_keys.i["<C-o>"]) == "function", "telescope mapped <C-o> details")
      mapped_keys.i["<C-o>"]()
      assert_eq(select_called, false, "telescope details action did not trigger on_select")
      local show_win, show_buf = find_win_by_ft("ordinality-show")
      assert_ok(show_win ~= nil and show_buf ~= nil, "telescope details opened Revision Details window")
      close_wins_by_ft("ordinality-show")

      -- Secondary action: evolog (`<C-e>`) opens Evolog window asynchronously.
      assert_ok(type(mapped_keys.i["<C-e>"]) == "function", "telescope mapped <C-e> evolog")
      mapped_keys.i["<C-e>"]()
      assert_eq(select_called, false, "telescope evolog action did not trigger on_select")
      assert_ok(vim.wait(5000, function()
        local w = find_win_by_ft("ordinality-evolog")
        return w ~= nil
      end, 20), "telescope evolog opened ordinality-evolog window")
      close_wins_by_ft("ordinality-evolog")

      -- Disabling previews omits telescope previewer.
      captured_spec = nil
      ord.config.values.pickers.preview = false
      local ok2 = pickers.pick_revision(function() end, { repo_root = test_repo, env = test_env })
      assert_eq(ok2, true, "telescope pick_revision with preview=false ok")
      assert_eq(captured_spec.previewer, nil, "telescope omits previewer when pickers.preview=false")
    end)
  end

  -- D. Stubbed fzf-lua backend: key conversion, builtin previewer, and secondary actions.
  do
    assert_eq(preview.to_fzf_key("<C-o>"), "ctrl-o", "to_fzf_key converts <C-o>")
    assert_eq(preview.to_fzf_key("<M-e>"), "alt-e", "to_fzf_key converts <M-e>")
    assert_eq(preview.to_fzf_key("ctrl-y"), "ctrl-y", "to_fzf_key preserves ctrl-y")

    local captured_labels = nil
    local captured_opts = nil
    local BasePreviewer = {}
    BasePreviewer.__index = BasePreviewer
    function BasePreviewer:extend()
      local cls = {}
      cls.__index = cls
      cls.super = self
      setmetatable(cls, { __index = self })
      return cls
    end
    function BasePreviewer:new(o, opts, fzf_win)
      self.o = o
      self.opts = opts
      self.fzf_win = fzf_win
      return self
    end
    function BasePreviewer:gen_winopts()
      return {}
    end

    local fzf_stubs = {
      ["telescope.pickers"] = false,
      ["fzf-lua"] = {
        fzf_exec = function(labels, opts)
          captured_labels = labels
          captured_opts = opts
        end,
      },
      ["fzf-lua.previewer.builtin"] = {
        base = BasePreviewer,
      },
    }

    with_stubbed_modules(fzf_stubs, function()
      ord.config.values.picker = "fzf-lua"
      ord.config.values.pickers.preview = true
      local fzf_selected = false
      local ok = pickers.pick_branch(function()
        fzf_selected = true
      end, { repo_root = test_repo, env = test_env })
      assert_eq(ok, true, "fzf-lua pick_branch ok")
      assert_ok(captured_opts ~= nil and captured_opts.previewer ~= nil, "fzf-lua attached builtin previewer")
      assert_ok(type(captured_opts.actions["ctrl-o"]) == "function", "fzf-lua registered ctrl-o details action")
      assert_ok(type(captured_opts.actions["ctrl-e"]) == "function", "fzf-lua registered ctrl-e evolog action")
      assert_ok(type(captured_opts.actions["ctrl-y"]) == "function", "fzf-lua registered ctrl-y yank action")

      -- Exercise fzf-lua async previewer on first branch label.
      local tmpbuf = vim.api.nvim_create_buf(false, true)
      local set_buf_calls = 0
      local inst = captured_opts.previewer:new({}, {}, {})
      function inst:get_tmp_buffer()
        return tmpbuf
      end
      function inst:set_preview_buf()
        set_buf_calls = set_buf_calls + 1
      end
      inst:populate_preview_buf(captured_labels[1])
      assert_ok(vim.wait(5000, function()
        local txt = table.concat(vim.api.nvim_buf_get_lines(tmpbuf, 0, -1, false), "\n")
        return txt:find("Changed Files", 1, true) ~= nil or txt:find("(no changed files)", 1, true) ~= nil
      end, 20), "fzf-lua async previewer populated real branch ord show --stat output")
      assert_ok(set_buf_calls >= 2, "fzf-lua previewer updated preview buffer for loading and loaded states")
      vim.api.nvim_buf_delete(tmpbuf, { force = true })

      -- Secondary yank action does not trigger on_select.
      captured_opts.actions["ctrl-y"]({ captured_labels[1] })
      assert_eq(fzf_selected, false, "fzf-lua yank did not trigger on_select")

      -- Preview disabled omits previewer and hides preview window.
      captured_opts = nil
      ord.config.values.pickers.preview = false
      pickers.pick_branch(function() end, { repo_root = test_repo, env = test_env })
      assert_eq(captured_opts.previewer, nil, "fzf-lua omits previewer when pickers.preview=false")
      assert_eq(captured_opts.winopts.preview.hidden, "hidden", "fzf-lua hides preview when disabled")
    end)
  end

  -- E. Stubbed Snacks.picker backend: auto-detection, explicit config, live preview, actions, health.
  do
    local captured_snacks_opts = nil
    local snacks_stubs = {
      ["telescope.pickers"] = false,
      ["fzf-lua"] = false,
      ["snacks.picker"] = {
        pick = function(opts)
          captured_snacks_opts = opts
        end,
      },
    }

    with_stubbed_modules(snacks_stubs, function()
      -- Auto-detection selects Snacks.picker when Telescope and fzf-lua are absent.
      ord.config.values.picker = "auto"
      ord.config.values.pickers.preview = true
      ord.config.values.pickers.actions = { details = "<C-o>", evolog = "<C-e>", yank = "<C-k>" }
      local snacks_selected_item = nil
      local ok = pickers.pick_revision(function(item)
        snacks_selected_item = item
      end, { repo_root = test_repo, env = test_env })
      assert_eq(ok, true, "picker=auto detected snacks.picker")
      assert_ok(captured_snacks_opts ~= nil, "snacks.picker.pick was invoked")
      assert_ok(type(captured_snacks_opts.preview) == "function", "snacks.picker attached async preview function")
      assert_ok(captured_snacks_opts.win.input.keys["<C-k>"] ~= nil, "snacks.picker applied custom yank key <C-k>")

      -- Exercise live preview callback into a scratch buffer.
      local sbuf = vim.api.nvim_create_buf(false, true)
      captured_snacks_opts.preview({ buf = sbuf, item = captured_snacks_opts.items[1] })
      assert_ok(vim.wait(5000, function()
        local txt = table.concat(vim.api.nvim_buf_get_lines(sbuf, 0, -1, false), "\n")
        return txt:find("Changed Files", 1, true) ~= nil or txt:find("(no changed files)", 1, true) ~= nil
      end, 20), "snacks.picker preview populated real ord show --stat output")
      assert_has_ordinality_extmarks(sbuf, preview.namespace, "snacks preview buffer")
      vim.api.nvim_buf_delete(sbuf, { force = true })

      -- Secondary yank action via custom key does not trigger confirm/on_select.
      local closed = false
      local fake_picker = {
        close = function()
          closed = true
        end,
      }
      captured_snacks_opts.actions.ordinality_yank(fake_picker, captured_snacks_opts.items[1])
      assert_eq(closed, true, "snacks secondary action closed picker")
      assert_eq(snacks_selected_item, nil, "snacks secondary action did not call on_select")
      assert_eq(vim.fn.getreg('"'), captured_snacks_opts.items[1].item.change_id, "snacks yank copied change_id")

      -- Confirm calls on_select.
      captured_snacks_opts.confirm(fake_picker, captured_snacks_opts.items[1])
      assert_eq(snacks_selected_item, captured_snacks_opts.items[1].item, "snacks confirm invoked on_select")

      -- Explicit picker = "snacks" with preview = false disables preview.
      captured_snacks_opts = nil
      ord.config.values.picker = "snacks"
      ord.config.values.pickers.preview = false
      pickers.pick_revision(function() end, { repo_root = test_repo, env = test_env })
      assert_eq(captured_snacks_opts.preview, "none", "snacks preview disabled sets preview='none'")
      assert_eq(captured_snacks_opts.layout.preview, false, "snacks preview disabled sets layout.preview=false")

      -- :checkhealth reports snacks.picker available when installed.
      local reports = { ok = {}, info = {}, warn = {}, error = {}, start = {} }
      local orig_health = vim.health
      vim.health = {
        start = function(m) table.insert(reports.start, m) end,
        ok = function(m) table.insert(reports.ok, m) end,
        info = function(m) table.insert(reports.info, m) end,
        warn = function(m) table.insert(reports.warn, m) end,
        error = function(m) table.insert(reports.error, m) end,
      }
      local h_ok, h_err = pcall(require("ordinality.health").check)
      vim.health = orig_health
      assert_ok(h_ok, "health.check with snacks stubbed ok: " .. tostring(h_err))
      local saw_snacks_ok = false
      for _, msg in ipairs(reports.ok) do
        if msg:find("snacks.picker", 1, true) then
          saw_snacks_ok = true
          break
        end
      end
      assert_ok(saw_snacks_ok, "health.check reported snacks.picker available")
    end)
  end

  -- F. Fallback to vim.ui.select when no fuzzy-finder plugin is installed, plus health info check.
  do
    with_stubbed_modules({
      ["telescope.pickers"] = false,
      ["fzf-lua"] = false,
      ["snacks.picker"] = false,
      ["snacks"] = false,
    }, function()
      _G.Snacks = nil
      ord.config.values.picker = "auto"
      local orig_select = vim.ui.select
      local fallback_called = false
      vim.ui.select = function(items, _opts, on_choice)
        fallback_called = true
        on_choice(items[1])
      end
      local chosen = nil
      local ok, err = pickers.pick_revision(function(rev)
        chosen = rev
      end, { repo_root = test_repo, env = test_env })
      vim.ui.select = orig_select
      assert_eq(ok, true, "vim.ui.select fallback ok")
      assert_eq(err, nil, "vim.ui.select fallback err")
      assert_eq(fallback_called, true, "vim.ui.select fallback invoked when no picker plugin installed")
      assert_ok(chosen ~= nil and chosen.revision ~= nil, "vim.ui.select fallback passed selected revision")

      -- Health reports snacks.picker not installed as info.
      local reports = { ok = {}, info = {}, warn = {}, error = {}, start = {} }
      local orig_health = vim.health
      vim.health = {
        start = function(m) table.insert(reports.start, m) end,
        ok = function(m) table.insert(reports.ok, m) end,
        info = function(m) table.insert(reports.info, m) end,
        warn = function(m) table.insert(reports.warn, m) end,
        error = function(m) table.insert(reports.error, m) end,
      }
      require("ordinality.health").check()
      vim.health = orig_health
      local saw_snacks_info = false
      for _, msg in ipairs(reports.info) do
        if msg:find("snacks.picker not installed", 1, true) then
          saw_snacks_info = true
          break
        end
      end
      assert_ok(saw_snacks_info, "health.check reported snacks.picker not installed info")
    end)
  end

  ord.config.values.picker = saved_picker
  ord.config.values.pickers = saved_pickers_cfg
end
