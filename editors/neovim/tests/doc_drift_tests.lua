-- Headless drift tests for highlight group definitions/usage, Vimdoc highlight table parity,
-- user command documentation, default keymap documentation, and config snippet coverage.

return function(ord, plugin_root, ord_bin, cmds, h)
  local assert_eq = h.assert_eq
  local assert_ok = h.assert_ok

  -- Drift check 1: Every highlight group in highlights.groups uses default = true and is defined,
  -- and no Lua file under lua/ordinality/ references an undefined Ordinality* highlight group.
  local defined_hl = ord.highlights.groups
  local defined_hl_count = 0
  for group, spec in pairs(defined_hl) do
    defined_hl_count = defined_hl_count + 1
    assert_eq(spec.default, true, "highlight group " .. group .. " must set default = true")
    local hl = vim.api.nvim_get_hl(0, { name = group })
    assert_ok(type(hl) == "table" and next(hl) ~= nil, "highlight group " .. group .. " must be defined in Neovim")
  end
  assert_ok(defined_hl_count > 0, "highlights.groups must not be empty")

  local non_hl_identifiers = {
    OrdinalityNvim = true, -- augroup name in init.lua
  }
  local lua_files = vim.fn.glob(plugin_root .. "/lua/ordinality/*.lua", false, true)
  assert_ok(#lua_files > 0, "expected Lua modules under lua/ordinality/")
  for _, path in ipairs(lua_files) do
    local lines = vim.fn.readfile(path)
    for lnum, line in ipairs(lines) do
      if not line:match("^%s*%-%-") then
        for _, name in line:gmatch("([\"'])(Ordinality[A-Z][A-Za-z0-9_]*)%1") do
          if not non_hl_identifiers[name] then
            assert_ok(
              defined_hl[name] ~= nil,
              string.format("undefined highlight group %s referenced at %s:%d", name, path, lnum)
            )
          end
        end
      end
    end
  end

  -- Drift check 2: doc/ordinality.txt highlight table matches highlights.groups 1-to-1.
  local vimdoc_lines = vim.fn.readfile(plugin_root .. "/doc/ordinality.txt")
  local vimdoc_text = table.concat(vimdoc_lines, "\n")
  local in_highlights_section = false
  local doc_hl = {}
  local doc_hl_count = 0
  for _, line in ipairs(vimdoc_lines) do
    if line:find("*ordinality-highlights*", 1, true) then
      in_highlights_section = true
    elseif in_highlights_section and line:match("^=+") then
      break
    elseif in_highlights_section then
      local group, link = line:match("^%s+`(Ordinality[A-Za-z0-9_]+)`%s+`([A-Za-z0-9_]+)`%s*$")
      if group and link then
        assert_eq(doc_hl[group], nil, "duplicate highlight group in doc/ordinality.txt: " .. group)
        doc_hl[group] = link
        doc_hl_count = doc_hl_count + 1
      end
    end
  end
  assert_eq(doc_hl_count, defined_hl_count, "doc/ordinality.txt highlight group count must match highlights.groups")
  for group, spec in pairs(defined_hl) do
    assert_eq(doc_hl[group], spec.link, "doc/ordinality.txt default link mismatch for " .. group)
  end
  for group, _ in pairs(doc_hl) do
    assert_ok(defined_hl[group] ~= nil, "doc/ordinality.txt documents undefined highlight group: " .. group)
  end

  -- Drift check 3: Every user command in plugin/ordinality.lua is registered and documented
  -- in both README.md and doc/ordinality.txt.
  local readme_text = table.concat(vim.fn.readfile(plugin_root .. "/README.md"), "\n")
  local function has_command_doc(text, cmd_name)
    return text:find(":" .. cmd_name .. "[^%w_]") ~= nil or text:match(":" .. cmd_name .. "$") ~= nil
  end

  local plugin_lines = vim.fn.readfile(plugin_root .. "/plugin/ordinality.lua")
  local plugin_commands = {}
  for _, line in ipairs(plugin_lines) do
    local cmd_name = line:match('nvim_create_user_command%(%s*"(Ord[A-Za-z0-9_]+)"')
    if cmd_name then
      table.insert(plugin_commands, cmd_name)
    end
  end
  assert_ok(#plugin_commands >= 34, "expected at least 34 user commands in plugin/ordinality.lua, got " .. tostring(#plugin_commands))
  for _, name in ipairs(plugin_commands) do
    assert_ok(cmds[name] ~= nil, "user command :" .. name .. " registered in Neovim")
    assert_ok(has_command_doc(readme_text, name), "README.md missing documented user command :" .. name)
    assert_ok(has_command_doc(vimdoc_text, name), "doc/ordinality.txt missing documented user command :" .. name)
  end

  -- Drift check 4: Every default keymap registered when keymaps.enabled = true is documented
  -- in both README.md and doc/ordinality.txt, and config keys/tables are documented.
  ord.setup({ executable = ord_bin, lock_timeout = "5s", keymaps = { enabled = true, prefix = "<leader>o" } })
  local leader = vim.g.mapleader or "\\"
  local registered_keymaps = {}
  local raw_lhs_to_del = {}
  for _, km in ipairs(vim.api.nvim_get_keymap("n")) do
    if type(km.desc) == "string" and km.desc:sub(1, 12) == "Ordinality: " then
      table.insert(raw_lhs_to_del, km.lhs)
      local display_lhs = km.lhs
      if leader ~= "" and display_lhs:sub(1, #leader) == leader then
        display_lhs = "<leader>" .. display_lhs:sub(#leader + 1)
      end
      table.insert(registered_keymaps, display_lhs)
    end
  end
  for _, lhs in ipairs(raw_lhs_to_del) do
    pcall(vim.keymap.del, "n", lhs)
  end
  ord.setup({ executable = ord_bin, lock_timeout = "5s", keymaps = { enabled = false } })

  assert_ok(#registered_keymaps >= 20, "expected at least 20 default keymaps, got " .. tostring(#registered_keymaps))
  for _, lhs in ipairs(registered_keymaps) do
    assert_ok(readme_text:find("`" .. lhs .. "`", 1, true) ~= nil, "README.md missing documented default keymap " .. lhs)
    assert_ok(vimdoc_text:find("`" .. lhs .. "`", 1, true) ~= nil, "doc/ordinality.txt missing documented default keymap " .. lhs)
  end

  for top_key, _ in pairs(ord.config.defaults) do
    assert_ok(readme_text:find(top_key .. " =", 1, true) ~= nil, "README.md setup snippet missing config key: " .. top_key)
    assert_ok(vimdoc_text:find(top_key .. " =", 1, true) ~= nil, "doc/ordinality.txt setup snippet missing config key: " .. top_key)
  end
  assert_ok(readme_text:find("show_provenance = true", 1, true) ~= nil, "README.md must document blame.show_provenance = true")
  assert_ok(vimdoc_text:find("show_provenance = true", 1, true) ~= nil, "doc/ordinality.txt must document blame.show_provenance = true")
end
