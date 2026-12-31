# Ordinality Neovim Plugin (`ordinality.nvim`)

Dependency-light Neovim 0.10+ Lua plugin for [Ordinality](https://github.com/Ordinality-Labs/ordinality), backed strictly by `ord --json` (`ordinality.cli.v1`) using standard `vim.system` and `vim.json` APIs.

## Requirements

- Neovim `0.10+` (`vim.system`, `vim.json`)
- `ord` CLI on your `PATH` (or configured via `executable`)
- Optional: [`telescope.nvim`](https://github.com/nvim-telescope/telescope.nvim) or [`fzf-lua`](https://github.com/ibhagwan/fzf-lua) for fuzzy revision pickers (falls back to built-in `vim.ui.select` when neither is installed)

## Installation

### [`lazy.nvim`](https://github.com/folke/lazy.nvim)

```lua
{
  "Ordinality-Labs/ordinality",
  subdir = "editors/neovim",
  config = function()
    require("ordinality").setup({
      executable = "ord",
      lock_timeout = "5s",
      log_limit = 50,
      picker = "auto", -- "auto" | "telescope" | "fzf-lua" | "select"
      keymaps = {
        enabled = true,
        prefix = "<leader>o",
      },
    })
  end,
}
```

### Local checkout / native `pack`

```bash
mkdir -p ~/.local/share/nvim/site/pack/ordinality/start
ln -s /path/to/ordinality/editors/neovim ~/.local/share/nvim/site/pack/ordinality/start/ordinality.nvim
```

## Commands

| Command | Description |
| --- | --- |
| `:OrdStatus` | Open floating working-copy status window (`<CR>` diff, `o` open, `r` refresh, `w` save, `d` describe, `u` undo, `y` yank, `?` help, `q` close) |
| `:OrdBlame` | Toggle inline virtual-text blame annotations (`Change ID · signer · date`) on the active buffer |
| `:OrdHistory [path]` | Open rename-following per-file history (`ord log --follow --json`); `<CR>` opens syntax-highlighted diff vs parent |
| `:OrdLog [rev]` | Open repository revision log with DAG glyphs and ref badges (`<CR>` revision details + file diff drill-down, `s` switch, `d` describe, `y` yank, `r` refresh) |
| `:OrdSave [message]` | Save working copy changes via `ord save -m <msg> --non-interactive --json` |
| `:OrdDescribe [message]` | Update the active revision description via `ord describe -m <msg> --json` |
| `:OrdSwitch [target]` | Switch to a branch or revision via `ord switch --json` |
| `:OrdUndo [op_id]` | Undo the last operation (or specific operation ID) via `ord undo --json` |
| `:OrdPick` | Fuzzy-pick a revision via Telescope, fzf-lua, or `vim.ui.select` |

## Floating Window Keymaps & Highlights

- Shared window keymaps: `<CR>` inspect/diff, `o` open file in previous window, `r` async refresh in place, `y` yank path or change ID, `?` toggle keymap legend, `q` close window (and closes side-by-side diff tabs cleanly).
- Side-by-side diffs detect the target file's filetype via `vim.filetype.match` for syntax/Treesitter highlighting.
- All floating windows use default linkable `Ordinality*` highlight groups (`default = true`, e.g. `OrdinalityHeader`, `OrdinalityWorkingCopy`, `OrdinalityConflict`, `OrdinalityAdded`, `OrdinalityModified`, `OrdinalityDeleted`, `OrdinalityRef`, `OrdinalityTag`, `OrdinalityFooter`) that can be overridden by any colorscheme.

## Optional Default Keymaps

When `keymaps.enabled = true` (default prefix `<leader>o`):

- `<leader>os` — Status
- `<leader>ob` — Toggle inline blame
- `<leader>oh` — Per-file history (`--follow`)
- `<leader>ol` — Revision log
- `<leader>ow` — Save working copy
- `<leader>od` — Describe change
- `<leader>ou` — Undo last operation

## Running Headless Automated Tests

```bash
# Uses target/debug/ord by default (or set ORD_BIN=/path/to/ord)
./editors/neovim/tests/run.sh
```
