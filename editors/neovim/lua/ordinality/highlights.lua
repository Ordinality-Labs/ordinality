local M = {}

---@type table<string, vim.api.keyset.highlight>
M.groups = {
  OrdinalityHeader = { default = true, link = "Title" },
  OrdinalitySeparator = { default = true, link = "FloatBorder" },
  OrdinalitySection = { default = true, link = "Label" },
  OrdinalityFooter = { default = true, link = "Comment" },
  OrdinalityWorkingCopy = { default = true, link = "DiagnosticOk" },
  OrdinalityConflict = { default = true, link = "DiagnosticError" },
  OrdinalityMerge = { default = true, link = "DiagnosticInfo" },
  OrdinalityGlyph = { default = true, link = "Comment" },
  OrdinalityChangeId = { default = true, link = "Identifier" },
  OrdinalityRevisionId = { default = true, link = "Constant" },
  OrdinalityRef = { default = true, link = "Special" },
  OrdinalityTag = { default = true, link = "Tag" },
  OrdinalityAdded = { default = true, link = "DiffAdd" },
  OrdinalityModified = { default = true, link = "DiffChange" },
  OrdinalityDeleted = { default = true, link = "DiffDelete" },
  OrdinalityDate = { default = true, link = "Number" },
  OrdinalitySigner = { default = true, link = "Type" },
  OrdinalityDim = { default = true, link = "Comment" },
  OrdinalityKey = { default = true, link = "SpecialKey" },
  OrdinalityProvenanceTrusted = { default = true, link = "DiagnosticOk" },
  OrdinalityProvenanceAgent = { default = true, link = "DiagnosticInfo" },
  OrdinalityProvenanceUntrusted = { default = true, link = "DiagnosticWarn" },
  OrdinalityProvenanceRevoked = { default = true, link = "DiagnosticError" },
  OrdinalityProvenanceWorkingCopy = { default = true, link = "OrdinalityWorkingCopy" },
  OrdinalityProvenanceUnknown = { default = true, link = "OrdinalityDim" },
  OrdinalityConflictHeader = { default = true, link = "DiagnosticWarn" },
  OrdinalityConflictOurs = { default = true, link = "DiffAdd" },
  OrdinalityConflictBase = { default = true, link = "DiffChange" },
  OrdinalityConflictTheirs = { default = true, link = "DiffText" },
  OrdinalityConflictMulti = { default = true, link = "DiffChange" },
  OrdinalityConflictHint = { default = true, link = "Comment" },
}

--- Define all default linkable `Ordinality*` highlight groups.
--- Uses `default = true` so user colorschemes and overrides take precedence.
function M.setup()
  for group, spec in pairs(M.groups) do
    vim.api.nvim_set_hl(0, group, spec)
  end
end

return M
