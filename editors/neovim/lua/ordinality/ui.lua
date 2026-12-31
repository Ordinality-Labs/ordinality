local diff = require("ordinality.ui.diff")
local history = require("ordinality.ui.history")
local log = require("ordinality.ui.log")
local ops = require("ordinality.ui.ops")
local status = require("ordinality.ui.status")
local window = require("ordinality.ui.window")

local M = {}

M.namespace = window.namespace
M.open_scratch_window = window.open_scratch_window

M.open_file_diff = diff.open_file_diff
M.open_file_diff_async = diff.open_file_diff_async

M.open_status = status.open_status
M.open_status_async = status.open_status_async

M.open_file_history = history.open_file_history
M.open_file_history_async = history.open_file_history_async
M.open_revision_details = history.open_revision_details

M.open_log = log.open_log
M.open_log_async = log.open_log_async

M.format_undo_preview = ops.format_undo_preview
M.confirm_undo = ops.confirm_undo
M.confirm_undo_async = ops.confirm_undo_async
M.open_ops = ops.open_ops
M.open_ops_async = ops.open_ops_async

return M
