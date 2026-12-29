import {
  DescribeData,
  RebaseData,
  RevisionConflict,
  SquashData,
  SwitchData,
} from "./types";

export type ValidationErrorFactory = (command: string, message: string) => Error;

function describeType(value: unknown): string {
  if (value === null) {
    return "null";
  }
  if (Array.isArray(value)) {
    return "array";
  }
  return typeof value;
}

function asRecord(
  command: string,
  value: unknown,
  label: string,
  makeError: ValidationErrorFactory
): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw makeError(
      command,
      `unexpected ${command} payload: expected ${label} to be an object, got ${describeType(value)}`
    );
  }
  return value as Record<string, unknown>;
}

function expectBoolean(
  command: string,
  obj: Record<string, unknown>,
  field: string,
  makeError: ValidationErrorFactory
): boolean {
  const value = obj[field];
  if (typeof value !== "boolean") {
    throw makeError(
      command,
      `unexpected ${command} payload: expected '${field}' to be a boolean, got ${describeType(value)}`
    );
  }
  return value;
}

function expectString(
  command: string,
  obj: Record<string, unknown>,
  field: string,
  makeError: ValidationErrorFactory
): string {
  const value = obj[field];
  if (typeof value !== "string") {
    throw makeError(
      command,
      `unexpected ${command} payload: expected '${field}' to be a string, got ${describeType(value)}`
    );
  }
  return value;
}

function expectNumber(
  command: string,
  obj: Record<string, unknown>,
  field: string,
  makeError: ValidationErrorFactory
): number {
  const value = obj[field];
  if (typeof value !== "number" || Number.isNaN(value)) {
    throw makeError(
      command,
      `unexpected ${command} payload: expected '${field}' to be a number, got ${describeType(value)}`
    );
  }
  return value;
}

function expectStringArray(
  command: string,
  value: unknown,
  field: string,
  makeError: ValidationErrorFactory
): string[] {
  if (!Array.isArray(value)) {
    throw makeError(
      command,
      `unexpected ${command} payload: expected '${field}' to be an array of strings, got ${describeType(value)}`
    );
  }
  for (let i = 0; i < value.length; i += 1) {
    if (typeof value[i] !== "string") {
      throw makeError(
        command,
        `unexpected ${command} payload: expected '${field}[${i}]' to be a string, got ${describeType(value[i])}`
      );
    }
  }
  return value as string[];
}

function validateRevisionConflicts(
  command: string,
  value: unknown,
  makeError: ValidationErrorFactory
): RevisionConflict[] {
  if (!Array.isArray(value)) {
    throw makeError(
      command,
      `unexpected ${command} payload: expected 'conflicts' to be an array of conflict objects, got ${describeType(value)}`
    );
  }
  for (let i = 0; i < value.length; i += 1) {
    const entry = asRecord(command, value[i], `'conflicts[${i}]'`, makeError);
    if (
      entry.revision !== undefined &&
      entry.revision !== null &&
      typeof entry.revision !== "string"
    ) {
      throw makeError(
        command,
        `unexpected ${command} payload: expected 'conflicts[${i}].revision' to be a string or null, got ${describeType(entry.revision)}`
      );
    }
    if (
      entry.is_working_copy !== undefined &&
      typeof entry.is_working_copy !== "boolean"
    ) {
      throw makeError(
        command,
        `unexpected ${command} payload: expected 'conflicts[${i}].is_working_copy' to be a boolean, got ${describeType(entry.is_working_copy)}`
      );
    }
    expectStringArray(command, entry.paths, `conflicts[${i}].paths`, makeError);
  }
  return value as RevisionConflict[];
}

export function validateSwitchData(
  data: unknown,
  makeError: ValidationErrorFactory
): SwitchData {
  const obj = asRecord("switch", data, "data", makeError);
  expectBoolean("switch", obj, "dry_run", makeError);
  const head = asRecord("switch", obj.head, "'head'", makeError);
  expectString("switch", head, "state", makeError);
  expectBoolean("switch", obj, "created_branch", makeError);
  expectString("switch", obj, "revision", makeError);
  expectString("switch", obj, "change_id", makeError);
  expectBoolean("switch", obj, "carried_edits", makeError);
  expectStringArray("switch", obj.conflicts, "conflicts", makeError);

  if (obj.updated !== undefined) {
    expectNumber("switch", obj, "updated", makeError);
  }
  if (obj.removed !== undefined) {
    expectNumber("switch", obj, "removed", makeError);
  }
  if (obj.paths !== undefined) {
    if (!Array.isArray(obj.paths)) {
      throw makeError(
        "switch",
        `unexpected switch payload: expected 'paths' to be an array, got ${describeType(obj.paths)}`
      );
    }
    for (let i = 0; i < obj.paths.length; i += 1) {
      const entry = asRecord("switch", obj.paths[i], `'paths[${i}]'`, makeError);
      expectString("switch", entry, "path", makeError);
      expectString("switch", entry, "action", makeError);
    }
  }
  return obj as unknown as SwitchData;
}

export function validateDescribeData(
  data: unknown,
  makeError: ValidationErrorFactory
): DescribeData {
  const obj = asRecord("describe", data, "data", makeError);
  expectBoolean("describe", obj, "dry_run", makeError);
  expectString("describe", obj, "change_prefix", makeError);
  expectString("describe", obj, "revision_prefix", makeError);
  expectString("describe", obj, "description", makeError);
  expectNumber("describe", obj, "replayed_descendants", makeError);
  validateRevisionConflicts("describe", obj.conflicts, makeError);
  return obj as unknown as DescribeData;
}

export function validateSquashData(
  data: unknown,
  makeError: ValidationErrorFactory
): SquashData {
  const obj = asRecord("squash", data, "data", makeError);
  expectBoolean("squash", obj, "dry_run", makeError);
  expectString("squash", obj, "source_change_prefix", makeError);
  expectString("squash", obj, "dest_change_prefix", makeError);
  expectString("squash", obj, "dest_revision_prefix", makeError);
  validateRevisionConflicts("squash", obj.conflicts, makeError);
  return obj as unknown as SquashData;
}

export function validateRebaseData(
  data: unknown,
  makeError: ValidationErrorFactory
): RebaseData {
  const obj = asRecord("rebase", data, "data", makeError);
  expectBoolean("rebase", obj, "dry_run", makeError);
  expectBoolean("rebase", obj, "noop", makeError);
  expectNumber("rebase", obj, "rebased_count", makeError);
  validateRevisionConflicts("rebase", obj.conflicts, makeError);
  return obj as unknown as RebaseData;
}
