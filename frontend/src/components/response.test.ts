import { describe, expect, it } from "vitest";
import type { ExecutionDetail, StepRun } from "../lib/types";
import { canRollback, defaultParams, needsApproval, statusLabel, stepSummary } from "./response";
import { stripComputed } from "../pages/ResponsePage";

const step = (over: Partial<StepRun>): StepRun => ({
  id: "s", position: 0, action: "assign", name: "Assign", params: {}, requires_approval: false, continue_on_error: false,
  status: "succeeded", decided_by_name: null, decided_at: null, decision_reason: "", completed_by_name: null, output: {},
  reversible: false, error: null, started_at: null, finished_at: null, ...over,
});

const run = (status: ExecutionDetail["status"], steps: StepRun[]): ExecutionDetail => ({
  id: "e", playbook_id: "p", playbook_name: "PB", playbook_version: 1, target_type: "alert", target_id: "a", target_label: "A",
  mode: "manual", status, reason: "", requested_by: null, requested_by_name: null, created_at: "", finished_at: null,
  waiting_step: null, steps, can_approve: false,
});

describe("response helpers", () => {
  it("mirrors the server approval rule", () => {
    expect(needsApproval({ action: "notify", name: "n", params: defaultParams("notify") })).toBe(false);
    expect(needsApproval({ action: "notify", name: "n", params: {}, require_approval: true })).toBe(true);
    expect(needsApproval({ action: "webhook", name: "w", params: defaultParams("webhook") })).toBe(true);
    expect(needsApproval({ action: "manual_task", name: "m", params: defaultParams("manual_task") })).toBe(true);
    expect(needsApproval({ action: "manual_task", name: "m", params: { disruptive: false } })).toBe(false);
  });

  it("summarises steps in plain words", () => {
    expect(stepSummary({ action: "assign", params: { to: "requester" } })).toBe("Assign to the person who started the run");
    expect(stepSummary({ action: "manual_task", params: { kind: "isolate_host", instructions: "Use the EDR console" } }))
      .toBe("Disruptive task (isolate host): Use the EDR console");
    expect(stepSummary({ action: "webhook", params: { url: "https://t.example/x?…" } })).toBe("POST to https://t.example/x?…");
    expect(statusLabel("awaiting_approval")).toBe("awaiting approval");
  });

  it("offers rollback only for finished runs with a reversible step that succeeded", () => {
    expect(canRollback(run("completed", [step({ reversible: true })]))).toBe(true);
    expect(canRollback(run("completed", [step({ reversible: false })]))).toBe(false);
    expect(canRollback(run("awaiting_approval", [step({ reversible: true })]))).toBe(false);
    expect(canRollback(run("rolled_back", [step({ reversible: true, status: "rolled_back" })]))).toBe(false);
  });

  it("drops the server-computed approval flag before saving", () => {
    expect(stripComputed({ action: "notify", name: "n", params: {}, requires_approval: true })).toEqual({ action: "notify", name: "n", params: {} });
  });
});
