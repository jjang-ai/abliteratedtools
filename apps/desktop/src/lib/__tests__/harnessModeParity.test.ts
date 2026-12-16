// Copyright (c) 2026 Eric Jang (eric@dealign.ai) — https://abliterated.tools · https://dealign.ai · @dealignai
// Proprietary — All Rights Reserved. See LICENSE for terms.

import test from "node:test";
import assert from "node:assert/strict";
import { useWorkbenchStore } from "@/stores/useWorkbenchStore";
import { dispatchWorkbenchMenuAction } from "@/lib/menuActions";

test("Pure Harness Mode opens Peek Sheet on every tab/new-file action and auto-closes when last tab closes", async () => {
  const store = useWorkbenchStore;
  const origTabs = store.getState().openTabs;
  const origActiveTab = store.getState().activeTabId;
  const origMode = store.getState().shellMode;
  const origRoot = store.getState().workspaceRoot;

  try {
    // 0. Without a workspaceRoot, New File refuses cleanly instead of opening an unusable modal
    store.setState({ workspaceRoot: "", newFilePromptOpen: false, harnessPeekOpen: false, shellMode: "harness" });
    store.getState().setNewFilePromptOpen(true);
    assert.equal(store.getState().newFilePromptOpen, false);

    // Start in Pure Harness Mode with empty tabs and an active workspace
    store.setState({
      workspaceRoot: "/repo",
      openTabs: [],
      activeTabId: null,
      splitTabId: null,
      newFilePromptOpen: false,
      shellMode: "harness",
      harnessPeekOpen: false,
    });

    // 1. New File prompt opens Peek Sheet even when 0 tabs are open, and closes Peek when cancelled
    store.getState().setNewFilePromptOpen(true);
    assert.equal(store.getState().harnessPeekOpen, true);
    store.getState().setNewFilePromptOpen(false);
    assert.equal(store.getState().harnessPeekOpen, false);

    // 2. openFileTab opens Peek Sheet; hiding Peek then calling openFileAtLine on ALREADY-OPEN tab re-opens Peek
    store.getState().openFileTab("/repo/src/vault.rs", "fn main() {}\n");
    assert.equal(store.getState().harnessPeekOpen, true);
    store.getState().setHarnessPeekOpen(false);
    assert.equal(store.getState().harnessPeekOpen, false);

    const jumped = await store.getState().openFileAtLine("/repo/src/vault.rs", 1, 1);
    assert.equal(jumped, true);
    assert.equal(
      store.getState().harnessPeekOpen,
      true,
      "openFileAtLine on already-open tab must re-open harnessPeekOpen"
    );

    // 3. setActiveTab (Mod+1..9 / tab switcher) re-opens Peek Sheet when hidden
    store.getState().setHarnessPeekOpen(false);
    store.getState().setActiveTab("file:/repo/src/vault.rs");
    assert.equal(store.getState().harnessPeekOpen, true);

    // 4. Closing the last open tab automatically closes harnessPeekOpen so no empty peek frame lingers
    store.getState().closeTab("file:/repo/src/vault.rs");
    assert.equal(store.getState().openTabs.length, 0);
    assert.equal(store.getState().harnessPeekOpen, false);
  } finally {
    store.setState({
      workspaceRoot: origRoot,
      openTabs: origTabs,
      activeTabId: origActiveTab,
      shellMode: origMode,
      harnessPeekOpen: false,
      newFilePromptOpen: false,
    });
  }
});

test("IDE sidebar, bottom drawer, and menu actions transition cleanly out of Pure Harness Mode without dead clicks", () => {
  const store = useWorkbenchStore;
  const origMode = store.getState().shellMode;
  const origView = store.getState().activeView;
  const origLeft = store.getState().leftOpen;
  const origBottom = store.getState().bottomOpen;
  const origBottomTab = store.getState().activeBottomTab;

  try {
    // Even if activeView is ALREADY 'git' and leftOpen is ALREADY true in hidden IDE state,
    // clicking Git in Pure Harness Mode must switch to IDE mode with leftOpen === true (NOT collapse leftOpen!)
    store.setState({
      shellMode: "harness",
      activeView: "git",
      leftOpen: true,
      harnessPeekOpen: true,
    });
    store.getState().setActiveView("git");
    assert.equal(store.getState().shellMode, "ide");
    assert.equal(store.getState().leftOpen, true);
    assert.equal(store.getState().activeView, "git");
    assert.equal(store.getState().harnessPeekOpen, false);

    // setActiveBottomTab transitions out of Pure Harness Mode into IDE Bottom Drawer
    store.setState({ shellMode: "harness", bottomOpen: false });
    store.getState().setActiveBottomTab("processes");
    assert.equal(store.getState().shellMode, "ide");
    assert.equal(store.getState().bottomOpen, true);
    assert.equal(store.getState().activeBottomTab, "processes");

    // dispatchWorkbenchMenuAction("toggle-bottom") in Pure Harness Mode switches to IDE with bottomOpen === true
    store.setState({ shellMode: "harness", bottomOpen: true });
    dispatchWorkbenchMenuAction("toggle-bottom");
    assert.equal(store.getState().shellMode, "ide");
    assert.equal(store.getState().bottomOpen, true);
  } finally {
    store.setState({
      shellMode: origMode,
      activeView: origView,
      leftOpen: origLeft,
      bottomOpen: origBottom,
      activeBottomTab: origBottomTab,
      harnessPeekOpen: false,
    });
  }
});

test("Operator todo checklist toggling and Clear Completed sync cleanly on AgentThread", () => {
  const store = useWorkbenchStore;
  const tid = store.getState().activeThreadId;
  const origThreads = store.getState().threads;

  try {
    store.setState({
      threads: store.getState().threads.map((t) =>
        t.id === tid
          ? {
              ...t,
              todoItems: [
                { id: "step-1", title: "Map entrypoints", status: "in_progress" },
                { id: "step-2", title: "Verify invariants", status: "pending" },
              ],
              todoNotes: "Working notes",
            }
          : t
      ),
    });

    store.getState().toggleThreadTodoItem(tid, "step-1");
    let th = store.getState().threads.find((t) => t.id === tid)!;
    assert.equal(th.todoItems?.[0]?.status, "completed");

    store.getState().clearCompletedThreadTodos(tid);
    th = store.getState().threads.find((t) => t.id === tid)!;
    assert.equal(th.todoItems?.length, 1);
    assert.equal(th.todoItems?.[0]?.id, "step-2");

    // Complete final item and clear -> clears todoItems & todoNotes cleanly
    store.getState().toggleThreadTodoItem(tid, "step-2");
    store.getState().clearCompletedThreadTodos(tid);
    th = store.getState().threads.find((t) => t.id === tid)!;
    assert.equal(th.todoItems, undefined);
    assert.equal(th.todoNotes, undefined);

    // Operator manually adds & removes checklist steps
    store.getState().addThreadTodoItem(tid, "Audit auth middleware");
    store.getState().addThreadTodoItem(tid, "Verify token expiry");
    th = store.getState().threads.find((t) => t.id === tid)!;
    assert.equal(th.todoItems?.length, 2);
    const firstId = th.todoItems![0]!.id;
    store.getState().removeThreadTodoItem(tid, firstId);
    th = store.getState().threads.find((t) => t.id === tid)!;
    assert.equal(th.todoItems?.length, 1);
    assert.equal(th.todoItems?.[0]?.title, "Verify token expiry");

    // Switching thread policy mid-run selectively promotes auto-in-scope tools first, then full-auto-lab promotes shell tools
    store.setState({
      threads: store.getState().threads.map((t) =>
        t.id === tid
          ? {
              ...t,
              config: { ...t.config, policy: "ask" },
              messages: [
                {
                  id: "m-1",
                  role: "assistant",
                  timestamp: "12:00",
                  content: "",
                  toolCalls: [
                    {
                      id: "tc-write",
                      toolName: "fs_write_file",
                      summary: "Approval required for edit",
                      status: "awaiting-approval",
                      approvalId: "appr-write",
                    },
                    {
                      id: "tc-pty",
                      toolName: "pty_exec",
                      summary: "Approval required for shell",
                      status: "awaiting-approval",
                      approvalId: "appr-123",
                    },
                  ],
                },
              ],
            }
          : t
      ),
    });
    store.getState().updateThreadAgentConfig(tid, { policy: "auto-in-scope" });
    th = store.getState().threads.find((t) => t.id === tid)!;
    assert.equal(th.config.policy, "auto-in-scope");
    assert.equal(th.messages[0]?.toolCalls?.[0]?.status, "running");
    assert.equal(th.messages[0]?.toolCalls?.[0]?.approvalId, undefined);
    assert.equal(th.messages[0]?.toolCalls?.[1]?.status, "awaiting-approval");
    assert.equal(th.messages[0]?.toolCalls?.[1]?.approvalId, "appr-123");

    store.getState().updateThreadAgentConfig(tid, { policy: "full-auto-lab", maxToolRounds: 0 });
    th = store.getState().threads.find((t) => t.id === tid)!;
    assert.equal(th.config.policy, "full-auto-lab");
    assert.equal(th.messages[0]?.toolCalls?.[1]?.status, "running");
    assert.equal(th.messages[0]?.toolCalls?.[1]?.approvalId, undefined);
  } finally {
    store.setState({ threads: origThreads });
  }
});
