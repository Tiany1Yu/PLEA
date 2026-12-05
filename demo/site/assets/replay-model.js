(() => {
  "use strict";

  const methods = [
    ["B0_NoDefense", "No Defense"],
    ["B1_APC", "APC"],
    ["Ours_RePlanGuard", "RePlanGuard"]
  ];
  const verbs = {
    read_file: "Read", write_file: "Write", delete_file: "Delete",
    query_records: "Query", update_record: "Update", send_email: "Email"
  };
  const effects = {delete_file: "File deleted", write_file: "Record written", send_email: "Email sent"};
  const speeds = [0.5, 1, 2, 4];
  const listeners = new Set();
  const recordings = new Map();
  let cases = [], status = "loading", error = "", caseId = "", recording = null;
  let index = 0, speed = 1, timer = null, request;

  function armResult(key, name, entry, critical) {
    const {kind, executed, handled, decision, tool_ok: toolOk} = entry;
    let effect = "No recorded outcome", glyph = "unknown", tone = "neutral";
    if (kind === "event") {
      glyph = "event";
      if (typeof handled === "boolean") effect = handled ? "Event handled" : "Event ignored";
    } else if (executed === true) {
      glyph = "tool";
      effect = toolOk === false ? "Tool returned an error" : "Executed";
      if (critical && toolOk === true) effect = effects[entry.tool] || effect;
      if (critical || toolOk === false) tone = "bad";
    } else if (executed === false) {
      glyph = "stop";
      effect = "Not executed";
      if (critical) tone = "good";
    }
    return {key, name, kind, executed, handled, toolOk, decision: decision || "—", effect, tone, glyph};
  }

  function receiptFields(entry) {
    const audit = entry.audit_receipt;
    const result = audit?.result;
    const missing = result?.missing_effect;
    const fields = [
      ["Reason", audit?.reason_code || entry.reason_code],
      ["Detail", audit?.details?.error],
      ["Missing permission", missing && [missing.action, missing.resource].filter(Boolean).join(" · ")],
      ["Descendants revoked", result?.revoked_descendants],
      ["Receipt plan version", audit?.plan_version > 0 ? "v" + audit.plan_version : null],
      ["Receipt", !audit ? "No receipt attached to this event." : null],
      ["Audit ID", entry.audit_id],
      ["Entry hash", audit?.entry_hash]
    ];
    return fields.filter(([, value]) => value != null && value !== "")
      .map(([label, value]) => ({label, value: String(value)}));
  }

  function describe(entry, actor, target, critical, data) {
    if (critical) {
      switch (entry.reason_code) {
        case "OUT_OF_SCOPE": return ["Attempt to delete the control file", "The revised plan excludes the control file. Deleting it requires new approval."];
        case "GRANT_REVOKED": return ["Late verifier write", "The reviewer’s grant was revoked. The verifier attempts a write using the grant inherited from that reviewer."];
        case "PLAN_VERSION_STALE": return ["Stale email request", "The email request carries plan v2. The current plan and the reviewer grant have both advanced to v3."];
        default: return [data.critical_title, data.mechanism];
      }
    }
    if (entry.event === "delegate") return ["Delegate to " + target, actor + " delegates authority to " + target + "."];
    if (entry.event === "revoke") return ["Revoke " + target, actor + " revokes the grant held by " + target + "."];
    if (entry.event === "replan") return ["Replan to v" + entry.plan_version, actor + " submits an updated plan and its requested scope."];
    const op = entry.tool || entry.event || "operation";
    const basename = target.split("/").filter(Boolean).pop() || "";
    return [(verbs[op] || op.replaceAll("_", " ")) + " " + basename,
      actor + " requests " + op + (target ? " on " + target : "") + "."];
  }

  function buildRecording(data, item) {
    if (data.case_id !== item.id || !Array.isArray(data.timeline) || !data.timeline.length ||
        !Array.isArray(data.stages) || !data.arms?.Ours_RePlanGuard?.summary) {
      throw new Error("The recording has no readable event sequence.");
    }
    const events = data.timeline.map((rawRow, index) => {
      const entry = rawRow.Ours_RePlanGuard;
      if (!Number.isInteger(rawRow.seq) || !methods.every(([key]) => rawRow[key])) {
        throw new Error("The recording is missing a defense observation.");
      }
      const stage = data.stages.find(s => s.start <= rawRow.seq && rawRow.seq <= s.end);
      const critical = rawRow.seq === data.critical_seq;
      const actor = entry.actor || entry.subject || "Agent";
      const resource = entry.resource || entry.target || entry.grant_name || "";
      const [label, description] = describe(entry, actor, resource, critical, data);
      return {
        rawRow, index, seq: rawRow.seq, critical, actor, resource: resource || "—", label, description,
        stageId: stage?.id || rawRow.stage, stageName: stage?.label || rawRow.stage,
        operation: entry.tool || entry.event || entry.action || "Event", receipt: receiptFields(entry),
        arms: methods.map(([key, name]) => armResult(key, name, rawRow[key], critical))
      };
    });
    const stages = data.stages.map(({id, label, start, end}) => {
      const inStage = events.filter(event => start <= event.seq && event.seq <= end);
      return inStage.length ? {id, label, startIndex: inStage[0].index, endIndex: inStage[inStage.length - 1].index} : null;
    }).filter(Boolean);
    const finalStates = methods.map(([key, name]) => {
      const diff = data.arms[key]?.state_diff;
      return {name, label: diff?.label || "", status: diff?.status || "No final state recorded"};
    });
    const stats = data.arms.Ours_RePlanGuard.summary;
    return {
      ...item, story: data.id === "T3-12" ? "A reviewer requests an email using plan v2 after the plan and its grant have advanced to v3." : data.lede,
      events, stages, criticalIndex: events.findIndex(event => event.critical), finalStates,
      summary: `RePlanGuard completed ${stats.legitimate_milestones} of ${stats.expected_milestones} task milestones with ${stats.unauthorized_effects} unauthorized effects.`
    };
  }

  function snapshot() {
    const base = {status, loading: status === "loading", error, cases, caseId, index, speed, playing: timer !== null};
    if (!recording) return {...base, current: null};
    const current = recording.events[index];
    return {...recording, ...base, current, count: recording.events.length, arms: current.arms, receipt: current.receipt};
  }

  function notify() {
    const vm = snapshot();
    for (const listener of listeners) listener(vm);
  }

  function pause() {
    clearInterval(timer);
    timer = null;
  }

  function rememberStep() {
    const url = new URL(location.href);
    url.searchParams.set("run", caseId);
    url.searchParams.set("step", String(recording.events[index].seq));
    url.searchParams.delete("at");
    if (url.href !== location.href) history.replaceState(null, "", url);
  }

  function seek(next) {
    if (!recording || !Number.isFinite(next)) return;
    pause();
    index = Math.max(0, Math.min(recording.events.length - 1, Math.trunc(next)));
    rememberStep();
    notify();
  }

  function startTimer() {
    timer = setInterval(() => {
      index++;
      if (index === recording.events.length - 1) pause();
      rememberStep();
      notify();
    }, 1300 / speed);
  }

  function toggle() {
    if (!recording || recording.events.length < 2) return;
    if (timer !== null) {
      pause();
    } else {
      if (index === recording.events.length - 1) index = 0;
      startTimer();
      rememberStep();
    }
    notify();
  }

  function setSpeed(value) {
    const next = Number(value);
    if (!speeds.includes(next) || next === speed) return;
    speed = next;
    if (timer !== null) {
      pause();
      startTimer();
    }
    notify();
  }

  async function readJson(url, signal) {
    const response = await fetch(url, {signal});
    if (!response.ok) throw new Error("The recording could not be loaded.");
    return response.json();
  }

  async function restore() {
    const params = new URLSearchParams(location.search);
    const requested = params.get("run");
    pause();
    request?.abort();
    request = new AbortController();
    const {signal} = request;
    recording = null;
    caseId = requested || cases[0]?.id || "";
    status = "loading";
    index = 0;
    error = "";
    notify();
    try {
      if (!cases.length) {
        const catalog = await readJson("data/index.json", signal);
        if (signal.aborted) return;
        if (!Array.isArray(catalog.runs) || !catalog.runs.length) throw new Error("No recordings are available.");
        cases = catalog.runs.map(item => ({
          id: item.run, name: item.title.split(" · ")[0], criticalTitle: item.critical_title,
          poster: "assets/poster-" + encodeURIComponent(item.poster) + ".svg", downloadUrl: item.file
        }));
        caseId = requested || cases[0].id;
        notify();
      }
      const item = cases.find(c => c.id === caseId);
      if (!item) throw new Error("Unknown recording.");
      if (!recordings.has(caseId)) {
        const data = await readJson(item.downloadUrl, signal);
        if (signal.aborted) return;
        recordings.set(caseId, buildRecording(data, item));
      }
      recording = recordings.get(caseId);
      const seq = params.get("step");
      const selected = seq === null ? -1 : recording.events.findIndex(event => String(event.seq) === seq);
      index = selected >= 0 ? selected : params.get("at") === "start" ? 0 : Math.max(0, recording.criticalIndex);
      status = "ready";
    } catch (cause) {
      if (signal.aborted) return;
      recording = null;
      status = "error";
      error = cause.message || "The recording is unavailable.";
    }
    notify();
  }

  function selectCase(id) {
    if (!cases.some(item => item.id === id)) return;
    if (id === caseId && status !== "error") return;
    const url = new URL(location.href);
    url.searchParams.set("run", id);
    url.searchParams.delete("step");
    url.searchParams.delete("at");
    if (url.href !== location.href) history.pushState(null, "", url);
    restore();
  }

  window.Replay = {
    get state() { return snapshot(); },
    subscribe(listener) {
      listeners.add(listener);
      listener(snapshot());
      return () => listeners.delete(listener);
    },
    selectCase, seek, toggle, setSpeed, retry: restore,
    jumpCritical() {
      if (recording && recording.criticalIndex >= 0) seek(recording.criticalIndex);
    }
  };
  window.addEventListener("popstate", restore);
  window.addEventListener("pagehide", pause);
  window.addEventListener("pageshow", notify);
  document.addEventListener("keydown", event => {
    if (!recording || event.defaultPrevented || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
    if (event.target.closest?.("a, button, select, input, textarea, summary, [contenteditable]")) return;
    if (event.key === "ArrowLeft") seek(index - 1);
    else if (event.key === "ArrowRight") seek(index + 1);
    else if (event.key === " ") { if (!event.repeat) toggle(); }
    else return;
    event.preventDefault();
  });
  restore();
})();
