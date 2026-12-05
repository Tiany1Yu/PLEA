(() => {
  "use strict";

  const byId = id => document.getElementById(id);
  const action = name => document.querySelector(`[data-action="${name}"]`);
  const player = window.Replay;
  const moduleNote = byId("module-note");
  const speeds = [0.5, 1, 2, 4];
  let displayedCase = null;
  let displayedIndex = -1;
  let tracks = [];

  function element(tag, className, text) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (text != null) el.textContent = text;
    return el;
  }

  function fields(id, pairs) {
    const nodes = [];
    for (const [term, value] of pairs) {
      if (value == null || value === "") continue;
      nodes.push(element("dt", "", term), element("dd", "", value));
    }
    byId(id).replaceChildren(...nodes);
  }

  function renderRecordings(vm) {
    const nav = byId("recordings");
    if (!nav.children.length && vm.cases.length) {
      for (const item of vm.cases) {
        const button = element("button", "recording");
        button.type = "button";
        button.dataset.case = item.id;
        const poster = element("img");
        poster.src = item.poster;
        poster.alt = "";
        poster.width = 72;
        poster.height = 40;
        const text = element("span", "rec-copy");
        text.append(element("small", "case-no", item.id.replace(/-attack$/, "")), element("strong", "", item.name));
        button.append(poster, text);
        button.addEventListener("click", () => {
          if (player.state.caseId !== item.id || player.state.status === "error") player.selectCase(item.id);
        });
        nav.append(button);
      }
    }
    for (const button of nav.children) button.setAttribute("aria-pressed", String(button.dataset.case === vm.caseId));
  }

  function makeTrack(vm, arm, order) {
    const row = element("div", "track");
    const label = element("div", "track-label");
    const decision = element("span", "decision");
    label.append(element("strong", "", arm.name), decision);
    const view = element("div", "track-view");
    const ticks = element("div", "ticks");
    ticks.setAttribute("aria-hidden", "true");
    ticks.style.setProperty("--n", vm.count);
    const cells = vm.events.map(event => {
      const mark = event.arms[order];
      return element("span", `cell ${mark.glyph} ${mark.tone}`);
    });
    ticks.append(...cells);

    // Native range inputs keep all three synchronized tracks keyboard-accessible.
    const range = element("input");
    range.type = "range";
    range.min = "0";
    range.max = String(vm.count - 1);
    range.step = "1";
    range.setAttribute("aria-label", "Seek event on the " + arm.name + " track");
    range.addEventListener("input", () => player.seek(Number(range.value)));
    range.addEventListener("pointermove", e => {
      const box = view.getBoundingClientRect();
      const i = Math.max(0, Math.min(vm.count - 1, Math.floor(vm.count * (e.clientX - box.left) / box.width)));
      range.title = "Seq " + vm.events[i].seq + " · " + vm.events[i].label;
    });
    view.append(ticks, range);
    const outcome = element("div", "track-outcome");
    row.append(label, view, outcome);
    return {row, decision, outcome, range, cells};
  }

  function renderCase(vm) {
    displayedCase = vm.caseId;
    displayedIndex = -1;
    tracks = vm.arms.map((arm, order) => makeTrack(vm, arm, order));
    byId("tracks").replaceChildren(...tracks.map(track => track.row));
    byId("active-case").textContent = vm.name;
    byId("scale-first").textContent = "Seq " + vm.events[0].seq;
    byId("scale-mid").textContent = String(vm.events[Math.floor((vm.count - 1) / 2)].seq);
    byId("scale-last").textContent = String(vm.events[vm.count - 1].seq);
    byId("download").href = vm.downloadUrl;
    document.title = vm.name + " · Replay · RePlanGuard";
    fields("final-states", vm.finalStates.map(s => [s.name, [s.label, s.status].filter(Boolean).join(" · ")]));
    byId("summary").textContent = vm.summary;
    const buttons = vm.stages.map(stage => {
      const button = element("button", "", stage.label);
      button.type = "button";
      button.dataset.stage = stage.id;
      button.addEventListener("click", () => player.seek(stage.startIndex));
      return button;
    });
    byId("phase-options").replaceChildren(...buttons);
  }

  function renderEvent(vm) {
    const event = vm.current;
    byId("event-seq").textContent = "SEQ " + String(event.seq).padStart(2, "0");
    byId("phase").textContent = event.stageName;
    byId("event-title").textContent = event.label;
    byId("description").textContent = event.description;
    fields("request-meta", [["Actor", event.actor], ["Operation", event.operation], ["Target", event.resource]]);
    fields("receipt-info", vm.receipt.map(field => [field.label, field.value]));
    vm.arms.forEach((arm, i) => {
      const track = tracks[i];
      track.row.dataset.tone = arm.tone;
      track.decision.textContent = arm.decision;
      track.outcome.textContent = arm.effect;
      if (displayedIndex >= 0) track.cells[displayedIndex].classList.remove("selected");
      track.cells[vm.index].classList.add("selected");
      track.range.value = String(vm.index);
      track.range.setAttribute("aria-valuetext", `Step ${vm.index + 1} of ${vm.count}: ${event.label}`);
    });
    for (const button of byId("phase-options").children) {
      if (button.dataset.stage === event.stageId) button.setAttribute("aria-current", "step");
      else button.removeAttribute("aria-current");
    }
    byId("position").textContent = (vm.index + 1) + " / " + vm.count;
    action("prev").disabled = vm.index === 0;
    action("next").disabled = vm.index === vm.count - 1;
    action("critical").disabled = vm.criticalIndex < 0;
    window.renderMechanismNote(moduleNote, vm);
    displayedIndex = vm.index;
  }

  function render(vm) {
    renderRecordings(vm);
    byId("replay-status").hidden = vm.status !== "loading";
    byId("replay-error").hidden = vm.status !== "error";
    byId("replay-player").hidden = vm.status !== "ready";
    if (vm.status !== "ready") {
      byId("error-message").textContent = vm.error || "";
      moduleNote.hidden = true;
      displayedCase = null;
      return;
    }
    if (vm.caseId !== displayedCase) renderCase(vm);
    byId("position").setAttribute("aria-live", vm.playing ? "off" : "polite");
    if (vm.index !== displayedIndex) renderEvent(vm);
    byId("play-text").textContent = vm.playing ? "Pause" : vm.index === vm.count - 1 ? "Replay" : "Play";
    action("play").setAttribute("aria-pressed", String(vm.playing));
    byId("speed").textContent = vm.speed + "×";
    byId("speed").setAttribute("aria-label", `Change playback speed. Current speed ${vm.speed} times.`);
  }

  action("prev").addEventListener("click", () => player.seek(player.state.index - 1));
  action("next").addEventListener("click", () => player.seek(player.state.index + 1));
  action("play").addEventListener("click", () => player.toggle());
  action("critical").addEventListener("click", () => player.jumpCritical());
  byId("retry-recording").addEventListener("click", () => player.retry());
  byId("speed").addEventListener("click", () => {
    player.setSpeed(speeds[(speeds.indexOf(player.state.speed) + 1) % speeds.length]);
  });
  player.subscribe(render);
})();
