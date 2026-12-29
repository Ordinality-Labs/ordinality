const byId = id => document.getElementById(id);
const reduced = matchMedia('(prefers-reduced-motion: reduce)');
const motionKey = 'ordinality.motion';
const motionToggles = document.querySelectorAll('.motion-toggle');

function readMotionPreference() {
  try {
    const saved = localStorage.getItem(motionKey);
    return saved === 'paused' || saved === 'playing' ? saved : null;
  } catch {
    return null;
  }
}

function writeMotionPreference(value) {
  try {
    if (value === null) localStorage.removeItem(motionKey);
    else localStorage.setItem(motionKey, value);
  } catch {
    // Fall back to in-memory toggle state when storage is unavailable.
  }
}

let motionOverride = readMotionPreference();

function syncMotion() {
  const moving = motionOverride ? motionOverride === 'playing' : !reduced.matches;
  document.body.classList.toggle('moving', moving);
  if (!moving) document.getAnimations().forEach(animation => animation.cancel());
  for (const button of motionToggles) {
    button.setAttribute('aria-pressed', String(!moving));
  }
  document.dispatchEvent(new Event('motionchange'));
}

for (const button of motionToggles) {
  button.hidden = false;
  button.addEventListener('click', () => {
    const moving = document.body.classList.contains('moving');
    motionOverride = moving ? 'paused' : 'playing';
    writeMotionPreference(motionOverride);
    syncMotion();
  });
}

reduced.addEventListener('change', () => {
  if (reduced.matches && motionOverride === 'playing') {
    motionOverride = null;
    writeMotionPreference(null);
  }
  syncMotion();
});
syncMotion();

function reveal(element) {
  if (!document.body.classList.contains('moving')) return;
  element.animate([
    { opacity: .25, transform: 'translateY(10px)' },
    { opacity: 1, transform: 'translateY(0)' }
  ], { duration: 420, easing: 'cubic-bezier(.2,.7,.2,1)' });
}

function selector(container, select) {
  const group = document.querySelector(container);
  const buttons = group.querySelectorAll('button');
  function choose(index, initial = false) {
    buttons.forEach((button, i) => button.setAttribute('aria-pressed', i === index));
    select(index, buttons[index], initial);
  }
  buttons.forEach((button, i) => button.addEventListener('click', () => choose(i)));
  choose(0, true);
  group.hidden = false;
  return choose;
}

for (const tablist of document.querySelectorAll('[role="tablist"]')) {
  const tabs = [...tablist.querySelectorAll('[role="tab"]')];
  const panels = tabs.map(tab => byId(tab.getAttribute('aria-controls')));
  function activate(index, moveFocus = false) {
    tabs.forEach((tab, i) => {
      const selected = i === index;
      tab.setAttribute('aria-selected', String(selected));
      tab.tabIndex = selected ? 0 : -1;
      if (panels[i]) panels[i].hidden = !selected;
    });
    if (moveFocus) tabs[index].focus();
  }
  tabs.forEach((tab, i) => {
    tab.addEventListener('click', () => activate(i));
    tab.addEventListener('keydown', event => {
      let next = null;
      if (event.key === 'ArrowRight') next = (i + 1) % tabs.length;
      else if (event.key === 'ArrowLeft') next = (i - 1 + tabs.length) % tabs.length;
      else if (event.key === 'Home') next = 0;
      else if (event.key === 'End') next = tabs.length - 1;
      if (next !== null) {
        event.preventDefault();
        activate(next, true);
      }
    });
  });
  activate(0);
  tablist.hidden = false;
}

if (byId('commands')) {
  const systems = [...document.querySelectorAll('.system-picker button')];
  function selectSystem(system) {
    for (const button of systems) button.setAttribute('aria-pressed', String(button.value === system));
    for (const snippet of document.querySelectorAll('[data-system]')) {
      snippet.hidden = snippet.dataset.system !== system;
    }
  }
  const availableSystems = new Set(systems.map(button => button.value));
  const ua = (navigator.userAgent || '').toLowerCase();
  let initialSystem = systems[0]?.value;
  if (ua.includes('mac') && availableSystems.has('macos')) initialSystem = 'macos';
  else if (ua.includes('win') && availableSystems.has('windows')) initialSystem = 'windows';
  else if (ua.includes('linux') && availableSystems.has('linux')) initialSystem = 'linux';
  if (initialSystem) selectSystem(initialSystem);
  for (const button of systems) {
    button.closest('.system-picker').hidden = false;
    button.addEventListener('click', () => selectSystem(button.value));
  }

  const groups = document.querySelectorAll('.commands > div');
  const commands = [...document.querySelectorAll('.commands button')];
  const choose = selector('.commands', (_, button, initial) => {
    byId('example').textContent = button.dataset.example;
    byId('note').textContent = button.dataset.note;
    if (!initial) reveal(byId('note'));
  });
  selector('.families', (index, _, initial) => {
    groups.forEach((group, i) => group.hidden = i !== index);
    if (!initial) choose(commands.indexOf(groups[index].querySelector('button')));
  });
}

for (const button of document.querySelectorAll('.copy')) {
  const block = button.closest('.snippet');
  const code = block.querySelector('code');
  const note = block.querySelector('[role="status"]');
  const label = button.getAttribute('aria-label');
  button.hidden = false;
  let timer;
  button.addEventListener('click', async () => {
    clearTimeout(timer);
    try {
      await navigator.clipboard.writeText(code.textContent);
      button.textContent = 'Copied';
      note.textContent = 'Copied to clipboard.';
    } catch {
      window.getSelection()?.selectAllChildren(code);
      button.textContent = 'Selected';
      note.textContent = 'Clipboard unavailable. Copy the selected text manually.';
    }
    button.setAttribute('aria-label', label.replace('Copy', button.textContent));
    timer = setTimeout(() => {
      button.textContent = 'Copy';
      button.setAttribute('aria-label', label);
      note.textContent = '';
    }, 4000);
  });
}
