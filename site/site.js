const byId = id => document.getElementById(id);
const reduced = matchMedia('(prefers-reduced-motion: reduce)');

function syncMotion() {
  document.body.classList.toggle('moving', !reduced.matches);
  if (reduced.matches) document.getAnimations().forEach(animation => animation.cancel());
  document.dispatchEvent(new Event('motionchange'));
}
reduced.addEventListener('change', syncMotion);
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

if (byId('commands')) {
  const systems = document.querySelectorAll('.system-picker button');
  function selectSystem(system) {
    for (const button of systems) button.setAttribute('aria-pressed', button.value === system);
    for (const snippet of document.querySelectorAll('[data-system]')) {
      snippet.hidden = snippet.dataset.system !== system;
    }
  }
  selectSystem(systems[0].value);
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
