// Tiny event-capable DOM for page logic, not a substitute for browser layout QA.
export function element(tag = 'div') {
  return {
    tag, children: [], listeners: {}, hidden: false, disabled: false, value: '', textContent: '',
    addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn); },
    async trigger(type) { for (const fn of this.listeners[type] || []) await fn({ preventDefault() {}, currentTarget: this }); },
    append(...items) { this.children.push(...items); if (!this.value && items[0]?.value) this.value = items[0].value; },
    replaceChildren() { this.children = []; },
    setAttribute() {},
  };
}

export function dom(cookie = 'csrf_token=local-test') {
  const elements = new Map();
  return {
    elements, cookie, querySelector: () => null,
    getElementById(id) { if (!elements.has(id)) elements.set(id, element()); return elements.get(id); },
    createElement: element,
  };
}

export function reportFixture() {
  return {
    totalSec: 3600, blockedCount: 2,
    buckets: [{ ts: '2026-11-22T08:00:00Z', durationSec: 3600 }],
    apps: [{ subject: 'notepad.exe', durationSec: 3600 }],
    domains: [{ subject: 'example.test', durationSec: 600 }],
  };
}
