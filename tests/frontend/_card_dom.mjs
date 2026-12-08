/* Minimal DOM for card-level tests. The parser reads the real static template
 * so missing/renamed nodes fail tests instead of materializing as fake nodes. */
export class TestElement extends EventTarget {
  constructor(tag, root) {
    super();
    this.tag = tag;
    this.root = root;
    this.attributes = new Map();
    this.classes = new Set();
    this.children = [];
    this.classList = {
      contains: (name) => this.classes.has(name),
      toggle: (name, force = !this.classes.has(name)) => {
        if (force) this.classes.add(name);
        else this.classes.delete(name);
        return force;
      },
    };
  }
  set className(value) { this.classes = new Set(value.split(/\s+/).filter(Boolean)); }
  setAttribute(name, value) {
    this.attributes.set(name, String(value));
    if (name === "class") this.className = value;
  }
  getAttribute(name) { return this.attributes.get(name) ?? null; }
  removeAttribute(name) { this.attributes.delete(name); }
  appendChild(child) { this.children.push(child); child.parentElement = this; }
  replaceChildren(...children) {
    this.textContent = "";
    for (const child of children) this.appendChild(child);
  }
  set textContent(value) {
    let active = this.root?.activeElement?.parentElement;
    while (active && active !== this) active = active.parentElement;
    if (active) this.root.activeElement = null;
    this.text = value;
    this.children = [];
  }
  get textContent() { return (this.text ?? "") + this.children.map((child) => child.textContent).join(""); }
  querySelector(selector) {
    const [head, ...tail] = selector.split(" ");
    for (const child of this.children) {
      const matches = head.startsWith(".") ? child.classes.has(head.slice(1))
        : head.startsWith("#") ? child.getAttribute("id") === head.slice(1)
        : child.tag === head;
      if (matches) {
        const found = tail.length ? child.querySelector(tail.join(" ")) : child;
        if (found) return found;
      }
      const found = child.querySelector(selector);
      if (found) return found;
    }
    return null;
  }
  dispatch(name, properties = {}) {
    const event = new Event(name, { cancelable: true });
    const { preventDefault, ...fields } = properties;
    Object.assign(event, fields);
    if (preventDefault) {
      event.preventDefault = () => {
        Event.prototype.preventDefault.call(event);
        preventDefault.call(properties);
      };
    }
    return this.dispatchEvent(event);
  }
  get innerHTML() { return this.html ?? ""; }
  // Interpret only the card template's elements, classes and attributes.
  set innerHTML(html) {
    this.html = html;
    this.textContent = "";
    if (this.root === this) this.activeElement = null;
    const stack = [this];
    for (const match of html.replace(/<style>[\s\S]*?<\/style>/g, "").matchAll(/<(\/?)([\w-]+)([^>]*)>|([^<]+)/g)) {
      const [, close, tag, attrs, value] = match;
      if (value) stack.at(-1).text = (stack.at(-1).text ?? "") + value;
      else if (close) stack.pop();
      else {
        const el = new TestElement(tag, this.root);
        for (const [, name, attr = ""] of attrs.matchAll(/([\w-]+)(?:="([^"]*)")?/g)) {
          el.setAttribute(name, attr);
          if (["disabled", "hidden", "checked"].includes(name)) el[name] = true;
        }
        stack.at(-1).appendChild(el);
        if (!attrs.endsWith("/") && !["img", "input"].includes(tag)) stack.push(el);
      }
    }
  }
  focus() {
    if (this.root) this.root.activeElement = this;
    if (globalThis.document) globalThis.document.activeElement = this;
  }
  setPointerCapture() {}
  play() { return Promise.resolve(); }
  remove() {
    if (this.root?.activeElement === this) this.root.activeElement = null;
    this.parentElement.children = this.parentElement.children.filter((child) => child !== this);
  }
}

export class TestHTMLElement {
  attachShadow() {
    const root = new TestElement("root");
    root.root = root;
    this.shadowRoot = root;
    return root;
  }
}
