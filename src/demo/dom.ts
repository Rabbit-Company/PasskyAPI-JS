export type Child = Node | string | number | null | undefined | false;

type Props = Record<string, unknown> & { class?: string };

export function nodes(children: Child[]): (Node | string)[] {
	return children
		.filter((child) => child !== null && child !== undefined && child !== false)
		.map((child) => (typeof child === "number" ? String(child) : (child as Node | string)));
}

export function h<K extends keyof HTMLElementTagNameMap>(tag: K, props: Props = {}, ...children: Child[]): HTMLElementTagNameMap[K] {
	const element = document.createElement(tag);

	for (const [name, value] of Object.entries(props)) {
		if (value === undefined || value === null || value === false) continue;
		if (name.startsWith("on") && typeof value === "function") element.addEventListener(name.slice(2), value as EventListener);
		else if (name === "class") element.className = String(value);
		else if (name === "value") (element as HTMLInputElement).value = String(value);
		else element.setAttribute(name, value === true ? "" : String(value));
	}

	element.append(...nodes(children));
	return element;
}

export function input(label: string, props: Props = {}): { root: HTMLLabelElement; input: HTMLInputElement; value(): string } {
	const field = h("input", { class: "input", ...props });
	return { root: h("label", { class: "field" }, h("span", {}, label), field), input: field, value: () => field.value };
}

export function select(label: string, options: readonly string[], value: string): { root: HTMLLabelElement; input: HTMLSelectElement; value(): string } {
	const field = h("select", { class: "input" }, ...options.map((option) => h("option", { value: option, selected: option === value }, option)));
	return { root: h("label", { class: "field" }, h("span", {}, label), field), input: field, value: () => field.value };
}

export function textarea(label: string, props: Props = {}): { root: HTMLLabelElement; input: HTMLTextAreaElement; value(): string } {
	const field = h("textarea", { class: "input", rows: 3, ...props });
	return { root: h("label", { class: "field" }, h("span", {}, label), field), input: field, value: () => field.value };
}

export function button(label: string, onClick: () => unknown, variant: "primary" | "secondary" | "danger" | "ghost" = "secondary"): HTMLButtonElement {
	return h("button", { type: "button", class: `button ${variant}`, onclick: onClick }, label);
}

export function card(title: string, description: string | null, ...children: Child[]): HTMLElement {
	return h("section", { class: "card" }, h("h3", {}, title), description ? h("p", { class: "muted" }, description) : null, ...children);
}

export function row(...children: Child[]): HTMLDivElement {
	return h("div", { class: "row" }, ...children);
}

export function badge(text: string, tone: "green" | "amber" | "gray" | "red" = "gray"): HTMLSpanElement {
	return h("span", { class: `badge ${tone}` }, text);
}
