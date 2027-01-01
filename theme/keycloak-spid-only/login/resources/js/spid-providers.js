// Shuffle only the rendered providers. The links also work without JavaScript.
const list = document.getElementById("spid-providers");
const items = Array.from(list.children);
for (let i = items.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [items[i], items[j]] = [items[j], items[i]];
}
list.replaceChildren(...items);
