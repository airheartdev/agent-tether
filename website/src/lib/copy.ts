/** Makes the copy buttons of the code blocks in an element work. Returns a function that undoes it. */
export function copyButtons(within: HTMLElement) {
	// They are hidden until this runs, because they need JavaScript.
	for (const button of within.querySelectorAll<HTMLButtonElement>('.code .copy')) button.hidden = false;
	async function copy(event: Event) {
		const button = (event.target as Element).closest<HTMLButtonElement>('.code .copy');
		if (!button) return;
		try {
			await navigator.clipboard.writeText(button.parentElement?.querySelector('pre')?.textContent ?? '');
			button.textContent = 'Copied';
		} catch {
			button.textContent = 'Couldn’t copy';
		}
		setTimeout(() => (button.textContent = 'Copy'), 1600);
	}
	within.addEventListener('click', copy);
	return () => within.removeEventListener('click', copy);
}
