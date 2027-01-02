/** Copies text and says so on the button for a moment. */
export async function copyFrom(button: HTMLButtonElement, text: string) {
	try {
		await navigator.clipboard.writeText(text);
		button.textContent = 'Copied';
	} catch {
		button.textContent = 'Couldn’t copy';
	}
	setTimeout(() => (button.textContent = 'Copy'), 1600);
}
