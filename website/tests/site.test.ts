import AxeBuilder from '@axe-core/playwright';
import { expect, test as base } from '@playwright/test';
import { manifest } from '../src/lib/docs/manifest.ts';
import { fragment, vertex } from '../src/lib/landing/shader.ts';

/** Every test fails on a console error, which includes anything the security policy blocks, and on a request to another site. */
const test = base.extend<{ clean: void }>({
	clean: [
		async ({ page, baseURL }, use) => {
			const problems: string[] = [];
			page.on('console', (message) => message.type() === 'error' && problems.push(message.text()));
			page.on('pageerror', (error) => problems.push(String(error)));
			page.on('request', (request) => {
				const url = new URL(request.url());
				if (url.protocol.startsWith('http') && url.origin !== new URL(baseURL!).origin) problems.push(`request to ${url.origin}`);
			});
			await use();
			expect(problems).toEqual([]);
		},
		{ auto: true }
	]
});
const narrow = (width: number | undefined) => (width ?? 0) <= 900;

test('allow a tool call', async ({ page }) => {
	await page.goto('./');
	await page.getByRole('button', { name: 'Allow' }).click({ timeout: 30_000 });
	await expect(page.getByText('Summary: Example facts about Example.')).toBeVisible({ timeout: 30_000 });
	await expect(page.getByRole('button', { name: 'Allow' })).toBeHidden();
});
test('refuse a tool call from the keyboard, with another provider', async ({ page }) => {
	await page.goto('./');
	await page.getByRole('radio', { name: 'OpenAI' }).check();
	const refuse = page.getByRole('button', { name: 'Refuse' });
	await expect(refuse).toBeVisible({ timeout: 30_000 });
	await refuse.focus();
	await page.keyboard.press('Enter');
	await expect(page.getByText('Refused it. Returned an error.')).toBeVisible();
	await expect(page.getByRole('button', { name: 'Run again' })).toBeFocused();
	await expect(page.getByText('Sent it to OpenAI')).toHaveCount(2, { timeout: 30_000 });
});
test('the controls do not cover each other or the text', async ({ page, viewport }) => {
	if (narrow(viewport?.width)) await page.setViewportSize({ width: 320, height: 640 });
	await page.goto('./');
	await expect(page.getByRole('button', { name: 'Allow' })).toBeVisible({ timeout: 30_000 });
	await page.waitForTimeout(300);
	const boxes = await Promise.all(
		[page.getByRole('button', { name: 'Allow' }), page.getByRole('button', { name: 'Refuse' }), page.getByText('Your own endpoint'), page.getByText('OpenAI', { exact: true }), page.getByText('Waiting for you', { exact: true }), page.getByText('Your code', { exact: true }), page.getByText('Tool calls', { exact: true }), page.getByText('Model calls', { exact: true })].map(async (l) => (await l.boundingBox())!)
	);
	boxes.forEach((a, i) =>
		boxes.slice(i + 1).forEach((b, j) => {
			const apart = a.x + a.width <= b.x || b.x + b.width <= a.x || a.y + a.height <= b.y || b.y + b.height <= a.y;
			expect(apart, `controls ${i} and ${i + 1 + j} overlap`).toBe(true);
		})
	);
});
test('search finds a section and goes to it', async ({ page }) => {
	await page.goto('docs/quickstart/');
	await page.waitForLoadState('networkidle');
	await page.keyboard.press('/');
	await page.getByRole('combobox').fill('warm pool');
	await expect(page.getByRole('option').first()).toContainText('Warm pool');
	await page.keyboard.press('Enter');
	await expect(page).toHaveURL(/docs\/production-gvisor\/#warm-pool$/);
	await expect(page.getByRole('heading', { name: 'Warm pool' })).toBeInViewport();
	await page.keyboard.press('Control+k');
	await page.getByRole('combobox').fill('zzzz');
	await expect(page.getByText('No results for “zzzz”.')).toBeVisible();
	await page.keyboard.press('Escape');
	await expect(page.getByRole('dialog')).toBeHidden();
});
test('copy a command', async ({ page, context, browserName }) => {
	test.skip(browserName !== 'chromium', 'only Chromium lets a test read the clipboard');
	await context.grantPermissions(['clipboard-read', 'clipboard-write']);
	await page.goto('docs/quickstart/');
	await page.getByRole('button', { name: 'Copy' }).first().click();
	await expect(page.getByRole('button', { name: 'Copied' })).toBeVisible();
	expect(await page.evaluate(() => navigator.clipboard.readText())).toMatch(/^git clone --branch v/);
});
test('copy the home page commands', async ({ page, context, browserName }) => {
	test.skip(browserName !== 'chromium', 'only Chromium lets a test read the clipboard');
	await context.grantPermissions(['clipboard-read', 'clipboard-write']);
	await page.goto('./');
	await page.getByRole('button', { name: 'Copy' }).last().click();
	await expect(page.getByRole('button', { name: 'Copied' })).toBeVisible();
	expect(await page.evaluate(() => navigator.clipboard.readText())).toContain('make image PROFILE=claude');
});
test('search closes on a click outside, and not on a drag out of the field', async ({ page }) => {
	await page.goto('docs/quickstart/');
	await page.getByRole('button', { name: 'Search' }).click();
	const field = (await page.getByRole('combobox').boundingBox())!;
	await page.mouse.move(field.x + 20, field.y + 10);
	await page.mouse.down();
	await page.mouse.move(2, 2);
	await page.mouse.up();
	await expect(page.getByRole('dialog')).toBeVisible();
	await page.mouse.click(2, 2);
	await expect(page.getByRole('dialog')).toBeHidden();
});
test('the shader compiles', async ({ page }) => {
	await page.goto('./');
	const log = await page.evaluate(
		([vertex, fragment]) => {
			const gl = document.createElement('canvas').getContext('webgl');
			if (!gl) return 'no WebGL';
			const program = gl.createProgram();
			const logs = [gl.VERTEX_SHADER, gl.FRAGMENT_SHADER].map((type, i) => {
				const shader = gl.createShader(type)!;
				gl.shaderSource(shader, [vertex, fragment][i]!);
				gl.compileShader(shader);
				gl.attachShader(program, shader);
				return gl.getShaderInfoLog(shader);
			});
			gl.linkProgram(program);
			return gl.getProgramParameter(program, gl.LINK_STATUS) ? 'linked' : logs.join('\n') + gl.getProgramInfoLog(program);
		},
		[vertex, fragment]
	);
	test.skip(log === 'no WebGL', 'this browser has no WebGL here');
	expect(log).toBe('linked');
});
test('move between pages', async ({ page, viewport }) => {
	await page.goto('docs/quickstart/');
	await page.waitForLoadState('networkidle');
	if (narrow(viewport?.width)) await page.getByRole('button', { name: 'Menu' }).click();
	await page.getByRole('navigation', { name: /^Docs/ }).getByRole('link', { name: 'Sessions', exact: true }).click();
	await expect(page.getByRole('heading', { level: 1, name: 'Sessions' })).toBeVisible();
	await expect(page.locator('#menu')).toBeHidden();
	await expect(page).toHaveTitle('Sessions | AgentTether');
});
test('the log shows each call, at every size', async ({ page }) => {
	await page.goto('./');
	await expect(page.getByText('1. Model call')).toBeVisible({ timeout: 30_000 });
});
test('links and buttons react to the pointer', async ({ page, isMobile }) => {
	test.skip(isMobile, 'a phone has no pointer to hover with');
	await page.goto('./');
	const link = page.getByRole('link', { name: 'Docs', exact: true });
	await expect(link).toHaveCSS('text-decoration-thickness', '1px');
	await link.hover();
	await expect(link).toHaveCSS('text-decoration-thickness', '2px');
	const rim = () => page.locator('.try .button.primary').evaluate((b) => getComputedStyle(b, '::before').animationPlayState);
	expect(await rim()).toBe('paused');
	await page.locator('.try .button.primary').hover();
	expect(await rim()).toBe('running');
});
test('the home page shows the app code in each language', async ({ page }) => {
	await page.goto('./');
	const example = (name: string) => page.getByLabel(`${name} example`);
	await expect(example('Go')).toBeVisible();
	for (const name of ['Python', 'TypeScript']) {
		await page.getByRole('radio', { name }).check();
		await expect(example(name)).toBeVisible();
		await expect(example('Go')).toBeHidden();
	}
});
test('the docs page leads to every page and says what it is for', async ({ page }) => {
	await page.goto('docs/');
	for (const doc of manifest.flatMap(({ docs }) => docs)) {
		await expect(page.getByRole('main').getByRole('link', { name: `${doc.title} ${doc.about}` })).toHaveAttribute('href', new RegExp(`/docs/${doc.slug}/$`));
	}
});
test('the page list follows you', async ({ page, viewport }) => {
	await page.goto('docs/code-mode/');
	if ((viewport?.width ?? 0) > 1240) {
		await page.getByRole('navigation', { name: 'On this page' }).getByRole('link', { name: 'Limit the output' }).click();
		await expect(page.locator('.toc [aria-current]')).toHaveText('Limit the output');
	} else {
		await page.getByText('On this page').first().click();
		await page.locator('.inline').getByRole('link', { name: 'Limit the output' }).click();
	}
	await expect(page.getByRole('heading', { name: 'Limit the output' })).toBeInViewport();
	await page.goto('docs/protocol/');
	if (narrow(viewport?.width)) await page.getByRole('button', { name: 'Menu' }).click();
	await expect(page.getByRole('navigation', { name: /^Docs/ }).getByRole('link', { name: 'Protocol', exact: true })).toBeVisible();
});
test('no page is wider than the screen', async ({ page, viewport }) => {
	if (narrow(viewport?.width)) await page.setViewportSize({ width: 320, height: 640 });
	for (const path of ['./', 'docs/', ...manifest.flatMap(({ docs }) => docs.map(({ slug }) => `docs/${slug}/`))]) {
		await page.goto(path);
		const [content, screen] = await page.evaluate(() => [document.documentElement.scrollWidth, innerWidth]);
		expect(content, path).toBeLessThanOrEqual(screen!);
	}
});
for (const colorScheme of ['light', 'dark'] as const) {
	test(`accessibility, ${colorScheme}`, async ({ page }) => {
		await page.emulateMedia({ colorScheme, reducedMotion: 'reduce' });
		for (const path of ['./', 'docs/', 'docs/quickstart/', 'docs/code-mode/', 'docs/threat-model/']) {
			await page.goto(path);
			const { violations } = await new AxeBuilder({ page }).analyze();
			expect(violations.map(({ id, nodes }) => `${path} ${id}: ${nodes[0]?.html}`)).toEqual([]);
		}
	});
}
test.describe('without JavaScript', () => {
	test.use({ javaScriptEnabled: false });
	test('the home page explains a run and the docs are readable', async ({ page }) => {
		await page.goto('./');
		await expect(page.getByText('Summary: Example facts about Example.')).toBeVisible();
		await expect(page.locator('.box img')).toBeVisible();
		await page.goto('docs/quickstart/#run-one-attempt');
		await expect(page.getByRole('heading', { name: 'Run one attempt' })).toBeInViewport();
	});
});
