import { defineConfig, devices } from '@playwright/test';

const url = 'http://localhost:4173/agent-tether/';

/** Tests the built site, so run the build first. */
export default defineConfig({
	testDir: 'tests',
	fullyParallel: true,
	forbidOnly: Boolean(process.env.CI),
	use: { baseURL: url },
	projects: [
		{ name: 'desktop', use: { ...devices['Desktop Chrome'] } },
		{ name: 'phone', use: { ...devices['Pixel 7'] } },
		{ name: 'safari', use: { ...devices['Desktop Safari'] } }
	],
	webServer: { command: 'npm run preview -- --port 4173 --strictPort', url, reuseExistingServer: !process.env.CI }
});
