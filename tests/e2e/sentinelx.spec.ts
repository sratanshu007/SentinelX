import { expect, test } from '@playwright/test';

const NAV_ROUTES = [
  '/overview',
  '/monitoring',
  '/events',
  '/detections',
  '/incidents',
  '/investigation',
  '/attack-graph',
  '/threat-intel',
  '/assets',
  '/ml-models',
  '/ai-copilot',
  '/playbooks',
  '/reports',
  '/integrations',
  '/audit-logs',
  '/administration',
  '/settings',
];

test('SentinelX full login and 17-page SOC walkthrough', async ({ page }) => {
  await page.goto('/login');
  await page.click('text=Org Admin');
  await page.click('button:has-text("Sign in to SOC Console")');
  await page.waitForURL('**/overview');
  await expect(page.locator('text=DEMO DATA')).toBeVisible();

  for (const route of NAV_ROUTES) {
    await page.goto(route);
    await expect(page.locator('main')).toBeVisible();
    await expect(page.locator('text=Operation failed')).toHaveCount(0);
  }
});
