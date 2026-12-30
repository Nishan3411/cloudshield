import { expect } from "@playwright/test";

export const pages = ["/", "/docs/", "/checks/"];

/** Choose three fixes, find the best three, read the scanner's answers, look up one check. */
export async function task(page) {
  const cut = page.locator(".cut"), boxes = cut.getByRole("checkbox"), say = cut.locator(".cut-say"), numbers = cut.locator(".cut-numbers");
  await cut.scrollIntoViewIfNeeded();
  await expect(cut.locator("svg.iso")).toBeVisible();
  await expect(numbers).toContainText("58.2");
  await boxes.nth(0).check();
  const one = await numbers.textContent();
  await cut.getByRole("button", { name: /best three/i }).click();
  await expect(numbers).toContainText("68.5");
  await expect(numbers).toContainText("5");
  expect(await numbers.textContent()).not.toBe(one);
  expect(await boxes.evaluateAll((b) => b.filter((x) => x.checked).length)).toBe(3);
  await expect(boxes.locator("xpath=self::*[not(@checked)]").first()).toBeAttached();
  expect(await boxes.evaluateAll((b) => b.filter((x) => !x.checked && !x.disabled && x.getAttribute("aria-disabled") !== "true").length)).toBe(0);
  await expect(say).not.toBeEmpty();

  const tabs = page.locator(".terminal").getByRole("tab"), panel = page.locator(".terminal").getByRole("tabpanel");
  await tabs.first().focus();
  const before = await panel.textContent();
  await page.keyboard.press("ArrowRight");
  await expect(tabs.nth(1)).toHaveAttribute("aria-selected", "true");
  expect(await panel.textContent()).not.toBe(before);

  await page.getByRole("link", { name: /^Read all \d+ checks$/ }).click();
  const list = page.locator(".checks details");
  await expect(list).toHaveCount(65);
  await page.locator(".sift input").fill("versioning");
  expect(await list.count()).toBeLessThan(10);
  await list.first().locator("summary").click();
  await expect(list.first().locator(".condition")).toBeVisible();
}
