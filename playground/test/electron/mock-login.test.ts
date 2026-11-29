import { readAuthStorage, readStoredUser } from "../utils.js"
import { expect, test } from "./fixtures.js"
import type { Locator, Page } from "./fixtures.js"

import { expireActiveSession, mockLogin } from "./utils.js"

/** The result cell of the `/authed` table row whose first cell starts with `label`. */
function authedTableResult(page: Page, label: string): Locator {
	return page.getByRole("row", { name: new RegExp(`^${label}`) }).getByRole("cell").nth(1)
}

test("mock sign-in => code redeemed => no token in address bar", async ({ page, getPageFromWindow }) => {
	const signedIn = await mockLogin(page, getPageFromWindow)

	await expect(signedIn).not.toHaveURL(/access_token=/)
})

test("sign-in (mocked) => user marked external, expiry matches cookie", async ({ app, page, getPageFromWindow, getWindowCookies }) => {
	const signedIn = await mockLogin(page, getPageFromWindow)

	const stored = await readStoredUser(signedIn)
	const { externalExpiresAt } = await readAuthStorage(signedIn)
	const cookie = (await getWindowCookies(signedIn)).find(item => item.name.endsWith(".session_token"))
	const users = await signedIn.evaluate(() => (globalThis as any).electron.api.users.list())
	const partitionCookie = await app.evaluate((electron, { partition, name }) => {
		return electron.session.fromPartition(partition).cookies.get({ name })
	}, { partition: `persist:playground:${stored.id}`, name: cookie!.name })
	const defaultCookie = await app.evaluate((electron, name) => electron.session.defaultSession.cookies.get({ name }), cookie!.name)

	expect(users).toEqual([expect.objectContaining({ id: stored.id, isLocal: false })])
	expect(stored.type).toBe("external")
	expect(cookie).toBeTruthy()
	expect(partitionCookie[0]?.value).toBe(cookie!.value)
	expect(defaultCookie).toEqual([])
	// the key holds ms, the cookie whole seconds, so they are compared at that resolution
	expect(Math.floor(Number(externalExpiresAt) / 1000)).toBe(cookie?.expirationDate)
})

test("session (expired) keeps user => warns on page change => checks disagree => re-auth goes to login", async ({ page, getPageFromWindow, getWindowCookies }) => {
	page = await mockLogin(page, getPageFromWindow)
	await expireActiveSession(page, getWindowCookies)

	// a real link to a different page, so the middleware runs. The login lands on /authed, so
	// clicking that route again would be a no-op. A reload would work too but checks less.
	await page.getByRole("link", { name: "Home", exact: true }).click()

	await expect(page.getByTitle("You need to re-authenticate to use some parts of the app.")).toBeVisible()

	await page.getByRole("link", { name: "Authed Only", exact: true }).click()

	expect((await readStoredUser(page)).type).toBe("external")
	await expect(authedTableResult(page, "Session")).toHaveText("expired")

	await page.getByRole("button", { name: "Check expiry" }).click()

	await expect(authedTableResult(page, "Check expiry")).toHaveText("expired")

	await page.getByRole("button", { name: "Check server" }).click()

	await expect(authedTableResult(page, "Check server")).toHaveText("no session")

	// the login page admits a kept user whose session is gone, otherwise this bounces back
	await page.getByRole("button", { name: "Request re-auth" }).click()

	await expect(page).toHaveURL(/\/auth\/login$/)

	page = await mockLogin(page, getPageFromWindow)

	await page.getByRole("link", { name: "Authed Only", exact: true }).click()
	await page.getByRole("button", { name: "Check server" }).click()

	await expect(authedTableResult(page, "Check server")).toHaveText("signed in")
})

test("session (alive) + network blocked => check server fails => the app still navigates", async ({ page, getPageFromWindow, blockNetwork, unblockNetwork }) => {
	page = await mockLogin(page, getPageFromWindow)
	await blockNetwork(page)

	await page.getByRole("button", { name: "Check server" }).click()

	await expect(authedTableResult(page, "Check server")).toHaveText(/Failed to fetch/)
	await expect(page).toHaveURL(/\/authed$/)

	await page.getByRole("link", { name: "Home", exact: true }).click()

	await expect(page).toHaveURL(/app:\/\/bundle\/$/)

	await page.getByRole("link", { name: "Authed Only", exact: true }).click()

	await expect(page).toHaveURL(/\/authed$/)

	await unblockNetwork(page)
	await page.getByRole("button", { name: "Check server" }).click()

	await expect(authedTableResult(page, "Check server")).toHaveText("signed in")
})
