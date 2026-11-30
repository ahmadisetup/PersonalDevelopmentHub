# Personal Development Hub roadmap

**Alpha · updated 2026-11-30 · local review only**

برای ادامهٔ کار از شاخهٔ `security-hardening-alpha` شروع کنید. هر ۱۴ تست محلی و اجرای CI موفق بوده‌اند. قدم بعدی، بررسی تنظیمات پیش‌فرض پراکسی و اجرای محلی پیش از ادغام است. وضعیت پروژه را همین‌جا در شاخهٔ `main` به‌روز کنید.

## Where to resume

| Item | Last verified state |
| --- | --- |
| Default branch | `main` contains the .NET 8 MVP and this roadmap. The hardening changes are awaiting review and merge. |
| Working version | [`security-hardening-alpha`](https://github.com/ahmadisetup/PersonalDevelopmentHub/tree/security-hardening-alpha), ASP.NET Core 10. [Tested commit `1a3c4ca`](https://github.com/ahmadisetup/PersonalDevelopmentHub/commit/1a3c4caeea73046b2dd6f47c60534eb8ce035048). |
| Verification | Local Release build succeeded. All 14 test cases passed. [GitHub Actions succeeded on the same commit](https://github.com/ahmadisetup/PersonalDevelopmentHub/actions/runs/46251417320). GitHub API tests used a fake HTTP handler. The local NuGet advisory feed was unreachable during restore. |
| Deployment and integration | No public deployment was performed. Live private-repository access and the ChatGPT connector flow still need validation. |

From a fresh checkout with the .NET 10 SDK, reproduce the baseline before editing:

```sh
git switch security-hardening-alpha
dotnet test tests/PersonalDevHub.Tests/PersonalDevHub.Tests.csproj --configuration Release
```

## Delivered on the hardening branch

- Fixed compilation of the admin UI and SQLite queries used for session expiry and handoff ordering.
- Added CSRF tokens to login, logout and admin forms. Added a persistent 15-minute lockout after five failures from one observed address and secure production session cookies.
- Added host and MCP origin checks, bounded GitHub responses, repository path validation and UTF-8 file decoding. Project tokens expire and are checked for revocation on each MCP request.
- Added unit and integration tests and a GitHub Actions build and test workflow.

## Open work in order

1. **Review the Alpha branch before merging.** Start with forwarded headers and the local launch scripts. The code clears both proxy trust lists and installs the forwarding middleware even with no configured proxy. Add a test proving a direct client cannot set the effective IP or scheme when the list is empty. Check that the documented launch command opens a working dashboard on loopback while production requires HTTPS. Review first-run password handling so credentials cannot enter collected console logs. Run CI on the resulting commit and record the reviewed SHA here.
2. **Verify private GitHub contents access.** Token setup currently checks repository metadata. Check a read of the configured branch with a disposable fine-grained token on a test repository, and cover the case where metadata is readable but contents are denied. Record the result without credentials. Keep the token limited to selected repositories and read access.
3. **Complete MCP authorization and transport.** The Alpha advertises protocol revision `2025-03-26` and accepts manually issued bearer tokens. Choose an authorization server, implement discovery and Authorization Code with PKCE S256, bind tokens to the intended resource and project, then test expiry, refresh and revocation. Verify the target transport revision and complete the ChatGPT flow in an authorized test environment. [Detailed implementation and acceptance notes](https://github.com/ahmadisetup/PersonalDevelopmentHub/blob/1a3c4caeea73046b2dd6f47c60534eb8ce035048/docs/CHATGPT-CONNECTION.md).
4. **Complete operational security review.** Resolve admin MFA, distributed login attempts, protection of the Data Protection keys, database migrations, backup/restore and audit retention. Keep the Alpha label pending independent review. [Security notes](https://github.com/ahmadisetup/PersonalDevelopmentHub/blob/1a3c4caeea73046b2dd6f47c60534eb8ce035048/SECURITY.md).
5. **Deferred feature.** Any future GitHub write tools need a separately approved design and a review workflow. The current gateway grants read access only.

After each milestone, update the date, working branch, tested commit, CI link and first open task in this file. Keep credentials, databases and key files out of the handoff.
