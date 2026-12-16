# First connection acceptance check

Use disposable Windows 10/11 x64 machines with local console access. Keep the host VPN and the machine used to manage the test separate. Use a short-lived test subscription with a working server. Never attach it to the report. Record the build hash, platform, mode, UI language, source type, observed times and failed step only.

## Automated coverage

From a built checkout, run `python scripts/Capture-Readme.py --test-only`. This opens the compiled UI in Chromium with a synthetic WebView host. Browser requests outside the local fixture are blocked. Results are in `artifacts/stage16/`. Inspect both 1180×828 and 800×600. The script also checks the provider HTML template without invoking a Windows handler. [Desktop tests](../tests/CarbonVPN.Tests/FirstRunAndDiagnosticsTests.cs) exercise the real IPC dispatch, local parsing, stale preview rejection, commit, diagnostic projection and verification decisions. These checks do not time a person or establish a real VPN.

## Timed run with a new user

1. Start with a clean snapshot, WebView2 and an unused Windows account. Pre-check provider availability on another test machine. Make the installer and subscription available. Give the participant only the public README. No configuration edits or coaching.
2. Record **installation to verified connection** from opening Setup. Record **first launch to verified connection** separately from opening CarbonVPN. Keep both timers running during prompts, retries and consent decisions. Stop at the verified result, never when the process starts or a spinner stops. The first-launch target is at most 60 seconds. Record failures as failures.
3. For Setup, use the standard Program Files path and the normal desktop user. Check the detected language, provider origin, imported/skipped counts and suggested server. Expect TUN with the service available. Leave Guard off. Confirm a known test destination works and check its route in Monitor.
4. Repeat from clean snapshots with a QR code and a file. Try a portable account without elevation and with .NET 10 Desktop installed. Expect System Proxy and its app coverage explanation. Check a proxy-aware browser and restoration of the previous Windows proxy after exit.
5. On a separate run, cancel at each preview, refuse optional device consent, test an unusable server and retry. Confirm a failure is distinguishable from success. An already saved profile should survive a failed connection. Reopen an existing installation with custom routing and language preferences. It should keep them.
6. Have a separate bot administrator follow the [provider guide](providers/telegram-and-web.md#check-before-rollout) on their own test page and record any missing steps. Do not send test credentials to the project.

Check the Guard dialog without enabling the switch on a working network. [Guard VM validation](guard-validation.md) covers the separate destructive tests. Use the [signed package checklist](../packaging/README.md) on the final published files before considering a catalog submission.
