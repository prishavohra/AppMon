AppMon DevSecOps - Windows x64 portable package

START
1. Extract the complete ZIP to a folder.
2. Double-click Start-AppMon.bat. It opens the dashboard in your browser when
   the local server is ready.
3. Copy `.env.example` to `.env` in the extracted folder and set GEMINI_API_KEY
   in `.env`. Restart the app if it was already running.
4. Choose a target and remediation mode, then press Start.

Incident reports are saved in the `reports` folder as both PDF and Markdown.
See `MINI-PROJECT-CHECKLIST.md` for progress against the project brief.

The package includes Python and the application dependencies. No separate Python,
compiler, or agent installation is required. Internet access and a valid Gemini
API key are required for Gemini requests. The dashboard reads the key from the
GEMINI_API_KEY environment variable (loaded from `.env`) and does not show a
key-entry box. The key is not included in this package; configure it separately
on each computer. Do not share or commit `.env`.

Keep the console window open while using the app. Press Ctrl+C in that window to
stop the dashboard. The dashboard listens only on your own computer.

SECURITY
The package includes an unsigned native AppMon DLL. Some Windows Smart App Control
or organization policies may block unsigned native files. Do not disable or bypass
those protections; contact the person distributing the package if Windows blocks it.
This package is not code-signed, so it cannot guarantee SmartScreen reputation on
every recipient's computer.
