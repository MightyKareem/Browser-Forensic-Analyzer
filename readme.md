# Professional Browser Forensic Analyzer v2.1

Windows-focused desktop tool for analyzing Chrome/Edge artifacts, SQLite files, and NTFS metadata with a modern Tkinter GUI.

## Screenshots
- Chrome history tab: ![Chrome history view](Pictures/History_Chrome.png)
- Edge history tab: ![Edge history view](Pictures/History_Edge.png)
- Notepad++ unsaved tab recovery: ![Notepad unsaved tabs](Pictures/Notepad_Unsaved.png)

## Quick Start
1) Install Python 3.8+ on Windows.
2) Install deps: `pip install cryptography pywin32`.
3) Run: `python code.py`.
4) Pick Chrome or Edge tab, choose a profile, then click History / Passwords / Bookmarks.
5) Export results from File > Export Results.

## Requirements
- Windows (uses DPAPI and Windows profile paths).
- Browsers: Chrome or Edge installed.
- Python packages: cryptography, pywin32 (Tkinter and sqlite3 are in the stdlib).
- Close the browser before pulling history/passwords to avoid DB locks.

## Feature Logic (how it is implemented)
- History recovery: `fetch_history` copies the locked History SQLite DB to a temp file, runs a read-only query against `urls`, converts Chrome epochs (1601-01-01) to datetimes, and shows both table and text views with a search filter.
- Password extraction: `get_encryption_key` pulls the base64 key from Local State, removes the DPAPI prefix, and decrypts it with `win32crypt`. `decrypt_password` then detects Chrome v20 app-bound blobs (returns a protected marker), tries AES-GCM for v10/v11, falls back to DPAPI, and finally plain UTF-8.
- Bookmark parsing: `fetch_bookmarks` loads the JSON Bookmarks file and recursively walks children to keep folder paths, normalizing `date_added` strings to integers.
- SQLite inspection: `analyze_header` reads the first 100 bytes, verifies the magic string, decodes page size/encoding/schema, and computes database size. `analyze_pages` walks the first pages to classify B-Tree types and offsets for a concise structure view.
- NTFS MFT peek: `analyze_file_mft` scans the file header every 512 bytes for the `FILE` signature, parses fixed fields (flags, link count, sizes) up to the 1024-byte record limit, and formats readable summaries.
- Notepad++ unsaved recovery: `refresh_notepad_plus_plus` inspects `%APPDATA%\Notepad++\backup` and `session.xml` to list unsaved tabs, then `_read_file_safe` opens files with encoding fallbacks and temp copies if locked.
- GUI flow: `ForensicGUI` builds tabs per browser, a table/text dual view, MFT pane, and a status bar. Searches filter current results; exports write TXT/CSV via the menu. Styling uses a dark theme with Treeview and Notebook customizations for clarity.

## Usage Notes
- Profiles scanned: Default and Profile 1-8 under each browser user data folder.
- File paths (examples): `%LOCALAPPDATA%\Google\Chrome\User Data\{Profile}\History` and `%LOCALAPPDATA%\Microsoft\Edge\User Data\{Profile}\Login Data`.
- Temporary files: `temp_history.db` and `temp_login.db` are removed after each operation.

## Troubleshooting
- History/password access errors: ensure the browser is fully closed.
- No profiles listed: verify the browser is installed and profile folders exist.
- Password shows as "Chrome App-Bound Encryption": Chrome v20+ protects with OS-bound keys; decryption is intentionally skipped.
- SQLite error: confirm the selected file is a valid SQLite DB and not locked.

## Logging and Exports
- Logs: `forensic_analyzer.log` captures operations, errors, and status updates.
- Exports: File > Export Results saves the current tab’s data to TXT or CSV.

## Security and Ethics
- Only analyze systems you own or have written permission to examine.
- Handle recovered passwords responsibly; store exports securely and delete temp files after use.

## Version
- v2.1: current build with MFT preview, SQLite header/page inspection, Chrome v20 app-bound detection, improved GUI styling, Notepad++ unsaved tab viewer, and export/search refinements.
