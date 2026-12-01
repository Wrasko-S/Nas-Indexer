# NAS Indexer

**A local web app that indexes, classifies and searches everything on your NAS — without moving a single file.**

Made by **Wrasko Games** · [Join the Wrasko Games Discord](https://discord.gg/nkxkg4PWa) for updates, feedback and bug reports.

---

NAS Indexer scans your NAS (or any local drive), works out what each file is (programs, games, movies, TV episodes, music, pictures, documents, drivers, backups …) and makes everything searchable in your browser.

- Original files are only opened for reading. They are never moved, renamed or changed.
- Everything is stored in its own SQLite database (`nas_index.db`).
- Only new or changed files are analyzed again on later scans.
- Pure Python standard library — optional packages just add more metadata.

## Getting started

1. Install Python 3.10 or newer (tick **Add to PATH** on Windows).
2. Open `config.json` and set `roots` to the folders you want indexed, for example:
   ```json
   "roots": ["\\\\NAS\\Share", "\\\\NAS\\Media", "D:\\"]
   ```
   In JSON, every `\` must be written as `\\`.
   If you only enter the name of the NAS, e.g. `"\\\\NAS"`, the program finds all shared folders on it by itself (Windows).
3. Double-click `start.bat` (or run `python server.py`). Your browser opens http://127.0.0.1:8765.
4. Click **Scan now**. The first scan takes the longest; later scans only analyze new and changed files.

The program works without any extra packages. These give more metadata if installed:

```
pip install -r requirements-optional.txt
```

| Package  | Adds                                         |
|----------|----------------------------------------------|
| mutagen  | Artist, album, title and bitrate for music   |
| Pillow   | Camera, date and resolution for pictures     |
| olefile  | Product name and vendor from MSI files       |
| pypdf    | Title, author and page count for PDFs        |

For video (codec, resolution and duration), `ffprobe` must be on PATH (it comes with ffmpeg).
Metadata from EXE files (product name, vendor, version) is read without extra packages.

Scan without the web interface: `python indexer.py` (optionally followed by folders to scan).

## Status

| | Status | Meaning |
|---|---|---|
| 🟢 | Identified | Confidence at least 85% (e.g. product name from file metadata) |
| 🟡 | Probable | 60–85% (e.g. only the file name matches a rule) |
| 🔴 | Unknown | Below 60%. The program does not guess |
| 🔵 | Manual | You decided it, and it always wins |
| ⚪ | Missing | The file existed at the previous scan, but not now |

## The review list

**Review list** shows every 🔴 and 🟡 file. Right-click to:
identify, accept the suggestion, change category, add keywords, open file location,
copy path, see details, ignore, or reset to automatic.

- Ctrl- and Shift-click select several files at once.
- When you identify one file, the program offers to apply the same to similar files
  (same name pattern, or unknown files of the same type in the same folder).
- Double-click shows all details and metadata.

## Manual choices

Manual choices are stored in a separate table and tied to the file's **fingerprint**
(size + the beginning and end of the file). They therefore survive rescans,
moves and renames.

## Rules

`rules.json` contains known programs. Feel free to add more:

```json
{"product": "AVG Antivirus", "vendor": "AVG Technologies", "category": "Software/Security",
 "words": ["avg"], "meta": ["\\bAVG\\b"], "keywords": ["avg", "antivirus"]}
```

- `words`: words in the file name (not inside other words: `avg` matches `avg_free.exe`, not `savgame.exe`)
- `names`: regular expressions against the file name (lower case)
- `meta`: regular expressions against the product name and vendor from the file. A match here gives 🟢.

A file name match alone gives 🟡. A misspelled file name like `agv668installer.exe` matches no rule,
but if the vendor is still written in the file's properties, the file becomes 🟢 identified as AVG.

Folder names in both English and Norwegian (e.g. `Games`/`Spill`, `Music`/`Musikk`) are used as hints.

## Settings (`config.json`)

| Key | Meaning |
|---|---|
| `roots` | Folders to index (network shares or local drives) |
| `database` | Database file (relative to the program folder) |
| `host` / `port` | Web address. `127.0.0.1` = this PC only |
| `scan_on_start` | Scan when the program starts |
| `scan_interval_minutes` | Automatic scan while the program is running (0 = off) |
| `fingerprint_bytes` | How much of the beginning and end is read for the fingerprint |
| `use_ffprobe` | Read video metadata with ffprobe |
| `exclude_dirs` / `exclude_files` | Folders and files to skip (`#recycle`, `@eaDir`, `Thumbs.db` …) |

## Resetting the index

Stop the server and delete `nas_index.db`, `nas_index.db-wal` and `nas_index.db-shm`.
A new, empty database is created on the next start. Note that this also removes your manual choices.

## Files

| File | Contents |
|---|---|
| `server.py` | Web server and API |
| `indexer.py` | Scanning and fingerprints |
| `classify.py` | Automatic classification |
| `metadata.py` | Metadata reading (EXE, MSI, Office, PDF, images, audio, video) |
| `db.py` | Database, full-text search and manual choices |
| `rules.json` | Known programs |
| `static/index.html` | The web interface |

## Limitations

- Zip, rar and ISO files are treated as a single file. Their contents are not indexed.
- No full-text indexing of document contents, only metadata.
- "Open file location" works when the program runs on the same Windows PC as the browser.
  Otherwise the path is copied to the clipboard.

## Community

Questions, ideas or bugs? Come say hi on the **[Wrasko Games Discord](https://discord.gg/nkxkg4PWa)**.

## License

Released under the [MIT License](LICENSE). You are free to use, modify and share it — just keep the copyright notice.

© 2026 Wrasko Games
