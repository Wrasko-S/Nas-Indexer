"""Automatic classification.

Principle: better 🔴 unknown than a low-confidence guess.
  confidence >= 0.85  -> identified (🟢)
  confidence >= 0.60  -> probable   (🟡)
  otherwise           -> unknown    (🔴)
"""
import json
import os
import re

IDENTIFIED = 0.85
PROBABLE = 0.60

PROGRAM_EXT = {"exe", "msi", "msix", "appx", "msu", "dmg", "pkg", "deb", "rpm", "apk"}
ARCHIVE_EXT = {"zip", "rar", "7z", "tar", "gz", "tgz", "bz2", "xz", "cab"}
DISK_EXT = {"iso", "img", "bin", "cue", "nrg", "mdf", "mds", "vcd"}
DRIVER_EXT = {"inf", "sys", "cat"}
BACKUP_EXT = {"bak", "tib", "tibx", "vhd", "vhdx", "vmdk", "wim", "gho", "spf", "hbk", "dar"}
ROM_EXT = {"nes", "sfc", "smc", "gba", "gb", "gbc", "n64", "z64", "v64", "nds", "3ds", "nsp", "xci",
           "wbfs", "gcm", "rvz", "cso", "pbp", "md", "sms", "gg", "a26"}
AUDIO_EXT = {"mp3", "flac", "m4a", "aac", "ogg", "opus", "wav", "wma", "ape", "alac", "aiff"}
VIDEO_EXT = {"mkv", "mp4", "avi", "mov", "wmv", "m4v", "mpg", "mpeg", "ts", "m2ts", "webm", "flv", "vob"}
SUB_EXT = {"srt", "sub", "ass", "ssa", "idx", "vtt"}
IMAGE_EXT = {"jpg", "jpeg", "png", "gif", "bmp", "tif", "tiff", "heic", "webp", "cr2", "nef", "arw", "dng", "psd"}
DOC_EXT = {"pdf", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "odt", "ods", "odp",
           "txt", "rtf", "md", "csv", "epub", "mobi"}

# File types where the type itself is certain, even if the product is unknown.
# (category, kind, confidence)
TYPE_MAP = {}
def _add(exts, cat, kind, conf=0.86):
    for e in exts.split():
        TYPE_MAP.setdefault(e, (cat, kind, conf))

_add("dll ocx so dylib mui pdb manifest tlb olb ax drv vxd nls lib a o obj class jar pyc pyd pyo node", "System/Program Files", "Program library")
_add("ini cfg conf config reg json yaml yml toml plist prefs properties xml xsd xsl xaml policy", "System/Settings", "Settings")
_add("log etl evtx dmp mdmp hdmp wer trace", "System/Logs", "Log")
_add("tmp temp cache crdownload part partial download bak~ lock lck chk old", "System/Temporary", "Temporary file")
_add("dat db db3 sqlite sqlite3 sdf ldb edb idx pak bin blob jrs jfm", "System/Data", "Data file", 0.80)
_add("lnk url website desktop webloc pif", "Shortcuts", "Shortcut")
_add("htm html xhtml mht mhtml css php asp aspx jsp", "Web Pages", "Web page")
_add("py c cpp cc h hpp cs java js ts jsx tsx lua gd rb go rs swift kt pl sh bat cmd ps1 psm1 vbs vb sql "
     "sln csproj vcxproj vcproj suo user makefile cmake gradle ipynb", "Code", "Source code")
_add("pst ost eml msg mbox dbx nk2 wab emlx", "Email", "Email")
_add("ttf otf fon fnt woff woff2 pfb pfm", "System/Fonts", "Font")
_add("ico cur ani icns", "System/Icons", "Icon")
_add("cer crt pem pfx p12 der key", "System/Certificates", "Certificate")
_add("torrent", "Misc/Torrent", "Torrent")
_add("m3u m3u8 pls wpl xspf cue", "Music/Playlists", "Playlist", 0.80)
_add("mid midi kar", "Music", "MIDI")
_add("nfo diz", "Documents", "Info file", 0.80)
_add("one onetoc2 pub vsd vsdx xps oxps odg wpd wps pages numbers key djvu chm hlp lit azw azw3 cbr cbz", "Documents", "Document")
_add("svg tga dds ai eps xcf kra ora jfif jpe", "Pictures", "Image")
_add("3gp 3g2 divx ogv mts asf rm rmvb f4v", "Video", "Video", 0.75)
_add("zipx lzh lha arj ace z lz lzma zst", "Archives", "Archive", 0.80)
_add("bkf nbk mrimg adi tbi qic", "Backup", "Backup")
_add("sav save sl2 ess", "Games/Saves", "Game save", 0.65)
_add("mdb accdb", "Documents", "Access database")
_add("thm xmp aae", "Pictures/Sidecar Files", "Image info", 0.80)

PROGRAM_DIR_RE = re.compile(r"[\\/](program files(?: \(x86\))?|programdata|appdata[\\/](?:local|roaming|locallow))[\\/]([^\\/]+)", re.I)

# Folder names (English and Norwegian) that hint at a category
FOLDER_HINTS = [
    (r"\b(spill|games?|steam|gog|roms?|emulat\w*)\b", "Games"),
    (r"\b(drivere?|drivers?)\b", "Drivers"),
    (r"(backups?|sikkerhetskopi\w*)", "Backup"),
    (r"\b(musikk|music|mp3|flac)\b", "Music"),
    (r"\b(filmer?|movies?)\b", "Movies"),
    (r"\b(tv|serier|series|tv[- ]?shows?)\b", "TV"),
    (r"\b(bilder|foto\w*|photos?|pictures?|dcim)\b", "Pictures"),
    (r"\b(programmer|programs?|software|apps?|installers?)\b", "Software"),
]

TV_RE = re.compile(r"(.*?)[ ._\-\[]*\b[Ss](\d{1,2})[ ._]?[Ee](\d{1,3})\b|(.*?)[ ._\-]+(\d{1,2})x(\d{2})\b")
MOVIE_RE = re.compile(r"^(.+?)[ ._\-\(\[]+((?:19|20)\d{2})(?:[ ._\-\)\]]|$)")
VERSION_RE = re.compile(r"(?<![\d.])(\d+(?:[._]\d+){1,3})(?![\d.])")


def status_for(conf):
    if conf >= IDENTIFIED:
        return "identified"
    if conf >= PROBABLE:
        return "probable"
    return "unknown"


GENERIC_WORDS = {"setup", "install", "installer", "installation", "update", "updater", "patch", "hotfix",
                 "x64", "x86", "win", "win32", "win64", "windows", "amd64", "arm64", "64bit", "32bit",
                 "full", "offline", "online", "web", "silent", "portable", "free", "en", "us", "no", "nb",
                 "multi", "release", "final", "latest", "new", "client", "ww", "enterprise", "standard",
                 "pro", "professional", "data", "app", "application", "program", "file", "download",
                 "msi", "exe", "bin", "tool", "tools", "driver", "drivers", "v", "ver", "version", "build",
                 "lang", "language", "norsk", "norwegian", "english"}


def guess_product(stem):
    """"netspeedmonitor_2_5_4_0_x64_setup" -> "Netspeedmonitor". Returns None when the name is too generic."""
    words = re.findall(r"[a-zæøå][a-zæøå0-9+]*", stem.lower())
    words = [w for w in words if w not in GENERIC_WORDS and not re.fullmatch(r"v?\d+[a-z]?", w)]
    words = [re.sub(r"\d+$", "", w) if len(re.sub(r"\d+$", "", w)) >= 4 else w for w in words]
    if not words or len(words) > 4:
        return None
    name = " ".join(words)
    letters = re.sub(r"[^a-zæøå]", "", name)
    if len(letters) < 4 or re.fullmatch(r"(.)\1+", letters):
        return None
    return " ".join(w[:1].upper() + w[1:] for w in words)


def nice_case(s):
    s = s.strip(" _-.")
    return s.title() if s.isupper() and len(s) > 3 else s


def parse_music_name(stem):
    """"(6)THE WALL_ Pink Floyd - Mother" -> album The Wall, artist Pink Floyd, title Mother.
    Also "Pink Floyd - Mother", "06 - Pink Floyd - Mother", "Pink Floyd - The Wall - 06 - Mother"."""
    s = re.sub(r"^\(?\d{1,3}\)?[\s._-]*", "", stem.replace("_-_", " - "))
    parts = [p.strip() for p in re.split(r"\s+-\s+", s) if p.strip()]
    parts = [p for p in parts if not re.fullmatch(r"\d{1,3}", p)]
    if len(parts) < 2:
        return None
    left, title = parts[0], parts[-1]
    album = parts[1] if len(parts) >= 3 else None
    m = re.match(r"^(.+?)[_:]\s+(.+)$", left)  # "Album_ Artist" (a colon often becomes _ in file names)
    if m and not album:
        album, artist = m.group(1), m.group(2)
    else:
        artist = left
    out = {"artist": nice_case(artist), "title": nice_case(title)}
    if album:
        out["album"] = nice_case(album)
    if len(re.sub(r"[^\w]", "", out["artist"])) < 2:
        return None
    return out


def clean_title(s):
    s = re.sub(r"[._]+", " ", s or "").strip(" -[]()")
    return re.sub(r"\s+", " ", s)


class Classifier:
    def __init__(self, rules_path):
        self.rules = []
        if os.path.exists(rules_path):
            with open(rules_path, encoding="utf-8") as f:
                for r in json.load(f):
                    names = list(r.get("names", []))
                    # "words" match the word when it is not adjacent to other letters,
                    # e.g. avg in "avg_free_2015" and "setup-avg", but not in "savgame"
                    names += [r"(?<![a-z])" + re.escape(w.lower()) + r"(?![a-z])" for w in r.get("words", [])]
                    r["_names"] = [re.compile(p, re.I) for p in names]
                    r["_meta"] = [re.compile(p, re.I) for p in r.get("meta", [])]
                    self.rules.append(r)

    def folder_hint(self, folder):
        low = (folder or "").lower().replace("\\", "/")
        hit = None
        for pattern, cat in FOLDER_HINTS:
            for m in re.finditer(pattern, low):
                # The last (deepest) match in the path wins
                if hit is None or m.start() >= hit[0]:
                    hit = (m.start(), cat)
        return hit[1] if hit else None

    def match_rule(self, stem, folder, meta):
        meta_text = " ".join(str(meta.get(k, "")) for k in
                             ("ProductName", "CompanyName", "FileDescription", "OriginalFilename"))
        for r in self.rules:
            if meta_text.strip() and any(p.search(meta_text) for p in r["_meta"]):
                return r, "meta"
        for r in self.rules:
            if any(p.search(stem) for p in r["_names"]):
                in_folder = any(p.search(folder or "") for p in r["_names"])
                return r, "name+folder" if in_folder else "name"
        # The folder name closest to the file, e.g. "Office 2007 Enterprise - Norsk\EnterpriseWW.msi"
        near = " / ".join(re.split(r"[\\/]", (folder or "").lower())[-2:])
        for r in self.rules:
            if any(p.search(near) for p in r["_names"]):
                return r, "folder"
        return None, None

    def classify(self, name, ext, folder, meta):
        stem = os.path.splitext(name)[0]
        low = stem.lower()
        hint = self.folder_hint(folder)
        res = dict(category=None, product=None, vendor=None, version=None, kind=None,
                   keywords=None, confidence=0.0, reason=None)

        if ext in PROGRAM_EXT or ext in ARCHIVE_EXT or ext in DISK_EXT:
            self._program_like(res, stem, low, ext, folder, meta, hint)
        elif ext in VIDEO_EXT:
            self._video(res, stem, hint, meta)
        elif ext in AUDIO_EXT:
            res.update(category="Music", kind=ext.upper())
            artist = meta.get("Artist") or meta.get("Albumartist")
            if artist and (meta.get("Title") or meta.get("Album")):
                res.update(product=artist, kind=meta.get("Album") or ext.upper(),
                           keywords=meta.get("Title"), confidence=0.92,
                           reason="Music tags (artist/album/title)")
            else:
                parsed = parse_music_name(stem)
                if parsed and parsed.get("artist"):
                    res.update(product=parsed["artist"], kind=parsed.get("album") or ext.upper(),
                               keywords=parsed.get("title"), confidence=0.75,
                               reason="Artist and title parsed from the file name")
                else:
                    res.update(confidence=0.70, reason="Audio file without tags")
        elif ext in IMAGE_EXT:
            res.update(category="Pictures", kind="Photo" if meta.get("CameraModel") else "Image",
                       product=meta.get("CameraModel"), vendor=meta.get("CameraMake"),
                       confidence=0.90, reason="Image file" + (" with EXIF" if meta.get("CameraModel") else ""))
        elif ext in DOC_EXT:
            res.update(category="Documents", kind=ext.upper(), product=meta.get("Title"),
                       vendor=meta.get("Author"), confidence=0.88, reason="Document file")
        elif ext in SUB_EXT:
            res.update(category="Movies/Subtitles" if hint != "TV" else "TV/Subtitles",
                       kind="Subtitle", confidence=0.85, reason="Subtitle file")
        elif ext in DRIVER_EXT:
            res.update(category="Drivers", kind="Driver file", confidence=0.85, reason="Driver file")
        elif ext in BACKUP_EXT:
            res.update(category="Backup", kind=ext.upper(), confidence=0.88, reason="Backup / disk image format")
        elif ext in ROM_EXT:
            res.update(category="Games/ROMs", kind=ext.upper(), product=clean_title(re.sub(r"\(.*?\)|\[.*?\]", "", stem)),
                       confidence=0.85, reason="Game ROM")
        elif ext in TYPE_MAP:
            cat, kind, conf = TYPE_MAP[ext]
            res.update(category=cat, kind=kind, confidence=conf, reason=f"Known file type ({ext})")
            m = PROGRAM_DIR_RE.search(folder or "")
            if meta.get("ProductName"):
                res.update(product=meta["ProductName"], vendor=meta.get("CompanyName"),
                           reason=f"Known file type ({ext}) with product name from the file")
            elif m and cat.startswith("System"):
                res.update(product=m.group(2), reason=f"Known file type ({ext}) in a program folder")
        elif hint:
            res.update(category=hint, confidence=0.50, reason=f"Only the folder name suggests {hint}")
        else:
            res.update(category="Misc", confidence=0.20, reason="Unknown file type")

        if not res.get("version"):
            v = meta.get("ProductVersion") or meta.get("FileVersion")
            if not v and (ext in PROGRAM_EXT or ext in ARCHIVE_EXT):
                m = VERSION_RE.search(stem)
                v = m.group(1).replace("_", ".") if m else None
            res["version"] = v
        res["status"] = status_for(res["confidence"])
        return res

    def _program_like(self, res, stem, low, ext, folder, meta, hint):
        rule, how = self.match_rule(low, folder, meta)
        is_program = ext in PROGRAM_EXT
        if any(w in low for w in ("setup", "install", "installer")) or ext in ("msi", "msix", "msu"):
            kind = "Installer"
        elif any(w in low for w in ("update", "patch", "hotfix")):
            kind = "Update"
        elif "portable" in low:
            kind = "Portable"
        elif ext in ARCHIVE_EXT:
            kind = "Archive"
        elif ext in DISK_EXT:
            kind = "Disk image"
        else:
            kind = "Program"
        res["kind"] = kind

        if rule:
            res.update(category=rule.get("category"), product=rule.get("product"),
                       vendor=rule.get("vendor"), keywords=" ".join(rule.get("keywords", [])) or None)
            if how == "meta":
                res.update(confidence=0.95, reason="File metadata matches a known rule")
                if meta.get("ProductName") and len(meta["ProductName"]) <= 80:
                    res["product"] = meta["ProductName"]
            elif how == "folder":
                res.update(confidence=0.65, reason="Folder name matches a known rule")
            elif how == "name+folder":
                res.update(confidence=0.86 if is_program else 0.75,
                           reason="File and folder name match a known rule")
            else:
                res.update(confidence=0.75 if is_program else 0.65,
                           reason="File name matches a known rule")
            return

        if meta.get("ProductName") and meta.get("CompanyName"):
            cat = "Games" if hint == "Games" else "Software"
            res.update(category=cat, product=meta["ProductName"], vendor=meta["CompanyName"],
                       confidence=0.86, reason="Product name and vendor from file metadata")
            return
        if meta.get("ProductName") or meta.get("FileDescription"):
            res.update(category="Games" if hint == "Games" else "Software",
                       product=meta.get("ProductName") or meta.get("FileDescription"),
                       vendor=meta.get("CompanyName"), confidence=0.70,
                       reason="Partial file metadata")
            return

        guess = guess_product(stem) if is_program else None
        if guess:
            res.update(category="Games" if hint == "Games" else hint if hint in ("Drivers",) else "Software",
                       product=guess, confidence=0.62,
                       reason="Product name parsed from the file name (no metadata or rule)")
            return
        if ext in ARCHIVE_EXT:
            res.update(category="Archives" if not hint else hint, confidence=0.65 if hint else 0.62,
                       reason="Archive file" + (f" in a {hint} folder" if hint else ""))
        elif ext in DISK_EXT:
            res.update(category="Archives/Disk Images" if not hint else hint,
                       confidence=0.62, reason="Disk image" + (f" in a {hint} folder" if hint else ""))
        elif hint in ("Games", "Drivers", "Software"):
            res.update(category=hint, confidence=0.60, reason=f"Program in a {hint} folder, unknown product")
        else:
            res.update(category="Software", confidence=0.30,
                       reason="Program without metadata or a known name")

    def _video(self, res, stem, hint, meta):
        tv = TV_RE.match(stem)
        mv = MOVIE_RE.match(stem)
        if tv:
            show = clean_title(tv.group(1) if tv.group(1) is not None else tv.group(4))
            season = tv.group(2) or tv.group(5)
            ep = tv.group(3) or tv.group(6)
            res.update(category="TV", product=show or None, kind=f"S{int(season):02d}E{int(ep):02d}",
                       confidence=0.90 if show else 0.75, reason="Season/episode in the file name")
        elif mv:
            res.update(category="Movies", product=f"{clean_title(mv.group(1))} ({mv.group(2)})",
                       kind="Movie", confidence=0.85 if hint in (None, "Movies") else 0.70,
                       reason="Title and year in the file name")
        elif hint in ("Movies", "TV"):
            res.update(category=hint, product=clean_title(stem), kind="Video", confidence=0.65,
                       reason=f"Video in a {hint} folder")
        else:
            res.update(category="Video", kind="Video", confidence=0.60, reason="Video file, unknown content")
