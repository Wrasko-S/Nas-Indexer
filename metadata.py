"""Reads metadata from files. Everything is read-only, and only the parts of the file that are needed.

Optional packages give more metadata if installed:
    mutagen (music), Pillow (images), olefile (MSI), pypdf (PDF)
ffprobe is used for video/audio if it is on PATH.
"""
import json
import shutil
import struct
import subprocess
import zipfile
import re

try:
    import mutagen  # type: ignore
except ImportError:
    mutagen = None
try:
    from PIL import Image  # type: ignore
except ImportError:
    Image = None
try:
    import olefile  # type: ignore
except ImportError:
    olefile = None
try:
    import pypdf  # type: ignore
except ImportError:
    pypdf = None

FFPROBE = shutil.which("ffprobe")

PE_EXT = {"exe", "dll", "sys", "ocx", "scr", "cpl"}
AUDIO_EXT = {"mp3", "flac", "m4a", "aac", "ogg", "opus", "wav", "wma", "ape", "alac", "aiff"}
VIDEO_EXT = {"mkv", "mp4", "avi", "mov", "wmv", "m4v", "mpg", "mpeg", "ts", "m2ts", "webm", "flv", "vob"}
IMAGE_EXT = {"jpg", "jpeg", "png", "gif", "bmp", "tif", "tiff", "heic", "webp", "cr2", "nef", "arw", "dng"}
OFFICE_EXT = {"docx", "xlsx", "pptx", "docm", "xlsm", "pptm"}

VERSION_KEYS = ("ProductName", "CompanyName", "FileDescription", "FileVersion",
                "ProductVersion", "OriginalFilename", "InternalName", "LegalCopyright")


def extract(path, ext, use_ffprobe=True):
    """Returns a dict of metadata. Does not raise for ordinary errors."""
    try:
        if ext in PE_EXT:
            return pe_version_info(path)
        if ext == "msi":
            return msi_info(path)
        if ext in ("doc", "xls", "ppt"):
            p = cfb_summary_info(path)
            return {k: v for k, v in (("Title", p.get(2)), ("Subject", p.get(3)), ("Author", p.get(4))) if v}
        if ext in OFFICE_EXT:
            return office_info(path)
        if ext == "pdf":
            return pdf_info(path)
        if ext in IMAGE_EXT:
            return image_info(path)
        if ext in AUDIO_EXT:
            return audio_info(path, use_ffprobe)
        if ext in VIDEO_EXT:
            return video_info(path) if use_ffprobe else {}
    except Exception as e:  # noqa: BLE001 - one odd file must never stop the scan
        return {"_error": f"{type(e).__name__}: {e}"}
    return {}


# --- Windows programs (EXE/DLL) -----------------------------------------------------------

def pe_version_info(path):
    """Reads version information (product name, vendor etc.) from a PE file.

    Reads only the headers and the resource section, not the whole file. Important when an
    installer is several hundred MB and lives on the NAS.
    """
    with open(path, "rb") as f:
        mz = f.read(64)
        if len(mz) < 64 or mz[:2] != b"MZ":
            return {}
        pe_off = struct.unpack_from("<I", mz, 0x3C)[0]
        f.seek(pe_off)
        head = f.read(24)
        if len(head) < 24 or head[:4] != b"PE\0\0":
            return {}
        n_sections = struct.unpack_from("<H", head, 6)[0]
        opt_size = struct.unpack_from("<H", head, 20)[0]
        opt = f.read(opt_size)
        if len(opt) < 2:
            return {}
        magic = struct.unpack_from("<H", opt, 0)[0]
        dd_off = 96 if magic == 0x10B else 112 if magic == 0x20B else None
        if dd_off is None or len(opt) < dd_off + 24:
            return {}
        rsrc_rva, rsrc_size = struct.unpack_from("<II", opt, dd_off + 16)
        if not rsrc_rva:
            return {}
        sections = f.read(40 * n_sections)
        sec = None
        for i in range(n_sections):
            _name, vsize, vaddr, rawsize, rawptr = struct.unpack_from("<8sIIII", sections, i * 40)
            if vaddr <= rsrc_rva < vaddr + max(vsize, rawsize):
                sec = (vaddr, rawsize, rawptr)
                break
        if not sec:
            return {}
        vaddr, rawsize, rawptr = sec
        f.seek(rawptr)
        data = f.read(min(rawsize, 32 * 1024 * 1024))

    base = rsrc_rva - vaddr

    def directory(off):
        if off + 16 > len(data):
            return []
        n_named, n_id = struct.unpack_from("<HH", data, off + 12)
        out = []
        for i in range(n_named + n_id):
            e = off + 16 + i * 8
            if e + 8 > len(data):
                break
            name, target = struct.unpack_from("<II", data, e)
            out.append((name, target))
        return out

    RT_VERSION = 16
    level1 = [t for n, t in directory(base) if n == RT_VERSION]
    if not level1 or not level1[0] & 0x80000000:
        return {}
    level2 = directory(base + (level1[0] & 0x7FFFFFFF))
    if not level2:
        return {}
    t2 = level2[0][1]
    if t2 & 0x80000000:
        level3 = directory(base + (t2 & 0x7FFFFFFF))
        if not level3:
            return {}
        t3 = level3[0][1]
    else:
        t3 = t2
    entry = base + (t3 & 0x7FFFFFFF)
    if entry + 8 > len(data):
        return {}
    d_rva, d_size = struct.unpack_from("<II", data, entry)
    start = d_rva - vaddr
    blob = data[start:start + d_size]
    return parse_version_blob(blob)


def parse_version_blob(blob):
    info = {}
    for key in VERSION_KEYS:
        needle = key.encode("utf-16-le") + b"\0\0"
        i = blob.find(needle)
        if i < 0:
            continue
        j = i + len(needle)
        j = (j + 3) & ~3
        k = j
        while k + 1 < len(blob) and blob[k:k + 2] != b"\0\0":
            k += 2
        value = blob[j:k].decode("utf-16-le", errors="ignore").strip()
        if value:
            info[key] = value
    # Binary file version from VS_FIXEDFILEINFO as a fallback
    sig = blob.find(b"\xbd\x04\xef\xfe")
    if sig >= 0 and sig + 16 <= len(blob) and "FileVersion" not in info:
        ms, ls = struct.unpack_from("<II", blob, sig + 8)
        info["FileVersion"] = f"{ms >> 16}.{ms & 0xFFFF}.{ls >> 16}.{ls & 0xFFFF}"
    return info


# --- MSI ------------------------------------------------------------------------------------

def msi_info(path):
    """Product name and vendor from MSI. In MSI, Subject = product and Author = vendor."""
    if olefile is not None:
        ole = olefile.OleFileIO(path)
        try:
            m = ole.get_metadata()
            s = lambda v: v.decode("cp1252", "ignore").strip() if isinstance(v, bytes) else (v or "")
            props = {2: s(m.title), 3: s(m.subject), 4: s(m.author), 5: s(m.keywords), 6: s(m.comments)}
        finally:
            ole.close()
    else:
        props = cfb_summary_info(path)
    out = {}
    if props.get(3):
        out["ProductName"] = props[3]
    if props.get(4):
        out["CompanyName"] = props[4]
    if props.get(6):
        out["FileDescription"] = props[6]
    if props.get(2) and props[2] != "Installation Database":
        out["Title"] = props[2]
    if props.get(5):
        out["Keywords"] = props[5]
    return out


def cfb_summary_info(path):
    """Reads "SummaryInformation" from an OLE/CFB file (MSI, old .doc/.xls) without extra packages.
    Reads only the sectors that are needed."""
    END = 0xFFFFFFFE
    with open(path, "rb") as f:
        h = f.read(512)
        if len(h) < 512 or h[:8] != bytes.fromhex("D0CF11E0A1B11AE1"):
            return {}
        ssz = 1 << struct.unpack_from("<H", h, 0x1E)[0]
        mssz = 1 << struct.unpack_from("<H", h, 0x20)[0]
        n_fat, first_dir = struct.unpack_from("<II", h, 0x2C)
        cutoff, first_minifat, n_minifat, first_difat, n_difat = struct.unpack_from("<IIIII", h, 0x38)

        def sector(n):
            f.seek((n + 1) * ssz)
            return f.read(ssz)

        fat_sectors = [x for x in struct.unpack_from("<109I", h, 0x4C) if x < END][:n_fat]
        nxt, guard = first_difat, 0
        while nxt < END and len(fat_sectors) < n_fat and guard < 10000:
            d = sector(nxt)
            vals = struct.unpack_from(f"<{ssz // 4}I", d)
            fat_sectors += [x for x in vals[:-1] if x < END]
            nxt, guard = vals[-1], guard + 1
        fat = []
        for s_ in fat_sectors[:n_fat]:
            fat.extend(struct.unpack(f"<{ssz // 4}I", sector(s_)))

        def chain(start, limit=1_000_000):
            out, cur = [], start
            while cur < END and cur < len(fat) and len(out) < limit:
                out.append(cur)
                cur = fat[cur]
            return out

        root = None
        target = None
        for ds in chain(first_dir, 4096):
            d = sector(ds)
            for i in range(ssz // 128):
                e = d[i * 128:(i + 1) * 128]
                nlen = struct.unpack_from("<H", e, 64)[0]
                name = e[:max(nlen - 2, 0)].decode("utf-16-le", "ignore")
                etype = e[66]
                start, size = struct.unpack_from("<II", e, 116)
                if etype == 5:
                    root = (start, size)
                elif etype == 2 and name == "\x05SummaryInformation":
                    target = (start, size)
            if root and target:
                break
        if not target or target[1] > 1_000_000:
            return {}
        start, size = target
        if size < cutoff:
            if not root:
                return {}
            minifat = []
            for s_ in chain(first_minifat, max(n_minifat, 1) + 1):
                minifat.extend(struct.unpack(f"<{ssz // 4}I", sector(s_)))
            root_chain = chain(root[0])
            data, cur = b"", start
            while cur < END and cur < len(minifat) and len(data) < size:
                off = cur * mssz
                idx = off // ssz
                if idx >= len(root_chain):
                    break
                f.seek((root_chain[idx] + 1) * ssz + off % ssz)
                data += f.read(mssz)
                cur = minifat[cur]
        else:
            data = b"".join(sector(s_) for s_ in chain(start, size // ssz + 2))
        data = data[:size]
    return parse_property_set(data)


def parse_property_set(data):
    if len(data) < 48:
        return {}
    sec_off = struct.unpack_from("<I", data, 44)[0]
    if sec_off + 8 > len(data):
        return {}
    n_props = struct.unpack_from("<I", data, sec_off + 4)[0]
    entries = []
    for i in range(min(n_props, 200)):
        p = sec_off + 8 + i * 8
        if p + 8 > len(data):
            break
        entries.append(struct.unpack_from("<II", data, p))
    codepage = 1252
    for pid, off in entries:
        o = sec_off + off
        if pid == 1 and o + 6 <= len(data):
            codepage = struct.unpack_from("<H", data, o + 4)[0]
    enc = "utf-8" if codepage == 65001 else f"cp{codepage}"
    try:
        "".encode(enc)
    except LookupError:
        enc = "cp1252"
    out = {}
    for pid, off in entries:
        o = sec_off + off
        if o + 8 > len(data):
            continue
        vtype = struct.unpack_from("<I", data, o)[0]
        if vtype == 30:  # VT_LPSTR
            n = struct.unpack_from("<I", data, o + 4)[0]
            out[pid] = data[o + 8:o + 8 + n].split(b"\0")[0].decode(enc, "ignore").strip()
        elif vtype == 31:  # VT_LPWSTR
            n = struct.unpack_from("<I", data, o + 4)[0]
            out[pid] = data[o + 8:o + 8 + 2 * n].decode("utf-16-le", "ignore").split("\0")[0].strip()
    return out


# --- Documents ------------------------------------------------------------------------------

def office_info(path):
    out = {}
    with zipfile.ZipFile(path) as z:
        names = set(z.namelist())
        if "docProps/core.xml" in names:
            xml = z.read("docProps/core.xml").decode("utf-8", "ignore")
            for tag, key in (("dc:title", "Title"), ("dc:creator", "Author"),
                             ("dc:subject", "Subject"), ("dcterms:created", "Created")):
                m = re.search(rf"<{tag}[^>]*>(.*?)</{tag}>", xml, re.S)
                if m and m.group(1).strip():
                    out[key] = m.group(1).strip()
        if "docProps/app.xml" in names:
            xml = z.read("docProps/app.xml").decode("utf-8", "ignore")
            m = re.search(r"<Application>(.*?)</Application>", xml)
            if m:
                out["Application"] = m.group(1).strip()
    return out


def pdf_info(path):
    if pypdf is None:
        return {}
    r = pypdf.PdfReader(path)
    out = {"Pages": len(r.pages)}
    meta = r.metadata or {}
    for k in ("/Title", "/Author", "/Subject", "/Creator", "/Producer"):
        v = meta.get(k)
        if v:
            out[k.strip("/")] = str(v).strip()
    return out


# --- Images -----------------------------------------------------------------------------------

def image_info(path):
    if Image is None:
        return {}
    with Image.open(path) as im:
        out = {"Width": im.width, "Height": im.height, "Format": im.format}
        try:
            exif = im.getexif()
        except Exception:  # noqa: BLE001
            exif = None
        if exif:
            for tag, key in ((271, "CameraMake"), (272, "CameraModel"), (306, "DateTime")):
                if exif.get(tag):
                    out[key] = str(exif.get(tag)).strip("\0 ")
            try:
                sub = exif.get_ifd(0x8769)
                if sub.get(36867):
                    out["DateTaken"] = str(sub.get(36867))
            except Exception:  # noqa: BLE001
                pass
        return out


# --- Audio and video -----------------------------------------------------------------------

def audio_info(path, use_ffprobe=True):
    if mutagen is not None:
        f = mutagen.File(path, easy=True)
        if f is None:
            return {}
        out = {}
        for key in ("artist", "album", "title", "date", "genre", "tracknumber"):
            v = f.get(key) if hasattr(f, "get") else None
            if v:
                out[key.capitalize()] = v[0] if isinstance(v, list) else str(v)
        info = getattr(f, "info", None)
        if info is not None:
            if getattr(info, "length", None):
                out["Duration"] = round(info.length, 1)
            if getattr(info, "bitrate", None):
                out["Bitrate"] = int(info.bitrate)
        out["Codec"] = type(f).__name__
        return out
    out = {}
    try:
        out = builtin_audio_tags(path)
    except (OSError, ValueError, struct.error):
        out = {}
    if not out and use_ffprobe and FFPROBE:
        return ffprobe_info(path, audio=True)
    return out


ID3_FRAMES = {"TPE1": "Artist", "TP1": "Artist", "TALB": "Album", "TAL": "Album",
              "TIT2": "Title", "TT2": "Title", "TYER": "Date", "TDRC": "Date", "TYE": "Date",
              "TRCK": "Tracknumber", "TRK": "Tracknumber", "TCON": "Genre", "TCO": "Genre",
              "TPE2": "Albumartist", "TP2": "Albumartist"}


def builtin_audio_tags(path):
    """Reads ID3v2/ID3v1 (MP3) and Vorbis comments (FLAC) without extra packages.
    Reads only the tag areas, not the audio itself."""
    with open(path, "rb") as f:
        head = f.read(10)
        if head[:4] == b"fLaC":
            f.seek(4)
            return _flac_tags(f)
        out = {}
        if head[:3] == b"ID3" and len(head) == 10:
            major = head[3]
            size = _syncsafe(head[6:10])
            tag = f.read(min(size, 4 * 1024 * 1024))
            out = _id3v2_frames(tag, major, head[5])
        if not out.get("Artist") or not out.get("Title"):
            f.seek(0, 2)
            if f.tell() >= 128:
                f.seek(-128, 2)
                v1 = f.read(128)
                if v1[:3] == b"TAG":
                    def t(b):
                        return b.split(b"\0")[0].decode("latin-1").strip()
                    for key, val in (("Title", t(v1[3:33])), ("Artist", t(v1[33:63])),
                                     ("Album", t(v1[63:93])), ("Date", t(v1[93:97]))):
                        if val and not out.get(key):
                            out[key] = val
        if out:
            out["Codec"] = "MP3" if head[:3] == b"ID3" or path.lower().endswith(".mp3") else "Audio"
        return out


def _syncsafe(b):
    return (b[0] << 21) | (b[1] << 14) | (b[2] << 7) | b[3]


def _id3_text(data):
    if not data:
        return ""
    enc, body = data[0], data[1:]
    if enc == 0:
        txt = body.decode("latin-1", "ignore")
    elif enc == 1:
        txt = body.decode("utf-16", "ignore")
    elif enc == 2:
        txt = body.decode("utf-16-be", "ignore")
    else:
        txt = body.decode("utf-8", "ignore")
    return txt.replace("\x00", " ").strip()


def _id3v2_frames(tag, major, flags):
    if flags & 0x80:  # unsynchronisation
        tag = tag.replace(b"\xff\x00", b"\xff")
    pos, out = 0, {}
    if flags & 0x40 and major >= 3 and len(tag) >= 4:  # extended header
        ext = _syncsafe(tag[:4]) if major == 4 else struct.unpack(">I", tag[:4])[0] + 4
        pos = ext
    while pos < len(tag):
        if major == 2:
            if pos + 6 > len(tag):
                break
            fid = tag[pos:pos + 3].decode("latin-1", "ignore")
            size = int.from_bytes(tag[pos + 3:pos + 6], "big")
            hdr = 6
        else:
            if pos + 10 > len(tag):
                break
            fid = tag[pos:pos + 4].decode("latin-1", "ignore")
            raw = tag[pos + 4:pos + 8]
            size = _syncsafe(raw) if major == 4 else int.from_bytes(raw, "big")
            hdr = 10
        if not fid.strip("\0") or not fid.isalnum() or size <= 0:
            break
        key = ID3_FRAMES.get(fid)
        if key and key not in out:
            val = _id3_text(tag[pos + hdr:pos + hdr + size])
            if val:
                if key == "Genre":
                    val = re.sub(r"^\(\d+\)", "", val).strip() or val
                out[key] = val
        pos += hdr + size
    return out


def _flac_tags(f):
    out = {}
    for _ in range(64):
        h = f.read(4)
        if len(h) < 4:
            break
        last, btype, size = h[0] & 0x80, h[0] & 0x7F, int.from_bytes(h[1:4], "big")
        if btype == 4:
            d = f.read(size)
            vlen = struct.unpack_from("<I", d, 0)[0]
            p = 4 + vlen
            n = struct.unpack_from("<I", d, p)[0]
            p += 4
            for _i in range(min(n, 500)):
                ln = struct.unpack_from("<I", d, p)[0]
                kv = d[p + 4:p + 4 + ln].decode("utf-8", "ignore")
                p += 4 + ln
                if "=" in kv:
                    k, v = kv.split("=", 1)
                    key = {"artist": "Artist", "album": "Album", "title": "Title", "date": "Date",
                           "genre": "Genre", "tracknumber": "Tracknumber",
                           "albumartist": "Albumartist"}.get(k.lower())
                    if key and v.strip() and key not in out:
                        out[key] = v.strip()
            break
        f.seek(size, 1)
        if last:
            break
    if out:
        out["Codec"] = "FLAC"
    return out


def video_info(path):
    if not FFPROBE:
        return {}
    return ffprobe_info(path, audio=False)


def ffprobe_info(path, audio=False):
    p = subprocess.run(
        [FFPROBE, "-v", "quiet", "-print_format", "json", "-show_format", "-show_streams", path],
        capture_output=True, timeout=30,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if p.returncode != 0 or not p.stdout:
        return {}
    d = json.loads(p.stdout.decode("utf-8", "ignore"))
    fmt = d.get("format", {})
    out = {}
    if fmt.get("duration"):
        out["Duration"] = round(float(fmt["duration"]), 1)
    if fmt.get("bit_rate"):
        out["Bitrate"] = int(fmt["bit_rate"])
    tags = {k.lower(): v for k, v in (fmt.get("tags") or {}).items()}
    for key in ("artist", "album", "title", "date", "genre"):
        if tags.get(key):
            out[key.capitalize()] = tags[key]
    for s in d.get("streams", []):
        if s.get("codec_type") == "video" and not audio and "VideoCodec" not in out:
            out["VideoCodec"] = s.get("codec_name")
            if s.get("width"):
                out["Resolution"] = f'{s.get("width")}x{s.get("height")}'
        elif s.get("codec_type") == "audio" and "AudioCodec" not in out:
            out["AudioCodec"] = s.get("codec_name")
    return out
