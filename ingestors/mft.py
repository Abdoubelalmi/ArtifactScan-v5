"""
ingestors/mft.py
Extracts MFT records directly from E01/DD disk images.
Pulls both $STANDARD_INFORMATION and $FILE_NAME timestamps
for Rule 1 (timestomping detection).
"""

import pytsk3
import pandas as pd
import os

try:
    import pyewf
    EWF_AVAILABLE = True
except ImportError:
    EWF_AVAILABLE = False


class EWFImgInfo(pytsk3.Img_Info):
    def __init__(self, ewf_handle):
        self._ewf_handle = ewf_handle
        super().__init__(url="", type=pytsk3.TSK_IMG_TYPE_EXTERNAL)

    def read(self, offset, size):
        self._ewf_handle.seek(offset)
        return self._ewf_handle.read(size)

    def get_size(self):
        return self._ewf_handle.get_media_size()


def open_image(image_path):
    ext = os.path.splitext(image_path)[1].lower()
    if ext in [".e01", ".ex01"] and EWF_AVAILABLE:
        filenames = pyewf.glob(image_path)
        ewf_handle = pyewf.handle()
        ewf_handle.open(filenames)
        return EWFImgInfo(ewf_handle)
    else:
        return pytsk3.Img_Info(url=image_path)


def _safe_ts(ts):
    """Convert TSK timestamp (seconds since epoch) to pandas Timestamp UTC."""
    try:
        if ts and ts > 0:
            return pd.Timestamp(ts, unit="s", tz="UTC")
    except Exception:
        pass
    return pd.NaT


def _recurse_directory(fs_info, directory, path, records, max_depth=15, depth=0):
    if depth > max_depth:
        return
    for entry in directory:
        try:
            name_info = entry.info.name
            if not name_info or name_info.name in [b".", b".."]:
                continue

            name = name_info.name.decode("utf-8", errors="replace")
            full_path = f"{path}/{name}"
            meta = entry.info.meta

            if not meta:
                continue

            is_deleted = bool(name_info.flags & pytsk3.TSK_FS_NAME_FLAG_UNALLOC)
            is_dir     = meta.type == pytsk3.TSK_FS_META_TYPE_DIR

            record = {
                "filename":    name,
                "path":        full_path,
                "size":        meta.size,
                # $STANDARD_INFORMATION timestamps (user-modifiable)
                "si_created":  _safe_ts(meta.crtime),
                "si_modified": _safe_ts(meta.mtime),
                "si_accessed": _safe_ts(meta.atime),
                "si_changed":  _safe_ts(meta.ctime),
                # $FILE_NAME timestamps (kernel-only, harder to fake)
                # pytsk3 exposes fn_* via meta attributes when available
                "fn_created":  _safe_ts(getattr(meta, "fn_crtime", None)),
                "fn_modified": _safe_ts(getattr(meta, "fn_mtime",  None)),
                "fn_accessed": _safe_ts(getattr(meta, "fn_atime",  None)),
                "fn_changed":  _safe_ts(getattr(meta, "fn_ctime",  None)),
                "is_deleted":  is_deleted,
                "is_dir":      is_dir,
                "inode":       meta.addr,
                "source":      "mft",
                # aliases used by the normalization layer
                "created":     _safe_ts(meta.crtime),
                "modified":    _safe_ts(meta.mtime),
                "accessed":    _safe_ts(meta.atime),
            }
            records.append(record)

            if is_dir and not is_deleted:
                try:
                    sub_dir = entry.as_directory()
                    _recurse_directory(fs_info, sub_dir, full_path, records, max_depth, depth + 1)
                except Exception:
                    pass

        except Exception:
            continue


def extract_from_image(image_path):
    """
    Open a disk image and extract all MFT records.
    Returns a pandas DataFrame with both $SI and $FN timestamps.
    """
    img_info = open_image(image_path)

    # Try to find a valid partition with NTFS
    try:
        vol_info = pytsk3.Volume_Info(img_info)
        fs_info = None
        for part in vol_info:
            if part.desc and b"NTFS" in part.desc:
                try:
                    fs_info = pytsk3.FS_Info(img_info, offset=part.start * vol_info.info.block_size)
                    break
                except Exception:
                    continue
        if fs_info is None:
            fs_info = pytsk3.FS_Info(img_info)
    except Exception:
        fs_info = pytsk3.FS_Info(img_info)

    records = []
    root_dir = fs_info.open_dir(path="/")
    _recurse_directory(fs_info, root_dir, "", records)

    df = pd.DataFrame(records)

    # Ensure timestamp columns are datetime
    ts_cols = ["si_created","si_modified","si_accessed","si_changed",
               "fn_created","fn_modified","fn_accessed","fn_changed",
               "created","modified","accessed"]
    for col in ts_cols:
        if col in df.columns:
            df[col] = pd.to_datetime(df[col], utc=True, errors="coerce")

    print(f"    Total records: {len(df)}")
    print(f"    Deleted records: {df['is_deleted'].sum()}")
    print(f"    Directories: {df['is_dir'].sum()}")

    return df
