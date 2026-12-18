"""Quét và trích xuất dữ liệu điều tra từ thư mục Autopsy (autopsy.db + ModuleOutput/Export).

Hỗ trợ an toàn đường dẫn chứa ký tự `#` (ví dụ `rm#1`, `RM#2`) bằng cách
URL-encode URI SQLite (`file:...?mode=ro`) và chỉ đọc các thư mục bằng chứng
hợp lệ (`Export`, `ModuleOutput/RecentActivity`, `ModuleOutput/EFE`), bỏ qua
chỉ mục Solr (`keywordsearch`), `Image Gallery`, `Log`, `Config`, `Cache`.
"""

from __future__ import annotations

import csv
import hashlib
import json
import sqlite3
import time
import urllib.parse
from pathlib import Path
from random import Random
from typing import Any

from .sse.se.extractor import ExtractedDoc, HEAD_SAMPLE_BYTES, decode_bytes, sniff, strings_scan


EXCLUDED_AUTOPSY_SUBDIRS = {
    "keywordsearch",
    "image gallery",
    "log",
    "config",
    "cache",
}

MIME_EXPECTED_EXTENSIONS: dict[str, set[str]] = {
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": {"docx", "docm", "dotx"},
    "application/vnd.openxmlformats-officedocument.presentationml.presentation": {"pptx", "pptm", "potx"},
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": {"xlsx", "xlsm", "xltx"},
    "application/msword": {"doc", "dot", "bin"},
    "application/vnd.ms-powerpoint": {"ppt", "pps", "pot"},
    "application/vnd.ms-excel": {"xls", "xlt"},
    "application/pdf": {"pdf"},
    "image/png": {"png"},
    "image/jpeg": {"jpg", "jpeg"},
    "image/gif": {"gif"},
    "image/bmp": {"bmp"},
    "text/plain": {"txt", "log", "csv", "ini"},
}


def detect_db_ext_mismatch(mime_type: str, extension: str) -> bool:
    """Phát hiện đổi đuôi ngụy trang bằng cách đối chiếu `mime_type` và `extension` trong autopsy.db."""
    m = (mime_type or "").strip().lower()
    ext = (extension or "").strip().lower().lstrip(".")
    if not m or not ext or ext == "bin":
        return False
    expected = MIME_EXPECTED_EXTENSIONS.get(m)
    if expected is None:
        return False
    return ext not in expected


def normalize_source_name(folder_name: str) -> str:
    """Chuẩn hóa tên nguồn logic từ tên thư mục case Autopsy (ví dụ `rm#1` -> `RM1`)."""
    lowered = folder_name.strip().lower()
    if lowered in {"pc", "workstation"}:
        return "PC"
    if lowered in {"rm#1", "rm1", "rm_1"}:
        return "RM1"
    if lowered in {"rm#2", "rm2", "rm_2"}:
        return "RM2"
    return folder_name.strip()


def _sqlite_ro_uri(db_path: Path) -> str:
    """Tạo SQLite read-only URI an toàn với ký tự `#` hoặc dấu cách trong đường dẫn."""
    normalized = str(db_path.resolve()).replace("\\", "/")
    quoted = urllib.parse.quote(normalized, safe=":/")
    return f"file:{quoted}?mode=ro"


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def is_autopsy_root(path: Path) -> bool:
    """Trả về True nếu `path` là một case Autopsy hoặc thư mục chứa các case Autopsy."""
    if not path.is_dir():
        return False
    if (path / "autopsy.db").is_file():
        return True
    try:
        for child in path.iterdir():
            if child.is_dir() and (child / "autopsy.db").is_file():
                return True
    except OSError:
        return False
    return False


def discover_autopsy_cases(autopsy_dir: Path) -> list[tuple[str, Path]]:
    """Tìm toàn bộ các case Autopsy trong `autopsy_dir`, trả về `[(source_name, case_dir), ...]`."""
    root = autopsy_dir.resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Không tìm thấy thư mục Autopsy: {autopsy_dir}")

    cases: list[tuple[str, Path]] = []
    if (root / "autopsy.db").is_file():
        cases.append((normalize_source_name(root.name), root))
        return cases

    for child in sorted(root.iterdir(), key=lambda p: normalize_source_name(p.name)):
        if child.is_dir() and (child / "autopsy.db").is_file():
            cases.append((normalize_source_name(child.name), child))

    if not cases:
        raise FileNotFoundError(f"Không phát hiện file autopsy.db nào trong: {autopsy_dir}")
    return cases


def scan_autopsy_db(db_path: Path, source_name: str) -> dict[str, Any]:
    """Đọc read-only cơ sở dữ liệu `autopsy.db` và tổng hợp chứng cứ điều tra."""
    uri = _sqlite_ro_uri(db_path)
    con = sqlite3.connect(uri, uri=True)
    try:
        cur = con.cursor()
        tables = {
            row[0]
            for row in cur.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }

        images: list[dict[str, Any]] = []
        if "tsk_image_info" in tables:
            info_cols = [d[1] for d in cur.execute("PRAGMA table_info(tsk_image_info)")]
            img_names_by_id: dict[int, list[str]] = {}
            if "tsk_image_names" in tables:
                for obj_id, name in cur.execute("SELECT obj_id, name FROM tsk_image_names").fetchall():
                    img_names_by_id.setdefault(int(obj_id), []).append(str(name))
            for row in cur.execute("SELECT * FROM tsk_image_info").fetchall():
                rec = dict(zip(info_cols, row))
                obj_id = int(rec.get("obj_id", 0))
                images.append({
                    "obj_id": obj_id,
                    "names": img_names_by_id.get(obj_id, []),
                    "size": int(rec.get("size") or 0),
                    "tzone": rec.get("tzone") or "",
                    "md5": rec.get("md5") or "",
                    "sha1": rec.get("sha1") or "",
                    "sha256": rec.get("sha256") or "",
                })

        ingest_jobs: list[dict[str, Any]] = []
        if "ingest_jobs" in tables:
            status_map: dict[int, str] = {}
            if "ingest_job_status_types" in tables:
                status_map = {
                    int(r[0]): str(r[1])
                    for r in cur.execute("SELECT * FROM ingest_job_status_types").fetchall()
                }
            modules_by_job: dict[int, list[dict[str, Any]]] = {}
            if "ingest_job_modules" in tables and "ingest_modules" in tables:
                for jid, pos, dname, ver in cur.execute(
                    """
                    SELECT jm.ingest_job_id, jm.pipeline_position, m.display_name, m.version
                    FROM ingest_job_modules jm
                    JOIN ingest_modules m ON jm.ingest_module_id = m.ingest_module_id
                    ORDER BY jm.ingest_job_id, jm.pipeline_position
                    """
                ).fetchall():
                    modules_by_job.setdefault(int(jid), []).append({
                        "position": int(pos),
                        "display_name": str(dname),
                        "version": str(ver),
                    })
            for jid, st, en, sid in cur.execute(
                "SELECT ingest_job_id, start_date_time, end_date_time, status_id FROM ingest_jobs ORDER BY ingest_job_id"
            ).fetchall():
                dur_sec = round((en - st) / 1000.0, 2) if (st and en) else 0.0
                ingest_jobs.append({
                    "job_id": int(jid),
                    "status": status_map.get(int(sid), str(sid)),
                    "duration_seconds": dur_sec,
                    "modules": modules_by_job.get(int(jid), []),
                })

        file_stats: dict[str, int] = {
            "total": 0,
            "regular": 0,
            "allocated": 0,
            "unallocated": 0,
            "carved": 0,
            "derived": 0,
            "slack": 0,
            "mime_populated": 0,
            "md5_populated": 0,
            "sha256_populated": 0,
        }
        if "tsk_files" in tables:
            fcols = {d[1] for d in cur.execute("PRAGMA table_info(tsk_files)")}
            file_stats["total"] = int(cur.execute("SELECT COUNT(*) FROM tsk_files").fetchone()[0])
            file_stats["regular"] = int(cur.execute("SELECT COUNT(*) FROM tsk_files WHERE meta_type = 1").fetchone()[0])
            file_stats["allocated"] = int(
                cur.execute("SELECT COUNT(*) FROM tsk_files WHERE meta_type = 1 AND (dir_flags & 1) != 0").fetchone()[0]
            )
            file_stats["unallocated"] = int(
                cur.execute("SELECT COUNT(*) FROM tsk_files WHERE meta_type = 1 AND (dir_flags & 2) != 0").fetchone()[0]
            )
            file_stats["carved"] = int(cur.execute("SELECT COUNT(*) FROM tsk_files WHERE type = 1").fetchone()[0])
            file_stats["derived"] = int(cur.execute("SELECT COUNT(*) FROM tsk_files WHERE type = 2").fetchone()[0])
            file_stats["slack"] = int(cur.execute("SELECT COUNT(*) FROM tsk_files WHERE type = 7").fetchone()[0])
            if "mime_type" in fcols:
                file_stats["mime_populated"] = int(
                    cur.execute("SELECT COUNT(*) FROM tsk_files WHERE mime_type IS NOT NULL AND mime_type != ''").fetchone()[0]
                )
            if "md5" in fcols:
                file_stats["md5_populated"] = int(
                    cur.execute("SELECT COUNT(*) FROM tsk_files WHERE md5 IS NOT NULL AND md5 != ''").fetchone()[0]
                )
            if "sha256" in fcols:
                file_stats["sha256_populated"] = int(
                    cur.execute("SELECT COUNT(*) FROM tsk_files WHERE sha256 IS NOT NULL AND sha256 != ''").fetchone()[0]
                )

        artifact_counts: dict[str, int] = {}
        extension_mismatches: list[dict[str, Any]] = []
        keyword_hits: list[dict[str, Any]] = []

        if "blackboard_artifacts" in tables and "blackboard_artifact_types" in tables:
            for tname, cnt in cur.execute(
                """
                SELECT t.type_name, COUNT(*) as c
                FROM blackboard_artifacts a
                JOIN blackboard_artifact_types t ON a.artifact_type_id = t.artifact_type_id
                GROUP BY t.type_name
                ORDER BY c DESC
                """
            ).fetchall():
                artifact_counts[str(tname)] = int(cnt)

            if "tsk_files" in tables:
                for fpath, mtype, ext in cur.execute(
                    """
                    SELECT COALESCE(f.parent_path, '') || COALESCE(f.name, ''),
                           COALESCE(f.mime_type, ''),
                           COALESCE(f.extension, '')
                    FROM blackboard_artifacts a
                    JOIN blackboard_artifact_types t ON a.artifact_type_id = t.artifact_type_id
                    JOIN tsk_files f ON a.obj_id = f.obj_id
                    WHERE t.type_name = 'TSK_EXT_MISMATCH_DETECTED'
                    ORDER BY f.parent_path, f.name
                    """
                ).fetchall():
                    extension_mismatches.append({
                        "source": source_name,
                        "file_path": str(fpath),
                        "mime_type": str(mtype),
                        "extension": str(ext),
                    })

            if "blackboard_attributes" in tables and "blackboard_attribute_types" in tables and "tsk_files" in tables:
                for set_name, kw_val, fpath in cur.execute(
                    """
                    SELECT
                        COALESCE(MAX(CASE WHEN at.type_name = 'TSK_SET_NAME' THEN attr.value_text END), ''),
                        COALESCE(MAX(CASE WHEN at.type_name = 'TSK_KEYWORD' THEN attr.value_text END), ''),
                        COALESCE(f.parent_path, '') || COALESCE(f.name, '')
                    FROM blackboard_artifacts a
                    JOIN blackboard_artifact_types t ON a.artifact_type_id = t.artifact_type_id
                    LEFT JOIN tsk_files f ON a.obj_id = f.obj_id
                    LEFT JOIN blackboard_attributes attr ON a.artifact_id = attr.artifact_id
                    LEFT JOIN blackboard_attribute_types at ON attr.attribute_type_id = at.attribute_type_id
                    WHERE t.type_name = 'TSK_KEYWORD_HIT'
                    GROUP BY a.artifact_id
                    ORDER BY 1, 2, 3
                    """
                ).fetchall():
                    keyword_hits.append({
                        "source": source_name,
                        "set_name": str(set_name),
                        "keyword": str(kw_val),
                        "file_path": str(fpath),
                    })

        return {
            "source": source_name,
            "db_path": str(db_path.resolve()),
            "db_bytes": db_path.stat().st_size,
            "images": images,
            "ingest_jobs": ingest_jobs,
            "file_stats": file_stats,
            "artifact_counts": artifact_counts,
            "extension_mismatches": extension_mismatches,
            "keyword_hits": keyword_hits,
        }
    finally:
        con.close()


def _category_dirs(case_dir: Path, include_categories: tuple[str, ...]) -> list[tuple[str, Path]]:
    mapping = {
        "Export": case_dir / "Export",
        "RecentActivity": case_dir / "ModuleOutput" / "RecentActivity",
        "EFE": case_dir / "ModuleOutput" / "EFE",
        "PhotoRec Carver": case_dir / "ModuleOutput" / "PhotoRec Carver",
    }
    return [(cat, mapping[cat]) for cat in include_categories if cat in mapping and mapping[cat].is_dir()]


def collect_autopsy_extracted_files(
    case_dir: Path,
    source_name: str,
    *,
    include_categories: tuple[str, ...] = ("Export", "RecentActivity", "EFE"),
) -> list[dict[str, Any]]:
    """Thu thập file thực tế trong Export / ModuleOutput (RecentActivity, EFE), khử trùng lặp `(source, sha256)`."""
    records: list[dict[str, Any]] = []
    seen_hashes: set[str] = set()

    for category, cat_dir in _category_dirs(case_dir, include_categories):
        for file_path in sorted(cat_dir.rglob("*")):
            if not file_path.is_file() or file_path.is_symlink():
                continue
            try:
                sha = _sha256_file(file_path)
                size = file_path.stat().st_size
            except OSError:
                continue
            if sha in seen_hashes:
                continue
            seen_hashes.add(sha)
            records.append({
                "source": source_name,
                "category": category,
                "relative_path": file_path.relative_to(case_dir).as_posix(),
                "abs_path": str(file_path.resolve()),
                "size": int(size),
                "sha256": sha,
                "extension": file_path.suffix.lower(),
            })
    return records


def _write_csv(path: Path, fieldnames: list[str], rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: row.get(k, "") for k in fieldnames})


def scan_autopsy_directory(autopsy_dir: Path, output_dir: Path) -> dict[str, Any]:
    """Quét toàn bộ thư mục Autopsy và lưu đầy đủ kết quả phân tích vào `output_dir`."""
    started = time.perf_counter()
    cases = discover_autopsy_cases(autopsy_dir)
    out = output_dir.resolve()
    out.mkdir(parents=True, exist_ok=True)

    case_inventories: list[dict[str, Any]] = []
    all_ext_mismatches: list[dict[str, Any]] = []
    all_keyword_hits: list[dict[str, Any]] = []
    all_extracted_files: list[dict[str, Any]] = []

    for source_name, case_dir in cases:
        db_info = scan_autopsy_db(case_dir / "autopsy.db", source_name)
        extracted = collect_autopsy_extracted_files(case_dir, source_name)
        all_ext_mismatches.extend(db_info["extension_mismatches"])
        all_keyword_hits.extend(db_info["keyword_hits"])
        all_extracted_files.extend(extracted)

        case_inventories.append({
            "source": source_name,
            "folder_name": case_dir.name,
            "case_dir": str(case_dir.resolve()),
            "db_bytes": db_info["db_bytes"],
            "images": db_info["images"],
            "ingest_jobs": db_info["ingest_jobs"],
            "file_stats": db_info["file_stats"],
            "artifact_counts": db_info["artifact_counts"],
            "ext_mismatch_count": len(db_info["extension_mismatches"]),
            "keyword_hit_count": len(db_info["keyword_hits"]),
            "extracted_unique_files_count": len(extracted),
        })

    elapsed = round(time.perf_counter() - started, 2)
    inventory_payload = {
        "schema": "ppdf.autopsy_inventory.v1",
        "scanned_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "autopsy_dir": str(autopsy_dir.resolve()),
        "elapsed_seconds": elapsed,
        "case_count": len(case_inventories),
        "totals": {
            "tsk_files": sum(c["file_stats"]["total"] for c in case_inventories),
            "carved_files": sum(c["file_stats"]["carved"] for c in case_inventories),
            "derived_files": sum(c["file_stats"]["derived"] for c in case_inventories),
            "ext_mismatches": len(all_ext_mismatches),
            "keyword_hits": len(all_keyword_hits),
            "extracted_unique_files": len(all_extracted_files),
        },
        "cases": case_inventories,
    }

    (out / "autopsy_inventory.json").write_text(
        json.dumps(inventory_payload, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    _write_csv(
        out / "autopsy_ext_mismatch.csv",
        ["source", "file_path", "mime_type", "extension"],
        all_ext_mismatches,
    )
    _write_csv(
        out / "autopsy_keyword_hits.csv",
        ["source", "set_name", "keyword", "file_path"],
        all_keyword_hits,
    )
    (out / "autopsy_extracted_files.json").write_text(
        json.dumps(
            {
                "schema": "ppdf.autopsy_extracted_files.v1",
                "autopsy_dir": str(autopsy_dir.resolve()),
                "count": len(all_extracted_files),
                "files": all_extracted_files,
            },
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    md_lines = [
        "# BÁO CÁO QUÉT CƠ SỞ DỮ LIỆU AUTOPSY (PPDF SCANNER)",
        "",
        f"- **Thời gian quét**: {inventory_payload['scanned_at']}",
        f"- **Thư mục Autopsy nguồn**: `{autopsy_dir.resolve()}`",
        f"- **Thời lượng quét**: {elapsed}s",
        f"- **Số lượng case phát hiện**: {len(case_inventories)}",
        "",
        "## 1. Tổng hợp các Case trong Autopsy",
        "",
        "| Nguồn | Thư mục | Tổng `tsk_files` | File Carved | File Derived (EFE) | Đổi đuôi (`EXT_MISMATCH`) | Trúng từ khóa (`KEYWORD_HIT`) | File trích xuất duy nhất |",
        "|---|---|---:|---:|---:|---:|---:|---:|",
    ]
    for c in case_inventories:
        fs = c["file_stats"]
        md_lines.append(
            f"| `{c['source']}` | `{c['folder_name']}` | {fs['total']:,} | {fs['carved']:,} | "
            f"{fs['derived']:,} | {c['ext_mismatch_count']:,} | {c['keyword_hit_count']:,} | {c['extracted_unique_files_count']:,} |"
        )
    md_lines.extend(["", "## 2. Module Ingest đã thực thi theo từng Case", ""])
    for c in case_inventories:
        md_lines.append(f"### Case `{c['source']}` (`{c['folder_name']}`)")
        if not c["ingest_jobs"]:
            md_lines.append("- Không ghi nhận `ingest_jobs` trong `autopsy.db`.")
        else:
            for job in c["ingest_jobs"]:
                mod_names = ", ".join(m["display_name"] for m in job["modules"])
                md_lines.append(
                    f"- Job #{job['job_id']} (`{job['status']}`, {job['duration_seconds']}s): {mod_names}"
                )
        md_lines.append("")

    md_lines.extend([
        "## 3. Các tệp kết quả đã lưu",
        "- `autopsy_inventory.json`: Tổng hợp siêu dữ liệu DB, ảnh E01, ingest jobs, artifacts.",
        "- `autopsy_ext_mismatch.csv`: Danh sách cảnh báo sai lệch phần mở rộng (`TSK_EXT_MISMATCH_DETECTED`).",
        "- `autopsy_keyword_hits.csv`: Danh sách khớp từ khóa (`TSK_KEYWORD_HIT`) từ Autopsy DB.",
        "- `autopsy_extracted_files.json`: Chỉ mục file trích xuất thực tế từ `Export`, `RecentActivity`, `EFE`.",
        "- `autopsy_scan_report.md`: Báo cáo tổng hợp tiếng Việt này.",
        "",
    ])
    (out / "autopsy_scan_report.md").write_text("\n".join(md_lines), encoding="utf-8")

    return inventory_payload


def collect_benign_autopsy_files(
    autopsy_dir: Path,
    *,
    exclude_sha256: set[str],
    forbidden_terms: tuple[str, ...] = ("secret_project", "secret project", "proposal"),
    max_files: int = 300,
    max_file_bytes: int = 2 * 1024 * 1024,
    seed: int = 42,
) -> list[dict[str, Any]]:
    """Thu thập file thật không liên quan vụ án từ `PC/ModuleOutput/RecentActivity` & `EFE` cho Benchmark Phương án A."""
    cases = discover_autopsy_cases(autopsy_dir)
    pc_dirs = [case_dir for src, case_dir in cases if src == "PC"]
    target_cases = pc_dirs if pc_dirs else [case_dir for _, case_dir in cases]

    candidates: list[dict[str, Any]] = []
    seen_sha: set[str] = {s.lower() for s in exclude_sha256 if s}

    # Thứ tự ưu tiên phần mở rộng để tránh phải quét nhiều file nhị phân cực lớn trước khi đủ số lượng
    preferred_ext_rank = {".txt": 0, ".ini": 1, ".lnk": 2, ".png": 3, ".jpg": 4, ".jpeg": 4, ".bmp": 5, "": 6}
    raw_candidates: list[tuple[int, str, str, Path]] = []

    for case_dir in target_cases:
        for category, cat_dir in _category_dirs(case_dir, ("RecentActivity", "EFE", "Export")):
            for file_path in cat_dir.rglob("*"):
                if not file_path.is_file() or file_path.is_symlink():
                    continue
                try:
                    sz = file_path.stat().st_size
                except OSError:
                    continue
                if sz < 64 or sz > max_file_bytes:
                    continue
                rel = file_path.relative_to(case_dir).as_posix()
                low_rel = rel.lower()
                if any(term in low_rel for term in forbidden_terms):
                    continue
                ext = file_path.suffix.lower()
                rank = preferred_ext_rank.get(ext, 7)
                raw_candidates.append((rank, category, rel, file_path))

    # Sắp xếp cố định trước khi xáo trộn để bảo toàn tính tái lập 100%
    raw_candidates.sort(key=lambda item: (item[0], item[2]))
    rng = Random(seed)
    # Chia theo nhóm text (.txt/.ini/.lnk) và ảnh/khác, xáo trộn nội bộ để phân bố tự nhiên
    text_pool = [c for c in raw_candidates if c[0] <= 2]
    other_pool = [c for c in raw_candidates if c[0] > 2]
    rng.shuffle(text_pool)
    rng.shuffle(other_pool)

    for rank, category, rel, file_path in text_pool + other_pool:
        if len(candidates) >= max_files:
            break
        try:
            data = file_path.read_bytes()
        except OSError:
            continue
        sha = hashlib.sha256(data).hexdigest().lower()
        if sha in seen_sha:
            continue

        ftype = sniff(data[:HEAD_SAMPLE_BYTES])
        if ftype in {"text", "xml"}:
            text = decode_bytes(data)
        elif rank <= 2:
            text = strings_scan(data)
        else:
            text = ""

        low_check = (rel + "\n" + text).lower()
        if any(term in low_check for term in forbidden_terms):
            continue

        seen_sha.add(sha)
        candidates.append({
            "source": "PC_Autopsy",
            "category": category,
            "rel_path": f"PC_Autopsy/{rel}",
            "abs_path": str(file_path.resolve()),
            "sha256": sha,
            "size": len(data),
            "file_type": ftype,
            "text": text,
        })

    return candidates


def _clean_autopsy_preview(text: str) -> str:
    """Loại bỏ ký tự đánh dấu trích đoạn `«` và `»` của Autopsy để tokenize khớp chính xác từ khóa."""
    if not text:
        return ""
    return text.replace("«", "").replace("»", "")


def _normalize_virtual_path(source_name: str, parent_path: str, name: str) -> str:
    pp = (parent_path or "/").replace("\\", "/")
    if not pp.startswith("/"):
        pp = "/" + pp
    if not pp.endswith("/"):
        pp = pp + "/"
    joined = f"{source_name}{pp}{name}"
    while "//" in joined:
        joined = joined.replace("//", "/")
    return joined


def _safe_file_type_from_mime(mime_type: str, extension: str) -> str:
    m = (mime_type or "").lower()
    if "wordprocessingml" in m or "presentationml" in m or "spreadsheetml" in m:
        return "ooxml"
    if m in {"application/msword", "application/vnd.ms-powerpoint", "application/vnd.ms-excel", "application/x-msoffice"}:
        return "ole"
    if "pdf" in m:
        return "pdf"
    if m.startswith("image/") or m.startswith("video/") or m.startswith("audio/"):
        return "media"
    if m.startswith("text/") or extension.lower() in {"txt", "log", "csv", "ini", "xml", "json"}:
        return "text"
    return "binary"


def extract_autopsy_corpus(
    autopsy_dir: Path,
    *,
    sources: tuple[str, ...] = ("PC", "RM1", "RM2"),
    max_pc_user_files: int = 500,
) -> list[ExtractedDoc]:
    """Trích xuất tập tài liệu pháp chứng trực tiếp từ `autopsy.db` trong thư mục Autopsy.

    Đọc cả `tsk_files` (regular + carved files) và bảng `blackboard_artifacts` /
    `blackboard_attributes` (`TSK_KEYWORD_HIT`, `TSK_EMAIL_MSG`, `TSK_EXT_MISMATCH_DETECTED`,
    `TSK_METADATA`) để tạo danh sách `ExtractedDoc` có sẵn `raw_payload` JSON và cờ `extension_mismatch`.
    """
    cases = discover_autopsy_cases(autopsy_dir)
    wanted = {s.strip().lower() for s in sources} if sources else set()
    selected_cases = [(src, cdir) for src, cdir in cases if not wanted or src.lower() in wanted]
    if not selected_cases:
        selected_cases = cases

    docs: list[ExtractedDoc] = []
    seen_keys: set[tuple[str, str]] = set()

    for source_name, case_dir in selected_cases:
        db_path = case_dir / "autopsy.db"
        con = sqlite3.connect(_sqlite_ro_uri(db_path), uri=True)
        try:
            cur = con.cursor()
            tables = {
                r[0]
                for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            if "tsk_files" not in tables:
                continue

            total_reg_carved = int(
                cur.execute("SELECT COUNT(*) FROM tsk_files WHERE meta_type = 1 AND type IN (0, 1)").fetchone()[0]
            )

            file_cols = (
                "f.obj_id, f.type, COALESCE(f.parent_path, '/'), COALESCE(f.name, ''), "
                "COALESCE(f.size, 0), COALESCE(f.mime_type, ''), COALESCE(f.extension, ''), "
                "COALESCE(f.crtime, 0), COALESCE(f.mtime, 0), COALESCE(f.atime, 0), COALESCE(f.ctime, 0)"
            )

            rows_by_id: dict[int, tuple] = {}
            if total_reg_carved <= 500 or source_name != "PC":
                for row in cur.execute(
                    f"SELECT {file_cols} FROM tsk_files f WHERE f.meta_type = 1 AND f.type IN (0, 1) ORDER BY f.obj_id"
                ).fetchall():
                    rows_by_id[int(row[0])] = row
            else:
                # 1. All artifact-bearing files (keyword hits, emails, ext mismatches, recent, download, recycle bin)
                if "blackboard_artifacts" in tables and "blackboard_artifact_types" in tables:
                    for row in cur.execute(
                        f"""
                        SELECT DISTINCT {file_cols}
                        FROM tsk_files f
                        JOIN blackboard_artifacts a ON f.obj_id = a.obj_id
                        JOIN blackboard_artifact_types t ON a.artifact_type_id = t.artifact_type_id
                        WHERE f.meta_type = 1 AND f.type IN (0, 1)
                          AND t.type_name IN (
                              'TSK_KEYWORD_HIT', 'TSK_EMAIL_MSG', 'TSK_EXT_MISMATCH_DETECTED',
                              'TSK_RECYCLE_BIN', 'TSK_WEB_DOWNLOAD', 'TSK_RECENT_OBJ'
                          )
                        ORDER BY f.obj_id
                        """
                    ).fetchall():
                        rows_by_id[int(row[0])] = row

                # 2. Union regular user files under /Users/% up to max_pc_user_files (0 = all)
                limit_sql = f" LIMIT {int(max_pc_user_files)}" if max_pc_user_files > 0 else ""
                for row in cur.execute(
                    f"""
                    SELECT {file_cols}
                    FROM tsk_files f
                    WHERE f.meta_type = 1 AND f.type = 0 AND f.parent_path LIKE '/Users/%'
                    ORDER BY f.obj_id
                    {limit_sql}
                    """
                ).fetchall():
                    rows_by_id.setdefault(int(row[0]), row)

            if not rows_by_id:
                continue

            # Batch-fetch blackboard data for all selected files in chunks
            mismatch_ids: set[int] = set()
            kw_by_obj: dict[int, list[dict[str, str]]] = {}
            email_by_obj: dict[int, list[dict[str, str]]] = {}
            meta_by_obj: dict[int, list[str]] = {}

            has_bb = (
                "blackboard_artifacts" in tables
                and "blackboard_artifact_types" in tables
                and "blackboard_attributes" in tables
                and "blackboard_attribute_types" in tables
            )
            if has_bb:
                for oid_row in cur.execute(
                    """
                    SELECT DISTINCT a.obj_id
                    FROM blackboard_artifacts a
                    JOIN blackboard_artifact_types t ON a.artifact_type_id = t.artifact_type_id
                    WHERE t.type_name = 'TSK_EXT_MISMATCH_DETECTED'
                    """
                ).fetchall():
                    mismatch_ids.add(int(oid_row[0]))

                # Keyword hits
                for oid, set_name, kw_val, preview in cur.execute(
                    """
                    SELECT a.obj_id,
                           COALESCE(MAX(CASE WHEN at.type_name = 'TSK_SET_NAME' THEN attr.value_text END), ''),
                           COALESCE(MAX(CASE WHEN at.type_name = 'TSK_KEYWORD' THEN attr.value_text END), ''),
                           COALESCE(MAX(CASE WHEN at.type_name = 'TSK_KEYWORD_PREVIEW' THEN attr.value_text END), '')
                    FROM blackboard_artifacts a
                    JOIN blackboard_artifact_types t ON a.artifact_type_id = t.artifact_type_id
                    LEFT JOIN blackboard_attributes attr ON a.artifact_id = attr.artifact_id
                    LEFT JOIN blackboard_attribute_types at ON attr.attribute_type_id = at.attribute_type_id
                    WHERE t.type_name = 'TSK_KEYWORD_HIT'
                    GROUP BY a.artifact_id
                    """
                ).fetchall():
                    oid_int = int(oid)
                    if oid_int in rows_by_id:
                        kw_by_obj.setdefault(oid_int, []).append({
                            "set_name": str(set_name),
                            "keyword": str(kw_val),
                            "preview": _clean_autopsy_preview(str(preview)),
                        })

                # Emails
                for oid, subj, frm, to_addr, body in cur.execute(
                    """
                    SELECT a.obj_id,
                           COALESCE(MAX(CASE WHEN at.type_name = 'TSK_SUBJECT' THEN attr.value_text END), ''),
                           COALESCE(MAX(CASE WHEN at.type_name = 'TSK_EMAIL_FROM' THEN attr.value_text END), ''),
                           COALESCE(MAX(CASE WHEN at.type_name = 'TSK_EMAIL_TO' THEN attr.value_text END), ''),
                           COALESCE(MAX(CASE WHEN at.type_name = 'TSK_EMAIL_CONTENT_PLAIN' THEN attr.value_text END), '')
                    FROM blackboard_artifacts a
                    JOIN blackboard_artifact_types t ON a.artifact_type_id = t.artifact_type_id
                    LEFT JOIN blackboard_attributes attr ON a.artifact_id = attr.artifact_id
                    LEFT JOIN blackboard_attribute_types at ON attr.attribute_type_id = at.attribute_type_id
                    WHERE t.type_name = 'TSK_EMAIL_MSG'
                    GROUP BY a.artifact_id
                    """
                ).fetchall():
                    oid_int = int(oid)
                    if oid_int in rows_by_id:
                        email_by_obj.setdefault(oid_int, []).append({
                            "subject": str(subj),
                            "from": str(frm),
                            "to": str(to_addr),
                            "body": str(body),
                        })

                # Generic metadata strings (TSK_METADATA)
                for oid, val_txt in cur.execute(
                    """
                    SELECT a.obj_id, attr.value_text
                    FROM blackboard_artifacts a
                    JOIN blackboard_artifact_types t ON a.artifact_type_id = t.artifact_type_id
                    JOIN blackboard_attributes attr ON a.artifact_id = attr.artifact_id
                    WHERE t.type_name = 'TSK_METADATA'
                      AND attr.value_text IS NOT NULL AND attr.value_text != ''
                    """
                ).fetchall():
                    oid_int = int(oid)
                    if oid_int in rows_by_id:
                        meta_by_obj.setdefault(oid_int, []).append(str(val_txt))

            for oid in sorted(rows_by_id):
                _, ftype_num, parent_path, name, size, mime_type, ext, crtime, mtime, atime, ctime = rows_by_id[oid]
                vpath = _normalize_virtual_path(source_name, parent_path, name)
                if (source_name, vpath) in seen_keys:
                    continue
                seen_keys.add((source_name, vpath))

                ext_mm = (oid in mismatch_ids) or detect_db_ext_mismatch(mime_type, ext)
                kw_entries = kw_by_obj.get(oid, [])
                em_entries = email_by_obj.get(oid, [])
                md_entries = meta_by_obj.get(oid, [])

                text_parts = [vpath, mime_type]
                for ke in kw_entries:
                    if ke["keyword"]:
                        text_parts.append(ke["keyword"])
                    if ke["preview"]:
                        text_parts.append(ke["preview"])
                for ee in em_entries:
                    text_parts.extend([ee["subject"], ee["from"], ee["to"], ee["body"]])
                text_parts.extend(md_entries)
                combined_text = "\n".join(p for p in text_parts if p)

                record_payload_obj = {
                    "schema": "ppdf.autopsy_evidence_record.v1",
                    "source": source_name,
                    "obj_id": oid,
                    "tsk_type": "carved" if int(ftype_num) == 1 else "regular",
                    "canonical_path": vpath,
                    "size": int(size),
                    "mime_type": mime_type,
                    "extension": ext,
                    "extension_mismatch": ext_mm,
                    "timestamps": {
                        "crtime": int(crtime),
                        "mtime": int(mtime),
                        "atime": int(atime),
                        "ctime": int(ctime),
                    },
                    "keywords_found": sorted({ke["keyword"] for ke in kw_entries if ke["keyword"]}),
                    "previews": [ke["preview"] for ke in kw_entries if ke["preview"]],
                    "emails": em_entries,
                    "metadata": md_entries,
                }
                raw_payload = json.dumps(record_payload_obj, indent=2, ensure_ascii=False).encode("utf-8")
                sha = hashlib.sha256(raw_payload).hexdigest()
                doc_id = hashlib.sha256(f"{source_name}\0{oid}\0{vpath}".encode("utf-8")).hexdigest()[:32]

                docs.append(
                    ExtractedDoc(
                        doc_id=doc_id,
                        sha256=sha,
                        size=int(size),
                        file_type=_safe_file_type_from_mime(mime_type, ext),
                        parser="autopsy_db",
                        canonical_path=vpath,
                        aliases=[vpath],
                        text_chars=len(combined_text),
                        text_truncated=False,
                        read_error="",
                        extension_mismatch=ext_mm,
                        text=combined_text,
                        raw_payload=raw_payload,
                    )
                )
        finally:
            con.close()

    return docs

