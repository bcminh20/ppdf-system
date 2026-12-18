"""Unit tests for Autopsy directory scanner and Config Autopsy integration."""

from __future__ import annotations

import csv
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from ppdf.autopsy_scanner import (
    collect_benign_autopsy_files,
    detect_db_ext_mismatch,
    discover_autopsy_cases,
    extract_autopsy_corpus,
    is_autopsy_root,
    scan_autopsy_directory,
)
from ppdf.sse.se.config import Config
import ppdf_main


def _create_mock_autopsy_db(
    db_path: Path,
    *,
    image_name: str,
    keyword_hits: list[tuple[str, str, str]],
    ext_mismatches: list[tuple[str, str, str]],
    carved_count: int = 0,
    derived_count: int = 0,
) -> None:
    con = sqlite3.connect(db_path)
    try:
        cur = con.cursor()
        cur.executescript(
            """
            CREATE TABLE tsk_image_info (
                obj_id INTEGER PRIMARY KEY, type INTEGER, ssize INTEGER,
                tzone TEXT, size INTEGER, md5 TEXT, sha1 TEXT, sha256 TEXT
            );
            CREATE TABLE tsk_image_names (obj_id INTEGER, name TEXT);
            CREATE TABLE ingest_job_status_types (status_id INTEGER PRIMARY KEY, type_name TEXT);
            CREATE TABLE ingest_jobs (
                ingest_job_id INTEGER PRIMARY KEY, start_date_time INTEGER,
                end_date_time INTEGER, status_id INTEGER
            );
            CREATE TABLE ingest_modules (ingest_module_id INTEGER PRIMARY KEY, display_name TEXT, version TEXT);
            CREATE TABLE ingest_job_modules (
                ingest_job_id INTEGER, ingest_module_id INTEGER, pipeline_position INTEGER
            );
            CREATE TABLE tsk_files (
                obj_id INTEGER PRIMARY KEY, type INTEGER, meta_type INTEGER,
                dir_flags INTEGER, parent_path TEXT, name TEXT, size INTEGER DEFAULT 100,
                mime_type TEXT, extension TEXT, md5 TEXT, sha256 TEXT,
                crtime INTEGER DEFAULT 0, mtime INTEGER DEFAULT 0,
                atime INTEGER DEFAULT 0, ctime INTEGER DEFAULT 0
            );
            CREATE TABLE blackboard_artifact_types (artifact_type_id INTEGER PRIMARY KEY, type_name TEXT);
            CREATE TABLE blackboard_attribute_types (attribute_type_id INTEGER PRIMARY KEY, type_name TEXT);
            CREATE TABLE blackboard_artifacts (artifact_id INTEGER PRIMARY KEY, obj_id INTEGER, artifact_type_id INTEGER);
            CREATE TABLE blackboard_attributes (artifact_id INTEGER, attribute_type_id INTEGER, value_text TEXT);
            """
        )
        cur.execute(
            "INSERT INTO tsk_image_info VALUES (1, 64, 512, 'UTC', 102400, 'abc123', 'def456', '')"
        )
        cur.execute("INSERT INTO tsk_image_names VALUES (1, ?)", (image_name,))
        cur.execute("INSERT INTO ingest_job_status_types VALUES (2, 'COMPLETED')")
        cur.execute("INSERT INTO ingest_jobs VALUES (1, 1000, 61000, 2)")
        cur.execute("INSERT INTO ingest_modules VALUES (1, 'Keyword Search', '4.23.1')")
        cur.execute("INSERT INTO ingest_modules VALUES (2, 'Extension Mismatch Detector', '4.23.1')")
        cur.execute("INSERT INTO ingest_job_modules VALUES (1, 1, 0)")
        cur.execute("INSERT INTO ingest_job_modules VALUES (1, 2, 1)")

        cur.execute("INSERT INTO blackboard_artifact_types VALUES (9, 'TSK_KEYWORD_HIT')")
        cur.execute("INSERT INTO blackboard_artifact_types VALUES (33, 'TSK_EXT_MISMATCH_DETECTED')")
        cur.execute("INSERT INTO blackboard_attribute_types VALUES (10, 'TSK_KEYWORD')")
        cur.execute("INSERT INTO blackboard_attribute_types VALUES (11, 'TSK_KEYWORD_PREVIEW')")
        cur.execute("INSERT INTO blackboard_attribute_types VALUES (13, 'TSK_SET_NAME')")

        obj_id = 10
        art_id = 100
        # Regular allocated file
        cur.execute(
            "INSERT INTO tsk_files (obj_id, type, meta_type, dir_flags, parent_path, name, size, mime_type, extension, md5, sha256) VALUES (?, 0, 1, 1, '/Docs/', 'notes.txt', 100, 'text/plain', 'txt', '', '')",
            (obj_id,),
        )
        obj_id += 1
        for i in range(carved_count):
            cur.execute(
                "INSERT INTO tsk_files (obj_id, type, meta_type, dir_flags, parent_path, name, size, mime_type, extension, md5, sha256) VALUES (?, 1, 1, 2, '/$CarvedFiles/1/', ?, 512, 'application/msword', 'doc', '', '')",
                (obj_id, f"carved_{i}.doc"),
            )
            obj_id += 1
        for i in range(derived_count):
            cur.execute(
                "INSERT INTO tsk_files (obj_id, type, meta_type, dir_flags, parent_path, name, size, mime_type, extension, md5, sha256) VALUES (?, 2, 1, 1, '/Docs/', ?, 256, 'image/png', 'png', '', '')",
                (obj_id, f"derived_{i}.png"),
            )
            obj_id += 1

        for hit in keyword_hits:
            set_name, kw, fpath = hit[:3]
            preview = hit[3] if len(hit) > 3 else ""
            p, _, n = fpath.rpartition("/")
            cur.execute(
                "INSERT INTO tsk_files (obj_id, type, meta_type, dir_flags, parent_path, name, size, mime_type, extension, md5, sha256) VALUES (?, 0, 1, 1, ?, ?, 2048, 'text/plain', 'txt', '', '')",
                (obj_id, (p + "/") if p else "/", n),
            )
            cur.execute("INSERT INTO blackboard_artifacts VALUES (?, ?, 9)", (art_id, obj_id))
            cur.execute("INSERT INTO blackboard_attributes VALUES (?, 13, ?)", (art_id, set_name))
            cur.execute("INSERT INTO blackboard_attributes VALUES (?, 10, ?)", (art_id, kw))
            if preview:
                cur.execute("INSERT INTO blackboard_attributes VALUES (?, 11, ?)", (art_id, preview))
            obj_id += 1
            art_id += 1

        for fpath, mtype, ext in ext_mismatches:
            p, _, n = fpath.rpartition("/")
            cur.execute(
                "INSERT INTO tsk_files (obj_id, type, meta_type, dir_flags, parent_path, name, size, mime_type, extension, md5, sha256) VALUES (?, 0, 1, 2, ?, ?, 4096, ?, ?, '', '')",
                (obj_id, (p + "/") if p else "/", n, mtype, ext),
            )
            cur.execute("INSERT INTO blackboard_artifacts VALUES (?, ?, 33)", (art_id, obj_id))
            obj_id += 1
            art_id += 1

        con.commit()
    finally:
        con.close()


class TestAutopsyScanner(unittest.TestCase):
    def test_scan_handles_hash_names_and_excludes_keywordsearch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            autopsy_dir = root / "Autospy"
            pc_dir = autopsy_dir / "PC"
            rm1_dir = autopsy_dir / "rm#1"
            (pc_dir / "ModuleOutput" / "RecentActivity").mkdir(parents=True)
            (pc_dir / "ModuleOutput" / "keywordsearch").mkdir(parents=True)
            (rm1_dir / "ModuleOutput" / "EFE").mkdir(parents=True)
            (rm1_dir / "ModuleOutput" / "keywordsearch").mkdir(parents=True)

            _create_mock_autopsy_db(
                pc_dir / "autopsy.db",
                image_name="E:\\Forensic\\pc.E01",
                keyword_hits=[("TuKhoa_RoRi", "secret project", "/Users/a/report.docx")],
                ext_mismatches=[("/Users/a/fake.png", "application/msword", "png")],
                derived_count=2,
            )
            _create_mock_autopsy_db(
                rm1_dir / "autopsy.db",
                image_name="E:\\Forensic\\rm#1.E01",
                keyword_hits=[],
                ext_mismatches=[],
                carved_count=3,
                derived_count=1,
            )

            # Safe extracted evidence files vs excluded Solr files
            (pc_dir / "ModuleOutput" / "RecentActivity" / "history_note.txt").write_text(
                "benign system browsing log content " * 4, encoding="utf-8"
            )
            (pc_dir / "ModuleOutput" / "RecentActivity" / "leaked_note.txt").write_text(
                "secret_project proposal draft details " * 4, encoding="utf-8"
            )
            (pc_dir / "ModuleOutput" / "keywordsearch" / "_0.cfs").write_bytes(b"SOLR_BINARY_INDEX" * 20)
            (rm1_dir / "ModuleOutput" / "EFE" / "img_0.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"0" * 128)
            (rm1_dir / "ModuleOutput" / "keywordsearch" / "segments_1").write_bytes(b"SOLR" * 10)

            self.assertTrue(is_autopsy_root(autopsy_dir))
            discovered = discover_autopsy_cases(autopsy_dir)
            self.assertEqual([src for src, _ in discovered], ["PC", "RM1"])

            out_dir = root / "scan_out"
            inv = scan_autopsy_directory(autopsy_dir, out_dir)
            self.assertEqual(inv["case_count"], 2)
            self.assertEqual(inv["totals"]["carved_files"], 3)
            self.assertEqual(inv["totals"]["derived_files"], 3)
            self.assertEqual(inv["totals"]["ext_mismatches"], 1)
            self.assertEqual(inv["totals"]["keyword_hits"], 1)
            self.assertEqual(inv["totals"]["extracted_unique_files"], 3)

            for fname in (
                "autopsy_inventory.json",
                "autopsy_ext_mismatch.csv",
                "autopsy_keyword_hits.csv",
                "autopsy_extracted_files.json",
                "autopsy_scan_report.md",
            ):
                self.assertTrue((out_dir / fname).is_file(), f"Missing {fname}")

            extracted_payload = json.loads((out_dir / "autopsy_extracted_files.json").read_text(encoding="utf-8"))
            rel_paths = [f["relative_path"] for f in extracted_payload["files"]]
            self.assertTrue(all("keywordsearch" not in p for p in rel_paths))

            with (out_dir / "autopsy_ext_mismatch.csv").open(encoding="utf-8-sig") as handle:
                rows = list(csv.DictReader(handle))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["source"], "PC")

            # Config.corpus_roots excludes keywordsearch
            cfg = Config(evidence_dir=autopsy_dir, work_dir=root / "work", sources=("PC", "RM1", "RM2"))
            roots = cfg.corpus_roots()
            self.assertTrue(any(p.name == "RecentActivity" for p in roots))
            self.assertTrue(any(p.name == "EFE" for p in roots))
            self.assertFalse(any("keywordsearch" in str(p) for p in roots))

            # collect_benign_autopsy_files skips forbidden_terms ("secret_project", "proposal")
            benign = collect_benign_autopsy_files(autopsy_dir, exclude_sha256=set(), max_files=10)
            self.assertEqual(len(benign), 1)
            self.assertIn("history_note.txt", benign[0]["rel_path"])

    def test_extract_autopsy_corpus_and_full_cli_pipeline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            autopsy_dir = root / "Autospy"
            pc_dir = autopsy_dir / "PC"
            rm1_dir = autopsy_dir / "rm#1"
            rm2_dir = autopsy_dir / "RM#2"
            for d in (pc_dir, rm1_dir, rm2_dir):
                d.mkdir(parents=True)

            # Parent XML dictionary (NO MANIFEST_SHA256.json and NO loose exported files)
            (root / "TuKhoa_test.xml").write_text(
                """<?xml version="1.0" encoding="utf-8"?>
<keyword_lists>
  <keyword_list use_for_ingest="true" scope="PC,RM1,RM2">
    <name>TestAssets</name>
    <keyword literal="true" whole="false">secret</keyword>
    <keyword literal="true" whole="true">proposal</keyword>
  </keyword_list>
</keyword_lists>""",
                encoding="utf-8",
            )

            _create_mock_autopsy_db(
                pc_dir / "autopsy.db",
                image_name="pc.E01",
                keyword_hits=[],
                ext_mismatches=[],
            )
            # Clean unmodified file on RM1 matching secret_project + proposal
            _create_mock_autopsy_db(
                rm1_dir / "autopsy.db",
                image_name="rm1.E01",
                keyword_hits=[
                    ("TestAssets", "secret_project", "/Secret Project Data/proposal/[secret_project]_proposal.docx", "dc:title [«secret_project«]_proposal")
                ],
                ext_mismatches=[],
            )
            # Concealed file on RM2: Orphan + MIME/ext mismatch (landscape.png is actually docx!) + keyword preview
            con_rm2 = sqlite3.connect(autopsy_dir / "RM#2" / "autopsy.db")
            con_rm2.close()
            _create_mock_autopsy_db(
                rm2_dir / "autopsy.db",
                image_name="rm2.E01",
                keyword_hits=[],
                ext_mismatches=[],
            )
            # Inject landscape.png with TSK_KEYWORD_PREVIEW + docx MIME into RM#2 db directly
            con_rm2 = sqlite3.connect(rm2_dir / "autopsy.db")
            try:
                cur = con_rm2.cursor()
                cur.execute(
                    "INSERT INTO tsk_files (obj_id, type, meta_type, dir_flags, parent_path, name, size, mime_type, extension, md5, sha256) "
                    "VALUES (50, 0, 1, 2, '/$OrphanFiles/proposal/', 'landscape.png', 6484502, "
                    "'application/vnd.openxmlformats-officedocument.wordprocessingml.document', 'png', '', '')"
                )
                cur.execute("INSERT INTO blackboard_artifacts VALUES (200, 50, 9)")
                cur.execute("INSERT INTO blackboard_attributes VALUES (200, 13, 'TuKhoa_RoRi')")
                cur.execute("INSERT INTO blackboard_attributes VALUES (200, 10, 'secret_project')")
                cur.execute("INSERT INTO blackboard_attributes VALUES (200, 11, 'title: [«secret_project«]_proposal')")
                con_rm2.commit()
            finally:
                con_rm2.close()

            docs = extract_autopsy_corpus(autopsy_dir, sources=("PC", "RM1", "RM2"))
            self.assertFalse(detect_db_ext_mismatch("text/plain", "json"))
            self.assertTrue(
                detect_db_ext_mismatch(
                    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                    "png",
                )
            )
            landscape = [d for d in docs if "landscape.png" in d.canonical_path]
            self.assertEqual(len(landscape), 1)
            self.assertTrue(landscape[0].extension_mismatch)
            self.assertIn("[secret_project]_proposal", landscape[0].text)
            self.assertNotIn("«", landscape[0].text)
            self.assertGreater(len(landscape[0].raw_payload), 0)

            work_out = root / "run_out"
            rc = ppdf_main.main([
                "full",
                "--evidence-dir", str(autopsy_dir),
                "--keywords", "secret_project,proposal",
                "--seed", "42",
                "--public-key", str(work_out / "pk.json"),
                "--env-file", str(work_out / ".env"),
                "--sse-key", str(work_out / "sse.key"),
                "--sse-work-dir", str(work_out / "sse_work"),
                "--he-output", str(work_out / "he_stage2"),
                "--overwrite",
            ])
            self.assertEqual(rc, 0)

            selective_csv = work_out / "sse_work" / "results" / "bang_chung_chon_loc_stage4.csv"
            self.assertTrue(selective_csv.is_file())
            with selective_csv.open(encoding="utf-8-sig") as handle:
                sel_rows = list(csv.DictReader(handle))
            self.assertEqual(len(sel_rows), 1)
            self.assertIn("landscape.png", sel_rows[0]["file_path"])
            self.assertTrue(sel_rows[0]["released_file"].endswith(".forensic.json"))
            released_file = work_out / "sse_work" / "results" / "selective_evidence" / sel_rows[0]["released_file"]
            self.assertTrue(released_file.is_file())
            released_json = json.loads(released_file.read_text(encoding="utf-8"))
            self.assertTrue(released_json["extension_mismatch"])
            self.assertTrue((work_out / "sse_work" / "stage4" / "bao_cao_phap_chung_ppdf.md").is_file())


if __name__ == "__main__":
    unittest.main()
