"""Integration tests for PPDF Hybrid (HE + SSE) 4-stage pipeline."""

import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from ppdf.he.keygen import generate_keypair, save_public_key, save_private_key_to_env
from ppdf.he.encrypt import Algorithm2
from ppdf.he.kmeans import (
    EncryptedArtifact, encrypted_kmeans, decrypt_clusters,
)
from ppdf.he.extract_encrypt import run as run_he_stage2
from ppdf.sse.se.config import Config as SSEConfig
from ppdf.sse.se.pipeline import (
    run_all as run_sse_stage2, WorkDirs, stage_token, stage_search,
    stage_release, stage_verify, stage_selective_release,
)
from ppdf.sse.se.store import load_json


def make_hybrid_fixture(root: Path) -> None:
    """Create a minimal mock forensic handoff for both SSE and HE testing."""
    for folder in ["PC", "RM1", "RM2", "PC/KeywordHits"]:
        (root / folder).mkdir(parents=True, exist_ok=True)

    # 1. XML keyword lists
    xml_content = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<keyword_lists><keyword_list name="TuKhoa_Test">'
        '<keyword literal="true" whole="true">Secret Project Data</keyword>'
        '<keyword literal="true" whole="true">secret_project</keyword>'
        '<keyword literal="true" whole="true">exfiltrate</keyword>'
        '</keyword_list></keyword_lists>\n'
    )
    (root / "TuKhoa_PC.xml").write_text(xml_content, encoding="utf-8")
    (root / "TuKhoa_RM1_RM2.xml").write_text(xml_content, encoding="utf-8")

    # 2. Evidence documents
    # F1: High-suspicion hidden file: multiple keywords + in OrphanFiles
    orphan_dir = root / "RM2" / "$OrphanFiles_đổi đuôi" / "proposal"
    orphan_dir.mkdir(parents=True, exist_ok=True)
    f3_file = orphan_dir / "landscape.docx"
    with zipfile.ZipFile(f3_file, "w") as z:
        z.writestr(
            "word/document.xml",
            '<w:document xmlns:w="urn:w"><w:p><w:r><w:t>Secret Project Data exfiltrate plan</w:t></w:r></w:p></w:document>',
        )

    # F2: Normal note
    (root / "PC" / "notes.txt").write_text("Working on secret_project\n", encoding="utf-8")
    # F3: Irrelevant private file (should be ignored by OR filter)
    (root / "PC" / "personal_photo.txt").write_text("Holiday family photo description\n", encoding="utf-8")

    # 3. Hit CSV for HE feature extraction
    with (root / "PC" / "KeywordHits" / "hits.csv").open("w", encoding="utf-8", newline="") as f:
        f.write("Keyword,File Path\n")
        f.write("secret_project,PC/notes.txt\n")

    # 4. Manifest
    import hashlib
    entries = []
    for p in sorted(root.rglob("*")):
        if p.is_file() and not p.name.endswith(".md"):
            entries.append({
                "path": str(p.relative_to(root)).replace("\\", "/"),
                "bytes": p.stat().st_size,
                "sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
            })
    (root / "MANIFEST_SHA256.json").write_text(json.dumps(entries, indent=2), encoding="utf-8")


class HybridPipelineTests(unittest.TestCase):
    def test_full_hybrid_workflow(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            evidence = tmp_path / "evidence"
            evidence.mkdir()
            make_hybrid_fixture(evidence)

            # ---------------------------------------------------------------
            # Stage 1: Keygen (HE Alg 1 + SSE Key)
            # ---------------------------------------------------------------
            pair = generate_keypair(dimension=4, coefficient_bits=64, seed=42)
            pub_path = save_public_key(pair.public_key, tmp_path / "public_key.json")
            env_path = save_private_key_to_env(pair.private_key, tmp_path / ".env", dimension=4, coefficient_bits=64)
            self.assertTrue(pub_path.exists())
            self.assertTrue(env_path.exists())

            # ---------------------------------------------------------------
            # Stage 2a: SSE OR Search & Indexing
            # ---------------------------------------------------------------
            sse_work = tmp_path / "sse_work"
            cfg = SSEConfig(
                evidence_dir=evidence,
                work_dir=sse_work,
                sources=("PC", "RM1", "RM2"),
                keyword_files=(evidence / "TuKhoa_PC.xml",),
                mode="disjunctive",
                use_default_excludes=False,
                exclude_patterns=(),
                filter_or_before_index=True,
                auto_release=False,
                persist_extracted_text=False,
            )
            sse_res = run_sse_stage2(cfg)
            self.assertEqual(sse_res["report"]["totals"]["blind_docs"], 3)
            # Personal irrelevant file excluded before indexing
            self.assertEqual(sse_res["params"]["discarded_non_matching_docs"], 1)
            # Zero premature plaintext release
            self.assertEqual(list((sse_work / "results" / "released").glob("*")), [])

            # ---------------------------------------------------------------
            # Stage 2b: HE Feature Extraction & Encryption (Alg 2)
            # ---------------------------------------------------------------
            he_out = tmp_path / "he_stage2"
            he_res = run_he_stage2(evidence, pub_path, he_out, dimension=4, bit_width=8)
            self.assertGreater(he_res["encrypted_artifacts"], 0)
            self.assertTrue((he_out / "share" / "Cr_kwt_prime.json").exists())

            # ---------------------------------------------------------------
            # Stage 3: SSE AND Search (3.1) + HE K-Means on Ciphertext (3.2)
            # ---------------------------------------------------------------
            cipher_records = load_json(he_out / "share" / "Cr_kwt_prime.json")["records"]
            encrypted_artifacts = [
                EncryptedArtifact(
                    artifact_id=r["artifact_id"],
                    file_path="",
                    ciphertext_vector=r["Cr_kwt_prime"],
                )
                for r in cipher_records
            ]

            # Run Algorithm 3: Homomorphic circuits over Z_d using PublicKey.d
            clusters = encrypted_kmeans(encrypted_artifacts, modulus_d=pair.public_key.d, q=2, seed=42)
            self.assertGreaterEqual(len(clusters), 1)
            self.assertEqual(clusters[0].artifact_ids, [])

            # ---------------------------------------------------------------
            # Stage 4: Algorithm 4 Decryption + Selective AES Release
            # ---------------------------------------------------------------
            dec_results = decrypt_clusters(
                clusters, encrypted_artifacts, pair.private_key, pair.public_key.d, bit_width=8
            )
            self.assertGreaterEqual(len(dec_results), 1)

            high_risk = dec_results[0]
            self.assertIn("HIGH SUSPICION", high_risk.risk_level)

            work = WorkDirs.open(cfg)
            handle_map = load_json(work.client / "handle_map.json")
            first_doc_id = list(handle_map.values())[0]
            released = stage_selective_release(cfg, work, {first_doc_id}, label="selective_test")
            self.assertEqual(len(released), 1)
            self.assertEqual(released[0]["status"], "APPROVED_DECRYPTED")

    def test_end_to_end_cli_blind_stage3_and_cross_device_preservation(self):
        import shutil
        import ppdf_main

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            evidence = tmp_path / "evidence"
            evidence.mkdir()
            make_hybrid_fixture(evidence)

            # Add an identical-bytes copy on RM1 (clean) while RM2 has tampered $OrphanFiles_đổi đuôi
            rm2_tampered = evidence / "RM2" / "$OrphanFiles_đổi đuôi" / "proposal" / "landscape.docx"
            rm1_clean = evidence / "RM1" / "Secret Project Data" / "clean_proposal.docx"
            rm1_clean.parent.mkdir(parents=True, exist_ok=True)
            rm1_clean.write_bytes(rm2_tampered.read_bytes())

            # Rebuild MANIFEST_SHA256.json to include RM1 clean file
            import hashlib
            entries = []
            for p in sorted(evidence.rglob("*")):
                if p.is_file() and p.name != "MANIFEST_SHA256.json":
                    entries.append({
                        "path": str(p.relative_to(evidence)).replace("\\", "/"),
                        "bytes": p.stat().st_size,
                        "sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
                    })
            (evidence / "MANIFEST_SHA256.json").write_text(json.dumps(entries, indent=2), encoding="utf-8")

            pub_key = tmp_path / "public_key.json"
            env_file = tmp_path / ".env"
            sse_key = tmp_path / "sse_search.key"
            sse_work = tmp_path / "sse_work"
            he_out = tmp_path / "he_stage2"

            # Stage 1 + Stage 2 via CLI
            self.assertEqual(ppdf_main.main([
                "stage1", "--dimension", "4", "--coefficient-bits", "64", "--seed", "42",
                "--public-key", str(pub_key), "--env-file", str(env_file), "--sse-key", str(sse_key),
            ]), 0)
            self.assertEqual(ppdf_main.main([
                "stage2", "--evidence-dir", str(evidence), "--sources", "PC", "RM1", "RM2",
                "--public-key", str(pub_key), "--dimension", "4", "--env-file", str(env_file),
                "--sse-key", str(sse_key), "--sse-work-dir", str(sse_work),
                "--he-output", str(he_out), "--no-default-excludes", "--overwrite",
            ]), 0)

            # Verify personal_photo.txt excluded and 0 premature plaintext files released
            manifest_docs = load_json(sse_work / "client" / "corpus_manifest.json")["documents"]
            paths = {d["canonical_path"] for d in manifest_docs}
            self.assertNotIn("PC/personal_photo.txt", paths)
            self.assertEqual(list((sse_work / "results" / "released").glob("*")), [])
            self.assertEqual(list((sse_work / "client" / "extracted_text").glob("*")), [])

            # Delete he_stage2/audit completely before Stage 3 to prove Stage 3 never touches plaintext audit!
            shutil.rmtree(he_out / "audit")

            # Stage 3: Blind AND search for "Secret Project Data" AND "exfiltrate"
            self.assertEqual(ppdf_main.main([
                "stage3", "--evidence-dir", str(evidence), "--sources", "PC", "RM1", "RM2",
                "--public-key", str(pub_key), "--dimension", "4", "--sse-key", str(sse_key),
                "--sse-work-dir", str(sse_work), "--he-output", str(he_out),
                "--keywords", "Secret Project Data,exfiltrate", "--no-default-excludes",
            ]), 0)

            stage3_clusters = load_json(sse_work / "stage3" / "encrypted_clusters.json")
            # Both RM1 clean copy and RM2 tampered copy must be preserved separately!
            self.assertEqual(stage3_clusters["pertinent_artifacts_count"], 2)
            self.assertEqual(stage3_clusters["clusters"][0]["artifact_ids"], [])
            self.assertEqual(list((sse_work / "results" / "released").glob("*")), [])

            # Stage 4: Authorized Algorithm 4 decryption + Selective AES release of C'_1 only
            self.assertEqual(ppdf_main.main([
                "stage4", "--evidence-dir", str(evidence), "--sources", "PC", "RM1", "RM2",
                "--public-key", str(pub_key), "--dimension", "4", "--env-file", str(env_file),
                "--sse-key", str(sse_key), "--sse-work-dir", str(sse_work), "--he-output", str(he_out),
            ]), 0)

            selective_files = list((sse_work / "results" / "selective_evidence").glob("*"))
            self.assertEqual(len(selective_files), 1)
            self.assertIn("landscape.docx", selective_files[0].name)
            report_text = (sse_work / "stage4" / "bao_cao_phap_chung_ppdf.md").read_text(encoding="utf-8")
            self.assertIn("[2, 2]", report_text)  # RM2 $OrphanFiles_đổi đuôi recovered_path=2
            self.assertIn("[2, 0]", report_text)  # RM1 clean file concealment=0
            self.assertIn("SEALED_IN_VAULT", report_text)


if __name__ == "__main__":
    unittest.main()
