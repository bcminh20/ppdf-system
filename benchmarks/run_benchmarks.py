#!/usr/bin/env python3
r"""Runtime & Privacy Benchmark Suite (100% Autopsy Corpus) for PPDF Hybrid vs Pure SSE vs Pure HE.

Extracts 100% of benchmark records directly from `KetQua\Autospy` (PC, rm#1, RM#2 `autopsy.db`)
without touching loose exports or `MANIFEST_SHA256.json`:
  - Exp 1: End-to-End & Query-Time comparison on real Autopsy corpus (N=150 records, R=5 query runs)
  - Exp 2a: Scalability with corpus size N in {25, 50, 100, 150, 200, 300} real Autopsy records
  - Exp 2b: Query selectivity sweep sigma = M / N at N=200 (M in {10, 20, 50, 100, 150, 200})
  - Exp 3: Privacy vs Runtime Pareto trade-off at N=150 and N=300 across 4 real query granularities

Usage:
  .\ppdf-hybrid\.venv\Scripts\python -u ppdf-hybrid/benchmarks/run_benchmarks.py
"""

from __future__ import annotations

import csv
import json
import os
import platform
import statistics
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from random import Random
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
WORKSPACE_ROOT = PROJECT_ROOT.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ppdf.autopsy_scanner import extract_autopsy_corpus  # noqa: E402
from ppdf.he.encrypt import Algorithm2  # noqa: E402
from ppdf.he.extract_encrypt import concealment, keyword_matches  # noqa: E402
from ppdf.he.keygen import KeyPair, generate_keypair  # noqa: E402
from ppdf.he.kmeans import EncryptedArtifact, decrypt_clusters, encrypted_kmeans  # noqa: E402
from ppdf.sse.se.config import Config as SSEConfig  # noqa: E402
from ppdf.sse.se.extractor import ExtractedDoc  # noqa: E402
from ppdf.sse.se.keywords import KeywordList, load_keyword_lists, make_custom_keyword_list  # noqa: E402
from ppdf.sse.se.peke import PEKE, TAG_BYTES, Trapdoor, record_is_hit, search_record  # noqa: E402
from ppdf.sse.se.pipeline import query_depth, searchable_text  # noqa: E402
from ppdf.sse.se.store import ServerRecord, TagSequence, read_region  # noqa: E402
from ppdf.sse.se.tokens import doc_grams, phrase_to_regex, tokenize  # noqa: E402


RESULTS_DIR = PROJECT_ROOT / "benchmarks" / "results"
AUTOPSY_DIR = WORKSPACE_ROOT / "KetQua" / "Autospy"


@dataclass
class PreparedDoc:
    """In-memory Autopsy DB document with pre-computed raw JSON payload & feature vector V_i."""

    doc: ExtractedDoc
    raw_bytes: bytes
    source: str
    feature_vector: list[int]  # [keyword_count, concealment_score]
    is_or_match: bool
    is_core_and: bool


class IncrementalStore:
    """Persistent incremental store accumulating vault.bin, tags.bin, and HE ciphertexts."""

    def __init__(
        self,
        root_dir: Path,
        *,
        with_sse_index: bool,
        with_he_alg2: bool,
        with_or_filter: bool,
        peke: PEKE,
        depth: int,
        cipher: Algorithm2 | None = None,
        ingest_lists: list[KeywordList] | None = None,
        bit_width: int = 8,
    ) -> None:
        self.root_dir = root_dir
        self.root_dir.mkdir(parents=True, exist_ok=True)
        self.vault_path = self.root_dir / "vault.bin"
        self.tags_path = self.root_dir / "tags.bin"
        self.with_sse_index = with_sse_index
        self.with_he_alg2 = with_he_alg2
        self.with_or_filter = with_or_filter
        self.peke = peke
        self.depth = depth
        self.cipher = cipher
        self.ingest_lists = ingest_lists or []
        self.bit_width = bit_width

        self.total_corpus_seen = 0
        self.records: list[ServerRecord] = []
        self.records_by_handle: dict[str, ServerRecord] = {}
        self.handle_map: dict[str, str] = {}
        self.he_ciphers: dict[str, list[list[str]]] = {}
        self.artifacts: list[EncryptedArtifact] = []
        self.cum_t_setup_s = 0.0
        self._vault_offset = 0
        self._tag_offset = 0

    def add_slice(self, items: list[PreparedDoc]) -> None:
        self.total_corpus_seen += len(items)
        t_start = time.perf_counter()

        to_process = _or_filter_regex(items, self.ingest_lists) if self.with_or_filter else items
        new_vault_recs: list[tuple[str, str, list[int]]] = []

        with open(self.vault_path, "ab") as vf, open(self.tags_path, "ab") as tf:
            for item in to_process:
                doc = item.doc
                handle = self.peke.file_handle(doc.doc_id)
                hhex = handle.hex()

                tag_bytes_blob = b""
                tag_count = 0
                is_trunc = False
                if self.with_sse_index:
                    grams, is_trunc = doc_grams(tokenize(searchable_text(doc), False), self.depth, 5_000_000)
                    tags = sorted(self.peke.term_tag(handle, g) for g in grams)
                    tag_count = len(tags)
                    tag_bytes_blob = b"".join(tags)

                meta = {
                    "doc_id": doc.doc_id,
                    "sha256": doc.sha256,
                    "size": doc.size,
                    "parser": doc.parser,
                    "canonical_path": doc.canonical_path,
                }
                header = json.dumps(meta, ensure_ascii=False).encode("utf-8")
                body = len(header).to_bytes(4, "big") + header + item.raw_bytes
                nonce, ct = self.peke.encrypt_blob(doc.doc_id, body, handle)
                enc_blob = nonce + ct
                vf.write(enc_blob)
                v_len = len(enc_blob)

                if tag_bytes_blob:
                    tf.write(tag_bytes_blob)
                t_len = len(tag_bytes_blob)

                rec = ServerRecord(
                    handle=hhex,
                    tag_offset=self._tag_offset,
                    tag_count=tag_count,
                    offset=self._vault_offset,
                    length=v_len,
                    nonce=nonce.hex(),
                    truncated=is_trunc,
                )
                self._vault_offset += v_len
                self._tag_offset += t_len

                self.records.append(rec)
                self.records_by_handle[hhex] = rec
                self.handle_map[hhex] = doc.doc_id
                new_vault_recs.append((hhex, doc.doc_id, item.feature_vector))

        if self.with_he_alg2 and self.cipher is not None:
            for hhex, _, feat_vec in new_vault_recs:
                cv = self.cipher.encrypt_vector(feat_vec, bit_width=self.bit_width)
                self.he_ciphers[hhex] = cv
                self.artifacts.append(EncryptedArtifact(artifact_id=hhex, file_path="", ciphertext_vector=cv))

        self.cum_t_setup_s += time.perf_counter() - t_start


def _or_filter_regex(docs: list[PreparedDoc], ingest_lists: list[KeywordList]) -> list[PreparedDoc]:
    """Match Step 2.1 regex OR pre-filter identically to pipeline._filter_or_matching_docs."""
    list_patterns = [
        (
            set(kl.scope),
            [phrase_to_regex(kw.text, kw.whole, kw.literal, False) for kw in kl.keywords],
        )
        for kl in ingest_lists
    ]
    matched: list[PreparedDoc] = []
    for item in docs:
        haystack = searchable_text(item.doc)
        if any(
            (not scope or item.source in scope) and any(pat.search(haystack) for pat in pats)
            for scope, pats in list_patterns
        ):
            matched.append(item)
    return matched


def _extract_autopsy_prepared(
    autopsy_dir: Path,
    kw_lists: list[KeywordList],
    *,
    max_pc_user_files: int = 500,
) -> tuple[list[PreparedDoc], float]:
    """Extract 100% of records from Autopsy DBs and compute feature vectors V_i."""
    t0 = time.perf_counter()
    docs = extract_autopsy_corpus(
        autopsy_dir,
        sources=("PC", "RM1", "RM2"),
        max_pc_user_files=max_pc_user_files,
    )
    ingest_lists = [kl for kl in kw_lists if kl.use_for_ingest] or kw_lists

    kw_dict_by_src: dict[str, list[tuple[str, bool]]] = {}
    all_terms: list[tuple[str, bool]] = []
    seen_all: set[str] = set()
    seen_src: dict[str, set[str]] = {}
    for kl in ingest_lists:
        scopes = kl.scope or ("PC", "RM1", "RM2")
        for kw in kl.keywords:
            t = kw.text.casefold()
            if t not in seen_all:
                seen_all.add(t)
                all_terms.append((t, kw.whole))
            for s in scopes:
                s_map = seen_src.setdefault(s, set())
                if t not in s_map:
                    s_map.add(t)
                    kw_dict_by_src.setdefault(s, []).append((t, kw.whole))

    list_patterns = [
        (
            set(kl.scope),
            [phrase_to_regex(kw.text, kw.whole, kw.literal, False) for kw in kl.keywords],
        )
        for kl in ingest_lists
    ]

    prepared: list[PreparedDoc] = []
    for doc in docs:
        src = Path(doc.canonical_path).parts[0] if Path(doc.canonical_path).parts else "PC"
        con_score, _ = concealment(doc.canonical_path, mismatch=doc.extension_mismatch)
        search_str = searchable_text(doc)
        terms = kw_dict_by_src.get(src) or all_terms
        kw_count = len(keyword_matches(search_str, terms))

        or_hit = any(
            (not scope or src in scope) and any(pat.search(search_str) for pat in pats)
            for scope, pats in list_patterns
        )
        grams_2, _ = doc_grams(tokenize(search_str, False), 2, 5_000_000)
        sp_gram = make_custom_keyword_list("secret_project,proposal").keywords
        core_and = all(kw.gram in grams_2 for kw in sp_gram)

        prepared.append(
            PreparedDoc(
                doc=doc,
                raw_bytes=doc.raw_payload,
                source=src,
                feature_vector=[kw_count, con_score],
                is_or_match=or_hit,
                is_core_and=core_and,
            )
        )

    io_elapsed = time.perf_counter() - t0
    return prepared, io_elapsed


def _search_sse(
    records: list[ServerRecord],
    tags_path: Path,
    peke: PEKE,
    kw_list: KeywordList,
    mode: str,
) -> list[str]:
    trapdoor = Trapdoor(
        slots=tuple((f"k{i}", peke.trapdoor_value(kw.gram)) for i, kw in enumerate(kw_list.keywords)),
        mode=mode,
    )
    hits: list[str] = []
    with open(tags_path, "rb") as tf:
        for rec in records:
            tf.seek(rec.tag_offset)
            raw = tf.read(rec.tag_count * TAG_BYTES)
            matched = search_record(bytes.fromhex(rec.handle), TagSequence(raw, TAG_BYTES), trapdoor)
            if record_is_hit(matched, trapdoor):
                hits.append(rec.handle)
    return hits


def _decrypt_aes_handles(
    selected_handles: list[str],
    records_by_handle: dict[str, ServerRecord],
    handle_map: dict[str, str],
    vault_path: Path,
    peke: PEKE,
) -> list[str]:
    decrypted_paths: list[str] = []
    for h in selected_handles:
        rec = records_by_handle[h]
        doc_id = handle_map[h]
        blob = read_region(vault_path, rec.offset, rec.length)
        body = peke.decrypt_blob(doc_id, blob[:12], blob[12:], bytes.fromhex(h))
        hlen = int.from_bytes(body[:4], "big")
        meta = json.loads(body[4 : 4 + hlen].decode("utf-8"))
        decrypted_paths.append(meta["canonical_path"])
    return decrypted_paths


def query_pure_sse(
    store: IncrementalStore,
    query_terms: str,
    mode: str,
    *,
    repeats: int = 1,
) -> dict[str, Any]:
    kw_list = make_custom_keyword_list(query_terms, name="BenchQuery")
    t_ana_runs: list[float] = []
    t_dec_runs: list[float] = []
    t_q_runs: list[float] = []
    dec_cnt = 0

    for _ in range(repeats):
        t0 = time.perf_counter()
        hits = _search_sse(store.records, store.tags_path, store.peke, kw_list, mode)
        t_ana = time.perf_counter() - t0

        t1 = time.perf_counter()
        dec_paths = _decrypt_aes_handles(hits, store.records_by_handle, store.handle_map, store.vault_path, store.peke)
        t_dec = time.perf_counter() - t1

        dec_cnt = len(dec_paths)
        t_ana_runs.append(t_ana)
        t_dec_runs.append(t_dec)
        t_q_runs.append(t_ana + t_dec)

    n = store.total_corpus_seen
    exp_rate = (100.0 * dec_cnt / n) if n else 0.0
    t_setup = round(store.cum_t_setup_s, 4)
    t_ana_m = round(statistics.mean(t_ana_runs), 4)
    t_dec_m = round(statistics.mean(t_dec_runs), 4)
    t_q_m = round(statistics.mean(t_q_runs), 4)
    t_q_std = round(statistics.stdev(t_q_runs), 4) if len(t_q_runs) > 1 else 0.0

    return {
        "model": f"Pure SSE ({'OR' if mode == 'disjunctive' else 'AND'})",
        "N": n,
        "indexed_count": len(store.records),
        "he_input_count": 0,
        "pairwise_circuits": 0,
        "decrypted_count": dec_cnt,
        "exposure_rate_pct": round(exp_rate, 3),
        "privacy_preservation_pct": round(100.0 - exp_rate, 3),
        "t_setup_s": t_setup,
        "t_analytics_s": t_ana_m,
        "t_decrypt_s": t_dec_m,
        "t_query_s": t_q_m,
        "t_query_s_std": t_q_std,
        "t_total_s": round(t_setup + t_q_m, 4),
        "repeats": repeats,
        "pre_stage4_plaintext": 0,
        "stage3_membership_leak": 0,
    }


def query_pure_he(
    store: IncrementalStore,
    keypair: KeyPair,
    *,
    q_clusters: int = 2,
    bit_width: int = 8,
    repeats: int = 1,
) -> dict[str, Any]:
    t_ana_runs: list[float] = []
    t_dec_runs: list[float] = []
    t_q_runs: list[float] = []
    dec_cnt = 0
    pair_count = 0
    stage3_leak = 0

    for _ in range(repeats):
        t0 = time.perf_counter()
        eff_q = min(q_clusters, max(1, len(store.artifacts)))
        enc_clusters = encrypted_kmeans(store.artifacts, modulus_d=keypair.public_key.d, q=eff_q, seed=42)
        t_ana = time.perf_counter() - t0

        stage3_leak = sum(len(c.artifact_ids) for c in enc_clusters)
        pair_count = len(enc_clusters[0].encrypted_pairwise_distances) if enc_clusters else 0

        t1 = time.perf_counter()
        dec_clusters = decrypt_clusters(
            enc_clusters,
            store.artifacts,
            keypair.private_key,
            keypair.public_key.d,
            bit_width=bit_width,
        )
        c1_handles = [r["artifact_id"] for r in dec_clusters[0].records] if dec_clusters else []
        dec_paths = _decrypt_aes_handles(c1_handles, store.records_by_handle, store.handle_map, store.vault_path, store.peke)
        t_dec = time.perf_counter() - t1

        dec_cnt = len(dec_paths)
        t_ana_runs.append(t_ana)
        t_dec_runs.append(t_dec)
        t_q_runs.append(t_ana + t_dec)

    n = store.total_corpus_seen
    exp_rate = (100.0 * dec_cnt / n) if n else 0.0
    t_setup = round(store.cum_t_setup_s, 4)
    t_ana_m = round(statistics.mean(t_ana_runs), 4)
    t_dec_m = round(statistics.mean(t_dec_runs), 4)
    t_q_m = round(statistics.mean(t_q_runs), 4)
    t_q_std = round(statistics.stdev(t_q_runs), 4) if len(t_q_runs) > 1 else 0.0

    return {
        "model": "Pure HE",
        "N": n,
        "indexed_count": len(store.records),
        "he_input_count": len(store.artifacts),
        "pairwise_circuits": pair_count,
        "decrypted_count": dec_cnt,
        "exposure_rate_pct": round(exp_rate, 3),
        "privacy_preservation_pct": round(100.0 - exp_rate, 3),
        "t_setup_s": t_setup,
        "t_analytics_s": t_ana_m,
        "t_decrypt_s": t_dec_m,
        "t_query_s": t_q_m,
        "t_query_s_std": t_q_std,
        "t_total_s": round(t_setup + t_q_m, 4),
        "repeats": repeats,
        "pre_stage4_plaintext": 0,
        "stage3_membership_leak": stage3_leak,
    }


def query_hybrid(
    store: IncrementalStore,
    keypair: KeyPair,
    query_terms: str,
    mode: str,
    *,
    q_clusters: int = 2,
    bit_width: int = 8,
    repeats: int = 1,
    override_artifacts: list[EncryptedArtifact] | None = None,
    override_vault_store: IncrementalStore | None = None,
) -> dict[str, Any]:
    kw_list = make_custom_keyword_list(query_terms, name="BenchQuery")
    v_store = override_vault_store or store

    t_ana_runs: list[float] = []
    t_dec_runs: list[float] = []
    t_q_runs: list[float] = []
    dec_cnt = 0
    he_in_cnt = 0
    pair_count = 0
    stage3_leak = 0

    for _ in range(repeats):
        t0 = time.perf_counter()
        if override_artifacts is None:
            hits = _search_sse(store.records, store.tags_path, store.peke, kw_list, mode)
            pertinent_arts = [
                EncryptedArtifact(artifact_id=h, file_path="", ciphertext_vector=store.he_ciphers[h])
                for h in hits
                if h in store.he_ciphers
            ]
        else:
            _ = _search_sse(store.records, store.tags_path, store.peke, kw_list, mode)
            pertinent_arts = override_artifacts

        eff_q = min(q_clusters, max(1, len(pertinent_arts)))
        enc_clusters = encrypted_kmeans(pertinent_arts, modulus_d=keypair.public_key.d, q=eff_q, seed=42)
        t_ana = time.perf_counter() - t0

        he_in_cnt = len(pertinent_arts)
        stage3_leak = sum(len(c.artifact_ids) for c in enc_clusters)
        pair_count = len(enc_clusters[0].encrypted_pairwise_distances) if enc_clusters else 0

        t1 = time.perf_counter()
        dec_clusters = decrypt_clusters(
            enc_clusters,
            pertinent_arts,
            keypair.private_key,
            keypair.public_key.d,
            bit_width=bit_width,
        )
        c1_handles = [r["artifact_id"] for r in dec_clusters[0].records] if dec_clusters else []
        dec_paths = _decrypt_aes_handles(
            c1_handles,
            v_store.records_by_handle,
            v_store.handle_map,
            v_store.vault_path,
            v_store.peke,
        )
        t_dec = time.perf_counter() - t1

        dec_cnt = len(dec_paths)
        t_ana_runs.append(t_ana)
        t_dec_runs.append(t_dec)
        t_q_runs.append(t_ana + t_dec)

    n = store.total_corpus_seen
    exp_rate = (100.0 * dec_cnt / n) if n else 0.0
    t_setup = round(store.cum_t_setup_s, 4)
    t_ana_m = round(statistics.mean(t_ana_runs), 4)
    t_dec_m = round(statistics.mean(t_dec_runs), 4)
    t_q_m = round(statistics.mean(t_q_runs), 4)
    t_q_std = round(statistics.stdev(t_q_runs), 4) if len(t_q_runs) > 1 else 0.0

    return {
        "model": "Hybrid (SSE + HE)",
        "N": n,
        "indexed_count": len(store.records),
        "he_input_count": he_in_cnt,
        "pairwise_circuits": pair_count,
        "decrypted_count": dec_cnt,
        "exposure_rate_pct": round(exp_rate, 3),
        "privacy_preservation_pct": round(100.0 - exp_rate, 3),
        "t_setup_s": t_setup,
        "t_analytics_s": t_ana_m,
        "t_decrypt_s": t_dec_m,
        "t_query_s": t_q_m,
        "t_query_s_std": t_q_std,
        "t_total_s": round(t_setup + t_q_m, 4),
        "repeats": repeats,
        "pre_stage4_plaintext": 0,
        "stage3_membership_leak": stage3_leak,
    }


def _write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    if not rows:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = list(rows[0].keys())
    with path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def main() -> int:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    print("=" * 78, flush=True)
    print("PPDF BENCHMARK SUITE (RUNTIME & PRIVACY — 100% AUTOPSY CORPUS)", flush=True)
    print("=" * 78, flush=True)

    t_kg0 = time.perf_counter()
    keypair = generate_keypair(dimension=8, coefficient_bits=128, seed=42)
    t_keygen_s = time.perf_counter() - t_kg0
    peke = PEKE(
        key=b"PPDF_BENCHMARK_K_SSE_32_BYTES_01",
        vault_key=b"PPDF_BENCHMARK_K_AES_32_BYTES_02",
    )
    cipher = Algorithm2(keypair.public_key, keypair.dimension)

    cfg = SSEConfig(evidence_dir=AUTOPSY_DIR, work_dir=PROJECT_ROOT / "outputs" / "_bench_tmp")
    kw_lists = load_keyword_lists(cfg.resolved_keyword_files(), False)
    ingest_lists = [kl for kl in kw_lists if kl.use_for_ingest] or kw_lists
    depth = query_depth(cfg, kw_lists)
    or_terms = ",".join(dict.fromkeys(k.text for kl in ingest_lists for k in kl.keywords))

    print(f"[Prep] Trích xuất dữ liệu trực tiếp từ thư mục Autopsy: {AUTOPSY_DIR}...", flush=True)
    all_autopsy_docs, t_io_autopsy = _extract_autopsy_prepared(
        AUTOPSY_DIR, kw_lists, max_pc_user_files=500
    )
    core_and_docs = [d for d in all_autopsy_docs if d.is_core_and]
    other_docs = [d for d in all_autopsy_docs if not d.is_core_and]
    print(
        f"  ✓ Autopsy corpus: {len(all_autopsy_docs)} bản ghi thực tế "
        f"(Core AND={len(core_and_docs)}, OR={sum(1 for d in all_autopsy_docs if d.is_or_match)}) "
        f"trong {t_io_autopsy:.2f}s",
        flush=True,
    )
    if len(all_autopsy_docs) < 300:
        raise RuntimeError(f"Cần tối thiểu 300 bản ghi Autopsy, hiện có {len(all_autopsy_docs)}")

    rng = Random(42)
    shuffled_others = list(other_docs)
    rng.shuffle(shuffled_others)
    nested_pool = (core_and_docs + shuffled_others)[:300]

    exp1_rows: list[dict[str, Any]] = []
    exp2a_rows: list[dict[str, Any]] = []
    exp2b_rows: list[dict[str, Any]] = []
    exp3_rows: list[dict[str, Any]] = []

    queries_exp3 = [
        ("Hẹp (3 từ AND)", "secret_project,proposal,detailed", "conjunctive"),
        ("Vừa (2 từ AND)", "secret_project,proposal", "conjunctive"),
        ("Rộng (1 từ)", "secret_project", "disjunctive"),
        ("Toàn bộ OR", or_terms, "disjunctive"),
    ]

    n_grid = [25, 50, 100, 150, 200, 300]

    with tempfile.TemporaryDirectory() as tmp:
        root_tmp = Path(tmp)
        sse_store = IncrementalStore(
            root_tmp / "pure_sse",
            with_sse_index=True,
            with_he_alg2=False,
            with_or_filter=False,
            peke=peke,
            depth=depth,
        )
        phe_store = IncrementalStore(
            root_tmp / "pure_he",
            with_sse_index=False,
            with_he_alg2=True,
            with_or_filter=False,
            peke=peke,
            depth=depth,
            cipher=cipher,
        )
        hyb_store = IncrementalStore(
            root_tmp / "hybrid",
            with_sse_index=True,
            with_he_alg2=True,
            with_or_filter=True,
            peke=peke,
            depth=depth,
            cipher=cipher,
            ingest_lists=ingest_lists,
        )

        prev_n = 0
        print("\n--- CHẠY INCREMENTAL SCALABILITY (Exp 2a) + SNAPSHOTS (Exp 1, 2b, 3) ---", flush=True)
        for n_val in n_grid:
            delta_slice = nested_pool[prev_n:n_val]
            prev_n = n_val
            sse_store.add_slice(delta_slice)
            phe_store.add_slice(delta_slice)
            hyb_store.add_slice(delta_slice)

            reps = 3 if n_val <= 100 else 1

            r_sse = query_pure_sse(sse_store, "secret_project,proposal", "conjunctive", repeats=reps)
            r_phe = query_pure_he(phe_store, keypair, repeats=reps)
            r_hyb = query_hybrid(hyb_store, keypair, "secret_project,proposal", "conjunctive", repeats=reps)

            for r in (r_sse, r_phe, r_hyb):
                r["query_speedup_vs_pure_he"] = round(r_phe["t_query_s"] / r["t_query_s"], 2) if r["t_query_s"] > 0 else 0.0
                r["total_speedup_vs_pure_he"] = round(r_phe["t_total_s"] / r["t_total_s"], 2) if r["t_total_s"] > 0 else 0.0
                exp2a_rows.append(r)

            print(
                f"  [N={n_val:3d}] T_query: SSE={r_sse['t_query_s']:.4f}s | PureHE={r_phe['t_query_s']:6.3f}s ({r_phe['pairwise_circuits']:5d} pairs) "
                f"| Hybrid={r_hyb['t_query_s']:.4f}s ({r_hyb['pairwise_circuits']:3d} pairs) | QuerySpeedup={r_hyb['query_speedup_vs_pure_he']:7.2f}x "
                f"| T_total: PHE={r_phe['t_total_s']:6.2f}s, Hyb={r_hyb['t_total_s']:.2f}s (TotalSpeedup={r_hyb['total_speedup_vs_pure_he']:.2f}x)",
                flush=True,
            )

            # Exp 1 snapshot + Exp 3 (N=150)
            if n_val == 150:
                print("\n--- THÍ NGHIỆM 1: Đối sánh trên KetQua/Autospy (N=150, lặp R=5 pha truy vấn) ---", flush=True)
                e_sse_or = query_pure_sse(sse_store, or_terms, "disjunctive", repeats=5)
                e_sse_and = query_pure_sse(sse_store, "secret_project,proposal", "conjunctive", repeats=5)
                e_phe = query_pure_he(phe_store, keypair, repeats=5)
                e_hyb = query_hybrid(hyb_store, keypair, "secret_project,proposal", "conjunctive", repeats=5)
                exp1_rows = [e_sse_or, e_sse_and, e_phe, e_hyb]
                for row in exp1_rows:
                    row["query_speedup_vs_pure_he"] = round(e_phe["t_query_s"] / row["t_query_s"], 2) if row["t_query_s"] > 0 else 0.0
                    row["total_speedup_vs_pure_he"] = round(e_phe["t_total_s"] / row["t_total_s"], 2) if row["t_total_s"] > 0 else 0.0
                    print(
                        f"  {row['model']:16s} | T_query={row['t_query_s']:.4f}±{row['t_query_s_std']:.4f}s "
                        f"(Setup={row['t_setup_s']:.3f}s, Alg={row['t_analytics_s']:.4f}s, Dec={row['t_decrypt_s']:.4f}s) "
                        f"| Pairs={row['pairwise_circuits']:5d} | Dec={row['decrypted_count']:3d}/150 (ER={row['exposure_rate_pct']:.2f}%)",
                        flush=True,
                    )
                print("", flush=True)

                exp3_rows.append({
                    "corpus": "Autospy (N=150)",
                    "query_label": "Không lọc (Pure HE)",
                    "model": "Pure HE",
                    "N": 150,
                    "matched_count": 150,
                    "decrypted_count": e_phe["decrypted_count"],
                    "exposure_rate_pct": e_phe["exposure_rate_pct"],
                    "privacy_preservation_pct": e_phe["privacy_preservation_pct"],
                    "t_query_s": e_phe["t_query_s"],
                    "t_total_s": e_phe["t_total_s"],
                })
                for qlabel, qterms, qmode in queries_exp3:
                    rs = query_pure_sse(sse_store, qterms, qmode, repeats=3)
                    rh = query_hybrid(hyb_store, keypair, qterms, qmode, repeats=3)
                    for rr, mname in ((rs, "Pure SSE"), (rh, "Hybrid (SSE+HE)")):
                        exp3_rows.append({
                            "corpus": "Autospy (N=150)",
                            "query_label": qlabel,
                            "model": mname,
                            "N": 150,
                            "matched_count": rr["he_input_count"] if mname == "Hybrid (SSE+HE)" else rr["decrypted_count"],
                            "decrypted_count": rr["decrypted_count"],
                            "exposure_rate_pct": rr["exposure_rate_pct"],
                            "privacy_preservation_pct": rr["privacy_preservation_pct"],
                            "t_query_s": rr["t_query_s"],
                            "t_total_s": rr["t_total_s"],
                        })

            # Exp 2b snapshot at N=200
            if n_val == 200:
                print("\n--- THÍ NGHIỆM 2b: Độ nhạy độ chọn lọc sigma = M / N (tại N=200) ---", flush=True)
                m_grid = [10, 20, 50, 100, 150, 200]
                for m_val in m_grid:
                    sigma_pct = round(100.0 * m_val / 200, 1)
                    reps_b = 3 if m_val <= 100 else 1
                    sub_arts = phe_store.artifacts[:m_val]
                    rb = query_hybrid(
                        hyb_store,
                        keypair,
                        "secret_project,proposal",
                        "conjunctive",
                        repeats=reps_b,
                        override_artifacts=sub_arts,
                        override_vault_store=phe_store,
                    )
                    rb["sigma_pct"] = sigma_pct
                    rb["pure_he_t_query_s"] = r_phe["t_query_s"]
                    rb["pure_he_t_total_s"] = r_phe["t_total_s"]
                    rb["query_speedup_vs_pure_he"] = round(r_phe["t_query_s"] / rb["t_query_s"], 2) if rb["t_query_s"] > 0 else 0.0
                    exp2b_rows.append(rb)
                    print(
                        f"  M={m_val:3d}/200 (sigma={sigma_pct:5.1f}%) | Hybrid T_query={rb['t_query_s']:6.3f}s ({rb['pairwise_circuits']:5d} pairs) "
                        f"| PureHE T_query={r_phe['t_query_s']:6.3f}s | Speedup={rb['query_speedup_vs_pure_he']:6.2f}x",
                        flush=True,
                    )
                print("", flush=True)

            # Exp 3 snapshot at N=300
            if n_val == 300:
                exp3_rows.append({
                    "corpus": "Autospy (N=300)",
                    "query_label": "Không lọc (Pure HE)",
                    "model": "Pure HE",
                    "N": 300,
                    "matched_count": 300,
                    "decrypted_count": r_phe["decrypted_count"],
                    "exposure_rate_pct": r_phe["exposure_rate_pct"],
                    "privacy_preservation_pct": r_phe["privacy_preservation_pct"],
                    "t_query_s": r_phe["t_query_s"],
                    "t_total_s": r_phe["t_total_s"],
                })
                for qlabel, qterms, qmode in queries_exp3:
                    rs = query_pure_sse(sse_store, qterms, qmode, repeats=2)
                    rh = query_hybrid(hyb_store, keypair, qterms, qmode, repeats=2)
                    for rr, mname in ((rs, "Pure SSE"), (rh, "Hybrid (SSE+HE)")):
                        exp3_rows.append({
                            "corpus": "Autospy (N=300)",
                            "query_label": qlabel,
                            "model": mname,
                            "N": 300,
                            "matched_count": rr["he_input_count"] if mname == "Hybrid (SSE+HE)" else rr["decrypted_count"],
                            "decrypted_count": rr["decrypted_count"],
                            "exposure_rate_pct": rr["exposure_rate_pct"],
                            "privacy_preservation_pct": rr["privacy_preservation_pct"],
                            "t_query_s": rr["t_query_s"],
                            "t_total_s": rr["t_total_s"],
                        })

    print("\n--- THÍ NGHIỆM 3: Pareto Privacy vs. Runtime (N=150 & N=300) ---", flush=True)
    for row in exp3_rows:
        print(
            f"  [{row['corpus']:16s}] {row['model']:16s} | {row['query_label']:20s} "
            f"| T_query={row['t_query_s']:7.4f}s | Dec={row['decrypted_count']:3d}/{row['N']} (ER={row['exposure_rate_pct']:.2f}%)",
            flush=True,
        )

    payload = {
        "schema": "ppdf.benchmark_runtime_privacy.v3_autopsy_only",
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "environment": {
            "os": platform.platform(),
            "python": platform.python_version(),
            "cpu_count": os.cpu_count(),
            "machine": platform.machine(),
        },
        "parameters": {
            "corpus_source": "100% KetQua/Autospy (autopsy.db: PC, rm#1, RM#2)",
            "he_dimension": keypair.dimension,
            "he_coefficient_bits": keypair.coefficient_bits,
            "he_bit_width": 8,
            "q_clusters": 2,
            "sse_query_depth": depth,
            "t_keygen_s": round(t_keygen_s, 4),
            "t_io_extract_autopsy_s": round(t_io_autopsy, 4),
            "autopsy_extracted_pool": len(all_autopsy_docs),
            "core_and_docs": len(core_and_docs),
            "total_pool_docs": len(nested_pool),
        },
        "exp1_end_to_end": exp1_rows,
        "exp2a_scalability": exp2a_rows,
        "exp2b_selectivity": exp2b_rows,
        "exp3_pareto": exp3_rows,
    }

    (RESULTS_DIR / "benchmark_results.json").write_text(
        json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    _write_csv(RESULTS_DIR / "exp1_end_to_end.csv", exp1_rows)
    _write_csv(RESULTS_DIR / "exp2a_scalability.csv", exp2a_rows)
    _write_csv(RESULTS_DIR / "exp2b_selectivity.csv", exp2b_rows)
    _write_csv(RESULTS_DIR / "exp3_pareto.csv", exp3_rows)

    print(f"\n✓ Đã lưu toàn bộ kết quả benchmark Autopsy-only vào: {RESULTS_DIR}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
