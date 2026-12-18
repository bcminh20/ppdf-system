#!/usr/bin/env python3
r"""PPDF Hybrid System — Unified CLI entry point.

Orchestrates the full Privacy-Preserving Digital Forensics pipeline:
  Stage 1: Key Generation (HE Algorithm 1 + separate SSE search key K_SSE & sealed AES vault key K_AES)
  Stage 2: Preservation & Case-Related Filtering (Step 2.1 OR filter -> SSE Index/Vault + HE Alg 2)
  Stage 3: Extraction & Case-Pertinent Narrowing (100% Blind SSE AND Search + HE Alg 3 Homomorphic Circuits)
  Stage 4: Controlled Decryption & Forensic Reporting (HE Alg 4 Cluster Decryption + Selective AES Decryption)

Usage examples:
  python ppdf_main.py stage1 --overwrite
  python ppdf_main.py stage2 --evidence-dir "..\KetQua" --overwrite
  python ppdf_main.py stage3 --evidence-dir "..\KetQua" --keywords "secret_project,proposal"
  python ppdf_main.py stage4 --evidence-dir "..\KetQua"
  python ppdf_main.py full   --evidence-dir "..\KetQua" --keywords "secret_project,proposal" --overwrite
  python ppdf_main.py test
"""

from __future__ import annotations

import argparse
import os
import shutil
import sys
import time
from pathlib import Path

# ---------------------------------------------------------------------------
# Ensure the project root is on sys.path so `ppdf` is importable
# ---------------------------------------------------------------------------
_PROJECT_ROOT = Path(__file__).resolve().parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))


def _write_secret_bytes(path: Path, data: bytes, *, overwrite: bool = False) -> Path:
    """Persist binary secret key atomically with 0600 permissions."""
    if path.exists() and not overwrite:
        raise FileExistsError(f"{path} already exists; pass --overwrite to replace")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return path


def _load_vault_key_bytes(env_file: Path, sse_key_path: Path) -> bytes:
    """Load K_AES from .env if available; fallback to K_SSE for standalone stage2 runs."""
    from ppdf.he.keygen import load_env_var

    if env_file.exists():
        hex_val = load_env_var("PPDF_AES_VAULT_KEY", env_file)
        if hex_val:
            return bytes.fromhex(hex_val.strip())
    if sse_key_path.exists():
        return sse_key_path.read_bytes()
    raise FileNotFoundError(
        f"Không tìm thấy khóa AES vault trong {env_file} hoặc {sse_key_path}. Hãy chạy Stage 1 (stage1/keygen) trước."
    )


# ---------------------------------------------------------------------------
# Stage 1: Key Generation
# ---------------------------------------------------------------------------

def cmd_keygen(args: argparse.Namespace) -> int:
    """Stage 1 — Generate HE key pair (Algorithm 1), K_SSE (search), and K_AES (vault)."""
    from ppdf.he.keygen import generate_keypair, save_public_key, save_private_key_to_env
    from ppdf.sse.se.peke import generate_key

    if args.seed is not None:
        print("⚠  WARNING: --seed is deterministic test/demo mode; do not use for production.")

    sse_key_path = Path(getattr(args, "sse_key", "sse_search.key"))
    if sse_key_path.exists() and not args.overwrite:
        raise FileExistsError(f"{sse_key_path} already exists; pass --overwrite")

    pair = generate_keypair(
        dimension=args.dimension,
        coefficient_bits=args.coefficient_bits,
        max_attempts=args.max_attempts,
        seed=args.seed,
    )
    k_sse = generate_key()
    k_aes = generate_key()

    pub_path = save_public_key(pair.public_key, args.public_key)
    env_path = save_private_key_to_env(
        pair.private_key,
        args.env_file,
        dimension=pair.dimension,
        coefficient_bits=pair.coefficient_bits,
        overwrite=args.overwrite,
        extra_vars={"PPDF_AES_VAULT_KEY": k_aes.hex()},
    )
    _write_secret_bytes(sse_key_path, k_sse, overwrite=args.overwrite)

    print(f"✓ Stage 1 Key Generation succeeded after {pair.attempts} attempt(s).")
    print(f"  HE Public key  (d, r)    → {pub_path}")
    print(f"  HE Private key (w_i)     → {env_path}")
    print(f"  AES Vault key  (K_AES)   → {env_path} (niêm phong chỉ mở ở Stage 4)")
    print(f"  SSE Search key (K_SSE)   → {sse_key_path} (tạo chỉ mục mù & Trapdoor)")
    return 0


# ---------------------------------------------------------------------------
# Stage 0 / Autopsy Directory Scanner
# ---------------------------------------------------------------------------

def cmd_scan_autopsy(args: argparse.Namespace) -> int:
    """Quét thư mục Autopsy (autopsy.db + ModuleOutput/Export) và lưu báo cáo chi tiết."""
    from ppdf.autopsy_scanner import scan_autopsy_directory

    autopsy_dir = Path(args.autopsy_dir).resolve()
    output_dir = Path(args.output).resolve()

    print("=" * 72)
    print("AUTOPSY SCAN — Trích xuất cơ sở dữ liệu & bằng chứng từ Autopsy")
    print("=" * 72)
    inv = scan_autopsy_directory(autopsy_dir, output_dir)
    totals = inv["totals"]
    print(f"✓ Hoàn thành quét {inv['case_count']} case Autopsy trong {inv['elapsed_seconds']}s:")
    for c in inv["cases"]:
        fs = c["file_stats"]
        print(
            f"  • {c['source']:4s} ({c['folder_name']:4s}): "
            f"tsk_files={fs['total']:,}, carved={fs['carved']:,}, derived={fs['derived']:,}, "
            f"ext_mismatch={c['ext_mismatch_count']:,}, keyword_hits={c['keyword_hit_count']:,}, "
            f"extracted_unique={c['extracted_unique_files_count']:,}"
        )
    print(f"  Tổng file trích xuất duy nhất : {totals['extracted_unique_files']:,}")
    print(f"  Kết quả lưu tại               → {output_dir}")
    print(f"    - autopsy_inventory.json")
    print(f"    - autopsy_ext_mismatch.csv")
    print(f"    - autopsy_keyword_hits.csv")
    print(f"    - autopsy_extracted_files.json")
    print(f"    - autopsy_scan_report.md")
    return 0


# ---------------------------------------------------------------------------
# Stage 2: OR Filter + SSE Indexing/Vault + HE Feature Encryption
# ---------------------------------------------------------------------------

def cmd_stage2(args: argparse.Namespace) -> int:
    """Stage 2 — Step 2.1 OR filter -> Step 2.2a SSE Vault/Index + Step 2.2b HE Alg 2."""
    from ppdf.autopsy_scanner import is_autopsy_root, scan_autopsy_directory
    from ppdf.he.encrypt import Algorithm2
    from ppdf.he.extract_encrypt import concealment, keyword_matches, run as he_run
    from ppdf.he.keygen import load_public_key
    from ppdf.sse.se.config import Config as SSEConfig
    from ppdf.sse.se.keywords import load_keyword_lists
    from ppdf.sse.se.peke import load_or_create_key
    from ppdf.sse.se.pipeline import run_all as sse_run_all
    from ppdf.sse.se.store import load_json, save_json

    evidence_dir = Path(args.evidence_dir).resolve()
    public_key_path = Path(args.public_key).resolve()
    env_file = Path(getattr(args, "env_file", ".env")).resolve()
    sse_key_path = Path(getattr(args, "sse_key", "sse_search.key")).resolve()
    he_output = Path(args.he_output).resolve()
    sse_work_dir = Path(args.sse_work_dir).resolve()
    overwrite = bool(getattr(args, "overwrite", False))

    if overwrite and sse_work_dir.exists():
        shutil.rmtree(sse_work_dir)
    if overwrite and he_output.exists():
        shutil.rmtree(he_output)

    autopsy_arg = getattr(args, "autopsy_dir", None)
    autopsy_target: Path | None = Path(autopsy_arg).resolve() if autopsy_arg else (
        evidence_dir if is_autopsy_root(evidence_dir) else None
    )
    if autopsy_target is not None:
        scan_out = he_output / "autopsy_scan"
        print("=" * 72)
        print("AUTOPSY PRE-SCAN — Đọc dữ liệu từ thư mục Autopsy")
        print("=" * 72)
        inv = scan_autopsy_directory(autopsy_target, scan_out)
        print(f"✓ Đã quét {inv['case_count']} case Autopsy → lưu kết quả tại {scan_out}\n")

    # Ensure K_SSE exists (or load pre-generated K_SSE) and load K_AES
    if not sse_key_path.exists():
        load_or_create_key(sse_key_path)
    vault_key_bytes = _load_vault_key_bytes(env_file, sse_key_path)

    print("=" * 72)
    print("STAGE 2a — Lọc sơ bộ OR (Bước 2.1) & Mã hóa/Lập chỉ mục SSE (Bước 2.2a)")
    print("  Loại bỏ file không khớp OR ngay lập tức; chỉ mã hóa tập Cr_kw vào vault.bin")
    print("=" * 72)
    t0 = time.perf_counter()

    sse_cfg = SSEConfig(
        evidence_dir=evidence_dir,
        work_dir=sse_work_dir,
        sources=tuple(args.sources),
        keyword_files=tuple(Path(p) for p in args.xml) if args.xml else (),
        mode="disjunctive",
        master_key=sse_key_path,
        vault_key_bytes=vault_key_bytes,
        content_mode=args.content_mode,
        content_policy=args.content_policy,
        limit_docs=args.limit,
        skip_slack=not args.include_slack,
        max_pc_user_files=getattr(args, "max_pc_files", 500),
        use_default_excludes=not args.no_default_excludes,
        filter_or_before_index=True,
        auto_release=False,
        persist_extracted_text=False,
        report_label=args.report_label or "bao_cao_tim_kiem_mu",
    )
    sse_result = sse_run_all(sse_cfg)
    sse_elapsed = round(time.perf_counter() - t0, 2)
    print(f"\n✓ SSE pipeline hoàn thành trong {sse_elapsed}s (0 file được giải mã sớm)")

    print()
    print("=" * 72)
    print("STAGE 2b — Homomorphic Encryption (Bước 2.2b / HE Algorithm 2)")
    print("  Chấm điểm đặc trưng V_i = [Số_từ_khóa, Điểm_ẩn_giấu] & Mã hóa bằng Pub_key")
    print("=" * 72)
    t1 = time.perf_counter()

    has_manifest = (evidence_dir / "MANIFEST_SHA256.json").is_file()
    pub_key = load_public_key(public_key_path)
    cipher = Algorithm2(pub_key, args.dimension)

    he_by_source_path: dict[tuple[str, str], dict] = {}
    he_by_source_sha: dict[tuple[str, str], dict] = {}
    he_cipher_by_id: dict[str, list[list[str]]] = {}
    he_encrypted_count = 0

    if has_manifest:
        he_result = he_run(
            evidence_dir,
            public_key_path,
            he_output,
            dimension=args.dimension,
            bit_width=args.bit_width,
            overwrite=overwrite,
        )
        he_encrypted_count = he_result["encrypted_artifacts"]
        features_audit = load_json(he_output / "audit" / "features.json")
        cipher_records = load_json(he_output / "share" / "Cr_kwt_prime.json")["records"]
        he_cipher_by_id = {r["artifact_id"]: r["Cr_kwt_prime"] for r in cipher_records}

        for meta in features_audit:
            src = meta.get("source", "")
            for lp in meta.get("local_paths", []):
                he_by_source_path[(src, lp)] = meta
            if meta.get("source_path"):
                stripped = meta["source_path"].removeprefix("export:")
                he_by_source_path.setdefault((src, stripped), meta)
            if meta.get("sha256"):
                he_by_source_sha.setdefault((src, meta["sha256"].lower()), meta)
    else:
        # Autopsy / custom evidence corpus without MANIFEST_SHA256.json
        (he_output / "share").mkdir(parents=True, exist_ok=True)
        (he_output / "audit").mkdir(parents=True, exist_ok=True)
        save_json(he_output / "share" / "public_key.json", pub_key.as_dict())

    # Prepare per-source keyword dictionaries for Autopsy/custom feature scoring when manifest is absent
    doc_objs_by_id = {d.doc_id: d for d in sse_result.get("docs", [])}
    kw_dict_by_src: dict[str, list[tuple[str, bool]]] = {}
    all_kw_terms: list[tuple[str, bool]] = []
    if not has_manifest:
        loaded_kls = load_keyword_lists(sse_cfg.resolved_keyword_files(), sse_cfg.case_sensitive)
        ingest_kls = [kl for kl in loaded_kls if kl.use_for_ingest] or loaded_kls
        seen_all: set[str] = set()
        seen_src: dict[str, set[str]] = {}
        for kl in ingest_kls:
            scopes = kl.scope or tuple(args.sources)
            for kw in kl.keywords:
                t = kw.text.casefold()
                if t not in seen_all:
                    seen_all.add(t)
                    all_kw_terms.append((t, kw.whole))
                for s in scopes:
                    s_map = seen_src.setdefault(s, set())
                    if t not in s_map:
                        s_map.add(t)
                        kw_dict_by_src.setdefault(s, []).append((t, kw.whole))

    # Build blind handle -> HE ciphertext mapping strictly within the same source device
    manifest_docs = load_json(sse_work_dir / "client" / "corpus_manifest.json")["documents"]
    handle_map = load_json(sse_work_dir / "client" / "handle_map.json")
    doc_by_id = {d["doc_id"]: d for d in manifest_docs}

    blind_bridge_records: list[dict] = []
    for handle_hex, doc_id in handle_map.items():
        doc = doc_by_id.get(doc_id)
        if not doc:
            continue
        cpath = doc["canonical_path"]
        src = Path(cpath).parts[0] if Path(cpath).parts else ""
        sha = (doc.get("sha256") or "").lower()

        matched_meta = he_by_source_path.get((src, cpath))
        if matched_meta is None:
            for alias in doc.get("aliases", []):
                matched_meta = he_by_source_path.get((src, alias))
                if matched_meta is not None:
                    break
        if matched_meta is None and sha:
            matched_meta = he_by_source_sha.get((src, sha))

        if matched_meta and matched_meta["artifact_id"] in he_cipher_by_id:
            cr_vec = he_cipher_by_id[matched_meta["artifact_id"]]
        else:
            # Autopsy / custom corpus feature scoring from autopsy_db + TuKhoa XML
            doc_obj = doc_objs_by_id.get(doc_id)
            mismatch = bool(doc_obj.extension_mismatch) if doc_obj is not None else bool(doc.get("extension_mismatch", False))
            score, _ = concealment(cpath, mismatch=mismatch)
            if doc_obj is not None:
                terms = kw_dict_by_src.get(src) or all_kw_terms
                kw_hits = keyword_matches(doc_obj.text + "\n" + cpath, terms)
                kw_count = max(1, len(kw_hits))
            else:
                kw_count = 1
            cr_vec = cipher.encrypt_vector([kw_count, score], bit_width=args.bit_width)

        blind_bridge_records.append({
            "handle": handle_hex,
            "Cr_kwt_prime": cr_vec,
        })

    if not has_manifest:
        he_encrypted_count = len(blind_bridge_records)

    bridge_path = he_output / "share" / "Cr_kwt_by_handle.json"
    save_json(
        bridge_path,
        {
            "schema": "ppdf.hybrid.handle_ciphertexts.v1",
            "dimension": args.dimension,
            "bit_width": args.bit_width,
            "records": blind_bridge_records,
        },
    )

    he_elapsed = round(time.perf_counter() - t1, 2)
    print(f"\n✓ HE pipeline hoàn thành trong {he_elapsed}s")

    print()
    print("=" * 72)
    print("STAGE 2 — TỔNG KẾT BẢO TỒN & MÃ HÓA KÉP")
    print("=" * 72)
    params = sse_result["params"]
    discarded = params.get("discarded_non_matching_docs", 0)
    total_scanned = params.get("total_scanned_docs", sse_result["report"]["totals"]["blind_docs"])
    print(f"  Bước 2.1 (OR Filter):  Quét {total_scanned} tài liệu → Giữ {len(handle_map)} Cr_kw, loại ngay {discarded} file riêng tư.")
    print(f"  Bước 2.2a (SSE Vault): {len(handle_map)} tài liệu Cr_kw đã niêm phong AES-256 & băm HMAC.")
    print(f"  Bước 2.2b (HE Alg 2):  {he_encrypted_count} đối tượng được chấm điểm & mã hóa vector đặc trưng.")
    print(f"  SSE Output → {sse_work_dir}")
    print(f"  HE  Output → {he_output} (cầu nối mù: {bridge_path.name})")
    print(f"  Thời gian xử lý: {sse_elapsed + he_elapsed:.2f}s")
    return 0


# ---------------------------------------------------------------------------
# Stage 3: Conjunctive AND Search (Blind) + HE Algorithm 3 Homomorphic Circuits
# ---------------------------------------------------------------------------

def cmd_stage3(args: argparse.Namespace) -> int:
    """Stage 3 — 100% Blind AND Search via SSE + Homomorphic Circuits via HE Algorithm 3."""
    from ppdf.he.keygen import load_public_key
    from ppdf.he.kmeans import EncryptedArtifact, encrypted_kmeans
    from ppdf.sse.se.config import Config as SSEConfig
    from ppdf.sse.se.pipeline import (
        WorkDirs,
        leakage_profile,
        load_docs_from_manifest,
        load_lists,
        stage_search,
        stage_token,
        stage_verify,
        write_markdown_report,
    )
    from ppdf.sse.se.store import load_json, save_json

    evidence_dir = Path(args.evidence_dir).resolve()
    sse_work_dir = Path(args.sse_work_dir).resolve()
    he_output = Path(args.he_output).resolve()
    sse_key_path = Path(getattr(args, "sse_key", "sse_search.key")).resolve()
    public_key_path = Path(args.public_key).resolve()
    stage3_dir = sse_work_dir / "stage3"
    stage3_dir.mkdir(parents=True, exist_ok=True)

    search_mode = getattr(args, "mode", "conjunctive")
    sse_cfg = SSEConfig(
        evidence_dir=evidence_dir,
        work_dir=sse_work_dir,
        sources=tuple(args.sources),
        keyword_files=tuple(Path(p) for p in args.xml) if args.xml else (),
        mode=search_mode,
        master_key=sse_key_path if sse_key_path.exists() else None,
        content_mode=args.content_mode,
        content_policy=args.content_policy,
        skip_slack=not args.include_slack,
        use_default_excludes=not args.no_default_excludes,
        auto_release=False,
        report_label="bao_cao_stage3_and",
    )

    work = WorkDirs.open(sse_cfg)

    custom_keywords = getattr(args, "keywords", None)
    if custom_keywords:
        from ppdf.sse.se.keywords import make_custom_keyword_list
        lists = [make_custom_keyword_list(custom_keywords, case_sensitive=sse_cfg.case_sensitive)]
        print(f"  • Áp dụng danh sách từ khóa chỉ định ({search_mode.upper()}): {[k.text for k in lists[0].keywords]}")
    else:
        lists = load_lists(sse_cfg)
        list_name = getattr(args, "list_name", None)
        if list_name:
            from ppdf.sse.se.tokens import slugify
            lists = [kl for kl in lists
                     if kl.name == list_name or slugify(kl.name) == slugify(list_name)]
            if not lists:
                print(f"ERROR: Danh sách từ khóa '{list_name}' không tồn tại.", file=sys.stderr)
                return 1
        else:
            lists = [kl for kl in lists if kl.use_for_ingest] or lists

    print("=" * 72)
    print(f"STAGE 3.1 — Lọc tinh mù bằng SSE (Search Mode: {search_mode.upper()})")
    print("  Tuyệt đối KHÔNG đọc audit/features.json, KHÔNG giải mã AES, chỉ thao tác trên handle mù")
    print("=" * 72)

    pertinent_handles: list[str] = []
    seen_handles: set[str] = set()
    for kw_list in lists:
        token_path, _ = stage_token(sse_cfg, work, kw_list)
        result = stage_search(work, token_path)
        for hit in result["hits"]:
            h = hit["handle"]
            if h not in seen_handles:
                seen_handles.add(h)
                pertinent_handles.append(h)

    if getattr(args, "verify", False):
        docs = load_docs_from_manifest(work)
        report = stage_verify(sse_cfg, work, docs, lists)
        leak = leakage_profile(sse_cfg, work, lists)
        params = load_json(work.server / "index.json")["params"]
        write_markdown_report(sse_cfg, work, params, report, leak)

    print(f"\n✓ SSE Search hoàn thành: Tìm thấy {len(pertinent_handles)} handle mù thỏa mãn (Crv'_kw).")

    # -----------------------------------------------------------------------
    # Stage 3.2: HE Algorithm 3 — Homomorphic Circuit Evaluation in Z_d
    # -----------------------------------------------------------------------
    print()
    print("=" * 72)
    print("STAGE 3.2 — Tính toán đồng hình & Phân cụm trên bản mã HE (Algorithm 3)")
    print("  Chỉ lấy bản mã HE của các handle khớp AND; đánh giá mạch số học trên Z_d (dùng Pub_key.d)")
    print("=" * 72)

    bridge_path = he_output / "share" / "Cr_kwt_by_handle.json"
    share_pubkey = he_output / "share" / "public_key.json"
    eff_pubkey_path = share_pubkey if share_pubkey.exists() else public_key_path

    if not bridge_path.exists():
        print(f"⚠  Chưa có dữ liệu bản mã HE ({bridge_path}). Vui lòng chạy Stage 2 trước.", file=sys.stderr)
        return 1

    bridge_records = load_json(bridge_path)["records"]
    cipher_by_handle = {r["handle"]: r["Cr_kwt_prime"] for r in bridge_records}
    pub_key = load_public_key(eff_pubkey_path)

    pertinent_artifacts: list[EncryptedArtifact] = [
        EncryptedArtifact(
            artifact_id=h,
            file_path="",  # Strictly blind in Stage 3
            ciphertext_vector=cipher_by_handle[h],
        )
        for h in pertinent_handles
        if h in cipher_by_handle
    ]

    if not pertinent_artifacts:
        print("\n[!] Không tìm thấy handle nào thỏa mãn đồng thời tất cả các từ khóa đã chọn.")
        all_kws = [k.text for kl in lists for k in kl.keywords]
        print(f"    (Danh sách từ khóa vừa tra cứu: {all_kws})")
        print("    Gợi ý: Sử dụng tham số --keywords \"tu_khoa_1,tu_khoa_2\" để chọn tập từ khóa phù hợp hơn.")
        cluster_payload = {
            "algorithm": "Algorithm 3 - Homomorphic Circuits & Encrypted K-Means over Z_d",
            "clusters_count": 0,
            "pertinent_artifacts_count": 0,
            "candidate_handles": [],
            "encrypted_pairwise_distances": [],
            "clusters": [],
        }
        cluster_path = stage3_dir / "encrypted_clusters.json"
        save_json(cluster_path, cluster_payload)
        return 0

    q = min(getattr(args, "q_clusters", 2), max(1, len(pertinent_artifacts)))
    t_he = time.perf_counter()
    encrypted_clusters = encrypted_kmeans(pertinent_artifacts, modulus_d=pub_key.d, q=q, seed=42)
    he_elapsed = round(time.perf_counter() - t_he, 3)

    cluster_payload = {
        "algorithm": "Algorithm 3 - Homomorphic Circuits & Encrypted K-Means over Z_d",
        "clusters_count": len(encrypted_clusters),
        "pertinent_artifacts_count": len(pertinent_artifacts),
        "candidate_handles": encrypted_clusters[0].candidate_ids if encrypted_clusters else [],
        "encrypted_pairwise_distances": encrypted_clusters[0].encrypted_pairwise_distances if encrypted_clusters else [],
        "clusters": [
            {
                "cluster_id": c.cluster_id,
                "name": c.name,
                "artifact_ids": [],  # Zero plaintext cluster membership prior to Stage 4
            }
            for c in encrypted_clusters
        ],
    }
    cluster_path = stage3_dir / "encrypted_clusters.json"
    save_json(cluster_path, cluster_payload)

    print(
        f"✓ Algorithm 3 hoàn thành trong {he_elapsed}s: "
        f"Đã đánh giá {len(cluster_payload['encrypted_pairwise_distances'])} cặp bản mã đồng hình cho {len(pertinent_artifacts)} handle."
    )
    print(f"  Quyền phân cụm & nhãn nguy cơ tiếp tục được niêm phong cho tới khi mở bằng Pri_key ở Stage 4.")
    print(f"  Encrypted Clusters → {cluster_path}")
    return 0


# ---------------------------------------------------------------------------
# Stage 4: Controlled Decryption & Forensic Reporting
# ---------------------------------------------------------------------------

def cmd_stage4(args: argparse.Namespace) -> int:
    """Stage 4 — HE Algorithm 4 Cluster Decryption + Selective AES Decryption."""
    from ppdf.he.keygen import load_private_key_from_env, load_public_key
    from ppdf.he.kmeans import (
        EncryptedArtifact,
        EncryptedCluster,
        decrypt_clusters,
    )
    from ppdf.sse.se.config import Config as SSEConfig
    from ppdf.sse.se.pipeline import WorkDirs, stage_selective_release
    from ppdf.sse.se.store import load_json

    evidence_dir = Path(args.evidence_dir).resolve()
    sse_work_dir = Path(args.sse_work_dir).resolve()
    he_output = Path(args.he_output).resolve()
    public_key_path = Path(args.public_key).resolve()
    env_file = Path(args.env_file).resolve()
    sse_key_path = Path(getattr(args, "sse_key", "sse_search.key")).resolve()
    stage4_dir = sse_work_dir / "stage4"
    stage4_dir.mkdir(parents=True, exist_ok=True)

    print("=" * 72)
    print("STAGE 4.1 — Giải mã phân cụm bằng Private Key (HE Algorithm 4)")
    print("  Điều tra viên có thẩm quyền mở khóa Pri_key = w_i để giải mã đặc trưng & phân cụm")
    print("=" * 72)

    if not env_file.exists():
        print(f"ERROR: Không tìm thấy khóa bí mật {env_file}.", file=sys.stderr)
        return 1

    private_key = load_private_key_from_env(env_file)
    public_key = load_public_key(public_key_path)
    vault_key_bytes = _load_vault_key_bytes(env_file, sse_key_path)

    stage3_cluster_path = sse_work_dir / "stage3" / "encrypted_clusters.json"
    if not stage3_cluster_path.exists():
        print(f"ERROR: Chưa có kết quả phân cụm Stage 3 ({stage3_cluster_path}).", file=sys.stderr)
        return 1

    stage3_data = load_json(stage3_cluster_path)
    if not stage3_data.get("clusters") or stage3_data.get("clusters_count", 0) == 0:
        print("\n[!] Không có cụm tài liệu chứng cứ khả nghi nào từ Stage 3.")
        print("    Toàn bộ dữ liệu được bảo vệ an toàn trong vault.bin (100% Data Minimization).")
        report_lines = [
            "# BÁO CÁO KẾT THÚC ĐIỀU TRA PHÁP CHỨNG SỐ (PPDF HYBRID)",
            "",
            f"**Thời gian báo cáo**: {time.strftime('%Y-%m-%d %H:%M:%S UTC')}  ",
            "**Mô hình**: Hybrid SSE (mKEES Exact Search) + HE (Lattice Algorithm 1-4)  ",
            f"**Kho dữ liệu chứng cứ**: `{evidence_dir.name}`  ",
            "",
            "---",
            "",
            "## 1. Kết quả kiểm tra điều tra",
            "- Không có tài liệu nào thỏa mãn đồng thời tất cả các từ khóa AND của vụ án.",
            "- Không có file nào được cấp quyền giải mã xuất trình.",
            "",
            "## 2. Bảo vệ quyền riêng tư (Data Minimization)",
            "- 100% dữ liệu tiếp tục được niêm phong an toàn trong `vault.bin` (AES-256).",
        ]
        report_path = stage4_dir / "bao_cao_phap_chung_ppdf.md"
        report_path.write_text("\n".join(report_lines), encoding="utf-8")
        print(f"  Báo cáo Pháp chứng → {report_path}")
        return 0

    bridge_records = load_json(he_output / "share" / "Cr_kwt_by_handle.json")["records"]
    cipher_map = {r["handle"]: r["Cr_kwt_prime"] for r in bridge_records}

    candidate_handles = stage3_data.get("candidate_handles", [])
    if not candidate_handles:
        candidate_handles = [aid for c in stage3_data["clusters"] for aid in c.get("artifact_ids", [])]

    artifacts = [
        EncryptedArtifact(
            artifact_id=h,
            file_path="",
            ciphertext_vector=cipher_map[h],
        )
        for h in candidate_handles
        if h in cipher_map
    ]

    clusters = [
        EncryptedCluster(
            cluster_id=c_info["cluster_id"],
            name=c_info["name"],
            artifact_ids=c_info.get("artifact_ids", []),
            centroid_cipher=[],
            candidate_ids=candidate_handles if idx == 0 else [],
            encrypted_pairwise_distances=stage3_data.get("encrypted_pairwise_distances", []) if idx == 0 else [],
        )
        for idx, c_info in enumerate(stage3_data["clusters"])
    ]

    # Run Algorithm 4 Decryption & cross-verify homomorphic circuits
    decrypted_results = decrypt_clusters(
        clusters, artifacts, private_key, public_key.d, bit_width=getattr(args, "bit_width", 8)
    )

    # -----------------------------------------------------------------------
    # Stage 4.2: Selective AES Decryption (Cluster 1 ONLY via K_AES)
    # -----------------------------------------------------------------------
    print()
    print("=" * 72)
    print("STAGE 4.2 — Giải mã có chọn lọc nội dung file chứng cứ (Selective AES)")
    print("  Chỉ giải mã file thuộc Cụm C'_1 (Nguy hiểm nhất). Cụm C'_2 và file khác giữ nguyên niêm phong.")
    print("=" * 72)

    sse_cfg = SSEConfig(
        evidence_dir=evidence_dir,
        work_dir=sse_work_dir,
        master_key=sse_key_path if sse_key_path.exists() else None,
        vault_key_bytes=vault_key_bytes,
    )
    work = WorkDirs.open(sse_cfg)

    high_risk_cluster = decrypted_results[0] if decrypted_results else None
    high_risk_handles = {r["artifact_id"] for r in high_risk_cluster.records} if high_risk_cluster else set()

    released_rows = stage_selective_release(
        sse_cfg,
        work,
        label="bang_chung_chon_loc_stage4",
        selected_handles=high_risk_handles,
    )
    released_by_handle = {r["blind_handle"]: r for r in released_rows}

    print("\n✓ Giải mã Algorithm 4 & Chọn lọc Stage 4 thành công:")
    for idx, res in enumerate(decrypted_results):
        print(f"  • [{res.risk_level}] ({res.artifact_count} file)")
        print(f"    Điểm trung bình: Từ khóa = {res.average_features[0]}, Điểm ẩn giấu = {res.average_features[1]}")
        for r in res.records:
            h = r["artifact_id"]
            if idx == 0 and h in released_by_handle:
                r["file_path"] = released_by_handle[h]["file_path"]
                label_str = r["file_path"]
            else:
                r["file_path"] = f"SEALED_IN_VAULT (handle:{h[:12]}...)"
                label_str = r["file_path"]
            print(f"      - {label_str} | V_i = {r['V_i']}")

    # -----------------------------------------------------------------------
    # Generate Final Forensic Presentation Report
    # -----------------------------------------------------------------------
    report_lines = [
        "# BÁO CÁO KẾT THÚC ĐIỀU TRA PHÁP CHỨNG SỐ (PPDF HYBRID)",
        "",
        f"**Thời gian báo cáo**: {time.strftime('%Y-%m-%d %H:%M:%S UTC')}  ",
        "**Mô hình**: Hybrid SSE (mKEES Exact Search) + HE (Lattice Algorithm 1-4)  ",
        f"**Kho dữ liệu chứng cứ**: `{evidence_dir.name}`  ",
        "",
        "---",
        "",
        "## 1. Giả thuyết điều tra & Ranh giới riêng tư",
        "- **H1 (Ủng hộ rò rỉ)**: Đối tượng đã truy cập, gom tài liệu mật và đổi đuôi/xóa file nhằm che giấu.",
        "- **Chính sách Data Minimization**: Chỉ giải mã các file thỏa mãn đồng thời từ khóa vụ án và thuộc Cụm nguy cơ cao nhất sau khi mở khóa HE.",
        "",
        "## 2. Kết quả Phân cụm trên bản mã HE (Algorithm 3 & 4)",
    ]

    for c in decrypted_results:
        report_lines.append(f"### {c.name}")
        report_lines.append(f"- **Mức độ đánh giá**: `{c.risk_level}`")
        report_lines.append(f"- **Số lượng file**: {c.artifact_count}")
        report_lines.append(f"- **Chỉ số trung bình**: {c.average_features[0]} từ khóa, {c.average_features[1]} điểm che giấu")
        report_lines.append("| Handle mù | Trạng thái / Đường dẫn chứng cứ | Vector V_i [Từ khóa, Điểm ẩn] |")
        report_lines.append("|---|---|---|")
        for r in c.records:
            report_lines.append(f"| `{r['artifact_id'][:12]}` | `{r['file_path']}` | `{r['V_i']}` |")
        report_lines.append("")

    report_lines.extend([
        "## 3. Danh sách File chứng cứ được giải mã chọn lọc (Selective Decryption)",
        "Chỉ các file thuộc Cụm C'_1 được mở khóa từ `vault.bin` bằng `K_AES` để xuất trình trước hội đồng điều tra:",
        "",
        "| Đường dẫn | SHA-256 | Kích thước | Trạng thái giải mã | File xuất trình |",
        "|---|---|---|---|---|",
    ])
    for r in released_rows:
        report_lines.append(
            f"| `{r['file_path']}` | `{r['sha256'][:16]}...` | {r['size']:,} B | `{r['status']}` | `{r['released_file']}` |"
        )

    report_lines.extend([
        "",
        "## 4. Bảo vệ quyền riêng tư cho các dữ liệu còn lại",
        "- Toàn bộ các file thuộc **Cụm 2 (Tài liệu không che giấu / Thứ cấp)** và các file khớp OR không thuộc Cụm 1 **vẫn được giữ nguyên dạng mã hóa AES-256** trong `vault.bin`.",
        "- Các file không khớp bộ lọc OR (Bước 2.1) đã bị loại bỏ hoàn toàn trước khi lập chỉ mục, bảo vệ quyền riêng tư tuyệt đối.",
        "",
    ])

    report_path = stage4_dir / "bao_cao_phap_chung_ppdf.md"
    report_path.write_text("\n".join(report_lines), encoding="utf-8")

    print(f"\n✓ Hoàn thành Stage 4!")
    print(f"  File chứng cứ được giải mã chọn lọc → {work.results / 'selective_evidence'}")
    print(f"  Báo cáo pháp chứng hoàn chỉnh       → {report_path}")
    return 0


# ---------------------------------------------------------------------------
# Full Pipeline Execution (Stages 1 -> 4)
# ---------------------------------------------------------------------------

def cmd_full(args: argparse.Namespace) -> int:
    """Run the complete 4-stage PPDF pipeline end-to-end."""
    print("╔" + "═" * 70 + "╗")
    print("║  PPDF HYBRID SYSTEM — Toàn bộ quy trình 4 giai đoạn                ║")
    print("║  Homomorphic Encryption (HE) + Searchable Symmetric Encryption    ║")
    print("╚" + "═" * 70 + "╝")
    print()

    overall_start = time.perf_counter()

    print("━" * 72)
    print("▶ STAGE 1 — Chuẩn bị & Sinh khóa (HE Algorithm 1 + K_SSE + K_AES)")
    print("━" * 72)
    ret = cmd_keygen(args)
    if ret != 0:
        return ret
    print()

    print("━" * 72)
    print("▶ STAGE 2 — Bảo tồn & Lọc liên quan (Bước 2.1 OR + SSE + HE Alg 2)")
    print("━" * 72)
    ret = cmd_stage2(args)
    if ret != 0:
        return ret
    print()

    print("━" * 72)
    print("▶ STAGE 3 — Thu hẹp & Tính toán đồng hình mù (SSE AND + HE Alg 3)")
    print("━" * 72)
    ret = cmd_stage3(args)
    if ret != 0:
        return ret
    print()

    print("━" * 72)
    print("▶ STAGE 4 — Trình bày & Giải mã có chọn lọc (HE Alg 4 + Selective AES)")
    print("━" * 72)
    ret = cmd_stage4(args)
    if ret != 0:
        return ret
    print()

    total = round(time.perf_counter() - overall_start, 2)
    print("╔" + "═" * 70 + "╗")
    print(f"║  ✓ Hoàn thành toàn bộ quy trình PPDF trong {total}s" + " " * max(1, 28 - len(str(total))) + "║")
    print("╚" + "═" * 70 + "╝")
    return 0


# ---------------------------------------------------------------------------
# Test Runner
# ---------------------------------------------------------------------------

def cmd_test(args: argparse.Namespace) -> int:
    """Run all unit and integration tests."""
    import unittest
    loader = unittest.TestLoader()
    suite = loader.discover(str(_PROJECT_ROOT / "tests"), pattern="test_*.py")
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    return 0 if result.wasSuccessful() else 1


# ---------------------------------------------------------------------------
# Argument Parser Construction
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ppdf_main",
        description="PPDF Hybrid System — Privacy-Preserving Digital Forensics (HE + SSE)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command", help="Lệnh thực thi giai đoạn PPDF")

    # --- keygen / stage1 ---
    for cmd_name in ("keygen", "stage1"):
        p_keygen = sub.add_parser(cmd_name, help="Giai đoạn 1: Sinh khóa HE (Alg 1) + K_SSE + K_AES")
        p_keygen.add_argument("--dimension", type=int, default=8)
        p_keygen.add_argument("--coefficient-bits", type=int, default=128)
        p_keygen.add_argument("--max-attempts", type=int, default=100)
        p_keygen.add_argument("--seed", type=int, default=None)
        p_keygen.add_argument("--public-key", default="public_key.json")
        p_keygen.add_argument("--env-file", default=".env")
        p_keygen.add_argument("--sse-key", default="sse_search.key")
        p_keygen.add_argument("--overwrite", action="store_true")

    # --- stage2 ---
    p_stage2 = sub.add_parser("stage2", help="Giai đoạn 2: Lọc OR (2.1) + Lập chỉ mục SSE (2.2a) + Mã hóa HE (2.2b)")
    _add_evidence_args(p_stage2)
    _add_he_args(p_stage2)
    _add_sse_args(p_stage2)
    p_stage2.add_argument("--autopsy-dir", type=str, default=None, help="Thư mục Autopsy nguồn để quét và lưu báo cáo DB")
    p_stage2.add_argument("--env-file", default=".env")
    p_stage2.add_argument("--sse-key", default="sse_search.key")
    p_stage2.add_argument("--he-output", type=str, default="outputs/he_stage2")
    p_stage2.add_argument("--overwrite", action="store_true")

    # --- scan-autopsy ---
    p_scan = sub.add_parser("scan-autopsy", help="Quét thư mục Autopsy (autopsy.db + ModuleOutput/Export) và lưu kết quả")
    p_scan.add_argument("--autopsy-dir", type=str, required=True, help="Đường dẫn thư mục Autopsy (chứa PC/rm#1/RM#2)")
    p_scan.add_argument("--output", type=str, default="outputs/autopsy_scan", help="Thư mục lưu kết quả quét Autopsy")

    # --- stage3 ---
    p_stage3 = sub.add_parser("stage3", help="Giai đoạn 3: Lọc AND mù (SSE 3.1) + Mạch đồng hình K-Means (HE Alg 3)")
    _add_evidence_args(p_stage3)
    _add_he_args(p_stage3)
    _add_sse_args(p_stage3)
    p_stage3.add_argument("--sse-key", default="sse_search.key")
    p_stage3.add_argument("--he-output", type=str, default="outputs/he_stage2")
    p_stage3.add_argument("--mode", default="conjunctive", choices=["disjunctive", "conjunctive"])
    p_stage3.add_argument("--list", dest="list_name", help="Tên danh sách từ khóa chỉ định")
    p_stage3.add_argument("-k", "--keywords", help="Danh sách từ khóa chỉ định cho tìm kiếm AND (ví dụ: 'secret_project,proposal')")
    p_stage3.add_argument("--q-clusters", type=int, default=2, help="Số cụm K-Means (mặc định 2)")
    p_stage3.add_argument("--verify", action="store_true", help="Chạy đối chứng ground-truth học thuật (đọc corpus_manifest)")

    # --- stage4 ---
    p_stage4 = sub.add_parser("stage4", help="Giai đoạn 4: Giải mã Algorithm 4 + Giải mã chọn lọc AES Cụm 1")
    _add_evidence_args(p_stage4)
    _add_he_args(p_stage4)
    _add_sse_args(p_stage4)
    p_stage4.add_argument("--he-output", type=str, default="outputs/he_stage2")
    p_stage4.add_argument("--env-file", default=".env")
    p_stage4.add_argument("--sse-key", default="sse_search.key")

    # --- full ---
    p_full = sub.add_parser("full", help="Chạy toàn bộ 4 giai đoạn từ đầu đến cuối")
    _add_evidence_args(p_full)
    _add_he_args(p_full)
    _add_sse_args(p_full)
    p_full.add_argument("--autopsy-dir", type=str, default=None, help="Thư mục Autopsy nguồn để quét và lưu báo cáo DB")
    p_full.add_argument("--coefficient-bits", type=int, default=128)
    p_full.add_argument("--max-attempts", type=int, default=100)
    p_full.add_argument("--seed", type=int, default=None)
    p_full.add_argument("--env-file", default=".env")
    p_full.add_argument("--sse-key", default="sse_search.key")
    p_full.add_argument("--overwrite", action="store_true")
    p_full.add_argument("--he-output", type=str, default="outputs/he_stage2")
    p_full.add_argument("--mode", default="conjunctive", choices=["disjunctive", "conjunctive"])
    p_full.add_argument("-k", "--keywords", help="Danh sách từ khóa chỉ định cho tìm kiếm AND ở Stage 3")
    p_full.add_argument("--q-clusters", type=int, default=2)
    p_full.add_argument("--verify", action="store_true")

    # --- test ---
    sub.add_parser("test", help="Chạy bộ kiểm thử tự động")

    return parser


def _add_evidence_args(p: argparse.ArgumentParser) -> None:
    default_autopsy = str(_PROJECT_ROOT.parent / "KetQua" / "Autospy")
    p.add_argument(
        "--evidence-dir",
        type=str,
        default=default_autopsy,
        help="Thư mục dữ liệu Autopsy nguồn (mặc định: ../KetQua/Autospy)",
    )
    p.add_argument("--sources", nargs="+", default=["PC", "RM1", "RM2"], help="Các nguồn dữ liệu")
    p.add_argument(
        "--max-pc-files",
        type=int,
        default=500,
        help="Số file /Users/* tối đa quét thêm trên PC từ autopsy.db (0 = toàn bộ)",
    )


def _add_he_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--public-key", default="public_key.json", help="Đường dẫn file public key JSON")
    p.add_argument("--dimension", type=int, default=8, help="Chiều lattice n")
    p.add_argument("--bit-width", type=int, default=8, help="Độ rộng bit đặc trưng")


def _add_sse_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--sse-work-dir", type=str, default="outputs/sse_work", help="Thư mục làm việc của SSE")
    p.add_argument("--xml", action="append", type=str, default=None, help="File XML từ khóa")
    p.add_argument("--content-mode", default="full", choices=["full", "index-only"])
    p.add_argument("--content-policy", default="documents", choices=["documents", "all", "names"])
    p.add_argument("--limit", type=int, default=None, help="Giới hạn số file để chạy thử nhanh")
    p.add_argument("--include-slack", action="store_true")
    p.add_argument("--no-default-excludes", action="store_true")
    p.add_argument("--report-label", default=None)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.command:
        parser.print_help()
        return 0

    handlers = {
        "keygen": cmd_keygen,
        "stage1": cmd_keygen,
        "scan-autopsy": cmd_scan_autopsy,
        "stage2": cmd_stage2,
        "stage3": cmd_stage3,
        "stage4": cmd_stage4,
        "full": cmd_full,
        "test": cmd_test,
    }

    try:
        return handlers[args.command](args)
    except (ValueError, KeyError, FileExistsError, FileNotFoundError, OSError) as exc:
        print(f"\n✗ Lỗi thực thi: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
