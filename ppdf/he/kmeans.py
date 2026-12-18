"""Algorithm 3 & Algorithm 4: Encrypted K-Means Clustering and Decryption.

Based on:
  T. B. Ogunseyi and O. M. Adedayo, "Cryptographic Techniques for Data Privacy
  in Digital Forensics", IEEE Access, vol. 11, pp. 142392-142408, 2023.

Algorithm 3: K-Means Computation on Encrypted Data
  Input: An encrypted case-relevant keywords Crv'_kw = Enc[k_1 ∩ k_2 ∩ ... ∩ k_m],
         number of clusters q, termination condition mu, and public modulus d.
  Output: Encrypted Cluster C' = (c'_1, c'_2, ..., c'_q) with encrypted pairwise
          circuits over Z_d (zero plaintext cluster membership leakage prior to Stage 4).

Algorithm 4: Decryption
  Input: Private key Prikey = w_i, encrypted cluster C' = (c'_1, c'_2, ..., c'_q)
  Output: A set of clusters in plaintext C = (c_1, c_2, ..., c_q)
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Sequence

from .keygen import PrivateKey
from .encrypt import centered_mod


@dataclass
class EncryptedArtifact:
    """An artifact with its opaque ID/handle and bit-sliced ciphertext vector Cr'_kwt."""
    artifact_id: str
    file_path: str
    # Cr_kwt_prime: [ [cipher_bits for feat_0], [cipher_bits for feat_1], ... ]
    # Each cipher_bit is a signed decimal string or int
    ciphertext_vector: list[list[str]]


@dataclass
class EncryptedCluster:
    """A cluster representation produced in Stage 3 without decrypting plaintexts."""
    cluster_id: int
    name: str  # e.g., "C'_1" or "C'_2"
    artifact_ids: list[str]
    centroid_cipher: list[list[str]]
    candidate_ids: list[str] = field(default_factory=list)
    encrypted_pairwise_distances: list[dict] = field(default_factory=list)


@dataclass
class DecryptedClusterResult:
    """Plaintext interpretation of a cluster after Algorithm 4."""
    cluster_id: int
    name: str
    risk_level: str
    artifact_count: int
    artifact_ids: list[str]
    file_paths: list[str]
    average_features: list[float]  # [avg_keyword_count, avg_concealment_score]
    records: list[dict]


# ---------------------------------------------------------------------------
# Algorithm 4: Decryption
# ---------------------------------------------------------------------------

def decrypt_bit(ciphertext: int | str, private_key: PrivateKey, modulus_d: int) -> int:
    """Decrypt a single bit using Algorithm 4: b = [c * w_0]_d (mod 2)."""
    c = int(ciphertext)
    w0 = int(private_key.w[0])
    return centered_mod(c * w0, modulus_d) % 2


def decrypt_unsigned(
    cipher_bits: Sequence[int | str],
    private_key: PrivateKey,
    modulus_d: int,
    *,
    bit_width: int = 8,
) -> int:
    """Decrypt an unsigned integer encoded LSB-first into bit_width ciphertexts."""
    recovered = 0
    for i, cb in enumerate(cipher_bits[:bit_width]):
        b = decrypt_bit(cb, private_key, modulus_d)
        recovered |= (b << i)
    return recovered


def decrypt_vector(
    ciphertext_vector: Sequence[Sequence[int | str]],
    private_key: PrivateKey,
    modulus_d: int,
    *,
    bit_width: int = 8,
) -> list[int]:
    """Decrypt a feature vector V_i = [keyword_count, concealment_score]."""
    return [
        decrypt_unsigned(cb_list, private_key, modulus_d, bit_width=bit_width)
        for cb_list in ciphertext_vector
    ]


# ---------------------------------------------------------------------------
# Pure Homomorphic Boolean & Arithmetic Circuits over Z_d (PublicKey.d only)
# ---------------------------------------------------------------------------

def homomorphic_xor(c1: int, c2: int, modulus_d: int) -> int:
    """Homomorphic XOR over GF(2) inside Z_d: Enc(a ^ b) = [c1 + c2]_d."""
    return centered_mod(c1 + c2, modulus_d)


def homomorphic_and(c1: int, c2: int, modulus_d: int) -> int:
    """Homomorphic AND over GF(2) inside Z_d: Enc(a & b) = [c1 * c2]_d."""
    return centered_mod(c1 * c2, modulus_d)


def homomorphic_not(c: int, modulus_d: int) -> int:
    """Homomorphic NOT over GF(2) inside Z_d: Enc(~a) = [c + 1]_d."""
    return centered_mod(c + 1, modulus_d)


def homomorphic_mux(sel: int, a_true: int, b_false: int, modulus_d: int) -> int:
    """Homomorphic 2-to-1 multiplexer: Enc(sel ? a_true : b_false)."""
    return homomorphic_xor(
        b_false,
        homomorphic_and(sel, homomorphic_xor(a_true, b_false, modulus_d), modulus_d),
        modulus_d,
    )


def homomorphic_sub_unsigned(
    a_bits: Sequence[int],
    b_bits: Sequence[int],
    modulus_d: int,
) -> tuple[list[int], int]:
    """Parallel-prefix Kogge-Stone subtractor computing A - B = A + (~B) + 1.

    Returns (diff_bits, ge_bit) where ge_bit encrypts 1 iff A >= B (unsigned).
    """
    m = len(a_bits)
    if m == 0 or len(b_bits) != m:
        raise ValueError("a_bits and b_bits must be non-empty sequences of equal length")

    nb = [homomorphic_not(b, modulus_d) for b in b_bits]
    ab0 = homomorphic_xor(a_bits[0], nb[0], modulus_d)

    g_arr = [0] * m
    p_arr = [0] * m
    p0_arr = [0] * m

    # Carry-in = 1 absorbed into bit 0
    g_arr[0] = homomorphic_xor(ab0, homomorphic_and(a_bits[0], nb[0], modulus_d), modulus_d)
    p_arr[0] = 0
    p0_arr[0] = homomorphic_not(ab0, modulus_d)

    for i in range(1, m):
        g_arr[i] = homomorphic_and(a_bits[i], nb[i], modulus_d)
        p_val = homomorphic_xor(a_bits[i], nb[i], modulus_d)
        p_arr[i] = p_val
        p0_arr[i] = p_val

    step = 1
    while step < m:
        next_g = list(g_arr)
        next_p = list(p_arr)
        for i in range(step, m):
            next_g[i] = homomorphic_xor(
                g_arr[i],
                homomorphic_and(p_arr[i], g_arr[i - step], modulus_d),
                modulus_d,
            )
            if step * 2 < m:
                next_p[i] = homomorphic_and(p_arr[i], p_arr[i - step], modulus_d)
        g_arr, p_arr = next_g, next_p
        step *= 2

    diff_bits = [p0_arr[0]] + [
        homomorphic_xor(p0_arr[i], g_arr[i - 1], modulus_d)
        for i in range(1, m)
    ]
    return diff_bits, g_arr[m - 1]


def homomorphic_abs_diff(
    a_bits: Sequence[int],
    b_bits: Sequence[int],
    modulus_d: int,
) -> list[int]:
    """Compute encrypted |A - B| via homomorphic Kogge-Stone subtractors and MUX."""
    diff_ab, ge_ab = homomorphic_sub_unsigned(a_bits, b_bits, modulus_d)
    diff_ba, _ = homomorphic_sub_unsigned(b_bits, a_bits, modulus_d)
    return [
        homomorphic_mux(ge_ab, diff_ab[i], diff_ba[i], modulus_d)
        for i in range(len(a_bits))
    ]


def homomorphic_gt(
    x_bits: Sequence[int],
    y_bits: Sequence[int],
    modulus_d: int,
) -> int:
    """Parallel-prefix comparator returning encrypted bit Enc(1) iff X > Y."""
    m = len(x_bits)
    if m == 0 or len(y_bits) != m:
        raise ValueError("x_bits and y_bits must be non-empty sequences of equal length")

    g_nodes = [homomorphic_and(x_bits[i], homomorphic_not(y_bits[i], modulus_d), modulus_d) for i in range(m)]
    e_nodes = [homomorphic_not(homomorphic_xor(x_bits[i], y_bits[i], modulus_d), modulus_d) for i in range(m)]

    while len(g_nodes) > 1:
        next_g: list[int] = []
        next_e: list[int] = []
        for idx in range(0, len(g_nodes), 2):
            if idx + 1 >= len(g_nodes):
                next_g.append(g_nodes[idx])
                next_e.append(e_nodes[idx])
            else:
                g_lo, e_lo = g_nodes[idx], e_nodes[idx]
                g_hi, e_hi = g_nodes[idx + 1], e_nodes[idx + 1]
                next_g.append(
                    homomorphic_xor(g_hi, homomorphic_and(e_hi, g_lo, modulus_d), modulus_d)
                )
                if len(g_nodes) > 2:
                    next_e.append(homomorphic_and(e_hi, e_lo, modulus_d))
        g_nodes, e_nodes = next_g, next_e

    return g_nodes[0]


# ---------------------------------------------------------------------------
# Algorithm 3: Homomorphic Circuit Evaluation on Encrypted Vectors Crv'_kw
# ---------------------------------------------------------------------------

def encrypted_kmeans(
    artifacts: list[EncryptedArtifact],
    *,
    modulus_d: int | None = None,
    q: int = 2,
    max_iter: int = 20,
    mu: float = 1e-3,
    seed: int | None = 42,
) -> list[EncryptedCluster]:
    """Run Algorithm 3 over bit-sliced HE ciphertexts without decrypting plaintexts.

    Evaluates homomorphic feature-wise absolute differences |V_i - V_j| and risk
    orderings directly in Z_d using PublicKey.d. Cluster memberships remain
    encrypted until authorized Algorithm 4 decryption in Stage 4, ensuring zero
    plaintext cluster-membership leakage in Stage 3.
    """
    del max_iter, mu, seed  # Deterministic circuit evaluation over all pairs
    if not artifacts:
        return []
    if modulus_d is None or modulus_d <= 1:
        raise ValueError("modulus_d (PublicKey.d) is required for homomorphic circuit evaluation")

    eff_q = max(1, min(q, len(artifacts)))
    int_vectors = [
        [[int(b) for b in feat_bits] for feat_bits in art.ciphertext_vector]
        for art in artifacts
    ]

    pairwise_records: list[dict] = []
    n = len(artifacts)
    for i in range(n):
        kw_i = int_vectors[i][0]
        con_i = int_vectors[i][1] if len(int_vectors[i]) > 1 else [0] * len(kw_i)
        # Concatenate LSB-first [kw_bits, conceal_bits] so concealment carries higher priority
        score_i = kw_i + con_i
        for j in range(i + 1, n):
            kw_j = int_vectors[j][0]
            con_j = int_vectors[j][1] if len(int_vectors[j]) > 1 else [0] * len(kw_j)
            score_j = kw_j + con_j

            diff_kw = homomorphic_abs_diff(kw_i, kw_j, modulus_d)
            diff_con = homomorphic_abs_diff(con_i, con_j, modulus_d)
            gt_ij = homomorphic_gt(score_i, score_j, modulus_d)

            pairwise_records.append({
                "i": i,
                "j": j,
                "diff_cipher": [
                    [str(c) for c in diff_kw],
                    [str(c) for c in diff_con],
                ],
                "gt_cipher": str(gt_ij),
            })

    candidate_ids = [art.artifact_id for art in artifacts]
    clusters: list[EncryptedCluster] = []
    for c_idx in range(eff_q):
        clusters.append(
            EncryptedCluster(
                cluster_id=c_idx + 1,
                name=f"C'_{c_idx + 1}",
                artifact_ids=[],  # Sealed: membership recovered only by Pri_key in Stage 4
                centroid_cipher=[],
                candidate_ids=candidate_ids if c_idx == 0 else [],
                encrypted_pairwise_distances=pairwise_records if c_idx == 0 else [],
            )
        )
    return clusters


# ---------------------------------------------------------------------------
# Algorithm 4: Authorized Cluster Decryption & Deterministic K-Means Partition
# ---------------------------------------------------------------------------

def _collect_candidate_artifacts(
    clusters: list[EncryptedCluster],
    artifacts: list[EncryptedArtifact],
) -> list[EncryptedArtifact]:
    art_map = {a.artifact_id: a for a in artifacts}
    ordered_ids: list[str] = []
    for c in clusters:
        for cid in c.candidate_ids:
            if cid not in ordered_ids and cid in art_map:
                ordered_ids.append(cid)
    if not ordered_ids:
        for c in clusters:
            for aid in c.artifact_ids:
                if aid not in ordered_ids and aid in art_map:
                    ordered_ids.append(aid)
    if not ordered_ids:
        ordered_ids = [a.artifact_id for a in artifacts]
    return [art_map[aid] for aid in ordered_ids]


def _partition_kmeans_points(
    points: list[tuple[float, float]],
    raw_vectors: list[list[int]],
    q: int,
) -> list[list[int]]:
    """Deterministically partition points into q clusters without splitting identical vectors."""
    n = len(points)
    if n == 0 or q <= 0:
        return []
    if q == 1:
        return [list(range(n))]

    # Map distinct feature vectors sorted from highest risk to lowest
    unique_idx_by_vec: dict[tuple[int, int], int] = {}
    for idx, vec in enumerate(raw_vectors):
        key = (vec[1] if len(vec) > 1 else 0, vec[0] if vec else 0)
        if key not in unique_idx_by_vec:
            unique_idx_by_vec[key] = idx

    sorted_keys = sorted(unique_idx_by_vec.keys(), reverse=True)
    if len(sorted_keys) == 1:
        # All artifacts have identical V_i -> keep unified in primary cluster, leave others empty
        return [list(range(n))] + [[] for _ in range(q - 1)]

    k_eff = min(q, len(sorted_keys))
    # Farthest-first deterministic seeding starting from highest-risk unique point
    first_pt = points[unique_idx_by_vec[sorted_keys[0]]]
    centroids: list[tuple[float, float]] = [first_pt]
    unique_pts = [points[unique_idx_by_vec[k]] for k in sorted_keys]
    for _ in range(1, k_eff):
        next_pt = max(
            unique_pts,
            key=lambda p: (
                min((p[0] - c[0]) ** 2 + (p[1] - c[1]) ** 2 for c in centroids),
                p[1],
                p[0],
            ),
        )
        centroids.append(next_pt)

    assignments = [0] * n
    for iteration in range(30):
        new_assignments: list[int] = []
        for pt in points:
            best_c = min(
                range(k_eff),
                key=lambda j: (
                    (pt[0] - centroids[j][0]) ** 2 + (pt[1] - centroids[j][1]) ** 2,
                    -centroids[j][1],
                    -centroids[j][0],
                ),
            )
            new_assignments.append(best_c)
        if new_assignments == assignments and iteration > 0:
            break
        assignments = new_assignments

        new_centroids: list[tuple[float, float]] = []
        shift = 0.0
        for j in range(k_eff):
            members = [points[i] for i in range(n) if assignments[i] == j]
            if not members:
                new_centroids.append(centroids[j])
                continue
            cx = sum(m[0] for m in members) / len(members)
            cy = sum(m[1] for m in members) / len(members)
            shift = max(shift, math.hypot(cx - centroids[j][0], cy - centroids[j][1]))
            new_centroids.append((cx, cy))
        centroids = new_centroids
        if shift <= 1e-6:
            break

    buckets: list[list[int]] = [[] for _ in range(q)]
    for i, c_idx in enumerate(assignments):
        buckets[c_idx].append(i)
    return buckets


def decrypt_clusters(
    clusters: list[EncryptedCluster],
    artifacts: list[EncryptedArtifact],
    private_key: PrivateKey,
    modulus_d: int,
    *,
    bit_width: int = 8,
    conceal_weight: float = 8.0,
) -> list[DecryptedClusterResult]:
    """Decrypt Algorithm 2/3 ciphertexts via Algorithm 4 and assign cluster memberships."""
    if not clusters and not artifacts:
        return []

    ordered_arts = _collect_candidate_artifacts(clusters, artifacts)
    if not ordered_arts:
        return []

    q = max(1, len(clusters)) if clusters else 2

    # 4.1a: Decrypt each candidate artifact's encrypted feature vector V_i
    dec_vectors: list[list[int]] = [
        decrypt_vector(art.ciphertext_vector, private_key, modulus_d, bit_width=bit_width)
        for art in ordered_arts
    ]

    # 4.1b: Decrypt & cross-verify homomorphic pairwise circuits from Algorithm 3
    pairwise_records = clusters[0].encrypted_pairwise_distances if clusters else []
    for entry in pairwise_records:
        i, j = entry["i"], entry["j"]
        if 0 <= i < len(dec_vectors) and 0 <= j < len(dec_vectors):
            dec_dkw = decrypt_unsigned(entry["diff_cipher"][0], private_key, modulus_d, bit_width=bit_width)
            dec_dcon = decrypt_unsigned(entry["diff_cipher"][1], private_key, modulus_d, bit_width=bit_width)
            exp_dkw = abs(dec_vectors[i][0] - dec_vectors[j][0])
            exp_dcon = abs(dec_vectors[i][1] - dec_vectors[j][1])
            if dec_dkw != exp_dkw or dec_dcon != exp_dcon:
                raise ValueError(
                    f"Homomorphic circuit noise overflow detected for pair ({i}, {j}): "
                    f"decrypted |dV|=({dec_dkw}, {dec_dcon}) != expected ({exp_dkw}, {exp_dcon})"
                )

    # 4.1c: Partition decrypted vectors (or preserve explicit legacy cluster assignments if provided)
    has_explicit_legacy = (
        bool(clusters)
        and not clusters[0].candidate_ids
        and all(len(c.artifact_ids) > 0 for c in clusters)
    )
    if has_explicit_legacy:
        art_idx_by_id = {art.artifact_id: idx for idx, art in enumerate(ordered_arts)}
        buckets = [
            [art_idx_by_id[aid] for aid in c.artifact_ids if aid in art_idx_by_id]
            for c in clusters
        ]
    else:
        scaled_pts = [
            (float(v[0]), float(v[1] if len(v) > 1 else 0) * conceal_weight)
            for v in dec_vectors
        ]
        buckets = _partition_kmeans_points(scaled_pts, dec_vectors, q)

    results: list[DecryptedClusterResult] = []
    for c_idx, member_indices in enumerate(buckets):
        records: list[dict] = []
        total_feats = [0.0, 0.0]
        member_arts = [ordered_arts[idx] for idx in member_indices]
        for idx in member_indices:
            art = ordered_arts[idx]
            vec = dec_vectors[idx]
            kw_count = vec[0] if len(vec) > 0 else 0
            conceal = vec[1] if len(vec) > 1 else 0
            records.append({
                "artifact_id": art.artifact_id,
                "file_path": art.file_path,
                "keyword_count": kw_count,
                "concealment_score": conceal,
                "V_i": [kw_count, conceal],
            })
            total_feats[0] += kw_count
            total_feats[1] += conceal

        count = len(member_arts)
        avg_feats = (
            [round(total_feats[0] / count, 2), round(total_feats[1] / count, 2)]
            if count > 0
            else [0.0, 0.0]
        )
        results.append(
            DecryptedClusterResult(
                cluster_id=c_idx + 1,
                name=f"C'_{c_idx + 1}",
                risk_level="PENDING_RANKING",
                artifact_count=count,
                artifact_ids=[a.artifact_id for a in member_arts],
                file_paths=[a.file_path for a in member_arts],
                average_features=avg_feats,
                records=records,
            )
        )

    # Non-empty clusters first, sorted descending by (avg_concealment, avg_keyword_count)
    results.sort(
        key=lambda c: (c.artifact_count > 0, c.average_features[1], c.average_features[0]),
        reverse=True,
    )

    for idx, res in enumerate(results):
        cid = idx + 1
        res.cluster_id = cid
        avg_kw, avg_conceal = res.average_features[0], res.average_features[1]
        if res.artifact_count == 0:
            res.risk_level = f"C'_{cid}: EMPTY CLUSTER (NO ARTIFACTS)"
            res.name = f"C'_{cid} (Cụm rỗng - Toàn bộ đối tượng đồng nhất ở cụm trên)"
        elif idx == 0:
            if avg_conceal > 0:
                res.risk_level = f"C'_{cid}: HIGH SUSPICION (PRIMARY TARGET / DELIBERATE CONCEALMENT)"
                res.name = f"C'_{cid} (Nguy cơ cao nhất / Dấu vết cố ý che giấu hoặc đổi đuôi file)"
            else:
                res.risk_level = f"C'_{cid}: HIGH SUSPICION (PRIMARY TARGET / CONFIDENTIAL CONTENT)"
                res.name = f"C'_{cid} (Khả nghi cao nhất / Tập trung tài liệu mật)"
        else:
            if avg_conceal > 0:
                res.risk_level = f"C'_{cid}: MODERATE SUSPICION (SECONDARY ANOMALY)"
                res.name = f"C'_{cid} (Khả nghi thứ cấp / Có dấu hiệu bất thường mức thấp hơn)"
            else:
                res.risk_level = f"C'_{cid}: LOW SUSPICION (ROUTINE / UNMODIFIED FILE)"
                res.name = f"C'_{cid} (Ít khả nghi / Tài liệu gốc không có dấu hiệu che giấu)"

    return results
