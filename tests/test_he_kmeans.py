import unittest

from ppdf.he.keygen import generate_keypair
from ppdf.he.encrypt import Algorithm2
from ppdf.he.kmeans import (
    EncryptedArtifact,
    encrypted_kmeans,
    decrypt_bit,
    decrypt_unsigned,
    decrypt_vector,
    decrypt_clusters,
)


class KMeansTests(unittest.TestCase):
    def setUp(self):
        # Generate keypair with enough modulus headroom for depth-4.5 homomorphic circuits
        self.pair = generate_keypair(dimension=4, coefficient_bits=64, seed=42)
        self.cipher = Algorithm2(self.pair.public_key, dimension=4)
        self.d = self.pair.public_key.d
        self.priv = self.pair.private_key

    def test_bit_and_integer_decryption(self):
        for b in (0, 1):
            for _ in range(10):
                c = self.cipher.encrypt_bit(b)
                self.assertEqual(decrypt_bit(c, self.priv, self.d), b)

        for val in (0, 1, 5, 15, 42, 100, 255):
            cipher_bits = self.cipher.encrypt_unsigned(val, bit_width=8)
            dec_val = decrypt_unsigned(cipher_bits, self.priv, self.d, bit_width=8)
            self.assertEqual(dec_val, val)

    def test_vector_decryption_with_paper_params(self):
        # Exact paper parameter dimensions: n=8, t=128
        pair_8 = generate_keypair(dimension=8, coefficient_bits=128, seed=99)
        cipher_8 = Algorithm2(pair_8.public_key, dimension=8)
        for v_original in ([0, 0], [3, 0], [2, 5], [15, 10], [244, 211]):
            c_vec = cipher_8.encrypt_vector(v_original, bit_width=8)
            v_dec = decrypt_vector(c_vec, pair_8.private_key, pair_8.public_key.d, bit_width=8)
            self.assertEqual(v_dec, v_original)

    def test_encrypted_kmeans_clustering(self):
        data = [
            ("F1", "PC/emails.csv", [15, 0]),
            ("F2", "RM1/proposal.doc", [8, 0]),
            ("F3", "RM2/$OrphanFiles/PRICIN~1.bak", [42, 10]),
            ("F4", "RM2/$OrphanFiles/SECRET~1.bin", [38, 9]),
        ]

        for trial in range(3):
            encrypted_artifacts = [
                EncryptedArtifact(
                    artifact_id=aid,
                    file_path="",
                    ciphertext_vector=self.cipher.encrypt_vector(vec, bit_width=8),
                )
                for aid, _, vec in data
            ]

            # Algorithm 3 runs using ONLY PublicKey.d
            clusters = encrypted_kmeans(encrypted_artifacts, modulus_d=self.d, q=2, seed=trial)
            self.assertEqual(len(clusters), 2)
            # Zero plaintext cluster-membership leakage in Stage 3
            self.assertEqual(clusters[0].artifact_ids, [])
            self.assertEqual(clusters[1].artifact_ids, [])
            self.assertEqual(len(clusters[0].encrypted_pairwise_distances), 6)

            # Algorithm 4 decrypts vectors & verifies homomorphic circuits
            dec_results = decrypt_clusters(
                clusters, encrypted_artifacts, self.priv, self.d, bit_width=8
            )
            self.assertEqual(len(dec_results), 2)

            high_risk_cluster = dec_results[0]
            low_risk_cluster = dec_results[1]

            self.assertIn("HIGH SUSPICION", high_risk_cluster.risk_level)
            self.assertIn("LOW SUSPICION", low_risk_cluster.risk_level)
            self.assertEqual(set(high_risk_cluster.artifact_ids), {"F3", "F4"})
            self.assertEqual(set(low_risk_cluster.artifact_ids), {"F1", "F2"})

            expected_vectors = {aid: vec for aid, _, vec in data}
            all_records = high_risk_cluster.records + low_risk_cluster.records
            self.assertEqual(len(all_records), len(data))
            for r in all_records:
                self.assertEqual(r["V_i"], expected_vectors[r["artifact_id"]])

    def test_identical_vectors_stay_in_single_primary_cluster(self):
        # Homogenous feature vectors should not be arbitrarily split across two clusters
        data = [("A", [3, 0]), ("B", [3, 0]), ("C", [3, 0])]
        arts = [
            EncryptedArtifact(aid, "", self.cipher.encrypt_vector(vec, bit_width=8))
            for aid, vec in data
        ]
        clusters = encrypted_kmeans(arts, modulus_d=self.d, q=2)
        dec_results = decrypt_clusters(clusters, arts, self.priv, self.d, bit_width=8)
        self.assertEqual(dec_results[0].artifact_count, 3)
        self.assertEqual(dec_results[1].artifact_count, 0)
        self.assertIn("EMPTY CLUSTER", dec_results[1].risk_level)


if __name__ == "__main__":
    unittest.main()
