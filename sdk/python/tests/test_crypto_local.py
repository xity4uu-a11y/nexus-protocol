import unittest
from nexus_agent_sdk.crypto import (
    create_identity,
    decode_voucher_header,
    encode_voucher_header,
    sign_402_voucher,
    verify_402_voucher_locally,
)


class TestNexusPublicCrypto(unittest.TestCase):
    def test_ed25519_sign_verify_and_tamper_rejection(self):
        identity = create_identity()
        self.assertTrue(identity.did.startswith("did:trustchain:mainnet:z"))

        challenge = {
            "invoiceId": "inv402_test01",
            "payeeDid": "did:trustchain:mainnet:z6MkSeller000001",
            "amountMicroUsdc": 20000,
            "nonce": "nonce_unique_001",
            "resource": "/api/v1/oracle",
        }
        voucher = sign_402_voucher(identity, challenge, now_epoch_sec=1765000000)
        self.assertTrue(verify_402_voucher_locally(voucher))

        # Round-trip header serialization
        encoded = encode_voucher_header(voucher)
        decoded = decode_voucher_header(encoded)
        self.assertTrue(verify_402_voucher_locally(decoded))

        # Tampered amount must fail verification
        tampered = {**voucher, "amountMicroUsdc": 100}
        self.assertFalse(verify_402_voucher_locally(tampered))


if __name__ == "__main__":
    unittest.main()
