import unittest
from nexus_agent_sdk.crypto import generate_agent_keypair, sign_voucher_payload, verify_voucher_signature

class TestNexusPublicCrypto(unittest.TestCase):
    def test_ed25519_sign_verify_and_tamper_rejection(self):
        kp = generate_agent_keypair()
        self.assertTrue(kp["did"].startswith("did:trustchain:"))
        payload = {
            "invoiceId": "inv402_test01",
            "payerDid": kp["did"],
            "payeeDid": "did:trustchain:mainnet:z6MkSeller000001",
            "amountMicroUsdc": 20000,
            "nonce": "nonce_unique_001",
            "resource": "/api/v1/oracle",
            "issuedAtEpoch": 1765000000,
        }
        sig = sign_voucher_payload(payload, kp["privateKeyPem"])
        self.assertTrue(verify_voucher_signature(payload, sig, kp["publicKeyPem"]))
        tampered = {**payload, "amountMicroUsdc": 100}
        self.assertFalse(verify_voucher_signature(tampered, sig, kp["publicKeyPem"]))

if __name__ == "__main__":
    unittest.main()
