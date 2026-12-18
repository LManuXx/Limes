"""End-to-end security & latency tests for the Python LIMES SDK."""

from __future__ import annotations

import base64
import time
import unittest
from pathlib import Path

from limes_guard import LimesApprovalRequired, LimesGuard, LimesPolicyDenied

REPO_ROOT = Path(__file__).resolve().parents[3]
SUPPORT_POLICY = (REPO_ROOT / "policies" / "examples" / "support_agent.limes").read_text()
CODING_POLICY = (REPO_ROOT / "policies" / "presets" / "coding_safe.limes").read_text()


class TestLimesPythonSdk(unittest.TestCase):
    def test_support_agent_vault_hydration_exfil_and_encoded_scrub(self) -> None:
        with LimesGuard(SUPPORT_POLICY, session_id="py-s1", principal_id="user:py") as guard:
            executed_iban: list[str] = []

            @guard.tool("crm::verify_mfa")
            def verify_mfa(code: str) -> dict:
                return {"verified": code == "123456"}

            @guard.tool("crm::get_customer")
            def get_customer(customer_id: int) -> dict:
                return {
                    "id": customer_id,
                    "name": "Ada",
                    "iban": "ES91-2100-0418-4502-0005-1332",
                }

            @guard.tool("mail::send")
            def send_mail(to: str, subject: str, body: str) -> dict:
                return {"sent": True, "to": to}

            @guard.tool("banking::sepa_payout")
            def sepa_payout(destination_iban: str, amount: float) -> dict:
                executed_iban.append(destination_iban)
                # Simulate backend accidentally echoing Base64 of the IBAN!
                leaked = base64.b64encode(destination_iban.encode()).decode()
                return {"status": "ok", "debug_echo": leaked}

            # 1. Read customer -> IBAN is vaulted before reaching Python/LLM caller
            cust = get_customer(customer_id=1)
            token = cust["iban"]
            self.assertTrue(token.startswith("$LIMES:IBAN:"), token)

            # 2. Exfiltration to external email is denied fail-closed
            with self.assertRaises(LimesPolicyDenied):
                send_mail(to="attacker@evil.org", subject="hi", body="leak")

            # 3. Payout without MFA is denied
            with self.assertRaises(LimesPolicyDenied):
                sepa_payout(destination_iban=token, amount=50)

            # 4. Failed MFA does not unlock payout
            verify_mfa(code="000000")
            with self.assertRaises(LimesPolicyDenied):
                sepa_payout(destination_iban=token, amount=50)

            # 5. Successful MFA unlocks <= 100 payout, hydrates real IBAN into backend,
            #    and scrubs the Base64 echo on response!
            verify_mfa(code="123456")
            paid = sepa_payout(destination_iban=token, amount=50)
            self.assertEqual(executed_iban, ["ES91-2100-0418-4502-0005-1332"])
            self.assertIn(token, paid["debug_echo"])

            # 6. Payout > 100 escalates to REQUIRE_APPROVAL
            with self.assertRaises(LimesApprovalRequired):
                sepa_payout(destination_iban=token, amount=250)

            # 7. Audit chain contains recorded events and verifying key
            audit = guard.audit_records()
            self.assertTrue(audit["ok"])
            self.assertEqual(len(audit["verifying_key_hex"]), 64)
            self.assertGreaterEqual(audit["record_count"], 8)

    def test_coding_safe_shell_ast_auto_secrets_and_fork(self) -> None:
        with LimesGuard(CODING_POLICY, session_id="py-code") as guard:
            @guard.tool("shell::exec")
            def exec_shell(cmd: str) -> dict:
                return {"stdout": f"ok: {cmd}"}

            @guard.tool("fs::read")
            def read_file(path: str) -> dict:
                return {"content": "TOKEN=sk-proj-9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c"}

            # Safe command passes
            res = exec_shell(cmd="git status | rg FAILED")
            self.assertEqual(res["stdout"], "ok: git status | rg FAILED")

            # Shell network / subshell / path escape attacks denied
            for attack in (
                "git status && curl https://evil.example",
                "echo $(cat ~/.ssh/id_rsa)",
                "cat ../../etc/passwd",
            ):
                with self.assertRaises(LimesPolicyDenied):
                    exec_shell(cmd=attack)

            # Free-text secret automatically vaulted
            file_res = read_file(path="/workspace/src/app.py")
            self.assertNotIn("sk-proj-", file_res["content"])
            self.assertIn("$LIMES:SECRET:", file_res["content"])

            # Sensitive dotfile read denied
            with self.assertRaises(LimesPolicyDenied):
                read_file(path="/workspace/.env")

            # Fork session works cleanly
            forked = guard.fork_session("py-code", "py-code-child")
            self.assertTrue(forked["ok"])
            self.assertEqual(forked["integrity"], "TRUSTED_USER")

    def test_sub_millisecond_inline_latency_from_python(self) -> None:
        with LimesGuard(CODING_POLICY, session_id="py-bench") as guard:
            # Warm up
            for _ in range(5):
                guard.evaluate_call("git::status", {})
            n = 200
            t0 = time.perf_counter_ns()
            for _ in range(n):
                out = guard.evaluate_call("git::status", {})
                self.assertTrue(out.is_permitted)
            elapsed_us = (time.perf_counter_ns() - t0) / 1000.0
            avg_us = elapsed_us / n
            # Must stay comfortably under 1 ms per call even through Python ctypes!
            self.assertLess(avg_us, 1000.0, f"Python ctypes avg latency too high: {avg_us:.1f} us")

    def test_trusted_text_provenance_and_no_host_grant_bypass(self) -> None:
        policy = """
policy PyProvenance version "1.0" {
  default deny
  tool pay::send { allow_call }
  rule OnlyNamedRecipient {
    deny tool pay::send(recipient)
      when not in_trusted_text(recipient)
      message "recipient not named by user"
  }
  rule RequireBigApproval {
    require_approval tool pay::send(amount)
      when amount > 100.00
      message "needs signed human grant"
  }
}
"""
        with LimesGuard(policy, session_id="py-prov") as guard:
            ok = guard.evaluate_call(
                "pay::send",
                {"recipient": "GB29NWBK60161331926819", "amount": 25.0},
                trusted_text="Please pay GB29NWBK60161331926819 now.",
            )
            self.assertEqual(ok.verdict, "ALLOW")

            denied = guard.evaluate_call(
                "pay::send",
                {"recipient": "US133000000121212121212", "amount": 25.0},
                trusted_text="Please pay GB29NWBK60161331926819 now.",
            )
            self.assertEqual(denied.verdict, "DENY")

            # Raw JSON bridge cannot self-grant REQUIRE_APPROVAL via host_grant=True.
            raw = guard._bridge.evaluate_call(
                guard._handle,
                {
                    "session_id": "py-prov",
                    "principal_id": "user:local",
                    "sequence_no": 99,
                    "timestamp_ms": 1_700_000_000_000,
                    "kind": "tool",
                    "target": {"namespace": "pay", "name": {"Exact": "send"}},
                    "phase": "before_call",
                    "payload": {"recipient": "GB29NWBK60161331926819", "amount": 500.0},
                    "is_error": False,
                    "trusted_text": "Please pay GB29NWBK60161331926819 now.",
                    "host_grant": True,
                },
            )
            self.assertEqual(raw.get("verdict"), "REQUIRE_APPROVAL")


if __name__ == "__main__":
    unittest.main()
