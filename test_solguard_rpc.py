"""Offline schema tests for Solana RPC metadata and missing field handling."""
import base64
import io
import json
import unittest
from unittest.mock import patch

import rpc_inspector as rpc


MINT = rpc.PRESETS[-1]["address"]
PROGRAM = rpc.PRESETS[3]["address"]
DATA = "4Ec7ZxZS6Sbdg5UGSLHbAnM7GQHp2eFd4KYWRexAipQT"
# Finalized mainnet read of Jupiter v6 ProgramData at slot 487489123.
HEADER = "AwAAAPUp3RwAAAAAAbEe+teWj6Z0MSjxc2hlsqQaHI6/h5QpWLZN6DqDii95"
UPGRADE = "CvQZZ23qYDWF2RUpxYJ8y9K4skmuvYEEjH7fK58jtipQ"


def program_data(payload=HEADER):
    return {"owner": rpc.LOADER_V3, "executable": False, "data": [payload, "base64"]}


def account(kind, info, owner=rpc.LOADER_V3):
    return {"owner": owner, "executable": kind == "program",
            "data": {"parsed": {"type": kind, "info": info}}}


def response(slot, value):
    return {"context": {"slot": slot}, "value": value}


class TestRPC(unittest.TestCase):
    def mint(self, info, owner=rpc.TOKEN_2022):
        return rpc.evaluate_account_security(MINT, account("mint", info, owner), 100, "mainnet", 1)

    def test_input_validation_before_network(self):
        with patch.object(rpc, "_rpc_post") as post:
            for bad in ["", 0, "1" * 33, "z" * 44, "0" * 43, "1" * 31, "i" * 45]:
                self.assertFalse(rpc.inspect_solana_address(bad)["ok"])
            for net in ["testnet", [], "https://example.com"]:
                self.assertFalse(rpc.inspect_solana_address(MINT, net)["ok"])
            post.assert_not_called()
        self.assertTrue(rpc._valid_address("1" * 32))
        self.assertTrue(all(rpc._valid_address(p["address"]) for p in rpc.PRESETS))

    def test_supply_never_rounded_through_float(self):
        self.assertEqual(rpc._supply("18446744073709551615", 9), "18,446,744,073.709551615")
        self.assertEqual(rpc._supply("1", 6), "0.000001")
        self.assertEqual(rpc._supply("1234", 0), "1,234")
        self.assertIsNone(rpc._supply("12", -1))
        self.assertIsNone(rpc._supply(None, 3))
        self.assertIsNone(rpc._supply("18446744073709551616", 9))

    def test_balance_preserves_lamports_and_missing_is_not_zero(self):
        for value, formatted in [(0, "0.000000000"), (9007199254740993, "9,007,199.254740993"),
                                 (None, None), (True, None), (-1, None), ("123", None)]:
            data = rpc.evaluate_account_security(MINT, {"lamports": value}, 100, "mainnet", 1)
            self.assertEqual(data["sol_formatted"], formatted)
            self.assertEqual(data["lamports_raw"], str(value) if formatted else None)
            if formatted is None:
                self.assertIsNone(data["sol_balance"])

    def test_missing_authority_differs_from_explicit_null(self):
        data = self.mint({"freezeAuthority": None}, rpc.TOKEN)
        self.assertEqual([r["state"] for r in data["authorities"]], ["Unavailable", "Unset"])
        self.assertNotIn("mint_authority", data)
        self.assertIsNone(data["grade"])

    def test_owner_controls_mint_type(self):
        self.assertEqual(self.mint({}, rpc.TOKEN)["kind"], "SPL Token Mint")
        self.assertEqual(self.mint({})["kind"], "Token-2022 Mint")
        self.assertEqual(self.mint({}, rpc.LOADER_V3)["kind"], "Account")

    def test_hook_settings_and_program_are_separate(self):
        data = self.mint({"extensions": [
            {"extension": "permanentDelegate", "state": {"delegate": MINT}},
            {"extension": "transferHook", "state": {"authority": MINT, "programId": None}},
            {"extension": "transferFeeConfig", "state": {"withdrawWithheldAuthority": DATA}},
            {"extension": "tokenMetadata", "state": {"updateAuthority": PROGRAM}},
        ]})
        fields = {r["field"]: r for r in data["authorities"]}
        self.assertEqual(fields["delegate"]["address"], MINT)
        self.assertEqual(fields["authority"]["address"], MINT)
        self.assertEqual(fields["programId"]["state"], "Unset")
        self.assertEqual(fields["transferFeeConfigAuthority"]["state"], "Unavailable")
        self.assertEqual(fields["withdrawWithheldAuthority"]["address"], DATA)
        self.assertEqual(fields["updateAuthority"]["address"], PROGRAM)
        self.assertIsNone(data["grade"])

    def test_unsupported_extensions(self):
        self.assertFalse(self.mint({})["extensions_available"])
        data = self.mint({"extensions": [{"extension": "newExtension"}, {"extension": "unparseableExtension"}]})
        self.assertIn("newExtension", data["extensions"])
        self.assertFalse(data["extensions_available"])

    def test_partial_metadata_never_implies_unset(self):
        data = self.mint({"extensions": [
            {"extension": "metadataPointer"},
            {"extension": "tokenMetadata", "state": {"updateAuthority": None}},
            {"extension": "transferHook", "state": {"programId": "bad", "authority": MINT}},
        ]})
        self.assertFalse(data["extensions_available"])
        self.assertEqual([r["state"] for r in data["authorities"][2:]],
                         ["Unavailable", "Unset", "Set", "Unavailable"])

    def program(self, second):
        first = response(123, account("program", {"programData": DATA}))
        with patch.object(rpc, "_rpc_post", side_effect=[first, second]) as post:
            result = rpc.inspect_solana_address(PROGRAM)
        self.assertEqual(post.call_args.args[2], [DATA, {"encoding": "base64",
            "dataSlice": {"offset": 0, "length": 45}, "commitment": "finalized", "minContextSlot": 123}])
        return result

    def test_program_authority(self):
        header = bytearray(base64.b64decode(HEADER))
        for flag, key, expected in [(0, None, "Unset"), (1, UPGRADE, "Set")]:
            header[12] = flag
            result = self.program(response(487489123, program_data(base64.b64encode(header).decode())))
            self.assertEqual(result["upgrade_authority_state"], expected)
            self.assertEqual(result["upgrade_authority"], key)
            self.assertEqual(result["program_data_slot"], 487489123)
            self.assertEqual(result["program_data_header_bytes"], 45)
            self.assertEqual(result["deployment_slot"], 484256245)

    def test_programdata_slot_lag_is_retried_once_with_same_minimum(self):
        def reply(**data):
            return io.BytesIO(json.dumps({"jsonrpc": "2.0", "id": 1, **data}).encode())

        first = response(487499862, account("program", {"programData": DATA}))
        lag = {"code": -32016, "message": "Minimum context slot has not been reached",
               "data": {"contextSlot": 487499855}}
        for final, expected in [
            (reply(result=response(487499863, program_data())), "Set"),
            (reply(error=lag), "Unavailable"),
            (reply(result=response(487499861, program_data())), "Unavailable"),
        ]:
            with self.subTest(expected=expected), patch.object(rpc.time, "sleep") as sleep, \
                    patch.object(rpc.urllib.request, "urlopen", side_effect=[
                        reply(result=first), reply(error=lag), final]) as send:
                result = rpc.inspect_solana_address(PROGRAM)
                sleep.assert_called_once_with(0.5)
                self.assertEqual(send.call_count, 3)
                request, retry = [json.loads(call.args[0].data) for call in send.call_args_list[1:]]
                self.assertEqual(retry, request)
                self.assertEqual(retry["params"][1]["minContextSlot"], first["context"]["slot"])
                self.assertEqual(result["program_data_retries"], 1)
                self.assertEqual(result["upgrade_authority_state"], expected)
                if expected == "Unavailable":
                    self.assertNotIn("upgrade_authority", result)
                    self.assertIn("program_data_error", result)

    def test_unrelated_programdata_rpc_errors_are_not_retried(self):
        result = self.program(RuntimeError("Solana RPC rate limit reached. Retry in a minute."))
        self.assertEqual(result["program_data_retries"], 0)
        self.assertEqual(result["upgrade_authority_state"], "Unavailable")
        self.assertIn("rate limit", result["program_data_error"])

    def test_header_leading_zero_keys(self):
        self.assertEqual(rpc._base58(bytes(32)), "1" * 32)
        self.assertEqual(rpc._base58(bytes(31) + b"\x01"), "1" * 31 + "2")

    def test_bad_program_headers(self):
        for i, byte in [(0, 2), (12, 2)]:
            header = bytearray(base64.b64decode(HEADER))
            header[i] = byte
            self.assertIsNone(rpc._program_header(program_data(base64.b64encode(header).decode()), 487489123))
        for malformed in [program_data(HEADER[:-1]), program_data("!" * 60),
                          program_data(HEADER[:-1] + "="), program_data() | {"executable": True},
                          program_data() | {"owner": rpc.TOKEN}, program_data() | {"data": [HEADER, "base58"]}]:
            with self.subTest(malformed=malformed):
                self.assertIsNone(rpc._program_header(malformed, 487489123))
        self.assertIsNone(rpc._program_header(program_data(), 484256244))

    def test_programdata_failure_never_implies_immutability(self):
        for second in [response(124, None), response(124, account("programData", {})),
                       response(122, program_data()), response(487489123, program_data("!" * 60)),
                       response(122, account("programData", {"authority": None})),
                       response(124, account("programData", {"authority": None}, rpc.TOKEN)),
                       response(124, account("programData", {"authority": "invalid"})),
                       response(124, account("buffer", {"authority": None})),
                       RuntimeError("timeout")]:
            with self.subTest(second=second):
                result = self.program(second)
                self.assertEqual(result["upgrade_authority_state"], "Unavailable")
                self.assertNotIn("upgrade_authority", result)
                self.assertIn("program_data_error", result)
                self.assertIsNone(result["grade"])

    def test_empty_and_malformed_responses(self):
        for result in [None, {}, {"context": {}}, response(1, None), response(2, "bad")]:
            with patch.object(rpc, "_rpc_post", return_value=result):
                self.assertFalse(rpc.inspect_solana_address(MINT)["ok"])


if __name__ == "__main__":
    unittest.main()
