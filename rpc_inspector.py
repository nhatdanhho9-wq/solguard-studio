#!/usr/bin/env python3
"""Read-only Solana account metadata from getAccountInfo on mainnet or devnet."""
from __future__ import annotations

import base64
import http.client
import json
import time
import urllib.error
import urllib.request

RPC_ENDPOINTS = {
    "mainnet": "https://api.mainnet-beta.solana.com",
    "devnet": "https://api.devnet.solana.com",
}
TOKEN_2022 = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"
TOKEN = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
LOADER_V3 = "BPFLoaderUpgradeab1e11111111111111111111111"
# UpgradeableLoaderState::size_of_programdata_metadata() in solana-sdk/loader-v3-interface.
PROGRAM_DATA_HEADER = 45
BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
PRESETS = [
    {"label": "BONK", "address": "DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263", "network": "mainnet"},
    {"label": "USDC", "address": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v", "network": "mainnet"},
    {"label": "JUP", "address": "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN", "network": "mainnet"},
    {"label": "Jupiter v6", "address": "JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4", "network": "mainnet"},
    {"label": "PYUSD", "address": "2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo", "network": "mainnet"},
]


def _valid_address(address):
    if not isinstance(address, str) or not 32 <= len(address) <= 44:
        return False
    value = 0
    for char in address:
        digit = BASE58.find(char)
        if digit < 0:
            return False
        value = 58 * value + digit
    zeros = len(address) - len(address.lstrip("1"))
    return zeros + (value.bit_length() + 7) // 8 == 32


class _ContextSlotNotReached(RuntimeError):
    """The RPC node has not reached the requested minContextSlot."""


def _rpc_post(rpc_url, method, params, timeout=8):
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(rpc_url, data=payload, headers={
        "Content-Type": "application/json", "User-Agent": "SolGuard-STVN/2.0",
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            data = json.loads(response.read(16 * 1024 * 1024))
    except urllib.error.HTTPError as error:
        if error.code == 429:
            raise RuntimeError("Solana RPC rate limit reached. Retry in a minute.") from error
        raise RuntimeError(f"Solana RPC returned HTTP {error.code}. Try again.") from error
    except (OSError, ValueError, http.client.HTTPException) as error:
        raise RuntimeError("Solana RPC unavailable. Try again.") from error
    if not isinstance(data, dict) or data.get("id") != 1:
        raise RuntimeError("Solana RPC could not return this account. Try again.")
    if "error" in data:
        error = data["error"]
        if isinstance(error, dict) and error.get("code") == -32016:
            raise _ContextSlotNotReached("Solana RPC has not reached the requested slot. Try again.")
        raise RuntimeError("Solana RPC could not return this account. Try again.")
    return data.get("result")


def _account(url, address, min_slot=None, *, header_size=None):
    config = {"encoding": "jsonParsed", "commitment": "finalized"}
    if header_size is not None:
        config.update(encoding="base64", dataSlice={"offset": 0, "length": header_size})
    if min_slot is not None:
        config["minContextSlot"] = min_slot
    result = _rpc_post(url, "getAccountInfo", [address, config])
    try:
        slot, value = result["context"]["slot"], result["value"]
        if type(slot) is int and slot >= (min_slot or 1) and (value is None or isinstance(value, dict)):
            return slot, value
    except (KeyError, TypeError):
        pass
    raise RuntimeError("Incomplete RPC response. Try again.")


def _parsed(value):
    data = value.get("data")
    parsed = data.get("parsed") if isinstance(data, dict) else None
    if not isinstance(parsed, dict) or not isinstance(parsed.get("info"), dict):
        return None, {}
    return parsed.get("type"), parsed["info"]


def _supply(raw, decimals):
    """Base units shifted only by mint decimals. Never round a u64 through float."""
    if type(decimals) is not int or not 0 <= decimals <= 255:
        return None
    if not isinstance(raw, str) or not 1 <= len(raw) <= 20 or not raw.isascii() or not raw.isdigit():
        return None
    if int(raw) >= 2**64:
        return None
    whole, fraction = divmod(int(raw), 10 ** decimals)
    return f"{whole:,}.{fraction:0{decimals}d}" if decimals else f"{whole:,}"


def _role(out, label, source, key, group):
    state = "Unavailable"
    if key in source:
        if source[key] is None:
            state = "Unset"
        elif _valid_address(source[key]):
            state = "Set"
    value = source[key] if state == "Set" else None
    out["authorities"].append({"label": label, "group": group, "field": key, "state": state, "address": value})
    out["checks"].append({"status": "INFO", "title": label, "detail": value or state})
    return state


def _extensions(out, extensions):
    # RPC fields follow Agave's UiExtension. Preserve unknown extension names.
    if not isinstance(extensions, list):
        out["extensions_available"] = False
        return
    out["extensions_available"] = True
    for ext in extensions:
        if not isinstance(ext, dict) or not isinstance(ext.get("extension"), str):
            out["extensions_available"] = False
            continue
        name = ext["extension"]
        out["extensions"].append(name)
        state = ext.get("state")
        if not isinstance(state, dict):
            state = {}
        if name == "unparseableExtension":
            out["extensions_available"] = False
        keys = {
            "permanentDelegate": ["delegate"],
            "mintCloseAuthority": ["closeAuthority"],
            "transferHook": ["authority", "programId"],
            "transferFeeConfig": ["transferFeeConfigAuthority", "withdrawWithheldAuthority"],
            "tokenMetadata": ["updateAuthority"],
            "metadataPointer": ["authority"],
            "groupPointer": ["authority"],
            "groupMemberPointer": ["authority"],
            "confidentialTransferMint": ["authority"],
            "confidentialTransferFeeConfig": ["authority"],
            "pausableConfig": ["authority"],
        }.get(name, [])
        for key in state:
            if (key == "authority" or key.endswith("Authority")) and key not in keys:
                keys.append(key)
        for key in keys:
            label = {
                "delegate": "Permanent delegate", "closeAuthority": "Mint close authority",
                "programId": "Transfer hook program", "withdrawWithheldAuthority": "Withheld fee withdrawal",
                "transferFeeConfigAuthority": "Transfer fee settings", "updateAuthority": "Metadata update",
                "authority": {
                    "transferHook": "Transfer hook settings", "metadataPointer": "Metadata pointer",
                    "confidentialTransferMint": "Confidential transfers",
                    "confidentialTransferFeeConfig": "Confidential fees",
                    "groupPointer": "Group pointer", "groupMemberPointer": "Group member pointer",
                    "pausableConfig": "Pause authority",
                }.get(name, name + " authority"),
            }.get(key, name + " · " + key)
            if _role(out, label, state, key, name) == "Unavailable":
                out["extensions_available"] = False


def evaluate_account_security(address, val, slot, network, latency_ms):
    """Keep legacy grade fields for classic mint clients only."""
    owner = val.get("owner")
    ptype, info = _parsed(val)
    lamports = val.get("lamports")
    if type(lamports) is not int or not 0 <= lamports < 2**64:
        lamports = None
    out = {
        "ok": True, "network": network, "slot": slot, "latency_ms": latency_ms,
        "address": address, "owner": owner, "executable": val.get("executable") is True,
        "sol_balance": lamports / 1e9 if lamports is not None else None, "kind": "Account",
        "lamports_raw": str(lamports) if lamports is not None else None,
        "sol_formatted": _supply(str(lamports), 9) if lamports is not None else None,
        "checks": [], "authorities": [], "extensions": [], "security_score": None, "grade": None,
    }
    if ptype == "mint" and owner in (TOKEN, TOKEN_2022):
        out["kind"] = "Token-2022 Mint" if owner == TOKEN_2022 else "SPL Token Mint"
        out["decimals"] = info.get("decimals")
        out["supply_raw"] = info.get("supply")
        out["supply_formatted"] = _supply(out["supply_raw"], out["decimals"])
        for key, field, label in [("mintAuthority", "mint_authority", "Mint authority"),
                                  ("freezeAuthority", "freeze_authority", "Freeze authority")]:
            _role(out, label, info, key, "mint")
            if key in info:
                out[field] = info[key]
        if owner == TOKEN_2022:
            _extensions(out, info.get("extensions"))
        elif all(key in info for key in ("mintAuthority", "freezeAuthority")):
            # v1 field compatibility. Do not assign a grade for missing fields.
            count = sum(info[k] is not None for k in ("mintAuthority", "freezeAuthority"))
            out.update(security_score=100 - count * 25, grade=("A+", "B", "C")[count])
    elif out["executable"]:
        out["kind"] = "Executable Solana Program"
        if owner == LOADER_V3 and ptype == "program" and _valid_address(info.get("programData")):
            out["program_data"] = info["programData"]
        else:
            out["checks"].append({"status": "INFO", "title": "Upgrade authority unavailable",
                                  "detail": "No parsed Loader v3 ProgramData reference."})
    else:
        out["checks"].append({"status": "INFO", "title": "Account owner", "detail": owner or "Unknown"})
    return out


def _base58(raw):
    leading = len(raw) - len(raw.lstrip(b"\0"))
    number = int.from_bytes(raw, "big")
    digits = ""
    while number:
        number, digit = divmod(number, 58)
        digits = BASE58[digit] + digits
    return "1" * leading + digits


def _program_header(value, read_slot):
    """Decode only the Loader v3 ProgramData metadata, never the program body."""
    if not value or value.get("owner") != LOADER_V3 or value.get("executable") is not False:
        return None
    data = value.get("data")
    if (not isinstance(data, list) or len(data) != 2 or data[1] != "base64"
            or not isinstance(data[0], str) or len(data[0]) != 60):
        return None
    try:
        header = base64.b64decode(data[0], validate=True)
    except ValueError:
        return None
    # LE u32 enum tag, LE u64 modification slot, Option<Pubkey> tag and 32 bytes.
    if len(header) != PROGRAM_DATA_HEADER or int.from_bytes(header[:4], "little") != 3:
        return None
    deployment = int.from_bytes(header[4:12], "little")
    if deployment > read_slot or header[12] not in (0, 1):
        return None
    return {"slot": deployment, "authority": _base58(header[13:]) if header[12] else None}


def _program_data(url, out):
    info = {}
    out["program_data_retries"] = 0

    def read_header():
        return _account(url, out["program_data"], out["slot"], header_size=PROGRAM_DATA_HEADER)

    try:
        try:
            slot, value = read_header()
        except _ContextSlotNotReached:
            # A different RPC node may be behind the first read. Keep its lower bound.
            out["program_data_retries"] = 1
            time.sleep(0.5)
            slot, value = read_header()
        parsed = _program_header(value, slot)
        if parsed is not None:
            info = parsed
            out["program_data_header_bytes"] = PROGRAM_DATA_HEADER
            out["program_data_slot"] = slot
            out["deployment_slot"] = info.get("slot")
    except RuntimeError as error:
        out["program_data_error"] = str(error)
    state = _role(out, "Upgrade authority", info, "authority", "programData")
    out["upgrade_authority_state"] = state
    if state != "Unavailable":
        out["upgrade_authority"] = info["authority"]
    else:
        out.setdefault("program_data_error", "Could not read a complete Loader v3 ProgramData header.")


def inspect_solana_address(address, network="mainnet"):
    if not isinstance(network, str) or network not in RPC_ENDPOINTS:
        return {"ok": False, "error": "Choose mainnet or devnet."}
    address = address.strip() if isinstance(address, str) else ""
    if not _valid_address(address):
        return {"ok": False, "error": "Enter a Solana address that decodes to 32 bytes in Base58."}
    url = RPC_ENDPOINTS[network]
    start = time.monotonic()
    try:
        slot, value = _account(url, address)
    except RuntimeError as error:
        return {"ok": False, "error": str(error)}
    if value is None:
        return {"ok": False, "error": f"Account not found on Solana {network}.", "slot": slot}
    out = evaluate_account_security(address, value, slot, network, 0)
    if out.get("program_data"):
        _program_data(url, out)
    out["latency_ms"] = round((time.monotonic() - start) * 1000)
    return out
