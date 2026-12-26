#!/usr/bin/env python3
"""SolGuard — Live Solana Mainnet/Devnet Read-Only Security Inspector (JSON-RPC)."""
from __future__ import annotations

import json
import time
import urllib.request
from typing import Any, Dict, List

RPC_ENDPOINTS = {
    "mainnet": "https://api.mainnet-beta.solana.com",
    "devnet": "https://api.devnet.solana.com",
}

PRESETS = [
    {"label": "BONK Mint (Immutable)", "address": "DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263", "network": "mainnet"},
    {"label": "USDC Mint (Regulated)", "address": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v", "network": "mainnet"},
    {"label": "JUP Token Mint", "address": "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN", "network": "mainnet"},
    {"label": "Jupiter v6 Aggregator", "address": "JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4", "network": "mainnet"},
]


def _rpc_post(rpc_url: str, method: str, params: List[Any], timeout: int = 12) -> Any:
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode("utf-8")
    req = urllib.request.Request(
        rpc_url,
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "SolGuard-STVN/1.0"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = json.loads(r.read().decode("utf-8", errors="ignore"))
    if "error" in data:
        raise RuntimeError(str(data["error"]))
    return data.get("result")


def evaluate_account_security(address: str, val: Dict[str, Any], slot: int, network: str, latency_ms: int) -> Dict[str, Any]:
    """Deterministic security evaluation of a parsed Solana account/mint/program."""
    owner = str(val.get("owner") or "")
    executable = bool(val.get("executable"))
    lamports = int(val.get("lamports") or 0)
    data = val.get("data")
    parsed = data.get("parsed") if isinstance(data, dict) else None
    ptype = parsed.get("type") if isinstance(parsed, dict) else None
    info = parsed.get("info") if isinstance(parsed, dict) else {}

    checks: List[Dict[str, str]] = []
    score = 100
    kind = "Account"

    if ptype == "mint":
        kind = "SPL Token Mint"
        mint_auth = info.get("mintAuthority")
        freeze_auth = info.get("freezeAuthority")
        decimals = info.get("decimals")
        supply_raw = int(info.get("supply") or 0)
        supply_ui = supply_raw / (10 ** int(decimals or 0)) if decimals is not None else supply_raw

        if mint_auth is None:
            checks.append({"status": "PASS", "title": "Mint Authority Revoked (Fixed Supply)", "detail": "mintAuthority == null — no actor can inflate supply."})
        else:
            score -= 25
            checks.append({"status": "WARN", "title": "Active Mint Authority", "detail": f"mintAuthority = {mint_auth} — authorized signer can mint new tokens (normal for regulated stablecoins like USDC, critical risk for memecoins/DeFi)."})

        if freeze_auth is None:
            checks.append({"status": "PASS", "title": "Freeze Authority Revoked", "detail": "freezeAuthority == null — user token accounts cannot be frozen."})
        else:
            score -= 25
            checks.append({"status": "WARN", "title": "Active Freeze Authority", "detail": f"freezeAuthority = {freeze_auth} — issuer can freeze any holder's ATA."})

        return {
            "ok": True,
            "network": network,
            "slot": slot,
            "latency_ms": latency_ms,
            "address": address,
            "kind": kind,
            "owner": owner,
            "executable": executable,
            "sol_balance": round(lamports / 1e9, 6),
            "decimals": decimals,
            "supply_formatted": f"{supply_ui:,.2f}",
            "mint_authority": mint_auth,
            "freeze_authority": freeze_auth,
            "security_score": max(0, score),
            "grade": "A+" if score >= 95 else ("B" if score >= 70 else "C"),
            "checks": checks,
        }

    if executable or ptype == "program":
        kind = "Executable Solana Program"
        prog_data_addr = info.get("programData") if isinstance(info, dict) else None
        if owner == "BPFLoaderUpgradeab1e11111111111111111111111":
            checks.append({"status": "INFO", "title": "Upgradeable BPF Loader v3", "detail": f"ProgramData account: {prog_data_addr or 'inspect via programData'} — verify multisig/Squads governance or immutability."})
            score -= 10
        else:
            checks.append({"status": "PASS", "title": "Non-Upgradeable Loader", "detail": f"Owner: {owner}"})
        return {
            "ok": True,
            "network": network,
            "slot": slot,
            "latency_ms": latency_ms,
            "address": address,
            "kind": kind,
            "owner": owner,
            "executable": executable,
            "program_data": prog_data_addr,
            "sol_balance": round(lamports / 1e9, 6),
            "security_score": max(0, score),
            "grade": "A+" if score >= 95 else ("A" if score >= 85 else "B"),
            "checks": checks,
        }

    checks.append({"status": "INFO", "title": "Standard Data / System Account", "detail": f"Owner={owner}, Lamports={lamports:,}"})
    return {
        "ok": True,
        "network": network,
        "slot": slot,
        "latency_ms": latency_ms,
        "address": address,
        "kind": kind,
        "owner": owner,
        "executable": executable,
        "sol_balance": round(lamports / 1e9, 6),
        "security_score": 85,
        "grade": "A",
        "checks": checks,
    }


def inspect_solana_address(address: str, network: str = "mainnet") -> Dict[str, Any]:
    rpc_url = RPC_ENDPOINTS.get(network, RPC_ENDPOINTS["mainnet"])
    t0 = time.monotonic()
    res = _rpc_post(rpc_url, "getAccountInfo", [address.strip(), {"encoding": "jsonParsed"}])
    latency_ms = int((time.monotonic() - t0) * 1000)
    slot = int(((res or {}).get("context") or {}).get("slot") or 0)
    val = (res or {}).get("value")
    if not val:
        return {"ok": False, "error": f"Account {address} not found on Solana {network}", "slot": slot, "latency_ms": latency_ms}
    out = evaluate_account_security(address.strip(), val, slot, network, latency_ms)
    # If upgradeable BPF program, also query ProgramData for live upgradeAuthority!
    if out.get("program_data"):
        try:
            pd_res = _rpc_post(rpc_url, "getAccountInfo", [out["program_data"], {"encoding": "jsonParsed"}])
            pd_info = ((((pd_res or {}).get("value") or {}).get("data") or {}).get("parsed") or {}).get("info") or {}
            up_auth = pd_info.get("authority")
            out["upgrade_authority"] = up_auth
            if up_auth is None:
                out["checks"].append({"status": "PASS", "title": "Program Is Permanently Immutable", "detail": "upgradeAuthority == null — bytecode cannot be altered."})
                out["security_score"] = 100
                out["grade"] = "A+"
            else:
                out["checks"].append({"status": "WARN", "title": "Upgrade Authority Active", "detail": f"upgradeAuthority = {up_auth} — verify this is a Squads multisig + timelock."})
                out["security_score"] = 80
                out["grade"] = "B+"
        except Exception:
            pass
    return out
