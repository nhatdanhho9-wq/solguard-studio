# SolGuard Studio · Who holds each authority?

## Three-minute live demonstration

Open the [public Inspector](https://solguard.dtmino.com/inspector) or run `python3 server.py --port 8080` and visit `http://127.0.0.1:8080/inspector`. Start on PYUSD. The examples below reflect the recorded mainnet reads. If a result changes, use the value on screen.

### 0:00–0:25 · The integration question

“Imagine your team is adding a Solana payment token. Before you ship, a teammate asks who holds the mint authority and whether that address also controls transfers. What would you put in the pull request? We built a read-only view that puts the addresses next to the roles they hold, with a link back to the account.”

### 0:25–1:05 · Read the map

Point to the finalized slot. Open **All fields** and select **2apBGM…DqYJjk (10 fields)** under **By address**. Follow the **Freeze authority** row to `mint.freezeAuthority`.

“This is the PYUSD mint. In our recorded run, the RPC returned eight Token-2022 extensions. The inspector showed twelve fields across the base mint and its extensions. The mint authority had one address. A different address appeared in ten fields, including freeze authority and permanent delegate. The filter shows the ten roles beside their source fields. The grouping tells us that the addresses match. We'd still need more information to identify who signs for that address.”

### 1:05–1:35 · Read an empty value

Click **transferHook** under **Mint extensions**. Watch the field count change while the finalized slot stays the same. Clicking the same extension again clears the filter. You can also open the [filtered view on the demo LAN](https://solguard.dtmino.com/inspector?address=2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo&group=transferHook) to request a fresh read.

“Here's a useful distinction. The transfer hook had an address for its settings, while the program ID was null. We show both. An explicit null means no address was set in that field. If the RPC omits a field or a read fails, the inspector reports that data as unavailable. That keeps us from recording an assumption as a fact.”

### 1:35–2:10 · Follow a program reference

Select **Jupiter v6** and point to ProgramData and the two read slots.

“This program points to a second account called ProgramData. We only need the first 45 bytes of that account to read the upgrade authority and the last modified slot. The two read slots show when we observed those accounts. We require the second read to be at least as recent as the first. Here you can also open either account in Solana Explorer.”

### 2:10–2:40 · Hand off evidence

Press **Back** to restore the PYUSD filter. Click **Copy for PR** and paste into a local Markdown editor. Click **Save JSON** and compare the slots. If clipboard access is unavailable, use **Save Markdown**.

“Here are the two fields my teammate asked about. The settings address is set and the program ID is empty. I can paste this table into the pull request and attach all twelve fields from the same slot as JSON. Opening the page URL later gives my teammate a fresh read.”

### 2:40–3:00 · Ask for feedback

“We compared the text pasted from the inspector with the Markdown downloads at desktop and mobile sizes. All fourteen matched. If you're integrating Token-2022, which fields do you check before a release?”

## Race update copy for review

**X thread**

1. We added a read-only authority map to SolGuard Studio. Paste a Solana mint or program address, see which roles share an address, and save the result with its finalized slot. #RaceUpdates
2. On our PYUSD mainnet read, the RPC returned 8 mint extensions. We displayed 12 fields. One detail worth checking separately was the transfer hook. Its settings had an authority while its program ID was null.
3. Click transferHook and use Copy for PR to paste both fields into your review. Save JSON to keep the full read at the same slot. Which fields would you want in a review?

**SolanaDevEx**

We're testing a read-only Solana authority inspector for teams integrating Token-2022. It groups roles by address and exports the underlying fields and finalized slot as JSON. We tried PYUSD and Jupiter v6 on mainnet. If you review token integrations, what do you usually check before merging a change?

## Evidence and reproduction

The Studio v2.0.1 screenshots show new mainnet reads. See [browser actions](../evidence/browser-actions.json) for the slot behind each image. The Markdown and JSON exports retain their original read slots.

| Desktop mainnet read | Export slot | Current UI and archived exports |
| --- | ---: | --- |
| PYUSD, all 12 fields | 487507005 | [Screenshot](../screenshots/inspector-1440x900.png) · [Markdown](inspector-pyusd.md) · [JSON](inspector-pyusd.json) |
| PYUSD, one address | 487507005 | [Desktop](../screenshots/inspector-address-1440-full.png) · [10 Markdown rows](inspector-address.md) · [12 JSON fields](inspector-pyusd.json) |
| PYUSD, transfer hook | 487506973 | [Screenshot](../screenshots/inspector-transfer-hook-1440x900.png) · [2 Markdown rows](inspector-transfer-hook.md) · [12 JSON fields](inspector-transfer-hook.json) |
| Jupiter v6 | 487506987 | [Screenshot](../screenshots/inspector-program-1440x900.png) · [Markdown](inspector-jupiter-v6.md) · [JSON](inspector-jupiter-v6.json) |
| Jupiter v6 ProgramData | 487506989 | Same Jupiter export, field `program_data_slot` |

The [mobile map](../screenshots/inspector-390x844.png) and [extension list](../screenshots/inspector-extensions-390x844.png) come from the same PYUSD read at 390×844. Playwright expanded the ten roles under one address on [desktop](../screenshots/inspector-fields-1440x900.png) and [mobile](../screenshots/inspector-fields-390x844.png) and checked every displayed RPC field against that viewport’s mainnet response. The [address filter](../screenshots/inspector-address-390-full.png) isolates all ten across extensions. In the transfer hook view, the copied Markdown matched the downloaded Markdown and the full JSON matched the unfiltered response.

### Earlier export checks

The [browser log](inspector-browser.jsonl) lists seven export checks per viewport in order. These cover the transfer hook, the same read with the filter cleared, Jupiter v6, a fresh PYUSD lookup, the same read filtered to one address, BONK and USDC. Each check compared Markdown rows with JSON from the same read, clicked **Copy for PR** and pasted into a separate local tab to compare the text with the download. No pull request was posted.

The [public address filter](https://solguard.dtmino.com/inspector?address=2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo&roleAddress=2apBGMsS6ti9RyF5TwQTDswXBWskiJP2LD4cUEDqYJjk) and the [full mobile capture](../screenshots/inspector-address-390-full.png) show how to isolate one address across extensions. Switching between both addresses made zero additional requests and left the JSON unchanged. Reloading the URL made one fresh read per viewport at slots 487507019 and 487507080. If the address no longer appears, the inspector displays a message and shows all fields.

Playwright also clicked or tapped each of the eight PYUSD extension names and used Enter to clear the selection. It matched each group to the JSON fields, counted zero new requests to `/api/inspect-rpc` during filtering and compared the full JSON downloads before and after.

### When the RPC node is behind

During a separate [standalone inspector run](inspector-standalone-browser.jsonl), Jupiter v6 returned slot 487500273. The first ProgramData request hit [Agave RPC error −32016](https://raw.githubusercontent.com/anza-xyz/agave/master/rpc-client-api/src/custom_error.rs). The inspector waited 500 ms and retried once with the same minimum slot. It received the 45-byte header at slot 487500276. See the [archived response replayed in the current UI](../screenshots/inspector-retry-1440x900.png), [Markdown](inspector-jupiter-retry.md) and [JSON](inspector-jupiter-retry.json). A second failure leaves the authority unavailable. Rate limits do not trigger this retry.

### Reproduce the browser checks

For the current local screenshots, follow the [evidence instructions](../evidence/README.md). To check the published URL separately, use Playwright and Chromium. The browser script checks the integrated Studio service identity and requires live mainnet access from the server. It fails if the expected mainnet data is missing.

```bash
python3 scripts/verify_inspector.py https://solguard.dtmino.com --require-studio \
  --output /tmp/inspector-run --evidence /tmp/inspector-run
```

For a separate read-only instance, run `python3 inspector_server.py --host 0.0.0.0 --port 8080` on a free machine with Python 3.11 or later. Point the browser check at that machine and omit `--require-studio`.

The [PYUSD mint address](https://solana.com/pyusd), [getAccountInfo request options](https://solana.com/docs/rpc/http/getaccountinfo) and [Token-2022 extension types](https://solana.com/docs/tokens/extensions) provide the reference material. A read only covers the fields the RPC parser returns. Public endpoints may rate limit requests.

The [Loader v3 state definition](https://raw.githubusercontent.com/anza-xyz/solana-sdk/master/loader-v3-interface/src/state.rs) defines a 45-byte ProgramData header. The inspector keeps the legacy JSON name `deployment_slot` for the program's last modified slot. The two reads can occur at different slots because [getAccountInfo](https://solana.com/developers/docs/rpc/http/getaccountinfo) accepts a lower bound through `minContextSlot`.
