Title: Payment-gate probing against a production paid MCP — three observed shapes, with mitigations

Context. The observations below come from a production MCP server selling 26 priced tools behind an x402 payment gate (live since autumn 2026). Unpaid calls receive HTTP 402 with a payment challenge; settled calls receive content plus a receipt identifier resolvable at a public receipt route. The server was re-verified end to end on 2026-12-31 with an independent checker: 26 of 26 routes answered 402 unpaid, zero routes served paid content without settlement, and the payment descriptions agreed across body, payment header, and public catalog on every route.

Shape 1 — Payment-gate bypass probing.
What it looks like: a caller walks the priced route set without paying, varying paths and parameters, looking for one route that answers with content instead of a challenge — including paths that do not exist, testing whether an undeclared route serves anything. (On this server, undeclared paths answer 404 and every declared route gates.)
Mitigation that holds: gate uniformly at the route layer, not per-handler, so a newly added route inherits the gate; keep the declared route set and the gated set identical, and check that identity from outside, on a schedule.

Shape 2 — Receipt forgery and replay probing.
What it looks like: invented receipt identifiers presented at the resolution route, testing whether the route serves a receipt — and with it, the appearance of a settled payment — for an identifier no payment produced. (On this server, unknown identifiers are refused and nothing is served.)
Mitigation that holds: the resolution route serves only identifiers the settlement path actually issued, refuses everything else without distinguishing "never existed" from "not yours," and a receipt's contents are verifiable against the settlement record independently of the server that issued it.

Shape 3 — Challenge-description drift (the spoofing shape).
What it looks like: the same tool declared with different amounts, assets, or payees across the surfaces a buyer reads — the response body, the payment header, and the public catalog. A buyer who reads only one surface can be charged on another's terms; a lookalike server can also borrow a real server's catalog while naming its own payee in the header.
Mitigation that holds: the three declarations are generated from one source so they cannot drift silently, and buyers (or their tooling) cross-read all three before paying; any disagreement is treated as a stop, not a rounding difference.

Offer. The dated observation logs behind these shapes, and the checker that produced the 2026-12-31 verification, are available to the working group on request, and further dated observations will be contributed as they are collected.
