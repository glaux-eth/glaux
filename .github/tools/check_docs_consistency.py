"""Enforce documentation consistency, link integrity, and public boundary rules."""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

# Release status lives in one place: the README `## Status` section. SECURITY.md carries the audit and
# mainnet policy, and docs/comparison.md links back to the README section. Technical guides carry no banner.
CONTACT_EMAIL = "glaux-eth@protonmail.com"
README_STATUS_TITLE = "Status"
README_STATUS_LINKS = ("SECURITY.md", "docs/evidence.md")
COMPARISON_STATUS_LINK = "../README.md#status"

LEAK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("internal decision ID", re.compile(r"\bD-\d+\b")),
    ("internal finding ID", re.compile(r"\bF-\d+\b")),
    ("internal security tag", re.compile(r"\bF-SEC\d+\b")),
    ("internal ADR ID", re.compile(r"\bADR-\d+\b")),
    ("internal requirement ID", re.compile(r"\bC-5\b")),
    ("internal revision ID", re.compile(r"\brev\.17\b", re.IGNORECASE)),
    ("internal scenario matrix", re.compile(r"15-year " + r"scenario matrix", re.IGNORECASE)),
    ("internal compiler constraint ID", re.compile(r"\bSOLC-" + r"VIAIR-\d+\b")),
    (
        "internal AI process leak",
        re.compile(r"three analysis " + r"passes|prior ai-assisted " + r"reviews", re.IGNORECASE),
    ),
    ("AI commit trailer", re.compile(r"Co-Authored-" + r"By:", re.IGNORECASE)),
)

_AI_NAMES = ("Ge" + "mini", "Open" + "Code", "Clau" + "de", "Co" + "dex")
ATTRIBUTION = "AI tools assisted with implementation and review."
PROSE_LEAK_RE = re.compile(
    rf"\b(?:review_pack|{'|'.join(_AI_NAMES)})\b|{re.escape(ATTRIBUTION)}|(?<![\w/])(?:/(?:Users|home)/|~/)[\w.-]+/",
    re.IGNORECASE,
)
CODE_SPAN_RE = re.compile(r"(?<!`)(`+)(?!`)(.*?)\1(?!`)")
LINK_RE = re.compile(r"(?<!!)\[[^\]]+\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
SPEC_REF_RE = re.compile(r"§\d+(?:\.\d+)?(?:-bis)?")
HEADING_RE = re.compile(r"^(#{1,6})\s+(.*)$")
CHANGELOG_VERSION_RE = re.compile(r"^##\s+\[(\d+\.\d+\.\d+)\]")
REFERENCE_DEFINITION_RE = re.compile(r"^ {0,3}\[([^\]]+)\]:\s*(\S+)\s*$")
STATUS_VERSION = r"\d+\.\d+\.\d+(?:-[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)?(?:\+[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)?"
RELEASE_VERSION_RE = re.compile(rf"\bv({STATUS_VERSION})(?![\w+-]|\.\d)")
FUNDS_PROHIBITION_RE = re.compile(r"\b(?:do\s+not|don['’]t|never)\b[^.!?;]*\breal\s+funds\b", re.IGNORECASE)
AUDIT_PENDING_RE = re.compile(r"\baudit\b[^.!?;]*\bpending\b|\bpending\b[^.!?;]*\baudit\b", re.IGNORECASE)
AUDIT_HEADING_RE = re.compile(r"^#{2,3}\s+.*\baudit\b", re.IGNORECASE)
# A boilerplate release banner at the top of a guide; release status belongs in README.md#status.
GUIDE_STATUS_BANNER_RE = re.compile(r"^\s*>\s*\*\*Status\b", re.IGNORECASE)
# Section titles and scope statements that describe a release as current; historical lineage such as
# "included since v0.1.0", "+510 B vs v0.3.0", or "the v0.3.0 tag build" deliberately does not match.
STATUS_SECTION_VERSION_RE = re.compile(
    rf"\bWhat\s+`?v({STATUS_VERSION})`?\s+(?:contains|includes)\b"
    rf"|\bWhat\s+is\s+not\s+in\s+`?v({STATUS_VERSION})`?"
    rf"|\bStatus\s+at\s+(?:tag\s+)?`?v({STATUS_VERSION})`?"
    rf"|\bcurrent\s+(?:pre-)?release(?:\s+tag)?\s+`?v({STATUS_VERSION})`?"
    rf"|\b(?:inactive|(?<![A-Za-z0-9-])off|not\s+(?:yet\s+)?implemented|reserved-zero)\s+(?:in|through)\s+`?v({STATUS_VERSION})`?"
    rf"|\babsent\s+from\s+`?v({STATUS_VERSION})`?"
    rf"|\b(?:compact\s+selectors|implemented\s+ports)\s+in\s+`?v({STATUS_VERSION})`?"
    rf"|\bopen\s+for\s+the\s+`?v({STATUS_VERSION})`?\s+release\b"
    rf"|(?:\b(?:the|pre-canonical)\s+|\(\s*)`?v({STATUS_VERSION})`?\s+candidate\b"
    rf"|\brelease\s+`?v({STATUS_VERSION})`?\s+includes\b"
    rf"|\bbyte-identical\s+through\s+`?v({STATUS_VERSION})(?![\w+-]|\.\d)`?",
    re.IGNORECASE,
)
HISTORICAL_RELEASE_HEADING_RE = re.compile(
    rf"^(?:What\s+`?v({STATUS_VERSION})`?\s+adds\b|(?:Historical\s+)?Release\s+`?v({STATUS_VERSION})`?"
    rf"\s+(?:local measurements|evidence)\b|`?v({STATUS_VERSION})`?\s+"
    r"(?:candidate|(?:module and client|opt-in module) evidence)$)",
    re.IGNORECASE,
)
# Match release labels and predicates, including Markdown table cells.
UNRELEASED_VERSION_TEMPLATE = (
    r"(?:\bunreleased\b[\s*_`,:|(\[–—-]*(?:(?:release|version|candidate|tree|build|tag)\s+[*_`]*)?"
    r"\bv{version}(?![\w+-]|\.\d)"
    r"|\bv{version}(?![\w+-]|\.\d)[\s*_`:|(\[–—-]*(?:(?:tree|build|release|candidate)\s+[*_`]*)?"
    r"(?:(?:is|remains)\s+[*_`]*)?(?:(?:still|currently|as yet)\s+[*_`]*)?(?:an\s+[*_`]*)?\bunreleased\b)"
)
AUTHOR_VOICE_RE = re.compile(r"\b(?:we|our|ours|ourselves|us)\b", re.IGNORECASE)
URL_RE = re.compile(r"https?://[^\s<>]+", re.IGNORECASE)
# Keep ordinary adjectives and nouns such as "ready" and "sequence" usable in prose. A URL whose host
# carries one of those names as a full label still matches, so a link destination cannot name the product alone.
COMPETITOR_RE = re.compile(
    r"\b(?:Safe|Ready|Fuse|Sequence|Turnkey|"
    r"(?i:https?://(?:[\w-]+\.)*(?:safe|ready|fuse|sequence|turnkey)\.[a-z]{2,}|"
    r"Coinbase|ZeroDev|Biconomy|Nexus|Argent|Squads|MetaMask|Zengo|Privy|Fireblocks|Candide|"
    r"Ambire|Clave|thirdweb|Etherspot|Alchemy|OpenZeppelin|Porto|Daimo|Rhinestone|Abstract\s+Global\s+Wallet))\b"
)
MARKDOWN_LINK_TEXT_RE = re.compile(r"\[([^\]]*)\]\(([^)]*)\)")
REFERENCE_LINK_RE = re.compile(r"\[([^\]]+)\]\[([^\]]+)\]")
CODE_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_./-])((?:src|scripts|test|docs|sdk|deploy|apps|\.github)/"
    r"[A-Za-z0-9_./-]+\.[A-Za-z0-9]+)(?![A-Za-z0-9_./-])"
)
CI_NO_MATCH_RE = re.compile(
    r"(--no-match-(?:path|contract|test))(?:\s+|=)(?:'([^']+)'|\"([^\"]+)\"|([^\s'\"`]+))"
)

_UPGRADE_CHANNEL = (
    r"\b(?:(?:core[-\s]+)?(?:code[-\s]+)?(?:update|upgrade)[-\s]+channel"
    r"|(?:core[-\s]+)?code[-\s]+(?:updates?|upgrades?)|core[-\s]+upgrades?)\b"
)
_UPGRADE_SUBJECT = (
    rf"(?:{_UPGRADE_CHANNEL}|(?:\bSpecification\s+)?§\s*8(?:\.\d+)?(?!\d|\.\d)(?:\s+(?:code\s+)?upgrades)?"
    r"|\b(?:routing|dispatch)\s+(?:for|of)\s+UPGRADED\b|\bSEL_UPGRADE\b)"
)
_UPGRADE_ACCOUNT_STATE = (
    r"(?:not\s+(?:(?:yet|currently)\s+)?(?:active|available|enabled|live)|inactive|off|disabled|unavailable)"
)
_RESERVED_ZERO = r"reserved(?:[-\s]+|\s+to\s+)zero"
_UPGRADE_UNAVAILABLE = (
    rf"(?:{_UPGRADE_ACCOUNT_STATE}|not\s+(?:(?:yet|currently)\s+)?(?:been\s+)?(?:implemented|shipped)|unimplemented"
    rf"|absent|missing|{_RESERVED_ZERO}|(?:only\s+)?(?:a\s+)?future[-\s]+(?:only|design|work)"
    r"|(?:planned|scheduled)\s+for\s+(?:a\s+)?future\s+release"
    r"|will\s+(?:ship|be\s+(?:implemented|available))\s+in\s+(?:a\s+)?future\s+release"
    r"|(?:does|do)\s+not\s+exist"
    r"|(?:design|specification)[-\s]+only)"
    r"(?![\w-])"
)
_UPGRADE_COPULA = r"(?:is|are|stays?|stayed|remains?|remained|was|were|being|(?:has|have|had)(?:\s+been)?)\s+"
UPGRADE_STALE_RE = re.compile(
    rf"{_UPGRADE_SUBJECT}[\s,:|–—-]+(?:(?:which\s+)?{_UPGRADE_COPULA})?"
    rf"(?:(?:specified|documented|defined)\s+but\s+(?:{_UPGRADE_COPULA})?)?"
    r"(?:(?:still|currently|(?:specified|described|marked)\s+as)\s+)*"
    rf"{_UPGRADE_UNAVAILABLE}"
    rf"|\b{_UPGRADE_UNAVAILABLE}\s+(?:the\s+)?{_UPGRADE_SUBJECT}"
    rf"|\b(?:there\s+(?:is|are)\s+no|(?:does|do)\s+not\s+(?:implement|support|include|ship))"
    rf"\s+(?:the\s+)?{_UPGRADE_SUBJECT}"
    rf"|\bUPGRADED\s+(?:(?:bit|flag)\s+)?(?:{_UPGRADE_COPULA})?(?:still\s+)?{_RESERVED_ZERO}\b",
    re.IGNORECASE,
)
UPGRADE_UNRELATED_SUBJECT_RE = re.compile(r"\b(?:dependency|Foundry|module|package)(?:['’]s)?\s+$", re.IGNORECASE)
UPGRADE_BARE_SECTION_RE = re.compile(r"\s*`?§\s*8(?:\.\d+)?`?\s*")
UPGRADE_ACCOUNT_STATE_RE = re.compile(rf"\b{_UPGRADE_ACCOUNT_STATE}(?![\w-])", re.IGNORECASE)
UPGRADE_ACCOUNT_SCOPE_RE = re.compile(
    r"\b(?:on|for|in)\s+(?:(?:an?|the|this|that|each)\s+)?"
    r"(?:(?:new|newly\s+initialized|unupgraded|base|lagging|selected|particular|given|specific)\s+)*"
    r"(?:accounts?|cop(?:y|ies))\b(?!\s+(?:API|code|contract|implementation)\b)"
    r"|\b(?:before|until)\s+(?:(?:the\s+)?(?:first\s+)?(?:core\s+)?activation"
    r"|(?:an?|the)\s+(?:first\s+)?(?:authorized\s+)?(?:core\s+)?upgrade\s+is\s+(?:applied|delivered|authorized))\b",
    re.IGNORECASE,
)
MARKDOWN_LIST_ITEM_RE = re.compile(r"^(?:[-+*]|\d{1,9}[.)])\s+")
MARKDOWN_STANDALONE_LINE_RE = re.compile(r"^(?:#{1,6}(?:\s|$)|\||(?:[-*_]\s*){3,}$|[=-]+$)")
MARKDOWN_EMPHASIS_RE = re.compile(r"(?<!\w)_+|_+(?!\w)|[`*]")
SENTENCE_BREAK_RE = re.compile(r"[.!?](?=\s|$)|[ \t]*\|[ \t]*")
SOLIDITY_TOKEN_RE = re.compile(
    r"(?P<comment>//[^\n]*|/\*.*?\*/)|(?P<string>\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*')",
    re.DOTALL,
)
FINALIZED_L1_ROOT_RE = re.compile(r"\bfinali[sz]ed\s+L1\s+(?:state\s+)?roots?\b", re.IGNORECASE)
DESTINATION_FINALITY_RE = re.compile(
    r"\bdestination[ -]+L2\b.*?\bfinal(?:ity|i[sz]ed)?\b"
    r"|\bfinal(?:ity|i[sz]ed)?\b.*?\bdestination[ -]+L2\b",
    re.IGNORECASE,
)
MODULE_PREFLIGHT_RE = re.compile(r"\b(?:refus|reject)\w*\b.*?\b0xef0100\b", re.IGNORECASE)
DELEGATION_PREFIX_RE = re.compile(r"\b0xef01\b", re.IGNORECASE)
MODULE_PREFLIGHT_DOCS = frozenset({"docs/client-guidance.md", "docs/primitives.md"})
FANOUT_MIGRATION_RE = re.compile(r"\bnever\s+schedules\s+(?:a\s+)?migrations?\b", re.IGNORECASE)
ERC1271_VOUCH_RE = re.compile(r"\bERC-1271\s+vouch(?:es|ing)?\b", re.IGNORECASE)
# GlauxAccount._pqSpend requires UPGRADED clear. Once set, the replacement core serves SEL_PQ_SPEND.
_BUILTIN_PQSPEND = (
    r"\bbuilt-in\s+(?:[\w-]+\s+){0,3}?"
    r"(?:(?:glaux\.)?pqSpend|(?:post-quantum|PQ|SLH-DSA)\s+spend(?:ing|s)?)\b"
)
PQSPEND_FALLBACK_RE = re.compile(
    rf"{_BUILTIN_PQSPEND}.*?\bavailable\b|\bavailable\b.*?{_BUILTIN_PQSPEND}"
    rf"|\bfall\s+back\s+to\s+(?:the\s+)?{_BUILTIN_PQSPEND}",
    re.IGNORECASE,
)
BASE_SCOPE_RE = re.compile(r"\bUPGRADED\b|(?i:\bbase\s+(?:core|copy)\b)")
# Specification §7.9 discovery needs MODE_PQ and UPGRADED clear. Pairing ANCHORED with clear MODE_PQ alone is stale.
_MODE_PQ_CLEAR = r"(?:\bMODE_PQ\s+(?:(?:is|must\s+be)\s+)?clear\b|\bclear\s+MODE_PQ\b)"
DISCOVERY_STATE_RE = re.compile(rf"\bANCHORED\b[^.;]*?{_MODE_PQ_CLEAR}|{_MODE_PQ_CLEAR}[^.;]*?\bANCHORED\b")
DISCOVERY_SCOPE_RE = re.compile(
    r"\bUPGRADED\s+(?:(?:is|must\s+be|are)\s+)?(?:clear|unset|not\s+set)\b|\b(?:clear|unset)\s+UPGRADED\b"
    r"|(?i:\bbase\s+(?:core|copy)\b)"
)
# The SDK documentation is covered by its own update.
DISCOVERY_EXEMPT_DOCS = frozenset({"CHANGELOG.md", "docs/sdk.md", "sdk/README.md"})
DISCOVERY_COPY_RE = re.compile(
    r"\bkey-based discovery excludes (?:only )?(?:migrated|upgraded) copies\b"
    r"|\bevery (?:migrated|upgraded) copy needs known-address reconstruction\b",
    re.IGNORECASE,
)
DISCOVERY_MODE_RE = re.compile(
    r"\bdiscovery(?: scans?)? excludes? (?:copies (?:in|with) )?(?:MODE_PQ|UPGRADED)\b"
    r"|\bworks only for hybrid copies with (?:both )?(?:MODE_PQ|UPGRADED)\b"
    r"|\bdiscovery clients?\b.*\bincluding (?:MODE_PQ|UPGRADED) clear\b",
    re.IGNORECASE,
)
DISCOVERY_BOTH_MODES_RE = re.compile(
    r"\b(?:MODE_PQ or UPGRADED|UPGRADED or MODE_PQ) set\b"
    r"|\b(?:MODE_PQ and UPGRADED|UPGRADED and MODE_PQ) clear\b",
)
UPGRADED_RECONCILIATION_RE = re.compile(r"§7\.9,? step 3\b.*\bUpgraded event\b")
KNOWN_ADDRESS_RE = re.compile(r"\bfor known-address reconstruction\b", re.IGNORECASE)
# The v0.15.0 core rejects the two-byte 0xef01 prefix. The three-byte 0xef0100 guard belongs to v0.6.0.
OLD_MODULE_PREFIX_RE = re.compile(
    r"\b0xef0100\s+module\s+targets?\b|\bfirst\s+(?:three|3)\s+code\s+bytes\b[^.;]*\b0xef0100\b"
    r"|\bmodule\s+targets?\b[^.;]*?\b(?:start|begin)s?\s+with\s+(?:the\s+)?(?:prefix\s+)?0xef0100\b",
    re.IGNORECASE,
)
V060_SCOPE_RE = re.compile(r"\bv0\.6\.0\b", re.IGNORECASE)
SAFARI_DENOMINATOR_RE = re.compile(
    r"\b(?:eight|8)\s+Safari\s+(?:passkey\s+)?rows?\b"
    r"|(?:\b(?:\d+|one|two)\s+(?:out\s+)?of\s+(?:the\s+)?(?:eight|8)|\b\d+\s*/\s*8)\s+Safari\b",
    re.IGNORECASE,
)
STALE_SENTENCE_QUALIFIERS = {
    DISCOVERY_STATE_RE: DISCOVERY_SCOPE_RE,
    DISCOVERY_COPY_RE: None,
    DISCOVERY_MODE_RE: DISCOVERY_BOTH_MODES_RE,
    UPGRADED_RECONCILIATION_RE: KNOWN_ADDRESS_RE,
    OLD_MODULE_PREFIX_RE: V060_SCOPE_RE,
    SAFARI_DENOMINATOR_RE: None,
    FANOUT_MIGRATION_RE: None,
    FINALIZED_L1_ROOT_RE: DESTINATION_FINALITY_RE,
    ERC1271_VOUCH_RE: None,
    MODULE_PREFLIGHT_RE: DELEGATION_PREFIX_RE,
    PQSPEND_FALLBACK_RE: BASE_SCOPE_RE,
}

_OLD_CHECKS_INITCODE = r"`?18,(?:403|428)\s*(?:B|bytes?)\b`?"
GLAUX_CHECKS_INITCODE_STALE_RE = re.compile(
    rf"(?:\binitcode(?:\s+size)?(?:\s+(?:is|of|was))?(?:\s+now)?\s*[:=]?\s*{_OLD_CHECKS_INITCODE}"
    rf"|{_OLD_CHECKS_INITCODE}\s+(?:unlinked\s+)?initcode\b"
    rf"|/\s*(?=`){_OLD_CHECKS_INITCODE}"
    rf"|^\s*\|\s*`?GlauxChecks`?\s*\|(?:[^|\n]+\|)*\s*{_OLD_CHECKS_INITCODE}(?=\s*\|))"
    r"(?!`?\s+(?:at|in|from|for)\s+(?:the\s+(?:prior|previous|older)\s+(?:tag|release|build)\b|`?v0\.[34]\.0\b))",
    re.IGNORECASE,
)
HISTORICAL_EVIDENCE_HEADING_RE = re.compile(r"^##\s+Release\s+`?v0\.[34]\.0`?\s+local measurements\b")

# Retired claims that contradict the current tree: (description, pattern, exempt paths).
STALE_CLAIMS: tuple[tuple[str, re.Pattern[str], frozenset[str]], ...] = (
    (
        "stale claim that ERC-6492 is not tested end to end",
        re.compile(
            r"\bERC-6492\b(?:(?!\b(?:ERC-6492|external|third-party|public-network)\b)[^\n.;])*?"
            r"(?:not yet tested end to end|end-to-end test(?:ing|s)?\s+(?:(?:remains?|is|are)\s+)?pending)"
            r"|End-to-end ERC-6492 test(?:ing|s)?\s+(?:(?:remains?|is|are)\s+)?pending",
            re.IGNORECASE,
        ),
        frozenset(),
    ),
    (
        "ambiguous 'qualified account creation' or 'until post-quantum creation is qualified'"
        " (use 'atomic account creation'; state the standing limit)",
        re.compile(
            r"\bqualified account creation\b|until post-quantum(?: account)? creation is qualified", re.IGNORECASE
        ),
        frozenset(),
    ),
    (
        "stale GlauxChecks constructor claim (it pins EXTCODEHASH against SLH_VERIFIER_HASH)",
        re.compile(
            r"\b(?:reject|refus)(?:s|es|ing)\s+an\s+SLH\s+verifier\s+address\s+equal\s+to\b",
            re.IGNORECASE,
        ),
        frozenset({"CHANGELOG.md"}),
    ),
    (
        "stale GlauxChecks initcode 18,403 B or 18,428 B (v0.5.0: 20,685 B before constructor arguments)",
        GLAUX_CHECKS_INITCODE_STALE_RE,
        frozenset({"CHANGELOG.md"}),
    ),
    (
        "stale claim that the Specification §8 user-controlled upgrade channel is unavailable",
        UPGRADE_STALE_RE,
        frozenset({"CHANGELOG.md"}),
    ),
    (
        "stale claim that glaux does not implement ERC-7579 (opt-in Glaux7579Adapter shipped in v0.6.0)",
        re.compile(r"\bdoes not implement\s+(?:EIP-7702\s+or\s+)?ERC-7579\b", re.IGNORECASE),
        frozenset({"CHANGELOG.md"}),
    ),
    (
        "the fan-out planner can schedule a signed migration",
        FANOUT_MIGRATION_RE,
        frozenset(),
    ),
    (
        "state the destination L2 finality requirement for the keystore import",
        FINALIZED_L1_ROOT_RE,
        frozenset(),
    ),
    (
        "the EIP-8151 vouch module implements ecRecover vouches",
        ERC1271_VOUCH_RE,
        frozenset(),
    ),
    (
        "client preflight must cover the entire 0xef01 delegation prefix",
        MODULE_PREFLIGHT_RE,
        frozenset(),
    ),
    (
        "built-in pqSpend is available only while UPGRADED is clear (state the scope or name the base core)",
        PQSPEND_FALLBACK_RE,
        frozenset({"CHANGELOG.md"}),
    ),
    (
        "discovery requires ANCHORED set and both MODE_PQ and UPGRADED clear",
        DISCOVERY_STATE_RE,
        DISCOVERY_EXEMPT_DOCS,
    ),
    (
        "key-based discovery excludes migrated and upgraded copies, which require known-address reconstruction",
        DISCOVERY_COPY_RE,
        DISCOVERY_EXEMPT_DOCS,
    ),
    (
        "key-based discovery excludes candidates with MODE_PQ or UPGRADED set",
        DISCOVERY_MODE_RE,
        DISCOVERY_EXEMPT_DOCS,
    ),
    (
        "§7.9 step 2 rejects UPGRADED discovery candidates. Apply step 3 after Upgraded for known addresses.",
        UPGRADED_RECONCILIATION_RE,
        DISCOVERY_EXEMPT_DOCS,
    ),
    (
        "the v0.15.0 core rejects module targets by the 0xef01 prefix (0xef0100 belongs to v0.6.0)",
        OLD_MODULE_PREFIX_RE,
        frozenset({"CHANGELOG.md"}),
    ),
    (
        "count the Safari reports against the eight hardware matrix rows, not eight Safari passkey rows",
        SAFARI_DENOMINATOR_RE,
        frozenset({"CHANGELOG.md"}),
    ),
)

# Retired client-kit negations, enforced only once the TypeScript SDK package exists (sdk/package.json).
SDK_PACKAGE_PATH = "sdk/package.json"
SDK_VERSION_RE = re.compile(
    rf"(?<![\w/])@glaux-eth/sdk[\s`*(),:–—-]*(?:package\s+)?"
    rf"(?:(?:in\s+this\s+checkout\s+)?(?:is\s+)?(?:version\s+)?)"
    rf"(?:(?:introduced\s+in|shipped\s+in|since)\s+)?[`*]*"
    rf"v?(?P<version>{STATUS_VERSION})(?![\w+-]|\.\d)",
    re.IGNORECASE,
)
SDK_NAMED_VERSION_RE = re.compile(
    rf"(?:\bSDK(?:\s+(?:release|version))?(?:\s+is)?|^\**Version)"
    rf"\s+`?v?(?P<version>{STATUS_VERSION})(?![\w+-]|\.\d)",
    re.IGNORECASE,
)
SDK_HISTORY_BEFORE_RE = re.compile(r"\b(?:introduced\s+in|shipped\s+in|since)\s+[`*]*v?$", re.IGNORECASE)
SDK_HISTORY_AFTER_RE = re.compile(
    r"^[`*)\s]*(?:(?:release\s+)?shipped\b|(?:was\s+)?introduced\b|added\b)", re.IGNORECASE
)
SDK_RELEASE_NOTES_RE = re.compile(r"^[*]*Version\s+[^\s]+\s+adds?\b", re.IGNORECASE)
SDK_PAST_RELEASE_RE = re.compile(r"\s+shipped\s+in\s+`?v(\d+\.\d+\.\d+)\b", re.IGNORECASE)
SDK_STALE_CLAIMS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "stale claim that no public client kit exists (the TypeScript SDK ships in sdk/)",
        re.compile(
            r"\bno (?:public )?client (?:kit|SDK)\b(?!\s+(?:(?:is |has been )?published )?(?:on|to) npm\b)"
            r"|\bclient (?:kit|SDK) does not ship\b(?!\s+(?:on|to|via) npm\b)"
            r"|\bwithout a (?:public )?client (?:kit|SDK)\b"
            r"|\bexcludes? a (?:public )?client (?:kit|SDK)\b"
            r"|\b(?:public )?client (?:kit|SDK) is outside\b"
            r"|\b(?:public )?client (?:kit|SDK) sits in\s+(?:the\s+roadmap|(?:\[?`?(?:docs/)?milestones))\b"
            r"|\b(?:public )?client (?:kit|SDK) remains open\b"
            r"|\bclient (?:kit|SDK) (?:is )?on (?:the )?(?:public )?roadmap\b",
            re.IGNORECASE,
        ),
    ),
)

# First SDK version whose npm publication is recorded. Older package versions keep the npm guard inactive.
SDK_NPM_PUBLISHED = (0, 12, 0)
CLAUSE_BREAK_RE = re.compile(r"[.!?](?=\s|$)|;|,\s*(?:while|whereas|although|but)\b", re.IGNORECASE)
VERSION_TRIPLE_RE = re.compile(r"(?<![\d.])(\d+)\.(\d+)\.(\d+)(?!\d)")
# The `latest` dist-tag was promoted to that version on 2026-12-22, so an open promotion is stale as well.
_NPM_PUBLICATION = (
    r"(?:\bnpm\s+(?:(?:registry|alpha|channel|package)\s+)*(?:publication|publishing|release)\b"
    r"|\b(?:publication|publishing|release)\s+(?:of\s+[^;]{1,60}?\s+)?(?:to|on)\s+(?:the\s+)?(?:public\s+)?npm\b"
    r"|\bSDK\s+publication\b)"
)
_LATEST_PROMOTION = (
    r"(?:\bpromot(?:ion|ing)\s+(?:of\s+)?(?:(?:the|npm|SDK|@glaux-eth/sdk|0\.12\.0\s+to)\s+)*latest\b"
    r"(?!\s+(?:release|version|candidate|build|commit)\b)"
    r"|\blatest\s+(?:dist-tag\s+)?promotion\b)"
)
_NPM_OPEN = (
    r"(?:pending|open|outstanding|planned|incomplete|unpublished|a\s+publication-stage\s+item"
    r"|not\s+(?:yet\s+)?(?:complete|completed|done|published))\b"
)
# Stop at another predicate or contrast so each status is checked against its own subject.
_NPM_BOUNDARY = r"\b(?:is|are|was|were|has|have|while|whereas|although|but)\b"
_NOT_PUBLISHED = r"(?:unpublished|(?:not|never)\s+(?:(?:yet|currently|been)\s+)*published)"
SDK_NPM_PENDING_RE = re.compile(
    rf"{_NPM_PUBLICATION}(?:(?!{_NPM_BOUNDARY})[^;]){{0,120}}?"
    rf"\b(?:remains?|is|are|stays?)\s+(?:(?:still|currently)\s+)?{_NPM_OPEN}"
    rf"|{_NPM_PUBLICATION}(?:\s*\([^)]*\))?\s*[:|(–—-]+\s*{_NPM_OPEN}"
    r"|\b(?:pending|open|outstanding|planned|awaits?|awaiting)\s+"
    rf"(?:(?:the|its|first|SDK|@glaux-eth/sdk|v?\d+\.\d+\.\d+)\s+)*{_NPM_PUBLICATION}"
    r"|(?:@glaux-eth/sdk|\bSDK\b|(?<![\w.])0\.12\.0\b)"
    r"(?:(?!\b(?:that|which|whose|if|when)\b)[^;|]){0,60}?"
    rf"\b(?:is|are|was|remains?|stays?|has|have)\s+(?:(?:still|currently)\s+)?{_NOT_PUBLISHED}\b"
    rf"|\b(?:{_NOT_PUBLISHED}|not\s+(?:(?:yet|currently)\s+)?available)\s+(?:on|to)\s+(?:the\s+)?npm\b"
    r"|\bno\s+(?:public\s+)?(?:client\s+)?(?:SDK|package)\b[^;]{0,40}?\bpublished\s+(?:on|to)\s+(?:the\s+)?npm\b"
    rf"|{_LATEST_PROMOTION}(?:(?!{_NPM_BOUNDARY})[^;]){{0,120}}?"
    rf"\b(?:remains?|is|are|stays?)\s+(?:(?:still|currently)\s+)?{_NPM_OPEN}"
    rf"|{_LATEST_PROMOTION}\s*[:|(–—-]+\s*{_NPM_OPEN}"
    rf"|\b(?:pending|open|outstanding|planned|awaits?|awaiting)\s+(?:(?:the|its|npm)\s+)*{_LATEST_PROMOTION}"
    r"|\blatest\b[^;]{0,40}?\b(?:points?\s+to|serves?|remains?\s+(?:at|on)|stays?\s+(?:at|on))\s+0\.1\.0-alpha\.0\b",
    re.IGNORECASE,
)

# The network list of a planned-creation sentence, up to a semicolon or a contrasting clause.
PLANNED_CREATION_RE = re.compile(
    r"\bcreation\s+(?:is|remains)\s+(?:(?:currently|also)\s+)?planned\s+(?:on|for|across)\b"
    r"(?P<networks>(?:(?!\b(?:while|whereas|but|although)\b)[^;])*)",
    re.IGNORECASE,
)
OPTIMISM_MAINNET_RE = re.compile(r"\b(?i:Optimism)\b(?!\s+Sepolia\b)|\bOP\b(?!\s+(?:Sepolia|Stack)\b)")

PUBLIC_ABI_COUNT_RE = re.compile(r"\bPublic ABI functions \(13\)")
THIRTEENTH_ABI_FUNCTION_RE = re.compile(r"\bthirteenth\s+(?:public\s+)?ABI\s+function\b", re.IGNORECASE)

# The k2 candidate is local until its manifest records a chain. Only nouns that name the core may separate the
# version from the predicate, so "the v0.15.0 core checks that a module is deployed" does not match.
K2_MANIFEST_PATH = "deploy/glaux-k2-testnet-candidate.json"
_K2_SUBJECT = (
    r"(?:\bk2\b|\bv0\.15\.0\b)\)?"
    r"(?:\s+(?:core|candidate|contracts?|cut|build|baseline|implementation|release|deployment|addresses|Glaux\w*)\b"
    r"|\s*\([^()]*\)){0,5}"
)
K2_DEPLOYED_RE = re.compile(
    rf"{_K2_SUBJECT}(?:,\s+which)?\s+"
    r"(?:(?:is|are|was|were|has\s+been|have\s+been|remains?)\s+"
    r"(?:(?:now|also|already|currently|both|fully|still)\s+){0,2}(?:live|deployed|broadcast)|went\s+live)\b"
    rf"|^(?:[-+]\s+)?(?:(?:the|frozen|current|local|live|six)\s+){{0,3}}{_K2_SUBJECT}"
    r"(?:\s+(?:runs|live|deployed|broadcast))?\s+(?:on|across)\s+"
    r"(?:(?!(?:local|simulated|no)\b)[\w-]+\s+){0,5}(?:Sepolia|testnets?)\b"
    r"|\b(?:live|deployed)\s+(?:(?:the|six|glaux|frozen|core|candidate|contracts?|testnet|Sepolia|pre-canonical)\s+)"
    r"{0,4}\(?(?:k2|v0\.15\.0)\b"
    rf"|{_K2_SUBJECT}\s*\|\s*(?:live|deployed|broadcast)\s*(?:\||(?:on|to|across)\b)",
    re.IGNORECASE,
)
K2_CONDITIONAL_RE = re.compile(
    r"\b(?:no|not|never|once|when|until|before|after|if|unless|whether)\b[^,;|]*$", re.IGNORECASE
)
K2_LOCAL_RE = re.compile(
    r"^(?:(?!\b(?:Sepolia|testnets?)\b)[^,;|])*\b(?:local(?:ly)?|anvil|simulated)\b", re.IGNORECASE
)

README_REQUIRED_TOKENS: tuple[str, ...] = (
    "COLD_HASH",
    "CHECKS_HASH",
    "BUILDING.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "docs/licences.md",
    "docs/threat-model.md",
    "docs/recovery-walkthrough.md",
    "docs/evidence.md",
    "docs/client-guidance.md",
    "docs/comparison.md",
    "docs/milestones.md",
    "docs/faq.md",
    "glaux-eth@protonmail.com",
    "[@bernalli](https://github.com/bernalli)",
)


@dataclass(frozen=True)
class Finding:
    code: str
    path: str
    line: int
    message: str

    def format(self) -> str:
        return f"[{self.code}] {self.path}:{self.line}: {self.message}"


def _strip_fences(lines: list[str]) -> list[tuple[int, str]]:
    """Return 1-based (line_no, text) tuples outside fenced code blocks."""
    out: list[tuple[int, str]] = []
    fence: str | None = None
    for idx, line in enumerate(lines, start=1):
        stripped = line.lstrip()
        if fence is None:
            if stripped.startswith("```") or stripped.startswith("~~~"):
                fence = stripped[:3]
                continue
            out.append((idx, line))
        elif stripped.startswith(fence):
            fence = None
    return out


def _strip_inline_code(line: str) -> str:
    # Keep a nonempty link label while hiding literal Markdown in code spans.
    return CODE_SPAN_RE.sub(" ", line)


def _strip_links_for_spec_scan(line: str) -> str:
    return re.sub(r"\[[^\]]*\]\([^)]*\)", "", line)


def _slugify_heading(raw_heading: str) -> str:
    text = raw_heading.strip()
    text = re.sub(r"\s+#+\s*$", "", text)
    text = re.sub(r"!\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)

    def strip_emphasis(prose: str) -> str:
        return re.sub(r"(?<!\w)(_+)(.+?)\1(?!\w)", r"\2", prose)

    parts = []
    end = 0
    for span in CODE_SPAN_RE.finditer(text):
        parts.extend((strip_emphasis(text[end : span.start()]), span[2]))
        end = span.end()
    text = "".join(parts) + strip_emphasis(text[end:])
    text = text.lower()
    text = re.sub(r"[^\w\s-]", "", text)
    text = re.sub(r"\s", "-", text)
    return text


def _collect_headings(path: Path) -> set[str]:
    slugs: set[str] = set()
    lines = path.read_text(encoding="utf-8").splitlines()
    for _, line in _strip_fences(lines):
        match = HEADING_RE.match(line)
        if not match:
            continue
        base = _slugify_heading(match.group(2))
        if not base:
            continue
        slug = base
        count = 0
        while slug in slugs:
            count += 1
            slug = f"{base}-{count}"
        slugs.add(slug)
    return slugs


def _latest_changelog_version(repo_root: Path) -> str | None:
    changelog = repo_root / "CHANGELOG.md"
    if not changelog.is_file():
        return None
    for _, line in _strip_fences(changelog.read_text(encoding="utf-8").splitlines()):
        match = CHANGELOG_VERSION_RE.match(line)
        if match:
            return match.group(1)
    return None


def _check_changelog_links(repo_root: Path, latest_version: str | None) -> list[Finding]:
    if latest_version is None:
        return []
    path = repo_root / "CHANGELOG.md"
    lines = _strip_fences(path.read_text(encoding="utf-8").splitlines())
    releases = {match[1] for _, line in lines if (match := CHANGELOG_VERSION_RE.match(line))}
    counts: dict[str, int] = {}
    for _, line in lines:
        if match := REFERENCE_DEFINITION_RE.fullmatch(line):
            label = match[1].casefold()
            counts[label] = counts.get(label, 0) + 1
    definitions: dict[str, list[tuple[int, str]]] = {}
    for line_no, line in reversed(lines):
        if not line.strip():
            continue
        match = REFERENCE_DEFINITION_RE.fullmatch(line)
        if match is None:
            break
        definitions.setdefault(match[1].casefold(), []).append((line_no, match[2]))

    def https_path(label: str) -> str | None:
        entries = definitions.get(label, [])
        if len(entries) != 1 or counts[label] != 1:
            return None
        try:
            url = urlsplit(entries[0][1])
        except ValueError:
            return None
        return url.path if url.scheme == "https" and url.netloc else None

    problems = []
    missing = sorted(f"[{version}]" for version in releases if https_path(version) is None)
    if missing:
        problems.append(f"expected one HTTPS reference definition for {', '.join(missing)}")
    expected = f"/compare/v{latest_version}...HEAD"
    if not (https_path("unreleased") or "").endswith(expected):
        problems.append(f"[Unreleased] must link to {expected}")
    if not problems:
        return []
    footer = definitions.get("unreleased") or [entry for entries in definitions.values() for entry in entries]
    return [Finding("CHANGELOG_LINKS", path.name, min((line for line, _ in footer), default=1), ". ".join(problems))]


def _has_non_canonical_lock(repo_root: Path) -> bool:
    lock_path = repo_root / "codehash.lock"
    if not lock_path.is_file():
        return False
    data = json.loads(lock_path.read_text(encoding="utf-8"))
    return any(entry.get("canonical") is False for entry in data.get("contracts", []))


def _markdown_files(repo_root: Path) -> list[Path]:
    files: list[Path] = []
    for candidate in sorted(repo_root.glob("*.md")):
        if candidate.is_file():
            files.append(candidate)
    docs_dir = repo_root / "docs"
    if docs_dir.is_dir():
        files.extend(sorted(p for p in docs_dir.rglob("*.md") if p.is_file()))
    for candidate in (repo_root / "sdk/README.md", repo_root / "lib/VENDORED.md"):
        if candidate.is_file():
            files.append(candidate)
    files.extend(sorted(p for p in (repo_root / "apps").rglob("*.md") if p.is_file()))
    files.extend(sorted(p for p in (repo_root / "test").rglob("README.md") if p.is_file()))
    return files


def _markdown_section(lines: list[str], title: str) -> tuple[int, list[str]] | None:
    """Return the heading line and body lines of the first `## title` section outside code fences."""
    start: int | None = None
    body: list[str] = []
    for line_no, line in _strip_fences(lines):
        match = HEADING_RE.match(line)
        if start is None:
            if match and len(match[1]) == 2 and match[2].strip() == title:
                start = line_no
            continue
        if match and len(match[1]) <= 2:
            break
        body.append(line)
    return None if start is None else (start, body)


def _link_targets(text: str) -> set[str]:
    targets = set()
    for match in LINK_RE.finditer(_strip_inline_code(text)):
        target = match[1]
        targets.add(target[2:] if target.startswith("./") else target)
    return targets


def _check_readme_status(repo_root: Path, latest_version: str, non_canonical: bool) -> list[Finding]:
    """README.md#status is the single current-release assertion."""
    rel = "README.md"
    path = repo_root / rel
    if not path.is_file():
        return [Finding("MISSING_DOC", rel, 1, "expected documentation file README.md is missing")]
    section = _markdown_section(path.read_text(encoding="utf-8").splitlines(), README_STATUS_TITLE)
    if section is None:
        return [Finding("README_STATUS", rel, 1, f"README.md needs a '## {README_STATUS_TITLE}' section")]
    line_no, body = section
    text = " ".join(body)
    findings: list[Finding] = []
    version = RELEASE_VERSION_RE.search(text)
    if version is None or version[1] != latest_version:
        found = f"v{version[1]}" if version else "no release"
        findings.append(
            Finding(
                "STATUS_VERSION_DRIFT",
                rel,
                line_no,
                f"## Status must name the latest release v{latest_version} first (found {found})",
            )
        )
    targets = {target.partition("#")[0] for target in _link_targets(text)}
    for required in README_STATUS_LINKS:
        if required not in targets:
            findings.append(Finding("README_STATUS_LINK", rel, line_no, f"## Status must link to {required}"))
    if non_canonical and not (AUDIT_PENDING_RE.search(text) and FUNDS_PROHIBITION_RE.search(text)):
        findings.append(
            Finding(
                "README_STATUS_DISCLOSURE",
                rel,
                line_no,
                "## Status must say the external audit is pending and not to hold real funds (canonical: false)",
            )
        )
    return findings


def _check_security_policy(repo_root: Path, non_canonical: bool) -> list[Finding]:
    """SECURITY.md keeps the disclosure contact and one audit and mainnet policy."""
    rel = "SECURITY.md"
    path = repo_root / rel
    if not path.is_file():
        return [Finding("MISSING_DOC", rel, 1, "expected documentation file SECURITY.md is missing")]
    lines = _strip_fences(path.read_text(encoding="utf-8").splitlines())
    findings: list[Finding] = []
    if not any(CONTACT_EMAIL in line for _, line in lines):
        findings.append(Finding("SECURITY_POLICY", rel, 1, f"missing disclosure contact {CONTACT_EMAIL}"))
    if not any(AUDIT_HEADING_RE.match(line) for _, line in lines):
        findings.append(Finding("SECURITY_POLICY", rel, 1, "missing audit and mainnet policy section"))
    if non_canonical:
        warnings = [line_no for line_no, line in _markdown_prose_blocks(lines) if FUNDS_PROHIBITION_RE.search(line)]
        if not warnings:
            findings.append(Finding("SECURITY_POLICY", rel, 1, "audit policy must say not to hold real funds"))
        elif len(warnings) > 1:
            findings.append(
                Finding(
                    "SECURITY_POLICY",
                    rel,
                    warnings[1],
                    f"real-funds warning repeated {len(warnings)} times; keep one audit and mainnet policy",
                )
            )
    return findings


def _check_comparison_status_link(repo_root: Path) -> list[Finding]:
    rel = "docs/comparison.md"
    path = repo_root / rel
    if not path.is_file():
        return [Finding("MISSING_DOC", rel, 1, "expected documentation file docs/comparison.md is missing")]
    lines = _strip_fences(path.read_text(encoding="utf-8").splitlines())
    if any(COMPARISON_STATUS_LINK in _link_targets(line) for _, line in lines):
        return []
    return [Finding("COMPARISON_STATUS_LINK", rel, 1, f"comparison must link to {COMPARISON_STATUS_LINK}")]


def _historical_release_lines(lines: list[tuple[int, str]], latest_version: str | None) -> set[int]:
    """Track only explicitly named older release sections and their subsections."""
    depth = 0
    historical = set()
    for line_no, line in lines:
        heading = HEADING_RE.match(line)
        if heading:
            level = len(heading[1])
            if level <= depth:
                depth = 0
            match = HISTORICAL_RELEASE_HEADING_RE.match(heading[2])
            if not depth and match and latest_version is not None:
                version = next(group for group in match.groups() if group is not None)
                if tuple(map(int, re.findall(r"\d+", version)[:3])) < tuple(map(int, latest_version.split("."))):
                    depth = level
        if depth:
            historical.add(line_no)
    return historical


def _check_status_blocks(
    repo_root: Path,
    md_files: list[Path],
    latest_version: str | None,
    non_canonical: bool,
) -> list[Finding]:
    findings: list[Finding] = []
    if latest_version is None:
        findings.append(
            Finding("STATUS_VERSION_DRIFT", "CHANGELOG.md", 1, "missing released version heading [X.Y.Z]"),
        )
        return findings

    version_tag = f"v{latest_version}"
    unreleased_re = re.compile(
        UNRELEASED_VERSION_TEMPLATE.format(version=re.escape(latest_version)),
        re.IGNORECASE,
    )
    findings.extend(_check_readme_status(repo_root, latest_version, non_canonical))
    findings.extend(_check_security_policy(repo_root, non_canonical))
    findings.extend(_check_comparison_status_link(repo_root))

    for path in md_files:
        rel = path.relative_to(repo_root).as_posix()
        if rel == "CHANGELOG.md":
            continue
        lines = _strip_fences(path.read_text(encoding="utf-8").splitlines())
        historical = _historical_release_lines(lines, latest_version)
        for idx, line in lines:
            if rel.startswith("docs/") and GUIDE_STATUS_BANNER_RE.match(line):
                findings.append(
                    Finding(
                        "STATUS_BANNER",
                        rel,
                        idx,
                        "release status belongs in README.md#status; keep only point-of-use technical limits here",
                    ),
                )
            if unreleased_re.search(line):
                findings.append(
                    Finding(
                        "UNRELEASED_CURRENT_VERSION",
                        rel,
                        idx,
                        f"latest release {version_tag} is described as unreleased",
                    ),
                )

        for start, block in _markdown_prose_blocks(lines):
            for match in STATUS_SECTION_VERSION_RE.finditer(block):
                found_version = next(group for group in match.groups() if group is not None)
                line_no = start + block.count("\n", 0, match.start())
                frozen_size = found_version == "0.6.0" and re.match(
                    r"\s+(?:account\s+)?runtimes?\b", block[match.end():]
                )
                if found_version != latest_version and line_no not in historical and not frozen_size:
                    findings.append(Finding(
                        "STATUS_VERSION_DRIFT", rel, line_no,
                        f"stale v{found_version} status statement found (expected {version_tag})",
                    ))

    return findings


def _check_links_and_spec_refs(repo_root: Path, md_files: list[Path]) -> list[Finding]:
    findings: list[Finding] = []
    heading_cache: dict[Path, set[str]] = {}
    root_resolved = repo_root.resolve()

    for path in md_files:
        rel = path.relative_to(repo_root).as_posix()
        lines = path.read_text(encoding="utf-8").splitlines()
        for line_no, raw_line in _strip_fences(lines):
            clean_line = _strip_inline_code(raw_line)
            for match in LINK_RE.finditer(clean_line):
                target = match.group(1)
                if target.startswith(("http://", "https://", "mailto:")):
                    continue
                if target.startswith("#"):
                    target_path = path
                    anchor = target[1:]
                else:
                    file_part, _, anchor = target.partition("#")
                    target_path = (path.parent / file_part).resolve()
                    try:
                        target_path.relative_to(root_resolved)
                    except ValueError:
                        findings.append(
                            Finding("BROKEN_LINK", rel, line_no, f"link escapes repository root: {target}"),
                        )
                        continue
                    if not target_path.exists():
                        findings.append(Finding("BROKEN_LINK", rel, line_no, f"missing link target: {target}"))
                        continue
                if anchor and target_path.is_file() and target_path.suffix == ".md":
                    if target_path not in heading_cache:
                        heading_cache[target_path] = _collect_headings(target_path)
                    if anchor not in heading_cache[target_path]:
                        findings.append(
                            Finding("BROKEN_ANCHOR", rel, line_no, f"missing anchor #{anchor} in {target}"),
                        )

            if not HEADING_RE.match(raw_line):
                spec_scan_line = _strip_links_for_spec_scan(clean_line)
                for spec_match in SPEC_REF_RE.finditer(spec_scan_line):
                    findings.append(
                        Finding(
                            "UNLINKED_SPEC_REF",
                            rel,
                            line_no,
                            f"unlinked specification reference {spec_match.group(0)}",
                        ),
                    )

    return findings


def _check_solidity_spec_refs(repo_root: Path) -> list[Finding]:
    spec = repo_root / "docs/spec/README.md"
    if not spec.is_file():
        return []
    valid_refs = {
        ref[0]
        for _, line in _strip_fences(spec.read_text(encoding="utf-8").splitlines())
        for link in MARKDOWN_LINK_TEXT_RE.finditer(line)
        if link[2].startswith("spec-part-") and "#" in link[2]
        for ref in SPEC_REF_RE.finditer(link[1])
    }
    findings = []
    for path in sorted((repo_root / "src").rglob("*.sol")):
        source = path.read_text(encoding="utf-8")
        for token in SOLIDITY_TOKEN_RE.finditer(source):
            if token["comment"] is None:
                continue
            for ref in SPEC_REF_RE.finditer(token["comment"]):
                if ref[0] not in valid_refs:
                    line_no = source.count("\n", 0, token.start() + ref.start()) + 1
                    findings.append(
                        Finding("UNKNOWN_SPEC_REF", path.relative_to(repo_root).as_posix(), line_no,
                                f"{ref[0]} is missing from docs/spec/README.md")
                    )
    return findings


def _check_glossary(repo_root: Path) -> list[Finding]:
    rel = "docs/glossary.md"
    path = repo_root / rel
    if not path.is_file():
        return [Finding("MISSING_DOC", rel, 1, "expected glossary")]
    findings: list[Finding] = []
    letter = ""
    seen: set[str] = set()
    for line_no, line in _strip_fences(path.read_text(encoding="utf-8").splitlines()):
        match = HEADING_RE.match(line)
        if not match or (line_no == 1 and line == "# Glossary"):
            continue
        level, title = match.groups()
        title = title.strip().casefold()
        if level == "##" and re.fullmatch("[a-z]", title):
            letter = title
        elif level != "###" or len(title) < 2 or title[:1] != letter:
            findings.append(Finding("GLOSSARY_STRUCTURE", rel, line_no, "expected a letter section or matching term"))
        if title in seen:
            findings.append(Finding("GLOSSARY_STRUCTURE", rel, line_no, "duplicate glossary heading"))
        seen.add(title)
    return findings


def _check_leaks(repo_root: Path, md_files: list[Path]) -> list[Finding]:
    findings: list[Finding] = []
    scan_paths = list(md_files)
    workflows_dir = repo_root / ".github/workflows"
    if workflows_dir.is_dir():
        workflows = (p for p in workflows_dir.iterdir() if p.is_file() and p.suffix in (".yml", ".yaml"))
        scan_paths.extend(sorted(workflows))
    tools_dir = repo_root / ".github/tools"
    if tools_dir.is_dir():
        for py_file in sorted(tools_dir.glob("*.py")):
            if py_file.name != "test_check_docs_consistency.py":
                scan_paths.append(py_file)

    for path in scan_paths:
        rel = path.relative_to(repo_root).as_posix()
        for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if path.suffix in (".md", ".yml", ".yaml") and PROSE_LEAK_RE.search(line):
                findings.append(Finding("FORBIDDEN_INTERNAL_LEAK", rel, line_no, "private path or review reference"))
            for label, pattern in LEAK_PATTERNS:
                if pattern.search(line):
                    findings.append(
                        Finding(
                            "FORBIDDEN_INTERNAL_LEAK",
                            rel,
                            line_no,
                            f"forbidden {label} matched ({pattern.pattern})",
                        ),
                    )
    return findings


def _check_factual_regressions(repo_root: Path) -> list[Finding]:
    findings: list[Finding] = []

    three_only_patterns: tuple[tuple[str, re.Pattern[str]], ...] = (
        (
            "fourth key presented only as post-creation addition",
            re.compile(r"add a fourth key as a spare after creation", re.IGNORECASE),
        ),
        (
            "fourth key presented only as post-creation addition",
            re.compile(r"add a fourth classical key after creating", re.IGNORECASE),
        ),
        ("three-only creation instruction", re.compile(r"Choose three supported keys\.")),
        ("three-only key choice heading", re.compile(r"How should I choose my three keys\?")),
        ("three-only creation claim", re.compile(r"An account starts with three keys and can add", re.I)),
        ("birth conflated with ADD", re.compile(r"fourth slot never activates without two valid current", re.I)),
    )
    for rel in ("README.md", "docs/overview.md", "docs/faq.md", "docs/concepts.md", "docs/primitives.md"):
        path = repo_root / rel
        if not path.is_file():
            continue
        for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            for desc, pattern in three_only_patterns:
                if pattern.search(line):
                    findings.append(Finding("FACTUAL_REGRESSION", rel, line_no, desc))

    spec_part_1 = repo_root / "docs/spec/spec-part-01.md"
    if spec_part_1.is_file():
        lines = spec_part_1.read_text(encoding="utf-8").splitlines()
        in_requirements = False
        section_lines = []
        section_line = 1
        for line_no, line in _strip_fences(lines):
            if HEADING_RE.match(line):
                if in_requirements:
                    break
                in_requirements = line.strip() == "### 1.2 Requirements"
                if in_requirements:
                    section_line = line_no
            elif in_requirements:
                section_lines.append(line)
        items = re.split(r"^\d+\.\s+", "\n".join(section_lines), flags=re.M)[1:]
        required = (
            r"\b(?:3|three) or (?:4|four) seats?\b.*?\bat creation\b",
            r"\b(?:creation|birth) proof\b",
            r"(?:\bafter creation\b.*\bADD\b|\bADD\b.*\blater\b)",
            r"\b(?:two|2) (?:valid |current |classical )*(?:votes|signatures)\b",
            r"\bincoming (?:possession )?proof\b",
        )
        if not any(all(re.search(rule, " ".join(item.split())) for rule in required) for item in items):
            findings.append(
                Finding(
                    "FACTUAL_REGRESSION",
                    "docs/spec/spec-part-01.md",
                    section_line,
                    "§1.2 requirements must distinguish 4th key registration at creation vs ADD",
                ),
            )

    readme = repo_root / "README.md"
    if readme.is_file():
        r_text = readme.read_text(encoding="utf-8")
        r_lower = r_text.lower()
        if "immediately" not in r_lower or "updateandspend" not in r_lower:
            findings.append(
                Finding(
                    "FACTUAL_REGRESSION",
                    "README.md",
                    1,
                    "README must state both immediate and deferred (updateAndSpend) delivery choices",
                ),
            )
        if "single compromise domain" not in r_lower and "one compromise domain" not in r_lower:
            findings.append(
                Finding(
                    "FACTUAL_REGRESSION",
                    "README.md",
                    1,
                    "README must state correlated daily keys on one device/sync account form one compromise domain",
                ),
            )
        if "single device cannot drain" in r_lower:
            findings.append(
                Finding(
                    "FACTUAL_REGRESSION",
                    "README.md",
                    1,
                    "unqualified 'single device cannot drain' claim violates correlated-key boundary",
                ),
            )
        if "a+b" not in r_lower or "c+d" not in r_lower:
            findings.append(
                Finding(
                    "README_MANDATORY_DISCLOSURE",
                    "README.md",
                    1,
                    "README must include the concrete A+B (daily) and C+D (independent exit) explanation",
                ),
            )
        for token in README_REQUIRED_TOKENS:
            if token not in r_text:
                findings.append(
                    Finding(
                        "README_MANDATORY_DISCLOSURE",
                        "README.md",
                        1,
                        f"README missing required disclosure or navigation token: {token}",
                    ),
                )

    for rel in ("README.md", "docs/overview.md", "docs/client-guidance.md", "docs/recovery-walkthrough.md"):
        page = repo_root / rel
        if page.is_file():
            lines = _strip_fences(page.read_text(encoding="utf-8").splitlines())
            text = " ".join(line.lower() for _, line in lines)
            full_chain_scan = re.search(r"\bfull[- ]chain\s+(?:`topic0`|topic0)\s+scan\b", text)
            if "account address" not in text or "birthsegment" not in text or not full_chain_scan:
                findings.append(
                    Finding(
                        "FACTUAL_REGRESSION",
                        rel,
                        1,
                        "explain recovery with a known locator and full-chain topic0 discovery",
                    )
                )

    for rel in ("README.md", "docs/multichain.md", "docs/faq.md"):
        path = repo_root / rel
        if not path.is_file():
            continue
        for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if "from chain data alone" in line.lower() and (
                "address" not in line.lower() and "birthsegment" not in line.lower() and "creation" not in line.lower()
            ):
                findings.append(
                    Finding(
                        "FACTUAL_REGRESSION",
                        rel,
                        line_no,
                        "unqualified 'from chain data alone' omits address/creation-data precondition",
                    ),
                )

    return findings


def _check_competitor_names(repo_root: Path) -> list[Finding]:
    """Keep named comparisons off the two entry pages, including code and link destinations."""
    findings: list[Finding] = []
    for rel in ("README.md", "docs/overview.md"):
        page = repo_root / rel
        if not page.is_file():
            continue
        text = MARKDOWN_EMPHASIS_RE.sub("", page.read_text(encoding="utf-8"))
        for match in COMPETITOR_RE.finditer(text):
            line = text.count("\n", 0, match.start()) + 1
            message = f"move the named comparison with {match[0]!r} to docs/comparison.md"
            findings.append(Finding("COMPETITOR_NAME", rel, line, message))
    return findings


def _check_author_voice(repo_root: Path, md_files: list[Path]) -> list[Finding]:
    """Enforce impersonal third-person voice across public markdown prose."""
    findings: list[Finding] = []
    for path in md_files:
        rel = path.relative_to(repo_root).as_posix()
        lines = _strip_fences(path.read_text(encoding="utf-8").splitlines())
        references = {m[1].casefold() for _, line in lines if (m := REFERENCE_DEFINITION_RE.fullmatch(line))}
        for line_no, raw_line in lines:
            if REFERENCE_DEFINITION_RE.fullmatch(raw_line):
                continue
            clean = _strip_inline_code(raw_line)
            clean = MARKDOWN_LINK_TEXT_RE.sub(r"\1", clean)
            if references:
                clean = REFERENCE_LINK_RE.sub(lambda m: m[1] if m[2].casefold() in references else m[0], clean)
            clean = URL_RE.sub(" ", clean)
            clean = MARKDOWN_EMPHASIS_RE.sub("", clean)
            for match in AUTHOR_VOICE_RE.finditer(clean):
                findings.append(
                    Finding(
                        "AUTHOR_VOICE",
                        rel,
                        line_no,
                        f"first-person plural voice '{match.group(0)}' violates impersonal documentation style",
                    ),
                )
    return findings


def _markdown_prose_blocks(lines: list[tuple[int, str]]) -> list[tuple[int, str]]:
    """Keep soft wraps together while preserving Markdown block boundaries and line numbers."""
    blocks: list[tuple[int, str]] = []
    start = previous = 0
    paragraph: list[str] = []
    for line_no, raw_line in lines:
        line = raw_line.strip()
        standalone = bool(MARKDOWN_STANDALONE_LINE_RE.match(line))
        starts_item = bool(MARKDOWN_LIST_ITEM_RE.match(line))
        if paragraph and (line_no != previous + 1 or not line or standalone or starts_item):
            blocks.append((start, "\n".join(paragraph)))
            paragraph.clear()
        if standalone:
            blocks.append((line_no, line))
        elif line:
            if not paragraph:
                start = line_no
            paragraph.append(line)
        previous = line_no
    if paragraph:
        blocks.append((start, "\n".join(paragraph)))
    return blocks


def _prose_sentences(
    lines: list[tuple[int, str]], break_re: re.Pattern[str] = SENTENCE_BREAK_RE
) -> list[tuple[int, str]]:
    sentences = []
    for line_no, block in _markdown_prose_blocks(lines):
        prose = MARKDOWN_LINK_TEXT_RE.sub(
            lambda match: match[1] + "\n" * (match[0].count("\n") - match[1].count("\n")), block
        )
        start = 0
        for boundary in (*break_re.finditer(prose), None):
            end = boundary.start() if boundary else len(prose)
            raw = prose[start:end]
            if raw.strip():
                offset = start + len(raw) - len(raw.lstrip())
                sentences.append((line_no + prose.count("\n", 0, offset), prose[offset:end]))
            if boundary:
                start = boundary.end()
    return sentences


def _check_sdk_versions(repo_root: Path, md_files: list[Path], latest_version: str | None) -> list[Finding]:
    package = repo_root / SDK_PACKAGE_PATH
    if not package.is_file():
        return []
    version = json.loads(package.read_text(encoding="utf-8")).get("version")
    if not isinstance(version, str) or not re.fullmatch(STATUS_VERSION, version):
        return [Finding("SDK_VERSION_DRIFT", SDK_PACKAGE_PATH, 1, "missing or invalid package version")]

    findings = []
    for path in md_files:
        rel = path.relative_to(repo_root).as_posix()
        if rel in {"CHANGELOG.md", "SECURITY.md"}:
            continue
        lines = _strip_fences(path.read_text(encoding="utf-8").splitlines())
        historical = _historical_release_lines(lines, latest_version)
        for line_no, sentence in _prose_sentences(lines):
            if line_no in historical or SDK_RELEASE_NOTES_RE.match(sentence):
                continue
            matches = {m.span("version"): m for m in SDK_NAMED_VERSION_RE.finditer(sentence)}
            matches.update({m.span("version"): m for m in SDK_VERSION_RE.finditer(sentence)})
            for match in matches.values():
                found = match["version"]
                if found == version:
                    continue
                before = sentence[:match.start("version")]
                after = sentence[match.end():]
                if SDK_HISTORY_BEFORE_RE.search(before) or SDK_HISTORY_AFTER_RE.match(after):
                    continue
                findings.append(Finding(
                    "SDK_VERSION_DRIFT", rel, line_no + before.count("\n"),
                    f"SDK {found} is out of date (sdk/package.json: {version})",
                ))
    return findings


def _plain_prose(text: str) -> str:
    return " ".join(MARKDOWN_EMPHASIS_RE.sub("", text).split())


def _current_lines(rel: str, lines: list[tuple[int, str]]) -> list[tuple[int, str]]:
    """Drop the released sections of CHANGELOG.md, which record past states."""
    if rel != "CHANGELOG.md":
        return lines
    released = (index for index, (_, line) in enumerate(lines) if CHANGELOG_VERSION_RE.match(line))
    return lines[:next(released, len(lines))]


def _check_sdk_npm_status(repo_root: Path, md_files: list[Path]) -> list[Finding]:
    """Reject claims that the published SDK still awaits npm publication."""
    package = repo_root / SDK_PACKAGE_PATH
    if not package.is_file():
        return []
    # _check_sdk_versions reports a missing or invalid version.
    version = VERSION_TRIPLE_RE.match(str(json.loads(package.read_text(encoding="utf-8")).get("version")))
    if version is None or tuple(map(int, version.groups())) < SDK_NPM_PUBLISHED:
        return []
    findings = []
    for path in md_files:
        rel = path.relative_to(repo_root).as_posix()
        lines = _current_lines(rel, _strip_fences(path.read_text(encoding="utf-8").splitlines()))
        for line_no, raw_clause in _prose_sentences(lines, CLAUSE_BREAK_RE):
            clause = _plain_prose(raw_clause)
            # A clause about a later version can accurately say that its publication is open.
            if any(tuple(map(int, found)) > SDK_NPM_PUBLISHED for found in VERSION_TRIPLE_RE.findall(clause)):
                continue
            if SDK_NPM_PENDING_RE.search(clause):
                findings.append(Finding(
                    "SDK_NPM_STATUS", rel, line_no,
                    "@glaux-eth/sdk 0.12.0 is published on npm and promoted to latest; neither step remains open",
                ))
    return findings


def _check_planned_networks(repo_root: Path, md_files: list[Path]) -> list[Finding]:
    """Keep Optimism mainnet out of planned account-creation network lists."""
    findings = []
    for path in md_files:
        rel = path.relative_to(repo_root).as_posix()
        lines = _current_lines(rel, _strip_fences(path.read_text(encoding="utf-8").splitlines()))
        for line_no, sentence in _prose_sentences(lines):
            planned = PLANNED_CREATION_RE.search(_plain_prose(sentence))
            if planned and OPTIMISM_MAINNET_RE.search(planned["networks"]):
                findings.append(Finding(
                    "PLANNED_NETWORK_DRIFT", rel, line_no,
                    "planned account creation covers Ethereum, Base, and Arbitrum, not Optimism mainnet",
                ))
    return findings


def _check_public_abi_ordinal(repo_root: Path) -> list[Finding]:
    """With 13 public ABI functions listed, a further one would be the fourteenth."""
    listing = repo_root / "docs/spec/spec-part-02.md"
    if not listing.is_file():
        return []
    if not PUBLIC_ABI_COUNT_RE.search(_plain_prose(listing.read_text(encoding="utf-8"))):
        return []
    findings = []
    for path in sorted((repo_root / "docs/spec").rglob("*.md")):
        lines = _strip_fences(path.read_text(encoding="utf-8").splitlines())
        for line_no, sentence in _prose_sentences(lines):
            if THIRTEENTH_ABI_FUNCTION_RE.search(_plain_prose(sentence)):
                findings.append(Finding(
                    "SPEC_ABI_COUNT", path.relative_to(repo_root).as_posix(), line_no,
                    "'thirteenth ABI function' contradicts the 13 public ABI functions listed in §5.10",
                ))
    return findings


def _check_k2_deployment_claims(repo_root: Path, md_files: list[Path]) -> list[Finding]:
    """Reject claims that k2 is deployed while its manifest records no chain."""
    manifest = repo_root / K2_MANIFEST_PATH
    if not manifest.is_file() or json.loads(manifest.read_text(encoding="utf-8")).get("chains"):
        return []
    findings = []
    for path in md_files:
        rel = path.relative_to(repo_root).as_posix()
        lines = _current_lines(rel, _strip_fences(path.read_text(encoding="utf-8").splitlines()))
        # Sentences end at table cells, so whole rows are checked as well.
        texts = _prose_sentences(lines) + [
            (line_no, MARKDOWN_LINK_TEXT_RE.sub(r"\1", block))
            for line_no, block in _markdown_prose_blocks(lines) if block.startswith("|")
        ]
        stale = set()
        for line_no, text in texts:
            prose = _plain_prose(text)
            for match in K2_DEPLOYED_RE.finditer(prose):
                if K2_CONDITIONAL_RE.search(prose[:match.start()]) or K2_LOCAL_RE.search(prose[match.end():]):
                    continue
                stale.add(line_no)
        findings.extend(Finding(
            "STALE_K1_SCOPE", rel, line_no,
            "The v0.15.0 k2 manifest records no deployment. Only the v0.6.0 k1 core is live on Sepolia.",
        ) for line_no in sorted(stale))
    return findings


def _stale_upgrade_lines(lines: list[tuple[int, str]], rel: str) -> set[int]:
    def link_label(link: re.Match[str]) -> str:
        label, target = link.groups()
        if UPGRADE_BARE_SECTION_RE.fullmatch(label):
            target_page = target.split("#", 1)[0] or rel
            if not target_page.endswith("spec-part-03.md"):
                return "\n" * link[0].count("\n")
        return label + "\n" * (link[0].count("\n") - label.count("\n"))

    stale: set[int] = set()
    for line_no, paragraph in _markdown_prose_blocks(lines):
        # Link labels and state identifiers are prose. Retain the source line count when stripping markup.
        prose = MARKDOWN_LINK_TEXT_RE.sub(link_label, paragraph)
        prose = MARKDOWN_EMPHASIS_RE.sub("", prose)
        for match in UPGRADE_STALE_RE.finditer(prose):
            if UPGRADE_UNRELATED_SUBJECT_RE.search(prose[:match.start()]):
                continue
            if UPGRADE_ACCOUNT_STATE_RE.search(match[0]):
                before = re.split(r"[.!?;](?:\s|$)", prose[:match.start()])[-1]
                after = re.split(r"[.!?;](?:\s|$)", prose[match.end():], maxsplit=1)[0]
                if UPGRADE_ACCOUNT_SCOPE_RE.search(before) or UPGRADE_ACCOUNT_SCOPE_RE.search(after):
                    continue
            stale.add(line_no + prose.count("\n", 0, match.start()))
    return stale


def _check_stale_claims(repo_root: Path, md_files: list[Path], latest_version: str | None) -> list[Finding]:
    """Fail closed on retired claims that contradict the current tree, outside fenced code blocks."""
    findings: list[Finding] = []
    sdk_claims = SDK_STALE_CLAIMS if (repo_root / SDK_PACKAGE_PATH).is_file() else ()
    k1_scope_patterns = {
        "SECURITY.md": r"\bcore contracts, their codehash\.lock entries\b.*\bfrozen at v0\.6\.0\b",
        "README.md": r"\bbeyond the frozen v0\.6\.0 core, the repository includes\b",
        "docs/evidence.md": (
            r"^\|\s*specified\s*\|.*\bcandidate with its frozen v0\.6\.0 core\b"
            r"|^\|\s*exercised in local test bench\s*\|(?!.*\b(?:k2|v0\.15\.0)\b)"
            r".*\bglaux-k1-testnet-candidate\.json\b"
        ),
        "docs/milestones.md": r"\bcodehash\.lock\b.*\bpins the frozen core\b",
        "docs/sdk.md": r"\btargets (?:only )?the frozen v0\.6\.0 core and supports the opt-in\b",
    } if (repo_root / K2_MANIFEST_PATH).is_file() else {}
    for path in md_files:
        rel = path.relative_to(repo_root).as_posix()
        lines = _strip_fences(path.read_text(encoding="utf-8").splitlines())
        if pattern := k1_scope_patterns.get(rel):
            historical = _historical_release_lines(lines, latest_version)
            for start, block in _markdown_prose_blocks(lines):
                # The evidence rows can cite a manifest through a link destination.
                prose = _plain_prose(block if rel == "docs/evidence.md" else MARKDOWN_LINK_TEXT_RE.sub(r"\1", block))
                if start not in historical and re.search(pattern, prose, re.IGNORECASE):
                    findings.append(Finding(
                        "STALE_K1_SCOPE", rel, start,
                        "Distinguish the live v0.6.0 k1 deployment from the local v0.15.0 k2 candidate.",
                    ))
        active_claims = [(desc, pattern) for desc, pattern, exempt in STALE_CLAIMS if rel not in exempt]
        sentences = [
            (line_no, " ".join(MARKDOWN_EMPHASIS_RE.sub("", sentence).split()))
            for line_no, sentence in _prose_sentences(lines)
        ]
        for desc, pattern in active_claims:
            if pattern not in STALE_SENTENCE_QUALIFIERS:
                continue
            if pattern is MODULE_PREFLIGHT_RE and rel not in MODULE_PREFLIGHT_DOCS:
                continue
            qualifier = STALE_SENTENCE_QUALIFIERS[pattern]
            for line_no, sentence in sentences:
                if pattern.search(sentence) and (qualifier is None or not qualifier.search(sentence)):
                    findings.append(Finding("STALE_CLAIM", rel, line_no, desc))
        active_claims = [(desc, pattern) for desc, pattern in active_claims if pattern not in STALE_SENTENCE_QUALIFIERS]
        upgrade_lines = (
            _stale_upgrade_lines(lines, rel)
            if any(pattern is UPGRADE_STALE_RE for _, pattern in active_claims)
            else set()
        )
        historical_evidence = False
        for line_no, line in lines:
            if rel == "docs/evidence.md" and re.match(r"^#{1,2}\s", line):
                historical_evidence = bool(HISTORICAL_EVIDENCE_HEADING_RE.match(line))
            for desc, pattern in active_claims:
                if pattern is GLAUX_CHECKS_INITCODE_STALE_RE and historical_evidence:
                    continue
                matched = line_no in upgrade_lines if pattern is UPGRADE_STALE_RE else pattern.search(line)
                if matched:
                    findings.append(Finding("STALE_CLAIM", rel, line_no, desc))
            if rel == "CHANGELOG.md" or not sdk_claims:
                continue
            prose = MARKDOWN_LINK_TEXT_RE.sub(r"\1", line) if "](" in line else line
            for desc, pattern in sdk_claims:
                for match in pattern.finditer(prose):
                    history = SDK_PAST_RELEASE_RE.match(prose, match.end())
                    if history and history[1] != latest_version:
                        continue
                    findings.append(Finding("STALE_CLAIM", rel, line_no, desc))
                    break
    return findings


OPTIONAL_DEPLOYMENT_RE = re.compile(r"\boptional\s+(?:core\s+)?deployment\b", re.IGNORECASE)
P256_VERIFIER_RE = re.compile(r"\bp256(?:-verifier|softverifier|verifier)\b", re.IGNORECASE)
FROZEN_CORE_COMPONENTS_RE = re.compile(r"\b(?:6|six)\s+frozen\s+core\s+components\b", re.IGNORECASE)
CHECKOUT_TENSE_RE = re.compile(r"\bprepared\s+in\s+this\s+checkout\b|\bthis\s+checkout\s+embeds\b", re.IGNORECASE)
SPEC_SIZE_TARGET_RE = re.compile(r"Normative runtime target for `GlauxAccount`:\*\*\s+at most `([\d,]+) B`")
SPEC_SIZE_ACTION_RE = re.compile(r"Action threshold \(`GlauxAccount` and `GlauxCold`\):\*\*\s+`([\d,]+) B`")
SOLIDITY_EVENT_RE = re.compile(r"\bevent\s+\w+\s*\(")
_NUMBER_WORDS = ("one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve")
EVENT_LAYOUT_COUNT_RE = re.compile(
    rf"\b(\d+|{'|'.join(_NUMBER_WORDS)})\s+(?:core\s+)?event\s+layouts?\b", re.IGNORECASE
)


def _check_licence_scope(repo_root: Path) -> list[Finding]:
    """Keep the P-256 verifier's required deployment in the licence and vendor records."""
    findings = []
    for rel in ("docs/licences.md", "lib/VENDORED.md"):
        path = repo_root / rel
        if not path.is_file():
            continue
        lines = _strip_fences(path.read_text(encoding="utf-8").splitlines())
        # A table row can name the verifier in a different cell from its deployment status.
        for line_no, block in _markdown_prose_blocks(lines):
            prose = MARKDOWN_EMPHASIS_RE.sub("", MARKDOWN_LINK_TEXT_RE.sub(r"\1", block))
            if P256_VERIFIER_RE.search(prose):
                for match in OPTIONAL_DEPLOYMENT_RE.finditer(prose):
                    findings.append(Finding(
                        "FACTUAL_REGRESSION", rel, line_no + prose[:match.start()].count("\n"),
                        "P256SoftVerifier is a required core deployment",
                    ))
    return findings


def _check_core_scope(repo_root: Path) -> list[Finding]:
    """Require a deployed baseline qualifier for references to frozen core components."""
    findings = []
    for rel in ("CONTRIBUTING.md", "docs/multichain.md"):
        path = repo_root / rel
        if not path.is_file():
            continue
        lines = _strip_fences(path.read_text(encoding="utf-8").splitlines())
        for line_no, sentence in _prose_sentences(lines):
            prose = _plain_prose(sentence)
            if FROZEN_CORE_COMPONENTS_RE.search(prose) and not V060_SCOPE_RE.search(prose):
                findings.append(Finding(
                    "STALE_K1_SCOPE", rel, line_no,
                    "Describe the six immutable core contracts or qualify the frozen v0.6.0 baseline.",
                ))
    return findings


def _check_changelog_tense(repo_root: Path, latest_version: str | None) -> list[Finding]:
    """Sections of older releases must not describe the current checkout."""
    path = repo_root / "CHANGELOG.md"
    if latest_version is None or not path.is_file():
        return []
    findings = []
    version = None
    for line_no, block in _markdown_prose_blocks(_strip_fences(path.read_text(encoding="utf-8").splitlines())):
        if heading := CHANGELOG_VERSION_RE.match(block):
            version = heading[1]
        elif version not in (None, latest_version) and CHECKOUT_TENSE_RE.search(_plain_prose(block)):
            findings.append(Finding(
                "STALE_CLAIM", path.name, line_no,
                f"the v{version} section describes the current checkout; state it in the past tense",
            ))
    return findings


def _solidity_code(path: Path) -> str:
    """Mask comments and strings while keeping line numbers and token boundaries."""
    return SOLIDITY_TOKEN_RE.sub(
        lambda match: re.sub(r"[^\n]", " ", match[0]),
        path.read_text(encoding="utf-8"),
    )


def _check_size_budget(repo_root: Path) -> list[Finding]:
    """The size test reports against both runtime thresholds in Specification §4.1."""
    spec_rel = "docs/spec/spec-part-01.md"
    spec = repo_root / spec_rel
    rel = "test/size/GlauxSize.t.sol"
    size = repo_root / rel
    if not spec.is_file() or not size.is_file():
        return []
    spec_text = "\n".join(line for _, line in _strip_fences(spec.read_text(encoding="utf-8").splitlines()))
    code = _solidity_code(size)
    findings = []
    for name, spec_pattern in (
        ("ACCOUNT_RUNTIME_BUDGET", SPEC_SIZE_TARGET_RE),
        ("ACCOUNT_RUNTIME_ACTION_THRESHOLD", SPEC_SIZE_ACTION_RE),
    ):
        target = spec_pattern.search(spec_text)
        if target is None:
            findings.append(Finding("SIZE_BUDGET_DRIFT", spec_rel, 1, f"no specification value for {name}"))
            continue
        expected = int(target[1].replace(",", ""))
        constant = re.search(rf"\bconstant\s+{name}\s*=\s*(\d(?:_?\d)*)\s*;", code)
        if constant is None or int(constant[1].replace("_", "")) != expected:
            line_no = code.count("\n", 0, constant.start()) + 1 if constant else 1
            found = constant[1] if constant else "no constant"
            findings.append(Finding("SIZE_BUDGET_DRIFT", rel, line_no, f"{name}: found {found}, expected {expected}"))
    return findings


def _check_event_count(repo_root: Path) -> list[Finding]:
    """The ADR event layout count follows the events declared by the core."""
    rel = "docs/adr-pre-canonical-v1.md"
    adr = repo_root / rel
    constants = repo_root / "src/lib/GlauxConstants.sol"
    if not adr.is_file() or not constants.is_file():
        return []
    expected = len(SOLIDITY_EVENT_RE.findall(_solidity_code(constants)))
    findings = []
    for line_no, block in _markdown_prose_blocks(_strip_fences(adr.read_text(encoding="utf-8").splitlines())):
        for match in EVENT_LAYOUT_COUNT_RE.finditer(_plain_prose(block)):
            word = match[1].lower()
            cited = int(word) if word.isdigit() else _NUMBER_WORDS.index(word) + 1
            if cited != expected:
                findings.append(Finding(
                    "EVENT_COUNT_DRIFT", rel, line_no, f"core event layouts: found {cited}, expected {expected}",
                ))
    return findings


def _check_ci_exclusion_counts(repo_root: Path) -> list[Finding]:
    readme = repo_root / "README.md"
    evidence = repo_root / "docs/evidence.md"
    if not readme.is_file() or not evidence.is_file():
        return []
    section = _markdown_section(evidence.read_text(encoding="utf-8").splitlines(), "Current CI scope and exclusions")
    if section is None:
        return []

    start, lines = section
    prose = " ".join(MARKDOWN_EMPHASIS_RE.sub("", " ".join(lines)).split())
    readme_lines = _strip_fences(readme.read_text(encoding="utf-8").splitlines())
    readme_prose = MARKDOWN_EMPHASIS_RE.sub("", " ".join(line for _, line in readme_lines))
    findings = []
    for profile, evidence_pattern in (
        ("Prague", r"\bexcludes?\s+(\d+)\s+from\s+the\s+main\s+Prague\s+step\b"),
        ("Osaka", r"\bOsaka\s+filters?\s+\d+\s+more\s+methods\s+\((\d+)\s+total\)"),
    ):
        measured = re.search(evidence_pattern, prose, re.IGNORECASE)
        if measured is None:
            findings.append(Finding("CI_EXCLUSION_DRIFT", "docs/evidence.md", start, f"missing {profile} total"))
            continue
        readme_pattern = rf"\b(\d+)\s+(?:methods\s+)?(?:on\s+)?{profile}\b"
        recorded = set(re.findall(readme_pattern, readme_prose, re.IGNORECASE))
        if recorded != {measured[1]}:
            findings.append(Finding(
                "CI_EXCLUSION_DRIFT", "README.md", 1,
                f"expected {profile} exclusion count {measured[1]} from docs/evidence.md",
            ))
    return findings


def _mutation_counts(source: str) -> dict[str, int]:
    """Read the literal catalog and its source constants without running the script."""
    module = ast.parse(source)
    constants = {}
    catalog = None
    for statement in module.body:
        if isinstance(statement, ast.Assign):
            names = [target.id for target in statement.targets if isinstance(target, ast.Name)]
        elif isinstance(statement, ast.AnnAssign) and isinstance(statement.target, ast.Name):
            names = [statement.target.id]
        else:
            continue
        for name in names:
            if name == "CATALOG":
                catalog = statement.value
            elif isinstance(statement.value, ast.Constant):
                constants[name] = statement.value.value
    if not isinstance(catalog, (ast.List, ast.Tuple)) or not catalog.elts:
        raise ValueError("CATALOG must list mutant definitions")
    targets = {}
    for entry in catalog.elts:
        if not isinstance(entry, ast.Call) or not isinstance(entry.func, ast.Name) or entry.func.id != "Mutant":
            raise ValueError("CATALOG entries must be Mutant calls")
        fields = {keyword.arg: keyword.value for keyword in entry.keywords}
        mutant_id = ast.literal_eval(fields["mutant_id"])
        path = fields["path"]
        source_path = constants[path.id] if isinstance(path, ast.Name) else ast.literal_eval(path)
        if not isinstance(mutant_id, str) or not isinstance(source_path, str) or mutant_id in targets:
            raise ValueError("CATALOG must use unique string IDs and string source paths")
        targets[mutant_id] = source_path
    migration = sum(key.startswith("eip7851-") for key in targets)
    vouch = sum(key.startswith("eip8151-") for key in targets)
    return {
        "mutation targets": len(targets),
        "mutation sources": len(set(targets.values())),
        "EIP-7851 targets": migration,
        "EIP-8151 targets": vouch,
        "migration and vouch targets": migration + vouch,
    }


def _mutation_total(source: str) -> int:
    """Size ALL_MUTANTS from its literal catalogs. Scripts without it define only CATALOG."""
    values = {}
    for statement in ast.parse(source).body:
        if isinstance(statement, ast.Assign):
            targets = statement.targets
        elif isinstance(statement, ast.AnnAssign):
            targets = [statement.target]
        else:
            continue
        values.update({target.id: statement.value for target in targets if isinstance(target, ast.Name)})

    def size(node: ast.expr | None) -> int:
        if isinstance(node, ast.Name):
            return size(values[node.id])
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return size(node.left) + size(node.right)
        if isinstance(node, (ast.List, ast.Tuple)):
            return sum(size(entry.value) if isinstance(entry, ast.Starred) else 1 for entry in node.elts)
        raise ValueError("ALL_MUTANTS must combine literal mutant catalogs")

    return size(values["ALL_MUTANTS" if "ALL_MUTANTS" in values else "CATALOG"])


LOCK_ENTRIES_RE = re.compile(
    r"(?<![\w./-])(?P<count>\d+)(?:/(?P<total>\d+))?\s+"
    r"(?:(?:noncanonical|non-canonical|locked|lock|pinned|current|codehash\.lock)\s+)*entries\b",
    re.IGNORECASE,
)
# "N entries" is a lock count only beside the lock file, its entries, or the two-profile bytecode check.
LOCK_CONTEXT_RE = re.compile(
    r"\bcodehash\.lock\b|\block(?:ed)?\s+entries\b|\bpins\s+(?:all\s+)?\d+\s+entries\b"
    r"|\bPrague\b.*\bOsaka\b|\bOsaka\b.*\bPrague\b",
    re.IGNORECASE,
)
# The release must qualify the count itself. "Core frozen at v0.6.0" elsewhere in the sentence does not.
LOCK_SNAPSHOT_BEFORE_RE = re.compile(
    r"\bv\d+\.\d+\.\d+\s+(?:snapshot|release|evidence|tag|measurements?|results?)\b[^(),;|]*$"
    r"|(?:^|[(;])\s*(?:at|in|as\s+of)\s+v\d+\.\d+\.\d+\b,?[^(),;|]*$",
    re.IGNORECASE,
)
LOCK_SNAPSHOT_AFTER_RE = re.compile(
    r"^[^(),;|]{0,80}?\b(?:at|in|for|from|as\s+of)\s+(?:(?:the|release|tag)\s+)*v\d+\.\d+\.\d+\b", re.IGNORECASE
)
MUTATION_TOTAL_RE = re.compile(
    r"\bmutation\s+catalog\b[^.;|]{0,80}?\b(?:lists|contains|has|covers|to|of)\s+(\d+)\s+"
    r"(?:(?:mutation|targeted)\s+)?(?:targets|mutants)\b",
    re.IGNORECASE,
)
RETIRED_MUTATION_TOTAL = 119
RETIRED_MUTATION_RE = re.compile(
    rf"\b{RETIRED_MUTATION_TOTAL}\s+(?:[\w-]+\s+){{0,2}}(?:mutants?|mutations?|targets?)\b"
    rf"|\b(?:mutants?|mutation\s+(?:catalog|targets?|count))\b[^.;|]{{0,30}}?\b{RETIRED_MUTATION_TOTAL}\b",
    re.IGNORECASE,
)


def _stale_lock_counts(block: list[tuple[int, str]], expected: int) -> list[tuple[int, int]]:
    """Return (line, count) for lock totals that differ from the live lock and name no release."""
    sentences = [(line_no, _plain_prose(sentence)) for line_no, sentence in _prose_sentences(block)]
    if not LOCK_CONTEXT_RE.search(" ".join(sentence for _, sentence in sentences)):
        return []
    stale = []
    for line_no, sentence in sentences:
        for match in LOCK_ENTRIES_RE.finditer(sentence):
            if LOCK_SNAPSHOT_BEFORE_RE.search(sentence[:match.start()]):
                continue
            if LOCK_SNAPSHOT_AFTER_RE.match(sentence[match.end():]):
                continue
            cited = {int(count) for count in match.groups() if count is not None}
            stale.extend((line_no, count) for count in sorted(cited - {expected}))
    return stale


def _stale_mutation_totals(prose: str, expected: int) -> list[int]:
    cited = {int(count) for count in MUTATION_TOTAL_RE.findall(prose)}
    if RETIRED_MUTATION_RE.search(prose):
        cited.add(RETIRED_MUTATION_TOTAL)
    return sorted(cited - {expected})


COUNT_CLAIMS = (
    (("README.md", "docs/evidence.md", "docs/milestones.md"), "size tests",
     r"\b(\d+)/(\d+)\s+(?:strict Osaka size checks|tests\s*\|\s*$|passed\s+\(\d+\s+GlauxSizeTest)"
     r"|size checks\s+\((\d+)/(\d+)\)|\b(\d+)-test strict Osaka size suite"
     r"|\bstrict Osaka size suite runs\s+(\d+)\s+checks\b"),
    (("CONTRIBUTING.md",), "size tests", r"\b(\d+)\s+tests\b"),
    (("CONTRIBUTING.md",), "size contracts", r"(?<![-\w])([0-9]+)\s+contracts\b"),
    (("CONTRIBUTING.md", "docs/evidence.md"), "non-core size entries",
     r"\b(\d+)\s+(?:non-core|opt-in)\s+(?:\[?codehash\.lock\]?\s+)?(?:contracts?|entr(?:y|ies))\b"),
    (("README.md", "docs/evidence.md", "docs/milestones.md", "docs/threat-model.md"), "mutation targets",
     r"\b(\d+)\s+(?:targeted\s+)?(?:mutants|targets)\s+across\s+\d+\s+module sources\b"),
    (("README.md", "docs/evidence.md", "docs/milestones.md", "docs/threat-model.md"), "mutation sources",
     r"\b(?:mutants|targets)\s+across\s+(\d+)\s+module sources\b"),
    (("docs/evidence.md", "docs/eip7851-migration.md"), "migration and vouch targets",
     r"\b(\d+)\s+targets\s+\(\d+\s+eip7851-"),
    (("docs/evidence.md", "docs/eip7851-migration.md"), "EIP-7851 targets", r"\b(\d+)\s+eip7851-"),
    (("docs/evidence.md", "docs/eip7851-migration.md"), "EIP-8151 targets", r"\b(\d+)\s+eip8151-"),
)


def _check_release_counts(repo_root: Path, md_files: list[Path], latest_version: str | None) -> list[Finding]:
    lock = repo_root / "codehash.lock"
    size = repo_root / "test/size/GlauxSize.t.sol"
    mutation = repo_root / "scripts/tools/run_mutation_campaign.py"
    counts = {}
    findings = []
    if lock.is_file():
        counts["lock entries"] = len(json.loads(lock.read_text(encoding="utf-8"))["contracts"])
    if size.is_file():
        source = SOLIDITY_TOKEN_RE.sub(
            lambda match: " " if match["comment"] is not None else match[0],
            size.read_text(encoding="utf-8"),
        )
        artifacts = set(re.findall(r'["\']([^"\'\s]+\.sol:\w+)["\']', source))
        code = SOLIDITY_TOKEN_RE.sub(" ", source)
        functions = re.findall(r"\bfunction\s+test\w*\s*\([^)]*\)[^{};]*\b(?:public|external)\b", code)
        counts.update({"size tests": len(functions), "size contracts": len(artifacts),
                       "non-core size entries": len(artifacts) - 6})
    if mutation.is_file():
        try:
            source = mutation.read_text(encoding="utf-8")
            counts.update(_mutation_counts(source))
            counts["mutation catalog"] = _mutation_total(source)
        except (KeyError, SyntaxError, ValueError) as exc:
            findings.append(Finding("RELEASE_COUNT_DRIFT", mutation.relative_to(repo_root).as_posix(), 1, str(exc)))

    for path in md_files:
        rel = path.relative_to(repo_root).as_posix()
        claims = [(label, pattern) for paths, label, pattern in COUNT_CLAIMS if rel in paths and label in counts]
        lines = _current_lines(rel, _strip_fences(path.read_text(encoding="utf-8").splitlines()))
        historical = _historical_release_lines(lines, latest_version)
        for line_no, block in _markdown_prose_blocks(lines):
            if line_no in historical:
                continue
            if "lock entries" in counts:
                numbered = list(enumerate(block.split("\n"), start=line_no))
                for stale_line, cited in _stale_lock_counts(numbered, counts["lock entries"]):
                    findings.append(Finding("RELEASE_COUNT_DRIFT", rel, stale_line,
                                            f"lock entries: found {cited}, expected {counts['lock entries']}"))
            if "mutation catalog" in counts:
                plain = _plain_prose(MARKDOWN_LINK_TEXT_RE.sub(r"\1", block))
                for cited in _stale_mutation_totals(plain, counts["mutation catalog"]):
                    findings.append(Finding("RELEASE_COUNT_DRIFT", rel, line_no,
                                            f"mutation catalog: found {cited}, expected {counts['mutation catalog']}"))
            prose = MARKDOWN_EMPHASIS_RE.sub("", block)
            for label, pattern in claims:
                for match in re.finditer(pattern, prose, re.IGNORECASE):
                    for cited in filter(None, match.groups()):
                        if int(cited) != counts[label]:
                            findings.append(Finding("RELEASE_COUNT_DRIFT", rel, line_no,
                                                    f"{label}: found {cited}, expected {counts[label]}"))
    return findings


def _check_code_paths(repo_root: Path, md_files: list[Path]) -> list[Finding]:
    """Verify every backticked repository file path in prose exists under repo_root."""
    findings: list[Finding] = []
    root_resolved = repo_root.resolve()
    for path in md_files:
        rel = path.relative_to(repo_root).as_posix()
        lines = path.read_text(encoding="utf-8").splitlines()
        for line_no, raw_line in _strip_fences(lines):
            for span in CODE_SPAN_RE.finditer(raw_line):
                token = span.group(2).strip()
                for match in CODE_PATH_RE.finditer(token):
                    target_rel = match.group(1)
                    target = (repo_root / target_rel).resolve()
                    if rel == "sdk/README.md" and not target.is_file():
                        target = (path.parent / target_rel).resolve()
                    try:
                        target.relative_to(root_resolved)
                    except ValueError:
                        findings.append(
                            Finding(
                                "BROKEN_CODE_PATH",
                                rel,
                                line_no,
                                f"code path escapes repository root: {target_rel}",
                            )
                        )
                        continue
                    if not target.is_file():
                        findings.append(
                            Finding(
                                "BROKEN_CODE_PATH",
                                rel,
                                line_no,
                                f"referenced repository path does not exist: {target_rel}",
                            )
                        )
    return findings


def _extract_no_match_filters(lines: list[str]) -> list[tuple[str, str]]:
    filters: list[tuple[str, str]] = []
    for line in lines:
        if line.lstrip().startswith("#"):
            continue
        for match in CI_NO_MATCH_RE.finditer(line):
            value = next(g for g in match.groups()[1:] if g is not None)
            filters.append((match.group(1), value))
    return filters


def _fenced_code_lines(lines: list[str]) -> list[str]:
    out: list[str] = []
    fence: str | None = None
    for line in lines:
        stripped = line.lstrip()
        if fence is None:
            if stripped.startswith("```") or stripped.startswith("~~~"):
                fence = stripped[:3]
        elif stripped.startswith(fence):
            fence = None
        else:
            out.append(line)
    return out


def _check_ci_doc_sync(repo_root: Path) -> list[Finding]:
    """Verify BUILDING.md and .github/workflows/ci.yml stay aligned on forge test exclusion filters."""
    building = repo_root / "BUILDING.md"
    ci_yml = repo_root / ".github/workflows/ci.yml"
    if not building.is_file() or not ci_yml.is_file():
        return []
    ci_filters = _extract_no_match_filters(ci_yml.read_text(encoding="utf-8").splitlines())
    doc_filters = _extract_no_match_filters(_fenced_code_lines(building.read_text(encoding="utf-8").splitlines()))
    if doc_filters != ci_filters:
        return [
            Finding(
                "CI_DOC_DRIFT",
                "BUILDING.md",
                1,
                "BUILDING.md forge test --no-match-* exclusion filters differ from .github/workflows/ci.yml",
            )
        ]
    return []


def check_repo(repo_root: Path) -> list[Finding]:
    """Run all documentation consistency checks on repo_root."""
    root = repo_root.resolve()
    latest_version = _latest_changelog_version(root)
    non_canonical = _has_non_canonical_lock(root)
    md_files = _markdown_files(root)

    findings: list[Finding] = []
    findings.extend(_check_status_blocks(root, md_files, latest_version, non_canonical))
    findings.extend(_check_glossary(root))
    findings.extend(_check_links_and_spec_refs(root, md_files))
    findings.extend(_check_solidity_spec_refs(root))
    findings.extend(_check_changelog_links(root, latest_version))
    findings.extend(_check_code_paths(root, md_files))
    findings.extend(_check_ci_doc_sync(root))
    findings.extend(_check_ci_exclusion_counts(root))
    findings.extend(_check_leaks(root, md_files))
    findings.extend(_check_competitor_names(root))
    findings.extend(_check_author_voice(root, md_files))
    findings.extend(_check_factual_regressions(root))
    findings.extend(_check_stale_claims(root, md_files, latest_version))
    findings.extend(_check_k2_deployment_claims(root, md_files))
    findings.extend(_check_sdk_versions(root, md_files, latest_version))
    findings.extend(_check_sdk_npm_status(root, md_files))
    findings.extend(_check_planned_networks(root, md_files))
    findings.extend(_check_public_abi_ordinal(root))
    findings.extend(_check_release_counts(root, md_files, latest_version))
    findings.extend(_check_licence_scope(root))
    findings.extend(_check_core_scope(root))
    findings.extend(_check_changelog_tense(root, latest_version))
    findings.extend(_check_size_budget(root))
    findings.extend(_check_event_count(root))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify public documentation consistency and boundaries.")
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[2],
        help="Path to the repository root",
    )
    args = parser.parse_args(argv)
    findings = check_repo(args.root)
    for finding in findings:
        print(finding.format(), file=sys.stderr)
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
