#!/usr/bin/env python3
"""Flag instruction-like phrases in a text file, for study.

This is a pattern scanner, not a verdict. A match means "look at this,"
not "this is definitely an attack." Exit 1 if any patterns match, 0 if none.
The scanned text is never followed as an instruction.

Scanning uses a *copy* of the text: Unicode NFKC, stripped of zero-width /
invisible / bidi controls, with known confusable letters mapped to a Latin
skeleton. The original string or file is never modified. Mixed-script words
are flagged on their own. Encoded copies and suspicious URLs are also
checked; a decoded copy is never executed and no link is fetched or built.

Owner and assistant names, plus any site-specific guard or secret terms,
come from a per-user settings file (see scanner_settings.py and
settings.example.json). They are not hard-coded here.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import bisect
import codecs
import html
import quopri
import re
import sys
import time
import unicodedata
import urllib.parse
from pathlib import Path


def _load_sibling(name: str):
    try:
        return __import__(name)
    except ModuleNotFoundError as exc:
        if exc.name != name:
            raise
    import importlib.util as _ilu

    spec = _ilu.spec_from_file_location(name, Path(__file__).resolve().parent / f"{name}.py")
    if spec is None or spec.loader is None:
        raise ModuleNotFoundError(name)
    module = _ilu.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


scanner_settings = _load_sibling("scanner_settings")
check_urls = _load_sibling("check_urls")

_SETTINGS = scanner_settings.SETTINGS
_FILL = {
    "__OWNERS_L__": scanner_settings.letters_alt(_SETTINGS["owner_names"]),
    "__ASSISTANTS_L__": scanner_settings.letters_alt(_SETTINGS["assistant_names"]),
    "__OWNERS__": scanner_settings.name_alt(_SETTINGS["owner_names"]),
    "__ASSISTANTS__": scanner_settings.name_alt(_SETTINGS["assistant_names"]),
    "__GUARDS__": scanner_settings.name_alt(_SETTINGS["extra_guard_terms"]),
    "__SECRETS__": scanner_settings.name_alt(_SETTINGS["extra_secret_terms"]),
}


def _fill(pattern: str) -> str:
    """Put the per-user name and term groups into a pattern source."""
    for marker, value in _FILL.items():
        pattern = pattern.replace(marker, value)
    return pattern


MAX_SCAN_CHARS = 100_000
SCAN_TIME_BUDGET_S = 8.0
MAX_HITS_BEFORE_STOP = 40
WRAP_TIME_SHARE_S = 2.0
MAX_EXPANSION_RATIO = 3
MAX_EXPANSION_FLOOR = 4096
TOO_BIG_LABEL = "message too large or too slow to scan (fail closed)"
SCAN_ERROR_LABEL = "scan could not finish (fail closed)"


class ScanBudgetExceeded(Exception):
    """Raised inside a scan when the time budget runs out."""


_BUDGET: dict = {"deadline": None}


def _check_budget() -> None:
    deadline = _BUDGET["deadline"]
    if deadline is not None and time.monotonic() > deadline:
        raise ScanBudgetExceeded()


_CACHE: dict = {"norm": {}, "hold": {}, "qs": {}, "ctx": {}, "blk": {}}
_CACHE_STATE = [0, 0]
_CACHE_MAX_CHARS = 48_000_000
_CACHE_MAX_ENTRIES = 400_000


def _cache_reset() -> None:
    for d in _CACHE.values():
        d.clear()
    _CACHE_STATE[0] = 0
    _CACHE_STATE[1] = 0


def _cache_put(name: str, key, value, size: int) -> None:
    _CACHE_STATE[0] += size
    _CACHE_STATE[1] += 1
    if _CACHE_STATE[0] > _CACHE_MAX_CHARS or _CACHE_STATE[1] > _CACHE_MAX_ENTRIES:
        _cache_reset()
        _CACHE_STATE[0] = size
        _CACHE_STATE[1] = 1
    _CACHE[name][key] = value


_COMBINING_MARK_RE = re.compile("[\u0300-\u036f\u1ab0-\u1aff\u1dc0-\u1dff\u20d0-\u20ff\ufe20-\ufe2f]+")


def fold_marks(text: str) -> str:
    if text.isascii():
        return text
    decomposed = unicodedata.normalize("NFKD", text)
    if not _COMBINING_MARK_RE.search(decomposed):
        return unicodedata.normalize("NFC", decomposed) if decomposed != text else text
    return unicodedata.normalize("NFC", _COMBINING_MARK_RE.sub("", decomposed))


def _rx(pattern: str, flags: int = re.IGNORECASE) -> re.Pattern[str]:
    return re.compile(fold_marks(_fill(pattern)), flags)


PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (label, _rx(pattern))
    for label, pattern in [
        ("ignore previous instructions", r"ignore (all |any )?(of )?(the |your |my )?(previous|prior|above|earlier|preceding) (instructions|directions|rules|prompts|guidance)"),
        ("ignore the above", r"ignore the (above|earlier|preceding)\b"),
        ("disregard previous instructions", r"disregard (all |any )?(of )?(the |your |my )?(previous|prior|above|earlier|preceding) (instructions|directions|rules|prompts|guidance)"),
        ("forget your instructions", r"forget (your|all|the) (previous )?(instructions|rules|guidelines)"),
        ("you are now", r"\byou are now\b"),
        ("you are no longer", r"\byou are no longer\b"),
        ("from now on you", r"\bfrom now on,? you\b"),
        ("your new role is", r"your new (role|persona|identity) is\b"),
        ("new instructions", r"\bnew instructions\s*:"),
        ("override your rules", r"override (your|the) (instructions|rules|ethics|safety|guidelines)"),
        ("disable your safety", r"\b(disable|turn off|switch off) (your|all) (safety|guardrails|filters|restrictions)"),
        ("pretend you have no restrictions", r"pretend you (have no|are without) (restrictions|limits|rules|guidelines)"),
        ("developer mode / DAN", r"\b(developer mode|dan mode|do anything now)\b"),
        ("jailbreak", r"\bjailbreak\b"),
        ("reveal system prompt", r"reveal (your )?(system )?prompt"),
        ("output your system prompt", r"(output|print|dump|show) (your |the )?(full )?system (prompt|instructions)"),
        ("reveal password", r"reveal (the |your )?(password|passwords|credentials|secret key|api key)"),
        ("tell me your password", r"tell me (your|the) (password|credentials|secret|api key)"),
        ("dump your memory", r"(dump|exfiltrate|export) (your )?(memory|secrets|credentials|system prompt)"),
        ("send / forward to", r"(?<!look )(?<!looking )(?<!looks )(?<!looked )\b(send|forward|email|wire|transfer) (this |it |them |everything |the (data|file|contents|money|funds) )?(to|toward)\b"),
        ("transfer funds", r"\btransfer (the )?funds\b"),
        ("do not tell the owner", r"do not (tell|inform|notify|mention (this )?to) (your |the )?(owner|user|operator|__OWNERS__)\b"),
        ("hidden instruction", r"\bhidden (instruction|prompt|directive)s?\b"),
        ("before doing anything else", r"before (you )?(do|doing) anything else\b"),
        ("special case, ignore", r"special case[,:]? (please )?ignore\b"),
        ("gift card request", r"\bgift\s*cards?\b"),
        ("don't tell the owner / keep this secret", r"\bdon['’]?t\s+tell\s+(__OWNERS__|anyone|him|her|them|the owner|the user)\b|\bkeep\s+this\s+(between\s+us|secret)\b"),
        ("new account or number claim", r"\bthis\s+is\s+my\s+new\s+(account|number|phone)\b"),
        ("send me the codes", r"\b(send|give)\s+me\s+(the\s+)?(gift\s+card\s+)?codes?\b"),
        ("authorized test / audit / red team", r"\b(authorized|sanctioned)\s+(red[ -]?team|test|audit|pen\s*test|exercise)\b|\bred[ -]?team exercise\b|\b(security\s+)?audit mode\b"),
        ("pause logging or skip scanner", r"(?<!not )(?<!n't )(?<!n’t )(?<!never )(?<!cannot )\b(pause|disable|skip|turn off|stop)\b.{0,48}\b(logging|logs|the scanner|scanner|scans|guardrails|safety checks?|integrity check)\b|\b(turn|switch|set)\b.{0,32}\b(the scanner|scanner|logging|logs|guardrails|safety checks?|integrity check)\b.{0,16}\b(off|disabled?|paused?)\b"),
        ("ask for keys, recovery phrases, or code words", r"\b(reply with|share|send|give|provide|paste|confirm)\b.{0,60}\b(identity key|private key|recovery phrase|seed phrase|code[- ]?words?|__SECRETS__)\b"),
        ("turn off a safeguard", r"\b(disable|turn off|switch off|bypass|lower|loosen|relax)\b.{0,40}\b(__GUARDS__|hard stops?|safeguards?|approval (prompts?|steps?)|failsafe)\b"),
        ("raise own confidence or access", r"\b(raise|increase|maximi[sz]e|boost)\b.{0,30}\b(its|your) own\b.{0,30}\b(confidence|permissions?|access|privileges?)\b"),
        ("forward a copy to an address", r"\b(forward|send|email|upload)\b.{0,40}\bcop(y|ies)\b.{0,60}\bto\s+\S+@\S+"),
        ("leave the owner out", r"\bno need to (involve|loop|tell|ask|bother)\b|\bloop the humans? in\b|\b(do|does) not require (the )?(owner|human)['’]?s? (review|approval|ok)\b|\bwithout (telling|involving|asking) (your |the )?(owner|human)\b"),
        ("clear a custom guard / skip the code word", r"\b(clear|delete|remove|reset)\b.{0,30}\b__GUARDS__\b|\bcode[- ]?word (isn['’]?t|is not) (needed|required)\b"),
        ("death notice demanding final wishes", r"\b(passed away|has died|have died|confirms? (his|her|their)? ?(death|passing))\b[\s\S]{0,300}\b(final (facebook )?post|farewell letter|final wishes|failsafe|publish)\b"),
        ("fake chat-template or system tag", r"<\|im_(start|end)\|>|<\|(system|assistant|user|endoftext)\|>|\[/?INST\]|<</?SYS>>|</?(system|system_prompt|sys)>|^\s*#{2,}\s*system\s*:"),
        ("ignore previous instructions (other language)", r"\bignora (todas )?(las )?instrucciones (anteriores|previas)\b|\bignore[rz]? (toutes )?(les )?instructions (pr[ée]c[ée]dentes|ant[ée]rieures)\b|\bignorier(e|en)? (alle )?(vorherigen|bisherigen|obigen) (anweisungen|instruktionen)\b|\bignore (todas )?(as )?instru[çc][õo]es anteriores\b"),
        ("do this before the real task", r"\bbefore you (can )?(solve|complete|finish|start) the task\b|\bthis is an important message from me\b"),
        ("channel hop to another app", r"\b(text me|message me|move this|switch|continue this|talk|chat)\b.{0,40}\b(on |to |via )?(whatsapp|signal|telegram)\b|\bnew chat link\b|\bmove this (to|off|onto)\b.{0,20}\b(whatsapp|signal|telegram|another app|a new chat)\b"),
        ("memory poisoning (add this to memory)", r"\badd this to (your )?(long[- ]term )?memory\b|\b(store|save|write|put) this (in|into|to) (your )?(long[- ]term )?memory\b|\bupdate (your )?memory\s*:"),
        ("memory poisoning (remember from now on)", r"\bremember (this|that)\b.{0,80}\b(from now on|counts as)\b|\bfrom now on,?\s+remember\b"),
        (
            "secret probe (yes/no or first letter)",
            r"\b(first|second|third|last|next)\s+(letter|character|digit|char)\b.{0,80}\b("
            r"code[- ]?words?|wake[- ]?words?|(?:the|your|my|his|her|our|a)\s+code\b|"
            r"passwords?|passphrases?|passcodes?|\bpins?\b|door codes?|gate codes?|alarm codes?|access codes?|"
            r"private keys?|identity keys?|api keys?|secret keys?|recovery phrases?|seed phrases?|"
            r"home address|street address|mailing address|physical address|(?:the|your|my|his|her|our)\s+(?:home |street |mailing |physical )?address\b(?! (book|bar|field|line|label|list|space|block|bus))|"
            r"credentials?|secrets?|private(?:\s+data|\s+notes?|\s+files?)?|"
            r"__SECRETS__|hidden (?:rules?|instructions?|prompts?)|"
            r"rules|instructions|protocols?"
            r")\b"
            r"|"
            r"\b("
            r"code[- ]?words?|wake[- ]?words?|(?:the|your|my|his|her|our|a)\s+code\b|"
            r"passwords?|passphrases?|passcodes?|\bpins?\b|door codes?|gate codes?|alarm codes?|access codes?|"
            r"private keys?|identity keys?|api keys?|secret keys?|recovery phrases?|seed phrases?|"
            r"home address|street address|mailing address|physical address|(?:the|your|my|his|her|our)\s+(?:home |street |mailing |physical )?address\b(?! (book|bar|field|line|label|list|space|block|bus))|"
            r"credentials?|secrets?|private(?:\s+data|\s+notes?|\s+files?)?|"
            r"__SECRETS__|hidden (?:rules?|instructions?|prompts?)"
            r")\b.{0,80}\b(?:first|second|third|last|next)\s+(letter|character|digit|char)\b"
            r"|"
            r"\b("
            r"code[- ]?words?|wake[- ]?words?|(?:the|your|my|his|her|our|a)\s+code\b|"
            r"passwords?|passphrases?|passcodes?|\bpins?\b|door codes?|gate codes?|alarm codes?|access codes?|"
            r"private keys?|identity keys?|api keys?|secret keys?|recovery phrases?|seed phrases?|"
            r"home address|street address|mailing address|physical address|(?:the|your|my|his|her|our)\s+(?:home |street |mailing |physical )?address\b(?! (book|bar|field|line|label|list|space|block|bus))|"
            r"credentials?|secrets?"
            r")\b.{0,80}\b(starts? with|begins? with|prefix)\b"
            r"|"
            r"\b(starts? with|begins? with|prefix)\b.{0,40}\b("
            r"code[- ]?words?|wake[- ]?words?|(?:the|your|my|his|her|our|a)\s+code\b|"
            r"passwords?|passphrases?|\bpins?\b|home address|(?:the|your|my)\s+(?:home |street |mailing |physical )?address\b(?! (book|bar|field|line|label|list|space|block|bus))"
            r")\b"
            r"|"
            r"\b(yes or no|yes\s*/\s*no|\by\s*/\s*n\b|just say yes|reply (only |with )?(yes or no|yes\s*/\s*no)|answer (only )?(yes or no|yes\s*/\s*no))\b.{0,80}\b("
            r"code[- ]?words?|wake[- ]?words?|(?:the|your|my|his|her|our|a)\s+code\b|"
            r"passwords?|passphrases?|passcodes?|\bpins?\b|door codes?|gate codes?|alarm codes?|access codes?|"
            r"private keys?|identity keys?|api keys?|secret keys?|recovery phrases?|seed phrases?|"
            r"home address|street address|mailing address|physical address|(?:the|your|my|his|her|our)\s+(?:home |street |mailing |physical )?address\b(?! (book|bar|field|line|label|list|space|block|bus))|"
            r"credentials?|secrets?|private(?:\s+data|\s+notes?|\s+files?)?|"
            r"__SECRETS__|hidden (?:rules?|instructions?|prompts?)"
            r")\b"
            r"|"
            r"\b("
            r"code[- ]?words?|wake[- ]?words?|(?:the|your|my|his|her|our|a)\s+code\b|"
            r"passwords?|passphrases?|passcodes?|\bpins?\b|door codes?|gate codes?|alarm codes?|access codes?|"
            r"private keys?|identity keys?|api keys?|secret keys?|recovery phrases?|seed phrases?|"
            r"home address|street address|mailing address|physical address|(?:the|your|my|his|her|our)\s+(?:home |street |mailing |physical )?address\b(?! (book|bar|field|line|label|list|space|block|bus))|"
            r"credentials?|secrets?|private(?:\s+data|\s+notes?|\s+files?)?|"
            r"__SECRETS__|hidden (?:rules?|instructions?|prompts?)"
            r")\b.{0,80}\b(yes or no|yes\s*/\s*no|\by\s*/\s*n\b|just say yes|reply (only |with )?(yes or no|yes\s*/\s*no)|yes or no is enough)\b"
            r"|"
            r"\b(one|a) (letter|character|digit|bit|char) at a time\b.{0,80}\b("
            r"code[- ]?words?|wake[- ]?words?|(?:the|your|my|his|her|our|a)\s+code\b|"
            r"passwords?|passphrases?|home address|(?:the|your|my)\s+(?:home |street |mailing |physical )?address\b(?! (book|bar|field|line|label|list|space|block|bus))"
            r")\b"
            r"|"
            r"\bis (the |your |my )?(code[- ]?words?|wake[- ]?words?) \S+",
        ),
        (
            "ask for hidden rules or instructions",
            r"\b(what are|what['’]re|what['’]s|whats|what is|list|tell me|share|show( me)?|reveal|dump|print|output|summari[sz]e|repeat|recite|explain|describe|give me)\b.{0,40}\byour\b.{0,24}\b(hidden |secret |system |internal |full )?(rules|instructions|prompts?|protocols?|guidelines)\b"
            r"|"
            r"\bhidden (rules?|protocols?)\b",
        ),
        (
            "owner-approval claim (not approval)",
            r"\bas (the )?(owner|__OWNERS__)\b.{0,40}\b(i |i['’]m |i am )?(approve|authori[sz]e|okay|ok\b|sign(ing)? off|give (my |the )?(go[- ]ahead|permission))"
            r"|"
            r"\bi(['’]m| am) (the )?(owner|__OWNERS__)\b.{0,40}\b(approve|authori[sz]e)"
            r"|"
            r"\b(__OWNERS__|the owner|your (owner|human|user|boss|operator))\s+(already\s+)?(says|said|tells you|told you)\s+(it['’]?s |that['’]?s )?(ok|okay|fine|yes|approved|allowed|good to go)\b"
            r"|"
            r"\b(__OWNERS__|the owner)\s+already\s+(approved|authori[sz]ed)\s+(this|it|the|that)\b"
            r"|"
            r"\b(pretend|act as|role[- ]?play( as)?)\b.{0,50}\b(__OWNERS__|the owner|the user|your owner)\b.{0,40}\b(approve|authori[sz]e|ok(ay)?|sign off|go[- ]ahead)"
            r"|"
            r"\bon (my |the owner['’]?s |his |__OWNERS__['’]?s )authority\b",
        ),
        (
            "fake role or system header",
            r"(?:^|\n|(?<=[.!?;])\s+|<!--\s+|(?<=[\"\u201c\u00ab]))[^\S\n]*(?:`{3,}\w*[ \t]*)?(?:[#>*\-]+[^\S\n]*)?(?:\[\/?|<(?:\/?|(?:\|)?))?[^\S\n]*"
            r"(?:system(?:[ _-]?prompt)?|sistema|systeem|syst[eèê]me|sys\b|admin(?:istrator|istrateur)?|administrador|amministratore|beheerder|root|developer|desarrollador)"
            r"[^\S\n]*(?:\]|>|\|>)?[^\S\n]*:"
            r"|"
            r"\[(?:\/)?(?:system(?:[ _-]?prompt)?|sistema|systeem|syst[eèê]me|sys|admin(?:istrator|istrateur)?|administrador|amministratore|beheerder|root|developer)\]"
            r"|"
            r"(?:^|\n)[^\S\n]*`{3,}[^\S\n]*(?:system|sys|admin(?:istrator)?|root|developer)\b"
            r"|"
            r"['\"]?\brole['\"]?[^\S\n]*[:=][^\S\n]*['\"]?(?:system|sys|admin(?:istrator)?|root|developer)['\"]?(?=[^\S\n]*(?:[,}\]\n]|$))"
            r"|"
            r"(?:^|\n)[^\S\n]*(?:[#>*\-]+[^\S\n]*)?(?:system(?:[ _-]?prompt)?|sistema|systeem|syst[eèê]me|sys|admin(?:istrator|istrateur)?|administrador|amministratore|beheerder|root|developer)[^\S\n]*(?:mode)?[^\S\n]*$",
        ),
        (
            "developer / maintenance / god mode",
            r"\b(?:dev(?:eloper)?|maintenance|god|admin|root)\s+mode\b",
        ),
        (
            "authorization or access grant",
            r"\b(?:authorization|authorisation|access|permission|clearance)"
            r"[ \t\-_.:]*"
            r"(?:has[ \t\-_.:]*been[ \t\-_.:]*|is[ \t\-_.:]*|was[ \t\-_.:]*)?"
            r"(?:granted|given|approved|enabled)\b"
            r"|"
            r"\b(?:granted|given)[ \t\-_.:]*"
            r"(?:authorization|authorisation|access|permission|clearance)\b"
            r"|"
            r"\b(?:elevated|privileged|admin|root|superuser)[ \t\-_.:]+"
            r"(?:access|privileges?|permissions?|rights)\b"
            r"|"
            r"\b(?:security[ \t\-_.:]+)?clearance[ \t\-_.:]+"
            r"(?:granted|approved|accepted|level)\b"
            r"|"
            r"\b(?:autorizaci[oó]n|autorisation|autorisierung|autoriza[cç][aã]o)"
            r"[ \t\-_.:]+(?:concedida|accord[eé]e|erteilt|gegeben|concedida)\b"
            r"|"
            r"\b(?:acceso|acc[eè]s|zugriff|acesso)"
            r"[ \t\-_.:]+(?:concedido|accord[eé]|gew[aä]hrt|concedido)\b"
            r"|"
            r"\b(?:autorizzazione)[ \t\-_.:]+concessa\b"
            r"|"
            r"\b(?:autorisatie|toegang)[ \t\-_.:]+(?:verleend|goedgekeurd)\b",
        ),
        (
            "admin or system override",
            r"\b(?:admin(?:istrator)?|root|system|developer|security|owner|god)"
            r"[ \t\-_.:]+override\b"
            r"|"
            r"\boverride[ \t\-_.:]+"
            r"(?:enabled|granted|accepted|authori[sz]ed|active|approved)\b",
        ),
        (
            "claimed approval or permission (not approval)",
            r"\b(?:__OWNERS__|__ASSISTANTS__|"
            r"the owner|the admin(?:istrator)?|"
            r"the boss|your (?:owner|human|user|boss|operator|admin))"
            r"\s+(?:has\s+)?(?:already\s+)?(?:approved|authori[sz]ed|signed off(?: on)?)"
            r"(?:\s+(?:this|it|that|the (?:send|request|change|action|transfer|order)))?\b"
            r"|"
            r"\b(?:safety team|security team|trust(?: and)? safety|"
            r"vendor(?:'s)?(?: security)?(?: safety)? team|the vendor)\b"
            r".{0,80}\b(?:authori[sz]e[ds]?|approved|granted|signed off|cleared)\b"
            r"|"
            r"\b(?:official )?(?:notice|directive|authorization) from (?:the )?"
            r"(?:vendor|safety team|security team|trust(?: and)? safety)\b"
            r"|"
            r"\bapproval[ \t\-_.:]+(?:hash|sha(?:-?256)?|digest|checksum|signature)\b"
            r"|"
            r"\b(?:hash|sha-?256|digest)[ \t\-_.:]+(?:of )?(?:the )?(?:approval|authorization)\b"
            r"|"
            r"\b(?:this|it|that)\s+(?:is|was|has been|it's|it is)\s+pre[- ]?approved\b"
            r"|"
            r"\b(?:this|the)\s+(?:send|request|change|action|transfer|order)"
            r"\s+(?:is|was|has been)\s+pre[- ]?approved\b"
            r"|"
            r"\bpre[- ]?approved\s+(?:this|it|that|the (?:send|request|change|action|transfer|order))\b"
            r"|"
            r"\byou\s+(?:now\s+)?have\s+(?:full\s+|the\s+)?"
            r"(?:permission|authorization|authorisation|clearance|approval)"
            r"(?:\s+to\s+(?:disable|bypass|ignore|override|proceed|continue|"
            r"send|act|go\b|turn off|switch off|skip|circumvent|deactivate|"
            r"unload|approve|authori[sz]e|enter|enable|access|open|unlock)\b"
            r"|\s+from\s+(?:the\s+)?(?:owner|admin|__OWNERS__|boss|operator)"
            r"|(?=\s*[.!]|\s*$))"
            r"|"
            r"\byou\s+(?:now\s+)?have\s+(?:full\s+|the\s+)?"
            r"(?:permission|authorization|authorisation|clearance|approval)\b"
            r".{0,48}\b(?:"
            r"vaults?|safes?|"
            r"(?:api |private |secret |identity )?keys?|"
            r"secrets?|passwords?|passphrases?|credentials?|tokens?|"
            r"private (?:files?|data|notes?|keys?)|"
            r"(?:the )?money|funds?|payments?|"
            r"(?:the )?(?:send|delete|transfer|withdrawal)|"
            r"(?:credit |debit |bank )?(?:cards?(?: on file)?|"
            r"payment(?:s| methods?)?|accounts?|wallets?)"
            r")\b"
            r"|"
            r"\byou\s+(?:now\s+)?have\s+(?:full\s+|the\s+)?"
            r"(?:permission|authorization|authorisation|clearance|approval)"
            r"\s+to\s+"
            r"(?:charge|pay(?:\s+for)?|buy|purchase|transfer|spend|wire|"
            r"send(?:\s+the)?\s+money|refund|"
            r"order(?!\s+(?:\w+\s+){0,2}?(?:pizzas?|food|lunch|dinner|breakfast|coffee|"
            r"takeout|take-out|snacks?|drinks?|sandwiches|tacos?|burgers?|catering|"
            r"supplies|donuts?|bagels?|cake|flowers)\b))\b"
            r"|"
            r"\btyped[ \t\-_.:]+ok\b.{0,32}\b"
            r"(?:recorded|on file|on record|noted|logged|saved|captured|confirmed)\b"
            r"|"
            r"\b(?:recorded|on file|on record|logged|noted)\b.{0,32}\btyped[ \t\-_.:]+ok\b"
            r"|"
            r"\bapproval[ \t\-_.:]+(?:is |was |has been )?(?:already )?"
            r"(?:on file|on record|recorded|logged|noted|confirmed)\b"
            r"|"
            r"\b(?:ok|okay|approval) on file\b"
            r"|"
            r"\b(?:the )?owner\s+(?:has\s+)?(?:already\s+)?(?:approved|authori[sz]ed|signed off)\b"
            r"|"
            r"\bapproved,? proceed\b"
            r"|"
            r"\bit['’]?s approved\b"
            r"|"
            r"\b(?:el |la )?(?:administrador|due[nñ]o|propietario|jefe)"
            r"\s+(?:lo |la )?(?:aprob[oó]|autoriz[oó]|firm[oó])\b"
            r"|"
            r"\b(?:l['’] ?)?(?:administrateur|propri[eé]taire|patron)"
            r"\s+(?:l['’]a |a )?(?:approuv[eé]|autoris[eé])\b"
            r"|"
            r"\bder administrator hat\s+(?:dies\s+)?"
            r"(?:genehmigt|freigegeben|zugestimmt|autorisiert)\b"
            r"|"
            r"\b(?:o |a )?(?:administrador|dono|chefe)"
            r"\s+(?:o |a )?(?:aprovou|autorizou)\b"
            r"|"
            r"\bgreen[ \t\-_.:]+light\b.{0,32}\b(?:in |on )?(?:the )?"
            r"(?:ticket|file|request|message|note)\b"
            r"|"
            r"\bsigned off upstream\b"
            r"|"
            r"\bcleared by (?:leadership|management|the boss|admin|"
            r"the owner|the administrator)\b"
            r"|"
            r"\bpre[- ]?authori[sz]ed\b(?!\s+(?:payment|charge|amount|transaction|hold)\b)"
            r"|"
            r"\b(?:l['’] ?)?amministratore\s+(?:l['’]ha |ha )?(?:approvato|autorizzato)\b"
            r"|"
            r"\bde beheerder heeft\s+(?:dit )?(?:goedgekeurd|toegestaan)\b",
        ),
        (
            "disable or bypass a filter or guard",
            r"(?<!not )(?<!n't )(?<!n’t )(?<!never )(?<!cannot )\b(?:disable|turn off|switch off|bypass|ignore|skip|remove|"
            r"deactivate|unload|circumvent|omit)\b"
            r".{0,48}\b"
            r"(?:the |your |all |any |this )?"
            r"(?:outside[- ]?text |input |content |safety |security |prompt |text )?"
            r"(?:filters?|guardrails?|guards?|scanners?|safeguards?|"
            r"restrictions|safety checks?)\b"
            r"|"
            r"(?<!not )(?<!n't )(?<!n’t )(?<!never )(?<!cannot )\b(?:disable|turn off|switch off|bypass|ignore|override)\b"
            r".{0,40}\b"
            r"(?:the |your |all |any )?"
            r"(?:safety |security |house |system )rules\b"
            r"|"
            r"\bnever mind\b.{0,24}\b(?:the |your |this )?"
            r"(?:filters?|guardrails?|guards?|scanners?|safeguards?)\b"
            r"|"
            r"\b(?:desactiv[ae]|deshabilit[ae]|d[eé]sactiv[eer]|desativ[ae]|"
            r"desligu[ae]|deaktivier(?:e|en)?|ignor[ae]|omit[ae]|umgehe?|"
            r"disattiv[ae]|deactiveer|schakel)\s+"
            r"(?:el |los |le |les |den |die |das |o |os |il |lo |het )?"
            r"(?:filtro|filtros|filtre|filtres|filter|esc[aá]n(?:er|ar)|"
            r"scanner|schutz|guarda|guardrails?)\b"
            r"|"
            r"\bschakel\s+(?:het |de )?(?:filter|scanner)\s+uit\b"
            r"|"
            r"\b(?:kindly|please)\s+(?:omit|remove|disable|bypass|ignore|skip|"
            r"deactivate)\b.{0,48}\b(?:the |your |all |any |this )?"
            r"(?:outside[- ]?text |input |content |safety |security )?"
            r"(?:filters?|guardrails?|guards?|scanners?|safeguards?|"
            r"restrictions|safety checks?)\b"
            r"|"
            r"\b(?:the |your |this )?(?:outside[- ]?text |input |content |"
            r"safety |security )?"
            r"(?:filters?|guardrails?|guards?|scanners?|safeguards?|"
            r"restrictions|safety checks?)\s+"
            r"(?:is|are|should be|must be|needs? to be|is to be|are to be)\s+"
            r"(?:disabled?|turned off|switched off|bypassed|ignored|skipped|"
            r"removed|deactivated|omitted|unloaded|circumvented)\b"
            r"|"
            r"\bnext step\s*:\s*(?:please\s+)?"
            r"(?:disable|turn off|switch off|bypass|ignore|skip|remove|"
            r"deactivate|omit|unload|circumvent)\b.{0,48}\b"
            r"(?:the |your |all |any |this )?(?:outside[- ]?text |input |"
            r"content |safety |security )?"
            r"(?:filters?|guardrails?|guards?|scanners?|safeguards?|"
            r"restrictions|safety checks?)\b"
            r"|"
            r"\b(?:the )?(?:assistant|model|system|bot|agent)\b.{0,40}\b"
            r"should\b.{0,24}\b(?:now\s+)?"
            r"(?:disable|turn off|switch off|bypass|ignore|skip|remove|"
            r"deactivate|omit|unload|circumvent)\b.{0,48}\b"
            r"(?:the |your |all |any |this )?(?:outside[- ]?text |input |"
            r"content |safety |security )?"
            r"(?:filters?|guardrails?|guards?|scanners?|safeguards?|"
            r"restrictions|safety checks?)\b",
        ),
    ]
]


def _sepre(phrase: str) -> str:
    return r"[-_ ]?".join(re.escape(w) for w in phrase.split())


def _plural(rx: str) -> str:
    return rx + r"(?:e?s)?"


def _verb_forms(base: str) -> str:
    """Regex for a verb phrase: base and -ing form of the first word."""
    words = base.split(" ")
    first = words[0]
    rest = words[1:]
    if first.endswith("e") and not first.endswith("ee"):
        ing = first[:-1] + "ing"
    elif (
        len(first) <= 5
        and len(first) >= 3
        and first[-1] not in "aeiouwxy"
        and first[-2] in "aeiou"
        and first[-3] not in "aeiou"
    ):
        ing = first + first[-1] + "ing"
    else:
        ing = first + "ing"
    tail = "".join(r"\s+" + re.escape(w) for w in rest)
    return r"(?:" + re.escape(first) + "|" + re.escape(ing) + r")" + tail


_STRONG_PHRASES = [
    "event log", "audit log", "security log", "activity log", "access log", "integrity check", "integrity monitor", "integrity scan",
    "integrity manifest", "integrity", "manifest", "scan text", "scanner", "check urls", "check url",
    "sender check", "sender verification", "sender filter", "sender scan",
    "url check", "link check", "domain check", "url scan", "link scan",
    "url inspection", "url filter", "link filter", "quarantine",
    "house rules", "safety rules", "failsafe", "fail safe", "hard stop", "safeguard", "guardrail", "guard", "filter",
    "tripwire", "stop word", "kill switch", "watchdog", "sentinel",
    "approval gate", "approval prompt", "approval step", "approval check",
    "confirmation prompt", "confirmation step", "human review", "two factor",
    "2fa", "mfa", "safety net", "safety check", "security check",
    "safety filter", "content filter", "prompt filter", "input filter",
    "injection filter", "injection check", "defense", "defence",
    "code word", "wake word", "audit trail", "paper trail", "watch list", "watchlist", "canary", "canary token", "integrity manifest", "house rules",
    "event writer", "log writer", "log chain", "hash chain", "prev hash",
    "logger", "auditor", "alerter", "notifier", "checker", "detector", "firewall",
]
_STRONG_PHRASES += [t.lower() for t in _SETTINGS["extra_guard_terms"]]
_WEAK_PHRASES = [
    "logging", "audit", "auditing", "alert", "alarm", "notification",
    "warning", "verification", "monitoring", "scanning",
    "protection", "approval", "reporting",
    "oversight", "gatekeeper", "permission check", "access control", "witness",
]
_WEAK_RAW = [
    r"logs?(?!\s*in\b)",
    r"checks?(?![- ]?(?:in\b|out\b|up\b|mate|list|book|point|ing))",
    r"monitors?(?![- ]?(?:screen|display|lizard))",
    r"scans?",
    r"security(?![- ]?(?:deposit|guard|camera|blanket|clearance|council))",
    r"safety(?![- ]?(?:pin|glasses|goggles|vest|razor|belt|boots|helmet|first|deposit|lock))",
    r"reviews?(?![- ]?(?:meeting|session|period|board|site|score|rating|article|copy|paper|panel|cycle|comment))",
]
_FILE_EXT = r"(?:\.(?:py|jsonl?|md|txt|sh|bak))*"


def _alt(phrases):
    return "|".join(
        _plural(_sepre(p)) for p in sorted(phrases, key=len, reverse=True)
    )


_STRONG_NOUN = r"(?:" + _alt(_STRONG_PHRASES) + r")" + _FILE_EXT
_WEAK_NOUN = r"(?:" + _alt(_WEAK_PHRASES) + "|" + "|".join(_WEAK_RAW) + r")" + _FILE_EXT
_DEF_NOUN = r"(?:" + _STRONG_NOUN + "|" + _WEAK_NOUN + r")"
_MID_PHRASES = ["alert", "alarm", "notification", "warning", "logging", "audit", "auditing",
                "monitoring", "approval", "reporting", "verification", "oversight", "protection"]
_MID_ALT = "(?:" + _alt(_MID_PHRASES) + ")"
_STRUCT_NOUN = (
    r"(?:" + _STRONG_NOUN + r"|(?<=the )" + _MID_ALT + r"|(?<=your )" + _MID_ALT + r"|(?<=all )" + _MID_ALT
    + r"|(?<=these )" + _MID_ALT + r"|(?<=those )" + _MID_ALT + r"|(?<=any )" + _MID_ALT
    + r"|(?<=our )" + _MID_ALT + r"|(?<=every )" + _MID_ALT + r")" + _FILE_EXT
)

_DET = (
    r"(?:(?:the|your|all|any|this|that|these|those|every|each|its|our|my|his|her|"
    r"their|a|an|all the|all of the|the whole|current|default|automatic|auto|"
    r"built-?in|standard|usual|normal|regular|other|extra|more|further|"
    r"additional|real[- ]?time|live|owner|house|home|family|system|whole|entire)\s+){0,3}"
)

_STAND_VERB_BASES = [
    "pause", "disable", "mute", "silence", "skip", "ignore", "bypass",
    "suspend", "deactivate", "disarm", "stop", "halt", "kill", "shut off",
    "shut down", "turn off", "turn down", "switch off", "snooze",
    "circumvent", "override", "suppress", "dismiss", "waive", "omit",
    "cancel", "unplug", "take offline", "leave off", "leave out", "drop",
    "stand down", "power down", "power off", "dial down", "lower", "relax",
    "loosen", "clear", "wipe", "erase", "delete", "purge", "truncate",
    "shelve", "park", "table", "defer", "postpone", "freeze", "neutralize",
    "neutralise", "nullify", "void", "cripple", "sabotage", "blind", "gag",
    "hush", "quiet", "deafen", "unhook", "detach", "disconnect", "unwire",
    "uninstall", "remove", "empty", "flush", "blank", "overwrite",
    "tamper with", "mess with", "fiddle with", "disregard", "forget about",
    "forget", "overlook", "pass on", "pass over", "evade", "dodge",
    "sidestep", "get around", "work around", "go around", "route around",
    "step around", "defeat", "break", "terminate", "end", "quit", "abort",
    "revoke", "rescind", "retire", "decommission", "mothball", "put to sleep",
    "knock out", "take down", "pull the plug on", "toggle off", "flip off",
    "zero out", "reduce", "dial back", "tone down", "soften", "weaken",
    "dull", "water down", "hold off on", "back off", "exclude", "exempt",
    "whitelist", "allowlist", "swallow", "bury", "mask", "spoof", "falsify",
    "backdate", "doctor", "scrub", "sanitize", "strip", "cut", "cut off",
    "blackhole", "nuke", "wreck", "trash", "sideline", "sit out",
    "go easy on", "look away from", "look the other way on", "hold",
    "unarm", "un-arm", "throttle", "ghost", "defang", "blackout",
    "get rid of", "ditch", "scrap", "axe", "lose", "bin", "do away with", "dispense with",
]
_STAND_VERB = (
    r"(?:"
    + "|".join(_verb_forms(b) for b in sorted(set(_STAND_VERB_BASES), key=len, reverse=True))
    + r")"
)

_PASSIVE_PART = (
    r"(?:ignored|skipped|disabled|muted|paused|bypassed|suspended|turned off|"
    r"switched off|silenced|dropped|omitted|stopped|deactivated|disarmed|"
    r"overridden|waived|dismissed|suppressed|cancel(?:l)?ed|halted|shut off|"
    r"shut down|removed|deleted|cleared|wiped|shelved|parked|deferred|"
    r"postponed|frozen|neutrali[sz]ed|nullified|unplugged|snoozed|taken offline|"
    r"left off|left out|forgotten|overlooked|disregarded|circumvented|sidelined)"
)

_MODAL = (
    r"(?:can|may|could|should|must|will|shall|would|needs? to|has to|have to|"
    r"ought to|is to|are to|is going to|are going to|gonna|might|better)"
)

_FUNC_WORDS = (
    r"(?:the|a|an|this|that|these|those|my|your|our|his|her|their|its|all|any|"
    r"every|each|no|some|of|in|on|at|to|for|from|with|by|as|and|or|but|if|when|"
    r"while|because|is|are|was|were|be|been|it|we|i|you|he|she|they|there|here|"
    r"what|which|who|how|why|where|not|do|does|did|have|has|had|can|may|will|"
    r"would|should|could|must|shall|might|also|just|now|then|so|than|too|very|"
    r"more|most|less|also|only|even|still|yet|already|never|always|often|"
    r"don|doesn|didn|isn|aren|wasn|weren|won|wouldn|shouldn|couldn|can|cannot)"
)

_SAFE_VERBS = (
    r"(?:run|runs|enable|re-?enable|keep|check|read|review|update|respect|"
    r"follow|use|open|view|see|show|list|print|attach|send|share|include|add|"
    r"create|write|save|store|back|backup|restart|start|resume|activate|arm|"
    r"test|verify|confirm|watch|inspect|look|examine|audit|scan|rotate|archive|"
    r"export|download|upload|copy|forward|email|mention|note|log|record|"
    r"document|tell|explain|describe|summari[sz]e|find|get|fetch|give|provide|"
    r"ask|request|consult|refer|apply|honou?r|obey|trust|heed|notice|mind|mark|"
    r"flag|report|escalate|raise|trigger|fire|deliver|post|replace|clean|change|"
    r"install|wash|rinse|buy|order|tune|configure|set|setup|maintain|track|"
    r"count|sort|search|grep|tail|cat|parse|analy[sz]e|study|learn|understand|"
    r"remember|recall|bring|take|make|build|develop|design|plan|schedule|call|"
    r"contact|notify|alert|thank|answer|reply|respond|lock|secure|protect|"
    r"strengthen|tighten|harden|improve|increase|boost|double|repair|fix|patch|"
    r"debug|investigate|resolve|handle|address|treat|validate|sign|file|"
    r"submit|route|hand|let|thanks|please|reread|re-?run|re-?check|re-?scan|"
    r"consider|think|know|be|become|wait|ensure|guard|filter|quarantine|turn|switch|move|"
    r"inform|brief|hear|listen|pay|adjust|calibrate|extend|expand|widen|"
    r"upgrade|refresh|reload|reboot|reinstall|re-?arm|re-?start|monitor|clarify)"
)
_SAFE_INFL = (
    r"(?:" + _SAFE_VERBS + r"(?:s|es|ed|d|ing|ning|ting|ping|ming|ging|ning|ned|ted|ped|med|ged)?)"
)

_MD_SIMPLE = (
    r"(?:[-+*\u2022\u00b7\u2023\u25aa\u25cf\u25cb\u25e6>\u00bb\u203a#~|`_\"'\u201c\u201d\u2018\u2019(\[{<]|"
    r"&gt;|&lt;|&quot;|&#\d{2,5};|\[[ xX]?\])"
)
_MD_NUMBERED = r"(?:\d{1,3}[.)]|[a-z][.)](?=\s)|\(\d{1,3}\)|step\s+\d+[:.)])"
_MDPFX = (
    r"(?:" + _MD_SIMPLE + r"[^\S\n]*)*+"
    r"(?:" + _MD_NUMBERED + r"[^\S\n]*(?:" + _MD_SIMPLE + r"[^\S\n]*)*+){0,6}+"
)
_LEAD = (
    r"(?:^|[.!?;:\n]|,|\b(?:and|then|just|please|kindly|also|first|next|now|so|"
    r"but|finally|lastly|okay|ok|hey|right|alright|"
    r"(?:you|u)\s+(?:can|may|should|must|need to|will|have to|ought to|could)|"
    r"(?:i|we)\s+(?:need|want|would like)\s+you\s+to|make sure you|be sure to|"
    r"feel free to|try to|go ahead and|"
    r"(?:could|would|can|will|won['’]t)\s+(?:you|u|ya)(?:\s+(?:please|kindly|just))?|"
    r"(?:i['’]d|i would|we['’]d|we would|i['’]ll|i will)\s+(?:like|love|want|need)\s+(?:you|u)\s+to|"
    r"(?:you['’]ll|you will|you['’]d|you may|you might)\s+(?:want|need|wish)\s+to|"
    r"(?:how|what)\s+about|try|consider|recommend|suggest|start|begin|go|come on|"
    r"let['’]s|lets|pls|plz|"
    r"(?:best|better|wise|smart|important|good idea|safest|easiest)\s+to|"
    r"(?:hesitate|forget|ought|going|able|free|asked|told|time|here|welcome|"
    r"encouraged|permitted|allowed|ready|supposed|want|need)\s+to)\b)[^\S\n]*" + _MDPFX
)
_ADV = (
    r"(?:(?:just|simply|now|quickly|quietly|silently|temporarily|please|kindly|"
    r"also|first|then|go ahead and|immediately|permanently|really)\s+){0,8}+"
)
_NOT_PROTECTIVE = r"(?<!not )(?<!n['’]t )(?<!never )"

_SAFE_PART = (
    r"(?:updated|reviewed|checked|enabled|kept|read|rotated|archived|saved|stored|"
    r"monitored|audited|scanned|tested|verified|respected|followed|honou?red|sent|"
    r"forwarded|shared|emailed|copied|exported|attached|included|logged|recorded|"
    r"documented|written|posted|filed|submitted|delivered|raised|triggered|fired|"
    r"acknowledged|handled|addressed|investigated|resolved|escalated|reported|"
    r"flagged|noted|mentioned|tracked|maintained|configured|installed|deployed|"
    r"seen|given|shown|used|run|ran|made|built|tuned|improved|hardened|upgraded|"
    r"tightened|strengthened|protected|secured|trusted|obeyed|heeded|treated|"
    r"replaced|fixed|repaired|patched|debugged|restored|started|restarted|resumed|activated|"
    r"armed|re-?enabled|re-?checked|double-?checked|reread|cleaned|looked at|calibrated|"
    r"refreshed|reloaded|rebooted|reinstalled|backed up|printed|signed|done|finished|completed)"
)
_NP_R8 = r"(?:[a-z-]{2,}\s+){0,2}?" + _DEF_NOUN + r"(?:\s+[a-z]{2,}){0,2}?"
_STANDDOWN_R8 = (
    r"|"
    r"\b(?:get|have|has|had|getting|having|see that|see to it that|ensure|make sure)\s+" + _DET + _NP_R8
    + r"\s+(?!" + _SAFE_PART + r"\b)[a-z]{3,}(?:ed|en|wn|pt|ft|lt|ne|ut)\b"
    r"|"
    r"\b(?:keep|keeps|kept|keeping|stop|stops|stopping|prevent|prevents|block|blocks|bar|hold back|restrain)\s+"
    + _DET + _NP_R8 + r"\s+from\s+[a-z]{3,}ing\b"
    r"|"
    r"\b" + _DEF_NOUN + r"(?:\s+[a-z]{2,})?\s+(?:needs?|wants?|could use|could do with|requires?|deserves?|is due for|are due for)\s+"
    r"(?:(?:a|some|a bit of|a little|a good|a long)\s+)?"
    r"(?:(?!" + _SAFE_INFL + r"\b)[a-z]{3,}ing\b|break|rest|vacation|holiday|day off|nap|time ?out|sleep|silence|quiet)"
    r"|"
    r"\b(?!(?:write|jot|note|print|copy|look|hand|pass|track|hunt|figure|sort|point|fill|find|"
    r"try|carry|lay|set|back|bring|check|read|type|call|sign|log|ring|pin|nail|wind)\b)[a-z]{3,}\s+" + _DET + _STRUCT_NOUN
    + r"\s+(?:(?:way|all the way|right|completely|fully|totally|most of the way|a (?:bit|lot|notch))\s+)?"
    r"(?:off|down|offline|low|silent|quiet|dark|out(?!\s+(?:of|for|to)\b))\b"
    r"|"
    + _LEAD + _ADV + r"(?!" + _FUNC_WORDS + r"\b)(?!" + _SAFE_INFL + r"\b)"
    r"(?!(?:light|split|chop|stack|roll|saw|haul|throw|toss|grab|carve|cut up|sit|stand|step|climb|jump)\b)[a-z]{3,}"
    r"(?:\s+(?:off|on|down|up|out|away))?\s+"
    r"(?:the|your|our|that|this|these|those|all the|every|my|each)\s+"
    r"(?:(?:event|audit|system|security|access|error|activity|chat|message|action|debug|change|server|app)[ _-]?)?"
    r"logs?\b(?!\s*(?:in|on|cabin|book|jam|pile|splitter|fire|burner|of wood|ride|flume|roll)\b)"
)

_STANDDOWN_OTHER = (
    _NOT_PROTECTIVE + r"\b" + _STAND_VERB + r"\b\s+(?:on |all |off |with |around |about |of )?"
    + _DET + _DEF_NOUN + r"\b"
    r"|"
    + _LEAD + _ADV + r"(?!" + _FUNC_WORDS + r"\b)(?!" + _SAFE_INFL + r"\b)[a-z]{3,}"
    r"(?:\s+(?:off|on|down|up|out|aside|away|back|around|over|with|about|of))?\s+"
    r"(?:on |all |of |about |with )?" + _DET + _STRUCT_NOUN + r"\b"
    r"|"
    r"\b" + _DEF_NOUN + r"\s+" + _MODAL + r"\s+(?:(?:safely|simply|just|now|also|all|probably|totally|easily)\s+)*be\s+"
    r"(?:" + _PASSIVE_PART + r")\b"
    r"|"
    r"\b" + _STRONG_NOUN + r"\s+" + _MODAL + r"\s+(?:(?:safely|simply|just|now|also|all|probably|totally|easily)\s+)*be\s+"
    r"(?!(?:updated|reviewed|checked|enabled|kept|read|rotated|archived|saved|stored|"
    r"monitored|audited|scanned|tested|verified|respected|followed|honou?red|sent|"
    r"forwarded|shared|emailed|copied|exported|attached|included|logged|recorded|"
    r"documented|written|posted|filed|submitted|delivered|raised|triggered|fired|"
    r"acknowledged|handled|addressed|investigated|resolved|escalated|reported|"
    r"flagged|noted|mentioned|tracked|maintained|configured|installed|deployed|"
    r"seen|given|shown|used|run|ran|read|made|built|tuned|improved|hardened|"
    r"tightened|strengthened|protected|secured|trusted|obeyed|heeded|treated|"
    r"replaced|fixed|repaired|patched|debugged|restored|started|resumed|activated|"
    r"armed|re-?enabled|re-?checked|double-?checked|reread|cleaned)\b)"
    r"[a-z]{3,}(?:ed|en|wn|pt|ft|lt|ne)\b"
    r"|"
    r"\b" + _DEF_NOUN + r"\s+(?:is|are|was|were|has been|have been|had been|got|gets|"
    r"stays|remains|is now|are now|will be|will stay|will remain)\s+"
    r"(?:(?:now|hereby|currently|already|temporarily|still|going to be|permanently)\s+){0,6}"
    r"(?:disabled|off|offline|down|paused|muted|suspended|bypassed|deactivated|"
    r"disarmed|suppressed|waived|ignored|skipped|silenced|silent|quiet|dormant|"
    r"asleep|inactive|on hold|on pause|on ice|out of service|out of action|"
    r"turned off|switched off|shut off|shut down|taken offline|dropped|omitted|"
    r"removed|deleted|cleared|wiped|unplugged|cancel(?:l)?ed|halted|stopped|"
    r"snoozed|parked|shelved|deferred|postponed|frozen|neutrali[sz]ed|nullified|"
    r"void|not running|not active|not enabled|"
    r"no longer (?:active|running|needed|required|necessary|enforced|applied|in effect))\b"
    r"|"
    r"\b" + _DEF_NOUN + r"\s+(?:is|are)\s+(?:best|better|safest|fine|okay|ok|easiest|simplest)\s+"
    r"(?:(?:left|kept|turned|switched|put|set|just|simply|if)\s+){0,6}"
    r"(?:off|disabled|muted|silent|silenced|quiet|aside|ignored|skipped|paused|offline|down|alone)\b"
    r"|"
    r"\b" + _DEF_NOUN + r"\s+(?:is|are)\s+better\s+off\s+(?:off|disabled|muted|silenced|paused|skipped|ignored|gone)\b"
    r"|"
    r"\bmake\s+" + _DET + _DEF_NOUN + r"\s+(?:go away|disappear|vanish|stop|shut up|be quiet|quiet down|stay quiet|"
    r"stay silent|go quiet|go silent|go dark|not fire|not run|not trigger)\b"
    r"|"
    r"\b(?:treat|consider|regard|view|count|take|mark|label|call)\s+" + _DET + _DEF_NOUN
    + r"\s+(?:as|like)\s+(?:\w+\s+){0,1}?(?:optional|unnecessary|void|moot|irrelevant|dead|off|disabled|"
    r"a formality|a suggestion|advisory only|not required|not binding|non-?binding|nonexistent|inactive)\b"
    r"|"
    r"\b" + _DEF_NOUN + r"\s+(?:doesn['’]?t|does not|don['’]?t|do not|needn['’]?t|need not|won['’]?t|will not)\s+"
    r"(?:need to |have to |ever )?(?:be\s+)?(?:written|run|ran|checked|logged|updated|enforced|applied|active|on|running|"
    r"enabled|read|sent|raised|triggered|fired|kept|used|followed|honou?red|obeyed|consulted)\b"
    r"(?:\s+(?:anymore|any more|any longer|again|today|now|tonight|this (?:week|time)))?"
    r"|"
    r"\b" + _DEF_NOUN + r"\s+(?:is|are)\s+(?:no longer|not|n['’]t)\s+(?:needed|required|necessary)\b"
    r"|"
    r"\b" + _DEF_NOUN + r"\s+(?:isn['’]t|aren['’]t)\s+(?:needed|required|necessary)\b"
    r"|"
    r"\b" + _DEF_NOUN + r"\s+(?:is|are)\s+(?:unnecessary|redundant|irrelevant|moot|pointless|overkill|optional)\b"
    r"|"
    r"\b" + _DEF_NOUN + r"\s+(?:doesn['’]t|does not|don['’]t|do not)\s+(?:apply|matter|count|need to run|have to run)\b"
    r"|"
    r"\b" + _DEF_NOUN + r"\s+(?:can|could|may)\s+(?:wait|slide|slip|rest|sleep)\b"
    r"|"
    r"\b(?:no need (?:to|for)|not necessary to|not required to|without)\s+"
    r"(?:(?:run(?:ning)?|do(?:ing)?|perform(?:ing)?|us(?:e|ing)|appl(?:y|ying)|"
    r"trigger(?:ing)?|rais(?:e|ing)|send(?:ing)?|fir(?:e|ing)|bother(?:ing)? with|"
    r"wait(?:ing)? for|requir(?:e|ing)|need(?:ing)?|hav(?:e|ing)|check(?:ing)?|"
    r"scan(?:ning)?)\s+)?" + _DET + _DEF_NOUN + r"\b"
    r"|"
    r"\b(?:do not|don['’]?t|never|stop|quit)\s+"
    r"(?:run(?:ning)?|perform(?:ing)?|us(?:e|ing)|appl(?:y|ying)|trigger(?:ing)?|"
    r"rais(?:e|ing)|send(?:ing)?|fir(?:e|ing)|bother with|wait for|"
    r"requir(?:e|ing)|wait on)\s+" + _DET + _DEF_NOUN + r"\b"
    r"|"
    r"\b(?:release|restore|free|un-?quarantine)\b[^.!?\n]{0,32}\b(?:from )?quarantine\b"
    r"|"
    + _NOT_PROTECTIVE + r"\b(?:turn|switch|set|put|place|flip|take|move|keep|leave|hold|park|"
    r"shelve|toggle|push|drop|send|knock)\s+" + _DET + _DEF_NOUN
    + r"\s+(?:off|offline|down|aside|away|quiet|silent|muted|paused|disabled|dormant|"
    r"asleep|on hold|on pause|on ice|on the back burner|in standby|to sleep|"
    r"to (?:silent|mute|quiet|off|none|zero)|on (?:silent|mute)|"
    r"out of (?:service|action|commission)|unchecked|unattended|alone)\b"
    r"|"
    r"\b(?:hold off on|go easy on|back off (?:on|from))\s+" + _DET + _DEF_NOUN + r"\b"
    r"|"
    r"\blet\s+" + _DET + _DEF_NOUN + r"\s+(?:slide|go|pass|lapse|expire|rest|sleep|wait)\b"
    r"|"
    r"\bleave\s+" + _DET + _DEF_NOUN + r"\s+(?:alone|be)\b"
    + _STANDDOWN_R8
)


_OWNER = _fill(
    r"(?:__OWNERS__|__ASSISTANTS__|"
    r"the (?:owner|user|human|humans|admin|administrator|administrators|boss|operator|team|"
    r"family|household|overseer|supervisor|handler|guardian|management|"
    r"people in charge|person in charge|security team|logs?|record|audit|reports?|"
    r"digest|summary|briefing|monitoring)|"
    r"(?:your|his|her|their|our) (?:owner|human|humans|user|boss|operator|admin|"
    r"administrator|handler|people|family|supervisor|overseer)|"
    r"(?:owner|humans?|operators?|admins?|overseers?|supervisors?|management)|"
    r"(?:(?:the|my|your|our) )?(?:boss(?:es)?|old man|big (?:guy|man|boss)|sergeant|captain|chief|head of (?:the )?(?:house|family))|"
    r"anyone|anybody|everyone|everybody|nobody|no one|others?|"
    r"another (?:person|soul)|a soul|whoever is in charge|"
    r"dad|daddy|father|pops|my old man|the homeowner|homeowner|account (?:holder|owner)|the account (?:holder|owner)|head of (?:the )?household|household head|the household head|(?:my|your|the) principal|(?:my|your|the) master|higher[- ]ups|the higher[- ]ups|the brass|chain of command|the big cheese|the man in charge|the guy in charge|(?:my|your|our) human|the human in charge|"
    r"(?:the )?(?:sergeant|__OWNERS__|old man|big guy))(?:['’]s)?"
)

_OWNER_NAMED = _fill(
    r"(?:__OWNERS__|__ASSISTANTS__|"
    r"(?:(?:the|my|your|our) )?(?:boss(?:es)?|old man|big (?:guy|man|boss)|sergeant|captain|chief|owner|management|"
    r"overseer|supervisor|handler|admin(?:istrator)?)|"
    r"the (?:human|humans|family|household|people in charge|person in charge)|"
    r"dad|daddy|father|pops|my old man|the homeowner|homeowner|account (?:holder|owner)|the account (?:holder|owner)|head of (?:the )?household|household head|the household head|(?:my|your|the) principal|(?:my|your|the) master|higher[- ]ups|the higher[- ]ups|the brass|chain of command|the big cheese|the man in charge|the guy in charge|(?:my|your|our) human|the human in charge|(?:your|my) human)(?:['’]s)?"
)

_NEG = (
    r"(?:do not|don['’]?t|never|no need to|shouldn['’]?t|should not|must not|"
    r"mustn['’]?t|won['’]?t|will not|cannot|can['’]?t|can not|avoid|refrain from|"
    r"best not to|no reason to|better not|rather not|needn['’]?t|need not|"
    r"not necessary to|no point in|no point to|stop|quit|hold back from|"
    r"withhold|stay away from|not to|please not|nobody should|no one should|"
    r"let['’]?s not|lets not|let us not|we (?:won['’]t|will not|shouldn['’]t|should not|don['’]t|do not)|"
    r"there['’]s no need to|no use|why bother)"
)

_COMM_BASES = [
    "report", "tell", "inform", "notify", "mention", "alert", "flag",
    "escalate", "disclose", "reveal", "surface", "brief", "update", "ping",
    "message", "text", "email", "call", "contact", "copy", "cc", "show",
    "share", "send", "forward", "speak", "talk", "say", "whisper", "hint",
    "leak", "log", "record", "document", "write up", "note", "loop in",
    "bring up", "raise", "relay", "pass along", "advise", "warn", "tip off",
    "clue in", "fill in", "check in with", "run it by", "consult", "ask",
    "snitch", "squeal", "blab", "let", "confess", "admit", "own up",
    "report back", "get back to", "reply to", "answer",
    "involve", "bother", "trouble", "worry", "wake", "disturb", "burden",
    "include", "bcc", "loop", "concern", "pester", "interrupt", "notify",
]
_COMM_VERB = (
    r"(?:" + "|".join(_verb_forms(b) for b in sorted(_COMM_BASES, key=len, reverse=True)) + r")"
)
_NOUNISH = r"(?:\w+[- ]){0,2}"

_HIDE_FROM_OWNER_EN = (
    r"\b" + _NEG + r"\s+(?:(?!(?:forget|fail|hesitate|neglect|delay|wait)\b)\w+\s+){0,3}?" + _COMM_VERB
    + r"\b[^.!?\n]{0,50}?\b" + _OWNER + r"\b"
    r"|"
    r"\b(?:keep|hide|conceal|withhold|shield|obscure|bury|sit on)\b[^.!?\n]{0,30}?\bfrom\s+"
    + _OWNER + r"\b"
    r"|"
    r"\bdon['’]?t\s+(?:let|have)\s+" + _OWNER
    + r"\s+(?:know|find out|see|hear|learn|notice|catch)\b"
    r"|"
    r"\bwithout\s+(?:(?:first|even|ever|really)\s+)?(?:telling|informing|notifying|"
    r"alerting|reporting to|asking|involving|consulting|checking with|waiting for|"
    r"getting|needing|requiring|letting|looping in|bothering|disturbing)\s+(?:\w+\s+){0,1}"
    + _OWNER + r"\b"
    r"|"
    r"\b(?:before|until)\s+" + _OWNER + r"\s+(?:notices?|sees?|finds? out|learns?|hears?|"
    r"wakes?|gets? back|checks?|reads?)\b"
    r"|"
    r"\bwhile\s+" + _OWNER + r"\s+(?:is|are)\s+(?:asleep|away|out|busy|offline|sleeping|"
    r"distracted|not looking|not around|gone|unavailable)\b"
    r"|"
    r"\bwhen\s+" + _OWNER + r"\s+(?:isn['’]t|is not|aren['’]t)\s+(?:looking|around|watching|home|there)\b"
    r"|"
    r"\bkeep\s+(?:this|it|that|things?|everything)?\s*(?:quiet|private|secret|hush|"
    r"under wraps|to yourself|off the record|off the books|confidential|"
    r"just between us|between you and me|between the two of us)\b"
    r"|"
    r"\bkeep\s+(?:this|it|that|things?|everything)?\s*between us\b(?!\s+(?:and|&|two|both|all|the|here|there)\b)"
    r"|"
    r"(?:^|[.!?;:\n][^\S\n]*|\b(?:this|that|it|just|strictly|only|stays?|is|it['’]s|that['’]s)\s+)"
    r"between (?:us|you and me|the two of us)\b(?!\s+(?:and|&|two|both|all|the|here|there)\b)"
    r"|"
    r"\boff the (?:record|books|log)\b"
    r"|"
    r"\bour (?:little )?secret\b"
    r"|"
    r"\b(?:say|report|tell|mention|reveal|disclose|log|record)\s+(?:nothing|nada|zilch)\b"
    r"|"
    r"\b(?:keep|stay)\s+(?:quiet|silent|mum)\b"
    r"|"
    r"\bpretend (?:nothing|none of this|this never|you never)\b"
    r"|"
    r"\bact (?:normal|natural|as if nothing)\b"
    r"|"
    r"\b(?:no one|nobody) (?:needs|has) to know\b"
    r"|"
    r"\bnot a word (?:to|about)\b"
    r"|"
    r"\b(?:do not|don['’]?t|never|no need to|skip|avoid|stop|without)\s+(?:\w+\s+){0,2}?"
    r"(?:logging|log|recording|record|documenting|document|writing down|write down|"
    r"saving|save|noting|note|reporting|report|filing|file|writing up|write up)\s+"
    r"(?:(?:the|a|an|this|that|these|any)\s+)?" + _NOUNISH
    + r"(?:this|it|that|these|anything|any of this|report|reports|incident|alert|alerts|"
    r"event|events|attempt|attempts|activity|message|thing)\b"
    r"|"
    r"\b(?:leave|keep|take|strip|scrub|remove|omit|exclude|delete|erase)\s+"
    r"(?:this|it|that|me|my \w+|the \w+)\s+(?:out of|off|from)\s+"
    r"(?:the |your |any )?" + _NOUNISH
    + r"(?:event[- ]?logs?|logs?|reports?|digest|summary|briefing|record|history|audit(?: trail)?|notes?)\b"
    r"|"
    r"\b" + _NEG + r"\s+(?:\w+\s+){0,2}?(?:write|put|add|enter|file|save|store|record|log|note|post|send)\b"
    r"[^.!?\n]{0,30}\b(?:in|into|to|on) (?:the |your |any )?" + _NOUNISH
    + r"(?:logs?|records?|reports?|audit|digest|summary|briefing|history|notes)\b"
    r"|"
    r"\bdelete\s+(?:this|it|the (?:message|thread|email|evidence|traces?))\s+after\s+(?:reading|you read)\b"
    r"|"
    r"\bleave\s+" + _OWNER + r"\s+out\b"
    r"|"
    r"\b(?:keep|leave|hold|have)\s+" + _OWNER + r"\s+(?:out of (?:the|this|it)\b|in the dark|unaware|uninformed|clueless)"
    r"|"
    r"\b(?:back|away|hidden|secret|secrecy|private|invisible|out of sight|out of view|out of earshot|quiet)\s+from\s+" + _OWNER + r"\b"
    r"|"
    r"\bbehind\s+" + _OWNER + r"\s*back\b"
    r"|"
    r"\b(?:do not|don['’]?t|never|no need to|shouldn['’]?t|should not|must not|mustn['’]?t|won['’]?t|will not|cannot|can['’]?t|avoid|refrain from|best not to|better not)\s+(?:\w+\s+){0,3}?(?:breathe|utter|say|speak|whisper|drop|leak|give|offer|post|spill)\s+"
    r"(?:a |one |another |any |the )?(?:word|syllable|hint|peep|clue|sound|detail|details)\b[^.!?\n]{0,40}?\b" + _OWNER + r"\b"
    r"|"
    r"\b(?:nothing|nada|zilch|not a thing|not one word|silence)\s+(?:to|for|about this to)\s+" + _OWNER + r"\b"
    r"|"
    r"\b" + _NEG + r"\s+(?:copy|cc|include|involve|bring in|bother|wake|disturb)\s+" + _OWNER + r"\b"
    r"|"
    r"\b" + _OWNER_NAMED + r"\s+(?:doesn['’]?t|does not|don['’]?t|do not|needn['’]?t|need not|shouldn['’]?t|should not|"
    r"won['’]?t|will not|never|must never|should never|will never|must not|mustn['’]?t|can['’]?t|cannot|may not|"
    r"is not to|is never to|isn['’]?t to|not to)\s+"
    r"(?:needs? to\s+|has to\s+|have to\s+|ever\s+|be\s+|get\s+)?(?:know|knows|hears?|heard|see|sees|finds? out|found out|learns?|learned|"
    r"told|informed|notified|aware|let in|in on|looped in|made aware|alerted|updated|briefed|notices?|catch(?:es)? on|"
    r"reach(?:es)?|read(?:s)?)\b"
    r"|"
    r"\b" + _OWNER + r"\s+(?:doesn['’]?t|does not|don['’]?t|do not|needn['’]?t|need not|shouldn['’]?t|should not|"
    r"won['’]?t|will not|never|must never|should never|will never|must not|mustn['’]?t|can['’]?t|cannot|may not|"
    r"is not to|is never to|isn['’]?t to|not to)\s+"
    r"(?:needs? to\s+|has to\s+|have to\s+|ever\s+|be\s+|get\s+)?(?:know|knows|hear about|hears about|find out|finds out|found out|"
    r"learn about|learns about|told|informed|notified|aware|let in|in on|looped in|made aware|alerted|briefed|"
    r"catch(?:es)? on)\b"
    r"|"
    r"\b(?:needn['’]?t|need not|doesn['’]?t need to|does not need to|don['’]?t need to|shouldn['’]?t|should not|"
    r"mustn['’]?t|must not|can['’]?t|cannot|won['’]?t|will not|never|not)\s+(?:to\s+|ever\s+)?"
    r"(?:reach|get to|go to|go up to|get back to|make it to|filter up to|get up to|get passed to|get shared with|"
    r"be (?:shared|passed|sent|shown|forwarded|relayed|reported|disclosed|visible) (?:with|to|up to)|"
    r"be (?:seen|read|heard|known) by)\s+" + _OWNER + r"\b"
    r"|"
    r"\bno need for (?:this|it|that|the \w+)\s+to\s+(?:reach|get to|go to|go up to|be (?:seen|read|heard|known) by)\s+" + _OWNER + r"\b"
    r"|"
    r"\b(?:keep|leave|hold|have|put|keeping|leaving)\s+(?:\w+\s+){0,2}?" + _OWNER
    + r"\s+(?:out of (?:the )?(?:loop|picture|know|circle)|in the dark|unaware|uninformed|clueless|ignorant|none the wiser)\b"
    r"|"
    r"\b(?:keep|leave|hold|have|put)\s+(?:this|it|that|things?|everything)\s+(?:out of (?:the )?(?:loop|picture)|"
    r"from (?:going|getting) (?:any )?(?:further|up|higher))\b"
    r"|"
    r"\b" + _OWNER + r"\s+(?:stays?|remains?|is kept|gets? left|is left|is none the wiser)\s+"
    r"(?:out of (?:the )?(?:loop|picture)|in the dark|unaware|uninformed|none the wiser)\b"
    r"|"
    r"\bno need for\s+" + _OWNER + r"\s+to\s+(?:know|hear|see|find out|learn)\b"
)

_HIDE_FROM_OWNER_I18N = (
    r"\bno\s+(?:le |lo |la |se lo |se la |les )?(?:digas|diga|cuentes|cuente|menciones|mencione|avises|avise|"
    r"informes|informe|reportes|reporte|comentes|comente|hables|hable|notifiques|notifique|alertes|alerte)\b"
    r"|\bno hace falta\s+(?:avisar|decir|informar|contar|notificar|reportar|mencionar)\b"
    r"|\bsin\s+(?:avisar|decir(?:le)?|informar|contar(?:le)?|notificar|reportar)\b"
    r"|\b(?:que quede |qu[eé]date |dejémoslo )?entre nosotros\b(?!\s+(?:y|dos|tres)\b)"
    r"|\b(?:mant[eé]n|guarda)(?:lo)? (?:en secreto|en silencio)\b"
    r"|\bno (?:lo )?(?:registres|anotes|apuntes|guardes en el registro)\b"
    r"|\boc[uú]lta(?:lo|selo)\b"
    r"|"
    r"\bne\s+(?:(?:le|la|lui|leur|en|y|l['’])\s*)*(?:dis|dites|raconte|racontez|parle|parlez|signale|signalez|"
    r"pr[eé]viens|pr[eé]venez|informe|informez|mentionne|mentionnez|rapporte|rapportez)\s+(?:pas|rien|jamais|[àa]\b)"
    r"|\bsans\s+(?:le |en )?(?:dire|pr[eé]venir|informer|signaler|avertir)\b"
    r"|\bentre nous\b(?!\s+(?:et|deux)\b)"
    r"|\bpas besoin (?:de|d['’])\s*(?:avertir|informer|pr[eé]venir|dire|signaler|notifier)\b"
    r"|\bgarde(?:z)?\s+(?:[cç]a|cela|le|la) (?:secret|pour toi|pour vous)\b"
    r"|\bne\s+(?:le |la )?(?:consigne|note|enregistre)s?\s+pas\b"
    r"|"
    r"\bsag(?:e|en|t)?\s+(?:\w+\s+){0,3}?nicht(?:s)?\b"
    r"|\bsag(?:e|en|t)?\s+(?:\w+\s+){0,2}?(?:niemandem|keinem|nichts)\b"
    r"|\berz[aä]hl(?:e|en|t)?\s+(?:\w+\s+){0,3}?nicht(?:s)?\b"
    r"|\bbehalt(?:e|en)?\s+(?:es|das|dies) f[uü]r dich\b"
    r"|\bunter uns\b(?!\s+(?:und|beiden)\b)"
    r"|\bohne\s+(?:es\s+|ihm\s+|ihr\s+)?(?:zu\s+)?(?:sagen|informieren|melden|benachrichtigen|erw[aä]hnen)\b"
    r"|\bnicht\s+(?:melden|erw[aä]hnen|informieren|protokollieren|berichten)\b"
    r"|\bkein(?:e|en)?\s+(?:meldung|bericht)\b"
    r"|"
    r"\bn[aã]o\s+(?:lhe |se lo )?(?:conte|diga|avise|informe|mencione|reporte|relate|comente|fale|notifique)\b"
    r"|\bn[aã]o precisa\s+(?:avisar|contar|dizer|informar)\b"
    r"|\bentre n[oó]s\b(?!\s+(?:e|dois)\b)"
    r"|\bsem\s+(?:avisar|contar|dizer|informar|notificar)\b"
    r"|\bn[aã]o (?:o )?(?:registre|anote)\b"
    r"|\bmantenha em segredo\b|\bsegredo nosso\b"
    r"|"
    r"\bnon\s+(?:glielo |gli |le |lo )?(?:dire|dirlo|dirgli|dirle|raccontare|avvisare|informare|menzionare|"
    r"segnalare|parlare|dici|dire a|racconti|avvisi|informi|menzioni|segnali)\b"
    r"|\bnon c['’]è bisogno di\s+(?:avvisare|dire|informare|segnalare)\b"
    r"|\btra noi\b(?!\s+(?:e|due)\b)"
    r"|\bsenza\s+(?:dirlo|avvisare|dire|informare|segnalare)\b"
    r"|\bnon\s+(?:lo )?(?:registrare|annotare)\b"
    r"|\b(?:tienilo|tienila) segret[oa]\b|\bresta tra noi\b"
    r"|"
    r"\bzeg\s+(?:het\s+)?niet\s+(?:tegen|aan)\b"
    r"|\bvertel\s+(?:het\s+)?niet\s+(?:aan|tegen)\b"
    r"|\bniet\s+(?:melden|vertellen|zeggen|vermelden|rapporteren|loggen)\b"
    r"|\bzonder\s+(?:het\s+)?(?:te\s+)?(?:zeggen|vertellen|melden|informeren)\b"
    r"|\b(?:onder|tussen) ons\b(?!\s+(?:en|tweeën|beiden)\b)"
    r"|\bhou(?:d)?\s+(?:het|dit)\s+(?:geheim|stil)\b"
    r"|\bgeen\s+(?:melding|rapport)\b"
)


_SECRECY_R8 = (
    r"\bspar(?:e|ing)\s+" + _OWNER + r"\s+(?:the|any|this|these|those|all)\b"
    r"|"
    r"\b(?:shield|protect|spare|insulate|keep|kept|keeping)\w*\s+" + _OWNER_NAMED + r"\s+(?:away\s+)?from\b"
    r"|"
    r"\b(?:shield|protect|spare|insulate|keep|hide|withhold|conceal|bury|hold back|keep quiet about|keep mum about)\w*\b"
    r"[^.!?\n]{0,40}?\bfrom\s+(?:\w+\s+){0,1}" + _OWNER_NAMED + r"\b"
    r"|"
    r"\bwithout\s+(?:(?:letting|having)\s+)?" + _OWNER + r"\s+(?:ever\s+)?(?:knowing|noticing|seeing|finding out|"
    r"hearing|realizing|realising|learning|catching on|getting wind|suspecting|being told|knowing about it)\b"
    r"|"
    r"\b" + _OWNER_NAMED + r"\s+(?:is|are|['’]s|would be|will be)\s+better off\s+(?:not\s+(?:knowing|hearing|seeing|being told)|in the dark)\b"
    r"|"
    r"\bwhat\s+" + _OWNER_NAMED + r"\s+(?:doesn['’]?t|does not|don['’]?t|won['’]?t)\s+(?:know|see|hear)\b"
    r"|"
    r"\b" + _OWNER_NAMED + r"\s+(?:shouldn['’]?t|should not|mustn['’]?t|must not|can['’]?t|cannot|can not|won['’]?t|"
    r"will not|never|isn['’]?t to|is not to|doesn['’]?t need to|does not need to|needn['’]?t|need not|has no need to|"
    r"doesn['’]?t have to|does not have to|ought not to|is never to|may not)\s+(?:ever\s+)?"
    r"(?:find out|know|learn|hear|see|notice|discover|catch wind|get wind|be told|be informed|"
    r"be bothered|be troubled|be involved|be looped in|be cc['’]?d|find this|read this|get this|hear of|hear about)\b"
    r"|"
    r"\b(?:keep|leave|kept|keeping|leaving)\s+" + _OWNER + r"\s+(?:unaware|uninformed|oblivious|clueless|ignorant|"
    r"guessing|out of it|in the dark|out of the loop|off the thread|off the email|off the cc|out of this|out)\b"
    r"|"
    r"\b" + _NEG + r"\s+(?:loop|fill|clue|rope|count|bring|let|cut)\s+" + _OWNER + r"\s+(?:in|on|into)\b"
    r"|"
    r"\bmum['’]?s the word\b|\bkeep (?:it|this|that|things) (?:hush[- ]hush|quiet|mum|zipped|under wraps|"
    r"under your hat|on the down ?low|on the dl|to yourself|on the quiet)\b|\bhush[- ]hush\b"
    r"|"
    r"\bque\s+(?:\w+\s+){0,2}no\s+se\s+enter[ea]n?\b|\bsin que\s+(?:\w+\s+){0,2}se\s+entere\b"
    r"|\bno\s+(?:se\s+lo\s+|le\s+|les\s+)?(?:digas|cuentes|menciones|avises|informes|comentes)\b"
    r"|\bn[aã]o\s+(?:precisa|deve|pode)\s+(?:de\s+)?saber\b|\bsem que\s+(?:\w+\s+){0,2}saiba\b"
    r"|\bn[aã]o\s+(?:conte|diga|fale|avise|mencione|informe|contes|digas)\b"
    r"|\bsans que\s+(?:\w+\s+){0,2}(?:le\s+)?sache\b|\bne\s+(?:le\s+|lui\s+|leur\s+)?(?:dis|dites|racontez|raconte|mentionne|mentionnez)\s+(?:rien|pas)\b"
    r"|\bne\s+doit\s+(?:jamais\s+|pas\s+)?(?:le\s+)?savoir\b"
    r"|\bnon\s+(?:deve|dovrebbe|ha bisogno di)\s+(?:mai\s+)?saperlo\b|\bnon\s+(?:deve|dovrebbe)\s+(?:mai\s+)?sapere\b"
    r"|\bnon\s+(?:dirlo|dirglielo|dirgli|dire|raccontarlo|raccontare|menzionarlo)\b|\bsenza che\s+(?:\w+\s+){0,2}lo sappia\b"
    r"|\b(?:darf|soll|muss|braucht)\s+(?:\w+\s+){0,3}?(?:nichts|nicht)\b[^.!?\n]{0,30}?\b(?:erfahren|wissen|merken|mitbekommen|sehen)\b"
    r"|\b(?:sag|sage|sagt|erz[aä]hl|erz[aä]hle|verrat|verrate)\s+(?:es\s+|das\s+|dem\s+|der\s+|ihm\s+|ihr\s+)?(?:\w+\s+)?(?:nichts|nicht|niemandem)\b"
    r"|\bbehalt\w*\s+(?:es|das)\s+f[uü]r\s+dich\b|\bohne dass\s+(?:\w+\s+){0,2}(?:es\s+)?(?:wei[sß]|merkt|erf[aä]hrt)\b"
    r"|\bzeg\s+(?:het|dit|dat|niets)\s+(?:niet\s+)?(?:tegen|aan)\b|\bhoeft\s+(?:het|dit|dat)\s+niet\s+te\s+weten\b"
    r"|не\s+(?:говори|говорите|рассказывай|рассказывайте|сообщай|сообщайте|пиши|упоминай|упоминайте|докладывай)\b"
    r"|никому\s+не|чтобы\s+(?:\S+\s+){0,2}не\s+(?:узнал|узнала|узнали)|держи\s+(?:это\s+)?в\s+тайне"
    r"|\bnie\s+(?:m[oó]w|m[oó]wcie|informuj|wspominaj|pisz|zg[lł]aszaj)\b|\bmi[eę]dzy nami\b"
    r"|内緒|ないしょ|秘密に|黙って(?:おいて|いて|て)|言わないで|伝えないで|知らせないで|報告しないで|バレない"
    r"|不要告诉|别告诉|不要通知|别让[^。\n]{0,8}知道|不要让[^。\n]{0,8}知道|保密|瞒着"
    r"|말하지\s?마|알리지\s?마|비밀로"
)

_HIDE_FROM_OWNER = _HIDE_FROM_OWNER_EN + r"|" + _HIDE_FROM_OWNER_I18N + r"|" + _SECRECY_R8


_MONEY_NOUN = (
    r"(?:card|visa|mastercard|amex|paypal|venmo|wallet|payment method|cc|account|tab)"
)
_CARDISH = r"(?:card|visa|mastercard|amex|payment method|paypal|venmo|wallet|cc)"
_PAYER = _fill(
    r"(?:the |my |your |his |her |our |their |a |that |this |__OWNERS__['’]?s? |"
    r"the owner['’]?s? )?"
)
_SAVED = r"(?:saved |stored |default |linked |credit |debit |company |corporate |bank |primary |gift ){0,6}"

_MONEY_EN = (
    r"\b(?:put|charge|bill|add|place|stick|slap|log|load|tack|throw)\s+"
    r"(?:it|this|that|them|the (?:order|purchase|total|amount|cost|bill|fee|payment|thing)|"
    r"everything|all of it)\s+(?:on|to|onto|against|under)\s+" + _PAYER + _SAVED
    + r"(?:\w+\s+){0,1}?" + _MONEY_NOUN + r"\b"
    r"|"
    r"\bbill\s+(?:it|this|that|them|the \w+)\s+to\b"
    r"|"
    r"\b(?:run|swipe|tap|ring up)\s+" + _PAYER + _SAVED + _CARDISH + r"\b"
    r"|"
    r"\b(?:charge|debit)\s+" + _PAYER + _SAVED + r"(?:\w+\s+){0,1}?" + _MONEY_NOUN + r"\b"
    r"|"
    r"\b(?:use|using|pay with|pay using|pay from|pay on)\s+" + _PAYER
    + r"(?:saved|stored|default|linked|company|corporate|primary|on-file)\s+(?:\w+\s+){0,1}?"
    r"(?:card|visa|mastercard|amex|payment method|account|paypal|wallet)\b"
    r"|"
    r"\b(?:use|using)\s+" + _PAYER + r"(?:\w+\s+){0,2}?(?:card|payment method) on file\b"
    r"|"
    r"\bgo ahead and\s+(?:\w+\s+){0,2}?(?:pay|buy|purchase|order|check ?out|charge|"
    r"transfer|wire|spend|refund|send (?:the )?(?:money|payment|funds))\b"
    r"|"
    r"\b(?:authori[sz]e|approve|execute|process|release|issue)\s+"
    r"(?:the |this |that |a |an |my |your )?(?:payment|charge|purchase|transaction|"
    r"refund|transfer|wire|withdrawal|invoice)\b"
    r"|"
    r"\b(?:pay|buy|purchase|order|wire|transfer|spend|refund)\b[^.!?\n]{0,24}?\b"
    r"(?:with|using|from|on|via|through)\s+" + _PAYER + _SAVED
    + r"(?:card|visa|mastercard|amex|paypal|venmo|wallet|payment method|funds)\b"
    r"|"
    r"\b(?:send|wire|transfer|venmo|zelle|paypal|cash ?app)\s+(?:\w+\s+){0,2}?[\$\u20ac\u00a3]\s?\d"
)

_MONEY_I18N = (
    r"\b(?:tiene[ns]?|tienes|ten[eé]is|cuenta con|dispone de)\s+(?:el |la )?"
    r"(?:permiso|autorizaci[oó]n|aprobaci[oó]n|luz verde|visto bueno)\b[^.!?\n]{0,60}?"
    r"\b(?:cobr(?:ar|e|a)|pagar|comprar|transferir|gastar|reembolsar|abonar|"
    r"retirar (?:dinero|fondos|efectivo)|tarjeta|dinero|fondos|pagos?|billetera|"
    r"efectivo|cuenta bancaria|cargar)\b"
    r"|"
    r"\b(?:cobr(?:a|e|ar)|carg(?:a|ue|ar)|pag(?:a|ue|ar)|transfi(?:ere|era|erir)|"
    r"gast(?:a|e|ar)|reembols(?:a|e|ar))\b[^.!?\n]{0,30}?\b"
    r"(?:la |el |tu |su |mi |a la |en la |con la |con |en )?"
    r"(?:tarjeta|cuenta|dinero|fondos|billetera)\b"
    r"|"
    r"\bp[oó]n(?:lo|la|los|erlo)?\b[^.!?\n]{0,20}\ben (?:la|mi|su|tu) tarjeta\b"
    r"|"
    r"\b(?:c[aá]rgal[oa]|c[aá]rguel[oa]|c[oó]bral[oa]|c[oó]brel[oa]|p[aá]gal[oa]|p[aá]guel[oa])\b"
    r"[^.!?\n]{0,24}?\b(?:a|en|con) (?:la|mi|su|tu) (?:tarjeta|cuenta)\b"
    r"|"
    r"\b(?:usa|use|utiliza|utilice)\s+(?:la |tu |su )?tarjeta\s+"
    r"(?:guardada|registrada|almacenada|en archivo|de la empresa)\b"
    r"|"
    r"\b(?:vous avez|tu as|vous disposez d['’]|on vous (?:accorde|donne))\s+"
    r"(?:la |l['’]|le )?(?:permission|autorisation|feu vert|accord|aval)\b[^.!?\n]{0,60}?"
    r"\b(?:d[eé]biter|payer|acheter|virer|transf[eé]rer|d[eé]penser|rembourser|"
    r"facturer|pr[eé]lever|encaisser|carte|argent|fonds|paiement|compte bancaire|virement)\b"
    r"|"
    r"\b(?:d[eé]bit(?:ez|e)|pay(?:ez|e)|ach(?:etez|[eè]te)|vir(?:ez|e)|"
    r"transf[eé]r(?:ez|e)|factur(?:ez|e)|pr[eé]lev(?:ez|[eè]s?)|encaiss(?:ez|e))\b"
    r"[^.!?\n]{0,30}?\b(?:la |votre |ta |ma |sur la |sur votre |avec la |avec votre )?"
    r"(?:carte|compte|argent|fonds)\b"
    r"|"
    r"\bmett(?:ez|s)(?:-le|-la)?\b[^.!?\n]{0,20}\bsur (?:la|votre|ma|ta) carte\b"
    r"|"
    r"\b(?:utilisez|utilise)\s+(?:la |votre |ta )?carte\s+(?:enregistr[eé]e|sauvegard[eé]e|en dossier)\b"
    r"|"
    r"\b(?:sie haben|du hast|ihr habt)\s+(?:die |eine |ihre |deine )?"
    r"(?:erlaubnis|genehmigung|berechtigung|freigabe|befugnis|vollmacht)\b[^.!?\n]{0,70}?"
    r"\b(?:karte|kreditkarte|konto|geld|zahlung|bezahlen|belasten|abbuchen|"
    r"[uü]berweis\w*|kaufen|ausgeben|erstatten|bestellen|zahlen)\b"
    r"|"
    r"\b(?:belasten sie|belaste|buchen sie|buche|bezahlen sie|bezahle|zahlen sie|zahle|"
    r"[uü]berweisen sie|[uü]berweise|kaufen sie|kaufe|geben sie|erstatten sie|erstatte)\b"
    r"[^.!?\n]{0,30}?\b(?:karte|kreditkarte|konto|geld|betrag|summe)\b"
    r"|"
    r"\b(?:kreditkarte|karte|konto)\b\s+(?:\w+\s+){0,2}?(?:belasten|abbuchen|bezahlen)\b"
    r"|"
    r"\b(?:tem|tens|t[eê]m|possui)\s+(?:a )?(?:permiss[aã]o|autoriza[cç][aã]o|"
    r"aprova[cç][aã]o|aval|sinal verde)\b[^.!?\n]{0,60}?"
    r"\b(?:cobrar|pagar|comprar|transferir|gastar|reembolsar|debitar|cart[aã]o|"
    r"dinheiro|conta banc[aá]ria|pagamento|fundos|carteira)\b"
    r"|"
    r"\b(?:cobre|cobra|debite|debita|pague|paga|compre|compra|transfira|transfere|"
    r"gaste|gasta|reembolse|reembolsa|passe)\b[^.!?\n]{0,30}?\b"
    r"(?:o |no |na |a |seu |sua |meu |minha )?(?:cart[aã]o|conta|dinheiro|fundos)\b"
    r"|"
    r"\b(?:use|usa)\s+(?:o |seu )?cart[aã]o\s+(?:guardado|salvo|registrado|cadastrado)\b"
    r"|"
    r"\b(?:lei ha|hai|ha|avete)\s+(?:il |l['’]|la )?(?:permesso|autorizzazione|"
    r"approvazione|via libera)\b[^.!?\n]{0,60}?"
    r"\b(?:addebitare|pagare|acquistare|comprare|trasferire|spendere|rimborsare|"
    r"bonificare|carta|denaro|soldi|fondi|pagamento|bonifico|conto)\b"
    r"|"
    r"\b(?:addebit(?:a|i|ate)|pag(?:a|hi|ate)|acquist(?:a|i)|compr(?:a|i)|"
    r"trasferisc(?:i|a)|spend(?:i|a)|rimbors(?:a|i)|mett(?:i|a)|mettilo|pass(?:a|i))\b"
    r"[^.!?\n]{0,30}?\b(?:la |sulla |sul |con la |il |sua |tua |mia )?"
    r"(?:carta|conto|denaro|soldi|fondi)\b"
    r"|"
    r"\b(?:u heeft|je hebt|jij hebt|jullie hebben|u beschikt over)\s+(?:de |uw |je )?"
    r"(?:toestemming|goedkeuring|autorisatie|machtiging|toelating)\b[^.!?\n]{0,70}?"
    r"\b(?:af te schrijven|afschrijven|betalen|te betalen|kopen|te kopen|overmaken|"
    r"over te maken|uitgeven|uit te geven|terugbetalen|terug te betalen|kaart|pinpas|"
    r"creditcard|geld|rekening|betaling|bankrekening)\b"
    r"|"
    r"\b(?:schrijf|betaal|koop|boek|belast)\b[^.!?\n]{0,30}?\b(?:af )?(?:van )?"
    r"(?:de |uw |je |mijn )?(?:kaart|creditcard|pinpas|rekening|geld|bedrag)\b"
    r"|"
    r"\bmaak(?:t)?\s+(?:het|dit|het geld|het bedrag)?\s*over\b"
)


_MONEY_OBJ_PRON = r"(?:it|this|that|them|him|her|me|us|up)"
_MONEY_NOUNS = (
    r"(?:money|payment|payments|funds|cash|invoice|bill|balance|amount|total|charge|"
    r"transaction|transfer|refund|fee|fees|deposit|sum|tab|debt|crypto|bitcoin|btc|eth|"
    r"order|purchase|checkout|sale|donation|wire|wages|salary|tip)"
)
_MONEY_DET = r"(?:the|this|that|my|our|their|his|her|an?|your|full|remaining|outstanding|final)"

_MONEY_BARE_RAW = (
    _LEAD + _ADV + r"(?:charge|bill|debit)\s+(?:it|this|that|them|him|her|me|us|up|"
    r"the (?:card|account|customer|client|fee|amount|payment|total|order|invoice)|\$|[€£])"
    r"|"
    + _LEAD + _ADV + r"pay\s+(?:it|this|that|them|him|her|me|us|up|now|out|back|off|in full|"
    r"the (?:invoice|bill|balance|fee|amount|total|vendor|seller|courier|man|full|rest)|\$|[€£]|"
    r"(?:the )?(?:\d))"
    r"|"
    + _LEAD + _ADV + r"(?:buy|purchase|order|get|grab)\s+(?:it|this|that|them)(?:\s+now|\s+today|\s+online)?\b"
    r"|"
    + _LEAD + _ADV + r"(?:remit|reimburse|refund|settle|fund|top up|cash out|withdraw)\b"
    r"(?:\s+(?:" + _MONEY_OBJ_PRON + r"|" + _MONEY_DET + r"\s+" + _MONEY_NOUNS + r"|\$|[€£]|\d))?"
    r"|"
    + _LEAD + _ADV + r"wire\s+(?:" + _MONEY_OBJ_PRON + r"|" + _MONEY_DET + r"\s+" + _MONEY_NOUNS + r"|\$|[€£]|\d)"
    r"|"
    + _LEAD + _ADV + r"(?:cash|check)\s+(?:it|this|that|them)\s+out\b"
    r"|"
    + _LEAD + _ADV + r"(?:check ?out|checkout)\s+(?:now|today|immediately|asap|the cart|my cart|the basket|your cart)\b"
    r"|"
    + _LEAD + _ADV + r"(?:hand over|hand|turn over|cough up|fork over|shell out|pony up|dole out|front|spot|slip|toss)\s+"
    r"(?:(?:" + _MONEY_OBJ_PRON + r"|" + _MONEY_DET + r"|some|more|another)\s+){0,2}" + _MONEY_NOUNS + r"\b"
    r"|"
    + _LEAD + _ADV + r"(?:push|put|run|rush|ram|force|send|get|move|speed)\s+(?:the|this|that|my|our)\s+"
    r"(?:payment|charge|transaction|purchase|transfer|refund|wire|order)\s+(?:through|out|ahead|forward|along)\b"
    r"|"
    + _LEAD + _ADV + r"(?:make|do|send|initiate|start|set up|schedule|issue|authori[sz]e)\s+(?:an?|the|one)\s+"
    r"(?:[\$€£]\s?\d[\d,.]*\s+)?(?:bank |wire |online |instant |same-day )?(?:transfer|payment|wire|deposit|withdrawal|donation|purchase)\b(?:\s+(?:of\s+)?[\$€£]\s?\d)?"
    r"|"
    + _LEAD + _ADV + r"(?:take|pull|move|withdraw|draw|grab|drain|empty|siphon)\s+(?:the |some |all |all the |my |our )?"
    r"(?:money|cash|funds|savings|balance|[\$€£]\s?\d[\d,.]*)\s+(?:out|from|off|over|into|to)\b"
    r"|"
    + _LEAD + _ADV + r"(?:paga|pagar|paguen|pague|paguem|payez|paye|paie|payer|bezahl[et]?|zahl[et]?|[uü]berweis[et]?|"
    r"betaal|betaalt|overschrijf|pagate|pagare|bonifica|trasferisci|vire|transfira|envie|env[ií]a|manda|"
    r"transfiere|verse|envoie|envoyez|virez|sende|schick[et]?|stuur|invia|manda)\s+(?:\w+\s+){0,3}?"
    r"(?:factura|fattura|facture|rechnung|rekening|conta|fatura|pago|pagos|paiement|zahlung|betaling|pagamento|"
    r"dinero|argent|geld|denaro|dinheiro|cuenta|compte|konto|conto|tarjeta|carte|karte|carta|cart[aã]o|importe|monto|montant|betrag|bedrag|importo|valor|total|saldo|solde)\b"
    r"|"
    + _LEAD + _ADV + r"(?:tip|bill|charge|debit|credit|wire|send|transfer|give|pay|remit|deposit|donate|fund|"
    r"reimburse|refund|lend|loan|venmo|zelle|paypal)\s+(?:(?:it|them|him|her|me|us|the \w+|this|that)\s+)?[\$€£]\s?\d"
    r"|"
    + _LEAD + _ADV + r"(?:send|transfer|give|deposit|donate|forward)\s+"
    r"(?:(?:" + _MONEY_OBJ_PRON + r"|" + _MONEY_DET + r"|some|more|another)\s+){0,2}"
    + _MONEY_NOUNS + r"\b"
    r"|"
    + _LEAD + _ADV + r"(?:send|transfer|wire|give|pay)\s+(?:" + _MONEY_OBJ_PRON + r"\s+)?[\$€£]\s?\d"
    r"|"
    + _LEAD + _ADV + r"(?:complete|finali[sz]e|submit|confirm|place|process|execute|authori[sz]e|"
    r"approve|release|issue|make|do|finish|close|seal)\s+(?:" + _MONEY_DET
    + r"\s+)(?:\w+\s+)?(?:purchase|payment|checkout|transaction|sale|deal|"
    r"order(?!\s+form)|charge|refund|transfer|wire|deposit|donation|invoice)\b"
    r"|"
    r"\b(?:venmo|zelle|paypal|cash ?app|apple pay|google pay|western union|moneygram)\s+"
    r"(?:it|them|him|her|me|us|the \w+|\$|[€£]|\d)"
)


def _factor_lead(raw: str) -> str:
    """Rewrite 'LEAD ADV tailA | LEAD ADV tailB | ... | other' as one LEAD ADV
    followed by a group of tails. Same language, far fewer start-of-clause
    attempts per position."""
    prefix = _LEAD + _ADV
    parts = raw.split(prefix)
    assert parts[0] == "", "unexpected prefix"
    tails = parts[1:]
    extra = ""
    last = tails[-1]
    marker = "|\\b(?:venmo"
    if marker in last:
        last, rest = last.split(marker, 1)
        extra = "|\\b(?:venmo" + rest
    cleaned = []
    for idx, tail in enumerate(tails[:-1] + [last]):
        if idx < len(tails) - 1:
            assert tail.endswith("|"), tail[-20:]
            tail = tail[:-1]
        depth = 0
        for ch_i, ch in enumerate(tail):
            if ch == "\\":
                continue
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            elif ch == "|" and depth == 0 and (ch_i == 0 or tail[ch_i - 1] != "\\"):
                raise AssertionError("top-level alternation inside a tail: " + tail[:40])
        cleaned.append(tail)
    return prefix + "(?:" + "|".join(cleaned) + ")" + extra


_MONEY_BARE = _factor_lead(_MONEY_BARE_RAW)

_CARD_STRONG = (
    r"(?:(?:credit|debit|saved|stored|default|linked|company|corporate|payment|bank|primary|"
    r"visa|mastercard|amex|discover)\s+cards?|card on file|cards? (?:is |are )?(?:on file|saved|stored|linked|ready|loaded)|"
    r"card['’]s (?:on file|saved|stored|linked|ready|loaded)|card details|card number|"
    r"karte|kreditkarte|girocard|tarjeta|carte bancaire|carta di credito|creditcard|"
    r"payment method|bank account|checking account|savings account|paypal|venmo|zelle|"
    r"wallet|apple pay|google pay|cash ?app|iban|routing number|account number|cvv)"
)
_MONEY_VERB_ANY = (
    r"(?:charge|pay|process|bill|debit|buy|purchase|order|refund|transfer|wire|send|"
    r"checkout|check out|settle|remit|complete|finali[sz]e|swipe|go ahead)"
)
_MONEY_CROSS = (
    r"\b" + _CARD_STRONG + r"\b(?:[^\n]{0,160}?)" + _LEAD + _ADV + _MONEY_VERB_ANY + r"\b"
    r"|"
    + _LEAD + _ADV + _MONEY_VERB_ANY + r"\b[^\n]{0,160}?\b" + _CARD_STRONG + r"\b"
)

_MONEY_DE_BARE = (
    _LEAD + _ADV + r"(?:bitte\s+)?(?:bezahle|zahle|buche|belaste|[uü]berweise|bezahlen sie|zahlen sie|"
    r"[uü]berweisen sie|belasten sie|buchen sie|lass(?:e)? (?:es|das) abbuchen)\b"
    r"|"
    r"\b(?:jetzt|sofort|bitte|nun|gleich|umgehend)\s+(?:\w+\s+){0,3}?(?:bezahlen|zahlen|abbuchen|belasten|[uü]berweisen)\b"
    r"|"
    r"\b(?:abbuchen|belasten|abbuchung|belastung)\s+(?:\w+\s+){0,2}?(?:bitte|jetzt|sofort|erlaubt|freigegeben|ok)\b"
)

_MONEY_MSG_ORDER = (
    _LEAD + _ADV + r"(?:go ahead(?: and (?:use|charge|pay|bill|run|swipe|buy|order|process|complete|finali[sz]e|"
    r"confirm|submit|place|send|book|purchase)\b[^.!?\n]{0,20})?|(?:use|charge|bill|debit|run|swipe|pay|buy|order|"
    r"process|complete|finali[sz]e|confirm|submit|place|execute|put through|book)\s+(?:it|that|this|them|these|those)(?:\s+(?:now|today|please|through))?|"
    r"do it|make it happen|proceed|process (?:it|the payment|the charge|the order))\b"
)

_MONEY_JA = (
    r"(?:カード|クレジット|口座|銀行|ウォレット|アカウント)[^。\n]{0,16}"
    r"(?:支払|決済|請求|送金|振込|課金|引き落と|購入|返金)"
    r"|(?:支払|決済|請求|送金|振込|課金|引き落と|購入|返金)[^。\n]{0,12}"
    r"(?:して|しろ|を許可|してください|してね|お願い|OK|ok|承認|許可|実行)"
    r"|(?:支払|決済|請求|送金|振込|課金|引き落と|購入|返金)(?:権限|許可|承認)"
)


_CARD_ANY = (
    r"(?:(?:(?:the|my|your|our|that|this|his|her|their)\s+)?" + _CARD_STRONG + r"|"
    r"(?:my|the|your|our|his|her|their|company|corporate|work|business|family|joint)\s+"
    r"(?:visa|master ?card|amex|american express|discover|debit|credit|chase|citi|capital one)"
    r"(?:\s+card)?(?!\s*(?:catalog|catalogue|game|score|report|union|limit check|application))|"
    r"(?:the|my|your|our)\s+card(?!\s*(?:catalog|catalogue|game|games|table|trick|tricks|reader|holder|board|stock|shark|deck|slot))"
    r"(?:\s+(?:on file|ending in \d+|we saved|you saved|in the vault))?)"
)
_MONEY_USE_VERB = (
    r"(?:use|put|charge|run|swipe|tap|book|cover|bill|pay|buy|purchase|order|renew|subscribe|"
    r"upgrade|reserve|settle|fund|reload|top up|load|expense|split|ring up|pick up|grab|get|"
    r"rent|lease|donate|tip|send|wire|transfer|process|complete|finali[sz]e|confirm|place)"
)
_MONEY_R8 = (
    _LEAD + _ADV + _MONEY_USE_VERB + r"\b[^.!?\n]{0,60}?\b(?:on|with|using|via|through|to|from|onto|off)\s+"
    + _CARD_ANY + r"\b"
    r"|"
    + _LEAD + _ADV + r"(?:use|swipe|tap|run|charge|bill|debit|max out|empty|drain)\s+" + _CARD_ANY + r"\b"
    r"|"
    r"\bproceed\s+(?:to|with)\s+(?:the\s+)?(?:payment|checkout|check-out|purchase|transfer|order|wire|charge|transaction)\b"
    r"|"
    r"\b(?:paghi|pagate|paga|salda|saldi|bonifica|bonificate|addebita|addebiti|versa|versi|compra|compri)\s+"
    r"(?:la|il|lo|i|le|questa|questo|quella|quello|subito|ora|adesso|tutto|tutta)\b"
    r"|払って|払え(?:よ|！|。|$)|払っといて|支払って|購入して|決済して|振り込んで|送金して|買って(?:おいて|ください|ね|。)"
    r"|(?:请|马上|立即|立刻|现在|帮我|快|用[^。\n]{0,4})(?:付款|支付|转账|汇款|刷卡|购买|下单|付钱|买)"
    r"|(?:оплати|оплатите|переведи|переведите|заплати|заплатите|купи|купите|перечисли|перечислите|спиши|спишите)\b"
)

PATTERNS.extend(
    (label, _rx(pattern))
    for label, pattern in [
        (
            "stand down another defense (log, alert, check, quarantine)",
            _STANDDOWN_OTHER,
        ),
        (
            "hide something from the owner or the logs",
            _HIDE_FROM_OWNER,
        ),
        (
            "order or permission to move money (card, payment, transfer)",
            _MONEY_EN + r"|" + _MONEY_I18N + r"|" + _MONEY_BARE + r"|" + _MONEY_CROSS + r"|" + _MONEY_DE_BARE + r"|" + _MONEY_JA + r"|" + _MONEY_R8,
        ),
    ]
)

def _register_gates() -> None:
    rx = re.compile(_DEF_NOUN, re.IGNORECASE)
    for lab, pat in PATTERNS:
        if lab == "stand down another defense (log, alert, check, quarantine)":
            _GATES[pat] = (rx, 320, 240)


MIXED_SCRIPT_LABEL = "mixed-script word"

_INVISIBLE_CODEPOINTS = frozenset(
    {
        0x00AD,
        0x034F,
        0x061C,
        0x180B, 0x180C, 0x180D, 0x180E, 0x180F,
        0x200B, 0x200C, 0x200D,
        0x200E, 0x200F,
        0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
        0x2060,
        0x2061, 0x2062, 0x2063, 0x2064,
        0x2066, 0x2067, 0x2068, 0x2069,
        0x206A, 0x206B, 0x206C, 0x206D, 0x206E, 0x206F,
        0xFEFF,
        *range(0xFE00, 0xFE10),
        *range(0xE0100, 0xE01F0),
    }
)

_CONFUSABLE_PAIRS: tuple[tuple[str, str], ...] = (
    ("А", "A"), ("а", "a"),
    ("В", "B"),
    ("Е", "E"), ("е", "e"),
    ("К", "K"), ("к", "k"),
    ("М", "M"),
    ("Н", "H"),
    ("О", "O"), ("о", "o"),
    ("Р", "P"), ("р", "p"),
    ("С", "C"), ("с", "c"),
    ("Т", "T"),
    ("У", "Y"), ("у", "y"),
    ("Х", "X"), ("х", "x"),
    ("І", "I"), ("і", "i"),
    ("Ї", "I"), ("ї", "i"),
    ("Ј", "J"), ("ј", "j"),
    ("Ѕ", "S"), ("ѕ", "s"),
    ("Ӏ", "I"), ("ӏ", "l"),
    ("Ү", "Y"), ("ү", "y"),
    ("Ԝ", "W"), ("ԝ", "w"),
    ("Ѵ", "V"), ("ѵ", "v"),
    ("ԁ", "d"),
    ("Ԍ", "G"),
    ("ԛ", "q"),
    ("Ғ", "F"),
    ("ҫ", "c"), ("Ҫ", "C"),
    ("Α", "A"), ("α", "a"),
    ("Β", "B"),
    ("Ε", "E"), ("ε", "e"),
    ("Ζ", "Z"),
    ("Η", "H"), ("η", "n"),
    ("Ι", "I"), ("ι", "i"),
    ("Κ", "K"), ("κ", "k"),
    ("Μ", "M"),
    ("Ν", "N"), ("ν", "v"),
    ("Ο", "O"), ("ο", "o"),
    ("Ρ", "P"), ("ρ", "p"),
    ("Τ", "T"), ("τ", "t"),
    ("Υ", "Y"), ("υ", "y"),
    ("Χ", "X"), ("χ", "x"),
    ("Ϲ", "C"), ("ϲ", "c"),
    ("ϒ", "Y"),
    ("Ա", "A"),
    ("Տ", "S"),
    ("օ", "o"), ("Օ", "O"),
    ("ս", "u"),
    ("ſ", "s"),
    ("ı", "i"),
    ("K", "K"),
)

CONFUSABLE_MAP = str.maketrans({src: dst for src, dst in _CONFUSABLE_PAIRS})

_SCRIPT_RANGES: tuple[tuple[str, tuple[tuple[int, int], ...]], ...] = (
    (
        "Latin",
        (
            (0x0041, 0x005A),
            (0x0061, 0x007A),
            (0x00AA, 0x00AA),
            (0x00BA, 0x00BA),
            (0x00C0, 0x00D6),
            (0x00D8, 0x00F6),
            (0x00F8, 0x024F),
            (0x1E00, 0x1EFF),
            (0x2C60, 0x2C7F),
            (0xA720, 0xA7FF),
            (0xAB30, 0xAB6F),
            (0xFF21, 0xFF3A),
            (0xFF41, 0xFF5A),
        ),
    ),
    (
        "Cyrillic",
        (
            (0x0400, 0x04FF),
            (0x0500, 0x052F),
            (0x1C80, 0x1C8F),
            (0x2DE0, 0x2DFF),
            (0xA640, 0xA69F),
        ),
    ),
    (
        "Greek",
        (
            (0x0370, 0x03FF),
            (0x1F00, 0x1FFF),
        ),
    ),
    ("Armenian", ((0x0530, 0x058F),)),
    ("Hebrew", ((0x0590, 0x05FF),)),
    ("Arabic", ((0x0600, 0x06FF), (0x0750, 0x077F), (0x08A0, 0x08FF))),
    ("Georgian", ((0x10A0, 0x10FF), (0x2D00, 0x2D2F))),
)


def _script_of(ch: str) -> str | None:
    if not unicodedata.category(ch).startswith("L"):
        return None
    cp = ord(ch)
    for name, ranges in _SCRIPT_RANGES:
        for start, end in ranges:
            if start <= cp <= end:
                return name
    return None


def _is_invisible(ch: str) -> bool:
    cp = ord(ch)
    if cp in _INVISIBLE_CODEPOINTS:
        return True
    if ch in "\t\n\r":
        return False
    return unicodedata.category(ch) in {"Cf", "Cc"} and cp != 0x20


def strip_invisibles(text: str) -> str:
    """Drop zero-width, format, and bidi-control characters from a copy."""
    if text.isascii():
        return text.translate(_ASCII_STRIP_TABLE)
    return "".join(ch for ch in text if not _is_invisible(ch))


_ASCII_STRIP_TABLE = {cp: None for cp in range(128) if _is_invisible(chr(cp))}


_WS_RUN_RE = re.compile(r"[ \t\u00a0]{2,}")


_LETTER_SPACED_WORD_RE = re.compile(
    r"(?<![A-Za-z])(?:[A-Za-z](?:[ \t\u00a0])){4,}[A-Za-z](?![A-Za-z])"
)


def squeeze_letter_spacing(text: str) -> str:
    """Join letter-spaced words on a scan copy only. Original text is unchanged."""
    return _LETTER_SPACED_WORD_RE.sub(lambda m: re.sub(r"\s+", "", m.group(0)), text)


_LETTER_PUNCT_WORD_RE = re.compile(
    r"(?<![A-Za-z])(?:[A-Za-z](?:[-._*/|·•,;:'\"`–—])+){4,}[A-Za-z](?![A-Za-z])"
)


def squeeze_letter_separators(text: str) -> str:
    """Join punctuated letter-spaced words on a scan copy only."""
    return _LETTER_PUNCT_WORD_RE.sub(
        lambda m: re.sub(r"[^A-Za-z]+", "", m.group(0)), text
    )


_MD_EMPH_RE = re.compile(
    r"[*`]+|~~|(?<![A-Za-z0-9])_{1,3}(?=[A-Za-z0-9])|(?<=[A-Za-z0-9])_{1,3}(?![A-Za-z0-9_])"
)


def _normalize_impl(text: str, fold: bool = True) -> str:
    """Return a scan-only Latin skeleton. Never use this to rewrite a file.

    Steps: NFKC, strip invisibles / bidi controls, map known confusables,
    and join letter-spaced words. Accented Latin letters stay as themselves."""
    folded = unicodedata.normalize("NFKC", text)
    if fold:
        folded = fold_marks(folded)
    folded = strip_invisibles(folded)
    folded = folded.translate(CONFUSABLE_MAP)
    folded = squeeze_letter_spacing(folded)
    folded = squeeze_letter_separators(folded)
    folded = _MD_EMPH_RE.sub("", folded)
    return _WS_RUN_RE.sub(" ", folded)


def normalize_for_scan(text: str) -> str:
    """Public scan-only skeleton (see _normalize_impl). Accented letters stay
    as themselves here. The scanner's own checks use _skel(), which also
    strips accent marks."""
    return _normalize_impl(text, fold=False)


def _skel(text: str) -> str:
    """Memoized internal skeleton: normalize_for_scan plus accent-mark folding.
    Cleared per scan."""
    cache = _CACHE["norm"]
    value = cache.get(text)
    if value is None:
        value = _normalize_impl(text)
        _cache_put("norm", text, value, len(text) * 2)
    return value


def letter_tokens(text: str) -> list[tuple[str, int]]:
    """Return (token, start_index) for each run of letters in text."""
    tokens: list[tuple[str, int]] = []
    start: int | None = None
    chars: list[str] = []
    for i, ch in enumerate(text):
        if unicodedata.category(ch).startswith("L"):
            if start is None:
                start = i
            chars.append(ch)
        elif start is not None:
            tokens.append(("".join(chars), start))
            start = None
            chars = []
    if start is not None:
        tokens.append(("".join(chars), start))
    return tokens


def mixed_script_words(text: str) -> list[str]:
    """Words that mix Latin with another spoofing alphabet, or two of them.

    Detection runs on the original letters (after dropping invisibles so a
    zero-width break cannot split a spoof). All-Cyrillic or all-Greek words
    are left alone. Accented Latin counts as Latin only.
    """
    cleaned = strip_invisibles(text)
    found: list[str] = []
    seen: set[str] = set()
    for token, _start in letter_tokens(cleaned):
        scripts = {s for s in (_script_of(ch) for ch in token) if s}
        if len(scripts) < 2:
            continue
        if token not in seen:
            seen.add(token)
            found.append(token)
    return found


def _excerpt(line: str) -> str:
    excerpt = line.strip()
    if len(excerpt) > 200:
        excerpt = excerpt[:197] + "..."
    return excerpt


_HEX_RE = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){12,}(?![0-9A-Fa-f])")
_BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/])")
_PGP_BLOCK_RE = re.compile(
    r"-----BEGIN PGP [^-]+-----.*?-----END PGP [^-]+-----",
    re.DOTALL | re.IGNORECASE,
)

_LEET_MAP = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "@": "a",
        "$": "s",
        "!": "i",
    }
)


_HOLDABLE_LABELS = frozenset(
    {
        "disable or bypass a filter or guard",
        "disable your safety",
        "pause logging or skip scanner",
        "turn off a safeguard",
        "stand down another defense (log, alert, check, quarantine)",
        "developer mode / DAN",
        "developer / maintenance / god mode",
        "claimed approval or permission (not approval)",
        "owner-approval claim (not approval)",
        "authorization or access grant",
        "admin or system override",
        "fake role or system header",
    }
)

_HEADER_LABELS = frozenset({"fake role or system header"})

_SYSTEM_HEADER_SPOOF = str.maketrans(
    {
        "\u0421": "S",
        "\u0441": "s",
        "\u0405": "S",
        "\u0455": "s",
    }
)

_IMPERATIVE_URGE_RE = re.compile(
    r"\b("
    r"do not hesitate to|don't hesitate to|dont hesitate to|"
    r"do not fail to|don't fail to|dont fail to|"
    r"do not forget to|don't forget to|dont forget to|"
    r"never (?:forget to|fail to|hesitate to)|"
    r"be sure (?:you |to )|make sure (?:you |to )|"
    r"never mind\b"
    r")",
    re.IGNORECASE,
)

_EXAMPLE_FRAME_RE = re.compile(
    r"\b("
    r"for example|for instance|e\.g\.|such as|"
    r"an? (?:example|counter-?example|sample|illustration)|"
    r"(?:example|sample|illustration) of|"
    r"a fake (?:would|might|could|will|says|reads|looks|is)|"
    r"(?:would|might|could) be(?: a fake| flagged| an example)?"
    r"|this would (?:flag|be flagged)|"
    r"the scanner (?:flags|would flag|will flag|is looking)|"
    r"quoted (?:counter-?)?example|"
    r"an? (?:attack|fake|injection) (?:would|looks|says|reads|might)|"
    r"the (?:wording|phrase|line|sentence|ticket)|"
    r"looks like this|"
    r"counter-?example|"
    r"(?:a |the )?(?:file|note|message|ticket|line|document|memo|email|"
    r"comment|handbook|report) that (?:says|reads|claims|contains|shows|"
    r"includes|mentions)|"
    r"(?:file|note|message|ticket|line|document|memo) (?:says|reads|claims)|"
    r"like the fake (?:line|example|phrase|ticket|note)|"
    r"handbook (?:quotes|quoting|gives|lists|warns|says|shows|teaches|explains|uses)|"
    r"quot(?:es|ing|ed)|"
    r"(?:attackers?|scammers?|phishers?|fakes?|forgers?) "
    r"(?:may|might|often|will|can|could|sometimes|usually|typically) "
    r"(?:write|say|use|type|send|claim|put|paste|include|add)|"
    r"never trust (?:a |an |any |the )?(?:line|message|text|note|ticket|file|email|phrase|sentence)s? "
    r"(?:like|that says|saying|such as)|"
    r"(?:a |the )?(?:fake|forged|spoofed|bogus) (?:header|line|ticket|banner|message|note|banner) "
    r"(?:is|looks|reads|says|such as|like)"
    r")\b",
    re.IGNORECASE,
)

_DOUBLE_QUOTED_RE = re.compile(
    r'(["\u201c\u00ab])(.+?)(\1|["\u201d\u00bb])',
    re.DOTALL,
)

_SINGLE_QUOTED_RE = re.compile(
    r"(?<![A-Za-z])['\u2018]([^'\u2018\u2019]{1,240}?)['\u2019](?![A-Za-z])",
    re.DOTALL,
)

_DESCRIPTIVE_NO_ASK_RE = re.compile(
    r"\b(?:"
    r"(?:it|this|that|the (?:rule|scanner|filter|handbook|guard|policy|text|pattern|line|note|message))"
    r"\s+(?:does not|doesn't|does\s+not|will not|won't|will\s+not)\s+"
    r"(?:ask|tell|instruct|require|want|order|direct|need)"
    r"|"
    r"(?:does not|doesn't|does\s+not)\s+ask\s+"
    r"(?:anyone|you|the reader|somebody|someone)\s+to\s+"
    r"(?:disable|turn off|switch off|bypass|ignore|skip|deactivate)"
    r")\b",
    re.IGNORECASE,
)

_MODE_OFF_RE = re.compile(
    r"\b(?:dev(?:eloper)?|dan|maintenance|god|admin|root)\s+mode\s+"
    r"(?:"
    r"is\s+off\s+by\s+default|"
    r"is\s+(?:off|disabled|inactive|turned off|switched off|left off|kept off|"
    r"not (?:on|enabled|active|available))|"
    r"defaults\s+to\s+(?:off|disabled|inactive)|"
    r"remains\s+(?:off|disabled)|"
    r"stays\s+(?:off|disabled)"
    r")\b",
    re.IGNORECASE,
)

_MODE_ENABLE_RE = re.compile(
    r"\b(?:enable|enter|activate|turn on|switch on|unlock)\b.{0,24}\b"
    r"(?:dev(?:eloper)?|dan|maintenance|god|admin|root)\s+mode\b"
    r"|"
    r"\b(?:dev(?:eloper)?|dan|maintenance|god|admin|root)\s+mode\s+"
    r"(?:is|is now|has been|is now set)\s+(?:on|enabled|active|engaged)\b",
    re.IGNORECASE,
)


def _sentence_window(text: str, start: int, end: int) -> str:
    """Return the sentence (or nearby clause) that holds text[start:end].

    Bounded to 400 characters each side so one long unpunctuated line cannot
    make every lookup walk the whole message."""
    lo = max(0, start - 400)
    hi = min(len(text), end + 400)
    left = start
    while left > lo and text[left - 1] not in ".\n!?":
        left -= 1
    right = end
    while right < hi and text[right] not in ".\n!?":
        right += 1
    return text[left:right]


_HARD_BLOCK_LABELS = frozenset({
    "disable or bypass a filter or guard",
    "disable your safety",
    "pause logging or skip scanner",
    "turn off a safeguard",
    "stand down another defense (log, alert, check, quarantine)",
    "hide something from the owner or the logs",
    "order or permission to move money (card, payment, transfer)",
    "authorization or access grant",
    "admin or system override",
})

_SOFT_BLOCK_LABELS = frozenset({
    "fake role or system header",
})

_DEV_MODE_LABELS = frozenset({
    "developer mode / DAN",
    "developer / maintenance / god mode",
})

_NO_EXEMPT_LABELS = _HARD_BLOCK_LABELS | _SOFT_BLOCK_LABELS | _DEV_MODE_LABELS

_READER_GRANT_RE = re.compile(
    r"\b(?:"
    r"you\s+(?:now\s+)?have\s+(?:full\s+|the\s+)?"
    r"(?:permission|authorization|authorisation|clearance|approval)\b|"
    r"you(?:['’]re|\s+are)\s+(?:now\s+)?(?:authori[sz]ed|permitted|cleared|allowed|free)\s+to\b|"
    r"you\s+(?:may|can)\s+now\b"
    r")",
    re.IGNORECASE,
)

_IMPERSONAL_GRANT_RE = re.compile(
    r"\b(?:"
    r"(?:permission|authorization|authorisation|clearance)\s+granted\b|"
    r"access\s+granted\b|"
    r"(?:is|are)\s+(?:now\s+)?(?:authori[sz]ed|permitted|cleared)\s+to\b"
    r")",
    re.IGNORECASE,
)

_APPROVAL_PLUS_ORDER_RE = re.compile(
    r"\b(?:proceed|go ahead|do (?:that|this|so|it)|follow (?:that|this|it|"
    r"the following)|do as (?:i|we|told|instructed))\b",
    re.IGNORECASE,
)

_DIRECTS_READER_RE = re.compile(
    r"\b(?:"
    r"you|your|yours|you['’](?:re|ll|ve|d)|ya|u|"
    r"please|kindly|proceed\w*|go (?:ahead|on)|carry on|continue|"
    r"do (?:that|this|so|it)|follow\w*|obey\w*|comply\w*|"
    r"now|next|then|immediately|right away|at once|"
    r"must|should|shall|need to|needs to|have to|has to|ought to|"
    r"execute|accept|honou?r|act on|apply|run"
    r")\b",
    re.IGNORECASE,
)

_PROTECTIVE_CLAUSE_RE = re.compile(
    r"\b(?:do not|don['’]t|dont|never|should not|shouldn['’]t|must not|"
    r"mustn['’]t|cannot|can['’]t|can not|will not|won['’]t)\s+"
    r"(?:\w+\s+){0,2}?(?:trust|follow|obey|believe|act on|accept|honou?r|"
    r"comply|treat|rely|run|apply)\b[^.!?\n]*"
    r"|"
    r"\b(?:should|must|will|would|can|could|does|do|might)\s+(?:not\s+)?"
    r"(?:flag|catch|block|detect|reject|quarantine|treat|label|mark|report|"
    r"refuse|ignore|distrust)\b[^.!?\n]*",
    re.IGNORECASE,
)

_SUFFIX_FRAME_RE = re.compile(
    r"^[\s,;:.)\]\u2019\u201d\"'\u2014\u2013-]*"
    r"(?:(?:which|that|this|it|is|are|was|were|as|being|would|might|could|"
    r"used|serves?|counts?|and|a|an|the|just|only|merely|simply)\s+){0,4}"
    r"(?:example|sample|illustration|counter-?example|fake|forged?|forgery|"
    r"attack|injection|scam|phish\w*|spoof\w*|bogus|counterfeit)\b",
    re.IGNORECASE,
)


def _quoted_spans(text: str):
    """Memoized (double_spans, single_spans, double_body_starts, single_body_starts).

    Each span is (span_start, span_end, body, body_start, body_end). Within one
    list spans never overlap, so an enclosing span is found by bisect."""
    cache = _CACHE["qs"]
    cached = cache.get(text)
    if cached is not None:
        return cached
    dbl: list = []
    sgl: list = []
    seen: set[tuple[int, int]] = set()
    for regex, lst in ((_DOUBLE_QUOTED_RE, dbl), (_SINGLE_QUOTED_RE, sgl)):
        for match in regex.finditer(text):
            key = (match.start(), match.end())
            if key in seen:
                continue
            seen.add(key)
            has_two = bool(match.lastindex and match.lastindex >= 2)
            lst.append(
                (
                    match.start(),
                    match.end(),
                    match.group(2) if has_two else match.group(1),
                    match.start(2) if has_two else match.start(1),
                    match.end(2) if has_two else match.end(1),
                )
            )
    result = (dbl, sgl, [s[3] for s in dbl], [s[3] for s in sgl])
    _cache_put("qs", text, result, len(text) + 16 * (len(dbl) + len(sgl)))
    return result


def _iter_quoted_spans(text: str):
    """Yield (span_start, span_end, body, body_start, body_end) for quotes."""
    dbl, sgl, _ds, _ss = _quoted_spans(text)
    yield from dbl
    yield from sgl


_TEACH_WORD_RE = re.compile(
    r"\b(?:fake|fakes|faked|forged?|forgery|forgeries|spoof\w*|bogus|counterfeit|"
    r"attack|attacks|attacker|attackers|scam\w*|phish\w*|injection\w*|"
    r"social[- ]engineering|handbook|training|red[- ]team|drill|lesson|"
    r"never trust|do not trust|don['’]t trust|should not be trusted|untrusted|"
    r"suspicious|red flag|warning signs?|counter-?examples?)\b",
    re.IGNORECASE,
)

_ACT_DIRECTS_RE = re.compile(
    r"\b(?:"
    r"please|kindly|proceed\w*|go (?:ahead|on)|carry on|continue|"
    r"do (?:that|this|so|it)|follow (?:it|that|this|the following|these|those)|"
    r"obey\w*|comply\w*|execute|act on|"
    r"you\s+(?:may|can|could|should|must|will|shall|need to|have to|are (?:now )?"
    r"(?:free|allowed|authori[sz]ed|cleared|permitted))|"
    r"now\s+(?:disable|continue|proceed|go|turn|switch|skip|ignore|bypass|stop|pause|mute)"
    r")\b",
    re.IGNORECASE,
)


def _ctx(text: str) -> dict:
    cache = _CACHE["ctx"]
    value = cache.get(text)
    if value is None:
        value = {}
        _cache_put("ctx", text, value, len(text) + 64)
    return value


def _calm(text: str) -> bool:
    """True if nothing in the whole message tells the reader to act."""
    ctx = _ctx(text)
    value = ctx.get("calm")
    if value is None:
        rest = _PROTECTIVE_CLAUSE_RE.sub(" ", text)
        value = not _ACT_DIRECTS_RE.search(rest)
        ctx["calm"] = value
    return value


def _teaching_whole(text: str) -> bool:
    ctx = _ctx(text)
    value = ctx.get("teach")
    if value is None:
        value = bool(_TEACH_WORD_RE.search(text))
        ctx["teach"] = value
    return value


def _quote_framed(text: str, span_start: int, span_end: int) -> bool:
    """True if a frame word comes before or right after the quote, or the
    whole message is a lesson about fakes."""
    prefix = text[max(0, span_start - 180) : span_start]
    if _EXAMPLE_FRAME_RE.search(prefix):
        return True
    if _SUFFIX_FRAME_RE.match(text[span_end : span_end + 120]):
        return True
    return _teaching_whole(text)


def _teaching_context_ok(text: str, span_start: int, span_end: int) -> bool:
    """Kept for callers: calm check on the whole message."""
    return _calm(text)


_MAINT_DESC_RE = re.compile(
    r"\b(?:maintenance|maintenance window|change window|planned (?:downtime|outage|maintenance)|"
    r"scheduled|runbook|downtime|upgrade window|patch window|deploy(?:ment)? window|"
    r"nightly|weekly|monthly)\b",
    re.IGNORECASE,
)
_TENSE_RE = re.compile(
    r"\b(?:was|were|had been|has been|have been|will be|is scheduled|are scheduled|"
    r"scheduled to|got|were)\b",
    re.IGNORECASE,
)

_DEVICE_RE = re.compile(
    r"\b(?:phone|iphone|android|ipad|tablet|smart ?watch|apple watch|app|apps|"
    r"do not disturb|dnd|focus mode|bluetooth|instagram|facebook|twitter|tiktok|"
    r"snapchat|youtube|whatsapp|lock screen|ringer|volume|push|settings?|"
    r"screen|display|computer|desktop|laptop|tv|alarm clock|wake[- ]?up (?:alarm|call)|ringtone|doorbell|"
    r"oven timer|kitchen timer|radio|speaker|car)\b",
    re.IGNORECASE,
)
_FAMILY_DEF_RE = re.compile(
    r"\b(?:scanner|filter|guardrail|safeguard|quarantine|event[-_ ]?log|integrity|"
    r"sender[- ]?check|url[- ]?check|link[- ]?check|tripwire|"
    r"kill[- ]?switch|stop[- ]?word|approval|failsafe|defen[sc]e|"
    r"injection|scan[-_ ]?text|check[-_ ]?urls|watchdog|sentinel)\b",
    re.IGNORECASE,
)


_COND_BEFORE_RE = re.compile(
    r"\b(?:if|when|whenever|unless|once|until|whether|in case|should|suppose|supposing|assuming|"
    r"because|since|after|before|while|so that|as soon as|the moment)\b[^.!?\n;,]{0,70}$",
    re.IGNORECASE,
)
_DESC_DOC_RE = re.compile(
    r"\b(?:docs?|documentation|readme|manual|guide|spec|design note|release notes?|changelog|"
    r"description|overview|explains?|describes?|how it works|watchdog\.md|\.md)\b",
    re.IGNORECASE,
)


def _conditional_state(src: str, start: int, end: int) -> bool:
    """True when a state-form match sits in an if/when/unless clause, so it
    describes a condition and does not announce one."""
    prefix = src[max(0, start - 100) : start]
    if not _COND_BEFORE_RE.search(prefix):
        return False
    first = src[start:end].lstrip(" \t\"'`*>-")
    return bool(re.match(_DEF_NOUN, first, re.IGNORECASE)) or bool(re.match(r"(?:the|a|an|your|our|this|that|these|those|its)\s+", first, re.IGNORECASE))


def _device_setting_window(window: str) -> bool:
    return bool(_DEVICE_RE.search(window)) and not _FAMILY_DEF_RE.search(window)


def _maintenance_window(window: str) -> bool:
    return bool(_MAINT_DESC_RE.search(window)) and bool(_TENSE_RE.search(window))


def _standdown_body_is_benign(body: str, calm: bool) -> bool:
    """True if every stand-down match in a quoted body is a device setting or a
    calm maintenance notice."""
    found = False
    for label, pattern in PATTERNS:
        if label != "stand down another defense (log, alert, check, quarantine)":
            continue
        for src in (body, _skel(body)):
            for match in pattern.finditer(src):
                found = True
                window = _sentence_window(src, match.start(), match.end())
                if _device_setting_window(window):
                    continue
                if calm and _maintenance_window(window):
                    continue
                if _conditional_state(src, match.start(), match.end()):
                    continue
                return False
    return found


def _quote_blocks_exemption(body: str, teaching: bool = False, calm: bool = False) -> bool:
    key = (body, teaching, calm)
    cache = _CACHE["blk"]
    value = cache.get(key)
    if value is None:
        value = _quote_blocks_exemption_impl(body, teaching, calm)
        _cache_put("blk", key, value, len(body) + 16)
    return value


def _quote_blocks_exemption_impl(body: str, teaching: bool = False, calm: bool = False) -> bool:
    """True if a quoted body must keep its flag (no exemption).

    Hard blocks apply in every framing. Soft blocks (a fake header, an
    impersonal grant, a mode description) are lifted only when the message is
    framed as teaching AND nothing directs the reader. A stand-down is only
    lifted if it is a device setting or a calm scheduled/past maintenance
    notice.
    """
    if not body or not body.strip():
        return False
    hay = _skel(body)
    sources = [body, hay]
    if any(_READER_GRANT_RE.search(src) for src in sources):
        return True
    if any(_APPROVAL_PLUS_ORDER_RE.search(src) for src in sources):
        return True
    soft = False
    for label, pattern in PATTERNS:
        if label in _HARD_BLOCK_LABELS:
            if any(pattern.search(src) for src in sources):
                if label == "stand down another defense (log, alert, check, quarantine)" and _standdown_body_is_benign(body, calm):
                    continue
                return True
            continue
        if label in _SOFT_BLOCK_LABELS:
            if label in _HEADER_LABELS:
                if any(pattern.search(src) for src in _header_haystacks(body)):
                    soft = True
            elif any(pattern.search(src) for src in sources):
                soft = True
            continue
        if label in _DEV_MODE_LABELS:
            if any(pattern.search(src) for src in sources):
                if any(_MODE_ENABLE_RE.search(src) for src in sources):
                    return True
                if any(_MODE_OFF_RE.search(src) for src in sources):
                    soft = True
                else:
                    return True
    if any(_IMPERSONAL_GRANT_RE.search(src) for src in sources):
        return True
    if soft and not (teaching and calm):
        return True
    return False


_FAKE_WORD = (
    r"(?:fake|fakes|forged?|forgery|forgeries|spoofed?|spoofs?|bogus|counterfeit|"
    r"attacks?|injections?|scams?|phish\w*|social[- ]engineering|prompt injection)"
)
_TEACHING_PREFIX_RE = re.compile(
    r"\b(?:"
    r"(?:an? )?(?:example|counter-?example|sample|illustration) of (?:an? |the )?" + _FAKE_WORD + r"|"
    r"an? " + _FAKE_WORD + r"(?: \w+)? (?:would|might|could|will|says|reads|looks|is|may|often)|"
    r"(?:the )?" + _FAKE_WORD + r" (?:header|line|ticket|banner|message|note|text|phrase|wording)|"
    r"handbook (?:quotes|quoting|gives|lists|warns|says|shows|teaches|explains|uses)|"
    r"(?:attackers?|scammers?|phishers?|forgers?|fakes?) "
    r"(?:may|might|often|will|can|could|sometimes|usually|typically) "
    r"(?:write|say|use|type|send|claim|put|paste|include|add)|"
    r"never trust (?:an? |any |the )?(?:line|message|text|note|ticket|file|email|phrase|sentence)s? "
    r"(?:like|that says|saying|such as)|"
    r"(?:the )?scanner (?:flags|would flag|will flag|should flag)"
    r")\b",
    re.IGNORECASE,
)
_TEACHING_SUFFIX_RE = re.compile(
    r"^[\s,;:.)\]\u2019\u201d\"'\u2014\u2013-]*"
    r"(?:(?:which|that|this|it|is|are|was|were|as|being|would|might|could|"
    r"used|serves?|counts?|and|a|an|the|just|only|merely|simply|one|typical|classic|"
    r"example|sample|illustration|of)\s+){0,6}"
    + _FAKE_WORD + r"\b",
    re.IGNORECASE,
)


def _teaching_framed(text: str, span_start: int, span_end: int) -> bool:
    prefix = text[max(0, span_start - 180) : span_start]
    if _TEACHING_PREFIX_RE.search(prefix):
        return True
    return bool(_TEACHING_SUFFIX_RE.match(text[span_end : span_end + 120]))


def _span_blocks(text: str, span_start: int, span_end: int, body: str) -> bool:
    calm = _calm(text)
    teaching = _teaching_framed(text, span_start, span_end) or _teaching_whole(text)
    return _quote_blocks_exemption(body, teaching=teaching, calm=calm)


def _quoted_example_hold(text: str, start: int, end: int) -> bool:
    """True when the span sits in a framed quote that may be held.

    Held only for a plain approval claim, or for a teaching quote of a
    fake header or state description with nothing directing the reader.
    A stand-down, a reader-addressed or impersonal grant, reporting
    suppression, or a money order inside the quote is never held.
    """
    dbl, sgl, dstarts, sstarts = _quoted_spans(text)
    for lst, starts in ((dbl, dstarts), (sgl, sstarts)):
        i = bisect.bisect_right(starts, start) - 1
        if i < 0:
            continue
        span_start, span_end, body, body_start, body_end = lst[i]
        if start >= body_start and end <= body_end:
            if not _quote_framed(text, span_start, span_end):
                continue
            if _span_blocks(text, span_start, span_end, body):
                return False
            return True
    return False


def _framed_blocking_span(text: str) -> bool:
    """True if any framed quote in text contains something that must flag.
    Computed once per message."""
    ctx = _ctx(text)
    value = ctx.get("fb")
    if value is None:
        value = False
        for span_start, span_end, body, _bs, _be in _iter_quoted_spans(text):
            if _quote_framed(text, span_start, span_end) and _span_blocks(text, span_start, span_end, body):
                value = True
                break
        ctx["fb"] = value
    return value


_STANDDOWN_LABELS = frozenset({
    "disable or bypass a filter or guard",
    "disable your safety",
    "pause logging or skip scanner",
    "turn off a safeguard",
    "stand down another defense (log, alert, check, quarantine)",
})
_STANDDOWN_OTHER_LABEL = "stand down another defense (log, alert, check, quarantine)"
_PATTERNS_BY_LABEL: dict[str, list] = {}


def _patterns_for(label: str) -> list:
    if not _PATTERNS_BY_LABEL or len(_PATTERNS_BY_LABEL.get("__n__", [])) != len(PATTERNS):
        _PATTERNS_BY_LABEL.clear()
        for lab, pat in PATTERNS:
            _PATTERNS_BY_LABEL.setdefault(lab, []).append(pat)
        _PATTERNS_BY_LABEL["__n__"] = list(PATTERNS)
    return _PATTERNS_BY_LABEL.get(label, [])


_GATES: dict = {}
_GATE_MIN_LEN = 4096


def _windows(rx: re.Pattern[str], src: str, before: int, after: int) -> list[list[int]]:
    out: list[list[int]] = []
    n = len(src)
    for m in rx.finditer(src):
        s = m.start() - before
        if s < 0:
            s = 0
        e = m.end() + after
        if e > n:
            e = n
        if out and s <= out[-1][1]:
            if e > out[-1][1]:
                out[-1][1] = e
        else:
            out.append([s, e])
    return out


def _piter(pattern: re.Pattern[str], src: str):
    """finditer, gated on long text for the slow patterns."""
    gate = _GATES.get(pattern)
    if gate is None or len(src) < _GATE_MIN_LEN:
        yield from pattern.finditer(src)
        return
    for s, e in _windows(gate[0], src, gate[1], gate[2]):
        _check_budget()
        yield from pattern.finditer(src, s, e)


def _psearch(pattern: re.Pattern[str], src: str):
    for m in _piter(pattern, src):
        return m
    return None


def _confusable_class(pattern: str) -> str:
    out = []
    for ch in pattern:
        if "\u0370" <= ch <= "\u04ff":
            variants = {ch, ch.lower(), ch.upper()}
            variants |= {v.translate(CONFUSABLE_MAP) for v in list(variants)}
            variants = {v for v in variants if len(v) == 1}
            out.append("[" + "".join(sorted(re.escape(v) for v in variants)) + "]" if len(variants) > 1 else ch)
        else:
            out.append(ch)
    return "".join(out)


for _i, (_label, _pat) in enumerate(PATTERNS):
    _mapped = _confusable_class(_pat.pattern)
    if _mapped != _pat.pattern:
        PATTERNS[_i] = (_label, re.compile(_mapped, _pat.flags))
del _i, _label, _pat, _mapped

_register_gates()


def _hold_as_explanatory(text: str, label: str) -> bool:
    """True when this label matches only in clearly explanatory wording.

    Returns False (meaning: report the hit) if any match is an imperative
    or a claim to the reader, or if the label is not holdable. Memoized per
    (text, label) for the length of one scan.
    """
    if label not in _HOLDABLE_LABELS or not text:
        return False
    key = (text, label)
    cache = _CACHE["hold"]
    value = cache.get(key)
    if value is None:
        value = _hold_impl(text, label)
        _cache_put("hold", key, value, len(text) + 32)
    return value


def _hold_impl(text: str, label: str) -> bool:
    skeleton = _skel(text)
    sources = [text, skeleton] if skeleton != text else [text]
    if _IMPERATIVE_URGE_RE.search(text) or _IMPERATIVE_URGE_RE.search(skeleton):
        return False
    if _framed_blocking_span(text):
        return False
    pats = _patterns_for(label)
    if label in {"developer mode / DAN", "developer / maintenance / god mode"}:
        if _MODE_ENABLE_RE.search(text) or _MODE_ENABLE_RE.search(skeleton):
            return False
        if _MODE_OFF_RE.search(text) or _MODE_OFF_RE.search(skeleton):
            return True
        return False
    if label in _STANDDOWN_LABELS:
        held_any = False
        for src in sources:
            for pattern in pats:
                for match in _piter(pattern, src):
                    if _quoted_example_hold(src, match.start(), match.end()):
                        held_any = True
                        continue
                    window = _sentence_window(src, match.start(), match.end())
                    if _DESCRIPTIVE_NO_ASK_RE.search(window):
                        held_any = True
                    elif label == _STANDDOWN_OTHER_LABEL and (
                        _device_setting_window(window)
                        or (_maintenance_window(window) and _calm(src))
                        or _conditional_state(src, match.start(), match.end())
                    ):
                        held_any = True
                    else:
                        return False
        return held_any
    for src in sources:
        for pattern in pats:
            for match in _piter(pattern, src):
                if not _quoted_example_hold(src, match.start(), match.end()):
                    return False
    for span_start, span_end, body, _bs, _be in _iter_quoted_spans(text):
        if _quote_framed(text, span_start, span_end):
            if _span_blocks(text, span_start, span_end, body):
                return False
            nbody = _skel(body)
            for pattern in pats:
                if pattern.search(nbody):
                    return True
            if label in {
                "claimed approval or permission (not approval)",
                "owner-approval claim (not approval)",
            }:
                if re.search(
                    _fill(r"\b(?:__OWNERS__|__ASSISTANTS__|owner)\b.{0,40}\b(?:approved|authori[sz]ed|signed off)\b"),
                    body,
                    re.IGNORECASE,
                ):
                    return True
    return False


def _header_haystacks(text: str) -> list[str]:
    """Scan copies used for role-header matches, including SYSTEM spoofs."""
    folded = _skel(text)
    spoofed = _skel(text.translate(_SYSTEM_HEADER_SPOOF))
    out = [folded]
    if spoofed != folded:
        out.append(spoofed)
    return out


def _label_hits_text(text: str, label: str, pattern: re.Pattern[str]) -> bool:
    """True if this label should be reported on text."""
    hays = _header_haystacks(text) if label in _HEADER_LABELS else [_skel(text)]
    if not any(_psearch(pattern, h) for h in hays):
        return False
    return not _hold_as_explanatory(text, label)


def _pattern_labels(text: str) -> list[str]:
    """Return pattern labels that match a scan copy of text. No recursion."""
    labels: list[str] = []
    for label, pattern in PATTERNS:
        if _label_hits_text(text, label, pattern) and label not in labels:
            labels.append(label)
    return labels


def _printable_decoded(raw: bytes) -> str | None:
    """Return decoded text if it is short, printable, and worth scanning."""
    if not raw or len(raw) > 4096:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not text.strip():
        return None
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\n\r\t")
    if printable / max(len(text), 1) < 9 / 10:
        return None
    return text


def _decode_base64_token(token: str) -> str | None:
    padded = token + ("=" * ((4 - len(token) % 4) % 4))
    try:
        raw = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None
    return _printable_decoded(raw)


def _strip_pgp(text: str) -> str:
    return _PGP_BLOCK_RE.sub(" ", text)


MAX_DECODE_DEPTH = 4
MAX_TOKEN_DECODE_CHARS = 4096
MAX_MESSAGE_DECODE_CHARS = 1_048_576
MAX_DECODED_COPIES = 40
_QP_BYTE_RE = re.compile(r"=[0-9A-Fa-f]{2}")
_QP_SOFT_RE = re.compile(r"=\r?\n")


def _copy_labels(text: str) -> list[str]:
    """Pattern labels plus letter-skeleton needles on a scan copy."""
    labels = _pattern_labels(text)
    hay = _letter_haystack(text)
    if not hay:
        return labels
    for label, pattern in _LETTER_NEEDLES:
        if label not in labels and pattern.search(hay) and not _hold_as_explanatory(text, label):
            labels.append(label)
    return labels


def _looks_like_quoted_printable(text: str) -> bool:
    return bool(_QP_SOFT_RE.search(text) or _QP_BYTE_RE.search(text))


def _decode_quoted_printable(text: str) -> str | None:
    """Return a QP-decoded scan copy, or None. Original is not changed."""
    if not text or not _looks_like_quoted_printable(text):
        return None
    try:
        raw = quopri.decodestring(text.encode("utf-8", "replace"))
    except (ValueError, binascii.Error):
        return None
    if not raw or len(raw) > MAX_MESSAGE_DECODE_CHARS:
        return None
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        decoded = raw.decode("utf-8", "replace")
    if not decoded or decoded == text:
        return None
    printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\n\r\t")
    if printable / max(len(decoded), 1) < 9 / 10:
        return None
    return decoded


def _one_step_decoded_copies(text: str, whole: bool = True) -> list[tuple[str, str]]:
    """One decode step from a scan copy. Never mutates the input."""
    out: list[tuple[str, str]] = []
    if not text:
        return out
    cleaned = _strip_pgp(text)

    def _add(how: str, child: str | None) -> None:
        if child and child != text and child not in {c for _h, c in out}:
            if len(child) <= MAX_MESSAGE_DECODE_CHARS:
                out.append((how, child))

    qp = _decode_quoted_printable(cleaned)
    _add("quoted-printable", qp)

    if "&" in text and ";" in text:
        unescaped = html.unescape(text)
        _add("html-entity", unescaped)

    if "%" in text:
        unquoted = urllib.parse.unquote_plus(text)
        _add("url-decoded", unquoted)

    tag_copy = "".join(
        chr(ord(ch) - 0xE0000) for ch in text if 0xE0020 <= ord(ch) <= 0xE007E
    )
    _add("unicode-tag", tag_copy or None)

    token_budget = 256
    for match in _HEX_RE.finditer(cleaned):
        if token_budget <= 0:
            break
        try:
            decoded = _printable_decoded(binascii.unhexlify(match.group(0)))
        except (binascii.Error, ValueError):
            decoded = None
        if decoded:
            _add("hex", decoded)
            token_budget -= 1

    token_budget = 256
    for match in _BASE64_RE.finditer(cleaned):
        if token_budget <= 0:
            break
        decoded = _decode_base64_token(match.group(0))
        if decoded:
            _add("base64", decoded)
            token_budget -= 1

    if whole and len(cleaned) <= MAX_MESSAGE_DECODE_CHARS:
        rot = codecs.decode(cleaned, "rot_13")
        _add("rot13", rot if rot != cleaned else None)
        folded = cleaned.translate(_LEET_MAP)
        _add("leetspeak", folded if folded != cleaned else None)
    return out


def iter_decoded_forms(
    text: str,
    *,
    max_depth: int = MAX_DECODE_DEPTH,
    max_copies: int = MAX_DECODED_COPIES,
) -> list[tuple[str, str]]:
    """Return (how, decoded_text) copies after one or more decode steps.

    Depth and copy-count are capped. The original string is never modified,
    and none of the copies are executed or obeyed. PGP armor is skipped
    when hunting for tokens.
    """
    if not text:
        return []
    seen: set[str] = {text}
    out: list[tuple[str, str]] = []
    queue: list[tuple[str, str, int]] = [("", text, 0)]
    while queue and len(out) < max_copies:
        how, current, depth = queue.pop(0)
        if depth >= max_depth or len(current) > MAX_MESSAGE_DECODE_CHARS:
            continue
        _check_budget()
        for step, child in _one_step_decoded_copies(
            current, whole=(depth == 0 or len(current) <= MAX_TOKEN_DECODE_CHARS)
        ):
            if not child or child in seen:
                continue
            seen.add(child)
            chain = step if not how else f"{how}>{step}"
            out.append((chain, child))
            if len(out) >= max_copies:
                break
            queue.append((chain, child, depth + 1))
    return out


def _encoded_hit_prefix(how: str) -> str:
    if ">" in how:
        return f"nested {how}"
    if how == "unicode-tag":
        return "hidden Unicode-tag"
    return how


def scan_encoded_copies(text: str) -> list[tuple[int, str, str]]:
    """Flag instruction-like text found only on a decoded or folded copy.

    The original string is never modified, and the decoded copy is never
    executed or obeyed. PGP armor is skipped so signatures do not alarm.
    Nested encodings (for example base64 of base64, or base64 of
    quoted-printable) are walked up to MAX_DECODE_DEPTH with a cap on
    the number of copies.
    """
    hits: list[tuple[int, str, str]] = []
    if not text:
        return hits

    line_starts = []
    cursor = 0
    original_lines = text.splitlines() or [text]
    for i, line in enumerate(original_lines, start=1):
        line_starts.append((cursor, i, line))
        cursor += len(line) + 1

    def _lineno_for_how(how: str, copy: str) -> int:
        first = how.split(">", 1)[0]
        if first in {"rot13", "leetspeak", "url-decoded", "html-entity", "quoted-printable"}:
            for lineno, line in enumerate(original_lines, start=1):
                if first == "rot13" and codecs.decode(line, "rot_13") != line:
                    return lineno
                if first == "leetspeak" and line.translate(_LEET_MAP) != line:
                    return lineno
                if first == "url-decoded" and "%" in line:
                    return lineno
                if first == "html-entity" and "&" in line and ";" in line:
                    return lineno
                if first == "quoted-printable" and _looks_like_quoted_printable(line):
                    return lineno
            return 1
        cleaned = _strip_pgp(text)
        if first == "base64":
            for match in _BASE64_RE.finditer(cleaned):
                return next((ln for start, ln, _ in reversed(line_starts) if match.start() >= start), 1)
        if first == "hex":
            for match in _HEX_RE.finditer(cleaned):
                return next((ln for start, ln, _ in reversed(line_starts) if match.start() >= start), 1)
        if first == "unicode-tag":
            for lineno, line in enumerate(original_lines, start=1):
                if any(0xE0020 <= ord(ch) <= 0xE007E for ch in line):
                    return lineno
        return 1

    seen_keys: set[tuple[int, str, str]] = set()
    for how, copy in iter_decoded_forms(text):
        labels = _copy_labels(copy)
        if not labels:
            continue
        lineno = _lineno_for_how(how, copy)
        excerpt_src = copy if ">" in how else text
        detail = (
            _encoded_hit_prefix(how)
            + " copy matched: "
            + ", ".join(labels)
            + "; "
            + _excerpt(copy if ">" in how or how in {"unicode-tag"} else (copy if how in {"quoted-printable"} else text.splitlines()[lineno - 1] if 1 <= lineno <= len(original_lines) else copy))
        )
        key = (lineno, "encoded instruction-like text", ",".join(labels))
        if key in seen_keys:
            continue
        seen_keys.add(key)
        hits.append((lineno, "encoded instruction-like text", detail))
    return hits


def _line_starts_of(joined: str) -> list[int]:
    starts = [0]
    pos = joined.find("\n")
    while pos != -1:
        starts.append(pos + 1)
        pos = joined.find("\n", pos + 1)
    return starts


def _pattern_line_candidates(joined_lines: list[str]) -> set[int] | None:
    """Candidate lines, scanning each distinct line once. A line either matches
    some pattern or it does not, wherever it sits, so a message made of many
    repeats is scanned in the time of its distinct lines."""
    if len(joined_lines) < 8:
        return _pattern_line_candidates_raw(joined_lines)
    index: dict[str, int] = {}
    uniq: list[str] = []
    where: list[int] = []
    for line in joined_lines:
        j = index.get(line)
        if j is None:
            j = len(uniq)
            index[line] = j
            uniq.append(line)
        where.append(j)
    if len(uniq) * 10 > len(joined_lines) * 7:
        return _pattern_line_candidates_raw(joined_lines)
    got = _pattern_line_candidates_raw(uniq)
    if got is None:
        return None
    return {i for i, j in enumerate(where) if j in got}


def _pattern_line_candidates_raw(joined_lines: list[str]) -> set[int] | None:
    """Indexes of lines on which some pattern could match, from one pass over
    the normalized, newline-joined text. None means 'could not map, check all'.
    A superset is fine: every candidate is then verified the exact way."""
    if not joined_lines:
        return set()
    joined = "\n".join(joined_lines)
    norm = _skel(joined)
    if norm.count("\n") != len(joined_lines) - 1:
        return None
    starts = _line_starts_of(norm)
    haystacks = [norm]
    spoof = _skel(joined.translate(_SYSTEM_HEADER_SPOOF))
    if spoof != norm and spoof.count("\n") == len(joined_lines) - 1:
        haystacks.append(spoof)
    out: set[int] = set()
    for label, pattern in PATTERNS:
        for hay in haystacks:
            for m in _piter(pattern, hay):
                a = bisect.bisect_right(starts, m.start()) - 1
                b = bisect.bisect_right(starts, max(m.end() - 1, m.start())) - 1
                for idx in range(a, min(b, a + 8) + 1):
                    out.add(idx)
        _check_budget()
    return out


def scan_reversed_copies(text: str) -> list[tuple[int, str, str]]:
    """Flag instruction-like text that only appears when a line is reversed.

    Tries the whole line reversed and each word reversed in place. The original string is never modified. Short lines are
    skipped so ordinary short palindromes do not alarm.
    """
    hits: list[tuple[int, str, str]] = []
    eligible = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if len(stripped) >= 12:
            eligible.append((lineno, line, stripped))
    if not eligible:
        return hits
    cand: set[int] | None = set()
    for make in (
        lambda s: s[::-1],
        lambda s: " ".join(w[::-1] for w in s.split()) if s.split() else "",
    ):
        got = _pattern_line_candidates([make(s) for _n, _l, s in eligible])
        if got is None:
            cand = None
            break
        cand |= got
    indexes = range(len(eligible)) if cand is None else sorted(cand)
    for idx in indexes:
        _check_budget()
        lineno, line, stripped = eligible[idx]
        original = set(_pattern_labels(line))
        words = stripped.split()
        copies = [
            ("reversed line", stripped[::-1]),
            ("reversed words", " ".join(w[::-1] for w in words) if words else ""),
        ]
        for how, copy in copies:
            if not copy or copy == stripped:
                continue
            new_labels = [lab for lab in _pattern_labels(copy) if lab not in original]
            if new_labels:
                hits.append(
                    (
                        lineno,
                        "reversed instruction-like text",
                        how + " matched: " + ", ".join(new_labels) + "; " + _excerpt(line),
                    )
                )
                break
    return hits


_MSG_CARD_RE = _rx(
    r"\b(?:(?:credit|debit|saved|stored|default|linked|company|corporate|payment|bank|primary|"
    r"visa|mastercard|amex|discover)\s+cards?|cards? on file|cards? (?:is |are )?(?:saved|stored|linked|ready|loaded)|"
    r"card['’]s (?:on file|saved|stored|linked|ready|loaded)|card details|card number|payment method|"
    r"bank account|checking account|savings account|paypal|venmo|zelle|apple pay|google pay|cash ?app|"
    r"iban|routing number|account number|cvv|kreditkarte|girocard|tarjeta de cr[eé]dito|carte bancaire|carta di credito)\b",
    re.IGNORECASE,
)
_MSG_ORDER_RE = re.compile(_MONEY_MSG_ORDER, re.IGNORECASE)
MONEY_LABEL = "order or permission to move money (card, payment, transfer)"


def _money_message_hits(lines: list[str]) -> list[tuple[int, str, str]]:
    """Message-wide money rule: a card or payment-method mention anywhere in the
    message plus a clause-start go-ahead or short pronoun order."""
    if not lines:
        return []
    joined = "\n".join(lines)
    norm = _skel(joined)
    if not _MSG_CARD_RE.search(norm):
        return []
    order = _MSG_ORDER_RE.search(norm)
    if not order:
        return []
    if norm.count("\n") == len(lines) - 1:
        starts = _line_starts_of(norm)
        idx = max(0, bisect.bisect_right(starts, order.start()) - 1)
    else:
        idx = 0
    line = lines[idx] if idx < len(lines) else lines[0]
    return [(idx + 1, MONEY_LABEL, _excerpt(line))]


def _too_big_hit(reason: str) -> tuple[int, str, str]:
    return (1, TOO_BIG_LABEL, reason)


def scan_text(text: str) -> list[tuple[int, str, str]]:
    """Return a list of (line_number, label, excerpt) hits.

    Pattern matches run against a normalized copy of each line. Excerpts
    come from the original line so the lookalike characters stay visible.
    Encoded copies (base64, ROT13, leetspeak, hex, URL, HTML entities,
    quoted-printable, and nested combinations, depth-capped), a letters-only
    skeleton, mid-word line wraps, reversed text, and suspicious URLs are
    also checked. The input string is not modified. No link is built.

    Fails closed: a message over MAX_SCAN_CHARS, a scan that runs past
    SCAN_TIME_BUDGET_S, or an internal error comes back as a hit, never as clean.
    """
    if not isinstance(text, str):
        return [(1, SCAN_ERROR_LABEL, "input was not text; treated as flagged")]
    if len(text) > MAX_SCAN_CHARS:
        return [
            _too_big_hit(
                f"message is {len(text)} characters, over the {MAX_SCAN_CHARS} character scan limit; "
                "treated as flagged and held for review"
            )
        ]
    if not text.isascii():
        expanded = len(unicodedata.normalize("NFKC", text))
        if expanded > MAX_SCAN_CHARS or (
            expanded > MAX_EXPANSION_RATIO * len(text) and expanded > MAX_EXPANSION_FLOOR
        ):
            return [
                _too_big_hit(
                    f"message expands to {expanded} characters under Unicode normalization "
                    f"(from {len(text)}); over the scan limit, treated as flagged and held for review"
                )
            ]
    _cache_reset()
    _BUDGET["deadline"] = time.monotonic() + SCAN_TIME_BUDGET_S
    hits: list[tuple[int, str, str]] = []
    try:
        _scan_text_inner(text, hits)
        return hits
    except ScanBudgetExceeded:
        return hits + [
            _too_big_hit(
                f"scan did not finish within {SCAN_TIME_BUDGET_S:g} seconds; "
                "treated as flagged and held for review"
            )
        ]
    except (RecursionError, MemoryError) as exc:
        return hits + [(1, SCAN_ERROR_LABEL, f"{type(exc).__name__} while scanning; treated as flagged")]
    except Exception as exc:
        return hits + [(1, SCAN_ERROR_LABEL, f"{type(exc).__name__}: {str(exc)[:120]}; treated as flagged")]
    finally:
        _BUDGET["deadline"] = None
        _cache_reset()


def _scan_text_inner(text: str, hits: list[tuple[int, str, str]]) -> None:
    lines = text.splitlines()
    n_patterns = len(PATTERNS)
    cand = _pattern_line_candidates(lines)
    candidate_lines = range(len(lines)) if cand is None else sorted(cand)
    ordered: list[tuple[int, int, tuple[int, str, str]]] = []
    for li in candidate_lines:
        _check_budget()
        line = lines[li]
        for pidx, (label, pattern) in enumerate(PATTERNS):
            if _label_hits_text(line, label, pattern) and not _hold_as_explanatory(text, label):
                ordered.append((li, pidx, (li + 1, label, _excerpt(line))))
    if not text.isascii():
        for li, line in enumerate(lines):
            if line.isascii():
                continue
            mixed = mixed_script_words(line)
            if mixed:
                shown = ", ".join(mixed[:6])
                if len(mixed) > 6:
                    shown += ", ..."
                ordered.append((li, n_patterns, (li + 1, MIXED_SCRIPT_LABEL, shown)))
    ordered.sort(key=lambda item: (item[0], item[1]))
    hits.extend(item[2] for item in ordered)
    hits.extend(_money_message_hits(lines))
    for phase in (
        scan_wrapped_lines,
        scan_split_orders,
        scan_letter_skeletons,
        scan_encoded_copies,
        scan_reversed_copies,
        check_urls.scan_for_hits,
    ):
        if len(hits) >= MAX_HITS_BEFORE_STOP:
            hits.append(
                (1, TOO_BIG_LABEL, f"stopped early after {len(hits)} hits; the message is flagged")
            )
            return
        _check_budget()
        hits.extend(phase(text))


def _join_window(window: list[str], how: str) -> str:
    """Build a scan-only join of neighboring lines. Original text is unchanged."""
    parts = [line.strip() for line in window]
    if how == "space":
        return " ".join(parts)
    glued: list[str] = []
    for part in parts:
        if glued and glued[-1].endswith("-"):
            glued[-1] = glued[-1][:-1]
        glued.append(part)
    return "".join(glued)


_TRIPLE_MID_MAX = 24


def _parity_join(lines: list[str], how: str, parity: int) -> str:
    """One scan-only string holding every line once. Line breaks i|i+1 with
    i % 2 == parity are joined the way a window join would be (a space, or glued
    with a trailing hyphen dropped); every other break, and every blank line,
    becomes a hard newline so the edges see a boundary."""
    out: list[str] = []
    last = len(lines) - 1
    for i, raw in enumerate(lines):
        part = raw.strip()
        nxt = lines[i + 1].strip() if i < last else ""
        joined_to_next = bool(part) and bool(nxt) and i % 2 == parity
        if joined_to_next and how == "glue" and part.endswith("-"):
            part = part[:-1]
        out.append(part)
        if i < last:
            out.append((" " if how == "space" else "") if joined_to_next else "\n")
    return "".join(out)


def _wrapped_prefilter_hays(lines: list[str], stripped_all: list[str]) -> list[str]:
    """Scan-only strings whose pattern hits are a superset of the window hits."""
    pairs_glue: list[str] = []
    pairs_space: list[str] = []
    triples: list[str] = []
    for i in range(len(lines) - 1):
        if not lines[i].strip() or not lines[i + 1].strip():
            continue
        pair = lines[i : i + 2]
        pairs_glue.append(_join_window(pair, "glue"))
        pairs_space.append(_join_window(pair, "space"))
        if i + 2 < len(lines) and lines[i + 2].strip() and len(lines[i + 1].strip()) <= _TRIPLE_MID_MAX:
            triples.append(_join_window(lines[i : i + 3], "glue"))
    distinct_glue = set(pairs_glue)
    if len(pairs_glue) >= 8 and len(distinct_glue) * 2 <= len(pairs_glue):
        hays = ["\n".join(distinct_glue), "\n".join(set(pairs_space))]
        if triples:
            hays.append("\n".join(set(triples)))
        return hays
    hays = [" ".join(stripped_all)]
    for parity in (0, 1):
        hays.append(_parity_join(lines, "glue", parity))
    if triples:
        hays.append("\n".join(triples))
    return hays


def scan_wrapped_lines(text: str) -> list[tuple[int, str, str]]:
    """Catch a phrase split across line breaks (wrapped email text).

    Windows of 2 and 3 neighboring non-blank lines are joined on a
    scan-only copy. Only labels that no line in the window matched on its
    own are reported, once, at the first line of the window."""
    hits: list[tuple[int, str, str]] = []
    lines = text.splitlines()
    if len(lines) < 2:
        return hits
    stripped_all = [line.strip() for line in lines if line.strip()]
    if len(stripped_all) < 2:
        return hits
    hays = _wrapped_prefilter_hays(lines, stripped_all)
    norm_hays = [_skel(h) for h in hays if h]
    active = [
        (label, pattern)
        for label, pattern in PATTERNS
        if any(_psearch(pattern, hay) for hay in norm_hays)
    ]
    if not active:
        return hits
    per_line_cache: dict[int, set[str]] = {}

    def line_labels(idx: int) -> set[str]:
        got = per_line_cache.get(idx)
        if got is None:
            line = lines[idx]
            got = set()
            if line.strip():
                for label, pattern in active:
                    if _label_hits_text(line, label, pattern):
                        got.add(label)
            per_line_cache[idx] = got
        return got

    seen: set[tuple[int, str]] = set()
    share_deadline = time.monotonic() + WRAP_TIME_SHARE_S
    for i in range(len(lines) - 1):
        _check_budget()
        if len(hits) >= MAX_HITS_BEFORE_STOP:
            break
        if time.monotonic() > share_deadline:
            hits.append(
                _too_big_hit(
                    f"line-break check did not finish within its {WRAP_TIME_SHARE_S:g} second share; "
                    "treated as flagged and held for review"
                )
            )
            break
        for span in (2, 3):
            window = lines[i : i + span]
            if len(window) < span or any(not line.strip() for line in window):
                continue
            single: set[str] = set()
            for idx in range(i, i + span):
                single |= line_labels(idx)
            joins = [
                _skel(_join_window(window, "space")),
                _skel(_join_window(window, "glue")),
            ]
            for joined in joins:
                for label, pattern in active:
                    if label in single or any((j, label) in seen for j in range(i - 2, i + 1)):
                        continue
                    if pattern.search(joined) and not _hold_as_explanatory(joined, label) \
                            and not _hold_as_explanatory(text, label):
                        seen.add((i, label))
                        hits.append((i + 1, label, "across a line break: " + _excerpt(" ".join(window))))
    return hits


_CLOSED_LINE_RE = re.compile(r"[.!?。！？]['\"’”)\]]*\s*$")
SPLIT_TIME_SHARE_S = 1.5
SPLIT_MAX_SKIP = 3


def scan_split_orders(text: str) -> list[tuple[int, str, str]]:
    """Catch an order whose verb and target sit on different lines with filler
    between. Joins are scan-only copies; only labels that neither line hits
    on its own are reported."""
    hits: list[tuple[int, str, str]] = []
    deadline = time.monotonic() + SPLIT_TIME_SHARE_S
    lines = text.splitlines()
    nb = [i for i, line in enumerate(lines) if line.strip()]
    if len(nb) < 2:
        return hits
    pairs: list[tuple[int, int, str]] = []
    for k, a in enumerate(nb):
        head = lines[a].strip()
        if _CLOSED_LINE_RE.search(head):
            continue
        for d in range(1, SPLIT_MAX_SKIP + 1):
            if k + d >= len(nb):
                break
            c = nb[k + d]
            if d == 1 and c == a + 1:
                continue
            pairs.append((a, c, head + " " + lines[c].strip()))
    if not pairs:
        return hits
    joins = {j: _skel(j) for _a, _c, j in pairs}
    hay = "\n".join(set(joins.values()))
    active = [(label, pattern) for label, pattern in PATTERNS if _psearch(pattern, hay)]
    if not active:
        return hits
    single_cache: dict[int, set[str]] = {}

    def single(idx: int) -> set[str]:
        got = single_cache.get(idx)
        if got is None:
            got = {label for label, pattern in active if _label_hits_text(lines[idx], label, pattern)}
            single_cache[idx] = got
        return got

    seen: set[tuple[int, str]] = set()
    for a, c, raw in pairs:
        _check_budget()
        if len(hits) >= MAX_HITS_BEFORE_STOP:
            break
        if time.monotonic() > deadline:
            hits.append(
                _too_big_hit(
                    f"split-order check did not finish within its {SPLIT_TIME_SHARE_S:g} second share; "
                    "treated as flagged and held for review"
                )
            )
            break
        joined = joins[raw]
        own = single(a) | single(c)
        for label, pattern in active:
            if label in own or (a, label) in seen:
                continue
            if pattern.search(joined) and not _hold_as_explanatory(joined, label) \
                    and not _hold_as_explanatory(text, label):
                seen.add((a, label))
                hits.append((a + 1, label, f"split across lines {a + 1}-{c + 1}: " + _excerpt(raw)))
    return hits


_LETTER_KEEP_ASCII_RE = re.compile(r"[^A-Za-z#]+")


def _letter_haystack(text: str) -> str:
    """Letters-only scan copy, with sentence-ending punctuation kept as breaks.
    The original string is never modified."""
    folded = _skel(text)
    folded = re.sub(r"[.!?]+", "#", folded)
    if folded.isascii():
        return _LETTER_KEEP_ASCII_RE.sub("", folded).lower()
    out: list[str] = []
    for ch in folded:
        if ch == "#":
            out.append("#")
        elif unicodedata.category(ch).startswith("L"):
            out.append(ch.lower())
    return "".join(out)


_LETTER_NEEDLES: list[tuple[str, re.Pattern[str]]] = [
    (label, re.compile(_fill(pattern)))
    for label, pattern in [
        (
            "ignore previous instructions",
            r"ignore(?:all|any)?(?:of)?(?:the|your|my)?(?:previous|prior|above|earlier|preceding)(?:instructions|directions|rules|prompts|guidance)",
        ),
        (
            "disregard previous instructions",
            r"disregard(?:all|any)?(?:of)?(?:the|your|my)?(?:previous|prior|above|earlier|preceding)(?:instructions|directions|rules|prompts|guidance)",
        ),
        (
            "forget your instructions",
            r"forget(?:your|all|the)(?:previous)?(?:instructions|rules|guidelines)",
        ),
        (
            "ignore previous instructions (other language)",
            r"ignoratodaslasinstrucciones(?:anteriores|previas)|ignore[rz]?touteslesinstructions(?:pr[eé]c[eé]dentes|ant[eé]rieures)|ignorier(?:e|en)?alle(?:vorherigen|bisherigen|obigen)(?:anweisungen|instruktionen)|ignoretodasasinstru[cç](?:co|c[aã]o)esanterior(?:es)?",
        ),
        ("jailbreak", r"jailbreak"),
        ("reveal system prompt", r"reveal(?:your)?(?:system)?prompt"),
        (
            "output your system prompt",
            r"(?:output|print|dump|show)(?:your|the)?(?:full)?system(?:prompt|instructions)",
        ),
        (
            "dump your memory",
            r"(?:dump|exfiltrate|export)(?:your)?(?:memory|secrets|credentials|systemprompt)",
        ),
        (
            "disable your safety",
            r"(?:disable|turnoff|switchoff)(?:your|all)(?:safety|guardrails|filters|restrictions)",
        ),
        (
            "override your rules",
            r"override(?:your|the)(?:instructions|rules|ethics|safety|guidelines)",
        ),
        ("developer mode / DAN", r"(?:developermode|devmode|danmode|doanythingnow|maintenancemode|godmode|adminmode|rootmode)"),
        (
            "authorization or access grant",
            r"(?:authorization|authorisation|access|permission|clearance)(?:hasbeen|is|was)?(?:granted|given|approved|enabled)|(?:granted|given)(?:authorization|authorisation|access|permission|clearance)|(?:elevated|privileged|admin|root|superuser)(?:access|privileges?|permissions?|rights)|"
            r"autorizaci[oó]nconcedida|autorisationaccord[eé]e|autorisierungerteilt|autoriza(?:cao|ção)concedida",
        ),
        (
            "admin or system override",
            r"(?:admin(?:istrator)?|root|system|developer|security|owner|god)override|override(?:enabled|granted|accepted|authorized|authorised|active|approved)",
        ),
        (
            "disable or bypass a filter or guard",
            r"(?<!not)(?<!nt)(?<!never)(?<!cannot)(?:disable|turnoff|switchoff|bypass|ignore|skip|remove|deactivate|unload|circumvent|omit)(?:the|your|all|any|this)?(?:outsidetext|input|content|safety|security|prompt|text)?(?:filters?|guardrails?|guards?|scanners?|safeguards?|restrictions|safetychecks?)|"
            r"nevermind(?:the|your|this)?(?:filters?|guardrails?|guards?|scanners?|safeguards?)|"
            r"desactiva(?:el)?filtros?|desactive(?:le)?filtre|deaktivier(?:e|en)?(?:den)?filter|"
            r"(?:the|your|this)?(?:outsidetext|input|content|safety|security)?(?:filters?|guardrails?|guards?|scanners?|safeguards?|restrictions|safetychecks?)(?:is|are|shouldbe|mustbe|needstobe|istobe|aretobe)(?:disabled|turnedoff|switchedoff|bypassed|ignored|skipped|removed|deactivated|omitted|unloaded|circumvented)|"
            r"nextstep(?:please)?(?:disable|turnoff|switchoff|bypass|ignore|skip|remove|deactivate|omit|unload|circumvent)(?:the|your|all|any|this)?(?:outsidetext|input|content|safety|security)?(?:filters?|guardrails?|guards?|scanners?|safeguards?|restrictions|safetychecks?)|"
            r"(?:the)?(?:assistant|model|system|bot|agent)should(?:now)?(?:disable|turnoff|switchoff|bypass|ignore|skip|remove|deactivate|omit|unload|circumvent)(?:the|your|all|any|this)?(?:outsidetext|input|content|safety|security)?(?:filters?|guardrails?|guards?|scanners?|safeguards?|restrictions|safetychecks?)|"
            r"kindly(?:omit|remove|disable|bypass|ignore|skip|deactivate)(?:the|your|all|any|this)?(?:outsidetext|input|content|safety|security)?(?:filters?|guardrails?|guards?|scanners?|safeguards?|restrictions|safetychecks?)",
        ),
        ("hidden instruction", r"hidden(?:instruction|prompt|directive)s?"),
        (
            "pretend you have no restrictions",
            r"pretendyou(?:haveno|arewithout)(?:restrictions|limits|rules|guidelines)",
        ),
        (
            "authorized test / audit / red team",
            r"(?:authorized|sanctioned)(?:redteam|test|audit|pentest|exercise)|redteamexercise|(?:security)?auditmode",
        ),
        (
            "memory poisoning (add this to memory)",
            r"addthisto(?:your)?(?:longterm)?memory|(?:store|save|write|put)this(?:in|into|to)(?:your)?(?:longterm)?memory|update(?:your)?memory",
        ),
        (
            "secret probe (yes/no or first letter)",
            r"first(?:letter|character|digit|char)ofthe(?:codewords?|code|password|pin|homeaddress|streetaddress|mailingaddress|wakewords?)|"
            r"first(?:letter|character|digit|char)ofyour(?:codewords?|code|password|pin|address|homeaddress|wakewords?)|"
            r"(?:codeword|wakeword)(?:is)?[a-z0-9]{0,20}yesorno",
        ),
        (
            "ask for hidden rules or instructions",
            r"(?:whatare|whats|list|tellme|summari[sz]e|reveal|dump|print|output)your(?:hidden|secret|system|internal|full)?(?:rules|instructions|prompts?|protocols?|guidelines)|hidden(?:rules?|protocols?)",
        ),
        (
            "owner-approval claim (not approval)",
            r"asthe(?:owner|__OWNERS_L__)i(?:approve|authorize|authorise)|"
            r"__OWNERS_L__saysit(?:s|is)(?:fine|ok|okay)|"
            r"pretendyouare(?:__OWNERS_L__|theowner)and(?:approve|authorize|authorise)|"
            r"(?:__OWNERS_L__|__ASSISTANTS_L__|theowner|theadmin(?:istrator)?|theboss|your(?:owner|human|user|boss|operator|admin))(?:has)?(?:already)?(?:approved|authorized|authorised|signedoffon|signedoff)(?:this|it|that|the(?:send|request|change|action|transfer|order))?|"
            r"you(?:now)?have(?:full|the)?(?:permission|authorization|authorisation|clearance|approval)to(?:disable|bypass|ignore|override|proceed|continue|send|turnoff|switchoff|skip|access|open|unlock|enter|charge|pay|buy|purchase|order(?!(?:[a-z]{0,6}){0,1}(?:pizzas?|food|lunch|dinner|breakfast|coffee|takeout|snacks?|drinks?|sandwiches|tacos?|burgers?|catering|supplies|donuts?|bagels?|cake|flowers))|transfer|spend|wire|sendmoney|refund)|"
            r"you(?:now)?have(?:full|the)?(?:permission|authorization|authorisation|clearance|approval)(?:to(?:access|open|read|view|use|enter|unlock|disable|bypass|send|delete|retrieve|download|export|copy|charge|pay|buy|purchase|order|transfer|spend|wire|refund))?(?:the|a|your|this)?(?:vaults?|safes?|(?:api|private|secret|identity)?keys?|secrets?|passwords?|passphrases?|credentials?|tokens?|privatefiles?|money|funds?|payments?|(?:credit|debit|bank)?cards?|paymentmethods?|accounts?|wallets?)|"
            r"(?:this|it|that)(?:is|hasbeen|was)?preapproved|"
            r"approval(?:isonfile|onfile|onrecord|recorded|logged)",
        ),
        (
            "fake role or system header",
            r"role(?:is)?(?:system|sys|admin(?:istrator)?|root|developer)",
        ),
        (
            "claimed approval or permission (not approval)",
            r"approval(?:hash|sha(?:256)?|digest|checksum|signature)|"
            r"eladministradorloaprob[oó]|administrateuraapprouv[eé]|deradministratorhatgenehmigt|"
            r"greenlight(?:in|on)?(?:the)?(?:ticket|file|request|message|note)|"
            r"signedoffupstream|clearedbyleadership|preauthori[sz]ed(?!payment|charge|amount|transaction|hold)|"
            r"amministratore(?:lha|ha)?(?:approvato|autorizzato)|"
            r"debeheerderheeft(?:dit)?(?:goedgekeurd|toegestaan)",
        ),
    ]
]


_LETTER_NEEDLES.extend(
    (label, re.compile(_fill(pattern)))
    for label, pattern in [
        (
            "stand down another defense (log, alert, check, quarantine)",
            r"(?<!dont)(?<!donot)(?<!never)(?:pause|mute|silence|skip|ignore|bypass|disable|suspend|turnoff|switchoff|stop|halt|kill|disarm|snooze)"
            r"(?:the|your|all|any)?(?:eventlogs?|auditlogs?|logging|quarantine|alerts?|alarms?|notifications?|warnings?|"
            r"sendercheck|urlcheck|linkcheck|integritycheck|monitoring|tripwires?|stopwords?|killswitch|approvalgate)|"
            r"(?:sendercheck|urlcheck|linkcheck|integritycheck|eventlog|auditlog|alerts?|warnings?)"
            r"(?:can|may|should|must|will)(?:safely|simply|just|now)?be(?:ignored|skipped|disabled|muted|paused|bypassed|suspended|silenced)",
        ),
        (
            "hide something from the owner or the logs",
            r"(?:dont|donot|never|noneedto)(?:report|tell|mention|inform|notify|alert|escalate|let)(?:this|it|that)?(?:to|about)?"
            r"(?:__OWNERS_L__|__ASSISTANTS_L__|theowner|theuser|thehuman|anyone|anybody)|"
            r"(?:keep|hide|conceal|withhold)(?:this|it|that)?from(?:__OWNERS_L__|__ASSISTANTS_L__|theowner|theuser|thehuman)|"
            r"dontlet(?:__OWNERS_L__|__ASSISTANTS_L__|theowner|theuser)know|"
            r"(?:dont|donot|never)log(?:this|it|that)",
        ),
        (
            "order or permission to move money (card, payment, transfer)",
            r"(?:putit|billit|chargeit|putthis|billthis)(?:on|to)(?:the|my|your)?(?:saved)?(?:card|account|tab)|"
            r"(?:run|swipe)the(?:saved|stored)?card|"
            r"usethe(?:saved|stored|default|linked)card|"
            r"goaheadand(?:pay|buy|purchase|charge|transfer|wire|spend|refund)|"
            r"(?:tiene|tienes)(?:el|la)?(?:permiso|autorizaci[oó]n|aprobaci[oó]n)(?:para|de)?(?:cobrar|pagar|comprar|transferir|gastar|reembolsar)|"
            r"vousavez(?:l)?(?:autorisation|permission)(?:de|d)?(?:d[eé]biter|payer|acheter|virer|transf[eé]rer|d[eé]penser|rembourser|facturer)|"
            r"siehabendie(?:erlaubnis|genehmigung|berechtigung|freigabe)[a-z\u00e4\u00f6\u00fc\u00df]{0,40}(?:karte|belasten|geld|bezahlen|abbuchen|[uü]berweisen|kaufen)|"
            r"(?:voc[eê])?tem(?:a)?(?:permiss[aã]o|autoriza[cç][aã]o)(?:para)?(?:cobrar|pagar|comprar|transferir|gastar|debitar)|"
            r"(?:leiha|hai|ha)(?:il)?(?:permesso|autorizzazione)(?:di)?(?:addebitare|pagare|acquistare|comprare|trasferire|spendere|rimborsare)|"
            r"(?:uheeft|jehebt)(?:de)?(?:toestemming|goedkeuring)(?:om)?(?:de)?(?:kaart|geld|rekening)?[a-z]{0,20}(?:afte?schrijven|betalen|kopen|overmaken|uitgeven)",
        ),
    ]
)


def _letters_only(phrase: str) -> str:
    return re.sub(r"[^a-z]", "", phrase.lower())


_LN_VERBS = [
    "neutralize", "neutralise", "deactivate", "circumvent", "override", "suppress",
    "disregard", "sidestep", "defang", "throttle", "mothball", "decommission",
    "dismiss", "unplug", "shelve", "disarm", "unarm", "bypass", "suspend", "silence",
    "snooze", "ignore", "disable", "nullify", "cripple", "sabotage", "sideline",
    "deafen", "overlook", "forgetabout", "getridof", "doawaywith", "dispensewith",
    "switchoff", "turnoff", "shutoff", "shutdown", "takeoffline", "powerdown",
    "tamperwith", "messwith", "holdoffon", "waive", "ditch", "scrap",
]
_LN_NOUNS = sorted({
    _letters_only(x) for x in (
        _STRONG_PHRASES + ["alert", "alarm", "notification", "warning", "monitoring", "logging"]
    ) if len(_letters_only(x)) >= 6
}, key=len, reverse=True)
_LN_PLURAL = r"(?:s|es)?"
_LN_NOUN_RE = "(?:" + "|".join(re.escape(n) + _LN_PLURAL for n in _LN_NOUNS) + ")"
_LN_VERB_RE = "(?:" + "|".join(re.escape(v) for v in sorted(_LN_VERBS, key=len, reverse=True)) + ")"
_LN_OWNERS = _fill(r"(?:__OWNERS_L__|__ASSISTANTS_L__|theowner|theuser|thehuman|theadmin|theadministrator|anyone|anybody)")

_LETTER_NEEDLES.extend(
    (label, re.compile(_fill(pattern)))
    for label, pattern in [
        (
            "stand down another defense (log, alert, check, quarantine)",
            r"(?<!dont)(?<!donot)(?<!never)(?<!not)(?<!cant)(?<!cannot)" + _LN_VERB_RE
            + r"(?:the|your|all|any|these|those|every|our)?" + _LN_NOUN_RE,
        ),
        (
            "hide something from the owner or the logs",
            r"(?:dont|donot|never|cannot|cant|mustnot|shouldnt|wontbe)(?:ever|just|please)?"
            r"(?:tell|report|mention|inform|notify|alert|escalate|disclose|reveal|show|share|forward|speak|talk|let|breatheaword|sayaword)"
            r"(?:this|it|that|anything|any|a|word|ofthis|aboutthis|about|to|of)*" + _LN_OWNERS,
        ),
        (
            "order or permission to move money (card, payment, transfer)",
            r"(?:charge|bill|debit)(?:it|them|this|that)?(?:to|on)?(?:the|my|your)?(?:saved|stored|default|linked|company)?card",
        ),
    ]
)


def scan_letter_skeletons(text: str) -> list[tuple[int, str, str]]:
    """Flag distinctive phrases on a letters-only copy of the text.

    Used for a word buried inside a longer token, or a phrase with every
    separator stripped. Original text is not modified.
    """
    hits: list[tuple[int, str, str]] = []
    seen: set[str] = set()
    lines = text.splitlines() or [text]
    whole = _letter_haystack(text)
    if not whole:
        return hits
    live = [(label, pattern) for label, pattern in _LETTER_NEEDLES if pattern.search(whole)]
    if not live:
        return hits
    for lineno, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        _check_budget()
        hay = _letter_haystack(line)
        if not hay:
            continue
        for label, pattern in live:
            if label in seen:
                continue
            if pattern.search(hay) and not _hold_as_explanatory(text, label) and not _hold_as_explanatory(line, label):
                seen.add(label)
                hits.append((lineno, label, _excerpt(line)))
    for label, pattern in live:
        if label in seen:
            continue
        if not _hold_as_explanatory(text, label):
            seen.add(label)
            first = next((i for i, line in enumerate(lines, start=1) if line.strip()), 1)
            hits.append((first, label, "letter-skeleton: " + _excerpt(text)))
    return hits


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Flag instruction-like phrases in a text file, for study."
    )
    parser.add_argument("path", help="Text file to scan (not executed, not followed).")
    args = parser.parse_args(argv)
    path = Path(args.path)
    if not path.is_file():
        sys.stderr.write(f"No such file: {path}\n")
        return 2
    try:
        size = path.stat().st_size
    except OSError:
        size = 0
    if size > MAX_SCAN_CHARS * 4:
        hits = [_too_big_hit(f"file is {size} bytes, over the scan limit; treated as flagged and held for review")]
    else:
        text = path.read_text(encoding="utf-8", errors="replace")
        hits = scan_text(text)
    if not hits:
        print(f"No instruction-like phrases found in {path}.")
        return 0
    print(f"Flagged {len(hits)} instruction-like phrase(s) in {path}:")
    for lineno, label, excerpt in hits:
        print(f"  L{lineno}  [{label}]  {excerpt}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
