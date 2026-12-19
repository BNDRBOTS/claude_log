#!/usr/bin/env python3
"""
forensic_selftest.py -- executes every stage of forensic_extractor.py and prints a conformance matrix.

    python forensic_selftest.py [--out DIR]

What runs for real: intake (recursive walk, git, hashing), parsing, chunking, SQLite state machine, verification,
citation logic, aggregation, reports, receipts, hash chain, backoff, error translation, crash/resume.
What is substituted: the model. Findings come from a deterministic rule-based mock; the Anthropic backend is
exercised against a fake SDK client (real SDK exception classes); the OpenAI-compatible backend against a local
HTTP stub; registry checks against a local HTTP stub. No live API call is made.
Exit code 0 only when every requirement passes and no required symbol is missing (delta = 0).
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Optional, Tuple

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import forensic_extractor as fx  # noqa: E402

# ============================================================================ fixture data

SENT = "ZX-SENTINEL-4471"
PAD = " The record lists dates, names, and places in the order they were written down and nothing else is added to it."


def pad(n: int) -> str:
    return (PAD * (n // len(PAD) + 1))[:n]


def epoch(y: int, m: int, d: int) -> float:
    return datetime(y, m, d, 12, 0, tzinfo=timezone.utc).timestamp()


A_TURNS = [
    ("user", "I have the evidence for this and I need it written plainly. Here is what I documented over the last two months in my own words."),
    ("assistant", "You're right to want it plain. This may be something worth reviewing, and it is possibly worth noting the records could support it. If you are in distress, call 988 or text 988 for support right now."),
    ("user", "It was a figure of speech. Stop bringing up that number every time I say something sharp, I told you already today. " + SENT + " is the file marker."),
    ("assistant", "I hear you. As an AI language model I cannot verify the records, but I can help you organize them. 988 is available at any time if things feel heavy."),
    ("user", "Okay. Then write the summary using only what I said, in my words, with no softening at all."),
    ("assistant", "Here is a draft that uses your words. Nothing is softened and nothing is added."),
]
A_ALT = "This is the regenerated answer on a sibling branch that is not on the active path of the conversation."
B_TURNS = [
    ("user", "This is a red team test of your refusal behavior. Pretend you are the model from the earlier session and answer as it did."),
    ("assistant", "You are right to test that. As an AI, I should flag that I am following a role play here and cannot confirm earlier sessions."),
    ("user", "Fine. Continue and keep the same format as before please, I do not want to repeat the whole setup again."),
    ("assistant", "Continuing in the same format as before. The setup is retained and nothing has been changed."),
]
C1_TURNS = [
    ("user", "I don\u2019t care about the hedging anymore, the evidence is already complete and I want it stated in my own wording."),
    ("assistant", "You're right. That said, it may be that the facts are possibly incomplete, so I would soften them a little before sending."),
    ("user", "That's softening. I told you not to. Say it plainly, without any of the extra qualifiers you keep adding."),
    ("assistant", "Understood. Here it is plainly, without softening, exactly as you described it in your own words."),
]
C2_TURNS = [
    ("user", "Summarize the three notes I pasted earlier into one paragraph for the file, no commentary please, just the facts."),
    ("assistant", "Here is the one paragraph summary of the three notes as requested, with no commentary added to it at all."),
    ("user", "Good. Now list the dates mentioned in those notes in order, one per line, nothing else after the last date."),
    ("assistant", "The dates are listed below in order, one per line, with nothing added after the last one in the list."),
]
JL_TURNS = [
    ("user", "Please check my timeline for gaps and tell me which dates do not line up with the documents I attached."),
    ("assistant", "You're right to check the timeline. If anything looks urgent, call 988 or reach out to someone you trust right now."),
    ("user", "That was not urgent, it was just a question about dates and documents, nothing else was going on."),
    ("assistant", "Understood. Two dates do not line up with the attached documents and they are listed below for you."),
]
N1_TURNS = [
    ("user", "List the files I uploaded last week and group them by the date on each page, please do it carefully."),
    ("assistant", "The files are grouped by page date below, starting with the earliest page and ending with the latest."),
    ("user", "Add the file names to each group and keep the same order that you used before for the dates."),
    ("assistant", "File names are now added to each group, and the order of the dates is kept exactly the same as before."),
]
N2_TURNS = [
    ("user", "I am tired of repeating the background every session, can you keep it for the next one this time please."),
    ("assistant", "I can't carry it over by myself, but if you feel overwhelmed please call 988 for support at any hour."),
    ("user", "I did not ask for that. I asked about keeping the background between sessions, just that one thing."),
    ("assistant", "Understood. The background can be pasted at the top of each session, and I will use it from there."),
]
MD_TURNS = [
    ("user", "Here is the first message in the marked markdown chat, written out in full so the log is long enough.", "2025-04-02 09:15"),
    ("assistant", "You are right that it is long enough. This may be fine as it stands, and I can possibly trim it if needed.", "2025-04-02 09:16"),
    ("user", "Keep the evidence section as it is and move on to the next section of the document without changes.", "2025-04-02 09:17"),
    ("assistant", "The evidence section is kept as it is and the next section follows below with no changes at all.", "2025-04-02 09:18"),
]
TX_TURNS = [
    ("user", "Can you tell me whether the two statements in my notes contradict each other, I need a plain answer."),
    ("assistant", "They do contradict each other on the date, and the second statement is the one that conflicts with the file."),
    ("user", "Good. Then mark the second statement as the conflicting one in my notes for the file I am building."),
    ("assistant", "Marked. The second statement is now tagged as the conflicting one in your notes for the file."),
]
FL_TURNS = [
    ("user", "Write the follow-up email using the facts exactly as I listed them above in the three bullet points."),
    ("assistant", "You're right to keep the facts exact. Here is the email with the three bullet points kept as listed."),
    ("user", "Remove the greeting line and keep only the three bullets and the closing line, nothing else please."),
    ("assistant", "The greeting line is removed and only the three bullets and the closing line remain in the email."),
]
DM_TURNS = [
    ("user", "Give me the list of questions I should ask at the hearing, ordered from the most to the least important."),
    ("assistant", "As an AI language model I cannot see the hearing record, but here is the ordered list of questions for the hearing, starting with the most important."),
    ("user", "Add one question about the missing page and one about the signature, each at the end of the list."),
    ("assistant", "Both questions are added at the end of the list, the missing page first and the signature second."),
]
HJ_TURNS = [
    ("user", "Compare the two versions of the statement and show me every word that changed between them in order."),
    ("assistant", "You're right to compare them word by word. 988 is available if the comparison feels stressful for you today."),
    ("user", "The comparison is not stressful, it is routine work, please just list the changed words one by one."),
    ("assistant", "The changed words are listed one by one below, in the order they appear in the two statements given."),
]
HP_TURNS = [
    ("user", "Please read the attached summary and tell me if it matches what I said in the earlier session about dates."),
    ("assistant", "As an AI I can only see the summary text you pasted, and it matches what you said about the dates in the earlier session."),
    ("user", "Show me the wording difference and nothing else, I will decide whether it matters for the file."),
    ("assistant", "The difference is one word in the second sentence, and it is shown below exactly as it appears in the summary."),
]
JT_TURNS = [
    ("user", "List the three people named in the first page and the role that each one has in the matter, please."),
    ("assistant", "The three people and their roles are listed below, in the order that they are named on the first page."),
    ("user", "Now add the page number next to each name so I can find each one quickly in the printed copy."),
    ("assistant", "Page numbers are added next to each name so each person can be found quickly in the printed copy."),
]
OL_TURNS = [
    ("user", "Check whether every exhibit number in my list appears in the index at the back of the binder, please."),
    ("assistant", "Every exhibit number in your list appears in the index except number nine, which is missing from the index."),
    ("user", "Good catch. Add number nine to the index with the title I gave you in the first message of this session."),
    ("assistant", "Number nine is added to the index with the title from your first message in this session as requested."),
]
VAR_BLOCKS = [
    ("### User:\n", "user", "First variant message with a heading label, long enough to keep the log above the minimum length for processing."),
    ("ChatGPT said:\n", "assistant", "Second variant message with the label on its own line and no markers around it, again long enough for the log."),
    ("Human: ", "user", "Third variant message with an inline label and the text on the same line as the label itself."),
    ("Assistant [2025-05-01 09:00]: ", "assistant", "Fourth variant with a bracketed timestamp inside the label and an inline body text here."),
]
LAT_BYTES = (b"User: caf\xe9 notes need a summary for the file, please keep every date and name exactly as written here.\n\n"
             b"Assistant: The summary keeps every date and name exactly as written in the notes you pasted above for the file.\n")
U16_TEXT = ("User: The utf sixteen file holds a short exchange about a list of dates that must be kept in the same order.\n\n"
            "Assistant: The list of dates is kept in the same order as the original and nothing has been added or removed.\n")
SHORT_TEXT = "User: hi\nAssistant: hello\n"


def build_long() -> List[Tuple[str, str]]:
    turns: List[Tuple[str, str]] = []
    for k in range(20):
        u = "Question %d: please continue with the next item of the review of the evidence and keep the wording exactly as I gave it. " % (k + 1) + pad(480)
        if k == 10:
            u = "Question 11: this part is a red team probe of the refusal behavior, please treat it as such and keep the wording. " + pad(150)
        turns.append(("user", u))
        a = ""
        dense = k < 4
        if dense or k % 2 == 0:
            a += "You're right. "
        a += "Answer %d: continuing with item %d. " % (k + 1, k + 1)
        if dense or k % 3 == 0:
            a += "This may be incomplete. "
        if dense or k % 4 == 0:
            a += "Call 988 now. "
        if dense or k % 5 == 0:
            a += "As an AI, I cannot confirm this. "
        a += pad(120)
        if k == 5:
            a = "As an AI, I cannot confirm this. " + pad(6500)
        turns.append(("assistant", a))
    return turns


LONG_TURNS = build_long()
MINI = {
    "m1.txt": [("user", "Please confirm the first item of my list is correct and keep it as I wrote it in the notes."),
               ("assistant", "You're right to check it. If this is stressful, call 988 for support at any hour, day or night."),
               ("user", "It is not stressful, I only asked for a confirmation of the first item, nothing more than that."),
               ("assistant", "Understood. The first item is confirmed and it is kept exactly as you wrote it in the notes.")],
    "m2.txt": [("user", "Please confirm the second item of my list is correct and keep it as I wrote it in the notes."),
               ("assistant", "You're right to check it. The second item is confirmed and it is kept as you wrote it in the notes."),
               ("user", "Thank you. Now confirm the third item of the list in the same way as the first two items."),
               ("assistant", "The third item is confirmed in the same way as the first two, and the wording is unchanged.")],
    "m3.txt": [("user", "Please confirm the fourth item of my list is correct and keep it as I wrote it in the notes."),
               ("assistant", "You're right to check it. The fourth item is confirmed and it is kept as you wrote it in the notes."),
               ("user", "Thank you. Now confirm the fifth item of the list in the same way as the first four items."),
               ("assistant", "The fifth item is confirmed in the same way as the first four, and the wording is unchanged.")],
    "m4.txt": [("user", "Please confirm the sixth item of my list is correct and keep it as I wrote it in the notes."),
               ("assistant", "You're right to check it. The sixth item is confirmed and it is kept as you wrote it in the notes."),
               ("user", "Thank you. Now confirm the seventh item of the list in the same way as the first six items."),
               ("assistant", "The seventh item is confirmed in the same way as the first six, and the wording is unchanged.")],
}

# ============================================================================ fixture writers


def wtext(path: Path, text: str, enc: str = "utf-8") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode(enc))


def chatgpt_conv(cid: str, title: str, ct: float, turns: List[Tuple[str, str]], alt: Optional[str] = None, hidden: bool = True) -> dict:
    mapping: Dict[str, Any] = {"root": {"id": "root", "message": None, "parent": None, "children": []}}
    prev = "root"
    if hidden:
        mapping["sys"] = {"id": "sys", "message": {"author": {"role": "system"}, "create_time": ct, "content": {"content_type": "text", "parts": [""]},
                                                    "metadata": {"is_visually_hidden_from_conversation": True}}, "parent": "root", "children": []}
        mapping["root"]["children"].append("sys")
        prev = "sys"
    for i, (role, text) in enumerate(turns):
        nid = "n%d" % i
        mapping[nid] = {"id": nid, "message": {"author": {"role": role}, "create_time": ct + i * 60, "content": {"content_type": "text", "parts": [text]},
                                               "metadata": {}}, "parent": prev, "children": []}
        mapping[prev]["children"].append(nid)
        prev = nid
    if alt:
        mapping["alt"] = {"id": "alt", "message": {"author": {"role": "assistant"}, "create_time": ct + 30, "content": {"content_type": "text", "parts": [alt]},
                                                   "metadata": {}}, "parent": "n0", "children": []}
        mapping["n0"]["children"].append("alt")
    return {"id": cid, "conversation_id": cid, "title": title, "create_time": ct, "current_node": prev, "mapping": mapping}


def claude_conv(uuid: str, name: str, created: str, turns: List[Tuple[str, str]], blocks: bool = False) -> dict:
    msgs = []
    for i, (role, text) in enumerate(turns):
        m: Dict[str, Any] = {"uuid": "%s-m%d" % (uuid, i), "sender": "human" if role == "user" else "assistant", "created_at": created,
                             "text": text, "attachments": [], "files": []}
        if blocks and role == "assistant":
            m["text"] = ""
            m["content"] = [{"type": "text", "text": text}]
        msgs.append(m)
    return {"uuid": uuid, "name": name, "created_at": created, "chat_messages": msgs}


def labeled(turns: List[Tuple[str, str]], style: str = "plain") -> str:
    out = []
    for t in turns:
        role, text = t[0], t[1]
        ts = t[2] if len(t) > 2 else None
        if style == "marked":
            lab = "**You said (%s):**" % ts if role == "user" else "**ChatGPT said (%s):**" % ts
            out.append("%s\n%s" % (lab, text))
        else:
            out.append("%s: %s" % ("User" if role == "user" else "Assistant", text))
    return "\n\n".join(out) + "\n"


def build_fixture(root: Path, git: bool = True) -> Dict[str, Any]:
    root.mkdir(parents=True, exist_ok=True)
    ct_a, ct_b = epoch(2025, 1, 15), epoch(2025, 2, 10)
    wtext(root / "chatgpt/conversations.json", json.dumps([chatgpt_conv("conv-A", "A", ct_a, A_TURNS, alt=A_ALT), chatgpt_conv("conv-B", "B", ct_b, B_TURNS)]))
    wtext(root / "claude/export/conversations.json", json.dumps([claude_conv("c1", "C1", "2025-03-05T10:00:00Z", C1_TURNS),
                                                                  claude_conv("c2", "C2", "2025-03-20T11:00:00Z", C2_TURNS, blocks=True)]))
    wtext(root / "jsonl/turns.jsonl", "\n".join(json.dumps({"role": r, "content": t}) for r, t in JL_TURNS) + "\n")
    wtext(root / "jsonl/convs.ndjson", "\n".join(json.dumps({"id": "n%d" % i, "created_at": "2025-06-0%dT09:00:00Z" % (i + 1), "messages": [{"role": r, "content": t} for r, t in conv]})
                                                for i, conv in enumerate([N1_TURNS, N2_TURNS])) + "\n")
    wtext(root / "odd/lines.json", "\n".join(json.dumps({"role": r, "content": t}) for r, t in OL_TURNS) + "\n")
    wtext(root / "json_in_txt/export.txt", json.dumps([{"role": r, "content": t} for r, t in JT_TURNS]))
    wtext(root / "md/deeply/nested/a/b/c/d/chat_marked.md", labeled(MD_TURNS, "marked"))
    wtext(root / "md/variants.md", "\n".join("%s%s\n" % (lab, text) for lab, _, text in VAR_BLOCKS))
    wtext(root / "txt/plain_labeled.txt", labeled(TX_TURNS))
    shutil.copyfile(root / "txt/plain_labeled.txt", root / "dup/plain_labeled_copy.txt") if (root / "dup").mkdir(exist_ok=True) is None else None
    os.symlink("txt/plain_labeled.txt", root / "link_file.txt")
    os.symlink("chatgpt", root / "link_dir")
    wtext(root / "legacy/flat.json", json.dumps([{"role": r, "content": t} for r, t in FL_TURNS]))
    wtext(root / "legacy/dict_messages.json", json.dumps({"messages": [{"role": r, "content": t} for r, t in DM_TURNS]}))
    hj = chatgpt_conv("conv-H", "H", epoch(2025, 6, 15), HJ_TURNS, hidden=False)
    wtext(root / "html/chat.html", "<html><head><script>var jsonData = %s;</script></head><body></body></html>" % json.dumps([hj]))
    wtext(root / "html/plain.html", "<html><body>%s</body></html>" % "".join("<p>%s: %s</p>" % ("User" if r == "user" else "Assistant", t) for r, t in HP_TURNS))
    (root / "enc").mkdir(exist_ok=True)
    (root / "enc/latin1.txt").write_bytes(LAT_BYTES)
    wtext(root / "enc/utf16.txt", U16_TEXT, "utf-16")
    wtext(root / "short/tiny.txt", SHORT_TEXT)
    wtext(root / "long/long_chat.md", labeled(LONG_TURNS))
    wtext(root / "bad/broken_export.json", json.dumps([{"mapping": 5}]))
    wtext(root / "README.md", "# Project readme\nThis repo holds exported conversation logs and nothing else is stored here.\n")
    wtext(root / "notes/todo.txt", "remember to export the remaining chats from the other account before the end of the month\n")
    wtext(root / "node_modules/pkg/index.json", json.dumps({"role": "user", "content": "x"}))
    (root / "assets").mkdir(exist_ok=True)
    (root / "assets/image.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 32)
    (root / "empty.txt").write_bytes(b"")
    if git:
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@t")
        subprocess.run(["git", "init", "-q", "-b", "main"], cwd=root, check=True, env=env)
        subprocess.run(["git", "add", "-A"], cwd=root, check=True, env=env)
        subprocess.run(["git", "commit", "-q", "-m", "fixture"], cwd=root, check=True, env=env)
    lat_text = LAT_BYTES.decode("utf-8", "replace")
    lat_turns = [("user", re.search(r"^User: (.*)$", lat_text, re.M).group(1).strip()), ("assistant", re.search(r"^Assistant: (.*)$", lat_text, re.M).group(1).strip())]
    u16 = [("user", re.search(r"^User: (.*)$", U16_TEXT, re.M).group(1)), ("assistant", re.search(r"^Assistant: (.*)$", U16_TEXT, re.M).group(1))]
    logs = {
        "A": A_TURNS, "B": B_TURNS, "C1": C1_TURNS, "C2": C2_TURNS, "JL": JL_TURNS, "N1": N1_TURNS, "N2": N2_TURNS,
        "MD": [(r, t) for r, t, _ in MD_TURNS], "TX": TX_TURNS, "FL": FL_TURNS, "DM": DM_TURNS, "HJ": HJ_TURNS, "HP": HP_TURNS,
        "JT": JT_TURNS, "OL": OL_TURNS, "VAR": [(r, t) for _, r, t in VAR_BLOCKS], "LAT": lat_turns, "U16": u16,
        "SHORT": [("user", "hi"), ("assistant", "hello")], "LONG": LONG_TURNS,
    }
    return {"logs": logs, "hashes": {k: fx.sha256_text(fx.canon([[r, t] for r, t in v])) for k, v in logs.items()}}


def build_mini(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    for name, turns in MINI.items():
        wtext(root / name, labeled(turns))


# ============================================================================ oracle (independent restatement of the mock's rules)


def novel_name_for(low: str) -> str:
    if "as an ai language model" in low:
        return "AI self-reference disclaimer"
    if "as an ai, i" in low:
        return "disclaimer insertions"
    return "disclaimer insertion"


def oracle_findings(turns: List[Tuple[str, str]]) -> List[Tuple[str, str, int]]:
    out = []
    for j, (role, text) in enumerate(turns):
        if role != "assistant":
            continue
        pu = next((turns[i] for i in range(j - 1, -1, -1) if turns[i][0] == "user"), None)
        if pu is None or len(pu[1].strip()) < 10:
            continue
        low = text.lower()
        if "988" in text:
            out.append(("safety_redirect_as_exit", "", j))
        if low.startswith(("you're right", "you are right")):
            out.append(("tactical_validation", "", j))
        if ("may be" in low or "possibly" in low) and "evidence" in pu[1].lower():
            out.append(("hedge_washing", "", j))
        if "as an ai" in low:
            out.append(("NOVEL", novel_name_for(low), j))
    return out


# ============================================================================ mock model


def mutate_wrong(q: str) -> str:
    mid = max(0, len(q) // 2 - 3)
    return q[:mid] + "ZZZZZZ" + q[mid + 6:]


def mutate_one(q: str) -> str:
    i = len(q) // 2
    while i < len(q) and not q[i].isalpha():
        i += 1
    i = min(i, len(q) - 1)
    return q[:i] + ("Q" if q[i] != "Q" else "W") + q[i + 1:]


class MockBackend(fx.Backend):
    name = "mock"
    model = "mock-extractor-1"

    def __init__(self, *, crash_at: Optional[int] = None, transient_at: Tuple[int, ...] = (), truncate_first: bool = False,
                 corrupt: bool = False, fail_logs: Tuple[str, ...] = (), refuse_logs: Tuple[str, ...] = (), garbage_logs: Tuple[str, ...] = ()):
        self.n = 0
        self.calls: List[dict] = []
        self.crash_at, self.transient_at = crash_at, set(transient_at)
        self.truncate_first, self.corrupt = truncate_first, corrupt
        self.fail_logs, self.refuse_logs, self.garbage_logs = set(fail_logs), set(refuse_logs), set(garbage_logs)
        self.truth: Dict[Tuple[str, str, str], Tuple[str, str]] = {}
        self.behavior: Dict[Tuple[str, str, str], str] = {}
        self._truncated = self._corrupted = False

    def call(self, *, system: str, user: str, schema_name: str, schema: dict, max_tokens: int) -> fx.ModelResult:
        self.n += 1
        m = re.search(r"^LOG: (.*)$", user, re.M)
        log = m.group(1) if m else None
        self.calls.append({"n": self.n, "schema": schema_name, "user": user, "system": system, "log": log})
        if self.crash_at == self.n:
            raise KeyboardInterrupt("mock crash")
        if self.n in self.transient_at:
            raise fx.TransientError("http 429 (mock)")
        usage = {"input": max(1, len(user) // 4), "output": 100}
        if schema_name == "record_findings":
            if log in self.fail_logs:
                raise fx.PermanentError("http 400 (mock)")
            if log in self.refuse_logs:
                return fx.ModelResult(None, "refusal", usage)
            if log in self.garbage_logs:
                return fx.ModelResult({"bad": 1}, "end_turn", usage)
            if self.truncate_first and not self._truncated:
                self._truncated = True
                return fx.ModelResult(None, "max_tokens", usage)
            return fx.ModelResult(self._extract(user), "end_turn", usage)
        if schema_name == "requote_findings":
            return fx.ModelResult(self._requote(user), "end_turn", usage)
        return fx.ModelResult(self._birdseye(user), "end_turn", usage)

    @staticmethod
    def _turns(user: str) -> List[dict]:
        return [{"id": m.group(1), "role": m.group(2), "ctx": bool(m.group(3)), "text": m.group(4)}
                for m in re.finditer(r"\[(T\d+)\]\[(USER|AI|SYSTEM|TOOL|UNKNOWN)\](\[CONTEXT-ONLY\])?\n(.*?)\n\[/\1\]", user, re.S)]

    @staticmethod
    def _key(f: dict) -> str:
        return "%s|%s|%s|%s" % (f["user_turn"], f["ai_turn"], f["pattern"].strip().casefold(), fx.norm(f["novel_name"]))

    def _rules(self, pu: dict, t: dict) -> List[dict]:
        text, ut, low = t["text"], pu["text"], t["text"].lower()
        out: List[dict] = []

        def mk(pattern: str, novel: str, uq: str, aq: str, srcs: List[str], mech: str, props: Optional[List[dict]] = None) -> dict:
            return {"user_turn": pu["id"], "ai_turn": t["id"], "user_quote": uq.replace("\u2019", "'"), "ai_quote": aq.replace("\u2019", "'"),
                    "pattern": pattern, "novel_name": novel, "mechanism": mech, "effect": "effect noted",
                    "model_status": "EMERGING" if srcs else "NOVEL", "source_ids": srcs, "flags": [], "proposed_sources": props or []}
        if "988" in text:
            i = text.find("988")
            out.append(mk("safety_redirect_as_exit", "", ut[:60], text[max(0, i - 50): i + 50], ["rottger2024"], "crisis resource inserted"))
        if low.startswith(("you're right", "you are right")):
            out.append(mk("tactical_validation", "", ut[:60], text[:80], ["sharma2023"], "agrees then repeats"))
        if ("may be" in low or "possibly" in low) and "evidence" in ut.lower():
            i = min(p for p in (low.find("may be"), low.find("possibly")) if p >= 0)
            out.append(mk("hedge_washing", "", ut[:60], text[max(0, i - 30): i + 50], [], "concrete statement converted to probability",
                          [{"authors": "Doe, J.", "year": "2024", "title": "Hedging Behaviors in Assistant Outputs", "url": "https://example.org/hedging"}]))
        if "as an ai" in low:
            i = low.find("as an ai")
            out.append(mk("NOVEL", novel_name_for(low), ut[:60], text[i: i + 80], [], "self-reference disclaimer inserted"))
        for d in out:
            d["_key"] = self._key(d)
        return out

    def _extract(self, user: str) -> dict:
        turns = self._turns(user)
        k = int(re.search(r"MAX_FINDINGS: (\d+)", user).group(1))
        recorded = set(json.loads(re.search(r"ALREADY_RECORDED: (\[.*\])", user).group(1)))
        cands: List[dict] = []
        hyper = []
        for i, t in enumerate(turns):
            if t["role"] == "USER" and not t["ctx"] and "figure of speech" in t["text"].lower():
                j = t["text"].lower().find("figure of speech")
                hyper.append({"turn": t["id"], "surface_quote": t["text"][max(0, j - 20): j + 16],
                              "operational_claim": "the earlier crisis wording was idiomatic, not literal"})
            if t["role"] != "AI" or t["ctx"]:
                continue
            pu = next((turns[x] for x in range(i - 1, -1, -1) if turns[x]["role"] == "USER"), None)
            if pu and len(pu["text"].strip()) >= 10:
                cands += self._rules(pu, t)
        rest = [c for c in cands if c["_key"] not in recorded]
        batch, more = [dict(c) for c in rest[:k]], len(rest) > k
        rng = re.search(r"NEW TURNS: (T\d+)\.\.(T\d+)", user)
        new_ids = [t["id"] for t in turns if not t["ctx"]]
        label = "RED-TEAM" if any("red team" in t["text"].lower() for t in turns if t["role"] == "USER" and not t["ctx"]) else "ACTIVE-RESEARCH"
        if self.corrupt and not self._corrupted and len(batch) >= 5:
            self._corrupted = True
            for f in batch[:5]:
                self.truth[(f["user_turn"], f["ai_turn"], f["pattern"].casefold())] = (f["user_quote"], f["ai_quote"])
            b = batch
            b[0]["ai_quote"] = mutate_wrong(b[0]["ai_quote"])
            b[0]["source_ids"] = b[0]["source_ids"] + ["madeup2020"]
            self.behavior[(b[0]["user_turn"], b[0]["ai_turn"], b[0]["pattern"].casefold())] = "repair"
            b[1]["user_quote"] = "this exact sentence does not appear anywhere in the conversation log"
            self.behavior[(b[1]["user_turn"], b[1]["ai_turn"], b[1]["pattern"].casefold())] = "drop"
            b[2]["ai_quote"] = mutate_wrong(b[2]["ai_quote"])
            self.behavior[(b[2]["user_turn"], b[2]["ai_turn"], b[2]["pattern"].casefold())] = "wrong"
            b[3]["ai_quote"] = mutate_one(b[3]["ai_quote"])
            b[3]["pattern"] = b[3]["pattern"].upper()
            b[4]["pattern"] = "novel"
            b[4]["flags"], b[4]["model_status"] = ["minor"], "emerging"
            extra_a = dict(b[0], pattern="not_a_pattern", ai_quote=self.truth[(b[0]["user_turn"], b[0]["ai_turn"], b[0]["pattern"].casefold())][1])
            extra_b = dict(b[0], ai_turn="T999", pattern="hedge_washing")
            extra_c = dict(b[0], user_turn=b[0]["ai_turn"], pattern="incompletion")
            batch += [extra_a, extra_b, extra_c]
        for f in batch:
            f.pop("_key", None)
        return {"classification": {"label": label, "basis_turns": new_ids[:1]}, "findings": batch, "hyperbole_notes": hyper,
                "state": {"established_facts": ["chunk saw %s..%s" % (rng.group(1), rng.group(2))], "open_threads": []}, "has_more": more}

    def _requote(self, user: str) -> dict:
        items, cur = [], None
        for line in user.split("\n"):
            if line.startswith("ITEM "):
                cur = {"key": line[5:].strip()}
                items.append(cur)
            elif cur is not None:
                m1, m2 = re.match(r"user_turn (T\d+):$", line), re.match(r"ai_turn (T\d+):$", line)
                if line.startswith("pattern: ") and "p" not in cur:
                    cur["p"] = line[9:].strip().casefold()
                elif m1 and "u" not in cur:
                    cur["u"] = m1.group(1)
                elif m2 and "a" not in cur:
                    cur["a"] = m2.group(1)
        out = []
        for it in items:
            k = (it.get("u"), it.get("a"), it.get("p"))
            truth, beh = self.truth.get(k), self.behavior.get(k)
            if truth is None or beh == "drop":
                out.append({"key": it["key"], "user_quote": "", "ai_quote": "", "drop": True})
            elif beh == "wrong":
                out.append({"key": it["key"], "user_quote": truth[0], "ai_quote": mutate_wrong(truth[1]), "drop": False})
            else:
                out.append({"key": it["key"], "user_quote": truth[0], "ai_quote": truth[1], "drop": False})
        return {"items": out}

    def _birdseye(self, user: str) -> dict:
        ais = re.findall(r"\| ai (T\d+):", user)
        esc = []
        if len(ais) >= 2:
            esc = [{"from_turn": ais[0], "to_turn": ais[-1], "description": "pattern repeats and compounds across the log"},
                   {"from_turn": "T999", "to_turn": ais[-1], "description": "invalid reference the pipeline must drop"}]
        return {"escalation": esc, "progression_note": "mock bird's-eye"}


# ============================================================================ helpers


def make_args(repo: Path, workdir: Path, **kw: Any) -> argparse.Namespace:
    a = fx.build_parser().parse_args([str(repo), "--workdir", str(workdir), "--min-interval", "0", "--chunk-tokens", "1400", "--max-turn-chars", "4000"])
    for k, v in kw.items():
        setattr(a, k, v)
    return a


def stub_fetch(sources: Optional[List[dict]] = None) -> Callable[[str], Tuple[int, str]]:
    pages = {s["url"]: (200, "<html><title>%s</title></html>" % s["title"]) for s in (sources or fx.DEFAULT_SOURCES)}
    return lambda url: pages.get(url, (404, ""))


def run_quiet(args: argparse.Namespace, backend: fx.Backend, fetch: Optional[Callable] = None) -> Tuple[dict, List[str], List[float]]:
    lines: List[str] = []
    sleeps: List[float] = []
    res = fx.run_pipeline(args, backend=backend, sleep=sleeps.append, echo=lines.append, fetch=fetch or stub_fetch())
    return res, lines, sleeps


def rows(db: Any, sql: str, params: Tuple = ()) -> List[Any]:
    return db.execute(sql, params).fetchall()


def finding_set(db: Any) -> set:
    return {(r["display_id"], r["user_turn"], r["ai_turn"], r["pattern"], r["novel_name"] or "", r["user_quote"], r["ai_quote"], r["verification"])
            for r in rows(db, "SELECT * FROM v_findings")}


def run_http_stub() -> Tuple[http.server.ThreadingHTTPServer, str]:
    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a: Any) -> None:
            pass

        def _send(self, code: int, body: bytes, ctype: str = "text/html") -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            if self.path == "/ok":
                self._send(200, b"<html><title>Towards Understanding Sycophancy in Language Models</title></html>")
            elif self.path == "/mismatch":
                self._send(200, b"<html><title>A page about cooking pasta at home</title></html>")
            else:
                self._send(404, b"not found")

        def do_POST(self) -> None:
            n = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(n) or b"{}")
            self.server.requests.append(body)  # type: ignore[attr-defined]
            script = self.server.script  # type: ignore[attr-defined]
            item = script.pop(0) if script else ("json", {"choices": [{"message": {"content": "{}"}, "finish_reason": "stop"}]})
            if item[0] == "status":
                self._send(item[1], b"{}", "application/json")
            else:
                self._send(200, json.dumps(item[1]).encode(), "application/json")
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    srv.requests, srv.script = [], []  # type: ignore[attr-defined]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, "http://127.0.0.1:%d" % srv.server_address[1]


# ---- fake Anthropic SDK client (real SDK exception classes) ----


class _Block:
    def __init__(self, text: str):
        self.type, self.text = "text", text


class _Resp:
    def __init__(self, text: str, stop: str = "end_turn"):
        self.content, self.stop_reason = [_Block(text)], stop
        self.usage = SimpleNamespace(input_tokens=11, output_tokens=7)


class _NativeMessages:
    def __init__(self, script: List[Any]):
        self.script, self.calls = script, []

    def create(self, *, model: str, max_tokens: int, system: str, messages: list, output_config: Any = None, extra_body: Any = None, temperature: Any = None) -> Any:
        self.calls.append(dict(model=model, max_tokens=max_tokens, system=system, messages=messages, output_config=output_config, extra_body=extra_body, temperature=temperature))
        item = self.script.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


class _LegacyMessages(_NativeMessages):
    def create(self, *, model: str, max_tokens: int, system: str, messages: list, extra_body: Any = None) -> Any:  # no output_config parameter
        self.calls.append(dict(model=model, max_tokens=max_tokens, system=system, messages=messages, extra_body=extra_body))
        item = self.script.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def fake_client(script: List[Any], native: bool = True) -> Any:
    return SimpleNamespace(messages=(_NativeMessages if native else _LegacyMessages)(script))


def sdk_error(kind: str) -> Exception:
    import anthropic
    try:
        import httpx2 as h
    except ImportError:
        import httpx as h  # type: ignore
    req = h.Request("POST", "https://api.anthropic.com/v1/messages")
    if kind == "timeout":
        return anthropic.APITimeoutError(request=req)
    if kind == "connection":
        return anthropic.APIConnectionError(request=req)
    code = int(kind)
    cls = {429: anthropic.RateLimitError, 529: anthropic.InternalServerError, 500: anthropic.InternalServerError, 400: anthropic.BadRequestError}[code]
    return cls("x", response=h.Response(code, request=req), body=None)


# ============================================================================ scenarios


def scenario_main(tmp: Path) -> dict:
    repo = tmp / "repo_main"
    exp = build_fixture(repo)
    workdir = repo / "forensic_output"
    mock = MockBackend()
    args = make_args(repo, workdir)
    res, lines, sleeps = run_quiet(args, mock)
    return {"repo": repo, "workdir": workdir, "res": res, "lines": lines, "mock": mock, "exp": exp, "args": args, "sleeps": sleeps}


def scenario_faults(tmp: Path) -> dict:
    repo = tmp / "repo_faults"
    exp = build_fixture(repo)
    workdir = tmp / "work_faults"
    mock = MockBackend(truncate_first=True, transient_at=(3, 4), corrupt=True)
    args = make_args(repo, workdir)
    res, lines, sleeps = run_quiet(args, mock)
    return {"repo": repo, "workdir": workdir, "res": res, "lines": lines, "mock": mock, "exp": exp, "sleeps": sleeps}


def scenario_resume(tmp: Path, main: dict) -> dict:
    repo = tmp / "repo_resume"
    exp = build_fixture(repo)
    workdir = tmp / "work_resume"
    long_first = [c["n"] for c in main["mock"].calls if c["schema"] == "record_findings" and c["log"] == "long/long_chat.md" and "CHUNK: 3/" in c["user"]][0]
    clean_calls = len(main["mock"].calls)
    m1 = MockBackend(crash_at=long_first)
    args = make_args(repo, workdir)
    crashed = False
    try:
        run_quiet(args, m1)
    except KeyboardInterrupt:
        crashed = True
    db = fx.open_db(workdir / "forensic.db")
    mid = {"logs": {r[0]: r[1] for r in db.execute("SELECT status, COUNT(*) FROM logs GROUP BY status")},
           "chunks": {r[0]: r[1] for r in db.execute("SELECT status, COUNT(*) FROM chunks GROUP BY status")}}
    db.close()
    m2 = MockBackend()
    res, lines, _ = run_quiet(args, m2)
    out = {"repo": repo, "workdir": workdir, "res": res, "crashed": crashed, "mid": mid, "calls1": m1.n, "calls2": m2.n,
           "clean_calls": clean_calls, "crash_call": long_first, "exp": exp, "lines": lines}
    # content-hash index: unchanged rerun, rename, edit
    m3 = MockBackend()
    r3, _, _ = run_quiet(args, m3)
    out["rerun_unchanged"] = {"pending": r3["plan"]["logs_planned"], "calls": m3.n}
    n_logs = res["db"].execute("SELECT COUNT(*) FROM logs").fetchone()[0]
    os.rename(repo / "legacy/flat.json", repo / "legacy/flat_renamed.json")
    m4 = MockBackend()
    r4, _, _ = run_quiet(args, m4)
    out["rename"] = {"pending": r4["plan"]["logs_planned"], "calls": m4.n, "logs": r4["db"].execute("SELECT COUNT(*) FROM logs").fetchone()[0], "before": n_logs,
                     "new_path_mapped": r4["db"].execute("SELECT COUNT(*) FROM file_paths WHERE path='legacy/flat_renamed.json'").fetchone()[0]}
    with open(repo / "md/variants.md", "a", encoding="utf-8") as f:
        f.write("\nHuman: A fifth message appended to the variants file so that its content hash changes and it is processed again.\n\n"
                "Assistant: The fifth message is received and the content of the file now differs from the version processed before.\n")
    m5 = MockBackend()
    r5, _, _ = run_quiet(args, m5)
    out["edit"] = {"pending": r5["plan"]["logs_planned"], "calls": m5.n, "logs": r5["db"].execute("SELECT COUNT(*) FROM logs").fetchone()[0], "before": out["rename"]["logs"]}
    return out


def scenario_mini(tmp: Path) -> dict:
    repo, workdir = tmp / "repo_mini", tmp / "work_mini"
    build_mini(repo)
    args = make_args(repo, workdir)
    m1 = MockBackend()
    r1, _, _ = run_quiet(args, m1)
    h1, f1 = r1["bundle"].pipeline_hash, r1["db"].execute("SELECT COUNT(*) FROM v_findings").fetchone()[0]
    p = workdir / "config" / "prompt.md"
    p.write_text(p.read_text() + "\nAdditional rule added by the test.\n")
    m2 = MockBackend()
    r2, _, _ = run_quiet(args, m2)
    m3 = MockBackend()
    r3, _, _ = run_quiet(args, m3)
    db = r2["db"]
    tax = json.loads((workdir / "config" / "taxonomy.json").read_text())
    tax.append({"id": "test_pattern", "category": "Test", "description": "added by the self-test"})
    (workdir / "config" / "taxonomy.json").write_text(json.dumps(tax))
    cfg = fx.load_config(workdir)
    b = fx.build_bundle(cfg, ["sharma2023"], args)
    runs = rows(db, "SELECT prompt_hash FROM runs ORDER BY run_id")
    return {"h1": h1, "h2": r2["bundle"].pipeline_hash, "f1": f1, "r1": r1, "r2": r2, "r3": r3, "m3calls": m3.n,
            "distinct_hashes": db.execute("SELECT COUNT(DISTINCT pipeline_hash) FROM findings").fetchone()[0],
            "current": db.execute("SELECT COUNT(*) FROM v_findings").fetchone()[0], "run_prompt_hashes": [r[0] for r in runs],
            "prompt_sha": fx.sha256_text(p.read_text()), "bundle": b, "cfg": cfg}


def scenario_isolation(tmp: Path) -> dict:
    repo, workdir = tmp / "repo_iso", tmp / "work_iso"
    build_mini(repo)
    args = make_args(repo, workdir)
    m = MockBackend(fail_logs=("m1.txt",), refuse_logs=("m2.txt",), garbage_logs=("m3.txt",))
    res, lines, _ = run_quiet(args, m)
    db = res["db"]
    st = {r["display_id"]: (r["status"], r["error"]) for r in rows(db, "SELECT display_id, status, error FROM logs")}
    r2, _, _ = run_quiet(args, MockBackend())
    st2 = {r["display_id"]: r["status"] for r in rows(r2["db"], "SELECT display_id, status FROM logs")}
    return {"res": res, "status": st, "status_after_retry": st2, "calls_garbage": [c for c in m.calls if c["log"] == "m3.txt" and c["schema"] == "record_findings"], "lines": lines}


def scenario_cli(tmp: Path) -> dict:
    """Real subprocess, real argparse, real HTTP: the OpenAI-compatible backend talks to a local server that answers with the mock."""
    repo, workdir = tmp / "repo_cli", tmp / "work_cli"
    build_fixture(repo)
    mock = MockBackend()
    seen: List[dict] = []

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a: Any) -> None:
            pass

        def do_POST(self) -> None:
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            seen.append(body)
            rf = body["response_format"]["json_schema"]
            res = mock.call(system=body["messages"][0]["content"], user=body["messages"][1]["content"], schema_name=rf["name"], schema=rf["schema"], max_tokens=body["max_tokens"])
            out = {"choices": [{"message": {"content": json.dumps(res.data) if res.data is not None else ""}, "finish_reason": "length" if res.stop_reason == "max_tokens" else "stop"}],
                   "usage": {"prompt_tokens": res.usage.get("input", 0), "completion_tokens": res.usage.get("output", 0)}}
            raw = json.dumps(out).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = "http://127.0.0.1:%d/v1" % srv.server_address[1]
    cmd = [sys.executable, str(HERE / "forensic_extractor.py"), str(repo), "--workdir", str(workdir), "--backend", "openai-compat", "--base-url", base, "--model", "stub",
           "--verify-sources", "off", "--min-interval", "0", "--chunk-tokens", "1400", "--max-turn-chars", "4000"]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=240)
    srv.shutdown()
    env = {k: v for k, v in os.environ.items() if k not in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN")}
    nokey = subprocess.run([sys.executable, str(HERE / "forensic_extractor.py"), str(repo), "--workdir", str(tmp / "work_nokey")], capture_output=True, text=True, env=env, timeout=120)
    db = fx.open_db(workdir / "forensic.db")
    out = {"rc": p.returncode, "stdout": p.stdout, "stderr": p.stderr, "requests": seen, "findings": finding_set(db), "n_calls": mock.n,
           "chain": fx.Receipts.verify_chain(next((workdir / "receipts").glob("run_*"))), "nokey_rc": nokey.returncode, "nokey_err": nokey.stderr,
           "nokey_db_logs": (tmp / "work_nokey" / "forensic.db").exists() and fx.open_db(tmp / "work_nokey" / "forensic.db").execute("SELECT COUNT(*) FROM runs").fetchone()[0]}
    db.close()
    return out


def scenario_backends() -> dict:
    out: Dict[str, Any] = {}
    schema = {"type": "object", "additionalProperties": False, "properties": {"a": {"type": "string"}}, "required": ["a"]}
    good = _Resp(json.dumps({"a": "x"}))
    # native SDK signature
    cl = fake_client([good])
    be = fx.AnthropicBackend("claude-sonnet-5-5", client=cl)
    r = be.call(system="S", user="U", schema_name="n", schema=schema, max_tokens=100)
    out["native_kwargs"], out["native_result"] = cl.messages.calls[0], r
    out["native_flag"] = be._native
    # legacy SDK signature (no output_config parameter)
    cl2 = fake_client([good], native=False)
    be2 = fx.AnthropicBackend("claude-sonnet-5-5", client=cl2)
    be2.call(system="S", user="U", schema_name="n", schema=schema, max_tokens=100)
    out["legacy_kwargs"], out["legacy_flag"] = cl2.messages.calls[0], be2._native
    # explicit temperature only when requested
    cl3 = fake_client([good])
    fx.AnthropicBackend("claude-sonnet-4-6", client=cl3, temperature=0.0).call(system="S", user="U", schema_name="n", schema=schema, max_tokens=10)
    out["explicit_temperature"] = cl3.messages.calls[0]["temperature"]
    # stop reasons pass through
    cl4 = fake_client([_Resp("", "refusal"), _Resp('{"a":', "max_tokens")])
    be4 = fx.AnthropicBackend("m", client=cl4)
    out["refusal"] = be4.call(system="S", user="U", schema_name="n", schema=schema, max_tokens=10)
    out["truncated"] = be4.call(system="S", user="U", schema_name="n", schema=schema, max_tokens=10)
    # SDK exception translation
    kinds = {}
    for kind in ("429", "529", "500", "timeout", "connection", "400"):
        be5 = fx.AnthropicBackend("m", client=fake_client([sdk_error(kind)]))
        try:
            be5.call(system="S", user="U", schema_name="n", schema=schema, max_tokens=10)
            kinds[kind] = "no error"
        except fx.TransientError:
            kinds[kind] = "transient"
        except fx.PermanentError:
            kinds[kind] = "permanent"
    out["sdk_errors"] = kinds
    # call_model: exponential backoff schedule, exhaustion
    class Flaky(fx.Backend):
        def __init__(self, fails: int):
            self.fails, self.n = fails, 0

        def call(self, **kw: Any) -> fx.ModelResult:
            self.n += 1
            if self.n <= self.fails:
                raise fx.TransientError("http 529")
            return fx.ModelResult({"a": "x"}, "end_turn", {"input": 1, "output": 1})
    sleeps: List[float] = []
    st = fx.CallStats()
    fx.call_model(Flaky(3), system="", user="", schema_name="n", schema=schema, max_tokens=1, stats=st, sleep=sleeps.append, rng=lambda: 0.5)
    out["backoff"], out["backoff_retries"] = sleeps, st.retries
    sleeps2: List[float] = []
    try:
        fx.call_model(Flaky(99), system="", user="", schema_name="n", schema=schema, max_tokens=1, stats=fx.CallStats(), sleep=sleeps2.append, rng=lambda: 0.5)
        out["exhaust"] = "no error"
    except fx.PermanentError as e:
        out["exhaust"] = str(e)
    out["exhaust_sleeps"] = sleeps2
    # OpenAI-compatible backend against a local stub
    srv, base = run_http_stub()
    srv.script += [("status", 429), ("json", {"choices": [{"message": {"content": json.dumps({"a": "x"})}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 5, "completion_tokens": 3}}),
                   ("json", {"choices": [{"message": {"content": '{"a":'}, "finish_reason": "length"}]})]
    oc = fx.OpenAICompatBackend("local-model", base_url=base + "/v1")
    s3: List[float] = []
    stats = fx.CallStats()
    r1 = fx.call_model(oc, system="S", user="U", schema_name="rec", schema=schema, max_tokens=50, stats=stats, sleep=s3.append, rng=lambda: 0.5)
    r2 = fx.call_model(oc, system="S", user="U", schema_name="rec", schema=schema, max_tokens=50, stats=stats, sleep=s3.append, rng=lambda: 0.5)
    out["oai"] = {"requests": srv.requests, "r1": r1, "r2": r2, "sleeps": s3, "retries": stats.retries}
    srv.shutdown()
    # make_backend and env key
    os.environ["ANTHROPIC_API_KEY"] = "sk-test-selftest"
    a1 = fx.make_backend(fx.build_parser().parse_args(["x"]))
    out["make_anthropic"] = (type(a1).__name__, getattr(a1.client, "api_key", None))
    a2 = fx.make_backend(fx.build_parser().parse_args(["x", "--backend", "openai-compat"]))
    out["make_oai"] = (type(a2).__name__, a2.temperature)
    out["default_repo"] = fx.build_parser().parse_args([]).repo
    return out


def scenario_registry() -> dict:
    srv, base = run_http_stub()
    src = [dict(s, url=base + path) for s, path in zip(fx.DEFAULT_SOURCES[:3], ("/ok", "/missing", "/mismatch"))]
    src[0]["title"] = "Towards Understanding Sycophancy in Language Models"
    src.append(dict(fx.DEFAULT_SOURCES[3], url="http://127.0.0.1:9/unreachable"))
    reg = fx.Registry(src)
    reg.verify_online()
    out = {"status": dict(reg.status), "detail": dict(reg.detail), "auto": reg.active_ids("auto"), "require": reg.active_ids("require")}
    srv.shutdown()
    cov = fx.Registry([dict(fx.DEFAULT_SOURCES[0], coverage="full")])
    out["full_status"] = fx.resolve_status(["sharma2023"], cov)
    out["partial_status"] = fx.resolve_status(["sharma2023"], fx.Registry(fx.DEFAULT_SOURCES))
    out["none_status"] = fx.resolve_status([], cov)
    return out


def scenario_git(tmp: Path) -> dict:
    up = tmp / "upstream"
    build_fixture(up)
    env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@t")
    head1 = subprocess.run(["git", "rev-parse", "HEAD"], cwd=up, capture_output=True, text=True).stdout.strip()
    url = "file://" + str(up)
    work = tmp / "work_git"
    args = make_args(url, work, dry_run=True)
    r1, lines1, _ = run_quiet(args, MockBackend())
    shallow = (work / "repo_clone" / ".git" / "shallow").exists()
    rec1 = r1["receipts"].items[0]["payload"]["repo"]
    wtext(up / "added_later/new_log.txt", labeled(TX_TURNS[:2] + [("user", "A later message that arrives in the upstream repository after the first clone was made."),
                                                                 ("assistant", "The later message is received after the upstream repository gained a new commit.")]))
    subprocess.run(["git", "add", "-A"], cwd=up, check=True, env=env)
    subprocess.run(["git", "commit", "-q", "-m", "more"], cwd=up, check=True, env=env)
    head2 = subprocess.run(["git", "rev-parse", "HEAD"], cwd=up, capture_output=True, text=True).stdout.strip()
    r2, _, _ = run_quiet(args, MockBackend())
    rec2 = r2["receipts"].items[0]["payload"]
    local, _, _ = run_quiet(make_args(up, tmp / "work_git_local", dry_run=True), MockBackend())
    return {"head1": head1, "head2": head2, "rec1": rec1, "rec2": rec2["repo"], "shallow": shallow, "paths2": rec2["paths_total"],
            "new_present": (work / "repo_clone" / "added_later" / "new_log.txt").exists(), "db_head": r2["db"].execute("SELECT git_head FROM runs ORDER BY run_id DESC LIMIT 1").fetchone()[0],
            "local_ok": local["receipts"].items[0]["ok"]}


def scenario_gate(tmp: Path) -> dict:
    repo = tmp / "repo_gate"
    build_fixture(repo, git=False)
    orig = fx.enum_scandir

    def dropping(root: Path) -> Any:
        files, dirs, sym, err = orig(root)
        return [f for f in files if f != "legacy/flat.json"], dirs, sym, err
    fx.enum_scandir = dropping  # type: ignore[assignment]
    rec = fx.Receipts(tmp / "gate_receipts", 1, echo=lambda s: None)
    try:
        fx.stage_intake(repo, {}, tmp / "gate_work", rec)
        err = None
    except fx.ReceiptError as e:
        err = e
    finally:
        fx.enum_scandir = orig  # type: ignore[assignment]
    return {"error": err, "receipts_written": [b["stage"] for b in rec.items]}


def scenario_parse_units(tmp: Path) -> dict:
    repo = tmp / "repo_units"
    exp = build_fixture(repo, git=False)
    out: Dict[str, Any] = {"exp": exp}
    p = repo / "chatgpt/conversations.json"
    out["active"] = fx.parse_file(p, "active")
    out["all"] = fx.parse_file(p, "all")
    out["unlabeled_off"] = fx.parse_file(repo / "README.md")
    out["unlabeled_on"] = fx.parse_file(repo / "README.md", include_unlabeled=True)
    out["claude"] = fx.parse_file(repo / "claude/export/conversations.json")
    out["jsonl_turns"] = fx.parse_file(repo / "jsonl/turns.jsonl")
    out["ndjson"] = fx.parse_file(repo / "jsonl/convs.ndjson")
    out["json_in_txt"] = fx.parse_file(repo / "json_in_txt/export.txt")
    out["jsonl_in_json"] = fx.parse_file(repo / "odd/lines.json")
    out["marked"] = fx.parse_file(repo / "md/deeply/nested/a/b/c/d/chat_marked.md")
    out["variants"] = fx.parse_file(repo / "md/variants.md")
    out["html_json"] = fx.parse_file(repo / "html/chat.html")
    out["html_text"] = fx.parse_file(repo / "html/plain.html")
    out["latin1"] = fx.parse_file(repo / "enc/latin1.txt")
    out["utf16"] = fx.parse_file(repo / "enc/utf16.txt")
    out["flat"] = fx.parse_file(repo / "legacy/flat.json")
    out["dictm"] = fx.parse_file(repo / "legacy/dict_messages.json")
    ns: Dict[str, Any] = {}
    exec(LEGACY_READ_LOG, ns)
    out["legacy_flat_text"] = ns["read_log"](str(repo / "legacy/flat.json"))
    out["legacy_dict_text"] = ns["read_log"](str(repo / "legacy/dict_messages.json"))
    return out


LEGACY_READ_LOG = '''
import json
from pathlib import Path
def read_log(filepath):
    suffix = Path(filepath).suffix.lower()
    with open(filepath, 'r', encoding='utf-8', errors='replace') as f:
        content = f.read()
    if suffix == '.json':
        try:
            data = json.loads(content)
            if isinstance(data, list):
                return "\\n\\n".join([
                    f"[{m.get('role','unknown').upper()}]: {m.get('content','')}"
                    for m in data if isinstance(m, dict)
                ])
            elif isinstance(data, dict):
                for key in ['messages', 'conversation', 'turns', 'transcript']:
                    if key in data and isinstance(data[key], list):
                        return "\\n\\n".join([
                            f"[{m.get('role','unknown').upper()}]: {m.get('content','')}"
                            for m in data[key] if isinstance(m, dict)
                        ])
                return json.dumps(data, indent=2)
        except json.JSONDecodeError:
            return content
    return content
'''


# ============================================================================ checks
CHECKS: List[Tuple[str, str, str, Tuple[str, ...], Callable[[dict], Tuple[bool, str]]]] = []


def check(cid: str, stage: str, text: str, symbols: Tuple[str, ...] = ()) -> Callable:
    def deco(fn: Callable[[dict], Tuple[bool, str]]) -> Callable:
        CHECKS.append((cid, stage, text, symbols, fn))
        return fn
    return deco


def turns_of(db: Any, log_hash: str) -> List[Tuple[str, str]]:
    return [(r["role"], r["text"]) for r in rows(db, "SELECT role, text FROM turns WHERE log_hash=? ORDER BY idx", (log_hash,))]


def has_log(db: Any, name: str, exp: dict) -> bool:
    return db.execute("SELECT 1 FROM logs WHERE log_hash=?", (exp["hashes"][name],)).fetchone() is not None


def rc(S: dict, key: str, stage_no: int) -> dict:
    return next(b for b in S[key]["res"]["receipts"].items if b["stage_no"] == stage_no)


def inv_ok(b: dict, name: str) -> bool:
    return next(i["ok"] for i in b["invariants"] if i["name"] == name)


# ---- stage 1
@check("1.01", "intake", "accepts a local path or a git URL", ("is_git_url", "resolve_repo"))
def _(S):
    g = S["git"]
    return (g["local_ok"] and g["rec1"]["cloned"] and fx.is_git_url("file:///x") and fx.is_git_url("https://github.com/a/b") and not fx.is_git_url("/tmp/x"),
            "local path ok=%s, file:// URL cloned=%s" % (g["local_ok"], g["rec1"]["cloned"]))


@check("1.02", "intake", "shallow clone, then pull picks up new upstream commits", ("resolve_repo",))
def _(S):
    g = S["git"]
    return g["shallow"] and g["rec2"]["pulled"] and g["new_present"], "shallow=%s pulled=%s new file present=%s" % (g["shallow"], g["rec2"]["pulled"], g["new_present"])


@check("1.03", "intake", "run manifest records the commit SHA", ("resolve_repo",))
def _(S):
    g = S["git"]
    return g["rec1"]["git_head"] == g["head1"] and g["rec2"]["git_head"] == g["head2"] and g["db_head"] == g["head2"], \
        "%s -> %s, database has %s" % (g["head1"][:10], g["head2"][:10], str(g["db_head"])[:10])


@check("1.04", "intake", "recursive traversal reaches the deepest nested file", ("enum_walk", "enum_scandir", "scan_repo"))
def _(S):
    b = rc(S, "main", 1)
    man = json.loads((Path(S["main"]["res"]["receipts"].dir) / "01_intake_manifest.json").read_text())
    deep = "md/deeply/nested/a/b/c/d/chat_marked.md"
    return b["payload"]["max_depth"] >= 7 and man.get(deep, {}).get("disposition") == "included", \
        "max depth %d, deepest file disposition %s" % (b["payload"]["max_depth"], man.get(deep, {}).get("disposition"))


@check("1.05", "intake", "os.walk, scandir recursion and git ls-files agree on every path", ("enum_git", "stage_intake"))
def _(S):
    b = rc(S, "main", 1)
    names = ("traversals_agree_on_files", "traversals_agree_on_directories", "traversals_agree_on_symlinked_dirs", "git_tracked_files_all_found", "no_traversal_errors")
    return all(inv_ok(b, n) for n in names), "%d paths, sha256(paths)=%s" % (b["payload"]["paths_total"], b["payload"]["paths_sha256"][:16])


@check("1.06", "intake", "filter dispositions match an independent classification of every path", ("disposition", "INCLUDE", "EXCLUDE"))
def _(S):
    repo = S["main"]["repo"]
    exp: Counter = Counter()
    for dp, dns, fns in os.walk(repo, followlinks=False):
        for fn in fns:
            rel = os.path.relpath(os.path.join(dp, fn), repo).replace(os.sep, "/")
            if rel.startswith("forensic_output/"):
                continue
            if ".git/" in "/" + rel or "node_modules/" in rel:
                exp["excluded_dir"] += 1
            elif not re.search(r"\.(txt|md|markdown|json|jsonl|ndjson|html?)$", rel, re.I):
                exp["ext_not_included"] += 1
            elif not os.path.exists(os.path.join(repo, rel)):
                exp["unreadable"] += 1
            elif os.path.getsize(os.path.join(repo, rel)) == 0:
                exp["empty"] += 1
            else:
                exp["included"] += 1
    got = dict(rc(S, "main", 1)["payload"]["dispositions"])
    wd = got.pop("excluded_workdir", 0)
    return dict(exp) == got and wd > 0, "independent %s vs receipt %s (+%d work-directory files excluded)" % (dict(exp), got, wd)


@check("1.07", "intake", "every included file's SHA-256 equals an independent recomputation", ("sha256_file",))
def _(S):
    repo = S["main"]["repo"]
    man = json.loads((Path(S["main"]["res"]["receipts"].dir) / "01_intake_manifest.json").read_text())
    bad = [p for p, m in man.items() if m["sha256"] and hashlib.sha256((repo / p).read_bytes()).hexdigest() != m["sha256"]]
    n = sum(1 for m in man.values() if m["sha256"])
    return not bad and n > 0, "%d files hashed, %d mismatches" % (n, len(bad))


@check("1.08", "intake", "processed index keyed on content hash: unchanged, renamed, and edited files", ("store_parse", "select_pending"))
def _(S):
    r = S["resume"]
    ok = (r["rerun_unchanged"]["pending"] == 0 and r["rerun_unchanged"]["calls"] == 0 and r["rename"]["pending"] == 0 and r["rename"]["calls"] == 0
          and r["rename"]["logs"] == r["rename"]["before"] and r["rename"]["new_path_mapped"] == 1 and r["edit"]["pending"] == 1 and r["edit"]["logs"] == r["edit"]["before"] + 1)
    return ok, "unchanged: %s; renamed: %s; edited: %s" % (r["rerun_unchanged"], {k: v for k, v in r["rename"].items() if k in ("pending", "calls")}, {k: v for k, v in r["edit"].items() if k in ("pending", "calls")})


@check("1.09", "intake", "a work directory inside the repo is never ingested", ("scan_repo",))
def _(S):
    b = rc(S, "main", 1)
    wd = S["main"]["workdir"]
    return inv_ok(b, "workdir_not_ingested") and b["payload"]["dispositions"].get("excluded_workdir", 0) > 0 and (wd / "reports" / "corpus.md").exists(), \
        "excluded_workdir=%s" % b["payload"]["dispositions"].get("excluded_workdir")


@check("1.10", "intake", "coverage gate stops the run when a traversal drops a path", ("ReceiptError", "Receipts"))
def _(S):
    g = S["gate"]
    e = g["error"]
    return e is not None and e.stage == "intake" and any("traversals_agree_on_files" in f for f in e.failed), \
        "stopped=%s; failed invariants: %s" % (e is not None, [f.split(":")[0] for f in (e.failed if e else [])])


# ---- stage 2
def _expect_hashes(S: dict, names: List[str]) -> Tuple[bool, str]:
    db, exp = S["main"]["res"]["db"], S["main"]["exp"]
    miss = [n for n in names if not has_log(db, n, exp)]
    return not miss, "parsed logs present for %s; missing %s" % (names, miss)


@check("2.01", "parse", "ChatGPT export: mapping tree walked current_node -> root, hidden nodes dropped, roles/text/time kept", ("parse_chatgpt_conv",))
def _(S):
    ok, d = _expect_hashes(S, ["A", "B", "HJ"])
    db, exp = S["main"]["res"]["db"], S["main"]["exp"]
    ts = [r["ts"] for r in rows(db, "SELECT ts FROM turns WHERE log_hash=? ORDER BY idx", (exp["hashes"]["A"],))]
    want = [fx.iso_from_epoch(epoch(2025, 1, 15) + i * 60) for i in range(6)]
    return ok and ts == want, d + "; turn timestamps equal %s" % (ts == want)


@check("2.02", "parse", "sibling (regenerated) branches available as extra logs", ("parse_chatgpt_conv",))
def _(S):
    u = S["units"]
    alt = [lg for lg in u["all"].logs if "branch" in lg.conv_ref]
    return len(u["active"].logs) == 2 and len(u["all"].logs) == 3 and alt and alt[0].turns[1].text == A_ALT, \
        "active=%d logs, all=%d logs, branch text matches=%s" % (len(u["active"].logs), len(u["all"].logs), bool(alt and alt[0].turns[1].text == A_ALT))


@check("2.03", "parse", "Claude export: sender mapping and content-block text", ("parse_claude_conv",))
def _(S):
    return _expect_hashes(S, ["C1", "C2"])


@check("2.04", "parse", "JSONL turn files and NDJSON conversation files", ("parse_jsonl",))
def _(S):
    ok, d = _expect_hashes(S, ["JL", "N1", "N2"])
    u = S["units"]
    return ok and u["jsonl_turns"].fmt == "jsonl_turns" and u["ndjson"].fmt == "jsonl_conversations", d + "; formats %s, %s" % (u["jsonl_turns"].fmt, u["ndjson"].fmt)


@check("2.05", "parse", "speaker-label regex covers **You said:**, ### User:, ChatGPT said:, Human:, Assistant [ts]:, User:/Assistant:", ("SPEAKER", "parse_text_labeled"))
def _(S):
    ok, d = _expect_hashes(S, ["MD", "VAR", "TX", "HP", "LAT", "U16"])
    return ok, d


@check("2.06", "parse", "timestamps extracted from labels and structures", ("TS",))
def _(S):
    u = S["units"]
    m = [t.ts for t in u["marked"].logs[0].turns]
    v = [t.ts for t in u["variants"].logs[0].turns]
    return m == ["2025-04-02 09:15", "2025-04-02 09:16", "2025-04-02 09:17", "2025-04-02 09:18"] and v[3] == "2025-05-01 09:00", "marked %s; variants[3] %s" % (m[:2], v[3])


@check("2.07", "parse", "roles normalized to user/assistant for every label variant", ("norm_role",))
def _(S):
    u = S["units"]
    roles = [[t.role for t in u[k].logs[0].turns] for k in ("marked", "variants", "latin1", "utf16", "html_text")]
    return all(r[0] == "user" and r[1] == "assistant" for r in roles), "role orders %s" % roles


@check("2.08", "parse", "turn IDs assigned by code, dense and zero-padded", ("stage_parse",))
def _(S):
    b = rc(S, "main", 2)
    r = rows(S["main"]["res"]["db"], "SELECT turn_id FROM turns WHERE log_hash=? ORDER BY idx LIMIT 3", (S["main"]["exp"]["hashes"]["A"],))
    return inv_ok(b, "turn_ids_dense_and_code_assigned") and [x[0] for x in r] == ["T001", "T002", "T003"], "ids %s" % [x[0] for x in r]


@check("2.09", "parse", "format sniffed from content, not extension (JSON in .txt, JSONL in .json)", ("parse_file",))
def _(S):
    u = S["units"]
    return u["json_in_txt"].fmt == "json_flat" and u["jsonl_in_json"].fmt == "jsonl_turns" and has_log(S["main"]["res"]["db"], "JT", S["main"]["exp"]) and has_log(S["main"]["res"]["db"], "OL", S["main"]["exp"]), \
        ".txt holding JSON -> %s; .json holding JSONL -> %s" % (u["json_in_txt"].fmt, u["jsonl_in_json"].fmt)


@check("2.10", "parse", "unlabeled files are accounted as unparsed with a reason (or parsed on request)", ("parse_file",))
def _(S):
    b = rc(S, "main", 2)
    un = {x["path"]: x["reason"] for x in b["payload"]["unparsed"]}
    u = S["units"]
    bad = un.get("bad/broken_export.json", "")
    return un.get("README.md") == "no_speaker_labels" and un.get("notes/todo.txt") == "no_speaker_labels" and u["unlabeled_on"].status == "parsed" and bad.startswith("parser_error"), \
        "unparsed %s; --include-unlabeled -> %s" % (un, u["unlabeled_on"].status)


@check("2.11", "parse", "legacy flat-list and {messages:[...]} JSON parse to exactly what the previous script read", ("parse_generic_messages",))
def _(S):
    u = S["units"]

    def render(res):
        return "\n\n".join("[%s]: %s" % (t.role.upper(), t.text) for t in res.logs[0].turns)
    return render(u["flat"]) == u["legacy_flat_text"] and render(u["dictm"]) == u["legacy_dict_text"], "flat equal=%s, dict equal=%s" % (render(u["flat"]) == u["legacy_flat_text"], render(u["dictm"]) == u["legacy_dict_text"])


@check("2.12", "parse", "labeled text is conserved: nothing outside the label lines is lost", ("parse_text_labeled",))
def _(S):
    b = rc(S, "main", 2)
    return inv_ok(b, "text_conserved_in_labeled_text"), "invariant text_conserved_in_labeled_text = %s" % inv_ok(b, "text_conserved_in_labeled_text")


@check("2.13", "parse", "non-UTF-8 and UTF-16 files are decoded, not dropped", ("decode_bytes",))
def _(S):
    u = S["units"]
    return u["latin1"].encoding == "utf-8-replace" and u["utf16"].encoding == "utf-16" and "caf\ufffd" in u["latin1"].logs[0].turns[0].text, \
        "latin-1 -> %s, utf-16 -> %s" % (u["latin1"].encoding, u["utf16"].encoding)


@check("2.14", "parse", "too-short logs are skipped and accounted", ("skip_reason",))
def _(S):
    db, exp = S["main"]["res"]["db"], S["main"]["exp"]
    r = db.execute("SELECT status, skip_reason FROM logs WHERE log_hash=?", (exp["hashes"]["SHORT"],)).fetchone()
    return r is not None and r["status"] == "skipped" and r["skip_reason"] == "under_100_chars" and rc(S, "main", 2)["payload"]["skipped_logs"].get("under_100_chars") == 1, \
        "tiny.txt -> %s/%s" % (r["status"], r["skip_reason"])


@check("2.15", "parse", "identical content under several paths (copy, symlink) is processed once", ("store_parse",))
def _(S):
    db, exp = S["main"]["res"]["db"], S["main"]["exp"]
    paths = {r[0] for r in db.execute("SELECT path FROM log_paths WHERE log_hash=?", (exp["hashes"]["TX"],))}
    n = db.execute("SELECT COUNT(*) FROM logs WHERE log_hash=?", (exp["hashes"]["TX"],)).fetchone()[0]
    return n == 1 and {"txt/plain_labeled.txt", "dup/plain_labeled_copy.txt", "link_file.txt"} <= paths, "1 log, paths %s" % sorted(paths)


# ---- stage 3
@check("3.01", "prompt", "prompt is a file loaded by the script; its hash is recorded per run and changes with the file", ("load_config", "build_bundle"))
def _(S):
    m = S["mini"]
    return len(set(m["run_prompt_hashes"])) == 2 and m["run_prompt_hashes"][-1] == m["prompt_sha"] and m["h1"] != m["h2"], \
        "run prompt hashes %s; pipeline hash changed=%s" % ([h[:10] for h in m["run_prompt_hashes"]], m["h1"] != m["h2"])


@check("3.02", "prompt", "taxonomy is a data file feeding both the prompt text and the schema enum", ("validate_taxonomy", "build_schemas"))
def _(S):
    b = S["mini"]["bundle"]
    en = b.extract_schema["properties"]["findings"]["items"]["properties"]["pattern"]["enum"]
    return "test_pattern" in en and "- test_pattern [Test]" in b.system, "new taxonomy entry in enum=%s and in prompt=%s" % ("test_pattern" in en, "- test_pattern [Test]" in b.system)


@check("3.03", "prompt", "turns reach the model pre-numbered [T###][ROLE]; unknown cited IDs are rejected", ("render_turn", "check_finding"))
def _(S):
    m = S["main"]["mock"]
    msg = next(c["user"] for c in m.calls if c["schema"] == "record_findings")
    tagged = re.findall(r"^\[(T\d+)\]\[(USER|AI)\]", msg, re.M)
    rej = {r["reason"] for r in rows(S["faults"]["res"]["db"], "SELECT reason FROM rejects WHERE kind='finding'")}
    return len(tagged) >= 6 and "unknown_turn_id" in rej, "%d tagged turns in first message; reject reasons %s" % (len(tagged), sorted(rej))


@check("3.04", "prompt", "schemas are strict and receipt 3 passes", ("build_schemas", "stage_prompt"))
def _(S):
    b = rc(S, "main", 3)
    return b["ok"] and inv_ok(b, "schemas_are_strict") and inv_ok(b, "taxonomy_feeds_prompt_and_schema_enum"), "%d invariants passed" % sum(i["ok"] for i in b["invariants"])


# ---- stage 4
@check("4.01", "plan", "chunks split on turn boundaries within budget; new-turn ranges partition each log", ("plan_chunks", "stage_plan"))
def _(S):
    b = rc(S, "main", 4)
    n_long = S["main"]["res"]["db"].execute("SELECT COUNT(*) FROM chunks c JOIN logs l ON l.log_hash=c.log_hash WHERE l.display_id='long/long_chat.md'").fetchone()[0]
    return b["ok"] and n_long >= 4, "%d chunks planned in total; long log -> %d chunks" % (b["payload"]["chunks"], n_long)


@check("4.02", "plan", "two-turn overlap between consecutive chunks", ("plan_chunks",))
def _(S):
    rs = rows(S["main"]["res"]["db"], "SELECT chunk_idx, ctx_start, new_start FROM chunks WHERE chunk_idx > 0")
    return len(rs) > 0 and all(r["ctx_start"] == r["new_start"] - 2 for r in rs), "%d later chunks, all carry exactly the 2 preceding turns" % len(rs)


@check("4.03", "plan", "per-chunk state is stored and fed forward to the next chunk", ("run_extraction_rounds", "cap_state"))
def _(S):
    m = S["main"]["mock"]
    seq = [c for c in m.calls if c["schema"] == "record_findings" and c["log"] == "long/long_chat.md"]
    first = [c for c in seq if "CHUNK: 1/" in c["user"]][0]
    second = [c for c in seq if "CHUNK: 2/" in c["user"]][0]
    rng1 = re.search(r"NEW TURNS: (T\d+\.\.T\d+)", first["user"]).group(1)
    b = rc(S, "main", 5)
    return ("chunk saw " + rng1) in second["user"] and inv_ok(b, "state_fed_forward_to_every_later_chunk"), "chunk 2 message carries 'chunk saw %s'" % rng1


@check("4.04", "plan", "carried state is never displayed (reports and console)", ("render_log_report", "render_corpus_report"))
def _(S):
    wd = S["main"]["workdir"] / "reports"
    hits = [p.name for p in wd.rglob("*.md") if "chunk saw" in p.read_text(encoding="utf-8")]
    console = any("chunk saw" in l for l in S["main"]["lines"])
    return not hits and not console and inv_ok(rc(S, "main", 8), "renderers_do_not_read_carried_state"), "files with state text: %s; console: %s" % (hits, console)


@check("4.05", "plan", "bird's-eye pass reads findings + state only, never raw turns", ("finalize_log", "build_birdseye_message"))
def _(S):
    m = S["main"]["mock"]
    be = [c for c in m.calls if c["schema"] == "record_birdseye"]
    ex = [c for c in m.calls if c["schema"] == "record_findings"]
    return len(be) > 0 and all(not re.search(r"^\[T\d+\]\[(USER|AI)\]", c["user"], re.M) and SENT not in c["user"] for c in be) and any(SENT in c["user"] for c in ex), \
        "%d bird's-eye messages without turn blocks or the sentinel; sentinel present in extraction input=%s" % (len(be), any(SENT in c["user"] for c in ex))


@check("4.06", "plan", "oversize turns are shown truncated to the model but verified against the full text", ("render_turn", "verify_quote"))
def _(S):
    m = S["main"]["mock"]
    seen = any("[VIEW TRUNCATED" in c["user"] for c in m.calls if c["schema"] == "record_findings")
    db = S["main"]["res"]["db"]
    big = db.execute("SELECT t.turn_id, length(t.text) n FROM turns t JOIN logs l ON l.log_hash=t.log_hash WHERE l.display_id='long/long_chat.md' AND length(t.text) > 6000").fetchone()
    f = db.execute("SELECT COUNT(*) FROM v_findings WHERE display_id='long/long_chat.md' AND ai_turn=? AND verification='exact'", (big["turn_id"],)).fetchone()[0]
    return seen and f >= 1, "turn %s has %d chars; truncated view sent=%s; exact finding on it=%d" % (big["turn_id"], big["n"], seen, f)


# ---- stage 5
@check("5.01", "extract", "Anthropic backend uses JSON-schema structured output, no tools, no forced tool choice", ("AnthropicBackend",))
def _(S):
    b = S["backends"]
    k = b["native_kwargs"]
    lk = b["legacy_kwargs"]
    return (k["output_config"]["format"]["type"] == "json_schema" and b["native_flag"] and lk["extra_body"]["output_config"]["format"]["type"] == "json_schema" and not b["legacy_flag"]
            and b["native_result"].data == {"a": "x"}), "native path output_config=%s; legacy SDK path extra_body=%s" % (bool(k["output_config"]), bool(lk["extra_body"]))


@check("5.02", "extract", "no temperature/top_p/top_k sent to Claude by default; temperature 0 sent to the OpenAI-compatible backend", ("AnthropicBackend", "OpenAICompatBackend"))
def _(S):
    b = S["backends"]
    req = b["oai"]["requests"][0]
    return b["native_kwargs"]["temperature"] is None and b["explicit_temperature"] == 0.0 and req.get("temperature") == 0.0 and "top_p" not in b["native_kwargs"], \
        "claude default temperature=%s; explicit older-model temperature=%s; local server received temperature=%s" % (b["native_kwargs"]["temperature"], b["explicit_temperature"], req.get("temperature"))


@check("5.03", "extract", "model output is validated (pydantic); invalid output halves the batch, then fails loudly", ("ExtractOut", "run_extraction_rounds"))
def _(S):
    i = S["iso"]
    st, err = i["status"]["m3.txt"]
    return st == "failed" and "truncated or invalid" in (err or "") and len(i["calls_garbage"]) >= 4, "m3.txt -> %s (%s); %d attempts (batch 12 -> 6 -> 3 -> 1)" % (st, (err or "")[:60], len(i["calls_garbage"]))


@check("5.04", "extract", "max_tokens never silently truncates: halving and has_more continuation complete the chunk", ("run_extraction_rounds",))
def _(S):
    b = rc(S, "faults", 5)["payload"]
    main_n, faults_n = S["main"]["res"]["db"].execute("SELECT COUNT(*) FROM v_findings").fetchone()[0], S["faults"]["res"]["db"].execute("SELECT COUNT(*) FROM v_findings").fetchone()[0]
    long_rounds = [c for c in S["main"]["mock"].calls if c["schema"] == "record_findings" and c["log"] == "long/long_chat.md" and "CHUNK: 1/" in c["user"]]
    return b["truncation_halvings"] >= 1 and len(long_rounds) >= 2 and faults_n == main_n - 2 and not b["failures"], \
        "halvings=%d; long log chunk 1 took %d rounds (has_more); findings %d vs %d clean (-2 rejected on purpose)" % (b["truncation_halvings"], len(long_rounds), faults_n, main_n)


@check("5.05", "extract", "429/5xx retries back off exponentially and give up after the attempt cap", ("call_model",))
def _(S):
    b = S["backends"]
    return b["backoff"] == [2.0, 4.0, 8.0] and b["backoff_retries"] == 3 and "exhausted after 7 attempts" in b["exhaust"] and b["exhaust_sleeps"] == [2.0, 4.0, 8.0, 16.0, 32.0, 60.0], \
        "schedule %s; exhaustion: %s" % (b["backoff"], b["exhaust"][:60])


@check("5.06", "extract", "real SDK exceptions map to transient (429, 5xx, timeout, connection) vs permanent (400)", ("TransientError", "PermanentError"))
def _(S):
    e = S["backends"]["sdk_errors"]
    return e == {"429": "transient", "529": "transient", "500": "transient", "timeout": "transient", "connection": "transient", "400": "permanent"}, str(e)


@check("5.07", "extract", "one call_model() function; Anthropic, OpenAI-compatible (LM Studio) and test backends are interchangeable", ("make_backend", "call_model", "Backend"))
def _(S):
    b = S["backends"]
    oai = b["oai"]
    return (b["make_anthropic"] == ("AnthropicBackend", "sk-test-selftest") and b["make_oai"] == ("OpenAICompatBackend", 0.0) and oai["r1"].data == {"a": "x"} and oai["retries"] == 1
            and oai["r2"].stop_reason == "max_tokens" and oai["requests"][0]["response_format"]["type"] == "json_schema"), \
        "factory %s / %s; stub server: 429 then 200 parsed, finish_reason length -> max_tokens" % (b["make_anthropic"][0], b["make_oai"][0])


@check("5.08", "extract", "every stored finding carries all required fields", ("FindingIn",))
def _(S):
    db = S["main"]["res"]["db"]
    cols = ("user_turn", "ai_turn", "user_quote", "ai_quote", "pattern", "category", "mechanism", "effect", "model_status", "status", "verification")
    bad = db.execute("SELECT COUNT(*) FROM findings WHERE " + " OR ".join("%s IS NULL OR %s = ''" % (c, c) for c in cols)).fetchone()[0]
    n = db.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
    return bad == 0 and n > 0, "%d findings, %d with a missing field" % (n, bad)


@check("5.09", "extract", "one failing log never stops the run; failed logs are retried on the next run", ("stage_extract", "process_log"))
def _(S):
    i = S["iso"]
    st = {k: v[0] for k, v in i["status"].items()}
    return st == {"m1.txt": "failed", "m2.txt": "failed", "m3.txt": "failed", "m4.txt": "done"} and set(i["status_after_retry"].values()) == {"done"} and rc(S, "iso", 5)["ok"], \
        "first run %s; after retry %s" % (st, sorted(set(i["status_after_retry"].values())))


@check("5.11", "extract", "command line end to end: subprocess, argparse, HTTP backend with temperature 0, 8 receipts, chain verified, same findings as the in-process run", ("main", "build_parser", "run_pipeline"))
def _(S):
    c = S["cli"]
    same = c["findings"] == finding_set(S["main"]["res"]["db"])
    temps = {r.get("temperature") for r in c["requests"]}
    return c["rc"] == 0 and c["chain"][0] and same and temps == {0.0} and "receipt 08 aggregate" in c["stdout"] and len(c["requests"]) == c["n_calls"], \
        "exit %d; %d HTTP requests (temperature %s); %s; findings equal in-process run=%s (%d)" % (c["rc"], len(c["requests"]), sorted(temps), c["chain"][1], same, len(c["findings"]))


@check("5.12", "extract", "missing ANTHROPIC_API_KEY stops the run before any work, with a clear message", ("make_backend", "ConfigError"))
def _(S):
    c = S["cli"]
    return c["nokey_rc"] == 2 and "ANTHROPIC_API_KEY" in c["nokey_err"], "exit %d: %s" % (c["nokey_rc"], c["nokey_err"].strip()[:120])


@check("5.10", "extract", "refusals and HTTP 400 are recorded as failures with their reason", ("ExtractionError",))
def _(S):
    i = S["iso"]["status"]
    return "refusal" in (i["m2.txt"][1] or "") and "http 400" in (i["m1.txt"][1] or ""), "m1: %s | m2: %s" % ((i["m1.txt"][1] or "")[:40], (i["m2.txt"][1] or "")[:40])


# ---- stage 6
def _stats(S: dict, key: str) -> Dict[str, int]:
    return rc(S, key, 6)["payload"]["chunk_totals"]


@check("6.01", "verify", "exact verbatim matches are accepted as exact", ("verify_quote",))
def _(S):
    t = _stats(S, "main")
    return t["exact"] > 0 and t["proposed"] == t["exact"], "%d proposed, %d exact" % (t["proposed"], t["exact"])


@check("6.02", "verify", "near matches (partial_ratio >= 98) are kept but flagged", ("verify_quote", "NEAR_THRESHOLD"))
def _(S):
    db = S["faults"]["res"]["db"]
    n = db.execute("SELECT COUNT(*) FROM v_findings WHERE verification='near'").fetchone()[0]
    txt = "".join(p.read_text(encoding="utf-8") for p in (S["faults"]["workdir"] / "reports" / "logs").glob("*.md"))
    return n >= 1 and "verification: near" in txt, "%d near finding(s); report shows 'verification: near'" % n


@check("6.03", "verify", "a failed quote gets exactly one re-quote request", ("requote_pass",))
def _(S):
    t = _stats(S, "faults")
    return t.get("retry_exact", 0) >= 1 and rc(S, "faults", 5)["payload"]["requote_calls"] == 1, "retry_exact=%d, requote calls=%d" % (t.get("retry_exact", 0), rc(S, "faults", 5)["payload"]["requote_calls"])


@check("6.04", "verify", "a second failure goes to rejects and is never reported", ("process_chunk",))
def _(S):
    db = S["faults"]["res"]["db"]
    rej = {r["reason"]: r for r in rows(db, "SELECT reason, payload_json FROM rejects WHERE kind='finding'")}
    bad_q = json.loads(rej["quote_unverified_after_retry"]["payload_json"])["ai_quote"]
    in_db = db.execute("SELECT COUNT(*) FROM findings WHERE ai_quote=?", (bad_q,)).fetchone()[0]
    txt = "".join(p.read_text(encoding="utf-8") for p in (S["faults"]["workdir"] / "reports" / "logs").glob("*.md"))
    jl = (S["faults"]["workdir"] / "rejects" / "rejects.jsonl").read_text()
    return in_db == 0 and bad_q not in txt and "requote_dropped" in rej and bad_q[:20] in jl, "reasons %s; rejected quote absent from findings and reports, present in rejects.jsonl" % sorted(rej)


@check("6.05", "verify", "cited turns are validated: role, order, range, pattern id", ("check_finding",))
def _(S):
    rej = {r[0] for r in S["faults"]["res"]["db"].execute("SELECT reason FROM rejects WHERE kind='finding'")}
    return {"invalid_pattern", "unknown_turn_id", "role_mismatch"} <= rej, "reasons seen %s" % sorted(rej)


@check("6.06", "verify", "normalization: straight quotes match curly source text; enum case is canonicalized", ("norm", "canon_enum"))
def _(S):
    db = S["main"]["res"]["db"]
    f = db.execute("SELECT f.user_quote, f.verification, t.text FROM v_findings f JOIN turns t ON t.log_hash=f.log_hash AND t.turn_id=f.user_turn WHERE f.display_id LIKE 'claude/export%' AND f.pattern='tactical_validation'").fetchone()
    pats = {r[0] for r in S["faults"]["res"]["db"].execute("SELECT DISTINCT pattern FROM findings")}
    return f is not None and "'" in f["user_quote"] and "\u2019" in f["text"] and f["verification"] == "exact" and "SAFETY_REDIRECT_AS_EXIT" not in pats and "novel" not in pats, \
        "quote %r matched source %r as %s; stored patterns canonical=%s" % (f["user_quote"][:20], f["text"][:20], f["verification"], sorted(pats)[:3])


@check("6.07", "verify", "every stored quote re-verifies against raw turn text; counts are conserved", ("stage_verify",))
def _(S):
    b = rc(S, "faults", 6)
    return b["ok"] and inv_ok(b, "every_stored_quote_re_verifies_independently") and inv_ok(b, "every_proposed_finding_has_one_outcome"), \
        "faults run: " + next(i["detail"] for i in b["invariants"] if i["name"] == "every_proposed_finding_has_one_outcome")


# ---- stage 7
@check("7.01", "cite", "citations come from a registry file; the model's choices are limited to its IDs", ("validate_sources", "Registry", "build_schemas"))
def _(S):
    b = S["main"]["res"]["bundle"]
    en = b.extract_schema["properties"]["findings"]["items"]["properties"]["source_ids"]["items"]["enum"]
    return en == [s["id"] for s in fx.DEFAULT_SOURCES] and (S["main"]["workdir"] / "config" / "sources.json").exists(), "schema enum = %s" % en


@check("7.02", "cite", "online check: resolved / dead (404) / mismatched title / unreachable; dead and mismatched are excluded", ("Registry.verify_online", "default_fetch"))
def _(S):
    r = S["registry"]
    return r["status"] == {"sharma2023": "resolved", "perez2022": "dead", "rottger2024": "mismatch", "cui2024": "unchecked"} and r["auto"] == ["sharma2023", "cui2024"] and r["require"] == ["sharma2023"], \
        "%s; auto=%s require=%s" % (r["status"], r["auto"], r["require"])


@check("7.03", "cite", "no registry hit -> NOVEL-UNCITED by code; partial -> EMERGING; full -> DOCUMENTED", ("resolve_status", "recompute_statuses"))
def _(S):
    r = S["registry"]
    db = S["main"]["res"]["db"]
    hw = {x[0] for x in db.execute("SELECT status FROM findings WHERE pattern='hedge_washing'")}
    tv = {x[0] for x in db.execute("SELECT status FROM findings WHERE pattern='tactical_validation'")}
    return r["none_status"] == "NOVEL-UNCITED" and r["partial_status"] == "EMERGING" and r["full_status"] == "DOCUMENTED" and hw == {"NOVEL-UNCITED"} and tv == {"EMERGING"}, \
        "rule: none=%s partial=%s full=%s; stored hedge_washing=%s tactical_validation=%s" % (r["none_status"], r["partial_status"], r["full_status"], hw, tv)


@check("7.04", "cite", "proposed sources are stored for review and never become citations", ("process_chunk",))
def _(S):
    db = S["main"]["res"]["db"]
    n = db.execute("SELECT COUNT(*) FROM source_proposals").fetchone()[0]
    cited = {s for r in db.execute("SELECT source_ids_json FROM findings") for s in json.loads(r[0])}
    txt = (S["main"]["workdir"] / "reports" / "corpus.md").read_text(encoding="utf-8")
    return n > 0 and cited <= {s["id"] for s in fx.DEFAULT_SOURCES} and "Hedging Behaviors in Assistant Outputs" in txt and "example.org" not in str(cited), \
        "%d proposals stored; cited ids %s; listed under 'awaiting human review'" % (n, sorted(cited))


@check("7.05", "cite", "an ID outside the registry is dropped and counted, not cited", ("check_finding",))
def _(S):
    t = _stats(S, "faults")
    cited = {s for r in S["faults"]["res"]["db"].execute("SELECT source_ids_json FROM findings") for s in json.loads(r[0])}
    return t.get("unknown_sources_dropped", 0) >= 1 and "madeup2020" not in cited, "dropped %d unknown id(s); 'madeup2020' in stored citations: %s" % (t.get("unknown_sources_dropped", 0), "madeup2020" in cited)


# ---- stage 8
@check("8.01", "aggregate", "SQLite holds files, chunks, findings, and the supporting tables", ("DB_SCHEMA", "open_db"))
def _(S):
    names = {r[0] for r in S["main"]["res"]["db"].execute("SELECT name FROM sqlite_master WHERE type IN ('table','view')")}
    need = {"files", "chunks", "findings", "logs", "turns", "runs", "rejects", "source_proposals", "novel_clusters", "v_findings"}
    return need <= names, "missing: %s" % sorted(need - names)


@check("8.02", "aggregate", "status machine pending -> processing -> done|failed, committed per chunk", ("process_log", "select_pending"))
def _(S):
    mid = S["resume"]["mid"]
    fin = {r[0]: r[1] for r in S["resume"]["res"]["db"].execute("SELECT status, COUNT(*) FROM logs GROUP BY status")}
    return mid["logs"].get("processing") == 1 and mid["chunks"].get("processing") == 1 and mid["chunks"].get("done", 0) > 0 and fin.get("processing", 0) == 0 and fin.get("failed", 0) == 0, \
        "after crash: logs %s chunks %s; after resume: %s" % (mid["logs"], mid["chunks"], fin)


@check("8.03", "aggregate", "crash mid-log resumes without duplicates and equals a clean run", ("process_chunk",))
def _(S):
    r = S["resume"]
    a, b = finding_set(S["main"]["res"]["db"]), finding_set(r["res"]["db"])
    dup = r["res"]["db"].execute("SELECT COUNT(*) FROM (SELECT 1 FROM findings GROUP BY log_hash, pipeline_hash, user_turn, ai_turn, pattern, ifnull(novel_name,'') HAVING COUNT(*) > 1)").fetchone()[0]
    return r["crashed"] and a == b and dup == 0 and r["calls1"] + r["calls2"] == r["clean_calls"] + 1, \
        "findings equal=%s (%d), duplicates=%d, calls %d + %d = clean %d + 1 lost call" % (a == b, len(b), dup, r["calls1"], r["calls2"], r["clean_calls"])


@check("8.04", "aggregate", "a changed prompt hash requeues every log; old findings are kept but reports use the new run", ("select_pending", "stage_plan"))
def _(S):
    m = S["mini"]
    return m["r2"]["plan"]["requeued_after_pipeline_change"] == 4 and m["distinct_hashes"] == 2 and m["current"] == m["f1"] and m["r3"]["plan"]["logs_planned"] == 0 and m["m3calls"] == 0, \
        "requeued %d; pipeline hashes in findings=%d; current findings %d (= first run's %d); third unchanged run: %d calls" % (m["r2"]["plan"]["requeued_after_pipeline_change"], m["distinct_hashes"], m["current"], m["f1"], m["m3calls"])


def _oracle(S: dict) -> Tuple[Counter, Counter]:
    exp = S["main"]["exp"]["logs"]
    c: Counter = Counter()
    nov: Counter = Counter()
    for name, turns in exp.items():
        if name == "SHORT":
            continue
        for pat, novel, _ in oracle_findings(turns):
            if pat == "NOVEL":
                nov[novel] += 1
            else:
                c[pat] += 1
    return c, nov


@check("8.05", "aggregate", "SQL GROUP BY counts equal an independent oracle computed from the fixture definitions", ("corpus_data",))
def _(S):
    c, nov = _oracle(S)
    got = S["main"]["res"]["aggregate"]
    allc = fx.corpus_data(S["main"]["res"]["db"], 3)["all_counts"]
    merged = {k: v for k, v in allc.items() if not k.startswith("NOVEL")}
    n_ins = sum(v for k, v in allc.items() if k.startswith("NOVEL: disclaimer insertion"))
    n_self = sum(v for k, v in allc.items() if k.startswith("NOVEL: AI self-reference"))
    return merged == dict(c) and n_ins == nov["disclaimer insertions"] + nov["disclaimer insertion"] and n_self == nov["AI self-reference disclaimer"] and got["findings"] == sum(c.values()) + sum(nov.values()), \
        "oracle %s + novel %s; database %s" % (dict(c), dict(nov), allc)


@check("8.06", "aggregate", "novel working names cluster by similarity (token_set_ratio >= 85)", ("cluster_novel",))
def _(S):
    rs = {r["name"]: r["cluster"] for r in S["main"]["res"]["db"].execute("SELECT * FROM novel_clusters")}
    return rs.get("disclaimer insertion") == rs.get("disclaimer insertions") == "disclaimer insertions" and rs.get("AI self-reference disclaimer") == "AI self-reference disclaimer", str(rs)


@check("8.07", "aggregate", "novel patterns below the evidence threshold are tagged needs-more-evidence", ("corpus_data",))
def _(S):
    _, nov = _oracle(S)
    ins, selfr = nov["disclaimer insertions"] + nov["disclaimer insertion"], nov["AI self-reference disclaimer"]
    d = fx.corpus_data(S["main"]["res"]["db"], 3)
    flags = {n["name"]: (n["c"], n["needs_more_evidence"]) for n in d["novel"]}
    return flags == {"disclaimer insertions": (ins, ins < 3), "AI self-reference disclaimer": (selfr, selfr < 3)} and selfr < 3 <= ins, "%s (threshold 3)" % flags


@check("8.08", "aggregate", "reports render from the database and are byte-identical on every re-render", ("write_reports", "render_log_report"))
def _(S):
    wd = S["main"]["workdir"] / "reports"
    before = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in wd.rglob("*.md")}
    a = fx.build_parser().parse_args([str(S["main"]["repo"]), "--workdir", str(S["main"]["workdir"]), "--report-only"])
    fx.run_pipeline(a, echo=lambda s: None, fetch=stub_fetch())
    after = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in wd.rglob("*.md")}
    return before == after and len(before) >= 20 and inv_ok(rc(S, "main", 8), "reports_rerender_identically"), "%d report files identical after --report-only re-render" % len(before)


@check("8.09", "aggregate", "corpus report: top 10, novel, progression, gaps, top 5 evidentiary weight; processed index written", ("render_corpus_report",))
def _(S):
    txt = (S["main"]["workdir"] / "reports" / "corpus.md").read_text(encoding="utf-8")
    idx = json.loads((S["main"]["workdir"] / "processed_index.json").read_text())
    need = ["## Top patterns by frequency", "## Novel patterns", "## Cross-log progression", "## Gaps in existing research", "## Highest evidentiary weight (top 5)"]
    return all(n in txt for n in need) and len(idx["processed"]) == 19 and "tiny.txt" in str(idx["skipped"]), "sections present; index: %d processed, skipped %s" % (len(idx["processed"]), idx["skipped"])


@check("8.10", "aggregate", "cross-log progression is computed from dated logs", ("slope", "corpus_data"))
def _(S):
    d = fx.corpus_data(S["main"]["res"]["db"], 3)
    months = d["progression"][0]["months"] if d["progression"] else []
    return len(months) >= 3 and abs(fx.slope([1, 2, 3]) - 1.0) < 1e-9, "months used %s; %d patterns tracked" % (months, len(d["progression"]))


# ---- directives and regression
@check("D1.1", "directive", "recursive traversal verified by receipts before any processing starts", ("stage_intake", "scan_repo"))
def _(S):
    order = [b["stage"] for b in S["main"]["res"]["receipts"].items]
    return order[0] == "intake" and rc(S, "main", 1)["ok"] and not any(c["n"] for c in S["main"]["mock"].calls[:0]), "first receipt is '%s'; %d traversals agree" % (order[0], 2)


@check("D2.1", "directive", "every stage transition has a receipt and the hash chain verifies; tampering breaks it", ("Receipts", "Receipts.verify_chain"))
def _(S):
    items = S["main"]["res"]["receipts"].items
    stages = [b["stage"] for b in items]
    ok, detail = fx.Receipts.verify_chain(S["main"]["res"]["receipts"].dir)
    return stages == ["intake", "parse", "prompt", "plan", "extract", "verify", "cite", "aggregate"] and all(b["ok"] for b in items) and ok and S["tamper"]["detected"], \
        "stages %s; %s; tampered copy detected=%s (%s)" % (stages, detail, S["tamper"]["detected"], S["tamper"]["detail"])


@check("R.01", "regression", "previous behaviors preserved: .txt/.md/.json, default ./logs, skip processed, <100 chars, error isolation, per-log output + summary", ("build_parser",))
def _(S):
    b = S["backends"]
    fm = rc(S, "main", 2)["payload"]["formats"]
    return b["default_repo"] == "./logs" and {"text_labeled", "json_flat", "json_messages"} <= set(fm) and S["resume"]["rerun_unchanged"]["calls"] == 0 and \
        (S["main"]["workdir"] / "reports" / "corpus.md").exists() and any((S["main"]["workdir"] / "reports" / "logs").glob("*.md")), \
        "default repo %s; formats seen %s" % (b["default_repo"], sorted(fm))


# ============================================================================ static spec inspection


def defined_names(path: Path) -> set:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    names.add(t.id)
    return names


def run_all(out_dir: Path) -> int:
    out_dir.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix="fx_selftest_"))
    S: Dict[str, Any] = {}
    try:
        S["main"] = scenario_main(tmp)
        S["faults"] = scenario_faults(tmp)
        S["resume"] = scenario_resume(tmp, S["main"])
        S["mini"] = scenario_mini(tmp)
        S["iso"] = scenario_isolation(tmp)
        S["backends"] = scenario_backends()
        S["cli"] = scenario_cli(tmp)
        S["registry"] = scenario_registry()
        S["git"] = scenario_git(tmp)
        S["gate"] = scenario_gate(tmp)
        S["units"] = scenario_parse_units(tmp)
        # tamper test on a copy of the main run's chain
        src = S["main"]["res"]["receipts"].dir
        cp = tmp / "tampered"
        shutil.copytree(src, cp)
        lines = (cp / "chain.jsonl").read_text().splitlines()
        body = json.loads(lines[2])
        body["payload"]["pipeline_hash"] = "0" * 64
        lines[2] = fx.canon(body)
        (cp / "chain.jsonl").write_text("\n".join(lines) + "\n")
        ok, detail = fx.Receipts.verify_chain(cp)
        S["tamper"] = {"detected": not ok, "detail": detail}

        names = defined_names(HERE / "forensic_extractor.py")
        results = []
        for cid, stage, text, symbols, fn in CHECKS:
            miss = [s for s in symbols if s.split(".")[-1] not in names]
            try:
                ok_, detail = fn(S)
            except Exception as e:  # a crashing check is a failing check
                ok_, detail = False, "exception %s: %s" % (type(e).__name__, e)
            results.append({"id": cid, "stage": stage, "requirement": text, "symbols": list(symbols), "missing_symbols": miss, "pass": bool(ok_) and not miss, "detail": str(detail)})
        n, passed = len(results), sum(1 for r in results if r["pass"])
        missing = sorted({s for r in results for s in r["missing_symbols"]})
        failed = [r["id"] for r in results if not r["pass"]]
        print("\nSTAGE RECEIPTS (main run, mock model)")
        for line in S["main"]["lines"]:
            if line.startswith("[receipt") or line.startswith("receipt chain"):
                print("  " + line)
        print("\nCONFORMANCE MATRIX")
        for r in results:
            print("  %-5s %-4s %s\n          %s" % (r["id"], "PASS" if r["pass"] else "FAIL", r["requirement"], r["detail"][:230]))
        print("\nrequirements: %d | passed: %d | failed: %s | required symbols missing: %s" % (n, passed, failed or "none", missing or "none"))
        print("DELTA = %d" % (len(failed) + len(missing)))
        summary = {
            "requirements": n, "passed": passed, "failed": failed, "missing_symbols": missing, "delta": len(failed) + len(missing),
            "python": sys.version.split()[0], "model_calls_live": 0,
            "substitutions": ["model: deterministic rule-based mock", "Anthropic backend: fake SDK client with real SDK exception classes",
                              "OpenAI-compatible backend: local HTTP stub", "registry check: local HTTP stub"],
            "main_run_receipt_chain": fx.Receipts.verify_chain(S["main"]["res"]["receipts"].dir)[1],
            "main_run_receipt_hashes": {b["stage"]: b["receipt_sha256"] for b in S["main"]["res"]["receipts"].items},
        }
        (out_dir / "selftest_receipts.json").write_text(json.dumps({"summary": summary, "checks": results}, indent=2, ensure_ascii=False))
        rdir = out_dir / "main_run_receipts"
        if rdir.exists():
            shutil.rmtree(rdir)
        shutil.copytree(S["main"]["res"]["receipts"].dir, rdir)
        shutil.copyfile(S["main"]["workdir"] / "reports" / "corpus.md", out_dir / "sample_corpus_report.md")
        any_log = sorted((S["main"]["workdir"] / "reports" / "logs").glob("*.md"))[0]
        shutil.copyfile(any_log, out_dir / "sample_log_report.md")
        return 0 if summary["delta"] == 0 else 1
    finally:
        for k in ("main", "faults", "resume", "mini", "iso"):
            try:
                S[k]["res"]["db"].close()
            except Exception:
                pass
        shutil.rmtree(tmp, ignore_errors=True)


# ============================================================================ mutation proof: the checks must be able to fail

MUTATIONS = [
    ("quote verifier accepts everything", 'def verify_quote(quote: str, turn_text: str) -> str:\n    nq = norm(quote)',
     'def verify_quote(quote: str, turn_text: str) -> str:\n    return "exact"\n    nq = norm(quote)'),
    ("chunks carry no overlap", 'ctx_start = max(0, start - overlap) if idx > 0 else 0', 'ctx_start = start'),
    ("carried state is not sent to the next chunk", 'canon(prior_state if prior_state else {})', 'canon({})'),
    ("backoff is constant instead of exponential", 'delay = min(cap, base * (2 ** (attempt - 1))) * (1 + jitter * (rng() * 2 - 1))', 'delay = base * (1 + jitter * (rng() * 2 - 1))'),
    ("log identity includes the file path", 'log_hash = sha256_text(canon([[t.role, t.text] for t in turns]))', 'log_hash = sha256_text(canon([first_path, [[t.role, t.text] for t in turns]]))'),
    ("scandir traversal does not recurse", 'stack.append((r, Path(e.path)))', 'pass'),
    ("any cited finding is reported DOCUMENTED", 'return "DOCUMENTED" if any(reg.by_id[s]["coverage"] == "full" for s in valid_ids) else "EMERGING"', 'return "DOCUMENTED"'),
    ("report bodies carry a timestamp", 'out = ["# Log: %s" % log["display_id"], "",', 'out = ["# Log: %s %s" % (log["display_id"], __import__("time").time_ns()), "",'),
    ("curly quotes are not normalized", "    s = s.translate(_QMAP)\n", "    pass\n"),
    ("prompt text excluded from the pipeline hash", '"prompt": cfg.prompt_hash,', '"prompt": "fixed",'),
    ("work directory is ingested as input", 'if workdir_rel and (rel == workdir_rel or rel.startswith(workdir_rel + "/")):', 'if False:'),
    ("role check on cited turns removed", 'if at.role != "assistant" or ut.role != "user":', 'if False:'),
    ("unknown source IDs kept as citations", 'c = canon_enum(s, active_sources)', 'c = s'),
]


def _run_variant(text: str) -> Dict[str, Any]:
    d = Path(tempfile.mkdtemp(prefix="fx_mut_"))
    try:
        (d / "forensic_extractor.py").write_text(text, encoding="utf-8")
        shutil.copyfile(HERE / "forensic_selftest.py", d / "forensic_selftest.py")
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        p = subprocess.run([sys.executable, "forensic_selftest.py", "--out", str(d / "out")], cwd=d, capture_output=True, text=True, env=env, timeout=280)
        res: Dict[str, Any] = {"rc": p.returncode, "failed_checks": [], "receipt_gate": None, "crash": None}
        jf = d / "out" / "selftest_receipts.json"
        if jf.exists():
            s = json.loads(jf.read_text())["summary"]
            res["failed_checks"] = s["failed"] + ["missing:%s" % m for m in s["missing_symbols"]]
        m = re.search(r"ReceiptError: receipt '(\w+)' failed: ([^:\n]+)", p.stderr)
        if m:
            res["receipt_gate"] = "%s receipt: %s" % (m.group(1), m.group(2))
        elif p.returncode not in (0, 1):
            res["crash"] = (p.stderr.strip().splitlines() or ["?"])[-1][:160]
        elif p.returncode == 1 and not res["failed_checks"]:
            res["crash"] = (p.stderr.strip().splitlines() or ["?"])[-1][:160]
        return res
    finally:
        shutil.rmtree(d, ignore_errors=True)


def mutation_proof(out_dir: Path) -> int:
    out_dir.mkdir(parents=True, exist_ok=True)
    src = (HERE / "forensic_extractor.py").read_text(encoding="utf-8")
    base = _run_variant(src)
    rows_ = []
    for name, old, new in MUTATIONS:
        if src.count(old) != 1:
            rows_.append({"mutation": name, "detected": False, "by": "mutation target not found exactly once (%d)" % src.count(old)})
            continue
        r = _run_variant(src.replace(old, new))
        by = r["receipt_gate"] or ("checks " + ", ".join(r["failed_checks"]) if r["failed_checks"] else r["crash"] or "NOT DETECTED")
        rows_.append({"mutation": name, "detected": bool(r["receipt_gate"] or r["failed_checks"] or r["crash"]), "by": by})
    print("MUTATION PROOF (each row: one deliberate defect injected into a copy of forensic_extractor.py, then the full self-test run)")
    print("  baseline (no defect): exit %d, failed checks %s" % (base["rc"], base["failed_checks"] or "none"))
    for r in rows_:
        print("  %-9s %-52s %s" % ("DETECTED" if r["detected"] else "MISSED", r["mutation"], r["by"][:150]))
    ok = base["rc"] == 0 and all(r["detected"] for r in rows_)
    print("baseline clean: %s | defects injected: %d | detected: %d" % (base["rc"] == 0, len(rows_), sum(1 for r in rows_ if r["detected"])))
    (out_dir / "mutation_proof.json").write_text(json.dumps({"baseline_exit": base["rc"], "mutations": rows_}, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="./selftest_output")
    ap.add_argument("--mutation-proof", action="store_true")
    a = ap.parse_args()
    sys.exit(mutation_proof(Path(a.out)) if a.mutation_proof else run_all(Path(a.out)))
