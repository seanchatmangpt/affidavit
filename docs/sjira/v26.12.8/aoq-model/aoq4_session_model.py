#!/usr/bin/env python3
"""aoq4_session_model.py - executable model of RFC-AOQ-26.12.8 sections 5.5 and 7.1 to 7.4.

The rules of the RFC are coded once here and driven through scripted networks (loss,
duplication, replay, forgery, restart, simultaneous start, exhaustion, data around a rekey,
a rekey started by either endpoint, a rekey that overtakes an Ack exchange). Every scenario
asserts on final state: both endpoints established at the same epoch with equal keys, the
exact refusal code at each refusal, no displacement of a pending exchange by anything but a
new-numbered M1 that passes its checks, and no (key, IV) pair ever used with two different
AADs (a recording MAC registers every authenticated frame).

Non-vacuity: each planted rule mutation (MUTATIONS) must make at least one scenario fail; a
mutation that flips nothing is a vacuous court and fails the run. Exit 0 = all green.

This is a model of the text, not an implementation. Keys are transcript digests; a tag is a
function of the key, the frame IV and the frame's authenticated octets, a signature a
function of the signing key and the transcript, so a frame forged without a key fails as it
would on the wire. Not modelled: status frames (8.3), the idle timeout (D-14), carriage (9).
It is deterministic and needs no network.

  python3 aoq4_session_model.py     the court (exit 0 when every scenario passes and every
                                    mutation flips at least one scenario)
"""
import hashlib
import sys
from collections import namedtuple
from dataclasses import dataclass, field

E581, E582, E583, E584, E586, E587, E589 = "E581", "E582", "E583", "E584", "E586", "E587", "E589"
M1, M2, M3, ACK, DATA, REFUSAL = "M1", "M2", "M3", "ACK", "DATA", "REFUSAL"
HS = {M1, M2, M3, ACK}
INITIAL = {M1, M2, M3}          # the zero-tag messages of the initial handshake (5.5 step 5)
LIMIT = 1 << 32                 # 7.4 check 1
MAX_PAYLOAD = 1 << 20           # 5.5 step 3
I2R, R2I = "i2r", "r2i"         # key-schedule directions (6.3)
PEER = "peer->me"
ZERO = "0" * 16                 # the zero tag
Frame = namedtuple("Frame", "kind epoch seq sender xid payload profile rekey tag sig wellformed "
                             "digest_ok anchored share_ok")
Frame.__new__.__defaults__ = ("0xC2A0", False, None, None, True, True, True, True)

# each mutation switches off or changes one rule of the text; the name says which
MUTATIONS = {
    "none": {},
    "no-duplicate-detection": {"duplicates": False},                    # 5.5 step 7
    "duplicate-does-not-redraw": {"no_redraw": True},                   # 5.5 step 7: re-draws the answer
    "duplicate-answer-only-while-unanswered": {"ack_only_while_unanswered": True},   # superseded 7.3 wording
    "ack-retransmit-until-any-frame": {"ack_until_any_frame": True},    # 7.3: "the peer's Ack", not any frame
    "ack-not-admitted-in-rekeying": {"no_row16": True},                 # 7.2 row 16
    "later-ack-erases-only-previous-epoch": {"erase_only_previous": True},   # 7.3 Retention
    "later-ack-answers-only-its-own-epoch": {"later_ack_answers_only_own": True},   # 7.3 Retransmission
    "initiator-ack-repeated-bit-for-bit": {"ack_once_bit_for_bit": True},  # 7.1: data may have taken the numbers
    "new-ack-for-every-copy": {"ack_always_new": True},                # 7.1: the same frame when nothing was numbered since
    "ack-takes-a-reserved-number": {"ack_takes_reserved": True},      # 7.4: two numbers stay for the next exchange
    "tag-skip-ends-at-finish": {"skip_ends": True},                     # 5.5 step 5 by frame form, not state
    "tag-skip-ignores-rekey-flag": {"skip_ignores_rekey": True},        # 5.5 step 5: no REKEY_BOUNDARY
    "wrong-direction-key": {"wrong_direction": True},                   # 5.5 step 5: key of that direction
    "no-tag-check": {"no_tag": True},                                  # 5.5 step 5
    "no-anchor-check": {"no_anchor": True},                            # 5.5 step 6
    "no-epoch-screen": {"no_epoch_screen": True},                      # 5.5 step 4
    "epoch-checked-after-event": {"epoch_after_event": True},          # 7.4 check 2 before check 3
    "retained-epoch-handshake-admitted": {"retained_hs": True},        # 7.4 check 2
    "no-replay-check": {"no_replay": True},                            # 7.4 check 4
    "commit-before-signature": {"commit_before_sig": True},            # 5.5 step 8, 7.1
    "no-signature-check": {"no_sig": True},                            # 7.1 Processing
    "signature-failure-fatal": {"sig_fatal": True},                    # 7.1/7.3: 0xE583 changes nothing
    "m1-at-initiator-recorded": {"m1_recorded": True},                 # 7.1: ignored, number not recorded
    "stale-initiator-role": {"stale_initiator_role": True},            # 7.3: a responder from the start
    "no-role-settle": {"no_settle": True},                             # 7.3 simultaneous starts
    "settle-after-m1-answered": {"settle_after_m2": True},            # 7.1: only while its own M1 is unanswered
    "settle-before-checks": {"settle_before_checks": True},            # 7.1: a refused M1 decides nothing
    "own-m1-reflection-settles": {"own_reflection_settles": True},     # 7.1: own identity settles nothing
    "initial-m1-subject-to-check-4": {"initial_m1_check4": True},      # 7.4: an initial M1's number is a claim
    "frame-type-judged-by-payload": {"classify_by_form": True},        # 5.5 step 5: HANDSHAKE marks the frame
    "initial-m1-answered-in-established": {"initial_m1_in_established": True},   # 7.1: answered only at Closed or Handshaking
    "own-identity-m1-unpinned": {"own_identity_unpinned": True},       # 7.1: own identity is 0xE582, before the pin lookup
    "displace-before-checks": {"displace_first": True},                # 7.1: act only after pin and share checks
    "restart-m1-refused": {"restart_refused": True},                   # 7.1: a new number is a restart
    "no-profile-check": {"no_profile": True},                          # 7.1, 6.4
    "retransmit-with-new-number": {"new_numbers": True},               # 7.1: bit for bit
    "retransmit-m3-with-new-number": {"new_numbers_m3": True},         # 7.1: bit for bit
    "data-in-rekeying-refused": {"data_in_rekeying_refused": True},     # 7.2 row 17: Data of the session epoch in Rekeying
    "sender-ignores-the-pause": {"send_anyway": True},                  # 7.3: Data during a rekey
    "retained-send-key-for-data": {"retained_for_data": True},         # 7.3 Retention
    "no-reservation": {"no_reservation": True},                        # 7.4: two numbers reserved
    "rekeyinit-in-rekeying-admitted": {"rekeyinit_in_rekeying": True},  # 7.3 Starting
    "handshake-frame-at-limit-exhausts": {"hs_limit_exhausts": True},  # 7.4 check 1
    "no-close-on-exhaustion": {"no_close": True},                      # 7.3 exhaustion
    "closed-session-other-code": {"closed_other_code": True},          # 5.5 step 4 at a Closed endpoint
    "close-keeps-keys": {"close_keeps_keys": True},                    # 7.2: Close erases the session
}
CURRENT = {"rules": MUTATIONS["none"]}     # the rule set every new endpoint gets


def h(*parts):
    return hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()[:16]


def aad(f):
    """hot header and anchor header of a frame, as one value (5.2)."""
    return h("aad", f.kind, f.epoch, f.seq, f.xid, f.payload, f.profile, f.rekey, f.wellformed,
             h("slab", f.payload), f.sig)


def gm(key, iv, a):
    return h("gmac", key, iv, a)


def sign(sk, xid):
    return h("sig", sk, xid)


def th(nonce, responder, m1_seq):
    """transcript hash of the exchange: SHA-512(HelloI ‖ HelloR)."""
    return h("TH", nonce, h(responder, nonce, m1_seq))


@dataclass
class Exchange:
    role: str                 # of the endpoint holding it: "initiator" or "responder"
    nonce: str                # N_I
    xid: str = ""             # transcript hash once the exchange has one
    m1: object = None
    m2: object = None
    m3: object = None
    target: int = 0           # the epoch this exchange makes
    decided: bool = False     # an initiator that settled roles and kept the role


@dataclass
class Endpoint:
    name: str
    pins: dict                 # peer identity -> {"profile", "vk"}: the pin set (6.4)
    mac: list                  # shared recorder of (key, iv) -> aad
    rules: dict
    profile: str = "0xC2A0"
    sk: str = ""
    state: str = "Closed"
    epoch: int = 0
    keys: dict = field(default_factory=dict)        # (epoch, direction) -> key id
    ivs: dict = field(default_factory=dict)         # (epoch, direction) -> base iv id
    my_role: dict = field(default_factory=dict)     # epoch -> this endpoint's role in the exchange that made it
    retained: set = field(default_factory=set)      # epochs whose material is retained (7.3)
    last: dict = field(default_factory=dict)        # (epoch, direction) -> last accepted number
    hs: dict = field(default_factory=dict)          # (epoch, direction) -> last accepted handshake frame
    ans: dict = field(default_factory=dict)         # (epoch, direction) -> answer sent for it, while held
    ack_of: dict = field(default_factory=dict)      # epoch -> this endpoint's Ack of that epoch
    m3_of: dict = field(default_factory=dict)       # epoch -> this endpoint's M3 of the exchange that made it
    pend: object = None
    exhausted: bool = False
    outbox: list = field(default_factory=list)      # emitted and unanswered: retransmitted on the timer
    once: list = field(default_factory=list)        # sent once: answers re-drawn, refusal frames
    sent: set = field(default_factory=set)          # id(frame) of frames already on the wire
    seq: dict = field(default_factory=dict)         # (epoch, direction) -> next number to assign
    acked: set = field(default_factory=set)         # epochs whose peer Ack was admitted
    refusals_emitted: int = 0
    displaced: int = 0                              # pending exchanges superseded
    settled: int = 0                                # role settle decisions taken
    released: list = field(default_factory=list)    # payloads released to the upper layer
    log: list = field(default_factory=list)

    def __post_init__(self):
        self.sk = self.sk or ("signing-key-" + self.name)      # the pin holds its verifying twin

    # ------------------------------------------------------------------ keys and emission
    def dir_send(self, epoch):
        return I2R if self.my_role[epoch] == "initiator" else R2I

    def dir_recv(self, epoch):
        return R2I if self.my_role[epoch] == "initiator" else I2R

    def derive(self, epoch, xid, role):
        """6.3: both endpoints derive the same four items from the transcript; the exchange's
        roles fix the directions of that epoch."""
        self.my_role[epoch] = role
        for d, lab in ((I2R, "k_i2r"), (R2I, "k_r2i")):
            self.keys[(epoch, d)] = h(lab, xid)
            self.ivs[(epoch, d)] = h("iv", lab, xid)

    @staticmethod
    def initial_handshake_frame(f):
        return f.epoch == 0 and f.kind in INITIAL and not f.rekey

    def sender_limit(self, ep, d):
        self.log.append(("sender-limit", ep, d, E584))
        self.close()                                   # 7.3: the sender closes the session itself

    def emit(self, kind, xid=None, payload=b"", rekey=False, epoch=None, unanswered=True, wellformed=True):
        """Number and emit a frame under the sender rules of 7.3 and 7.4; None when the sender must not."""
        R = self.rules
        ep = self.epoch if epoch is None else epoch
        d = self.dir_send(ep)
        n = self.seq.get((ep, d), 0)
        if kind == DATA:
            if ep != self.epoch and not R.get("retained_for_data"):        # the retained send key serves only M3
                self.log.append(("sender-refuse", "retained-epoch", ep)); return None
            if not R.get("send_anyway"):
                if self.my_role.get(ep) == "initiator" and ep not in self.acked:   # the initiator waits for the Ack
                    self.log.append(("sender-refuse", "initiator-waits", ep)); return None
            if LIMIT - n <= 2 and not R.get("no_reservation"):              # two numbers reserved for an exchange
                self.log.append(("sender-refuse", "reserved-number", ep)); return None   # not sent; the session stays open
        if kind == ACK and LIMIT - n <= 2 and not R.get("ack_takes_reserved"):
            self.log.append(("sender-refuse", "reserved-number", ep)); return None   # draws nothing
        if n >= LIMIT:                                                      # never numbers a frame 2^32 or above
            self.sender_limit(ep, d); return None
        self.seq[(ep, d)] = n + 1
        if kind == DATA:
            unanswered = False                                 # a data frame is never re-emitted (7.1)
        plain = self.initial_handshake_frame_named(kind, ep, rekey)
        sig = sign(self.sk, xid) if kind in (M2, M3) else None
        f = Frame(kind, ep, n, self.name, xid, payload, self.profile, rekey, None, sig, wellformed)
        f = f._replace(tag=ZERO if plain else gm(self.keys[(ep, d)], (self.ivs[(ep, d)], ep, n), aad(f)))
        if not plain:
            self.mac.append((self.keys[(ep, d)], (self.ivs[(ep, d)], ep, n), aad(f)))
        self.log.append(("emit", kind, ep, n))
        if unanswered:
            self.outbox.append(f)
        return f

    @staticmethod
    def initial_handshake_frame_named(kind, ep, rekey):
        return ep == 0 and kind in INITIAL and not rekey

    def seal(self, f):
        """The tag and signature this endpoint would put on a frame it sends (scripts use it
        for a frame that left an honest endpoint earlier and arrives late)."""
        sig = sign(self.sk, f.xid) if f.kind in (M2, M3) else None
        g = f._replace(sender=self.name, sig=sig)
        if self.initial_handshake_frame(g):
            return g._replace(tag=ZERO)
        d = self.dir_send(g.epoch)
        key = self.keys.get((g.epoch, d))
        if key is None:
            return g._replace(tag=None)
        return g._replace(tag=gm(key, (self.ivs[(g.epoch, d)], g.epoch, g.seq), aad(g)))

    def send_once(self, f):
        self.once.append(f)
        self.log.append(("re-emit", f.kind, f.epoch, f.seq))

    def answered(self, a):
        """a is answered: it is no longer retransmitted and no longer held as an answer (7.1)."""
        if a is None:
            return
        if a in self.outbox:
            self.outbox.remove(a)
        for k, v in self.ans.items():
            if v is a:
                self.ans[k] = None

    def abandon(self, ex):
        """Its M1, M2 and M3 stop; an Ack is stopped only by the peer's Ack (7.3)."""
        for m in (ex.m1, ex.m2, ex.m3):
            self.answered(m)

    def tx(self, tick):
        """Retransmission on the timer: everything emitted and unanswered, bit for bit; then
        what is sent once. A frame never sent goes out at once."""
        R = self.rules
        out = []
        for f in self.outbox:
            first = id(f) not in self.sent
            if not (first or tick):
                continue
            self.sent.add(id(f))
            g = f
            renumber = R.get("new_numbers") or (R.get("new_numbers_m3") and f.kind == M3)
            if renumber and not first and f.epoch in self.keys_epoch():
                d = self.dir_send(f.epoch)
                g = f._replace(seq=self.fresh_number(f.epoch))
                g = g._replace(tag=gm(self.keys[(f.epoch, d)], (self.ivs[(f.epoch, d)], f.epoch, g.seq), aad(g)))
                self.mac.append((self.keys[(f.epoch, d)], (self.ivs[(f.epoch, d)], f.epoch, g.seq), aad(g)))
            out.append(g)
        out.extend(self.once)
        self.once.clear()
        return out

    def keys_epoch(self):
        return {e for e, _ in self.keys}

    def fresh_number(self, epoch):
        d = self.dir_send(epoch)
        n = self.seq.get((epoch, d), 0)
        self.seq[(epoch, d)] = n + 1
        return n

    def erase_epoch(self, n):
        """7.3: erases the retained material and the records of epoch n."""
        self.retained.discard(n)
        for d in (I2R, R2I):
            self.keys.pop((n, d), None)
            self.ivs.pop((n, d), None)
        self.my_role.pop(n, None)
        for dct in (self.last, self.hs, self.ans, self.ack_of, self.m3_of):
            dct.pop((n, PEER), None)
            dct.pop(n, None)

    def close(self):
        """7.2: Close is local and erases every key, base IV and record of the session."""
        self.state = "Closed"
        self.outbox.clear()
        self.once.clear()
        self.pend = None
        self.epoch = 0
        if not self.rules.get("close_keeps_keys"):
            for d in (self.keys, self.ivs, self.my_role, self.last, self.hs, self.ans, self.ack_of, self.m3_of, self.seq):
                d.clear()
            self.retained.clear()
            self.acked.clear()
        self.log.append(("close",))

    def reset_session(self):
        """7.2: a new session starts in epoch 0 with nothing left of the earlier one."""
        self.exhausted = False
        self.refusals_emitted = 0

    def commit(self, f):
        """5.5 step 8: record the number, keep the last accepted handshake frame, release the payload."""
        self.last[(f.epoch, PEER)] = f.seq
        if f.kind == DATA:
            self.released.append((f.epoch, f.seq, f.payload))
        else:
            self.hs[(f.epoch, PEER)] = f
            self.ans[(f.epoch, PEER)] = None

    def refuse(self, f, code):
        self.log.append(("refuse", f.kind, f.epoch, f.seq, code))
        return code

    # ------------------------------------------------------------------ 5.5 receive order
    def receive(self, f):
        """5.5 receive order; returns the refusal code or None."""
        R = self.rules
        if f.kind == REFUSAL:                                    # step 2: advisory, stops here
            self.log.append(("refusal-frame", f.epoch)); return None
        if f.payload and not f.anchored:                         # step 2
            return self.refuse(f, E581)
        if len(f.payload) > MAX_PAYLOAD:                         # step 3
            return self.refuse(f, E586)
        if self.state == "Closed":                               # step 4: no session, no epoch
            if not self.initial(f):
                return self.refuse(f, E583 if R.get("closed_other_code") else E582)
        elif f.epoch != self.epoch and f.epoch not in self.retained and not R.get("no_epoch_screen"):
            return self.refuse(f, E584)
        if not self.initial(f):                                  # step 5
            if not R.get("no_tag"):
                if f.epoch not in self.my_role:                # an erased or unknown epoch: no key is held
                    return self.refuse(f, E583)
                d = self.dir_send(f.epoch) if R.get("wrong_direction") else self.dir_recv(f.epoch)
                key = self.keys.get((f.epoch, d))
                if key is None or f.tag != gm(key, (self.ivs[(f.epoch, d)], f.epoch, f.seq), aad(f)):
                    return self.refuse(f, E583)
        if not R.get("no_anchor") and f.anchored and not f.digest_ok:   # step 6
            return self.refuse(f, E583)
        if R.get("classify_by_form") and f.kind == DATA and f.epoch == 0 and not f.rekey and f.payload[:1] in (b"\x01", b"\x02", b"\x03"):
            return self.refuse(f, E581)                        # the reading step 5 forbids
        if f.kind in HS and not f.wellformed:                    # step 7: geometry before any number
            return self.refuse(f, E581)
        if f.kind in HS and R.get("duplicates", True):           # then duplicates, before the checks of 7.4
            prev = self.hs.get((f.epoch, PEER))
            if prev is not None and prev.seq == f.seq:
                same = (prev.kind, prev.xid, prev.payload, prev.epoch, prev.sig) == (f.kind, f.xid, f.payload, f.epoch, f.sig)
                claim = f.kind == M1 and not f.rekey and not R.get("initial_m1_check4")
                if not same and not claim:
                    return self.refuse(f, E584)                 # another frame under an accepted number: a replay
                if same:
                    self.redraw(f.epoch, peer_ack=(f.kind == ACK)); return None
        if f.seq >= LIMIT:                                       # 7.4 check 1
            if f.kind == DATA or R.get("hs_limit_exhausts"):
                return self.exhaustion(f)
            return self.refuse(f, E584)
        if f.kind in HS and f.epoch != self.epoch and not R.get("retained_hs") and not R.get("epoch_after_event"):
            return self.refuse(f, E584)                          # 7.4 check 2
        if not self.lawful(f):                                   # 7.4 check 3
            return self.refuse(f, E582)
        if f.kind in HS and f.epoch != self.epoch and not R.get("retained_hs"):
            return self.refuse(f, E584)
        claim = f.kind == M1 and not f.rekey and not R.get("initial_m1_check4")      # an initial M1's number is a claim
        if not claim and not R.get("no_replay") and f.seq <= self.last.get((f.epoch, PEER), -1):   # 7.4 check 4
            return self.refuse(f, E584)
        if f.kind == DATA:                                       # step 8
            if R.get("ack_until_any_frame") and f.epoch == self.epoch:
                self.answered(self.ack_of.get(f.epoch))          # the reading 7.3 forbids: data stops the Ack
            self.commit(f); return None
        return self.process(f)

    def initial(self, f):
        """5.5 step 5: an epoch-0 frame with no REKEY_BOUNDARY carrying M1, M2 or M3."""
        plain = f.epoch == 0 and f.kind in INITIAL and (not f.rekey or self.rules.get("skip_ignores_rekey"))
        if self.rules.get("skip_ends") and self.state == "Established":
            plain = False
        return plain

    def lawful(self, f):
        """7.2: the event table. A frame that is off the table is refused 0xE582."""
        R, st = self.rules, self.state
        if f.kind == DATA:
            if st == "Established":
                return True
            if st == "Rekeying" and not R.get("data_in_rekeying_refused"):
                return f.epoch == self.epoch or f.epoch in self.retained     # row 17
            return False
        if f.kind == M1:
            answered = (st in ("Closed", "Handshaking") and not f.rekey) or (st in ("Established", "Rekeying") and f.rekey)
            return answered or (st == "Established" and not f.rekey and bool(R.get("initial_m1_in_established")))
        if f.kind in (M2, M3):
            return (st == "Handshaking" and not f.rekey) or (st == "Rekeying" and f.rekey)
        if f.kind == ACK:
            return f.epoch == self.epoch and (st == "Established" or (st == "Rekeying" and not R.get("no_row16")))
        return False

    def redraw(self, epoch, peer_ack=False):
        """A duplicate re-draws, bit for bit, the answer the receiver still holds (5.5 step 7);
        the answer to the responder's Ack is a new initiator's Ack each time (7.1)."""
        R = self.rules
        if peer_ack and self.my_role.get(epoch) == "initiator" and epoch == self.epoch:
            if R.get("ack_only_while_unanswered") and epoch in self.acked:
                return                                         # the superseded reading: answered once is enough
            if not R.get("no_redraw"):
                self.answer_peer_ack(epoch)
            return
        a = self.ans.get((epoch, PEER))
        if a is None or R.get("no_redraw"):
            return
        if R.get("ack_only_while_unanswered") and a.kind == ACK and epoch in self.acked:
            return
        self.send_once(a)

    def exhaustion(self, f):
        """7.3: an over-limit data frame is not released; one refusal frame; Close."""
        self.exhausted = True
        if self.state == "Established":
            self.state = "Rekeying"                  # row 9
        if self.refusals_emitted == 0:
            self.refusals_emitted += 1
            self.send_once(Frame(REFUSAL, self.epoch, 0, self.name, None, b"", "0xC2A0", False, ZERO, None))
            self.log.append(("emit", REFUSAL, self.epoch, 0))
        if not self.rules.get("no_close"):
            self.close()
        return self.refuse(f, E584)

    # ------------------------------------------------------------------ 7.1 processing
    def process(self, f):
        return {M1: self.on_m1, M2: self.on_m2, M3: self.on_m3, ACK: self.on_ack}[f.kind](f)

    def ignore_m1(self, f):
        """An initiator ignores an M1: 0xE582, no state change, its number not recorded."""
        if self.rules.get("m1_recorded"):
            self.commit(f)
        return self.refuse(f, E582)

    def supersede(self, f):
        """7.1: an M1 that is not a duplicate is a new exchange and replaces the pending one after
        its checks. Returns True only when the planted mutation `restart_refused` refuses it."""
        old = self.pend
        same_message = old is not None and (old.m1.seq, old.m1.xid, old.m1.payload) == (f.seq, f.xid, f.payload)
        if old is None or old.role != "responder" or same_message or old.m2 not in self.outbox:
            return False                                        # no earlier exchange still pending: nothing to do
        if self.rules.get("restart_refused"):
            return True
        self.displaced += 1
        self.abandon(old)                                       # its M2 stops; its Ack is stopped only by the peer's
        return False

    def m1_checks(self, f):
        """The pin, profile and share checks of an M1: they run before any decision (7.1)."""
        R = self.rules
        pin = self.pins.get(f.xid)                             # pin record by initiator_id
        if pin is None:
            return E587
        if f.profile != pin["profile"] and not R.get("no_profile"):
            return E587                                        # the offered profile MUST equal the pinned one
        if not f.share_ok:
            return E589
        return None

    def settle_or_ignore(self, ex, f):
        """An initiator facing an M1: ignored, or the one settle decision of that exchange (7.3).
        Returns True when the frame is fully handled."""
        R = self.rules
        if f.xid == self.name and not R.get("own_reflection_settles"):
            return True                                        # own identity: ignored, decides nothing
        if (ex.m2 is None or R.get("settle_after_m2")) and not ex.decided and not R.get("no_settle"):
            self.settled += 1                                  # my own M1 is unanswered: settle roles once
            if (ex.m1.xid, ex.m1.payload) <= (f.xid, f.payload):
                ex.decided = True
                return True                                    # my M1 identifies the exchange: I stay initiator
            self.abandon(ex)                                   # I become the responder; my M1 is never retransmitted
            return False                                       # the frame is then handled as a responder
        return True

    def on_m1(self, f):
        """Handling of M1 (7.1, 7.3): roles are fixed by who emitted the exchange's M1; the pin,
        profile and share checks run before any decision."""
        R = self.rules
        ex = self.pend
        if R.get("stale_initiator_role"):
            mine = ex is not None and ex.role == "initiator"
        else:
            mine = ex is not None and ex.role == "initiator" and ex.target not in self.acked   # still in progress
        if f.xid == self.name and not R.get("own_reflection_settles"):   # own identity: ignored, and it settles
            return self.refuse(f, E587 if R.get("own_identity_unpinned") else E582)   # nothing (7.1), before the pin lookup
        if mine and R.get("settle_before_checks") and self.settle_or_ignore(ex, f):
            return self.ignore_m1(f)                          # the order 7.1 forbids: decided before its checks
        if R.get("displace_first"):                           # the order 7.1 forbids: displace, then check
            refused = self.supersede(f)
            code = self.m1_checks(f)
            if refused or code is not None:
                return self.refuse(f, E584 if refused else code)
        else:
            code = self.m1_checks(f)
            if code is not None:
                return self.refuse(f, code)                   # a refused M1 decides and replaces nothing
            if mine and self.settle_or_ignore(ex, f):
                return self.ignore_m1(f)                     # ignored, its number not recorded
            if self.supersede(f):
                return self.refuse(f, E584)
        if self.state == "Closed":                             # a new session starts in epoch 0 (7.2)
            self.reset_session()
            self.state = "Handshaking"
        elif self.state == "Established":                      # row 6
            self.state = "Rekeying"
        if f.rekey:
            self.my_role.setdefault(f.epoch, "responder")      # epoch N's directions are already fixed
        else:
            self.my_role[f.epoch] = "responder"                # I answer from the responder's direction
        self.commit(f)                                         # an initial M1's number is recorded as its number
        ex = Exchange("responder", f.payload.decode(), target=f.epoch + 1 if f.rekey else f.epoch)
        ex.m1 = f
        self.pend = ex
        ex.xid = th(ex.nonce, self.name, f.seq)
        ex.m2 = self.emit(M2, xid=ex.xid, payload=f.payload, rekey=f.rekey, epoch=f.epoch)
        self.ans[(f.epoch, PEER)] = ex.m2                      # the answer to that M1
        return None

    def on_m2(self, f):
        """Initiator, on M2 (7.1): signature over the pending exchange's transcript, derive, emit M3."""
        R = self.rules
        ex = self.pend
        if ex is None or ex.role != "initiator":
            return self.refuse(f, E582)
        pin = self.pins.get(f.sender)
        if pin is None:
            return self.refuse(f, E587)
        if f.profile != pin["profile"] and not R.get("no_profile"):
            return self.refuse(f, E587)                        # the offered profile MUST equal the pinned one
        sig_ok = f.xid == th(ex.nonce, f.sender, ex.m1.seq) and f.payload.decode() == ex.nonce
        if sig_ok and not R.get("no_sig"):
            sig_ok = f.sig == sign(pin["vk"], f.xid)
        if R.get("commit_before_sig"):
            self.commit(f)
        if not sig_ok:
            if R.get("sig_fatal"):
                self.close()
            return self.refuse(f, E583)                        # ignored: superseded exchange or forger
        if not R.get("commit_before_sig"):
            self.commit(f)
        ex.m2, ex.xid = f, f.xid
        target = self.epoch + 1 if f.rekey else self.epoch     # a rekey's keys belong to epoch N+1
        self.derive(target, f.xid, "initiator")
        self.answered(ex.m1)                                   # M1 is answered by M2
        ex.m3 = self.emit(M3, xid=f.xid, rekey=f.rekey, epoch=f.epoch)
        self.m3_of[target] = ex.m3
        self.ans[(f.epoch, PEER)] = ex.m3                      # the answer to that M2
        if self.state == "Handshaking":
            self.state = "Established"
        else:
            self.rekey_done()                                  # the initiator fires RekeyDone after emitting M3
        return None

    def on_m3(self, f):
        """Responder, on M3 (7.1): signature over the transcript of the M1 it answered, derive, Ack."""
        R = self.rules
        ex = self.pend
        if ex is None or ex.role != "responder":
            return self.refuse(f, E582)
        pin = self.pins.get(ex.m1.xid)
        sig_ok = pin is not None and f.xid == ex.xid
        if sig_ok and not R.get("no_sig"):
            sig_ok = f.sig == sign(pin["vk"], f.xid)
        if R.get("commit_before_sig"):
            self.commit(f)
        if not sig_ok:
            if R.get("sig_fatal"):
                self.close()
            return self.refuse(f, E583)                        # ignored
        if not R.get("commit_before_sig"):
            self.commit(f)
        target = self.epoch + 1 if f.rekey else self.epoch
        self.derive(target, f.xid, "responder")
        self.answered(ex.m2)                                   # M2 is answered by M3
        if self.state == "Handshaking":
            self.state = "Established"
        else:
            self.rekey_done()                                  # the responder fires it after verifying sig_I
        ex_ack = self.emit(ACK, epoch=self.epoch)             # unanswered until the initiator's Ack arrives
        self.ack_of[target] = ex_ack
        self.ans[(f.epoch, PEER)] = ex_ack                    # the answer to that M3
        return None

    def on_ack(self, f):
        """The peer's Ack of an epoch (7.1, 7.3): it answers what is owed, erases what is retained
        below it, and the initiator answers it with a new Ack."""
        R = self.rules
        E = f.epoch
        if E not in self.acked:
            self.commit(f)                                     # kept as the last accepted handshake frame
            self.acked.add(E)
            owed = [E] if R.get("later_ack_answers_only_own") else sorted(e for e in set(self.ack_of) | set(self.m3_of) if e <= E)
            for e in owed:                                    # first: the peer's Ack of epoch E answers every
                self.answered(self.m3_of.get(e))              # message of an earlier epoch as well (7.3)
                if self.my_role.get(e) == "responder":
                    self.answered(self.ack_of.get(e))          # the responder's Ack is answered by the initiator's
            if R.get("erase_only_previous"):                  # then: what is retained below E is erased
                if E - 1 in self.retained:
                    self.erase_epoch(E - 1)
            else:
                for n in sorted(x for x in self.retained if x < E):
                    self.erase_epoch(n)
        if self.my_role.get(E) == "initiator" and E == self.epoch:
            self.answer_peer_ack(E)
        return None

    def answer_peer_ack(self, E):
        """7.1: the initiator answers the responder's Ack and each copy of it: with its last Ack of
        that epoch, bit for bit, when nothing was numbered since; otherwise with a new Ack, because
        the old number would be a replay at the peer."""
        R = self.rules
        last = self.ack_of.get(E)
        if R.get("ack_once_bit_for_bit") and last is not None:        # the superseded reading
            self.send_once(last); return
        if not R.get("ack_always_new") and last is not None and self.seq.get((E, self.dir_send(E)), 0) == last.seq + 1:
            self.send_once(last); return                               # nothing numbered since: the same frame
        a = self.emit(ACK, epoch=E, unanswered=False)                  # a new Ack under a new number
        if a is None:
            return                                                    # it would take a reserved number: draws nothing
        self.ack_of[E] = a
        self.send_once(a)

    def rekey_done(self):
        """7.3 Retention: epoch N's send and receive material stays until the peer's Ack."""
        self.retained.add(self.epoch)
        self.epoch += 1
        self.state = "Established"

    # ------------------------------------------------------------------ local events (7.2, 7.3)
    def start(self, rekey=False):
        """Row 1 or row 10: emit an M1 with a fresh nonce. Off the table elsewhere (0xE582)."""
        R = self.rules
        if self.state == "Closed":
            self.reset_session()
            self.my_role[0] = "initiator"                       # the exchange that makes epoch 0 is mine
            rekey = False
        elif self.state == "Established":
            if not rekey:
                return E582
            self.state = "Rekeying"
        else:
            if not R.get("rekeyinit_in_rekeying"):
                return E582                                    # RekeyInit needs Established (row 10)
            self.state = "Rekeying"
            self.abandon(self.pend) if self.pend is not None else None
        if LIMIT - self.seq.get((self.epoch, self.dir_send(self.epoch)), 0) < 2:
            self.sender_limit(self.epoch, self.dir_send(self.epoch))
            return E584
        if not rekey:
            self.state = "Handshaking"
        ex = Exchange("initiator", h(self.name, "ni", self.epoch, len(self.log)), target=self.epoch + 1 if rekey else self.epoch)
        self.pend = ex
        ex.m1 = self.emit(M1, xid=self.name, payload=ex.nonce.encode(), rekey=rekey)
        return None

    def restart(self):
        """7.3: the initiator of an unanswered exchange abandons it and emits a new-numbered M1."""
        ex = self.pend
        if ex is None or ex.role != "initiator" or ex.m2 is not None or self.state not in ("Handshaking", "Rekeying"):
            return E582
        rekey = self.state == "Rekeying"
        self.abandon(ex)
        ex2 = Exchange("initiator", h(self.name, "ni", self.epoch, len(self.log)), target=ex.target)
        self.pend = ex2
        ex2.m1 = self.emit(M1, xid=self.name, payload=ex2.nonce.encode(), rekey=rekey)
        return None


class Net:
    """Delivers frames between two endpoints, in order, with scripted interference. An endpoint
    retransmits what is unanswered when its timer fires (every `timer` steps)."""

    def __init__(self, a, b, timer=2):
        self.a, self.b = a, b
        self.timer = timer
        self.clock = 0
        self.wire = []            # (frame, sender name) in flight
        self.sent = []            # every (frame, sender) put on the wire
        self.trace = []
        self.scheduled = set()    # (kind, sender): its next first delivery is lost

    def lose(self, kind, sender):
        self.scheduled.add((kind, sender))

    def step(self):
        self.clock += 1
        tick = self.clock % self.timer == 0
        self.wire += [(f, self.a.name) for f in self.a.tx(tick)]
        self.wire += [(f, self.b.name) for f in self.b.tx(tick)]
        self.sent.extend(self.wire)
        for f, src in self.wire:
            if (f.kind, src) in self.scheduled:            # lose the first transmission once
                self.scheduled.discard((f.kind, src))
                self.trace.append(("drop", f.kind, f.epoch, f.seq, src))
                continue
            dst = self.b if src == self.a.name else self.a
            self.trace.append((f.kind, f.epoch, f.seq, src, dst.receive(f)))
        self.wire = []

    def run(self, steps=60):
        for _ in range(steps):
            self.step()
            if self.done():
                return True
        return self.done()

    def done(self):
        a, b = self.a, self.b
        return (a.state == b.state == "Established" and a.epoch == b.epoch and a.keys == b.keys
                and not a.outbox and not b.outbox and not a.once and not b.once
                and not a.retained and not b.retained)

    def data(self, ep, payload, epoch=None):
        """One data frame on the wire, if the sender rules let it go; the protocol never re-emits it."""
        f = ep.emit(DATA, payload=payload, epoch=epoch, unanswered=False)
        if f is not None:
            self.wire.append((f, ep.name)); self.sent.append((f, ep.name))
        return f


def endpoints(rules=None):
    mac = []
    pins = {"A": {"profile": "0xC2A0", "vk": "signing-key-A"}, "B": {"profile": "0xC2A0", "vk": "signing-key-B"}}
    r = CURRENT["rules"] if rules is None else rules
    return Endpoint("A", pins, mac, r), Endpoint("B", {k: v for k, v in pins.items()}, mac, r), mac


def until(net, cond, steps=80):
    """Advance the network until `cond` holds; a network that never gets there fails the
    scenario instead of hanging the court."""
    for _ in range(steps):
        if cond():
            return
        net.step()
    raise AssertionError(f"condition not reached within {steps} steps")


def pair(rules=None, timer=2):
    a, b, mac = endpoints(rules)
    a.start()
    return Net(a, b, timer), mac


def established(rules=None):
    net, mac = pair(rules)
    assert net.run(), net.trace[-8:]
    return net, mac


def emitted(ep, since=0):
    """Message kinds the endpoint numbered after log position `since` (re-emissions excluded)."""
    return [l[1] for l in ep.log[since:] if l[0] == "emit"]


def released(ep, epoch):
    return [p for e, _, p in ep.released if e == epoch]


def one_number_per_message(net):
    """7.1: no frame of an exchange is ever sent under a new number (and retransmission is bit for bit)."""
    seen = {}
    for f, src in net.sent:
        if f.kind in (REFUSAL, ACK):                          # an initiator's Ack is a new frame for each copy
            continue
        seen.setdefault((f.kind, src, f.epoch, f.xid, f.payload), set()).add((f.seq, f.tag, f.sig))
    return all(len(v) == 1 for v in seen.values())


def no_reuse(mac):
    """5.4: no (key, IV) pair under two different AADs."""
    seen = {}
    for key, iv, a in mac:
        seen.setdefault((key, iv), set()).add(a)
    return all(len(v) == 1 for v in seen.values())


SCENARIOS = {}


def scenario(fn):
    SCENARIOS[fn.__name__] = fn
    return fn


LOSSES = ((M1, "A"), (M2, "B"), (M3, "A"), (ACK, "B"), (ACK, "A"))     # every message lost once


@scenario
def initial_handshake_clean():
    net, mac = pair()
    assert net.run(), net.trace[-8:]
    assert net.a.state == net.b.state == "Established" and net.a.epoch == net.b.epoch == 0
    assert net.a.keys == net.b.keys and no_reuse(mac) and one_number_per_message(net)
    # M1, M3 and its Acks from the initiator (a new one for each copy of the responder's Ack that
    # the lock-step timing produces); M2 and the responder's Ack from the responder
    assert emitted(net.a)[:3] == [M1, M3, ACK] and set(emitted(net.a)[3:]) <= {ACK} and emitted(net.b) == [M2, ACK]
    assert len({f.seq for f, src in net.sent if src == "A" and f.kind == ACK}) == sum(1 for k in emitted(net.a) if k == ACK)


@scenario
def initial_handshake_each_frame_lost_once():
    for kind, sender in LOSSES:
        net, mac = pair()
        net.lose(kind, sender)
        assert net.run(80), (kind, sender, net.trace[-10:])
        assert any(t[0] == "drop" and t[1] == kind and t[4] == sender for t in net.trace), (kind, sender)
        assert net.a.displaced == 0 and net.b.displaced == 0 and net.a.keys == net.b.keys, (kind, sender)
        assert no_reuse(mac) and one_number_per_message(net), (kind, sender)
        ack_frames = {f for f, src in net.sent if src == "A" and f.kind == ACK}    # every distinct Ack under its own number
        assert emitted(net.a)[:3] == [M1, M3, ACK] and set(emitted(net.a)[3:]) <= {ACK}, (kind, sender)
        assert emitted(net.b) == [M2, ACK] and len({f.seq for f in ack_frames}) == len(ack_frames), (kind, sender)
        if (kind, sender) == (ACK, "A"):                        # the lost Ack is answered again
            assert sum(1 for f, src in net.sent if src == "A" and f.kind == ACK) >= 2, (kind, sender)


@scenario
def initial_handshake_restart_m1_supersedes():
    net, _ = pair()
    net.step()                                   # M1 admitted; the responder's M2 is not on the wire yet
    old_m2 = net.b.pend.m2
    assert net.a.restart() is None               # the initiator restarts with a new number
    assert net.run(), net.trace[-8:]
    assert net.b.displaced == 1 and old_m2 not in net.b.outbox
    assert [t[-1] for t in net.trace if t[0] == M2 and t[-1]] == [E583]     # the superseded M2 was ignored, not fatal
    assert net.a.state == "Established" and net.a.keys == net.b.keys and net.a.displaced == 0


@scenario
def simultaneous_initial_start_settles_roles_once():
    net, _ = pair()
    assert net.b.start() is None                 # both emitted an M1
    assert net.run(), net.trace[-10:]
    assert net.a.settled == 1 and net.b.settled == 1
    assert {net.a.my_role[0], net.b.my_role[0]} == {"initiator", "responder"}
    assert net.a.keys == net.b.keys and net.a.displaced == 0 and net.b.displaced == 0
    assert one_number_per_message(net)


@scenario
def m1_at_an_initiator_is_ignored_and_not_recorded():
    net, _ = pair()
    assert net.b.start() is None
    net.step()                                   # A settled as initiator; B's M1 reached it once
    theirs = [f for f, s in net.sent if s == "B" and f.kind == M1][0]
    assert [net.a.receive(theirs) for _ in range(2)] == [E582, E582]     # never a replay: nothing was recorded
    assert (0, PEER) not in net.a.last and net.a.settled == 1
    assert net.run() and net.a.keys == net.b.keys


@scenario
def copy_of_initial_frame_after_finish():
    net, _ = pair(timer=10 ** 6)
    net.step()                                    # M1 admitted at the responder; its M2 is on the wire
    m1, m2 = net.a.pend.m1, net.b.pend.m2
    assert net.a.receive(m2) is None and net.a.state == "Established"   # the initiator is past FinishVerified
    assert net.a.receive(m2) is None              # the responder's retransmission is a duplicate, not an auth failure
    net.a.once.clear()
    assert net.run(40) and net.done(), net.trace[-8:]
    assert net.a.receive(m2) == E582 and net.b.receive(m1) == E582      # after completion: off the table
    assert net.done()


@scenario
def rekey_clean_then_retention_erased():
    net, mac = established()
    sa, sb, k = len(net.a.log), len(net.b.log), len(net.sent)
    assert net.a.start(rekey=True) is None
    assert net.run(), net.trace[-10:]
    assert net.a.epoch == net.b.epoch == 1 and net.a.keys == net.b.keys
    assert not net.a.retained and not net.b.retained and set(net.a.keys) == {(1, I2R), (1, R2I)}
    assert emitted(net.a, sa)[:3] == [M1, M3, ACK] and set(emitted(net.a, sa)[3:]) <= {ACK}
    assert emitted(net.b, sb) == [M2, ACK]
    assert (net.a.m3_of[1].epoch, net.b.ack_of[1].epoch) == (0, 1)
    assert all(f.rekey is False for f, _ in net.sent if f.kind == ACK)     # an Ack never carries REKEY_BOUNDARY
    assert all(f.epoch == 1 for f, s in net.sent[k:] if f.kind == ACK)     # every Ack of the exchange travels under the new epoch
    assert no_reuse(mac) and one_number_per_message(net)


@scenario
def rekey_each_frame_lost_once():
    for kind, sender in LOSSES:
        net, mac = established()
        sa, sb = len(net.a.log), len(net.b.log)
        assert net.a.start(rekey=True) is None
        net.lose(kind, sender)
        assert net.run(80), (kind, sender, net.trace[-10:])
        assert any(t[0] == "drop" and t[1] == kind and t[4] == sender for t in net.trace), (kind, sender)
        assert net.a.epoch == net.b.epoch == 1 and net.a.keys == net.b.keys
        assert not net.a.retained and not net.b.retained and net.a.displaced == 0 and net.b.displaced == 0
        assert no_reuse(mac) and one_number_per_message(net), (kind, sender)
        ack_frames = {f for f, src in net.sent if src == "A" and f.kind == ACK and f.epoch == 1}
        assert emitted(net.a, sa)[:3] == [M1, M3, ACK] and set(emitted(net.a, sa)[3:]) <= {ACK}, (kind, sender)
        assert emitted(net.b, sb) == [M2, ACK] and len({f.seq for f in ack_frames}) == len(ack_frames), (kind, sender)


@scenario
def rekey_data_before_and_after():
    net, _ = established()
    assert net.data(net.a, b"d0") is not None and net.data(net.b, b"d1") is not None
    assert net.run() and net.done(), net.trace[-8:]
    assert released(net.b, 0) == [b"d0"] and released(net.a, 0) == [b"d1"]
    assert net.a.start(rekey=True) is None
    until(net, lambda: net.a.epoch == 1 and net.b.epoch == 0)
    assert net.a.retained == {0}                              # 7.3: retained until the peer's Ack
    nxt = net.b.seq[(0, R2I)]                                  # a number the responder had not used at epoch 0
    late = net.b.seal(Frame(DATA, 0, nxt, "B", None, b"late", rekey=True))   # sent before its RekeyDone, delayed
    assert net.a.receive(late) is None and net.a.released[-1][2] == b"late"  # admitted under the retained key
    assert net.a.receive(late) == E584                         # its replay is refused
    m2 = [f for f, s in net.sent if s == "B" and f.kind == M2][-1]
    assert net.a.receive(m2) is None and net.a.once == [net.a.m3_of[1]]      # a copy still a duplicate re-draws M3
    net.a.once.clear()
    again = net.b.seal(Frame(M1, 0, nxt + 1, "B", "B", b"n", rekey=True))    # a retained-epoch handshake frame
    assert net.a.receive(again) == E584                        # 7.4 check 2
    assert net.run(60) and net.done(), net.trace[-10:]
    assert not net.a.retained and not net.b.retained
    assert net.a.receive(Frame(DATA, 0, nxt + 2, "B", None, b"old", rekey=True)) == E584   # epoch 0 is erased
    assert net.data(net.a, b"d2") is not None and net.run() and net.done()
    assert released(net.b, 1) == [b"d2"]


@scenario
def rekey_simultaneous_start_settles_roles_once():
    net, _ = established()
    assert net.a.start(rekey=True) is None and net.b.start(rekey=True) is None
    assert net.run(), net.trace[-10:]
    assert net.a.epoch == net.b.epoch == 1 and net.a.keys == net.b.keys
    assert net.a.settled == 1 and net.b.settled == 1
    assert {net.a.my_role[1], net.b.my_role[1]} == {"initiator", "responder"}
    assert sum(1 for t in net.trace if t[0] == M1 and t[-1] == E582) == 1   # the other M1 was ignored once
    assert net.a.displaced == 0 and net.b.displaced == 0


@scenario
def rekey_restart_m1_replaces_pending_exchange():
    net, _ = established()
    assert net.a.start(rekey=True) is None
    net.step()                                    # M1' admitted; the responder's M2' answered
    assert net.b.state == "Rekeying" and net.b.pend.m2 is not None
    old_m2 = net.b.pend.m2
    assert net.a.restart() is None                # the initiator restarts with a new number
    assert net.run(), net.trace[-10:]
    assert net.b.displaced == 1 and old_m2 not in net.b.outbox
    assert sum(1 for t in net.trace if t[0] == M1 and t[-1] == E584) == 0     # never refused as a replay
    assert net.a.epoch == net.b.epoch == 1 and net.a.keys == net.b.keys


@scenario
def rekey_started_by_the_responder_of_epoch_n():
    net, mac = established()
    assert net.b.start(rekey=True) is None        # the endpoint that answered epoch 0 starts the rekey
    assert net.run(), net.trace[-10:]
    assert net.a.epoch == net.b.epoch == 1 and net.a.keys == net.b.keys
    assert net.a.my_role[1] == "responder" and net.b.my_role[1] == "initiator"   # i2r changed hands (6.3)
    assert net.data(net.b, b"d1") is not None and net.data(net.a, b"d2") is not None
    net.step(); net.step()
    assert released(net.a, 1) == [b"d1"] and released(net.b, 1) == [b"d2"] and no_reuse(mac)
    assert net.a.start(rekey=True) is None and net.run()                      # and the roles swap back
    assert net.a.epoch == net.b.epoch == 2 and net.a.my_role[2] == "initiator" and net.b.my_role[2] == "responder"


@scenario
def rekey_started_before_ack_exchange_completes():
    net, mac = established()
    assert net.a.start(rekey=True) is None
    net.lose(ACK, "A")                            # the initiator's Ack of epoch 1 is lost once
    until(net, lambda: 1 in net.a.acked and any(t[0] == "drop" and t[4] == "A" for t in net.trace))
    assert net.a.state == "Established" and net.b.epoch == 1 and 1 in net.a.acked
    assert net.a.start(rekey=True) is None        # a new rekey before the Ack exchange completed
    assert net.run(80), net.trace[-10:]
    assert net.a.epoch == net.b.epoch == 2 and net.a.keys == net.b.keys
    assert not net.a.retained and not net.b.retained and no_reuse(mac) and one_number_per_message(net)


@scenario
def rekey_overtakes_an_ack_exchange():
    net, mac = established()
    assert net.a.start(rekey=True) is None
    until(net, lambda: net.a.epoch == 1 and net.b.epoch == 1)
    net.timer = 10 ** 6                           # timers off: nothing is retransmitted unless scripted
    ack_r1 = net.b.ack_of[1]
    net.b.sent.add(id(ack_r1))                    # the responder's Ack of epoch 1 never leaves again
    net.a.once.clear()
    assert net.a.receive(ack_r1) is None and [f.kind for f in net.a.once] == [ACK]
    net.a.once.clear()                            # the initiator's Ack of epoch 1 is lost
    assert net.a.start(rekey=True) is None        # and the next rekey runs to completion
    assert net.run(40), net.trace[-10:]
    assert net.a.epoch == net.b.epoch == 2 and net.a.keys == net.b.keys
    assert not net.a.outbox and not net.b.outbox and not net.a.retained and not net.b.retained
    assert no_reuse(mac)


@scenario
def ack_is_admitted_while_rekeying():
    net, _ = established()
    assert net.a.start(rekey=True) is None
    until(net, lambda: net.a.epoch == 1)                       # the initiator fired RekeyDone ...
    assert 1 not in net.a.acked
    assert net.a.start(rekey=True) is None        # ... and starts the next rekey before the Ack arrives
    assert net.run(80), net.trace[-10:]
    assert net.a.epoch == net.b.epoch == 2 and net.a.keys == net.b.keys
    assert all(t[-1] != E582 for t in net.trace if t[0] == ACK)     # an Ack of the current epoch is never off the table


@scenario
def copies_of_rekey_frames():
    net, _ = established()
    assert net.a.start(rekey=True) is None
    net.step()                                    # M1' admitted; the exchange is pending at both ends
    m1 = net.a.pend.m1
    k = len(net.trace)
    net.wire.append((m1, "A")); net.step()        # a copy while the exchange is pending
    assert net.b.displaced == 0 and net.b.pend.m1 is m1
    assert net.trace[k][0] == M1 and net.trace[k][-1] is None       # a duplicate draws no refusal
    assert net.run(), net.trace[-10:]
    assert net.a.epoch == net.b.epoch == 1 and net.a.keys == net.b.keys and net.b.displaced == 0
    net.wire.append((m1, "A")); net.step()        # a copy after completion: epoch 0 is erased
    assert net.trace[0][0] == M1 and net.done()
    assert net.a.receive(m1) == E584 and net.done()


@scenario
def every_duplicate_redraws_its_answer_at_once():
    a, b, _ = endpoints()
    assert a.start() is None
    assert b.receive(a.pend.m1) is None and b.receive(a.pend.m1) is None and b.once == [b.pend.m2]
    b.once.clear()
    assert a.receive(b.pend.m2) is None and a.receive(b.pend.m2) is None and a.once == [a.m3_of[0]]
    a.once.clear()
    assert b.receive(a.m3_of[0]) is None and b.receive(a.m3_of[0]) is None and b.once == [b.ack_of[0]]
    b.once.clear()
    assert a.receive(b.ack_of[0]) is None and [f.kind for f in a.once] == [ACK]   # the answer to the responder's Ack
    first = a.once[0]
    assert b.receive(first) is None and b.once == []                       # the initiator's Ack has no answer
    a.once.clear()
    assert a.receive(b.ack_of[0]) is None and a.once == [first]            # nothing numbered since: the same frame
    a.once.clear()
    d = a.emit(DATA, payload=b"d", unanswered=False)
    assert a.receive(b.ack_of[0]) is None and a.once[0].seq == d.seq + 1  # data took a number: a new Ack
    assert a.state == b.state == "Established" and a.keys == b.keys


@scenario
def forgeries_without_keys_in_rekey():
    net, _ = established()
    assert net.a.start(rekey=True) is None
    net.step()                                    # both in Rekeying at epoch 0
    m1, m2 = net.a.pend.m1, net.b.pend.m2
    snap = (net.a.state, net.a.epoch, net.b.state, net.b.epoch, len(net.a.released), len(net.b.released))
    forged = [m1._replace(tag=None), m2._replace(tag=None), m2._replace(tag="attacker", seq=m2.seq + 5),
              Frame(M3, 0, net.a.seq[(0, I2R)] + 3, "A", net.b.pend.xid, b"", rekey=True),
              Frame(ACK, 1, 0, "A", None, b""),  # an Ack of an epoch neither has reached
              Frame(DATA, 0, 40, "B", None, b"x")]
    for g, dst in zip(forged, (net.b, net.a, net.a, net.b, net.b, net.a)):
        code = dst.receive(g)
        assert code == (E584 if g.epoch == 1 else E583), (g.kind, g.epoch, code)
        assert (net.a.state, net.a.epoch, net.b.state, net.b.epoch, len(net.a.released), len(net.b.released)) == snap
    assert net.run(), net.trace[-10:]
    assert net.a.receive(Frame(ACK, 1, 7, "B", None, b"")) == E583     # now refused by its tag
    assert net.b.receive(Frame(ACK, 1, 7, "A", None, b"")) == E583
    assert net.done()


@scenario
def signature_failures_are_not_fatal():
    net, _ = established()
    assert net.a.start(rekey=True) is None
    net.step()
    n = net.b.seq[(0, R2I)]
    for k in range(3):                            # a real responder that signed over a superseded transcript
        stale = net.b.seal(Frame(M2, 0, n + k, "B", "stale-transcript", net.a.pend.m1.payload, rekey=True))
        assert net.a.receive(stale) == E583
        assert net.a.state == "Rekeying" and net.a.epoch == 0 and net.a.pend.m1 in net.a.outbox
    assert net.run(), net.trace[-10:]
    assert net.a.epoch == net.b.epoch == 1 and net.a.keys == net.b.keys


@scenario
def forged_finish_without_signing_key_is_refused():
    a, b, _ = endpoints()
    assert a.start() is None
    impostor = Frame(M1, 0, 0, "M", "A", b"impostor-nonce")            # claims A's identity; pin and share pass
    assert b.receive(impostor) is None and b.pend.m1 is impostor       # displacement, as D-16 accepts
    forged = Frame(M3, 0, 1, "M", b.pend.xid, b"")                     # the transcript is public; the key is not
    assert b.receive(forged) == E583 and b.state == "Handshaking"      # not fatal, and not FinishVerified
    assert b.last.get((0, PEER)) == 0 and b.ack_of.get(0) is None and not b.keys   # nothing recorded, no keys
    assert b.receive(Frame(M3, 0, 2, "M", b.pend.xid, b"")) == E583    # again: never fatal


@scenario
def forged_handshake_frame_with_higher_number_does_not_block_genuine():
    net, _ = pair(timer=10 ** 6)
    net.step(); net.step()                        # the responder answered; the initiator's M3 is not yet on the wire
    genuine = net.a.m3_of[0]
    forged = Frame(M3, 0, genuine.seq + 5, "A", "bogus", b"")         # zero tag: the skip does not authenticate
    assert net.b.receive(forged) == E583
    assert net.b.last.get((0, PEER)) == 0 and net.b.state == "Handshaking"       # nothing of the forged frame recorded
    assert net.b.receive(genuine) is None and net.b.state == "Established"        # the genuine M3 is admitted
    assert net.run() and net.done()


@scenario
def forged_m1_with_bad_share_does_not_displace():
    net, _ = pair()
    net.step()                                    # the responder answered M1; its M2 is pending
    m2 = net.b.pend.m2
    assert net.b.receive(Frame(M1, 0, 6, "B", "B", b"me")) == E582          # its own identity: not a pin failure
    assert net.b.displaced == 0 and m2 in net.b.outbox
    assert net.b.receive(Frame(M1, 0, 5, "A", "A", b"x", share_ok=False)) == E589
    assert net.b.displaced == 0 and m2 in net.b.outbox and net.b.pend.m1.seq == 0
    assert net.run() and net.b.displaced == 0


@scenario
def profile_mismatch_refused():
    a, b, _ = endpoints()
    assert a.start() is None
    assert b.receive(Frame(M1, 0, 0, "A", "A", b"n", profile="0xC2A1")) == E587 and b.state == "Closed"
    assert b.receive(a.pend.m1) is None           # the pinned profile is offered
    m2 = b.pend.m2
    assert a.receive(m2._replace(profile="0xC2A1")) == E587 and a.state == "Handshaking"
    assert a.receive(m2) is None and a.state == "Established"


@scenario
def reflected_and_wrong_key_frames_fail_the_tag():
    net, _ = established()
    d = net.a.emit(DATA, payload=b"mine", unanswered=False)
    assert net.a.receive(d) == E583 and not net.a.released          # its own frame reflected: wrong direction key
    assert net.b.receive(d) is None and released(net.b, 0) == [b"mine"]
    ack = [f for f, s in net.sent if s == "A" and f.kind == ACK][-1]
    assert net.a.receive(ack) == E583                             # its own Ack reflected
    assert net.done()


@scenario
def lost_ack_with_data_flowing():
    net, _ = established()
    assert net.a.start(rekey=True) is None
    net.lose(ACK, "A")                            # the initiator's Ack of epoch 1 is lost once
    until(net, lambda: 1 in net.a.acked and any(t[0] == "drop" and t[4] == "A" for t in net.trace))
    d = net.a.emit(DATA, payload=b"d", unanswered=False)      # lawful: the responder's Ack arrived
    assert d is not None and net.b.receive(d) is None and released(net.b, 1) == [b"d"]
    assert net.b.ack_of[1] in net.b.outbox        # data does not answer the responder's Ack: only an Ack does
    assert net.run(80), net.trace[-10:]
    assert net.done() and not net.b.retained


@scenario
def sender_rules_of_a_rekey():
    net, _ = established()
    assert net.a.start(rekey=True) is None
    n_out = len(net.a.outbox)
    assert net.a.start(rekey=True) == E582 and len(net.a.outbox) == n_out     # no RekeyInit in Rekeying
    net.step()                                    # the responder is in Rekeying at epoch 0
    assert net.b.emit(DATA, payload=b"x") is not None        # session-epoch data is lawful in Rekeying (row 17)
    assert all(f.kind != DATA for f in net.b.outbox)          # and a data frame is never queued for retransmission
    until(net, lambda: net.a.epoch == 1)                       # the initiator fired RekeyDone; no Ack yet
    assert 1 not in net.a.acked
    assert net.a.emit(DATA, payload=b"x") is None and net.a.log[-1][:2] == ("sender-refuse", "initiator-waits")
    assert net.a.emit(DATA, payload=b"x", epoch=0) is None and net.a.log[-1][:2] == ("sender-refuse", "retained-epoch")
    assert net.run() and net.done()
    assert net.data(net.a, b"d") is not None and net.run() and released(net.b, 1) == [b"d"]
    net.a.seq[(1, I2R)] = LIMIT - 2               # two numbers left: reserved for an exchange, not for data
    assert net.a.emit(DATA, payload=b"last") is None and net.a.state == "Established"   # not sent; still open
    assert net.a.log[-1][:2] == ("sender-refuse", "reserved-number")
    assert net.a.start(rekey=True) is None        # and the exchange is started with the two numbers


@scenario
def handshake_frame_at_limit_changes_nothing():
    net, _ = established()
    snap = (net.b.state, net.b.epoch, net.b.exhausted, net.b.refusals_emitted)
    over = net.a.seal(Frame(M1, 0, LIMIT, "A", "A", b"n", rekey=True))
    assert net.b.receive(over) == E584 and (net.b.state, net.b.epoch, net.b.exhausted, net.b.refusals_emitted) == snap
    assert net.b.receive(net.a.seal(Frame(DATA, 0, LIMIT, "A", None, b"x"))) == E584 and net.b.state == "Closed"


@scenario
def exhaustion_closes_both():
    net, _ = established()
    over = net.a.seal(Frame(DATA, 0, LIMIT, "A", None, b"x"))
    assert net.b.receive(over) == E584
    assert net.b.state == "Closed" and net.b.exhausted and not [x for x in net.b.released if x[1] == LIMIT]
    net.b.tx(False)
    assert net.b.refusals_emitted == 1 and net.b.once == []    # exactly one refusal frame, sent once
    assert net.b.receive(over) == E582 and net.b.refusals_emitted == 1     # a Closed session; no second refusal frame
    net.a.seq[(0, I2R)] = LIMIT - 1               # one number left: no exchange can be started
    assert net.a.start(rekey=True) == E584
    assert net.a.state == "Closed" and net.a.outbox == [] and not net.a.keys      # closed, and nothing kept
    assert net.a.log[-2][0] == "sender-limit"


@scenario
def data_in_flight_at_rekey_start_is_admitted():
    net, _ = established()
    d = net.b.emit(DATA, payload=b"in-flight", unanswered=False)      # sent before the peer learns of the rekey
    assert net.a.start(rekey=True) is None and net.a.state == "Rekeying"
    assert net.a.receive(d) is None and released(net.a, 0) == [b"in-flight"]      # row 17: not lost
    net.step()                                                        # the responder is in Rekeying at epoch 0
    d2 = net.a.emit(DATA, payload=b"still-epoch-0", unanswered=False)  # an endpoint in Rekeying may send session-epoch data
    assert d2 is not None and net.b.receive(d2) is None and released(net.b, 0) == [b"still-epoch-0"]
    assert net.run() and net.a.epoch == net.b.epoch == 1 and net.a.keys == net.b.keys
    assert net.a.start(rekey=True) is None                            # a second rekey; a third starts while it runs
    until(net, lambda: net.a.epoch == 2 and net.b.epoch == 1)
    assert net.a.start(rekey=True) is None and net.a.state == "Rekeying" and net.a.retained == {1}
    late = net.b.seal(Frame(DATA, 1, net.b.seq[(1, R2I)] + 5, "B", None, b"late-1", rekey=True))
    assert net.a.receive(late) is None and net.a.released[-1][2] == b"late-1"       # retained-epoch data while Rekeying
    assert net.run(80) and net.a.epoch == net.b.epoch == 3 and net.a.keys == net.b.keys


@scenario
def forged_m1_with_a_high_number_does_not_block_the_genuine_one():
    a, b, _ = endpoints()
    assert a.start() is None
    forged = Frame(M1, 0, LIMIT - 3, "M", "A", b"attacker-nonce")     # claims A's identity; pin and share pass
    assert b.receive(forged) is None and b.displaced == 0 and b.last[(0, PEER)] == LIMIT - 3
    assert b.receive(a.pend.m1) is None and b.displaced == 1          # the genuine M1 is a new exchange (7.4)
    assert b.last[(0, PEER)] == 0 and b.pend.m1 is a.pend.m1           # whatever its number
    assert a.restart() is None                                         # and so is a restart
    assert b.receive(a.pend.m1) is None and b.displaced == 2 and b.pend.m1 is a.pend.m1
    net = Net(a, b)
    assert net.run() and net.done()


@scenario
def restarted_session_m1_reaches_a_peer_still_handshaking():
    net, _ = pair(timer=10 ** 6)
    net.step()                                   # the responder admitted the first M1 (number 0)
    net.a.close()                                # the initiator closes and starts a new session: number 0 again
    assert net.a.start() is None and net.a.pend.m1.seq == 0 and net.a.pend.m1.payload != net.b.pend.m1.payload
    assert net.b.receive(net.a.pend.m1) is None and net.b.pend.m1 is net.a.pend.m1     # admitted, not a replay
    assert net.b.displaced == 1 and net.b.last[(0, PEER)] == 0
    assert net.run(40) and net.done()


@scenario
def a_refused_m1_decides_and_replaces_nothing():
    net, _ = pair()
    assert net.b.start() is None                 # both emitted an M1; neither has settled
    mine_a, mine_b = net.a.pend.m1, net.b.pend.m1
    unpinned = Frame(M1, 0, 9, "Z", "Z", b"z")   # sorts before "B": would make B the responder
    assert net.b.receive(unpinned) == E587
    assert net.b.settled == 0 and mine_b in net.b.outbox           # no decision taken, own M1 kept
    bad_share = Frame(M1, 0, 10, "A", "A", b"x", share_ok=False)
    assert net.b.receive(bad_share) == E589
    assert net.b.settled == 0 and mine_b in net.b.outbox
    reflected = net.a.pend.m1._replace(sender="A")                 # its own M1 reflected
    assert net.a.receive(net.a.pend.m1) == E582 and net.a.settled == 0 and mine_a in net.a.outbox
    assert net.run() and net.a.keys == net.b.keys                   # the genuine settle then completes


@scenario
def data_payload_is_never_judged_by_its_first_octet():
    net, _ = established()
    d = net.a.emit(DATA, payload=b"\x01\x02\x03 not a handshake message", unanswered=False)
    assert d is not None and net.b.receive(d) is None and net.b.released[-1][2] == d.payload
    assert net.b.state == "Established" and net.b.displaced == 0


@scenario
def reflected_ack_copies_cost_no_number():
    net, _ = established()
    ack_r = [f for f, s in net.sent if s == "B" and f.kind == ACK][-1]
    n0 = net.a.seq[(0, I2R)]
    for _ in range(50):                                          # a flood of copies, one captured frame
        assert net.a.receive(ack_r) is None
    assert {f.seq for f in net.a.once} == {net.a.ack_of[0].seq} and net.a.seq[(0, I2R)] == n0
    net.a.once.clear()                                           # one frame, bit for bit; no number spent
    d = net.a.emit(DATA, payload=b"d", unanswered=False)
    assert d is not None and net.b.receive(d) is None
    assert net.a.receive(ack_r) is None and net.a.once[0].seq == d.seq + 1   # data took a number: a new Ack
    net.a.once.clear()
    net.a.seq[(0, I2R)] = LIMIT - 2                              # the two reserved numbers are never an Ack's
    assert net.a.receive(ack_r) is None and net.a.once == [] and net.a.state == "Established"


@scenario
def m1_at_an_initiator_whose_m1_is_answered_is_ignored():
    net, _ = established()
    assert net.a.start(rekey=True) is None
    until(net, lambda: net.a.epoch == 1)          # A's M1' is answered: M3' emitted, RekeyDone fired
    n_out = len(net.a.outbox)
    assert net.a.restart() == E582 and len(net.a.outbox) == n_out     # no restart once the M1 is answered
    assert net.b.receive(net.a.m3_of[1]) is None and net.b.epoch == 1   # B completes epoch 1 ...
    assert net.b.start(rekey=True) is None        # ... and starts its own rekey before its Ack reached A
    m1b = net.b.pend.m1
    assert net.a.receive(m1b) == E582 and net.a.settled == 0          # ignored: no settle, nothing decided
    assert net.a.m3_of[1] in net.a.outbox                             # A still owes its M3'
    assert net.run() and net.a.epoch == net.b.epoch == 2 and net.a.keys == net.b.keys


@scenario
def stale_m1_copy_at_a_closed_peer_does_not_block_the_new_session():
    a, b, _ = endpoints()
    assert a.start() is None
    stale = a.pend.m1                            # session 1's M1, still in flight
    a.close(); b.close()                         # both endpoints close; the initiator starts session 2
    assert a.start() is None and a.pend.m1.seq == 0 and a.pend.m1.payload != stale.payload
    assert b.receive(stale) is None              # the stale copy reopens the peer's session first
    assert b.receive(a.pend.m1) is None and b.pend.m1 is a.pend.m1     # the genuine M1 is a new exchange
    net = Net(a, b)
    assert net.run() and net.done()


@scenario
def old_m1_at_an_established_endpoint_is_off_the_table():
    net, _ = established()
    n_out = len(net.b.outbox) + len(net.b.once)
    old = Frame(M1, 0, 7, "A", "A", b"another-session")              # no REKEY_BOUNDARY, zero tag
    assert net.b.receive(old) == E582                               # off the table in Established (7.2)
    assert len(net.b.outbox) + len(net.b.once) == n_out              # nothing answered: no signature spent
    assert net.b.state == "Established" and net.b.displaced == 0 and net.done()
    captured = net.a.emit(M1, xid="A", payload=b"captured", rekey=True, unanswered=False)   # a rekey M1 is answered
    assert net.b.receive(captured) is None and net.b.state == "Rekeying"


@scenario
def structural_refusals():
    a, b, _ = endpoints()
    assert b.receive(Frame(M1, 0, 0, "Z", "Z", b"n")) == E587 and b.state == "Closed"       # unpinned initiator
    assert b.receive(Frame(M1, 0, 0, "A", "A", b"n", share_ok=False)) == E589 and b.state == "Closed"
    assert a.start() is None and b.receive(a.pend.m1) is None
    assert a.receive(Frame(M2, 0, 5, "B", "x", b"", wellformed=False)) == E581              # geometry, zero tag
    assert b.receive(Frame(DATA, 0, 1, "A", None, b"x", anchored=False)) == E581          # unanchored payload
    assert b.receive(Frame(DATA, 0, 2, "A", None, b"x" * (MAX_PAYLOAD + 1))) == E586
    net = Net(a, b)
    assert net.run() and net.done()
    n = a.seq[(0, I2R)]
    bad = a.seal(Frame(DATA, 0, n, "A", None, b"x"))._replace(digest_ok=False)
    assert b.receive(bad) == E583 and not b.released                              # anchor digest mismatch (step 6)
    assert b.state == "Established" and b.displaced == 0


@scenario
def closed_session_takes_nothing_but_initial_m1():
    net, _ = established()
    assert net.b.receive(net.a.seal(Frame(DATA, 0, LIMIT, "A", None, b"x"))) == E584 and net.b.state == "Closed"
    n = net.a.seq[(0, I2R)]
    for g in (Frame(DATA, 0, n, "A", None, b"x"), Frame(M2, 0, 0, "A", "x", b""),
              Frame(M1, 0, n + 1, "A", "A", b"n", rekey=True), Frame(ACK, 0, 9, "A", None, b"")):
        assert net.b.receive(g) == E582, g.kind
        assert net.b.state == "Closed" and not net.b.released
    net.a.close()                                 # the initiator learns of it through its carrier
    assert net.a.start() is None                  # a new session: epoch 0, counters at zero
    assert net.a.state == "Handshaking" and net.a.pend.m1.seq == 0
    assert net.run(), net.trace[-8:]
    assert net.a.epoch == net.b.epoch == 0 and net.a.keys == net.b.keys and net.done()


def run(rules):
    CURRENT["rules"] = rules
    fails = []
    for name, fn in SCENARIOS.items():
        try:
            fn()
        except AssertionError as e:
            fails.append((name, str(e)[:200] or "assertion"))
        except Exception as e:  # noqa: BLE001
            fails.append((name, f"CRASH {type(e).__name__}: {e}"[:200]))
    return fails


if __name__ == "__main__":
    base = run(MUTATIONS["none"])
    print(f"scenarios: {len(SCENARIOS)}; baseline failures: {len(base)}")
    for name, err in base:
        print(f"  FAIL {name}: {err}")
    vacuous, broken = [], []
    for mname, m in MUTATIONS.items():
        if mname == "none":
            continue
        fails = run(m)
        flipped = sorted(n for n, err in fails if not err.startswith("CRASH") and n not in {b for b, _ in base})
        crashes = [n for n, err in fails if err.startswith("CRASH")]
        print(f"mutation {mname:42} flips {len(flipped):2}: {flipped[:3]}" + (f"  CRASHES {crashes[:3]}" if crashes else ""))
        if crashes:                                           # a crash is not a refusal: the court is broken
            broken.append(mname)
        if not flipped:
            vacuous.append(mname)
    print("MODEL COURT", "PASS" if not base and not vacuous and not broken
          else f"FAIL (base {len(base)}, vacuous {vacuous}, crashed {broken})")
    sys.exit(0 if not base and not vacuous and not broken else 1)
