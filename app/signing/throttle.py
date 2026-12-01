"""Limit on wrong passwords when signing (K8).

At most ``SIGN_LIMIT`` (5) wrong passwords per user per ``SIGN_WINDOW``
(15 minutes), sliding window. After that the signing route answers 429 with
``Retry-After``.

The interface reserves a slot instead of "check, then record a failure", so
parallel requests cannot slip past the limit before any of them is counted
(design note F4):

* ``acquire(user_id)`` takes one slot atomically and returns a ``Decision``.
  A refused call records nothing, so hammering a blocked user does not
  extend the block.
* ``release(ticket)`` gives the slot back. Call it for every failure that
  is NOT a wrong password (broken PDF, crypto error, ...). Idempotent.
* ``succeeded(ticket)`` gives the slot back and forgets the earlier wrong
  passwords of that user. Idempotent.
* A wrong password simply keeps the slot: that is the counted failure.

Usage in the service::

    decision = sign_limiter(current_app).acquire(user.id)
    if(not decision.allowed):
        raise SignThrottled(decision.retry_after)
    ...open the key...      # wrong password -> keep the slot
    limiter.release(decision.ticket)  /  limiter.succeeded(decision.ticket)

Counts live in the memory of this process only, like the login and unlock
limiters (README limitation 1). The clock can be replaced so tests never
sleep. This module never logs and never stores passwords, keys or names;
only integer user ids.
"""

import math
import threading
import time
from collections import OrderedDict, deque

__all__ = [
    "Decision",
    "MAX_SIGN_KEYS",
    "SIGN_LIMIT",
    "SIGN_WINDOW",
    "SignLimiter",
    "sign_limiter",
]

SIGN_LIMIT = 5
SIGN_WINDOW = 15 * 60
MAX_SIGN_KEYS = 10_000

EXTENSION_KEY = "sign_limiter"

_CREATE_LOCK = threading.Lock()


class Decision:
    """Answer of ``acquire``. ``retry_after`` is whole seconds (>= 1) when
    not allowed; ``ticket`` is set only when allowed."""

    __slots__ = ("allowed", "retry_after", "ticket")

    def __init__(self, allowed, retry_after=0, ticket=None):
        self.allowed = allowed
        self.retry_after = retry_after
        self.ticket = ticket

    def __repr__(self):
        return "Decision(allowed=%r, retry_after=%r)" % (
            self.allowed, self.retry_after,
        )


class _Ticket:
    __slots__ = ("owner", "user_id", "stamp", "spent")

    def __init__(self, owner, user_id, stamp):
        self.owner = owner
        self.user_id = user_id
        self.stamp = stamp
        self.spent = False


def _check_int(name, value):
    if(isinstance(value, bool) or not isinstance(value, int)):
        raise TypeError("%s must be an int" % name)
    if(value < 1):
        raise ValueError("%s must be at least 1" % name)


class SignLimiter:
    """Per-user sliding window of reserved slots. Thread safe."""

    def __init__(
        self,
        clock=time.monotonic,
        *,
        limit=SIGN_LIMIT,
        window=SIGN_WINDOW,
        max_keys=MAX_SIGN_KEYS,
    ):
        _check_int("limit", limit)
        _check_int("window", window)
        _check_int("max_keys", max_keys)
        self._clock = clock
        self._limit = limit
        self._window = window
        self._max_keys = max_keys
        self._lock = threading.Lock()
        # user_id -> deque of slot times, oldest first; least recently used
        # user at the front so the memory bound drops the stalest entry.
        self._events = OrderedDict()

    def __len__(self):
        with(self._lock):
            return len(self._events)

    def _prune(self, user_id, now):
        events = self._events.get(user_id)
        if(events is None):
            return None
        cutoff = now - self._window
        while(events and events[0] <= cutoff):
            events.popleft()
        if(not events):
            del self._events[user_id]
            return None
        return events

    def acquire(self, user_id):
        """Take one slot for ``user_id`` or refuse with ``retry_after``."""
        if(isinstance(user_id, bool) or not isinstance(user_id, int)):
            raise TypeError("user_id must be an int")
        with(self._lock):
            now = self._clock()
            events = self._prune(user_id, now)
            if(events is not None and len(events) >= self._limit):
                wait = events[0] + self._window - now
                return Decision(False, max(1, math.ceil(wait)))
            if(events is None):
                events = deque()
                self._events[user_id] = events
            events.append(now)
            self._events.move_to_end(user_id)
            while(len(self._events) > self._max_keys):
                self._events.popitem(last=False)
            return Decision(True, 0, _Ticket(self, user_id, now))

    def release(self, ticket):
        """Give the slot of ``ticket`` back. Calling it twice does nothing."""
        self._spend(ticket, forget_user=False)

    def succeeded(self, ticket):
        """Give the slot back and clear the user's wrong passwords."""
        self._spend(ticket, forget_user=True)

    def _spend(self, ticket, *, forget_user):
        if(not isinstance(ticket, _Ticket)):
            raise TypeError("not a SignLimiter ticket")
        with(self._lock):
            if(ticket.spent or ticket.owner is not self):
                return
            ticket.spent = True
            if(forget_user):
                self._events.pop(ticket.user_id, None)
                return
            events = self._events.get(ticket.user_id)
            if(events is None):
                return
            try:
                events.remove(ticket.stamp)
            except(ValueError):
                return
            if(not events):
                del self._events[ticket.user_id]

    def reset(self):
        """Forget everything (test fixtures)."""
        with(self._lock):
            self._events.clear()

def sign_limiter(app):
    """The one ``SignLimiter`` of ``app`` (created on first use)."""
    limiter = app.extensions.get(EXTENSION_KEY)
    if(limiter is None):
        with(_CREATE_LOCK):
            limiter = app.extensions.setdefault(EXTENSION_KEY, SignLimiter())
    return limiter