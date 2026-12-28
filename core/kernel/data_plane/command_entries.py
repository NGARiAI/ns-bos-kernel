"""Which pin, card check, role change and reactivation lines of the audit log
count, in one place so that every reader agrees.

A line of these four actions that carries a MAC counts. Once a store has one
(its cut-over for that action), or the kernel has written the keyed
`command_entries_keyed` entry that lists the action, a line of that action
with no MAC counts for nothing, and a keyed line whose MAC an earlier line
already carried counts for nothing as well, so a copied line neither forges
nor denies. A line written before the cut-over counts as it was written.

A keyed marker may also say `card_proofs`: after it, a pin or card check line
that claims possession counts for it only with a card proof that verifies
(pinning.py), and a line before it counts as it was written.

Whether a MAC checks is decided by the reader that loaded the entries: a keyed
read drops a line whose MAC does not check, and a read with no key sees a line
as keyed when it has a `mac` field."""

from collections.abc import Iterable, Iterator

PINNED = "operator_pinned"
CARD_CHECKED = "operator_card_checked"
ROLES_CHANGED = "roles_changed"
REACTIVATED = "operator_reactivated"
KEYED_COMMAND_ACTIONS = frozenset({PINNED, CARD_CHECKED, ROLES_CHANGED, REACTIVATED})
MARKER = "command_entries_keyed"
# What the marker lists, in the order it is written.
MARKER_ACTIONS = sorted(KEYED_COMMAND_ACTIONS)

# The marker's detail that says a card's signed proof is required from here on.
CARD_PROOFS = "card_proofs"

COUNTS = "counts"
KEYLESS = "keyless"  # no MAC after the action's cut-over
COPY = "copy"  # a MAC an earlier line carried, or one that is not a MAC


def keyed(entry: dict) -> bool:
    return isinstance(entry, dict) and "mac" in entry


def listed(entry: dict) -> frozenset:
    """The actions a keyed marker entry lists, or none."""
    details = entry.get("details")
    actions = details.get("actions") if isinstance(details, dict) else None
    if not isinstance(actions, list):
        return frozenset()
    return frozenset(a for a in actions if isinstance(a, str)) & KEYED_COMMAND_ACTIONS


def requires_proofs(entry: dict) -> bool:
    """Whether a keyed marker entry says that a pin or card check claiming
    possession needs a card proof that verifies."""
    details = entry.get("details")
    return (
        entry.get("action") == MARKER
        and keyed(entry)
        and isinstance(details, dict)
        and details.get(CARD_PROOFS) is True
    )


def cut_after(cut: frozenset, entry: dict) -> frozenset:
    """The actions cut over once this entry, whose MAC the caller has found
    to hold, is read."""
    action = entry.get("action")
    if action == MARKER:
        return cut | listed(entry)
    if action in KEYED_COMMAND_ACTIONS:
        return cut | {action}
    return cut


def lacks_mac_after_cut(cut: frozenset, entry: dict) -> bool:
    """Whether entry is a line of these actions with no MAC after the
    action's cut-over."""
    action = entry.get("action")
    return action in KEYED_COMMAND_ACTIONS and not keyed(entry) and action in cut


class Cut:
    """The cut-over of each action and the MACs seen, as entries are read in
    log order."""

    def __init__(self) -> None:
        self.cut: frozenset = frozenset()
        self.macs: set[str] = set()
        # whether a marker has said that a card proof is required
        self.proofs = False

    def step(self, entry: dict) -> str:
        """COUNTS, KEYLESS or COPY for entry, then take it in."""
        action = entry.get("action")
        if action == MARKER:
            if keyed(entry):
                self.cut = cut_after(self.cut, entry)
                self.proofs = self.proofs or requires_proofs(entry)
            return COUNTS
        if action not in KEYED_COMMAND_ACTIONS:
            return COUNTS
        if not keyed(entry):
            return KEYLESS if action in self.cut else COUNTS
        mac = entry["mac"]
        if not isinstance(mac, str) or mac in self.macs:
            return COPY
        self.macs.add(mac)
        self.cut = cut_after(self.cut, entry)
        return COUNTS


def counted_at(entries: Iterable[dict]) -> Iterator[tuple[int, dict]]:
    """(position, entry) for each entry that counts, in log order. Entries
    of other actions all count."""
    cut = Cut()
    for index, entry in enumerate(entries):
        if cut.step(entry) == COUNTS:
            yield index, entry


def counted(entries: Iterable[dict]) -> Iterator[dict]:
    """Each entry that counts, in log order."""
    for _, entry in counted_at(entries):
        yield entry
