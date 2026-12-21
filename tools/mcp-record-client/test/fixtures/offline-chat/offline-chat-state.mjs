// Synthetic model only. Retain state across simulated restarts. One owner per binding.
export function fixtureState() {
  return { subscriptions: new Map(), actions: new Map(), counter: 0 };
}
const encode = (...xs) => JSON.stringify(xs);
const valid = (x) => typeof x === "string" && x.length > 0;
function subscription(state, binding) {
  const { reader, vault, channel, generation } = binding;
  if (![reader, vault, channel, generation].every(valid))
    throw Error("Invalid scope");
  const k = encode(reader, vault, channel, generation);
  if (!state.subscriptions.has(k))
    state.subscriptions.set(k, {
      version: 0,
      dirty: false,
      barrier: false,
      seq: -1,
      items: new Map(),
    });
  return state.subscriptions.get(k);
}
function candidate(binding, input) {
  const { vault, channel, reader } = binding;
  const { writer, collection, rkey, cid } = input;
  if (
    input.vault !== vault ||
    input.channel !== channel ||
    writer === reader ||
    collection !== "ink.fieldnotes.message" ||
    ![writer, rkey, cid].every(valid)
  )
    throw Error("Invalid row");
  return Object.freeze({ vault, channel, writer, collection, rkey, cid });
}
const logical = (r) => encode(r.vault, r.writer, r.collection, r.rkey);
export function hintBox({ state, binding, capability, reconcile }) {
  const { reader, vault, channel, generation } = binding;
  const slot = subscription(state, binding);
  if (typeof capability !== "symbol") throw Error("Missing capability");
  const types = [
    "defs#repoWrite",
    "defs#repoRemoved",
    "notifySpaceUpdate#spaceDeleted",
    "notifySpaceUpdate#registrationExpired",
  ].map((x) => "com.atproto.space." + x);
  function mark(barrier) {
    slot.version++;
    slot.dirty = true;
    slot.barrier ||= barrier;
  }
  let flight;
  async function scan() {
    if (!slot.dirty) return "idle";
    const v = slot.version,
      current = () => slot.version === v;
    try {
      if (
        (await reconcile({
          reader,
          vault,
          channel,
          generation,
          current,
          recheckRegistration: slot.barrier,
        })) === true &&
        current()
      ) {
        slot.dirty = false;
        slot.barrier = false;
        return "settled";
      }
    } catch {}
    return "pending";
  }
  return {
    accept(proof, event) {
      const i = types.indexOf(event?.update?.$type);
      if (proof !== capability || event?.space !== vault || i < 0) return false;
      mark(i !== 0);
      return true;
    },
    gap() {
      mark(true);
    },
    heartbeat() {
      return (flight ??= Promise.resolve()
        .then(scan)
        .finally(() => {
          flight = undefined;
        }));
    },
  };
}
export function unreadBox({ state, binding, current }) {
  binding = { ...binding };
  const slot = subscription(state, binding);
  return {
    apply({ sequence, complete, rows, current: ticket }) {
      if (
        complete !== true ||
        !Array.isArray(rows) ||
        !Number.isSafeInteger(sequence) ||
        sequence < 0 ||
        sequence < slot.seq ||
        current() !== true ||
        ticket() !== true
      )
        return false;
      const next = new Map();
      for (const input of rows) {
        const row = candidate(binding, input),
          k = logical(row),
          old = slot.items.get(k);
        if (next.has(k) || (sequence === slot.seq && old?.row.cid !== row.cid))
          return false;
        next.set(k, { row, seen: old?.seen === true });
      }
      if (
        (sequence === slot.seq && next.size !== slot.items.size) ||
        ticket() !== true ||
        current() !== true
      )
        return false;
      slot.items = next;
      slot.seq = sequence;
      return true;
    },
    unread() {
      if (current() !== true) throw Error("Access unavailable");
      return [...slot.items.values()]
        .filter((x) => !x.seen)
        .map((x) => ({ ...x.row }));
    },
    markRead(input) {
      const row = candidate(binding, input),
        item = slot.items.get(logical(row));
      if (!item || item.seen || row.cid !== item.row.cid || current() !== true)
        return false;
      item.seen = true;
      return true;
    },
  };
}
export function actionBox({ state, binding, current, verify = () => false }) {
  binding = { ...binding };
  subscription(state, binding);
  const key = (row) => encode(binding.reader, logical(row));
  const owns = (c) =>
    c.reader === binding.reader &&
    c.row.vault === binding.vault &&
    c.row.channel === binding.channel &&
    c.generation === binding.generation;
  return {
    async run(input, effect) {
      const row = candidate(binding, input);
      if (current(row) !== true) return "stale";
      const k = key(row),
        prior = state.actions.get(k);
      if (prior) return prior.done ? "duplicate" : "uncertain";
      const claim = {
        reader: binding.reader,
        generation: binding.generation,
        row,
        id: "synthetic-" + ++state.counter,
        done: false,
      };
      state.actions.set(k, claim);
      try {
        if (
          current(row) === true &&
          (await effect(claim.id)) === true &&
          current(row) === true
        ) {
          claim.done = true;
          return "completed";
        }
      } catch {}
      return "uncertain";
    },
    pending() {
      return [...state.actions.values()]
        .filter((c) => owns(c) && !c.done && current(c.row) === true)
        .map((c) => ({ id: c.id, row: { ...c.row } }));
    },
    confirm(id, input) {
      const row = candidate(binding, input),
        c = state.actions.get(key(row));
      if (
        !c ||
        !owns(c) ||
        c.id !== id ||
        c.row.cid !== row.cid ||
        c.done ||
        current(row) !== true ||
        verify(id, row) !== true ||
        current(row) !== true
      )
        return false;
      c.done = true;
      return true;
    },
  };
}
