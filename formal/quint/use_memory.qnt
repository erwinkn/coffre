// 0.16 UseCacheMachine (packages/vault/src/use-cache.ts).
// Models in-isolate short memory, outage fallback spares, read ordering,
// generation fencing on invalidation/refusal, retirement of refused shapes,
// and person-reveal non-caching.
module use_memory {
  type Purpose = Use | Reveal
  type Entry = { present: bool, at: int, order: int, generation: int, used: bool, rememberable: bool }
  type InFlight = { active: bool, shape: str, purpose: Purpose, at: int, order: int, generation: int, rememberable: bool, used: bool }

  const Shapes: Set[str]
  const Readers: Set[str]
  const TTL: int
  const OutageTTL: int
  const DownWindow: int
  const MaxClock: int
  const CheckOrder: bool        // false: stale reads can overwrite newer reads or retired refusals
  const CheckGen: bool          // false: reads from an invalidated generation can populate the cache
  const RetireOnRefuse: bool    // false: refusals do not record retired order against in-flight reads
  const BlockPersonReveal: bool // false: unrememberable person reveals can be cached
  const CheckOutageWindow: bool // false: outage spares ignore OutageTTL expiry

  var clock: int
  var generation: int
  var readOrder: int
  var downAt: int
  var cache: str -> Entry
  var retiredOrder: str -> int
  var ghostRetired: str -> int
  var inFlight: str -> InFlight
  var unlogged: int
  var badPersonCache: bool
  var badStaleWrite: bool
  var badGenWrite: bool
  var badOutageSpare: bool

  pure def emptyEntry: Entry = { present: false, at: 0, order: 0, generation: 0, used: false, rememberable: true }
  pure def idleFlight: InFlight = { active: false, shape: "", purpose: Use, at: 0, order: 0, generation: 0, rememberable: true, used: false }

  pure def keptFor(used: bool): int =
    if (used and OutageTTL > TTL) OutageTTL else TTL

  def within(at: int, span: int): bool = clock >= at and clock < at + span

  action init = all {
    clock' = 0,
    generation' = 0,
    readOrder' = 0,
    downAt' = -100,
    cache' = Shapes.mapBy(_ => emptyEntry),
    retiredOrder' = Shapes.mapBy(_ => 0),
    ghostRetired' = Shapes.mapBy(_ => 0),
    inFlight' = Readers.mapBy(_ => idleFlight),
    unlogged' = 0,
    badPersonCache' = false,
    badStaleWrite' = false,
    badGenWrite' = false,
    badOutageSpare' = false,
  }

  action beginRead(r: str, s: str, purpose: Purpose, rememberable: bool, used: bool): bool = {
    val nextOrder = readOrder + 1
    all {
      not(inFlight.get(r).active),
      purpose == Use implies rememberable,
      purpose == Reveal implies not(used),
      readOrder' = nextOrder,
      inFlight' = inFlight.set(r, {
        active: true,
        shape: s,
        purpose: purpose,
        at: clock,
        order: nextOrder,
        generation: generation,
        rememberable: rememberable,
        used: used,
      }),
      clock' = clock, generation' = generation, downAt' = downAt, cache' = cache,
      retiredOrder' = retiredOrder, ghostRetired' = ghostRetired, unlogged' = unlogged,
      badPersonCache' = badPersonCache, badStaleWrite' = badStaleWrite,
      badGenWrite' = badGenWrite, badOutageSpare' = badOutageSpare,
    }
  }

  action completeRead(r: str): bool = {
    val f = inFlight.get(r)
    val prev = cache.get(f.shape)
    val retOrd = retiredOrder.get(f.shape)
    val trueRetOrd = ghostRetired.get(f.shape)
    val stale = (prev.present and prev.order > f.order) or (retOrd > f.order)
    val trueStale = (prev.present and prev.order > f.order) or (trueRetOrd > f.order)
    val genMismatch = f.generation != generation
    val blockedByOrder = CheckOrder and stale
    val blockedByGen = CheckGen and genMismatch
    val allowStore = keptFor(f.used) > 0 and (not(BlockPersonReveal) or f.rememberable)
    val willWrite = not(blockedByOrder) and not(blockedByGen) and allowStore
    val evictOldOnGen = not(blockedByOrder) and blockedByGen and prev.present and prev.order < f.order
    val retireNonStore = not(blockedByOrder) and not(blockedByGen) and not(allowStore) and OutageTTL > 0 and (prev.present or f.purpose == Use)
    val nextEntry =
      if (willWrite) { present: true, at: f.at, order: f.order, generation: f.generation, used: f.used, rememberable: f.rememberable }
      else if (evictOldOnGen or (not(blockedByOrder) and not(blockedByGen) and not(allowStore))) emptyEntry
      else prev
    all {
      f.active,
      inFlight' = inFlight.set(r, idleFlight),
      cache' = cache.set(f.shape, nextEntry),
      generation' = if (evictOldOnGen) generation + 1 else generation,
      retiredOrder' = if (RetireOnRefuse and retireNonStore) retiredOrder.set(f.shape, f.order) else retiredOrder,
      ghostRetired' = if (retireNonStore) ghostRetired.set(f.shape, f.order) else ghostRetired,
      badPersonCache' = (badPersonCache or (willWrite and not(f.rememberable))),
      badStaleWrite' = (badStaleWrite or (willWrite and trueStale)),
      badGenWrite' = (badGenWrite or (willWrite and genMismatch)),
      clock' = clock, readOrder' = readOrder, downAt' = downAt, unlogged' = unlogged, badOutageSpare' = badOutageSpare,
    }
  }

  action refuseShape(s: str): bool = all {
    cache' = cache.set(s, emptyEntry),
    generation' = generation + 1,
    retiredOrder' = if (RetireOnRefuse and OutageTTL > 0) retiredOrder.set(s, readOrder) else retiredOrder,
    ghostRetired' = if (OutageTTL > 0) ghostRetired.set(s, readOrder) else ghostRetired,
    clock' = clock, readOrder' = readOrder, downAt' = downAt, inFlight' = inFlight, unlogged' = unlogged,
    badPersonCache' = badPersonCache, badStaleWrite' = badStaleWrite, badGenWrite' = badGenWrite, badOutageSpare' = badOutageSpare,
  }

  action invalidateAll: bool = all {
    cache' = Shapes.mapBy(_ => emptyEntry),
    generation' = generation + 1,
    clock' = clock, readOrder' = readOrder, downAt' = downAt, retiredOrder' = retiredOrder, ghostRetired' = ghostRetired, inFlight' = inFlight, unlogged' = unlogged,
    badPersonCache' = badPersonCache, badStaleWrite' = badStaleWrite, badGenWrite' = badGenWrite, badOutageSpare' = badOutageSpare,
  }

  action markDownAndLookup(s: str, purpose: Purpose): bool = {
    val kept = cache.get(s)
    val windowOk = not(CheckOutageWindow) or within(kept.at, OutageTTL)
    val servedSpare = purpose == Use and kept.present and kept.used and windowOk
    all {
      downAt' = clock,
      unlogged' = if (servedSpare) unlogged + 1 else unlogged,
      badOutageSpare' = (badOutageSpare or (servedSpare and not(within(kept.at, OutageTTL)))),
      clock' = clock, generation' = generation, readOrder' = readOrder, cache' = cache,
      retiredOrder' = retiredOrder, ghostRetired' = ghostRetired, inFlight' = inFlight,
      badPersonCache' = badPersonCache, badStaleWrite' = badStaleWrite, badGenWrite' = badGenWrite,
    }
  }

  action markUp: bool = all {
    downAt' = -100,
    clock' = clock, generation' = generation, readOrder' = readOrder, cache' = cache,
    retiredOrder' = retiredOrder, ghostRetired' = ghostRetired, inFlight' = inFlight, unlogged' = unlogged,
    badPersonCache' = badPersonCache, badStaleWrite' = badStaleWrite, badGenWrite' = badGenWrite, badOutageSpare' = badOutageSpare,
  }

  action tick: bool = all {
    clock < MaxClock,
    clock' = clock + 1,
    generation' = generation, readOrder' = readOrder, downAt' = downAt, cache' = cache,
    retiredOrder' = retiredOrder, ghostRetired' = ghostRetired, inFlight' = inFlight, unlogged' = unlogged,
    badPersonCache' = badPersonCache, badStaleWrite' = badStaleWrite, badGenWrite' = badGenWrite, badOutageSpare' = badOutageSpare,
  }

  action step = any {
    nondet r = Readers.oneOf()
    nondet s = Shapes.oneOf()
    nondet p = Set(Use, Reveal).oneOf()
    nondet rem = Set(true, false).oneOf()
    nondet used = Set(true, false).oneOf()
    beginRead(r, s, p, rem, used),
    nondet r = Readers.oneOf()
    completeRead(r),
    nondet s = Shapes.oneOf()
    refuseShape(s),
    invalidateAll,
    nondet s = Shapes.oneOf()
    nondet p = Set(Use, Reveal).oneOf()
    markDownAndLookup(s, p),
    markUp,
    tick,
  }

  val neverCachesUnrememberable = not(badPersonCache) and Shapes.forall(s => not(cache.get(s).present) or cache.get(s).rememberable)
  val noStaleOverwrite = not(badStaleWrite)
  val noGenerationResurrection = not(badGenWrite)
  val outageSpareValid = not(badOutageSpare)
  val safe = neverCachesUnrememberable and noStaleOverwrite and noGenerationResurrection and outageSpareValid
}

module useMemorySound {
  import use_memory(
    Shapes = Set("s1", "s2"), Readers = Set("r1", "r2"),
    TTL = 2, OutageTTL = 4, DownWindow = 2, MaxClock = 7,
    CheckOrder = true, CheckGen = true, RetireOnRefuse = true, BlockPersonReveal = true, CheckOutageWindow = true
  ).*
}

module noOrderCheck {
  import use_memory(
    Shapes = Set("s1", "s2"), Readers = Set("r1", "r2"),
    TTL = 2, OutageTTL = 4, DownWindow = 2, MaxClock = 7,
    CheckOrder = false, CheckGen = true, RetireOnRefuse = true, BlockPersonReveal = true, CheckOutageWindow = true
  ).*
}

module noGenCheck {
  import use_memory(
    Shapes = Set("s1", "s2"), Readers = Set("r1", "r2"),
    TTL = 2, OutageTTL = 4, DownWindow = 2, MaxClock = 7,
    CheckOrder = true, CheckGen = false, RetireOnRefuse = true, BlockPersonReveal = true, CheckOutageWindow = true
  ).*
}

module noRetireOnRefuse {
  import use_memory(
    Shapes = Set("s1", "s2"), Readers = Set("r1", "r2"),
    TTL = 0, OutageTTL = 4, DownWindow = 2, MaxClock = 7,
    CheckOrder = true, CheckGen = true, RetireOnRefuse = false, BlockPersonReveal = true, CheckOutageWindow = true
  ).*
}

module cachePersonReveal {
  import use_memory(
    Shapes = Set("s1", "s2"), Readers = Set("r1", "r2"),
    TTL = 2, OutageTTL = 4, DownWindow = 2, MaxClock = 7,
    CheckOrder = true, CheckGen = true, RetireOnRefuse = true, BlockPersonReveal = false, CheckOutageWindow = true
  ).*
}

module staleOutageSpare {
  import use_memory(
    Shapes = Set("s1", "s2"), Readers = Set("r1", "r2"),
    TTL = 2, OutageTTL = 4, DownWindow = 2, MaxClock = 7,
    CheckOrder = true, CheckGen = true, RetireOnRefuse = true, BlockPersonReveal = true, CheckOutageWindow = false
  ).*
}
