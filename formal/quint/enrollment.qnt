// 0.16 workload enrollment under optimistic read-set CAS (packages/vault/src/ops/enrollment.ts,
// workloads.ts, freezes.ts). Models enrollment code minting (bounded by minter's holdings),
// promotion/supersession, 2*replicas capacity, binding freeze/lift fence against stale
// tripwire contention checks, and single authoritative DB clock.
module enrollment {
  type Code = { minted: bool, scope: Set[str], expiresAt: int, superseded: bool }
  type Root = { admitted: bool, code: str, createdAt: int, expiresAt: int, revoked: bool }
  type PendingTrip = { active: bool, code: str, seenFence: int, seenLiftAt: int, contended: bool }

  const Codes: Set[str]
  const Roots: Set[str]
  const Scopes: Set[str]
  const Replicas: int
  const CodeTTL: int
  const RootTTL: int
  const MaxClock: int
  const CheckCapacity: bool      // false: signin ignores 2*Replicas live root cap
  const CheckLiftFence: bool     // false: tripwire commits even after an Owner lift moved fenceId
  const CheckMinterBound: bool   // false: mint ignores minter's current holdings
  const CheckFrozen: bool        // false: signin admits while binding is frozen
  const CheckSuperseded: bool    // false: signin admits on a superseded code

  var clock: int
  var minterHolds: Set[str]
  var frozen: bool
  var fenceId: int
  var liftAt: int
  var codes: str -> Code
  var roots: str -> Root
  var trip: PendingTrip
  var badCap: bool
  var badMinter: bool
  var badStaleFreeze: bool
  var badFrozenAdmit: bool
  var badSupersede: bool

  def liveRootsOf(c: str): Set[str] =
    Roots.filter(r => {
      val row = roots.get(r)
      row.admitted and row.code == c and not(row.revoked) and row.expiresAt > clock
    })

  def contendedRootsOf(c: str, since: int): bool =
    Roots.filter(r => {
      val row = roots.get(r)
      row.admitted and row.code == c and row.createdAt >= since and row.expiresAt > since
    }).size() > Replicas

  action init = all {
    clock' = 0,
    minterHolds' = Scopes,
    frozen' = false,
    fenceId' = 0,
    liftAt' = -1,
    codes' = Codes.mapBy(_ => { minted: false, scope: Set(), expiresAt: 0, superseded: false }),
    roots' = Roots.mapBy(_ => { admitted: false, code: "", createdAt: 0, expiresAt: 0, revoked: false }),
    trip' = { active: false, code: "", seenFence: 0, seenLiftAt: -1, contended: false },
    badCap' = false,
    badMinter' = false,
    badStaleFreeze' = false,
    badFrozenAdmit' = false,
    badSupersede' = false,
  }

  action mint(c: str, wanted: Set[str]): bool = {
    val row = codes.get(c)
    val granted = if (CheckMinterBound) wanted.intersect(minterHolds) else wanted
    all {
      not(row.minted),
      wanted.size() > 0,
      codes' = codes.set(c, { minted: true, scope: granted, expiresAt: clock + CodeTTL, superseded: false }),
      badMinter' = (badMinter or not(granted.subseteq(minterHolds))),
      clock' = clock, minterHolds' = minterHolds, frozen' = frozen, fenceId' = fenceId, liftAt' = liftAt,
      roots' = roots, trip' = trip, badCap' = badCap, badStaleFreeze' = badStaleFreeze,
      badFrozenAdmit' = badFrozenAdmit, badSupersede' = badSupersede,
    }
  }

  action narrowMinter(s: str): bool = all {
    minterHolds.contains(s),
    minterHolds.size() > 1,
    minterHolds' = minterHolds.exclude(Set(s)),
    clock' = clock, frozen' = frozen, fenceId' = fenceId, liftAt' = liftAt,
    codes' = codes, roots' = roots, trip' = trip,
    badCap' = badCap, badMinter' = badMinter, badStaleFreeze' = badStaleFreeze,
    badFrozenAdmit' = badFrozenAdmit, badSupersede' = badSupersede,
  }

  action promote(c: str): bool = {
    val row = codes.get(c)
    all {
      row.minted,
      not(row.superseded),
      row.expiresAt > clock,
      codes' = Codes.mapBy(other => {
        val prev = codes.get(other)
        if (other != c and prev.minted and not(prev.superseded)) { ...prev, superseded: true } else prev
      }),
      clock' = clock, minterHolds' = minterHolds, frozen' = frozen, fenceId' = fenceId, liftAt' = liftAt,
      roots' = roots, trip' = trip,
      badCap' = badCap, badMinter' = badMinter, badStaleFreeze' = badStaleFreeze,
      badFrozenAdmit' = badFrozenAdmit, badSupersede' = badSupersede,
    }
  }

  action signin(r: str, c: str): bool = {
    val code = codes.get(c)
    val root = roots.get(r)
    val liveCount = liveRootsOf(c).size()
    val allowed = and {
      code.minted,
      code.expiresAt > clock,
      not(CheckFrozen) or not(frozen),
      not(CheckSuperseded) or not(code.superseded),
      not(CheckCapacity) or liveCount < 2 * Replicas,
    }
    all {
      not(root.admitted),
      allowed,
      roots' = roots.set(r, {
        admitted: true,
        code: c,
        createdAt: clock,
        expiresAt: if (clock + RootTTL < code.expiresAt) clock + RootTTL else code.expiresAt,
        revoked: false,
      }),
      badCap' = (badCap or (liveCount >= 2 * Replicas)),
      badFrozenAdmit' = (badFrozenAdmit or frozen),
      badSupersede' = (badSupersede or code.superseded),
      clock' = clock, minterHolds' = minterHolds, frozen' = frozen, fenceId' = fenceId, liftAt' = liftAt,
      codes' = codes, trip' = trip, badMinter' = badMinter, badStaleFreeze' = badStaleFreeze,
    }
  }

  action revokeRoot(r: str): bool = {
    val root = roots.get(r)
    all {
      root.admitted,
      not(root.revoked),
      root.expiresAt > clock,
      roots' = roots.set(r, { ...root, revoked: true }),
      clock' = clock, minterHolds' = minterHolds, frozen' = frozen, fenceId' = fenceId, liftAt' = liftAt,
      codes' = codes, trip' = trip,
      badCap' = badCap, badMinter' = badMinter, badStaleFreeze' = badStaleFreeze,
      badFrozenAdmit' = badFrozenAdmit, badSupersede' = badSupersede,
    }
  }

  action tripRead(c: str): bool = {
    val code = codes.get(c)
    all {
      not(trip.active),
      code.minted,
      not(frozen),
      contendedRootsOf(c, liftAt),
      trip' = { active: true, code: c, seenFence: fenceId, seenLiftAt: liftAt, contended: true },
      clock' = clock, minterHolds' = minterHolds, frozen' = frozen, fenceId' = fenceId, liftAt' = liftAt,
      codes' = codes, roots' = roots,
      badCap' = badCap, badMinter' = badMinter, badStaleFreeze' = badStaleFreeze,
      badFrozenAdmit' = badFrozenAdmit, badSupersede' = badSupersede,
    }
  }

  action tripCommit: bool = {
    val sameFence = not(CheckLiftFence) or (trip.seenFence == fenceId)
    val commits = trip.contended and not(frozen) and sameFence
    all {
      trip.active,
      trip' = { active: false, code: "", seenFence: 0, seenLiftAt: -1, contended: false },
      frozen' = if (commits) true else frozen,
      fenceId' = if (commits) fenceId + 1 else fenceId,
      badStaleFreeze' = (badStaleFreeze or (commits and trip.seenFence != fenceId)),
      clock' = clock, minterHolds' = minterHolds, liftAt' = liftAt,
      codes' = codes, roots' = roots,
      badCap' = badCap, badMinter' = badMinter, badFrozenAdmit' = badFrozenAdmit, badSupersede' = badSupersede,
    }
  }

  action freezeBinding: bool = all {
    not(frozen),
    frozen' = true,
    fenceId' = fenceId + 1,
    clock' = clock, minterHolds' = minterHolds, liftAt' = liftAt,
    codes' = codes, roots' = roots, trip' = trip,
    badCap' = badCap, badMinter' = badMinter, badStaleFreeze' = badStaleFreeze,
    badFrozenAdmit' = badFrozenAdmit, badSupersede' = badSupersede,
  }

  action unfreezeBinding: bool = all {
    frozen,
    frozen' = false,
    fenceId' = fenceId + 1,
    liftAt' = clock,
    clock' = clock, minterHolds' = minterHolds,
    codes' = codes, roots' = roots, trip' = trip,
    badCap' = badCap, badMinter' = badMinter, badStaleFreeze' = badStaleFreeze,
    badFrozenAdmit' = badFrozenAdmit, badSupersede' = badSupersede,
  }

  action tick: bool = all {
    clock < MaxClock,
    clock' = clock + 1,
    minterHolds' = minterHolds, frozen' = frozen, fenceId' = fenceId, liftAt' = liftAt,
    codes' = codes, roots' = roots, trip' = trip,
    badCap' = badCap, badMinter' = badMinter, badStaleFreeze' = badStaleFreeze,
    badFrozenAdmit' = badFrozenAdmit, badSupersede' = badSupersede,
  }

  action step = any {
    nondet c = Codes.oneOf()
    nondet s = Scopes.oneOf()
    mint(c, Set(s)),
    nondet s = Scopes.oneOf()
    narrowMinter(s),
    nondet c = Codes.oneOf()
    promote(c),
    nondet r = Roots.oneOf()
    nondet c = Codes.oneOf()
    signin(r, c),
    nondet r = Roots.oneOf()
    revokeRoot(r),
    nondet c = Codes.oneOf()
    tripRead(c),
    tripCommit,
    freezeBinding,
    unfreezeBinding,
    tick,
  }

  val capacityHolds = not(badCap) and Codes.forall(c => liveRootsOf(c).size() <= 2 * Replicas)
  val minterBoundHolds = not(badMinter)
  val noStaleFreezeAfterLift = not(badStaleFreeze)
  val noAdmitWhileFrozen = not(badFrozenAdmit)
  val noAdmitSuperseded = not(badSupersede)
  val safe = capacityHolds and minterBoundHolds and noStaleFreezeAfterLift and noAdmitWhileFrozen and noAdmitSuperseded
}

module enrollmentSound {
  import enrollment(
    Codes = Set("c1", "c2"), Roots = Set("r1", "r2", "r3"), Scopes = Set("s1", "s2"),
    Replicas = 1, CodeTTL = 5, RootTTL = 3, MaxClock = 6,
    CheckCapacity = true, CheckLiftFence = true, CheckMinterBound = true, CheckFrozen = true, CheckSuperseded = true
  ).*
}

module noCapacity {
  import enrollment(
    Codes = Set("c1", "c2"), Roots = Set("r1", "r2", "r3"), Scopes = Set("s1", "s2"),
    Replicas = 1, CodeTTL = 5, RootTTL = 3, MaxClock = 6,
    CheckCapacity = false, CheckLiftFence = true, CheckMinterBound = true, CheckFrozen = true, CheckSuperseded = true
  ).*
}

module noLiftFence {
  import enrollment(
    Codes = Set("c1", "c2"), Roots = Set("r1", "r2", "r3"), Scopes = Set("s1", "s2"),
    Replicas = 1, CodeTTL = 5, RootTTL = 3, MaxClock = 6,
    CheckCapacity = true, CheckLiftFence = false, CheckMinterBound = true, CheckFrozen = true, CheckSuperseded = true
  ).*
}

module noMinterBound {
  import enrollment(
    Codes = Set("c1", "c2"), Roots = Set("r1", "r2", "r3"), Scopes = Set("s1", "s2"),
    Replicas = 1, CodeTTL = 5, RootTTL = 3, MaxClock = 6,
    CheckCapacity = true, CheckLiftFence = true, CheckMinterBound = false, CheckFrozen = true, CheckSuperseded = true
  ).*
}

module noFreezeCheck {
  import enrollment(
    Codes = Set("c1", "c2"), Roots = Set("r1", "r2", "r3"), Scopes = Set("s1", "s2"),
    Replicas = 1, CodeTTL = 5, RootTTL = 3, MaxClock = 6,
    CheckCapacity = true, CheckLiftFence = true, CheckMinterBound = true, CheckFrozen = false, CheckSuperseded = true
  ).*
}

module noSupersedeCheck {
  import enrollment(
    Codes = Set("c1", "c2"), Roots = Set("r1", "r2", "r3"), Scopes = Set("s1", "s2"),
    Replicas = 1, CodeTTL = 5, RootTTL = 3, MaxClock = 6,
    CheckCapacity = true, CheckLiftFence = true, CheckMinterBound = true, CheckFrozen = true, CheckSuperseded = false
  ).*
}
