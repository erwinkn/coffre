import Lean.Data.Json
import Coffre

/-!
# The oracle

Reads one JSON case a line on stdin, as `scripts/formal-lean.ts` writes them,
answers each with the model, one JSON line on stdout. A case names the
function it asks about (`op`) and its arguments in the TypeScript's own
shapes, so the driver passes them as the code takes them.
-/

open Lean Coffre

abbrev Parse := Except String

/-! A field the code reads as optional may be absent or null; one it needs is an error when absent, as the code would
fail on it, so a case the code could not take never passes for one the model answers. -/

/-- An optional field: null when absent. -/
def field (j : Json) (k : String) : Json := (j.getObjVal? k).toOption.getD Json.null

/-- A field the code needs: present and not null. -/
def req (j : Json) (k : String) : Parse Json :=
  match j.getObjVal? k with
  | .ok v => if v.isNull then throw s!"{k} is null" else pure v
  | .error _ => throw s!"{k} is missing"

/-- A field the code reads null or not, but never absent (an absent `environmentId` is neither kind of grant). -/
def present (j : Json) (k : String) : Parse Json :=
  match j.getObjVal? k with
  | .ok v => pure v
  | .error _ => throw s!"{k} is missing"

def str (j : Json) : Parse String := j.getStr?

def optStr (j : Json) : Parse (Option String) :=
  if j.isNull then pure none else some <$> j.getStr?

/-- An optional flag: false when absent, as `=== true` reads it. -/
def flag (j : Json) : Parse Bool := if j.isNull then pure false else j.getBool?

def list (j : Json) : Parse (List Json) := (·.toList) <$> j.getArr?

def entries (j : Json) : Parse (List (String × Json)) :=
  match j with
  | .obj kvs => pure (kvs.toList.map fun ⟨k, v⟩ => (k, v))
  | _ => throw "expected an object"

def permission (j : Json) : Parse Permission := do
  let s ← str j
  match Permission.ofName? s with
  | some p => pure p
  | none => throw s!"no permission {s}"

def permissions (j : Json) : Parse (List Permission) := do (← list j).mapM permission

def roleDef (j : Json) : Parse RoleDef := do
  pure ⟨← permissions (← req j "permissions"), ← permissions (← req j "protected")⟩

def columns (j : Json) : Parse RoleDef := do
  pure ⟨← permissions (← req j "normal"), ← permissions (← req j "protected")⟩

def table {α} (f : Json → Parse α) (j : Json) : Parse (Table α) := do
  (← entries j).mapM fun (k, v) => do pure (k, ← f v)

/-- A holder's policy: `DEFAULT_POLICY` when it has none, as `holder.policy ?? DEFAULT_POLICY` reads it. -/
def policy (j : Json) : Parse Policy := do
  if j.isNull then return defaultPolicy
  let protectedIn ← table (fun v => do
    (← list v).mapM fun e => do pure (← str (← req e "environmentId"), ← optStr (field e "slug"))) (← req j "protectedIn")
  pure ⟨← table roleDef (← req j "roles"), ← table roleDef (← req j "instanceRoles"),
    ← (← list (← req j "protected")).mapM str, protectedIn⟩

def filter (j : Json) : Parse Filter :=
  if j == Json.str "all" then pure .all
  else match j.getObjVal? "only", j.getObjVal? "except" with
    | .ok xs, _ => do pure (.only (← (← list xs).mapM str))
    | _, .ok xs => do pure (.except (← (← list xs).mapM str))
    | _, _ => throw "a filter is all, only or except"

def scope (j : Json) : Parse Scope := do pure ⟨← filter (← req j "projects"), ← filter (← req j "environments")⟩

def place (j : Json) : Parse Place := do
  let project ← str (← req j "projectId")
  match ← optStr (field j "environmentId") with
  | none => pure ⟨project, none⟩
  | some env => pure ⟨project, some (env, ← optStr (field j "environmentSlug"))⟩

def grant (j : Json) : Parse Grant := do
  pure ⟨⟨← optStr (← present j "projectId"), ← optStr (← present j "environmentId")⟩, ← str (← req j "role")⟩

/-- A grant's `reads`: `"*"`, or a list of key IDs. -/
def reads (j : Json) : Parse (Option Reads) :=
  if j.isNull then pure none
  else if j == Json.str "*" then pure (some .all)
  else do pure (some (.keys (← (← list j).mapM str)))

def scopeGrant (j : Json) : Parse ScopeGrant := do
  let perms := field j "permissions"
  let sens := field j "sensitive"
  pure { project := ← optStr (← present j "projectId"), env := ← optStr (← present j "environmentId"), role := ← str (← req j "role"),
         cols := ← if perms.isNull then pure none else some <$> columns perms,
         sensitive := ← if sens.isNull then pure none else some <$> sens.getBool?,
         reads := ← reads (field j "reads") }

def holdings (j : Json) : Parse Holdings := do
  let cred := field j "credentialScope"
  let kind ← optStr (field j "kind")
  pure { role := ← str (← req j "role"), scope := ← scope (← req j "scope"), grants := ← (← list (← req j "grants")).mapM grant,
         cred := ← if cred.isNull then pure none else some <$> (← list cred).mapM scopeGrant,
         policy := ← policy (field j "policy"), service := ← flag (field j "service"), workload := kind == some "workload" }

def optScope (j : Json) : Parse (Option Scope) := if j.isNull then pure none else some <$> scope j

def optDef (j : Json) : Parse (Option RoleDef) := if j.isNull then pure none else some <$> roleDef j

def account (j : Json) : Parse ServiceAccount := do
  let grants ← (← list (← req j "grants")).mapM fun g => do pure (← str (← req g "role"), ← place (← req g "place"))
  pure ⟨grants, ← optStr (field j "admittedBy")⟩

def jsonPerms (ps : List Permission) : Json := Json.arr (ps.map (Json.str ·.name)).toArray

def jsonGrant (g : ScopeGrant) : Json :=
  Json.mkObj ([("projectId", match g.project with | some p => Json.str p | none => Json.null), ("environmentId", match g.env with | some e => Json.str e | none => Json.null),
    ("role", Json.str g.role)] ++
    (match g.cols with
      | some c => [("permissions", Json.mkObj [("normal", jsonPerms c.normal), ("protected", jsonPerms c.prot)])]
      | none => []) ++
    (match g.sensitive with | some b => [("sensitive", Json.bool b)] | none => []) ++
    (match g.reads with
      | some .all => [("reads", Json.str "*")]
      | some (.keys ids) => [("reads", Json.arr (ids.map Json.str).toArray)]
      | none => []))

def aadCtx (j : Json) : Parse Envelope.Ctx := do
  pure ⟨← str (field j "projectId"), ← str (field j "environmentId"), ← str (field j "secretId"),
    ← optStr (field j "owner"), ← flag (field j "sensitive"), ← flag (field j "plain"),
    ← if (field j "version").isNull then pure none else some <$> (field j "version").getNat?⟩

/-- Hashes in a proof name contiguous ranges of numbered leaves. The driver
looks them up by digest, independently of the verifier's decision. -/
def rangeTerm (j : Json) : Parse Log.Hash := do
  let start ← (← req j "start").getNat?
  let count ← (← req j "count").getNat?
  return Log.treeHash (List.range' start count)

def jsonHash : Log.Hash → Json
  | .empty => .null
  | .leaf x => toJson x
  | .node a b => .arr #[jsonHash a, jsonHash b]

def logCase (op : String) (j : Json) : Parse Json := do
  let m ← (← req j "m").getNat?
  let n ← (← req j "n").getNat?
  match op with
  | "tileOf" =>
    let a := Log.tileOf m n
    return toJson [a.level, a.index, a.offset, a.count]
  | "treeHash" =>
    let xs := List.range n
    let edge := Log.append (Log.append [] (xs.take m)) (xs.drop m)
    let root := Log.treeHash xs
    if Log.finish edge .empty ≠ root then throw "edge differs from full tree"
    let tiles := (List.range ((edge.length + 7) / 8 |>.max 1)).map fun t =>
      let remaining := Log.digits (edge.drop (8*t))
      [t, remaining / 256, remaining % 256]
    return Json.arr #[jsonHash root, toJson tiles]
  | _ =>
    let path ← (← list (← req j "proof")).mapM rangeTerm
    let first ← rangeTerm (← req j "first")
    let root ← rangeTerm (← req j "root")
    return .bool (if op == "verifyInclusion" then Log.verifyInclusion first m n path root
      else Log.verifyConsistency m n first root path)

def answer (j : Json) : Parse Json := do
  let op ← str (field j "op")
  match op with
  | "allows" => pure (Json.bool (allows (← holdings (field j "holder")) (← permission (field j "permission")) (← place (field j "place"))))
  | "heldColumns" =>
    let c := heldColumns (← holdings (field j "holder")) (← place (field j "place"))
    pure (Json.mkObj [("normal", jsonPerms c.normal), ("protected", jsonPerms c.prot)])
  | "issuedGrant" =>
    let g := field j "grant"
    let held := field j "held"
    pure (jsonGrant (issuedGrant (← optStr (← present g "projectId")) (← optStr (← present g "environmentId")) (← str (← req g "role"))
      (← policy (field j "policy")) (← if held.isNull then pure none else some <$> columns held)))
  | "readsSensitive" => pure (Json.bool (readsSensitive (← holdings (field j "holder")) (← str (field j "projectId"))))
  | "ownsProject" => pure (Json.bool (ownsProject (← holdings (field j "holder")) (← str (field j "projectId"))))
  | "mayManageAccess" => pure (Json.bool (mayManageAccess (← holdings (field j "holder")) (← place (field j "place"))))
  | "runsInstance" => pure (Json.bool (runsInstance (← holdings (field j "holder"))))
  | "readsWholeLog" => pure (Json.bool (readsWholeLog (← holdings (field j "holder"))))
  | "makesProjects" => pure (Json.bool (makesProjects (← holdings (field j "holder"))))
  | "withinCredential" => pure (Json.bool (withinCredential (← holdings (field j "holder")) (← permission (field j "permission")) (← place (field j "place"))))
  | "givesService" =>
    pure (Json.bool (givesService (← holdings (field j "holder")) (← optScope (field j "setting")) (← str (field j "role"))
      (← place (field j "place")) (← optDef (field j "kept"))))
  | "managesService" =>
    pure (Json.bool (managesService (← holdings (field j "holder")) (← optScope (field j "setting")) (← str (field j "actor"))
      (← account (field j "account"))))
  | "issuesCredential" =>
    let sc ← (← list (← req j "scope")).mapM fun g => do pure (← str (← req g "role"), ← place (← req g "place"), ← optDef (field g "kept"))
    pure (Json.bool (issuesCredential (← holdings (field j "holder")) (← optScope (field j "setting")) (← str (field j "actor"))
      (← account (field j "account")) sc))
  | "useOnly" =>
    let key ← req j "key"
    pure (Json.bool (useOnly (← holdings (field j "holder")) (← str (← req key "projectId")) (← str (← req key "environmentId")) (← str (← req key "secretId"))))
  | "encodeAad" => pure (Json.str (String.ofList (Envelope.encodeAad (← aadCtx (field j "ctx")))))
  | "treeHash" | "tileOf" | "verifyInclusion" | "verifyConsistency" => logCase op j
  | _ => throw s!"no op {op}"

partial def loop (stdin : IO.FS.Stream) (stdout : IO.FS.Stream) : IO Unit := do
  let line ← stdin.getLine
  if line.isEmpty then return
  let line := String.ofList (line.toList.filter (fun c => c != (Char.ofNat 10) && c != (Char.ofNat 13)))
  if !line.isEmpty then
    match Json.parse line >>= answer with
    | .ok j => stdout.putStrLn j.compress
    | .error e => stdout.putStrLn (Json.mkObj [("error", Json.str e)]).compress
  loop stdin stdout

def main : IO Unit := do
  loop (← IO.getStdin) (← IO.getStdout)
