# lexicon/core.lex — Universal Controlled-English CI Core Lexicon
lexicon core version 1

# Nominal entity / artifact / scope / evidence types (Nouns)
noun state
noun complete_state
noun trace
noun boundary
noun region
noun window
noun relation
noun witness
noun verdict
noun plan
noun patch
noun artifact
noun receipt
noun observer
noun oracle
noun candidate
noun ledger
noun report
noun snapshot
noun value
noun count
noun ratio
noun record
noun event
noun files
noun outcome
noun score
noun summary
noun command_set
noun path_set
noun spec
noun repository
noun input_stream
noun response_law
noun metric
noun channel
noun inquiry

# Type refinements, effect qualifiers, & provenance states (Adjectives)
adjective passive effect=passive
adjective immutable qualifier=immutable
adjective pinned qualifier=pinned
adjective exact qualifier=exact
adjective bounded qualifier=bounded
adjective deterministic qualifier=deterministic
adjective offline qualifier=offline
adjective matched qualifier=matched
adjective open qualifier=open
adjective closed qualifier=closed
adjective reflective qualifier=reflective
adjective stationary qualifier=stationary
adjective spatial qualifier=spatial
adjective native qualifier=native
adjective external state=quarantined
adjective quarantined state=quarantined
adjective proposed state=proposed
adjective fenced state=fenced
adjective verified state=verified
adjective admitted state=admitted
adjective retained state=retained
adjective removed state=removed
adjective counterfactual state=counterfactual
adjective operative qualifier=operative
adjective non_operative qualifier=non_operative
adjective strict qualifier=strict
adjective anonymous qualifier=anonymous

# Effect-typed operations, transitions, queries, & gates (Verbs)
# Pure deterministic derivation verbs
verb define effect=pure req= opt=as,from,under,with
verb declare effect=pure req= opt=as,in,under,with
verb bind effect=pure req=to opt=from,in,under
verb select effect=pure req=from opt=over,with,under,by
verb filter effect=pure req=from opt=over,with,under,by
verb fold effect=pure req=over opt=from,with,by,under
verb compare effect=pure req=against opt=with,on,over,under
verb normalize effect=pure req=from opt=over,under,with
verb clip effect=pure req=to opt=over,under,from
verb derive effect=pure req=from opt=under,with,by,over
verb compute effect=pure req=from opt=under,with,over,by
verb rank effect=pure req=from opt=under,with,over,by

# Passive read-only observation verbs (strict zero-back-reaction)
verb read effect=passive req=from opt=within,in,at,over,with,on
verb inspect effect=passive req=on opt=within,in,from,with,over
verb observe effect=passive req=on opt=over,with,without,at,in
verb measure effect=passive req=from opt=on,over,with,at
verb query effect=passive req=from opt=on,with,within,in
verb count effect=passive req=from opt=in,over,on,with
verb audit effect=passive req=on opt=against,with,within,over
verb recall effect=passive req=from opt=on,at,with,in

# Scoped state/artifact transition verbs
verb step effect=transition req=from opt=under,with,at,over
verb walk effect=transition req=from opt=under,over,with,without,at
verb evolve effect=transition req=under opt=with,over,from,at
verb advance effect=transition req=on opt=over,under,with,at
verb commit effect=transition req=to opt=from,within,with,at
verb transform effect=transition req=from opt=into,to,under,with
verb write effect=transition req=to opt=from,within,with
verb patch effect=transition req=on opt=with,within,from
verb retain effect=transition req=in opt=from,with,at
verb remove effect=transition req=from opt=without,with,at,in
verb restore effect=transition req=into opt=from,with,at
verb intervene effect=transition req=on opt=by,under,with,over
verb route effect=transition req=from opt=to,into,under,with
verb compile effect=transition req=from opt=to,into,via,with
verb execute effect=transition req=on opt=with,within,under,over
verb emit effect=transition req= opt=to,into,with

# Quarantined external / stochastic / CI proposal verbs
verb propose effect=quarantined req=from opt=under,within,via,with,over,on
verb infer effect=quarantined req=from opt=under,via,with,against,on
verb forecast effect=quarantined req=from opt=on,over,under,via,with
verb ask effect=quarantined req=on opt=via,with,within,from
verb sample effect=quarantined req=from opt=over,via,with,under

# Fail-closed certification / falsification / hold gates
verb verify effect=gate req= opt=within,against,under,with,over,on,from
verb admit effect=gate req= opt=with,under,against,from,into
verb warrant effect=gate req= opt=with,from,under,against,on
verb falsify effect=gate req= opt=against,under,with,on
verb require effect=gate req= opt=under,with,on
verb hold effect=gate req=with opt=carrying,on
verb reject effect=gate req=with opt=on,from,carrying

# Formal execution / scheduling / safety modifiers (Adverbs)
adverb passively compat=passive
adverb deterministically compat=pure,passive,transition,gate
adverb atomically compat=transition,gate
adverb exhaustively compat=pure,passive,gate
adverb strictly compat=pure,passive,transition,gate
adverb structurally compat=transition,pure
adverb fail-closed compat=gate,transition
adverb offline compat=pure,passive,transition,gate
adverb in-parallel compat=pure,passive
adverb sequentially compat=pure,passive,transition,gate
adverb without-back-reaction compat=passive
adverb before-freeze compat=pure,passive,gate
adverb after-freeze compat=pure,passive,gate

# Named role slot binders (Prepositions)
preposition from role=source
preposition to role=destination
preposition into role=destination
preposition on role=subject
preposition in role=scope
preposition within role=fence
preposition at role=anchor
preposition over role=domain
preposition under role=law
preposition with role=instrument
preposition without role=exclusion
preposition against role=oracle
preposition via role=mechanism
preposition by role=mechanism
preposition after role=order_after
preposition before role=order_before
preposition carrying role=payload
preposition as role=alias
preposition for role=beneficiary
