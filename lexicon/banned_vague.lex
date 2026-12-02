# lexicon/banned_vague.lex — Wishy-Washy Terms & Dangling Pronouns Table
lexicon banned_vague version 1

# Dangling pronouns (zero implicit referent resolution allowed)
pronoun it hint=Replace pronoun 'it' with an explicit bound noun handle.
pronoun this hint=Replace pronoun 'this' with an explicit bound noun handle.
pronoun that hint=Replace pronoun 'that' with an explicit bound noun handle.
pronoun they hint=Replace pronoun 'they' with an explicit bound collection noun handle.
pronoun them hint=Replace pronoun 'them' with an explicit bound noun handle.
pronoun these hint=Replace pronoun 'these' with an explicit bound collection noun handle.
pronoun those hint=Replace pronoun 'those' with an explicit bound collection noun handle.
pronoun something hint=Declare an explicit typed noun instead of 'something'.
pronoun stuff hint=Declare an explicit typed noun instead of 'stuff'.
pronoun thing hint=Declare an explicit typed noun instead of 'thing'.
pronoun everything hint=Specify an explicit bounded domain or path_set instead of 'everything'.
pronoun somewhere hint=Specify an exact map place identifier or integer coordinate instead of 'somewhere'.

# Subjective / unmeasurable adjectives
weasel_adj good hint=Replace 'good' with an explicit verifiable predicate or numeric threshold.
weasel_adj clean hint=Replace 'clean' with a concrete invariant (e.g., 'verified', 'fenced', or zero lint diagnostics).
weasel_adj smart hint=Replace 'smart' with an explicit deterministic selection law or objective.
weasel_adj nice hint=Remove subjective adjective 'nice' or specify an exact formatting rule.
weasel_adj proper hint=Replace 'proper' with an exact schema or constraint ('admitted', 'strictly').
weasel_adj best hint=Replace 'best' with an explicit deterministic objective and tie-breaker.
weasel_adj optimal hint=Declare an exact objective and finite search bound instead of 'optimal'.
weasel_adj high-quality hint=Replace 'high-quality' with concrete acceptance checks.
weasel_adj reasonable hint=Specify exact rational bounds instead of 'reasonable'.
weasel_adj appropriate hint=Specify explicit selection criteria instead of 'appropriate'.
weasel_adj relevant hint=Specify an explicit scope or reachability bound (e.g., 'within allowed_paths').
weasel_adj better hint=Specify the exact comparison metric and direction instead of 'better'.
weasel_adj robust hint=Specify concrete failure modes and typed HOLD_* gates instead of 'robust'.
weasel_adj intuitive hint=Replace 'intuitive' with an explicit structural specification.
weasel_adj nearby hint=Replace 'nearby' with an explicit integer travel-tick bound or quadrance radius.
weasel_adj quick hint=Replace 'quick' with an explicit exact integer duration in ticks.

# Vague / vibes adverbs
weasel_adv carefully hint=Replace 'carefully' with a formal modifier ('passively', 'strictly', 'fail-closed', 'deterministically').
weasel_adv cleanly hint=Replace 'cleanly' with 'atomically', 'strictly', or an explicit verification gate.
weasel_adv thoroughly hint=Replace 'thoroughly' with 'exhaustively' over a declared bounded domain.
weasel_adv gracefully hint=Replace 'gracefully' with an explicit 'otherwise hold with HOLD_<CODE>' path.
weasel_adv intelligently hint=Replace 'intelligently' with a quarantined 'propose ... via <slot>' plus a 'verify' gate.
weasel_adv well hint=Replace 'well' with an explicit 'verify' postcondition.
weasel_adv properly hint=Replace 'properly' with 'strictly' and an explicit schema or check.
weasel_adv simply hint=Remove filler adverb 'simply'.
weasel_adv just hint=Remove filler adverb 'just'.
weasel_adv ideally hint=Replace 'ideally' with an explicit guarded fallback branch ('when ... otherwise ...').
weasel_adv quickly hint=Specify an explicit finite step or fuel bound instead of 'quickly'.
weasel_adv safely hint=Specify exact safety invariants ('within <fence>', 'passively', 'fail-closed').
weasel_adv automatically hint=Declare the exact trigger step and deterministic causal edge instead of 'automatically'.
weasel_adv basically hint=Remove filler adverb 'basically'.
weasel_adv forever hint=Replace 'forever' with a bounded finite recurrence count and explicit horizon window.
weasel_adv soon hint=Replace 'soon' with an exact start tick or bounded window (u, v].
weasel_adv eventually hint=Replace 'eventually' with an exact finite deadline tick.

# Catch-all ambiguous verbs
weasel_verb handle hint=Replace 'handle' with an explicit verb ('verify', 'route', 'transform', 'hold').
weasel_verb fix hint=Split 'fix' into quarantined 'propose patch' followed by 'verify' and 'admit'.
weasel_verb improve hint=Replace 'improve' with a measurable transformation and verification gate.
weasel_verb optimize hint=Replace 'optimize' with a bounded search or transform over an explicit exact objective.
weasel_verb deal hint=Replace 'deal with' with explicit exhaustive 'when ... otherwise ...' branches.
weasel_verb try hint=Replace 'try' with an explicit bounded attempt plus 'otherwise hold with HOLD_<CODE>'.
weasel_verb consider hint=Replace 'consider' with an explicit 'inspect' or 'compare' step.
weasel_verb ensure hint=Replace 'ensure' with an explicit 'verify ... otherwise hold with HOLD_<CODE>' gate.
weasel_verb check_vibes hint=Replace informal review with a concrete 'verify' or 'audit' gate.
weasel_verb figure hint=Replace 'figure out' with explicit 'derive' or quarantined 'infer' + 'verify'.
