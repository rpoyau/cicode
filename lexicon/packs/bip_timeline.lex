# lexicon/packs/bip_timeline.lex — Versioned Completed-Bip Recurrence Timeline Pack (distinct from schedule_map)
lexicon bip_timeline version 1

noun bip_reference
noun bip_event
noun bip_schedule
noun bip_outcome

adjective due state=due
adjective idle state=idle
adjective emitted state=emitted

verb repeat_bip effect=transition req=on opt=from,at,with,under
verb advance_bip effect=transition req=on opt=at,with,under,from
