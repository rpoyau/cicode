# lexicon/packs/schedule_map.lex — Calendar Timeline + Spatial Map Application Domain Pack
lexicon schedule_map version 1

# Entities & domain records (Nouns)
noun timeline
noun past_log
noun future_plan
noun event_item
noun event_type
noun actor
noun actor_directory
noun role
noun place
noun map_graph
noun route
noun recurrence
noun schedule_patch
noun expanded_events
noun conflict_report
noun travel_report
noun calendar_view
noun map_view
noun horizon_window
noun planner_slot

# Domain qualifiers & lifecycle states (Adjectives)
adjective past qualifier=past
adjective future qualifier=future
adjective committed state=committed
adjective planned state=planned
adjective recurring qualifier=recurring
adjective conflicting qualifier=conflicting
adjective feasible qualifier=feasible
adjective reachable qualifier=reachable
adjective tentative state=tentative
adjective cancelled state=cancelled
adjective temporal qualifier=temporal
adjective authorized qualifier=authorized
adjective updated state=updated

# Effect-typed schedule & spatial-map verbs
verb project_timeline effect=passive req=from opt=over,with,for,at,in
verb project_map effect=passive req=from opt=on,over,with,for,at
verb expand_recurrence effect=pure req=from opt=over,with,under,at
verb check_conflicts effect=pure req=on opt=against,over,with,under
verb check_travel effect=pure req=on opt=over,under,with,against
verb schedule effect=transition req=into opt=from,at,on,with,over,under
verb reschedule effect=transition req=on opt=from,to,at,with,under
verb cancel_future effect=transition req=from opt=on,with,under
verb record_past effect=transition req=into opt=from,at,with
