# lexicon/packs/aod.lex — Alpha-Omega Dynamics (AOD) & AFC Exact Calculus Domain Pack
lexicon aod version 1

noun q4
noun q4_boundary
noun ticket_tape
noun boundary_report
noun addr8
noun support_form
noun monon
noun dion
noun duon
noun duad
noun dimonon
noun tetron
noun tetrad
noun hexon
noun octon
noun decon
noun wavelet
noun chamber
noun carrier
noun sensor
noun tracer
noun sadar
noun adar
noun rd_witness
noun rcd_witness
noun reos_price
noun fold_witness
noun shed_surplus
noun motif_labels

adjective unclipped qualifier=unclipped
adjective clipped qualifier=clipped
adjective commensurate qualifier=commensurate
adjective opposing qualifier=opposing
adjective inward qualifier=inward
adjective outward qualifier=outward
adjective seated state=seated
adjective pending state=pending
adjective blocked state=blocked
adjective hinged qualifier=hinged
adjective yro qualifier=yro

verb hinge effect=transition req=at opt=on,with,under
verb slide effect=transition req=from opt=to,under,with
verb close_cycle effect=gate req=on opt=from,under,with
verb certify_return effect=gate req=on opt=from,with,under
verb fold_outer effect=transition req=from opt=into,under,with
verb expose_inner effect=passive req=from opt=at,with
verb shed effect=transition req=from opt=to,into,under,with
verb lift_exo effect=transition req=from opt=to,into,under,with
verb fuse effect=transition req=from opt=into,under,with
verb superpose effect=pure req=on opt=with,under
verb simulate effect=transition req=on opt=over,with,under
verb prepare effect=pure req=in opt=with,under

# Relational cadence & Machian comparison vocabulary (`aod.main.cadence_ratio`)
noun lineage
noun contact_history
noun return_history
noun cadence_profile
noun cadence_outcome
preposition relative_to role=reference
verb evaluate_cadence effect=pure req=relative_to opt=at,over,with,under
