# lexicon/packs/ci_agent.lex — Deterministic Software & CI Agent Orchestration Pack
lexicon ci_agent version 1

noun diff
noun bundle
noun worktree
noun branch
noun commit
noun write_set
noun acceptance_suite
noun reviewer
noun validator
noun manifest
noun context_bundle
noun agent_slot
noun test_suite
noun lint_report
noun pull_request
noun build_artifact

adjective clean_room qualifier=clean_room
adjective staged state=staged
adjective planned state=planned
adjective built state=built
adjective reviewed state=reviewed
adjective validated state=validated
adjective certified state=certified
adjective frozen qualifier=frozen

verb stage effect=transition req=from opt=into,to,within,with
verb slice effect=passive req=from opt=on,with,over,within
verb digest effect=passive req=on opt=from,into,with,against
verb review effect=passive req=on opt=against,with,within
verb fence_check effect=gate req=on opt=within,against
verb commit_layer effect=transition req=to opt=from,with,within
verb sync_stack effect=transition req=on opt=with,under
