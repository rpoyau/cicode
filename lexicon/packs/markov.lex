# lexicon/packs/markov.lex — Finite Markov Law, Exact Labelled Propagation & Projection Pack
lexicon markov version 1

noun finite_model
noun distribution
noun kernel
noun projection
noun sample_histogram
noun empirical_kernel

adjective row_stochastic qualifier=row_stochastic
adjective labelled qualifier=labelled
adjective empirical qualifier=empirical

verb propagate effect=pure req=over opt=from,with,under,by
verb project effect=pure req=from opt=by,over,on,with,under
verb estimate_kernel effect=passive req=from opt=over,with,under,on
