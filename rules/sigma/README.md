# Starter detection rules

These rules were written for SleuthSOC. They are deliberately broad, so they
fire on both the attack scenarios and benign look-alikes. That is the point:
the agent's job is to separate the two.

They use only the Sigma subset that `sleuthsoc.detection.sigma` supports (see
that module's docstring). To use rules from the public SigmaHQ repository,
download them yourself, check their licence (SigmaHQ rules use the Detection
Rule License), and drop them in a separate folder. Rules that need
unsupported features are rejected when loaded, with a clear error.
