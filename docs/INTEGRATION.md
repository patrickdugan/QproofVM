# Combined research baseline

The two cumulative research lines are merged without squashing their history. The contract-local track is pinned at `4fca5ff8ce6bf08ef48dbe5b8c0b8ef458382633` (QPVM-01–12); the custody track is pinned at `c93c8bf63a7b3001fdabd3696329792a100796e4` (QPROOF-01–08). The latter includes the earlier QPROOF-02–07 branch tips by ancestry.

Both tips are parents of the integration commit. Only README.md and AGENTS.md had conflicting content. Their original versions are preserved as track history and the combined versions distinguish their respective interfaces. No historical implementation, report or receipt is removed. The original common LICENSE is unchanged. The integration leaves wire formats and implementation paths independent, rather than asserting compatibility. CI is enabled for both the integration branch and main, using the original pinned dependencies and test bodies.

QPVM-12's full run 49225619255 and final report commit run 49226239633 passed. QPROOF-07's published report records the prior passing regtest and Lean checks. QPROOF-08's branch run 49227315417 is evaluated separately; its original README says compact measurements were pending CI. This record will be supplemented with exact integrated test conclusions before release claims.

Native payout authorization under full ECC compromise, authenticated evidence delivery, and recovery agreement remain explicit unresolved boundaries. All work remains synthetic/regtest research.
